# Orbinvexa Security Architecture

This document describes Orbinvexa's threat model, trust boundaries, layered cryptography, verifiable attack/defense controls, Hub DoS armor, and client/node runtime hardening.

---

## 1. Threat Model, Protected Assets & Trust Boundaries

### Protected Assets

1. **End-to-end payload confidentiality & integrity:** Command strings, `stdout`/`stderr`, exit codes, file contents, remote paths, and `BLAKE3` file hashes.
2. **End-to-end cryptographic state:** RAM-only channel `e2e_psk`, ephemeral X25519 keys, Double Ratchet root/chain/message keys, and Controller/Node Ed25519 private keys.
3. **Admission credentials & local secrets:** Hub access password, Host Master Token, channel password / `orbx_` bearer keys, and the 32-byte local daemon IPC auth token.
4. **Peer privacy (default `blind` mode):** Node nicknames exchanged exclusively inside Double Ratchet `PeerProfile` frames.

### Trust Boundaries

```mermaid
flowchart LR
    subgraph TB1["Trust Boundary 1: Controller Host (OS User / RAM)"]
        CLI["orbinvexa CLI"] <-->|"127.0.0.1 IPC<br/>32B ct_eq token + 0600 state"| Daemon["Local Daemon<br/>Ed25519 + e2e_psk"]
    end

    subgraph TB2["Untrusted Boundary: Network & Blind Relay"]
        Hub["orbinvexa-hub<br/>Untrusted for payload confidentiality,<br/>integrity, and command auth.<br/>Observes metadata in RAM only."]
    end

    subgraph TB3["Trust Boundary 2: Target Host (OS User / Container / VM)"]
        Node["orbinvexa-node<br/>Pinned Controller Ed25519<br/>OS user bounds exec;<br/>--root-dir bounds File APIs only"]
    end

    Daemon <==>|"QUIC TLS 1.3 (Pinned)<br/>+ Double Ratchet E2E"| Hub
    Hub <==>|"QUIC TLS 1.3 (Pinned)<br/>+ Double Ratchet E2E"| Node
```

- **Endpoint OS Boundary (Controller & Node):** Trusted for the local OS user executing the binary. If malware or a hostile local administrator compromises the same OS user account on either endpoint, E2E encryption cannot protect secrets in that endpoint's memory.
- **Target Execution Privilege Boundary (`exec` vs. `--root-dir`):** Remote shell execution (`exec`) is the core intended feature of Orbinvexa. Rather than shipping a bypassable in-application command allowlist, Orbinvexa follows the **OpenSSH trust boundary**: `exec` runs with the OS privileges of the user account running `orbinvexa-node`. The `--root-dir` option confines **only** Orbinvexa's built-in file operations (`ls`, `read`, `write`, `push`, `pull`), **not** shell commands executed via `exec`. Isolate targets using dedicated least-privilege OS accounts, containers, or VMs.
- **Untrusted Relay & Network Boundary:** Both the network path and `orbinvexa-hub` are untrusted for payload confidentiality, payload integrity, and command authorization. Misuse or operator error (such as running `orbinvexa-node` as `root`, passing `--insecure` or `--allow-unpinned-controller`, or leaking `orbx_` keys) is outside the cryptographic guarantee and is not a product vulnerability.

### Modeled Attacker Capabilities

- **Passive / Active Network Attacker:** Eavesdrops, injects, replays, or attempts TLS MITM between peers and the Hub (mitigated by mandatory TLS 1.3 leaf certificate pinning and Double Ratchet E2E).
- **Unauthenticated Internet Scanner / Flooder:** Performs UDP floods, channel enumeration, credential brute-forcing, IPv6 `/64` table flooding, KDF CPU/RAM exhaustion, or pre-auth slot squatting.
- **Unauthorized Channel Peer / Stolen-`orbx_` Attacker:** Attempts to join channels, shadow a verified Node nickname, or impersonate the Controller using a stolen `orbx_` invite key without possessing the Controller's Ed25519 private key.
- **Compromised / Malicious Hub Operator:** Controls the relay binary and memory; attempts active E2E MITM, stream misrouting/reflection between peers, 1-byte ciphertext modification, `ExecRequest`/chunk replay, stalling `accept_relay_stream` with 1–4 partial header bytes, or flooding unauthenticated streams to prevent an idle Node from shutting down.
- **Malformed / Hostile Peer Input:** Sends oversized file transfers, LZ4 zip-bombs, `../` path traversal, symlink write destinations, or runaway/oversized `exec` workloads.

---

## 2. Why QUIC (UDP) Instead of Raw TCP?

Orbinvexa runs over **QUIC (RFC 9000 over UDP)** via `quinn` and `rustls` (ALPN `orbinvexa/1`) rather than raw UDP or TCP (there is intentionally **no TCP or WebSocket fallback**):

1. **Always-on TLS 1.3 transport:** QUIC integrates TLS 1.3 directly into the handshake — plaintext transport is impossible. Clients require explicit TLS leaf certificate pinning (`--pin-sha256` or `--pin-blake3`, or an `orbx_` invite key carrying a pin); `--insecure` is a dev/test opt-out only.
2. **True stream isolation without TCP head-of-line blocking:** Control traffic (`Stream 0`), interactive command RPCs (`StreamType::Command`), and file transfers (`StreamType::FileTransfer`) run on independent bidirectional QUIC streams so bulk transfers do not stall short commands.
3. **Stateless amplification/flood defense:** Under load (`Yellow`/`Red` pressure or `>= 75%` tracked IP capacity), `orbinvexa-hub` activates QUIC stateless `Retry` tokens to validate source reachability before allocating full connection state.
4. **Native flow control & backpressure:** Strict per-stream (`1 MiB`) and per-connection (`4 MiB`) receive windows propagate receiver slowness directly back to the sender through the Hub without buffering unbounded bytes in Hub RAM.

---

## 3. Layered Cryptographic Model

```mermaid
flowchart TB
    L1["Layer 1 — Transport<br/>QUIC (UDP) + TLS 1.3 (ALPN orbinvexa/1)<br/>Mandatory SHA-256 / BLAKE3 Leaf Certificate Pinning"]
    L2["Layer 2 — Hub Admission & Anti-Oracle<br/>Host Master Token (192-bit ct_eq) + Optional Hub Password (Argon2id)<br/>Channel Admission via HKDF-derived hub_join_secret (Argon2id + Dummy KDF)"]
    L3["Layer 3 — Mutual E2E Authentication<br/>Per-Stream X25519 + Strict Ed25519 Signatures (HandshakeInitV2 / AckV2)<br/>Bound to channel_id, canonical Hub SHA-256 pin, peer IDs, stream_type, and e2e_psk"]
    L4["Layer 4 — Payload Confidentiality, Integrity & Tripwire<br/>Double Ratchet (HKDF-SHA256 + HMAC-SHA256 + ChaCha20-Poly1305 AEAD)<br/>Post-Auth AEAD Tamper/Replay Fail-Closed Node Tripwire + 64-bit BLAKE3 SAS"]

    L1 --> L2 --> L3 --> L4
```

### Channel Password Domain Separation (`ORBX-01`)

When a channel password is set (minimum `12` non-whitespace characters, validated before KDF; `orbinvexa up --create-channel` and `create-channel` auto-generate a 128-bit random password by default unless `--no-channel-password` is explicitly passed):

1. Clients obtain the canonical 32-byte **SHA-256 digest of the active Hub TLS 1.3 leaf certificate** (`hub_pin_bytes`), regardless of whether the user pinned via `--pin-sha256`, `--pin-blake3`, or `--insecure` (`ORBX-07`).
2. Clients run `HKDF-SHA256(salt = hub_pin_bytes, ikm = raw_password)` (`derive_channel_secrets`) with two distinct info labels:
   - `orbinvexa-channel-hub-join-v1` → 64-char hex `hub_join_secret` (sent to `orbinvexa-hub` and hashed in RAM with OWASP `Argon2id`: `19,456 KiB`, `2` iterations, `1` lane, strict `Algorithm::Argon2id` + `Version::V0x13`).
   - `orbinvexa-channel-e2e-psk-v1` → 32-byte `e2e_psk` (**never transmitted to the Hub**; kept only in Controller and Node RAM).
3. Because HKDF expansion is one-way, even a compromised Hub that records `hub_join_secret` cannot derive `e2e_psk` or mount an active E2E MITM against peers using the channel password.

### Authenticated Per-Stream Handshake, Double Ratchet & Fail-Closed Tripwire

Every relayed command or file stream performs a fresh `HandshakeInitV2` / `HandshakeAckV2` exchange:

- **Transcript binding:** Both Ed25519 signatures (verified with `ed25519_dalek::VerifyingKey::verify_strict` to reject malleable signatures) cover domain-separated `BLAKE3` digests binding:
  - `channel_id` and canonical `hub_pin_bytes`
  - `(initiator_peer_id, target_peer_id, stream_type)` (`ORBX-02` — defeats Hub stream misrouting / reflection attacks; peer ID `0` and `self == target` are rejected)
  - Fresh ephemeral X25519 public keys
  - Keyed `BLAKE3` commitment over `e2e_psk` (when a channel password is active)
- **Root & chain ratcheting:** `kdf_initial_with_psk` mixes the X25519 shared secret and optional `e2e_psk` via `HKDF-SHA256`. Subsequent DH ratchet steps use `HKDF-SHA256` (`kdf_root`), symmetric chain steps use `HMAC-SHA256` (`kdf_chain`), and each single-use `MessageKey` derives a unique 32-byte key + 12-byte nonce bound to the 40-byte `RatchetHeader` and `StreamType` AAD for `ChaCha20-Poly1305` AEAD.
- **Post-auth AEAD tamper/replay fail-closed Node tripwire:** Once a stream completes authenticated handshake verification on `orbinvexa-node`, any `ClientError::Crypto(_)` (a 1-byte ciphertext flip, forged tag, or replayed message number) trips `tamper_tx.send(true)`, immediately halting the accept loop, closing the Hub QUIC connection, and terminating the Node with `ClientError::PolicyViolation`. By contrast, invalid pre-auth handshakes are rejected per-stream so an unauthenticated peer cannot remotely kill a running Node.
- **Mutual identity pinning:**
  - **Node → Controller (mandatory by default):** `orbinvexa-node` fails closed at startup unless given a pinned Controller Ed25519 public key (embedded automatically in v2 `orbx_` invite keys or supplied via `--controller-pubkey`, verified in constant time via `IdentityPublicKey::ct_eq`). Running unpinned requires the explicit dangerous escape hatch `--allow-unpinned-controller`.
  - **Controller → Node (optional pin):** Operators can pin an expected Node Ed25519 public key with `--node-pubkey <64-hex>` or `ORBINVEXA_NODE_PUBKEY` / `orbin.yaml` (`node_pubkey`), enforced in constant time across stateless CLI, daemon startup, and transparent daemon IPC routing (`ORBX-12`).
- **64-bit Connection SAS (`XXXX-XXXX-XXXX-XXXX`):** Derived via domain-separated `BLAKE3` (`orbinvexa-sas-v2`) over `(channel_id, hub_pin_bytes, controller_pk, node_pk)`. Ephemeral per-stream keys are excluded so the SAS stays constant across all streams in the same session for human out-of-band comparison.

---

## 4. Hub Visibility Matrix

| Data / Signal | Visible to Hub? | Stored on Hub Disk? | Mitigation / Context |
| :--- | :---: | :---: | :--- |
| Command strings, `stdout`, `stderr`, exit codes | **No** | No | Double Ratchet `ChaCha20-Poly1305` AEAD |
| File contents, remote paths, `BLAKE3` hashes | **No** | No | Double Ratchet AEAD on isolated `FileTransfer` streams |
| `e2e_psk`, X25519 shared secrets, Ed25519 private keys | **No** | No | Generated and zeroized strictly on endpoints |
| Peer nicknames (default `blind` mode) | **No** | No | Sent only inside E2E `PeerProfile`; clients default to `strict_blind = true` |
| `hub_join_secret` / `hub_password` | Transient RAM only | No | Hashed immediately via `Argon2id` in RAM; plaintext zeroized |
| Peer IP addresses, UDP ports, connection timing | **Yes (RAM)** | Not by default | Required for QUIC routing and IPv4 `/32` + IPv6 `/64` rate limiting (`tracing` `info` logs record lifecycle events) |
| Channel IDs, peer IDs, peer counts, TTLs | **Yes (RAM)** | No | Required for blind channel routing (`authorize_blind_route`) and TTL reaping |
| Encrypted frame sizes & stream counts | **Yes (RAM)** | No | Required to forward frames and classify Express (`< 256 KiB`) vs. Bulk QoS |

---

## 5. Attack Scenarios & Verifiable Security Proof Matrix

All code locations and automated tests below exist in this repository and execute under `cargo test --workspace` from `src/`.

| Attack / Threat | Defense Mechanism | Code Location | Verifying Test(s) | Known Limit / Scope |
| :--- | :--- | :--- | :--- | :--- |
| **1. Unauthorized peer join & cross-channel access** | `Argon2id` Hub & channel password gates (strict `Algorithm::Argon2id`/`V0x13`), 192-bit constant-time `MasterToken::verify` (`ct_eq`), Anti-Oracle uniform `AuthFailed` + dummy `Argon2id` timing equalization, client-side `HKDF-SHA256` `hub_join_secret`/`e2e_psk` separation, Hub `authorize_blind_route` channel isolation, atomic post-KDF `membership_lock`, and global `max_channels = 1024`. | `src/server/src/application/hub_service.rs` (`handle_auth`, `handle_join_channel`, `authorize_blind_route`, `run_dummy_kdf`), `src/server/src/domain/config.rs` (`MasterToken::verify`), `src/shared/crypto/src/password.rs` (`Argon2idHasher`), `src/shared/crypto/src/kdf.rs` (`derive_channel_secrets`, `kdf_initial_with_psk`) | `src/server/src/tests.rs`: `dual_layer_hub_password_and_host_token_enforcement`, `anti_oracle_uniform_errors_dummy_kdf_and_password_strength`, `orbx03_double_join_rejected_no_ghost_peers_and_kdf_disconnect_rollback`, `orbx03_global_max_channels_limit_enforced`, `orbx06_close_channel_and_reclaim_auth_lock_and_anti_oracle`; `src/shared/crypto/src/tests.rs`: `argon2id_hash_verify_and_algorithm_enforcement`, `orbx01_channel_hkdf_separation_enforces_raw_strength_and_binds_psk_to_ratchet`; `src/client/core/src/tests.rs`: `orbx01_hkdf_e2e_psk_rejects_rogue_node_and_blocks_daemon_nickname_shadowing` | Leaked bearer `orbx_` keys allow channel admission (though not Controller impersonation; see #2). Passwordless channels omit `e2e_psk` unless Hub enforces `require_channel_password: true`. |
| **2. Rogue / fake Controller or compromised Hub injecting commands** | Out-of-band v2 `orbx_` Ed25519 Controller key pinning (`controller_public_key` or `--controller-pubkey`), fail-closed Node startup without `--allow-unpinned-controller`, constant-time `IdentityPublicKey::ct_eq`, strict `VerifyingKey::verify_strict`, `(channel_id, hub_pin_bytes, initiator_peer_id, target_peer_id, stream_type, e2e_psk)` transcript binding, rejection of legacy unsigned `HandshakeInit`, optional Controller `--node-pubkey` pin (including daemon IPC), and 64-bit `BLAKE3` SAS. | `src/shared/proto/src/invite.rs` (`WireInviteKeyV2`), `src/shared/crypto/src/identity.rs` (`IdentityPublicKey::ct_eq`, `verify`, `build_handshake_init_v2_transcript`, `build_handshake_ack_v2_transcript`, `derive_connection_sas`), `src/client/core/src/session.rs` (`connect_initiator_authenticated`, `accept_responder_authenticated`), `src/client/node/src/runtime.rs`, `src/client/node/src/main.rs` | `src/client/core/src/tests.rs`: `controller_ed25519_auth_lock_rejects_stolen_orbx_and_unsigned_legacy_handshake`, `malicious_hub_active_mitm_breaks_signature_and_node_key_pinning`, `orbx02_stream_misrouting_rejected_and_hub_visible_enforces_e2e_profile`, `orbx07_canonical_tls_pin_bytes_and_stable_64bit_sas_across_streams`, `orbx12_daemon_ipc_expected_node_key_accepts_match_and_rejects_mismatch`; `src/shared/crypto/src/tests.rs`: `ed25519_identity_sign_verify_sas_password_strength_and_hardening`; `src/shared/proto/src/tests.rs`: `invite_key_v1_and_v2_backward_compat_and_e2e_handshake_v2_roundtrip` | Disabled if `--allow-unpinned-controller` is passed. Compromise of the legitimate Controller host or Ed25519 private key allows valid signatures. Without `--node-pubkey` or SAS verification on a passwordless channel, initial Node trust is TOFU. |
| **3. Compromised Hub tampering with 1 byte or replaying `ExecRequest` / file chunks** | Per-stream fresh X25519 DH + Signal-style Double Ratchet (`HKDF-SHA256` root, `HMAC-SHA256` chain, per-turn DH rotation) with single-use `ChaCha20-Poly1305` AEAD authenticating the 40-byte `RatchetHeader` + `StreamType` AAD and atomic decrypt. **Post-auth fail-closed Node tripwire:** any post-auth `ClientError::Crypto(_)` signals `tamper_tx`, closing the Hub connection and exiting the Node with `ClientError::PolicyViolation`. | `src/shared/crypto/src/aead.rs` (`encrypt_with_message_key`, `decrypt_with_message_key`), `src/shared/crypto/src/ratchet.rs` (`RatchetSession::encrypt`, `decrypt`), `src/client/core/src/session.rs` (`send_msg`, `recv_msg`), `src/client/node/src/runtime.rs` (`tamper_tx`/`tamper_rx` in `run_node_with_client` & `handle_incoming_stream`) | `src/client/node/src/tests.rs`: `preauth_invalid_handshakes_survive_while_postauth_aead_tamper_and_replay_fail_closed`; `src/shared/crypto/src/tests.rs`: `ratchet_detects_tampering_and_preserves_session_state`, `ratchet_100_consecutive_messages_each_direction_and_ping_pong`, `ratchet_handles_out_of_order_messages_and_enforces_max_skip`; `src/client/core/src/tests.rs`: `ratchet_stream_session_e2e_roundtrip` | Guarantees tamper/replay detection and immediate fail-closed termination; cannot prevent silent packet drops or connection resets by a hostile Hub (availability DoS). Requires manual switch to a clean relay (no auto-reconnect). |
| **4. Compromised Hub stalling accept loop with 1–4 partial header bytes** | `HubRelayTransport::accept_relay_stream` bounds the 5-byte blind relay header read with `RELAY_HEADER_TIMEOUT` (`5s`) via `read_relay_header_with_timeout`, resetting the send half and returning `ClientError::Timeout` so stalled partial bytes cannot block the accept loop. | `src/client/core/src/adapters/hub_relay.rs` (`RELAY_HEADER_TIMEOUT`, `read_relay_header_with_timeout`, `HubRelayTransport::accept_relay_stream`) | `src/client/core/src/tests.rs`: `relay_header_timeout_rejects_partial_bytes_without_blocking` | Bounds each stalled partial read to `5s`; on accept timeout `orbinvexa-node` treats the relay as unhealthy and terminates cleanly (`NodeExitReason::HubDisconnected`). |
| **5. Unauthorized pre-auth stream spam trying to keep Node alive or exhaust Hub** | **Node (`ORBX-11`):** `5s` `HANDSHAKE_TIMEOUT` on incoming streams and `last_activity_ms` updated **strictly post-auth** (`mark_activity`), preventing spoofed streams from resetting `--idle-timeout` (`900s` default). **Hub (`ORBX-04`/`05`):** IPv4 `/32` & IPv6 `/64` `TokenBucketRateLimiter` (`max_tracked_ips = 16,384`, 5s prune cooldown, silent-drop bans, stateless QUIC `Retry`), `Argon2id` KDF semaphore, unconditional `10s` `pre_auth_timeout_secs` eviction, and `60s` `STREAM_INACTIVITY_TIMEOUT` reset in `relay_one_way`. | `src/client/node/src/runtime.rs` (`HANDSHAKE_TIMEOUT`, `last_activity_ms`, `mark_activity`), `src/server/src/adapters/rate_limiter.rs` (`TokenBucketRateLimiter`, `normalize_ip_key`), `src/server/src/application/hub_service.rs` (`sweep_idle_peers`, `acquire_kdf_permit`), `src/server/src/adapters/quic/server.rs` (`STREAM_INACTIVITY_TIMEOUT`, `relay_one_way`, `incoming.retry()`) | `src/client/node/src/tests.rs`: `orbx11_preauth_unauthenticated_streams_do_not_reset_idle_timeout_and_stalled_handshake_times_out`, `node_self_protection_ttl_and_idle_timeout_clean_exit`; `src/server/src/tests.rs`: `orbx04_rate_limiter_ipv6_slash64_normalization_and_hard_max_tracked_ips_cap`, `orbx05_pre_auth_slot_squatting_evicted_despite_invalid_message_spam`, `token_bucket_rate_limiter_escalates_and_supports_manual_ban_unban`, `argon2id_kdf_semaphore_shields_against_flood_without_blocking_active_peers` | Passing `--idle-timeout 0` / `--ttl 0` disables local Node self-guards (emits startup security warnings). Volumetric L3/L4 UDP floods exceeding host kernel/NIC limits require upstream firewalling. |
| **6. File API path traversal, symlink escape, zip-bomb & corrupted transfers** | `--root-dir` canonical confinement (`resolve_confined_path`) blocks `../`, out-of-root paths, and escaping symlinks across `ls`/`read`/`write`/`push`/`pull`; symlink write rejection (`reject_if_symlink_or_dir`) + Unix `O_NOFOLLOW` + `create_new(true)` staging; `--max-transfer-bytes` (`16 GiB` default); pre-decompression `MAX_TRANSFER_CHUNK_BYTES` (`4 MiB`) + remaining-size LZ4 validation; atomic `.orbx.part` staging with RAII `PartFileGuard` cleanup and full-file `BLAKE3` verification before rename. | `src/client/core/src/transfer.rs` (`resolve_confined_path`, `reject_if_symlink_or_dir`, `create_unique_part_file`, `PartFileGuard`, `commit_verified_part_file`, `decompress_checked_chunk`), `src/client/node/src/fs_ops.rs` (`handle_fs_*_in_root` + `O_NOFOLLOW`), `src/shared/crypto/src/hash.rs` (`StreamingHasher`, `Blake3Digest`) | `src/client/core/src/tests.rs`: `orbx08_transfer_size_cap_atomic_part_cleanup_and_root_dir_confinement`, `zip_bomb_malicious_compressed_chunk_rejected_without_disk_bloat`, `push_and_pull_support_256kb_chunks_resume_and_blake3`, `lz4_compressible_large_file_push_and_pull_reduces_wire_bytes_with_blake3`; `src/client/node/src/tests.rs`: `orbx08_node_fs_ops_enforce_root_dir_confinement`; `src/shared/crypto/src/tests.rs`: `blake3_streaming_hasher_matches_oneshot_and_detects_corruption` | `--root-dir` confines **only** file APIs, not `exec`. `O_NOFOLLOW` is Unix-only (Windows checks `symlink_metadata` prior to open/rename). Deleting `.orbx.part` on error prevents corrupt files on disk, so interrupted fresh transfers restart from byte 0. |
| **7. Long-running `exec` orphan processes, Hub idle resets & memory exhaustion** | Configurable `--timeout <SECS>` (`DEFAULT_EXEC_TIMEOUT_SECS = 300s`, `0` = unlimited) returning `ErrorCode::Timeout`; bidirectional encrypted `ExecHeartbeat` every `20s` (`EXEC_HEARTBEAT_INTERVAL`) preventing Hub `60s` inactivity resets; full child process-tree cleanup on timeout or stream cancellation (`kill_on_drop(true)` + Windows `taskkill /F /T /PID` / Unix `process_group(0)` + `-pgid SIGKILL`); concurrent bounded `stdout`/`stderr` capture (`3 MiB/stream`, `6 MiB` combined) with `8 KiB` excess draining keeping encrypted frames under `8 MiB`. | `src/client/node/src/exec.rs` (`MAX_EXEC_OUTPUT_BYTES_PER_STREAM`, `resolve_exec_timeout`, `execute_command_streaming`, `read_bounded_pipe`, `terminate_process_tree`), `src/client/core/src/session.rs` (`EXEC_HEARTBEAT_INTERVAL`, `recv_exec_response_with_heartbeat`), `src/client/core/src/client.rs` (`exec_with_timeout`), `src/client/core/src/daemon/engine.rs`, `src/shared/proto/src/e2e.rs` | `src/client/node/src/tests.rs`: `exec_streaming_emits_encrypted_heartbeats_and_delivers_final_response`, `exec_timeout_kills_sleeping_command_and_terminates_child_tree`, `exec_stream_close_cancels_command_and_terminates_child_tree`, `exec_caps_oversized_stdout_without_pipe_deadlock_below_e2e_frame_limit`; `src/client/core/src/tests.rs`: `client_exec_skips_incoming_heartbeats_sends_client_heartbeats_and_returns_response`, `daemon_exec_skips_heartbeats_and_propagates_timeout_secs`; `src/shared/proto/src/tests.rs`: `exec_request_legacy_wire_without_timeout_decodes_with_default_none` | Buffered output beyond `3 MiB/stream` is drained and discarded with a truncation notice (no interactive PTY). Child processes that explicitly detach (`setsid` on Unix or out-of-tree Windows services) can escape process-tree cleanup; use container/cgroup/VM isolation for untrusted commands. |

---

## 6. Hub Armor & DoS Protections

- **Anti-Oracle Admission (`ORBX-06`):** `JoinChannel`, `CloseChannel`, and `ReclaimChannelOwnership` return uniform `ErrorCode::AuthFailed` (`"invalid credentials"`) across nonexistent channels, wrong passwords, invalid tokens, and unauthorized ownership claims. Failed joins against missing/unprotected channels run a dummy `Argon2id` verification to equalize timing, and failures increment the IP strike counter.
- **Argon2id KDF Concurrency Shield:** All `Argon2id` operations run on `spawn_blocking` gated by a semaphore (`max_concurrent_kdf`, default `available_parallelism.clamp(1, 4).min(2)` with a bounded `1500ms` queue timeout) so auth floods cannot starve async I/O or exhaust RAM (`~19.5 MiB` per KDF call).
- **Bounded IPv4/IPv6 Rate Limiter (`ORBX-04`):** Tracks normalized keys (IPv4 `/32`, IPv4-mapped IPv6 normalized to IPv4, native IPv6 masked to `/64`) in a `DashMap` capped at `16,384` entries with a 5-second atomic prune cooldown and 75% oldest-entry eviction. Exhausted buckets trigger exponential backoff delays before escalating to silent drop (`ban_secs`, default `30s`) after repeated spam or `max_auth_strikes` (`5`).
- **Pre-Auth & Channel Bounds (`ORBX-03`, `ORBX-05`):**
  - Global `max_channels` (`1024`) and atomic post-KDF `membership_lock` checks prevent duplicate joins, ghost peers, and orphan channels.
  - Connections remaining unattached past `pre_auth_timeout_secs` (`10s`) are evicted unconditionally and take first eviction priority under pressure.
- **Autonomous Express/Bulk QoS & Idle Eviction:** Streams exceeding `256 KiB` demote from Express (`+10`) to Bulk (`-10`) priority and undergo lock-free GCRA + AIMD pacing under `Yellow`/`Red` load. Idle relay half-streams with zero byte movement for `60s` (`STREAM_INACTIVITY_TIMEOUT`) are reset to prevent slow-loris pinning.

---

## 7. Client, Node & Local IPC Hardening

- **Strict Blind Default:** Clients enforce `strict_blind = true` by default and disconnect before sending metadata if a Hub advertises `hub_visible` (opt-out requires `--allow-hub-visible` or `strict_blind: false`). Even in `hub_visible` mode, target resolution relies strictly on E2E `PeerProfile` messages (capped at 64 chars/bytes and `4096` tracked entries, `ORBX-13`) with anti-shadowing checks.
- **Anti-Persistence & Node Self-Guards (`ORBX-11`):** Nodes never auto-reconnect on disconnect, install no OS service/autorun, default to `--ttl 3600` (1 hour) and `--idle-timeout 900` (15 minutes), bound incoming E2E handshakes to `5s`, bound 5-byte relay header reads to `5s`, and reset the idle timer **only** after cryptographic authentication succeeds.
- **Local Daemon IPC & Secret Storage (`ORBX-09`, `ORBX-10`):**
  - Loopback IPC binds strictly to `127.0.0.1:0` (rejecting non-loopback addresses on read/write), caps concurrent IPC handlers at `Semaphore(32)`, and requires a `<= 256 B` / `2s` `IpcPreAuth` constant-time 32-byte token check before allowing `16 MiB` data frames.
  - `daemon.json`, optional `controller_identity.key`, and Hub TLS private keys are written atomically to temporary siblings created with `0600` + `O_NOFOLLOW` on Unix (zero TOCTOU permission window), reject symlink destinations, validate `geteuid()` ownership in temp directories, and are overwritten with `0x00` bytes on purge.
  - `orbinvexa` scrubs `ORBINVEXA_HOST_TOKEN`, `ORBINVEXA_HUB_PASSWORD`, `ORBINVEXA_CHANNEL_PASSWORD`, and `ORBINVEXA_KEY` synchronously before starting Tokio threads; `orbinvexa-node` strips all `ORBINVEXA_*` environment variables (case-insensitively) from child processes spawned by `exec`.
  - All three binaries call `crypto::harden_process_memory()` at startup (`RLIMIT_CORE = 0` on Unix; `prctl(PR_SET_DUMPABLE, 0)` on Linux) and wipe in-memory credentials with `zeroize` / `Zeroizing`.

---

## 8. Known Limitations, Audit Status & Operator Responsibilities

1. **No Independent Third-Party Audit Yet:** Orbinvexa has undergone internal hardening (`ORBX-01`..`ORBX-13`) and automated test verification, **not an independent third-party security or cryptographic audit**. Keep OS packages, container base images, and Rust binaries updated, and assess risk accordingly.
2. **`--allow-unpinned-controller` Escape Hatch:** Exists solely for legacy compatibility and controlled local testing. Never pass `--allow-unpinned-controller` on shared or internet-facing Hubs — it removes Controller Ed25519 authentication on the Node.
3. **OS Privilege Boundary of `exec`:** Run `orbinvexa-node` inside a container, VM, or dedicated least-privilege OS account. Remember `--root-dir` isolates built-in file commands only, not `exec`.
4. **Credential Hygiene & Session Scope:** Treat `orbx_...` invite keys as bearer secrets. Over the public internet, follow the **"Open → Work → Close"** ephemeral model with short `--session-ttl` / `--ttl` lifetimes, RAM-only ephemeral Controller keys (the default), and `--node-pubkey` pinning or 64-bit SAS verification. Reserve 24/7 continuous operation for private LAN / homelab deployments.
5. **License Terms:** Review [`../LICENSE`](../LICENSE) and [`../NOTICE`](../NOTICE) — Orbinvexa is provided strictly "AS IS" under Apache-2.0.
