# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v0.2.x` | Yes |
| `< v0.2.0` | No |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report them privately using **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab).

When submitting a report, please include:

- Affected component (`orbinvexa-hub`, `orbinvexa-node`, `orbinvexa`, `orbinvexa-client-core`, `proto`, or `crypto`) and version/commit.
- Clear reproduction steps or a minimal proof-of-concept.
- Estimated impact (for example: E2E confidentiality break, Ed25519 pinning bypass, AEAD tamper/replay failure, `--root-dir` file API escape, or Hub DoS).

You can expect an initial acknowledgment within 72 hours and coordinated status updates through fix and disclosure.

---

## Security Scope: Misuse / Operator Error vs. Product Vulnerability

Before reporting an issue, note the deliberate trust boundaries of Orbinvexa:

- **`exec` remote command execution is the core product function, not a vulnerability.** Like OpenSSH, Orbinvexa deliberately does **not** implement a brittle in-application shell command allowlist. The execution trust boundary is the **host OS user account, permissions, sandbox, container, or VM** running `orbinvexa-node`.
- **`--root-dir` confines only the built-in file APIs (`ls`, `read`, `write`, `push`, `pull`), NOT `exec`.** Running a shell command through `exec` that reads outside `--root-dir` is expected OS behavior (controlled by OS user permissions), whereas escaping `--root-dir` via `ls`, `read`, `write`, `push`, or `pull` *is* a security vulnerability.
- **Operator misconfiguration or credential leakage is not a product vulnerability**, including:
  - Running `orbinvexa-node` as `root` / `Administrator` instead of a least-privilege account or container.
  - Disabling cryptographic protections via `--insecure`, `--allow-unpinned-controller`, or `--no-channel-password`.
  - Disabling anti-persistence timers (`--ttl 0`, `--idle-timeout 0`) on internet-facing sessions.
  - Sharing or leaking bearer `orbx_...` invite keys, Host Master Tokens, or persisted `controller_identity.key` files.
  - Compromise of the Controller or Node endpoint OS itself (malware or local administrator running under the same OS account).

---

## Threat Model Overview

For full cryptographic specifications, trust boundaries, attacker capabilities, and the Hub metadata visibility matrix, see [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md).

- **Protected Assets:** Command inputs/outputs, file contents/paths/hashes, RAM-only channel `e2e_psk` and Double Ratchet keys, Controller and Node Ed25519 private keys, Hub/Host admission credentials, peer nicknames (in default `blind` mode), and local daemon IPC tokens.
- **Untrusted Relay Boundary:** `orbinvexa-hub` is treated as **untrusted for confidentiality, integrity, and command authorization**. Even a compromised Hub cannot read payloads, forge Controller commands, misroute streams across peers/channels, tamper with or replay post-auth ciphertext undetected, or keep an idle Node alive via unauthenticated stream spam.
- **Hub Visibility Boundary:** The Hub inevitably observes transport and routing metadata in RAM — peer IP addresses, peer/channel IDs, peer counts, connection timing, and encrypted frame sizes/stream counts — and can still deny availability (drop or delay packets).

---

## Attack Scenarios & Verifiable Security Proof Matrix

Every security claim below maps directly to source code in `src/` and automated regression tests runnable with `cargo test --workspace` inside `src/`.

| Attack / Threat | Defense Mechanism | Code Location | Verifying Test(s) | Known Limit / Scope |
| :--- | :--- | :--- | :--- | :--- |
| **1. Unauthorized peer join & cross-channel access** | Dual-layer Hub admission: optional `Argon2id` Hub password (`19,456 KiB`, `2` iters, `1` lane, strict `Argon2id`/`v0x13`), 192-bit constant-time `MasterToken::verify` (`ct_eq`), `Argon2id` channel password gate with Anti-Oracle uniform `AuthFailed` + dummy `Argon2id` timing equalization; client-side `HKDF-SHA256` password split into one-way `hub_join_secret` and RAM-only `e2e_psk`; Hub `authorize_blind_route` channel isolation + atomic `membership_lock` + `max_channels = 1024`. | `src/server/src/application/hub_service.rs`, `src/server/src/domain/config.rs`, `src/shared/crypto/src/password.rs`, `src/shared/crypto/src/kdf.rs` | `src/server/src/tests.rs`: `dual_layer_hub_password_and_host_token_enforcement`, `anti_oracle_uniform_errors_dummy_kdf_and_password_strength`, `orbx03_double_join_rejected_no_ghost_peers_and_kdf_disconnect_rollback`, `orbx03_global_max_channels_limit_enforced`, `orbx06_close_channel_and_reclaim_auth_lock_and_anti_oracle`; `src/shared/crypto/src/tests.rs`: `argon2id_hash_verify_and_algorithm_enforcement`, `orbx01_channel_hkdf_separation_enforces_raw_strength_and_binds_psk_to_ratchet`; `src/client/core/src/tests.rs`: `orbx01_hkdf_e2e_psk_rejects_rogue_node_and_blocks_daemon_nickname_shadowing` | Possession of a bearer `orbx_` key grants channel join (though not Controller impersonation; see #2). Passwordless channels (`--no-channel-password`) omit `e2e_psk` unless the Hub sets `require_channel_password: true`. |
| **2. Rogue / fake Controller or compromised Hub injecting commands** | Out-of-band v2 `orbx_` invite key embeds the Controller's 32-byte Ed25519 public key (or `--controller-pubkey`). `orbinvexa-node` fails closed at startup without a pinned Controller key (unless `--allow-unpinned-controller` is passed). Per-stream `HandshakeInitV2`/`AckV2` verifies `ct_eq`, strict non-malleable `VerifyingKey::verify_strict`, route/stream/pin/`e2e_psk` transcript binding, and rejects legacy unsigned `HandshakeInit`. Optional Controller-side `--node-pubkey` pinning (including daemon IPC) + 64-bit `BLAKE3` SAS. | `src/shared/proto/src/invite.rs`, `src/shared/crypto/src/identity.rs`, `src/client/core/src/session.rs`, `src/client/node/src/runtime.rs`, `src/client/node/src/main.rs` | `src/client/core/src/tests.rs`: `controller_ed25519_auth_lock_rejects_stolen_orbx_and_unsigned_legacy_handshake`, `malicious_hub_active_mitm_breaks_signature_and_node_key_pinning`, `orbx02_stream_misrouting_rejected_and_hub_visible_enforces_e2e_profile`, `orbx07_canonical_tls_pin_bytes_and_stable_64bit_sas_across_streams`, `orbx12_daemon_ipc_expected_node_key_accepts_match_and_rejects_mismatch`; `src/shared/crypto/src/tests.rs`: `ed25519_identity_sign_verify_sas_password_strength_and_hardening`; `src/shared/proto/src/tests.rs`: `invite_key_v1_and_v2_backward_compat_and_e2e_handshake_v2_roundtrip` | Bypassed if `--allow-unpinned-controller` is enabled. Does not protect if the legitimate Controller's Ed25519 private key or host OS is compromised. Without `--node-pubkey` or SAS comparison on a passwordless channel, first-contact Node identity is TOFU. |
| **3. Compromised Hub tampering with 1 byte or replaying `ExecRequest` / file chunks** | Per-stream fresh X25519 DH + Double Ratchet (`HKDF-SHA256` root, `HMAC-SHA256` chain) with single-use `ChaCha20-Poly1305` AEAD keys/nonces authenticating the 40-byte `RatchetHeader` and `StreamType` as AAD; atomic decrypt rejects tampering/replays without corrupting ratchet state. **Post-auth fail-closed Node tripwire:** any `ClientError::Crypto(_)` after stream authentication immediately aborts the Node accept loop, closes the Hub QUIC connection, and exits with `ClientError::PolicyViolation` (while pre-auth invalid handshakes are rejected per-stream). | `src/shared/crypto/src/aead.rs`, `src/shared/crypto/src/ratchet.rs`, `src/client/core/src/session.rs`, `src/client/node/src/runtime.rs` | `src/client/node/src/tests.rs`: `preauth_invalid_handshakes_survive_while_postauth_aead_tamper_and_replay_fail_closed`; `src/shared/crypto/src/tests.rs`: `ratchet_detects_tampering_and_preserves_session_state`, `ratchet_100_consecutive_messages_each_direction_and_ping_pong`, `ratchet_handles_out_of_order_messages_and_enforces_max_skip`; `src/client/core/src/tests.rs`: `ratchet_stream_session_e2e_roundtrip` | Detects and halts modification or replay; cannot stop a malicious Hub from dropping packets or severing the connection (availability DoS). Because Node fails closed with no auto-reconnect, operator intervention is required to switch relays. |
| **4. Compromised Hub stalling accept loop with 1–4 partial header bytes** | `HubRelayTransport::accept_relay_stream` wraps the 5-byte blind relay header read in `read_relay_header_with_timeout` with a hard `5s` deadline (`RELAY_HEADER_TIMEOUT`), resetting the send half and returning `ClientError::Timeout` instead of hanging indefinitely. | `src/client/core/src/adapters/hub_relay.rs` | `src/client/core/src/tests.rs`: `relay_header_timeout_rejects_partial_bytes_without_blocking` | Bounds stalled partial-header reads to `5s`; on accept timeout `orbinvexa-node` treats the Hub link as unhealthy and exits cleanly (`NodeExitReason::HubDisconnected`). |
| **5. Unauthorized pre-auth stream spam trying to keep Node alive or exhaust Hub** | **Node (`ORBX-11`):** Incoming streams expire after `5s` (`HANDSHAKE_TIMEOUT`), and `last_activity_ms` updates **only** post-auth (`mark_activity`), so unauthenticated stream spam cannot reset `--idle-timeout` (`900s` default). **Hub (`ORBX-04`/`05`):** IPv4 `/32` & IPv6 `/64` `TokenBucketRateLimiter` (`max_tracked_ips = 16,384`, 5s prune cooldown, silent-drop bans, stateless QUIC `Retry`), `Argon2id` KDF semaphore, unconditional `10s` `pre_auth_timeout_secs` eviction, and `60s` `STREAM_INACTIVITY_TIMEOUT` stream reset. | `src/client/node/src/runtime.rs`, `src/server/src/adapters/rate_limiter.rs`, `src/server/src/application/hub_service.rs`, `src/server/src/adapters/quic/server.rs` | `src/client/node/src/tests.rs`: `orbx11_preauth_unauthenticated_streams_do_not_reset_idle_timeout_and_stalled_handshake_times_out`, `node_self_protection_ttl_and_idle_timeout_clean_exit`; `src/server/src/tests.rs`: `orbx04_rate_limiter_ipv6_slash64_normalization_and_hard_max_tracked_ips_cap`, `orbx05_pre_auth_slot_squatting_evicted_despite_invalid_message_spam`, `token_bucket_rate_limiter_escalates_and_supports_manual_ban_unban`, `argon2id_kdf_semaphore_shields_against_flood_without_blocking_active_peers` | Passing `--idle-timeout 0` / `--ttl 0` disables local Node self-termination (emits security warnings). Volumetric L3/L4 UDP DDoS exceeding host NIC/kernel capacity still requires network-level filtering. |
| **6. File API path traversal, symlink escape, zip-bomb & corrupted transfers** | `--root-dir` confinement (`resolve_confined_path`) canonicalizes paths/ancestors to reject `../`, out-of-root absolute paths, and escaping symlinks across `ls`, `read`, `write`, `push`, `pull`. Writes/staging reject symlink destinations and use Unix `O_NOFOLLOW` (`create_new(true)` for `.orbx.part`). Transfers enforce `--max-transfer-bytes` (`16 GiB` default), pre-decompression `MAX_TRANSFER_CHUNK_BYTES` (`4 MiB`) + remaining-size LZ4 checks, full-file `BLAKE3` verification, and RAII `PartFileGuard` deletion of `.orbx.part` on any error/mismatch before atomic rename. | `src/client/core/src/transfer.rs`, `src/client/node/src/fs_ops.rs`, `src/shared/crypto/src/hash.rs` | `src/client/core/src/tests.rs`: `orbx08_transfer_size_cap_atomic_part_cleanup_and_root_dir_confinement`, `zip_bomb_malicious_compressed_chunk_rejected_without_disk_bloat`, `push_and_pull_support_256kb_chunks_resume_and_blake3`, `lz4_compressible_large_file_push_and_pull_reduces_wire_bytes_with_blake3`; `src/client/node/src/tests.rs`: `orbx08_node_fs_ops_enforce_root_dir_confinement`; `src/shared/crypto/src/tests.rs`: `blake3_streaming_hasher_matches_oneshot_and_detects_corruption` | `--root-dir` confines **only** file APIs, not `exec`. On Windows, `O_NOFOLLOW` is Unix-only (Windows checks `symlink_metadata` prior to open/rename). Deleting `.orbx.part` on error prevents partial corruption, so interrupted fresh transfers restart from byte 0. |
| **7. Long-running `exec` orphan processes, Hub idle resets & memory exhaustion** | Configurable `--timeout <SECS>` (`300s` default, `0` = unlimited) returning `ErrorCode::Timeout`; bidirectional encrypted `ExecHeartbeat` every `20s` keeping Hub's `60s` stream inactivity timer alive; full child process-tree cleanup on timeout or cancellation (`kill_on_drop(true)` + Windows `taskkill /F /T /PID` / Unix `process_group(0)` + `-pgid SIGKILL`); concurrent bounded pipe capture (`3 MiB/stream`, `6 MiB` combined, `8 KiB` excess draining) keeping encrypted frames below `8 MiB`. | `src/client/node/src/exec.rs`, `src/client/core/src/session.rs`, `src/client/core/src/client.rs`, `src/client/core/src/daemon/engine.rs`, `src/shared/proto/src/e2e.rs` | `src/client/node/src/tests.rs`: `exec_streaming_emits_encrypted_heartbeats_and_delivers_final_response`, `exec_timeout_kills_sleeping_command_and_terminates_child_tree`, `exec_stream_close_cancels_command_and_terminates_child_tree`, `exec_caps_oversized_stdout_without_pipe_deadlock_below_e2e_frame_limit`; `src/client/core/src/tests.rs`: `client_exec_skips_incoming_heartbeats_sends_client_heartbeats_and_returns_response`, `daemon_exec_skips_heartbeats_and_propagates_timeout_secs`; `src/shared/proto/src/tests.rs`: `exec_request_legacy_wire_without_timeout_decodes_with_default_none` | Buffered output beyond `3 MiB/stream` is drained and discarded with a truncation marker (no interactive PTY). A child process that intentionally detaches into a new Unix session (`setsid`) or spawns out-of-tree Windows services can outlive process-tree kill; use containers/cgroups/VMs for untrusted workloads. |

---

## Known Limitations & Audit Status

- **No Independent Third-Party Audit Yet:** Orbinvexa has completed internal security reviews (`ORBX-01`..`ORBX-13`) and automated regression testing, **but has NOT yet undergone an independent third-party security or cryptographic audit**. Evaluate residual risk before deploying in high-assurance or regulated environments.
- **`--allow-unpinned-controller` Is a Dangerous Legacy/Test Escape Hatch:** Enabling `--allow-unpinned-controller` on `orbinvexa-node` disables Ed25519 Controller identity pinning and permits legacy unsigned handshakes, allowing a compromised Hub or rogue channel peer to inject commands. Never use it in production or over untrusted relays.
- **Metadata & Availability on Untrusted Relays:** The Hub cannot read or silently modify E2E payloads, but still observes peer IPs, channel IDs, peer counts, connection timestamps, and encrypted frame sizes, and can terminate or throttle connections.
- **No Centralized Audit Log, Auto-Reconnect, or TCP/WS Fallback:** Orbinvexa intentionally omits auto-reconnect and background persistence, has no built-in centralized audit/SIEM server, and operates exclusively over QUIC/UDP.
- **No Warranty (`Apache-2.0`):** In accordance with Sections 7 and 8 of [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE), Orbinvexa is provided strictly **"AS IS"** without warranty. Operators are solely responsible for secure configuration, key hygiene, OS isolation, and authorized use.

---

## Related Security Documents

- [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) — Detailed threat model, layered cryptography, Hub visibility matrix, DoS armor, and local IPC/runtime hardening.
- [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) — Concise summary of the `v0.2.0` internal hardening resolutions (`ORBX-01` through `ORBX-13`).
- [`documents/OVERVIEW.md`](documents/OVERVIEW.md) — Workspace crate boundaries and architecture overview.
