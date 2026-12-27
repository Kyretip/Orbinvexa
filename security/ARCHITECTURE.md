# Orbinvexa Security Architecture

This document explains how Orbinvexa's transport, cryptographic, relay, and local runtime controls work in `v0.2.0`, along with explicit threat boundaries and operator responsibilities.

---

## 1. Why QUIC (UDP) Instead of Raw TCP?

Orbinvexa runs over **QUIC (RFC 9000 over UDP)** via `quinn` and `rustls` (ALPN `orbinvexa/1`) rather than raw UDP or TCP:

1. **Always-on TLS 1.3 transport:** QUIC integrates TLS 1.3 directly into the handshake — plaintext transport is impossible. Clients require explicit TLS certificate pinning (`--pin-sha256` or `--pin-blake3`, or an `orbx_` invite key carrying a pin); `--insecure` is an explicit dev/test opt-out.
2. **True stream isolation without TCP head-of-line blocking:** Control traffic (`Stream 0`), interactive command RPCs (`StreamType::Command`), and large file transfers (`StreamType::FileTransfer`) run on independent bidirectional QUIC streams. Packet loss or congestion on a multi-gigabyte file transfer does not stall control frames or shell commands.
3. **Stateless amplification/flood defense:** Under load (`Yellow`/`Red` pressure or `>= 75%` tracked IP capacity), `orbinvexa-hub` activates QUIC stateless `Retry` tokens to validate source reachability before allocating full connection state.
4. **Native flow control & backpressure:** Strict per-stream (`1 MiB`) and per-connection (`4 MiB`) receive windows propagate receiver slowness directly back to the sender through the Hub without buffering unbounded bytes in Hub RAM.

---

## 2. Layered Cryptographic Model

```mermaid
flowchart TB
    L1["Layer 1 — Transport<br/>QUIC (UDP) + TLS 1.3 (ALPN orbinvexa/1)<br/>Mandatory SHA-256 / BLAKE3 Leaf Certificate Pinning"]
    L2["Layer 2 — Hub Admission & Anti-Oracle<br/>Host Master Token (192-bit ct_eq) + Optional Hub Password (Argon2id)<br/>Channel Admission via HKDF-derived hub_join_secret (Argon2id + Dummy KDF)"]
    L3["Layer 3 — Mutual E2E Authentication<br/>Per-Stream X25519 + Ed25519 Signatures (HandshakeInitV2 / AckV2)<br/>Bound to channel_id, canonical Hub SHA-256 pin, peer IDs, stream_type, and e2e_psk"]
    L4["Layer 4 — Payload Confidentiality & Integrity<br/>Double Ratchet (HKDF-SHA256 + HMAC-SHA256 + ChaCha20-Poly1305 AEAD)<br/>Session-Stable 64-bit BLAKE3 SAS (XXXX-XXXX-XXXX-XXXX) + BLAKE3 File Digests"]

    L1 --> L2 --> L3 --> L4
```

### Channel Password Domain Separation (`ORBX-01`)

When a channel password is set (minimum `12` non-whitespace characters, enforced before KDF; `orbinvexa up --create-channel` and `create-channel` auto-generate a 128-bit random password by default unless `--no-channel-password` is explicitly passed):

1. Clients obtain the canonical 32-byte **SHA-256 digest of the active Hub TLS 1.3 leaf certificate** (`hub_pin_bytes`), regardless of whether the user pinned via `--pin-sha256`, `--pin-blake3`, or `--insecure` (`ORBX-07`).
2. Clients run `HKDF-SHA256(salt = hub_pin_bytes, ikm = raw_password)` with two distinct info labels:
   - `orbinvexa-channel-hub-join-v1` → 64-char hex `hub_join_secret` (sent to `orbinvexa-hub` and hashed in RAM with OWASP `Argon2id`: `19,456 KiB`, `2` iterations, `1` lane, strict `Algorithm::Argon2id` + `Version::V0x13`).
   - `orbinvexa-channel-e2e-psk-v1` → 32-byte `e2e_psk` (**never transmitted to the Hub**; kept only in Controller and Node RAM).
3. Because HKDF expansion is one-way, even a compromised Hub that records `hub_join_secret` cannot derive `e2e_psk` or mount an active E2E MITM against peers using the channel password.

### Authenticated Per-Stream Handshake & Double Ratchet

Every relayed command or file stream performs a fresh `HandshakeInitV2` / `HandshakeAckV2` exchange:

- **Transcript binding:** Both Ed25519 signatures (verified with `ed25519_dalek::VerifyingKey::verify_strict` to reject malleable signatures) cover domain-separated `BLAKE3` digests binding:
  - `channel_id` and canonical `hub_pin_bytes`
  - `(initiator_peer_id, target_peer_id, stream_type)` (`ORBX-02` — defeats Hub stream misrouting / reflection attacks; peer ID `0` and `self == target` are rejected)
  - Fresh ephemeral X25519 public keys
  - Keyed `BLAKE3` commitment over `e2e_psk` (when a channel password is active)
- **Root & chain ratcheting:** `kdf_initial_with_psk` mixes the X25519 shared secret and optional `e2e_psk` via `HKDF-SHA256`. Subsequent DH ratchet steps use `HKDF-SHA256` (`kdf_root`), symmetric chain steps use `HMAC-SHA256` (`kdf_chain`), and each single-use `MessageKey` derives a unique 32-byte key + 12-byte nonce bound to the 40-byte ratchet header for `ChaCha20-Poly1305` AEAD.
- **Mutual identity pinning:**
  - **Node → Controller (mandatory by default):** `orbinvexa-node` refuses to run unless given a pinned Controller Ed25519 public key (embedded automatically in v2 `orbx_` invite keys or supplied via `--controller-pubkey`). Running unpinned requires the explicit escape hatch `--allow-unpinned-controller`.
  - **Controller → Node (optional pin):** Operators can pin an expected Node Ed25519 public key with `--node-pubkey <64-hex>` or `ORBINVEXA_NODE_PUBKEY` / `orbin.yaml` (`node_pubkey`), enforced in constant time across stateless CLI, daemon startup, and transparent daemon IPC routing (`ORBX-12`).
- **64-bit Connection SAS (`XXXX-XXXX-XXXX-XXXX`):** Derived via domain-separated `BLAKE3` (`orbinvexa-sas-v2`) over `(channel_id, hub_pin_bytes, controller_pk, node_pk)`. Because ephemeral stream keys are excluded, the SAS stays constant across every stream in the session for practical human comparison (printed in `orbinvexa status` and Node logs).

---

## 3. Hub Armor & DoS Protections

- **Anti-Oracle Admission (`ORBX-06`):** `JoinChannel`, `CloseChannel`, and `ReclaimChannelOwnership` return uniform `ErrorCode::AuthFailed` (`"invalid credentials"`) across nonexistent channels, wrong passwords, invalid tokens, and unauthorized ownership claims. Failed joins against missing/unprotected channels run a dummy `Argon2id` verification to normalize response timing, and failures increment the IP strike counter.
- **Argon2id KDF Concurrency Shield:** All `Argon2id` operations run on `spawn_blocking` gated by a semaphore (`max_concurrent_kdf`, default `available_parallelism.clamp(1, 4).min(2)` with a bounded queue timeout) so auth floods cannot starve async I/O or exhaust RAM (`~19.5 MiB` per KDF call).
- **Bounded IPv4/IPv6 Rate Limiter (`ORBX-04`):** Tracks normalized keys (IPv4 `/32`, IPv4-mapped IPv6 normalized to IPv4, native IPv6 masked to `/64`) in a `DashMap` capped at `16,384` entries with a 5-second atomic prune cooldown and 75% oldest-entry LRU eviction. Exhausted buckets trigger exponential backoff delays before escalating to silent drop (`ban_secs`, default `30s`) after repeated spam or `max_auth_strikes` (`5`).
- **Pre-Auth & Channel Bounds (`ORBX-03`, `ORBX-05`):**
  - Global `max_channels` (`1024`) and atomic post-KDF membership checks prevent duplicate joins, ghost peers, and orphan channels.
  - Connections that remain unattached to a channel past `pre_auth_timeout_secs` (`10s`) are evicted unconditionally and take first eviction priority under pressure.
- **Autonomous Express/Bulk QoS & Idle Eviction:** Streams exceeding `256 KiB` demote from Express (`+10`) to Bulk (`-10`) priority and undergo lock-free GCRA + AIMD pacing under `Yellow`/`Red` load. Idle authenticated peers stay connected while healthy unless `idle_session_timeout_secs` is configured, and are evicted longest-idle-first under `Red` / `>= 90%` capacity when `evict_idle_under_pressure` is `true`.

---

## 4. Client, Node & Local IPC Hardening

- **Strict Blind Default:** Clients enforce `strict_blind = true` by default and disconnect before sending metadata if a Hub advertises `hub_visible` (opt-out requires `--allow-hub-visible` or `strict_blind: false`). Even in `hub_visible` mode, target resolution relies strictly on E2E `PeerProfile` messages (capped at 64 chars/bytes and `4096` tracked entries, `ORBX-13`) with anti-shadowing checks.
- **Transfer Safety & Zip-Bomb Defense (`ORBX-08`):**
  - Single transfers are capped by `--max-transfer-bytes` (`16 GiB` default) on both Controller and Node before writing to disk and on every received chunk.
  - Adaptive `lz4_flex` compression (only for `FileTransfer` streams `>= 64 KiB`, never on command/control/handshake planes) validates declared uncompressed chunk size against `MAX_TRANSFER_CHUNK_BYTES` (`4 MiB`) and remaining `total_size` **prior** to allocating or decompressing.
  - Files stage into unique `.orbx.part` files opened with `create_new(true)` (plus `O_NOFOLLOW` on Unix) and are atomically renamed only after full-file `BLAKE3` verification succeeds.
  - `--root-dir` confines Node built-in file operations (`ls`, `read`, `write`, `push`, `pull`) via canonical path checking, blocking `../` traversals, out-of-root absolute paths, and symlink escapes.
- **Node Self-Guards (`ORBX-11`):** Nodes default to `--ttl 3600` (1 hour) and `--idle-timeout 900` (15 minutes). Incoming E2E handshakes expire after `5s`, and the idle timer resets **only** after cryptographic authentication succeeds (unauthenticated stream spam cannot keep a node alive).
- **Local Daemon IPC & Secret Storage (`ORBX-09`, `ORBX-10`):**
  - Loopback IPC binds strictly to `127.0.0.1:0` (rejecting non-loopback addresses on read/write), caps concurrent IPC handlers at `Semaphore(32)`, and requires a `<= 256 B` / `2s` `IpcPreAuth` constant-time 32-byte token check before allowing `16 MiB` data frames.
  - `daemon.json`, optional `controller_identity.key`, and Hub TLS private keys are written atomically to temporary siblings created with `0600` + `O_NOFOLLOW` on Unix (zero TOCTOU permission window), reject symlink destinations, validate `geteuid()` ownership in temp directories, and are overwritten with `0x00` bytes on purge.
  - `orbinvexa` scrubs `ORBINVEXA_HOST_TOKEN`, `ORBINVEXA_HUB_PASSWORD`, `ORBINVEXA_CHANNEL_PASSWORD`, and `ORBINVEXA_KEY` synchronously before starting Tokio threads; `orbinvexa-node` strips all `ORBINVEXA_*` environment variables (case-insensitively) from child processes spawned by `exec`.
  - All three binaries call `crypto::harden_process_memory()` at startup (`RLIMIT_CORE = 0` on Unix; `prctl(PR_SET_DUMPABLE, 0)` on Linux) and wipe in-memory credentials with `zeroize` / `Zeroizing`.

---

## 5. Blind-Relay Transparency Matrix

| Data / Signal | Exposed to Hub? | Stored on Hub Disk? | Mitigation / Context |
| :--- | :---: | :---: | :--- |
| Command strings, stdout, stderr | No | No | Double Ratchet AEAD (ChaCha20-Poly1305) |
| File contents, remote paths, BLAKE3 hashes | No | No | Double Ratchet AEAD on isolated `FileTransfer` streams |
| `e2e_psk`, X25519 shared secrets, Ed25519 keys | No | No | Generated and zeroized strictly on endpoints |
| Peer nicknames (default `blind` mode) | No | No | Sent only inside E2E `PeerProfile` |
| `hub_join_secret` / `hub_password` | Transient RAM only | No | Hashed immediately via Argon2id in RAM; plaintext zeroized |
| Peer IP addresses, port, connection timestamps | Yes (RAM) | Not by default | Needed for QUIC routing and rate-limiter (`tracing` logs at `info` record lifecycle events) |
| Channel IDs, peer counts, TTLs, frame sizes | Yes (RAM) | No | Needed for blind routing, capacity enforcement, and QoS classification |

---

## 6. Known Boundaries & Operator Responsibilities

1. **OS Privilege Boundary of `exec`:** `orbinvexa-node` executes shell commands using the **full privileges of the OS account running the node process**. `--root-dir` isolates Orbinvexa's built-in file commands (`ls`, `read`, `write`, `pull`, `push`), **not** arbitrary commands executed via `orbinvexa exec`. Run `orbinvexa-node` inside a container, VM, or dedicated least-privilege OS user.
2. **Endpoint Compromise:** End-to-end encryption cannot protect commands or keys if the Controller or Node host itself is compromised (malware, rogue local administrator, memory-scraping process running as the same user).
3. **Credential Hygiene:** Protect `orbx_...` invite keys like bearer secrets (they embed channel and optional Hub passwords alongside the Hub address, TLS pin, and Controller pubkey). Prefer short `--session-ttl` / `--ttl` lifetimes, ephemeral Controller keys (the default), and explicit `--node-pubkey` pinning or 64-bit SAS verification on untrusted relays.
4. **No Independent Third-Party Audit Yet:** `v0.2.0` has passed internal review and automated test coverage, not an external cryptographic audit. Keep OS packages, container base images, and Rust binaries updated.
5. **License Terms:** Review [`../LICENSE`](../LICENSE) and [`../NOTICE`](../NOTICE) — Orbinvexa is provided "AS IS" under Apache-2.0.
