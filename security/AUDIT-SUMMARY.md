# Security Hardening & Audit Summary (`v0.2.0`)

Before tagging `v0.2.0`, the Orbinvexa workspace (`shared/proto`, `shared/crypto`, `server`, `client/core`, `client/cli`, `client/node`, and Docker packaging) underwent an internal security review and multi-stage hardening pass (`ORBX-01` through `ORBX-13`).

> **Audit Scope Note:** This summary reflects internal code-level auditing and regression testing performed prior to `v0.2.0`. Orbinvexa has **not** yet undergone an independent third-party cryptographic audit. See [`../SECURITY.md`](../SECURITY.md) and [`ARCHITECTURE.md`](ARCHITECTURE.md) for boundaries and residual risk.

---

## Resolution Summary (`ORBX-01` – `ORBX-13`)

| ID | Prior Severity | Area | Architectural Remediation | Status |
| :--- | :---: | :--- | :--- | :---: |
| **`ORBX-01`** | Critical | E2E Crypto / Channel Auth | Validated raw channel password (`>= 12` chars) before KDF; derived one-way `hub_join_secret` and RAM-only `e2e_psk` via `HKDF-SHA256` bound to canonical Hub TLS SHA-256; bound `e2e_psk` into `HandshakeInitV2`/`AckV2` and `kdf_initial_with_psk`; added `--node-pubkey` pinning and nickname anti-shadowing. | **Resolved (v0.2.0)** |
| **`ORBX-02`** | High | E2E Stream Routing | Bound `(initiator_peer_id, target_peer_id, stream_type)` into both Ed25519 handshake transcripts and rejected peer ID `0` and self-targets; required E2E `PeerProfile` for nickname resolution even under `hub_visible`. | **Resolved (v0.2.0)** |
| **`ORBX-03`** | High | Hub Concurrency / Channels | Rejected already-attached peers before KDF; synchronized post-Argon2id membership checks under a non-async `membership_lock` verifying connection liveness and global `max_channels` (`1024`). | **Resolved (v0.2.0)** |
| **`ORBX-04`** | High | Hub Rate-Limiter DoS | Normalized IPv4-mapped IPv6 to IPv4 and native IPv6 to `/64` prefixes; added atomic 5-second prune cooldown, hard `max_tracked_ips = 16,384` cap with 75% oldest-entry eviction, and stateless QUIC `Retry` at 75% capacity. | **Resolved (v0.2.0)** |
| **`ORBX-05`** | High | Hub Pre-Auth Slot Squatting | Tracked `Peer.connected_at` separately from authenticated channel activity; unconditionally evicted channel-less peers past `pre_auth_timeout_secs` (`10s`) with first eviction priority under load. | **Resolved (v0.2.0)** |
| **`ORBX-06`** | Medium | Hub Ownership & Anti-Oracle | Enforced `require_hub_auth` and `require_host_auth` at entry to `CloseChannel` and `ReclaimChannelOwnership`; unified error output (`AuthFailed` / `"invalid credentials"`), constant-time `owner_token` checks, and auth-strike recording. | **Resolved (v0.2.0)** |
| **`ORBX-07`** | Medium | TLS Pin Canonicalization & SAS | Unified canonical 32-byte Hub TLS leaf SHA-256 extraction across `--pin-sha256`, `--pin-blake3`, and `--insecure` modes; upgraded session SAS to 64-bit `BLAKE3` (`XXXX-XXXX-XXXX-XXXX`, `orbinvexa-sas-v2`). | **Resolved (v0.2.0)** |
| **`ORBX-08`** | Medium | File Transfer & Node FS | Enforced `--max-transfer-bytes` (`16 GiB` default) pre-write and per chunk; staged transfers into atomic `.orbx.part` files (`create_new` + `O_NOFOLLOW`) renamed only after `BLAKE3` verification; added `--root-dir` canonical confinement for Node FS operations. | **Resolved (v0.2.0)** |
| **`ORBX-09`** | Medium | Daemon IPC & Secret Files | Bounded IPC with `Semaphore(32)` and a `<= 256 B` / `2s` constant-time `IpcPreAuth` handshake before `16 MiB` allocation; enforced TOCTOU-free `0600` + `O_NOFOLLOW` atomic writes, symlink rejection, temp-dir UID checks, and `0x00` secure purge. | **Resolved (v0.2.0)** |
| **`ORBX-10`** | Low | Environment Secret Hygiene | Scrubbed all `ORBINVEXA_*` variables case-insensitively from child `exec` processes on `orbinvexa-node`; scrubbed CLI secret env vars synchronously in `fn main()` before initializing the multi-threaded Tokio runtime. | **Resolved (v0.2.0)** |
| **`ORBX-11`** | Low | Node Handshake & Idle Timer | Added a `5s` incoming E2E handshake timeout on `orbinvexa-node`; restricted idle-timer resets strictly to cryptographically authenticated streams. | **Resolved (v0.2.0)** |
| **`ORBX-12`** | Medium | Daemon IPC Node Pinning | Parsed and forwarded `--node-pubkey` / `ORBINVEXA_NODE_PUBKEY` / `orbin.yaml` `node_pubkey` through transparent active-daemon IPC commands with fail-closed hex validation and constant-time enforcement. | **Resolved (v0.2.0)** |
| **`ORBX-13`** | Low | E2E PeerProfile Bounds | Capped E2E `PeerProfile.nickname` at 64 chars/bytes (rejecting control characters) and capped `verified_nicknames` / anti-shadowing tables at `4096` entries with fail-closed `PolicyViolation`. | **Resolved (v0.2.0)** |

---

## Full Engineering Records

For line-by-line audit evidence, implementation notes, and live release smoke verification on the `main` branch, see:

- [Phase 13 Final Delta Security Audit Report](https://github.com/Kyretip/Orbinvexa/blob/main/documents/versions/v0.2/phase13-security-audit-report.md)
- [Phase 13C Client IPC & Table Cap Patch](https://github.com/Kyretip/Orbinvexa/blob/main/documents/versions/v0.2/phase13c-client-ipc-and-caps.md)
- [Phase 14 Docker Hardening & Smoke Verification](https://github.com/Kyretip/Orbinvexa/blob/main/documents/versions/v0.2/phase14-docker-smoke-report.md)
