# Changelog

All notable changes to Orbinvexa are documented in this file.

## v0.2.1

### Hardened `exec` Lifecycle
- Added `20s` bidirectional encrypted `ExecHeartbeat` keep-alives so silent long-running commands do not trip the Hub's `60s` stream inactivity reset.
- Added configurable `--timeout <SECS>` on `exec` (default `300s`, `0` = unlimited) across CLI, daemon IPC, and wire protocol (`ExecRequest`).
- Implemented full child process-tree cleanup on timeout or stream cancellation (`taskkill /F /T /PID` on Windows; dedicated process-group `-pgid SIGKILL` on Unix).
- Bounded captured command output to `3 MiB/stream` (`6 MiB` total) with concurrent `8 KiB` pipe draining, preventing child pipe deadlocks while staying under the `8 MiB` E2E frame limit.

### Active Hub Tamper & Stall Defenses
- Added a post-auth `ChaCha20-Poly1305` AEAD tamper/replay fail-closed Node tripwire: any post-auth cryptographic failure immediately closes the Hub QUIC connection and exits `orbinvexa-node` with `PolicyViolation` (while invalid pre-auth handshakes remain isolated per stream).
- Added a hard `5s` pre-spawn blind relay header timeout (`RELAY_HEADER_TIMEOUT`) defending `orbinvexa-node` against a stalled or malicious Hub dripping partial `1–4` byte relay headers.

### Documentation & Security Transparency
- Clarified operating models (**"Open → Work → Close"** ephemeral internet/VPS sessions vs. **24/7** private LAN/homelab operation) and intentional anti-persistence and OS execution trust boundaries.
- Added a verifiable 7-scenario attack/defense security proof matrix in [`SECURITY.md`](SECURITY.md) and [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) mapping each defense directly to source locations and automated regression tests.

## v0.2.0

- Initial public Apache-2.0 release with QUIC TLS 1.3 blind relay (`orbinvexa-hub`), outbound-only execution agent (`orbinvexa-node`), and local IPC multiplexer daemon + `--json` CLI (`orbinvexa`).
- Layered cryptography: mandatory TLS 1.3 leaf certificate pinning, client-side `HKDF-SHA256` channel secret separation (`hub_join_secret` vs. RAM-only `e2e_psk`), per-stream X25519 + strict Ed25519 handshakes (`orbx_` v2 invite keys), Signal-style Double Ratchet (`ChaCha20-Poly1305`), and 64-bit `BLAKE3` SAS.
- Resumable adaptive-LZ4 `BLAKE3`-verified file transfers (`push`, `pull`), `--root-dir` file API confinement, Hub DoS armor (IPv4 `/32` & IPv6 `/64` rate limiting, `Argon2id` KDF semaphore, Express/Bulk QoS), hardened non-root Docker stack, and internal security hardening passes (`ORBX-01` through `ORBX-13`).
