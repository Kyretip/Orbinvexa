# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v0.2.x` | Yes |
| `< v0.2.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report them privately using **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab).

When submitting a report, please include:

- Affected component (`orbinvexa-hub`, `orbinvexa-node`, `orbinvexa`, `orbinvexa-client-core`, `proto`, or `crypto`) and version/commit.
- Clear reproduction steps or a minimal proof-of-concept.
- Estimated impact (for example: E2E confidentiality break, authentication bypass, privilege escalation, or denial of service).

You can expect an initial acknowledgment within 72 hours and coordinated status updates through fix and disclosure.

---

## Security Documentation

- [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) — Cryptographic design, transport and E2E layers, DoS armor, blind-relay visibility matrix, and threat boundaries.
- [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) — Concise summary of the `v0.2.0` hardening resolutions (`ORBX-01` through `ORBX-13`).
- [`documents/OVERVIEW.md`](documents/OVERVIEW.md) — Workspace crate boundaries and architecture overview.

---

## Security Architecture Summary

Orbinvexa is built around a **Zero-Trust Blind Relay** model:

1. **Blind Relay Hub (`orbinvexa-hub`):**
   - Forwards opaque 5-byte `Envelope`-framed QUIC TLS 1.3 streams without inspecting or logging plaintext commands, terminal output, file contents, E2E keys, or (under default `blind` policy) peer nicknames.
   - Enforces IPv4 `/32` and IPv6 `/64` token-bucket rate limiting (`max_tracked_ips = 16,384` with 5-second prune cooldown), silent-drop auth strike bans, `Argon2id` KDF concurrency semaphores, global `max_channels` (`1024`), `pre_auth_timeout_secs` (`10s`), and stateless QUIC `Retry` under load.
   - Writes persistent self-signed TLS 1.3 keys with `0600` permissions and `O_NOFOLLOW` symlink checks (and runs non-root `10001:10001` in the read-only Docker container).

2. **End-to-End Cryptographic Isolation (`crypto` + `orbinvexa-client-core`):**
   - **HKDF Domain Separation:** Channel passwords are split client-side via `HKDF-SHA256` bound to the canonical Hub TLS SHA-256 digest into an independent `hub_join_secret` (sent to the Hub for `Argon2id` verification) and `e2e_psk` (kept strictly in Controller/Node RAM and bound into handshakes and Double Ratchet root keys).
   - **Double Ratchet + AEAD:** Per-stream X25519 key agreement feeds a Double Ratchet (`HKDF-SHA256`, `HMAC-SHA256`, `ChaCha20-Poly1305` AEAD) for forward secrecy and post-compromise recovery.
   - **Mutual Ed25519 Identity Pinning & 64-bit SAS:** Nodes pin the Controller's Ed25519 public key by default (bundled in v2 `orbx_` invite keys or `--controller-pubkey`), Controllers can pin Nodes via `--node-pubkey` (including transparently over daemon IPC), and both peers derive a session-stable 64-bit `BLAKE3` Short Authentication String (`XXXX-XXXX-XXXX-XXXX`).
   - **Memory & Local Runtime Hygiene:** Sensitive secrets use `zeroize` / `Zeroizing`, `ORBINVEXA_*` secret environment variables are scrubbed before Tokio worker threads start and removed from child `exec` processes, core dumps are disabled on Unix/Linux (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`), local daemon IPC binds strictly to `127.0.0.1:0` with a 32-byte constant-time pre-auth handshake (`<= 256 B`, `2s` timeout, `Semaphore(32)`) and `0600` state file, and file transfers enforce `--max-transfer-bytes`, atomic `.orbx.part` staging, `BLAKE3` verification, and optional `--root-dir` confinement.

---

## Scope, Honest Limitations & Operational Responsibility

- **No Independent Third-Party Audit Yet (`v0.2.0`):** `v0.2.0` has completed internal security hardening and automated testing, **but has not yet undergone an independent third-party cryptographic audit**. Assess risk accordingly before deploying in high-assurance or regulated environments.
- **OS Execution Boundary (`orbinvexa exec`):** Remote commands run with the **full OS privileges of the user account executing `orbinvexa-node`**. The `--root-dir` flag confines built-in file operations (`ls`, `read`, `write`, `pull`, `push`), **not** arbitrary shell commands invoked through `exec`. Run `orbinvexa-node` under a dedicated least-privilege account or isolated container/VM, and keep `--ttl` and `--idle-timeout` active.
- **Metadata & Traffic Analysis:** While the Hub cannot read payloads or (in `blind` mode) nicknames, a compromised Hub still observes peer IP addresses, connection timing, channel membership counts, and encrypted frame sizes.
- **No Warranty & User Responsibility (`Apache-2.0`):** In accordance with Sections 7 and 8 of [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE), Orbinvexa is provided strictly **"AS IS"** without warranty. Operators are solely responsible for secure configuration, key and password protection, host hardening, dependency updates, and authorized use.
