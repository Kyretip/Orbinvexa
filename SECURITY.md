# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v0.2.x` | Yes |
| `< v0.2.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report them privately using **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab).

When submitting a report, please include:
- Affected component (`orbinvexa-hub`, `orbinvexa-node`, `orbinvexa`, `proto`, or `crypto`) and version/commit.
- Clear reproduction steps or a minimal proof-of-concept.
- Estimated impact (e.g., E2E confidentiality break, authentication bypass, privilege escalation, DoS).

You can expect an initial acknowledgment within 72 hours and regular status updates until a fix and coordinated disclosure are published.

---

## Security Architecture Summary

Orbinvexa is designed around a **Zero-Trust Blind Relay** model:

1. **Blind Relay Hub (`orbinvexa-hub`):**
   - Routes opaque 5-byte `Envelope`-framed QUIC TLS 1.3 streams without ever seeing plaintext commands, terminal outputs, file contents, E2E keys, or (under the default `blind` nickname policy) peer nicknames.
   - Enforces per-IP / IPv6-`/64` token-bucket rate limiting, silent-drop auth strike bans, `Argon2id` KDF concurrency semaphores, global `max_channels`, and `pre_auth_timeout_secs` slot-squatting protection.
   - Supports persistent self-signed TLS 1.3 identity files written with `0600` permissions and `O_NOFOLLOW` symlink defense (hardened container directory `/var/lib/orbinvexa/certs` with `0700` owned by non-root `10001:10001`).

2. **End-to-End Cryptographic Isolation (`crypto` + `orbinvexa-client-core`):**
   - **HKDF Domain Separation:** Channel passwords are split via HKDF-SHA256 into an independent `hub_join_secret` (sent to the Hub for `Argon2id` admission) and `e2e_psk` (never transmitted to the Hub, mixed into the E2E handshake).
   - **Double Ratchet + AEAD:** Per-stream X25519 key agreement feeds a Signal-style Double Ratchet using HKDF-SHA256 and ChaCha20-Poly1305 AEAD, providing forward secrecy and post-compromise recovery.
   - **Mutual Ed25519 Identity Pinning & 64-bit SAS:** Nodes pin the Controller's Ed25519 public key (bundled in v2 `orbx_` invite keys or `--controller-pubkey`), Controllers can pin Nodes via `--node-pubkey` (including transparently over daemon IPC), and both peers derive a 64-bit BLAKE3 Short Authentication String (`XXXX-XXXX-XXXX-XXXX`) for out-of-band verification.
   - **TLS Pinning & Strict Blind Default:** Clients require canonical SHA-256 or BLAKE3 TLS pinning and enforce `strict_blind = true` by default (aborting before sending metadata if a Hub advertises `hub_visible`, unless `--allow-hub-visible` is explicitly passed).
   - **Memory & Local Runtime Hygiene:** Sensitive secrets (`token`, passwords, ratchet keys, IPC tokens) use `zeroize` / `Zeroizing`, `ORBINVEXA_*` secret env vars are scrubbed before Tokio worker threads start, core dumps are disabled where supported, local daemon IPC binds strictly to `127.0.0.1:0` with a 32-byte constant-time token and `0600` state file, and file transfers enforce `--max-transfer-bytes`, atomic `.orbx.part` staging, BLAKE3 integrity, and optional `--root-dir` filesystem jailing.

---

## Scope & Honest Limitations (`v0.2`)

- **Early Release — No Independent Third-Party Audit Yet:** `v0.2` has undergone internal security hardening and automated testing, **but has not yet received an independent third-party cryptographic audit**. Evaluate risk accordingly before deploying in high-assurance or regulated environments.
- **OS Execution Boundary (`orbinvexa exec`):** Remote commands executed via `orbinvexa exec` run with the **full OS privileges of the user account running `orbinvexa-node`**. The `--root-dir` flag confines Orbinvexa's built-in file operations (`ls`, `read`, `write`, `pull`, `push`), **not** arbitrary shell commands executed inside `exec`. Always run `orbinvexa-node` under a dedicated, least-privilege OS user or isolated sandbox/container, and keep `--ttl` / `--idle-timeout` enabled.
- **Metadata & Traffic Analysis:** While the Hub is cryptographically blind to payloads and (in `blind` mode) nicknames, a compromised Hub can still observe peer IP addresses, connection timing, channel membership counts, and encrypted packet sizes.
