<div align="center">
  <img src="assets/orbinvexa-mark.svg" alt="Orbinvexa" width="88" height="88" />
  <h1>Orbinvexa — Hub Server (<code>server</code> branch)</h1>
  <p><strong>Isolated QUIC TLS 1.3 blind relay server (<code>orbinvexa-hub</code>) and hardened non-root Docker deployment stack.</strong></p>

  <p>
    <a href="https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.1"><img src="https://img.shields.io/github/v/release/Kyretip/Orbinvexa?display_name=tag&label=release&color=0284c7" alt="Release v0.2.1" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0284c7" alt="License Apache-2.0" /></a>
    <a href="src/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-64748b" alt="Rust Edition 2024" /></a>
    <a href="https://github.com/Kyretip/Orbinvexa/pkgs/container/orbinvexa-hub"><img src="https://img.shields.io/badge/GHCR-orbinvexa--hub-0ea5e9" alt="GHCR Image" /></a>
  </p>
</div>

---

## About This Branch

This `server` branch contains only the blind-relay server workspace (`src/server/`, `src/shared/`) and its container deployment assets — with no client binaries or client source code. For the full workspace, handbook guides, and release engineering records, see the [`main` branch](https://github.com/Kyretip/Orbinvexa/tree/main).

### Operating Models: Ephemeral Internet/VPS vs. 24/7 Private LAN

| Model | Recommended Placement | Intended Workflow |
| :--- | :--- | :--- |
| **Ephemeral Internet Sessions ("Open → Work → Close")** | Public VPS / external VDS / DMZ | Gate admission with `Argon2id` Hub Auth + Host Master Token, open time-boxed channels (`default_channel_ttl_secs: 3600`, `master_grace_timeout_secs: 180`), and tear down immediately once intervention finishes. Do **not** expose internet-facing Hubs as unattended permanent production backdoors. |
| **24/7 Continuous Operation** | Private LAN / internal network / homelab | Long-lived internal relay with persistent pinned TLS 1.3 certificates and zero internet exposure. |

### What `orbinvexa-hub` Does (and Does Not Do)

- Forwards opaque, Double-Ratchet-encrypted QUIC TLS 1.3 streams between peers inside authenticated channels (`4433/udp`, or `443/udp` for CGNAT / strict egress networks; ALPN `orbinvexa/1`; strictly QUIC/UDP with **no TCP or WebSocket fallback**).
- Never decrypts commands, terminal output, file contents, or (under default `blind` nickname policy) peer nicknames.
- Enforces IPv4 `/32` and IPv6 `/64` token-bucket rate limiting (`max_tracked_ips = 16,384`), silent-drop auth bans, `Argon2id` KDF concurrency semaphores (`max_concurrent_kdf`), `pre_auth_timeout_secs` (`10s`), global `max_channels` (`1024`), stateless QUIC `Retry` under load, `60s` relay stream inactivity resets, and autonomous Express-vs-Bulk QoS (`< 256 KiB` Express `+10` vs. Bulk `-10` with GCRA/AIMD pacing and `32 KiB` per-half-stream backpressure).

---

## Quick Deploy

### Option A — Docker Compose (GHCR or Local Build)

```bash
cp orbin.example.yaml orbin.yaml
cp .env.example .env
# Edit .env and set a strong 12+ character ORBINVEXA_HUB_PASSWORD
docker compose up -d
docker compose logs orbinvexa-hub
```

To pull the pre-built image instead of compiling locally:

```bash
docker pull ghcr.io/kyretip/orbinvexa-hub:v0.2.1
# Or load the offline release tarball:
docker load -i orbinvexa-hub-docker-v0.2.1-linux-amd64.tar.gz
```

The included [`docker-compose.yml`](docker-compose.yml) runs `orbinvexa-hub` as non-root `10001:10001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 128`, `mem_limit: 256m`, and a persistent `orbinvexa_certs` volume (`/var/lib/orbinvexa/certs`) so TLS SHA-256 / BLAKE3 pins remain stable across restarts.

### Option B — Pre-built Binaries (Zero-Build)

Download `orbinvexa-hub` directly from [GitHub Releases (`v0.2.1`)](https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.1):
- Standalone Windows `.exe`: `orbinvexa-hub-v0.2.1-windows-x86_64.exe`
- Portable bundles (with `LICENSE`, `NOTICE`, `orbin.example.yaml`): `orbinvexa-hub-v0.2.1-windows-x86_64.zip` and `orbinvexa-hub-v0.2.1-linux-x86_64.tar.gz`
- Offline Docker archive: `orbinvexa-hub-docker-v0.2.1-linux-amd64.tar.gz`
- Checksums: `SHA256SUMS.txt`

### Option C — Build from Source

Requires Rust `1.85+` (Edition 2024):

```bash
cd src
cargo build --release --workspace
./target/release/orbinvexa-hub --tls-cert-path ./hub-cert.pem --tls-key-path ./hub-key.pem
```

---

## Configuration & Files in This Branch

| File / Directory | Purpose |
| :--- | :--- |
| [`Dockerfile`](Dockerfile) | Multi-stage Debian bookworm-slim non-root (`10001:10001`) container build |
| [`docker-compose.yml`](docker-compose.yml) | Hardened Compose stack with persistent TLS cert volume |
| [`.env.example`](.env.example) | Environment variable template (`ORBINVEXA_HUB_PASSWORD`, `ORBINVEXA_BIND_PORT`) |
| [`orbin.example.yaml`](orbin.example.yaml) | Commented Hub configuration template |
| [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) | Threat model, layered cryptography, verifiable 7-scenario security proof matrix, and Hub DoS armor |
| [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) | Summary of `v0.2.0` internal hardening resolutions (`ORBX-01`–`ORBX-13`) |
| [`SECURITY.md`](SECURITY.md) | Vulnerability policy, misuse vs. vulnerability boundary, and verifiable security proof matrix |
| [`documents/OVERVIEW.md`](documents/OVERVIEW.md) | Architectural overview |

Full operator handbooks (`quickstart`, `configuration`, `roles-and-cli`, `topologies`) are available on the [`main` branch](https://github.com/Kyretip/Orbinvexa/tree/main/handbook).

---

## License & Disclaimer

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE), `Copyright 2026 Kyretip`). Provided strictly **"AS IS"** without warranties; Orbinvexa has undergone internal hardening and automated verification, **but has not yet received an independent third-party security or cryptographic audit**. Operators are solely responsible for server hardening, firewalls, credential hygiene, and authorized operation.
