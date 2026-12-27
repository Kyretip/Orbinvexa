<div align="center">
  <img src="assets/orbinvexa-mark.svg" alt="Orbinvexa" width="96" height="96" />
  <h1>Orbinvexa</h1>
  <p><strong>Outbound-only, blind-relay QUIC infrastructure for end-to-end encrypted remote command execution and file transfer.</strong></p>

  <p>
    <a href="https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.1"><img src="https://img.shields.io/github/v/release/Kyretip/Orbinvexa?display_name=tag&label=release&color=0284c7" alt="Release v0.2.1" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0284c7" alt="License Apache-2.0" /></a>
    <a href="src/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-64748b" alt="Rust Edition 2024" /></a>
    <a href="https://github.com/Kyretip/Orbinvexa/actions/workflows/ci.yml"><img src="https://github.com/Kyretip/Orbinvexa/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
    <a href="https://github.com/Kyretip/Orbinvexa/pkgs/container/orbinvexa-hub"><img src="https://img.shields.io/badge/GHCR-orbinvexa--hub-0ea5e9" alt="GHCR Image" /></a>
  </p>
</div>

---

## What is Orbinvexa?

Orbinvexa allows human operators and AI agents to inspect, diagnose, and intervene on remote Linux and Windows machines using native OS commands (`exec`), direct filesystem APIs (`ls`, `read`, `write`), and encrypted file transfers (`push`, `pull`) — without GUI screen-sharing, without opening inbound ports on target hosts, and without trusting the relay server in the middle.

Both the operator controller (`orbinvexa`) and target execution agent (`orbinvexa-node`) initiate **outbound-only QUIC (TLS 1.3)** connections to a lightweight blind relay (`orbinvexa-hub`), then establish mutually authenticated **Ed25519 + Signal-style Double Ratchet** sessions end-to-end.

### Common Use Cases

- **Remote IT intervention & incident troubleshooting:** Inspect services, read logs, check configuration, and run native OS diagnostics on machines behind NATs, CGNAT, or office firewalls without remote desktop overhead.
- **Temporary vendor / software maintenance:** Grant an external vendor a time-boxed, out-of-band `orbx_` session through an isolated relay and tear down the channel immediately once maintenance is verified.
- **AI-agent-assisted diagnostics & automation:** Pair the persistent local IPC daemon (`orbinvexa up`) with fixed-schema single-line `--json` output so external AI agents, scripts, or CI jobs can execute multi-step diagnostics and collect structured results. *(Orbinvexa is the encrypted execution layer, not an AI model or reasoning platform.)*
- **Private network (LAN) operations:** Deploy `orbinvexa-hub` strictly inside an internal network with zero internet exposure to manage servers, workstations, or isolated lab segments.
- **Remote build/test offloading & homelab management:** Dispatch compilation, test suites, and artifact transfers to dedicated Windows or Linux machines across personal or lab environments.

---

## Operating Models: Ephemeral Internet Sessions vs. 24/7 Private Networks

Orbinvexa is deliberately engineered around two distinct operational models:

| Model | Recommended Placement | Intended Workflow |
| :--- | :--- | :--- |
| **Ephemeral Internet Sessions ("Open → Work → Close")** | Public VPS / external VDS / DMZ | Owner- or IT-authorized on-demand access. Open a time-boxed channel (`--session-ttl`), share the v2 `orbx_` key out-of-band, have the target dial outbound (zero inbound firewall ports on the internal network), complete diagnostics or maintenance, and terminate immediately (`orbinvexa down` / `Ctrl+C`). |
| **24/7 Continuous Operation** | Private LAN / internal network / homelab | Long-lived internal relay inside a controlled private network where hosts are not exposed over the public internet. Do **not** deploy internet-facing Hubs as unattended, always-open corporate production backdoors. |

---

## What Orbinvexa Is / What It Is Not

**What Orbinvexa is:**
- A general-purpose, outbound-only, end-to-end encrypted remote command execution (`exec`), filesystem API (`ls`, `read`, `write`), and file transfer (`push`, `pull`) tool over a QUIC blind relay.
- A composable CLI (`--json`) and local multiplexer daemon (`127.0.0.1` IPC) usable by human operators, shell scripts, CI pipelines, and external AI agents.

**What Orbinvexa is NOT:**
- **Not a Remote Desktop / GUI screen-sharing tool** (no VNC, RDP, or interactive video stream).
- **Not a VPN or general-purpose TCP/L3 tunnel** (no virtual network interface, IP routing, or arbitrary TCP port forwarding).
- **Not an AI agent or LLM platform** (external agents invoke `orbinvexa` as their execution layer).
- **Not a centralized audit-logging, SIEM, or ITSM/ticketing system** (approval workflows and centralized audit trails belong to the outer operational layer).
- **Not an unattended permanent internet-facing production backdoor.**

---

## Intentional Anti-Persistence & Trust Boundary

Several default behaviors in Orbinvexa exist specifically to prevent forgotten or lingering remote access:

- **No automatic reconnect:** If a channel closes, expires, or the Hub disconnects, `orbinvexa-node` exits cleanly rather than retrying indefinitely in the background.
- **Bounded lifetimes by default:** `orbinvexa-node` self-terminates after `1 hour` (`--ttl 3600`) or `15 minutes` of authenticated inactivity (`--idle-timeout 900`). `orbinvexa-hub` enforces a `1 hour` default channel TTL (`default_channel_ttl_secs: 3600`) and a `3 minute` grace window if the channel owner drops unexpectedly (`master_grace_timeout_secs: 180`).
- **No background service or autorun installation:** Orbinvexa ships as standalone binaries and installs no OS service, systemd unit, registry autorun, or scheduled task.
- **Mandatory out-of-band Controller pinning:** By default, `orbinvexa-node` refuses to start without a pinned Controller Ed25519 public key (embedded automatically in v2 `orbx_` invite keys or supplied via `--controller-pubkey`).
- **OS-level execution trust boundary:** Remote commands run with the privileges of the OS account executing `orbinvexa-node` (the same trust boundary as OpenSSH). `--root-dir` confines Orbinvexa's built-in file commands (`ls`, `read`, `write`, `push`, `pull`), **not** arbitrary shell commands executed via `exec`.

---

## Architecture & Topology

```mermaid
flowchart LR
    subgraph Controller["Operator / Automation Host"]
        CLI["orbinvexa CLI<br/>(--json / human)"]
        Daemon["Local IPC Daemon<br/>127.0.0.1 + 32B token"]
        CLI <-->|"Loopback IPC"| Daemon
    end

    subgraph Relay["LAN Server or External VPS / DMZ"]
        Hub["orbinvexa-hub<br/>QUIC UDP/4433 (or 443) + TLS 1.3<br/>Blind Relay (No Plaintext)"]
    end

    subgraph Target["Target Machine (Behind NAT / Firewall)"]
        Node["orbinvexa-node<br/>UTF-8 Exec + Optional --root-dir"]
    end

    Daemon <==>|"QUIC TLS 1.3 (Pinned)<br/>+ Double Ratchet E2E"| Hub
    Hub <==>|"QUIC TLS 1.3 (Pinned)<br/>+ Double Ratchet E2E"| Node
```

- **Private LAN / Homelab:** Run `orbinvexa-hub` internally with a persistent pinned self-signed TLS 1.3 certificate and zero internet exposure.
- **External VPS / DMZ (Ephemeral):** Deploy `orbinvexa-hub` via hardened Docker Compose on a single UDP port (`4433/udp`, or `443/udp` for CGNAT / strict egress networks), gate admission with `Argon2id` Hub Auth + Host Master Token, and pair targets with single-line v2 `orbx_...` invite keys.
- See [`handbook/topologies.md`](handbook/topologies.md) for deployment diagrams, vendor-support workflows, and network constraints.

---

## Security at a Glance

### "Wait — UDP?"

Orbinvexa runs on **QUIC (RFC 9000 over UDP)** via `quinn` + `rustls`, not raw unencrypted UDP. Every session enforces two independent cryptographic layers plus mutual identity binding:

1. **Transport layer (QUIC + TLS 1.3):** Mandatory leaf certificate pinning (`--pin-sha256` or `--pin-blake3`, bundled automatically in `orbx_...` invite keys) protects the relay hop against MITM and isolates control, command, and file streams without TCP head-of-line blocking.
2. **End-to-end layer (Double Ratchet + Ed25519 + HKDF):**
   - Channel passwords are split client-side via `HKDF-SHA256` (salted with the canonical Hub TLS SHA-256 digest) into a one-way `hub_join_secret` (verified by the Hub with `Argon2id`) and a RAM-only `e2e_psk` (never transmitted to the Hub).
   - Every command or file-transfer stream runs a fresh X25519 + strict `Ed25519` (`verify_strict`) handshake (`HandshakeInitV2` / `HandshakeAckV2`) feeding a Signal-style Double Ratchet (`HKDF-SHA256` + `HMAC-SHA256` + `ChaCha20-Poly1305` AEAD).
   - Target nodes require a pinned Controller Ed25519 public key by default (`ct_eq` + fail-closed startup), controllers can pin nodes via `--node-pubkey` (including transparently over daemon IPC), and both peers derive a session-stable **64-bit `BLAKE3` Short Authentication String (`XXXX-XXXX-XXXX-XXXX`)** for out-of-band comparison.
   - **Active Hub tamper/stall defenses:** Post-auth `ChaCha20-Poly1305` AEAD tampering or replay on any authenticated stream immediately trips a fail-closed Node shutdown; partial relay headers (`1–4` bytes) from a stalled or malicious Hub time out after `5s` (`RELAY_HEADER_TIMEOUT`); Hub auth uses uniform `AuthFailed` responses with dummy `Argon2id` execution (Anti-Oracle).

### Blind Relay Transparency Matrix

Orbinvexa does not log payloads to disk, and its relay cannot decrypt end-to-end traffic. Any network relay inevitably processes routing metadata in RAM. Here is the exact boundary:

| Category | Visible to `orbinvexa-hub`? | Notes |
| :--- | :---: | :--- |
| Remote commands, stdout, stderr, exit codes | **No** | Encrypted end-to-end inside Double Ratchet streams |
| File contents, filenames, transfer hashes | **No** | Encrypted end-to-end inside isolated `FileTransfer` streams |
| Channel E2E PSK (`e2e_psk`) & ratchet keys | **No** | Derived and kept strictly in Controller & Node RAM |
| Peer nicknames (default `blind` policy) | **No** | Exchanged only over E2E `PeerProfile`; clients default to `strict_blind = true` |
| QUIC peer IP addresses & rate-limit counters | **Yes (RAM)** | Required for UDP routing, IPv4 `/32` & IPv6 `/64` rate limiting, and bans |
| Connection timing, channel IDs & peer counts | **Yes (RAM)** | Required to route streams and enforce `max_peers_per_channel` / TTLs |
| Encrypted frame sizes & stream counts | **Yes (RAM)** | Required to forward frames and classify Express (`< 256 KiB`) vs. Bulk QoS |

Deep dives & verifiable attack/defense proof matrix: [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) · [`SECURITY.md`](SECURITY.md) · [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md)

---

## Lightweight Engineering & Real-World Limits

Orbinvexa avoids synthetic user-count or throughput marketing claims. Real capacity depends on host bandwidth, disk I/O, and workload shape. Instead, the relay and clients are built for **bounded memory**, **clean termination**, and **explicit operational limits**:

- **Hardened `exec` Lifecycle:** Remote commands default to a `300s` timeout (`--timeout <SECS>`, `0` = unlimited), exchange encrypted bidirectional `ExecHeartbeat` keep-alives every `20s` so silent long-running commands never trip Hub's `60s` stream inactivity reset, cap captured output at `3 MiB/stream` (`6 MiB` combined) with concurrent `8 KiB` pipe draining (preventing child pipe deadlocks and staying under the `8 MiB` E2E frame limit), and clean up full child process trees on timeout or cancellation (`taskkill /F /T /PID` on Windows; dedicated process-group `-pgid SIGKILL` on Unix).
- **Autonomous Express vs. Bulk QoS (`PressureController`):** Relay streams start in the Express lane (QUIC priority `+10`, never throttled) and demote to Bulk (`-10`) past `256 KiB`. Under congestion (`Yellow`/`Red`), lock-free GCRA + AIMD pacing slows Bulk transfers while keeping short interactive commands responsive. Fixed `32 KiB` per-half-stream relay buffers and `1 MiB` / `4 MiB` QUIC receive windows apply natural backpressure without unbounded Hub RAM growth.
- **Bounded Tables & DoS Armor:** Fixed upper caps protect Hub tables (`max_total_connections = 1024`, `max_channels = 1024`, `max_tracked_ips = 16,384` with IPv6 `/64` normalization and 5-second prune cooldown), an `Argon2id` semaphore (`max_concurrent_kdf`, default `2`) bounds KDF load, `pre_auth_timeout_secs` (`10s`) evicts unattached slot-squatters, and adaptive `lz4_flex` checks chunk bounds (`4 MiB`) and remaining `total_size` *before* decompression (zip-bomb defense).
- **File Transfer Scope:** `push` and `pull` run on isolated QUIC streams with adaptive `lz4_flex` compression (`>= 64 KiB`), atomic `.orbx.part` staging, full-file `BLAKE3` verification, and byte-offset resume from an already-committed destination prefix. Because `.orbx.part` staging files are intentionally removed on interruption or hash mismatch to guarantee atomic integrity, `push`/`pull` are optimized for everyday and medium-sized files — transferring multi-gigabyte (`4–10 GB`) archives over unstable links is not recommended (an interrupted fresh transfer restarts from byte 0).
- **UDP-Only Transport:** Orbinvexa runs strictly over QUIC/UDP with **no TCP or WebSocket fallback**. On networks where outbound UDP is completely blocked, connections cannot be established. On restrictive egress/CGNAT networks, running the Hub on `443/udp` often succeeds where `4433/udp` is filtered.

---

## Install & Quick Start

### Option A — Pre-built Releases (Zero-Build)

Download binaries for `v0.2.1` directly from [GitHub Releases](https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.1):

- **Direct standalone Windows `.exe` binaries** (no extraction required): `orbinvexa-hub-v0.2.1-windows-x86_64.exe`, `orbinvexa-node-v0.2.1-windows-x86_64.exe`, `orbinvexa-v0.2.1-windows-x86_64.exe`
- **Portable archives** (binary + `LICENSE` + `NOTICE` + `orbin.example.yaml`):
  - Windows `.zip`: `orbinvexa-{hub,node,}-v0.2.1-windows-x86_64.zip`
  - Linux `.tar.gz`: `orbinvexa-{hub,node,}-v0.2.1-linux-x86_64.tar.gz`
- **Offline Docker image archive:** `orbinvexa-hub-docker-v0.2.1-linux-amd64.tar.gz`
- **Integrity manifest:** `SHA256SUMS.txt` covering all 10 release artifacts

### Option B — Docker (GHCR or Offline Tarball)

```bash
# Pull the hardened non-root Hub image from GitHub Container Registry
docker pull ghcr.io/kyretip/orbinvexa-hub:v0.2.1

# Or load the offline release archive on air-gapped hosts
docker load -i orbinvexa-hub-docker-v0.2.1-linux-amd64.tar.gz
```

To deploy with the included hardened Compose stack (`read_only`, `cap_drop: ALL`, non-root `10001:10001`, persistent TLS cert volume):

```bash
cp orbin.example.yaml orbin.yaml
cp .env.example .env
# Edit .env and set a strong 12+ character ORBINVEXA_HUB_PASSWORD
docker compose up -d
docker compose logs orbinvexa-hub
```

### Option C — Build from Source

Requires a Rust toolchain supporting Edition 2024 (`rustc 1.85+`):

```bash
git clone https://github.com/Kyretip/Orbinvexa.git
cd Orbinvexa/src
cargo build --release --workspace
# Outputs: target/release/{orbinvexa-hub, orbinvexa-node, orbinvexa}
```

### Minimal Secure 3-Step Flow

**1. Start the Hub** (note the printed `TLS SHA-256` pin and auto-generated `Master Token`):

```bash
orbinvexa-hub --bind-ip 0.0.0.0 --bind-port 4433 \
  --tls-cert-path ./hub-cert.pem --tls-key-path ./hub-key.pem
```

**2. Open a Controller session** (auto-generates a 128-bit channel password, RAM-only ephemeral Ed25519 key, and prints a single-line v2 `invite_key=orbx_...`):

```bash
orbinvexa --hub 127.0.0.1:4433 \
  --pin-sha256 "<HUB_TLS_SHA256>" \
  --token "<HUB_MASTER_TOKEN>" \
  up -d --create-channel
```

**3. Connect a target Node** (pinned to both the Hub TLS certificate and Controller Ed25519 key via `orbx_...`, with optional filesystem confinement for file APIs):

```bash
orbinvexa-node --key "<INVITE_KEY_ORBX>" --name worker-01 --root-dir /srv/sandbox
```

Run commands and transfers through the active local daemon (zero extra flags required):

```bash
orbinvexa status                                  # Inspect connected nodes and 64-bit SAS
orbinvexa --node worker-01 exec --shell sh "uname -a"
orbinvexa --node worker-01 --json exec --shell bash --timeout 120 "df -h"
orbinvexa --node worker-01 push ./config.yaml ./config.yaml
orbinvexa --node worker-01 pull ./logs.txt ./local-logs.txt
orbinvexa down                                    # Close channel and stop daemon
```

For full walkthroughs (Windows PowerShell/CMD, Linux, VPS Docker, SAS verification, and `--node-pubkey` pinning), see [`handbook/quickstart.md`](handbook/quickstart.md).

---

## Documentation Map

| Area | Document | Description |
| :--- | :--- | :--- |
| **Handbook** | [`handbook/quickstart.md`](handbook/quickstart.md) | Step-by-step setup for Hub, Node, and Controller on LAN and external VPS |
| | [`handbook/configuration.md`](handbook/configuration.md) | `orbin.yaml` schema, all `ORBINVEXA_*` env vars, precedence rules, and profiles |
| | [`handbook/roles-and-cli.md`](handbook/roles-and-cli.md) | Component roles, every CLI subcommand/flag (`--timeout`, `--json`), daemon IPC, and limits |
| | [`handbook/topologies.md`](handbook/topologies.md) | Private LAN, remote IT / vendor support, AI-agent integration, and network constraints |
| **Security** | [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) | Threat model, layered cryptography, verifiable security proof matrix, and DoS armor |
| | [`SECURITY.md`](SECURITY.md) | Vulnerability policy, misuse vs. vulnerability boundary, proof matrix, and audit status |
| | [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) | Summary of `v0.2.0` internal hardening findings (`ORBX-01`..`ORBX-13`) |
| **Engineering** | [`CHANGELOG.md`](CHANGELOG.md) | Release notes and change history (`v0.2.1`, `v0.2.0`) |
| | [`documents/OVERVIEW.md`](documents/OVERVIEW.md) | High-level project and workspace summary |
| | [`documents/DOC_MAP.md`](documents/DOC_MAP.md) | Complete index of engineering records, smoke tests, and security audit reports |

---

## Repository Branches

| Branch | Contents | Intended Use |
| :--- | :--- | :--- |
| **`main`** | Full workspace (`shared/`, `server/`, `client/`), Docker stack, CI/CD, `handbook/`, `security/`, `documents/` | Default branch for contributors, releases, and full-stack deployments |
| **`server`** | Isolated `orbinvexa-hub` (`shared/` + `server/`), Docker deployment stack, `security/`, `LICENSE`, `NOTICE` | Minimal server-only checkout for VPS / container builds |
| **`client`** | Isolated client suite (`shared/` + `client/{core,cli,node}`), `security/`, `LICENSE`, `NOTICE` | Minimal operator/agent checkout without server or Docker files |

---

## License & Operational Disclaimer

Orbinvexa is licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for full terms, copyright (`Copyright 2026 Kyretip`), and trademark notices.

> **Operational Notice:** In accordance with Sections 7 and 8 of the Apache License 2.0, Orbinvexa is provided strictly **"AS IS"** without warranties of any kind. Orbinvexa has undergone internal hardening and automated verification, **but has not yet received an independent third-party security or cryptographic audit**. You are solely responsible for configuration, key/password hygiene, host OS isolation, and authorized operation.
