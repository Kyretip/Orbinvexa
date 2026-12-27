<div align="center">
  <img src="assets/orbinvexa-mark.svg" alt="Orbinvexa" width="96" height="96" />
  <h1>Orbinvexa</h1>
  <p><strong>Zero-trust, end-to-end encrypted remote command execution and resumable file transfer over a QUIC blind relay.</strong></p>

  <p>
    <a href="https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.0"><img src="https://img.shields.io/github/v/release/Kyretip/Orbinvexa?display_name=tag&label=release&color=0284c7" alt="Release v0.2.0" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0284c7" alt="License Apache-2.0" /></a>
    <a href="src/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-64748b" alt="Rust Edition 2024" /></a>
    <a href="https://github.com/Kyretip/Orbinvexa/actions/workflows/ci.yml"><img src="https://github.com/Kyretip/Orbinvexa/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
    <a href="https://github.com/Kyretip/Orbinvexa/pkgs/container/orbinvexa-hub"><img src="https://img.shields.io/badge/GHCR-orbinvexa--hub-0ea5e9" alt="GHCR Image" /></a>
  </p>
</div>

---

## What is Orbinvexa?

Orbinvexa lets you run remote commands, inspect files, and transfer large artifacts across NATs and firewalls without exposing SSH ports or trusting the relay server in the middle. Both the operator (`orbinvexa`) and target agent (`orbinvexa-node`) dial outbound over QUIC to a lightweight blind relay (`orbinvexa-hub`), then negotiate a Signal-style Double Ratchet session end-to-end.

**Why it exists:**

- **No inbound ports on targets:** Machines behind home routers, CGNAT, or office firewalls connect outbound to a LAN or VPS hub instead of exposing SSH.
- **Blind-by-default relay:** `orbinvexa-hub` forwards opaque 5-byte-framed ciphertext streams and cannot read commands, terminal output, file contents, or (under default `blind` policy) peer nicknames.
- **Built for both operators and automation:** `orbinvexa` ships a persistent local multiplexer daemon (`orbinvexa up`) for low-latency repeat commands and a fixed-schema single-line `--json` mode designed for scripts, CI pipelines, and coding agents.
- **Resumable, integrity-verified transfers:** `push` and `pull` run on isolated QUIC streams with adaptive `lz4_flex` compression, `.orbx.part` atomic staging, byte-offset resume, and full-file `BLAKE3` verification.

---

## Architecture & Topology

```mermaid
flowchart LR
    subgraph Controller["Operator / Automation Host"]
        CLI["orbinvexa CLI<br/>(--json / human)"]
        Daemon["Local IPC Daemon<br/>127.0.0.1 + 32B token"]
        CLI <-->|"Loopback IPC"| Daemon
    end

    subgraph Relay["LAN Server or Public VPS"]
        Hub["orbinvexa-hub<br/>QUIC UDP/4433 + TLS 1.3<br/>Blind Relay (No Plaintext)"]
    end

    subgraph Target["Target Machine (Behind NAT / Firewall)"]
        Node["orbinvexa-node<br/>UTF-8 Exec + Optional --root-dir"]
    end

    Daemon <==>|"QUIC TLS 1.3 (Pinned)<br/>+ Double Ratchet E2E"| Hub
    Hub <==>|"QUIC TLS 1.3 (Pinned)<br/>+ Double Ratchet E2E"| Node
```

- **LAN / Homelab:** Run `orbinvexa-hub` on a local machine (or Docker host) and connect peers across your internal network with a pinned self-signed TLS 1.3 certificate.
- **Public VPS:** Deploy `orbinvexa-hub` via GHCR Docker Compose on a single UDP port (`4433/udp`), lock entry with `Argon2id` Hub Auth + Host Master Token, and invite nodes with a single-line v2 `orbx_...` key.
- See [`handbook/topologies.md`](handbook/topologies.md) for detailed deployment patterns.

---

## Security at a Glance

### "Wait — UDP?"

Orbinvexa runs on **QUIC (RFC 9000 over UDP)** via `quinn` + `rustls`, not raw unencrypted UDP. Every connection carries two independent cryptographic layers plus identity binding:

1. **Transport layer (QUIC + TLS 1.3):** Mandatory certificate pinning (`--pin-sha256` or `--pin-blake3`, bundled automatically in `orbx_...` invite keys) protects against MITM on the relay hop and enables independent multiplexed streams without TCP head-of-line blocking.
2. **End-to-end layer (Double Ratchet + Ed25519 + HKDF):**
   - Channel passwords are split client-side via `HKDF-SHA256` bound to the canonical Hub TLS SHA-256 digest into a one-way `hub_join_secret` (for Hub `Argon2id` admission) and a RAM-only `e2e_psk` (never sent to the Hub).
   - Every command or file-transfer stream runs an authenticated X25519 + `Ed25519` handshake (`HandshakeInitV2` / `HandshakeAckV2`) feeding a Double Ratchet (`HKDF-SHA256` + `HMAC-SHA256` + `ChaCha20-Poly1305` AEAD).
   - Target nodes require a pinned Controller Ed25519 public key by default (embedded in v2 `orbx_...` invite keys), controllers can pin nodes via `--node-pubkey` (including transparently over daemon IPC), and both sides derive a session-stable **64-bit `BLAKE3` Short Authentication String (`XXXX-XXXX-XXXX-XXXX`)** for out-of-band verification.
   - Hub authentication responses use uniform error messages (`AuthFailed`) with dummy `Argon2id` execution to prevent channel/credential enumeration (Anti-Oracle).

### Blind Relay Transparency Matrix

Orbinvexa does not log payloads to disk, and its relay cannot decrypt end-to-end traffic. At the same time, any network relay inevitably processes transport metadata in RAM. Here is the exact boundary:

| Category | Visible to `orbinvexa-hub`? | Notes |
| :--- | :---: | :--- |
| Remote commands, stdout, stderr, exit codes | **No** | Encrypted end-to-end inside Double Ratchet streams |
| File contents, filenames, transfer hashes | **No** | Encrypted end-to-end inside isolated `FileTransfer` streams |
| Channel E2E PSK (`e2e_psk`) & ratchet keys | **No** | Derived and kept strictly in Controller & Node RAM |
| Peer nicknames (default `blind` policy) | **No** | Exchanged only over E2E `PeerProfile`; clients default to `strict_blind = true` |
| QUIC peer IP addresses & rate-limit counters | **Yes (RAM)** | Required for UDP routing, IPv4 `/32` & IPv6 `/64` rate limiting, and bans |
| Connection timing, channel IDs & peer counts | **Yes (RAM)** | Required to route streams and enforce `max_peers_per_channel` / TTLs |
| Encrypted frame sizes & stream counts | **Yes (RAM)** | Required to forward frames and classify Express (`< 256 KiB`) vs. Bulk QoS |

Deep dives: [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) · [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) · [`SECURITY.md`](SECURITY.md)

---

## Lightweight Engineering & Real-World Limits

Orbinvexa avoids claiming arbitrary synthetic user counts or throughput numbers. Real capacity depends on host network bandwidth, disk I/O, and workload shape. Instead, `orbinvexa-hub` and the clients are engineered for **bounded memory** and **graceful degradation under load**:

- **Autonomous Express vs. Bulk QoS (`PressureController`):** Every relay stream starts in the Express lane (QUIC priority `+10`, never throttled) and transitions to the Bulk lane (QUIC priority `-10`) once it exceeds `256 KiB`. A lock-free monitor tracks Tokio event-loop lag (50 ms probe), Express write latency, and connection utilization (`Green` / `Yellow` / `Red`). Under `Green` with no configured cap, Bulk runs unthrottled; under congestion (`Yellow`/`Red`), lock-free GCRA + AIMD pacing slows Bulk transfers while keeping interactive commands responsive.
- **Sender-to-Receiver Backpressure:** The Hub relays half-streams through a single fixed `32 KiB` buffer paired with strict QUIC receive windows (`1 MiB` per stream, `4 MiB` per connection). When a receiver is slower than a sender, QUIC flow control naturally throttles the sender instead of letting Hub RAM grow unbounded.
- **Bounded Memory & DoS Armor:** Fixed upper caps protect every server table (`max_total_connections = 1024`, `max_channels = 1024`, `max_tracked_ips = 16,384` with IPv6 `/64` prefix normalization and 5-second prune cooldown), an `Argon2id` concurrency semaphore (`max_concurrent_kdf`, default `2`) prevents CPU/RAM exhaustion from auth floods, `pre_auth_timeout_secs` (`10s`) evicts unattached slot-squatters, adaptive `lz4_flex` checks `MAX_TRANSFER_CHUNK_BYTES` (`4 MiB`) and remaining `total_size` *before* decompression (zip-bomb defense), and secret material is wiped with `zeroize` / `Zeroizing` plus OS core-dump suppression (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`).

---

## Install & Quick Start

### Option A — Pre-built Releases (Zero-Build)

Download binaries for `v0.2.0` directly from [GitHub Releases](https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.0):

- **Direct standalone Windows `.exe` binaries** (no extraction required): `orbinvexa-hub-v0.2.0-windows-x86_64.exe`, `orbinvexa-node-v0.2.0-windows-x86_64.exe`, `orbinvexa-v0.2.0-windows-x86_64.exe`
- **Portable archives** (binary + `LICENSE` + `NOTICE` + `orbin.example.yaml`):
  - Windows `.zip`: `orbinvexa-{hub,node,}-v0.2.0-windows-x86_64.zip`
  - Linux `.tar.gz`: `orbinvexa-{hub,node,}-v0.2.0-linux-x86_64.tar.gz`
- **Offline Docker image archive:** `orbinvexa-hub-docker-v0.2.0-linux-amd64.tar.gz`
- **Integrity manifest:** `SHA256SUMS.txt` covering all 10 release artifacts

### Option B — Docker (GHCR or Offline Tarball)

```bash
# Pull the hardened non-root Hub image from GitHub Container Registry
docker pull ghcr.io/kyretip/orbinvexa-hub:v0.2.0

# Or load the offline release archive on air-gapped hosts
docker load -i orbinvexa-hub-docker-v0.2.0-linux-amd64.tar.gz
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

**3. Connect a target Node** (pinned to both the Hub TLS certificate and Controller Ed25519 key via `orbx_...`, with optional filesystem confinement):

```bash
orbinvexa-node --key "<INVITE_KEY_ORBX>" --name worker-01 --root-dir /srv/sandbox
```

Now run commands and transfers through the active daemon (zero extra flags required):

```bash
orbinvexa status                                  # Inspect connected nodes and 64-bit SAS
orbinvexa --node worker-01 exec --shell sh "uname -a"
orbinvexa --node worker-01 --json exec --shell bash "df -h"
orbinvexa --node worker-01 push ./build.tar.gz ./build.tar.gz
orbinvexa --node worker-01 pull ./logs.txt ./local-logs.txt
orbinvexa down                                    # Close channel and stop daemon
```

For full walkthroughs (Windows PowerShell/CMD, Linux, VPS Docker, SAS verification, and `--node-pubkey` pinning), see [`handbook/quickstart.md`](handbook/quickstart.md).

---

## Documentation Map

| Area | Document | Description |
| :--- | :--- | :--- |
| **Handbook** | [`handbook/quickstart.md`](handbook/quickstart.md) | Step-by-step setup for Hub, Node, and Controller on LAN and public VPS |
| | [`handbook/configuration.md`](handbook/configuration.md) | `orbin.yaml` schema, all `ORBINVEXA_*` env vars, precedence rules, and profiles |
| | [`handbook/roles-and-cli.md`](handbook/roles-and-cli.md) | Component roles, every CLI subcommand/flag, daemon IPC, and `--json` automation |
| | [`handbook/topologies.md`](handbook/topologies.md) | LAN/homelab, multi-channel VPS, coding-agent offloading, and ephemeral support diagrams |
| **Security** | [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) | Layered cryptography, DoS armor, blind-relay boundaries, and operator responsibilities |
| | [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) | Summary of v0.2.0 internal hardening findings (`ORBX-01`..`ORBX-13`) |
| | [`SECURITY.md`](SECURITY.md) | Vulnerability reporting policy, supported versions, and honest release scope |
| **Engineering** | [`documents/OVERVIEW.md`](documents/OVERVIEW.md) | High-level project and workspace summary |
| | [`documents/DOC_MAP.md`](documents/DOC_MAP.md) | Index of v0.1 and v0.2 engineering records, smoke tests, and audit reports |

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

> **Operational Notice:** In accordance with Sections 7 and 8 of the Apache License 2.0, Orbinvexa is provided strictly **"AS IS"** without warranties of any kind. `v0.2.0` has undergone internal hardening and automated verification but has not yet received an independent third-party cryptographic audit. You are solely responsible for configuration, key/password hygiene, host OS isolation, and lawful operation.
