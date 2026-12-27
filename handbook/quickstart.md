# Quick Start Guide

This guide walks through setting up `orbinvexa-hub`, `orbinvexa-node`, and the `orbinvexa` controller with full TLS pinning, Ed25519 identity lock, and 64-bit SAS verification — using either pre-built release binaries or a source build.

---

## 1. Install the Binaries

### Option A — Pre-built Release Artifacts (Recommended)

Download the `v0.2.0` binaries for your platform from [GitHub Releases](https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.0) and verify their checksums against `SHA256SUMS.txt`:

- **Windows (no archive extraction needed):** Download the standalone executables (`orbinvexa-hub-v0.2.0-windows-x86_64.exe`, `orbinvexa-node-v0.2.0-windows-x86_64.exe`, `orbinvexa-v0.2.0-windows-x86_64.exe`) or the `.zip` bundles containing `LICENSE`, `NOTICE`, and `orbin.example.yaml`.
  ```powershell
  Get-FileHash .\orbinvexa-v0.2.0-windows-x86_64.exe -Algorithm SHA256
  ```
- **Linux:** Download the component `.tar.gz` bundles and verify with `sha256sum`:
  ```bash
  sha256sum -c SHA256SUMS.txt --ignore-missing
  tar -xzf orbinvexa-hub-v0.2.0-linux-x86_64.tar.gz
  tar -xzf orbinvexa-node-v0.2.0-linux-x86_64.tar.gz
  tar -xzf orbinvexa-v0.2.0-linux-x86_64.tar.gz
  ```

### Option B — Build from Source

Requires Rust `1.85+` (Edition 2024):

```bash
git clone https://github.com/Kyretip/Orbinvexa.git
cd Orbinvexa/src
cargo build --release --workspace
```

Compiled binaries are placed under `target/release/`: `orbinvexa-hub`, `orbinvexa-node`, and `orbinvexa`.

---

## 2. Scenario A — Private LAN / Homelab End-to-End Walkthrough

This model runs strictly inside your private network with zero internet exposure and supports continuous operation.

### Step 1: Start `orbinvexa-hub` with Persistent TLS

Persistent TLS ensures the Hub's SHA-256 and BLAKE3 certificate pins stay stable across restarts.

**Linux / macOS:**
```bash
./orbinvexa-hub \
  --bind-ip 0.0.0.0 \
  --bind-port 4433 \
  --tls-cert-path ./hub-cert.pem \
  --tls-key-path ./hub-key.pem
```

**Windows (PowerShell):**
```powershell
.\orbinvexa-hub.exe `
  --bind-ip 0.0.0.0 `
  --bind-port 4433 `
  --tls-cert-path .\hub-cert.pem `
  --tls-key-path .\hub-key.pem
```

From the startup banner, copy two values:
- `TLS SHA-256` (or `TLS BLAKE3`)
- `Master Token` (auto-generated 48-character hex token because `require_host_auth = true` by default)

> On a strictly trusted home LAN only, you can start the Hub with `--local-open` to skip Master Token and Hub Password gates. Even in `--local-open` mode, TLS pinning and End-to-End Double Ratchet encryption remain active.

### Step 2: Start the Controller Daemon (`orbinvexa up`)

`orbinvexa up` creates a blind-relay channel, auto-generates a 128-bit channel password, creates a RAM-only ephemeral Ed25519 Controller identity, and prints a single-line v2 `invite_key=orbx_...`. Pass `-d` (`--detach`) to run in the background, or omit `-d` to keep it attached to the foreground terminal (`Ctrl+C` shuts it down cleanly and closes the channel).

**Linux / macOS:**
```bash
export ORBINVEXA_HOST_TOKEN="<MASTER_TOKEN_FROM_HUB>"
./orbinvexa \
  --hub 192.168.1.10:4433 \
  --pin-sha256 "<TLS_SHA256_FROM_HUB>" \
  up -d --create-channel --session-ttl 3600
```

**Windows (PowerShell):**
```powershell
$env:ORBINVEXA_HOST_TOKEN = "<MASTER_TOKEN_FROM_HUB>"
.\orbinvexa.exe `
  --hub 192.168.1.10:4433 `
  --pin-sha256 "<TLS_SHA256_FROM_HUB>" `
  up -d --create-channel --session-ttl 3600
```

The output prints a single-line invite key:

```text
daemon=online pid=12345 ipc=127.0.0.1:54321 hub=192.168.1.10:4433 channel_id=ch_... peer_id=1 nickname_policy=blind session_ttl=3600s identity=ephemeral
invite_key=orbx_...
```

### Step 3: Connect `orbinvexa-node` on the Target Machine

Pass the `orbx_...` key to the target machine (via `ORBINVEXA_KEY` or `--key`). The v2 invite key automatically pins:
- The Hub address and TLS certificate fingerprint
- The channel ID and channel password (split client-side via `HKDF-SHA256` into `hub_join_secret` and `e2e_psk`)
- The Controller's 32-byte Ed25519 public key (locking command and transfer execution strictly to your Controller)

Use `--root-dir` to confine built-in file commands (`ls`, `read`, `write`, `push`, `pull`) to a specific directory (note: `exec` runs with the OS account's privileges), and keep `--ttl` / `--idle-timeout` active:

**Linux target:**
```bash
export ORBINVEXA_KEY="orbx_..."
./orbinvexa-node --name build-linux --root-dir /srv/work --ttl 3600 --idle-timeout 900
```

**Windows target (PowerShell):**
```powershell
$env:ORBINVEXA_KEY = "orbx_..."
.\orbinvexa-node.exe --name build-win --root-dir C:\Work --ttl 3600 --idle-timeout 900
```

### Step 4: Verify SAS, Run Commands & Transfer Files

Because `orbinvexa up -d` is running, subsequent CLI calls route transparently over local loopback IPC (`127.0.0.1`) with zero repeated flags:

```bash
# Check connected nodes and view the 64-bit Short Authentication String (SAS)
./orbinvexa status

# Compare the XXXX-XXXX-XXXX-XXXX SAS printed by `orbinvexa status` with the Node logs.
# Optionally pin the Node's Ed25519 public key printed on Node startup:
./orbinvexa --node build-linux --node-pubkey "<NODE_ED25519_HEX>" exec --shell sh --timeout 60 "uname -a"

# Run a Windows CMD or PowerShell command (UTF-8 output is preserved automatically)
./orbinvexa --node build-win exec --shell powershell "Get-ChildItem"
./orbinvexa --node build-win exec --shell cmd "echo Hello UTF-8"

# Integrity-verified, adaptive LZ4-compressed, BLAKE3-checked file transfer (best for everyday/medium files)
./orbinvexa --node build-linux push ./config.tar.gz ./config.tar.gz
./orbinvexa --node build-linux pull ./result.log ./result.log

# Tear down: closes the Hub channel, purges daemon.json, and stops the daemon
./orbinvexa down
```

---

## 3. Scenario B — External VPS / DMZ Deployment ("Open → Work → Close")

For internet-facing remote IT intervention or temporary vendor maintenance, deploy `orbinvexa-hub` behind a single UDP firewall rule using the hardened non-root Docker Compose stack (`read_only`, `cap_drop: ALL`, `mem_limit: 256m`, `pids_limit: 128`, non-root `10001:10001`). Treat internet-facing sessions as **ephemeral ("Open → Work → Close")** — never as an unattended permanent production backdoor.

> **CGNAT & Firewall Tip (`443/udp`):** While the default port is `4433/udp`, binding the Hub to **`443/udp`** (standard QUIC/HTTP3 port) frequently traverses ISP CGNAT and restrictive corporate egress firewalls more reliably. Note that Orbinvexa is strictly QUIC/UDP with **no TCP or WebSocket fallback** if outbound UDP is completely blocked.

### Step 1: Prepare the VPS

1. Open your chosen UDP port in the VPS firewall (for example `ufw allow 4433/udp`, or `ufw allow 443/udp` for CGNAT-friendly egress).
2. Copy the deployment templates from this repository (`docker-compose.yml`, `orbin.example.yaml`, `.env.example`):
   ```bash
   cp orbin.example.yaml orbin.yaml
   cp .env.example .env
   ```
3. Edit `.env` and set a strong `12+` character `ORBINVEXA_HUB_PASSWORD` (and optionally a fixed `ORBINVEXA_HOST_MASTER_TOKEN`). Keep `ORBINVEXA_REQUIRE_HOST_AUTH=true` and `ORBINVEXA_REQUIRE_HUB_AUTH=true`.
4. To pull the pre-built release image from GHCR instead of building locally, uncomment `image: ghcr.io/kyretip/orbinvexa-hub:v0.2` (or `:v0.2.0`) in [`../docker-compose.yml`](../docker-compose.yml) and remove `build: .`. On air-gapped servers, load the offline archive first:
   ```bash
   docker load -i orbinvexa-hub-docker-v0.2.0-linux-amd64.tar.gz
   ```
5. Start the container and inspect the TLS fingerprint:
   ```bash
   docker compose up -d
   docker compose logs orbinvexa-hub
   ```

The `orbinvexa_certs` Docker volume persists `/var/lib/orbinvexa/certs/hub-cert.pem` and `hub-key.pem` (`0600`), so your TLS SHA-256 / BLAKE3 pins survive container restarts and upgrades.

### Step 2: Run an Ephemeral Session Through the VPS Hub

On your workstation (supplying both the Host Master Token and the Hub Access Password via environment variables so secrets stay out of command history):

```bash
export ORBINVEXA_HOST_TOKEN="<HOST_MASTER_TOKEN>"
export ORBINVEXA_HUB_PASSWORD="<HUB_ACCESS_PASSWORD>"
orbinvexa \
  --hub <VPS_PUBLIC_IP>:4433 \
  --pin-sha256 "<VPS_HUB_TLS_SHA256>" \
  up -d --create-channel --session-ttl 3600
```

Share the generated v2 `orbx_...` invite key out-of-band with the target machine's owner/operator, have them run `orbinvexa-node --key "<INVITE_KEY>" --name remote-target --ttl 3600 --idle-timeout 600`, verify the 64-bit SAS, complete the intervention, and immediately close the channel with `orbinvexa down`.

---

## Next Steps

- Customize defaults and profiles: [`configuration.md`](configuration.md)
- Explore all CLI subcommands (`--timeout`, `--json`), daemon IPC, and limits: [`roles-and-cli.md`](roles-and-cli.md)
- Review operating models, vendor-support flows, and network constraints: [`topologies.md`](topologies.md)
- Review the threat model and verifiable security proof matrix: [`../security/ARCHITECTURE.md`](../security/ARCHITECTURE.md)
