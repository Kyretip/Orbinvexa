<div align="center">
  <img src="assets/orbinvexa-mark.svg" alt="Orbinvexa" width="88" height="88" />
  <h1>Orbinvexa — Client &amp; Node Suite (<code>client</code> branch)</h1>
  <p><strong>Isolated Operator CLI &amp; local IPC daemon (<code>orbinvexa</code>), target execution agent (<code>orbinvexa-node</code>), and shared client library (<code>orbinvexa-client-core</code>).</strong></p>

  <p>
    <a href="https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.0"><img src="https://img.shields.io/github/v/release/Kyretip/Orbinvexa?display_name=tag&label=release&color=0284c7" alt="Release v0.2.0" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0284c7" alt="License Apache-2.0" /></a>
    <a href="src/Cargo.toml"><img src="https://img.shields.io/badge/Rust-Edition%202024-64748b" alt="Rust Edition 2024" /></a>
  </p>
</div>

---

## About This Branch

This `client` branch contains only the client-side Rust workspace (`src/client/{cli,core,node}`, `src/shared/`) — with no Hub server source code or Docker deployment files. For the full workspace, Hub server, and complete handbook guides, see the [`main` branch](https://github.com/Kyretip/Orbinvexa/tree/main).

### Included Components

- **`orbinvexa` (Operator / Agent CLI & Multiplexer Daemon):** Manages channels (`up`, `status`, `down`, `create-channel`), routes commands over a `127.0.0.1` token-authenticated local IPC daemon, executes remote shell commands (`exec`), performs filesystem ops (`ls`, `read`, `write`), runs resumable adaptive-LZ4 `BLAKE3` transfers (`push`, `pull`), and supports fixed-schema single-line `--json` output.
- **`orbinvexa-node` (Target Agent):** Dials outbound over pinned QUIC TLS 1.3 to an `orbinvexa-hub`, enforces Controller Ed25519 identity pinning (bundled in v2 `orbx_` invite keys), executes UTF-8-safe commands (including Windows `powershell` / `cmd` and Unix `sh` / `bash`) with `ORBINVEXA_*` env scrubbing, enforces local `--ttl` / `--idle-timeout` guards, and supports optional `--root-dir` confinement for built-in file commands.
- **`orbinvexa-client-core`:** Reusable async client library implementing TLS pinning, `HKDF-SHA256` channel secret separation, Signal-style Double Ratchet sessions, 64-bit `BLAKE3` SAS derivation, resumable transfers, and local loopback IPC.

---

## Install & Usage

### Option A — Pre-built Binaries (Zero-Build)

Download `orbinvexa` and `orbinvexa-node` from [GitHub Releases (`v0.2.0`)](https://github.com/Kyretip/Orbinvexa/releases/tag/v0.2.0):
- Standalone Windows `.exe` binaries: `orbinvexa-v0.2.0-windows-x86_64.exe`, `orbinvexa-node-v0.2.0-windows-x86_64.exe`
- Portable bundles (with `LICENSE`, `NOTICE`, `orbin.example.yaml`):
  - Windows `.zip`: `orbinvexa-v0.2.0-windows-x86_64.zip`, `orbinvexa-node-v0.2.0-windows-x86_64.zip`
  - Linux `.tar.gz`: `orbinvexa-v0.2.0-linux-x86_64.tar.gz`, `orbinvexa-node-v0.2.0-linux-x86_64.tar.gz`
- Checksums: `SHA256SUMS.txt`

### Option B — Build from Source

Requires Rust `1.85+` (Edition 2024):

```bash
cd src
cargo build --release --workspace
# Outputs: target/release/orbinvexa and target/release/orbinvexa-node
```

### Quick Flow Against an Existing `orbinvexa-hub`

```bash
# 1. Start the Controller daemon and generate a v2 invite_key (orbx_...)
export ORBINVEXA_HOST_TOKEN="<HUB_MASTER_TOKEN>"
orbinvexa --hub <HUB_IP>:4433 --pin-sha256 "<HUB_TLS_SHA256>" up -d --create-channel

# 2. On the target machine, connect orbinvexa-node using the invite key
orbinvexa-node --key "<INVITE_KEY_ORBX>" --name worker-01 --root-dir /srv/sandbox

# 3. Inspect 64-bit SAS and run commands / file transfers through the local daemon
orbinvexa status
orbinvexa --node worker-01 exec --shell sh "uname -a"
orbinvexa --node worker-01 --json exec --shell bash "ls -la"
orbinvexa --node worker-01 push ./artifact.tar.gz ./artifact.tar.gz
orbinvexa --node worker-01 pull ./result.txt ./result.txt
orbinvexa down
```

---

## Documentation & Files in This Branch

| File | Purpose |
| :--- | :--- |
| [`orbin.example.yaml`](orbin.example.yaml) | Unified configuration template (`client:` and `node:` sections) |
| [`security/ARCHITECTURE.md`](security/ARCHITECTURE.md) | Cryptographic architecture, Double Ratchet, IPC security, and threat boundaries |
| [`security/AUDIT-SUMMARY.md`](security/AUDIT-SUMMARY.md) | Summary of `v0.2.0` security hardening (`ORBX-01`–`ORBX-13`) |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting policy and honest execution scope |
| [`documents/OVERVIEW.md`](documents/OVERVIEW.md) | Project and workspace overview |

Full operator handbooks (`quickstart`, `configuration`, `roles-and-cli`, `topologies`) are available on the [`main` branch](https://github.com/Kyretip/Orbinvexa/tree/main/handbook).

---

## License & Disclaimer

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE), `Copyright 2026 Kyretip`). Provided strictly **"AS IS"** without warranties; `orbinvexa exec` executes commands under the OS privileges of the account running `orbinvexa-node` (`--root-dir` confines built-in file operations only).
