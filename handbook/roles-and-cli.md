# Roles, Daemon IPC & CLI Reference

Orbinvexa consists of three compiled executables built on top of three shared Rust crates (`proto`, `crypto`, `orbinvexa-client-core`), forming four operational roles at runtime.

---

## 1. The Four Runtime Roles

| Role | Binary | Purpose |
| :--- | :--- | :--- |
| **Blind Relay Hub** | `orbinvexa-hub` | Accepts pinned QUIC TLS 1.3 connections, enforces rate limits / auth / TTLs / Express-vs-Bulk QoS, and forwards opaque E2E ciphertext streams between peers in the same channel. |
| **Target Execution Agent** | `orbinvexa-node` | Runs on the remote machine, connects outbound to the Hub, authenticates the Controller's pinned Ed25519 key, executes UTF-8 shell commands, serves confined filesystem ops (`--root-dir`), and handles resumable BLAKE3 file transfers. |
| **Operator / Agent CLI** | `orbinvexa` | Thin command-line interface for creating channels, managing the local daemon, executing commands, and transferring files. Outputs human text by default or compact single-line `--json`. |
| **Local Multiplexer Daemon** | `orbinvexa up` | Maintains a single persistent QUIC connection to the Hub and listens on a `127.0.0.1:<ephemeral>` loopback TCP IPC socket guarded by a 32-byte constant-time token in `daemon.json`, letting repeat CLI commands reuse the active channel without re-authenticating on every call. |

---

## 2. `orbinvexa` CLI Subcommands & Key Flags

### Global Flags (Available Across Subcommands)

- **Connection & Auth:** `-c`/`--config`, `--key <orbx_...>`, `--hub <IP:PORT>`, `--server-name <SNI>`, `--pin-sha256 <HEX>`, `--pin-blake3 <HEX>`, `--insecure`, `--token <MASTER>`, `--hub-password <PW>`, `--channel <ID>`, `-p`/`--password <CH_PW>`
- **Target & Zero-Trust Policy:** `--peer <ID>`, `--node <NICKNAME>`, `--node-pubkey <64-HEX>`, `--strict-blind`, `--allow-hub-visible`, `--wait-secs <SECS>`, `--max-transfer-bytes <BYTES>`
- **Identity & Daemon Control:** `--identity-key <PATH>`, `--persist-identity`, `--state-file <PATH>`, `--no-daemon`, `--json`

### Daemon Lifecycle (`up`, `status`, `down`)

```bash
# Foreground daemon (default — exits and closes channel on Ctrl+C / SIGTERM)
orbinvexa up --create-channel

# Detached background daemon with custom TTL and max peers
orbinvexa up -d --create-channel --session-ttl 3600 --max-peers 4

# Join an existing channel using an invite key
orbinvexa --key "orbx_..." up -d

# Inspect daemon PID, IPC address, channel TTL, connected nodes, and 64-bit SAS
orbinvexa status

# Stop daemon, close owned Hub channel, and purge daemon.json
orbinvexa down

# Stop local daemon WITHOUT closing the Hub channel (falls back to Hub grace/TTL)
orbinvexa down --leave

# Stop daemon AND securely overwrite (0x00) + delete any persisted controller_identity.key
orbinvexa down --purge
```

Key `up` flags: `--create-channel`, `--channel-password <PW>`, `--no-channel-password`, `--session-ttl <SECS>`, `--max-peers <N>` (default `2`), `--chunk-size <BYTES>` (default `262144`), `-d`/`--detach`, `--foreground`, `--startup-timeout-secs <SECS>` (default `15`).

### Stateless Channel Creation (`create-channel`)

Allocates a channel directly without starting the local IPC daemon and prints `invite_key=orbx_...` (pass `--hold` to stay connected until Ctrl+C):

```bash
orbinvexa create-channel --max-peers 2 --session-ttl 3600 --hold
```

### Remote Execution (`exec`)

Runs a command on the target Node over a fresh Double Ratchet `Command` stream. Default `--shell` is `powershell`; valid values are `powershell`, `cmd`, `bash`, and `sh`.

```bash
orbinvexa --node build-win exec --shell powershell "Get-Process | Select-Object -First 5"
orbinvexa --node build-win exec --shell cmd "echo UTF-8 ok && ver"
orbinvexa --node build-linux exec --shell bash "cargo --version"
```

- On Windows targets, both `powershell` and `cmd` enforce UTF-8 output automatically (including on OEM `CP437`/`CP857` and headless hosts).
- `orbinvexa-node` strips all `ORBINVEXA_*` environment variables before spawning child shells.

### Remote Filesystem Operations (`ls`, `read`, `write`)

```bash
orbinvexa --node worker-01 ls /srv/work
orbinvexa --node worker-01 read /srv/work/config.yaml --offset 0 --max-bytes 65536
orbinvexa --node worker-01 write /srv/work/note.txt --content "hello"
orbinvexa --node worker-01 write /srv/work/app.bin --from-file ./local.bin
orbinvexa --node worker-01 write /srv/work/log.txt --content "line2\n" --append
```

If `orbinvexa-node` was started with `--root-dir <DIR>`, all `ls`, `read`, `write`, `push`, and `pull` paths are confined strictly inside that directory.

### Resumable File Transfer (`push`, `pull`)

Transfers execute on an isolated `FileTransfer` QUIC stream with automatic adaptive `lz4_flex` compression (for files `>= 64 KiB`, with 10% Adaptive Skip for already-compressed data), atomic `.orbx.part` staging, byte-offset resume, and full-file `BLAKE3` verification:

```bash
# Upload local file to remote Node
orbinvexa --node worker-01 push ./release.tar.gz ./release.tar.gz

# Download remote file to local machine
orbinvexa --node worker-01 pull ./artifacts/output.bin ./output.bin

# Disable adaptive LZ4 compression explicitly
orbinvexa --node worker-01 push --no-compress ./video.mp4 ./video.mp4
```

Pass `--no-daemon` on any command (`exec`, `ls`, `read`, `write`, `push`, `pull`) to bypass an active local daemon and open a one-shot direct QUIC session instead.

---

## 3. Local Daemon IPC Details

- **State file location (`daemon.json`):**
  - Precedence: `--state-file` → `ORBINVEXA_DAEMON_STATE` → OS runtime directory (`%LOCALAPPDATA%\orbinvexa\daemon.json` on Windows; `$XDG_RUNTIME_DIR/orbinvexa/daemon.json` or `~/.local/state/orbinvexa/daemon.json` on Unix).
- **Loopback security:**
  - Listener binds strictly to `127.0.0.1:0` (never `0.0.0.0`).
  - `daemon.json` is written atomically (`0600` + `O_NOFOLLOW` on Unix) and overwritten with `0x00` bytes on `down`.
  - Every IPC connection must pass a `<= 256 B` / `2s` constant-time 32-byte token handshake (`IpcPreAuth`) before `16 MiB` frame allocation, capped at `32` concurrent IPC requests.
  - `--node-pubkey` specified on a CLI command or in `orbin.yaml` is validated and forwarded inside every transparent IPC request.

---

## 4. Hub Interactive Admin Console

When `orbinvexa-hub` runs with an interactive stdin (or `docker attach`), operators can inspect and tune the live relay without dropping active QUIC sessions:

| Command | Action |
| :--- | :--- |
| `status` | Show bind address, active/max connections, auth/nickname policies, pressure level (`Green`/`Yellow`/`Red`), Express/Bulk streams, idle evictions, banned IPs, and channels |
| `kick <peer_id>` | Disconnect a peer immediately and remove it from its channel |
| `close-channel <channel_id>` | Disconnect all peers in a channel and close it immediately |
| `ban <ip>` / `unban <ip>` | Add or remove an IP from the live silent-drop blocklist |
| `set max_connections <n>` | Update `max_total_connections` lock-free at runtime |
| `set max_peers <n>` | Update `max_peers_per_channel` lock-free at runtime |
| `set rate_limit <cap> <refill>` | Update token-bucket capacity and refill rate live |
| `rebind <port>` | Bind a new QUIC UDP port and drain the previous endpoint gracefully |
| `reload` | Reload `orbin.yaml` / `.orbin` / `hub.toml` live without resetting active connections or TLS identity |
| `help` / `quit` | Print command help or shut down cleanly |

---

## 5. Agent & CI Automation (`--json` Mode)

Passing `--json` guarantees a **single-line, fixed-schema JSON object** on `stdout` for both successes and errors:

```json
{"ok":true,"exit_code":0,"stdout":"Linux worker-01 6.8.0\n","stderr":"","error_code":null,"duration_ms":42}
```

On failure, `ok` is `false` and `error_code` contains the structured protocol error name (such as `AuthFailed`, `PolicyViolation`, `FileLocked`, `PeerDisconnected`, or `ExecutionFailed`):

```json
{"ok":false,"exit_code":1,"stdout":"","stderr":"path '../secret.txt' escapes configured --root-dir","error_code":"PolicyViolation","duration_ms":11}
```

### Example Automation Pattern (Shell / Coding Agent)

```bash
# Start a short-lived detached daemon for a CI or agent session
orbinvexa --key "$ORBINVEXA_KEY" up -d --json

# Execute deterministic remote build & test commands
orbinvexa --node build-box --json exec --shell bash "cd /srv/repo && cargo test --workspace"
orbinvexa --node build-box --json pull /srv/repo/target/release/app ./dist/app

# Always tear down on exit
orbinvexa down --json
```
