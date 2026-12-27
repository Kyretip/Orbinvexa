# Roles, Daemon IPC & CLI Reference

Orbinvexa consists of three compiled executables built on top of three shared Rust crates (`proto`, `crypto`, `orbinvexa-client-core`), forming four operational roles at runtime.

---

## 1. The Four Runtime Roles

| Role | Binary | Purpose |
| :--- | :--- | :--- |
| **Blind Relay Hub** | `orbinvexa-hub` | Accepts pinned QUIC TLS 1.3 connections (`4433/udp` default; `443/udp` recommended on CGNAT/restrictive egress), enforces rate limits / auth / TTLs / Express-vs-Bulk QoS / `60s` stream inactivity cleanup, and forwards opaque E2E ciphertext streams between peers in the same channel. |
| **Target Execution Agent** | `orbinvexa-node` | Runs on the remote machine with zero OS service/autorun installation, connects outbound to the Hub (no auto-reconnect), requires a pinned Controller Ed25519 key by default, bounds 5-byte relay header reads (`5s`) and E2E handshakes (`5s`), fails closed immediately on post-auth AEAD tampering/replay, executes bounded UTF-8 shell commands, serves confined file ops (`--root-dir`), and handles `BLAKE3`-verified file transfers. |
| **Operator / Agent CLI** | `orbinvexa` | Thin command-line interface for creating channels, managing the local daemon, executing commands (`exec`), inspecting files (`ls`, `read`, `write`), and transferring files (`push`, `pull`). Outputs human text by default or compact single-line `--json`. |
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

Runs a command on the target Node over a Double Ratchet `Command` stream. Default `--shell` is `powershell`; valid values are `powershell`, `cmd`, `bash`, and `sh`.

```bash
# Default timeout (300s)
orbinvexa --node build-win exec --shell powershell "Get-Process | Select-Object -First 5"
orbinvexa --node build-win exec --shell cmd "echo UTF-8 ok && ver"
orbinvexa --node build-linux exec --shell bash "cargo --version"

# Explicit per-command timeout (60s)
orbinvexa --node build-linux exec --shell bash --timeout 60 "systemctl status nginx --no-pager"

# Unlimited timeout (--timeout 0) for long builds/migrations
orbinvexa --node build-linux exec --shell bash --timeout 0 "cargo build --release --workspace"
```

**`exec` runtime safeguards (`v0.2.1` hardening):**
- **Configurable timeout (`--timeout <SECS>`):** Defaults to `300` seconds (`5` minutes). Pass `--timeout 0` to disable the command deadline. On expiry, `orbinvexa-node` terminates the full child process tree and returns structured `ErrorCode::Timeout` (`error_code: "Timeout"` in `--json`).
- **Bidirectional `20s` encrypted `ExecHeartbeat`:** While a command is running, both `orbinvexa-node` and the Controller (`orbinvexa` / daemon) exchange encrypted `E2eMsg::ExecHeartbeat` frames every `20s`. This keeps both directions of Hub's `60s` blind-relay `STREAM_INACTIVITY_TIMEOUT` active during silent long-running commands (e.g., builds, package managers, backup scripts) and refreshes the Node's authenticated idle timer without leaking plaintext.
- **Process-tree cleanup on timeout or cancellation:** If a command exceeds `--timeout`, or if the operator cancels (`Ctrl+C` / closes the stream), `orbinvexa-node` terminates the entire child process tree rather than leaving orphan grandchildren behind — using `taskkill /F /T /PID` on Windows and a dedicated `process_group(0)` + `-pgid SIGKILL` on Unix (alongside `kill_on_drop(true)`).
- **Bounded output capture (`3 MiB/stream`, `6 MiB` combined):** `stdout` and `stderr` are read concurrently and each capped independently at `3 MiB` (`6 MiB` combined), guaranteeing encrypted `ExecResponse` frames stay safely under `MAX_E2E_FRAME_BYTES` (`8 MiB`). Excess bytes past `3 MiB` are continuously drained into a fixed `8 KiB` buffer so noisy child processes never deadlock on a full OS pipe, and a `[output truncated at ... bytes; total ... bytes]` marker is appended.
- **UTF-8 & environment hygiene:** On Windows targets, both `powershell` and `cmd` enforce UTF-8 output automatically (including on OEM `CP437`/`CP857` and headless hosts). `orbinvexa-node` strips all `ORBINVEXA_*` environment variables (case-insensitively) before spawning child shells.
- **OS privilege boundary:** Commands execute with the full privileges of the OS account running `orbinvexa-node`. `--root-dir` does **not** restrict `exec`.

### Remote Filesystem Operations (`ls`, `read`, `write`)

```bash
orbinvexa --node worker-01 ls /srv/work
orbinvexa --node worker-01 read /srv/work/config.yaml --offset 0 --max-bytes 65536
orbinvexa --node worker-01 write /srv/work/note.txt --content "hello"
orbinvexa --node worker-01 write /srv/work/app.bin --from-file ./local.bin
orbinvexa --node worker-01 write /srv/work/log.txt --content "line2\n" --append
```

If `orbinvexa-node` was started with `--root-dir <DIR>`, all `ls`, `read`, `write`, `push`, and `pull` paths are canonicalized and confined strictly inside that directory (blocking `../` traversals, out-of-root absolute paths, and escaping symlinks).

### Integrity-Verified File Transfer (`push`, `pull`)

Transfers execute on an isolated `FileTransfer` QUIC stream with automatic adaptive `lz4_flex` compression (for files `>= 64 KiB`, with 10% Adaptive Skip for already-compressed data), zip-bomb pre-decompression checks (`4 MiB` max chunk), `--max-transfer-bytes` enforcement (`16 GiB` default), atomic `.orbx.part` staging (`create_new` + Unix `O_NOFOLLOW`), and full-file `BLAKE3` verification before atomic rename:

```bash
# Upload local file to remote Node
orbinvexa --node worker-01 push ./config.tar.gz ./config.tar.gz

# Download remote file to local machine
orbinvexa --node worker-01 pull ./logs/service.log ./service.log

# Disable adaptive LZ4 compression explicitly
orbinvexa --node worker-01 push --no-compress ./recording.mp4 ./recording.mp4
```

> **Practical Transfer Scope:** `push` and `pull` are optimized for everyday and medium-sized files (configs, logs, scripts, patches, build artifacts). While byte-offset resume skips matching prefixes when a shorter file already exists at the final destination path, in-flight writes go strictly to a temporary `.orbx.part` file that is **deleted automatically on any network drop, abort, or `BLAKE3` mismatch** to guarantee atomic integrity. Consequently, an interrupted fresh transfer restarts from byte `0`, and transferring very large `4–10 GB` archives over unstable links is not recommended.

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

## 5. AI Agent & CI Automation (`--json` Mode)

Passing `--json` guarantees a **single-line, fixed-schema JSON object** on `stdout` for both successes and errors (notices/warnings are emitted to `stderr` so `stdout` stays machine-parseable):

```json
{"ok":true,"exit_code":0,"stdout":"Linux worker-01 6.8.0\n","stderr":"","error_code":null,"duration_ms":42}
```

On failure, `ok` is `false` and `error_code` contains the structured protocol error name (such as `AuthFailed`, `PolicyViolation`, `Timeout`, `FileLocked`, `PeerDisconnected`, or `ExecutionFailed`):

```json
{"ok":false,"exit_code":1,"stdout":"","stderr":"command timed out after 30s","error_code":"Timeout","duration_ms":30014}
```

### Example Multi-Step Diagnostic & Reporting Workflow

Orbinvexa provides the **encrypted execution and file-retrieval layer**. An external AI agent, automation script, or CI job invokes `orbinvexa --json` across multiple read-only or intervention steps and feeds the structured outputs into its own reasoning, approval gates, or external incident report:

```bash
# 1. Start a time-boxed detached session (or join an existing channel with --key)
orbinvexa --key "$ORBINVEXA_KEY" up -d --json

# 2. Verify connected target and inspect 64-bit SAS
orbinvexa status --json

# 3. Run bounded multi-step diagnostics (each returns one structured JSON line)
orbinvexa --node app-01 --json exec --shell bash --timeout 30 "uptime && free -m && df -h"
orbinvexa --node app-01 --json exec --shell bash --timeout 60 "journalctl -u app.service -n 200 --no-pager"
orbinvexa --node app-01 --json read /etc/app/config.yaml --offset 0 --max-bytes 65536
orbinvexa --node app-01 --json pull /var/log/app/error.log ./incident-error.log

# 4. Always tear down immediately when diagnostics finish
orbinvexa down --json
```
