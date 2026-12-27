# Phase 9 (`v0.2.0`) — `orbinvexa daemon` (Persistent Background Client, Secure Local IPC, and Zero-Handshake Parallel Multiplexing)

**Date:** 2026-12-21  
**Scope:** `src/client/core/src/daemon/` (`domain.rs`, `state.rs`, `ipc.rs`, `engine.rs`, `mod.rs`), `src/client/cli/src/daemon_cmd.rs`, `src/client/cli/src/main.rs`, `.gitignore`

## 1. Single-Binary Architecture and Secure Local Loopback IPC
- No extra `.exe` introduced; the background daemon engine is integrated directly into `orbinvexa.exe` (`up`, `status`, `down`, `up --foreground`, and internal hidden `__daemon-serve`).
- **Loopback Lock:** The daemon listens exclusively on `127.0.0.1:0` (OS-assigned local port, `TCP_NODELAY`) and never binds to external network interfaces.
- **32-Byte Constant-Time IPC Token:** Each startup generates a 32-byte (64-hex) `IpcAuthToken` via `OsRng` (`ZeroizeOnDrop`); all local requests are verified with `subtle::ConstantTimeEq` and rejected with `ErrorCode::AuthFailed` on mismatch.
- **`daemon.json` and Stale Recovery:** Stores `pid`, `addr`, `ipc_token`, `hub`, `channel_id`, `nickname_policy`, and `started_at_ms` (Windows: `%LOCALAPPDATA%\orbinvexa\daemon.json`, Unix: `$XDG_RUNTIME_DIR/orbinvexa/daemon.json` or `~/.local/state/orbinvexa/daemon.json` `0600`; overridable via `--state-file` / `ORBINVEXA_DAEMON_STATE`). Dead PIDs or closed ports trigger automatic stale `daemon.json` cleanup.
- **Windows Pipe Inheritance Protection:** Detached startup (`CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`) clears `HANDLE_FLAG_INHERIT` on parent `stdin`/`stdout`/`stderr` handles, eliminating PowerShell/agent capture pipe stalls; secret passwords/tokens are passed via environment variables instead of `argv`.

## 2. Single Persistent QUIC Connection and Race-Free Parallel Multiplexing
- Keeps a **single persistent QUIC connection** and active channel open to the Hub while running (eliminating `--hold`).
- `orbinvexa up --create-channel` opens a new channel, stays connected, and prints `channel_id` + ready-to-use `invite_key=orbx_...`; `orbinvexa up --key "orbx_..."` joins an existing channel.
- **Live Node & Zero-Trust Nickname Cache:** Tracks `PeerJoined` / `PeerDisconnected` events live on Stream 0; in `blind` mode, Node nicknames are decrypted via E2E Double Ratchet `PeerProfile` and cached solely in local RAM (0 Hub leakage).
- **Parallel Stream Multiplexing:** Every concurrent `exec` / `ls` / `read` / `write` / `pull` / `push` request opens its own isolated QUIC stream and 1-RTT X25519 + Double Ratchet session over the existing QUIC connection (zero repeated TLS/Argon2id/JoinChannel handshakes, zero Hub rate-limit churn, zero ratchet lock/race contention).

## 3. Transparent Automatic CLI Routing and Backward Compatibility
- Unless `--no-daemon` is specified, when an active `daemon.json` is present, `exec`, `ls`, `read`, `write`, `pull`, and `push` automatically route through the daemon without requiring connection flags (e.g., `orbinvexa exec --node worker-01 "whoami"`).
- When no daemon is active or `--no-daemon` is passed, classic stateless direct QUIC mode remains 100% backward-compatible; the fixed 6-field `--json` contract is preserved across all new commands.

## 4. Verification, Release Benchmark, and Binary Sizes
- `cargo test --workspace`: **38/38 tests passed (0 errors / 0 warnings)**.
- **Live Release Benchmark (`wall_ms` — including CLI process spawn + E2E + `cmd.exe`):**
  - **Daemon `exec` (20x, `--node worker-01`):** `min 45 ms` · **`p50 58 ms`** · `avg 58.95 ms` · **`p95 67 ms`** · `max 91 ms`
  - **Stateless `exec` (10x, Argon2id password-protected channel):** `min 128 ms` · **`p50 142 ms`** · `avg 140.4 ms` · **`p95 148 ms`** · `max 149 ms` (**~2.45x speedup**, zero rate-limit consumption)
  - **15x Concurrent Parallel Agent Burst (`orbinvexa.exe exec`):** **15/15 PASS** (`total 1206 ms`, 0 rate-limit errors, 0 crypto/ordering errors)
- **Release Binary Sizes (3 binaries, no extra `.exe`):** `orbinvexa-hub.exe`: **4.91 MB**, `orbinvexa-node.exe`: **4.49 MB**, `orbinvexa.exe`: **4.15 MB**.
