# Phase 12 — `--release` Live Smoke Test Verification Report

## Build and Binary Sizes (Isolated Build Directory)
- **Command:** `cargo build --release --workspace --bins` (`113.43s` / `1m 53s`, **0 errors / 0 warnings**)
- **Sizes:** `orbinvexa-hub.exe` = `5.146 MB` (`5,395,456` B) | `orbinvexa.exe` = `4.453 MB` (`4,669,440` B) | `orbinvexa-node.exe` = `4.719 MB` (`4,948,480` B)

## Live Scenarios (Isolated Temporary Environment, 3/3 PASS)
- **Scenario A (Core Live Workflow):**
  - `orbinvexa up -d --create-channel` generated a v2 `orbx_` invite key without creating `controller_identity.key` on disk (`identity=ephemeral`, `session_ttl=3600s`).
  - `orbinvexa-node` reported `ttl=3600s | idle_timeout=900s` at startup; `exec` (`ORBINVEXA_SMOKE_OK`, `exit_code=0`) succeeded; the SAS code in `status` and Node terminal output matched identically (`633B-0127-EF7C`).
  - LZ4 `push`/`pull`: transferred a `2,139,000` B compressible file in `wire_bytes=9,108` (`compressed=true`, ~99.57% reduction) and a `524,288` B random file in `wire_bytes=524,288` (`compressed=false`, Adaptive Skip); SHA-256 digests matched byte-for-byte. After `orbinvexa down`, `daemon.json` was removed and the Node exited cleanly.
- **Scenario B (Zero-Trust Stolen `orbx_` Attack):** An unauthorized `orbinvexa.exe` joining a `--max-peers 4` channel using a stolen `orbx_` invite key was rejected by the Node during handshake (`AuthFailed` / `rejected unauthorized controller Ed25519 public key`); immediately afterward, Master-1 `exec` (`MASTER1_STILL_ALIVE`, `exit_code=0`) continued working uninterrupted.
- **Scenario C (Lifecycle Guardrails):**
  - Node with `--idle-timeout 3` and zero incoming commands cleanly self-terminated in **`3.11s`** (`idle_ms=3005`).
  - Under Hub `--master-grace-timeout-secs 2`, the Node exited in **`2.19s`** after `down --leave`; when the Master process was force-killed (`Stop-Process -Force`, without `CONNECTION_CLOSE`), the Node was automatically evicted after QUIC `30s` idle + `2s` grace = **`32.11s`**.
