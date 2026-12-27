# Phase 13 — `--release` Live Smoke Test Verification Report (13A + 13B Hardening)

## Build and Binary Sizes (Isolated Build Directory)
- **Command:** `cargo build --release --workspace --bins` (`138.58s` / `2m 18.58s` cold build; workspace crate re-verification `1m 32s`, **0 errors / 0 warnings**)
- **Sizes:** `orbinvexa-hub.exe` = `5.201 MB` (`5,453,312` B) | `orbinvexa.exe` = `4.513 MB` (`4,731,904` B) | `orbinvexa-node.exe` = `4.807 MB` (`5,040,640` B)

## Live Scenarios (Isolated Temporary Environment, 3/3 PASS)
- **Scenario A (64-Bit Canonical SAS, HKDF `e2e_psk`, `ORBINVEXA_*` Env Scrubbing, and Atomic Transfer):**
  - Started `orbinvexa-hub` on localhost UDP with a 17-character `--hub-password` (`host_auth=true | hub_auth=true`, `nickname_policy=blind`).
  - `orbinvexa up -d --create-channel` generated a v2 `orbx_` key (`235` chars, `identity=ephemeral`, `session_ttl=3600s`) with no `controller_identity.key` written to disk.
  - Started `orbinvexa-node` with `ORBINVEXA_KEY` + `ORBINVEXA_HUB_PASSWORD` in process env, `--root-dir` (`sandbox`), and `--max-transfer-bytes 1048576` (`1 MiB`); `exec` (`SMOKE13_EXEC_OK`, `exit_code=0`) succeeded.
  - The **64-bit SAS** (16 hex chars + 3 hyphens) matched identically between `status` and Node stdout/stderr logs (`8760-5848-1FA8-ECB7`).
  - **`ORBX-10` Env Hygiene:** `exec --shell cmd "set ORBINVEXA 2>nul || echo NO_ORBINVEXA_ENV"` output `NO_ORBINVEXA_ENV`; no secret `ORBINVEXA_*` variables leaked into the child shell.
  - **`ORBX-08` Atomic Transfer:** After `push`/`pull` of a `262,144` B file (`blake3=19a222735428217ab46a3bc2e6fb153fc0613e82303a608a6567fb1506ae157d`, `verified=true`), local/sandbox/downloaded SHA-256 digests matched (`6C3CA2D62B260323B0787D3026DDFB5F42772CA92E973FB5978E24679A600D73`), with zero leftover `.orbx.part` files.
- **Scenario B (`--root-dir` Escape Prevention & `--max-transfer-bytes` Cap):**
  - `push` attempts targeting both relative (`..\escape_test.txt`) and absolute paths outside the sandbox were rejected with `PolicyViolation` (`exit_code=1`); no target files were created on disk.
  - A `1.5 MiB` (`1,572,864` B) `push` attempt was rejected with `PayloadTooLarge` (`exceeds max_transfer_bytes limit (1048576 bytes)`); no target file or `.orbx.part` residue remained in the sandbox.
- **Scenario C (`--node-pubkey` Pinning & Clean Shutdown):**
  - A standalone `exec --no-daemon` call with a mismatched 64-hex `--node-pubkey` was rejected by the Controller with `PolicyViolation: possible Hub MITM detected: peer peer#2 presented a different Node Ed25519 identity key` (`exit_code=1`).
  - `orbinvexa down` completed cleanly (`daemon=stopped ... channel=closed`); `daemon.json` was removed and the Node exited cleanly (`exit_code=0`).
