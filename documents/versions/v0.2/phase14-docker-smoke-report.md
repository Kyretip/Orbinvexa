# Phase 14 (`v0.2`) — Live Docker Verification and 3-Branch Build Report

**Date:** 2026-12-26 | **Docker Engine:** `26.1.4` | **Test Environment:** Isolated temporary verification directory

## 1. Three-Branch (`main`, `server`, `client`) Offline Workspace Verification
- `cargo check --offline --workspace` passed with **0 errors / 0 warnings** across all three branches (`main`, `server`, and `client`).

## 2. Platform Fixes Identified and Resolved
- **`src/server/Cargo.toml` + `src/Cargo.lock`:** Added `[target.'cfg(unix)'.dependencies] libc.workspace = true` for `server/src/adapters/quic/tls.rs` (`#[cfg(unix)]` `libc::O_NOFOLLOW`) required during Linux container builds, and verified `cargo test --offline --workspace` (**PASS** across all unit and integration suites: `21` hub, `7` node, `12` proto, plus client and crypto tests).
- **`docker-compose.yml`:** Pinned container-internal `ORBINVEXA_BIND_PORT: "4433"` under `environment:` so overriding the host port (`ORBINVEXA_BIND_PORT`) in `.env` never shifts the container's internal listening port.

## 3. Live Docker Verification Results
- **Scenario A (`main` Compose + Container Hardening + TLS Pin Persistence):**
  - Image size: **`89.1 MB`** (`89,058,949` B).
  - Container inspection (`docker inspect`): `Status=running`, `RestartCount=0`, `User=10001:10001`, `ReadonlyRootfs=true`, `CapDrop=[ALL]`, `SecurityOpt=[no-new-privileges:true]`, UDP `4433/udp` port mapping active.
  - Runtime logs & permissions: `Listen Addr : 0.0.0.0:4433`, `/var/lib/orbinvexa/certs/hub-key.pem` mode `-rw-------` (`0600`, `orbinvexa:orbinvexa`), zero `permission denied` or `read-only file system` errors.
  - Restart persistence (`down` -> `up -d`): `TLS SHA-256` (`00:24:7B:0B:D7:35:10:F1:85:75:96:35:52:0A:75:B7:2A:B1:DE:6D:23:BD:A4:0C:63:D0:10:62:85:03:B0:BE`) and `TLS BLAKE3` (`cbd081307ee98b4dfcf64f890bf0720002441cb0340096264a369ce58ed8f4ef`) fingerprints **matched identically** across restarts.
- **Scenario B (Standalone `server`-Branch `docker build`):** Built the `orbinvexa-hub` image cleanly from the server-only source tree without `src/client/` (**`89.1 MB`** / `89,058,949` B).
- **Environment Cleanup:** Removed all temporary test containers, volumes, and images after verification, leaving zero build artifacts in the working tree.
