# Phase 14 (`v0.2`) — Docker Deployment Package and Release Polish

**Date:** 2026-12-26  
**Scope:** `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.env.example`, `orbin.example.yaml`, `LICENSE`, `SECURITY.md`, `.gitignore`, `src/client/core/src/config.rs`

## 1. Hardened Docker Deployment Package (`orbinvexa-hub`)
- **`.dockerignore`:** Excludes `.git`, hidden dotfiles, `documents`, `test`, `target`, `src/target`, `**/*.pdb`, `**/*.key`, `**/*.pem`, `**/daemon.json`, `.env`, `.env.*`, and `orbin.yaml` from the Docker build context.
- **`Dockerfile`:** Multi-stage build compiling only `orbinvexa-hub` on `rust:1-bookworm` (`cargo build --release --locked -p orbinvexa-hub --bin orbinvexa-hub`; uses `COPY src/ /build/src/` so the `server` branch builds cleanly without `src/client/`). The `debian:bookworm-slim` runtime stage installs only `ca-certificates`, runs as fixed non-root user `orbinvexa` (`10001:10001`), prepares `/etc/orbinvexa` (`0755`) and `/var/lib/orbinvexa/certs` (`0700`, `10001:10001`, compatible with `0600` + `O_NOFOLLOW`), and exposes `4433/udp`.
- **`docker-compose.yml` & `.env.example`:** Hardened with UDP `4433:4433/udp`, read-only `./orbin.yaml:/etc/orbinvexa/orbin.yaml:ro`, persistent `orbinvexa_certs:/var/lib/orbinvexa/certs`, `.env` / `${ORBINVEXA_HUB_PASSWORD:-}` injection, `read_only: true`, `tmpfs: [/tmp:noexec,nosuid,size=16m]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `pids_limit: 128`, `mem_limit: 256m`, and `restart: unless-stopped` (validated via `docker compose -f docker-compose.yml config`).

## 2. Unified `orbin.example.yaml` and Serde Configuration Fix
- **`orbin.example.yaml`:** Documents every v0.2 setting matching `HubFileConfig` (27 fields) and `ClientFileConfig` (22 fields) — including `max_channels`, `pre_auth_timeout_secs`, `master_grace_timeout_secs`, `max_channel_ttl_secs`, `strict_blind`, `node_pubkey`, `max_transfer_bytes`, `node_root_dir`, `node_ttl_secs`, and `node_idle_timeout_secs` — with `CHANGE_ME_STRONG_12_PLUS_CHARS` placeholders.
- **Serde Fix (`src/client/core/src/config.rs`):** Fixed unified `orbin.yaml` parsing where a top-level `hub:` mapping conflicted with flat `hub: Option<String>`; introduced `TopLevelHubField` (`Address(String) | Section(serde::de::IgnoredAny)`) and `TopLevelNodeField` (`Target(String) | Section(ClientFileConfig)`) for backward-compatible parsing without loading Hub secrets into client RAM (`cargo test --workspace`: **79/79 PASS**, 0 warnings).

## 3. Release Packaging and Branch Alignment
- Added `LICENSE` and `SECURITY.md` (`v0.2.x` support scope, private reporting via GitHub Security Advisories, Zero-Trust architecture summary, and OS privilege boundaries for `exec`).
- Defined strict branch boundaries: `Dockerfile`, `.dockerignore`, `docker-compose.yml`, and `.env.example` reside exclusively on `main` and `server`, while `orbin.example.yaml`, `LICENSE`, and `SECURITY.md` are maintained consistently across all three branches.
