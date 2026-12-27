# Phase 13C — Final Client Security Patch (`ORBX-12` & `ORBX-13`)

**Date:** 2026-12-26 | **Scope:** `client/core` & `client/cli` only (`server/` and `shared/` untouched) | **Status:** v0.2 `RELEASE-READY`

## 1. `ORBX-12` (MEDIUM) — Transparent Active-Daemon IPC `--node-pubkey` Pin Forwarding
- `src/client/core/src/daemon/domain.rs`: Added `#[serde(default)] expected_node_key: Option<[u8; 32]>` to all peer-targeted `IpcCommand` variants (`Exec`, `FsList`, `FsRead`, `FsWrite`, `Pull`, `Push`).
- `src/client/cli/src/main.rs` & `daemon_cmd.rs`: Parses `--node-pubkey` / `ORBINVEXA_NODE_PUBKEY` / `orbin.yaml` (`node_pubkey`) during transparent daemon routing and forwards it in the IPC command; invalid hex fails closed immediately.
- `src/client/core/src/daemon/engine.rs`: Verifies both daemon-wide and per-command pins using `subtle::ConstantTimeEq` (`ct_eq`) inside `open_authenticated_stream_session`; any mismatch is rejected with `PolicyViolation` before any plaintext command or file payload is sent.

## 2. `ORBX-13` (LOW) — E2E `PeerProfile.nickname` Size & Table Capacity Caps
- `src/client/core/src/client.rs`: Defined `MAX_PEER_NICKNAME_LEN = 64` and `MAX_VERIFIED_NICKNAMES = 4096`; enforced UTF-8 byte/character length limits and disallowed control characters via `validate_peer_nickname` (`PolicyViolation`).
- `src/client/core/src/daemon/engine.rs`: Added a hard `4096`-entry cap to `verified_nicknames` and `shadowing_violations` in `PeerRegistryState::record_verified_nickname`, returning `PolicyViolation` without further memory growth once full.

## 3. Verification
- `cargo test --workspace`: **79 PASS** (`0` errors / `0` warnings, `0` production `unwrap`/`expect`), adding tests `orbx12_daemon_ipc_expected_node_key_accepts_match_and_rejects_mismatch` and `orbx13_peer_nickname_length_control_and_verified_table_cap_enforced`.
