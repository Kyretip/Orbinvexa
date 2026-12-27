# Phase 12 — Session Lifecycle, Mandatory TTL Lock, Default Foreground Mode, and Ephemeral Identity

## Added / Modified Crates and Modules
- **`shared/proto` (`control.rs`):** Appended `CreateChannelV2`, `ChannelCreatedV2`, `CloseChannel`, `ChannelClosed`, `ReclaimChannelOwnership`, and `OwnershipReclaimed` to `ControlMsg` while preserving existing bincode variant indices; `owner_token` is redacted in all `Debug` output.
- **`orbinvexa-hub` (`domain/channel.rs`, `domain/config.rs`, `application/hub_service.rs`, `adapters/quic/server.rs`, `main.rs`):**
  - Channel ownership: Hub generates a 32-byte random `owner_token` on channel creation, retaining only its `BLAKE3` digest (`owner_token_hash`, zeroized on `Drop`) and `owner_peer_id` in RAM; `CloseChannel` and `ReclaimChannelOwnership` verify tokens in constant time (`ConstantTimeEq`) and reject unauthorized attempts with `ErrorCode::PermissionDenied`.
  - Mandatory TTL & Master Grace Reaper (`200ms` sweep): Added `default_channel_ttl_secs` (`3600`), `max_channel_ttl_secs` (`86400`; `0` = unlimited opt-in), `master_grace_timeout_secs` (`180`; `0` = immediate close), and `require_channel_password` (`false`). Preserves the 0-peer eviction rule; on TTL or Master grace expiration, the channel and its Argon2id password hash are wiped from RAM and all peers are disconnected.
- **`orbinvexa-node` (`client/node/src/main.rs`, `runtime.rs`, `client/core/src/config.rs`):**
  - Local self-protection timers: Added `--ttl` (`node_ttl_secs`, default `3600s`) and `--idle-timeout` (`node_idle_timeout_secs`, default `900s`); passing `0` emits an explicit `[SECURITY WARNING]` to `stderr`.
- **`orbinvexa-client-core` & `orbinvexa` CLI (`identity_store.rs`, `client.rs`, `daemon/`, `cli/src/main.rs`, `daemon_cmd.rs`):**
  - `orbinvexa up` now runs in the foreground by default (Docker `SIGINT`/`SIGTERM` friendly); background mode is opt-in via `-d` / `--detach` (`--foreground` remains accepted).
  - Default Controller Ed25519 identity is now RAM-only **ephemeral** (`generate_ephemeral_identity_key`, zero disk footprint); persistence is opt-in via `--persist-identity` or `--identity-key <path>`.
  - `orbinvexa down` sends `CloseChannel` to the Hub by default; `--leave` disconnects while leaving the channel open, and `--purge` overwrites any persistent `.key` file with `0x00` before deleting it. Added `--no-channel-password` and `--session-ttl <secs>`.

## Verification
- `cargo test --workspace`: 63/63 tests PASS, 0 errors / 0 warnings (verified `CloseChannel` authorization/immediate teardown, Master grace + reclaim + 0-peer rule, Hub TTL clamping + automatic expiry + `require_channel_password`, Node `--ttl`/`--idle-timeout`, ephemeral/purge/`down --leave`, and legacy `ControlMsg` bincode compatibility).
