# Phase 13A — `orbinvexa-hub` Security Hardening (`ORBX-03..06`)

## Modified Crate & Modules (`src/server/` — `shared/` and `client/` Unchanged)
- **`domain/config.rs` & `main.rs`:** Added global `max_channels` (default `1024`, `--max-channels` / `ORBINVEXA_MAX_CHANNELS`) and `pre_auth_timeout_secs` (default `10`, `--pre-auth-timeout-secs` / `ORBINVEXA_PRE_AUTH_TIMEOUT_SECS`) to `HubConfig` (CLI / Env / `orbin.yaml` / `hub.toml` + live `reload`).
- **`domain/peer.rs`:** Added `Peer.connected_at: Instant` for connection-age tracking.
- **`ports/rate_limiter.rs` & `adapters/rate_limiter.rs` & `adapters/quic/server.rs` (`ORBX-04`):**
  - Normalized IPv6 addresses to `/64` prefixes (zeroing the lower 64 bits while preserving IPv4-mapped IPv6 addresses) to prevent rate-limiter table exhaustion from a single `/64` subnet.
  - Added an atomic `5s` prune cooldown (`last_prune_ms`) and a hard `max_tracked_ips` cap to `prune_if_needed` (evicting the oldest `last_refill` entries and avoiding new bucket allocation while in cooldown).
  - Updated `QuicHubServer::handle_incoming` to enforce stateless `incoming.retry()` before allocating rate-limit buckets whenever the table is under capacity pressure (`is_under_capacity_pressure()`), while silently dropping banned IPs via read-only lookup.
- **`application/hub_service.rs` (`ORBX-03`, `ORBX-05`, `ORBX-06`):**
  - **`ORBX-03`:** Immediately rejects `channel_id.is_some()` at the entry of `handle_join_channel` with `ErrorCode::InvalidMessage`. Validates post-`Argon2id` `spawn_blocking` state atomically under synchronous `membership_lock` in both `handle_create_channel` and `handle_join_channel`, preventing orphan channels and ghost peers; returns `ErrorCode::RateLimited` when global `max_channels` is reached.
  - **`ORBX-05`:** `handle_control_msg_with_endpoint` updates `last_activity_epoch_ms` only for peers that have completed authentication and joined a channel (`channel_id.is_some()`). `sweep_idle_peers` unconditionally evicts unauthenticated peers exceeding `pre_auth_timeout` regardless of pressure, and prioritizes unauthenticated connections first under `Yellow`/`Red` load.
  - **`ORBX-06`:** Enforced `require_hub_auth` / `require_host_auth` at the entry of `CloseChannel` and `ReclaimChannelOwnership`; unauthorized attempts, nonexistent channels, non-membership, and wrong `owner_token` all return uniform `ErrorCode::AuthFailed` (`"invalid credentials"`) and trigger `record_auth_failure(remote_ip)`.

## Verification
- `cargo test --workspace`: **68 PASS / 0 FAIL / 0 warnings** (`16` existing + `5` new `ORBX-03..06` tests in `orbinvexa-hub` = 21 PASS); `0` `unwrap()`/`expect()` in production code.
