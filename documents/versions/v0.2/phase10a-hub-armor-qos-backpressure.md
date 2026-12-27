# Phase 10A — Hub Armor, Autonomous Express/Bulk QoS, and DDoS/Backpressure Protection

## Added / Modified Crates and Modules
- **`proto` (`shared/proto`):** Added `ErrorCode::ServerBusy` (1009) and `ErrorCode::IdleEvicted` (1010); extended `ControlMsg::ServerCapabilities` with `#[serde(default)]` fields `idle_session_timeout_secs` and `evict_idle_under_pressure` plus backward-compatible wire decoding via `BincodeCodec::decode_control_compat`.
- **`orbinvexa-hub` (`server`):**
  - `adapters/quic/tls.rs`: Added `QuicTransportTuning` with defaults `keep_alive_interval = 10s`, `max_idle_timeout = 30s`, `stream_receive_window = 1 MiB`, `receive_window = 4 MiB`, `max_concurrent_bidi_streams = 64`, `max_concurrent_uni_streams = 32`.
  - `application/pressure.rs`: Zero-config, lock-free atomic `PressureController` (`Green`/`Yellow`/`Red`; 50 ms event-loop lag, Express write EMA, and capacity ratio sensors + GCRA/AIMD Bulk pacing).
  - `adapters/quic/server.rs`: Stateless QUIC `Retry` for unverified peers under `Yellow`/`Red` load; `relay_one_way` with fixed 32 KiB buffers promoting Express (`prio=10`) -> demoting to Bulk (`prio=-10`) after `256 KiB`, direct backpressure, and `60s` idle stream cleanup.
  - `application/hub_service.rs`: `ArcSwap<Semaphore>` gating `Argon2id` calls (`max_concurrent_kdf`, `1500 ms` timeout -> `ServerBusy`), lock-free `last_activity_epoch_ms` tracking, and `sweep_idle_peers` dead-connection eviction.
  - `domain/config.rs`, `domain/status.rs`, `main.rs`, `adapters/console/stdin.rs`: Optional `idle_session_timeout_secs`, `evict_idle_under_pressure`, `bulk_cap_mbps`, and `max_concurrent_kdf` config/CLI parameters plus expanded `HubStatusSnapshot`.
- **`orbinvexa-client-core` & `orbinvexa` CLI (`client`):** Matching `10s / 30s` + `1 MiB / 4 MiB` client/Node `TransportConfig`; transparent idle policy reporting in `ServerCapabilitiesInfo`, `DaemonStatusReport`, and `orbinvexa status`.

## Security and Verification Notes
- Blind-relay principle preserved: Express/Bulk classification relies exclusively on encrypted byte counters and never decrypts E2E traffic.
- `Argon2id` concurrency cap (`available_parallelism.clamp(1, 4).min(2)`) prevents KDF RAM/CPU DDoS without blocking active connections.
- `cargo test --workspace`: 44/44 tests PASS, 0 errors / 0 warnings (verified Express vs Bulk isolation, slow-receiver backpressure, KDF semaphore shield, idle eviction + `ServerCapabilities`, and legacy Serde/bincode compatibility).
