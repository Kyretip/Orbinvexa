//! Autonomous, zero-configuration, lock-free traffic pressure controller (`PressureController`).
//!
//! Continuously observes three lightweight signals without requiring bandwidth or CPU configuration:
//! 1. Tokio event-loop wakeup lag (periodic 50 ms probe).
//! 2. Express-lane QUIC `write_all` latency (EMA).
//! 3. Connection capacity ratio (`active_connections / max_total_connections`) and active bulk streams.
//!
//! Produces a three-state [`PressureLevel`] (`Green`, `Yellow`, `Red`) driving:
//! - QUIC stateless `Retry` activation under `Yellow` / `Red` load.
//! - Lock-free AIMD + optional `bulk_cap_mbps` pacing strictly for Bulk streams (zero overhead in
//!   `Green` + uncapped mode; Express streams are NEVER throttled).
//! - Idle session eviction trigger under `Red` / 90%+ capacity pressure.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::watch;

use crate::domain::PressureLevel;

/// Periodic sleep interval for the event-loop lag sensor.
pub const LOOP_LAG_PROBE_INTERVAL: Duration = Duration::from_millis(50);

/// Initial AIMD Bulk rate ceiling when transitioning out of uncapped `Green` (32 MiB/s).
const AIMD_INITIAL_RATE_BPS: u64 = 32 * 1024 * 1024;
/// Upper bound for AIMD recovery in `Green` (128 MiB/s).
const AIMD_MAX_RATE_BPS: u64 = 128 * 1024 * 1024;
/// Minimum floor for AIMD Bulk rate under `Yellow` pressure (1 MiB/s).
const AIMD_YELLOW_FLOOR_BPS: u64 = 1024 * 1024;
/// Minimum floor for AIMD Bulk rate under `Red` pressure (256 KiB/s).
const AIMD_RED_FLOOR_BPS: u64 = 256 * 1024;
/// Additive increase step per healthy 50 ms tick during recovery (+1 MiB/s).
const AIMD_ADDITIVE_STEP_BPS: u64 = 1024 * 1024;
/// Maximum pacing delay cap per single chunk to avoid multi-second stall artifacts.
const MAX_PACE_DELAY_NS: u64 = 1_000_000_000;

/// Bytes per second equivalent of 1 Mbps (decimal megabits/sec = 125,000 B/s).
const BYTES_PER_SEC_PER_MBPS: f64 = 125_000.0;

#[inline]
fn level_to_u8(level: PressureLevel) -> u8 {
    match level {
        PressureLevel::Green => 0,
        PressureLevel::Yellow => 1,
        PressureLevel::Red => 2,
    }
}

#[inline]
fn u8_to_level(raw: u8) -> PressureLevel {
    match raw {
        0 => PressureLevel::Green,
        1 => PressureLevel::Yellow,
        _ => PressureLevel::Red,
    }
}

#[inline]
fn mbps_to_bytes_per_sec(mbps: Option<f64>) -> u64 {
    match mbps {
        Some(v) if v.is_finite() && v > 0.0 => (v * BYTES_PER_SEC_PER_MBPS).max(1024.0) as u64,
        _ => 0,
    }
}

/// Lock-free autonomous pressure and Bulk-lane AIMD pacing controller.
pub struct PressureController {
    epoch: Instant,
    level: AtomicU8,
    forced_min_level: AtomicU8,
    loop_lag_ema_us: AtomicU64,
    express_write_ema_us: AtomicU64,
    active_connections: AtomicUsize,
    max_total_connections: AtomicUsize,
    active_express_streams: AtomicUsize,
    active_bulk_streams: AtomicUsize,
    evicted_idle_connections: AtomicU64,
    bulk_cap_bytes_per_sec: AtomicU64,
    aimd_bulk_rate_bps: AtomicU64,
    bulk_next_send_ns: AtomicU64,
}

impl PressureController {
    /// Creates a new lock-free [`PressureController`].
    pub fn new(max_total_connections: usize, bulk_cap_mbps: Option<f64>) -> Self {
        Self {
            epoch: Instant::now(),
            level: AtomicU8::new(level_to_u8(PressureLevel::Green)),
            forced_min_level: AtomicU8::new(level_to_u8(PressureLevel::Green)),
            loop_lag_ema_us: AtomicU64::new(0),
            express_write_ema_us: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            max_total_connections: AtomicUsize::new(max_total_connections.max(1)),
            active_express_streams: AtomicUsize::new(0),
            active_bulk_streams: AtomicUsize::new(0),
            evicted_idle_connections: AtomicU64::new(0),
            bulk_cap_bytes_per_sec: AtomicU64::new(mbps_to_bytes_per_sec(bulk_cap_mbps)),
            aimd_bulk_rate_bps: AtomicU64::new(AIMD_INITIAL_RATE_BPS),
            bulk_next_send_ns: AtomicU64::new(0),
        }
    }

    /// Returns the current computed [`PressureLevel`].
    #[inline]
    pub fn level(&self) -> PressureLevel {
        u8_to_level(self.level.load(Ordering::Relaxed))
    }

    /// Returns `true` when incoming unvalidated QUIC packets should trigger stateless `Retry`.
    /// Zero extra RTT under `Green`; active under `Yellow` and `Red`.
    #[inline]
    pub fn should_require_retry(&self) -> bool {
        self.level() != PressureLevel::Green
    }

    /// Returns `true` under critical load (`Red` or `>= 90%` connection capacity).
    #[inline]
    pub fn is_critical_pressure(&self) -> bool {
        self.level() == PressureLevel::Red || self.capacity_ratio_pct() >= 90
    }

    /// Returns integer connection capacity utilization percentage `[0..=100+]`.
    #[inline]
    pub fn capacity_ratio_pct(&self) -> usize {
        let active = self.active_connections.load(Ordering::Relaxed);
        let max = self.max_total_connections.load(Ordering::Relaxed).max(1);
        active.saturating_mul(100) / max
    }

    /// Updates active/max connection counts and refreshes pressure level.
    pub fn set_connection_counts(&self, active: usize, max: usize) {
        self.active_connections.store(active, Ordering::Relaxed);
        self.max_total_connections
            .store(max.max(1), Ordering::Relaxed);
        self.recompute_level();
    }

    /// Updates `max_total_connections` ceiling lock-free.
    pub fn set_max_total_connections(&self, max: usize) {
        self.max_total_connections
            .store(max.max(1), Ordering::Relaxed);
        self.recompute_level();
    }

    /// Updates optional aggregate Bulk cap (`None` = unlimited in `Green`).
    pub fn set_bulk_cap_mbps(&self, bulk_cap_mbps: Option<f64>) {
        self.bulk_cap_bytes_per_sec
            .store(mbps_to_bytes_per_sec(bulk_cap_mbps), Ordering::Relaxed);
    }

    /// Sets a minimum floor pressure level (primarily for deterministic stress/eviction testing).
    pub fn set_forced_min_level(&self, min_level: PressureLevel) {
        self.forced_min_level
            .store(level_to_u8(min_level), Ordering::Relaxed);
        self.recompute_level();
        if min_level != PressureLevel::Green {
            self.step_aimd(min_level);
        }
    }

    /// Records a single Express-lane QUIC `write_all` latency sample (EMA).
    #[inline]
    pub fn record_express_write_latency(&self, latency: Duration) {
        let sample_us = latency.as_micros().min(u64::MAX as u128) as u64;
        let prev = self.express_write_ema_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample_us
        } else {
            (prev.saturating_mul(3).saturating_add(sample_us)) / 4
        };
        self.express_write_ema_us.store(next, Ordering::Relaxed);
        self.recompute_level();
    }

    /// Records one 50 ms event-loop lag probe sample, recomputes pressure, and adjusts AIMD pacing.
    pub fn on_monitor_tick(&self, lag: Duration) {
        let sample_us = lag.as_micros().min(u64::MAX as u128) as u64;
        let prev = self.loop_lag_ema_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample_us
        } else {
            (prev.saturating_mul(3).saturating_add(sample_us)) / 4
        };
        self.loop_lag_ema_us.store(next, Ordering::Relaxed);

        // Decay Express write latency EMA gently when no Express writes occurred recently.
        let exp_prev = self.express_write_ema_us.load(Ordering::Relaxed);
        if exp_prev > 0 {
            self.express_write_ema_us
                .store((exp_prev.saturating_mul(7)) / 8, Ordering::Relaxed);
        }

        let level = self.recompute_level();
        self.step_aimd(level);
    }

    /// Spawns the lightweight background event-loop lag monitor until `shutdown_rx` becomes `true`.
    pub fn spawn_loop_lag_monitor(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let ctrl = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let before = Instant::now();
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(LOOP_LAG_PROBE_INTERVAL) => {
                        let lag = before.elapsed().saturating_sub(LOOP_LAG_PROBE_INTERVAL);
                        ctrl.on_monitor_tick(lag);
                    }
                }
            }
        })
    }

    /// Returns the pacing sleep delay for a Bulk chunk of `chunk_bytes`.
    ///
    /// - Under `Green` with no `bulk_cap_mbps`, returns `Duration::ZERO` immediately (zero brake).
    /// - Under `Yellow`/`Red` or with `bulk_cap_mbps`, enforces lock-free aggregate GCRA pacing
    ///   across all concurrent Bulk streams while never affecting Express streams.
    #[inline]
    pub fn pace_bulk_delay(&self, chunk_bytes: usize) -> Duration {
        let level = self.level();
        let cap_bps = self.bulk_cap_bytes_per_sec.load(Ordering::Relaxed);

        if level == PressureLevel::Green && cap_bps == 0 {
            return Duration::ZERO;
        }

        let effective_bps = match (level, cap_bps) {
            (PressureLevel::Green, cap) => cap,
            (_, 0) => self.aimd_bulk_rate_bps.load(Ordering::Relaxed).max(AIMD_RED_FLOOR_BPS),
            (_, cap) => cap.min(
                self.aimd_bulk_rate_bps
                    .load(Ordering::Relaxed)
                    .max(AIMD_RED_FLOOR_BPS),
            ),
        };

        let chunk_ns = ((chunk_bytes.max(1) as u128)
            .saturating_mul(1_000_000_000u128)
            / (effective_bps.max(1) as u128))
            .min(MAX_PACE_DELAY_NS as u128) as u64;

        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;

        // Lock-free GCRA slot reservation via CAS loop.
        loop {
            let prev = self.bulk_next_send_ns.load(Ordering::Relaxed);
            let scheduled = prev.max(now_ns);
            let wait_ns = scheduled.saturating_sub(now_ns).min(MAX_PACE_DELAY_NS);
            let clamped_scheduled = now_ns.saturating_add(wait_ns);
            let next_slot = clamped_scheduled.saturating_add(chunk_ns);

            if self
                .bulk_next_send_ns
                .compare_exchange_weak(prev, next_slot, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Duration::from_nanos(wait_ns);
            }
        }
    }

    /// Registers a new stream starting in the Express lane and returns an RAII tracking guard.
    pub fn track_express_stream(self: &Arc<Self>) -> StreamLaneGuard {
        self.active_express_streams.fetch_add(1, Ordering::Relaxed);
        StreamLaneGuard {
            controller: Arc::clone(self),
            is_bulk: false,
        }
    }

    /// Active streams currently classified in the Express lane (`< 256 KiB`).
    #[inline]
    pub fn active_express_streams(&self) -> usize {
        self.active_express_streams.load(Ordering::Relaxed)
    }

    /// Active streams currently classified in the Bulk lane (`>= 256 KiB`).
    #[inline]
    pub fn active_bulk_streams(&self) -> usize {
        self.active_bulk_streams.load(Ordering::Relaxed)
    }

    /// Increments the cumulative count of idle-evicted peer connections.
    #[inline]
    pub fn inc_evicted_idle_connections(&self) {
        self.evicted_idle_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns total connections evicted due to idle timeout or critical pressure.
    #[inline]
    pub fn evicted_idle_connections(&self) -> u64 {
        self.evicted_idle_connections.load(Ordering::Relaxed)
    }

    fn recompute_level(&self) -> PressureLevel {
        let conn_pct = self.capacity_ratio_pct();
        let lag_ms = self.loop_lag_ema_us.load(Ordering::Relaxed) / 1000;
        let express_ms = self.express_write_ema_us.load(Ordering::Relaxed) / 1000;
        let bulk_streams = self.active_bulk_streams.load(Ordering::Relaxed);
        let forced = u8_to_level(self.forced_min_level.load(Ordering::Relaxed));

        let sensed = if conn_pct >= 90 || lag_ms >= 40 || express_ms >= 50 {
            PressureLevel::Red
        } else if conn_pct >= 75
            || lag_ms >= 15
            || express_ms >= 15
            || (bulk_streams >= 8 && conn_pct >= 50)
        {
            PressureLevel::Yellow
        } else {
            PressureLevel::Green
        };

        let effective = sensed.max(forced);
        self.level.store(level_to_u8(effective), Ordering::Relaxed);
        effective
    }

    fn step_aimd(&self, level: PressureLevel) {
        let current = self.aimd_bulk_rate_bps.load(Ordering::Relaxed);
        let next = match level {
            // Fast multiplicative decrease on critical pressure
            PressureLevel::Red => (current / 2).max(AIMD_RED_FLOOR_BPS),
            // Gentle multiplicative decrease on early congestion
            PressureLevel::Yellow => ((current.saturating_mul(3)) / 4).max(AIMD_YELLOW_FLOOR_BPS),
            // Slow additive recovery once healthy
            PressureLevel::Green => current
                .saturating_add(AIMD_ADDITIVE_STEP_BPS)
                .min(AIMD_MAX_RATE_BPS),
        };
        self.aimd_bulk_rate_bps.store(next, Ordering::Relaxed);
    }
}

/// RAII guard tracking an active relay stream's lane (`Express` -> `Bulk`) with guaranteed cleanup.
pub struct StreamLaneGuard {
    controller: Arc<PressureController>,
    is_bulk: bool,
}

impl StreamLaneGuard {
    /// Transitions this stream from Express to Bulk atomically (idempotent).
    pub fn demote_to_bulk(&mut self) {
        if !self.is_bulk {
            self.is_bulk = true;
            self.controller
                .active_express_streams
                .fetch_sub(1, Ordering::Relaxed);
            self.controller
                .active_bulk_streams
                .fetch_add(1, Ordering::Relaxed);
            self.controller.recompute_level();
        }
    }
}

impl Drop for StreamLaneGuard {
    fn drop(&mut self) {
        if self.is_bulk {
            self.controller
                .active_bulk_streams
                .fetch_sub(1, Ordering::Relaxed);
        } else {
            self.controller
                .active_express_streams
                .fetch_sub(1, Ordering::Relaxed);
        }
        self.controller.recompute_level();
    }
}
