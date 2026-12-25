//! IP-based Token Bucket rate-limiter with graduated throttling, silent drop,
//! live manual IP blocklist (`ban` / `unban`), and hot-reload.

use arc_swap::ArcSwap;
use dashmap::DashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::domain::HubConfig;
use crate::domain::config::{
    DEFAULT_RATE_LIMIT_BAN_SECS, DEFAULT_RATE_LIMIT_CAPACITY, DEFAULT_RATE_LIMIT_MAX_AUTH_STRIKES,
    DEFAULT_RATE_LIMIT_REFILL_PER_SEC,
};
use crate::error::HubError;
use crate::ports::{RateLimitDecision, RateLimiterPort};

/// Minimum cooldown between full `DashMap` prune sweeps (5 seconds) to prevent O(N^2) shard-lock storms.
const PRUNE_COOLDOWN_MS: u64 = 5_000;

/// Sentinel value indicating no prune sweep has occurred yet.
const NEVER_PRUNED: u64 = u64::MAX;

/// Normalizes an [`IpAddr`] into its rate-limiter bucket key:
/// - IPv4 addresses remain `/32`.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) normalize to their IPv4 address.
/// - Native IPv6 addresses are masked to their `/64` prefix (lower 64 bits zeroed) so a single
///   `/64` allocation cannot flood the bucket table with distinct host identifiers.
#[inline]
pub fn normalize_ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let prefix_bits = u128::from(v6) & !u128::from(u64::MAX);
                IpAddr::V6(Ipv6Addr::from(prefix_bits))
            }
        }
    }
}

/// Tunable parameters for [`TokenBucketRateLimiter`].
#[derive(Debug, Clone, Copy)]
pub struct RateLimiterConfig {
    /// Maximum burst tokens per IP.
    pub capacity: f64,
    /// Tokens refilled per second per IP.
    pub refill_per_sec: f64,
    /// Number of auth failures before silently dropping the IP.
    pub max_auth_strikes: u32,
    /// Base tarpit delay applied when slowing down an offending IP.
    pub base_delay: Duration,
    /// Duration an IP stays in silent-drop state once the limit is breached.
    pub ban_duration: Duration,
    /// Maximum tracked IP entries before pruning stale buckets.
    pub max_tracked_ips: usize,
}

impl Default for RateLimiterConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_RATE_LIMIT_CAPACITY,
            refill_per_sec: DEFAULT_RATE_LIMIT_REFILL_PER_SEC,
            max_auth_strikes: DEFAULT_RATE_LIMIT_MAX_AUTH_STRIKES,
            base_delay: Duration::from_millis(250),
            ban_duration: Duration::from_secs(DEFAULT_RATE_LIMIT_BAN_SECS),
            max_tracked_ips: 16_384,
        }
    }
}

impl RateLimiterConfig {
    /// Constructs a [`RateLimiterConfig`] from the active [`HubConfig`].
    pub fn from_hub_config(hub_cfg: &HubConfig) -> Self {
        Self {
            capacity: hub_cfg.rate_limit_capacity,
            refill_per_sec: hub_cfg.rate_limit_refill_per_sec,
            max_auth_strikes: hub_cfg.rate_limit_max_auth_strikes,
            ban_duration: Duration::from_secs(hub_cfg.rate_limit_ban_secs),
            ..Self::default()
        }
    }
}

struct IpBucket {
    tokens: f64,
    last_refill: Instant,
    auth_strikes: u32,
    spam_strikes: u32,
    banned_until: Option<Instant>,
}

impl IpBucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
            auth_strikes: 0,
            spam_strikes: 0,
            banned_until: None,
        }
    }

    fn refill(&mut self, cfg: &RateLimiterConfig, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * cfg.refill_per_sec).min(cfg.capacity);
            self.last_refill = now;
        }
        if let Some(until) = self.banned_until
            && now >= until
        {
            self.banned_until = None;
            self.auth_strikes = 0;
            self.spam_strikes = 0;
        }
    }
}

/// Concurrent per-IP Token Bucket adapter implementing [`RateLimiterPort`].
///
/// Escalation behavior:
/// 1. Manually banned IPs (`ban <ip>`) are immediately returned as `Drop` (silent drop).
/// 2. Normal traffic consumes tokens and returns `Allow`.
/// 3. Exhausted tokens or initial auth failures return `Delay(backoff)` to tarpit abusers.
/// 4. Continued spam or auth brute-force returns `Drop` for silent packet/connection drops.
pub struct TokenBucketRateLimiter {
    cfg: ArcSwap<RateLimiterConfig>,
    buckets: DashMap<IpAddr, IpBucket>,
    manual_bans: DashMap<IpAddr, ()>,
    epoch: Instant,
    last_prune_ms: AtomicU64,
}

impl TokenBucketRateLimiter {
    /// Creates a new `TokenBucketRateLimiter` with the given configuration.
    pub fn new(cfg: RateLimiterConfig) -> Self {
        Self {
            cfg: ArcSwap::from_pointee(cfg),
            buckets: DashMap::new(),
            manual_bans: DashMap::new(),
            epoch: Instant::now(),
            last_prune_ms: AtomicU64::new(NEVER_PRUNED),
        }
    }

    /// Creates a rate-limiter with production defaults (`capacity = 30.0`, `refill = 6.0/s`).
    pub fn with_defaults() -> Self {
        Self::new(RateLimiterConfig::default())
    }

    /// Returns the current number of tracked normalized IP buckets in memory.
    #[inline]
    pub fn tracked_ip_count(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    fn is_manually_banned(&self, raw_ip: IpAddr, key: IpAddr) -> bool {
        self.manual_bans.contains_key(&raw_ip)
            || (key != raw_ip && self.manual_bans.contains_key(&key))
    }

    fn apply_consume(
        bucket: &mut IpBucket,
        cfg: &RateLimiterConfig,
        now: Instant,
        cost: f64,
    ) -> RateLimitDecision {
        bucket.refill(cfg, now);

        if bucket.banned_until.is_some() {
            return RateLimitDecision::Drop;
        }

        if bucket.tokens >= cost {
            bucket.tokens -= cost;
            bucket.spam_strikes = bucket.spam_strikes.saturating_sub(1);
            return RateLimitDecision::Allow;
        }

        bucket.tokens = 0.0;
        bucket.spam_strikes = bucket.spam_strikes.saturating_add(1);

        if bucket.spam_strikes >= 3 {
            bucket.banned_until = Some(now + cfg.ban_duration);
            RateLimitDecision::Drop
        } else {
            let factor = 1u32.checked_shl(bucket.spam_strikes.min(4)).unwrap_or(16);
            RateLimitDecision::Delay(cfg.base_delay.saturating_mul(factor))
        }
    }

    fn apply_auth_failure(
        bucket: &mut IpBucket,
        cfg: &RateLimiterConfig,
        now: Instant,
    ) -> RateLimitDecision {
        bucket.refill(cfg, now);
        bucket.auth_strikes = bucket.auth_strikes.saturating_add(1);
        bucket.tokens = (bucket.tokens - 4.0).max(0.0);

        if bucket.auth_strikes >= cfg.max_auth_strikes {
            bucket.banned_until = Some(now + cfg.ban_duration);
            RateLimitDecision::Drop
        } else {
            let shift = bucket.auth_strikes.saturating_sub(1).min(4);
            let factor = 1u32.checked_shl(shift).unwrap_or(16);
            RateLimitDecision::Delay(cfg.base_delay.saturating_mul(factor))
        }
    }

    fn consume(&self, ip: IpAddr, cost: f64) -> RateLimitDecision {
        let key = normalize_ip_key(ip);
        if self.is_manually_banned(ip, key) {
            return RateLimitDecision::Drop;
        }

        let cfg = self.cfg.load();
        let now = Instant::now();

        // Fast path: existing bucket does not grow the map, so avoid prune checks completely.
        if let Some(mut bucket) = self.buckets.get_mut(&key) {
            return Self::apply_consume(&mut bucket, &cfg, now, cost);
        }

        // Slow path: new IP bucket. Enforce prune cooldown and hard `max_tracked_ips` cap.
        if self.buckets.len() >= cfg.max_tracked_ips {
            self.prune_if_needed(&cfg, now);
            if self.buckets.len() >= cfg.max_tracked_ips {
                // Table is at its hard cap while prune is on cooldown; refuse to allocate new
                // memory for unknown IPs and throttle instead.
                return RateLimitDecision::Delay(cfg.base_delay);
            }
        }

        let mut bucket = self
            .buckets
            .entry(key)
            .or_insert_with(|| IpBucket::new(cfg.capacity, now));

        Self::apply_consume(&mut bucket, &cfg, now, cost)
    }

    fn try_claim_prune_window(&self, now: Instant) -> bool {
        let now_ms = now
            .saturating_duration_since(self.epoch)
            .as_millis()
            .min((NEVER_PRUNED - 1) as u128) as u64;
        let last = self.last_prune_ms.load(Ordering::Relaxed);
        if last != NEVER_PRUNED && now_ms.saturating_sub(last) < PRUNE_COOLDOWN_MS {
            return false;
        }
        self.last_prune_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    fn prune_if_needed(&self, cfg: &RateLimiterConfig, now: Instant) {
        if cfg.max_tracked_ips == 0 || self.buckets.len() < cfg.max_tracked_ips {
            return;
        }
        if !self.try_claim_prune_window(now) {
            return;
        }

        // Pass 1: Drop stale entries inactive for >= 300s unless still actively banned.
        let stale_cutoff = Duration::from_secs(300);
        self.buckets.retain(|_, b| {
            let active_ban = b.banned_until.is_some_and(|until| now < until);
            active_ban || now.saturating_duration_since(b.last_refill) < stale_cutoff
        });

        // Pass 2: Hard-cap enforcement. If table is still at/above `max_tracked_ips`,
        // force-evict the oldest entries by `last_refill` (non-banned first, then banned)
        // down to 75% capacity so memory remains strictly bounded.
        let current_len = self.buckets.len();
        if current_len >= cfg.max_tracked_ips {
            let target_len = (cfg.max_tracked_ips.saturating_mul(3) / 4)
                .min(cfg.max_tracked_ips.saturating_sub(1));
            let evict_count = current_len.saturating_sub(target_len);
            if evict_count > 0 {
                let mut entries: Vec<(IpAddr, bool, Instant)> = self
                    .buckets
                    .iter()
                    .map(|e| {
                        let active_ban = e.banned_until.is_some_and(|until| now < until);
                        (*e.key(), active_ban, e.last_refill)
                    })
                    .collect();
                entries.sort_unstable_by_key(|&(_, active_ban, last_refill)| {
                    (active_ban, last_refill)
                });
                for (victim_ip, _, _) in entries.into_iter().take(evict_count) {
                    self.buckets.remove(&victim_ip);
                }
            }
        }
    }
}

impl RateLimiterPort for TokenBucketRateLimiter {
    fn check_connection(&self, ip: IpAddr) -> RateLimitDecision {
        self.consume(ip, 2.0)
    }

    fn check_control_request(&self, ip: IpAddr) -> RateLimitDecision {
        self.consume(ip, 1.0)
    }

    fn record_auth_failure(&self, ip: IpAddr) -> RateLimitDecision {
        let key = normalize_ip_key(ip);
        if self.is_manually_banned(ip, key) {
            return RateLimitDecision::Drop;
        }

        let cfg = self.cfg.load();
        let now = Instant::now();

        if let Some(mut bucket) = self.buckets.get_mut(&key) {
            return Self::apply_auth_failure(&mut bucket, &cfg, now);
        }

        if self.buckets.len() >= cfg.max_tracked_ips {
            self.prune_if_needed(&cfg, now);
            if self.buckets.len() >= cfg.max_tracked_ips {
                return RateLimitDecision::Drop;
            }
        }

        let mut bucket = self
            .buckets
            .entry(key)
            .or_insert_with(|| IpBucket::new(cfg.capacity, now));

        Self::apply_auth_failure(&mut bucket, &cfg, now)
    }

    fn update_limits(&self, capacity: f64, refill_per_sec: f64) -> Result<(), HubError> {
        if !capacity.is_finite() || capacity <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_capacity must be a positive finite number".to_string(),
            ));
        }
        if !refill_per_sec.is_finite() || refill_per_sec <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_refill_per_sec must be a positive finite number".to_string(),
            ));
        }
        self.cfg.rcu(|current| {
            let mut next = **current;
            next.capacity = capacity;
            next.refill_per_sec = refill_per_sec;
            next
        });
        Ok(())
    }

    fn update_policy(
        &self,
        capacity: f64,
        refill_per_sec: f64,
        max_auth_strikes: u32,
        ban_secs: u64,
    ) -> Result<(), HubError> {
        if !capacity.is_finite() || capacity <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_capacity must be a positive finite number".to_string(),
            ));
        }
        if !refill_per_sec.is_finite() || refill_per_sec <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_refill_per_sec must be a positive finite number".to_string(),
            ));
        }
        if max_auth_strikes == 0 {
            return Err(HubError::Config(
                "rate_limit_max_auth_strikes must be at least 1".to_string(),
            ));
        }
        if ban_secs == 0 {
            return Err(HubError::Config(
                "rate_limit_ban_secs must be at least 1".to_string(),
            ));
        }
        self.cfg.rcu(|current| {
            let mut next = **current;
            next.capacity = capacity;
            next.refill_per_sec = refill_per_sec;
            next.max_auth_strikes = max_auth_strikes;
            next.ban_duration = Duration::from_secs(ban_secs);
            next
        });
        Ok(())
    }

    fn current_limits(&self) -> (f64, f64) {
        let cfg = self.cfg.load();
        (cfg.capacity, cfg.refill_per_sec)
    }

    fn ban_ip(&self, ip: IpAddr) {
        self.manual_bans.insert(ip, ());
    }

    fn unban_ip(&self, ip: IpAddr) -> bool {
        let key = normalize_ip_key(ip);
        let was_manual = self.manual_bans.remove(&ip).is_some();
        let mut was_temp = false;
        if let Some(mut bucket) = self.buckets.get_mut(&key)
            && bucket.banned_until.is_some()
        {
            bucket.banned_until = None;
            bucket.auth_strikes = 0;
            bucket.spam_strikes = 0;
            was_temp = true;
        }
        was_manual || was_temp
    }

    fn banned_ips(&self) -> Vec<IpAddr> {
        let mut list: Vec<IpAddr> = self.manual_bans.iter().map(|e| *e.key()).collect();
        list.sort();
        list
    }

    fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let key = normalize_ip_key(ip);
        if self.is_manually_banned(ip, key) {
            return true;
        }
        let now = Instant::now();
        self.buckets
            .get(&key)
            .is_some_and(|b| b.banned_until.is_some_and(|until| now < until))
    }

    fn is_under_capacity_pressure(&self) -> bool {
        let cfg = self.cfg.load();
        if cfg.max_tracked_ips == 0 {
            return true;
        }
        let threshold = (cfg.max_tracked_ips.saturating_mul(3) / 4).max(1);
        self.buckets.len() >= threshold
    }
}
