//! IP-based Token Bucket rate-limiter with graduated throttling, silent drop,
//! live manual IP blocklist (`ban` / `unban`), and hot-reload.

use arc_swap::ArcSwap;
use dashmap::DashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::domain::HubConfig;
use crate::domain::config::{
    DEFAULT_RATE_LIMIT_BAN_SECS, DEFAULT_RATE_LIMIT_CAPACITY, DEFAULT_RATE_LIMIT_MAX_AUTH_STRIKES,
    DEFAULT_RATE_LIMIT_REFILL_PER_SEC,
};
use crate::error::HubError;
use crate::ports::{RateLimitDecision, RateLimiterPort};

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
}

impl TokenBucketRateLimiter {
    /// Creates a new `TokenBucketRateLimiter` with the given configuration.
    pub fn new(cfg: RateLimiterConfig) -> Self {
        Self {
            cfg: ArcSwap::from_pointee(cfg),
            buckets: DashMap::new(),
            manual_bans: DashMap::new(),
        }
    }

    /// Creates a rate-limiter with production defaults (`capacity = 30.0`, `refill = 6.0/s`).
    pub fn with_defaults() -> Self {
        Self::new(RateLimiterConfig::default())
    }

    fn consume(&self, ip: IpAddr, cost: f64) -> RateLimitDecision {
        if self.manual_bans.contains_key(&ip) {
            return RateLimitDecision::Drop;
        }

        let cfg = self.cfg.load();
        let now = Instant::now();
        self.prune_if_needed(&cfg, now);

        let mut bucket = self
            .buckets
            .entry(ip)
            .or_insert_with(|| IpBucket::new(cfg.capacity, now));

        bucket.refill(&cfg, now);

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

    fn prune_if_needed(&self, cfg: &RateLimiterConfig, now: Instant) {
        if self.buckets.len() < cfg.max_tracked_ips {
            return;
        }
        let stale_cutoff = Duration::from_secs(300);
        self.buckets.retain(|_, b| {
            b.banned_until.is_some()
                || now.saturating_duration_since(b.last_refill) < stale_cutoff
        });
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
        if self.manual_bans.contains_key(&ip) {
            return RateLimitDecision::Drop;
        }

        let cfg = self.cfg.load();
        let now = Instant::now();
        let mut bucket = self
            .buckets
            .entry(ip)
            .or_insert_with(|| IpBucket::new(cfg.capacity, now));

        bucket.refill(&cfg, now);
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
        let was_manual = self.manual_bans.remove(&ip).is_some();
        let mut was_temp = false;
        if let Some(mut bucket) = self.buckets.get_mut(&ip)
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
}
