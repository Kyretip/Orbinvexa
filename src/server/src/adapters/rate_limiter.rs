//! IP-based Token Bucket rate-limiter with graduated throttling and silent drop.

use dashmap::DashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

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
            capacity: 20.0,
            refill_per_sec: 4.0,
            max_auth_strikes: 5,
            base_delay: Duration::from_millis(250),
            ban_duration: Duration::from_secs(30),
            max_tracked_ips: 16_384,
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
/// 1. Normal traffic consumes tokens and returns `Allow`.
/// 2. Exhausted tokens or initial auth failures return `Delay(backoff)` to tarpit abusers.
/// 3. Continued spam or auth brute-force returns `Drop` for silent packet/connection drops.
pub struct TokenBucketRateLimiter {
    cfg: RateLimiterConfig,
    buckets: DashMap<IpAddr, IpBucket>,
}

impl TokenBucketRateLimiter {
    /// Creates a new `TokenBucketRateLimiter` with the given configuration.
    pub fn new(cfg: RateLimiterConfig) -> Self {
        Self {
            cfg,
            buckets: DashMap::new(),
        }
    }

    /// Creates a rate-limiter with production defaults.
    pub fn with_defaults() -> Self {
        Self::new(RateLimiterConfig::default())
    }

    fn consume(&self, ip: IpAddr, cost: f64) -> RateLimitDecision {
        let now = Instant::now();
        self.prune_if_needed(now);

        let mut bucket = self
            .buckets
            .entry(ip)
            .or_insert_with(|| IpBucket::new(self.cfg.capacity, now));

        bucket.refill(&self.cfg, now);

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
            bucket.banned_until = Some(now + self.cfg.ban_duration);
            RateLimitDecision::Drop
        } else {
            let factor = 1u32.checked_shl(bucket.spam_strikes.min(4)).unwrap_or(16);
            RateLimitDecision::Delay(self.cfg.base_delay.saturating_mul(factor))
        }
    }

    fn prune_if_needed(&self, now: Instant) {
        if self.buckets.len() < self.cfg.max_tracked_ips {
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
        let now = Instant::now();
        let mut bucket = self
            .buckets
            .entry(ip)
            .or_insert_with(|| IpBucket::new(self.cfg.capacity, now));

        bucket.refill(&self.cfg, now);
        bucket.auth_strikes = bucket.auth_strikes.saturating_add(1);
        bucket.tokens = (bucket.tokens - 4.0).max(0.0);

        if bucket.auth_strikes >= self.cfg.max_auth_strikes {
            bucket.banned_until = Some(now + self.cfg.ban_duration);
            RateLimitDecision::Drop
        } else {
            let shift = bucket.auth_strikes.saturating_sub(1).min(4);
            let factor = 1u32.checked_shl(shift).unwrap_or(16);
            RateLimitDecision::Delay(self.cfg.base_delay.saturating_mul(factor))
        }
    }
}
