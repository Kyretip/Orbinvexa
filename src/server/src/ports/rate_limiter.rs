//! Rate-limiting port for per-IP connection and authentication abuse protection.

use std::net::IpAddr;
use std::time::Duration;

use crate::error::HubError;

/// Action dictated by the rate-limiter for an incoming connection or control request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Process immediately.
    Allow,
    /// Throttle / tarpit the offending IP before continuing.
    Delay(Duration),
    /// Silently drop the connection or packet without replying.
    Drop,
}

/// Hexagonal port abstracting IP-based rate-limiting and penalty tracking.
pub trait RateLimiterPort: Send + Sync {
    /// Evaluates whether a new connection from `ip` should be allowed, delayed, or silently dropped.
    fn check_connection(&self, ip: IpAddr) -> RateLimitDecision;

    /// Evaluates whether a control-plane message from `ip` should be allowed, delayed, or dropped.
    fn check_control_request(&self, ip: IpAddr) -> RateLimitDecision;

    /// Records a failed password or auth token attempt for `ip` and returns the resulting penalty.
    fn record_auth_failure(&self, ip: IpAddr) -> RateLimitDecision;

    /// Hot-reloads the Token Bucket capacity and refill rate at runtime.
    fn update_limits(&self, capacity: f64, refill_per_sec: f64) -> Result<(), HubError>;

    /// Returns the currently active `(capacity, refill_per_sec)` pair.
    fn current_limits(&self) -> (f64, f64);
}
