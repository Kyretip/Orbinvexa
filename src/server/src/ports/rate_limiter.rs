//! Rate-limiting port for per-IP connection, abuse protection, and manual IP banlists.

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

/// Hexagonal port abstracting IP-based rate-limiting, penalty tracking, and manual IP bans.
pub trait RateLimiterPort: Send + Sync {
    /// Evaluates whether a new connection from `ip` should be allowed, delayed, or silently dropped.
    fn check_connection(&self, ip: IpAddr) -> RateLimitDecision;

    /// Evaluates whether a control-plane message from `ip` should be allowed, delayed, or dropped.
    fn check_control_request(&self, ip: IpAddr) -> RateLimitDecision;

    /// Records a failed password or auth token attempt for `ip` and returns the resulting penalty.
    fn record_auth_failure(&self, ip: IpAddr) -> RateLimitDecision;

    /// Hot-reloads the Token Bucket capacity and refill rate at runtime.
    fn update_limits(&self, capacity: f64, refill_per_sec: f64) -> Result<(), HubError>;

    /// Hot-reloads all rate-limiter policy fields during config `reload`.
    fn update_policy(
        &self,
        capacity: f64,
        refill_per_sec: f64,
        max_auth_strikes: u32,
        ban_secs: u64,
    ) -> Result<(), HubError>;

    /// Returns the currently active `(capacity, refill_per_sec)` pair.
    fn current_limits(&self) -> (f64, f64);

    /// Adds `ip` to the live manual blocklist (silently dropped like rate-limit bans).
    fn ban_ip(&self, ip: IpAddr);

    /// Removes `ip` from the live manual blocklist (and clears any active temporary ban).
    /// Returns `true` if `ip` was previously banned.
    fn unban_ip(&self, ip: IpAddr) -> bool;

    /// Returns the sorted list of manually banned IPs.
    fn banned_ips(&self) -> Vec<IpAddr>;

    /// Returns `true` if `ip` is currently banned (manually or via temporary strike ban)
    /// without inserting or mutating any tracking bucket.
    fn is_ip_banned(&self, ip: IpAddr) -> bool;

    /// Returns `true` when the tracked-IP table is under high capacity pressure so transport
    /// adapters can force stateless QUIC `Retry` before allocating new buckets for unvalidated IPs.
    fn is_under_capacity_pressure(&self) -> bool;
}
