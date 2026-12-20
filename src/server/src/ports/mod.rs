//! Hexagonal port traits isolating core Hub logic from concrete adapters.

pub mod rate_limiter;
pub mod transport;

pub use rate_limiter::{RateLimitDecision, RateLimiterPort};
pub use transport::{BoxFuture, PeerControlSink, RelayEndpointPort};
