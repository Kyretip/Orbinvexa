//! `orbinvexa-hub` — Centralized QUIC blind relay server library.
//!
//! Organized using Hexagonal Architecture (Ports & Adapters) + lightweight DDD:
//! - [`domain`]: `Channel`, `ChannelRules`, `Peer`, runtime-swappable `HubConfig`
//! - [`ports`]: `RateLimiterPort`, `PeerControlSink`, `RelayEndpointPort`
//! - [`application`]: `HubService` core orchestration
//! - [`adapters`]: `quinn` QUIC blind router, Token Bucket rate-limiter, stdin hot-reload console

pub mod adapters;
pub mod application;
pub mod domain;
pub mod error;
pub mod ports;

#[cfg(test)]
mod tests;
