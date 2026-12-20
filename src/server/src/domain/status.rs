//! Read-only status snapshots for the Hub management console.

use std::net::SocketAddr;

/// Summary of a single active channel.
#[derive(Debug, Clone)]
pub struct ChannelStatusSummary {
    pub channel_id: String,
    pub peer_count: usize,
    pub max_peers: u16,
    pub password_protected: bool,
}

/// Point-in-time operational snapshot of `orbinvexa-hub`.
#[derive(Debug, Clone)]
pub struct HubStatusSnapshot {
    pub bind_addr: SocketAddr,
    pub active_connections: usize,
    pub max_total_connections: usize,
    pub global_max_peers_per_channel: u16,
    pub require_host_auth: bool,
    pub require_hub_auth: bool,
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub channels: Vec<ChannelStatusSummary>,
}
