//! Read-only status snapshots for the Hub management console.

use proto::{NicknamePolicy, PeerRole};
use std::net::{IpAddr, SocketAddr};

/// Summary of an active peer inside a channel.
#[derive(Debug, Clone)]
pub struct PeerStatusSummary {
    pub peer_id: u32,
    pub role: Option<PeerRole>,
    /// Always `None` when Hub operates in `NicknamePolicy::Blind`.
    pub nickname: Option<String>,
}

/// Summary of a single active channel.
#[derive(Debug, Clone)]
pub struct ChannelStatusSummary {
    pub channel_id: String,
    pub peer_count: usize,
    pub max_peers: u16,
    pub password_protected: bool,
    pub peers: Vec<PeerStatusSummary>,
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
    pub nickname_policy: NicknamePolicy,
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub banned_ips: Vec<IpAddr>,
    pub channels: Vec<ChannelStatusSummary>,
}
