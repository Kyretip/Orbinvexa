//! Read-only status snapshots for the Hub management console.

use proto::{NicknamePolicy, PeerRole};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Autonomous three-tier load pressure level sensed by the Hub.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PressureLevel {
    /// Comfortable headroom: zero Bulk pacing, zero QUIC Retry overhead.
    #[default]
    Green = 0,
    /// Early congestion: gentle AIMD Bulk pacing + stateless QUIC Retry for unvalidated peers.
    Yellow = 1,
    /// Critical saturation: aggressive AIMD Bulk pacing, stateless Retry, and idle-session eviction.
    Red = 2,
}

impl fmt::Display for PressureLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Green => write!(f, "green"),
            Self::Yellow => write!(f, "yellow"),
            Self::Red => write!(f, "red"),
        }
    }
}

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
    pub pressure_level: PressureLevel,
    pub active_express_streams: usize,
    pub active_bulk_streams: usize,
    pub evicted_idle_connections: u64,
    pub max_concurrent_kdf: usize,
    pub bulk_cap_mbps: Option<f64>,
    pub idle_session_timeout_secs: Option<u64>,
    pub evict_idle_under_pressure: bool,
    pub banned_ips: Vec<IpAddr>,
    pub channels: Vec<ChannelStatusSummary>,
}
