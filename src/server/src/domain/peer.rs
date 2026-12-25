//! Connected peer domain entity.

use proto::{ChannelId, PeerId, PeerRole};
use std::net::IpAddr;
use std::time::Instant;

/// Represents an active client connection managed by `orbinvexa-hub`.
#[derive(Debug, Clone)]
pub struct Peer {
    pub id: PeerId,
    pub remote_ip: IpAddr,
    /// Monotonic timestamp recorded when the peer first registered on the Hub.
    pub connected_at: Instant,
    /// Passed initial Hub access password check (or `require_hub_auth == false`).
    pub hub_authenticated: bool,
    /// Passed Host master token check (or `require_host_auth == false`).
    pub host_authenticated: bool,
    pub channel_id: Option<ChannelId>,
    pub role: Option<PeerRole>,
    /// Optional peer nickname stored ONLY when Hub runs under `NicknamePolicy::HubVisible`.
    /// Under the default `NicknamePolicy::Blind`, this field is strictly `None`.
    pub nickname: Option<String>,
}

impl Peer {
    /// Creates a newly connected peer record.
    pub fn new(
        id: PeerId,
        remote_ip: IpAddr,
        hub_authenticated: bool,
        host_authenticated: bool,
    ) -> Self {
        Self {
            id,
            remote_ip,
            connected_at: Instant::now(),
            hub_authenticated,
            host_authenticated,
            channel_id: None,
            role: None,
            nickname: None,
        }
    }
}
