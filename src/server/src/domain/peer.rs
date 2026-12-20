//! Connected peer domain entity.

use proto::{ChannelId, PeerId, PeerRole};
use std::net::IpAddr;

/// Represents an active client connection managed by `orbinvexa-hub`.
#[derive(Debug, Clone)]
pub struct Peer {
    pub id: PeerId,
    pub remote_ip: IpAddr,
    pub authenticated: bool,
    pub channel_id: Option<ChannelId>,
    pub role: Option<PeerRole>,
}

impl Peer {
    /// Creates a newly connected peer record.
    pub fn new(id: PeerId, remote_ip: IpAddr, authenticated: bool) -> Self {
        Self {
            id,
            remote_ip,
            authenticated,
            channel_id: None,
            role: None,
        }
    }
}
