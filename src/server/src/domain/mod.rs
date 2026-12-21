//! Domain layer for `orbinvexa-hub` (Hexagonal core, transport-agnostic).

pub mod channel;
pub mod config;
pub mod peer;
pub mod status;

pub use channel::{Channel, ChannelPasswordHash, ChannelRules};
pub use config::{HubCliOverrides, HubConfig, HubFileConfig, MasterToken, SharedHubConfig};
pub use peer::Peer;
pub use status::{ChannelStatusSummary, HubStatusSnapshot, PeerStatusSummary};
