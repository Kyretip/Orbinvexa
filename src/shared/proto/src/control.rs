//! Hub control-plane messages (`ControlMsg`).
//!
//! Processed by `orbinvexa-hub` for capability advertisement, authentication,
//! channel lifecycle, and peer presence.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::error::ErrorCode;

/// Role assumed by a peer when joining a Hub channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PeerRole {
    /// Operator CLI dispatching commands and file operations.
    Host = 0,
    /// Target execution agent listening for E2E requests.
    Node = 1,
}

/// Hub privacy policy controlling whether the Hub may observe plaintext peer nicknames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum NicknamePolicy {
    /// Zero-trust default: Hub NEVER requests, stores, or logs peer nicknames.
    #[default]
    Blind = 0,
    /// Optional enterprise/IT mode: Hub requests nicknames to label devices in admin `status`.
    HubVisible = 1,
}

impl fmt::Display for NicknamePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blind => write!(f, "blind"),
            Self::HubVisible => write!(f, "hub_visible"),
        }
    }
}

impl FromStr for NicknamePolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blind" => Ok(Self::Blind),
            "hub_visible" | "hub-visible" => Ok(Self::HubVisible),
            other => Err(format!(
                "invalid nickname_policy '{other}' (expected 'blind' or 'hub_visible')"
            )),
        }
    }
}

/// Default value for `evict_idle_under_pressure` when deserializing legacy payloads.
#[inline]
pub const fn default_evict_idle_under_pressure() -> bool {
    true
}

/// Control-plane messages exchanged between Clients and `orbinvexa-hub`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMsg {
    /// Mandatory Hub capability advertisement sent immediately when Control Stream 0 opens.
    /// Clients inspect this BEFORE authenticating or joining any channel.
    ServerCapabilities {
        protocol_version: u16,
        nickname_policy: NicknamePolicy,
        /// Optional hard idle timeout (seconds) after which silent sessions are disconnected.
        #[serde(default)]
        idle_session_timeout_secs: Option<u64>,
        /// Whether the Hub evicts longest-idle sessions under critical (`Red` / 90%+) capacity pressure.
        #[serde(default = "default_evict_idle_under_pressure")]
        evict_idle_under_pressure: bool,
    },

    /// Initial authentication request (optional Host authorization token and Hub access password).
    AuthRequest {
        token: Option<String>,
        hub_password: Option<String>,
    },

    /// Hub authentication decision.
    AuthResponse {
        authenticated: bool,
        peer_id: Option<u32>,
        reason: Option<String>,
    },

    /// Host request to allocate a new blind relay channel.
    CreateChannel {
        password: Option<String>,
        max_peers: u16,
        chunk_size: u32,
    },

    /// Hub confirmation that a channel has been created.
    ChannelCreated {
        channel_id: String,
        peer_id: u32,
        max_peers: u16,
        chunk_size: u32,
    },

    /// Client request to join an existing channel with a declared role.
    JoinChannel {
        channel_id: String,
        password: Option<String>,
        role: PeerRole,
        /// Plaintext nickname sent ONLY when Hub advertises `NicknamePolicy::HubVisible`.
        /// Must always be `None` under `NicknamePolicy::Blind`.
        nickname: Option<String>,
    },

    /// Notification emitted when a peer joins a channel.
    PeerJoined {
        channel_id: String,
        peer_id: u32,
        role: PeerRole,
        /// Populated ONLY when Hub runs under `NicknamePolicy::HubVisible`.
        nickname: Option<String>,
    },

    /// Notification emitted when a peer disconnects from a channel.
    PeerDisconnected { peer_id: u32, reason: String },

    /// Control-plane error response.
    Error { code: ErrorCode, msg: String },

    /// Host request to allocate a new blind relay channel with optional session TTL (`Faz 12`).
    /// Appended after legacy variants to preserve bincode wire discriminant indices.
    CreateChannelV2 {
        password: Option<String>,
        max_peers: u16,
        chunk_size: u32,
        /// Optional requested channel lifetime in seconds (clamped by Hub `max_channel_ttl_secs`).
        requested_ttl_secs: Option<u64>,
    },

    /// Hub confirmation for `CreateChannelV2` returning an opaque 32-byte `owner_token`
    /// (stored only as a BLAKE3 hash on the Hub) and the effective Hub-enforced TTL.
    ChannelCreatedV2 {
        channel_id: String,
        peer_id: u32,
        max_peers: u16,
        chunk_size: u32,
        owner_token: [u8; 32],
        /// Effective Hub-enforced channel TTL in seconds (`None` = unlimited opt-in).
        effective_ttl_secs: Option<u64>,
    },

    /// Owner request to immediately terminate a channel, wipe its password hash from Hub RAM,
    /// and disconnect all attached peers/Nodes.
    CloseChannel {
        channel_id: String,
        owner_token: [u8; 32],
    },

    /// Hub confirmation that `CloseChannel` succeeded.
    ChannelClosed {
        channel_id: String,
        disconnected_peers: u32,
    },

    /// Owner request to reclaim channel ownership within `master_grace_timeout_secs` after rejoining.
    ReclaimChannelOwnership {
        channel_id: String,
        owner_token: [u8; 32],
    },

    /// Hub confirmation that channel ownership was reclaimed and the grace timer cancelled.
    OwnershipReclaimed {
        channel_id: String,
        /// Remaining channel TTL in seconds (`None` = unlimited).
        effective_ttl_secs: Option<u64>,
    },
}

impl fmt::Debug for ControlMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServerCapabilities {
                protocol_version,
                nickname_policy,
                idle_session_timeout_secs,
                evict_idle_under_pressure,
            } => f
                .debug_struct("ServerCapabilities")
                .field("protocol_version", protocol_version)
                .field("nickname_policy", nickname_policy)
                .field("idle_session_timeout_secs", idle_session_timeout_secs)
                .field("evict_idle_under_pressure", evict_idle_under_pressure)
                .finish(),
            Self::AuthRequest {
                token,
                hub_password,
            } => f
                .debug_struct("AuthRequest")
                .field("has_token", &token.is_some())
                .field("has_hub_password", &hub_password.is_some())
                .finish(),
            Self::AuthResponse {
                authenticated,
                peer_id,
                reason,
            } => f
                .debug_struct("AuthResponse")
                .field("authenticated", authenticated)
                .field("peer_id", peer_id)
                .field("reason", reason)
                .finish(),
            Self::CreateChannel {
                password,
                max_peers,
                chunk_size,
            } => f
                .debug_struct("CreateChannel")
                .field("has_password", &password.is_some())
                .field("max_peers", max_peers)
                .field("chunk_size", chunk_size)
                .finish(),
            Self::ChannelCreated {
                channel_id,
                peer_id,
                max_peers,
                chunk_size,
            } => f
                .debug_struct("ChannelCreated")
                .field("channel_id", channel_id)
                .field("peer_id", peer_id)
                .field("max_peers", max_peers)
                .field("chunk_size", chunk_size)
                .finish(),
            Self::JoinChannel {
                channel_id,
                password,
                role,
                nickname,
            } => f
                .debug_struct("JoinChannel")
                .field("channel_id", channel_id)
                .field("has_password", &password.is_some())
                .field("role", role)
                .field("has_nickname", &nickname.is_some())
                .finish(),
            Self::PeerJoined {
                channel_id,
                peer_id,
                role,
                nickname,
            } => f
                .debug_struct("PeerJoined")
                .field("channel_id", channel_id)
                .field("peer_id", peer_id)
                .field("role", role)
                .field("has_nickname", &nickname.is_some())
                .finish(),
            Self::PeerDisconnected { peer_id, reason } => f
                .debug_struct("PeerDisconnected")
                .field("peer_id", peer_id)
                .field("reason", reason)
                .finish(),
            Self::Error { code, msg } => f
                .debug_struct("Error")
                .field("code", code)
                .field("msg", msg)
                .finish(),
            Self::CreateChannelV2 {
                password,
                max_peers,
                chunk_size,
                requested_ttl_secs,
            } => f
                .debug_struct("CreateChannelV2")
                .field("has_password", &password.is_some())
                .field("max_peers", max_peers)
                .field("chunk_size", chunk_size)
                .field("requested_ttl_secs", requested_ttl_secs)
                .finish(),
            Self::ChannelCreatedV2 {
                channel_id,
                peer_id,
                max_peers,
                chunk_size,
                owner_token: _,
                effective_ttl_secs,
            } => f
                .debug_struct("ChannelCreatedV2")
                .field("channel_id", channel_id)
                .field("peer_id", peer_id)
                .field("max_peers", max_peers)
                .field("chunk_size", chunk_size)
                .field("owner_token", &"[REDACTED]")
                .field("effective_ttl_secs", effective_ttl_secs)
                .finish(),
            Self::CloseChannel {
                channel_id,
                owner_token: _,
            } => f
                .debug_struct("CloseChannel")
                .field("channel_id", channel_id)
                .field("owner_token", &"[REDACTED]")
                .finish(),
            Self::ChannelClosed {
                channel_id,
                disconnected_peers,
            } => f
                .debug_struct("ChannelClosed")
                .field("channel_id", channel_id)
                .field("disconnected_peers", disconnected_peers)
                .finish(),
            Self::ReclaimChannelOwnership {
                channel_id,
                owner_token: _,
            } => f
                .debug_struct("ReclaimChannelOwnership")
                .field("channel_id", channel_id)
                .field("owner_token", &"[REDACTED]")
                .finish(),
            Self::OwnershipReclaimed {
                channel_id,
                effective_ttl_secs,
            } => f
                .debug_struct("OwnershipReclaimed")
                .field("channel_id", channel_id)
                .field("effective_ttl_secs", effective_ttl_secs)
                .finish(),
        }
    }
}
