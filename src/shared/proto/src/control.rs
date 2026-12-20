//! Hub control-plane messages (`ControlMsg`).
//!
//! Processed by `orbinvexa-hub` for authentication, channel lifecycle, and peer presence.

use serde::{Deserialize, Serialize};
use std::fmt;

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

/// Control-plane messages exchanged between Clients and `orbinvexa-hub`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMsg {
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
    },

    /// Notification emitted when a peer joins a channel.
    PeerJoined {
        channel_id: String,
        peer_id: u32,
        role: PeerRole,
    },

    /// Notification emitted when a peer disconnects from a channel.
    PeerDisconnected { peer_id: u32, reason: String },

    /// Control-plane error response.
    Error { code: ErrorCode, msg: String },
}

impl fmt::Debug for ControlMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
            } => f
                .debug_struct("JoinChannel")
                .field("channel_id", channel_id)
                .field("has_password", &password.is_some())
                .field("role", role)
                .finish(),
            Self::PeerJoined {
                channel_id,
                peer_id,
                role,
            } => f
                .debug_struct("PeerJoined")
                .field("channel_id", channel_id)
                .field("peer_id", peer_id)
                .field("role", role)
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
        }
    }
}
