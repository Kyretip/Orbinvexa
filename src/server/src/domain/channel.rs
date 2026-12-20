//! Channel domain entity, rules, and Argon2id-hashed password storage.

use proto::{ChannelId, ErrorCode, PeerId, PeerRole};
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::HubError;

/// Default file transfer chunk size when client specifies `0`.
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

/// Maximum permitted chunk size in channel rules (4 MiB).
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

/// Enforced channel capacity and framing rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelRules {
    /// Effective peer capacity (strictly `2 <= max_peers <= global_hub_limit`).
    pub max_peers: u16,
    /// Negotiated chunk size hint for file transfers.
    pub chunk_size: u32,
}

impl ChannelRules {
    /// Resolves channel rules against the Hub's global `max_peers_per_channel` upper bound.
    ///
    /// A channel can never exceed the Hub's global limit.
    pub fn resolve(
        requested_max_peers: u16,
        requested_chunk_size: u32,
        global_max_peers: u16,
    ) -> Result<Self, HubError> {
        if global_max_peers < 2 {
            return Err(HubError::domain(
                ErrorCode::InternalError,
                "hub global max_peers_per_channel is below 2",
            ));
        }
        if requested_max_peers > global_max_peers {
            return Err(HubError::domain(
                ErrorCode::InvalidMessage,
                format!(
                    "requested max_peers ({requested_max_peers}) exceeds hub global limit ({global_max_peers})"
                ),
            ));
        }

        let effective_max_peers = if requested_max_peers == 0 {
            global_max_peers
        } else {
            requested_max_peers.max(2)
        };

        let effective_chunk_size = if requested_chunk_size == 0 {
            DEFAULT_CHUNK_SIZE
        } else {
            requested_chunk_size.clamp(1024, MAX_CHUNK_SIZE)
        };

        Ok(Self {
            max_peers: effective_max_peers,
            chunk_size: effective_chunk_size,
        })
    }
}

/// Stores ONLY an `Argon2id` PHC hash string in RAM; plaintext passwords are never stored.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelPasswordHash(String);

impl ChannelPasswordHash {
    /// Wraps a verified `Argon2id` PHC hash string.
    pub fn new(phc_hash: String) -> Result<Self, HubError> {
        if !phc_hash.starts_with("$argon2id$") {
            return Err(HubError::domain(
                ErrorCode::CryptoError,
                "channel password hash must use Argon2id",
            ));
        }
        Ok(Self(phc_hash))
    }

    /// Borrows the PHC hash string for `Argon2id` verification.
    #[inline]
    pub fn as_phc(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ChannelPasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelPasswordHash([ARGON2ID_REDACTED])")
    }
}

/// Blind relay channel grouping peers allowed to exchange encrypted streams.
#[derive(Debug)]
pub struct Channel {
    pub id: ChannelId,
    pub rules: ChannelRules,
    pub password_hash: Option<ChannelPasswordHash>,
    pub peers: HashMap<PeerId, PeerRole>,
}

impl Channel {
    /// Creates a new channel seeded with its creator peer (`PeerRole::Host`).
    pub fn new(
        id: ChannelId,
        creator_id: PeerId,
        rules: ChannelRules,
        password_hash: Option<ChannelPasswordHash>,
    ) -> Self {
        let mut peers = HashMap::with_capacity(rules.max_peers as usize);
        peers.insert(creator_id, PeerRole::Host);
        Self {
            id,
            rules,
            password_hash,
            peers,
        }
    }

    /// Returns `true` if the channel is protected by an `Argon2id` password hash.
    #[inline]
    pub fn is_password_protected(&self) -> bool {
        self.password_hash.is_some()
    }

    /// Attempts to add a peer while honoring both channel and global `max_peers` limits.
    pub fn add_peer(
        &mut self,
        peer_id: PeerId,
        role: PeerRole,
        global_max_peers: u16,
    ) -> Result<(), HubError> {
        let effective_cap = self.rules.max_peers.min(global_max_peers) as usize;
        if self.peers.len() >= effective_cap {
            return Err(HubError::domain(
                ErrorCode::ChannelFull,
                format!("channel '{}' is full (limit {effective_cap})", self.id),
            ));
        }
        self.peers.insert(peer_id, role);
        Ok(())
    }

    /// Removes a peer from the channel and returns the remaining peer IDs.
    pub fn remove_peer(&mut self, peer_id: PeerId) -> Vec<PeerId> {
        self.peers.remove(&peer_id);
        self.peers.keys().copied().collect()
    }

    /// Returns `true` if `peer_id` is currently a member of this channel.
    #[inline]
    pub fn contains_peer(&self, peer_id: PeerId) -> bool {
        self.peers.contains_key(&peer_id)
    }

    /// Returns `true` if no peers remain in this channel.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}
