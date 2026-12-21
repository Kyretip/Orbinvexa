//! Channel domain entity, rules, and Argon2id-hashed password storage.

use proto::{ChannelId, ErrorCode, PeerId, PeerRole};
use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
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
///
/// Tracks opaque ownership via `BLAKE3(owner_token)` (plaintext `owner_token` is never stored on the Hub),
/// mandatory channel TTL (`expires_at`), and Master grace-period tracking (`owner_disconnected_at`).
pub struct Channel {
    pub id: ChannelId,
    pub rules: ChannelRules,
    pub password_hash: Option<ChannelPasswordHash>,
    pub peers: HashMap<PeerId, PeerRole>,
    /// `BLAKE3` digest of the 32-byte `owner_token` issued solely to the channel creator.
    owner_token_hash: [u8; 32],
    /// Currently attached owner peer ID (`None` while disconnected during grace window).
    pub owner_peer_id: Option<PeerId>,
    /// Timestamp when the owner disconnected without explicitly closing the channel.
    pub owner_disconnected_at: Option<Instant>,
    /// Monotonic timestamp when this channel was allocated.
    pub created_at: Instant,
    /// Optional monotonic expiration deadline (`None` only when Hub opt-in allows unlimited TTL).
    pub expires_at: Option<Instant>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.owner_token_hash.zeroize();
    }
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.id)
            .field("rules", &self.rules)
            .field("password_hash", &self.password_hash)
            .field("peer_count", &self.peers.len())
            .field("owner_token_hash", &"[REDACTED]")
            .field("owner_peer_id", &self.owner_peer_id)
            .field("has_owner_disconnected", &self.owner_disconnected_at.is_some())
            .field("has_expiry", &self.expires_at.is_some())
            .finish()
    }
}

impl Channel {
    /// Creates a new channel seeded with its creator peer (`PeerRole::Host`),
    /// `BLAKE3(owner_token)` digest, and optional monotonic TTL.
    pub fn new(
        id: ChannelId,
        creator_id: PeerId,
        rules: ChannelRules,
        password_hash: Option<ChannelPasswordHash>,
        owner_token_hash: [u8; 32],
        ttl: Option<Duration>,
    ) -> Self {
        let now = Instant::now();
        let mut peers = HashMap::with_capacity(rules.max_peers as usize);
        peers.insert(creator_id, PeerRole::Host);
        Self {
            id,
            rules,
            password_hash,
            peers,
            owner_token_hash,
            owner_peer_id: Some(creator_id),
            owner_disconnected_at: None,
            created_at: now,
            expires_at: ttl.and_then(|d| now.checked_add(d)),
        }
    }

    /// Constant-time verification of a candidate 32-byte `owner_token` against `BLAKE3(owner_token)`.
    #[inline]
    pub fn verify_owner_token(&self, candidate: &[u8; 32]) -> bool {
        let digest = crypto::hash_bytes(candidate);
        bool::from(digest.as_bytes().ct_eq(&self.owner_token_hash))
    }

    /// Returns `true` if the channel's mandatory TTL deadline has elapsed at `now`.
    #[inline]
    pub fn is_expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|deadline| now >= deadline)
    }

    /// Returns `true` if the owner disconnected without closing and `grace` has elapsed at `now`.
    #[inline]
    pub fn is_owner_grace_expired(&self, now: Instant, grace: Duration) -> bool {
        self.owner_peer_id.is_none()
            && self
                .owner_disconnected_at
                .is_some_and(|disc| now.saturating_duration_since(disc) >= grace)
    }

    /// Returns remaining TTL in whole seconds at `now` (`None` if unlimited).
    #[inline]
    pub fn remaining_ttl_secs(&self, now: Instant) -> Option<u64> {
        self.expires_at
            .map(|deadline| deadline.saturating_duration_since(now).as_secs())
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
