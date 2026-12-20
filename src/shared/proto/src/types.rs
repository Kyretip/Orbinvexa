//! Strong domain newtypes for the ORBINVEXA protocol (lightweight DDD).

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::ProtoError;

/// Unique identifier for a peer within a Hub channel.
///
/// `PeerId::HUB` (`0`) addresses the central blind relay control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PeerId(pub u32);

impl PeerId {
    /// Reserved target ID addressing the Hub control plane.
    pub const HUB: Self = Self(0);

    /// Creates a new `PeerId`.
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u32` identifier.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Returns `true` if this identifier addresses the Hub control plane.
    #[inline]
    pub const fn is_hub(self) -> bool {
        self.0 == 0
    }
}

impl From<u32> for PeerId {
    #[inline]
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<PeerId> for u32 {
    #[inline]
    fn from(value: PeerId) -> Self {
        value.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer#{}", self.0)
    }
}

/// Monotonic request correlation identifier for E2E RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(pub u64);

impl RequestId {
    /// Creates a new `RequestId`.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64`.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for RequestId {
    #[inline]
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<RequestId> for u64 {
    #[inline]
    fn from(value: RequestId) -> Self {
        value.0
    }
}

/// Validated non-empty channel identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChannelId(String);

impl ChannelId {
    /// Maximum allowed length of a channel identifier in bytes.
    pub const MAX_LEN: usize = 64;

    /// Constructs a validated `ChannelId`.
    pub fn new(raw: impl Into<String>) -> Result<Self, ProtoError> {
        let s = raw.into();
        if s.is_empty() || s.len() > Self::MAX_LEN {
            return Err(ProtoError::InvalidField {
                field: "channel_id",
                reason: "must be 1..=64 bytes",
            });
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ProtoError::InvalidField {
                field: "channel_id",
                reason: "only ASCII alphanumeric, '-' and '_' are allowed",
            });
        }
        Ok(Self(s))
    }

    /// Returns the inner channel ID as `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the inner `String`.
    #[inline]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
