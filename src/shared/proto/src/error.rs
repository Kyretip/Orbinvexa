//! Standard wire error codes and protocol codec errors.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standardized error codes exchanged over Control and E2E planes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum ErrorCode {
    /// Authentication token or credential check failed.
    AuthFailed = 1001,
    /// Target channel does not exist.
    ChannelNotFound = 1002,
    /// Channel has reached its configured `max_peers` limit.
    ChannelFull = 1003,
    /// Provided channel password did not verify.
    InvalidPassword = 1004,
    /// Peer exceeded Hub or Node rate limits.
    RateLimited = 1005,
    /// Target peer is no longer connected.
    PeerDisconnected = 1006,
    /// Target peer ID does not exist in the channel.
    PeerNotFound = 1007,
    /// Client or Hub privacy/security policy rejected the connection.
    PolicyViolation = 1008,
    /// Target file is currently locked by another process.
    FileLocked = 2001,
    /// Requested file or directory does not exist.
    FileNotFound = 2002,
    /// Operation denied by filesystem or policy permissions.
    PermissionDenied = 2003,
    /// Malformed or unexpected protocol message.
    InvalidMessage = 3001,
    /// Frame or payload exceeded allowed maximum size.
    PayloadTooLarge = 3002,
    /// End-to-end cryptographic verification or decryption failed.
    CryptoError = 3003,
    /// Remote command execution failed to spawn or complete.
    ExecutionFailed = 4001,
    /// Operation timed out.
    Timeout = 4002,
    /// Unclassified internal error.
    InternalError = 5000,
    /// Server verification/processing queue is temporarily saturated; client should retry shortly.
    ServerBusy = 1009,
    /// Connection was evicted due to configured idle timeout or critical Hub load pressure.
    IdleEvicted = 1010,
}

/// Local errors produced during protocol framing or serialization.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Binary serialization failed.
    #[error("binary serialization failed: {0}")]
    Serialize(String),

    /// Binary deserialization failed.
    #[error("binary deserialization failed: {0}")]
    Deserialize(String),

    /// Raw envelope frame is shorter than the fixed 5-byte header.
    #[error("envelope frame truncated: got {actual} bytes, expected at least {expected}")]
    TruncatedEnvelope { expected: usize, actual: usize },

    /// Unknown `StreamType` discriminant in wire header.
    #[error("unknown stream type tag: {0}")]
    UnknownStreamType(u8),

    /// Payload exceeds configured maximum bound.
    #[error("payload size {actual} exceeds limit of {limit} bytes")]
    PayloadTooLarge { actual: usize, limit: usize },

    /// Domain field validation failed.
    #[error("invalid field '{field}': {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },

    /// Invite key (`orbx_...`) encoding or decoding failed.
    #[error("invalid invite key: {0}")]
    InvalidInviteKey(String),
}
