//! Typed error taxonomy for `orbinvexa-client-core`.

use proto::{ErrorCode, PeerId};
use thiserror::Error;

/// Errors returned by ORBINVEXA client operations.
#[derive(Debug, Error)]
pub enum ClientError {
    /// QUIC connection or stream transport failure.
    #[error("transport error: {0}")]
    Transport(String),

    /// TLS verification or configuration failure.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Binary protocol codec or framing error.
    #[error("protocol error: {0}")]
    Proto(#[from] proto::ProtoError),

    /// E2E cryptographic failure (handshake, ratchet, AEAD, BLAKE3).
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),

    /// Remote Hub or Node returned a structured [`ErrorCode`].
    #[error("remote error ({code:?}): {msg}")]
    Remote { code: ErrorCode, msg: String },

    /// Requested peer ID was not found in the active channel.
    #[error("peer {0} not found in channel")]
    PeerNotFound(PeerId),

    /// File transfer BLAKE3 verification failed.
    #[error("file integrity mismatch: expected {expected}, actual {actual}")]
    IntegrityMismatch { expected: String, actual: String },

    /// Operation timed out.
    #[error("operation timed out")]
    Timeout,

    /// Invalid client parameter or state.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Local filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ClientError {
    /// Maps any `ClientError` to a canonical [`ErrorCode`] for structured reporting.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Remote { code, .. } => *code,
            Self::PeerNotFound(_) => ErrorCode::PeerNotFound,
            Self::Crypto(_) | Self::IntegrityMismatch { .. } => ErrorCode::CryptoError,
            Self::Timeout => ErrorCode::Timeout,
            Self::InvalidArgument(_) => ErrorCode::InvalidMessage,
            Self::Proto(proto::ProtoError::PayloadTooLarge { .. }) => ErrorCode::PayloadTooLarge,
            Self::Proto(_) => ErrorCode::InvalidMessage,
            Self::Io(err) => map_io_error_code(err),
            Self::Transport(_) | Self::Tls(_) => ErrorCode::InternalError,
        }
    }
}

/// Maps local OS I/O errors (including Windows file sharing/lock violations) to [`ErrorCode`].
pub fn map_io_error_code(err: &std::io::Error) -> ErrorCode {
    if let Some(os_code) = err.raw_os_error() {
        // Windows ERROR_SHARING_VIOLATION (32) and ERROR_LOCK_VIOLATION (33)
        if os_code == 32 || os_code == 33 {
            return ErrorCode::FileLocked;
        }
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => ErrorCode::FileNotFound,
        std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        std::io::ErrorKind::ResourceBusy => ErrorCode::FileLocked,
        _ => ErrorCode::InternalError,
    }
}
