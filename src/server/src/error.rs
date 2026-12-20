//! Typed error definitions for `orbinvexa-hub`.

use proto::ErrorCode;
use thiserror::Error;

/// Internal and domain errors for `orbinvexa-hub`.
#[derive(Debug, Error)]
pub enum HubError {
    /// Configuration loading or validation failed.
    #[error("configuration error: {0}")]
    Config(String),

    /// TLS certificate generation or rustls setup failed.
    #[error("TLS setup failed: {0}")]
    Tls(String),

    /// QUIC transport bind or I/O error.
    #[error("QUIC transport error: {0}")]
    Transport(String),

    /// Protocol framing or codec error.
    #[error("protocol error: {0}")]
    Proto(#[from] proto::ProtoError),

    /// Cryptographic error (Argon2id hashing/verification).
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),

    /// Domain-level rejection mapped directly to wire [`ErrorCode`].
    #[error("domain error ({code:?}): {message}")]
    Domain { code: ErrorCode, message: String },

    /// Underlying standard I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl HubError {
    /// Helper to construct a domain error mapped to a wire [`ErrorCode`].
    pub fn domain(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Domain {
            code,
            message: message.into(),
        }
    }

    /// Maps any `HubError` to an appropriate wire [`ErrorCode`].
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Domain { code, .. } => *code,
            Self::Proto(proto::ProtoError::PayloadTooLarge { .. }) => ErrorCode::PayloadTooLarge,
            Self::Proto(_) => ErrorCode::InvalidMessage,
            Self::Crypto(_) => ErrorCode::CryptoError,
            Self::Config(_) | Self::Tls(_) | Self::Transport(_) | Self::Io(_) => {
                ErrorCode::InternalError
            }
        }
    }
}
