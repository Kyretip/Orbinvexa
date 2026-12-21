//! Typed error taxonomy for the ORBINVEXA cryptographic layer.

use thiserror::Error;

/// Errors returned by ORBINVEXA cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// X25519 Diffie-Hellman produced a non-contributory (low-order / all-zero) shared secret.
    #[error("weak or non-contributory X25519 shared secret rejected")]
    WeakSharedSecret,

    /// Key derivation expansion failed.
    #[error("key derivation failed")]
    KdfFailed,

    /// AEAD encryption failed.
    #[error("AEAD encryption failed")]
    EncryptionFailed,

    /// AEAD authentication tag verification or message decryption failed.
    #[error("AEAD authentication failed (corrupted or tampered packet)")]
    AuthenticationFailed,

    /// Serialized encrypted message or header is malformed.
    #[error("malformed encrypted message format")]
    InvalidMessageFormat,

    /// Ratchet session has not yet established a sending chain (responder must receive first).
    #[error("ratchet session is not ready to send before receiving peer's initial message")]
    SessionNotReady,

    /// Incoming message skipped more counters than allowed by `MAX_SKIP`.
    #[error("skipped message count {requested} exceeds limit of {max}")]
    TooManySkippedMessages { requested: u32, max: usize },

    /// Message sequence counter overflowed `u32::MAX`.
    #[error("ratchet message counter overflow")]
    MessageCounterOverflow,

    /// Argon2id hashing or PHC parsing failed.
    #[error("Argon2id password operation failed: {0}")]
    PasswordHashError(String),

    /// Rejected a PHC password hash that does not use `Argon2id`.
    #[error("unsupported password hash algorithm; Argon2id is mandatory")]
    UnsupportedPasswordAlgorithm,

    /// Failed to parse a hexadecimal BLAKE3 digest.
    #[error("invalid hexadecimal BLAKE3 digest")]
    InvalidHexDigest,

    /// Invalid or malformed Ed25519 identity key.
    #[error("invalid Ed25519 identity key")]
    InvalidIdentityKey,

    /// Ed25519 digital signature verification failed (possible tampering or unauthorized peer).
    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,

    /// Password does not satisfy minimum strength requirements.
    #[error("password must be at least {min_len} characters and non-whitespace")]
    WeakPassword { min_len: usize },

    /// Underlying I/O error during streaming file hashing.
    #[error("I/O error while hashing stream: {0}")]
    IoError(#[from] std::io::Error),
}
