//! End-to-end cryptographic engine for ORBINVEXA.
//!
//! Provides:
//! - [`RatchetSession`]: Signal-like Double Ratchet (X25519 + HKDF-SHA256 + ChaCha20-Poly1305)
//! - [`Argon2idHasher`] / [`PasswordHasherPort`]: Mandatory `Argon2id` password hashing & verification
//! - [`StreamingHasher`] / [`Blake3Digest`]: `BLAKE3` streaming file integrity verification
//! - [`Zeroize`](zeroize::Zeroize) / [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop) protection for all secret key material

pub mod aead;
pub mod error;
pub mod hardening;
pub mod hash;
pub mod identity;
pub mod kdf;
pub mod keys;
pub mod password;
pub mod ports;
pub mod ratchet;

pub use error::CryptoError;
pub use hardening::harden_process_memory;
pub use hash::{Blake3Digest, StreamingHasher, hash_bytes};
pub use identity::{
    HANDSHAKE_ACK_V2_DOMAIN, HANDSHAKE_INIT_V2_DOMAIN, IdentityKeyPair, IdentityPublicKey,
    build_handshake_ack_v2_transcript, build_handshake_init_v2_transcript, derive_connection_sas,
};
pub use kdf::{ChannelSecretMaterial, derive_channel_secrets, kdf_initial_with_psk};
pub use keys::{ChainKey, DhKeyPair, MessageKey, PublicKeyBytes, RootKey, SecretKeyBytes};
pub use password::{
    Argon2idHasher, Argon2idParams, MIN_PASSWORD_LEN, PasswordHasherPort,
    generate_strong_password, validate_password_strength,
};
pub use ports::E2eCipherPort;
pub use ratchet::{
    EncryptedMessage, MAX_SKIP, RATCHET_HEADER_LEN, RatchetHeader, RatchetSession,
};

/// Cryptographic suite version identifier.
pub const CRYPTO_SUITE_VERSION: u16 = 1;

#[cfg(test)]
mod tests;
