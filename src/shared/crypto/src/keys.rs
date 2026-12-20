//! Strongly typed cryptographic keys with mandatory `zeroize` memory scrubbing.

use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// 32-byte raw secret key material automatically scrubbed from RAM on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyBytes([u8; 32]);

impl SecretKeyBytes {
    /// Wraps a 32-byte secret array.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the underlying secret bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Crate-internal explicit clone used exclusively for atomic ratchet transitions.
    #[inline]
    pub(crate) fn clone_secret(&self) -> Self {
        Self(self.0)
    }
}

impl fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyBytes([REDACTED])")
    }
}

/// Double Ratchet Root Key (32 bytes, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RootKey(SecretKeyBytes);

impl RootKey {
    /// Creates a `RootKey` from secret bytes.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(SecretKeyBytes::new(bytes))
    }

    /// Borrows the underlying 32-byte root key.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKey([REDACTED])")
    }
}

/// Double Ratchet Symmetric Chain Key (32 bytes, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ChainKey(SecretKeyBytes);

impl ChainKey {
    /// Creates a `ChainKey` from secret bytes.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(SecretKeyBytes::new(bytes))
    }

    /// Borrows the underlying 32-byte chain key.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[inline]
    pub(crate) fn clone_secret(&self) -> Self {
        Self(self.0.clone_secret())
    }
}

impl fmt::Debug for ChainKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChainKey([REDACTED])")
    }
}

/// Single-use per-message encryption key (32 bytes, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKey(SecretKeyBytes);

impl MessageKey {
    /// Creates a `MessageKey` from secret bytes.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(SecretKeyBytes::new(bytes))
    }

    /// Borrows the underlying 32-byte message key.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for MessageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageKey([REDACTED])")
    }
}

/// 32-byte X25519 public key value object.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PublicKeyBytes(pub [u8; 32]);

impl PublicKeyBytes {
    /// Creates a `PublicKeyBytes` from a 32-byte array.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the 32-byte representation.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for PublicKeyBytes {
    #[inline]
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<PublicKeyBytes> for [u8; 32] {
    #[inline]
    fn from(pk: PublicKeyBytes) -> Self {
        pk.0
    }
}

impl fmt::Debug for PublicKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKeyBytes({:02x}{:02x}{:02x}{:02x}..{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[30], self.0[31]
        )
    }
}

/// X25519 Diffie-Hellman key pair whose private scalar is zeroized on drop.
pub struct DhKeyPair {
    secret: StaticSecret,
    public: PublicKeyBytes,
}

impl DhKeyPair {
    /// Generates a fresh cryptographically secure X25519 key pair using `OsRng`.
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKeyBytes::new(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    /// Constructs a `DhKeyPair` from raw secret bytes and scrubs the input copy.
    pub fn from_secret_bytes(mut raw: [u8; 32]) -> Self {
        let secret = StaticSecret::from(raw);
        raw.zeroize();
        let public = PublicKeyBytes::new(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    /// Returns the public key portion of this key pair.
    #[inline]
    pub const fn public_key(&self) -> PublicKeyBytes {
        self.public
    }

    /// Performs X25519 Diffie-Hellman and rejects non-contributory (low-order) points.
    pub fn diffie_hellman(
        &self,
        their_public: &PublicKeyBytes,
    ) -> Result<SecretKeyBytes, CryptoError> {
        let peer_pk = PublicKey::from(*their_public.as_bytes());
        let shared = self.secret.diffie_hellman(&peer_pk);
        if !shared.was_contributory() {
            return Err(CryptoError::WeakSharedSecret);
        }
        Ok(SecretKeyBytes::new(shared.to_bytes()))
    }
}

impl fmt::Debug for DhKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DhKeyPair")
            .field("public", &self.public)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}
