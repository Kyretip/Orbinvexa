//! End-to-end cryptographic primitives for VEX.
//!
//! Implements Signal-like key agreement, ratcheting, AEAD, `Argon2id` password
//! derivation, and `zeroize`-backed sensitive key material handling.

/// Cryptographic suite version identifier.
pub const CRYPTO_SUITE_VERSION: u16 = 1;
