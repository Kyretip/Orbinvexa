//! Hexagonal port for E2E session encryption/decryption.

use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::ratchet::{EncryptedMessage, RatchetSession};

/// Transport-agnostic E2E encryption port.
pub trait E2eCipherPort: Send {
    /// Encrypts plaintext and authenticates `associated_data`.
    fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<EncryptedMessage, CryptoError>;

    /// Decrypts `message` and verifies `associated_data`, returning a zeroizing plaintext buffer.
    fn decrypt(
        &mut self,
        message: &EncryptedMessage,
        associated_data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

impl E2eCipherPort for RatchetSession {
    fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<EncryptedMessage, CryptoError> {
        RatchetSession::encrypt(self, plaintext, associated_data)
    }

    fn decrypt(
        &mut self,
        message: &EncryptedMessage,
        associated_data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        RatchetSession::decrypt(self, message, associated_data)
    }
}
