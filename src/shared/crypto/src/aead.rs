//! Authenticated Encryption with Associated Data (`ChaCha20-Poly1305`).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::kdf::derive_aead_material;
use crate::keys::MessageKey;

/// Encrypts `plaintext` with a single-use `MessageKey` using `ChaCha20-Poly1305`.
///
/// Both `header_bytes` and `associated_data` are authenticated as AEAD AAD.
pub fn encrypt_with_message_key(
    message_key: &MessageKey,
    header_bytes: &[u8; 40],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (key_bytes, nonce_bytes) = derive_aead_material(message_key, header_bytes)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes.as_ref()));
    let nonce = Nonce::from_slice(nonce_bytes.as_ref());

    let aad = build_aad(header_bytes, associated_data);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)
}

/// Decrypts `ciphertext` with a single-use `MessageKey` using `ChaCha20-Poly1305`.
///
/// Verifies both `header_bytes` and `associated_data` before returning the
/// `Zeroizing` plaintext buffer.
pub fn decrypt_with_message_key(
    message_key: &MessageKey,
    header_bytes: &[u8; 40],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (key_bytes, nonce_bytes) = derive_aead_material(message_key, header_bytes)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes.as_ref()));
    let nonce = Nonce::from_slice(nonce_bytes.as_ref());

    let aad = build_aad(header_bytes, associated_data);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok(Zeroizing::new(plaintext))
}

fn build_aad(header_bytes: &[u8; 40], associated_data: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header_bytes.len() + associated_data.len());
    aad.extend_from_slice(header_bytes);
    aad.extend_from_slice(associated_data);
    aad
}
