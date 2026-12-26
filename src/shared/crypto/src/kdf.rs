//! Key Derivation Functions (`HKDF-SHA256` and `HMAC-SHA256`) for the Double Ratchet.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::{ChainKey, MessageKey, RootKey, SecretKeyBytes};
use crate::password::validate_password_strength;

type HmacSha256 = Hmac<Sha256>;

const INITIAL_SALT: &[u8] = b"orbinvexa-e2e-initial-salt-v1";
const INITIAL_INFO: &[u8] = b"orbinvexa-e2e-root-chain-init-v1";
const INITIAL_PSK_INFO: &[u8] = b"orbinvexa-e2e-root-chain-init-psk-v2";
const ROOT_KDF_INFO: &[u8] = b"orbinvexa-e2e-dh-ratchet-rk-v1";
const AEAD_SALT: &[u8] = b"orbinvexa-e2e-chacha20poly1305-v1";
const CHANNEL_HUB_JOIN_INFO: &[u8] = b"orbinvexa-channel-hub-join-v1";
const CHANNEL_E2E_PSK_INFO: &[u8] = b"orbinvexa-channel-e2e-psk-v1";

const MSG_KEY_CONSTANT: &[u8] = &[0x01];
const CHAIN_KEY_CONSTANT: &[u8] = &[0x02];

/// Domain-separated channel secrets derived one-way from a raw channel password and canonical
/// Hub TLS leaf certificate SHA-256 bytes (`ORBX-01`).
///
/// - `hub_join_secret`: Sent to `orbinvexa-hub` for Argon2id channel gatekeeping (NEVER reveals `e2e_psk`).
/// - `e2e_psk`: Kept strictly in Controller & Node RAM; mixed into E2E handshakes & Double Ratchet root key.
#[derive(Clone)]
pub struct ChannelSecretMaterial {
    pub hub_join_secret: Zeroizing<String>,
    pub e2e_psk: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for ChannelSecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelSecretMaterial")
            .field("hub_join_secret", &"[REDACTED]")
            .field("e2e_psk", &"[REDACTED]")
            .finish()
    }
}

/// Validates `raw_password` against [`crate::MIN_PASSWORD_LEN`] and derives two cryptographically
/// independent, one-way secrets bound to `hub_pin_bytes` via `HKDF-SHA256`:
/// 1. `hub_join_secret` (64 lowercase hex chars sent to the Hub)
/// 2. `e2e_psk` (32 bytes kept strictly end-to-end in Controller/Node RAM)
pub fn derive_channel_secrets(
    raw_password: &str,
    hub_pin_bytes: &[u8; 32],
) -> Result<ChannelSecretMaterial, CryptoError> {
    // Validate raw user password strength BEFORE HKDF so weak passwords never bypass MIN_PASSWORD_LEN.
    validate_password_strength(raw_password)?;

    let hk = Hkdf::<Sha256>::new(Some(hub_pin_bytes), raw_password.as_bytes());

    let mut hub_raw = Zeroizing::new([0u8; 32]);
    hk.expand(CHANNEL_HUB_JOIN_INFO, hub_raw.as_mut())
        .map_err(|_| CryptoError::KdfFailed)?;

    let mut e2e_psk = Zeroizing::new([0u8; 32]);
    hk.expand(CHANNEL_E2E_PSK_INFO, e2e_psk.as_mut())
        .map_err(|_| CryptoError::KdfFailed)?;

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hub_hex = String::with_capacity(64);
    for &b in hub_raw.as_ref() {
        hub_hex.push(HEX[(b >> 4) as usize] as char);
        hub_hex.push(HEX[(b & 0x0f) as usize] as char);
    }

    Ok(ChannelSecretMaterial {
        hub_join_secret: Zeroizing::new(hub_hex),
        e2e_psk,
    })
}

/// Derives the initial `(RootKey, ChainKey)` pair from the initial X25519 shared secret
/// using `HKDF-SHA256`.
pub fn kdf_initial(shared_secret: &SecretKeyBytes) -> Result<(RootKey, ChainKey), CryptoError> {
    kdf_initial_with_psk(shared_secret, None)
}

/// Derives the initial `(RootKey, ChainKey)` pair from the initial X25519 shared secret and an
/// optional end-to-end channel `e2e_psk` (`ORBX-01`) via `HKDF-SHA256`.
pub fn kdf_initial_with_psk(
    shared_secret: &SecretKeyBytes,
    e2e_psk: Option<&[u8; 32]>,
) -> Result<(RootKey, ChainKey), CryptoError> {
    let mut okm = Zeroizing::new([0u8; 64]);
    match e2e_psk {
        Some(psk) => {
            let mut ikm = Zeroizing::new([0u8; 64]);
            ikm[..32].copy_from_slice(shared_secret.as_bytes());
            ikm[32..].copy_from_slice(psk);
            let hk = Hkdf::<Sha256>::new(Some(INITIAL_SALT), ikm.as_ref());
            hk.expand(INITIAL_PSK_INFO, okm.as_mut())
                .map_err(|_| CryptoError::KdfFailed)?;
        }
        None => {
            let hk = Hkdf::<Sha256>::new(Some(INITIAL_SALT), shared_secret.as_bytes());
            hk.expand(INITIAL_INFO, okm.as_mut())
                .map_err(|_| CryptoError::KdfFailed)?;
        }
    }

    let mut rk = [0u8; 32];
    let mut ck = [0u8; 32];
    rk.copy_from_slice(&okm[..32]);
    ck.copy_from_slice(&okm[32..]);

    Ok((RootKey::new(rk), ChainKey::new(ck)))
}

/// Root KDF (`KDF_RK`): advances the `RootKey` with a fresh DH output to yield
/// `(next_root_key, new_chain_key)` via `HKDF-SHA256`.
pub fn kdf_root(
    root_key: &RootKey,
    dh_output: &SecretKeyBytes,
) -> Result<(RootKey, ChainKey), CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(root_key.as_bytes()), dh_output.as_bytes());
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(ROOT_KDF_INFO, okm.as_mut())
        .map_err(|_| CryptoError::KdfFailed)?;

    let mut next_rk = [0u8; 32];
    let mut next_ck = [0u8; 32];
    next_rk.copy_from_slice(&okm[..32]);
    next_ck.copy_from_slice(&okm[32..]);

    Ok((RootKey::new(next_rk), ChainKey::new(next_ck)))
}

/// Symmetric Chain KDF (`KDF_CK`): advances a `ChainKey` by one step using `HMAC-SHA256`
/// to produce `(next_chain_key, single_use_message_key)`.
pub fn kdf_chain(chain_key: &ChainKey) -> Result<(ChainKey, MessageKey), CryptoError> {
    let mut mk_mac =
        HmacSha256::new_from_slice(chain_key.as_bytes()).map_err(|_| CryptoError::KdfFailed)?;
    mk_mac.update(MSG_KEY_CONSTANT);
    let mut mk_raw = mk_mac.finalize().into_bytes();
    let mk_arr: [u8; 32] = mk_raw.into();
    zeroize::Zeroize::zeroize(mk_raw.as_mut_slice());

    let mut ck_mac =
        HmacSha256::new_from_slice(chain_key.as_bytes()).map_err(|_| CryptoError::KdfFailed)?;
    ck_mac.update(CHAIN_KEY_CONSTANT);
    let mut ck_raw = ck_mac.finalize().into_bytes();
    let ck_arr: [u8; 32] = ck_raw.into();
    zeroize::Zeroize::zeroize(ck_raw.as_mut_slice());

    Ok((ChainKey::new(ck_arr), MessageKey::new(mk_arr)))
}

/// Derives a unique 32-byte ChaCha20-Poly1305 key and 12-byte nonce from a single-use
/// `MessageKey` bound to the serialized 40-byte ratchet header.
pub fn derive_aead_material(
    message_key: &MessageKey,
    header_bytes: &[u8; 40],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>), CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(AEAD_SALT), message_key.as_bytes());
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(header_bytes, okm.as_mut())
        .map_err(|_| CryptoError::KdfFailed)?;

    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);

    Ok((key, nonce))
}
