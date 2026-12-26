//! Ed25519 peer identity keys, domain-separated handshake transcripts,
//! and human-verifiable BLAKE3 64-bit Connection SAS (`XXXX-XXXX-XXXX-XXXX`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;

/// Domain separator for authenticated `HandshakeInitV2` signatures.
pub const HANDSHAKE_INIT_V2_DOMAIN: &[u8] = b"orbinvexa-hs-init-v2";

/// Domain separator for authenticated `HandshakeAckV2` signatures.
pub const HANDSHAKE_ACK_V2_DOMAIN: &[u8] = b"orbinvexa-hs-ack-v2";

/// Domain separator for BLAKE3 64-bit Connection SAS (`XXXX-XXXX-XXXX-XXXX`, `ORBX-07`).
const CONNECTION_SAS_DOMAIN: &[u8] = b"orbinvexa-sas-v2";

/// Domain separator for keyed BLAKE3 `e2e_psk` commitment inside handshake transcripts (`ORBX-01`).
const HANDSHAKE_PSK_BIND_CONTEXT: &[u8] = b"orbinvexa-hs-psk-bind-v1";

/// 32-byte Ed25519 public identity key value object.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IdentityPublicKey(pub [u8; 32]);

impl IdentityPublicKey {
    /// Wraps raw 32-byte Ed25519 public key bytes.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte public key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality comparison against another [`IdentityPublicKey`].
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }

    /// Encodes the 32-byte public key as lowercase 64-character hex.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &b in &self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Parses a 64-character hex string (optionally containing `:` or `-` separators).
    pub fn from_hex(raw: &str) -> Result<Self, CryptoError> {
        let cleaned: String = raw
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t' | '\r' | '\n'))
            .collect();
        if cleaned.len() != 64 || !cleaned.is_ascii() {
            return Err(CryptoError::InvalidIdentityKey);
        }
        let mut bytes = [0u8; 32];
        let raw_bytes = cleaned.as_bytes();
        for i in 0..32 {
            let hi = hex_nibble(raw_bytes[i * 2])?;
            let lo = hex_nibble(raw_bytes[i * 2 + 1])?;
            bytes[i] = (hi << 4) | lo;
        }
        // Validate curve point decompression eagerly so malformed keys fail fast.
        let _ = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidIdentityKey)?;
        Ok(Self(bytes))
    }

    /// Strictly verifies a domain-separated Ed25519 signature (`verify_strict` prevents malleability).
    pub fn verify(
        &self,
        domain: &[u8],
        msg: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<(), CryptoError> {
        let verifying_key =
            VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidIdentityKey)?;
        let sig = Signature::from_bytes(signature_bytes);
        let digest = domain_digest(domain, msg);
        verifying_key
            .verify_strict(&digest, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IdentityPublicKey({:02x}{:02x}{:02x}{:02x}..{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[30], self.0[31]
        )
    }
}

/// Ed25519 identity keypair whose private scalar is automatically scrubbed from RAM on drop.
pub struct IdentityKeyPair {
    signing_key: SigningKey,
    public: IdentityPublicKey,
}

impl IdentityKeyPair {
    /// Generates a fresh Ed25519 identity keypair using `OsRng`.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let public = IdentityPublicKey::new(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            public,
        }
    }

    /// Constructs an [`IdentityKeyPair`] from raw 32-byte secret seed and scrubs the caller's buffer.
    pub fn from_bytes(mut secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        secret.zeroize();
        let public = IdentityPublicKey::new(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            public,
        }
    }

    /// Exports the raw 32-byte Ed25519 secret seed inside a [`Zeroizing`] guard (for `0600` disk persistence).
    #[inline]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Returns the public key corresponding to this identity.
    #[inline]
    pub const fn public_key(&self) -> IdentityPublicKey {
        self.public
    }

    /// Signs `msg` under explicit domain separation using BLAKE3 pre-hashing + Ed25519.
    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> [u8; 64] {
        let digest = domain_digest(domain, msg);
        self.signing_key.sign(&digest).to_bytes()
    }

    /// Verifies a signature produced by this keypair's public key.
    pub fn verify(
        &self,
        domain: &[u8],
        msg: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<(), CryptoError> {
        self.public.verify(domain, msg, signature_bytes)
    }
}

impl Clone for IdentityKeyPair {
    fn clone(&self) -> Self {
        let secret = self.secret_bytes();
        Self::from_bytes(*secret)
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public", &self.public)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Derives a 64-bit human-verifiable Connection SAS (`XXXX-XXXX-XXXX-XXXX`, 16 uppercase hex chars)
/// from `channel_id`, canonical `hub_pin_bytes`, `controller_pk`, and `node_pk` via domain-separated
/// `BLAKE3` (`ORBX-07`).
///
/// Ephemeral per-stream X25519 keys are deliberately excluded so the SAS remains constant across
/// all streams in the same authenticated session for reliable human out-of-band verification.
pub fn derive_connection_sas(
    channel_id: &str,
    hub_pin_bytes: &[u8; 32],
    controller_pk: &[u8; 32],
    node_pk: &[u8; 32],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CONNECTION_SAS_DOMAIN);
    hasher.update(&(channel_id.len() as u32).to_be_bytes());
    hasher.update(channel_id.as_bytes());
    hasher.update(hub_pin_bytes);
    hasher.update(controller_pk);
    hasher.update(node_pk);
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

/// Builds the canonical transcript signed in `E2eMsg::HandshakeInitV2`, cryptographically binding:
/// - `channel_id` and canonical `hub_pin_bytes`
/// - `(initiator_peer_id, target_peer_id, stream_type)` (`ORBX-02` stream misrouting defense)
/// - `ephemeral_public_key`
/// - optional channel `e2e_psk` keyed commitment (`ORBX-01` rogue Node/Hub defense)
pub fn build_handshake_init_v2_transcript(
    channel_id: &str,
    hub_pin_bytes: &[u8; 32],
    initiator_peer_id: u32,
    target_peer_id: u32,
    stream_type: u8,
    ephemeral_public_key: &[u8; 32],
    e2e_psk: Option<&[u8; 32]>,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(4 + channel_id.len() + 32 + 4 + 4 + 1 + 32 + 33));
    out.extend_from_slice(&(channel_id.len() as u32).to_be_bytes());
    out.extend_from_slice(channel_id.as_bytes());
    out.extend_from_slice(hub_pin_bytes);
    out.extend_from_slice(&initiator_peer_id.to_be_bytes());
    out.extend_from_slice(&target_peer_id.to_be_bytes());
    out.push(stream_type);
    out.extend_from_slice(ephemeral_public_key);
    append_psk_commitment(&mut out, e2e_psk);
    out
}

/// Builds the canonical transcript signed in `E2eMsg::HandshakeAckV2`, cryptographically binding:
/// - `channel_id` and canonical `hub_pin_bytes`
/// - `(initiator_peer_id, target_peer_id, stream_type)` (`ORBX-02` stream misrouting defense)
/// - `initiator_ephemeral_pk`, `responder_ephemeral_pk`, and `controller_public_key`
/// - optional channel `e2e_psk` keyed commitment (`ORBX-01` rogue Node/Hub defense)
#[allow(clippy::too_many_arguments)]
pub fn build_handshake_ack_v2_transcript(
    channel_id: &str,
    hub_pin_bytes: &[u8; 32],
    initiator_peer_id: u32,
    target_peer_id: u32,
    stream_type: u8,
    initiator_ephemeral_pk: &[u8; 32],
    responder_ephemeral_pk: &[u8; 32],
    controller_public_key: &[u8; 32],
    e2e_psk: Option<&[u8; 32]>,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        4 + channel_id.len() + 32 + 4 + 4 + 1 + 32 * 3 + 33,
    ));
    out.extend_from_slice(&(channel_id.len() as u32).to_be_bytes());
    out.extend_from_slice(channel_id.as_bytes());
    out.extend_from_slice(hub_pin_bytes);
    out.extend_from_slice(&initiator_peer_id.to_be_bytes());
    out.extend_from_slice(&target_peer_id.to_be_bytes());
    out.push(stream_type);
    out.extend_from_slice(initiator_ephemeral_pk);
    out.extend_from_slice(responder_ephemeral_pk);
    out.extend_from_slice(controller_public_key);
    append_psk_commitment(&mut out, e2e_psk);
    out
}

fn append_psk_commitment(out: &mut Vec<u8>, e2e_psk: Option<&[u8; 32]>) {
    match e2e_psk {
        Some(psk) => {
            out.push(1u8);
            let tag = blake3::keyed_hash(psk, HANDSHAKE_PSK_BIND_CONTEXT);
            out.extend_from_slice(tag.as_bytes());
        }
        None => {
            out.push(0u8);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
}

fn domain_digest(domain: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(domain.len() as u32).to_be_bytes());
    hasher.update(domain);
    hasher.update(&(msg.len() as u64).to_be_bytes());
    hasher.update(msg);
    *hasher.finalize().as_bytes()
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidIdentityKey),
    }
}
