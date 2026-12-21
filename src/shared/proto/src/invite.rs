//! Single-line API-key-style connection token (`orbx_...`).
//!
//! Encodes Hub address, TLS pin (SHA-256 or BLAKE3), channel ID, and optional
//! channel/hub passwords into a compact Base64url string. Sensitive decoded
//! fields are scrubbed from memory on drop via `zeroize`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ChannelId, ProtoError};

/// Mandatory prefix for all ORBINVEXA single-line invite keys.
pub const INVITE_KEY_PREFIX: &str = "orbx_";

/// Current invite key payload schema version.
pub const INVITE_KEY_VERSION: u8 = 1;

/// Upper bound on decoded binary invite payload size (4 KiB).
const MAX_INVITE_PAYLOAD_BYTES: usize = 4096;

/// Digest algorithm used for TLS certificate pinning inside an [`InviteKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PinKind {
    /// Hex-encoded 32-byte SHA-256 SPKI/DER certificate fingerprint.
    Sha256 = 0,
    /// Hex-encoded 32-byte BLAKE3 DER certificate fingerprint.
    Blake3 = 1,
}

/// Decoded ORBINVEXA single-line connection invite key (`orbx_...`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct InviteKey {
    /// Schema version (currently `1`).
    #[zeroize(skip)]
    pub version: u8,
    /// Target Hub `host:port` socket address.
    pub hub_addr: String,
    /// TLS pin algorithm (`Sha256` or `Blake3`).
    #[zeroize(skip)]
    pub pin_kind: PinKind,
    /// Lowercase 64-character hex TLS certificate digest.
    pub pin: String,
    /// Target Hub channel identifier.
    pub channel_id: String,
    /// Optional channel join password.
    pub channel_password: Option<String>,
    /// Optional Hub access password (`require_hub_auth`).
    pub hub_password: Option<String>,
}

/// Compact internal binary representation serialized before Base64url encoding.
#[derive(Serialize, Deserialize)]
struct WireInviteKey {
    version: u8,
    hub_addr: String,
    pin_kind: PinKind,
    pin_bytes: [u8; 32],
    channel_id: String,
    channel_password: Option<String>,
    hub_password: Option<String>,
}

impl InviteKey {
    /// Constructs a new v1 [`InviteKey`], normalizing the hex pin to lowercase.
    pub fn new(
        hub_addr: impl Into<String>,
        pin_kind: PinKind,
        pin_hex: impl AsRef<str>,
        channel_id: impl Into<String>,
        channel_password: Option<String>,
        hub_password: Option<String>,
    ) -> Result<Self, ProtoError> {
        let key = Self {
            version: INVITE_KEY_VERSION,
            hub_addr: hub_addr.into().trim().to_string(),
            pin_kind,
            pin: normalize_hex_pin(pin_hex.as_ref())?,
            channel_id: channel_id.into().trim().to_string(),
            channel_password: channel_password.filter(|s| !s.is_empty()),
            hub_password: hub_password.filter(|s| !s.is_empty()),
        };
        key.validate()?;
        Ok(key)
    }

    /// Validates all domain invariants of this invite key.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.version != INVITE_KEY_VERSION {
            return Err(ProtoError::InvalidInviteKey(format!(
                "unsupported invite key version {} (expected {})",
                self.version, INVITE_KEY_VERSION
            )));
        }
        if self.hub_addr.trim().is_empty() {
            return Err(ProtoError::InvalidInviteKey(
                "hub_addr cannot be empty".to_string(),
            ));
        }
        let _ = decode_hex_32(&self.pin)?;
        ChannelId::new(&self.channel_id)
            .map_err(|e| ProtoError::InvalidInviteKey(format!("invalid channel_id: {e}")))?;
        Ok(())
    }

    /// Encodes this invite key into a compact single-line `orbx_<base64url>` string.
    pub fn encode(&self) -> Result<Zeroizing<String>, ProtoError> {
        self.validate()?;
        let pin_bytes = decode_hex_32(&self.pin)?;
        let wire = WireInviteKey {
            version: self.version,
            hub_addr: self.hub_addr.clone(),
            pin_kind: self.pin_kind,
            pin_bytes,
            channel_id: self.channel_id.clone(),
            channel_password: self.channel_password.clone(),
            hub_password: self.hub_password.clone(),
        };

        let mut raw = bincode_opts()
            .serialize(&wire)
            .map_err(|e| ProtoError::InvalidInviteKey(format!("serialization failed: {e}")))?;
        if raw.len() > MAX_INVITE_PAYLOAD_BYTES {
            raw.zeroize();
            return Err(ProtoError::InvalidInviteKey(
                "encoded invite key exceeds maximum size".to_string(),
            ));
        }

        let mut out = String::with_capacity(INVITE_KEY_PREFIX.len() + (raw.len() * 4) / 3 + 4);
        out.push_str(INVITE_KEY_PREFIX);
        URL_SAFE_NO_PAD.encode_string(&raw, &mut out);
        raw.zeroize();
        Ok(Zeroizing::new(out))
    }

    /// Decodes and validates an `orbx_<base64url>` single-line invite key.
    pub fn decode(raw: &str) -> Result<Self, ProtoError> {
        let trimmed = raw.trim();
        let encoded = trimmed.strip_prefix(INVITE_KEY_PREFIX).ok_or_else(|| {
            ProtoError::InvalidInviteKey(format!(
                "missing required '{INVITE_KEY_PREFIX}' prefix"
            ))
        })?;
        if encoded.is_empty() {
            return Err(ProtoError::InvalidInviteKey(
                "empty invite key payload".to_string(),
            ));
        }

        let mut bytes = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|e| ProtoError::InvalidInviteKey(format!("base64url decode failed: {e}")))?;

        if bytes.len() > MAX_INVITE_PAYLOAD_BYTES {
            bytes.zeroize();
            return Err(ProtoError::InvalidInviteKey(
                "invite key payload exceeds maximum size".to_string(),
            ));
        }

        let wire_res: Result<WireInviteKey, _> = bincode_opts().deserialize(&bytes);
        bytes.zeroize();
        let wire = wire_res
            .map_err(|e| ProtoError::InvalidInviteKey(format!("payload decode failed: {e}")))?;

        let key = Self {
            version: wire.version,
            hub_addr: wire.hub_addr,
            pin_kind: wire.pin_kind,
            pin: encode_hex_32(&wire.pin_bytes),
            channel_id: wire.channel_id,
            channel_password: wire.channel_password.filter(|s| !s.is_empty()),
            hub_password: wire.hub_password.filter(|s| !s.is_empty()),
        };
        key.validate()?;
        Ok(key)
    }
}

impl fmt::Debug for InviteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteKey")
            .field("version", &self.version)
            .field("hub_addr", &self.hub_addr)
            .field("pin_kind", &self.pin_kind)
            .field("pin_prefix", &&self.pin[..self.pin.len().min(12)])
            .field("channel_id", &self.channel_id)
            .field("has_channel_password", &self.channel_password.is_some())
            .field("has_hub_password", &self.hub_password.is_some())
            .finish()
    }
}

fn bincode_opts() -> impl Options {
    bincode::DefaultOptions::new()
        .with_limit(MAX_INVITE_PAYLOAD_BYTES as u64)
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

fn normalize_hex_pin(raw: &str) -> Result<String, ProtoError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t' | '\r' | '\n'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let bytes = decode_hex_32(&cleaned)?;
    Ok(encode_hex_32(&bytes))
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], ProtoError> {
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(ProtoError::InvalidInviteKey(
            "TLS pin must be a 64-character hex digest".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ProtoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtoError::InvalidInviteKey(
            "TLS pin contains non-hexadecimal characters".to_string(),
        )),
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
