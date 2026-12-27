//! Hexagonal serialization port (`MessageCodec`) and bounded `bincode` adapter.

use bincode::Options;
use serde::{Serialize, de::DeserializeOwned};

use crate::control::{ControlMsg, NicknamePolicy, default_evict_idle_under_pressure};
use crate::e2e::{E2eMsg, ShellType};
use crate::error::ProtoError;

/// Wire layout of legacy `ControlMsg::ServerCapabilities` (pre-Phase 10A) in fixed-int bincode:
/// `[variant: u32 = 0][protocol_version: u16][nickname_policy: u32]`.
#[derive(serde::Deserialize)]
struct LegacyServerCapabilitiesWire {
    variant: u32,
    protocol_version: u16,
    nickname_policy: NicknamePolicy,
}

/// Wire layout of legacy `E2eMsg::ExecRequest` (without trailing `timeout_secs: Option<u64>`).
#[derive(serde::Deserialize)]
struct LegacyExecRequestWire {
    variant: u32,
    id: u64,
    shell: ShellType,
    command: String,
}

/// Default maximum encoded message size (16 MiB) to defend against allocation DoS.
pub const DEFAULT_MAX_MESSAGE_BYTES: u64 = 16 * 1024 * 1024;

/// Hexagonal port abstracting binary message encoding and decoding.
pub trait MessageCodec: Send + Sync {
    /// Serializes a message into bytes.
    fn encode<T: Serialize>(&self, value: &T) -> Result<Vec<u8>, ProtoError>;

    /// Deserializes a message from bytes.
    fn decode<T: DeserializeOwned>(&self, bytes: &[u8]) -> Result<T, ProtoError>;
}

/// `bincode` v1 adapter with fixed-width integer encoding and strict size bounds.
#[derive(Debug, Clone, Copy)]
pub struct BincodeCodec {
    max_bytes: u64,
}

impl BincodeCodec {
    /// Creates a `BincodeCodec` with a custom maximum byte limit.
    #[inline]
    pub const fn with_limit(max_bytes: u64) -> Self {
        Self { max_bytes }
    }

    /// Returns the configured maximum serialized byte limit.
    #[inline]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    #[inline]
    fn options(&self) -> impl Options {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(self.max_bytes)
            .reject_trailing_bytes()
    }
    /// Decodes a [`ControlMsg`] with backward compatibility for legacy pre-10A
    /// `ServerCapabilities` wire payloads (which omitted idle policy fields).
    pub fn decode_control_compat(&self, bytes: &[u8]) -> Result<ControlMsg, ProtoError> {
        match self.decode::<ControlMsg>(bytes) {
            Ok(msg) => Ok(msg),
            Err(primary_err) => {
                if bytes.len() == 10
                    && let Ok(legacy) = self.decode::<LegacyServerCapabilitiesWire>(bytes)
                    && legacy.variant == 0
                {
                    return Ok(ControlMsg::ServerCapabilities {
                        protocol_version: legacy.protocol_version,
                        nickname_policy: legacy.nickname_policy,
                        idle_session_timeout_secs: None,
                        evict_idle_under_pressure: default_evict_idle_under_pressure(),
                    });
                }
                Err(primary_err)
            }
        }
    }

    /// Decodes an [`E2eMsg`] with backward compatibility for legacy `ExecRequest` wire
    /// payloads that omitted the trailing `timeout_secs` field.
    pub fn decode_e2e_compat(&self, bytes: &[u8]) -> Result<E2eMsg, ProtoError> {
        match self.decode::<E2eMsg>(bytes) {
            Ok(msg) => Ok(msg),
            Err(primary_err) => {
                if bytes.len() >= 4
                    && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == 3
                    && let Ok(legacy) = self.decode::<LegacyExecRequestWire>(bytes)
                    && legacy.variant == 3
                {
                    return Ok(E2eMsg::ExecRequest {
                        id: legacy.id,
                        shell: legacy.shell,
                        command: legacy.command,
                        timeout_secs: None,
                    });
                }
                Err(primary_err)
            }
        }
    }
}

impl Default for BincodeCodec {
    fn default() -> Self {
        Self::with_limit(DEFAULT_MAX_MESSAGE_BYTES)
    }
}

impl MessageCodec for BincodeCodec {
    fn encode<T: Serialize>(&self, value: &T) -> Result<Vec<u8>, ProtoError> {
        let encoded = self
            .options()
            .serialize(value)
            .map_err(|err| ProtoError::Serialize(err.to_string()))?;
        if encoded.len() as u64 > self.max_bytes {
            return Err(ProtoError::PayloadTooLarge {
                actual: encoded.len(),
                limit: self.max_bytes as usize,
            });
        }
        Ok(encoded)
    }

    fn decode<T: DeserializeOwned>(&self, bytes: &[u8]) -> Result<T, ProtoError> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(ProtoError::PayloadTooLarge {
                actual: bytes.len(),
                limit: self.max_bytes as usize,
            });
        }
        self.options()
            .deserialize(bytes)
            .map_err(|err| ProtoError::Deserialize(err.to_string()))
    }
}

/// Encodes a [`ControlMsg`] using the default bounded [`BincodeCodec`].
pub fn encode_control(msg: &ControlMsg) -> Result<Vec<u8>, ProtoError> {
    BincodeCodec::default().encode(msg)
}

/// Decodes a [`ControlMsg`] using the default bounded [`BincodeCodec`] with legacy fallback.
pub fn decode_control(bytes: &[u8]) -> Result<ControlMsg, ProtoError> {
    BincodeCodec::default().decode_control_compat(bytes)
}

/// Encodes an [`E2eMsg`] using the default bounded [`BincodeCodec`].
pub fn encode_e2e(msg: &E2eMsg) -> Result<Vec<u8>, ProtoError> {
    BincodeCodec::default().encode(msg)
}

/// Decodes an [`E2eMsg`] using the default bounded [`BincodeCodec`] with legacy fallback.
pub fn decode_e2e(bytes: &[u8]) -> Result<E2eMsg, ProtoError> {
    BincodeCodec::default().decode_e2e_compat(bytes)
}
