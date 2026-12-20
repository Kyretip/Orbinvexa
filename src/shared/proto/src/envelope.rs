//! Blind relay packet envelope: `[TargetPeerId (u32)][StreamType (u8)][EncryptedPayload (Vec<u8>)]`.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::ProtoError;
use crate::types::PeerId;

/// Fixed wire header length in bytes: 4 bytes (`TargetPeerId`) + 1 byte (`StreamType`).
pub const ENVELOPE_HEADER_LEN: usize = 5;

/// Multiplexed stream classification carried in the blind relay header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum StreamType {
    /// Hub control-plane message (`ControlMsg`).
    Control = 0,
    /// E2E cryptographic handshake (`HandshakeInit` / `HandshakeAck`).
    Handshake = 1,
    /// E2E command and filesystem RPC stream.
    Command = 2,
    /// E2E chunked file transfer stream.
    FileTransfer = 3,
    /// Lightweight keepalive / liveness ping.
    Heartbeat = 4,
}

impl StreamType {
    /// Converts a raw wire `u8` tag into a `StreamType`.
    pub const fn from_u8(tag: u8) -> Result<Self, ProtoError> {
        match tag {
            0 => Ok(Self::Control),
            1 => Ok(Self::Handshake),
            2 => Ok(Self::Command),
            3 => Ok(Self::FileTransfer),
            4 => Ok(Self::Heartbeat),
            other => Err(ProtoError::UnknownStreamType(other)),
        }
    }

    /// Returns the raw `u8` wire tag.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Blind relay wire envelope routed by `orbinvexa-hub`.
///
/// The Hub inspects only `target_peer_id` and `stream_type` for E2E streams,
/// never inspecting or decrypting `encrypted_payload`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Routing destination peer ID (`PeerId::HUB` for control plane).
    pub target_peer_id: PeerId,
    /// Logical stream type (`u8` tag on the wire).
    pub stream_type: StreamType,
    /// Opaque encrypted payload (or serialized `ControlMsg` when `stream_type == Control`).
    pub encrypted_payload: Vec<u8>,
}

impl Envelope {
    /// Creates a new `Envelope`.
    pub fn new(
        target_peer_id: impl Into<PeerId>,
        stream_type: StreamType,
        encrypted_payload: Vec<u8>,
    ) -> Self {
        Self {
            target_peer_id: target_peer_id.into(),
            stream_type,
            encrypted_payload,
        }
    }

    /// Encodes directly into the compact raw wire format:
    /// `[target_peer_id: u32 BE][stream_type: u8][encrypted_payload]`.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + self.encrypted_payload.len());
        out.extend_from_slice(&self.target_peer_id.as_u32().to_be_bytes());
        out.push(self.stream_type.as_u8());
        out.extend_from_slice(&self.encrypted_payload);
        out
    }

    /// Decodes from the compact raw wire format, enforcing `max_payload_bytes`.
    pub fn from_wire_bytes(bytes: &[u8], max_payload_bytes: usize) -> Result<Self, ProtoError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(ProtoError::TruncatedEnvelope {
                expected: ENVELOPE_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let payload_len = bytes.len() - ENVELOPE_HEADER_LEN;
        if payload_len > max_payload_bytes {
            return Err(ProtoError::PayloadTooLarge {
                actual: payload_len,
                limit: max_payload_bytes,
            });
        }

        let target_raw = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let stream_type = StreamType::from_u8(bytes[4])?;
        let encrypted_payload = bytes[ENVELOPE_HEADER_LEN..].to_vec();

        Ok(Self {
            target_peer_id: PeerId::new(target_raw),
            stream_type,
            encrypted_payload,
        })
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("target_peer_id", &self.target_peer_id)
            .field("stream_type", &self.stream_type)
            .field("payload_len", &self.encrypted_payload.len())
            .finish()
    }
}
