//! Shared binary wire protocol for ORBINVEXA.
//!
//! Defines:
//! - [`Envelope`]: Blind relay packet `[TargetPeerId (u32)][StreamType (u8)][EncryptedPayload (Vec<u8>)]`
//! - [`ControlMsg`]: Control-plane messages processed by `orbinvexa-hub`
//! - [`E2eMsg`]: End-to-end encrypted messages exchanged exclusively between Host and Node
//! - [`ErrorCode`]: Standardized error taxonomy across Hub and Clients
//! - [`MessageCodec`] / [`BincodeCodec`]: Hexagonal serialization port and bincode adapter

pub mod codec;
pub mod control;
pub mod e2e;
pub mod envelope;
pub mod error;
pub mod types;

pub use codec::{
    BincodeCodec, DEFAULT_MAX_MESSAGE_BYTES, MessageCodec, decode_control, decode_e2e,
    encode_control, encode_e2e,
};
pub use control::{ControlMsg, PeerRole};
pub use e2e::{E2eMsg, FsEntry, ShellType};
pub use envelope::{ENVELOPE_HEADER_LEN, Envelope, StreamType};
pub use error::{ErrorCode, ProtoError};
pub use types::{ChannelId, PeerId, RequestId};

/// Protocol version identifier for ORBINVEXA wire frames.
pub const PROTOCOL_VERSION: u16 = 1;

#[cfg(test)]
mod tests;
