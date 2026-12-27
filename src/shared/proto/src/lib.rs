//! Shared binary wire protocol for ORBINVEXA.
//!
//! Defines:
//! - [`Envelope`]: Blind relay packet `[TargetPeerId (u32)][StreamType (u8)][EncryptedPayload (Vec<u8>)]`
//! - [`ControlMsg`]: Control-plane messages processed by `orbinvexa-hub`
//! - [`E2eMsg`]: End-to-end encrypted messages exchanged exclusively between Host and Node
//! - [`InviteKey`]: Compact `orbx_...` single-line connection token with `zeroize` protection
//! - [`ErrorCode`]: Standardized error taxonomy across Hub and Clients
//! - [`MessageCodec`] / [`BincodeCodec`]: Hexagonal serialization port and bincode adapter

pub mod codec;
pub mod control;
pub mod e2e;
pub mod envelope;
pub mod error;
pub mod invite;
pub mod types;

pub use codec::{
    BincodeCodec, DEFAULT_MAX_MESSAGE_BYTES, MessageCodec, decode_control, decode_e2e,
    encode_control, encode_e2e,
};
pub use control::{ControlMsg, NicknamePolicy, PeerRole, default_evict_idle_under_pressure};
pub use e2e::{DEFAULT_EXEC_TIMEOUT_SECS, E2eMsg, FsEntry, ShellType};
pub use envelope::{ENVELOPE_HEADER_LEN, Envelope, StreamType};
pub use error::{ErrorCode, ProtoError};
pub use invite::{
    INVITE_KEY_PREFIX, INVITE_KEY_VERSION, INVITE_KEY_VERSION_V1, InviteKey, PinKind,
};
pub use types::{ChannelId, PeerId, RequestId};

/// Protocol version identifier for ORBINVEXA wire frames.
pub const PROTOCOL_VERSION: u16 = 1;

#[cfg(test)]
mod tests;
