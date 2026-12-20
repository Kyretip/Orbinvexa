//! `orbinvexa-client-core` — Reusable Hexagonal client engine for ORBINVEXA CLI, Node, Web, and GUI.
//!
//! Architecture:
//! - [`domain`]: `HubEndpointConfig`, `TlsPinMode`, `ChannelHandle`, `ExecResult`, `TransferReport`
//! - [`ports`]: `TransportPort`, `RelayStream`, `IncomingRelayStream`
//! - [`adapters`]: `HubRelayTransport` (`quinn` QUIC TLS 1.3 + fingerprint pinning), wire framing
//! - [`session`]: `E2eStreamSession` (Double Ratchet per-stream encryption)
//! - [`transfer`]: Isolated QUIC `FileTransfer` engine (256 KiB chunks, resume, BLAKE3)
//! - [`client`]: High-level `OrbinvexaClient` facade

pub mod adapters;
pub mod client;
pub mod domain;
pub mod error;
pub mod ports;
pub mod session;
pub mod transfer;

pub use adapters::HubRelayTransport;
pub use client::OrbinvexaClient;
pub use domain::{
    ChannelHandle, DEFAULT_TRANSFER_CHUNK_SIZE, ExecResult, HubEndpointConfig, TlsPinMode,
    TransferReport,
};
pub use error::{ClientError, classify_stream_io_error, map_io_error_code};
pub use ports::{IncomingRelayStream, RelayStream, TransportPort};
pub use session::E2eStreamSession;
pub use transfer::{handle_incoming_transfer, hash_local_file};

/// Returns the active `(protocol_version, crypto_suite_version)` tuple.
pub const fn core_versions() -> (u16, u16) {
    (proto::PROTOCOL_VERSION, crypto::CRYPTO_SUITE_VERSION)
}

#[cfg(test)]
mod tests;
