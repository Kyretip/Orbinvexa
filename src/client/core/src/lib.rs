//! `orbinvexa-client-core` — Reusable Hexagonal client engine for ORBINVEXA CLI, Daemon, Node, Web, and GUI.
//!
//! Architecture:
//! - [`config`]: Unified `orbin.yaml` / `.orbin` loader + `orbx_` key & CLI/Env precedence resolver
//! - [`daemon`]: Persistent single-QUIC background multiplexer + authenticated `127.0.0.1` TCP IPC
//! - [`domain`]: `HubEndpointConfig`, `TlsPinMode`, `ServerCapabilitiesInfo`, `ChannelHandle`, `ExecResult`, `TransferReport`
//! - [`ports`]: `TransportPort`, `RelayStream`, `IncomingRelayStream`
//! - [`adapters`]: `HubRelayTransport` (`quinn` QUIC TLS 1.3 + fingerprint pinning), wire framing
//! - [`session`]: `E2eStreamSession` (Double Ratchet per-stream encryption)
//! - [`transfer`]: Isolated QUIC `FileTransfer` engine (256 KiB chunks, resume, BLAKE3)
//! - [`client`]: High-level `OrbinvexaClient` facade

pub mod adapters;
pub mod client;
pub mod config;
pub mod daemon;
pub mod domain;
pub mod error;
pub mod identity_store;
pub mod ports;
pub mod session;
pub mod transfer;

pub use adapters::HubRelayTransport;
pub use client::{
    HUB_VISIBLE_SECURITY_NOTICE, MAX_PEER_NICKNAME_LEN, MAX_VERIFIED_NICKNAMES, OrbinvexaClient,
    validate_peer_nickname,
};
pub use config::{
    ClientCliOverrides, ClientConfigSection, ClientFileConfig, DEFAULT_NODE_IDLE_TIMEOUT_SECS,
    DEFAULT_NODE_TTL_SECS, ResolvedClientSettings, resolve_client_settings,
};
pub use domain::{
    ChannelHandle, DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_SIZE, ExecResult,
    HubEndpointConfig, ServerCapabilitiesInfo, TlsPinMode, TransferReport,
};
pub use error::{ClientError, classify_stream_io_error, map_io_error_code};
pub use identity_store::{
    IDENTITY_KEY_ENV, generate_ephemeral_identity_key, load_or_create_identity_key,
    resolve_hub_pin_bytes, resolve_identity_key_path, secure_purge_identity_key,
};
pub use ports::{IncomingRelayStream, RelayStream, TransportPort};
pub use session::{E2eStreamSession, EXEC_HEARTBEAT_INTERVAL, HandshakeContext};
pub use transfer::{
    COMPRESSION_MIN_FILE_BYTES, IncomingTransferPolicy, MAX_TRANSFER_CHUNK_BYTES, TransferOptions,
    handle_incoming_transfer, handle_incoming_transfer_with_options, hash_local_file,
    pull_file_over_session_with_options, push_file_over_session_with_options,
    resolve_confined_path,
};

/// Returns the active `(protocol_version, crypto_suite_version)` tuple.
pub const fn core_versions() -> (u16, u16) {
    (proto::PROTOCOL_VERSION, crypto::CRYPTO_SUITE_VERSION)
}

#[cfg(test)]
mod tests;
