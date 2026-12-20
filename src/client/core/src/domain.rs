//! Domain types and value objects for `orbinvexa-client-core`.

use proto::{PeerId, PeerRole};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use zeroize::Zeroizing;

/// Default E2E file transfer chunk size (256 KiB).
pub const DEFAULT_TRANSFER_CHUNK_SIZE: usize = 256 * 1024;

/// TLS certificate verification policy when connecting to `orbinvexa-hub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPinMode {
    /// Verify the Hub's self-signed cert against a SHA-256 hex fingerprint.
    Sha256Fingerprint(String),
    /// Verify the Hub's self-signed cert against a BLAKE3 hex fingerprint.
    Blake3Fingerprint(String),
    /// Skip certificate verification (intended for local dev / ephemeral tests only).
    InsecureSkipVerify,
}

/// Connection configuration targeting an `orbinvexa-hub` endpoint.
#[derive(Clone)]
pub struct HubEndpointConfig {
    pub hub_addr: SocketAddr,
    pub server_name: String,
    pub tls_pin: TlsPinMode,
    pub auth_token: Option<Zeroizing<String>>,
    pub hub_password: Option<Zeroizing<String>>,
}

impl HubEndpointConfig {
    /// Creates a new `HubEndpointConfig`.
    pub fn new(
        hub_addr: SocketAddr,
        server_name: impl Into<String>,
        tls_pin: TlsPinMode,
        auth_token: Option<String>,
    ) -> Self {
        Self {
            hub_addr,
            server_name: server_name.into(),
            tls_pin,
            auth_token: auth_token.map(Zeroizing::new),
            hub_password: None,
        }
    }

    /// Attaches an optional initial Hub access password (`--hub-password`).
    pub fn with_hub_password(mut self, hub_password: Option<String>) -> Self {
        self.hub_password = hub_password.map(Zeroizing::new);
        self
    }
}

impl fmt::Debug for HubEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubEndpointConfig")
            .field("hub_addr", &self.hub_addr)
            .field("server_name", &self.server_name)
            .field("tls_pin", &self.tls_pin)
            .field("has_auth_token", &self.auth_token.is_some())
            .field("has_hub_password", &self.hub_password.is_some())
            .finish()
    }
}

/// Active Hub channel descriptor returned after creating or joining a channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelHandle {
    pub channel_id: String,
    pub self_peer_id: PeerId,
    pub max_peers: u16,
    pub chunk_size: u32,
    pub known_peers: Vec<(PeerId, PeerRole)>,
}

/// Result of a remote E2E command execution (`exec`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub id: u64,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub duration_ms: u64,
}

/// Summary report returned after completing an E2E `pull` or `push` file transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferReport {
    pub path: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub resumed_from: u64,
    pub blake3_hex: String,
    pub verified: bool,
    pub duration_ms: u64,
}
