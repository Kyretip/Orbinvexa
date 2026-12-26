//! Domain types and value objects for `orbinvexa-client-core`.

use crypto::{IdentityKeyPair, IdentityPublicKey};
use proto::{NicknamePolicy, PeerId, PeerRole};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Default E2E file transfer chunk size (256 KiB).
pub const DEFAULT_TRANSFER_CHUNK_SIZE: usize = 256 * 1024;

/// Default maximum single file transfer size (16 GiB, `ORBX-08`).
pub const DEFAULT_MAX_TRANSFER_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Hub capabilities advertised upon initial Control Stream handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCapabilitiesInfo {
    pub protocol_version: u16,
    pub nickname_policy: NicknamePolicy,
    /// Optional Hub-enforced hard idle timeout in seconds (`None` = unlimited when healthy).
    #[serde(default)]
    pub idle_session_timeout_secs: Option<u64>,
    /// Whether the Hub evicts longest-idle sessions under critical load pressure.
    #[serde(default = "proto::default_evict_idle_under_pressure")]
    pub evict_idle_under_pressure: bool,
}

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
    /// When true (Phase 11 default), immediately abort with `ErrorCode::PolicyViolation` if Hub
    /// advertises `hub_visible` (pass `--allow-hub-visible` or `strict_blind: false` to opt out).
    pub strict_blind: bool,
    /// Optional local peer nickname (sent to Hub ONLY under `hub_visible`; otherwise E2E-only).
    pub nickname: Option<String>,
    /// Optional Controller Ed25519 identity keypair for Zero-Trust `HandshakeInitV2`.
    pub controller_identity: Option<Arc<IdentityKeyPair>>,
    /// Optional explicit Node Ed25519 public key pin (`--node-pubkey`, `ORBX-01`).
    pub expected_node_key: Option<IdentityPublicKey>,
    /// Maximum single file transfer size in bytes (default: 16 GiB, `ORBX-08`).
    pub max_transfer_bytes: u64,
}

impl HubEndpointConfig {
    /// Creates a new `HubEndpointConfig` with Zero-Trust default `strict_blind = true`.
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
            strict_blind: true,
            nickname: None,
            controller_identity: None,
            expected_node_key: None,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
        }
    }

    /// Attaches an optional initial Hub access password (`--hub-password`).
    pub fn with_hub_password(mut self, hub_password: Option<String>) -> Self {
        self.hub_password = hub_password.map(Zeroizing::new);
        self
    }

    /// Enables or disables `strict_blind` enforcement against `hub_visible` Hubs.
    pub fn with_strict_blind(mut self, strict_blind: bool) -> Self {
        self.strict_blind = strict_blind;
        self
    }

    /// Attaches an optional local peer nickname (`--name`).
    pub fn with_nickname(mut self, nickname: Option<String>) -> Self {
        self.nickname = nickname.filter(|s| !s.trim().is_empty());
        self
    }

    /// Attaches an explicit Controller Ed25519 [`IdentityKeyPair`].
    pub fn with_controller_identity(mut self, identity: Arc<IdentityKeyPair>) -> Self {
        self.controller_identity = Some(identity);
        self
    }

    /// Pins an explicit expected Node Ed25519 public key (`--node-pubkey`, `ORBX-01`).
    pub fn with_expected_node_key(mut self, node_key: Option<IdentityPublicKey>) -> Self {
        self.expected_node_key = node_key;
        self
    }

    /// Sets the maximum allowed single file transfer size in bytes (`--max-transfer-bytes`, `ORBX-08`).
    pub fn with_max_transfer_bytes(mut self, max_bytes: u64) -> Self {
        self.max_transfer_bytes = max_bytes.max(1);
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
            .field("strict_blind", &self.strict_blind)
            .field("has_nickname", &self.nickname.is_some())
            .field("has_expected_node_key", &self.expected_node_key.is_some())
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
    /// Peer nicknames verified over E2E Double Ratchet `PeerProfile`.
    pub peer_nicknames: HashMap<PeerId, String>,
    /// Opaque 32-byte channel `owner_token` issued only to the channel creator (never serialized).
    #[serde(skip)]
    pub owner_token: Option<Zeroizing<[u8; 32]>>,
    /// Effective Hub-enforced channel TTL in seconds (`None` = unlimited or legacy Hub).
    #[serde(default)]
    pub effective_ttl_secs: Option<u64>,
    /// Domain-separated end-to-end channel PSK derived via HKDF-SHA256 (`ORBX-01`, never sent to Hub).
    #[serde(skip)]
    pub e2e_psk: Option<Zeroizing<[u8; 32]>>,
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
    /// Actual payload bytes sent/received on the E2E wire (smaller than `bytes_transferred` when LZ4 engaged).
    #[serde(default)]
    pub wire_bytes_transferred: u64,
    /// Whether adaptive LZ4 chunk compression was used for at least one chunk in this transfer.
    #[serde(default)]
    pub compression_used: bool,
}
