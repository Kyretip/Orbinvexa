//! Unified `orbin.yaml` / `.orbin` client configuration loader and precedence resolver.
//!
//! Strict precedence order:
//! `CLI arguments > Environment variables (ORBINVEXA_*) > InviteKey (--key) > orbin.yaml / .orbin > Secure Defaults`.

use crypto::IdentityPublicKey;
use proto::{InviteKey, PinKind};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

use crate::domain::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_SIZE, HubEndpointConfig, TlsPinMode,
};
use crate::error::ClientError;

/// Default Hub QUIC address when unspecified.
pub const DEFAULT_HUB_ADDR: &str = "127.0.0.1:4433";
/// Default TLS SNI server name when unspecified.
pub const DEFAULT_SERVER_NAME: &str = "localhost";
/// Default node discovery wait timeout in seconds.
pub const DEFAULT_WAIT_SECS: u64 = 10;
/// Default maximum session lifetime (TTL) for `orbinvexa-node` in seconds (1 hour).
pub const DEFAULT_NODE_TTL_SECS: u64 = 3600;
/// Default idle inactivity timeout for `orbinvexa-node` in seconds (15 minutes).
pub const DEFAULT_NODE_IDLE_TIMEOUT_SECS: u64 = 900;

/// Selects which optional sub-section of a unified `orbin.yaml` to merge on top of top-level keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientConfigSection {
    /// Host CLI (`orbinvexa`) merges top-level + `client:` section.
    Host,
    /// Target Node (`orbinvexa-node`) merges top-level + `client:` + `node:` sections.
    Node,
}

/// Deserializable client fields from `orbin.yaml` / `.orbin`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct ClientFileConfig {
    pub hub: Option<String>,
    pub server_name: Option<String>,
    pub pin_sha256: Option<String>,
    pub pin_blake3: Option<String>,
    pub insecure: Option<bool>,
    pub token: Option<String>,
    pub hub_password: Option<String>,
    pub channel: Option<String>,
    pub password: Option<String>,
    pub key: Option<String>,
    pub name: Option<String>,
    pub node: Option<String>,
    pub strict_blind: Option<bool>,
    pub controller_pubkey: Option<String>,
    pub node_pubkey: Option<String>,
    pub identity_key_path: Option<PathBuf>,
    pub chunk_size: Option<usize>,
    pub max_transfer_bytes: Option<u64>,
    pub wait_secs: Option<u64>,
    pub node_ttl_secs: Option<u64>,
    pub node_idle_timeout_secs: Option<u64>,
    pub node_root_dir: Option<PathBuf>,
}

impl Drop for ClientFileConfig {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.token {
            t.zeroize();
        }
        if let Some(ref mut p) = self.hub_password {
            p.zeroize();
        }
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut k) = self.key {
            k.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TopLevelHubField {
    Address(String),
    Section(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TopLevelNodeField {
    Target(String),
    Section(ClientFileConfig),
}

#[derive(Default, Deserialize)]
struct UnifiedYamlClientWrapper {
    pub hub: Option<TopLevelHubField>,
    pub client: Option<ClientFileConfig>,
    pub node: Option<TopLevelNodeField>,
    #[serde(flatten)]
    pub flat: ClientFileConfig,
}

impl ClientFileConfig {
    /// Discovers a default client configuration file (`orbin.yaml` -> `.orbin`) if present.
    pub fn discover_default_path() -> Option<PathBuf> {
        for candidate in ["orbin.yaml", ".orbin"] {
            let path = PathBuf::from(candidate);
            if path.exists() {
                return Some(path);
            }
        }
        None
    }

    /// Loads `orbin.yaml` / `.orbin` from disk for the given [`ClientConfigSection`].
    pub fn load_from_path(path: &Path, section: ClientConfigSection) -> Result<Self, ClientError> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            ClientError::InvalidArgument(format!("failed to read {}: {err}", path.display()))
        })?;
        Self::parse_yaml(&content, path, section)
    }

    /// Parses YAML text into a merged [`ClientFileConfig`].
    pub fn parse_yaml(
        content: &str,
        path: &Path,
        section: ClientConfigSection,
    ) -> Result<Self, ClientError> {
        if content.trim().is_empty() {
            return Ok(Self::default());
        }
        let wrapper: UnifiedYamlClientWrapper = serde_yaml_ng::from_str(content).map_err(|err| {
            ClientError::InvalidArgument(format!("failed to parse {}: {err}", path.display()))
        })?;

        let mut merged = wrapper.flat;
        if let Some(TopLevelHubField::Address(addr)) = wrapper.hub {
            merged.hub = Some(addr);
        }
        if let Some(TopLevelNodeField::Target(target)) = wrapper.node.as_ref() {
            merged.node = Some(target.clone());
        }
        if let Some(client_sec) = wrapper.client {
            merged.overlay(client_sec);
        }
        if section == ClientConfigSection::Node
            && let Some(TopLevelNodeField::Section(node_sec)) = wrapper.node
        {
            merged.overlay(node_sec);
        }
        Ok(merged)
    }

    fn overlay(&mut self, mut other: Self) {
        if other.hub.is_some() {
            self.hub = other.hub.take();
        }
        if other.server_name.is_some() {
            self.server_name = other.server_name.take();
        }
        if other.pin_sha256.is_some() {
            self.pin_sha256 = other.pin_sha256.take();
        }
        if other.pin_blake3.is_some() {
            self.pin_blake3 = other.pin_blake3.take();
        }
        if other.insecure.is_some() {
            self.insecure = other.insecure;
        }
        if other.token.is_some() {
            self.token = other.token.take();
        }
        if other.hub_password.is_some() {
            self.hub_password = other.hub_password.take();
        }
        if other.channel.is_some() {
            self.channel = other.channel.take();
        }
        if other.password.is_some() {
            self.password = other.password.take();
        }
        if other.key.is_some() {
            self.key = other.key.take();
        }
        if other.name.is_some() {
            self.name = other.name.take();
        }
        if other.node.is_some() {
            self.node = other.node.take();
        }
        if other.strict_blind.is_some() {
            self.strict_blind = other.strict_blind;
        }
        if other.controller_pubkey.is_some() {
            self.controller_pubkey = other.controller_pubkey.take();
        }
        if other.node_pubkey.is_some() {
            self.node_pubkey = other.node_pubkey.take();
        }
        if other.identity_key_path.is_some() {
            self.identity_key_path = other.identity_key_path.take();
        }
        if other.chunk_size.is_some() {
            self.chunk_size = other.chunk_size;
        }
        if other.max_transfer_bytes.is_some() {
            self.max_transfer_bytes = other.max_transfer_bytes;
        }
        if other.wait_secs.is_some() {
            self.wait_secs = other.wait_secs;
        }
        if other.node_ttl_secs.is_some() {
            self.node_ttl_secs = other.node_ttl_secs;
        }
        if other.node_idle_timeout_secs.is_some() {
            self.node_idle_timeout_secs = other.node_idle_timeout_secs;
        }
        if other.node_root_dir.is_some() {
            self.node_root_dir = other.node_root_dir.take();
        }
    }
}

/// Raw CLI + Environment override layer passed into [`resolve_client_settings`].
#[derive(Debug, Default, Clone)]
pub struct ClientCliOverrides {
    pub hub: Option<SocketAddr>,
    pub server_name: Option<String>,
    pub pin_sha256: Option<String>,
    pub pin_blake3: Option<String>,
    pub insecure: bool,
    pub token: Option<String>,
    pub hub_password: Option<String>,
    pub channel: Option<String>,
    pub password: Option<String>,
    pub key: Option<String>,
    pub name: Option<String>,
    pub node: Option<String>,
    pub strict_blind: bool,
    /// Explicit opt-out from default Zero-Trust `strict_blind = true` (`--allow-hub-visible`).
    pub allow_hub_visible: bool,
    /// Optional expected Controller Ed25519 public key (hex) for `orbinvexa-node`.
    pub controller_pubkey: Option<String>,
    /// Optional expected Node Ed25519 public key (hex) for Controller (`--node-pubkey`, `ORBX-01`).
    pub node_pubkey: Option<String>,
    /// Optional explicit path to `controller_identity.key`.
    pub identity_key_path: Option<PathBuf>,
    /// Explicit opt-in escape hatch allowing `orbinvexa-node` to run without a pinned Controller pubkey.
    pub allow_unpinned_controller: bool,
    pub chunk_size: Option<usize>,
    /// Optional upper bound on single file transfer size in bytes (`--max-transfer-bytes`, `ORBX-08`).
    pub max_transfer_bytes: Option<u64>,
    pub wait_secs: Option<u64>,
    pub node_ttl_secs: Option<u64>,
    pub node_idle_timeout_secs: Option<u64>,
    /// Optional filesystem jail root directory for `orbinvexa-node` (`--root-dir`, `ORBX-08`).
    pub node_root_dir: Option<PathBuf>,
}

impl Drop for ClientCliOverrides {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.token {
            t.zeroize();
        }
        if let Some(ref mut p) = self.hub_password {
            p.zeroize();
        }
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut k) = self.key {
            k.zeroize();
        }
    }
}

/// Fully resolved client settings ready to construct [`HubEndpointConfig`] and join/create channels.
#[derive(Clone)]
pub struct ResolvedClientSettings {
    pub hub: SocketAddr,
    pub server_name: String,
    pub tls_pin: TlsPinMode,
    pub token: Option<Zeroizing<String>>,
    pub hub_password: Option<Zeroizing<String>>,
    pub channel: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub name: Option<String>,
    pub target_node: Option<String>,
    pub strict_blind: bool,
    pub controller_public_key: Option<IdentityPublicKey>,
    pub node_public_key: Option<IdentityPublicKey>,
    pub identity_key_path: Option<PathBuf>,
    pub allow_unpinned_controller: bool,
    pub chunk_size: usize,
    pub max_transfer_bytes: u64,
    pub wait_secs: u64,
    pub node_ttl_secs: u64,
    pub node_idle_timeout_secs: u64,
    pub node_root_dir: Option<PathBuf>,
}

impl ResolvedClientSettings {
    /// Converts resolved settings into a [`HubEndpointConfig`].
    pub fn to_endpoint_config(&self) -> HubEndpointConfig {
        HubEndpointConfig::new(
            self.hub,
            self.server_name.clone(),
            self.tls_pin.clone(),
            self.token.as_ref().map(|t| t.as_str().to_string()),
        )
        .with_hub_password(self.hub_password.as_ref().map(|p| p.as_str().to_string()))
        .with_strict_blind(self.strict_blind)
        .with_nickname(self.name.clone())
        .with_expected_node_key(self.node_public_key)
        .with_max_transfer_bytes(self.max_transfer_bytes)
    }
}

/// Resolves effective client settings following strict precedence:
/// `CLI/Env > InviteKey (--key) > orbin.yaml / .orbin > Secure Defaults`.
pub fn resolve_client_settings(
    file: Option<ClientFileConfig>,
    mut cli: ClientCliOverrides,
) -> Result<ResolvedClientSettings, ClientError> {
    let mut f = file.unwrap_or_default();

    // Resolve invite key (CLI/Env --key overrides YAML key:)
    let raw_key = cli.key.take().or_else(|| f.key.take()).map(Zeroizing::new);
    let invite: Option<InviteKey> = match raw_key {
        Some(raw) if !raw.trim().is_empty() => Some(InviteKey::decode(&raw)?),
        _ => None,
    };

    // 1. Hub address: CLI/Env > InviteKey > YAML > Default
    let hub: SocketAddr = if let Some(addr) = cli.hub {
        addr
    } else if let Some(ref inv) = invite {
        inv.hub_addr.parse::<SocketAddr>().map_err(|err| {
            ClientError::InvalidArgument(format!(
                "invalid hub_addr '{}' inside invite key: {err}",
                inv.hub_addr
            ))
        })?
    } else if let Some(ref raw) = f.hub {
        raw.parse::<SocketAddr>().map_err(|err| {
            ClientError::InvalidArgument(format!("invalid hub address '{raw}' in config: {err}"))
        })?
    } else {
        DEFAULT_HUB_ADDR
            .parse::<SocketAddr>()
            .map_err(|err| ClientError::InvalidArgument(format!("default hub addr invalid: {err}")))?
    };

    // 2. TLS Pin: CLI/Env > InviteKey > YAML > Required Error
    let tls_pin = if let Some(fp) = cli.pin_sha256.take() {
        TlsPinMode::Sha256Fingerprint(fp)
    } else if let Some(fp) = cli.pin_blake3.take() {
        TlsPinMode::Blake3Fingerprint(fp)
    } else if cli.insecure {
        TlsPinMode::InsecureSkipVerify
    } else if let Some(ref inv) = invite {
        match inv.pin_kind {
            PinKind::Sha256 => TlsPinMode::Sha256Fingerprint(inv.pin.clone()),
            PinKind::Blake3 => TlsPinMode::Blake3Fingerprint(inv.pin.clone()),
        }
    } else if let Some(fp) = f.pin_sha256.take() {
        TlsPinMode::Sha256Fingerprint(fp)
    } else if let Some(fp) = f.pin_blake3.take() {
        TlsPinMode::Blake3Fingerprint(fp)
    } else if f.insecure.unwrap_or(false) {
        TlsPinMode::InsecureSkipVerify
    } else {
        return Err(ClientError::Remote {
            code: proto::ErrorCode::AuthFailed,
            msg: "TLS verification required: pass --pin-sha256, --pin-blake3, --key <orbx_...>, or --insecure".to_string(),
        });
    };

    // 3. Remaining fields: CLI/Env > InviteKey (where applicable) > YAML > Defaults
    let server_name = cli
        .server_name
        .take()
        .or_else(|| f.server_name.take())
        .unwrap_or_else(|| DEFAULT_SERVER_NAME.to_string());

    let channel = cli
        .channel
        .take()
        .or_else(|| invite.as_ref().map(|inv| inv.channel_id.clone()))
        .or_else(|| f.channel.take());

    let password = cli
        .password
        .take()
        .or_else(|| invite.as_ref().and_then(|inv| inv.channel_password.clone()))
        .or_else(|| f.password.take())
        .map(Zeroizing::new);

    let hub_password = cli
        .hub_password
        .take()
        .or_else(|| invite.as_ref().and_then(|inv| inv.hub_password.clone()))
        .or_else(|| f.hub_password.take())
        .map(Zeroizing::new);

    let token = cli.token.take().or_else(|| f.token.take()).map(Zeroizing::new);
    let name = cli
        .name
        .take()
        .or_else(|| f.name.take())
        .filter(|s| !s.trim().is_empty());
    let target_node = cli
        .node
        .take()
        .or_else(|| f.node.take())
        .filter(|s| !s.trim().is_empty());

    // Phase 11 Zero-Trust default: strict_blind = true unless explicitly opted out via
    // --allow-hub-visible or `strict_blind: false` in orbin.yaml.
    let strict_blind = if cli.allow_hub_visible {
        false
    } else if cli.strict_blind {
        true
    } else {
        f.strict_blind.unwrap_or(true)
    };

    // Controller Ed25519 public key: CLI --controller-pubkey > v2 InviteKey > YAML controller_pubkey
    let controller_public_key = if let Some(raw_pk) = cli.controller_pubkey.take() {
        Some(IdentityPublicKey::from_hex(&raw_pk)?)
    } else if let Some(pk_bytes) = invite.as_ref().and_then(|inv| inv.controller_public_key) {
        Some(IdentityPublicKey::new(pk_bytes))
    } else if let Some(raw_pk) = f.controller_pubkey.take() {
        Some(IdentityPublicKey::from_hex(&raw_pk)?)
    } else {
        None
    };

    // Node Ed25519 public key pin (ORBX-01): CLI/Env --node-pubkey > YAML node_pubkey
    let node_public_key = if let Some(raw_pk) = cli.node_pubkey.take() {
        Some(IdentityPublicKey::from_hex(&raw_pk)?)
    } else if let Some(raw_pk) = f.node_pubkey.take() {
        Some(IdentityPublicKey::from_hex(&raw_pk)?)
    } else {
        None
    };

    let identity_key_path = cli
        .identity_key_path
        .take()
        .or_else(|| f.identity_key_path.take());
    let allow_unpinned_controller = cli.allow_unpinned_controller;

    let chunk_size = cli
        .chunk_size
        .or(f.chunk_size)
        .unwrap_or(DEFAULT_TRANSFER_CHUNK_SIZE)
        .max(1024);
    let max_transfer_bytes = cli
        .max_transfer_bytes
        .or(f.max_transfer_bytes)
        .unwrap_or(DEFAULT_MAX_TRANSFER_BYTES)
        .max(1);
    let wait_secs = cli.wait_secs.or(f.wait_secs).unwrap_or(DEFAULT_WAIT_SECS);
    let node_ttl_secs = cli
        .node_ttl_secs
        .or(f.node_ttl_secs)
        .unwrap_or(DEFAULT_NODE_TTL_SECS);
    let node_idle_timeout_secs = cli
        .node_idle_timeout_secs
        .or(f.node_idle_timeout_secs)
        .unwrap_or(DEFAULT_NODE_IDLE_TIMEOUT_SECS);
    let node_root_dir = cli
        .node_root_dir
        .take()
        .or_else(|| f.node_root_dir.take())
        .filter(|p| !p.as_os_str().is_empty());

    Ok(ResolvedClientSettings {
        hub,
        server_name,
        tls_pin,
        token,
        hub_password,
        channel,
        password,
        name,
        target_node,
        strict_blind,
        controller_public_key,
        node_public_key,
        identity_key_path,
        allow_unpinned_controller,
        chunk_size,
        max_transfer_bytes,
        wait_secs,
        node_ttl_secs,
        node_idle_timeout_secs,
        node_root_dir,
    })
}
