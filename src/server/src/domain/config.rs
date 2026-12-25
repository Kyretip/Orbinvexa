//! Runtime-updatable Hub configuration backed by `ArcSwap`.
//!
//! Configuration precedence:
//! `CLI arguments > Environment variables (ORBINVEXA_*) > orbin.yaml / .orbin / hub.toml > Secure Defaults`.

use arc_swap::ArcSwap;
use crypto::PasswordHasherPort;
use proto::NicknamePolicy;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::domain::ChannelPasswordHash;
use crate::error::HubError;

/// Default IP Token Bucket capacity.
pub const DEFAULT_RATE_LIMIT_CAPACITY: f64 = 30.0;
/// Default IP Token Bucket refill rate (tokens/sec).
pub const DEFAULT_RATE_LIMIT_REFILL_PER_SEC: f64 = 6.0;
/// Default failed authentication strikes before silent drop.
pub const DEFAULT_RATE_LIMIT_MAX_AUTH_STRIKES: u32 = 5;
/// Default IP silent-drop ban duration in seconds.
pub const DEFAULT_RATE_LIMIT_BAN_SECS: u64 = 30;
/// Default channel lifetime (TTL) in seconds when omitted by the creator (1 hour).
pub const DEFAULT_CHANNEL_TTL_SECS: u64 = 3600;
/// Default Hub upper bound for channel lifetime (TTL) in seconds (24 hours; `0` = unlimited opt-in).
pub const DEFAULT_MAX_CHANNEL_TTL_SECS: u64 = 86_400;
/// Default Master grace period in seconds after unexpected owner disconnect (3 minutes; `0` = instant close).
pub const DEFAULT_MASTER_GRACE_TIMEOUT_SECS: u64 = 180;
/// Default policy for requiring channel passwords (`false` allows explicit local `--no-channel-password`).
pub const DEFAULT_REQUIRE_CHANNEL_PASSWORD: bool = false;
/// Default global upper bound on concurrent active channels (ORBX-03).
pub const DEFAULT_MAX_CHANNELS: usize = 1024;
/// Default timeout in seconds for unattached (pre-auth / no-channel) connections (ORBX-05).
pub const DEFAULT_PRE_AUTH_TIMEOUT_SECS: u64 = 10;

/// Safe default concurrency cap for `Argon2id` password hashing/verification (19.5 MiB/call):
/// `available_parallelism.clamp(1, 4).min(2)` (2 on typical servers, 1 on single-core VMs).
pub fn default_max_concurrent_kdf() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(1, 4)
        .min(2)
}

/// Zeroizing wrapper for the Host master authentication token.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterToken(String);

impl MasterToken {
    /// Creates a new `MasterToken` if non-empty.
    pub fn new(raw: String) -> Result<Self, HubError> {
        if raw.trim().is_empty() {
            return Err(HubError::Config(
                "host_master_token cannot be empty when configured".to_string(),
            ));
        }
        Ok(Self(raw))
    }

    /// Generates a cryptographically secure random 48-character hex token (192 bits of entropy).
    pub fn generate_random() -> Self {
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        let mut token = String::with_capacity(48);
        for b in raw {
            use std::fmt::Write;
            let _ = write!(&mut token, "{b:02x}");
        }
        raw.zeroize();
        Self(token)
    }

    /// Exposes the token solely for one-time startup banner display when auto-generated.
    #[inline]
    pub fn reveal_for_banner(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison against a candidate token string.
    pub fn verify(&self, candidate: &str) -> bool {
        let expected = self.0.as_bytes();
        let actual = candidate.as_bytes();
        if expected.len() != actual.len() {
            return false;
        }
        bool::from(expected.ct_eq(actual))
    }
}

impl fmt::Debug for MasterToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterToken([REDACTED])")
    }
}

/// Deserializable configuration file representation (`orbin.yaml`, `.orbin`, or legacy `hub.toml`).
#[derive(Debug, Default, Deserialize)]
pub struct HubFileConfig {
    pub bind_ip: Option<IpAddr>,
    pub bind_port: Option<u16>,
    pub max_total_connections: Option<usize>,
    pub max_peers_per_channel: Option<u16>,
    pub require_host_auth: Option<bool>,
    pub host_master_token: Option<String>,
    pub require_hub_auth: Option<bool>,
    pub hub_password: Option<String>,
    pub local_open: Option<bool>,
    pub rate_limit_capacity: Option<f64>,
    pub rate_limit_refill_per_sec: Option<f64>,
    pub rate_limit_max_auth_strikes: Option<u32>,
    pub rate_limit_ban_secs: Option<u64>,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub ephemeral_tls: Option<bool>,
    pub nickname_policy: Option<NicknamePolicy>,
    pub idle_session_timeout_secs: Option<u64>,
    pub evict_idle_under_pressure: Option<bool>,
    pub bulk_cap_mbps: Option<f64>,
    pub max_concurrent_kdf: Option<usize>,
    pub default_channel_ttl_secs: Option<u64>,
    pub max_channel_ttl_secs: Option<u64>,
    pub master_grace_timeout_secs: Option<u64>,
    pub require_channel_password: Option<bool>,
    pub max_channels: Option<usize>,
    pub pre_auth_timeout_secs: Option<u64>,
}

impl Drop for HubFileConfig {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.host_master_token {
            t.zeroize();
        }
        if let Some(ref mut p) = self.hub_password {
            p.zeroize();
        }
    }
}

/// Wrapper allowing a unified `orbin.yaml` file to place Hub settings either under `hub:` or at top level.
#[derive(Debug, Default, Deserialize)]
struct UnifiedYamlHubWrapper {
    pub hub: Option<HubFileConfig>,
    #[serde(flatten)]
    pub flat: HubFileConfig,
}

impl HubFileConfig {
    /// Discovers a default configuration file in the working directory:
    /// `orbin.yaml` -> `.orbin` -> `hub.toml`.
    pub fn discover_default_path() -> Option<PathBuf> {
        for candidate in ["orbin.yaml", ".orbin", "hub.toml"] {
            let path = PathBuf::from(candidate);
            if path.exists() {
                return Some(path);
            }
        }
        None
    }

    /// Loads a Hub config file from disk.
    ///
    /// - `.toml` files use legacy `hub.toml` parsing for full backward compatibility.
    /// - All other extensions (`orbin.yaml`, `.yml`, `.orbin`, etc.) use YAML parsing
    ///   and support both flat keys and a nested `hub:` section.
    pub fn load_from_path(path: &Path) -> Result<Self, HubError> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            HubError::Config(format!("failed to read {}: {err}", path.display()))
        })?;
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("toml"))
            .unwrap_or(false);

        if is_toml {
            Self::parse_toml(&content, path)
        } else {
            Self::parse_yaml(&content, path)
        }
    }

    /// Parses legacy TOML content into [`HubFileConfig`].
    pub fn parse_toml(content: &str, path: &Path) -> Result<Self, HubError> {
        toml::from_str(content)
            .map_err(|err| HubError::Config(format!("failed to parse {}: {err}", path.display())))
    }

    /// Parses YAML (`orbin.yaml` / `.orbin`) content into [`HubFileConfig`].
    pub fn parse_yaml(content: &str, path: &Path) -> Result<Self, HubError> {
        if content.trim().is_empty() {
            return Ok(Self::default());
        }
        let wrapper: UnifiedYamlHubWrapper = serde_yaml_ng::from_str(content)
            .map_err(|err| HubError::Config(format!("failed to parse {}: {err}", path.display())))?;
        Ok(wrapper.hub.unwrap_or(wrapper.flat))
    }
}

/// CLI/environment override layer applied on top of `orbin.yaml` / `hub.toml` and secure defaults.
#[derive(Debug, Default)]
pub struct HubCliOverrides {
    pub config_path: Option<PathBuf>,
    pub bind_ip: Option<IpAddr>,
    pub bind_port: Option<u16>,
    pub max_total_connections: Option<usize>,
    pub max_peers_per_channel: Option<u16>,
    pub require_host_auth: Option<bool>,
    pub host_master_token: Option<String>,
    pub require_hub_auth: Option<bool>,
    pub hub_password: Option<String>,
    pub local_open: bool,
    pub rate_limit_capacity: Option<f64>,
    pub rate_limit_refill_per_sec: Option<f64>,
    pub rate_limit_max_auth_strikes: Option<u32>,
    pub rate_limit_ban_secs: Option<u64>,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub ephemeral_tls: bool,
    pub nickname_policy: Option<NicknamePolicy>,
    pub idle_session_timeout_secs: Option<u64>,
    pub evict_idle_under_pressure: Option<bool>,
    pub bulk_cap_mbps: Option<f64>,
    pub max_concurrent_kdf: Option<usize>,
    pub default_channel_ttl_secs: Option<u64>,
    pub max_channel_ttl_secs: Option<u64>,
    pub master_grace_timeout_secs: Option<u64>,
    pub require_channel_password: Option<bool>,
    pub max_channels: Option<usize>,
    pub pre_auth_timeout_secs: Option<u64>,
}

impl Drop for HubCliOverrides {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.host_master_token {
            t.zeroize();
        }
        if let Some(ref mut p) = self.hub_password {
            p.zeroize();
        }
    }
}

/// Active immutable snapshot of `orbinvexa-hub` configuration.
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub config_path: Option<PathBuf>,
    pub bind_ip: IpAddr,
    pub bind_port: u16,
    pub max_total_connections: usize,
    pub max_peers_per_channel: u16,
    pub require_host_auth: bool,
    pub host_master_token: Option<MasterToken>,
    pub auto_generated_master_token: bool,
    pub require_hub_auth: bool,
    pub hub_password_hash: Option<ChannelPasswordHash>,
    pub local_open: bool,
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub rate_limit_max_auth_strikes: u32,
    pub rate_limit_ban_secs: u64,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub ephemeral_tls: bool,
    pub nickname_policy: NicknamePolicy,
    pub idle_session_timeout_secs: Option<u64>,
    pub evict_idle_under_pressure: bool,
    pub bulk_cap_mbps: Option<f64>,
    pub max_concurrent_kdf: usize,
    /// Default channel TTL in seconds when creator does not request a custom TTL (default: 3600).
    pub default_channel_ttl_secs: u64,
    /// Maximum allowed channel TTL in seconds (`0` = unlimited opt-in; default: 86400).
    pub max_channel_ttl_secs: u64,
    /// Grace period in seconds after unexpected Master disconnect before closing the channel (default: 180; `0` = immediate).
    pub master_grace_timeout_secs: u64,
    /// When `true`, Hub rejects channel creation requests without a password (default: `false`).
    pub require_channel_password: bool,
    /// Global maximum concurrent active channels (default: 1024).
    pub max_channels: usize,
    /// Maximum seconds a peer may remain connected without joining/creating a channel (default: 10).
    pub pre_auth_timeout_secs: u64,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            config_path: None,
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bind_port: 4433,
            max_total_connections: 1024,
            max_peers_per_channel: 16,
            require_host_auth: true,
            host_master_token: None,
            auto_generated_master_token: false,
            require_hub_auth: false,
            hub_password_hash: None,
            local_open: false,
            rate_limit_capacity: DEFAULT_RATE_LIMIT_CAPACITY,
            rate_limit_refill_per_sec: DEFAULT_RATE_LIMIT_REFILL_PER_SEC,
            rate_limit_max_auth_strikes: DEFAULT_RATE_LIMIT_MAX_AUTH_STRIKES,
            rate_limit_ban_secs: DEFAULT_RATE_LIMIT_BAN_SECS,
            tls_cert_path: None,
            tls_key_path: None,
            ephemeral_tls: false,
            nickname_policy: NicknamePolicy::Blind,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
            bulk_cap_mbps: None,
            max_concurrent_kdf: default_max_concurrent_kdf(),
            default_channel_ttl_secs: DEFAULT_CHANNEL_TTL_SECS,
            max_channel_ttl_secs: DEFAULT_MAX_CHANNEL_TTL_SECS,
            master_grace_timeout_secs: DEFAULT_MASTER_GRACE_TIMEOUT_SECS,
            require_channel_password: DEFAULT_REQUIRE_CHANNEL_PASSWORD,
            max_channels: DEFAULT_MAX_CHANNELS,
            pre_auth_timeout_secs: DEFAULT_PRE_AUTH_TIMEOUT_SECS,
        }
    }
}

impl HubConfig {
    /// Resolves the effective mandatory channel TTL clamped against `max_channel_ttl_secs`.
    ///
    /// - If `max_channel_ttl_secs > 0`: both oversized values and `0` (unlimited request)
    ///   are clamped to `max_channel_ttl_secs`.
    /// - If `max_channel_ttl_secs == 0`: `0` yields `None` (unlimited opt-in), positive values apply as-is.
    pub fn resolve_effective_channel_ttl(&self, requested_ttl_secs: Option<u64>) -> Option<Duration> {
        let base = requested_ttl_secs.unwrap_or(self.default_channel_ttl_secs);
        if self.max_channel_ttl_secs == 0 {
            if base == 0 {
                None
            } else {
                Some(Duration::from_secs(base))
            }
        } else {
            let clamped = if base == 0 {
                self.max_channel_ttl_secs
            } else {
                base.min(self.max_channel_ttl_secs)
            };
            Some(Duration::from_secs(clamped))
        }
    }
    /// Returns the socket address to bind the QUIC endpoint to.
    #[inline]
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.bind_port)
    }

    /// Returns `Some((cert_path, key_path))` when persistent TLS is configured and not forced ephemeral.
    pub fn persistent_tls_paths(&self) -> Option<(&Path, &Path)> {
        if self.ephemeral_tls {
            return None;
        }
        match (&self.tls_cert_path, &self.tls_key_path) {
            (Some(cert), Some(key)) => Some((cert.as_path(), key.as_path())),
            _ => None,
        }
    }

    /// Validates domain invariants on configuration values.
    pub fn validate(&self) -> Result<(), HubError> {
        if self.max_total_connections == 0 {
            return Err(HubError::Config(
                "max_total_connections must be at least 1".to_string(),
            ));
        }
        if self.max_peers_per_channel < 2 {
            return Err(HubError::Config(
                "max_peers_per_channel must be at least 2 (1v1 minimum)".to_string(),
            ));
        }
        if self.require_host_auth && self.host_master_token.is_none() {
            return Err(HubError::Config(
                "require_host_auth is true but host_master_token is not set".to_string(),
            ));
        }
        if self.require_hub_auth && self.hub_password_hash.is_none() {
            return Err(HubError::Config(
                "require_hub_auth is true but hub_password is not set".to_string(),
            ));
        }
        if !self.rate_limit_capacity.is_finite() || self.rate_limit_capacity <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_capacity must be a positive finite number".to_string(),
            ));
        }
        if !self.rate_limit_refill_per_sec.is_finite() || self.rate_limit_refill_per_sec <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_refill_per_sec must be a positive finite number".to_string(),
            ));
        }
        if self.rate_limit_max_auth_strikes == 0 {
            return Err(HubError::Config(
                "rate_limit_max_auth_strikes must be at least 1".to_string(),
            ));
        }
        if self.rate_limit_ban_secs == 0 {
            return Err(HubError::Config(
                "rate_limit_ban_secs must be at least 1".to_string(),
            ));
        }
        if !self.ephemeral_tls && (self.tls_cert_path.is_some() ^ self.tls_key_path.is_some()) {
            return Err(HubError::Config(
                "both tls_cert_path and tls_key_path must be specified together for persistent TLS"
                    .to_string(),
            ));
        }
        if let Some(secs) = self.idle_session_timeout_secs
            && secs == 0
        {
            return Err(HubError::Config(
                "idle_session_timeout_secs must be at least 1 second when configured".to_string(),
            ));
        }
        if let Some(mbps) = self.bulk_cap_mbps
            && (!mbps.is_finite() || mbps <= 0.0)
        {
            return Err(HubError::Config(
                "bulk_cap_mbps must be a positive finite number when configured".to_string(),
            ));
        }
        if self.max_concurrent_kdf == 0 {
            return Err(HubError::Config(
                "max_concurrent_kdf must be at least 1".to_string(),
            ));
        }
        if self.max_channels == 0 {
            return Err(HubError::Config(
                "max_channels must be at least 1".to_string(),
            ));
        }
        if self.pre_auth_timeout_secs == 0 {
            return Err(HubError::Config(
                "pre_auth_timeout_secs must be at least 1 second".to_string(),
            ));
        }
        Ok(())
    }

    /// Builds a validated `HubConfig` by layering optional `orbin.yaml` / `hub.toml` and CLI/Env overrides.
    ///
    /// - Defaults to secure mode (`require_host_auth = true`, `nickname_policy = blind`),
    ///   auto-generating a random 48-char master token if none is supplied.
    /// - Hashes any configured `hub_password` via `Argon2id` and scrubs plaintext immediately.
    /// - `--local-open` explicitly disables both Host Auth and Hub Auth for trusted LAN use.
    pub fn from_layers(
        file: Option<HubFileConfig>,
        mut overrides: HubCliOverrides,
        hasher: &dyn PasswordHasherPort,
    ) -> Result<Self, HubError> {
        let mut cfg = Self {
            config_path: overrides.config_path.take(),
            ..Self::default()
        };
        let mut raw_hub_password: Option<String> = None;
        let mut explicit_require_hub_auth: Option<bool> = None;
        let mut local_open = false;

        if let Some(mut f) = file {
            if let Some(v) = f.bind_ip {
                cfg.bind_ip = v;
            }
            if let Some(v) = f.bind_port {
                cfg.bind_port = v;
            }
            if let Some(v) = f.max_total_connections {
                cfg.max_total_connections = v;
            }
            if let Some(v) = f.max_peers_per_channel {
                cfg.max_peers_per_channel = v;
            }
            if let Some(v) = f.require_host_auth {
                cfg.require_host_auth = v;
            }
            if let Some(v) = f.host_master_token.take() {
                cfg.host_master_token = Some(MasterToken::new(v)?);
            }
            if let Some(v) = f.require_hub_auth {
                explicit_require_hub_auth = Some(v);
            }
            if let Some(v) = f.hub_password.take() {
                raw_hub_password = Some(v);
            }
            if let Some(v) = f.local_open {
                local_open = v;
            }
            if let Some(v) = f.rate_limit_capacity {
                cfg.rate_limit_capacity = v;
            }
            if let Some(v) = f.rate_limit_refill_per_sec {
                cfg.rate_limit_refill_per_sec = v;
            }
            if let Some(v) = f.rate_limit_max_auth_strikes {
                cfg.rate_limit_max_auth_strikes = v;
            }
            if let Some(v) = f.rate_limit_ban_secs {
                cfg.rate_limit_ban_secs = v;
            }
            if let Some(v) = f.tls_cert_path.take()
                && !v.as_os_str().is_empty()
            {
                cfg.tls_cert_path = Some(v);
            }
            if let Some(v) = f.tls_key_path.take()
                && !v.as_os_str().is_empty()
            {
                cfg.tls_key_path = Some(v);
            }
            if let Some(v) = f.ephemeral_tls {
                cfg.ephemeral_tls = v;
            }
            if let Some(v) = f.nickname_policy {
                cfg.nickname_policy = v;
            }
            if let Some(v) = f.idle_session_timeout_secs {
                cfg.idle_session_timeout_secs = Some(v);
            }
            if let Some(v) = f.evict_idle_under_pressure {
                cfg.evict_idle_under_pressure = v;
            }
            if let Some(v) = f.bulk_cap_mbps {
                cfg.bulk_cap_mbps = Some(v);
            }
            if let Some(v) = f.max_concurrent_kdf {
                cfg.max_concurrent_kdf = v;
            }
            if let Some(v) = f.default_channel_ttl_secs {
                cfg.default_channel_ttl_secs = v;
            }
            if let Some(v) = f.max_channel_ttl_secs {
                cfg.max_channel_ttl_secs = v;
            }
            if let Some(v) = f.master_grace_timeout_secs {
                cfg.master_grace_timeout_secs = v;
            }
            if let Some(v) = f.require_channel_password {
                cfg.require_channel_password = v;
            }
            if let Some(v) = f.max_channels {
                cfg.max_channels = v;
            }
            if let Some(v) = f.pre_auth_timeout_secs {
                cfg.pre_auth_timeout_secs = v;
            }
        }

        if let Some(v) = overrides.bind_ip {
            cfg.bind_ip = v;
        }
        if let Some(v) = overrides.bind_port {
            cfg.bind_port = v;
        }
        if let Some(v) = overrides.max_total_connections {
            cfg.max_total_connections = v;
        }
        if let Some(v) = overrides.max_peers_per_channel {
            cfg.max_peers_per_channel = v;
        }
        if let Some(v) = overrides.require_host_auth {
            cfg.require_host_auth = v;
        }
        if let Some(v) = overrides.host_master_token.take() {
            cfg.host_master_token = Some(MasterToken::new(v)?);
        }
        if let Some(v) = overrides.require_hub_auth {
            explicit_require_hub_auth = Some(v);
        }
        if let Some(v) = overrides.hub_password.take() {
            raw_hub_password = Some(v);
        }
        if overrides.local_open {
            local_open = true;
        }
        if let Some(v) = overrides.rate_limit_capacity {
            cfg.rate_limit_capacity = v;
        }
        if let Some(v) = overrides.rate_limit_refill_per_sec {
            cfg.rate_limit_refill_per_sec = v;
        }
        if let Some(v) = overrides.rate_limit_max_auth_strikes {
            cfg.rate_limit_max_auth_strikes = v;
        }
        if let Some(v) = overrides.rate_limit_ban_secs {
            cfg.rate_limit_ban_secs = v;
        }
        if let Some(v) = overrides.tls_cert_path.take()
            && !v.as_os_str().is_empty()
        {
            cfg.tls_cert_path = Some(v);
        }
        if let Some(v) = overrides.tls_key_path.take()
            && !v.as_os_str().is_empty()
        {
            cfg.tls_key_path = Some(v);
        }
        if overrides.ephemeral_tls {
            cfg.ephemeral_tls = true;
        }
        if let Some(v) = overrides.nickname_policy {
            cfg.nickname_policy = v;
        }
        if let Some(v) = overrides.idle_session_timeout_secs {
            cfg.idle_session_timeout_secs = Some(v);
        }
        if let Some(v) = overrides.evict_idle_under_pressure {
            cfg.evict_idle_under_pressure = v;
        }
        if let Some(v) = overrides.bulk_cap_mbps {
            cfg.bulk_cap_mbps = Some(v);
        }
        if let Some(v) = overrides.max_concurrent_kdf {
            cfg.max_concurrent_kdf = v;
        }
        if let Some(v) = overrides.default_channel_ttl_secs {
            cfg.default_channel_ttl_secs = v;
        }
        if let Some(v) = overrides.max_channel_ttl_secs {
            cfg.max_channel_ttl_secs = v;
        }
        if let Some(v) = overrides.master_grace_timeout_secs {
            cfg.master_grace_timeout_secs = v;
        }
        if let Some(v) = overrides.require_channel_password {
            cfg.require_channel_password = v;
        }
        if let Some(v) = overrides.max_channels {
            cfg.max_channels = v;
        }
        if let Some(v) = overrides.pre_auth_timeout_secs {
            cfg.pre_auth_timeout_secs = v;
        }

        if local_open {
            cfg.local_open = true;
            cfg.require_host_auth = false;
            cfg.require_hub_auth = false;
            cfg.hub_password_hash = None;
            if let Some(ref mut pw) = raw_hub_password {
                pw.zeroize();
            }
        } else {
            cfg.require_hub_auth = explicit_require_hub_auth.unwrap_or(raw_hub_password.is_some());

            if cfg.require_host_auth && cfg.host_master_token.is_none() {
                cfg.host_master_token = Some(MasterToken::generate_random());
                cfg.auto_generated_master_token = true;
            }

            if cfg.require_hub_auth {
                let Some(mut pw) = raw_hub_password else {
                    return Err(HubError::Config(
                        "require_hub_auth is true but hub_password is not set".to_string(),
                    ));
                };
                if let Err(err) = crypto::validate_password_strength(&pw) {
                    pw.zeroize();
                    return Err(HubError::Config(format!("weak hub_password: {err}")));
                }
                let hash_res = hasher.hash_password(&pw);
                pw.zeroize();
                let phc = hash_res?;
                cfg.hub_password_hash = Some(ChannelPasswordHash::new(phc)?);
            } else if let Some(ref mut pw) = raw_hub_password {
                pw.zeroize();
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Lock-free runtime-swappable configuration handle (`ArcSwap`).
#[derive(Debug, Clone)]
pub struct SharedHubConfig {
    inner: Arc<ArcSwap<HubConfig>>,
}

impl SharedHubConfig {
    /// Creates a new `SharedHubConfig`.
    pub fn new(config: HubConfig) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(config)),
        }
    }

    /// Loads the current immutable [`HubConfig`] snapshot lock-free.
    #[inline]
    pub fn snapshot(&self) -> Arc<HubConfig> {
        self.inner.load_full()
    }

    /// Atomically updates the global `max_total_connections` limit at runtime.
    pub fn set_max_total_connections(&self, max_connections: usize) -> Result<usize, HubError> {
        if max_connections == 0 {
            return Err(HubError::Config(
                "max_total_connections must be at least 1".to_string(),
            ));
        }
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.max_total_connections = max_connections;
            next
        });
        Ok(max_connections)
    }

    /// Atomically updates the global `max_peers_per_channel` limit at runtime.
    pub fn set_max_peers_per_channel(&self, max_peers: u16) -> Result<u16, HubError> {
        if max_peers < 2 {
            return Err(HubError::Config(
                "max_peers_per_channel must be at least 2".to_string(),
            ));
        }
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.max_peers_per_channel = max_peers;
            next
        });
        Ok(max_peers)
    }

    /// Atomically updates rate-limiter `capacity` and `refill_per_sec` at runtime.
    pub fn set_rate_limit(
        &self,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Result<(f64, f64), HubError> {
        if !capacity.is_finite() || capacity <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_capacity must be a positive finite number".to_string(),
            ));
        }
        if !refill_per_sec.is_finite() || refill_per_sec <= 0.0 {
            return Err(HubError::Config(
                "rate_limit_refill_per_sec must be a positive finite number".to_string(),
            ));
        }
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.rate_limit_capacity = capacity;
            next.rate_limit_refill_per_sec = refill_per_sec;
            next
        });
        Ok((capacity, refill_per_sec))
    }

    /// Atomically updates the active `bind_port` after a successful rebind.
    pub fn set_bind_port(&self, new_port: u16) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.bind_port = new_port;
            next
        });
    }

    /// Atomically applies a reloaded configuration file without disrupting active socket bindings
    /// or TLS listener identity.
    pub fn apply_reloaded(&self, reloaded: HubConfig) {
        self.inner.rcu(|current| {
            let mut next = reloaded.clone();
            next.bind_ip = current.bind_ip;
            next.bind_port = current.bind_port;
            next.tls_cert_path = current.tls_cert_path.clone();
            next.tls_key_path = current.tls_key_path.clone();
            next.ephemeral_tls = current.ephemeral_tls;
            if next.config_path.is_none() {
                next.config_path = current.config_path.clone();
            }
            // Preserve the auto-generated master token if the reloaded file still requires host auth
            // without specifying a static master token.
            if next.auto_generated_master_token
                && current.host_master_token.is_some()
                && current.auto_generated_master_token
            {
                next.host_master_token = current.host_master_token.clone();
            }
            next
        });
    }
}
