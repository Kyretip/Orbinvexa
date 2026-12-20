//! Runtime-updatable Hub configuration backed by `ArcSwap`.

use arc_swap::ArcSwap;
use crypto::PasswordHasherPort;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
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

/// Deserializable TOML representation (`hub.toml`).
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
    pub rate_limit_capacity: Option<f64>,
    pub rate_limit_refill_per_sec: Option<f64>,
    pub rate_limit_max_auth_strikes: Option<u32>,
    pub rate_limit_ban_secs: Option<u64>,
}

impl HubFileConfig {
    /// Loads a `hub.toml` file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, HubError> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            HubError::Config(format!("failed to read {}: {err}", path.display()))
        })?;
        toml::from_str(&content)
            .map_err(|err| HubError::Config(format!("failed to parse {}: {err}", path.display())))
    }
}

/// CLI override layer applied on top of `hub.toml` and secure defaults.
#[derive(Debug, Default)]
pub struct HubCliOverrides {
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
}

/// Active immutable snapshot of `orbinvexa-hub` configuration.
#[derive(Debug, Clone)]
pub struct HubConfig {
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
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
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
        }
    }
}

impl HubConfig {
    /// Returns the socket address to bind the QUIC endpoint to.
    #[inline]
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.bind_port)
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
        Ok(())
    }

    /// Builds a validated `HubConfig` by layering optional `hub.toml` and CLI overrides.
    ///
    /// - Defaults to secure mode (`require_host_auth = true`), auto-generating a random
    ///   48-char master token if none is supplied.
    /// - Hashes any configured `hub_password` via `Argon2id` and scrubs plaintext immediately.
    /// - `--local-open` explicitly disables both Host Auth and Hub Auth for trusted LAN use.
    pub fn from_layers(
        file: Option<HubFileConfig>,
        overrides: HubCliOverrides,
        hasher: &dyn PasswordHasherPort,
    ) -> Result<Self, HubError> {
        let mut cfg = Self::default();
        let mut raw_hub_password: Option<String> = None;
        let mut explicit_require_hub_auth: Option<bool> = None;

        if let Some(f) = file {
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
            if let Some(v) = f.host_master_token {
                cfg.host_master_token = Some(MasterToken::new(v)?);
            }
            if let Some(v) = f.require_hub_auth {
                explicit_require_hub_auth = Some(v);
            }
            if let Some(v) = f.hub_password {
                raw_hub_password = Some(v);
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
        if let Some(v) = overrides.host_master_token {
            cfg.host_master_token = Some(MasterToken::new(v)?);
        }
        if let Some(v) = overrides.require_hub_auth {
            explicit_require_hub_auth = Some(v);
        }
        if let Some(v) = overrides.hub_password {
            raw_hub_password = Some(v);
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

        if overrides.local_open {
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
                if pw.trim().is_empty() {
                    pw.zeroize();
                    return Err(HubError::Config(
                        "hub_password cannot be empty when require_hub_auth is true".to_string(),
                    ));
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
    pub fn set_rate_limit(&self, capacity: f64, refill_per_sec: f64) -> Result<(f64, f64), HubError> {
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
}
