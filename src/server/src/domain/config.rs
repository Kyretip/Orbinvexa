//! Runtime-updatable Hub configuration backed by `ArcSwap`.

use arc_swap::ArcSwap;
use serde::Deserialize;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::HubError;

/// Zeroizing wrapper for the optional Host master authentication token.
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

/// Active immutable snapshot of `orbinvexa-hub` configuration.
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub bind_ip: IpAddr,
    pub bind_port: u16,
    pub max_total_connections: usize,
    pub max_peers_per_channel: u16,
    pub require_host_auth: bool,
    pub host_master_token: Option<MasterToken>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bind_port: 4433,
            max_total_connections: 1024,
            max_peers_per_channel: 16,
            require_host_auth: false,
            host_master_token: None,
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
        Ok(())
    }

    /// Builds a validated `HubConfig` by layering optional `hub.toml` and CLI overrides.
    pub fn from_layers(
        file: Option<HubFileConfig>,
        bind_ip: Option<IpAddr>,
        bind_port: Option<u16>,
        max_total_connections: Option<usize>,
        max_peers_per_channel: Option<u16>,
        require_host_auth: Option<bool>,
        host_master_token: Option<String>,
    ) -> Result<Self, HubError> {
        let mut cfg = Self::default();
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
        }

        if let Some(v) = bind_ip {
            cfg.bind_ip = v;
        }
        if let Some(v) = bind_port {
            cfg.bind_port = v;
        }
        if let Some(v) = max_total_connections {
            cfg.max_total_connections = v;
        }
        if let Some(v) = max_peers_per_channel {
            cfg.max_peers_per_channel = v;
        }
        if let Some(v) = require_host_auth {
            cfg.require_host_auth = v;
        }
        if let Some(v) = host_master_token {
            cfg.host_master_token = Some(MasterToken::new(v)?);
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

    /// Atomically updates the active `bind_port` after a successful rebind.
    pub fn set_bind_port(&self, new_port: u16) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.bind_port = new_port;
            next
        });
    }
}
