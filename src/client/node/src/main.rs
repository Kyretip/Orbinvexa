//! `orbinvexa-node` binary entrypoint — Zero-Trust E2E encrypted target execution agent.

use clap::Parser;
use orbinvexa_client_core::{
    ClientCliOverrides, ClientConfigSection, ClientFileConfig, resolve_client_settings,
};
use orbinvexa_node::runtime::{NodeConfig, run_node};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroize;

#[derive(Debug, Parser)]
#[command(name = "orbinvexa-node", about = "ORBINVEXA E2E encrypted target execution agent")]
struct CliArgs {
    /// Path to `orbin.yaml` or `.orbin` profile configuration file.
    #[arg(short = 'c', long, env = "ORBINVEXA_CONFIG")]
    config: Option<PathBuf>,

    /// Single-line invite key (`orbx_...`) encoding hub address, TLS pin, channel, passwords, and Controller Ed25519 pubkey (v2).
    #[arg(long, env = "ORBINVEXA_KEY")]
    key: Option<String>,

    /// Hub QUIC socket address (overrides --key and orbin.yaml; default: 127.0.0.1:4433).
    #[arg(long, env = "ORBINVEXA_HUB")]
    hub: Option<SocketAddr>,

    /// TLS SNI server name matching the Hub certificate (default: localhost).
    #[arg(long)]
    server_name: Option<String>,

    /// Channel ID to join (overrides --key and orbin.yaml).
    #[arg(long, env = "ORBINVEXA_CHANNEL")]
    channel: Option<String>,

    /// Optional channel password (verified on Hub via Argon2id).
    #[arg(short = 'p', long, env = "ORBINVEXA_CHANNEL_PASSWORD")]
    password: Option<String>,

    /// Optional initial Hub access password (when Hub requires hub_auth).
    #[arg(long, env = "ORBINVEXA_HUB_PASSWORD")]
    hub_password: Option<String>,

    /// Pin Hub self-signed TLS certificate by SHA-256 fingerprint.
    #[arg(long, env = "ORBINVEXA_PIN_SHA256")]
    pin_sha256: Option<String>,

    /// Pin Hub self-signed TLS certificate by BLAKE3 fingerprint.
    #[arg(long, env = "ORBINVEXA_PIN_BLAKE3")]
    pin_blake3: Option<String>,

    /// Skip TLS certificate fingerprint verification (dev/test only).
    #[arg(long, default_value_t = false)]
    insecure: bool,

    /// Node nickname for target selection (`orbinvexa --node <name>`).
    /// Under default Hub `blind` policy, this is NEVER sent to the Hub (E2E-only).
    #[arg(long, env = "ORBINVEXA_NODE_NAME")]
    name: Option<String>,

    /// Enforce strict zero-trust blind mode (now enabled by default; retained for compatibility).
    #[arg(long, default_value_t = false, env = "ORBINVEXA_STRICT_BLIND")]
    strict_blind: bool,

    /// Explicitly opt out of default `strict_blind` and allow connecting to `hub_visible` Hubs.
    #[arg(long, default_value_t = false)]
    allow_hub_visible: bool,

    /// Expected Controller Ed25519 public key (64 hex chars; automatically loaded from v2 `orbx_` key).
    #[arg(long, env = "ORBINVEXA_CONTROLLER_PUBKEY")]
    controller_pubkey: Option<String>,

    /// Explicit opt-in escape hatch allowing operation without a pinned Controller Ed25519 key (legacy/unpinned mode).
    #[arg(long, default_value_t = false)]
    allow_unpinned_controller: bool,

    /// Chunk size in bytes for E2E file transfers (default: 262144 = 256 KiB).
    #[arg(long)]
    chunk_size: Option<usize>,

    /// Hard upper bound in bytes for any single incoming/outgoing file transfer (default: 16 GiB).
    #[arg(long, env = "ORBINVEXA_MAX_TRANSFER_BYTES")]
    max_transfer_bytes: Option<u64>,

    /// Optional filesystem jail root directory restricting push/pull/ls/read/write paths (`ORBX-08`).
    #[arg(long, env = "ORBINVEXA_NODE_ROOT_DIR")]
    root_dir: Option<PathBuf>,

    /// Maximum local Node session lifetime in seconds (default: 3600 = 1h; 0 = unlimited with security warning).
    #[arg(long, env = "ORBINVEXA_NODE_TTL_SECS")]
    ttl: Option<u64>,

    /// Maximum local idle inactivity timeout in seconds with zero E2E streams (default: 900 = 15m; 0 = disabled with security warning).
    #[arg(long, env = "ORBINVEXA_NODE_IDLE_TIMEOUT_SECS")]
    idle_timeout: Option<u64>,
}

impl Drop for CliArgs {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key {
            k.zeroize();
        }
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut p) = self.hub_password {
            p.zeroize();
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    crypto::harden_process_memory();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut args = CliArgs::parse();

    let file_cfg = match &args.config {
        Some(path) => Some(ClientFileConfig::load_from_path(
            path,
            ClientConfigSection::Node,
        )?),
        None => match ClientFileConfig::discover_default_path() {
            Some(path) => Some(ClientFileConfig::load_from_path(
                &path,
                ClientConfigSection::Node,
            )?),
            None => None,
        },
    };

    let resolved = resolve_client_settings(
        file_cfg,
        ClientCliOverrides {
            hub: args.hub,
            server_name: args.server_name.take(),
            pin_sha256: args.pin_sha256.take(),
            pin_blake3: args.pin_blake3.take(),
            insecure: args.insecure,
            token: None,
            hub_password: args.hub_password.take(),
            channel: args.channel.take(),
            password: args.password.take(),
            key: args.key.take(),
            name: args.name.take(),
            node: None,
            strict_blind: args.strict_blind,
            allow_hub_visible: args.allow_hub_visible,
            controller_pubkey: args.controller_pubkey.take(),
            node_pubkey: None,
            identity_key_path: None,
            allow_unpinned_controller: args.allow_unpinned_controller,
            chunk_size: args.chunk_size,
            max_transfer_bytes: args.max_transfer_bytes,
            wait_secs: None,
            node_ttl_secs: args.ttl,
            node_idle_timeout_secs: args.idle_timeout,
            node_root_dir: args.root_dir.take(),
        },
    )?;

    let channel_id = resolved.channel.clone().ok_or(
        "channel ID required: provide --channel <ID>, --key <orbx_...>, or set `channel:` in orbin.yaml",
    )?;

    if resolved.controller_public_key.is_none() && !resolved.allow_unpinned_controller {
        return Err(
            "Zero-Trust policy: no Controller Ed25519 public key pinned (use a v2 `orbx_` key from `orbinvexa up`/`create-channel`, pass --controller-pubkey <HEX>, or explicitly opt in with --allow-unpinned-controller)"
                .into(),
        );
    }

    let node_cfg = NodeConfig {
        endpoint: resolved.to_endpoint_config(),
        channel_id,
        channel_password: resolved.password,
        chunk_size: resolved.chunk_size,
        node_name: resolved.name,
        expected_controller_key: resolved.controller_public_key,
        node_identity: None,
        allow_unpinned_controller: resolved.allow_unpinned_controller,
        ttl: if resolved.node_ttl_secs == 0 {
            None
        } else {
            Some(std::time::Duration::from_secs(resolved.node_ttl_secs))
        },
        idle_timeout: if resolved.node_idle_timeout_secs == 0 {
            None
        } else {
            Some(std::time::Duration::from_secs(
                resolved.node_idle_timeout_secs,
            ))
        },
        max_transfer_bytes: resolved.max_transfer_bytes,
        root_dir: resolved.node_root_dir,
        handshake_timeout: None,
        exec_heartbeat_interval: None,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_termination_signal().await;
        info!("termination signal received; shutting down orbinvexa-node");
        let _ = shutdown_tx.send(true);
    });

    run_node(node_cfg, shutdown_rx).await?;
    Ok(())
}

async fn wait_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
