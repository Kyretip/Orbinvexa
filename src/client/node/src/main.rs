//! `orbinvexa-node` binary entrypoint — target PC execution agent.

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

#[derive(Debug, Parser)]
#[command(name = "orbinvexa-node", about = "ORBINVEXA E2E encrypted target execution agent")]
struct CliArgs {
    /// Path to `orbin.yaml` or `.orbin` profile configuration file.
    #[arg(short = 'c', long, env = "ORBINVEXA_CONFIG")]
    config: Option<PathBuf>,

    /// Single-line invite key (`orbx_...`) encoding hub address, TLS pin, channel, and passwords.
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

    /// Reject connecting to any Hub that advertises `nickname_policy=hub_visible`.
    #[arg(long, default_value_t = false, env = "ORBINVEXA_STRICT_BLIND")]
    strict_blind: bool,

    /// Chunk size in bytes for E2E file transfers (default: 262144 = 256 KiB).
    #[arg(long)]
    chunk_size: Option<usize>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();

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
            server_name: args.server_name,
            pin_sha256: args.pin_sha256,
            pin_blake3: args.pin_blake3,
            insecure: args.insecure,
            token: None,
            hub_password: args.hub_password,
            channel: args.channel,
            password: args.password,
            key: args.key,
            name: args.name,
            node: None,
            strict_blind: args.strict_blind,
            chunk_size: args.chunk_size,
            wait_secs: None,
        },
    )?;

    let channel_id = resolved.channel.clone().ok_or(
        "channel ID required: provide --channel <ID>, --key <orbx_...>, or set `channel:` in orbin.yaml",
    )?;

    let node_cfg = NodeConfig {
        endpoint: resolved.to_endpoint_config(),
        channel_id,
        channel_password: resolved.password,
        chunk_size: resolved.chunk_size,
        node_name: resolved.name,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("Ctrl-C received; shutting down orbinvexa-node");
            let _ = shutdown_tx.send(true);
        }
    });

    run_node(node_cfg, shutdown_rx).await?;
    Ok(())
}
