//! `orbinvexa-node` binary entrypoint — target PC execution agent.

use clap::Parser;
use std::net::SocketAddr;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;
use orbinvexa_client_core::{DEFAULT_TRANSFER_CHUNK_SIZE, HubEndpointConfig, TlsPinMode};
use orbinvexa_node::runtime::{NodeConfig, run_node};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "orbinvexa-node", about = "ORBINVEXA E2E encrypted target execution agent")]
struct CliArgs {
    /// Hub QUIC socket address (e.g. 127.0.0.1:4433).
    #[arg(long, default_value = "127.0.0.1:4433", env = "ORBINVEXA_HUB")]
    hub: SocketAddr,

    /// TLS SNI server name matching the Hub certificate.
    #[arg(long, default_value = "localhost")]
    server_name: String,

    /// Channel ID to join.
    #[arg(short, long, env = "ORBINVEXA_CHANNEL")]
    channel: String,

    /// Optional channel password (verified on Hub via Argon2id).
    #[arg(short, long, env = "ORBINVEXA_CHANNEL_PASSWORD")]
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

    /// Chunk size in bytes for E2E file transfers (default: 262144 = 256 KiB).
    #[arg(long, default_value_t = DEFAULT_TRANSFER_CHUNK_SIZE)]
    chunk_size: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();

    let tls_pin = if let Some(fp) = args.pin_sha256 {
        TlsPinMode::Sha256Fingerprint(fp)
    } else if let Some(fp) = args.pin_blake3 {
        TlsPinMode::Blake3Fingerprint(fp)
    } else if args.insecure {
        TlsPinMode::InsecureSkipVerify
    } else {
        return Err(
            "TLS verification required: provide --pin-sha256, --pin-blake3, or --insecure".into(),
        );
    };

    let node_cfg = NodeConfig {
        endpoint: HubEndpointConfig::new(args.hub, args.server_name, tls_pin, None)
            .with_hub_password(args.hub_password),
        channel_id: args.channel,
        channel_password: args.password.map(Zeroizing::new),
        chunk_size: args.chunk_size,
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
