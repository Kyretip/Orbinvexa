//! `orbinvexa-hub` binary entrypoint — composition root wiring CLI, `hub.toml`, QUIC server, and console.

use clap::Parser;
use crypto::Argon2idHasher;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use orbinvexa_hub::adapters::console::run_stdin_console;
use orbinvexa_hub::adapters::quic::QuicHubServer;
use orbinvexa_hub::adapters::rate_limiter::{RateLimiterConfig, TokenBucketRateLimiter};
use orbinvexa_hub::application::HubService;
use orbinvexa_hub::domain::{HubCliOverrides, HubConfig, HubFileConfig, SharedHubConfig};
use orbinvexa_hub::ports::RelayEndpointPort;

#[derive(Debug, Parser)]
#[command(name = "orbinvexa-hub", about = "ORBINVEXA centralized QUIC blind relay server")]
struct CliArgs {
    /// Path to optional TOML configuration file (e.g. hub.toml).
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Bind IP address (overrides hub.toml).
    #[arg(long)]
    bind_ip: Option<IpAddr>,

    /// Bind UDP port for QUIC (overrides hub.toml).
    #[arg(short = 'p', long)]
    bind_port: Option<u16>,

    /// Global maximum concurrent peer connections (overrides hub.toml).
    #[arg(long)]
    max_total_connections: Option<usize>,

    /// Global maximum peers per channel, e.g. 2 for 1v1 lock or N for 1vN (overrides hub.toml).
    #[arg(long)]
    max_peers_per_channel: Option<u16>,

    /// Require Host master token authentication before creating channels (default: true).
    #[arg(long)]
    require_host_auth: Option<bool>,

    /// Master token for Host authentication (auto-generated if omitted and require_host_auth=true).
    #[arg(long, env = "ORBINVEXA_HOST_MASTER_TOKEN")]
    host_master_token: Option<String>,

    /// Require an initial Hub access password for all connecting peers (Host and Node).
    #[arg(long)]
    require_hub_auth: Option<bool>,

    /// Initial Hub access password (hashed with Argon2id in RAM; plaintext is scrubbed).
    #[arg(long, env = "ORBINVEXA_HUB_PASSWORD")]
    hub_password: Option<String>,

    /// Trusted local LAN mode: disables both Host Auth and Hub Auth (prints warning banner).
    #[arg(long, default_value_t = false)]
    local_open: bool,

    /// IP Token Bucket burst capacity (default: 30.0).
    #[arg(long)]
    rate_limit_capacity: Option<f64>,

    /// IP Token Bucket refill rate in tokens/sec (default: 6.0).
    #[arg(long)]
    rate_limit_refill_per_sec: Option<f64>,

    /// Failed auth attempts per IP before silent drop (default: 5).
    #[arg(long)]
    rate_limit_max_auth_strikes: Option<u32>,

    /// Silent-drop ban duration in seconds (default: 30).
    #[arg(long)]
    rate_limit_ban_secs: Option<u64>,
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
        Some(path) => Some(HubFileConfig::load_from_path(path)?),
        None => {
            let default_path = PathBuf::from("hub.toml");
            if default_path.exists() {
                Some(HubFileConfig::load_from_path(&default_path)?)
            } else {
                None
            }
        }
    };

    let hasher = Arc::new(Argon2idHasher::new());

    let hub_config = HubConfig::from_layers(
        file_cfg,
        HubCliOverrides {
            bind_ip: args.bind_ip,
            bind_port: args.bind_port,
            max_total_connections: args.max_total_connections,
            max_peers_per_channel: args.max_peers_per_channel,
            require_host_auth: args.require_host_auth,
            host_master_token: args.host_master_token,
            require_hub_auth: args.require_hub_auth,
            hub_password: args.hub_password,
            local_open: args.local_open,
            rate_limit_capacity: args.rate_limit_capacity,
            rate_limit_refill_per_sec: args.rate_limit_refill_per_sec,
            rate_limit_max_auth_strikes: args.rate_limit_max_auth_strikes,
            rate_limit_ban_secs: args.rate_limit_ban_secs,
        },
        hasher.as_ref(),
    )?;

    let rate_cfg = RateLimiterConfig::from_hub_config(&hub_config);
    let rate_limiter = Arc::new(TokenBucketRateLimiter::new(rate_cfg));
    let shared_cfg = SharedHubConfig::new(hub_config.clone());
    let hub_service = Arc::new(HubService::new(shared_cfg, hasher, rate_limiter));

    let san = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let quic_server = QuicHubServer::bind(Arc::clone(&hub_service), san)?;
    let cert_info = quic_server.cert_info();

    println!("============================================================");
    println!(" ORBINVEXA-HUB (QUIC Blind Relay) Started");
    println!(" Listen Addr : {}", quic_server.active_addr());
    println!(" TLS SHA-256 : {}", cert_info.sha256_fingerprint);
    println!(" TLS BLAKE3  : {}", cert_info.blake3_fingerprint);
    if hub_config.auto_generated_master_token
        && let Some(token) = hub_config.host_master_token.as_ref()
    {
        println!(" Master Token: {} (auto-generated)", token.reveal_for_banner());
    }
    println!(
        " Auth Policy : host_auth={} | hub_auth={}",
        hub_config.require_host_auth, hub_config.require_hub_auth
    );
    println!(
        " Rate Limit  : capacity={} | refill={}/s | strikes={} | ban={}s",
        hub_config.rate_limit_capacity,
        hub_config.rate_limit_refill_per_sec,
        hub_config.rate_limit_max_auth_strikes,
        hub_config.rate_limit_ban_secs
    );
    if hub_config.local_open {
        println!(" [WARNING]   : --local-open ACTIVE (Host Auth & Hub Auth DISABLED — trusted LAN only!)");
    }
    println!(" Console     : status | set max_peers <n> | set rate_limit <cap> <refill> | rebind <port> | quit");
    println!("============================================================");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let console_endpoint: Arc<dyn RelayEndpointPort> = Arc::clone(&quic_server) as _;
    let console_handle = tokio::spawn(run_stdin_console(
        Arc::clone(&hub_service),
        console_endpoint,
        shutdown_tx.clone(),
    ));

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Ctrl-C received; shutting down orbinvexa-hub");
            let _ = shutdown_tx.send(true);
        }
        _ = shutdown_rx.changed() => {}
    }

    quic_server.shutdown();
    console_handle.abort();
    Ok(())
}
