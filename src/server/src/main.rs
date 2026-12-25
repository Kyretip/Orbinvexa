//! `orbinvexa-hub` binary entrypoint — composition root wiring CLI, `orbin.yaml`/`hub.toml`, QUIC server, and console.

use clap::Parser;
use crypto::Argon2idHasher;
use proto::NicknamePolicy;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroize;

use orbinvexa_hub::adapters::console::run_stdin_console;
use orbinvexa_hub::adapters::quic::QuicHubServer;
use orbinvexa_hub::adapters::rate_limiter::{RateLimiterConfig, TokenBucketRateLimiter};
use orbinvexa_hub::application::HubService;
use orbinvexa_hub::domain::{HubCliOverrides, HubConfig, HubFileConfig, SharedHubConfig};
use orbinvexa_hub::ports::RelayEndpointPort;

#[derive(Debug, Parser)]
#[command(name = "orbinvexa-hub", about = "ORBINVEXA centralized QUIC blind relay server")]
struct CliArgs {
    /// Path to configuration file (`orbin.yaml`, `.orbin`, or legacy `hub.toml`).
    #[arg(short, long, env = "ORBINVEXA_CONFIG")]
    config: Option<PathBuf>,

    /// Bind IP address (overrides config file).
    #[arg(long, env = "ORBINVEXA_BIND_IP")]
    bind_ip: Option<IpAddr>,

    /// Bind UDP port for QUIC (overrides config file).
    #[arg(short = 'p', long, env = "ORBINVEXA_BIND_PORT")]
    bind_port: Option<u16>,

    /// Global maximum concurrent peer connections (overrides config file).
    #[arg(long, env = "ORBINVEXA_MAX_TOTAL_CONNECTIONS")]
    max_total_connections: Option<usize>,

    /// Global maximum peers per channel, e.g. 2 for 1v1 lock or N for 1vN (overrides config file).
    #[arg(long, env = "ORBINVEXA_MAX_PEERS_PER_CHANNEL")]
    max_peers_per_channel: Option<u16>,

    /// Require Host master token authentication before creating channels (default: true).
    #[arg(long, env = "ORBINVEXA_REQUIRE_HOST_AUTH")]
    require_host_auth: Option<bool>,

    /// Master token for Host authentication (auto-generated if omitted and require_host_auth=true).
    #[arg(long, env = "ORBINVEXA_HOST_MASTER_TOKEN")]
    host_master_token: Option<String>,

    /// Require an initial Hub access password for all connecting peers (Host and Node).
    #[arg(long, env = "ORBINVEXA_REQUIRE_HUB_AUTH")]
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

    /// Path to persistent TLS certificate file (PEM/DER). Auto-generated on first run if absent.
    #[arg(long, env = "ORBINVEXA_TLS_CERT_PATH")]
    tls_cert_path: Option<PathBuf>,

    /// Path to persistent TLS PKCS#8 private key file (PEM/DER). Auto-generated on first run if absent.
    #[arg(long, env = "ORBINVEXA_TLS_KEY_PATH")]
    tls_key_path: Option<PathBuf>,

    /// Force ephemeral in-memory self-signed TLS certificate even if persistent paths are configured.
    #[arg(long, default_value_t = false)]
    ephemeral_tls: bool,

    /// Hub nickname visibility policy: `blind` (default, zero-trust) or `hub_visible` (enterprise/IT).
    #[arg(long, env = "ORBINVEXA_NICKNAME_POLICY")]
    nickname_policy: Option<NicknamePolicy>,

    /// Optional hard idle session timeout in seconds (default: none — idle peers stay connected when healthy).
    #[arg(long, env = "ORBINVEXA_IDLE_SESSION_TIMEOUT_SECS")]
    idle_session_timeout_secs: Option<u64>,

    /// Evict longest-idle sessions under critical load (Red / 90%+ capacity; default: true).
    #[arg(long, env = "ORBINVEXA_EVICT_IDLE_UNDER_PRESSURE")]
    evict_idle_under_pressure: Option<bool>,

    /// Optional aggregate Bulk stream bandwidth cap in Mbps (default: unlimited when Green; Express never throttled).
    #[arg(long, env = "ORBINVEXA_BULK_CAP_MBPS")]
    bulk_cap_mbps: Option<f64>,

    /// Maximum concurrent Argon2id KDF verifications/hashes (default: available_parallelism.clamp(1, 4).min(2)).
    #[arg(long, env = "ORBINVEXA_MAX_CONCURRENT_KDF")]
    max_concurrent_kdf: Option<usize>,

    /// Default channel lifetime (TTL) in seconds when omitted by creator (default: 3600 = 1h).
    #[arg(long, env = "ORBINVEXA_DEFAULT_CHANNEL_TTL_SECS")]
    default_channel_ttl_secs: Option<u64>,

    /// Maximum allowed channel lifetime (TTL) in seconds (default: 86400 = 24h; 0 = unlimited opt-in).
    #[arg(long, env = "ORBINVEXA_MAX_CHANNEL_TTL_SECS")]
    max_channel_ttl_secs: Option<u64>,

    /// Grace timeout in seconds after unexpected Master disconnect before closing channel (default: 180; 0 = immediate).
    #[arg(long, env = "ORBINVEXA_MASTER_GRACE_TIMEOUT_SECS")]
    master_grace_timeout_secs: Option<u64>,

    /// Reject channel creation without a channel password when true (default: false).
    #[arg(long, env = "ORBINVEXA_REQUIRE_CHANNEL_PASSWORD")]
    require_channel_password: Option<bool>,

    /// Global maximum concurrent active channels (default: 1024).
    #[arg(long, env = "ORBINVEXA_MAX_CHANNELS")]
    max_channels: Option<usize>,

    /// Maximum seconds an unattached (pre-auth / no-channel) peer may hold a slot (default: 10).
    #[arg(long, env = "ORBINVEXA_PRE_AUTH_TIMEOUT_SECS")]
    pre_auth_timeout_secs: Option<u64>,
}

impl Drop for CliArgs {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.host_master_token {
            t.zeroize();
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

    let resolved_config_path = match &args.config {
        Some(path) => Some(path.clone()),
        None => HubFileConfig::discover_default_path(),
    };

    let file_cfg = match &resolved_config_path {
        Some(path) => Some(HubFileConfig::load_from_path(path)?),
        None => None,
    };

    let hasher = Arc::new(Argon2idHasher::new());

    let hub_config = HubConfig::from_layers(
        file_cfg,
        HubCliOverrides {
            config_path: resolved_config_path.clone(),
            bind_ip: args.bind_ip,
            bind_port: args.bind_port,
            max_total_connections: args.max_total_connections,
            max_peers_per_channel: args.max_peers_per_channel,
            require_host_auth: args.require_host_auth,
            host_master_token: args.host_master_token.take(),
            require_hub_auth: args.require_hub_auth,
            hub_password: args.hub_password.take(),
            local_open: args.local_open,
            rate_limit_capacity: args.rate_limit_capacity,
            rate_limit_refill_per_sec: args.rate_limit_refill_per_sec,
            rate_limit_max_auth_strikes: args.rate_limit_max_auth_strikes,
            rate_limit_ban_secs: args.rate_limit_ban_secs,
            tls_cert_path: args.tls_cert_path.take(),
            tls_key_path: args.tls_key_path.take(),
            ephemeral_tls: args.ephemeral_tls,
            nickname_policy: args.nickname_policy,
            idle_session_timeout_secs: args.idle_session_timeout_secs,
            evict_idle_under_pressure: args.evict_idle_under_pressure,
            bulk_cap_mbps: args.bulk_cap_mbps,
            max_concurrent_kdf: args.max_concurrent_kdf,
            default_channel_ttl_secs: args.default_channel_ttl_secs,
            max_channel_ttl_secs: args.max_channel_ttl_secs,
            master_grace_timeout_secs: args.master_grace_timeout_secs,
            require_channel_password: args.require_channel_password,
            max_channels: args.max_channels,
            pre_auth_timeout_secs: args.pre_auth_timeout_secs,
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
    println!(
        " TLS Mode    : {}",
        if cert_info.persistent {
            "persistent"
        } else {
            "ephemeral"
        }
    );
    println!(" TLS SHA-256 : {}", cert_info.sha256_fingerprint);
    println!(" TLS BLAKE3  : {}", cert_info.blake3_fingerprint);
    if let Some(cfg_path) = &resolved_config_path {
        println!(" Config File : {}", cfg_path.display());
    }
    if hub_config.auto_generated_master_token
        && let Some(token) = hub_config.host_master_token.as_ref()
    {
        println!(" Master Token: {} (auto-generated)", token.reveal_for_banner());
    }
    println!(
        " Auth Policy : host_auth={} | hub_auth={}",
        hub_config.require_host_auth, hub_config.require_hub_auth
    );
    println!(" Nickname Pol: {}", hub_config.nickname_policy);
    println!(
        " Rate Limit  : capacity={} | refill={}/s | strikes={} | ban={}s",
        hub_config.rate_limit_capacity,
        hub_config.rate_limit_refill_per_sec,
        hub_config.rate_limit_max_auth_strikes,
        hub_config.rate_limit_ban_secs
    );
    println!(
        " Armor / QoS : max_kdf={} | bulk_cap={} | idle_timeout={} | evict_under_pressure={}",
        hub_config.max_concurrent_kdf,
        hub_config
            .bulk_cap_mbps
            .map(|v| format!("{v} Mbps"))
            .unwrap_or_else(|| "unlimited".to_string()),
        hub_config
            .idle_session_timeout_secs
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| "none".to_string()),
        hub_config.evict_idle_under_pressure
    );
    println!(
        " Lifecycle   : max_channels={} | pre_auth_timeout={}s | default_ttl={}s | max_ttl={} | master_grace={}s | require_ch_pw={}",
        hub_config.max_channels,
        hub_config.pre_auth_timeout_secs,
        hub_config.default_channel_ttl_secs,
        if hub_config.max_channel_ttl_secs == 0 {
            "unlimited".to_string()
        } else {
            format!("{}s", hub_config.max_channel_ttl_secs)
        },
        hub_config.master_grace_timeout_secs,
        hub_config.require_channel_password
    );
    if hub_config.local_open {
        println!(" [WARNING]   : --local-open ACTIVE (Host Auth & Hub Auth DISABLED — trusted LAN only!)");
    }
    println!(
        " Console     : status | kick | close-channel | ban/unban | set max_connections/max_peers/rate_limit | rebind | reload | quit"
    );
    println!("============================================================");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let console_endpoint: Arc<dyn RelayEndpointPort> = Arc::clone(&quic_server) as _;
    let console_handle = tokio::spawn(run_stdin_console(
        Arc::clone(&hub_service),
        console_endpoint,
        shutdown_tx.clone(),
    ));

    tokio::select! {
        _ = wait_termination_signal() => {
            info!("termination signal received; shutting down orbinvexa-hub");
            let _ = shutdown_tx.send(true);
        }
        _ = shutdown_rx.changed() => {}
    }

    quic_server.shutdown();
    console_handle.abort();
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
