//! `orbinvexa` — Thin, agent-first Host CLI & persistent background daemon backed by `orbinvexa-client-core`.

mod daemon_cmd;
mod output;

use clap::{Parser, Subcommand, ValueEnum};
use orbinvexa_client_core::daemon::{
    DAEMON_STATE_ENV, IpcCommand, probe_or_clean_state, resolve_state_file_path,
};
use orbinvexa_client_core::{
    ClientCliOverrides, ClientConfigSection, ClientError, ClientFileConfig,
    DEFAULT_TRANSFER_CHUNK_SIZE, IDENTITY_KEY_ENV, OrbinvexaClient, ResolvedClientSettings,
    TlsPinMode, resolve_client_settings,
};
use proto::{InviteKey, PeerId, PeerRole, PinKind, ShellType};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

use crate::daemon_cmd::{
    NO_CHANNEL_PASSWORD_NOTICE, UpParams, absolutize_local_path, execute_via_daemon, handle_down,
    handle_hidden_daemon_serve, handle_status, handle_up, make_ipc_exec,
    resolve_controller_identity, take_boot_notify_env_single_threaded,
};
use crate::output::AgentJsonOutput;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliShell {
    Powershell,
    Cmd,
    Bash,
    Sh,
}

impl From<CliShell> for ShellType {
    fn from(value: CliShell) -> Self {
        match value {
            CliShell::Powershell => Self::PowerShell,
            CliShell::Cmd => Self::Cmd,
            CliShell::Bash => Self::Bash,
            CliShell::Sh => Self::Sh,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "orbinvexa",
    about = "ORBINVEXA E2E encrypted remote command, file execution CLI, and persistent local multiplexer daemon"
)]
struct Cli {
    /// Path to `orbin.yaml` or `.orbin` profile configuration file.
    #[arg(short = 'c', long, global = true, env = "ORBINVEXA_CONFIG")]
    config: Option<PathBuf>,

    /// Single-line invite key (`orbx_...`) populating hub, TLS pin, channel, and passwords.
    #[arg(long, global = true, env = "ORBINVEXA_KEY")]
    key: Option<String>,

    /// Hub QUIC address (overrides --key and orbin.yaml; default: 127.0.0.1:4433).
    #[arg(long, global = true, env = "ORBINVEXA_HUB")]
    hub: Option<SocketAddr>,

    /// TLS SNI server name (default: localhost).
    #[arg(long, global = true)]
    server_name: Option<String>,

    /// Pin Hub self-signed TLS certificate by SHA-256 fingerprint.
    #[arg(long, global = true, env = "ORBINVEXA_PIN_SHA256")]
    pin_sha256: Option<String>,

    /// Pin Hub self-signed TLS certificate by BLAKE3 fingerprint.
    #[arg(long, global = true, env = "ORBINVEXA_PIN_BLAKE3")]
    pin_blake3: Option<String>,

    /// Skip TLS fingerprint verification (local dev/test only).
    #[arg(long, global = true, default_value_t = false)]
    insecure: bool,

    /// Optional Host master authentication token.
    #[arg(long, global = true, env = "ORBINVEXA_HOST_TOKEN")]
    token: Option<String>,

    /// Optional initial Hub access password (when Hub requires hub_auth).
    #[arg(long, global = true, env = "ORBINVEXA_HUB_PASSWORD")]
    hub_password: Option<String>,

    /// Target Hub channel ID (for up/exec/ls/read/write/pull/push).
    #[arg(long, global = true, env = "ORBINVEXA_CHANNEL")]
    channel: Option<String>,

    /// Optional channel password (verified on Hub via Argon2id).
    #[arg(short = 'p', long, global = true, env = "ORBINVEXA_CHANNEL_PASSWORD")]
    password: Option<String>,

    /// Target Node peer ID (auto-discovers newest active Node when omitted).
    #[arg(long, global = true)]
    peer: Option<u32>,

    /// Target Node nickname (matches `--name` via E2E Double Ratchet under `blind` policy).
    #[arg(long, global = true)]
    node: Option<String>,

    /// Pin an explicit expected Node Ed25519 public key (64 hex chars, `ORBX-01`).
    #[arg(long, global = true, env = "ORBINVEXA_NODE_PUBKEY")]
    node_pubkey: Option<String>,

    /// Hard upper bound in bytes for any single file transfer (default: 16 GiB, `ORBX-08`).
    #[arg(long, global = true, env = "ORBINVEXA_MAX_TRANSFER_BYTES")]
    max_transfer_bytes: Option<u64>,

    /// Enforce strict zero-trust blind mode (now enabled by default; retained for compatibility).
    #[arg(long, global = true, default_value_t = false, env = "ORBINVEXA_STRICT_BLIND")]
    strict_blind: bool,

    /// Explicitly opt out of default `strict_blind` and allow connecting to `hub_visible` Hubs.
    #[arg(long, global = true, default_value_t = false)]
    allow_hub_visible: bool,

    /// Path to persistent Controller Ed25519 identity key (`controller_identity.key`).
    /// When omitted (and `--persist-identity` is not set), Controller generates a RAM-only ephemeral key.
    #[arg(long, global = true, env = IDENTITY_KEY_ENV)]
    identity_key: Option<PathBuf>,

    /// Opt in to persisting the Controller Ed25519 identity key on disk (`controller_identity.key`) instead of RAM-only ephemeral mode.
    #[arg(long, global = true, default_value_t = false)]
    persist_identity: bool,

    /// Wait timeout in seconds when discovering a Node peer in the channel (default: 10).
    #[arg(long, global = true)]
    wait_secs: Option<u64>,

    /// Path to local daemon runtime state file (`daemon.json`).
    #[arg(long, global = true, env = DAEMON_STATE_ENV)]
    state_file: Option<PathBuf>,

    /// Bypass active local background daemon and connect directly in stateless one-shot mode.
    #[arg(long, global = true, default_value_t = false)]
    no_daemon: bool,

    /// Emit fixed-schema single-line JSON output for agents and scripts.
    #[arg(long, global = true, default_value_t = false)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

impl Drop for Cli {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key {
            k.zeroize();
        }
        if let Some(ref mut t) = self.token {
            t.zeroize();
        }
        if let Some(ref mut p) = self.hub_password {
            p.zeroize();
        }
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start client daemon maintaining a single multiplexed QUIC Hub connection (foreground by default; pass `-d`/`--detach` for background).
    Up {
        /// Allocate a brand-new channel on `orbinvexa-hub` instead of joining an existing channel.
        #[arg(long, default_value_t = false)]
        create_channel: bool,

        /// Optional channel password when creating or joining a channel.
        #[arg(long)]
        channel_password: Option<String>,

        /// Opt in to creating a channel without a password (local/dev use; rejected if Hub sets `require_channel_password: true`).
        #[arg(long, default_value_t = false, conflicts_with = "channel_password")]
        no_channel_password: bool,

        /// Requested Hub channel lifetime (TTL) in seconds (clamped by Hub `max_channel_ttl_secs`).
        #[arg(long)]
        session_ttl: Option<u64>,

        /// Maximum peers allowed when `--create-channel` is used (default: 2).
        #[arg(long, default_value_t = 2)]
        max_peers: u16,

        /// File transfer chunk size in bytes (default: 262144 = 256 KiB).
        #[arg(long, default_value_t = DEFAULT_TRANSFER_CHUNK_SIZE as u32)]
        chunk_size: u32,

        /// Detach and run the daemon in the background instead of the foreground terminal.
        #[arg(short = 'd', long, default_value_t = false)]
        detach: bool,

        /// Run the daemon in the foreground terminal (now default; retained for compatibility).
        #[arg(long, default_value_t = false)]
        foreground: bool,

        /// Maximum seconds to wait for detached background daemon startup and Hub handshake.
        #[arg(long, default_value_t = 15)]
        startup_timeout_secs: u64,
    },

    /// Query active background daemon status, Hub/channel details, uptime, and connected Nodes.
    Status,

    /// Stop the active daemon, close the owned Hub channel by default, and remove `daemon.json`.
    Down {
        /// Stop local daemon and delete `daemon.json` WITHOUT closing the Hub channel (falls back to Hub grace/TTL).
        #[arg(long, default_value_t = false)]
        leave: bool,

        /// Also overwrite (`0x00`) and delete any persisted `controller_identity.key` file from disk.
        #[arg(long, default_value_t = false)]
        purge: bool,
    },

    /// Internal hidden entrypoint for the detached background daemon process.
    #[command(name = "__daemon-serve", hide = true)]
    DaemonServe {
        #[arg(long, default_value_t = false)]
        create_channel: bool,

        #[arg(long, default_value_t = false)]
        no_channel_password: bool,

        #[arg(long)]
        session_ttl: Option<u64>,

        #[arg(long, default_value_t = 2)]
        max_peers: u16,

        #[arg(long, default_value_t = DEFAULT_TRANSFER_CHUNK_SIZE as u32)]
        chunk_size: u32,
    },

    /// Allocate a new blind-relay channel on `orbinvexa-hub` and output a ready-to-use `invite_key=orbx_...`.
    CreateChannel {
        /// Optional password hashed via Argon2id on the Hub.
        #[arg(long)]
        channel_password: Option<String>,

        /// Opt in to creating a channel without a password (rejected if Hub sets `require_channel_password: true`).
        #[arg(long, default_value_t = false, conflicts_with = "channel_password")]
        no_channel_password: bool,

        /// Requested Hub channel lifetime (TTL) in seconds (clamped by Hub `max_channel_ttl_secs`).
        #[arg(long)]
        session_ttl: Option<u64>,

        /// Maximum peers allowed in the channel (e.g. 2 for 1v1 lock).
        #[arg(long, default_value_t = 2)]
        max_peers: u16,

        /// File transfer chunk size in bytes (default: 262144 = 256 KiB).
        #[arg(long, default_value_t = DEFAULT_TRANSFER_CHUNK_SIZE as u32)]
        chunk_size: u32,

        /// Keep Host attached until Ctrl-C so the channel remains open.
        #[arg(long, default_value_t = false)]
        hold: bool,
    },

    /// Execute a command on the target Node over E2E Double Ratchet.
    Exec {
        /// Shell interpreter to use on the target Node.
        #[arg(long, value_enum, default_value_t = CliShell::Powershell)]
        shell: CliShell,

        /// Maximum execution time in seconds (default: 300; 0 = unlimited).
        #[arg(long, default_value_t = proto::DEFAULT_EXEC_TIMEOUT_SECS)]
        timeout: u64,

        /// Command string to execute.
        command: String,
    },

    /// List entries inside a directory on the target Node.
    Ls {
        /// Remote directory path.
        path: String,
    },

    /// Read bytes from a remote file on the target Node.
    Read {
        /// Remote file path.
        path: String,

        /// Starting byte offset.
        #[arg(long, default_value_t = 0)]
        offset: u64,

        /// Maximum bytes to read.
        #[arg(long, default_value_t = 65_536)]
        max_bytes: u32,
    },

    /// Write UTF-8 text or local file bytes to a remote file on the target Node.
    Write {
        /// Remote file path.
        path: String,

        /// Inline UTF-8 text content to write.
        #[arg(long, conflicts_with = "from_file")]
        content: Option<String>,

        /// Local file whose bytes will be written to the remote path.
        #[arg(long)]
        from_file: Option<PathBuf>,

        /// Append instead of truncating the remote file.
        #[arg(long, default_value_t = false)]
        append: bool,
    },

    /// Download a remote file on an isolated QUIC stream with resume and BLAKE3 verification.
    Pull {
        /// Source path on the target Node.
        remote_path: String,

        /// Destination path on the local machine.
        local_path: PathBuf,

        /// Disable automatic client-side adaptive LZ4 compression for this transfer.
        #[arg(long, default_value_t = false)]
        no_compress: bool,
    },

    /// Upload a local file on an isolated QUIC stream with resume and BLAKE3 verification.
    Push {
        /// Source path on the local machine.
        local_path: PathBuf,

        /// Destination path on the target Node.
        remote_path: String,

        /// Chunk size in bytes (default: 262144 = 256 KiB).
        #[arg(long, default_value_t = DEFAULT_TRANSFER_CHUNK_SIZE)]
        chunk_size: usize,

        /// Disable automatic client-side adaptive LZ4 compression for this transfer.
        #[arg(long, default_value_t = false)]
        no_compress: bool,
    },
}

/// Scrubs sensitive `ORBINVEXA_*` credentials from the process environment synchronously while
/// single-threaded BEFORE starting the multi-threaded Tokio runtime (`ORBX-10`).
fn scrub_secret_env_single_threaded() {
    // SAFETY: Executed at the very start of synchronous `fn main()` before spawning any threads.
    unsafe {
        for var in [
            "ORBINVEXA_HOST_TOKEN",
            "ORBINVEXA_HUB_PASSWORD",
            "ORBINVEXA_CHANNEL_PASSWORD",
            "ORBINVEXA_KEY",
        ] {
            std::env::remove_var(var);
        }
    }
}

fn main() -> ExitCode {
    crypto::harden_process_memory();

    // Parse CLI (including env-backed secrets) and capture detached boot notification strictly
    // while single-threaded, then scrub secret env vars BEFORE starting Tokio (Rust 2024 UB fix, ORBX-10).
    let cli = Cli::parse();
    let boot_notify = take_boot_notify_env_single_threaded();
    scrub_secret_env_single_threaded();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error [InternalError]: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async_main(cli, boot_notify))
}

async fn async_main(
    mut cli: Cli,
    boot_notify: Option<(SocketAddr, Zeroizing<String>)>,
) -> ExitCode {
    let json_mode = cli.json;
    let started = Instant::now();

    // Hidden detached daemon worker handles its own lifecycle silently.
    if let Commands::DaemonServe {
        create_channel,
        no_channel_password,
        session_ttl,
        max_peers,
        chunk_size,
    } = &cli.command
    {
        let (create_channel, no_channel_password, session_ttl, max_peers, chunk_size) = (
            *create_channel,
            *no_channel_password,
            *session_ttl,
            *max_peers,
            *chunk_size,
        );
        let persist_identity = cli.persist_identity;
        let resolved = load_and_resolve_settings(&cli);
        return match handle_hidden_daemon_serve(
            resolved,
            boot_notify,
            create_channel,
            no_channel_password,
            session_ttl,
            max_peers,
            chunk_size,
            persist_identity,
            cli.state_file.take(),
        )
        .await
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    drop(boot_notify);

    match run_cli(cli).await {
        Ok(result) => {
            if json_mode {
                println!("{}", result.to_json_line());
            } else {
                if !result.stdout.is_empty() {
                    print!("{}", result.stdout);
                    if !result.stdout.ends_with('\n') {
                        println!();
                    }
                }
                if !result.stderr.is_empty() {
                    eprint!("{}", result.stderr);
                    if !result.stderr.ends_with('\n') {
                        eprintln!();
                    }
                }
            }
            if result.exit_code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from((result.exit_code.clamp(1, 255)) as u8)
            }
        }
        Err(err) => {
            let elapsed = started.elapsed().as_millis() as u64;
            let code = err.error_code();
            if json_mode {
                let payload = AgentJsonOutput::failure(code, err.to_string(), elapsed);
                println!("{}", payload.to_json_line());
            } else {
                eprintln!("error [{code:?}]: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

fn load_optional_file_config(cli: &Cli) -> Result<Option<ClientFileConfig>, ClientError> {
    match &cli.config {
        Some(path) => Ok(Some(ClientFileConfig::load_from_path(
            path,
            ClientConfigSection::Host,
        )?)),
        None => match ClientFileConfig::discover_default_path() {
            Some(path) => Ok(Some(ClientFileConfig::load_from_path(
                &path,
                ClientConfigSection::Host,
            )?)),
            None => Ok(None),
        },
    }
}

fn load_and_resolve_settings(cli: &Cli) -> Result<ResolvedClientSettings, ClientError> {
    let file_cfg = load_optional_file_config(cli)?;
    resolve_client_settings(
        file_cfg,
        ClientCliOverrides {
            hub: cli.hub,
            server_name: cli.server_name.clone(),
            pin_sha256: cli.pin_sha256.clone(),
            pin_blake3: cli.pin_blake3.clone(),
            insecure: cli.insecure,
            token: cli.token.clone(),
            hub_password: cli.hub_password.clone(),
            channel: cli.channel.clone(),
            password: cli.password.clone(),
            key: cli.key.clone(),
            name: None,
            node: cli.node.clone(),
            strict_blind: cli.strict_blind,
            allow_hub_visible: cli.allow_hub_visible,
            controller_pubkey: None,
            node_pubkey: cli.node_pubkey.clone(),
            identity_key_path: cli.identity_key.clone(),
            allow_unpinned_controller: false,
            chunk_size: None,
            max_transfer_bytes: cli.max_transfer_bytes,
            wait_secs: cli.wait_secs,
            node_ttl_secs: None,
            node_idle_timeout_secs: None,
            node_root_dir: None,
        },
    )
}

async fn run_cli(mut cli: Cli) -> Result<AgentJsonOutput, ClientError> {
    let started = Instant::now();

    // 1. Daemon lifecycle management commands (`up`, `status`, `down`)
    match &cli.command {
        Commands::Up {
            create_channel,
            channel_password,
            no_channel_password,
            session_ttl,
            max_peers,
            chunk_size,
            detach,
            foreground,
            startup_timeout_secs,
        } => {
            let resolved = load_and_resolve_settings(&cli)?;
            return handle_up(
                resolved,
                UpParams {
                    create_channel: *create_channel,
                    channel_password: channel_password.clone(),
                    no_channel_password: *no_channel_password,
                    session_ttl_secs: *session_ttl,
                    max_peers: *max_peers,
                    chunk_size: *chunk_size,
                    detach: *detach,
                    foreground: *foreground,
                    persist_identity: cli.persist_identity,
                    startup_timeout_secs: *startup_timeout_secs,
                    json_mode: cli.json,
                    config_path: cli.config.clone(),
                    state_file: cli.state_file.clone(),
                },
                started,
            )
            .await;
        }
        Commands::Status => {
            return handle_status(cli.state_file.as_deref(), started).await;
        }
        Commands::Down { leave, purge } => {
            return handle_down(
                cli.state_file.as_deref(),
                *leave,
                *purge,
                cli.identity_key.as_deref(),
                started,
            )
            .await;
        }
        Commands::DaemonServe { .. } => unreachable!("handled in main"),
        _ => {}
    }

    // 2. Transparent Automatic Daemon Routing (when `--no-daemon` is NOT set and a live daemon exists)
    if !cli.no_daemon && !matches!(cli.command, Commands::CreateChannel { .. }) {
        let state_path = resolve_state_file_path(cli.state_file.as_deref());
        if let Some(active_state) = probe_or_clean_state(&state_path).await {
            let file_cfg = load_optional_file_config(&cli)?;
            let target_node = cli
                .node
                .clone()
                .or_else(|| file_cfg.as_ref().and_then(|f| f.node.clone()))
                .filter(|s| !s.trim().is_empty());
            let wait_secs = cli
                .wait_secs
                .or_else(|| file_cfg.as_ref().and_then(|f| f.wait_secs))
                .unwrap_or(10);
            // ORBX-12: Propagate `--node-pubkey` (CLI/env/config) into transparent daemon IPC commands,
            // failing closed on invalid hex before sending any IPC request.
            let raw_node_pubkey = cli
                .node_pubkey
                .clone()
                .or_else(|| file_cfg.as_ref().and_then(|f| f.node_pubkey.clone()));
            let expected_node_key = match raw_node_pubkey {
                Some(raw_pk) => Some(*crypto::IdentityPublicKey::from_hex(&raw_pk)?.as_bytes()),
                None => None,
            };

            let daemon_cmd = std::mem::replace(&mut cli.command, Commands::Status);
            return match daemon_cmd {
                Commands::Exec {
                    shell,
                    timeout,
                    command,
                } => {
                    let ipc_cmd = make_ipc_exec(
                        cli.peer,
                        target_node,
                        wait_secs,
                        shell.into(),
                        command,
                        expected_node_key,
                        Some(timeout),
                    );
                    execute_via_daemon(&active_state, ipc_cmd, started).await
                }
                Commands::Ls { path } => {
                    let ipc_cmd = IpcCommand::FsList {
                        peer: cli.peer,
                        node: target_node,
                        wait_secs,
                        path,
                        expected_node_key,
                    };
                    execute_via_daemon(&active_state, ipc_cmd, started).await
                }
                Commands::Read {
                    path,
                    offset,
                    max_bytes,
                } => {
                    let ipc_cmd = IpcCommand::FsRead {
                        peer: cli.peer,
                        node: target_node,
                        wait_secs,
                        path,
                        offset,
                        max_bytes,
                        expected_node_key,
                    };
                    execute_via_daemon(&active_state, ipc_cmd, started).await
                }
                Commands::Write {
                    path,
                    content,
                    from_file,
                    append,
                } => {
                    let data = match (content, from_file) {
                        (Some(text), None) => text.into_bytes(),
                        (None, Some(local)) => std::fs::read(&local)?,
                        _ => {
                            return Err(ClientError::InvalidArgument(
                                "provide either --content <TEXT> or --from-file <PATH>".to_string(),
                            ));
                        }
                    };
                    let ipc_cmd = IpcCommand::FsWrite {
                        peer: cli.peer,
                        node: target_node,
                        wait_secs,
                        path,
                        data,
                        append,
                        expected_node_key,
                    };
                    execute_via_daemon(&active_state, ipc_cmd, started).await
                }
                Commands::Pull {
                    remote_path,
                    local_path,
                    no_compress,
                } => {
                    let abs_local = absolutize_local_path(&local_path)?;
                    let mut out = execute_via_daemon(
                        &active_state,
                        IpcCommand::Pull {
                            peer: cli.peer,
                            node: target_node,
                            wait_secs,
                            remote_path,
                            local_path: abs_local,
                            no_compress,
                            max_transfer_bytes: cli.max_transfer_bytes,
                            expected_node_key,
                        },
                        started,
                    )
                    .await?;
                    if let Some(rest) = out.stdout.strip_prefix("path=") {
                        out.stdout = format!("pulled={rest}");
                    }
                    Ok(out)
                }
                Commands::Push {
                    local_path,
                    remote_path,
                    chunk_size,
                    no_compress,
                } => {
                    let abs_local = absolutize_local_path(&local_path)?;
                    let mut out = execute_via_daemon(
                        &active_state,
                        IpcCommand::Push {
                            peer: cli.peer,
                            node: target_node,
                            wait_secs,
                            local_path: abs_local,
                            remote_path,
                            chunk_size: Some(chunk_size),
                            no_compress,
                            max_transfer_bytes: cli.max_transfer_bytes,
                            expected_node_key,
                        },
                        started,
                    )
                    .await?;
                    if let Some(rest) = out.stdout.strip_prefix("path=") {
                        out.stdout = format!("pushed={rest}");
                    }
                    Ok(out)
                }
                _ => unreachable!(),
            };
        }
    }

    // 3. Stateless Direct QUIC Connection Mode (100% backward-compatible fallback)
    let resolved = load_and_resolve_settings(&cli)?;
    let (controller_identity, persisted_id_path) = resolve_controller_identity(
        cli.persist_identity,
        resolved.identity_key_path.as_deref(),
    )?;
    let identity_mode = if persisted_id_path.is_some() {
        "persistent"
    } else {
        "ephemeral"
    };
    let mut client = OrbinvexaClient::connect_hub(
        resolved
            .to_endpoint_config()
            .with_controller_identity(controller_identity),
    )
    .await?;

    let command = std::mem::replace(&mut cli.command, Commands::Status);
    let outcome = match command {
        Commands::CreateChannel {
            channel_password,
            no_channel_password,
            session_ttl,
            max_peers,
            chunk_size,
            hold,
        } => {
            let pw = if no_channel_password {
                None
            } else {
                // Zero-config strong channel password: auto-generate 128-bit password if omitted.
                Some(
                    channel_password
                        .or_else(|| resolved.password.as_ref().map(|p| p.as_str().to_string()))
                        .unwrap_or_else(|| crypto::generate_strong_password().as_str().to_string()),
                )
            };
            let handle = client
                .create_channel_with_ttl(pw.clone(), max_peers, chunk_size, session_ttl)
                .await?;
            if no_channel_password {
                eprintln!("{NO_CHANNEL_PASSWORD_NOTICE}");
            }

            let ttl_str = match handle.effective_ttl_secs {
                Some(secs) => format!("{secs}s"),
                None => "unlimited".to_string(),
            };
            let invite_line =
                build_invite_key_line(&resolved, &client, &handle.channel_id, pw);
            let summary = match invite_line {
                Some(line) => format!(
                    "channel_id={} peer_id={} max_peers={} chunk_size={} session_ttl={} identity={identity_mode}\n{line}",
                    handle.channel_id,
                    handle.self_peer_id.as_u32(),
                    handle.max_peers,
                    handle.chunk_size,
                    ttl_str
                ),
                None => format!(
                    "channel_id={} peer_id={} max_peers={} chunk_size={} session_ttl={} identity={identity_mode}",
                    handle.channel_id,
                    handle.self_peer_id.as_u32(),
                    handle.max_peers,
                    handle.chunk_size,
                    ttl_str
                ),
            };
            let out = AgentJsonOutput::success(
                summary,
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            );
            if hold {
                if cli.json {
                    println!("{}", out.to_json_line());
                } else {
                    println!("{}", out.stdout);
                }
                let _ = std::io::stdout().flush();
                let _ = tokio::signal::ctrl_c().await;
                if let Some(ref owner_tok) = handle.owner_token {
                    let _ = client.close_channel(&handle.channel_id, **owner_tok).await;
                }
                client.close();
                return Ok(AgentJsonOutput::success(
                    String::new(),
                    String::new(),
                    0,
                    started.elapsed().as_millis() as u64,
                ));
            }
            Ok(out)
        }
        Commands::Exec {
            shell,
            timeout,
            command,
        } => {
            let target = join_and_resolve_node(&mut client, &resolved, cli.peer).await?;
            let res = client
                .exec_with_timeout(target, shell.into(), command, Some(timeout))
                .await?;
            Ok(AgentJsonOutput::success(
                res.stdout,
                res.stderr,
                res.exit_code,
                res.duration_ms,
            ))
        }
        Commands::Ls { path } => {
            let target = join_and_resolve_node(&mut client, &resolved, cli.peer).await?;
            let entries = client.fs_ls(target, path).await?;
            let mut lines = String::new();
            for e in entries {
                let kind = if e.is_dir { "DIR " } else { "FILE" };
                lines.push_str(&format!("{kind} {:>10} {}\n", e.size, e.name));
            }
            Ok(AgentJsonOutput::success(
                lines,
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            ))
        }
        Commands::Read {
            path,
            offset,
            max_bytes,
        } => {
            let target = join_and_resolve_node(&mut client, &resolved, cli.peer).await?;
            let (data, _eof) = client.fs_read(target, path, offset, max_bytes).await?;
            let text = String::from_utf8_lossy(&data).into_owned();
            Ok(AgentJsonOutput::success(
                text,
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            ))
        }
        Commands::Write {
            path,
            content,
            from_file,
            append,
        } => {
            let data = match (content, from_file) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(local)) => std::fs::read(&local)?,
                _ => {
                    return Err(ClientError::InvalidArgument(
                        "provide either --content <TEXT> or --from-file <PATH>".to_string(),
                    ));
                }
            };
            let target = join_and_resolve_node(&mut client, &resolved, cli.peer).await?;
            let written = client.fs_write(target, path, data, append).await?;
            Ok(AgentJsonOutput::success(
                format!("bytes_written={written}"),
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            ))
        }
        Commands::Pull {
            remote_path,
            local_path,
            no_compress,
        } => {
            let target = join_and_resolve_node(&mut client, &resolved, cli.peer).await?;
            let report = client
                .pull_with_options(
                    target,
                    remote_path,
                    &local_path,
                    orbinvexa_client_core::TransferOptions {
                        chunk_size: resolved.chunk_size,
                        allow_compression: !no_compress,
                        max_transfer_bytes: resolved.max_transfer_bytes,
                    },
                )
                .await?;
            Ok(AgentJsonOutput::success(
                format!(
                    "pulled={} bytes_transferred={} wire_bytes={} compressed={} total={} resumed_from={} blake3={} verified={}",
                    report.path,
                    report.bytes_transferred,
                    report.wire_bytes_transferred,
                    report.compression_used,
                    report.total_bytes,
                    report.resumed_from,
                    report.blake3_hex,
                    report.verified
                ),
                String::new(),
                0,
                report.duration_ms,
            ))
        }
        Commands::Push {
            local_path,
            remote_path,
            chunk_size,
            no_compress,
        } => {
            client.set_chunk_size(chunk_size);
            let target = join_and_resolve_node(&mut client, &resolved, cli.peer).await?;
            let report = client
                .push_with_options(
                    target,
                    &local_path,
                    remote_path,
                    orbinvexa_client_core::TransferOptions {
                        chunk_size,
                        allow_compression: !no_compress,
                        max_transfer_bytes: resolved.max_transfer_bytes,
                    },
                )
                .await?;
            Ok(AgentJsonOutput::success(
                format!(
                    "pushed={} bytes_transferred={} wire_bytes={} compressed={} total={} resumed_from={} blake3={} verified={}",
                    report.path,
                    report.bytes_transferred,
                    report.wire_bytes_transferred,
                    report.compression_used,
                    report.total_bytes,
                    report.resumed_from,
                    report.blake3_hex,
                    report.verified
                ),
                String::new(),
                0,
                report.duration_ms,
            ))
        }
        Commands::Up { .. }
        | Commands::Status
        | Commands::Down { .. }
        | Commands::DaemonServe { .. } => unreachable!(),
    };

    client.close();
    outcome
}

fn build_invite_key_line(
    resolved: &ResolvedClientSettings,
    client: &OrbinvexaClient,
    channel_id: &str,
    channel_password: Option<String>,
) -> Option<String> {
    let (pin_kind, pin_hex) = match &resolved.tls_pin {
        TlsPinMode::Sha256Fingerprint(fp) => (PinKind::Sha256, fp.clone()),
        TlsPinMode::Blake3Fingerprint(fp) => (PinKind::Blake3, fp.clone()),
        TlsPinMode::InsecureSkipVerify => (
            PinKind::Sha256,
            client.transport().peer_cert_sha256_hex()?,
        ),
    };

    let hub_pw = resolved
        .hub_password
        .as_ref()
        .map(|p| p.as_str().to_string());

    let invite = InviteKey::new_v2(
        resolved.hub.to_string(),
        pin_kind,
        pin_hex,
        channel_id,
        channel_password,
        hub_pw,
        *client.controller_public_key().as_bytes(),
    )
    .ok()?;
    let encoded = invite.encode().ok()?;
    Some(format!("invite_key={}", encoded.as_str()))
}

async fn join_and_resolve_node(
    client: &mut OrbinvexaClient,
    resolved: &ResolvedClientSettings,
    explicit_peer: Option<u32>,
) -> Result<PeerId, ClientError> {
    let channel_id = resolved.channel.clone().ok_or_else(|| {
        ClientError::InvalidArgument(
            "--channel <CHANNEL_ID> (or --key <orbx_...>) is required".to_string(),
        )
    })?;
    let password = resolved.password.as_ref().map(|p| p.as_str().to_string());
    client
        .join_channel(channel_id, password, PeerRole::Host)
        .await?;

    if let Some(raw_id) = explicit_peer {
        return Ok(PeerId::new(raw_id));
    }

    if let Some(node_name) = &resolved.target_node {
        return client
            .resolve_node_by_name(node_name, Duration::from_secs(resolved.wait_secs))
            .await;
    }

    client
        .resolve_or_wait_peer(PeerRole::Node, Duration::from_secs(resolved.wait_secs))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::ErrorCode;

    #[test]
    fn json_output_schema_is_single_line_and_fixed() {
        let ok = AgentJsonOutput::success(
            "daemon=online pid=100 ipc=127.0.0.1:5000\ninvite_key=orbx_abc".to_string(),
            String::new(),
            0,
            15,
        );
        let line = ok.to_json_line();
        assert!(!line.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["exit_code"], 0);
        assert!(
            parsed["stdout"]
                .as_str()
                .unwrap()
                .contains("invite_key=orbx_abc")
        );
        assert_eq!(parsed["stderr"], "");
        assert!(parsed["error_code"].is_null());
        assert_eq!(parsed["duration_ms"], 15);

        let err =
            AgentJsonOutput::failure(ErrorCode::PolicyViolation, "strict-blind".to_string(), 7);
        let err_line = err.to_json_line();
        assert!(!err_line.contains('\n'));
        let parsed_err: serde_json::Value = serde_json::from_str(&err_line).expect("valid json");
        assert_eq!(parsed_err["ok"], false);
        assert_eq!(parsed_err["exit_code"], 1);
        assert_eq!(parsed_err["error_code"], "PolicyViolation");
        assert_eq!(parsed_err["duration_ms"], 7);
    }

    #[test]
    fn cli_parses_daemon_up_status_down_and_zero_flag_exec() {
        // Zero-flag exec (daemon auto-routed)
        let zero_exec = Cli::try_parse_from([
            "orbinvexa",
            "exec",
            "--node",
            "worker-01",
            "whoami",
            "--json",
        ])
        .expect("parse zero-flag exec");
        assert!(zero_exec.json);
        assert!(!zero_exec.no_daemon);
        assert_eq!(zero_exec.node.as_deref(), Some("worker-01"));
        assert!(zero_exec.channel.is_none());
        assert!(matches!(
            zero_exec.command,
            Commands::Exec {
                timeout: 300,
                ..
            }
        ));

        // `exec --timeout <SECS>` explicit and unlimited (`0`)
        let custom_timeout_exec =
            Cli::try_parse_from(["orbinvexa", "exec", "--timeout", "45", "echo hi"])
                .expect("parse exec --timeout 45");
        assert!(matches!(
            custom_timeout_exec.command,
            Commands::Exec { timeout: 45, .. }
        ));
        let unlimited_timeout_exec =
            Cli::try_parse_from(["orbinvexa", "exec", "--timeout", "0", "echo forever"])
                .expect("parse exec --timeout 0");
        assert!(matches!(
            unlimited_timeout_exec.command,
            Commands::Exec { timeout: 0, .. }
        ));

        // `up --create-channel` (foreground by default; `-d`/`--detach` opt-in; `--no-channel-password`; `--session-ttl`)
        let up_cmd = Cli::try_parse_from([
            "orbinvexa",
            "--state-file",
            "tmp_daemon.json",
            "up",
            "--create-channel",
            "--no-channel-password",
            "--session-ttl",
            "1800",
            "-d",
            "--max-peers",
            "8",
        ])
        .expect("parse up");
        assert_eq!(up_cmd.state_file, Some(PathBuf::from("tmp_daemon.json")));
        assert!(!up_cmd.persist_identity);
        assert!(matches!(
            up_cmd.command,
            Commands::Up {
                create_channel: true,
                no_channel_password: true,
                session_ttl: Some(1800),
                max_peers: 8,
                detach: true,
                foreground: false,
                ..
            }
        ));

        // `status` and `down` (`--leave`, `--purge`)
        assert!(matches!(
            Cli::try_parse_from(["orbinvexa", "status", "--json"])
                .expect("status")
                .command,
            Commands::Status
        ));
        assert!(matches!(
            Cli::try_parse_from(["orbinvexa", "down"])
                .expect("down")
                .command,
            Commands::Down {
                leave: false,
                purge: false
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["orbinvexa", "down", "--leave", "--purge"])
                .expect("down --leave --purge")
                .command,
            Commands::Down {
                leave: true,
                purge: true
            }
        ));

        // `push --no-compress` and `pull --no-compress`
        assert!(matches!(
            Cli::try_parse_from(["orbinvexa", "push", "a.bin", "/tmp/a.bin", "--no-compress"])
                .expect("push --no-compress")
                .command,
            Commands::Push {
                no_compress: true,
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["orbinvexa", "pull", "/tmp/a.bin", "a.bin", "--no-compress"])
                .expect("pull --no-compress")
                .command,
            Commands::Pull {
                no_compress: true,
                ..
            }
        ));

        // Phase 13B flags: `--node-pubkey` and `--max-transfer-bytes`
        let pubkey_hex = "a".repeat(64);
        let pinned = Cli::try_parse_from([
            "orbinvexa",
            "--node-pubkey",
            &pubkey_hex,
            "--max-transfer-bytes",
            "1048576",
            "status",
        ])
        .expect("parse --node-pubkey and --max-transfer-bytes");
        assert_eq!(pinned.node_pubkey.as_deref(), Some(pubkey_hex.as_str()));
        assert_eq!(pinned.max_transfer_bytes, Some(1_048_576));
    }

    #[tokio::test]
    async fn cli_status_and_down_clean_stale_state_gracefully() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "orbinvexa_cli_test_state_{}_{nanos}.json",
            std::process::id()
        ));

        // Seed a stale state file pointing to an unused closed loopback port
        let dead_addr = {
            let (l, addr) = orbinvexa_client_core::daemon::bind_loopback_listener()
                .await
                .expect("bind");
            drop(l);
            addr
        };
        let stale = orbinvexa_client_core::daemon::DaemonStateFile {
            pid: 999_998,
            addr: dead_addr,
            ipc_token: "2222222222222222222222222222222222222222222222222222222222222222"
                .to_string(),
            hub: "127.0.0.1:4433".to_string(),
            channel_id: "ch_stale".to_string(),
            nickname_policy: proto::NicknamePolicy::Blind,
            started_at_ms: 1,
            identity_key_path: None,
        };
        orbinvexa_client_core::daemon::write_state_file(&state_path, &stale)
            .expect("write stale");
        assert!(state_path.exists());

        // `status` cleans up the stale file and reports PeerDisconnected
        let status_cli = Cli::try_parse_from([
            "orbinvexa",
            "--state-file",
            state_path.to_str().unwrap(),
            "status",
            "--json",
        ])
        .expect("parse");
        let err = run_cli(status_cli).await.expect_err("stale daemon offline");
        assert_eq!(err.error_code(), ErrorCode::PeerDisconnected);
        assert!(!state_path.exists());

        // `down` when already stopped succeeds idempotently with valid 6-field JSON
        let down_cli = Cli::try_parse_from([
            "orbinvexa",
            "--state-file",
            state_path.to_str().unwrap(),
            "down",
            "--json",
        ])
        .expect("parse down");
        let down_out = run_cli(down_cli).await.expect("down ok");
        assert!(down_out.ok);
        assert!(down_out.stdout.contains("daemon=already_stopped"));
    }

    #[tokio::test]
    async fn cli_ephemeral_identity_and_down_purge_cleanup() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "orbinvexa_cli_faz12_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let state_path = tmp_dir.join("daemon.json");
        let id_key_path = tmp_dir.join("controller_identity.key");

        // 1. Default resolve_controller_identity (persist=false, explicit=None) creates NO file on disk
        let (_eph_kp, eph_path) = resolve_controller_identity(false, None).expect("ephemeral");
        assert!(eph_path.is_none());

        // 2. Explicit --persist-identity / --identity-key writes file, and `down --purge` removes it
        let (_pers_kp, pers_path) =
            resolve_controller_identity(true, Some(&id_key_path)).expect("persistent");
        assert_eq!(pers_path.as_deref(), Some(id_key_path.as_path()));
        assert!(id_key_path.exists());

        let down_purge_cli = Cli::try_parse_from([
            "orbinvexa",
            "--state-file",
            state_path.to_str().unwrap(),
            "--identity-key",
            id_key_path.to_str().unwrap(),
            "down",
            "--purge",
            "--json",
        ])
        .expect("parse down --purge");
        let purge_out = run_cli(down_purge_cli).await.expect("down --purge ok");
        assert!(purge_out.ok);
        assert!(purge_out.stdout.contains("purged_identity=true"));
        assert!(!id_key_path.exists());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
