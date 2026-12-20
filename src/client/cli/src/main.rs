//! `orbinvexa` — Thin, agent-first Host CLI backed by `orbinvexa-client-core`.

mod output;

use clap::{Parser, Subcommand, ValueEnum};
use proto::{ErrorCode, PeerId, PeerRole, ShellType};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use orbinvexa_client_core::{
    ClientError, DEFAULT_TRANSFER_CHUNK_SIZE, HubEndpointConfig, OrbinvexaClient, TlsPinMode,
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
    about = "ORBINVEXA E2E encrypted remote command and file execution CLI"
)]
struct Cli {
    /// Hub QUIC address (e.g. 127.0.0.1:4433).
    #[arg(long, global = true, default_value = "127.0.0.1:4433", env = "ORBINVEXA_HUB")]
    hub: SocketAddr,

    /// TLS SNI server name.
    #[arg(long, global = true, default_value = "localhost")]
    server_name: String,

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

    /// Target Hub channel ID (for exec/ls/read/write/pull/push).
    #[arg(short, long, global = true, env = "ORBINVEXA_CHANNEL")]
    channel: Option<String>,

    /// Optional channel password (verified on Hub via Argon2id).
    #[arg(short, long, global = true, env = "ORBINVEXA_CHANNEL_PASSWORD")]
    password: Option<String>,

    /// Target Node peer ID (auto-discovers first Node in channel when omitted).
    #[arg(long, global = true)]
    peer: Option<u32>,

    /// Wait timeout in seconds when discovering a Node peer in the channel.
    #[arg(long, global = true, default_value_t = 10)]
    wait_secs: u64,

    /// Emit fixed-schema single-line JSON output for agents and scripts.
    #[arg(long, global = true, default_value_t = false)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Allocate a new blind-relay channel on `orbinvexa-hub`.
    CreateChannel {
        /// Optional password hashed via Argon2id on the Hub.
        #[arg(long)]
        channel_password: Option<String>,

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
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;
    let started = Instant::now();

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

async fn run_cli(cli: Cli) -> Result<AgentJsonOutput, ClientError> {
    let started = Instant::now();
    let tls_pin = resolve_tls_pin(&cli)?;
    let endpoint_cfg = HubEndpointConfig::new(cli.hub, cli.server_name.clone(), tls_pin, cli.token)
        .with_hub_password(cli.hub_password);
    let mut client = OrbinvexaClient::connect_hub(endpoint_cfg).await?;

    let outcome = match cli.command {
        Commands::CreateChannel {
            channel_password,
            max_peers,
            chunk_size,
            hold,
        } => {
            let pw = channel_password.or(cli.password);
            let handle = client.create_channel(pw, max_peers, chunk_size).await?;
            let summary = format!(
                "channel_id={} peer_id={} max_peers={} chunk_size={}",
                handle.channel_id,
                handle.self_peer_id.as_u32(),
                handle.max_peers,
                handle.chunk_size
            );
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
        Commands::Exec { shell, command } => {
            let target = join_and_resolve_node(
                &mut client,
                cli.channel,
                cli.password,
                cli.peer,
                cli.wait_secs,
            )
            .await?;
            let res = client.exec(target, shell.into(), command).await?;
            Ok(AgentJsonOutput::success(
                res.stdout,
                res.stderr,
                res.exit_code,
                res.duration_ms,
            ))
        }
        Commands::Ls { path } => {
            let target = join_and_resolve_node(
                &mut client,
                cli.channel,
                cli.password,
                cli.peer,
                cli.wait_secs,
            )
            .await?;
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
            let target = join_and_resolve_node(
                &mut client,
                cli.channel,
                cli.password,
                cli.peer,
                cli.wait_secs,
            )
            .await?;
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
            let target = join_and_resolve_node(
                &mut client,
                cli.channel,
                cli.password,
                cli.peer,
                cli.wait_secs,
            )
            .await?;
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
        } => {
            let target = join_and_resolve_node(
                &mut client,
                cli.channel,
                cli.password,
                cli.peer,
                cli.wait_secs,
            )
            .await?;
            let report = client.pull(target, remote_path, &local_path).await?;
            Ok(AgentJsonOutput::success(
                format!(
                    "pulled={} bytes_transferred={} total={} resumed_from={} blake3={} verified={}",
                    report.path,
                    report.bytes_transferred,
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
        } => {
            client.set_chunk_size(chunk_size);
            let target = join_and_resolve_node(
                &mut client,
                cli.channel,
                cli.password,
                cli.peer,
                cli.wait_secs,
            )
            .await?;
            let report = client.push(target, &local_path, remote_path).await?;
            Ok(AgentJsonOutput::success(
                format!(
                    "pushed={} bytes_transferred={} total={} resumed_from={} blake3={} verified={}",
                    report.path,
                    report.bytes_transferred,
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
    };

    client.close();
    outcome
}

fn resolve_tls_pin(cli: &Cli) -> Result<TlsPinMode, ClientError> {
    if let Some(fp) = &cli.pin_sha256 {
        Ok(TlsPinMode::Sha256Fingerprint(fp.clone()))
    } else if let Some(fp) = &cli.pin_blake3 {
        Ok(TlsPinMode::Blake3Fingerprint(fp.clone()))
    } else if cli.insecure {
        Ok(TlsPinMode::InsecureSkipVerify)
    } else {
        Err(ClientError::Remote {
            code: ErrorCode::AuthFailed,
            msg: "TLS verification required: pass --pin-sha256, --pin-blake3, or --insecure"
                .to_string(),
        })
    }
}

async fn join_and_resolve_node(
    client: &mut OrbinvexaClient,
    channel: Option<String>,
    password: Option<String>,
    explicit_peer: Option<u32>,
    wait_secs: u64,
) -> Result<PeerId, ClientError> {
    let channel_id = channel.ok_or_else(|| {
        ClientError::InvalidArgument("--channel <CHANNEL_ID> is required".to_string())
    })?;
    client
        .join_channel(channel_id, password, PeerRole::Host)
        .await?;

    if let Some(raw_id) = explicit_peer {
        return Ok(PeerId::new(raw_id));
    }

    client
        .resolve_or_wait_peer(PeerRole::Node, Duration::from_secs(wait_secs))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_output_schema_is_single_line_and_fixed() {
        let ok = AgentJsonOutput::success("hello\nworld".to_string(), String::new(), 0, 15);
        let line = ok.to_json_line();
        assert!(!line.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["exit_code"], 0);
        assert_eq!(parsed["stdout"], "hello\nworld");
        assert_eq!(parsed["stderr"], "");
        assert!(parsed["error_code"].is_null());
        assert_eq!(parsed["duration_ms"], 15);

        let err = AgentJsonOutput::failure(ErrorCode::FileLocked, "busy".to_string(), 7);
        let err_line = err.to_json_line();
        assert!(!err_line.contains('\n'));
        let parsed_err: serde_json::Value = serde_json::from_str(&err_line).expect("valid json");
        assert_eq!(parsed_err["ok"], false);
        assert_eq!(parsed_err["exit_code"], 1);
        assert_eq!(parsed_err["error_code"], "FileLocked");
        assert_eq!(parsed_err["duration_ms"], 7);
    }

    #[test]
    fn cli_parses_all_subcommands_with_global_json_flag() {
        let parsed = Cli::try_parse_from([
            "orbinvexa",
            "--insecure",
            "--channel",
            "ch_01",
            "exec",
            "--shell",
            "powershell",
            "Write-Output 'Merhaba'",
            "--json",
        ])
        .expect("parse exec");
        assert!(parsed.json);
        assert!(parsed.insecure);
        assert_eq!(parsed.channel.as_deref(), Some("ch_01"));
    }
}
