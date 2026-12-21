//! Stdin hot-reload console supporting live Hub administration:
//! `status`, `kick`, `close-channel`, `ban`, `unban`, `set max_connections`,
//! `set max_peers`, `set rate_limit`, `rebind`, `reload`, `help`, `quit`.

use proto::{NicknamePolicy, PeerId};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::watch;

use crate::application::HubService;
use crate::ports::RelayEndpointPort;

/// Parsed operator console command.
#[derive(Debug, Clone, PartialEq)]
pub enum ConsoleCommand {
    /// Display active connections, limits, privacy policy, banned IPs, rate-limit settings, and channels.
    Status,
    /// Disconnect a specific peer immediately and remove it from its channel.
    Kick(u32),
    /// Disconnect every peer in a channel and close it immediately.
    CloseChannel(String),
    /// Add an IP address to the live manual blocklist (silent drop).
    Ban(IpAddr),
    /// Remove an IP address from the live manual blocklist.
    Unban(IpAddr),
    /// Hot-reload global `max_total_connections` lock-free via `ArcSwap`.
    SetMaxConnections(usize),
    /// Hot-reload global `max_peers_per_channel` via `ArcSwap`.
    SetMaxPeers(u16),
    /// Hot-reload IP Token Bucket `capacity` and `refill_per_sec` via `ArcSwap`.
    SetRateLimit { capacity: f64, refill_per_sec: f64 },
    /// Bind a new QUIC endpoint on `port` and drain the previous one gracefully.
    Rebind(u16),
    /// Reload `orbin.yaml` / `.orbin` / `hub.toml` live without dropping active QUIC connections.
    Reload,
    /// Print supported console commands.
    Help,
    /// Request graceful Hub shutdown.
    Quit,
}

/// Parses a single line from stdin into a [`ConsoleCommand`].
pub fn parse_console_command(line: &str) -> Result<Option<ConsoleCommand>, String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(None);
    }

    match parts[0] {
        "status" if parts.len() == 1 => Ok(Some(ConsoleCommand::Status)),
        "reload" if parts.len() == 1 => Ok(Some(ConsoleCommand::Reload)),
        "help" if parts.len() == 1 => Ok(Some(ConsoleCommand::Help)),
        "quit" | "exit" if parts.len() == 1 => Ok(Some(ConsoleCommand::Quit)),
        "kick" if parts.len() == 2 => {
            let peer_id = parts[1]
                .parse::<u32>()
                .map_err(|_| format!("invalid peer_id: '{}'", parts[1]))?;
            Ok(Some(ConsoleCommand::Kick(peer_id)))
        }
        "close-channel" if parts.len() == 2 => {
            Ok(Some(ConsoleCommand::CloseChannel(parts[1].to_string())))
        }
        "ban" if parts.len() == 2 => {
            let ip = parts[1]
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid IP address: '{}'", parts[1]))?;
            Ok(Some(ConsoleCommand::Ban(ip)))
        }
        "unban" if parts.len() == 2 => {
            let ip = parts[1]
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid IP address: '{}'", parts[1]))?;
            Ok(Some(ConsoleCommand::Unban(ip)))
        }
        "set" if parts.len() == 3 && parts[1] == "max_connections" => {
            let value = parts[2]
                .parse::<usize>()
                .map_err(|_| format!("invalid usize value for max_connections: '{}'", parts[2]))?;
            Ok(Some(ConsoleCommand::SetMaxConnections(value)))
        }
        "set" if parts.len() == 3 && parts[1] == "max_peers" => {
            let value = parts[2]
                .parse::<u16>()
                .map_err(|_| format!("invalid u16 value for max_peers: '{}'", parts[2]))?;
            Ok(Some(ConsoleCommand::SetMaxPeers(value)))
        }
        "set" if parts.len() == 4 && parts[1] == "rate_limit" => {
            let capacity = parts[2]
                .parse::<f64>()
                .map_err(|_| format!("invalid f64 value for capacity: '{}'", parts[2]))?;
            let refill_per_sec = parts[3]
                .parse::<f64>()
                .map_err(|_| format!("invalid f64 value for refill_per_sec: '{}'", parts[3]))?;
            Ok(Some(ConsoleCommand::SetRateLimit {
                capacity,
                refill_per_sec,
            }))
        }
        "rebind" if parts.len() == 2 => {
            let port = parts[1]
                .parse::<u16>()
                .map_err(|_| format!("invalid port number: '{}'", parts[1]))?;
            Ok(Some(ConsoleCommand::Rebind(port)))
        }
        _ => Err(format!(
            "unknown command '{}'. Type 'help' for available commands.",
            line.trim()
        )),
    }
}

/// Executes a parsed [`ConsoleCommand`] and returns `(output_text, should_quit)`.
pub async fn execute_console_command(
    cmd: ConsoleCommand,
    hub: &HubService,
    endpoint: &dyn RelayEndpointPort,
) -> (String, bool) {
    match cmd {
        ConsoleCommand::Status => {
            let snap = hub.status_snapshot(endpoint.active_addr());
            let bulk_cap = match snap.bulk_cap_mbps {
                Some(mbps) => format!("{mbps} Mbps"),
                None => "unlimited".to_string(),
            };
            let idle_timeout = match snap.idle_session_timeout_secs {
                Some(secs) => format!("{secs}s"),
                None => "none".to_string(),
            };
            let mut out = format!(
                "Hub Status:\n  Active Bind : {}\n  Connections : {}/{}\n  Global Limit: {} peers/channel\n  Auth Policy : host_auth={} hub_auth={}\n  Nickname Pol: {}\n  Rate Limit  : capacity={} refill={}/s\n  Pressure    : {} (express={} bulk={} evicted_idle={})\n  Shield/QoS  : max_kdf={} bulk_cap={} idle_timeout={} evict_under_pressure={}\n  Banned IPs  : {}\n  Channels    : {}",
                snap.bind_addr,
                snap.active_connections,
                snap.max_total_connections,
                snap.global_max_peers_per_channel,
                snap.require_host_auth,
                snap.require_hub_auth,
                snap.nickname_policy,
                snap.rate_limit_capacity,
                snap.rate_limit_refill_per_sec,
                snap.pressure_level,
                snap.active_express_streams,
                snap.active_bulk_streams,
                snap.evicted_idle_connections,
                snap.max_concurrent_kdf,
                bulk_cap,
                idle_timeout,
                snap.evict_idle_under_pressure,
                if snap.banned_ips.is_empty() {
                    "none".to_string()
                } else {
                    snap.banned_ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                snap.channels.len()
            );
            for ch in snap.channels {
                let lock = if ch.password_protected {
                    "argon2id"
                } else {
                    "open"
                };
                out.push_str(&format!(
                    "\n    - {} ({}/{} peers, {})",
                    ch.channel_id, ch.peer_count, ch.max_peers, lock
                ));
                if snap.nickname_policy == NicknamePolicy::HubVisible && !ch.peers.is_empty() {
                    let labels: Vec<String> = ch
                        .peers
                        .iter()
                        .map(|p| match &p.nickname {
                            Some(name) => format!("#{}({})", p.peer_id, name),
                            None => format!("#{}", p.peer_id),
                        })
                        .collect();
                    out.push_str(&format!(" [{}]", labels.join(", ")));
                }
            }
            (out, false)
        }
        ConsoleCommand::Kick(raw_id) => match hub.kick_peer(PeerId::new(raw_id), endpoint) {
            Ok(()) => (format!("Kicked peer #{raw_id}."), false),
            Err(err) => (format!("Kick failed: {err}"), false),
        },
        ConsoleCommand::CloseChannel(ch_id) => match hub.close_channel(&ch_id, endpoint) {
            Ok(disconnected) => (
                format!("Closed channel '{ch_id}' ({disconnected} peer(s) disconnected)."),
                false,
            ),
            Err(err) => (format!("Close channel failed: {err}"), false),
        },
        ConsoleCommand::Ban(ip) => {
            hub.ban_ip(ip);
            (format!("Banned IP {ip} (silent drop active)."), false)
        }
        ConsoleCommand::Unban(ip) => {
            if hub.unban_ip(ip) {
                (format!("Unbanned IP {ip}."), false)
            } else {
                (format!("IP {ip} was not banned."), false)
            }
        }
        ConsoleCommand::SetMaxConnections(n) => match hub.set_max_total_connections(n) {
            Ok(updated) => (
                format!("Updated global max_total_connections to {updated}."),
                false,
            ),
            Err(err) => (format!("Error: {err}"), false),
        },
        ConsoleCommand::SetMaxPeers(n) => match hub.set_global_max_peers(n) {
            Ok(updated) => (
                format!("Updated global max_peers_per_channel to {updated}."),
                false,
            ),
            Err(err) => (format!("Error: {err}"), false),
        },
        ConsoleCommand::SetRateLimit {
            capacity,
            refill_per_sec,
        } => match hub.set_rate_limit(capacity, refill_per_sec) {
            Ok((cap, refill)) => (
                format!("Updated rate_limit to capacity={cap}, refill={refill}/s."),
                false,
            ),
            Err(err) => (format!("Error: {err}"), false),
        },
        ConsoleCommand::Rebind(port) => match endpoint.rebind(port).await {
            Ok(new_addr) => (
                format!(
                    "Rebound QUIC endpoint to {new_addr}. Existing connections remain active while previous endpoint drains."
                ),
                false,
            ),
            Err(err) => (format!("Rebind failed: {err}"), false),
        },
        ConsoleCommand::Reload => match hub.reload_config() {
            Ok(summary) => (summary, false),
            Err(err) => (format!("Reload failed: {err}"), false),
        },
        ConsoleCommand::Help => (
            "Commands:\n  status                             Show bind address, peers, policy, bans, rate-limit, and channels\n  kick <peer_id>                     Immediately disconnect peer and remove from channel\n  close-channel <channel_id>         Disconnect all peers in channel and close it\n  ban <ip> | unban <ip>              Manage live manual IP silent-drop blocklist\n  set max_connections <n>            Hot-reload global max total connections\n  set max_peers <n>                  Hot-reload global max peers per channel\n  set rate_limit <cap> <refill>      Hot-reload IP Token Bucket capacity and refill/s\n  rebind <port>                      Bind new QUIC port and drain previous endpoint\n  reload                             Reload orbin.yaml / hub.toml live without dropping active peers\n  quit | exit                        Gracefully shut down orbinvexa-hub"
                .to_string(),
            false,
        ),
        ConsoleCommand::Quit => ("Shutting down orbinvexa-hub...".to_string(), true),
    }
}

/// Runs the interactive stdin console until EOF, `quit`, or external shutdown.
pub async fn run_stdin_console(
    hub: Arc<HubService>,
    endpoint: Arc<dyn RelayEndpointPort>,
    shutdown_tx: watch::Sender<bool>,
) {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut shutdown_rx = shutdown_tx.subscribe();

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            line_res = lines.next_line() => {
                match line_res {
                    Ok(Some(line)) => {
                        match parse_console_command(&line) {
                            Ok(Some(cmd)) => {
                                let (output, should_quit) =
                                    execute_console_command(cmd, &hub, endpoint.as_ref()).await;
                                println!("{output}");
                                if should_quit {
                                    let _ = shutdown_tx.send(true);
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(msg) => println!("{msg}"),
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
}
