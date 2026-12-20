//! Stdin hot-reload console supporting `status`, `set max_peers <n>`, `set rate_limit <cap> <refill>`, and `rebind <port>`.

use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::watch;

use crate::application::HubService;
use crate::ports::RelayEndpointPort;

/// Parsed operator console command.
#[derive(Debug, Clone, PartialEq)]
pub enum ConsoleCommand {
    /// Display active connections, limits, rate-limit settings, and channels.
    Status,
    /// Hot-reload global `max_peers_per_channel` via `ArcSwap`.
    SetMaxPeers(u16),
    /// Hot-reload IP Token Bucket `capacity` and `refill_per_sec` via `ArcSwap`.
    SetRateLimit { capacity: f64, refill_per_sec: f64 },
    /// Bind a new QUIC endpoint on `port` and drain the previous one gracefully.
    Rebind(u16),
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
        "help" if parts.len() == 1 => Ok(Some(ConsoleCommand::Help)),
        "quit" | "exit" if parts.len() == 1 => Ok(Some(ConsoleCommand::Quit)),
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
            let mut out = format!(
                "Hub Status:\n  Active Bind : {}\n  Connections : {}/{}\n  Global Limit: {} peers/channel\n  Auth Policy : host_auth={} hub_auth={}\n  Rate Limit  : capacity={} refill={}/s\n  Channels    : {}",
                snap.bind_addr,
                snap.active_connections,
                snap.max_total_connections,
                snap.global_max_peers_per_channel,
                snap.require_host_auth,
                snap.require_hub_auth,
                snap.rate_limit_capacity,
                snap.rate_limit_refill_per_sec,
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
            }
            (out, false)
        }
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
        ConsoleCommand::Help => (
            "Commands:\n  status                             Show active bind address, peers, auth, rate-limit, and channels\n  set max_peers <n>                  Hot-reload global max peers per channel\n  set rate_limit <cap> <refill>      Hot-reload IP Token Bucket capacity and refill/s\n  rebind <port>                      Bind new QUIC port and drain previous endpoint\n  quit | exit                        Gracefully shut down orbinvexa-hub"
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
