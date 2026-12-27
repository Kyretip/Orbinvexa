//! Runtime loop connecting `orbinvexa-node` to `orbinvexa-hub`, enforcing Controller Ed25519
//! authorization locks (`HandshakeInitV2`), channel `e2e_psk` (`ORBX-01`), stream route binding
//! (`ORBX-02`), 64-bit Connection SAS (`XXXX-XXXX-XXXX-XXXX`, `ORBX-07`), `--root-dir` & transfer
//! bounds (`ORBX-08`), and pre-auth handshake/idle-timeout protection (`ORBX-11`).

use crypto::{IdentityKeyPair, IdentityPublicKey};
use orbinvexa_client_core::{
    ClientError, DEFAULT_MAX_TRANSFER_BYTES, E2eStreamSession, EXEC_HEARTBEAT_INTERVAL,
    HandshakeContext, HubEndpointConfig, IncomingRelayStream, IncomingTransferPolicy,
    OrbinvexaClient, TransportPort, handle_incoming_transfer_with_options, resolve_hub_pin_bytes,
};
use proto::{ControlMsg, E2eMsg, ErrorCode, PeerRole, StreamType};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::exec::{ExecOptions, execute_command_streaming, resolve_exec_timeout};
use crate::fs_ops::{handle_fs_list_in_root, handle_fs_read_in_root, handle_fs_write_in_root};

/// Maximum duration allowed for an incoming E2E stream to complete its initial handshake (`ORBX-11`).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Clean termination cause returned by [`run_node_with_reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeExitReason {
    /// External shutdown signal (`Ctrl+C`, `SIGTERM`, or test trigger).
    ShutdownSignal,
    /// Hub closed the QUIC connection or channel.
    HubDisconnected,
    /// Local maximum session TTL (`--ttl`) elapsed.
    TtlExpired,
    /// Local inactivity timeout (`--idle-timeout`) elapsed with no E2E streams.
    IdleTimeout,
}

/// Startup configuration for an `orbinvexa-node` execution agent.
pub struct NodeConfig {
    pub endpoint: HubEndpointConfig,
    pub channel_id: String,
    pub channel_password: Option<Zeroizing<String>>,
    pub chunk_size: usize,
    /// Optional node nickname exchanged strictly inside Double Ratchet E2E under `blind` policy.
    pub node_name: Option<String>,
    /// Controller Ed25519 public key pinned via v2 `orbx_` or `--controller-pubkey`.
    pub expected_controller_key: Option<IdentityPublicKey>,
    /// Optional explicit Node Ed25519 identity keypair (auto-generated per process if `None`).
    pub node_identity: Option<Arc<IdentityKeyPair>>,
    /// Explicit escape hatch allowing unsigned legacy handshakes when `expected_controller_key` is `None`.
    pub allow_unpinned_controller: bool,
    /// Local maximum session lifetime (`None` = unlimited `--ttl 0`, emits security warning).
    pub ttl: Option<Duration>,
    /// Local idle inactivity timeout (`None` = disabled `--idle-timeout 0`, emits security warning).
    pub idle_timeout: Option<Duration>,
    /// Maximum single file transfer size accepted by Node (`ORBX-08`; `0` uses `DEFAULT_MAX_TRANSFER_BYTES`).
    pub max_transfer_bytes: u64,
    /// Optional filesystem jail root directory (`--root-dir`, `ORBX-08`).
    pub root_dir: Option<PathBuf>,
    /// Optional override for incoming stream handshake timeout (defaults to `HANDSHAKE_TIMEOUT` = 5s, `ORBX-11`).
    pub handshake_timeout: Option<Duration>,
    /// Optional override for E2E `exec` keep-alive heartbeat interval (defaults to `EXEC_HEARTBEAT_INTERVAL` = 20s).
    pub exec_heartbeat_interval: Option<Duration>,
}

/// Connects to `orbinvexa-hub`, joins `channel_id` as `PeerRole::Node`, and serves
/// mutually authenticated Ed25519 + Double Ratchet `Command` and `FileTransfer` streams.
pub async fn run_node(
    config: NodeConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ClientError> {
    let _ = run_node_with_reason(config, shutdown_rx).await?;
    Ok(())
}

/// Connects to `orbinvexa-hub` and returns the exact [`NodeExitReason`] upon clean shutdown.
pub async fn run_node_with_reason(
    config: NodeConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<NodeExitReason, ClientError> {
    if config.expected_controller_key.is_none() && !config.allow_unpinned_controller {
        return Err(ClientError::PolicyViolation(
            "Zero-Trust policy: Node requires a pinned Controller Ed25519 public key (use a v2 `orbx_` invite key, --controller-pubkey, or --allow-unpinned-controller)"
                .to_string(),
        ));
    }

    let endpoint = if config.endpoint.nickname.is_none() {
        config.endpoint.clone().with_nickname(config.node_name.clone())
    } else {
        config.endpoint.clone()
    };

    let client = OrbinvexaClient::connect_hub(endpoint).await?;
    run_node_with_client(client, config, shutdown_rx).await
}

/// Runs the `orbinvexa-node` runtime over an injected Hexagonal [`TransportPort`]
/// (enables deterministic offline unit testing of TTL and idle self-protection).
pub async fn run_node_with_transport(
    transport: Arc<dyn TransportPort>,
    config: NodeConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<NodeExitReason, ClientError> {
    if config.expected_controller_key.is_none() && !config.allow_unpinned_controller {
        return Err(ClientError::PolicyViolation(
            "Zero-Trust policy: Node requires a pinned Controller Ed25519 public key (use a v2 `orbx_` invite key, --controller-pubkey, or --allow-unpinned-controller)"
                .to_string(),
        ));
    }

    let mut client = OrbinvexaClient::with_transport(Arc::clone(&transport));
    client.set_local_nickname(config.node_name.clone().or_else(|| config.endpoint.nickname.clone()));
    client.set_hub_pin_bytes(resolve_hub_pin_bytes(
        &config.endpoint.tls_pin,
        transport.peer_cert_sha256_hex().as_deref(),
    ));
    client
        .negotiate_capabilities(config.endpoint.strict_blind)
        .await?;
    run_node_with_client(client, config, shutdown_rx).await
}

async fn run_node_with_client(
    mut client: OrbinvexaClient,
    config: NodeConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<NodeExitReason, ClientError> {
    // Eagerly validate and canonicalize `--root-dir` if configured (`ORBX-08`).
    let canonical_root_dir = match config.root_dir {
        Some(ref dir) => {
            let canon = std::fs::canonicalize(dir).map_err(|err| {
                ClientError::PolicyViolation(format!(
                    "configured --root-dir '{}' is invalid or inaccessible: {err}",
                    dir.display()
                ))
            })?;
            if !canon.is_dir() {
                return Err(ClientError::PolicyViolation(format!(
                    "configured --root-dir '{}' is not a directory",
                    canon.display()
                )));
            }
            Some(canon)
        }
        None => None,
    };

    let tls_pin = config.endpoint.tls_pin.clone();
    let password = config
        .channel_password
        .as_ref()
        .map(|pw| pw.as_str().to_string());

    let handle = client
        .join_channel(config.channel_id.clone(), password, PeerRole::Node)
        .await?;

    let transport = Arc::clone(client.transport());
    let hub_pin_bytes = resolve_hub_pin_bytes(
        &tls_pin,
        transport.peer_cert_sha256_hex().as_deref(),
    );
    let handshake_ctx = Arc::new(HandshakeContext {
        channel_id: handle.channel_id.clone(),
        hub_pin_bytes,
        self_peer_id: handle.self_peer_id,
        e2e_psk: handle.e2e_psk.clone(),
    });
    let node_identity = config
        .node_identity
        .unwrap_or_else(|| Arc::new(IdentityKeyPair::generate()));
    let expected_controller_key = config.expected_controller_key;
    let max_transfer_bytes = if config.max_transfer_bytes == 0 {
        DEFAULT_MAX_TRANSFER_BYTES
    } else {
        config.max_transfer_bytes
    };
    let root_dir = Arc::new(canonical_root_dir);
    let handshake_timeout = config.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT);
    let exec_heartbeat_interval = config
        .exec_heartbeat_interval
        .unwrap_or(EXEC_HEARTBEAT_INTERVAL);

    let ttl_display = match config.ttl {
        Some(d) => format!("{}s", d.as_secs()),
        None => "unlimited".to_string(),
    };
    let idle_display = match config.idle_timeout {
        Some(d) => format!("{}s", d.as_secs()),
        None => "disabled".to_string(),
    };

    if config.ttl.is_none() {
        eprintln!("[SECURITY WARNING] Node running without maximum session TTL (--ttl 0)");
    }
    if config.idle_timeout.is_none() {
        eprintln!(
            "[SECURITY WARNING] Node running without idle inactivity timeout (--idle-timeout 0)"
        );
    }

    println!(
        "orbinvexa-node ready | channel={} | peer_id={} | ttl={} | idle_timeout={}",
        handle.channel_id,
        handle.self_peer_id.as_u32(),
        ttl_display,
        idle_display
    );

    info!(
        channel = %handle.channel_id,
        peer_id = %handle.self_peer_id,
        policy = %client.nickname_policy(),
        node_pubkey = %node_identity.public_key().to_hex(),
        controller_pinned = expected_controller_key.is_some(),
        ttl = %ttl_display,
        idle_timeout = %idle_display,
        "orbinvexa-node joined channel and awaiting authenticated E2E streams"
    );
    if expected_controller_key.is_none() {
        warn!("--allow-unpinned-controller ACTIVE: accepting legacy unauthenticated handshakes");
    }

    let chunk_size = config.chunk_size.max(1024);
    let node_name = Arc::new(config.node_name.filter(|s| !s.trim().is_empty()));
    let started_at = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let ttl_deadline = config
        .ttl
        .map(|d| tokio::time::Instant::now() + d);
    let idle_timeout = config.idle_timeout;

    // Spawn control-plane observer for peer presence events (PeerJoined / PeerDisconnected).
    let ctrl_transport = Arc::clone(&transport);
    let ctrl_handle = tokio::spawn(async move {
        loop {
            match ctrl_transport.recv_control().await {
                Ok(Some(ControlMsg::PeerJoined { peer_id, role, .. })) => {
                    info!(peer_id, ?role, "peer joined channel");
                }
                Ok(Some(ControlMsg::PeerDisconnected { peer_id, reason })) => {
                    info!(peer_id, %reason, "peer disconnected from channel");
                }
                Ok(Some(ControlMsg::Error { code, msg })) => {
                    warn!(?code, %msg, "hub control error");
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    info!("hub control stream closed");
                    break;
                }
                Err(err) => {
                    warn!("hub control stream error: {err}");
                    break;
                }
            }
        }
    });

    let (tamper_tx, mut tamper_rx) = watch::channel(false);

    // Main incoming blind-relayed E2E stream accept loop with local TTL, idle self-protection,
    // and post-auth E2E tamper/replay fail-closed tripwire.
    let exit_result: Result<NodeExitReason, ClientError> = loop {
        let now_elapsed_ms = started_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let idle_deadline = idle_timeout.map(|timeout| {
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let idle_for = Duration::from_millis(now_elapsed_ms.saturating_sub(last_ms));
            let remaining = timeout.saturating_sub(idle_for);
            tokio::time::Instant::now() + remaining
        });

        tokio::select! {
            biased;
            changed = tamper_rx.changed() => {
                if changed.is_ok() && *tamper_rx.borrow() {
                    warn!("active Hub E2E tampering/replay detected on authenticated stream; failing closed");
                    break Err(ClientError::PolicyViolation(
                        "active Hub E2E tampering/replay detected on authenticated stream; failing closed"
                            .into(),
                    ));
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break Ok(NodeExitReason::ShutdownSignal);
                }
            }
            _ = async {
                match ttl_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                info!("node maximum session TTL reached; shutting down cleanly");
                break Ok(NodeExitReason::TtlExpired);
            }
            _ = async {
                match idle_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let elapsed_ms = started_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let last_ms = last_activity_ms.load(Ordering::Relaxed);
                let idle_for = Duration::from_millis(elapsed_ms.saturating_sub(last_ms));
                if let Some(limit) = idle_timeout
                    && idle_for >= limit
                {
                    info!(
                        idle_ms = idle_for.as_millis() as u64,
                        "node idle inactivity timeout reached with no E2E activity; shutting down cleanly"
                    );
                    break Ok(NodeExitReason::IdleTimeout);
                }
            }
            incoming_res = transport.accept_relay_stream() => {
                match incoming_res {
                    Ok(Some(incoming)) => {
                        // ORBX-11: Do NOT update `last_activity_ms` before cryptographic
                        // handshake authentication succeeds; unauthenticated or spoofed streams
                        // must never reset `--idle-timeout`.
                        let activity_ref = Arc::clone(&last_activity_ms);
                        let name_ref = Arc::clone(&node_name);
                        let ctx_ref = Arc::clone(&handshake_ctx);
                        let id_ref = Arc::clone(&node_identity);
                        let root_ref = Arc::clone(&root_dir);
                        let tamper_ref = tamper_tx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_incoming_stream(
                                incoming,
                                chunk_size,
                                max_transfer_bytes,
                                root_ref,
                                name_ref,
                                &ctx_ref,
                                &id_ref,
                                expected_controller_key,
                                handshake_timeout,
                                exec_heartbeat_interval,
                                started_at,
                                activity_ref,
                                tamper_ref,
                            )
                            .await
                            {
                                warn!("E2E stream rejected/ended: {err}");
                            }
                        });
                    }
                    Ok(None) => {
                        info!("hub QUIC connection closed");
                        break Ok(NodeExitReason::HubDisconnected);
                    }
                    Err(err) => {
                        warn!("accept relay stream error: {err}");
                        break Ok(NodeExitReason::HubDisconnected);
                    }
                }
            }
        }
    };

    ctrl_handle.abort();
    client.close();
    exit_result
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_stream(
    incoming: IncomingRelayStream,
    chunk_size: usize,
    max_transfer_bytes: u64,
    root_dir: Arc<Option<PathBuf>>,
    node_name: Arc<Option<String>>,
    ctx: &HandshakeContext,
    node_identity: &IdentityKeyPair,
    expected_controller_key: Option<IdentityPublicKey>,
    handshake_timeout: Duration,
    exec_heartbeat_interval: Duration,
    started_at: Instant,
    last_activity_ms: Arc<AtomicU64>,
    tamper_tx: watch::Sender<bool>,
) -> Result<(), ClientError> {
    // ORBX-11: Bound handshake duration (default 5s) so stalled handshakes cannot exhaust stream slots.
    let mut session = match expected_controller_key {
        Some(expected_pk) => {
            tokio::time::timeout(
                handshake_timeout,
                E2eStreamSession::accept_responder_authenticated(
                    incoming.source_peer_id,
                    incoming.stream_type,
                    incoming.stream,
                    ctx,
                    node_identity,
                    expected_pk,
                ),
            )
            .await
            .map_err(|_| ClientError::Timeout)??
        }
        None => {
            tokio::time::timeout(
                handshake_timeout,
                E2eStreamSession::accept_responder(
                    incoming.source_peer_id,
                    incoming.stream_type,
                    incoming.stream,
                ),
            )
            .await
            .map_err(|_| ClientError::Timeout)??
        }
    };

    // ORBX-11: Record activity ONLY AFTER cryptographic authentication succeeded.
    let mark_activity = || {
        let now_ms = started_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
        last_activity_ms.store(now_ms, Ordering::Relaxed);
    };
    mark_activity();

    if let Some(sas) = session.connection_sas() {
        info!(
            peer_id = %incoming.source_peer_id,
            stream = ?incoming.stream_type,
            sas = %sas,
            "authenticated Controller session established"
        );
        eprintln!(
            "[ORBINVEXA-NODE] Authenticated peer={} stream={:?} Connection SAS: {}",
            incoming.source_peer_id, incoming.stream_type, sas
        );
    }

    // Post-auth active E2E stream phase: any AEAD authentication failure or replay violation
    // (`ClientError::Crypto(_)`) indicates active Hub tampering on an authenticated stream
    // and trips the fail-closed shutdown signal.
    let post_auth_result: Result<(), ClientError> = async {
        match incoming.stream_type {
            StreamType::Command => {
                while let Some(msg) = session.recv_msg().await? {
                    mark_activity();
                    match msg {
                        E2eMsg::ExecHeartbeat { .. } => {
                            // In-flight keep-alive heartbeat arriving after a prior ExecResponse; ignore.
                            continue;
                        }
                        E2eMsg::ExecRequest {
                            id,
                            shell,
                            command,
                            timeout_secs,
                        } => {
                            let options = ExecOptions {
                                timeout: resolve_exec_timeout(timeout_secs),
                                ..ExecOptions::default()
                            };
                            match execute_command_streaming(
                                &mut session,
                                id,
                                shell,
                                command,
                                options,
                                exec_heartbeat_interval,
                                &mark_activity,
                            )
                            .await?
                            {
                                Some(response) => {
                                    session.send_msg(&response).await?;
                                    mark_activity();
                                }
                                None => {
                                    // Peer closed/cancelled the stream during exec; child tree cleaned up.
                                    break;
                                }
                            }
                        }
                        other => {
                            let response =
                                dispatch_command_msg(other, node_name.as_deref(), Arc::clone(&root_dir))
                                    .await;
                            session.send_msg(&response).await?;
                            mark_activity();
                        }
                    }
                }
            }
            StreamType::FileTransfer => {
                handle_incoming_transfer_with_options(
                    &mut session,
                    IncomingTransferPolicy {
                        chunk_size,
                        max_transfer_bytes,
                        root_dir: (*root_dir).clone(),
                    },
                )
                .await?;
                mark_activity();
            }
            _ => {
                session
                    .send_msg(&E2eMsg::Error {
                        id: None,
                        code: ErrorCode::InvalidMessage,
                        msg: format!("unsupported stream type {:?}", incoming.stream_type),
                    })
                    .await?;
            }
        }
        Ok(())
    }
    .await;

    if let Err(ClientError::Crypto(ref crypto_err)) = post_auth_result {
        warn!(
            peer_id = %incoming.source_peer_id,
            stream = ?incoming.stream_type,
            error = %crypto_err,
            "post-auth AEAD tampering/replay detected on authenticated stream; tripping fail-closed lock"
        );
        let _ = tamper_tx.send(true);
    }

    post_auth_result?;

    session.shutdown().await;
    mark_activity();
    Ok(())
}

async fn dispatch_command_msg(
    msg: E2eMsg,
    node_name: Option<&str>,
    root_dir: Arc<Option<PathBuf>>,
) -> E2eMsg {
    match msg {
        E2eMsg::PeerProfile { .. } => E2eMsg::PeerProfile {
            nickname: node_name.unwrap_or_default().to_string(),
        },
        E2eMsg::FsListRequest { id, path } => {
            tokio::task::spawn_blocking(move || handle_fs_list_in_root(id, &path, root_dir.as_deref()))
                .await
                .unwrap_or_else(|err| E2eMsg::Error {
                    id: Some(id),
                    code: ErrorCode::InternalError,
                    msg: format!("fs_list worker error: {err}"),
                })
        }
        E2eMsg::FsReadRequest {
            id,
            path,
            offset,
            max_bytes,
        } => tokio::task::spawn_blocking(move || {
            handle_fs_read_in_root(id, &path, offset, max_bytes, root_dir.as_deref())
        })
        .await
        .unwrap_or_else(|err| E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::InternalError,
            msg: format!("fs_read worker error: {err}"),
        }),
        E2eMsg::FsWriteRequest {
            id,
            path,
            data,
            append,
        } => tokio::task::spawn_blocking(move || {
            handle_fs_write_in_root(id, &path, &data, append, root_dir.as_deref())
        })
        .await
        .unwrap_or_else(|err| E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::InternalError,
            msg: format!("fs_write worker error: {err}"),
        }),
        _ => E2eMsg::Error {
            id: None,
            code: ErrorCode::InvalidMessage,
            msg: "unsupported message on Command stream".to_string(),
        },
    }
}
