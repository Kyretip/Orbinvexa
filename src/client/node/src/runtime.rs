//! Runtime loop connecting `orbinvexa-node` to `orbinvexa-hub`, enforcing Controller Ed25519
//! authorization locks (`HandshakeInitV2`), displaying Connection SAS (`XXXX-XXXX-XXXX`),
//! and dispatching E2E Host requests.

use crypto::{IdentityKeyPair, IdentityPublicKey};
use orbinvexa_client_core::{
    ClientError, E2eStreamSession, HandshakeContext, HubEndpointConfig, IncomingRelayStream,
    OrbinvexaClient, handle_incoming_transfer, resolve_hub_pin_bytes,
};
use proto::{ControlMsg, E2eMsg, ErrorCode, PeerRole, StreamType};
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::exec::execute_command;
use crate::fs_ops::{handle_fs_list, handle_fs_read, handle_fs_write};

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
}

/// Connects to `orbinvexa-hub`, joins `channel_id` as `PeerRole::Node`, and serves
/// mutually authenticated Ed25519 + Double Ratchet `Command` and `FileTransfer` streams.
pub async fn run_node(
    config: NodeConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ClientError> {
    if config.expected_controller_key.is_none() && !config.allow_unpinned_controller {
        return Err(ClientError::PolicyViolation(
            "Zero-Trust policy: Node requires a pinned Controller Ed25519 public key (use a v2 `orbx_` invite key, --controller-pubkey, or --allow-unpinned-controller)"
                .to_string(),
        ));
    }

    let endpoint = if config.endpoint.nickname.is_none() {
        config.endpoint.with_nickname(config.node_name.clone())
    } else {
        config.endpoint
    };
    let tls_pin = endpoint.tls_pin.clone();

    let mut client = OrbinvexaClient::connect_hub(endpoint).await?;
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
    });
    let node_identity = config
        .node_identity
        .unwrap_or_else(|| Arc::new(IdentityKeyPair::generate()));
    let expected_controller_key = config.expected_controller_key;

    info!(
        channel = %handle.channel_id,
        peer_id = %handle.self_peer_id,
        policy = %client.nickname_policy(),
        node_pubkey = %node_identity.public_key().to_hex(),
        controller_pinned = expected_controller_key.is_some(),
        "orbinvexa-node joined channel and awaiting authenticated E2E streams"
    );
    if expected_controller_key.is_none() {
        warn!("--allow-unpinned-controller ACTIVE: accepting legacy unauthenticated handshakes");
    }

    let chunk_size = config.chunk_size.max(1024);
    let node_name = Arc::new(config.node_name.filter(|s| !s.trim().is_empty()));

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

    // Main incoming blind-relayed E2E stream accept loop.
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            incoming_res = transport.accept_relay_stream() => {
                match incoming_res {
                    Ok(Some(incoming)) => {
                        let name_ref = Arc::clone(&node_name);
                        let ctx_ref = Arc::clone(&handshake_ctx);
                        let id_ref = Arc::clone(&node_identity);
                        tokio::spawn(async move {
                            if let Err(err) = handle_incoming_stream(
                                incoming,
                                chunk_size,
                                name_ref,
                                &ctx_ref,
                                &id_ref,
                                expected_controller_key,
                            )
                            .await
                            {
                                warn!("E2E stream rejected/ended: {err}");
                            }
                        });
                    }
                    Ok(None) => {
                        info!("hub QUIC connection closed");
                        break;
                    }
                    Err(err) => {
                        warn!("accept relay stream error: {err}");
                        break;
                    }
                }
            }
        }
    }

    ctrl_handle.abort();
    client.close();
    Ok(())
}

async fn handle_incoming_stream(
    incoming: IncomingRelayStream,
    chunk_size: usize,
    node_name: Arc<Option<String>>,
    ctx: &HandshakeContext,
    node_identity: &IdentityKeyPair,
    expected_controller_key: Option<IdentityPublicKey>,
) -> Result<(), ClientError> {
    let mut session = match expected_controller_key {
        Some(expected_pk) => {
            E2eStreamSession::accept_responder_authenticated(
                incoming.source_peer_id,
                incoming.stream_type,
                incoming.stream,
                ctx,
                node_identity,
                expected_pk,
            )
            .await?
        }
        None => {
            E2eStreamSession::accept_responder(
                incoming.source_peer_id,
                incoming.stream_type,
                incoming.stream,
            )
            .await?
        }
    };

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

    match incoming.stream_type {
        StreamType::Command => {
            while let Some(msg) = session.recv_msg().await? {
                let response = dispatch_command_msg(msg, node_name.as_deref()).await;
                session.send_msg(&response).await?;
            }
        }
        StreamType::FileTransfer => {
            handle_incoming_transfer(&mut session, chunk_size).await?;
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

    session.shutdown().await;
    Ok(())
}

async fn dispatch_command_msg(msg: E2eMsg, node_name: Option<&str>) -> E2eMsg {
    match msg {
        E2eMsg::PeerProfile { .. } => E2eMsg::PeerProfile {
            nickname: node_name.unwrap_or_default().to_string(),
        },
        E2eMsg::ExecRequest { id, shell, command } => execute_command(id, shell, command).await,
        E2eMsg::FsListRequest { id, path } => {
            tokio::task::spawn_blocking(move || handle_fs_list(id, &path))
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
        } => tokio::task::spawn_blocking(move || handle_fs_read(id, &path, offset, max_bytes))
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
        } => tokio::task::spawn_blocking(move || handle_fs_write(id, &path, &data, append))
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
