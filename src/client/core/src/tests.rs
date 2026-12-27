use proto::{
    ControlMsg, E2eMsg, ErrorCode, FsEntry, InviteKey, NicknamePolicy, PROTOCOL_VERSION, PeerId,
    PeerRole, PinKind, ShellType, StreamType,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

use crate::client::{OrbinvexaClient, select_latest_active_peer};
use crate::config::{
    ClientCliOverrides, ClientConfigSection, ClientFileConfig, resolve_client_settings,
};
use crate::daemon::{
    DaemonChannelMode, DaemonStartConfig, DaemonStateFile, IpcCommand, IpcResponse,
    bind_loopback_listener, probe_or_clean_state, read_state_file, send_ipc_request,
    start_daemon_with_transport, write_state_file,
};
use crate::domain::{DEFAULT_TRANSFER_CHUNK_SIZE, HubEndpointConfig, TlsPinMode};
use crate::error::{ClientError, classify_stream_io_error};
use crate::ports::{BoxFuture, IncomingRelayStream, RelayStream, TransportPort};
use crate::session::E2eStreamSession;
use crate::transfer::{
    handle_incoming_transfer, hash_local_file, pull_file_over_session, push_file_over_session,
};

fn duplex_pair() -> (RelayStream, RelayStream) {
    let (a_to_b_w, a_to_b_r) = tokio::io::duplex(512 * 1024);
    let (b_to_a_w, b_to_a_r) = tokio::io::duplex(512 * 1024);
    (
        RelayStream::new(a_to_b_w, b_to_a_r),
        RelayStream::new(b_to_a_w, a_to_b_r),
    )
}

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "orbinvexa_core_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

struct MockTransport {
    inbound: Mutex<VecDeque<ControlMsg>>,
    sent: Mutex<Vec<ControlMsg>>,
    relay_streams: Mutex<VecDeque<RelayStream>>,
    closed: AtomicBool,
}

impl MockTransport {
    fn new(inbound: Vec<ControlMsg>) -> Arc<Self> {
        Arc::new(Self {
            inbound: Mutex::new(inbound.into()),
            sent: Mutex::new(Vec::new()),
            relay_streams: Mutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
        })
    }

    async fn push_relay_stream(&self, stream: RelayStream) {
        self.relay_streams.lock().await.push_back(stream);
    }

    async fn sent_messages(&self) -> Vec<ControlMsg> {
        self.sent.lock().await.clone()
    }
}

impl TransportPort for MockTransport {
    fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            self.sent.lock().await.push(msg);
            Ok(())
        })
    }

    fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
        Box::pin(async move { Ok(self.inbound.lock().await.pop_front()) })
    }

    fn open_relay_stream(
        &self,
        _target: PeerId,
        _stream_type: StreamType,
    ) -> BoxFuture<'_, Result<RelayStream, ClientError>> {
        Box::pin(async move {
            self.relay_streams
                .lock()
                .await
                .pop_front()
                .ok_or_else(|| ClientError::Transport("no mock relay stream".to_string()))
        })
    }

    fn accept_relay_stream(
        &self,
    ) -> BoxFuture<'_, Result<Option<IncomingRelayStream>, ClientError>> {
        Box::pin(async move { Ok(None) })
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Multi-Peer In-Memory Blind Relay Hub (Hexagonal TransportPort Test Harness)
// ---------------------------------------------------------------------------

const TEST_HUB_CERT_SHA256: &str =
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

struct HubPeerSlot {
    role: Option<PeerRole>,
    channel_id: Option<String>,
    nickname: Option<String>,
    ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
    relay_tx: mpsc::UnboundedSender<IncomingRelayStream>,
}

struct HubChannelSlot {
    password: Option<String>,
    max_peers: u16,
    peers: Vec<PeerId>,
    owner_token: [u8; 32],
}

struct InMemoryBlindHub {
    nickname_policy: NicknamePolicy,
    next_peer_id: AtomicU32,
    next_chan_id: AtomicU32,
    host_connections: AtomicUsize,
    saw_plaintext_nickname: AtomicBool,
    close_channel_calls: AtomicUsize,
    peers: StdMutex<HashMap<PeerId, HubPeerSlot>>,
    channels: StdMutex<HashMap<String, HubChannelSlot>>,
}

impl InMemoryBlindHub {
    fn new(nickname_policy: NicknamePolicy) -> Arc<Self> {
        Arc::new(Self {
            nickname_policy,
            next_peer_id: AtomicU32::new(1),
            next_chan_id: AtomicU32::new(1),
            host_connections: AtomicUsize::new(0),
            saw_plaintext_nickname: AtomicBool::new(false),
            close_channel_calls: AtomicUsize::new(0),
            peers: StdMutex::new(HashMap::new()),
            channels: StdMutex::new(HashMap::new()),
        })
    }

    fn connect_peer(self: &Arc<Self>, count_as_host: bool) -> Arc<InMemoryPeerTransport> {
        if count_as_host {
            self.host_connections.fetch_add(1, Ordering::SeqCst);
        }
        let peer_id = PeerId::new(self.next_peer_id.fetch_add(1, Ordering::SeqCst));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (relay_tx, relay_rx) = mpsc::unbounded_channel();

        // Proactive ServerCapabilities pushed before client sends anything!
        let _ = ctrl_tx.send(ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: self.nickname_policy,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
        });

        self.peers.lock().expect("peers lock").insert(
            peer_id,
            HubPeerSlot {
                role: None,
                channel_id: None,
                nickname: None,
                ctrl_tx,
                relay_tx,
            },
        );

        Arc::new(InMemoryPeerTransport {
            hub: Arc::clone(self),
            peer_id,
            ctrl_rx: Mutex::new(ctrl_rx),
            relay_rx: Mutex::new(relay_rx),
        })
    }
}

struct InMemoryPeerTransport {
    hub: Arc<InMemoryBlindHub>,
    peer_id: PeerId,
    ctrl_rx: Mutex<mpsc::UnboundedReceiver<ControlMsg>>,
    relay_rx: Mutex<mpsc::UnboundedReceiver<IncomingRelayStream>>,
}

impl TransportPort for InMemoryPeerTransport {
    fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            let reply_tx = self
                .hub
                .peers
                .lock()
                .expect("peers lock")
                .get(&self.peer_id)
                .map(|p| p.ctrl_tx.clone())
                .ok_or_else(|| ClientError::PeerDisconnected("closed".to_string()))?;

            match msg {
                ControlMsg::AuthRequest { .. } => {
                    let _ = reply_tx.send(ControlMsg::AuthResponse {
                        authenticated: true,
                        peer_id: Some(self.peer_id.as_u32()),
                        reason: None,
                    });
                }
                ControlMsg::CreateChannel {
                    password,
                    max_peers,
                    chunk_size,
                } => {
                    let ch_id = format!(
                        "ch_test_{:02}",
                        self.hub.next_chan_id.fetch_add(1, Ordering::SeqCst)
                    );
                    self.hub.channels.lock().expect("ch lock").insert(
                        ch_id.clone(),
                        HubChannelSlot {
                            password,
                            max_peers,
                            peers: vec![self.peer_id],
                            owner_token: [0x42; 32],
                        },
                    );
                    if let Some(slot) = self
                        .hub
                        .peers
                        .lock()
                        .expect("peers lock")
                        .get_mut(&self.peer_id)
                    {
                        slot.role = Some(PeerRole::Host);
                        slot.channel_id = Some(ch_id.clone());
                    }
                    let _ = reply_tx.send(ControlMsg::ChannelCreated {
                        channel_id: ch_id,
                        peer_id: self.peer_id.as_u32(),
                        max_peers,
                        chunk_size,
                    });
                }
                ControlMsg::CreateChannelV2 {
                    password,
                    max_peers,
                    chunk_size,
                    requested_ttl_secs,
                } => {
                    let ch_id = format!(
                        "ch_test_{:02}",
                        self.hub.next_chan_id.fetch_add(1, Ordering::SeqCst)
                    );
                    let owner_token = [0x42; 32];
                    let effective_ttl_secs = Some(requested_ttl_secs.unwrap_or(3600).min(86_400));
                    self.hub.channels.lock().expect("ch lock").insert(
                        ch_id.clone(),
                        HubChannelSlot {
                            password,
                            max_peers,
                            peers: vec![self.peer_id],
                            owner_token,
                        },
                    );
                    if let Some(slot) = self
                        .hub
                        .peers
                        .lock()
                        .expect("peers lock")
                        .get_mut(&self.peer_id)
                    {
                        slot.role = Some(PeerRole::Host);
                        slot.channel_id = Some(ch_id.clone());
                    }
                    let _ = reply_tx.send(ControlMsg::ChannelCreatedV2 {
                        channel_id: ch_id,
                        peer_id: self.peer_id.as_u32(),
                        max_peers,
                        chunk_size,
                        owner_token,
                        effective_ttl_secs,
                    });
                }
                ControlMsg::CloseChannel {
                    channel_id,
                    owner_token,
                } => {
                    let removed = {
                        let mut ch_map = self.hub.channels.lock().expect("ch lock");
                        match ch_map.get(&channel_id) {
                            Some(ch) if ch.owner_token == owner_token => ch_map.remove(&channel_id),
                            Some(_) => {
                                let _ = reply_tx.send(ControlMsg::Error {
                                    code: ErrorCode::PermissionDenied,
                                    msg: "invalid owner token".to_string(),
                                });
                                return Ok(());
                            }
                            None => {
                                let _ = reply_tx.send(ControlMsg::Error {
                                    code: ErrorCode::ChannelNotFound,
                                    msg: "channel not found".to_string(),
                                });
                                return Ok(());
                            }
                        }
                    };
                    self.hub.close_channel_calls.fetch_add(1, Ordering::SeqCst);
                    let disconnected = removed
                        .map(|c| c.peers.into_iter().filter(|p| *p != self.peer_id).count() as u32)
                        .unwrap_or(0);
                    let _ = reply_tx.send(ControlMsg::ChannelClosed {
                        channel_id,
                        disconnected_peers: disconnected,
                    });
                }
                ControlMsg::JoinChannel {
                    channel_id,
                    password,
                    role,
                    nickname,
                } => {
                    if nickname.is_some() {
                        self.hub
                            .saw_plaintext_nickname
                            .store(true, Ordering::SeqCst);
                    }
                    let effective_nick = if self.hub.nickname_policy == NicknamePolicy::HubVisible {
                        nickname
                    } else {
                        None
                    };

                    let existing_peers: Vec<PeerId> = {
                        let mut ch_map = self.hub.channels.lock().expect("ch lock");
                        let Some(ch) = ch_map.get_mut(&channel_id) else {
                            let _ = reply_tx.send(ControlMsg::Error {
                                code: ErrorCode::ChannelNotFound,
                                msg: "channel not found".to_string(),
                            });
                            return Ok(());
                        };
                        if ch.password != password {
                            let _ = reply_tx.send(ControlMsg::Error {
                                code: ErrorCode::InvalidPassword,
                                msg: "bad password".to_string(),
                            });
                            return Ok(());
                        }
                        if ch.peers.len() >= ch.max_peers as usize {
                            let _ = reply_tx.send(ControlMsg::Error {
                                code: ErrorCode::ChannelFull,
                                msg: "full".to_string(),
                            });
                            return Ok(());
                        }
                        let mut prev = ch.peers.clone();
                        prev.sort_by_key(|p| p.as_u32());
                        ch.peers.push(self.peer_id);
                        prev
                    };

                    if let Some(slot) = self
                        .hub
                        .peers
                        .lock()
                        .expect("peers lock")
                        .get_mut(&self.peer_id)
                    {
                        slot.role = Some(role);
                        slot.channel_id = Some(channel_id.clone());
                        slot.nickname = effective_nick.clone();
                    }

                    let newcomer_event = ControlMsg::PeerJoined {
                        channel_id: channel_id.clone(),
                        peer_id: self.peer_id.as_u32(),
                        role,
                        nickname: effective_nick,
                    };

                    let peer_guard = self.hub.peers.lock().expect("peers lock");
                    for other_id in existing_peers {
                        if let Some(other) = peer_guard.get(&other_id) {
                            let _ = other.ctrl_tx.send(newcomer_event.clone());
                            let _ = reply_tx.send(ControlMsg::PeerJoined {
                                channel_id: channel_id.clone(),
                                peer_id: other_id.as_u32(),
                                role: other.role.unwrap_or(PeerRole::Host),
                                nickname: other.nickname.clone(),
                            });
                        }
                    }
                    drop(peer_guard);
                    let _ = reply_tx.send(newcomer_event);
                }
                _ => {}
            }
            Ok(())
        })
    }

    fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
        Box::pin(async move { Ok(self.ctrl_rx.lock().await.recv().await) })
    }

    fn open_relay_stream(
        &self,
        target: PeerId,
        stream_type: StreamType,
    ) -> BoxFuture<'_, Result<RelayStream, ClientError>> {
        Box::pin(async move {
            let target_relay_tx = {
                let peer_guard = self.hub.peers.lock().expect("peers lock");
                let my_ch = peer_guard
                    .get(&self.peer_id)
                    .and_then(|p| p.channel_id.clone());
                peer_guard
                    .get(&target)
                    .filter(|p| p.channel_id == my_ch && my_ch.is_some())
                    .map(|p| p.relay_tx.clone())
                    .ok_or_else(|| ClientError::PeerDisconnected("target unavailable".to_string()))?
            };

            let (caller_stream, callee_stream) = duplex_pair();
            target_relay_tx
                .send(IncomingRelayStream {
                    source_peer_id: self.peer_id,
                    stream_type,
                    stream: callee_stream,
                })
                .map_err(|_| ClientError::PeerDisconnected("target closed".to_string()))?;
            Ok(caller_stream)
        })
    }

    fn accept_relay_stream(
        &self,
    ) -> BoxFuture<'_, Result<Option<IncomingRelayStream>, ClientError>> {
        Box::pin(async move { Ok(self.relay_rx.lock().await.recv().await) })
    }

    fn peer_cert_sha256_hex(&self) -> Option<String> {
        Some(TEST_HUB_CERT_SHA256.to_string())
    }

    fn close(&self) {
        let removed_opt = self
            .hub
            .peers
            .lock()
            .expect("peers lock")
            .remove(&self.peer_id);
        if let Some(removed) = removed_opt
            && let Some(ch_id) = removed.channel_id
        {
            let mut remaining = Vec::new();
            if let Some(ch) = self.hub.channels.lock().expect("ch lock").get_mut(&ch_id) {
                ch.peers.retain(|p| *p != self.peer_id);
                remaining = ch.peers.clone();
            }
            let peer_guard = self.hub.peers.lock().expect("peers lock");
            for other_id in remaining {
                if let Some(other) = peer_guard.get(&other_id) {
                    let _ = other.ctrl_tx.send(ControlMsg::PeerDisconnected {
                        peer_id: self.peer_id.as_u32(),
                        reason: "closed".to_string(),
                    });
                }
            }
        }
    }
}

/// Spawns an in-process Node responder matching `orbinvexa-node`'s Phase 11 Ed25519 + Double Ratchet protocol.
fn spawn_simulated_node(
    hub: Arc<InMemoryBlindHub>,
    invite_raw: &str,
    node_name: &str,
    sandbox_dir: std::path::PathBuf,
) -> tokio::task::JoinHandle<()> {
    use crate::identity_store::resolve_hub_pin_bytes;
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, IdentityPublicKey};

    let decoded = InviteKey::decode(invite_raw).expect("valid orbx invite key");
    assert_eq!(decoded.pin, TEST_HUB_CERT_SHA256);
    let expected_ctrl_pk = decoded.controller_public_key.map(IdentityPublicKey::new);
    let hub_pin_bytes = resolve_hub_pin_bytes(&TlsPinMode::Sha256Fingerprint(decoded.pin.clone()), None);
    let node_identity = Arc::new(IdentityKeyPair::generate());

    let transport = hub.connect_peer(false);
    let name_owned = node_name.to_string();

    tokio::spawn(async move {
        let mut client = OrbinvexaClient::with_transport(Arc::clone(&transport) as _);
        client.set_local_nickname(Some(name_owned.clone()));
        client.negotiate_capabilities(true).await.expect("caps");
        let handle = client
            .join_channel(
                decoded.channel_id.clone(),
                decoded.channel_password.clone(),
                PeerRole::Node,
            )
            .await
            .expect("node join");

        let ctx = Arc::new(HandshakeContext {
            channel_id: decoded.channel_id.clone(),
            hub_pin_bytes,
            self_peer_id: handle.self_peer_id,
            e2e_psk: handle.e2e_psk.clone(),
        });

        while let Ok(Some(incoming)) = transport.accept_relay_stream().await {
            let nick = name_owned.clone();
            let root = sandbox_dir.clone();
            let ctx_ref = Arc::clone(&ctx);
            let id_ref = Arc::clone(&node_identity);
            tokio::spawn(async move {
                let mut session = match expected_ctrl_pk {
                    Some(ctrl_pk) => E2eStreamSession::accept_responder_authenticated(
                        incoming.source_peer_id,
                        incoming.stream_type,
                        incoming.stream,
                        &ctx_ref,
                        &id_ref,
                        ctrl_pk,
                    )
                    .await
                    .expect("authenticated node responder handshake"),
                    None => E2eStreamSession::accept_responder(
                        incoming.source_peer_id,
                        incoming.stream_type,
                        incoming.stream,
                    )
                    .await
                    .expect("legacy node responder handshake"),
                };

                match incoming.stream_type {
                    StreamType::Command => {
                        while let Ok(Some(msg)) = session.recv_msg().await {
                            let reply = match msg {
                                E2eMsg::PeerProfile { .. } => E2eMsg::PeerProfile {
                                    nickname: nick.clone(),
                                },
                                E2eMsg::ExecRequest { id, command, .. } => E2eMsg::ExecResponse {
                                    id,
                                    stdout: format!("EXEC[{nick}]:{command}"),
                                    stderr: String::new(),
                                    exit_code: 0,
                                    duration_ms: 1,
                                },
                                E2eMsg::FsListRequest { id, path } => {
                                    let mut entries = Vec::new();
                                    if let Ok(rd) = std::fs::read_dir(&path) {
                                        for e in rd.flatten() {
                                            let meta = e.metadata().ok();
                                            entries.push(FsEntry {
                                                name: e.file_name().to_string_lossy().into_owned(),
                                                is_dir: meta
                                                    .as_ref()
                                                    .map(|m| m.is_dir())
                                                    .unwrap_or(false),
                                                size: meta.map(|m| m.len()).unwrap_or(0),
                                                readonly: false,
                                            });
                                        }
                                    }
                                    E2eMsg::FsListResponse { id, entries }
                                }
                                E2eMsg::FsReadRequest {
                                    id,
                                    path,
                                    offset,
                                    max_bytes,
                                } => {
                                    let bytes = std::fs::read(&path).unwrap_or_default();
                                    let start = (offset as usize).min(bytes.len());
                                    let end = (start + max_bytes as usize).min(bytes.len());
                                    E2eMsg::FsReadResponse {
                                        id,
                                        data: bytes[start..end].to_vec(),
                                        eof: end >= bytes.len(),
                                    }
                                }
                                E2eMsg::FsWriteRequest {
                                    id,
                                    path,
                                    data,
                                    append,
                                } => {
                                    let _ = &root;
                                    if append {
                                        use std::io::Write;
                                        let mut f = std::fs::OpenOptions::new()
                                            .create(true)
                                            .append(true)
                                            .open(&path)
                                            .expect("append");
                                        f.write_all(&data).expect("write");
                                    } else {
                                        std::fs::write(&path, &data).expect("write");
                                    }
                                    E2eMsg::FsWriteResponse {
                                        id,
                                        bytes_written: data.len() as u64,
                                    }
                                }
                                _ => E2eMsg::Error {
                                    id: None,
                                    code: ErrorCode::InvalidMessage,
                                    msg: "unsupported".to_string(),
                                },
                            };
                            if session.send_msg(&reply).await.is_err() {
                                break;
                            }
                        }
                    }
                    StreamType::FileTransfer => {
                        let _ = handle_incoming_transfer(&mut session, 256 * 1024).await;
                    }
                    _ => {}
                }
                session.shutdown().await;
            });
        }
    })
}

// ---------------------------------------------------------------------------
// Existing Core Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ratchet_stream_session_e2e_roundtrip() {
    let (host_stream, node_stream) = duplex_pair();

    let node_task = tokio::spawn(async move {
        let mut node =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
                .await
                .expect("node accept");
        let req = node.recv_msg().await.expect("node recv").expect("some msg");
        assert!(matches!(req, E2eMsg::FsListRequest { id: 42, .. }));
        node.send_msg(&E2eMsg::FsListResponse {
            id: 42,
            entries: vec![],
        })
        .await
        .expect("node send");
    });

    let mut host =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::Command, host_stream)
            .await
            .expect("host connect");
    host.send_msg(&E2eMsg::FsListRequest {
        id: 42,
        path: "/".to_string(),
    })
    .await
    .expect("host send");
    let resp = host.recv_msg().await.expect("host recv").expect("resp");
    assert!(matches!(resp, E2eMsg::FsListResponse { id: 42, .. }));
    node_task.await.expect("node task");
}

#[tokio::test]
async fn push_and_pull_support_256kb_chunks_resume_and_blake3() {
    let dir = temp_test_dir("transfer");
    let src_file = dir.join("source_600kb.bin");
    let remote_file = dir.join("remote_target.bin");
    let pulled_file = dir.join("pulled_back.bin");

    let payload: Vec<u8> = (0..(600 * 1024usize)).map(|i| ((i * 31) % 251) as u8).collect();
    fs::write(&src_file, &payload).expect("write src");

    let partial_len = 200 * 1024usize;
    fs::write(&remote_file, &payload[..partial_len]).expect("write partial remote");

    let (host_stream, node_stream) = duplex_pair();
    let node_push = tokio::spawn(async move {
        let mut node = E2eStreamSession::accept_responder(
            PeerId::new(1),
            StreamType::FileTransfer,
            node_stream,
        )
        .await
        .expect("node accept push");
        handle_incoming_transfer(&mut node, 256 * 1024)
            .await
            .expect("node handle push");
    });

    let mut host = E2eStreamSession::connect_initiator(
        PeerId::new(2),
        StreamType::FileTransfer,
        host_stream,
    )
    .await
    .expect("host connect push");

    let push_report = push_file_over_session(
        &mut host,
        &src_file,
        remote_file.to_string_lossy().into_owned(),
        256 * 1024,
    )
    .await
    .expect("push report");
    node_push.await.expect("node push task");

    assert!(push_report.verified);
    assert_eq!(push_report.resumed_from, partial_len as u64);
    assert_eq!(
        push_report.bytes_transferred,
        (payload.len() - partial_len) as u64
    );
    assert_eq!(push_report.total_bytes, payload.len() as u64);

    let (_, src_hash) = hash_local_file(&src_file).expect("hash src");
    let (_, remote_hash) = hash_local_file(&remote_file).expect("hash remote");
    assert_eq!(src_hash, remote_hash);

    let pull_partial = 128 * 1024usize;
    fs::write(&pulled_file, &payload[..pull_partial]).expect("write partial pull");

    let (host_stream, node_stream) = duplex_pair();
    let node_pull = tokio::spawn(async move {
        let mut node = E2eStreamSession::accept_responder(
            PeerId::new(1),
            StreamType::FileTransfer,
            node_stream,
        )
        .await
        .expect("node accept pull");
        handle_incoming_transfer(&mut node, 256 * 1024)
            .await
            .expect("node handle pull");
    });

    let mut host = E2eStreamSession::connect_initiator(
        PeerId::new(2),
        StreamType::FileTransfer,
        host_stream,
    )
    .await
    .expect("host connect pull");

    let pull_report = pull_file_over_session(
        &mut host,
        remote_file.to_string_lossy().into_owned(),
        &pulled_file,
    )
    .await
    .expect("pull report");
    node_pull.await.expect("node pull task");

    assert!(pull_report.verified);
    assert_eq!(pull_report.resumed_from, pull_partial as u64);
    assert_eq!(
        pull_report.bytes_transferred,
        (payload.len() - pull_partial) as u64
    );
    assert_eq!(pull_report.blake3_hex, src_hash.to_hex());

    let (_, pulled_hash) = hash_local_file(&pulled_file).expect("hash pulled");
    assert_eq!(pulled_hash, src_hash);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn select_latest_active_peer_prefers_most_recent_node() {
    let peers = vec![
        (PeerId::new(1), PeerRole::Host),
        (PeerId::new(2), PeerRole::Node),
        (PeerId::new(5), PeerRole::Node),
        (PeerId::new(3), PeerRole::Node),
    ];
    assert_eq!(
        select_latest_active_peer(&peers, PeerRole::Node),
        Some(PeerId::new(5))
    );
    assert_eq!(
        select_latest_active_peer(&peers, PeerRole::Host),
        Some(PeerId::new(1))
    );
}

#[test]
fn stream_disconnect_errors_map_to_peer_disconnected() {
    let stopped = std::io::Error::new(
        std::io::ErrorKind::Other,
        "sending stopped by peer: error 0",
    );
    assert_eq!(
        classify_stream_io_error(stopped).error_code(),
        ErrorCode::PeerDisconnected
    );

    let reset_target = std::io::Error::new(
        std::io::ErrorKind::Other,
        "stream reset by peer: error 4",
    );
    assert_eq!(
        classify_stream_io_error(reset_target).error_code(),
        ErrorCode::PeerDisconnected
    );

    let broken = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe");
    assert_eq!(
        classify_stream_io_error(broken).error_code(),
        ErrorCode::PeerDisconnected
    );

    let cross_channel = std::io::Error::new(
        std::io::ErrorKind::Other,
        "stream reset by peer: error 3",
    );
    assert_ne!(
        classify_stream_io_error(cross_channel).error_code(),
        ErrorCode::PeerDisconnected
    );
}

#[test]
fn orbin_yaml_and_orbx_key_precedence_with_cli_overrides() {
    let dir = temp_test_dir("yaml_orbx");
    let yaml_path = dir.join("orbin.yaml");
    fs::write(
        &yaml_path,
        r#"
hub: "10.0.0.10:4433"
server_name: "yaml.local"
pin_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
channel: "ch_yaml"
password: "yaml_password"
strict_blind: true
node:
  name: "yaml-worker"
  chunk_size: 131072
"#,
    )
    .expect("write orbin.yaml");

    let file_cfg = ClientFileConfig::load_from_path(&yaml_path, ClientConfigSection::Node)
        .expect("load orbin.yaml");

    let pin_key = "1111111111111111111111111111111111111111111111111111111111111111";
    let invite = InviteKey::new(
        "127.0.0.1:5433",
        PinKind::Sha256,
        pin_key,
        "ch_invite",
        Some("invite_pw".to_string()),
        Some("invite_hub_pw".to_string()),
    )
    .expect("invite")
    .encode()
    .expect("encode");

    let mut cli_ov = ClientCliOverrides::default();
    cli_ov.key = Some(invite.as_str().to_string());
    cli_ov.hub = Some("127.0.0.1:7777".parse::<SocketAddr>().expect("addr"));
    cli_ov.name = Some("cli-worker".to_string());
    let resolved = resolve_client_settings(Some(file_cfg.clone()), cli_ov).expect("resolve");

    assert_eq!(resolved.hub.to_string(), "127.0.0.1:7777");
    assert_eq!(
        resolved.tls_pin,
        TlsPinMode::Sha256Fingerprint(pin_key.to_string())
    );
    assert_eq!(resolved.channel.as_deref(), Some("ch_invite"));
    assert_eq!(
        resolved.password.as_ref().map(|p| p.as_str()),
        Some("invite_pw")
    );
    assert_eq!(
        resolved.hub_password.as_ref().map(|p| p.as_str()),
        Some("invite_hub_pw")
    );
    assert_eq!(resolved.name.as_deref(), Some("cli-worker"));
    assert!(resolved.strict_blind);
    assert_eq!(resolved.chunk_size, 131_072);

    let mut bad_ov = ClientCliOverrides::default();
    bad_ov.key = Some("orbx_invalid_base64!!!".to_string());
    let bad = resolve_client_settings(Some(file_cfg), bad_ov);
    assert!(bad.is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn strict_blind_rejects_hub_visible_before_sending_nickname_and_blind_uses_e2e_profile() {
    let mock_vis = MockTransport::new(vec![ControlMsg::ServerCapabilities {
        protocol_version: PROTOCOL_VERSION,
        nickname_policy: NicknamePolicy::HubVisible,
        idle_session_timeout_secs: None,
        evict_idle_under_pressure: true,
    }]);
    let mut client_strict = OrbinvexaClient::with_transport(Arc::clone(&mock_vis) as _);
    client_strict.set_local_nickname(Some("NEVER_LEAK_NICK".to_string()));

    let err = client_strict
        .negotiate_capabilities(true)
        .await
        .expect_err("strict-blind must reject hub_visible");
    assert_eq!(err.error_code(), ErrorCode::PolicyViolation);
    assert!(mock_vis.closed.load(Ordering::SeqCst));
    assert!(mock_vis.sent_messages().await.is_empty());

    let mock_blind = MockTransport::new(vec![
        ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::Blind,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
        },
        ControlMsg::PeerJoined {
            channel_id: "ch_blind".to_string(),
            peer_id: 2,
            role: PeerRole::Node,
            nickname: None,
        },
        ControlMsg::PeerJoined {
            channel_id: "ch_blind".to_string(),
            peer_id: 3,
            role: PeerRole::Host,
            nickname: None,
        },
    ]);
    let (host_e2e, node_e2e) = duplex_pair();
    mock_blind.push_relay_stream(host_e2e).await;

    let node_responder = tokio::spawn(async move {
        let mut session =
            E2eStreamSession::accept_responder(PeerId::new(3), StreamType::Command, node_e2e)
                .await
                .expect("node accept");
        let req = session.recv_msg().await.expect("recv").expect("msg");
        assert!(matches!(req, E2eMsg::PeerProfile { .. }));
        session
            .send_msg(&E2eMsg::PeerProfile {
                nickname: "secret-gpu-box".to_string(),
            })
            .await
            .expect("send profile");
    });

    let mut host = OrbinvexaClient::with_transport(Arc::clone(&mock_blind) as _);
    host.set_legacy_unpinned_handshake(true);
    host.set_local_nickname(Some("HOST_CANARY_NICK".to_string()));
    host.negotiate_capabilities(true)
        .await
        .expect("blind accepted by strict-blind");
    host.join_channel("ch_blind".to_string(), None, PeerRole::Host)
        .await
        .expect("join blind");

    let sent = mock_blind.sent_messages().await;
    assert_eq!(sent.len(), 1);
    match &sent[0] {
        ControlMsg::JoinChannel { nickname, .. } => assert_eq!(*nickname, None),
        other => panic!("expected JoinChannel, got {other:?}"),
    }

    let found = host
        .resolve_node_by_name("secret-gpu-box", Duration::from_secs(2))
        .await
        .expect("resolved by E2E nickname");
    assert_eq!(found, PeerId::new(2));
    node_responder.await.expect("node responder");
}

// ---------------------------------------------------------------------------
// FAZ 9 (v0.2.0) — Daemon Lifecycle, 15x Burst, IPC Auth & Stale State Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn daemon_full_lifecycle_create_channel_orbx_node_join_status_ops_and_down() {
    let dir = temp_test_dir("daemon_lifecycle");
    let state_path = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);

    // 1. Bring up daemon (`up --create-channel`) over a single persistent transport
    let daemon_transport = hub.connect_peer(true);
    let endpoint = HubEndpointConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 4433)),
        "localhost",
        TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        Some("master-tok".to_string()),
    )
    .with_strict_blind(true);

    let daemon = start_daemon_with_transport(
        daemon_transport,
        DaemonStartConfig {
            endpoint,
            channel_mode: DaemonChannelMode::Create {
                password: Some(Zeroizing::new("chan-pw-77-strong".to_string())),
                max_peers: 8,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_path.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon");

    let initial_report = daemon.status_report().await;
    assert_eq!(initial_report.addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let invite_key = initial_report
        .invite_key
        .clone()
        .expect("invite_key=orbx_... generated");
    assert!(invite_key.starts_with("orbx_"));

    let daemon_task = tokio::spawn(async move {
        daemon.serve().await.expect("daemon serve");
    });

    // Verify `daemon.json` exists with strictly 127.0.0.1 loopback address and redacted Debug
    let state = read_state_file(&state_path).expect("read daemon.json");
    assert_eq!(state.addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(!format!("{state:?}").contains(&state.ipc_token));

    // 2. Node joins using ONLY the `orbx_...` invite key + `--name "worker-01"`
    let node_task = spawn_simulated_node(Arc::clone(&hub), &invite_key, "worker-01", dir.clone());

    // 3. `exec` targeting `--node "worker-01"` (triggers/awaits E2E PeerProfile discovery; 0 Hub leakage!)
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: Some("worker-01".to_string()),
            wait_secs: 5,
            shell: ShellType::PowerShell,
            command: "whoami".to_string(),
            expected_node_key: None,
            timeout_secs: None,
        },
    )
    .await
    .expect("ipc exec")
    {
        IpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "EXEC[worker-01]:whoami");
        }
        other => panic!("expected Exec response, got {other:?}"),
    }

    // Verify Hub NEVER saw plaintext nickname in `blind` mode!
    assert!(!hub.saw_plaintext_nickname.load(Ordering::SeqCst));

    // 4. `status` shows connected Node with E2E-cached nickname `"worker-01"`
    match send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Status)
        .await
        .expect("ipc status")
    {
        IpcResponse::Status(st) => {
            assert_eq!(st.nickname_policy, NicknamePolicy::Blind);
            assert_eq!(st.nodes.len(), 1);
            assert_eq!(st.nodes[0].nickname.as_deref(), Some("worker-01"));
            let sas = st.nodes[0]
                .sas
                .as_deref()
                .expect("authenticated Node must report Connection SAS in daemon status");
            assert_eq!(sas.len(), 19);
            assert_eq!(&sas[4..5], "-");
            assert_eq!(&sas[9..10], "-");
            assert_eq!(&sas[14..15], "-");
        }
        other => panic!("expected Status, got {other:?}"),
    }

    // 5. Zero-flag `write`, `read`, `ls`, `push`, `pull` over local IPC
    let remote_txt = dir.join("merhaba.txt");
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::FsWrite {
            peer: None,
            node: None,
            wait_secs: 5,
            path: remote_txt.to_string_lossy().into_owned(),
            data: "ğüşıöçĞÜŞİÖÇ".as_bytes().to_vec(),
            append: false,
            expected_node_key: None,
        },
    )
    .await
    .expect("ipc write")
    {
        IpcResponse::FsWrite { bytes_written } => assert!(bytes_written > 0),
        other => panic!("expected FsWrite, got {other:?}"),
    }

    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::FsRead {
            peer: None,
            node: None,
            wait_secs: 5,
            path: remote_txt.to_string_lossy().into_owned(),
            offset: 0,
            max_bytes: 4096,
            expected_node_key: None,
        },
    )
    .await
    .expect("ipc read")
    {
        IpcResponse::FsRead { data, eof } => {
            assert!(eof);
            assert_eq!(String::from_utf8(data).expect("utf8"), "ğüşıöçĞÜŞİÖÇ");
        }
        other => panic!("expected FsRead, got {other:?}"),
    }

    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::FsList {
            peer: None,
            node: None,
            wait_secs: 5,
            path: dir.to_string_lossy().into_owned(),
            expected_node_key: None,
        },
    )
    .await
    .expect("ipc ls")
    {
        IpcResponse::FsList(entries) => {
            assert!(entries.iter().any(|e| e.name == "merhaba.txt"));
        }
        other => panic!("expected FsList, got {other:?}"),
    }

    let push_src = dir.join("push_src.bin");
    let push_dst = dir.join("push_dst.bin");
    let pull_dst = dir.join("pull_dst.bin");
    let blob: Vec<u8> = (0..(300 * 1024usize)).map(|i| (i % 251) as u8).collect();
    fs::write(&push_src, &blob).expect("write push_src");

    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Push {
            peer: None,
            node: None,
            wait_secs: 5,
            local_path: push_src.clone(),
            remote_path: push_dst.to_string_lossy().into_owned(),
            chunk_size: Some(65_536),
            no_compress: false,
            max_transfer_bytes: None,
            expected_node_key: None,
        },
    )
    .await
    .expect("ipc push")
    {
        IpcResponse::Transfer(rep) => {
            assert!(rep.verified);
            assert_eq!(rep.total_bytes, blob.len() as u64);
        }
        other => panic!("expected Push Transfer, got {other:?}"),
    }

    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Pull {
            peer: None,
            node: None,
            wait_secs: 5,
            remote_path: push_dst.to_string_lossy().into_owned(),
            local_path: pull_dst.clone(),
            no_compress: false,
            max_transfer_bytes: None,
            expected_node_key: None,
        },
    )
    .await
    .expect("ipc pull")
    {
        IpcResponse::Transfer(rep) => {
            assert!(rep.verified);
            assert_eq!(fs::read(&pull_dst).expect("read pulled"), blob);
        }
        other => panic!("expected Pull Transfer, got {other:?}"),
    }

    // Only ONE persistent Host connection was ever opened to the Hub!
    assert_eq!(hub.host_connections.load(Ordering::SeqCst), 1);

    // 6. `down` gracefully shuts down daemon and deletes `daemon.json`
    match send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown)
        .await
        .expect("ipc shutdown")
    {
        IpcResponse::ShutdownAck => {}
        other => panic!("expected ShutdownAck, got {other:?}"),
    }

    daemon_task.await.expect("daemon exited cleanly");
    assert!(!state_path.exists(), "daemon.json must be deleted on down");

    node_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn daemon_parallel_15x_agent_burst_and_ipc_token_security() {
    let dir = temp_test_dir("daemon_burst_sec");
    let state_path = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);

    let daemon_transport = hub.connect_peer(true);
    let endpoint = HubEndpointConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 4433)),
        "localhost",
        TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        None,
    );

    let daemon = start_daemon_with_transport(
        daemon_transport,
        DaemonStartConfig {
            endpoint,
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 8,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_path.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon");

    let invite = daemon
        .status_report()
        .await
        .invite_key
        .clone()
        .expect("invite key");
    let daemon_task = tokio::spawn(async move {
        daemon.serve().await.expect("serve");
    });

    let node_task = spawn_simulated_node(Arc::clone(&hub), &invite, "burst-node", dir.clone());
    let state = read_state_file(&state_path).expect("read state");

    // 1. IPC Security Test: wrong token and empty token MUST be rejected immediately with AuthFailed!
    for bad_tok in [
        "",
        "short",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        match send_ipc_request(state.addr, bad_tok, IpcCommand::Status)
            .await
            .expect("ipc response")
        {
            IpcResponse::Error { code, .. } => assert_eq!(code, ErrorCode::AuthFailed),
            other => panic!("expected AuthFailed for bad IPC token, got {other:?}"),
        }
    }

    // 2. 15x Concurrent Agent Burst Test over single persistent connection!
    let mut handles = Vec::with_capacity(15);
    for idx in 0..15usize {
        let addr = state.addr;
        let tok = state.ipc_token.clone();
        handles.push(tokio::spawn(async move {
            let cmd_text = format!("agent_job_{idx:02}");
            let resp = send_ipc_request(
                addr,
                &tok,
                IpcCommand::Exec {
                    peer: None,
                    node: Some("burst-node".to_string()),
                    wait_secs: 5,
                    shell: ShellType::Bash,
                    command: cmd_text.clone(),
                    expected_node_key: None,
                    timeout_secs: None,
                },
            )
            .await
            .expect("burst ipc request");

            match resp {
                IpcResponse::Exec(res) => {
                    assert_eq!(res.exit_code, 0);
                    assert_eq!(res.stdout, format!("EXEC[burst-node]:{cmd_text}"));
                }
                other => panic!("burst task {idx} failed: {other:?}"),
            }
        }));
    }

    for h in handles {
        h.await.expect("burst task join");
    }

    // Still strictly 1 Host connection to Hub across all 15 concurrent requests (0 rate-limit inflation!)
    assert_eq!(hub.host_connections.load(Ordering::SeqCst), 1);

    let _ = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown).await;
    daemon_task.await.expect("daemon shutdown");
    node_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stale_daemon_json_auto_recovery_and_stateless_fallback() {
    let dir = temp_test_dir("stale_recovery");
    let state_path = dir.join("daemon.json");

    // Bind and immediately drop a loopback socket so we get a guaranteed dead/closed local port.
    let dead_addr = {
        let (listener, addr) = bind_loopback_listener().await.expect("bind temp");
        drop(listener);
        addr
    };

    let stale = DaemonStateFile {
        pid: 999_999,
        addr: dead_addr,
        ipc_token: "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        hub: "127.0.0.1:4433".to_string(),
        channel_id: "ch_dead".to_string(),
        nickname_policy: NicknamePolicy::Blind,
        started_at_ms: 1,
        identity_key_path: None,
    };
    write_state_file(&state_path, &stale).expect("write stale daemon.json");
    assert!(state_path.exists());

    // `probe_or_clean_state` detects dead port, removes stale file, and returns None!
    let probed = probe_or_clean_state(&state_path).await;
    assert!(probed.is_none());
    assert!(
        !state_path.exists(),
        "stale daemon.json must be auto-cleaned"
    );

    // Stateless OrbinvexaClient mode continues to work 100% independently when no daemon is active!
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);
    let host_tr = hub.connect_peer(true);
    let mut stateless_host = OrbinvexaClient::with_transport(host_tr);
    stateless_host.set_hub_pin_bytes(crate::identity_store::resolve_hub_pin_bytes(
        &TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        None,
    ));
    stateless_host
        .negotiate_capabilities(true)
        .await
        .expect("caps");
    let created = stateless_host
        .create_channel(None, 4, 65_536)
        .await
        .expect("stateless create");

    let invite = InviteKey::new_v2(
        "127.0.0.1:4433",
        PinKind::Sha256,
        TEST_HUB_CERT_SHA256,
        &created.channel_id,
        None,
        None,
        *stateless_host.controller_public_key().as_bytes(),
    )
    .expect("inv")
    .encode()
    .expect("enc");
    let node_task = spawn_simulated_node(Arc::clone(&hub), &invite, "stateless-node", dir.clone());

    let node_id = stateless_host
        .resolve_or_wait_peer(PeerRole::Node, Duration::from_secs(3))
        .await
        .expect("wait node");
    let res = stateless_host
        .exec(node_id, ShellType::Cmd, "ver".to_string())
        .await
        .expect("stateless exec");
    assert_eq!(res.stdout, "EXEC[stateless-node]:ver");

    stateless_host.close();
    node_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn server_capabilities_and_status_serde_backward_compat() {
    // Legacy JSON without Phase 10A idle policy fields must deserialize cleanly via #[serde(default)]
    let legacy_ctrl_json =
        r#"{"ServerCapabilities":{"protocol_version":1,"nickname_policy":"blind"}}"#;
    let ctrl: ControlMsg =
        serde_json::from_str(legacy_ctrl_json).expect("legacy ControlMsg JSON");
    assert_eq!(
        ctrl,
        ControlMsg::ServerCapabilities {
            protocol_version: 1,
            nickname_policy: NicknamePolicy::Blind,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
        }
    );

    let legacy_caps_json = r#"{"protocol_version":1,"nickname_policy":"hub_visible"}"#;
    let caps: crate::domain::ServerCapabilitiesInfo =
        serde_json::from_str(legacy_caps_json).expect("legacy ServerCapabilitiesInfo JSON");
    assert_eq!(caps.protocol_version, 1);
    assert_eq!(caps.nickname_policy, NicknamePolicy::HubVisible);
    assert_eq!(caps.idle_session_timeout_secs, None);
    assert!(caps.evict_idle_under_pressure);

    let legacy_report_json = r#"{
        "pid": 1234,
        "addr": "127.0.0.1:50000",
        "hub": "127.0.0.1:4433",
        "channel_id": "ch_legacy",
        "self_peer_id": 1,
        "nickname_policy": "blind",
        "started_at_ms": 1000,
        "uptime_ms": 500,
        "invite_key": null,
        "nodes": []
    }"#;
    let report: crate::daemon::DaemonStatusReport =
        serde_json::from_str(legacy_report_json).expect("legacy DaemonStatusReport JSON");
    assert_eq!(report.idle_session_timeout_secs, None);
    assert!(report.evict_idle_under_pressure);
}

#[tokio::test]
async fn lz4_compressible_large_file_push_and_pull_reduces_wire_bytes_with_blake3() {
    use crate::transfer::{
        TransferOptions, pull_file_over_session_with_options, push_file_over_session_with_options,
    };

    let dir = temp_test_dir("lz4_compressible");
    let src_path = dir.join("telemetry.json");
    let remote_path = dir.join("remote_telemetry.json");
    let pulled_path = dir.join("pulled_telemetry.json");

    // 320 KiB (>= 64 KiB) highly compressible JSON log payload
    let line = br#"{"level":"info","service":"orbinvexa-node","msg":"heartbeat ok","status":200,"region":"eu-central"}\n"#;
    let mut payload = Vec::with_capacity(320 * 1024);
    while payload.len() < 320 * 1024 {
        payload.extend_from_slice(line);
    }
    fs::write(&src_path, &payload).expect("write compressible src");

    // 1. PUSH with automatic LZ4
    let (host_s, node_s) = duplex_pair();
    let node_task = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, node_s)
            .await
            .expect("accept push");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("serve push");
    });
    let mut host_sess =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, host_s)
            .await
            .expect("connect push");
    let push_rep = push_file_over_session_with_options(
        &mut host_sess,
        &src_path,
        remote_path.to_string_lossy().into_owned(),
        TransferOptions::default(),
    )
    .await
    .expect("push compressible");
    node_task.await.expect("node push task");

    assert!(push_rep.verified);
    assert!(push_rep.compression_used, "LZ4 must engage on >=64 KiB compressible file");
    assert_eq!(push_rep.bytes_transferred, payload.len() as u64);
    assert!(
        push_rep.wire_bytes_transferred < push_rep.bytes_transferred / 4,
        "expected strong LZ4 reduction (wire={} vs raw={})",
        push_rep.wire_bytes_transferred,
        push_rep.bytes_transferred
    );
    assert_eq!(fs::read(&remote_path).expect("read remote"), payload);

    // 2. PULL with automatic LZ4
    let (host_s2, node_s2) = duplex_pair();
    let node_task2 = tokio::spawn(async move {
        let mut s =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, node_s2)
                .await
                .expect("accept pull");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("serve pull");
    });
    let mut host_sess2 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, host_s2)
            .await
            .expect("connect pull");
    let pull_rep = pull_file_over_session_with_options(
        &mut host_sess2,
        remote_path.to_string_lossy().into_owned(),
        &pulled_path,
        TransferOptions::default(),
    )
    .await
    .expect("pull compressible");
    node_task2.await.expect("node pull task");

    assert!(pull_rep.verified);
    assert!(pull_rep.compression_used, "LZ4 must engage on pull as well");
    assert_eq!(pull_rep.bytes_transferred, payload.len() as u64);
    assert!(pull_rep.wire_bytes_transferred < pull_rep.bytes_transferred / 4);
    assert_eq!(pull_rep.blake3_hex, push_rep.blake3_hex);
    assert_eq!(fs::read(&pulled_path).expect("read pulled"), payload);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lz4_incompressible_high_entropy_file_triggers_adaptive_skip() {
    use crate::transfer::{
        TransferOptions, pull_file_over_session_with_options, push_file_over_session_with_options,
    };
    use rand_core::{OsRng, RngCore};

    let dir = temp_test_dir("lz4_adaptive_skip");
    let src_path = dir.join("archive.bin");
    let remote_path = dir.join("remote_archive.bin");
    let pulled_path = dir.join("pulled_archive.bin");

    // 200 KiB (>= 64 KiB) pure cryptographic random bytes (simulates .zip / .mp4 / encrypted archive)
    let mut payload = vec![0u8; 200 * 1024];
    OsRng.fill_bytes(&mut payload);
    fs::write(&src_path, &payload).expect("write random src");

    // PUSH: Adaptive Skip must detect <10% savings on first chunk and stay raw (zero expansion).
    let (host_s, node_s) = duplex_pair();
    let node_task = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, node_s)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, 64 * 1024)
            .await
            .expect("serve");
    });
    let mut host_sess =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, host_s)
            .await
            .expect("connect");
    let push_rep = push_file_over_session_with_options(
        &mut host_sess,
        &src_path,
        remote_path.to_string_lossy().into_owned(),
        TransferOptions {
            chunk_size: 64 * 1024,
            allow_compression: true,
            ..TransferOptions::default()
        },
    )
    .await
    .expect("push random");
    node_task.await.expect("node task");

    assert!(push_rep.verified);
    assert!(!push_rep.compression_used, "Adaptive Skip must disable LZ4 on high-entropy data");
    assert_eq!(push_rep.wire_bytes_transferred, payload.len() as u64);
    assert_eq!(fs::read(&remote_path).expect("remote"), payload);

    // PULL: Adaptive Skip must also engage on Node sender.
    let (host_s2, node_s2) = duplex_pair();
    let node_task2 = tokio::spawn(async move {
        let mut s =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, node_s2)
                .await
                .expect("accept");
        handle_incoming_transfer(&mut s, 64 * 1024)
            .await
            .expect("serve");
    });
    let mut host_sess2 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, host_s2)
            .await
            .expect("connect");
    let pull_rep = pull_file_over_session_with_options(
        &mut host_sess2,
        remote_path.to_string_lossy().into_owned(),
        &pulled_path,
        TransferOptions::default(),
    )
    .await
    .expect("pull random");
    node_task2.await.expect("node task 2");

    assert!(pull_rep.verified);
    assert!(!pull_rep.compression_used);
    assert_eq!(pull_rep.wire_bytes_transferred, payload.len() as u64);
    assert_eq!(fs::read(&pulled_path).expect("pulled"), payload);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lz4_disabled_for_small_files_under_64kib_and_no_compress_flag() {
    use crate::transfer::{
        TransferOptions, pull_file_over_session_with_options, push_file_over_session_with_options,
    };

    let dir = temp_test_dir("lz4_small_and_nocompress");

    // Part A: Small (< 64 KiB) highly compressible file -> must stay raw even when allow_compression=true
    let small_src = dir.join("small.txt");
    let small_dst = dir.join("small_remote.txt");
    let small_data = vec![b'A'; 32 * 1024]; // 32 KiB < 64 KiB threshold
    fs::write(&small_src, &small_data).expect("write small");

    let (hs, ns) = duplex_pair();
    let nt = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("serve");
    });
    let mut h_sess = E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs)
        .await
        .expect("connect");
    let small_rep = push_file_over_session_with_options(
        &mut h_sess,
        &small_src,
        small_dst.to_string_lossy().into_owned(),
        TransferOptions::default(),
    )
    .await
    .expect("push small");
    nt.await.expect("nt");

    assert!(small_rep.verified);
    assert!(!small_rep.compression_used, "< 64 KiB file must bypass LZ4");
    assert_eq!(small_rep.wire_bytes_transferred, small_data.len() as u64);

    // Part B: Large (>= 64 KiB) compressible file with --no-compress (`allow_compression = false`)
    let big_src = dir.join("big.log");
    let big_dst = dir.join("big_remote.log");
    let big_pulled = dir.join("big_pulled.log");
    let big_data = vec![b'Z'; 128 * 1024];
    fs::write(&big_src, &big_data).expect("write big");

    let (hs2, ns2) = duplex_pair();
    let nt2 = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns2)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("serve");
    });
    let mut h_sess2 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs2)
            .await
            .expect("connect");
    let no_comp_push = push_file_over_session_with_options(
        &mut h_sess2,
        &big_src,
        big_dst.to_string_lossy().into_owned(),
        TransferOptions {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            allow_compression: false,
            ..TransferOptions::default()
        },
    )
    .await
    .expect("push no-compress");
    nt2.await.expect("nt2");
    assert!(no_comp_push.verified);
    assert!(!no_comp_push.compression_used);
    assert_eq!(no_comp_push.wire_bytes_transferred, big_data.len() as u64);

    // Pull with --no-compress (`allow_compression = false`) sends FilePullInitV2 and stays raw
    let (hs3, ns3) = duplex_pair();
    let nt3 = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns3)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("serve");
    });
    let mut h_sess3 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs3)
            .await
            .expect("connect");
    let no_comp_pull = pull_file_over_session_with_options(
        &mut h_sess3,
        big_dst.to_string_lossy().into_owned(),
        &big_pulled,
        TransferOptions {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            allow_compression: false,
            ..TransferOptions::default()
        },
    )
    .await
    .expect("pull no-compress");
    nt3.await.expect("nt3");
    assert!(no_comp_pull.verified);
    assert!(!no_comp_pull.compression_used);
    assert_eq!(no_comp_pull.wire_bytes_transferred, big_data.len() as u64);
    assert_eq!(fs::read(&big_pulled).expect("read pulled"), big_data);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lz4_resumable_transfer_with_offset_preserves_integrity() {
    use crate::transfer::{
        TransferOptions, pull_file_over_session_with_options, push_file_over_session_with_options,
    };

    let dir = temp_test_dir("lz4_resume");
    let src_path = dir.join("full.log");
    let remote_path = dir.join("remote_partial.log");
    let pull_partial_path = dir.join("local_partial.log");

    // 400 KiB compressible payload with distinct sequence markers across offsets
    let mut payload = Vec::with_capacity(400 * 1024);
    for i in 0u32..4096 {
        let line = format!("entry={i:05} status=OK payload=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
        payload.extend_from_slice(line.as_bytes());
    }
    fs::write(&src_path, &payload).expect("write full");

    // Pre-seed non-chunk-aligned partial destination (100_000 bytes) for PUSH resume
    let resume_offset = 100_000usize;
    fs::write(&remote_path, &payload[..resume_offset]).expect("write partial remote");

    let (hs, ns) = duplex_pair();
    let nt = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, 64 * 1024)
            .await
            .expect("serve");
    });
    let mut h_sess = E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs)
        .await
        .expect("connect");
    let push_rep = push_file_over_session_with_options(
        &mut h_sess,
        &src_path,
        remote_path.to_string_lossy().into_owned(),
        TransferOptions {
            chunk_size: 64 * 1024,
            allow_compression: true,
            ..TransferOptions::default()
        },
    )
    .await
    .expect("resumed compressed push");
    nt.await.expect("nt");

    assert!(push_rep.verified);
    assert!(push_rep.compression_used);
    assert_eq!(push_rep.resumed_from, resume_offset as u64);
    assert_eq!(push_rep.bytes_transferred, (payload.len() - resume_offset) as u64);
    assert!(push_rep.wire_bytes_transferred < push_rep.bytes_transferred / 2);
    assert_eq!(fs::read(&remote_path).expect("remote full"), payload);

    // Pre-seed partial local file (150_000 bytes) for PULL resume with LZ4 active
    let pull_offset = 150_000usize;
    fs::write(&pull_partial_path, &payload[..pull_offset]).expect("write partial local");

    let (hs2, ns2) = duplex_pair();
    let nt2 = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns2)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, 64 * 1024)
            .await
            .expect("serve");
    });
    let mut h_sess2 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs2)
            .await
            .expect("connect");
    let pull_rep = pull_file_over_session_with_options(
        &mut h_sess2,
        remote_path.to_string_lossy().into_owned(),
        &pull_partial_path,
        TransferOptions::default(),
    )
    .await
    .expect("resumed compressed pull");
    nt2.await.expect("nt2");

    assert!(pull_rep.verified);
    assert!(pull_rep.compression_used);
    assert_eq!(pull_rep.resumed_from, pull_offset as u64);
    assert_eq!(pull_rep.bytes_transferred, (payload.len() - pull_offset) as u64);
    assert!(pull_rep.wire_bytes_transferred < pull_rep.bytes_transferred / 2);
    assert_eq!(fs::read(&pull_partial_path).expect("pulled full"), payload);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn zip_bomb_malicious_compressed_chunk_rejected_without_disk_bloat() {
    use crate::transfer::{MAX_TRANSFER_CHUNK_BYTES, pull_file_over_session};

    let dir = temp_test_dir("zip_bomb_guard");

    // Case 1: Malicious sender declares total_size = 4096, then sends a valid LZ4 block of 128 KiB zeros
    // claiming uncompressed_len = 131_072 (> remaining total_size = 4096) on Node PUSH receiver.
    let target_1 = dir.join("bomb_push_1.bin");
    let bomb_zeros = vec![0u8; 128 * 1024];
    let bomb_compressed = lz4_flex::block::compress(&bomb_zeros);
    assert!(bomb_compressed.len() < 1024, "128 KiB zeros compresses to < 1 KiB");

    let (hs1, ns1) = duplex_pair();
    let node_task1 = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns1)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("node handles bomb cleanly");
    });
    let mut attacker1 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs1)
            .await
            .expect("connect");
    attacker1
        .send_msg(&E2eMsg::FilePushInit {
            path: target_1.to_string_lossy().into_owned(),
            total_size: 4096,
            blake3_hash: [0u8; 32],
        })
        .await
        .expect("send init");
    let _ack = attacker1.recv_msg().await.expect("recv ack");
    attacker1
        .send_msg(&E2eMsg::FileChunkCompressed {
            seq: 0,
            uncompressed_len: bomb_zeros.len() as u32,
            data: bomb_compressed.clone(),
        })
        .await
        .expect("send bomb");
    match attacker1.recv_msg().await.expect("recv error") {
        Some(E2eMsg::Error {
            code: ErrorCode::PayloadTooLarge,
            ..
        }) => {}
        other => panic!("expected PayloadTooLarge error for zip-bomb, got {other:?}"),
    }
    node_task1.await.expect("node task 1");
    let disk_len_1 = fs::metadata(&target_1).map(|m| m.len()).unwrap_or(0);
    assert_eq!(disk_len_1, 0, "zip-bomb must not write any bytes to disk");

    // Case 2: Malicious sender lies about uncompressed_len (claims 4096 <= total_size,
    // but LZ4 block actually expands to 128 KiB) -> lz4_flex::block::decompress OutputTooSmall catches it!
    let target_2 = dir.join("bomb_pull_2.bin");
    let (hs2, ns2) = duplex_pair();
    let fake_node = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns2)
            .await
            .expect("accept");
        let _init = s.recv_msg().await.expect("recv pull init");
        s.send_msg(&E2eMsg::FilePushInit {
            path: "remote_bomb.bin".to_string(),
            total_size: 4096,
            blake3_hash: [0u8; 32],
        })
        .await
        .expect("send manifest");
        let _ack = s.recv_msg().await.expect("recv ack");
        // Lies: says uncompressed_len = 4096, actual compressed stream expands to 128 KiB!
        s.send_msg(&E2eMsg::FileChunkCompressed {
            seq: 0,
            uncompressed_len: 4096,
            data: bomb_compressed,
        })
        .await
        .expect("send deceptive bomb");
    });
    let mut victim =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs2)
            .await
            .expect("connect");
    let err = pull_file_over_session(&mut victim, "remote_bomb.bin".to_string(), &target_2)
        .await
        .expect_err("pull victim must reject deceptive zip-bomb");
    assert_eq!(err.error_code(), ErrorCode::PayloadTooLarge);
    fake_node.await.expect("fake node");
    let disk_len_2 = fs::metadata(&target_2).map(|m| m.len()).unwrap_or(0);
    assert_eq!(disk_len_2, 0, "deceptive zip-bomb must not bloat disk");

    // Case 3: Malicious chunk claiming uncompressed_len > MAX_TRANSFER_CHUNK_BYTES (4 MiB)
    let target_3 = dir.join("bomb_push_3.bin");
    let (hs3, ns3) = duplex_pair();
    let node_task3 = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns3)
            .await
            .expect("accept");
        handle_incoming_transfer(&mut s, DEFAULT_TRANSFER_CHUNK_SIZE)
            .await
            .expect("node handles oversized declared len");
    });
    let mut attacker3 =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs3)
            .await
            .expect("connect");
    attacker3
        .send_msg(&E2eMsg::FilePushInit {
            path: target_3.to_string_lossy().into_owned(),
            total_size: (MAX_TRANSFER_CHUNK_BYTES as u64) * 4,
            blake3_hash: [0u8; 32],
        })
        .await
        .expect("init");
    let _ack3 = attacker3.recv_msg().await.expect("ack");
    attacker3
        .send_msg(&E2eMsg::FileChunkCompressed {
            seq: 0,
            uncompressed_len: (MAX_TRANSFER_CHUNK_BYTES as u32) + 1,
            data: vec![0u8; 16],
        })
        .await
        .expect("send oversized declared len");
    match attacker3.recv_msg().await.expect("recv err") {
        Some(E2eMsg::Error {
            code: ErrorCode::PayloadTooLarge,
            ..
        }) => {}
        other => panic!("expected PayloadTooLarge for >MAX_TRANSFER_CHUNK_BYTES, got {other:?}"),
    }
    node_task3.await.expect("node task 3");

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// FAZ 11 — Zero-Trust Ed25519 Controller Lock, Active MITM + SAS & Strict-Blind
// ---------------------------------------------------------------------------

#[tokio::test]
async fn controller_ed25519_auth_lock_rejects_stolen_orbx_and_unsigned_legacy_handshake() {
    use crate::identity_store::{load_or_create_identity_key, resolve_hub_pin_bytes};
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, IdentityPublicKey};

    let dir = temp_test_dir("ed25519_auth_lock");
    let key_path = dir.join("controller_identity.key");
    let legit_controller = load_or_create_identity_key(&key_path).expect("create identity");
    let reloaded_controller = load_or_create_identity_key(&key_path).expect("reload identity");
    assert_eq!(legit_controller.public_key(), reloaded_controller.public_key());

    let node_identity = IdentityKeyPair::generate();
    let stolen_orbx_attacker = IdentityKeyPair::generate();

    // Build v2 invite key carrying legitimate controller_public_key
    let v2_raw = InviteKey::new_v2(
        "127.0.0.1:4433",
        PinKind::Sha256,
        TEST_HUB_CERT_SHA256,
        "ch_zero_trust_01",
        Some("StrongChannelPass#2026".to_string()),
        None,
        *legit_controller.public_key().as_bytes(),
    )
    .expect("build v2")
    .encode()
    .expect("encode v2");
    let decoded = InviteKey::decode(&v2_raw).expect("decode v2");
    let expected_ctrl_pk =
        IdentityPublicKey::new(decoded.controller_public_key.expect("v2 pubkey"));
    let hub_pin = resolve_hub_pin_bytes(
        &TlsPinMode::Sha256Fingerprint(decoded.pin.clone()),
        None,
    );
    let ctx_ctrl = HandshakeContext {
        channel_id: decoded.channel_id.clone(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(1),
        e2e_psk: None,
    };
    let ctx_node = HandshakeContext {
        channel_id: decoded.channel_id.clone(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(2),
        e2e_psk: None,
    };

    // 1. Legitimate Controller succeeds and both sides derive the EXACT same 64-bit SAS!
    let (ctrl_s, node_s) = duplex_pair();
    let ctx_n = ctx_node.clone();
    let node_id_clone = node_identity.clone();
    let node_ok = tokio::spawn(async move {
        let mut sess = E2eStreamSession::accept_responder_authenticated(
            PeerId::new(1),
            StreamType::Command,
            node_s,
            &ctx_n,
            &node_id_clone,
            expected_ctrl_pk,
        )
        .await
        .expect("legit handshake accepted");
        let sas = sess.connection_sas().expect("node sas").to_string();
        let req = sess.recv_msg().await.expect("recv").expect("msg");
        assert!(matches!(req, E2eMsg::ExecRequest { .. }));
        sess.send_msg(&E2eMsg::ExecResponse {
            id: 1,
            stdout: "authorized-ok".to_string(),
            stderr: String::new(),
            exit_code: 0,
            duration_ms: 1,
        })
        .await
        .expect("send resp");
        sas
    });

    let mut ctrl_sess = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        ctrl_s,
        &ctx_ctrl,
        &legit_controller,
        None,
    )
    .await
    .expect("legit controller connects");
    ctrl_sess
        .send_msg(&E2eMsg::ExecRequest {
            id: 1,
            shell: ShellType::Bash,
            command: "id".to_string(),
            timeout_secs: None,
        })
        .await
        .expect("send exec");
    let resp = ctrl_sess.recv_msg().await.expect("recv resp").expect("msg");
    assert!(matches!(
        resp,
        E2eMsg::ExecResponse { ref stdout, exit_code: 0, .. } if stdout == "authorized-ok"
    ));
    let node_sas = node_ok.await.expect("node ok");
    let ctrl_sas = ctrl_sess.connection_sas().expect("ctrl sas");
    assert_eq!(ctrl_sas, node_sas);
    assert_eq!(ctrl_sas.len(), 19);

    // 2. Stolen v2 `orbx_` used with attacker's own Ed25519 key -> Node rejects immediately!
    let (atk_s, node_s2) = duplex_pair();
    let ctx_n2 = ctx_node.clone();
    let node_id_clone2 = node_identity.clone();
    let node_reject_atk = tokio::spawn(async move {
        E2eStreamSession::accept_responder_authenticated(
            PeerId::new(9),
            StreamType::Command,
            node_s2,
            &ctx_n2,
            &node_id_clone2,
            expected_ctrl_pk,
        )
        .await
    });
    let mut ctx_atk = ctx_ctrl.clone();
    ctx_atk.self_peer_id = PeerId::new(9);
    let atk_res = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        atk_s,
        &ctx_atk,
        &stolen_orbx_attacker,
        None,
    )
    .await;
    assert!(atk_res.is_err(), "attacker with stolen orbx_ must be rejected");
    assert!(matches!(
        node_reject_atk.await.expect("task"),
        Err(ClientError::PolicyViolation(_))
    ));

    // 3. Unsigned legacy HandshakeInit sent to pinned Node -> Node rejects immediately!
    let (leg_s, node_s3) = duplex_pair();
    let ctx_n3 = ctx_node.clone();
    let node_id_clone3 = node_identity.clone();
    let node_reject_legacy = tokio::spawn(async move {
        E2eStreamSession::accept_responder_authenticated(
            PeerId::new(10),
            StreamType::Command,
            node_s3,
            &ctx_n3,
            &node_id_clone3,
            expected_ctrl_pk,
        )
        .await
    });
    let leg_res = E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::Command, leg_s).await;
    assert!(leg_res.is_err(), "unsigned legacy HandshakeInit must be rejected");
    assert!(matches!(
        node_reject_legacy.await.expect("task"),
        Err(ClientError::PolicyViolation(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn malicious_hub_active_mitm_breaks_signature_and_node_key_pinning() {
    use crate::adapters::framing::{read_handshake_frame, write_handshake_frame};
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, derive_connection_sas};

    let ctrl_id = IdentityKeyPair::generate();
    let node_id = IdentityKeyPair::generate();
    let rogue_node_id = IdentityKeyPair::generate();
    let ctx_ctrl = HandshakeContext {
        channel_id: "ch_mitm_test".to_string(),
        hub_pin_bytes: [0xAB; 32],
        self_peer_id: PeerId::new(1),
        e2e_psk: None,
    };
    let ctx_node = HandshakeContext {
        channel_id: "ch_mitm_test".to_string(),
        hub_pin_bytes: [0xAB; 32],
        self_peer_id: PeerId::new(2),
        e2e_psk: None,
    };

    // 1. Active MITM modifies `ephemeral_public_key` inside HandshakeInitV2 -> signature breaks!
    let (ctrl_stream, mut mitm_from_ctrl) = duplex_pair();
    let (mut mitm_to_node, node_stream) = duplex_pair();

    let ctx_n1 = ctx_node.clone();
    let expected_ctrl_pk = ctrl_id.public_key();
    let node_id_a = node_id.clone();
    let node_task = tokio::spawn(async move {
        E2eStreamSession::accept_responder_authenticated(
            PeerId::new(1),
            StreamType::Command,
            node_stream,
            &ctx_n1,
            &node_id_a,
            expected_ctrl_pk,
        )
        .await
    });

    let mitm_task = tokio::spawn(async move {
        let frame = read_handshake_frame(&mut mitm_from_ctrl.recv)
            .await
            .expect("mitm read")
            .expect("init frame");
        let tampered = match frame {
            E2eMsg::HandshakeInitV2 {
                mut ephemeral_public_key,
                controller_public_key,
                signature,
            } => {
                // Malicious Hub swaps X25519 ephemeral key to attempt MITM
                ephemeral_public_key[0] ^= 0xFF;
                E2eMsg::HandshakeInitV2 {
                    ephemeral_public_key,
                    controller_public_key,
                    signature,
                }
            }
            other => panic!("expected HandshakeInitV2, got {other:?}"),
        };
        write_handshake_frame(&mut mitm_to_node.send, &tampered)
            .await
            .expect("mitm forward");
        if let Ok(Some(err_reply)) = read_handshake_frame(&mut mitm_to_node.recv).await {
            let _ = write_handshake_frame(&mut mitm_from_ctrl.send, &err_reply).await;
        }
    });

    let ctrl_res = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        ctrl_stream,
        &ctx_ctrl,
        &ctrl_id,
        None,
    )
    .await;
    assert!(ctrl_res.is_err(), "controller must fail when MITM tampers handshake");
    let node_err = node_task.await.expect("node task").err().expect("node must reject tampered sig");
    assert_eq!(node_err.error_code(), ErrorCode::CryptoError);
    mitm_task.await.expect("mitm task");

    // 2. Controller Node-key pinning: if same PeerId later presents a DIFFERENT Node Ed25519 key -> MITM alert!
    let (c2, n2) = duplex_pair();
    let ctx_n2 = ctx_node.clone();
    let rogue_clone = rogue_node_id.clone();
    let rogue_task = tokio::spawn(async move {
        let _ = E2eStreamSession::accept_responder_authenticated(
            PeerId::new(1),
            StreamType::Command,
            n2,
            &ctx_n2,
            &rogue_clone,
            expected_ctrl_pk,
        )
        .await;
    });
    let pin_err = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        c2,
        &ctx_ctrl,
        &ctrl_id,
        Some(node_id.public_key()), // pinned to honest node_id!
    )
    .await
    .err()
    .expect("controller must reject swapped node Ed25519 key");
    assert_eq!(pin_err.error_code(), ErrorCode::PolicyViolation);
    rogue_task.await.expect("rogue task");

    // 3. SAS comparison: honest pair matches; rogue node produces distinct SAS!
    let sas_honest = derive_connection_sas(
        &ctx_ctrl.channel_id,
        &ctx_ctrl.hub_pin_bytes,
        ctrl_id.public_key().as_bytes(),
        node_id.public_key().as_bytes(),
    );
    let sas_rogue = derive_connection_sas(
        &ctx_ctrl.channel_id,
        &ctx_ctrl.hub_pin_bytes,
        ctrl_id.public_key().as_bytes(),
        rogue_node_id.public_key().as_bytes(),
    );
    assert_ne!(sas_honest, sas_rogue);
}

#[tokio::test]
async fn default_strict_blind_rejects_hub_visible_and_allow_hub_visible_opts_out() {
    // 1. Default resolve_client_settings MUST yield strict_blind = true
    let mut default_cli = ClientCliOverrides::default();
    default_cli.pin_sha256 = Some(TEST_HUB_CERT_SHA256.to_string());
    let resolved_default = resolve_client_settings(None, default_cli).expect("resolve default");
    assert!(
        resolved_default.strict_blind,
        "Phase 11 default must enforce strict_blind = true"
    );

    // 2. Default strict_blind rejects HubVisible Hub with PolicyViolation mentioning --allow-hub-visible
    let mock_vis_1 = MockTransport::new(vec![ControlMsg::ServerCapabilities {
        protocol_version: PROTOCOL_VERSION,
        nickname_policy: NicknamePolicy::HubVisible,
        idle_session_timeout_secs: None,
        evict_idle_under_pressure: true,
    }]);
    let mut client_default = OrbinvexaClient::with_transport(Arc::clone(&mock_vis_1) as _);
    let err = client_default
        .negotiate_capabilities(resolved_default.strict_blind)
        .await
        .expect_err("default strict_blind must reject hub_visible");
    assert_eq!(err.error_code(), ErrorCode::PolicyViolation);
    assert!(err.to_string().contains("--allow-hub-visible"));
    assert!(mock_vis_1.closed.load(Ordering::SeqCst));

    // 3. Explicit --allow-hub-visible opts out cleanly (`strict_blind = false`)
    let mut opt_out_cli = ClientCliOverrides::default();
    opt_out_cli.pin_sha256 = Some(TEST_HUB_CERT_SHA256.to_string());
    opt_out_cli.allow_hub_visible = true;
    let resolved_opt_out = resolve_client_settings(None, opt_out_cli).expect("resolve opt-out");
    assert!(!resolved_opt_out.strict_blind);

    let mock_vis_2 = MockTransport::new(vec![ControlMsg::ServerCapabilities {
        protocol_version: PROTOCOL_VERSION,
        nickname_policy: NicknamePolicy::HubVisible,
        idle_session_timeout_secs: None,
        evict_idle_under_pressure: true,
    }]);
    let mut client_opt_out = OrbinvexaClient::with_transport(Arc::clone(&mock_vis_2) as _);
    let caps = client_opt_out
        .negotiate_capabilities(resolved_opt_out.strict_blind)
        .await
        .expect("--allow-hub-visible must permit hub_visible Hub");
    assert_eq!(caps.nickname_policy, NicknamePolicy::HubVisible);
}

// ---------------------------------------------------------------------------
// FAZ 12 — Ephemeral RAM Identity, Secure Purge, and Daemon Down (`Close` vs `--leave`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ephemeral_identity_zero_disk_footprint_purge_and_daemon_down_leave_vs_close() {
    use crate::identity_store::{
        generate_ephemeral_identity_key, load_or_create_identity_key, secure_purge_identity_key,
    };

    let dir = temp_test_dir("faz12_ephemeral_down_modes");

    // 1. Ephemeral identity creates zero files on disk
    let eph = generate_ephemeral_identity_key();
    assert_eq!(eph.public_key().as_bytes().len(), 32);
    assert_eq!(
        fs::read_dir(&dir).expect("read dir").count(),
        0,
        "ephemeral identity must not write any files to disk"
    );

    // 2. Persistent identity + secure_purge_identity_key wipes & removes the key file
    let key_path = dir.join("controller_identity.key");
    let persisted = load_or_create_identity_key(&key_path).expect("create persistent key");
    assert!(key_path.exists());
    let reloaded = load_or_create_identity_key(&key_path).expect("reload persistent key");
    assert_eq!(persisted.public_key(), reloaded.public_key());
    assert!(secure_purge_identity_key(&key_path).expect("purge key"));
    assert!(!key_path.exists(), "purged key file must be removed");
    assert!(!secure_purge_identity_key(&key_path).expect("idempotent purge"));

    // 3. Daemon default Shutdown sends CloseChannel to Hub (`close_channel_calls == 1`)
    let hub_a = InMemoryBlindHub::new(NicknamePolicy::Blind);
    let state_a = dir.join("daemon_close.json");
    let daemon_a = start_daemon_with_transport(
        hub_a.connect_peer(true),
        DaemonStartConfig {
            endpoint: HubEndpointConfig::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
                "localhost",
                TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
                None,
            ),
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 4,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: Some(1200),
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_a.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon A");

    let rep_a = daemon_a.status_report().await;
    assert_eq!(rep_a.session_ttl_secs, Some(1200));
    assert_eq!(rep_a.identity_mode, "ephemeral");
    let state_rec_a = read_state_file(&state_a).expect("read state A");
    let task_a = tokio::spawn(async move { daemon_a.serve().await.expect("serve A") });

    let shut_a = send_ipc_request(state_rec_a.addr, &state_rec_a.ipc_token, IpcCommand::Shutdown)
        .await
        .expect("shutdown A");
    assert!(matches!(shut_a, IpcResponse::ShutdownAck));
    task_a.await.expect("task A joined");
    assert!(!state_a.exists());
    assert_eq!(
        hub_a.close_channel_calls.load(Ordering::SeqCst),
        1,
        "default `down` MUST send CloseChannel to Hub"
    );
    assert!(hub_a.channels.lock().expect("ch").is_empty());

    // 4. Daemon `ShutdownLeave` (`down --leave`) stops daemon & removes daemon.json WITHOUT closing Hub channel!
    let hub_b = InMemoryBlindHub::new(NicknamePolicy::Blind);
    let state_b = dir.join("daemon_leave.json");
    let daemon_b = start_daemon_with_transport(
        hub_b.connect_peer(true),
        DaemonStartConfig {
            endpoint: HubEndpointConfig::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
                "localhost",
                TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
                None,
            ),
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 4,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_b.clone(),
            identity_key_path: Some(key_path.clone()),
        },
    )
    .await
    .expect("start daemon B");

    let rep_b = daemon_b.status_report().await;
    assert_eq!(rep_b.identity_mode, "persistent");
    let state_rec_b = read_state_file(&state_b).expect("read state B");
    assert_eq!(state_rec_b.identity_key_path.as_deref(), Some(key_path.as_path()));
    let task_b = tokio::spawn(async move { daemon_b.serve().await.expect("serve B") });

    let shut_b = send_ipc_request(
        state_rec_b.addr,
        &state_rec_b.ipc_token,
        IpcCommand::ShutdownLeave,
    )
    .await
    .expect("shutdown leave B");
    assert!(matches!(shut_b, IpcResponse::ShutdownAck));
    task_b.await.expect("task B joined");
    assert!(!state_b.exists());
    assert_eq!(
        hub_b.close_channel_calls.load(Ordering::SeqCst),
        0,
        "`down --leave` MUST NOT send CloseChannel to Hub"
    );
    assert_eq!(hub_b.channels.lock().expect("ch").len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Faz 13B Security Hardening Tests (ORBX-01, ORBX-02, ORBX-07, ORBX-08, ORBX-09)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn orbx01_hkdf_e2e_psk_rejects_rogue_node_and_blocks_daemon_nickname_shadowing() {
    use crate::identity_store::resolve_hub_pin_bytes;
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, IdentityPublicKey, derive_channel_secrets};

    let dir = temp_test_dir("orbx01_psk_shadow");
    let state_path = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);

    let raw_pw = "Orbinvexa-TopSecret-Channel#2026";
    let hub_pin = resolve_hub_pin_bytes(
        &TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        Some(TEST_HUB_CERT_SHA256),
    );
    let expected_secrets = derive_channel_secrets(raw_pw, &hub_pin).expect("derive secrets");

    // 1. Start daemon with raw password -> Hub MUST receive one-way hub_join_secret (NOT raw password).
    let ctrl_id = Arc::new(IdentityKeyPair::generate());
    let daemon_transport = hub.connect_peer(true);
    let endpoint = HubEndpointConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        "localhost",
        TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        None,
    )
    .with_controller_identity(Arc::clone(&ctrl_id));

    let daemon = start_daemon_with_transport(
        daemon_transport,
        DaemonStartConfig {
            endpoint,
            channel_mode: DaemonChannelMode::Create {
                password: Some(Zeroizing::new(raw_pw.to_string())),
                max_peers: 8,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_path.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon");

    let report = daemon.status_report().await;
    {
        let ch_map = hub.channels.lock().expect("ch lock");
        let ch_slot = ch_map.get(&report.channel_id).expect("channel exists");
        assert_ne!(
            ch_slot.password.as_deref(),
            Some(raw_pw),
            "Hub MUST NEVER see the raw channel password"
        );
        assert_eq!(
            ch_slot.password.as_deref(),
            Some(expected_secrets.hub_join_secret.as_str()),
            "Hub MUST receive domain-separated HKDF hub_join_secret"
        );
    }

    // 2. Direct handshake test: Rogue Node (injected by malicious Hub without e2e_psk) MUST be
    //    rejected by Controller during HandshakeAckV2 verification BEFORE any plaintext ExecRequest!
    let honest_node_id = IdentityKeyPair::generate();
    let rogue_node_id = IdentityKeyPair::generate();
    let ctx_ctrl = HandshakeContext {
        channel_id: report.channel_id.clone(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(1),
        e2e_psk: Some(expected_secrets.e2e_psk.clone()),
    };
    let ctx_rogue_no_psk = HandshakeContext {
        channel_id: report.channel_id.clone(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(2),
        e2e_psk: None, // Malicious Hub does NOT possess e2e_psk!
    };
    let (ctrl_s, rogue_s) = duplex_pair();
    let ctrl_pk = ctrl_id.public_key();
    let rogue_clone = rogue_node_id.clone();
    let rogue_task = tokio::spawn(async move {
        E2eStreamSession::accept_responder_authenticated(
            PeerId::new(1),
            StreamType::Command,
            rogue_s,
            &ctx_rogue_no_psk,
            &rogue_clone,
            ctrl_pk,
        )
        .await
    });
    let ctrl_err = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        ctrl_s,
        &ctx_ctrl,
        &ctrl_id,
        None,
    )
    .await
    .err()
    .expect("Controller MUST reject rogue Node lacking e2e_psk during handshake");
    assert!(
        matches!(
            ctrl_err,
            ClientError::Remote {
                code: ErrorCode::AuthFailed,
                ..
            } | ClientError::Crypto(_)
        ),
        "unexpected error for rogue node without e2e_psk: {ctrl_err:?}"
    );
    assert!(rogue_task.await.expect("rogue task").is_err());

    // 2b. Even if rogue Node ignores HandshakeInitV2 sig verification and replies with a forged
    //     HandshakeAckV2 signed with its own key (still lacking e2e_psk), Controller MUST reject it!
    let (ctrl_s2, mut rogue_raw) = duplex_pair();
    let ch_id_for_rogue = report.channel_id.clone();
    let rogue_forge_task = tokio::spawn(async move {
        use crate::adapters::framing::{read_handshake_frame, write_handshake_frame};
        use crypto::{DhKeyPair, HANDSHAKE_ACK_V2_DOMAIN, build_handshake_ack_v2_transcript};

        let init = read_handshake_frame(&mut rogue_raw.recv)
            .await
            .expect("read init")
            .expect("some init");
        let (init_eph, ctrl_pk_bytes) = match init {
            E2eMsg::HandshakeInitV2 {
                ephemeral_public_key,
                controller_public_key,
                ..
            } => (ephemeral_public_key, controller_public_key),
            other => panic!("expected HandshakeInitV2, got {other:?}"),
        };
        let fake_eph = DhKeyPair::generate();
        let fake_eph_bytes = *fake_eph.public_key().as_bytes();
        let forged_ack_transcript = build_handshake_ack_v2_transcript(
            &ch_id_for_rogue,
            &hub_pin,
            1,
            2,
            StreamType::Command.as_u8(),
            &init_eph,
            &fake_eph_bytes,
            &ctrl_pk_bytes,
            None, // Rogue Node does NOT know e2e_psk!
        );
        let sig = rogue_node_id.sign(HANDSHAKE_ACK_V2_DOMAIN, &forged_ack_transcript);
        write_handshake_frame(
            &mut rogue_raw.send,
            &E2eMsg::HandshakeAckV2 {
                ephemeral_public_key: fake_eph_bytes,
                node_public_key: *rogue_node_id.public_key().as_bytes(),
                signature: sig,
            },
        )
        .await
        .expect("send forged ack");
    });
    let forge_err = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        ctrl_s2,
        &ctx_ctrl,
        &ctrl_id,
        None,
    )
    .await
    .err()
    .expect("Controller MUST reject HandshakeAckV2 signed without e2e_psk");
    assert_eq!(forge_err.error_code(), ErrorCode::CryptoError);
    rogue_forge_task.await.expect("rogue forge task");

    // 3. Daemon nickname anti-shadowing:
    //    Honest Node verifies as "prod-db", disconnects (`PeerDisconnected`), then a DIFFERENT Node
    //    Ed25519 key joins claiming "prod-db" -> Daemon MUST reject with PolicyViolation!
    let invite_raw = report.invite_key.clone().expect("invite key");
    let daemon_task = tokio::spawn(async move { daemon.serve().await.expect("serve") });
    let state = read_state_file(&state_path).expect("read state");

    let honest_transport = hub.connect_peer(false);
    let honest_transport_close = Arc::clone(&honest_transport);
    let invite_a = invite_raw.clone();
    let honest_id_arc = Arc::new(honest_node_id);
    let honest_task = tokio::spawn(async move {
        let decoded = InviteKey::decode(&invite_a).expect("decode");
        let expected_ctrl = IdentityPublicKey::new(decoded.controller_public_key.expect("pk"));
        let mut c = OrbinvexaClient::with_transport(Arc::clone(&honest_transport) as _);
        c.negotiate_capabilities(true).await.expect("caps");
        let h = c
            .join_channel(
                decoded.channel_id.clone(),
                decoded.channel_password.clone(),
                PeerRole::Node,
            )
            .await
            .expect("join honest");
        let ctx = Arc::new(HandshakeContext {
            channel_id: h.channel_id.clone(),
            hub_pin_bytes: hub_pin,
            self_peer_id: h.self_peer_id,
            e2e_psk: h.e2e_psk.clone(),
        });
        while let Ok(Some(inc)) = honest_transport.accept_relay_stream().await {
            let ctx_r = Arc::clone(&ctx);
            let id_r = Arc::clone(&honest_id_arc);
            tokio::spawn(async move {
                if let Ok(mut s) = E2eStreamSession::accept_responder_authenticated(
                    inc.source_peer_id,
                    inc.stream_type,
                    inc.stream,
                    &ctx_r,
                    &id_r,
                    expected_ctrl,
                )
                .await
                {
                    while let Ok(Some(msg)) = s.recv_msg().await {
                        let rep = match msg {
                            E2eMsg::PeerProfile { .. } => E2eMsg::PeerProfile {
                                nickname: "prod-db".to_string(),
                            },
                            E2eMsg::ExecRequest { id, .. } => E2eMsg::ExecResponse {
                                id,
                                stdout: "honest-prod-db".to_string(),
                                stderr: String::new(),
                                exit_code: 0,
                                duration_ms: 1,
                            },
                            _ => break,
                        };
                        if s.send_msg(&rep).await.is_err() {
                            break;
                        }
                    }
                    s.shutdown().await;
                }
            });
        }
    });

    // Confirm honest "prod-db" succeeds and gets pinned in verified_nicknames.
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: Some("prod-db".to_string()),
            wait_secs: 5,
            shell: ShellType::Bash,
            command: "whoami".to_string(),
            expected_node_key: None,
            timeout_secs: None,
        },
    )
    .await
    .expect("exec honest")
    {
        IpcResponse::Exec(res) => assert_eq!(res.stdout, "honest-prod-db"),
        other => panic!("expected honest Exec, got {other:?}"),
    }

    // Disconnect honest node -> emits PeerDisconnected to daemon (verified_nicknames MUST persist!).
    honest_transport_close.close();
    honest_task.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Now a DIFFERENT Node key joins with the same nickname "prod-db" (shadowing attempt!).
    let shadow_node_task =
        spawn_simulated_node(Arc::clone(&hub), &invite_raw, "prod-db", dir.clone());
    tokio::time::sleep(Duration::from_millis(120)).await;

    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: Some("prod-db".to_string()),
            wait_secs: 2,
            shell: ShellType::Bash,
            command: "whoami".to_string(),
            expected_node_key: None,
            timeout_secs: None,
        },
    )
    .await
    .expect("exec shadow check")
    {
        IpcResponse::Error { code, msg } => {
            assert_eq!(
                code,
                ErrorCode::PolicyViolation,
                "shadowing verified nickname with different pubkey MUST fail with PolicyViolation, got: {msg}"
            );
            assert!(msg.contains("shadowing"));
        }
        other => panic!("expected PolicyViolation on nickname shadowing, got {other:?}"),
    }

    shadow_node_task.abort();
    let _ = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown).await;
    daemon_task.await.expect("daemon done");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orbx02_stream_misrouting_rejected_and_hub_visible_enforces_e2e_profile() {
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, IdentityPublicKey};

    let ctrl_id = IdentityKeyPair::generate();
    let node_a_id = IdentityKeyPair::generate();
    let hub_pin = [0x33u8; 32];

    // 1. Stream misrouting: Controller signs HandshakeInitV2 targeting Node B (peer_id=3),
    //    but a malicious Hub forwards the stream to Node A (self_peer_id=2) -> Node A MUST reject!
    let ctx_ctrl_for_b = HandshakeContext {
        channel_id: "ch_route_guard".to_string(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(1),
        e2e_psk: None,
    };
    let ctx_node_a = HandshakeContext {
        channel_id: "ch_route_guard".to_string(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(2), // Node A's real ID != 3!
        e2e_psk: None,
    };

    let (ctrl_s, node_a_s) = duplex_pair();
    let ctrl_pk = ctrl_id.public_key();
    let node_a_clone = node_a_id.clone();
    let node_a_task = tokio::spawn(async move {
        E2eStreamSession::accept_responder_authenticated(
            PeerId::new(1),
            StreamType::Command,
            node_a_s,
            &ctx_node_a,
            &node_a_clone,
            ctrl_pk,
        )
        .await
    });
    let ctrl_res = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(3), // Intended for Node B (peer_id=3), misrouted to Node A (peer_id=2)!
        StreamType::Command,
        ctrl_s,
        &ctx_ctrl_for_b,
        &ctrl_id,
        None,
    )
    .await;
    assert!(ctrl_res.is_err(), "misrouted stream must fail on controller");
    let node_a_err = node_a_task
        .await
        .expect("node_a task")
        .err()
        .expect("Node A MUST reject stream signed for target_peer_id=3");
    assert_eq!(node_a_err.error_code(), ErrorCode::CryptoError);

    // 2. Spoofed initiator_peer_id: Controller is peer_id=1, Hub lies and reports source_peer_id=99 -> rejected!
    let (ctrl_s2, node_a_s2) = duplex_pair();
    let ctx_node_a2 = HandshakeContext {
        channel_id: "ch_route_guard".to_string(),
        hub_pin_bytes: hub_pin,
        self_peer_id: PeerId::new(2),
        e2e_psk: None,
    };
    let node_a_task2 = tokio::spawn(async move {
        E2eStreamSession::accept_responder_authenticated(
            PeerId::new(99), // Spoofed source_peer_id!
            StreamType::Command,
            node_a_s2,
            &ctx_node_a2,
            &node_a_id,
            ctrl_pk,
        )
        .await
    });
    let ctrl_res2 = E2eStreamSession::connect_initiator_authenticated(
        PeerId::new(2),
        StreamType::Command,
        ctrl_s2,
        &ctx_ctrl_for_b,
        &ctrl_id,
        None,
    )
    .await;
    assert!(ctrl_res2.is_err());
    assert_eq!(
        node_a_task2
            .await
            .expect("node_a2 task")
            .err()
            .expect("Node A MUST reject spoofed initiator_peer_id")
            .error_code(),
        ErrorCode::CryptoError
    );

    // 3. HubVisible mode MUST NOT trust Hub's plaintext PeerJoined.nickname; E2E PeerProfile is authoritative.
    let dir = temp_test_dir("orbx02_hub_visible_e2e");
    let state_path = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::HubVisible);
    let daemon_t = hub.connect_peer(true);
    let endpoint = HubEndpointConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        "localhost",
        TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        None,
    )
    .with_strict_blind(false); // explicit --allow-hub-visible

    let daemon = start_daemon_with_transport(
        daemon_t,
        DaemonStartConfig {
            endpoint,
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 4,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_path.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start hub_visible daemon");
    let invite = daemon.status_report().await.invite_key.clone().expect("inv");
    let daemon_task = tokio::spawn(async move { daemon.serve().await.expect("serve") });
    let state = read_state_file(&state_path).expect("state");

    // Node joins advertising Hub-visible nickname "hub-spoofed" to the Hub,
    // while its authenticated E2E PeerProfile returns "real-e2e-name".
    let decoded = InviteKey::decode(&invite).expect("decode");
    let expected_ctrl = IdentityPublicKey::new(decoded.controller_public_key.expect("pk"));
    let node_t = hub.connect_peer(false);
    let node_id = Arc::new(IdentityKeyPair::generate());
    let pin_bytes = crate::identity_store::resolve_hub_pin_bytes(
        &TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        Some(TEST_HUB_CERT_SHA256),
    );
    let node_task = tokio::spawn(async move {
        let mut c = OrbinvexaClient::with_transport(Arc::clone(&node_t) as _);
        c.set_local_nickname(Some("hub-spoofed".to_string()));
        c.negotiate_capabilities(false).await.expect("caps");
        let h = c
            .join_channel(decoded.channel_id.clone(), None, PeerRole::Node)
            .await
            .expect("join");
        let ctx = Arc::new(HandshakeContext {
            channel_id: h.channel_id,
            hub_pin_bytes: pin_bytes,
            self_peer_id: h.self_peer_id,
            e2e_psk: None,
        });
        while let Ok(Some(inc)) = node_t.accept_relay_stream().await {
            let ctx_r = Arc::clone(&ctx);
            let id_r = Arc::clone(&node_id);
            tokio::spawn(async move {
                if let Ok(mut s) = E2eStreamSession::accept_responder_authenticated(
                    inc.source_peer_id,
                    inc.stream_type,
                    inc.stream,
                    &ctx_r,
                    &id_r,
                    expected_ctrl,
                )
                .await
                {
                    while let Ok(Some(msg)) = s.recv_msg().await {
                        let rep = match msg {
                            E2eMsg::PeerProfile { .. } => E2eMsg::PeerProfile {
                                nickname: "real-e2e-name".to_string(),
                            },
                            E2eMsg::ExecRequest { id, .. } => E2eMsg::ExecResponse {
                                id,
                                stdout: "e2e-verified-ok".to_string(),
                                stderr: String::new(),
                                exit_code: 0,
                                duration_ms: 1,
                            },
                            _ => break,
                        };
                        if s.send_msg(&rep).await.is_err() {
                            break;
                        }
                    }
                    s.shutdown().await;
                }
            });
        }
    });

    // Targeting the E2E-verified nickname succeeds; targeting the Hub-spoofed nickname MUST fail!
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: Some("real-e2e-name".to_string()),
            wait_secs: 3,
            shell: ShellType::Bash,
            command: "id".to_string(),
            expected_node_key: None,
            timeout_secs: None,
        },
    )
    .await
    .expect("exec real")
    {
        IpcResponse::Exec(res) => assert_eq!(res.stdout, "e2e-verified-ok"),
        other => panic!("expected E2E-verified Exec, got {other:?}"),
    }

    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: Some("hub-spoofed".to_string()),
            wait_secs: 1,
            shell: ShellType::Bash,
            command: "id".to_string(),
            expected_node_key: None,
            timeout_secs: None,
        },
    )
    .await
    .expect("exec spoofed")
    {
        IpcResponse::Error { code, .. } => assert_eq!(code, ErrorCode::PeerNotFound),
        other => panic!("Hub-spoofed nickname must NOT resolve, got {other:?}"),
    }

    node_task.abort();
    let _ = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown).await;
    daemon_task.await.expect("daemon done");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orbx07_canonical_tls_pin_bytes_and_stable_64bit_sas_across_streams() {
    use crate::identity_store::resolve_hub_pin_bytes;
    use crate::session::HandshakeContext;
    use crypto::IdentityKeyPair;

    // 1. Regardless of --pin-sha256, --pin-blake3, or --insecure, resolve_hub_pin_bytes MUST
    //    return the exact same canonical SHA-256 bytes of the connected leaf certificate!
    let fake_blake3_hex = "9999999999999999999999999999999999999999999999999999999999999999";
    let pin_via_sha256 = resolve_hub_pin_bytes(
        &TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        Some(TEST_HUB_CERT_SHA256),
    );
    let pin_via_blake3 = resolve_hub_pin_bytes(
        &TlsPinMode::Blake3Fingerprint(fake_blake3_hex.to_string()),
        Some(TEST_HUB_CERT_SHA256),
    );
    let pin_via_insecure = resolve_hub_pin_bytes(
        &TlsPinMode::InsecureSkipVerify,
        Some(TEST_HUB_CERT_SHA256),
    );
    assert_eq!(pin_via_sha256, pin_via_blake3);
    assert_eq!(pin_via_sha256, pin_via_insecure);
    assert_ne!(pin_via_sha256, [0u8; 32]);

    // 2. Two separate streams with different ephemeral X25519 keys MUST produce the EXACT SAME
    //    64-bit XXXX-XXXX-XXXX-XXXX SAS, while a different hub_pin_bytes produces a different SAS.
    let ctrl_id = IdentityKeyPair::generate();
    let node_id = IdentityKeyPair::generate();
    let ctrl_pk = ctrl_id.public_key();

    let run_hs = |hub_pin: [u8; 32]| {
        let c_id = ctrl_id.clone();
        let n_id = node_id.clone();
        async move {
            let ctx_c = HandshakeContext {
                channel_id: "ch_sas64".to_string(),
                hub_pin_bytes: hub_pin,
                self_peer_id: PeerId::new(1),
                e2e_psk: None,
            };
            let ctx_n = HandshakeContext {
                channel_id: "ch_sas64".to_string(),
                hub_pin_bytes: hub_pin,
                self_peer_id: PeerId::new(2),
                e2e_psk: None,
            };
            let (cs, ns) = duplex_pair();
            let nt = tokio::spawn(async move {
                E2eStreamSession::accept_responder_authenticated(
                    PeerId::new(1),
                    StreamType::Command,
                    ns,
                    &ctx_n,
                    &n_id,
                    ctrl_pk,
                )
                .await
                .expect("accept")
                .connection_sas()
                .expect("node sas")
                .to_string()
            });
            let c_sess = E2eStreamSession::connect_initiator_authenticated(
                PeerId::new(2),
                StreamType::Command,
                cs,
                &ctx_c,
                &c_id,
                None,
            )
            .await
            .expect("connect");
            let c_sas = c_sess.connection_sas().expect("ctrl sas").to_string();
            let n_sas = nt.await.expect("nt");
            assert_eq!(c_sas, n_sas);
            c_sas
        }
    };

    let sas_stream_1 = run_hs(pin_via_sha256).await;
    let sas_stream_2 = run_hs(pin_via_blake3).await;
    let sas_other_hub = run_hs([0x77u8; 32]).await;

    assert_eq!(sas_stream_1, sas_stream_2, "SAS must remain constant across streams in a session");
    assert_eq!(sas_stream_1.len(), 19);
    assert_eq!(sas_stream_1.split('-').count(), 4);
    assert!(
        sas_stream_1
            .split('-')
            .all(|seg| seg.len() == 4 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    assert_ne!(sas_stream_1, sas_other_hub, "SAS must bind canonical hub_pin_bytes");
}

#[tokio::test]
async fn orbx08_transfer_size_cap_atomic_part_cleanup_and_root_dir_confinement() {
    use crate::transfer::{
        IncomingTransferPolicy, TransferOptions, handle_incoming_transfer_with_options,
        pull_file_over_session_with_options, push_file_over_session_with_options,
        resolve_confined_path,
    };

    let dir = temp_test_dir("orbx08_transfer_hardening");
    let root_dir = dir.join("jail");
    fs::create_dir_all(&root_dir).expect("mkdir jail");
    let outside_file = dir.join("outside_secret.txt");
    fs::write(&outside_file, b"TOP_SECRET").expect("write outside");

    // 1. `--root-dir` confinement rejects `../` and absolute escapes with PolicyViolation!
    let esc_rel = resolve_confined_path(Some(&root_dir), "../outside_secret.txt", false);
    assert!(matches!(esc_rel, Err(ClientError::PolicyViolation(_))));
    let esc_write = resolve_confined_path(Some(&root_dir), "../pwned.txt", true);
    assert!(matches!(esc_write, Err(ClientError::PolicyViolation(_))));
    let esc_abs = resolve_confined_path(
        Some(&root_dir),
        &outside_file.to_string_lossy(),
        false,
    );
    assert!(matches!(esc_abs, Err(ClientError::PolicyViolation(_))));
    let ok_new = resolve_confined_path(Some(&root_dir), "sub/allowed.bin", true)
        .expect("path inside root_dir allowed");
    assert!(ok_new.starts_with(fs::canonicalize(&root_dir).expect("canon")));

    // 2. `max_transfer_bytes` cap rejects oversized PUSH before creating any file on disk!
    let big_src = dir.join("too_big.bin");
    fs::write(&big_src, vec![0x41u8; 8192]).expect("write big_src");
    let rejected_dst = root_dir.join("should_not_exist.bin");

    let (hs, ns) = duplex_pair();
    let root_clone = root_dir.clone();
    let nt = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns)
            .await
            .expect("accept");
        handle_incoming_transfer_with_options(
            &mut s,
            IncomingTransferPolicy {
                chunk_size: 4096,
                max_transfer_bytes: 2048, // 2 KiB cap < 8 KiB file!
                root_dir: Some(root_clone),
            },
        )
        .await
        .expect("handle transfer");
    });
    let mut h_sess = E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs)
        .await
        .expect("connect");
    let push_err = push_file_over_session_with_options(
        &mut h_sess,
        &big_src,
        "should_not_exist.bin".to_string(),
        TransferOptions::default(),
    )
    .await
    .err()
    .expect("push exceeding max_transfer_bytes MUST be rejected");
    assert_eq!(push_err.error_code(), ErrorCode::PayloadTooLarge);
    nt.await.expect("nt");
    assert!(!rejected_dst.exists(), "oversized file must not be written to disk");

    // 3. Pull-side `max_transfer_bytes` cap also rejects before touching disk!
    let pull_src = root_dir.join("pull_big.bin");
    fs::write(&pull_src, vec![0x42u8; 4096]).expect("write pull_src");
    let pull_dst = dir.join("pull_rejected.bin");
    let (hs_p, ns_p) = duplex_pair();
    let root_clone_p = root_dir.clone();
    let nt_p = tokio::spawn(async move {
        let mut s =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns_p)
                .await
                .expect("accept");
        let _ = handle_incoming_transfer_with_options(
            &mut s,
            IncomingTransferPolicy {
                chunk_size: 4096,
                max_transfer_bytes: 16 * 1024,
                root_dir: Some(root_clone_p),
            },
        )
        .await;
    });
    let mut h_sess_p =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs_p)
            .await
            .expect("connect");
    let pull_err = pull_file_over_session_with_options(
        &mut h_sess_p,
        "pull_big.bin".to_string(),
        &pull_dst,
        TransferOptions {
            chunk_size: 4096,
            allow_compression: true,
            max_transfer_bytes: 1024, // 1 KiB cap < 4 KiB file!
        },
    )
    .await
    .err()
    .expect("pull exceeding max_transfer_bytes MUST be rejected");
    assert_eq!(pull_err.error_code(), ErrorCode::PayloadTooLarge);
    nt_p.await.expect("nt_p");
    assert!(!pull_dst.exists());

    // 4. BLAKE3 integrity mismatch MUST delete `.orbx.part` and leave zero corrupt file on disk!
    let corrupt_dst = root_dir.join("corrupt_target.bin");
    let (hs_c, ns_c) = duplex_pair();
    let root_clone_c = root_dir.clone();
    let nt_c = tokio::spawn(async move {
        let mut s =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::FileTransfer, ns_c)
                .await
                .expect("accept");
        handle_incoming_transfer_with_options(
            &mut s,
            IncomingTransferPolicy {
                chunk_size: 4096,
                max_transfer_bytes: 1024 * 1024,
                root_dir: Some(root_clone_c),
            },
        )
        .await
        .expect("handle corrupt push");
    });
    let mut h_sess_c =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::FileTransfer, hs_c)
            .await
            .expect("connect");
    // Send valid FilePushInit with a WRONG BLAKE3 hash, then send payload bytes.
    h_sess_c
        .send_msg(&E2eMsg::FilePushInit {
            path: "corrupt_target.bin".to_string(),
            total_size: 16,
            blake3_hash: [0xFFu8; 32],
        })
        .await
        .expect("send init");
    let _ack1 = h_sess_c.recv_msg().await.expect("ack1");
    h_sess_c
        .send_msg(&E2eMsg::FileChunk {
            seq: 0,
            data: vec![0x11u8; 16],
        })
        .await
        .expect("send chunk");
    match h_sess_c.recv_msg().await.expect("final ack") {
        Some(E2eMsg::FileAck { verified: false, .. }) => {}
        other => panic!("expected verified=false FileAck, got {other:?}"),
    }
    nt_c.await.expect("nt_c");

    assert!(
        !corrupt_dst.exists(),
        "corrupt transfer MUST NOT create target file"
    );
    let remaining_parts: Vec<_> = fs::read_dir(&root_dir)
        .expect("read_dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".orbx.part"))
        .collect();
    assert!(
        remaining_parts.is_empty(),
        "BLAKE3 failure MUST leave zero `.orbx.part` residue, found: {remaining_parts:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orbx09_ipc_preauth_rejects_oversized_frame_without_large_allocation() {
    use crate::daemon::{MAX_IPC_PREAUTH_FRAME_BYTES, read_ipc_frame_with_limit};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let dir = temp_test_dir("orbx09_ipc_preauth");
    let state_path = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);

    let daemon = start_daemon_with_transport(
        hub.connect_peer(true),
        DaemonStartConfig {
            endpoint: HubEndpointConfig::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
                "localhost",
                TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
                None,
            ),
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 4,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_path.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon");

    let daemon_task = tokio::spawn(async move { daemon.serve().await.expect("serve") });
    let state = read_state_file(&state_path).expect("read state");

    // Unauthorized local client advertises a 4 MiB frame length (> 256 B pre-auth cap) WITHOUT
    // even sending 4 MiB of data — daemon MUST reject immediately before allocating 4 MiB!
    let mut raw_conn = TcpStream::connect(state.addr).await.expect("connect");
    let oversized_len = (4 * 1024 * 1024u32).max((MAX_IPC_PREAUTH_FRAME_BYTES as u32) + 1);
    raw_conn
        .write_all(&oversized_len.to_be_bytes())
        .await
        .expect("write oversized length header");
    raw_conn.flush().await.expect("flush");

    let reply = tokio::time::timeout(
        Duration::from_secs(2),
        read_ipc_frame_with_limit::<_, IpcResponse>(&mut raw_conn, 4096),
    )
    .await
    .expect("daemon must reject oversized pre-auth frame immediately without blocking for 4 MiB")
    .expect("read reply")
    .expect("some error reply");

    match reply {
        IpcResponse::Error { code, msg } => {
            assert_eq!(code, ErrorCode::AuthFailed);
            assert!(msg.contains("oversized") || msg.contains("pre-auth"));
        }
        other => panic!("expected AuthFailed for oversized pre-auth frame, got {other:?}"),
    }

    // Legitimate authenticated Ping still succeeds cleanly afterwards.
    let ping = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Ping)
        .await
        .expect("legit ping");
    assert!(matches!(ping, IpcResponse::Pong));

    let _ = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown).await;
    daemon_task.await.expect("daemon done");
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Faz 13C Security Hardening Tests (ORBX-12 & ORBX-13)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn orbx12_daemon_ipc_expected_node_key_accepts_match_and_rejects_mismatch() {
    use crate::identity_store::resolve_hub_pin_bytes;
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, IdentityPublicKey};
    use std::sync::atomic::AtomicUsize;

    let dir = temp_test_dir("orbx12_ipc_node_pin");
    let state_path = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);

    let ctrl_id = Arc::new(IdentityKeyPair::generate());
    let honest_node_id = Arc::new(IdentityKeyPair::generate());
    let wrong_node_id = IdentityKeyPair::generate();
    let hub_pin = resolve_hub_pin_bytes(
        &TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        Some(TEST_HUB_CERT_SHA256),
    );

    let daemon = start_daemon_with_transport(
        hub.connect_peer(true),
        DaemonStartConfig {
            endpoint: HubEndpointConfig::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
                "localhost",
                TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
                None,
            )
            .with_controller_identity(Arc::clone(&ctrl_id)),
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 4,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_path.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon");

    let invite_raw = daemon.status_report().await.invite_key.clone().expect("invite");
    let daemon_task = tokio::spawn(async move { daemon.serve().await.expect("serve") });
    let state = read_state_file(&state_path).expect("read state");

    let exec_received = Arc::new(AtomicUsize::new(0));
    let exec_received_node = Arc::clone(&exec_received);
    let honest_node_pk = honest_node_id.public_key();
    let wrong_node_pk = wrong_node_id.public_key();

    let node_transport = hub.connect_peer(false);
    let node_id_clone = Arc::clone(&honest_node_id);
    let node_task = tokio::spawn(async move {
        let decoded = InviteKey::decode(&invite_raw).expect("decode invite");
        let expected_ctrl = IdentityPublicKey::new(decoded.controller_public_key.expect("ctrl pk"));
        let mut c = OrbinvexaClient::with_transport(Arc::clone(&node_transport) as _);
        c.negotiate_capabilities(true).await.expect("caps");
        let h = c
            .join_channel(decoded.channel_id.clone(), None, PeerRole::Node)
            .await
            .expect("node join");
        let ctx = Arc::new(HandshakeContext {
            channel_id: h.channel_id,
            hub_pin_bytes: hub_pin,
            self_peer_id: h.self_peer_id,
            e2e_psk: None,
        });
        while let Ok(Some(inc)) = node_transport.accept_relay_stream().await {
            let ctx_r = Arc::clone(&ctx);
            let id_r = Arc::clone(&node_id_clone);
            let exec_ctr = Arc::clone(&exec_received_node);
            tokio::spawn(async move {
                if let Ok(mut s) = E2eStreamSession::accept_responder_authenticated(
                    inc.source_peer_id,
                    inc.stream_type,
                    inc.stream,
                    &ctx_r,
                    &id_r,
                    expected_ctrl,
                )
                .await
                {
                    while let Ok(Some(msg)) = s.recv_msg().await {
                        let rep = match msg {
                            E2eMsg::PeerProfile { .. } => E2eMsg::PeerProfile {
                                nickname: "pinned-node".to_string(),
                            },
                            E2eMsg::ExecRequest { id, .. } => {
                                exec_ctr.fetch_add(1, Ordering::SeqCst);
                                E2eMsg::ExecResponse {
                                    id,
                                    stdout: "pinned-node-ok".to_string(),
                                    stderr: String::new(),
                                    exit_code: 0,
                                    duration_ms: 1,
                                }
                            }
                            _ => break,
                        };
                        if s.send_msg(&rep).await.is_err() {
                            break;
                        }
                    }
                    s.shutdown().await;
                }
            });
        }
    });

    // Wait briefly so the Node joins the channel.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Mismatched `expected_node_key` MUST be rejected with PolicyViolation BEFORE sending any ExecRequest!
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: None,
            wait_secs: 3,
            shell: ShellType::Bash,
            command: "echo should-not-run".to_string(),
            expected_node_key: Some(*wrong_node_pk.as_bytes()),
            timeout_secs: None,
        },
    )
    .await
    .expect("ipc mismatch")
    {
        IpcResponse::Error { code, .. } => assert_eq!(
            code,
            ErrorCode::PolicyViolation,
            "mismatched --node-pubkey over daemon IPC must fail with PolicyViolation"
        ),
        other => panic!("expected PolicyViolation on mismatched node_pubkey, got {other:?}"),
    }
    assert_eq!(
        exec_received.load(Ordering::SeqCst),
        0,
        "plaintext ExecRequest MUST NOT be sent when --node-pubkey mismatches"
    );

    // 2. Matching `expected_node_key` MUST be accepted cleanly.
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: None,
            wait_secs: 3,
            shell: ShellType::Bash,
            command: "echo allowed".to_string(),
            expected_node_key: Some(*honest_node_pk.as_bytes()),
            timeout_secs: None,
        },
    )
    .await
    .expect("ipc match")
    {
        IpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "pinned-node-ok");
        }
        other => panic!("expected Exec success on matching node_pubkey, got {other:?}"),
    }
    assert_eq!(exec_received.load(Ordering::SeqCst), 1);

    // 3. Subsequent mismatched `expected_node_key` (even with cached registry key) MUST still reject with PolicyViolation!
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: None,
            wait_secs: 3,
            shell: ShellType::Bash,
            command: "echo blocked-again".to_string(),
            expected_node_key: Some(*wrong_node_pk.as_bytes()),
            timeout_secs: None,
        },
    )
    .await
    .expect("ipc mismatch cached")
    {
        IpcResponse::Error { code, .. } => assert_eq!(code, ErrorCode::PolicyViolation),
        other => panic!("expected PolicyViolation on cached mismatch, got {other:?}"),
    }
    assert_eq!(exec_received.load(Ordering::SeqCst), 1);

    node_task.abort();
    let _ = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown).await;
    daemon_task.await.expect("daemon done");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orbx13_peer_nickname_length_control_and_verified_table_cap_enforced() {
    use crate::client::{MAX_PEER_NICKNAME_LEN, MAX_VERIFIED_NICKNAMES, validate_peer_nickname};
    use crate::daemon::engine::PeerRegistryState;
    use crypto::IdentityPublicKey;

    // 1. Nickname length boundary (<= 64 accepted, > 64 rejected) and control character rejection.
    let exact_64 = "a".repeat(MAX_PEER_NICKNAME_LEN);
    assert_eq!(
        validate_peer_nickname(&exact_64).expect("64-byte nickname allowed"),
        Some(exact_64)
    );
    let over_64 = "a".repeat(MAX_PEER_NICKNAME_LEN + 1);
    assert!(matches!(
        validate_peer_nickname(&over_64),
        Err(ClientError::PolicyViolation(_))
    ));
    assert!(matches!(
        validate_peer_nickname("bad\nnewline"),
        Err(ClientError::PolicyViolation(_))
    ));
    assert!(matches!(
        validate_peer_nickname("bad\0nul"),
        Err(ClientError::PolicyViolation(_))
    ));
    assert_eq!(validate_peer_nickname("   ").expect("whitespace -> None"), None);

    // 2. End-to-end `OrbinvexaClient::query_peer_profile` rejects > 64 char PeerProfile.nickname with PolicyViolation.
    let (client_stream, node_stream) = duplex_pair();
    let hub_mock = MockTransport::new(vec![]);
    hub_mock.push_relay_stream(client_stream).await;
    let mut client = OrbinvexaClient::with_transport(hub_mock);
    client.set_legacy_unpinned_handshake(true);

    let fake_node = tokio::spawn(async move {
        let mut s = E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
            .await
            .expect("accept");
        let _req = s.recv_msg().await.expect("recv profile");
        s.send_msg(&E2eMsg::PeerProfile {
            nickname: "z".repeat(MAX_PEER_NICKNAME_LEN + 1),
        })
        .await
        .expect("send oversized profile");
        s.shutdown().await;
    });

    let prof_err = client
        .query_peer_profile(PeerId::new(2))
        .await
        .err()
        .expect("oversized E2E PeerProfile.nickname MUST be rejected");
    assert_eq!(prof_err.error_code(), ErrorCode::PolicyViolation);
    fake_node.await.expect("fake node");

    // 3. Daemon `PeerRegistryState` enforces hard `MAX_VERIFIED_NICKNAMES` (4096) cap on both maps.
    let mut reg = PeerRegistryState::default();
    let pk_a = IdentityPublicKey::new([0x11u8; 32]);
    let pk_b = IdentityPublicKey::new([0x22u8; 32]);

    for i in 0..MAX_VERIFIED_NICKNAMES {
        let nick = format!("node-{i}");
        let res = reg.record_verified_nickname(PeerId::new((i + 1) as u32), &nick, pk_a);
        assert!(res.is_ok(), "entry {i} within cap must succeed");
    }
    assert_eq!(reg.verified_nicknames_len(), MAX_VERIFIED_NICKNAMES);

    // 4097th unique nickname MUST be rejected with PolicyViolation without growing the map!
    let cap_err = reg
        .record_verified_nickname(
            PeerId::new((MAX_VERIFIED_NICKNAMES + 1) as u32),
            "node-overflow",
            pk_a,
        )
        .err()
        .expect("exceeding MAX_VERIFIED_NICKNAMES must fail");
    assert_eq!(cap_err.error_code(), ErrorCode::PolicyViolation);
    assert_eq!(reg.verified_nicknames_len(), MAX_VERIFIED_NICKNAMES);

    // Oversized nickname directly into PeerRegistryState is also rejected with PolicyViolation.
    let len_err = reg
        .record_verified_nickname(PeerId::new(9999), &"x".repeat(MAX_PEER_NICKNAME_LEN + 1), pk_a)
        .err()
        .expect("oversized nickname in registry must fail");
    assert_eq!(len_err.error_code(), ErrorCode::PolicyViolation);

    // Shadowing violations map is also strictly capped at MAX_VERIFIED_NICKNAMES (4096).
    for i in 0..MAX_VERIFIED_NICKNAMES {
        let nick = format!("node-{i}");
        let err = reg
            .record_verified_nickname(PeerId::new(100_000 + i as u32), &nick, pk_b)
            .err()
            .expect("shadowing must fail");
        assert_eq!(err.error_code(), ErrorCode::PolicyViolation);
    }
    assert_eq!(reg.shadowing_violations_len(), MAX_VERIFIED_NICKNAMES);
}

#[tokio::test]
async fn client_exec_skips_incoming_heartbeats_sends_client_heartbeats_and_returns_response() {
    let (host_stream, node_stream) = duplex_pair();
    let transport = MockTransport::new(vec![ControlMsg::ServerCapabilities {
        protocol_version: PROTOCOL_VERSION,
        nickname_policy: NicknamePolicy::Blind,
        idle_session_timeout_secs: None,
        evict_idle_under_pressure: true,
    }]);
    transport.push_relay_stream(host_stream).await;

    let mut client = OrbinvexaClient::with_transport(Arc::clone(&transport) as _);
    client.set_legacy_unpinned_handshake(true);
    client.set_exec_heartbeat_interval(Duration::from_millis(50));
    client.negotiate_capabilities(true).await.expect("caps");

    let node_task = tokio::spawn(async move {
        let mut node =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
                .await
                .expect("node accept");

        // 1. Receive ExecRequest with explicit timeout_secs.
        let req_id = match node.recv_msg().await.expect("recv req").expect("some req") {
            E2eMsg::ExecRequest {
                id,
                command,
                timeout_secs,
                ..
            } => {
                assert_eq!(command, "long-job");
                assert_eq!(timeout_secs, Some(120));
                id
            }
            other => panic!("expected ExecRequest, got {other:?}"),
        };

        // 2. Interleave multiple Node->Client ExecHeartbeats while also observing Client->Node heartbeats.
        let mut client_heartbeats = 0usize;
        for _ in 0..3 {
            node.send_msg(&E2eMsg::ExecHeartbeat { id: req_id })
                .await
                .expect("send node heartbeat");
            tokio::time::sleep(Duration::from_millis(75)).await;
            while let Ok(Ok(Some(msg))) =
                tokio::time::timeout(Duration::from_millis(10), node.recv_msg()).await
            {
                assert!(
                    matches!(msg, E2eMsg::ExecHeartbeat { id } if id == req_id),
                    "expected client ExecHeartbeat, got {msg:?}"
                );
                client_heartbeats += 1;
            }
        }
        assert!(
            client_heartbeats >= 2,
            "expected >= 2 client->node heartbeats during long exec, saw {client_heartbeats}"
        );

        // 3. Deliver final ExecResponse.
        node.send_msg(&E2eMsg::ExecResponse {
            id: req_id,
            stdout: "long-job-complete\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
            duration_ms: 250,
        })
        .await
        .expect("send exec response");

        // 4. Subsequent request on the same reused Command session must still work cleanly
        //    (ignoring any stray in-flight ExecHeartbeat from the client).
        loop {
            match node.recv_msg().await.expect("recv next").expect("some next") {
                E2eMsg::ExecHeartbeat { .. } => continue,
                E2eMsg::FsListRequest { id, path } => {
                    assert_eq!(path, "/verify-reuse");
                    node.send_msg(&E2eMsg::FsListResponse {
                        id,
                        entries: vec![],
                    })
                    .await
                    .expect("send fs_ls response");
                    break;
                }
                other => panic!("expected FsListRequest on reused session, got {other:?}"),
            }
        }
    });

    let res = client
        .exec_with_timeout(
            PeerId::new(2),
            ShellType::Bash,
            "long-job".to_string(),
            Some(120),
        )
        .await
        .expect("exec must skip heartbeats and succeed");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "long-job-complete\n");

    let entries = client
        .fs_ls(PeerId::new(2), "/verify-reuse".to_string())
        .await
        .expect("reused command session must remain synchronized");
    assert!(entries.is_empty());

    node_task.await.expect("node task ok");
}

#[tokio::test]
async fn daemon_exec_skips_heartbeats_and_propagates_timeout_secs() {
    use crate::identity_store::resolve_hub_pin_bytes;
    use crate::session::HandshakeContext;
    use crypto::{IdentityKeyPair, IdentityPublicKey};

    let dir = temp_test_dir("daemon_exec_hb");
    let state_file = dir.join("daemon.json");
    let hub = InMemoryBlindHub::new(NicknamePolicy::Blind);

    let ctrl_kp = Arc::new(IdentityKeyPair::generate());
    let host_transport = hub.connect_peer(true);
    let endpoint = HubEndpointConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        "localhost",
        TlsPinMode::Sha256Fingerprint(TEST_HUB_CERT_SHA256.to_string()),
        None,
    )
    .with_controller_identity(Arc::clone(&ctrl_kp));

    let daemon = start_daemon_with_transport(
        Arc::clone(&host_transport) as _,
        DaemonStartConfig {
            endpoint,
            channel_mode: DaemonChannelMode::Create {
                password: None,
                max_peers: 4,
                chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE as u32,
                requested_ttl_secs: None,
            },
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            state_file: state_file.clone(),
            identity_key_path: None,
        },
    )
    .await
    .expect("start daemon");

    let report = daemon.status_report().await;
    let invite_raw = report.invite_key.clone().expect("invite key");
    let decoded = InviteKey::decode(&invite_raw).expect("decode invite");
    let expected_ctrl_pk = IdentityPublicKey::new(decoded.controller_public_key.expect("ctrl pk"));
    let hub_pin_bytes =
        resolve_hub_pin_bytes(&TlsPinMode::Sha256Fingerprint(decoded.pin.clone()), None);
    let node_kp = Arc::new(IdentityKeyPair::generate());

    let daemon_task = tokio::spawn(async move { daemon.serve().await });

    // Spawn a node that emits 3 ExecHeartbeats before responding and asserts timeout_secs == Some(45).
    let node_transport = hub.connect_peer(false);
    let node_task = tokio::spawn(async move {
        let mut nc = OrbinvexaClient::with_transport(Arc::clone(&node_transport) as _);
        nc.set_local_nickname(Some("hb-node".to_string()));
        nc.negotiate_capabilities(true).await.expect("caps");
        let h = nc
            .join_channel(decoded.channel_id.clone(), None, PeerRole::Node)
            .await
            .expect("join");
        let ctx = Arc::new(HandshakeContext {
            channel_id: decoded.channel_id.clone(),
            hub_pin_bytes,
            self_peer_id: h.self_peer_id,
            e2e_psk: h.e2e_psk.clone(),
        });
        while let Ok(Some(incoming)) = node_transport.accept_relay_stream().await {
            let ctx_ref = Arc::clone(&ctx);
            let kp_ref = Arc::clone(&node_kp);
            tokio::spawn(async move {
                let mut sess = E2eStreamSession::accept_responder_authenticated(
                    incoming.source_peer_id,
                    incoming.stream_type,
                    incoming.stream,
                    &ctx_ref,
                    &kp_ref,
                    expected_ctrl_pk,
                )
                .await
                .expect("accept");
                while let Ok(Some(msg)) = sess.recv_msg().await {
                    match msg {
                        E2eMsg::PeerProfile { .. } => {
                            let _ = sess
                                .send_msg(&E2eMsg::PeerProfile {
                                    nickname: "hb-node".to_string(),
                                })
                                .await;
                        }
                        E2eMsg::ExecRequest {
                            id,
                            timeout_secs,
                            command,
                            ..
                        } => {
                            assert_eq!(timeout_secs, Some(45));
                            for _ in 0..3 {
                                let _ = sess.send_msg(&E2eMsg::ExecHeartbeat { id }).await;
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                            let _ = sess
                                .send_msg(&E2eMsg::ExecResponse {
                                    id,
                                    stdout: format!("daemon-hb-ok:{command}"),
                                    stderr: String::new(),
                                    exit_code: 0,
                                    duration_ms: 60,
                                })
                                .await;
                        }
                        _ => {}
                    }
                }
                sess.shutdown().await;
            });
        }
    });

    let state = read_state_file(&state_file).expect("read daemon state");
    match send_ipc_request(
        state.addr,
        &state.ipc_token,
        IpcCommand::Exec {
            peer: None,
            node: Some("hb-node".to_string()),
            wait_secs: 5,
            shell: ShellType::Bash,
            command: "build".to_string(),
            expected_node_key: None,
            timeout_secs: Some(45),
        },
    )
    .await
    .expect("ipc exec with heartbeats")
    {
        IpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "daemon-hb-ok:build");
        }
        other => panic!("expected Exec response after heartbeats, got {other:?}"),
    }

    let _ = send_ipc_request(state.addr, &state.ipc_token, IpcCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), daemon_task).await;
    node_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn relay_header_timeout_rejects_partial_bytes_without_blocking() {
    use tokio::io::AsyncWriteExt;

    use crate::adapters::framing::write_relay_header;
    use crate::adapters::hub_relay::{RELAY_HEADER_TIMEOUT, read_relay_header_with_timeout};

    assert_eq!(RELAY_HEADER_TIMEOUT, Duration::from_secs(5));

    // Partial headers of 1..=4 bytes from a stalled/compromised Hub must time out promptly.
    for partial_len in 1..=4usize {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&[0x00, 0x00, 0x00, 0x01][..partial_len])
            .await
            .expect("write partial relay header");

        let started = std::time::Instant::now();
        let res = read_relay_header_with_timeout(&mut reader, Duration::from_millis(60)).await;
        let elapsed = started.elapsed();

        assert!(
            matches!(res, Err(ClientError::Timeout)),
            "expected ClientError::Timeout for {partial_len}-byte partial relay header, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "partial relay header ({partial_len}B) blocked too long: {elapsed:?}"
        );
        drop(writer);
    }

    // A complete 5-byte relay header arriving before the deadline succeeds normally.
    let (mut writer, mut reader) = tokio::io::duplex(64);
    write_relay_header(&mut writer, PeerId::new(7), StreamType::Command)
        .await
        .expect("write full relay header");
    let (peer_id, stream_type) =
        read_relay_header_with_timeout(&mut reader, Duration::from_millis(200))
            .await
            .expect("complete header should succeed");
    assert_eq!(peer_id, PeerId::new(7));
    assert_eq!(stream_type, StreamType::Command);
}
