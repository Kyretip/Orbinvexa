//! Persistent QUIC multiplexer engine and local Loopback IPC server (`OrbinvexaDaemon`).
//!
//! Keeps a single authenticated QUIC connection + Hub channel alive in the background
//! and multiplexes concurrent CLI requests across isolated QUIC + 1-RTT Double Ratchet
//! streams with zero TLS/Argon2id/JoinChannel overhead and zero shared ratchet lock contention.

use crypto::{IdentityKeyPair, IdentityPublicKey};
use proto::{
    ControlMsg, E2eMsg, ErrorCode, FsEntry, InviteKey, NicknamePolicy, PeerId, PeerRole, PinKind,
    ShellType, StreamType,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, RwLock, Semaphore, watch};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

pub use crate::client::MAX_VERIFIED_NICKNAMES;
use crate::client::{OrbinvexaClient, validate_peer_nickname};
use crate::daemon::domain::{
    ConnectedNodeInfo, DaemonStateFile, DaemonStatusReport, IpcAuthToken, IpcCommand, IpcPreAuth,
    IpcResponse,
};
use crate::daemon::ipc::{
    IPC_PREAUTH_TIMEOUT, MAX_IPC_PREAUTH_FRAME_BYTES, bind_loopback_listener, read_ipc_frame,
    read_ipc_frame_with_limit, write_ipc_frame,
};
use crate::daemon::state::{read_state_file, remove_state_file, write_state_file};
use crate::domain::{
    ChannelHandle, DEFAULT_TRANSFER_CHUNK_SIZE, ExecResult, HubEndpointConfig, TlsPinMode,
    TransferReport,
};
use crate::error::ClientError;
use crate::identity_store::resolve_hub_pin_bytes;
use crate::ports::TransportPort;
use crate::session::{E2eStreamSession, EXEC_HEARTBEAT_INTERVAL, HandshakeContext};
use crate::transfer::{
    TransferOptions, pull_file_over_session_with_options, push_file_over_session_with_options,
};

/// Hard cap on concurrent local IPC connections accepted by `RunningDaemon::serve` (`ORBX-09`).
pub const MAX_CONCURRENT_IPC_CONNS: usize = 32;

/// Channel initialization strategy when bringing up the persistent daemon (`orbinvexa up`).
#[derive(Clone)]
pub enum DaemonChannelMode {
    /// Allocate a brand-new Hub channel (`orbinvexa up --create-channel`).
    Create {
        password: Option<Zeroizing<String>>,
        max_peers: u16,
        chunk_size: u32,
        /// Optional requested channel TTL in seconds (`--session-ttl`), clamped by Hub `max_channel_ttl_secs`.
        requested_ttl_secs: Option<u64>,
    },
    /// Join an existing Hub channel (`orbinvexa up --key ...` or `--channel ...`).
    Join {
        channel_id: String,
        password: Option<Zeroizing<String>>,
    },
}

/// Complete configuration for starting an [`OrbinvexaDaemon`] instance.
#[derive(Clone)]
pub struct DaemonStartConfig {
    pub endpoint: HubEndpointConfig,
    pub channel_mode: DaemonChannelMode,
    pub chunk_size: usize,
    pub state_file: PathBuf,
    /// Present only when a persistent on-disk `controller_identity.key` is used (`--persist-identity` / `--identity-key`).
    /// `None` indicates RAM-only ephemeral identity (Phase 12 default).
    pub identity_key_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct TrackedNode {
    peer_id: PeerId,
    nickname: Option<String>,
    join_order: u64,
    node_public_key: Option<IdentityPublicKey>,
    sas: Option<String>,
}

#[derive(Default)]
pub(crate) struct PeerRegistryState {
    nodes: HashMap<PeerId, TrackedNode>,
    probing: HashSet<PeerId>,
    /// Session-lifetime verified `nickname -> IdentityPublicKey` lock (`ORBX-01`, capped at `MAX_VERIFIED_NICKNAMES` — `ORBX-13`).
    /// Never cleared on `PeerDisconnected` so a rogue peer cannot shadow a verified nickname.
    verified_nicknames: HashMap<String, IdentityPublicKey>,
    /// Recorded nickname shadowing violations rejected during E2E `PeerProfile` verification (capped at `MAX_VERIFIED_NICKNAMES` — `ORBX-13`).
    shadowing_violations: HashMap<String, String>,
    next_join_order: u64,
}

impl PeerRegistryState {
    /// Validates and records a verified E2E `PeerProfile.nickname -> IdentityPublicKey` mapping,
    /// enforcing `MAX_PEER_NICKNAME_LEN` (`64`), control-char rules, anti-shadowing (`ORBX-01`),
    /// and the hard `MAX_VERIFIED_NICKNAMES` (`4096`) table cap on both maps (`ORBX-13`).
    pub(crate) fn record_verified_nickname(
        &mut self,
        peer_id: PeerId,
        raw_nick: &str,
        node_pk: IdentityPublicKey,
    ) -> Result<Option<String>, ClientError> {
        let Some(nick) = validate_peer_nickname(raw_nick)? else {
            return Ok(None);
        };

        if let Some(pinned_pk) = self.verified_nicknames.get(&nick)
            && !bool::from(pinned_pk.as_bytes().ct_eq(node_pk.as_bytes()))
        {
            let violation = format!(
                "nickname shadowing detected: peer {peer_id} claimed verified nickname '{nick}' with a different Node Ed25519 identity key"
            );
            self.nodes.remove(&peer_id);
            if !self.shadowing_violations.contains_key(&nick)
                && self.shadowing_violations.len() >= MAX_VERIFIED_NICKNAMES
            {
                return Err(ClientError::PolicyViolation(format!(
                    "daemon shadowing_violations table capacity ({MAX_VERIFIED_NICKNAMES}) reached"
                )));
            }
            self.shadowing_violations.insert(nick, violation.clone());
            return Err(ClientError::PolicyViolation(violation));
        }

        if !self.verified_nicknames.contains_key(&nick)
            && self.verified_nicknames.len() >= MAX_VERIFIED_NICKNAMES
        {
            return Err(ClientError::PolicyViolation(format!(
                "daemon verified_nicknames table capacity ({MAX_VERIFIED_NICKNAMES}) reached"
            )));
        }

        self.verified_nicknames
            .entry(nick.clone())
            .or_insert(node_pk);
        self.shadowing_violations.remove(&nick);
        if let Some(node) = self.nodes.get_mut(&peer_id) {
            node.nickname = Some(nick.clone());
        }
        Ok(Some(nick))
    }

    #[cfg(test)]
    pub(crate) fn verified_nicknames_len(&self) -> usize {
        self.verified_nicknames.len()
    }

    #[cfg(test)]
    pub(crate) fn shadowing_violations_len(&self) -> usize {
        self.shadowing_violations.len()
    }
}

/// Shared state across concurrent IPC request handlers and the Stream 0 control listener.
struct DaemonShared {
    pid: u32,
    ipc_addr: SocketAddr,
    ipc_token: IpcAuthToken,
    hub_display: String,
    channel_id: String,
    self_peer_id: PeerId,
    nickname_policy: NicknamePolicy,
    idle_session_timeout_secs: Option<u64>,
    evict_idle_under_pressure: bool,
    local_nickname: Option<String>,
    default_chunk_size: usize,
    max_transfer_bytes: u64,
    controller_identity: Arc<IdentityKeyPair>,
    expected_node_key: Option<IdentityPublicKey>,
    hub_pin_bytes: [u8; 32],
    channel_e2e_psk: Option<Zeroizing<[u8; 32]>>,
    started_at_ms: u64,
    started_instant: Instant,
    invite_key: Option<Zeroizing<String>>,
    owner_token: Option<Zeroizing<[u8; 32]>>,
    session_ttl_secs: Option<u64>,
    identity_mode: String,
    state_file: PathBuf,
    transport: Arc<dyn TransportPort>,
    registry: RwLock<PeerRegistryState>,
    peer_notify: Notify,
    channel_closed_notify: Notify,
    close_channel_on_shutdown: AtomicBool,
    next_req_id: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

/// Running handle for an active [`OrbinvexaDaemon`], usable both in foreground/CLI and unit tests.
pub struct RunningDaemon {
    shared: Arc<DaemonShared>,
    listener: TcpListener,
    shutdown_rx: watch::Receiver<bool>,
}

impl RunningDaemon {
    /// Returns an immediate [`DaemonStatusReport`] snapshot.
    pub async fn status_report(&self) -> DaemonStatusReport {
        build_status_report(&self.shared).await
    }

    /// Returns the bound loopback IPC address (`127.0.0.1:<port>`).
    #[inline]
    pub fn ipc_addr(&self) -> SocketAddr {
        self.shared.ipc_addr
    }

    /// Triggers graceful daemon shutdown from outside (e.g. Ctrl-C, SIGTERM, or test harness),
    /// closing the owned Hub channel by default.
    pub fn request_shutdown(&self) {
        self.shared
            .close_channel_on_shutdown
            .store(true, Ordering::Release);
        let _ = self.shared.shutdown_tx.send(true);
    }

    /// Triggers daemon shutdown while leaving the Hub channel open (`--leave`).
    pub fn request_shutdown_leave(&self) {
        self.shared
            .close_channel_on_shutdown
            .store(false, Ordering::Release);
        let _ = self.shared.shutdown_tx.send(true);
    }

    /// Runs the persistent daemon accept + control multiplexing loop until shutdown.
    pub async fn serve(mut self) -> Result<(), ClientError> {
        let shared = Arc::clone(&self.shared);

        // Kick off initial E2E PeerProfile probes for ALL pre-existing Node peers (even under
        // HubVisible — ORBX-02: never trust Hub-reported plaintext nicknames).
        {
            let initial_nodes: Vec<PeerId> = {
                let guard = shared.registry.read().await;
                guard.nodes.keys().copied().collect()
            };
            for pid in initial_nodes {
                spawn_e2e_profile_probe(Arc::clone(&shared), pid);
            }
        }

        // Spawn Stream 0 Control-Plane observer (tracks PeerJoined / PeerDisconnected live).
        let ctrl_shared = Arc::clone(&shared);
        let ctrl_handle = tokio::spawn(async move {
            run_control_observer(ctrl_shared).await;
        });

        let ipc_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));

        info!(
            ipc_addr = %shared.ipc_addr,
            hub = %shared.hub_display,
            channel = %shared.channel_id,
            peer_id = %shared.self_peer_id,
            policy = %shared.nickname_policy,
            "orbinvexa daemon online and multiplexing local IPC requests"
        );

        loop {
            tokio::select! {
                biased;
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            if !peer_addr.ip().is_loopback() {
                                continue;
                            }
                            let Ok(permit) = Arc::clone(&ipc_semaphore).try_acquire_owned() else {
                                warn!("daemon IPC concurrency cap ({MAX_CONCURRENT_IPC_CONNS}) reached; dropping excess local connection");
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let worker_shared = Arc::clone(&shared);
                            tokio::spawn(async move {
                                handle_ipc_connection(worker_shared, stream, permit).await;
                            });
                        }
                        Err(err) => {
                            warn!("daemon IPC accept error: {err}");
                            break;
                        }
                    }
                }
            }
        }

        if shared.close_channel_on_shutdown.load(Ordering::Acquire)
            && let Some(ref owner_token) = shared.owner_token
        {
            let notified = shared.channel_closed_notify.notified();
            let send_ok = shared
                .transport
                .send_control(ControlMsg::CloseChannel {
                    channel_id: shared.channel_id.clone(),
                    owner_token: **owner_token,
                })
                .await
                .is_ok();
            if send_ok {
                let _ = tokio::time::timeout(Duration::from_millis(300), notified).await;
            }
        }

        ctrl_handle.abort();
        cleanup_owned_state_file(&shared.state_file, shared.pid, shared.ipc_addr);
        shared.transport.close();
        info!("orbinvexa daemon shut down cleanly");
        Ok(())
    }
}

/// Starts a persistent [`RunningDaemon`] over a live QUIC connection to `orbinvexa-hub`.
pub async fn start_daemon(config: DaemonStartConfig) -> Result<RunningDaemon, ClientError> {
    let client = OrbinvexaClient::connect_hub(config.endpoint.clone()).await?;
    finish_daemon_startup(client, config).await
}

/// Starts a persistent [`RunningDaemon`] over an injected Hexagonal [`TransportPort`]
/// (used for deterministic high-concurrency unit tests as well as custom transports).
pub async fn start_daemon_with_transport(
    transport: Arc<dyn TransportPort>,
    config: DaemonStartConfig,
) -> Result<RunningDaemon, ClientError> {
    let mut client = OrbinvexaClient::with_transport(Arc::clone(&transport));
    client.set_local_nickname(config.endpoint.nickname.clone());
    client.set_expected_node_key(config.endpoint.expected_node_key);
    client.set_max_transfer_bytes(config.endpoint.max_transfer_bytes);
    client.set_hub_pin_bytes(resolve_hub_pin_bytes(
        &config.endpoint.tls_pin,
        transport.peer_cert_sha256_hex().as_deref(),
    ));
    client
        .negotiate_capabilities(config.endpoint.strict_blind)
        .await?;

    if config.endpoint.auth_token.is_some() || config.endpoint.hub_password.is_some() {
        let token = config
            .endpoint
            .auth_token
            .as_ref()
            .map(|t| t.as_str().to_string());
        let hub_pw = config
            .endpoint
            .hub_password
            .as_ref()
            .map(|p| p.as_str().to_string());
        client.authenticate(token, hub_pw).await?;
    }

    finish_daemon_startup(client, config).await
}

async fn finish_daemon_startup(
    mut client: OrbinvexaClient,
    config: DaemonStartConfig,
) -> Result<RunningDaemon, ClientError> {
    let nickname_policy = client.nickname_policy();
    let (idle_session_timeout_secs, evict_idle_under_pressure) = client
        .server_capabilities()
        .map(|c| (c.idle_session_timeout_secs, c.evict_idle_under_pressure))
        .unwrap_or((None, true));
    let channel_pw_for_invite: Option<String>;

    let handle: ChannelHandle = match &config.channel_mode {
        DaemonChannelMode::Create {
            password,
            max_peers,
            chunk_size,
            requested_ttl_secs,
        } => {
            let pw = password.as_ref().map(|p| p.as_str().to_string());
            channel_pw_for_invite = pw.clone();
            match client
                .create_channel_with_ttl(pw, *max_peers, *chunk_size, *requested_ttl_secs)
                .await
            {
                Ok(h) => h,
                Err(err) => {
                    client.close();
                    return Err(err);
                }
            }
        }
        DaemonChannelMode::Join {
            channel_id,
            password,
        } => {
            let pw = password.as_ref().map(|p| p.as_str().to_string());
            channel_pw_for_invite = pw.clone();
            match client
                .join_channel(channel_id.clone(), pw, PeerRole::Host)
                .await
            {
                Ok(h) => h,
                Err(err) => {
                    client.close();
                    return Err(err);
                }
            }
        }
    };

    let transport = Arc::clone(client.transport());
    let controller_identity = config
        .endpoint
        .controller_identity
        .clone()
        .unwrap_or_else(|| Arc::new(IdentityKeyPair::generate()));
    let hub_pin_bytes = resolve_hub_pin_bytes(
        &config.endpoint.tls_pin,
        transport.peer_cert_sha256_hex().as_deref(),
    );
    let invite_key = build_daemon_invite_key(
        &config.endpoint,
        transport.as_ref(),
        &handle.channel_id,
        channel_pw_for_invite,
        controller_identity.public_key(),
    );

    let (listener, ipc_addr) = match bind_loopback_listener().await {
        Ok(pair) => pair,
        Err(err) => {
            transport.close();
            return Err(err);
        }
    };

    let ipc_token = IpcAuthToken::generate();
    let pid = std::process::id();
    let started_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let hub_display = config.endpoint.hub_addr.to_string();

    // Seed initial PeerRegistry with any pre-existing Node peers in the channel.
    // ORBX-02: Never populate `nickname` from Hub-reported PeerJoined; always verify via E2E PeerProfile.
    let mut initial_reg = PeerRegistryState::default();
    let mut sorted_peers = handle.known_peers.clone();
    sorted_peers.sort_by_key(|(pid, _)| pid.as_u32());
    for (peer_id, role) in sorted_peers {
        if role == PeerRole::Node {
            initial_reg.next_join_order += 1;
            initial_reg.nodes.insert(
                peer_id,
                TrackedNode {
                    peer_id,
                    nickname: None,
                    join_order: initial_reg.next_join_order,
                    node_public_key: None,
                    sas: None,
                },
            );
        }
    }

    let identity_mode = if config.identity_key_path.is_some() {
        "persistent".to_string()
    } else {
        "ephemeral".to_string()
    };

    let state_record = DaemonStateFile {
        pid,
        addr: ipc_addr,
        ipc_token: ipc_token.as_str().to_string(),
        hub: hub_display.clone(),
        channel_id: handle.channel_id.clone(),
        nickname_policy,
        started_at_ms,
        identity_key_path: config.identity_key_path.clone(),
    };

    if let Err(err) = write_state_file(&config.state_file, &state_record) {
        transport.close();
        return Err(err);
    }

    let effective_chunk = if handle.chunk_size > 0 {
        (handle.chunk_size as usize).max(1024)
    } else {
        config.chunk_size.max(1024)
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let shared = Arc::new(DaemonShared {
        pid,
        ipc_addr,
        ipc_token,
        hub_display,
        channel_id: handle.channel_id,
        self_peer_id: handle.self_peer_id,
        nickname_policy,
        idle_session_timeout_secs,
        evict_idle_under_pressure,
        local_nickname: config.endpoint.nickname,
        default_chunk_size: effective_chunk.max(DEFAULT_TRANSFER_CHUNK_SIZE.min(effective_chunk)),
        max_transfer_bytes: config.endpoint.max_transfer_bytes.max(1),
        controller_identity,
        expected_node_key: config.endpoint.expected_node_key,
        hub_pin_bytes,
        channel_e2e_psk: handle.e2e_psk,
        started_at_ms,
        started_instant: Instant::now(),
        invite_key,
        owner_token: handle.owner_token,
        session_ttl_secs: handle.effective_ttl_secs,
        identity_mode,
        state_file: config.state_file,
        transport,
        registry: RwLock::new(initial_reg),
        peer_notify: Notify::new(),
        channel_closed_notify: Notify::new(),
        close_channel_on_shutdown: AtomicBool::new(true),
        next_req_id: AtomicU64::new(1),
        shutdown_tx,
    });

    Ok(RunningDaemon {
        shared,
        listener,
        shutdown_rx,
    })
}

fn build_daemon_invite_key(
    endpoint: &HubEndpointConfig,
    transport: &dyn TransportPort,
    channel_id: &str,
    channel_password: Option<String>,
    controller_public_key: IdentityPublicKey,
) -> Option<Zeroizing<String>> {
    let (pin_kind, pin_hex) = match &endpoint.tls_pin {
        TlsPinMode::Sha256Fingerprint(fp) => (PinKind::Sha256, fp.clone()),
        TlsPinMode::Blake3Fingerprint(fp) => (PinKind::Blake3, fp.clone()),
        TlsPinMode::InsecureSkipVerify => (PinKind::Sha256, transport.peer_cert_sha256_hex()?),
    };
    let hub_pw = endpoint
        .hub_password
        .as_ref()
        .map(|p| p.as_str().to_string());
    let key = InviteKey::new_v2(
        endpoint.hub_addr.to_string(),
        pin_kind,
        pin_hex,
        channel_id,
        channel_password,
        hub_pw,
        *controller_public_key.as_bytes(),
    )
    .ok()?;
    key.encode().ok()
}

async fn run_control_observer(shared: Arc<DaemonShared>) {
    loop {
        match shared.transport.recv_control().await {
            Ok(Some(ControlMsg::PeerJoined {
                peer_id,
                role,
                ..
            })) => {
                if role == PeerRole::Node {
                    let pid = PeerId::new(peer_id);
                    // ORBX-02: Never trust Hub-reported plaintext `PeerJoined.nickname` even under HubVisible.
                    // Always resolve and authenticate nicknames strictly via E2E Double Ratchet `PeerProfile`.
                    {
                        let mut reg = shared.registry.write().await;
                        reg.next_join_order += 1;
                        let order = reg.next_join_order;
                        reg.nodes
                            .entry(pid)
                            .and_modify(|n| {
                                n.join_order = order;
                            })
                            .or_insert(TrackedNode {
                                peer_id: pid,
                                nickname: None,
                                join_order: order,
                                node_public_key: None,
                                sas: None,
                            });
                    }
                    shared.peer_notify.notify_waiters();
                    spawn_e2e_profile_probe(Arc::clone(&shared), pid);
                }
            }
            Ok(Some(ControlMsg::PeerDisconnected { peer_id, reason })) => {
                let pid = PeerId::new(peer_id);
                {
                    let mut reg = shared.registry.write().await;
                    reg.nodes.remove(&pid);
                    reg.probing.remove(&pid);
                    // ORBX-01: Intentionally NEVER remove from `reg.verified_nicknames` so a
                    // disconnected Node's verified nickname cannot be shadowed by another pubkey.
                }
                shared.peer_notify.notify_waiters();
                debug!(peer_id, %reason, "node disconnected from daemon channel");
            }
            Ok(Some(ControlMsg::ChannelClosed { .. })) => {
                shared.channel_closed_notify.notify_waiters();
                let _ = shared.shutdown_tx.send(true);
                break;
            }
            Ok(Some(ControlMsg::Error { code, msg })) => {
                warn!(?code, %msg, "hub control-plane error received by daemon");
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                info!("hub control stream closed; shutting down daemon");
                let _ = shared.shutdown_tx.send(true);
                break;
            }
            Err(err) => {
                warn!("hub control stream failed ({err}); shutting down daemon");
                let _ = shared.shutdown_tx.send(true);
                break;
            }
        }
    }
}

/// Probes a newly joined Node's encrypted [`E2eMsg::PeerProfile`] over an isolated
/// mutually authenticated Double Ratchet `Command` stream, enforcing session-lifetime
/// `nickname -> IdentityPublicKey` anti-shadowing (`ORBX-01`, `ORBX-02`).
fn spawn_e2e_profile_probe(shared: Arc<DaemonShared>, peer_id: PeerId) {
    tokio::spawn(async move {
        {
            let mut reg = shared.registry.write().await;
            if reg
                .nodes
                .get(&peer_id)
                .and_then(|n| n.nickname.as_ref())
                .is_some()
                || !reg.probing.insert(peer_id)
            {
                return;
            }
        }

        let probe_res = query_e2e_peer_profile(&shared, peer_id).await;

        {
            let mut reg = shared.registry.write().await;
            reg.probing.remove(&peer_id);
            match probe_res {
                Ok(Some((nick, node_pk))) => {
                    if let Err(err) = reg.record_verified_nickname(peer_id, &nick, node_pk) {
                        warn!("{err}");
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!("E2E PeerProfile probe rejected for peer {peer_id}: {err}");
                }
            }
        }
        shared.peer_notify.notify_waiters();
    });
}

async fn query_e2e_peer_profile(
    shared: &DaemonShared,
    target: PeerId,
) -> Result<Option<(String, IdentityPublicKey)>, ClientError> {
    let mut session =
        open_authenticated_stream_session(shared, target, StreamType::Command, None).await?;
    let node_pk = session.remote_identity();
    let local = shared.local_nickname.clone().unwrap_or_default();
    session
        .send_msg(&E2eMsg::PeerProfile { nickname: local })
        .await?;
    let reply = session.recv_msg().await?;
    session.shutdown().await;

    match (reply, node_pk) {
        (Some(E2eMsg::PeerProfile { nickname }), Some(pk)) => {
            match validate_peer_nickname(&nickname)? {
                Some(clean) => Ok(Some((clean, pk))),
                None => Ok(None),
            }
        }
        _ => Ok(None),
    }
}

async fn handle_ipc_connection(
    shared: Arc<DaemonShared>,
    mut stream: TcpStream,
    _permit: OwnedSemaphorePermit,
) {
    // ORBX-09: Verify pre-auth token in a strictly bounded <= 256 B frame BEFORE allowing any 16 MiB allocation.
    let preauth_res = tokio::time::timeout(
        IPC_PREAUTH_TIMEOUT,
        read_ipc_frame_with_limit::<_, IpcPreAuth>(&mut stream, MAX_IPC_PREAUTH_FRAME_BYTES),
    )
    .await;

    let mut preauth = match preauth_res {
        Ok(Ok(Some(frame))) => frame,
        Ok(Ok(None)) => return,
        Ok(Err(_)) => {
            let _ = write_ipc_frame(
                &mut stream,
                &IpcResponse::Error {
                    code: ErrorCode::AuthFailed,
                    msg: "unauthorized local IPC request: oversized or malformed pre-auth frame"
                        .to_string(),
                },
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(_) => return,
    };

    // Constant-time 32-byte IPC token verification BEFORE reading any command payload.
    let authorized = shared.ipc_token.verify(&preauth.ipc_token);
    zeroize::Zeroize::zeroize(&mut preauth.ipc_token);

    if !authorized {
        let _ = write_ipc_frame(
            &mut stream,
            &IpcResponse::Error {
                code: ErrorCode::AuthFailed,
                msg: "unauthorized local IPC request: invalid or missing token".to_string(),
            },
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    }

    if write_ipc_frame(&mut stream, &IpcResponse::Pong)
        .await
        .is_err()
    {
        return;
    }

    let cmd_opt = match tokio::time::timeout(
        Duration::from_secs(10),
        read_ipc_frame::<_, IpcCommand>(&mut stream),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        _ => return,
    };

    let Some(command) = cmd_opt else {
        return;
    };

    let is_shutdown = matches!(command, IpcCommand::Shutdown | IpcCommand::ShutdownLeave);
    let close_channel = !matches!(command, IpcCommand::ShutdownLeave);
    let (mut ipc_read, mut ipc_write) = stream.into_split();
    let response = if is_shutdown {
        dispatch_ipc_command(&shared, command).await
    } else {
        tokio::select! {
            resp = dispatch_ipc_command(&shared, command) => resp,
            _ = wait_ipc_disconnect(&mut ipc_read) => {
                debug!("local IPC client disconnected before completion; cancelling active stream");
                return;
            }
        }
    };
    let _ = write_ipc_frame(&mut ipc_write, &response).await;
    let _ = ipc_write.shutdown().await;

    if is_shutdown {
        shared
            .close_channel_on_shutdown
            .store(close_channel, Ordering::Release);
        cleanup_owned_state_file(&shared.state_file, shared.pid, shared.ipc_addr);
        let _ = shared.shutdown_tx.send(true);
    }
}

async fn wait_ipc_disconnect(reader: &mut tokio::net::tcp::OwnedReadHalf) {
    let mut buf = [0u8; 1];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => continue,
        }
    }
}

async fn dispatch_ipc_command(shared: &Arc<DaemonShared>, cmd: IpcCommand) -> IpcResponse {
    match cmd {
        IpcCommand::Ping => IpcResponse::Pong,
        IpcCommand::Status => IpcResponse::Status(build_status_report(shared).await),
        IpcCommand::Shutdown | IpcCommand::ShutdownLeave => IpcResponse::ShutdownAck,
        IpcCommand::Exec {
            peer,
            node,
            wait_secs,
            shell,
            command,
            expected_node_key,
            timeout_secs,
        } => match execute_mux_exec(
            shared,
            peer,
            node,
            wait_secs,
            shell,
            command,
            expected_node_key.map(IdentityPublicKey::new),
            timeout_secs,
        )
        .await
        {
            Ok(res) => IpcResponse::Exec(res),
            Err(err) => ipc_err(err),
        },
        IpcCommand::FsList {
            peer,
            node,
            wait_secs,
            path,
            expected_node_key,
        } => match execute_mux_fs_ls(
            shared,
            peer,
            node,
            wait_secs,
            path,
            expected_node_key.map(IdentityPublicKey::new),
        )
        .await
        {
            Ok(entries) => IpcResponse::FsList(entries),
            Err(err) => ipc_err(err),
        },
        IpcCommand::FsRead {
            peer,
            node,
            wait_secs,
            path,
            offset,
            max_bytes,
            expected_node_key,
        } => match execute_mux_fs_read(
            shared,
            peer,
            node,
            wait_secs,
            path,
            offset,
            max_bytes,
            expected_node_key.map(IdentityPublicKey::new),
        )
        .await
        {
            Ok((data, eof)) => IpcResponse::FsRead { data, eof },
            Err(err) => ipc_err(err),
        },
        IpcCommand::FsWrite {
            peer,
            node,
            wait_secs,
            path,
            data,
            append,
            expected_node_key,
        } => match execute_mux_fs_write(
            shared,
            peer,
            node,
            wait_secs,
            path,
            data,
            append,
            expected_node_key.map(IdentityPublicKey::new),
        )
        .await
        {
            Ok(bytes_written) => IpcResponse::FsWrite { bytes_written },
            Err(err) => ipc_err(err),
        },
        IpcCommand::Pull {
            peer,
            node,
            wait_secs,
            remote_path,
            local_path,
            no_compress,
            max_transfer_bytes,
            expected_node_key,
        } => match execute_mux_pull(
            shared,
            peer,
            node,
            wait_secs,
            remote_path,
            &local_path,
            no_compress,
            max_transfer_bytes,
            expected_node_key.map(IdentityPublicKey::new),
        )
        .await
        {
            Ok(report) => IpcResponse::Transfer(report),
            Err(err) => ipc_err(err),
        },
        IpcCommand::Push {
            peer,
            node,
            wait_secs,
            local_path,
            remote_path,
            chunk_size,
            no_compress,
            max_transfer_bytes,
            expected_node_key,
        } => {
            match execute_mux_push(
                shared,
                peer,
                node,
                wait_secs,
                &local_path,
                remote_path,
                chunk_size,
                no_compress,
                max_transfer_bytes,
                expected_node_key.map(IdentityPublicKey::new),
            )
            .await
            {
                Ok(report) => IpcResponse::Transfer(report),
                Err(err) => ipc_err(err),
            }
        }
    }
}

fn ipc_err(err: ClientError) -> IpcResponse {
    IpcResponse::Error {
        code: err.error_code(),
        msg: err.to_string(),
    }
}

async fn build_status_report(shared: &DaemonShared) -> DaemonStatusReport {
    let mut nodes: Vec<ConnectedNodeInfo> = {
        let reg = shared.registry.read().await;
        reg.nodes
            .values()
            .map(|n| ConnectedNodeInfo {
                peer_id: n.peer_id.as_u32(),
                nickname: n.nickname.clone(),
                join_order: n.join_order,
                sas: n.sas.clone(),
            })
            .collect()
    };
    nodes.sort_by_key(|n| n.join_order);

    DaemonStatusReport {
        pid: shared.pid,
        addr: shared.ipc_addr,
        hub: shared.hub_display.clone(),
        channel_id: shared.channel_id.clone(),
        self_peer_id: shared.self_peer_id.as_u32(),
        nickname_policy: shared.nickname_policy,
        idle_session_timeout_secs: shared.idle_session_timeout_secs,
        evict_idle_under_pressure: shared.evict_idle_under_pressure,
        started_at_ms: shared.started_at_ms,
        uptime_ms: shared.started_instant.elapsed().as_millis() as u64,
        invite_key: shared
            .invite_key
            .as_ref()
            .map(|k| k.as_str().to_string()),
        session_ttl_secs: shared.session_ttl_secs,
        identity_mode: shared.identity_mode.clone(),
        nodes,
    }
}

/// Resolves the target `PeerId` for an incoming multiplexed operation:
/// 1. Explicit `--peer <id>` returns immediately.
/// 2. Explicit `--node <nickname>` matches cached nicknames (triggering blind E2E probes on any
///    unprobed active nodes) and waits up to `wait_secs` if not yet present.
/// 3. Default selects the most recently joined active `PeerRole::Node` (highest `join_order` / `PeerId`),
///    waiting up to `wait_secs` if the channel currently has 0 nodes.
async fn resolve_target_peer(
    shared: &Arc<DaemonShared>,
    explicit_peer: Option<u32>,
    explicit_node: Option<String>,
    wait_secs: u64,
) -> Result<PeerId, ClientError> {
    if let Some(raw_id) = explicit_peer {
        return Ok(PeerId::new(raw_id));
    }

    let timeout = Duration::from_secs(wait_secs.max(1));
    let deadline = tokio::time::Instant::now() + timeout;

    if let Some(raw_name) = explicit_node {
        let target_name = raw_name.trim();
        if target_name.is_empty() {
            return Err(ClientError::InvalidArgument(
                "--node nickname cannot be empty".to_string(),
            ));
        }

        loop {
            let notified = shared.peer_notify.notified();
            let mut unprobed = Vec::new();
            {
                let reg = shared.registry.read().await;
                if let Some(found) = reg
                    .nodes
                    .values()
                    .filter(|n| n.nickname.as_deref() == Some(target_name))
                    .max_by_key(|n| (n.join_order, n.peer_id.as_u32()))
                {
                    return Ok(found.peer_id);
                }
                if let Some(violation) = reg.shadowing_violations.get(target_name) {
                    return Err(ClientError::PolicyViolation(violation.clone()));
                }
                // ORBX-02: Always trigger E2E PeerProfile probes regardless of Hub nickname policy.
                for n in reg.nodes.values() {
                    if n.nickname.is_none() && !reg.probing.contains(&n.peer_id) {
                        unprobed.push(n.peer_id);
                    }
                }
            }

            for pid in unprobed {
                spawn_e2e_profile_probe(Arc::clone(shared), pid);
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ClientError::Remote {
                    code: ErrorCode::PeerNotFound,
                    msg: format!("no active node named '{target_name}' found in channel"),
                });
            }

            if tokio::time::timeout(remaining, notified).await.is_err() {
                return Err(ClientError::Remote {
                    code: ErrorCode::PeerNotFound,
                    msg: format!("no active node named '{target_name}' found in channel"),
                });
            }
        }
    }

    // Default: pick the most recently joined active Node.
    loop {
        let notified = shared.peer_notify.notified();
        {
            let reg = shared.registry.read().await;
            if let Some(latest) = reg
                .nodes
                .values()
                .max_by_key(|n| (n.join_order, n.peer_id.as_u32()))
            {
                return Ok(latest.peer_id);
            }
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::Timeout);
        }
        if tokio::time::timeout(remaining, notified).await.is_err() {
            return Err(ClientError::Timeout);
        }
    }
}

/// Opens a fresh isolated QUIC stream with mutually authenticated Ed25519 `HandshakeInitV2`/`AckV2`,
/// enforcing per-command (`ORBX-12`) and daemon-wide `--node-pubkey` / first-seen Node identity pinning,
/// channel `e2e_psk` binding (`ORBX-01`), stream routing binding (`ORBX-02`), and 64-bit Connection SAS (`ORBX-07`).
async fn open_authenticated_stream_session(
    shared: &DaemonShared,
    target: PeerId,
    stream_type: StreamType,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<E2eStreamSession, ClientError> {
    // ORBX-12: If both daemon-wide and per-command `--node-pubkey` pins are present, they MUST match.
    let explicit_expected_key = match (shared.expected_node_key, expected_node_key) {
        (Some(daemon_pk), Some(req_pk)) => {
            if !bool::from(daemon_pk.as_bytes().ct_eq(req_pk.as_bytes())) {
                return Err(ClientError::PolicyViolation(
                    "per-command --node-pubkey conflicts with daemon-wide pinned Node Ed25519 identity key"
                        .to_string(),
                ));
            }
            Some(req_pk)
        }
        (Some(daemon_pk), None) => Some(daemon_pk),
        (None, Some(req_pk)) => Some(req_pk),
        (None, None) => None,
    };

    let cached_node_key = {
        let reg = shared.registry.read().await;
        reg.nodes.get(&target).and_then(|n| n.node_public_key)
    };

    // Fail-closed BEFORE opening a stream if target's already-authenticated Ed25519 key mismatches the pin.
    if let (Some(expected_pk), Some(cached_pk)) = (explicit_expected_key, cached_node_key)
        && !bool::from(expected_pk.as_bytes().ct_eq(cached_pk.as_bytes()))
    {
        return Err(ClientError::PolicyViolation(format!(
            "target peer {target} Ed25519 identity key does not match pinned --node-pubkey"
        )));
    }

    let pinned_node_key = explicit_expected_key.or(cached_node_key);
    let ctx = HandshakeContext {
        channel_id: shared.channel_id.clone(),
        hub_pin_bytes: shared.hub_pin_bytes,
        self_peer_id: shared.self_peer_id,
        e2e_psk: shared.channel_e2e_psk.clone(),
    };
    let stream = shared
        .transport
        .open_relay_stream(target, stream_type)
        .await?;
    let session = E2eStreamSession::connect_initiator_authenticated(
        target,
        stream_type,
        stream,
        &ctx,
        &shared.controller_identity,
        pinned_node_key,
    )
    .await?;

    // Defense-in-depth constant-time verification against `expected_node_key` BEFORE any plaintext payload is sent.
    if let Some(expected_pk) = explicit_expected_key {
        let matched = session
            .remote_identity()
            .is_some_and(|actual_pk| bool::from(expected_pk.as_bytes().ct_eq(actual_pk.as_bytes())));
        if !matched {
            session.shutdown().await;
            return Err(ClientError::PolicyViolation(format!(
                "target peer {target} Ed25519 identity key does not match pinned --node-pubkey"
            )));
        }
    }

    if let Some(node_pk) = session.remote_identity() {
        let sas_opt = session.connection_sas().map(ToString::to_string);
        let mut reg = shared.registry.write().await;
        if let Some(node) = reg.nodes.get_mut(&target) {
            if let Some(existing) = node.node_public_key
                && !bool::from(existing.as_bytes().ct_eq(node_pk.as_bytes()))
            {
                session.shutdown().await;
                return Err(ClientError::PolicyViolation(format!(
                    "possible Hub MITM detected: peer {target} changed Node Ed25519 identity key"
                )));
            }
            node.node_public_key = Some(node_pk);
            if sas_opt.is_some() {
                node.sas = sas_opt;
            }
        }
    }

    Ok(session)
}

/// Opens a fresh isolated `StreamType::Command` QUIC stream + authenticated Double Ratchet session.
async fn open_isolated_command_session(
    shared: &DaemonShared,
    target: PeerId,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<E2eStreamSession, ClientError> {
    open_authenticated_stream_session(shared, target, StreamType::Command, expected_node_key).await
}

#[allow(clippy::too_many_arguments)]
async fn execute_mux_exec(
    shared: &Arc<DaemonShared>,
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    shell: ShellType,
    command: String,
    expected_node_key: Option<IdentityPublicKey>,
    timeout_secs: Option<u64>,
) -> Result<ExecResult, ClientError> {
    let target = resolve_target_peer(shared, peer, node, wait_secs).await?;
    let id = shared.next_req_id.fetch_add(1, Ordering::Relaxed);
    let mut session = open_isolated_command_session(shared, target, expected_node_key).await?;
    session
        .send_msg(&E2eMsg::ExecRequest {
            id,
            shell,
            command,
            timeout_secs,
        })
        .await?;
    let reply = session
        .recv_exec_response_with_heartbeat(id, EXEC_HEARTBEAT_INTERVAL)
        .await?;
    session.shutdown().await;

    match reply {
        Some(E2eMsg::ExecResponse {
            id,
            stdout,
            stderr,
            exit_code,
            duration_ms,
        }) => Ok(ExecResult {
            id,
            stdout,
            stderr,
            exit_code,
            duration_ms,
        }),
        Some(E2eMsg::Error { code, msg, .. }) => Err(ClientError::Remote { code, msg }),
        None => Err(ClientError::PeerDisconnected(format!(
            "peer {target} disconnected during exec"
        ))),
        other => Err(ClientError::Transport(format!(
            "unexpected exec response: {other:?}"
        ))),
    }
}

async fn execute_mux_fs_ls(
    shared: &Arc<DaemonShared>,
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    path: String,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<Vec<FsEntry>, ClientError> {
    let target = resolve_target_peer(shared, peer, node, wait_secs).await?;
    let id = shared.next_req_id.fetch_add(1, Ordering::Relaxed);
    let mut session = open_isolated_command_session(shared, target, expected_node_key).await?;
    session.send_msg(&E2eMsg::FsListRequest { id, path }).await?;
    let reply = session.recv_msg().await?;
    session.shutdown().await;

    match reply {
        Some(E2eMsg::FsListResponse { entries, .. }) => Ok(entries),
        Some(E2eMsg::Error { code, msg, .. }) => Err(ClientError::Remote { code, msg }),
        None => Err(ClientError::PeerDisconnected(format!(
            "peer {target} disconnected during fs_ls"
        ))),
        other => Err(ClientError::Transport(format!(
            "unexpected fs_ls response: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_mux_fs_read(
    shared: &Arc<DaemonShared>,
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    path: String,
    offset: u64,
    max_bytes: u32,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<(Vec<u8>, bool), ClientError> {
    let target = resolve_target_peer(shared, peer, node, wait_secs).await?;
    let id = shared.next_req_id.fetch_add(1, Ordering::Relaxed);
    let mut session = open_isolated_command_session(shared, target, expected_node_key).await?;
    session
        .send_msg(&E2eMsg::FsReadRequest {
            id,
            path,
            offset,
            max_bytes,
        })
        .await?;
    let reply = session.recv_msg().await?;
    session.shutdown().await;

    match reply {
        Some(E2eMsg::FsReadResponse { data, eof, .. }) => Ok((data, eof)),
        Some(E2eMsg::Error { code, msg, .. }) => Err(ClientError::Remote { code, msg }),
        None => Err(ClientError::PeerDisconnected(format!(
            "peer {target} disconnected during fs_read"
        ))),
        other => Err(ClientError::Transport(format!(
            "unexpected fs_read response: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_mux_fs_write(
    shared: &Arc<DaemonShared>,
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    path: String,
    data: Vec<u8>,
    append: bool,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<u64, ClientError> {
    let target = resolve_target_peer(shared, peer, node, wait_secs).await?;
    let id = shared.next_req_id.fetch_add(1, Ordering::Relaxed);
    let mut session = open_isolated_command_session(shared, target, expected_node_key).await?;
    session
        .send_msg(&E2eMsg::FsWriteRequest {
            id,
            path,
            data,
            append,
        })
        .await?;
    let reply = session.recv_msg().await?;
    session.shutdown().await;

    match reply {
        Some(E2eMsg::FsWriteResponse { bytes_written, .. }) => Ok(bytes_written),
        Some(E2eMsg::Error { code, msg, .. }) => Err(ClientError::Remote { code, msg }),
        None => Err(ClientError::PeerDisconnected(format!(
            "peer {target} disconnected during fs_write"
        ))),
        other => Err(ClientError::Transport(format!(
            "unexpected fs_write response: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_mux_pull(
    shared: &Arc<DaemonShared>,
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    remote_path: String,
    local_path: &Path,
    no_compress: bool,
    max_transfer_bytes: Option<u64>,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<TransferReport, ClientError> {
    let target = resolve_target_peer(shared, peer, node, wait_secs).await?;
    let mut session = open_authenticated_stream_session(
        shared,
        target,
        StreamType::FileTransfer,
        expected_node_key,
    )
    .await?;
    let result = pull_file_over_session_with_options(
        &mut session,
        remote_path,
        local_path,
        TransferOptions {
            chunk_size: shared.default_chunk_size,
            allow_compression: !no_compress,
            max_transfer_bytes: max_transfer_bytes
                .unwrap_or(shared.max_transfer_bytes)
                .max(1),
        },
    )
    .await;
    session.shutdown().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn execute_mux_push(
    shared: &Arc<DaemonShared>,
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    local_path: &Path,
    remote_path: String,
    chunk_size: Option<usize>,
    no_compress: bool,
    max_transfer_bytes: Option<u64>,
    expected_node_key: Option<IdentityPublicKey>,
) -> Result<TransferReport, ClientError> {
    let target = resolve_target_peer(shared, peer, node, wait_secs).await?;
    let effective_chunk = chunk_size
        .unwrap_or(shared.default_chunk_size)
        .max(1024);
    let mut session = open_authenticated_stream_session(
        shared,
        target,
        StreamType::FileTransfer,
        expected_node_key,
    )
    .await?;
    let result = push_file_over_session_with_options(
        &mut session,
        local_path,
        remote_path,
        TransferOptions {
            chunk_size: effective_chunk,
            allow_compression: !no_compress,
            max_transfer_bytes: max_transfer_bytes
                .unwrap_or(shared.max_transfer_bytes)
                .max(1),
        },
    )
    .await;
    session.shutdown().await;
    result
}

fn cleanup_owned_state_file(path: &Path, expected_pid: u32, expected_addr: SocketAddr) {
    if let Ok(existing) = read_state_file(path)
        && existing.pid == expected_pid
        && existing.addr == expected_addr
    {
        remove_state_file(path);
    }
}
