//! `quinn` QUIC Blind Relay Server with graceful hot-reload port rebinding.

use dashmap::DashMap;
use proto::{ControlMsg, PeerId, StreamType};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::adapters::quic::framing::{
    read_control_frame, read_relay_header, write_control_frame, write_relay_header,
};
use crate::adapters::quic::tls::{
    QuicTransportTuning, TlsCertInfo, generate_self_signed_server_config_with_tuning,
    load_or_create_persistent_server_config_with_tuning,
};
use crate::application::hub_service::now_epoch_ms;
use crate::application::{HubService, PressureController};
use crate::error::HubError;
use crate::ports::{BoxFuture, PeerControlSink, RateLimitDecision, RelayEndpointPort};

const CONTROL_CHANNEL_CAPACITY: usize = 128;

/// Fixed single-allocation relay buffer per half-stream (32 KiB) for bounded RAM and direct backpressure.
const RELAY_BUFFER_BYTES: usize = 32 * 1024;

/// Byte threshold after which an active relay stream transitions from Express to Bulk QoS lane.
const EXPRESS_TO_BULK_THRESHOLD_BYTES: u64 = 256 * 1024;

/// QUIC send priority for Express streams (RPCs, small frames, initial burst).
const EXPRESS_STREAM_PRIORITY: i32 = 10;

/// QUIC send priority for Bulk streams (large transfers >= 256 KiB).
const BULK_STREAM_PRIORITY: i32 = -10;

/// Stream inactivity timeout (Slow-Loris / hung-stream cleanup after 60s of zero byte movement).
const STREAM_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);

/// Periodic sweep interval for channel TTL / Master grace lifecycle reaping (200ms).
const LIFECYCLE_SWEEP_INTERVAL: Duration = Duration::from_millis(200);

/// Number of lifecycle sweep ticks per idle-session eviction sweep (5 * 200ms = 1s).
const IDLE_SWEEP_EVERY_N_TICKS: u32 = 5;

/// Channel-backed [`PeerControlSink`] forwarding outbound [`ControlMsg`]s to a peer's Stream 0 writer.
struct ChannelControlSink {
    tx: mpsc::Sender<ControlMsg>,
}

impl PeerControlSink for ChannelControlSink {
    fn send_control(&self, msg: ControlMsg) {
        let _ = self.tx.try_send(msg);
    }
}

struct ActiveEndpointHandle {
    endpoint: quinn::Endpoint,
    bind_addr: SocketAddr,
    drain_tx: watch::Sender<bool>,
}

/// QUIC transport adapter implementing the Blind Router and graceful port rebind.
pub struct QuicHubServer {
    hub: Arc<HubService>,
    server_config: quinn::ServerConfig,
    cert_info: TlsCertInfo,
    peer_connections: Arc<DashMap<PeerId, quinn::Connection>>,
    active_endpoint: Mutex<ActiveEndpointHandle>,
    shutdown_tx: watch::Sender<bool>,
}

impl QuicHubServer {
    /// Loads persistent TLS cert/key (if configured) or generates an ephemeral self-signed TLS 1.3 cert,
    /// binds the initial QUIC UDP socket with default transport tuning, and starts accepting connections.
    pub fn bind(hub: Arc<HubService>, subject_alt_names: Vec<String>) -> Result<Arc<Self>, HubError> {
        Self::bind_with_tuning(hub, subject_alt_names, QuicTransportTuning::default())
    }

    /// Binds the QUIC Hub server with custom [`QuicTransportTuning`] (used by tests needing custom timeouts).
    pub fn bind_with_tuning(
        hub: Arc<HubService>,
        subject_alt_names: Vec<String>,
        tuning: QuicTransportTuning,
    ) -> Result<Arc<Self>, HubError> {
        let cfg = hub.config().snapshot();
        let (server_config, cert_info) =
            if let Some((cert_path, key_path)) = cfg.persistent_tls_paths() {
                load_or_create_persistent_server_config_with_tuning(
                    cert_path,
                    key_path,
                    subject_alt_names,
                    tuning,
                )?
            } else {
                generate_self_signed_server_config_with_tuning(subject_alt_names, tuning)?
            };
        let bind_addr = cfg.socket_addr();
        let endpoint = quinn::Endpoint::server(server_config.clone(), bind_addr)
            .map_err(|err| HubError::Transport(format!("failed to bind {bind_addr}: {err}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|err| HubError::Transport(format!("local_addr failed: {err}")))?;

        let (drain_tx, drain_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server = Arc::new(Self {
            hub,
            server_config,
            cert_info,
            peer_connections: Arc::new(DashMap::new()),
            active_endpoint: Mutex::new(ActiveEndpointHandle {
                endpoint: endpoint.clone(),
                bind_addr: local_addr,
                drain_tx,
            }),
            shutdown_tx,
        });

        server.spawn_accept_loop(endpoint, drain_rx);
        let _lag_handle = server
            .hub
            .pressure()
            .spawn_loop_lag_monitor(shutdown_rx.clone());
        server.spawn_idle_sweeper(shutdown_rx);
        Ok(server)
    }

    /// Returns certificate fingerprint information for startup display / client pinning.
    #[inline]
    pub fn cert_info(&self) -> &TlsCertInfo {
        &self.cert_info
    }

    /// Gracefully closes the active endpoint and stops background monitors on server shutdown.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(guard) = self.active_endpoint.lock() {
            let _ = guard.drain_tx.send(true);
            guard.endpoint.close(0u32.into(), b"hub shutdown");
        }
    }

    fn spawn_idle_sweeper(self: &Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let server = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick: u32 = 0;
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(LIFECYCLE_SWEEP_INTERVAL) => {
                        let reaped = server.hub.sweep_expired_channels(server.as_ref());
                        if reaped > 0 {
                            info!(count = reaped, "lifecycle reaper closed expired/orphaned channel(s)");
                        }
                        tick = tick.wrapping_add(1);
                        if tick % IDLE_SWEEP_EVERY_N_TICKS == 0 {
                            let evicted = server.hub.sweep_idle_peers(server.as_ref());
                            if !evicted.is_empty() {
                                debug!(count = evicted.len(), "idle sweeper evicted silent peer(s)");
                            }
                        }
                    }
                }
            }
        });
    }

    fn spawn_accept_loop(
        self: &Arc<Self>,
        endpoint: quinn::Endpoint,
        mut drain_rx: watch::Receiver<bool>,
    ) {
        let server = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = drain_rx.changed() => {
                        if changed.is_err() || *drain_rx.borrow() {
                            break;
                        }
                    }
                    maybe_incoming = endpoint.accept() => {
                        let Some(incoming) = maybe_incoming else {
                            break;
                        };
                        if *drain_rx.borrow() {
                            incoming.refuse();
                            break;
                        }
                        let srv = Arc::clone(&server);
                        tokio::spawn(async move {
                            srv.handle_incoming(incoming).await;
                        });
                    }
                }
            }

            // Drain phase: refuse any new incoming attempts while keeping existing
            // connections alive until they finish naturally.
            while endpoint.open_connections() > 0 {
                tokio::select! {
                    maybe_incoming = endpoint.accept() => {
                        if let Some(incoming) = maybe_incoming {
                            incoming.refuse();
                        } else {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            }
            endpoint.close(0u32.into(), b"endpoint drained");
            info!("previous QUIC endpoint fully drained and closed");
        });
    }

    async fn handle_incoming(self: Arc<Self>, incoming: quinn::Incoming) {
        let remote_ip = incoming.remote_address().ip();

        // Stateless QUIC Retry shield (ORBX-04):
        // Under Yellow/Red load OR when the rate-limiter IP table is under capacity pressure,
        // require source-IP validation BEFORE allocating rate-limiter buckets or TLS state.
        let require_retry = (self.hub.pressure().should_require_retry()
            || self.hub.rate_limiter().is_under_capacity_pressure())
            && !incoming.remote_address_validated();
        if require_retry {
            // Read-only ban check: silently drop already-banned IPs without creating new buckets.
            if self.hub.rate_limiter().is_ip_banned(remote_ip) {
                debug!(%remote_ip, "silently dropping banned peer before retry");
                incoming.ignore();
                return;
            }
            debug!(
                %remote_ip,
                pressure = %self.hub.pressure().level(),
                "issuing stateless QUIC Retry for unvalidated peer under load/table pressure"
            );
            if let Err(err) = incoming.retry() {
                debug!(%remote_ip, "stateless QUIC Retry failed: {err}");
            }
            return;
        }

        match self.hub.rate_limiter().check_connection(remote_ip) {
            RateLimitDecision::Allow => {}
            RateLimitDecision::Delay(delay) => {
                debug!(%remote_ip, ?delay, "throttling incoming connection");
                tokio::time::sleep(delay).await;
            }
            RateLimitDecision::Drop => {
                debug!(%remote_ip, "silently dropping rate-limited connection");
                incoming.ignore();
                return;
            }
        }

        let connecting = match incoming.accept() {
            Ok(c) => c,
            Err(err) => {
                debug!(%remote_ip, "incoming accept error: {err}");
                return;
            }
        };

        let connection = match connecting.await {
            Ok(conn) => conn,
            Err(err) => {
                debug!(%remote_ip, "QUIC handshake failed: {err}");
                return;
            }
        };

        let (ctrl_tx, ctrl_rx) = mpsc::channel::<ControlMsg>(CONTROL_CHANNEL_CAPACITY);
        let sink: Arc<dyn PeerControlSink> = Arc::new(ChannelControlSink { tx: ctrl_tx.clone() });

        let peer_id = match self.hub.register_peer(remote_ip, sink) {
            Ok(id) => id,
            Err(err) => {
                warn!(%remote_ip, "connection rejected: {err}");
                connection.close(1u32.into(), b"max connections reached");
                return;
            }
        };

        self.peer_connections.insert(peer_id, connection.clone());
        info!(%peer_id, %remote_ip, "peer connected");

        let disconnect_reason = self
            .run_peer_session(peer_id, connection.clone(), ctrl_tx, ctrl_rx)
            .await;

        self.peer_connections.remove(&peer_id);
        self.hub.on_peer_disconnected_with_endpoint(
            peer_id,
            disconnect_reason.clone(),
            Some(self.as_ref()),
        );
        info!(%peer_id, reason = %disconnect_reason, "peer disconnected");
    }

    async fn run_peer_session(
        self: &Arc<Self>,
        peer_id: PeerId,
        connection: quinn::Connection,
        ctrl_tx: mpsc::Sender<ControlMsg>,
        mut ctrl_rx: mpsc::Receiver<ControlMsg>,
    ) -> String {
        // Mandatory transparency advertisement: immediately push ServerCapabilities over a
        // server-initiated QUIC uni stream BEFORE the client sends any auth, channel, or metadata.
        // (In QUIC, client `open_bi()` is lazy until the client writes; server `open_uni()`
        // delivers capabilities proactively right after TLS 1.3 handshake.)
        let cfg_snap = self.hub.config().snapshot();
        let capabilities = ControlMsg::ServerCapabilities {
            protocol_version: proto::PROTOCOL_VERSION,
            nickname_policy: cfg_snap.nickname_policy,
            idle_session_timeout_secs: cfg_snap.idle_session_timeout_secs,
            evict_idle_under_pressure: cfg_snap.evict_idle_under_pressure,
        };
        let mut cap_send = match connection.open_uni().await {
            Ok(s) => s,
            Err(err) => return format!("failed to open capabilities stream: {err}"),
        };
        if let Err(err) = write_control_frame(&mut cap_send, &capabilities).await {
            return format!("failed to send ServerCapabilities: {err}");
        }
        let _ = cap_send.finish();

        // Stream 0: First client-initiated bidirectional stream is dedicated to the Hub Control Plane.
        let (mut ctrl_send, mut ctrl_recv) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(err) => return format!("control stream closed: {err}"),
        };

        // Outbound control writer task (serves replies + PeerJoined / PeerDisconnected pushes).
        let writer_handle = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if write_control_frame(&mut ctrl_send, &msg).await.is_err() {
                    break;
                }
            }
            let _ = ctrl_send.finish();
        });

        // Inbound control reader task.
        let hub_for_ctrl = Arc::clone(&self.hub);
        let endpoint_for_ctrl: Arc<dyn RelayEndpointPort> = Arc::clone(self) as _;
        let conn_for_ctrl = connection.clone();
        let ctrl_reader_handle = tokio::spawn(async move {
            loop {
                match read_control_frame(&mut ctrl_recv).await {
                    Ok(Some(msg)) => {
                        let (reply, decision) = hub_for_ctrl
                            .handle_control_msg_with_endpoint(
                                peer_id,
                                msg,
                                Some(endpoint_for_ctrl.as_ref()),
                            )
                            .await;
                        match decision {
                            RateLimitDecision::Drop => {
                                conn_for_ctrl.close(2u32.into(), b"rate limited");
                                break;
                            }
                            RateLimitDecision::Delay(delay) => {
                                tokio::time::sleep(delay).await;
                            }
                            RateLimitDecision::Allow => {}
                        }
                        if let Some(response) = reply
                            && ctrl_tx.send(response).await.is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let _ = ctrl_tx
                            .send(ControlMsg::Error {
                                code: err.error_code(),
                                msg: err.to_string(),
                            })
                            .await;
                        break;
                    }
                }
            }
        });

        // Blind Router: all subsequent bidirectional and unidirectional streams are piped directly
        // to their TargetPeerId without ever inspecting or decrypting E2E payload bytes.
        let reason = loop {
            tokio::select! {
                bi = connection.accept_bi() => {
                    match bi {
                        Ok((src_send, src_recv)) => {
                            let hub = Arc::clone(&self.hub);
                            let conns = Arc::clone(&self.peer_connections);
                            tokio::spawn(async move {
                                relay_bi_stream(hub, conns, peer_id, src_send, src_recv).await;
                            });
                        }
                        Err(err) => break format!("connection closed: {err}"),
                    }
                }
                uni = connection.accept_uni() => {
                    match uni {
                        Ok(src_recv) => {
                            let hub = Arc::clone(&self.hub);
                            let conns = Arc::clone(&self.peer_connections);
                            tokio::spawn(async move {
                                relay_uni_stream(hub, conns, peer_id, src_recv).await;
                            });
                        }
                        Err(err) => break format!("connection closed: {err}"),
                    }
                }
            }
        };

        ctrl_reader_handle.abort();
        writer_handle.abort();
        reason
    }
}

/// Blindly relays a bidirectional encrypted QUIC stream from `sender_id` to `target_id`
/// using lock-free Express/Bulk QoS streaming with fixed 32 KiB buffers and backpressure.
async fn relay_bi_stream(
    hub: Arc<HubService>,
    peer_connections: Arc<DashMap<PeerId, quinn::Connection>>,
    sender_id: PeerId,
    mut src_send: quinn::SendStream,
    mut src_recv: quinn::RecvStream,
) {
    let (target_id, stream_type) = match read_relay_header(&mut src_recv).await {
        Ok(hdr) => hdr,
        Err(err) => {
            debug!(%sender_id, "blind relay bi header error: {err}");
            let _ = src_send.reset(1u32.into());
            return;
        }
    };

    if stream_type == StreamType::Control {
        debug!(%sender_id, "rejected Control stream type on blind data stream");
        let _ = src_send.reset(2u32.into());
        return;
    }

    if let Err(err) = hub.authorize_blind_route(sender_id, target_id) {
        debug!(%sender_id, %target_id, "blind route denied: {err}");
        let _ = src_send.reset(3u32.into());
        return;
    }

    let sender_activity = hub.peer_activity_handle(sender_id);
    let target_activity = hub.peer_activity_handle(target_id);
    if let Some(ref act) = sender_activity {
        act.store(now_epoch_ms(), Ordering::Relaxed);
    }

    let target_conn = match peer_connections.get(&target_id) {
        Some(conn) => conn.clone(),
        None => {
            let _ = src_send.reset(4u32.into());
            return;
        }
    };

    let (mut dst_send, dst_recv) = match target_conn.open_bi().await {
        Ok(streams) => streams,
        Err(err) => {
            debug!(%sender_id, %target_id, "open_bi to target failed: {err}");
            let _ = src_send.reset(5u32.into());
            return;
        }
    };

    let _ = dst_send.set_priority(EXPRESS_STREAM_PRIORITY);
    let _ = src_send.set_priority(EXPRESS_STREAM_PRIORITY);

    if write_relay_header(&mut dst_send, sender_id, stream_type)
        .await
        .is_err()
    {
        let _ = src_send.reset(6u32.into());
        return;
    }

    let pressure_fwd = Arc::clone(hub.pressure());
    let pressure_bwd = Arc::clone(hub.pressure());
    let s_act_fwd = sender_activity.clone();
    let t_act_fwd = target_activity.clone();

    // Stream opaque encrypted bytes directly in both directions without decryption or shared locks.
    let forward = relay_one_way(src_recv, dst_send, pressure_fwd, s_act_fwd, t_act_fwd);
    let backward = relay_one_way(
        dst_recv,
        src_send,
        pressure_bwd,
        target_activity,
        sender_activity,
    );

    tokio::join!(forward, backward);
}

/// Blindly relays a unidirectional encrypted QUIC stream from `sender_id` to `target_id`.
async fn relay_uni_stream(
    hub: Arc<HubService>,
    peer_connections: Arc<DashMap<PeerId, quinn::Connection>>,
    sender_id: PeerId,
    mut src_recv: quinn::RecvStream,
) {
    let (target_id, stream_type) = match read_relay_header(&mut src_recv).await {
        Ok(hdr) => hdr,
        Err(err) => {
            debug!(%sender_id, "blind relay uni header error: {err}");
            return;
        }
    };

    if stream_type == StreamType::Control {
        return;
    }

    if hub.authorize_blind_route(sender_id, target_id).is_err() {
        return;
    }

    let sender_activity = hub.peer_activity_handle(sender_id);
    let target_activity = hub.peer_activity_handle(target_id);
    if let Some(ref act) = sender_activity {
        act.store(now_epoch_ms(), Ordering::Relaxed);
    }

    let target_conn = match peer_connections.get(&target_id) {
        Some(conn) => conn.clone(),
        None => return,
    };

    let mut dst_send = match target_conn.open_uni().await {
        Ok(s) => s,
        Err(_) => return,
    };

    let _ = dst_send.set_priority(EXPRESS_STREAM_PRIORITY);

    if write_relay_header(&mut dst_send, sender_id, stream_type)
        .await
        .is_err()
    {
        return;
    }

    let pressure = Arc::clone(hub.pressure());
    relay_one_way(src_recv, dst_send, pressure, sender_activity, target_activity).await;
}

/// Lock-free single-direction blind relay loop with Express -> Bulk QoS promotion,
/// AIMD/capped Bulk pacing, direct QUIC flow-control backpressure, and 60s inactivity cleanup.
async fn relay_one_way(
    mut recv: quinn::RecvStream,
    mut send: quinn::SendStream,
    pressure: Arc<PressureController>,
    src_activity: Option<Arc<AtomicU64>>,
    dst_activity: Option<Arc<AtomicU64>>,
) {
    let _ = send.set_priority(EXPRESS_STREAM_PRIORITY);
    let mut lane_guard = pressure.track_express_stream();
    let mut buf = vec![0u8; RELAY_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;
    let mut is_bulk = false;

    loop {
        let read_outcome = tokio::time::timeout(STREAM_INACTIVITY_TIMEOUT, recv.read(&mut buf)).await;
        let n = match read_outcome {
            Ok(Ok(Some(0))) => continue,
            Ok(Ok(Some(n))) => n,
            Ok(Ok(None)) => {
                let _ = send.finish();
                break;
            }
            Ok(Err(_)) => {
                let _ = send.reset(9u32.into());
                break;
            }
            Err(_) => {
                // Stream inactivity timeout (Slow-Loris / stalled stream cleanup).
                let _ = send.reset(8u32.into());
                break;
            }
        };

        total_bytes = total_bytes.saturating_add(n as u64);
        if !is_bulk && total_bytes >= EXPRESS_TO_BULK_THRESHOLD_BYTES {
            is_bulk = true;
            let _ = send.set_priority(BULK_STREAM_PRIORITY);
            lane_guard.demote_to_bulk();
        }

        if is_bulk {
            let delay = pressure.pace_bulk_delay(n);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }

        let write_start = if !is_bulk { Some(Instant::now()) } else { None };
        let write_outcome =
            tokio::time::timeout(STREAM_INACTIVITY_TIMEOUT, send.write_all(&buf[..n])).await;
        match write_outcome {
            Ok(Ok(())) => {
                if let Some(start) = write_start {
                    pressure.record_express_write_latency(start.elapsed());
                }
                let now_ms = now_epoch_ms();
                if let Some(ref act) = src_activity {
                    act.store(now_ms, Ordering::Relaxed);
                }
                if let Some(ref act) = dst_activity {
                    act.store(now_ms, Ordering::Relaxed);
                }
            }
            Ok(Err(_)) | Err(_) => {
                let _ = send.reset(8u32.into());
                break;
            }
        }
    }
}

impl RelayEndpointPort for QuicHubServer {
    fn active_addr(&self) -> SocketAddr {
        self.active_endpoint
            .lock()
            .map(|g| g.bind_addr)
            .unwrap_or_else(|_| self.hub.config().snapshot().socket_addr())
    }

    fn rebind(&self, new_port: u16) -> BoxFuture<'_, Result<SocketAddr, HubError>> {
        Box::pin(async move {
            let bind_ip = self.hub.config().snapshot().bind_ip;
            let requested_addr = SocketAddr::new(bind_ip, new_port);

            let new_endpoint = quinn::Endpoint::server(self.server_config.clone(), requested_addr)
                .map_err(|err| {
                    HubError::Transport(format!("rebind to {requested_addr} failed: {err}"))
                })?;

            let actual_addr = new_endpoint
                .local_addr()
                .map_err(|err| HubError::Transport(format!("new endpoint local_addr failed: {err}")))?;

            let (new_drain_tx, new_drain_rx) = watch::channel(false);

            let old_drain_tx = {
                let mut guard = self.active_endpoint.lock().map_err(|_| {
                    HubError::Transport("active endpoint lock poisoned".to_string())
                })?;
                let old = std::mem::replace(
                    &mut *guard,
                    ActiveEndpointHandle {
                        endpoint: new_endpoint.clone(),
                        bind_addr: actual_addr,
                        drain_tx: new_drain_tx,
                    },
                );
                old.drain_tx
            };

            self.hub.config().set_bind_port(actual_addr.port());

            // Start accepting on the new endpoint BEFORE draining the old one.
            let server_clone = self.spawn_rebound_accept_loop(new_endpoint, new_drain_rx);
            let _ = server_clone;

            // Signal old endpoint accept loop to stop accepting new connections and drain cleanly.
            let _ = old_drain_tx.send(true);

            info!(%actual_addr, "rebound QUIC endpoint; draining previous endpoint gracefully");
            Ok(actual_addr)
        })
    }

    fn disconnect_peer(&self, peer_id: PeerId, reason: &str) -> bool {
        if let Some((_, conn)) = self.peer_connections.remove(&peer_id) {
            conn.close(7u32.into(), reason.as_bytes());
            true
        } else {
            false
        }
    }
}

impl QuicHubServer {
    /// Spawns an accept loop for a rebound endpoint without needing `&Arc<Self>`.
    fn spawn_rebound_accept_loop(
        &self,
        endpoint: quinn::Endpoint,
        mut drain_rx: watch::Receiver<bool>,
    ) {
        let hub = Arc::clone(&self.hub);
        let peer_connections = Arc::clone(&self.peer_connections);
        let server_config = self.server_config.clone();
        let cert_info = self.cert_info.clone();

        // Build lightweight worker context sharing the exact same HubService and PeerConnections map.
        let shutdown_tx = self.shutdown_tx.clone();
        tokio::spawn(async move {
            let worker = Arc::new(Self {
                hub,
                server_config,
                cert_info,
                peer_connections,
                active_endpoint: Mutex::new(ActiveEndpointHandle {
                    endpoint: endpoint.clone(),
                    bind_addr: endpoint
                        .local_addr()
                        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
                    drain_tx: watch::channel(false).0,
                }),
                shutdown_tx,
            });

            loop {
                tokio::select! {
                    biased;
                    changed = drain_rx.changed() => {
                        if changed.is_err() || *drain_rx.borrow() {
                            break;
                        }
                    }
                    maybe_incoming = endpoint.accept() => {
                        let Some(incoming) = maybe_incoming else {
                            break;
                        };
                        if *drain_rx.borrow() {
                            incoming.refuse();
                            break;
                        }
                        let w = Arc::clone(&worker);
                        tokio::spawn(async move {
                            w.handle_incoming(incoming).await;
                        });
                    }
                }
            }

            while endpoint.open_connections() > 0 {
                tokio::select! {
                    maybe_incoming = endpoint.accept() => {
                        if let Some(incoming) = maybe_incoming {
                            incoming.refuse();
                        } else {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            }
            endpoint.close(0u32.into(), b"endpoint drained");
            info!("rebound QUIC endpoint drained and closed");
        });
    }
}
