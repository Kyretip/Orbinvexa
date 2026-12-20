//! High-level [`OrbinvexaClient`] facade for CLI, Web, and GUI frontends.

use proto::{ControlMsg, E2eMsg, FsEntry, PeerId, PeerRole, ShellType, StreamType};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroize;

use crate::adapters::HubRelayTransport;
use crate::domain::{
    ChannelHandle, DEFAULT_TRANSFER_CHUNK_SIZE, ExecResult, HubEndpointConfig, TransferReport,
};
use crate::error::ClientError;
use crate::ports::TransportPort;
use crate::session::E2eStreamSession;
use crate::transfer::{pull_file_over_session, push_file_over_session};

/// Reusable ORBINVEXA Host/Node client orchestrating Hub control-plane, Double Ratchet
/// command sessions, and isolated file transfer streams.
pub struct OrbinvexaClient {
    transport: Arc<dyn TransportPort>,
    channel: Option<ChannelHandle>,
    chunk_size: usize,
    command_sessions: HashMap<PeerId, E2eStreamSession>,
    next_req_id: AtomicU64,
}

impl OrbinvexaClient {
    /// Connects to an `orbinvexa-hub` over QUIC TLS 1.3 and authenticates if `auth_token`
    /// or `hub_password` is configured.
    pub async fn connect_hub(config: HubEndpointConfig) -> Result<Self, ClientError> {
        let transport: Arc<dyn TransportPort> = HubRelayTransport::connect(&config).await?;
        let client = Self::with_transport(transport);
        if config.auth_token.is_some() || config.hub_password.is_some() {
            let token = config.auth_token.as_ref().map(|t| t.as_str().to_string());
            let hub_pw = config.hub_password.as_ref().map(|p| p.as_str().to_string());
            client.authenticate(token, hub_pw).await?;
        }
        Ok(client)
    }

    /// Constructs an `OrbinvexaClient` backed by any Hexagonal [`TransportPort`].
    pub fn with_transport(transport: Arc<dyn TransportPort>) -> Self {
        Self {
            transport,
            channel: None,
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            command_sessions: HashMap::new(),
            next_req_id: AtomicU64::new(1),
        }
    }

    /// Borrows the underlying [`TransportPort`].
    #[inline]
    pub fn transport(&self) -> &Arc<dyn TransportPort> {
        &self.transport
    }

    /// Returns the active [`ChannelHandle`], if joined/created.
    #[inline]
    pub fn channel(&self) -> Option<&ChannelHandle> {
        self.channel.as_ref()
    }

    /// Sends `ControlMsg::AuthRequest` (Host token and/or Hub access password) and verifies result.
    pub async fn authenticate(
        &self,
        mut token: Option<String>,
        mut hub_password: Option<String>,
    ) -> Result<PeerId, ClientError> {
        self.transport
            .send_control(ControlMsg::AuthRequest {
                token: token.clone(),
                hub_password: hub_password.clone(),
            })
            .await?;
        if let Some(ref mut t) = token {
            t.zeroize();
        }
        if let Some(ref mut p) = hub_password {
            p.zeroize();
        }

        match self.transport.recv_control().await? {
            Some(ControlMsg::AuthResponse {
                authenticated: true,
                peer_id: Some(id),
                ..
            }) => Ok(PeerId::new(id)),
            Some(ControlMsg::AuthResponse {
                authenticated: false,
                reason,
                ..
            }) => Err(ClientError::Remote {
                code: proto::ErrorCode::AuthFailed,
                msg: reason.unwrap_or_else(|| "authentication rejected".to_string()),
            }),
            Some(ControlMsg::Error { code, msg }) => Err(ClientError::Remote { code, msg }),
            other => Err(ClientError::Transport(format!(
                "unexpected auth response: {other:?}"
            ))),
        }
    }

    /// Allocates a new blind-relay channel on the Hub (`PeerRole::Host`).
    pub async fn create_channel(
        &mut self,
        mut password: Option<String>,
        max_peers: u16,
        chunk_size: u32,
    ) -> Result<ChannelHandle, ClientError> {
        let req_chunk = if chunk_size == 0 {
            DEFAULT_TRANSFER_CHUNK_SIZE as u32
        } else {
            chunk_size
        };

        self.transport
            .send_control(ControlMsg::CreateChannel {
                password: password.clone(),
                max_peers,
                chunk_size: req_chunk,
            })
            .await?;
        if let Some(ref mut p) = password {
            p.zeroize();
        }

        match self.transport.recv_control().await? {
            Some(ControlMsg::ChannelCreated {
                channel_id,
                peer_id,
                max_peers,
                chunk_size,
            }) => {
                self.chunk_size = (chunk_size as usize).max(1024);
                let handle = ChannelHandle {
                    channel_id,
                    self_peer_id: PeerId::new(peer_id),
                    max_peers,
                    chunk_size,
                    known_peers: Vec::new(),
                };
                self.channel = Some(handle.clone());
                Ok(handle)
            }
            Some(ControlMsg::Error { code, msg }) => Err(ClientError::Remote { code, msg }),
            other => Err(ClientError::Transport(format!(
                "unexpected create_channel response: {other:?}"
            ))),
        }
    }

    /// Joins an existing Hub channel with the specified `role` and optional `password`.
    pub async fn join_channel(
        &mut self,
        channel_id: String,
        mut password: Option<String>,
        role: PeerRole,
    ) -> Result<ChannelHandle, ClientError> {
        self.transport
            .send_control(ControlMsg::JoinChannel {
                channel_id: channel_id.clone(),
                password: password.clone(),
                role,
            })
            .await?;
        if let Some(ref mut p) = password {
            p.zeroize();
        }

        let mut known_peers: Vec<(PeerId, PeerRole)> = Vec::new();

        // Hub emits PeerJoined for pre-existing peers (sorted ascending by PeerId),
        // followed by our own PeerJoined reply last.
        loop {
            match self.transport.recv_control().await? {
                Some(ControlMsg::PeerJoined {
                    channel_id: ch,
                    peer_id,
                    role: joined_role,
                }) => {
                    let pid = PeerId::new(peer_id);
                    if ch == channel_id && joined_role == role {
                        let mut final_self = pid;
                        while let Ok(Ok(Some(msg))) = tokio::time::timeout(
                            Duration::from_millis(20),
                            self.transport.recv_control(),
                        )
                        .await
                        {
                            match msg {
                                ControlMsg::PeerJoined {
                                    peer_id: next_id,
                                    role: next_role,
                                    ..
                                } => {
                                    let next_pid = PeerId::new(next_id);
                                    if next_role == role {
                                        if known_peers.iter().all(|(id, _)| *id != final_self) {
                                            known_peers.push((final_self, joined_role));
                                        }
                                        final_self = next_pid;
                                    } else if known_peers.iter().all(|(id, _)| *id != next_pid) {
                                        known_peers.push((next_pid, next_role));
                                    }
                                }
                                ControlMsg::PeerDisconnected { peer_id: disc_id, .. } => {
                                    let disc_pid = PeerId::new(disc_id);
                                    known_peers.retain(|(id, _)| *id != disc_pid);
                                }
                                _ => {}
                            }
                        }

                        known_peers.retain(|(id, _)| *id != final_self);
                        let handle = ChannelHandle {
                            channel_id,
                            self_peer_id: final_self,
                            max_peers: 0,
                            chunk_size: self.chunk_size as u32,
                            known_peers,
                        };
                        self.channel = Some(handle.clone());
                        return Ok(handle);
                    } else if known_peers.iter().all(|(id, _)| *id != pid) {
                        known_peers.push((pid, joined_role));
                    }
                }
                Some(ControlMsg::PeerDisconnected { peer_id: disc_id, .. }) => {
                    let disc_pid = PeerId::new(disc_id);
                    known_peers.retain(|(id, _)| *id != disc_pid);
                }
                Some(ControlMsg::Error { code, msg }) => {
                    return Err(ClientError::Remote { code, msg });
                }
                other => {
                    return Err(ClientError::Transport(format!(
                        "unexpected join_channel response: {other:?}"
                    )));
                }
            }
        }
    }

    /// Selects the **most recently joined** active peer matching `expected_role`
    /// (highest monotonic `PeerId`), or waits on Stream 0 up to `timeout`.
    pub async fn resolve_or_wait_peer(
        &mut self,
        expected_role: PeerRole,
        timeout: Duration,
    ) -> Result<PeerId, ClientError> {
        if let Some(ch) = &self.channel
            && let Some(pid) = select_latest_active_peer(&ch.known_peers, expected_role)
        {
            return Ok(pid);
        }

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ClientError::Timeout);
            }
            match tokio::time::timeout(remaining, self.transport.recv_control()).await {
                Ok(Ok(Some(ControlMsg::PeerJoined { peer_id, role, .. }))) => {
                    let pid = PeerId::new(peer_id);
                    if let Some(ch) = &mut self.channel
                        && ch.known_peers.iter().all(|(id, _)| *id != pid)
                    {
                        ch.known_peers.push((pid, role));
                    }
                    if role == expected_role {
                        return Ok(pid);
                    }
                }
                Ok(Ok(Some(ControlMsg::PeerDisconnected { peer_id, .. }))) => {
                    let disc_pid = PeerId::new(peer_id);
                    if let Some(ch) = &mut self.channel {
                        ch.known_peers.retain(|(id, _)| *id != disc_pid);
                    }
                }
                Ok(Ok(Some(ControlMsg::Error { code, msg }))) => {
                    return Err(ClientError::Remote { code, msg });
                }
                Ok(Ok(Some(_))) => continue,
                Ok(Ok(None)) => {
                    return Err(ClientError::PeerDisconnected(
                        "hub control stream closed while waiting for peer".to_string(),
                    ));
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(ClientError::Timeout),
            }
        }
    }

    /// Overrides the file transfer chunk size (default `256 KiB`).
    pub fn set_chunk_size(&mut self, chunk_size: usize) {
        self.chunk_size = chunk_size.max(1024);
    }

    /// Executes a command on `target` over a Double-Ratchet encrypted `StreamType::Command` session.
    pub async fn exec(
        &mut self,
        target: PeerId,
        shell: ShellType,
        command: String,
    ) -> Result<ExecResult, ClientError> {
        let id = self.next_id();
        let session = self.ensure_command_session(target).await?;
        session
            .send_msg(&E2eMsg::ExecRequest { id, shell, command })
            .await?;

        match session.recv_msg().await? {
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

    /// Lists entries in a directory on `target`.
    pub async fn fs_ls(&mut self, target: PeerId, path: String) -> Result<Vec<FsEntry>, ClientError> {
        let id = self.next_id();
        let session = self.ensure_command_session(target).await?;
        session.send_msg(&E2eMsg::FsListRequest { id, path }).await?;

        match session.recv_msg().await? {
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

    /// Reads up to `max_bytes` starting at `offset` from a remote file on `target`.
    pub async fn fs_read(
        &mut self,
        target: PeerId,
        path: String,
        offset: u64,
        max_bytes: u32,
    ) -> Result<(Vec<u8>, bool), ClientError> {
        let id = self.next_id();
        let session = self.ensure_command_session(target).await?;
        session
            .send_msg(&E2eMsg::FsReadRequest {
                id,
                path,
                offset,
                max_bytes,
            })
            .await?;

        match session.recv_msg().await? {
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

    /// Writes `data` to a remote file on `target` (truncate or append).
    pub async fn fs_write(
        &mut self,
        target: PeerId,
        path: String,
        data: Vec<u8>,
        append: bool,
    ) -> Result<u64, ClientError> {
        let id = self.next_id();
        let session = self.ensure_command_session(target).await?;
        session
            .send_msg(&E2eMsg::FsWriteRequest {
                id,
                path,
                data,
                append,
            })
            .await?;

        match session.recv_msg().await? {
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

    /// Downloads a remote file from `target` on an isolated QUIC `FileTransfer` stream
    /// with resume and `BLAKE3` verification.
    pub async fn pull(
        &self,
        target: PeerId,
        remote_path: String,
        local_path: &Path,
    ) -> Result<TransferReport, ClientError> {
        let stream = self
            .transport
            .open_relay_stream(target, StreamType::FileTransfer)
            .await?;
        let mut session =
            E2eStreamSession::connect_initiator(target, StreamType::FileTransfer, stream).await?;
        let result = pull_file_over_session(&mut session, remote_path, local_path).await;
        session.shutdown().await;
        result
    }

    /// Uploads a local file to `target` on an isolated QUIC `FileTransfer` stream
    /// with resume and `BLAKE3` verification.
    pub async fn push(
        &self,
        target: PeerId,
        local_path: &Path,
        remote_path: String,
    ) -> Result<TransferReport, ClientError> {
        let stream = self
            .transport
            .open_relay_stream(target, StreamType::FileTransfer)
            .await?;
        let mut session =
            E2eStreamSession::connect_initiator(target, StreamType::FileTransfer, stream).await?;
        let result =
            push_file_over_session(&mut session, local_path, remote_path, self.chunk_size).await;
        session.shutdown().await;
        result
    }

    /// Closes the underlying transport connection cleanly.
    pub fn close(&self) {
        self.transport.close();
    }

    async fn ensure_command_session(
        &mut self,
        target: PeerId,
    ) -> Result<&mut E2eStreamSession, ClientError> {
        if !self.command_sessions.contains_key(&target) {
            let stream = self
                .transport
                .open_relay_stream(target, StreamType::Command)
                .await?;
            let session =
                E2eStreamSession::connect_initiator(target, StreamType::Command, stream).await?;
            self.command_sessions.insert(target, session);
        }
        self.command_sessions
            .get_mut(&target)
            .ok_or(ClientError::PeerNotFound(target))
    }

    fn next_id(&self) -> u64 {
        self.next_req_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Picks the most recently joined active peer for `expected_role` (highest `PeerId`).
pub(crate) fn select_latest_active_peer(
    known_peers: &[(PeerId, PeerRole)],
    expected_role: PeerRole,
) -> Option<PeerId> {
    known_peers
        .iter()
        .filter(|(_, role)| *role == expected_role)
        .map(|(pid, _)| *pid)
        .max_by_key(|pid| pid.as_u32())
}
