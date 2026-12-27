//! High-level [`OrbinvexaClient`] facade for CLI, Web, and GUI frontends.

use crypto::{IdentityKeyPair, IdentityPublicKey};
use proto::{
    ControlMsg, E2eMsg, FsEntry, NicknamePolicy, PeerId, PeerRole, ShellType, StreamType,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::HubRelayTransport;
use crate::domain::{
    ChannelHandle, DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_SIZE, ExecResult,
    HubEndpointConfig, ServerCapabilitiesInfo, TlsPinMode, TransferReport,
};
use crate::error::ClientError;
use crate::identity_store::resolve_hub_pin_bytes;
use crate::ports::TransportPort;
use crate::session::{E2eStreamSession, EXEC_HEARTBEAT_INTERVAL, HandshakeContext};
use crate::transfer::{
    TransferOptions, pull_file_over_session_with_options, push_file_over_session_with_options,
};

/// Exact security notice printed to `stderr` when connecting to a `hub_visible` Hub.
pub const HUB_VISIBLE_SECURITY_NOTICE: &str =
    "[SECURITY NOTICE] Connected Hub can observe node nicknames (policy=hub_visible)";

/// Hard upper bound on E2E `PeerProfile.nickname` length in UTF-8 bytes and characters (`ORBX-13`).
pub const MAX_PEER_NICKNAME_LEN: usize = 64;

/// Hard upper bound on `verified_nicknames` / `shadowing_violations` table entries (`ORBX-13`).
pub const MAX_VERIFIED_NICKNAMES: usize = 4096;

/// Validates an E2E `PeerProfile.nickname` against length (`<= 64` UTF-8 bytes/chars) and control-char rules (`ORBX-13`).
///
/// Returns `Ok(None)` when empty/whitespace-only, `Ok(Some(trimmed))` when valid, or
/// `Err(ClientError::PolicyViolation(_))` when oversized or containing forbidden control characters.
pub fn validate_peer_nickname(raw: &str) -> Result<Option<String>, ClientError> {
    if raw.len() > MAX_PEER_NICKNAME_LEN || raw.chars().count() > MAX_PEER_NICKNAME_LEN {
        return Err(ClientError::PolicyViolation(format!(
            "peer nickname exceeds maximum allowed length of {MAX_PEER_NICKNAME_LEN} bytes"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ClientError::PolicyViolation(
            "peer nickname contains forbidden control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Reusable ORBINVEXA Host/Node client orchestrating Hub capabilities negotiation,
/// control-plane auth/channels, mutually authenticated Ed25519 + Double Ratchet sessions,
/// and isolated file transfers.
pub struct OrbinvexaClient {
    transport: Arc<dyn TransportPort>,
    capabilities: Option<ServerCapabilitiesInfo>,
    local_nickname: Option<String>,
    channel: Option<ChannelHandle>,
    chunk_size: usize,
    max_transfer_bytes: u64,
    controller_identity: Arc<IdentityKeyPair>,
    expected_node_key: Option<IdentityPublicKey>,
    hub_pin_bytes: [u8; 32],
    channel_e2e_psk: Option<Zeroizing<[u8; 32]>>,
    use_authenticated_handshake: bool,
    pinned_node_keys: HashMap<PeerId, IdentityPublicKey>,
    verified_nicknames: HashMap<String, IdentityPublicKey>,
    peer_sas: HashMap<PeerId, String>,
    command_sessions: HashMap<PeerId, E2eStreamSession>,
    exec_heartbeat_interval: Duration,
    next_req_id: AtomicU64,
}

impl OrbinvexaClient {
    /// Connects to an `orbinvexa-hub` over QUIC TLS 1.3, enforces mandatory `ServerCapabilities`
    /// transparency + `strict_blind` (default `true`) BEFORE transmitting any client data,
    /// and authenticates if `auth_token` or `hub_password` is configured.
    pub async fn connect_hub(config: HubEndpointConfig) -> Result<Self, ClientError> {
        let transport: Arc<dyn TransportPort> = HubRelayTransport::connect(&config).await?;
        let mut client = Self::with_transport(Arc::clone(&transport));
        client.local_nickname = config.nickname.clone();
        client.hub_pin_bytes = resolve_hub_pin_bytes(
            &config.tls_pin,
            transport.peer_cert_sha256_hex().as_deref(),
        );
        client.expected_node_key = config.expected_node_key;
        client.max_transfer_bytes = config.max_transfer_bytes.max(1);
        if let Some(id) = config.controller_identity.clone() {
            client.controller_identity = id;
        }

        // Mandatory transparency & zero-trust policy check BEFORE auth/join.
        client.negotiate_capabilities(config.strict_blind).await?;

        if config.auth_token.is_some() || config.hub_password.is_some() {
            let token = config.auth_token.as_ref().map(|t| t.as_str().to_string());
            let hub_pw = config.hub_password.as_ref().map(|p| p.as_str().to_string());
            client.authenticate(token, hub_pw).await?;
        }
        Ok(client)
    }

    /// Constructs an `OrbinvexaClient` backed by any Hexagonal [`TransportPort`].
    pub fn with_transport(transport: Arc<dyn TransportPort>) -> Self {
        let hub_pin_bytes = resolve_hub_pin_bytes(
            &TlsPinMode::InsecureSkipVerify,
            transport.peer_cert_sha256_hex().as_deref(),
        );
        Self {
            transport,
            capabilities: None,
            local_nickname: None,
            channel: None,
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            controller_identity: Arc::new(IdentityKeyPair::generate()),
            expected_node_key: None,
            hub_pin_bytes,
            channel_e2e_psk: None,
            use_authenticated_handshake: true,
            pinned_node_keys: HashMap::new(),
            verified_nicknames: HashMap::new(),
            peer_sas: HashMap::new(),
            command_sessions: HashMap::new(),
            exec_heartbeat_interval: EXEC_HEARTBEAT_INTERVAL,
            next_req_id: AtomicU64::new(1),
        }
    }

    /// Overrides the Controller Ed25519 identity keypair used for `HandshakeInitV2`.
    pub fn set_controller_identity(&mut self, identity: Arc<IdentityKeyPair>) {
        self.controller_identity = identity;
    }

    /// Pins an explicit expected Node Ed25519 public key (`--node-pubkey`, `ORBX-01`).
    pub fn set_expected_node_key(&mut self, node_key: Option<IdentityPublicKey>) {
        self.expected_node_key = node_key;
    }

    /// Overrides the maximum allowed file transfer size in bytes (`ORBX-08`).
    pub fn set_max_transfer_bytes(&mut self, max_bytes: u64) {
        self.max_transfer_bytes = max_bytes.max(1);
    }

    /// Returns this Controller's Ed25519 public key.
    #[inline]
    pub fn controller_public_key(&self) -> IdentityPublicKey {
        self.controller_identity.public_key()
    }

    /// Sets the 32-byte Hub TLS pin bound into `HandshakeInitV2` / `HandshakeAckV2`.
    pub fn set_hub_pin_bytes(&mut self, pin_bytes: [u8; 32]) {
        self.hub_pin_bytes = pin_bytes;
    }

    /// Returns the canonical 32-byte Hub TLS leaf certificate SHA-256 pin bytes.
    #[inline]
    pub const fn hub_pin_bytes(&self) -> [u8; 32] {
        self.hub_pin_bytes
    }

    /// Returns the domain-separated E2E channel PSK derived for the active channel, if any.
    #[inline]
    pub fn channel_e2e_psk(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.channel_e2e_psk.clone()
    }

    /// Enables or disables legacy unsigned handshake fallback (`--allow-unpinned-controller`).
    pub fn set_legacy_unpinned_handshake(&mut self, legacy: bool) {
        self.use_authenticated_handshake = !legacy;
    }

    /// Returns the verified 64-bit Connection SAS (`XXXX-XXXX-XXXX-XXXX`) for `peer_id`, if authenticated.
    pub fn peer_sas(&self, peer_id: PeerId) -> Option<&str> {
        self.peer_sas.get(&peer_id).map(String::as_str)
    }

    /// Sets the local peer nickname (`--name`). Under `NicknamePolicy::Blind`, this nickname is
    /// NEVER sent to the Hub and is exchanged strictly inside Double Ratchet E2E streams.
    pub fn set_local_nickname(&mut self, nickname: Option<String>) {
        self.local_nickname = nickname.filter(|s| !s.trim().is_empty());
    }

    /// Reads the mandatory initial `ControlMsg::ServerCapabilities` from the Hub and enforces
    /// `--strict-blind` BEFORE sending any client credentials, channel IDs, or nicknames.
    pub async fn negotiate_capabilities(
        &mut self,
        strict_blind: bool,
    ) -> Result<ServerCapabilitiesInfo, ClientError> {
        let caps = match self.transport.recv_control().await? {
            Some(ControlMsg::ServerCapabilities {
                protocol_version,
                nickname_policy,
                idle_session_timeout_secs,
                evict_idle_under_pressure,
            }) => ServerCapabilitiesInfo {
                protocol_version,
                nickname_policy,
                idle_session_timeout_secs,
                evict_idle_under_pressure,
            },
            Some(ControlMsg::Error { code, msg }) => {
                self.transport.close();
                return Err(ClientError::Remote { code, msg });
            }
            other => {
                self.transport.close();
                return Err(ClientError::Transport(format!(
                    "expected initial ServerCapabilities from Hub, got {other:?}"
                )));
            }
        };

        if caps.nickname_policy == NicknamePolicy::HubVisible {
            if strict_blind {
                self.transport.close();
                return Err(ClientError::PolicyViolation(
                    "connected Hub advertises nickname_policy=hub_visible, rejected by default strict_blind policy (pass --allow-hub-visible or set strict_blind: false in orbin.yaml to opt in)"
                        .to_string(),
                ));
            }
            // Write transparency notice to stderr so --json stdout stays strictly valid single-line JSON.
            eprintln!("{HUB_VISIBLE_SECURITY_NOTICE}");
        }

        self.capabilities = Some(caps);
        Ok(caps)
    }

    /// Returns the Hub's negotiated [`ServerCapabilitiesInfo`], if received.
    #[inline]
    pub fn server_capabilities(&self) -> Option<ServerCapabilitiesInfo> {
        self.capabilities
    }

    /// Returns the active Hub [`NicknamePolicy`] (defaults to `NicknamePolicy::Blind`).
    #[inline]
    pub fn nickname_policy(&self) -> NicknamePolicy {
        self.capabilities
            .map(|c| c.nickname_policy)
            .unwrap_or(NicknamePolicy::Blind)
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

    /// Allocates a new blind-relay channel on the Hub (`PeerRole::Host`) with Hub-default TTL.
    pub async fn create_channel(
        &mut self,
        password: Option<String>,
        max_peers: u16,
        chunk_size: u32,
    ) -> Result<ChannelHandle, ClientError> {
        self.create_channel_with_ttl(password, max_peers, chunk_size, None)
            .await
    }

    /// Allocates a new blind-relay channel on the Hub (`PeerRole::Host`) using `CreateChannelV2`
    /// with optional `requested_ttl_secs`, returning the opaque `owner_token` and Hub-enforced TTL.
    ///
    /// When `password` is `Some`, derives domain-separated `hub_join_secret` and `e2e_psk` via
    /// `HKDF-SHA256` bound to canonical `hub_pin_bytes` (`ORBX-01`): only `hub_join_secret` is sent
    /// to the Hub while `e2e_psk` stays strictly in RAM.
    pub async fn create_channel_with_ttl(
        &mut self,
        mut password: Option<String>,
        max_peers: u16,
        chunk_size: u32,
        requested_ttl_secs: Option<u64>,
    ) -> Result<ChannelHandle, ClientError> {
        let req_chunk = if chunk_size == 0 {
            DEFAULT_TRANSFER_CHUNK_SIZE as u32
        } else {
            chunk_size
        };

        let (mut hub_password, derived_psk) = match password.as_mut() {
            Some(raw_pw) => {
                let derived = crypto::derive_channel_secrets(raw_pw, &self.hub_pin_bytes)?;
                raw_pw.zeroize();
                (
                    Some(derived.hub_join_secret.as_str().to_string()),
                    Some(derived.e2e_psk),
                )
            }
            None => (None, None),
        };

        let send_res = self
            .transport
            .send_control(ControlMsg::CreateChannelV2 {
                password: hub_password.clone(),
                max_peers,
                chunk_size: req_chunk,
                requested_ttl_secs,
            })
            .await;
        if let Some(ref mut p) = hub_password {
            p.zeroize();
        }
        send_res?;

        match self.transport.recv_control().await? {
            Some(ControlMsg::ChannelCreatedV2 {
                channel_id,
                peer_id,
                max_peers,
                chunk_size,
                mut owner_token,
                effective_ttl_secs,
            }) => {
                self.chunk_size = (chunk_size as usize).max(1024);
                self.channel_e2e_psk = derived_psk.clone();
                let token_wrapped = Zeroizing::new(owner_token);
                owner_token.zeroize();
                let handle = ChannelHandle {
                    channel_id,
                    self_peer_id: PeerId::new(peer_id),
                    max_peers,
                    chunk_size,
                    known_peers: Vec::new(),
                    peer_nicknames: HashMap::new(),
                    owner_token: Some(token_wrapped),
                    effective_ttl_secs,
                    e2e_psk: derived_psk,
                };
                self.channel = Some(handle.clone());
                Ok(handle)
            }
            Some(ControlMsg::ChannelCreated {
                channel_id,
                peer_id,
                max_peers,
                chunk_size,
            }) => {
                self.chunk_size = (chunk_size as usize).max(1024);
                self.channel_e2e_psk = derived_psk.clone();
                let handle = ChannelHandle {
                    channel_id,
                    self_peer_id: PeerId::new(peer_id),
                    max_peers,
                    chunk_size,
                    known_peers: Vec::new(),
                    peer_nicknames: HashMap::new(),
                    owner_token: None,
                    effective_ttl_secs: None,
                    e2e_psk: derived_psk,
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

    /// Sends owner-authenticated `ControlMsg::CloseChannel` to immediately delete the channel
    /// and disconnect all other attached peers/Nodes.
    pub async fn close_channel(
        &self,
        channel_id: &str,
        mut owner_token: [u8; 32],
    ) -> Result<u32, ClientError> {
        let send_res = self
            .transport
            .send_control(ControlMsg::CloseChannel {
                channel_id: channel_id.to_string(),
                owner_token,
            })
            .await;
        owner_token.zeroize();
        send_res?;

        match self.transport.recv_control().await? {
            Some(ControlMsg::ChannelClosed {
                disconnected_peers, ..
            }) => Ok(disconnected_peers),
            Some(ControlMsg::Error { code, msg }) => Err(ClientError::Remote { code, msg }),
            other => Err(ClientError::Transport(format!(
                "unexpected close_channel response: {other:?}"
            ))),
        }
    }

    /// Sends owner-authenticated `ControlMsg::ReclaimChannelOwnership` after rejoining a channel
    /// within the Hub's `master_grace_timeout_secs` window.
    pub async fn reclaim_channel_ownership(
        &self,
        channel_id: &str,
        mut owner_token: [u8; 32],
    ) -> Result<Option<u64>, ClientError> {
        let send_res = self
            .transport
            .send_control(ControlMsg::ReclaimChannelOwnership {
                channel_id: channel_id.to_string(),
                owner_token,
            })
            .await;
        owner_token.zeroize();
        send_res?;

        match self.transport.recv_control().await? {
            Some(ControlMsg::OwnershipReclaimed {
                effective_ttl_secs, ..
            }) => Ok(effective_ttl_secs),
            Some(ControlMsg::Error { code, msg }) => Err(ClientError::Remote { code, msg }),
            other => Err(ClientError::Transport(format!(
                "unexpected reclaim_channel_ownership response: {other:?}"
            ))),
        }
    }

    /// Joins an existing Hub channel with the specified `role` and optional `password`.
    ///
    /// Zero-trust guarantees:
    /// - Under `NicknamePolicy::Blind`, `nickname` on the wire is ALWAYS `None`.
    /// - When `password` is `Some`, derives domain-separated `hub_join_secret` and `e2e_psk`
    ///   (`ORBX-01`); raw password is never sent to the Hub.
    /// - Hub-reported `PeerJoined.nickname` is never trusted for target resolution (`ORBX-02`).
    pub async fn join_channel(
        &mut self,
        channel_id: String,
        mut password: Option<String>,
        role: PeerRole,
    ) -> Result<ChannelHandle, ClientError> {
        let wire_nickname = match self.nickname_policy() {
            NicknamePolicy::Blind => None,
            NicknamePolicy::HubVisible => self.local_nickname.clone(),
        };

        let (mut hub_password, derived_psk) = match password.as_mut() {
            Some(raw_pw) => {
                let derived = crypto::derive_channel_secrets(raw_pw, &self.hub_pin_bytes)?;
                raw_pw.zeroize();
                (
                    Some(derived.hub_join_secret.as_str().to_string()),
                    Some(derived.e2e_psk),
                )
            }
            None => (None, None),
        };

        let send_res = self
            .transport
            .send_control(ControlMsg::JoinChannel {
                channel_id: channel_id.clone(),
                password: hub_password.clone(),
                role,
                nickname: wire_nickname,
            })
            .await;
        if let Some(ref mut p) = hub_password {
            p.zeroize();
        }
        send_res?;

        let mut known_peers: Vec<(PeerId, PeerRole)> = Vec::new();
        // ORBX-02: never trust Hub-reported plaintext nicknames for target routing;
        // peer_nicknames is populated exclusively via authenticated E2E PeerProfile exchanges.
        let peer_nicknames: HashMap<PeerId, String> = HashMap::new();

        // Hub emits PeerJoined for pre-existing peers (sorted ascending by PeerId),
        // followed by our own PeerJoined reply last.
        loop {
            match self.transport.recv_control().await? {
                Some(ControlMsg::PeerJoined {
                    channel_id: ch,
                    peer_id,
                    role: joined_role,
                    ..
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
                        self.channel_e2e_psk = derived_psk.clone();
                        let handle = ChannelHandle {
                            channel_id,
                            self_peer_id: final_self,
                            max_peers: 0,
                            chunk_size: self.chunk_size as u32,
                            known_peers,
                            peer_nicknames,
                            owner_token: None,
                            effective_ttl_secs: None,
                            e2e_psk: derived_psk,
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
                Ok(Ok(Some(ControlMsg::PeerJoined {
                    peer_id,
                    role,
                    ..
                }))) => {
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
                        ch.peer_nicknames.remove(&disc_pid);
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

    /// Queries a remote peer's encrypted [`E2eMsg::PeerProfile`] over a Double Ratchet `Command`
    /// stream so nicknames are always cryptographically authenticated end-to-end (`ORBX-01`, `ORBX-02`).
    pub async fn query_peer_profile(&mut self, target: PeerId) -> Result<Option<String>, ClientError> {
        let local = self.local_nickname.clone().unwrap_or_default();
        let (reply, remote_identity) = {
            let session = self.ensure_command_session(target).await?;
            session
                .send_msg(&E2eMsg::PeerProfile { nickname: local })
                .await?;
            let reply = session.recv_msg().await?;
            (reply, session.remote_identity())
        };

        match reply {
            Some(E2eMsg::PeerProfile { nickname }) => {
                let Some(cleaned) = validate_peer_nickname(&nickname)? else {
                    return Ok(None);
                };
                if let Some(node_pk) = remote_identity {
                    if let Some(existing_pk) = self.verified_nicknames.get(&cleaned)
                        && !existing_pk.ct_eq(&node_pk)
                    {
                        return Err(ClientError::PolicyViolation(format!(
                            "nickname shadowing detected: peer {target} claimed verified nickname '{cleaned}' with a different Node Ed25519 identity key"
                        )));
                    }
                    if !self.verified_nicknames.contains_key(&cleaned)
                        && self.verified_nicknames.len() >= MAX_VERIFIED_NICKNAMES
                    {
                        return Err(ClientError::PolicyViolation(format!(
                            "verified_nicknames table capacity ({MAX_VERIFIED_NICKNAMES}) reached"
                        )));
                    }
                    self.verified_nicknames.entry(cleaned.clone()).or_insert(node_pk);
                }
                if let Some(ch) = &mut self.channel {
                    ch.peer_nicknames.insert(target, cleaned.clone());
                }
                Ok(Some(cleaned))
            }
            Some(E2eMsg::Error { code, msg, .. }) => Err(ClientError::Remote { code, msg }),
            None => Err(ClientError::PeerDisconnected(format!(
                "peer {target} disconnected during PeerProfile query"
            ))),
            other => Err(ClientError::Transport(format!(
                "unexpected PeerProfile response: {other:?}"
            ))),
        }
    }

    /// Resolves a target `PeerRole::Node` by its `--name` nickname via authenticated E2E
    /// `PeerProfile` verification (even under `hub_visible`, Hub-reported `PeerJoined.nickname`
    /// is never trusted — `ORBX-02`).
    pub async fn resolve_node_by_name(
        &mut self,
        expected_name: &str,
        timeout: Duration,
    ) -> Result<PeerId, ClientError> {
        let target_name = expected_name.trim();
        if target_name.is_empty() {
            return Err(ClientError::InvalidArgument(
                "--node nickname cannot be empty".to_string(),
            ));
        }

        // 1. Check already E2E-verified nicknames, newest PeerId first.
        if let Some(pid) = self.find_cached_node_by_name(target_name) {
            return Ok(pid);
        }

        // 2. Probe currently known Node peers over E2E Double Ratchet (newest first).
        let candidates: Vec<PeerId> = self
            .channel
            .as_ref()
            .map(|ch| {
                let mut nodes: Vec<PeerId> = ch
                    .known_peers
                    .iter()
                    .filter(|(_, role)| *role == PeerRole::Node)
                    .map(|(pid, _)| *pid)
                    .collect();
                nodes.sort_by(|a, b| b.as_u32().cmp(&a.as_u32()));
                nodes
            })
            .unwrap_or_default();

        for pid in candidates {
            match self.query_peer_profile(pid).await {
                Ok(Some(nick)) if nick == target_name => return Ok(pid),
                Err(err @ ClientError::PolicyViolation(_)) => return Err(err),
                _ => {}
            }
        }

        // 3. Wait for newly joining Node peers up to `timeout`, always verifying via E2E PeerProfile.
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ClientError::Remote {
                    code: proto::ErrorCode::PeerNotFound,
                    msg: format!("no active node named '{target_name}' found in channel"),
                });
            }
            match tokio::time::timeout(remaining, self.transport.recv_control()).await {
                Ok(Ok(Some(ControlMsg::PeerJoined {
                    peer_id,
                    role,
                    ..
                }))) => {
                    let pid = PeerId::new(peer_id);
                    if let Some(ch) = &mut self.channel
                        && ch.known_peers.iter().all(|(id, _)| *id != pid)
                    {
                        ch.known_peers.push((pid, role));
                    }
                    if role == PeerRole::Node {
                        match self.query_peer_profile(pid).await {
                            Ok(Some(e2e_nick)) if e2e_nick == target_name => return Ok(pid),
                            Err(err @ ClientError::PolicyViolation(_)) => return Err(err),
                            _ => {}
                        }
                    }
                }
                Ok(Ok(Some(ControlMsg::PeerDisconnected { peer_id, .. }))) => {
                    let disc_pid = PeerId::new(peer_id);
                    if let Some(ch) = &mut self.channel {
                        ch.known_peers.retain(|(id, _)| *id != disc_pid);
                        ch.peer_nicknames.remove(&disc_pid);
                    }
                }
                Ok(Ok(Some(ControlMsg::Error { code, msg }))) => {
                    return Err(ClientError::Remote { code, msg });
                }
                Ok(Ok(Some(_))) => continue,
                Ok(Ok(None)) => {
                    return Err(ClientError::PeerDisconnected(
                        "hub control stream closed while searching for node".to_string(),
                    ));
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(ClientError::Remote {
                        code: proto::ErrorCode::PeerNotFound,
                        msg: format!("no active node named '{target_name}' found in channel"),
                    });
                }
            }
        }
    }

    fn find_cached_node_by_name(&self, target_name: &str) -> Option<PeerId> {
        let ch = self.channel.as_ref()?;
        ch.known_peers
            .iter()
            .filter(|(_, role)| *role == PeerRole::Node)
            .filter(|(pid, _)| {
                ch.peer_nicknames
                    .get(pid)
                    .map(|n| n.as_str() == target_name)
                    .unwrap_or(false)
            })
            .map(|(pid, _)| *pid)
            .max_by_key(|pid| pid.as_u32())
    }

    /// Overrides the file transfer chunk size (default `256 KiB`).
    pub fn set_chunk_size(&mut self, chunk_size: usize) {
        self.chunk_size = chunk_size.max(1024);
    }

    /// Overrides the E2E `exec` keep-alive heartbeat interval (defaults to `EXEC_HEARTBEAT_INTERVAL` = 20s).
    pub fn set_exec_heartbeat_interval(&mut self, interval: Duration) {
        self.exec_heartbeat_interval = if interval.is_zero() {
            EXEC_HEARTBEAT_INTERVAL
        } else {
            interval
        };
    }

    /// Executes a command on `target` over a Double-Ratchet encrypted `StreamType::Command` session
    /// using the default remote execution timeout (`300s`).
    pub async fn exec(
        &mut self,
        target: PeerId,
        shell: ShellType,
        command: String,
    ) -> Result<ExecResult, ClientError> {
        self.exec_with_timeout(target, shell, command, None).await
    }

    /// Executes a command on `target` over a Double-Ratchet encrypted `StreamType::Command` session
    /// with an explicit timeout (`None` = default 300s, `Some(0)` = unlimited), keeping both relay
    /// directions alive via encrypted `ExecHeartbeat` frames.
    pub async fn exec_with_timeout(
        &mut self,
        target: PeerId,
        shell: ShellType,
        command: String,
        timeout_secs: Option<u64>,
    ) -> Result<ExecResult, ClientError> {
        let id = self.next_id();
        let hb_interval = self.exec_heartbeat_interval;
        let session = self.ensure_command_session(target).await?;
        session
            .send_msg(&E2eMsg::ExecRequest {
                id,
                shell,
                command,
                timeout_secs,
            })
            .await?;

        match session
            .recv_exec_response_with_heartbeat(id, hb_interval)
            .await?
        {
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
    /// with resume, automatic adaptive LZ4 compression, and `BLAKE3` verification.
    pub async fn pull(
        &mut self,
        target: PeerId,
        remote_path: String,
        local_path: &Path,
    ) -> Result<TransferReport, ClientError> {
        self.pull_with_options(
            target,
            remote_path,
            local_path,
            TransferOptions {
                chunk_size: self.chunk_size,
                allow_compression: true,
                max_transfer_bytes: self.max_transfer_bytes,
            },
        )
        .await
    }

    /// Downloads a remote file with explicit [`TransferOptions`] (e.g. `--no-compress`).
    pub async fn pull_with_options(
        &mut self,
        target: PeerId,
        remote_path: String,
        local_path: &Path,
        options: TransferOptions,
    ) -> Result<TransferReport, ClientError> {
        let mut session = self
            .open_stream_session(target, StreamType::FileTransfer)
            .await?;
        let result =
            pull_file_over_session_with_options(&mut session, remote_path, local_path, options)
                .await;
        session.shutdown().await;
        result
    }

    /// Uploads a local file to `target` on an isolated QUIC `FileTransfer` stream
    /// with resume, automatic adaptive LZ4 compression, and `BLAKE3` verification.
    pub async fn push(
        &mut self,
        target: PeerId,
        local_path: &Path,
        remote_path: String,
    ) -> Result<TransferReport, ClientError> {
        self.push_with_options(
            target,
            local_path,
            remote_path,
            TransferOptions {
                chunk_size: self.chunk_size,
                allow_compression: true,
                max_transfer_bytes: self.max_transfer_bytes,
            },
        )
        .await
    }

    /// Uploads a local file with explicit [`TransferOptions`] (e.g. `--no-compress`).
    pub async fn push_with_options(
        &mut self,
        target: PeerId,
        local_path: &Path,
        remote_path: String,
        options: TransferOptions,
    ) -> Result<TransferReport, ClientError> {
        let mut session = self
            .open_stream_session(target, StreamType::FileTransfer)
            .await?;
        let result =
            push_file_over_session_with_options(&mut session, local_path, remote_path, options)
                .await;
        session.shutdown().await;
        result
    }

    /// Closes the underlying transport connection cleanly.
    pub fn close(&self) {
        self.transport.close();
    }

    fn handshake_context(&self) -> HandshakeContext {
        let (channel_id, self_peer_id) = self
            .channel
            .as_ref()
            .map(|c| (c.channel_id.clone(), c.self_peer_id))
            .unwrap_or_else(|| (String::new(), PeerId::new(0)));
        HandshakeContext {
            channel_id,
            hub_pin_bytes: self.hub_pin_bytes,
            self_peer_id,
            e2e_psk: self.channel_e2e_psk.clone(),
        }
    }

    async fn open_stream_session(
        &mut self,
        target: PeerId,
        stream_type: StreamType,
    ) -> Result<E2eStreamSession, ClientError> {
        let stream = self
            .transport
            .open_relay_stream(target, stream_type)
            .await?;
        if self.use_authenticated_handshake {
            let ctx = self.handshake_context();
            let pinned = self
                .expected_node_key
                .or_else(|| self.pinned_node_keys.get(&target).copied());
            let session = E2eStreamSession::connect_initiator_authenticated(
                target,
                stream_type,
                stream,
                &ctx,
                &self.controller_identity,
                pinned,
            )
            .await?;
            if let Some(node_pk) = session.remote_identity() {
                self.pinned_node_keys.entry(target).or_insert(node_pk);
            }
            if let Some(sas) = session.connection_sas() {
                self.peer_sas.insert(target, sas.to_string());
            }
            Ok(session)
        } else {
            E2eStreamSession::connect_initiator(target, stream_type, stream).await
        }
    }

    async fn ensure_command_session(
        &mut self,
        target: PeerId,
    ) -> Result<&mut E2eStreamSession, ClientError> {
        if !self.command_sessions.contains_key(&target) {
            let session = self
                .open_stream_session(target, StreamType::Command)
                .await?;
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
