//! Core Hub application service (`HubService`).
//!
//! Coordinates peer registration, Host authentication, channel lifecycle,
//! Argon2id password verification, blind-routing authorization, and disconnect broadcasts.

use crypto::PasswordHasherPort;
use dashmap::DashMap;
use proto::{ChannelId, ControlMsg, ErrorCode, PeerId, PeerRole};
use rand_core::{OsRng, RngCore};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

use crate::domain::{
    Channel, ChannelPasswordHash, ChannelRules, ChannelStatusSummary, HubStatusSnapshot, Peer,
    SharedHubConfig,
};
use crate::error::HubError;
use crate::ports::{PeerControlSink, RateLimitDecision, RateLimiterPort};

/// Entry binding a domain [`Peer`] to its control notification sink.
struct PeerEntry {
    peer: Peer,
    sink: Arc<dyn PeerControlSink>,
}

/// Transport-agnostic core application service for `orbinvexa-hub`.
pub struct HubService {
    config: SharedHubConfig,
    hasher: Arc<dyn PasswordHasherPort>,
    rate_limiter: Arc<dyn RateLimiterPort>,
    next_peer_id: AtomicU32,
    peers: DashMap<PeerId, PeerEntry>,
    channels: DashMap<ChannelId, Channel>,
}

impl HubService {
    /// Constructs a new `HubService` with injected Hexagonal ports.
    pub fn new(
        config: SharedHubConfig,
        hasher: Arc<dyn PasswordHasherPort>,
        rate_limiter: Arc<dyn RateLimiterPort>,
    ) -> Self {
        Self {
            config,
            hasher,
            rate_limiter,
            // PeerId(0) is reserved for PeerId::HUB
            next_peer_id: AtomicU32::new(1),
            peers: DashMap::new(),
            channels: DashMap::new(),
        }
    }

    /// Returns a reference to the shared runtime configuration.
    #[inline]
    pub fn config(&self) -> &SharedHubConfig {
        &self.config
    }

    /// Returns a reference to the IP rate-limiter port.
    #[inline]
    pub fn rate_limiter(&self) -> &Arc<dyn RateLimiterPort> {
        &self.rate_limiter
    }

    /// Registers a newly accepted peer connection if below `max_total_connections`.
    pub fn register_peer(
        &self,
        remote_ip: IpAddr,
        sink: Arc<dyn PeerControlSink>,
    ) -> Result<PeerId, HubError> {
        let cfg = self.config.snapshot();
        if self.peers.len() >= cfg.max_total_connections {
            return Err(HubError::domain(
                ErrorCode::RateLimited,
                format!(
                    "hub reached max_total_connections ({})",
                    cfg.max_total_connections
                ),
            ));
        }

        let peer_id = self.allocate_peer_id();
        let hub_authed = !cfg.require_hub_auth;
        let host_authed = !cfg.require_host_auth;
        let peer = Peer::new(peer_id, remote_ip, hub_authed, host_authed);
        self.peers.insert(peer_id, PeerEntry { peer, sink });
        Ok(peer_id)
    }

    /// Handles a single control-plane [`ControlMsg`] from `peer_id`.
    ///
    /// Returns `(Option<ControlMsg>, RateLimitDecision)` where `None` + `Drop`
    /// indicates the connection should be silently dropped without replying.
    pub async fn handle_control_msg(
        &self,
        peer_id: PeerId,
        msg: ControlMsg,
    ) -> (Option<ControlMsg>, RateLimitDecision) {
        let remote_ip = match self.peers.get(&peer_id) {
            Some(entry) => entry.peer.remote_ip,
            None => {
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::PeerNotFound,
                        msg: "peer not registered".to_string(),
                    }),
                    RateLimitDecision::Allow,
                );
            }
        };

        let rate_decision = self.rate_limiter.check_control_request(remote_ip);
        if matches!(rate_decision, RateLimitDecision::Drop) {
            return (None, RateLimitDecision::Drop);
        }

        match msg {
            ControlMsg::AuthRequest {
                mut token,
                mut hub_password,
            } => {
                let result = self
                    .handle_auth(peer_id, remote_ip, token.as_deref(), hub_password.as_deref())
                    .await;
                if let Some(ref mut t) = token {
                    t.zeroize();
                }
                if let Some(ref mut p) = hub_password {
                    p.zeroize();
                }
                result
            }
            ControlMsg::CreateChannel {
                mut password,
                max_peers,
                chunk_size,
            } => {
                let res = self
                    .handle_create_channel(peer_id, password.as_deref(), max_peers, chunk_size)
                    .await;
                if let Some(ref mut p) = password {
                    p.zeroize();
                }
                (Some(res), rate_decision)
            }
            ControlMsg::JoinChannel {
                channel_id,
                mut password,
                role,
            } => {
                let res = self
                    .handle_join_channel(peer_id, remote_ip, &channel_id, password.as_deref(), role)
                    .await;
                if let Some(ref mut p) = password {
                    p.zeroize();
                }
                res
            }
            _ => (
                Some(ControlMsg::Error {
                    code: ErrorCode::InvalidMessage,
                    msg: "unsupported client-to-hub control message".to_string(),
                }),
                rate_decision,
            ),
        }
    }

    /// Verifies whether `sender_id` is authorized to blind-relay a stream to `target_id`.
    ///
    /// Both peers must belong to the same channel and be distinct.
    pub fn authorize_blind_route(&self, sender_id: PeerId, target_id: PeerId) -> Result<(), HubError> {
        if sender_id == target_id || target_id.is_hub() {
            return Err(HubError::domain(
                ErrorCode::InvalidMessage,
                "invalid blind relay target peer id",
            ));
        }

        let sender_channel = self
            .peers
            .get(&sender_id)
            .and_then(|e| e.peer.channel_id.clone())
            .ok_or_else(|| {
                HubError::domain(
                    ErrorCode::ChannelNotFound,
                    "sender has not joined a channel",
                )
            })?;

        let target_in_channel = self
            .channels
            .get(&sender_channel)
            .map(|ch| ch.contains_peer(target_id))
            .unwrap_or(false);

        if !target_in_channel {
            return Err(HubError::domain(
                ErrorCode::PeerNotFound,
                format!("target {target_id} is not in channel '{sender_channel}'"),
            ));
        }

        Ok(())
    }

    /// Removes `peer_id` on disconnect and notifies all remaining peers in the same channel.
    pub fn on_peer_disconnected(&self, peer_id: PeerId, reason: impl Into<String>) {
        let reason_str = reason.into();
        let removed = self.peers.remove(&peer_id);
        let Some((_, entry)) = removed else {
            return;
        };

        let Some(channel_id) = entry.peer.channel_id else {
            return;
        };

        let remaining_peers: Vec<PeerId> = {
            let mut should_remove_channel = false;
            let remaining = if let Some(mut channel) = self.channels.get_mut(&channel_id) {
                let left = channel.remove_peer(peer_id);
                should_remove_channel = channel.is_empty();
                left
            } else {
                Vec::new()
            };

            if should_remove_channel {
                self.channels.remove(&channel_id);
            }
            remaining
        };

        let notification = ControlMsg::PeerDisconnected {
            peer_id: peer_id.as_u32(),
            reason: reason_str,
        };

        for other_id in remaining_peers {
            if let Some(other) = self.peers.get(&other_id) {
                other.sink.send_control(notification.clone());
            }
        }
    }

    /// Updates the global `max_peers_per_channel` runtime limit via `ArcSwap`.
    pub fn set_global_max_peers(&self, max_peers: u16) -> Result<u16, HubError> {
        self.config.set_max_peers_per_channel(max_peers)
    }

    /// Hot-reloads the IP Token Bucket rate-limiter capacity and refill rate at runtime.
    pub fn set_rate_limit(
        &self,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Result<(f64, f64), HubError> {
        self.rate_limiter.update_limits(capacity, refill_per_sec)?;
        self.config.set_rate_limit(capacity, refill_per_sec)
    }

    /// Produces a snapshot of active connections and channels for the console `status` command.
    pub fn status_snapshot(&self, active_bind_addr: std::net::SocketAddr) -> HubStatusSnapshot {
        let cfg = self.config.snapshot();
        let (rate_limit_capacity, rate_limit_refill_per_sec) = self.rate_limiter.current_limits();
        let mut channels: Vec<ChannelStatusSummary> = self
            .channels
            .iter()
            .map(|entry| {
                let ch = entry.value();
                ChannelStatusSummary {
                    channel_id: ch.id.as_str().to_string(),
                    peer_count: ch.peers.len(),
                    max_peers: ch.rules.max_peers.min(cfg.max_peers_per_channel),
                    password_protected: ch.is_password_protected(),
                }
            })
            .collect();
        channels.sort_by(|a, b| a.channel_id.cmp(&b.channel_id));

        HubStatusSnapshot {
            bind_addr: active_bind_addr,
            active_connections: self.peers.len(),
            max_total_connections: cfg.max_total_connections,
            global_max_peers_per_channel: cfg.max_peers_per_channel,
            require_host_auth: cfg.require_host_auth,
            require_hub_auth: cfg.require_hub_auth,
            rate_limit_capacity,
            rate_limit_refill_per_sec,
            channels,
        }
    }

    async fn handle_auth(
        &self,
        peer_id: PeerId,
        remote_ip: IpAddr,
        token: Option<&str>,
        hub_password: Option<&str>,
    ) -> (Option<ControlMsg>, RateLimitDecision) {
        let cfg = self.config.snapshot();

        // Layer 1: Hub access password (Argon2id verified when require_hub_auth = true)
        if cfg.require_hub_auth {
            let already_hub_authed = self
                .peers
                .get(&peer_id)
                .map(|e| e.peer.hub_authenticated)
                .unwrap_or(false);

            if !already_hub_authed {
                let Some(phc) = cfg.hub_password_hash.as_ref().map(|h| h.as_phc().to_string())
                else {
                    return (
                        Some(ControlMsg::Error {
                            code: ErrorCode::InternalError,
                            msg: "hub access password hash missing".to_string(),
                        }),
                        RateLimitDecision::Allow,
                    );
                };

                let Some(candidate) = hub_password else {
                    let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                    if matches!(penalty, RateLimitDecision::Drop) {
                        return (None, RateLimitDecision::Drop);
                    }
                    return (
                        Some(ControlMsg::AuthResponse {
                            authenticated: false,
                            peer_id: None,
                            reason: Some("hub access password required".to_string()),
                        }),
                        penalty,
                    );
                };

                let candidate_owned = candidate.to_string();
                let hasher = Arc::clone(&self.hasher);
                let verify_res = tokio::task::spawn_blocking(move || {
                    let mut pw_buf = candidate_owned;
                    let res = hasher.verify_password(&pw_buf, &phc);
                    pw_buf.zeroize();
                    res
                })
                .await;

                let verified = matches!(verify_res, Ok(Ok(true)));
                if !verified {
                    let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                    if matches!(penalty, RateLimitDecision::Drop) {
                        return (None, RateLimitDecision::Drop);
                    }
                    return (
                        Some(ControlMsg::AuthResponse {
                            authenticated: false,
                            peer_id: None,
                            reason: Some("invalid hub access password".to_string()),
                        }),
                        penalty,
                    );
                }

                if let Some(mut entry) = self.peers.get_mut(&peer_id) {
                    entry.peer.hub_authenticated = true;
                }
            }
        }

        // Layer 2: Host master token (when require_host_auth = true)
        if !cfg.require_host_auth {
            if let Some(mut entry) = self.peers.get_mut(&peer_id) {
                entry.peer.host_authenticated = true;
            }
            return (
                Some(ControlMsg::AuthResponse {
                    authenticated: true,
                    peer_id: Some(peer_id.as_u32()),
                    reason: None,
                }),
                RateLimitDecision::Allow,
            );
        }

        // If a Node authenticated with only `hub_password` (no Host token sent), allow
        // Hub-level authentication so it can call `JoinChannel { role: PeerRole::Node }`.
        if token.is_none() && cfg.require_hub_auth && hub_password.is_some() {
            return (
                Some(ControlMsg::AuthResponse {
                    authenticated: true,
                    peer_id: Some(peer_id.as_u32()),
                    reason: None,
                }),
                RateLimitDecision::Allow,
            );
        }

        let valid = match (&cfg.host_master_token, token) {
            (Some(master), Some(candidate)) => master.verify(candidate),
            _ => false,
        };

        if valid {
            if let Some(mut entry) = self.peers.get_mut(&peer_id) {
                entry.peer.host_authenticated = true;
            }
            (
                Some(ControlMsg::AuthResponse {
                    authenticated: true,
                    peer_id: Some(peer_id.as_u32()),
                    reason: None,
                }),
                RateLimitDecision::Allow,
            )
        } else {
            let penalty = self.rate_limiter.record_auth_failure(remote_ip);
            if matches!(penalty, RateLimitDecision::Drop) {
                return (None, RateLimitDecision::Drop);
            }
            (
                Some(ControlMsg::AuthResponse {
                    authenticated: false,
                    peer_id: None,
                    reason: Some("invalid host master token".to_string()),
                }),
                penalty,
            )
        }
    }

    async fn handle_create_channel(
        &self,
        peer_id: PeerId,
        password: Option<&str>,
        requested_max_peers: u16,
        requested_chunk_size: u32,
    ) -> ControlMsg {
        let cfg = self.config.snapshot();

        let (hub_authed, host_authed, already_in_channel) = match self.peers.get(&peer_id) {
            Some(e) => (
                e.peer.hub_authenticated,
                e.peer.host_authenticated,
                e.peer.channel_id.is_some(),
            ),
            None => {
                return ControlMsg::Error {
                    code: ErrorCode::PeerNotFound,
                    msg: "peer not registered".to_string(),
                };
            }
        };

        if cfg.require_hub_auth && !hub_authed {
            return ControlMsg::Error {
                code: ErrorCode::AuthFailed,
                msg: "hub access password required before creating a channel".to_string(),
            };
        }

        if cfg.require_host_auth && !host_authed {
            return ControlMsg::Error {
                code: ErrorCode::AuthFailed,
                msg: "host authentication required before creating a channel".to_string(),
            };
        }

        if already_in_channel {
            return ControlMsg::Error {
                code: ErrorCode::InvalidMessage,
                msg: "peer is already attached to a channel".to_string(),
            };
        }

        let rules = match ChannelRules::resolve(
            requested_max_peers,
            requested_chunk_size,
            cfg.max_peers_per_channel,
        ) {
            Ok(r) => r,
            Err(err) => {
                return ControlMsg::Error {
                    code: err.error_code(),
                    msg: err.to_string(),
                };
            }
        };

        let password_hash = if let Some(pw) = password {
            let pw_owned = pw.to_string();
            let hasher = Arc::clone(&self.hasher);
            let hash_res = tokio::task::spawn_blocking(move || {
                let mut pw_buf = pw_owned;
                let res = hasher.hash_password(&pw_buf);
                pw_buf.zeroize();
                res
            })
            .await;

            match hash_res {
                Ok(Ok(phc)) => match ChannelPasswordHash::new(phc) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        return ControlMsg::Error {
                            code: err.error_code(),
                            msg: err.to_string(),
                        };
                    }
                },
                Ok(Err(err)) => {
                    return ControlMsg::Error {
                        code: ErrorCode::CryptoError,
                        msg: format!("password hashing failed: {err}"),
                    };
                }
                Err(_) => {
                    return ControlMsg::Error {
                        code: ErrorCode::InternalError,
                        msg: "password hashing worker interrupted".to_string(),
                    };
                }
            }
        } else {
            None
        };

        let channel_id = match generate_channel_id() {
            Ok(id) => id,
            Err(err) => {
                return ControlMsg::Error {
                    code: err.error_code(),
                    msg: err.to_string(),
                };
            }
        };

        let channel = Channel::new(channel_id.clone(), peer_id, rules, password_hash);
        self.channels.insert(channel_id.clone(), channel);

        if let Some(mut entry) = self.peers.get_mut(&peer_id) {
            entry.peer.channel_id = Some(channel_id.clone());
            entry.peer.role = Some(PeerRole::Host);
        }

        ControlMsg::ChannelCreated {
            channel_id: channel_id.into_inner(),
            peer_id: peer_id.as_u32(),
            max_peers: rules.max_peers,
            chunk_size: rules.chunk_size,
        }
    }

    async fn handle_join_channel(
        &self,
        peer_id: PeerId,
        remote_ip: IpAddr,
        channel_id_raw: &str,
        password: Option<&str>,
        role: PeerRole,
    ) -> (Option<ControlMsg>, RateLimitDecision) {
        let cfg = self.config.snapshot();

        if cfg.require_hub_auth {
            let hub_authed = self
                .peers
                .get(&peer_id)
                .map(|e| e.peer.hub_authenticated)
                .unwrap_or(false);
            if !hub_authed {
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::AuthFailed,
                        msg: "hub access password required before joining a channel".to_string(),
                    }),
                    RateLimitDecision::Allow,
                );
            }
        }

        if role == PeerRole::Host && cfg.require_host_auth {
            let host_authed = self
                .peers
                .get(&peer_id)
                .map(|e| e.peer.host_authenticated)
                .unwrap_or(false);
            if !host_authed {
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::AuthFailed,
                        msg: "host authentication required for Host role".to_string(),
                    }),
                    RateLimitDecision::Allow,
                );
            }
        }

        let channel_id = match ChannelId::new(channel_id_raw) {
            Ok(id) => id,
            Err(err) => {
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::InvalidMessage,
                        msg: err.to_string(),
                    }),
                    RateLimitDecision::Allow,
                );
            }
        };

        let stored_hash: Option<String> = match self.channels.get(&channel_id) {
            Some(ch) => ch.password_hash.as_ref().map(|h| h.as_phc().to_string()),
            None => {
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::ChannelNotFound,
                        msg: format!("channel '{channel_id}' not found"),
                    }),
                    RateLimitDecision::Allow,
                );
            }
        };

        if let Some(phc) = stored_hash {
            let Some(candidate) = password else {
                let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                if matches!(penalty, RateLimitDecision::Drop) {
                    return (None, RateLimitDecision::Drop);
                }
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::InvalidPassword,
                        msg: "channel password is required".to_string(),
                    }),
                    penalty,
                );
            };

            let candidate_owned = candidate.to_string();
            let hasher = Arc::clone(&self.hasher);
            let verify_res = tokio::task::spawn_blocking(move || {
                let mut pw_buf = candidate_owned;
                let res = hasher.verify_password(&pw_buf, &phc);
                pw_buf.zeroize();
                res
            })
            .await;

            let verified = match verify_res {
                Ok(Ok(ok)) => ok,
                _ => false,
            };

            if !verified {
                let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                if matches!(penalty, RateLimitDecision::Drop) {
                    return (None, RateLimitDecision::Drop);
                }
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::InvalidPassword,
                        msg: "invalid channel password".to_string(),
                    }),
                    penalty,
                );
            }
        }

        let existing_peers: Vec<(PeerId, PeerRole)> = {
            let Some(mut channel) = self.channels.get_mut(&channel_id) else {
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::ChannelNotFound,
                        msg: format!("channel '{channel_id}' no longer exists"),
                    }),
                    RateLimitDecision::Allow,
                );
            };

            if let Err(err) = channel.add_peer(peer_id, role, cfg.max_peers_per_channel) {
                return (
                    Some(ControlMsg::Error {
                        code: err.error_code(),
                        msg: err.to_string(),
                    }),
                    RateLimitDecision::Allow,
                );
            }

            let mut list: Vec<(PeerId, PeerRole)> = channel
                .peers
                .iter()
                .filter(|(id, _)| **id != peer_id)
                .map(|(id, r)| (*id, *r))
                .collect();
            list.sort_by_key(|(id, _)| id.as_u32());
            list
        };

        if let Some(mut entry) = self.peers.get_mut(&peer_id) {
            entry.peer.channel_id = Some(channel_id.clone());
            entry.peer.role = Some(role);
        }

        let joined_msg = ControlMsg::PeerJoined {
            channel_id: channel_id.as_str().to_string(),
            peer_id: peer_id.as_u32(),
            role,
        };

        // Notify all existing peers in the channel about the newcomer,
        // and inform the newcomer about existing peers as well.
        for (other_id, other_role) in existing_peers {
            if let Some(other_entry) = self.peers.get(&other_id) {
                other_entry.sink.send_control(joined_msg.clone());
            }
            if let Some(self_entry) = self.peers.get(&peer_id) {
                self_entry.sink.send_control(ControlMsg::PeerJoined {
                    channel_id: channel_id.as_str().to_string(),
                    peer_id: other_id.as_u32(),
                    role: other_role,
                });
            }
        }

        (Some(joined_msg), RateLimitDecision::Allow)
    }

    fn allocate_peer_id(&self) -> PeerId {
        loop {
            let raw = self.next_peer_id.fetch_add(1, Ordering::Relaxed);
            if raw != 0 {
                return PeerId::new(raw);
            }
        }
    }
}

fn generate_channel_id() -> Result<ChannelId, HubError> {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(3 + bytes.len() * 2);
    hex.push_str("ch_");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(ChannelId::new(hex)?)
}
