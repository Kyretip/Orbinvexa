//! Core Hub application service (`HubService`).
//!
//! Coordinates peer registration, dual-layer authentication, channel lifecycle,
//! Argon2id password verification, zero-trust nickname policy enforcement,
//! blind-routing authorization, disconnect broadcasts, and live admin controls.

use arc_swap::ArcSwap;
use crypto::PasswordHasherPort;
use dashmap::DashMap;
use proto::{ChannelId, ControlMsg, ErrorCode, NicknamePolicy, PeerId, PeerRole};
use rand_core::{OsRng, RngCore};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::{Zeroize, Zeroizing};

use crate::application::PressureController;
use crate::domain::{
    Channel, ChannelPasswordHash, ChannelRules, ChannelStatusSummary, HubCliOverrides, HubConfig,
    HubFileConfig, HubStatusSnapshot, Peer, PeerStatusSummary, SharedHubConfig,
};
use crate::error::HubError;
use crate::ports::{PeerControlSink, RateLimitDecision, RateLimiterPort, RelayEndpointPort};

/// Uniform external error message returned on auth / channel-join credential failures
/// to eliminate channel-existence and missing-vs-invalid password oracles.
pub const INVALID_CREDENTIALS_MSG: &str = "invalid credentials";

/// Fallback valid Argon2id PHC string if a custom test hasher fails during startup dummy init.
const FALLBACK_DUMMY_PHC: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Default timeout waiting for an `Argon2id` KDF semaphore permit before returning `ServerBusy`.
pub const DEFAULT_KDF_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Default minimum idle age before a peer becomes eligible for critical-pressure eviction.
pub const DEFAULT_PRESSURE_EVICT_MIN_IDLE: Duration = Duration::from_secs(5);

/// Returns current wall-clock timestamp in milliseconds since UNIX epoch.
#[inline]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Entry binding a domain [`Peer`] to its control notification sink and lock-free activity clock.
struct PeerEntry {
    peer: Peer,
    sink: Arc<dyn PeerControlSink>,
    last_activity_epoch_ms: Arc<AtomicU64>,
}

/// Transport-agnostic core application service for `orbinvexa-hub`.
pub struct HubService {
    config: SharedHubConfig,
    hasher: Arc<dyn PasswordHasherPort>,
    rate_limiter: Arc<dyn RateLimiterPort>,
    pressure: Arc<PressureController>,
    kdf_semaphore: ArcSwap<Semaphore>,
    kdf_acquire_timeout: Duration,
    pressure_evict_min_idle: Duration,
    channel_ttl_override: Option<Duration>,
    master_grace_override: Option<Duration>,
    dummy_phc: Zeroizing<String>,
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
        let snap = config.snapshot();
        let pressure = Arc::new(PressureController::new(
            snap.max_total_connections,
            snap.bulk_cap_mbps,
        ));
        let kdf_permits = snap.max_concurrent_kdf.max(1);
        let dummy_phc = Zeroizing::new(
            hasher
                .hash_password("orbinvexa-dummy-timing-equalizer-2026")
                .unwrap_or_else(|_| FALLBACK_DUMMY_PHC.to_string()),
        );
        Self {
            config,
            hasher,
            rate_limiter,
            pressure,
            kdf_semaphore: ArcSwap::from_pointee(Semaphore::new(kdf_permits)),
            kdf_acquire_timeout: DEFAULT_KDF_ACQUIRE_TIMEOUT,
            pressure_evict_min_idle: DEFAULT_PRESSURE_EVICT_MIN_IDLE,
            channel_ttl_override: None,
            master_grace_override: None,
            dummy_phc,
            // PeerId(0) is reserved for PeerId::HUB
            next_peer_id: AtomicU32::new(1),
            peers: DashMap::new(),
            channels: DashMap::new(),
        }
    }

    /// Overrides the KDF semaphore acquisition timeout (useful for deterministic overload tests).
    pub fn with_kdf_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.kdf_acquire_timeout = timeout;
        self
    }

    /// Overrides the minimum idle age required before pressure-based eviction (useful for tests).
    pub fn with_pressure_evict_min_idle(mut self, min_idle: Duration) -> Self {
        self.pressure_evict_min_idle = min_idle;
        self
    }

    /// Overrides the effective channel TTL duration (useful for sub-second deterministic tests).
    pub fn with_channel_ttl_override(mut self, ttl: Duration) -> Self {
        self.channel_ttl_override = Some(ttl);
        self
    }

    /// Overrides the Master grace timeout duration (useful for sub-second deterministic tests).
    pub fn with_master_grace_override(mut self, grace: Duration) -> Self {
        self.master_grace_override = Some(grace);
        self
    }

    #[inline]
    fn effective_master_grace(&self) -> Duration {
        self.master_grace_override.unwrap_or_else(|| {
            Duration::from_secs(self.config.snapshot().master_grace_timeout_secs)
        })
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

    /// Returns a reference to the autonomous lock-free [`PressureController`].
    #[inline]
    pub fn pressure(&self) -> &Arc<PressureController> {
        &self.pressure
    }

    /// Returns the lock-free `last_activity_epoch_ms` handle for `peer_id` so relay loops can
    /// stamp activity without touching `DashMap`.
    #[inline]
    pub fn peer_activity_handle(&self, peer_id: PeerId) -> Option<Arc<AtomicU64>> {
        self.peers
            .get(&peer_id)
            .map(|e| Arc::clone(&e.last_activity_epoch_ms))
    }

    /// Stamps `peer_id`'s `last_activity_epoch_ms` with the current timestamp.
    #[inline]
    pub fn touch_peer_activity(&self, peer_id: PeerId) {
        if let Some(entry) = self.peers.get(&peer_id) {
            entry
                .last_activity_epoch_ms
                .store(now_epoch_ms(), Ordering::Relaxed);
        }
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
        let last_activity_epoch_ms = Arc::new(AtomicU64::new(now_epoch_ms()));
        self.peers.insert(
            peer_id,
            PeerEntry {
                peer,
                sink,
                last_activity_epoch_ms,
            },
        );
        self.pressure
            .set_connection_counts(self.peers.len(), cfg.max_total_connections);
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
        self.handle_control_msg_with_endpoint(peer_id, msg, None)
            .await
    }

    /// Handles a single control-plane [`ControlMsg`] with an optional [`RelayEndpointPort`]
    /// so owner-initiated `CloseChannel` can immediately terminate all other peers' QUIC connections.
    pub async fn handle_control_msg_with_endpoint(
        &self,
        peer_id: PeerId,
        msg: ControlMsg,
        endpoint: Option<&dyn RelayEndpointPort>,
    ) -> (Option<ControlMsg>, RateLimitDecision) {
        let remote_ip = match self.peers.get(&peer_id) {
            Some(entry) => {
                entry
                    .last_activity_epoch_ms
                    .store(now_epoch_ms(), Ordering::Relaxed);
                entry.peer.remote_ip
            }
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
                    .handle_create_channel(
                        peer_id,
                        password.as_deref(),
                        max_peers,
                        chunk_size,
                        None,
                        false,
                    )
                    .await;
                if let Some(ref mut p) = password {
                    p.zeroize();
                }
                (Some(res), rate_decision)
            }
            ControlMsg::CreateChannelV2 {
                mut password,
                max_peers,
                chunk_size,
                requested_ttl_secs,
            } => {
                let res = self
                    .handle_create_channel(
                        peer_id,
                        password.as_deref(),
                        max_peers,
                        chunk_size,
                        requested_ttl_secs,
                        true,
                    )
                    .await;
                if let Some(ref mut p) = password {
                    p.zeroize();
                }
                (Some(res), rate_decision)
            }
            ControlMsg::CloseChannel {
                channel_id,
                mut owner_token,
            } => {
                let res = self.handle_close_channel_msg(peer_id, &channel_id, &owner_token, endpoint);
                owner_token.zeroize();
                (Some(res), rate_decision)
            }
            ControlMsg::ReclaimChannelOwnership {
                channel_id,
                mut owner_token,
            } => {
                let res = self.handle_reclaim_ownership(peer_id, &channel_id, &owner_token);
                owner_token.zeroize();
                (Some(res), rate_decision)
            }
            ControlMsg::JoinChannel {
                channel_id,
                mut password,
                role,
                mut nickname,
            } => {
                let res = self
                    .handle_join_channel(
                        peer_id,
                        remote_ip,
                        &channel_id,
                        password.as_deref(),
                        role,
                        nickname.as_deref(),
                    )
                    .await;
                if let Some(ref mut p) = password {
                    p.zeroize();
                }
                if let Some(ref mut n) = nickname {
                    n.zeroize();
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
        self.on_peer_disconnected_with_endpoint(peer_id, reason, None);
    }

    /// Removes `peer_id` on disconnect, preserves the immediate 0-peer deletion rule,
    /// and starts the Master grace window (or closes immediately if grace == 0) when the
    /// channel owner disconnects without calling `CloseChannel`.
    pub fn on_peer_disconnected_with_endpoint(
        &self,
        peer_id: PeerId,
        reason: impl Into<String>,
        endpoint: Option<&dyn RelayEndpointPort>,
    ) {
        let reason_str = reason.into();
        let removed = self.peers.remove(&peer_id);
        let Some((_, entry)) = removed else {
            return;
        };
        self.pressure.set_connection_counts(
            self.peers.len(),
            self.config.snapshot().max_total_connections,
        );

        let Some(channel_id) = entry.peer.channel_id else {
            return;
        };

        let grace = self.effective_master_grace();
        let mut close_immediately = false;
        let remaining_peers: Vec<PeerId> = {
            let mut should_remove_channel = false;
            let remaining = if let Some(mut channel) = self.channels.get_mut(&channel_id) {
                let left = channel.remove_peer(peer_id);
                if channel.is_empty() {
                    should_remove_channel = true;
                } else if channel.owner_peer_id == Some(peer_id) {
                    channel.owner_peer_id = None;
                    channel.owner_disconnected_at = Some(Instant::now());
                    if grace.is_zero() {
                        should_remove_channel = true;
                        close_immediately = true;
                    }
                }
                left
            } else {
                Vec::new()
            };

            if should_remove_channel {
                self.channels.remove(&channel_id);
            }
            remaining
        };

        if close_immediately {
            for other_id in remaining_peers {
                self.peers.remove(&other_id);
                if let Some(ep) = endpoint {
                    let _ = ep.disconnect_peer(
                        other_id,
                        "channel closed: master disconnected (grace=0s)",
                    );
                }
            }
            self.pressure.set_connection_counts(
                self.peers.len(),
                self.config.snapshot().max_total_connections,
            );
            return;
        }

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

    /// Immediately disconnects a target peer and removes it from its channel without affecting other peers.
    pub fn kick_peer(
        &self,
        peer_id: PeerId,
        endpoint: &dyn RelayEndpointPort,
    ) -> Result<(), HubError> {
        if !self.peers.contains_key(&peer_id) {
            return Err(HubError::domain(
                ErrorCode::PeerNotFound,
                format!("peer {peer_id} is not connected"),
            ));
        }

        let _ = endpoint.disconnect_peer(peer_id, "kicked by hub administrator");
        self.on_peer_disconnected(peer_id, "kicked by hub administrator");
        Ok(())
    }

    /// Immediately disconnects every peer in `channel_id_raw` and removes the channel.
    pub fn close_channel(
        &self,
        channel_id_raw: &str,
        endpoint: &dyn RelayEndpointPort,
    ) -> Result<usize, HubError> {
        let channel_id = ChannelId::new(channel_id_raw)?;
        let Some((_, channel)) = self.channels.remove(&channel_id) else {
            return Err(HubError::domain(
                ErrorCode::ChannelNotFound,
                format!("channel '{channel_id}' not found"),
            ));
        };

        let peer_ids: Vec<PeerId> = channel.peers.keys().copied().collect();
        let count = peer_ids.len();

        for peer_id in peer_ids {
            self.peers.remove(&peer_id);
            let _ = endpoint.disconnect_peer(peer_id, "channel closed by hub administrator");
        }
        self.pressure.set_connection_counts(
            self.peers.len(),
            self.config.snapshot().max_total_connections,
        );

        Ok(count)
    }

    /// Background lifecycle reaper sweeping:
    /// 1. Channels whose mandatory TTL (`expires_at`) has elapsed, and
    /// 2. Orphaned channels whose Master disconnected without closing and exceeded `master_grace_timeout_secs`.
    ///
    /// Expired channels (including their `Argon2id` password hashes and `owner_token_hash`)
    /// are dropped immediately from RAM and all attached peers are cleanly disconnected.
    pub fn sweep_expired_channels(&self, endpoint: &dyn RelayEndpointPort) -> usize {
        let now = Instant::now();
        let grace = self.effective_master_grace();

        let expired: Vec<(ChannelId, &'static str)> = self
            .channels
            .iter()
            .filter_map(|entry| {
                let ch = entry.value();
                if ch.is_expired(now) {
                    Some((entry.key().clone(), "channel TTL expired"))
                } else if ch.is_owner_grace_expired(now, grace) {
                    Some((
                        entry.key().clone(),
                        "channel closed: master grace period expired",
                    ))
                } else {
                    None
                }
            })
            .collect();

        let mut closed_channels = 0usize;
        for (channel_id, reason) in expired {
            if let Some((_, channel)) = self.channels.remove(&channel_id) {
                closed_channels += 1;
                let peer_ids: Vec<PeerId> = channel.peers.keys().copied().collect();
                for pid in peer_ids {
                    self.peers.remove(&pid);
                    let _ = endpoint.disconnect_peer(pid, reason);
                }
            }
        }

        if closed_channels > 0 {
            self.pressure.set_connection_counts(
                self.peers.len(),
                self.config.snapshot().max_total_connections,
            );
        }

        closed_channels
    }

    /// Handles owner-authenticated `ControlMsg::CloseChannel`.
    fn handle_close_channel_msg(
        &self,
        requester_id: PeerId,
        channel_id_raw: &str,
        owner_token: &[u8; 32],
        endpoint: Option<&dyn RelayEndpointPort>,
    ) -> ControlMsg {
        let channel_id = match ChannelId::new(channel_id_raw) {
            Ok(id) => id,
            Err(err) => {
                return ControlMsg::Error {
                    code: ErrorCode::InvalidMessage,
                    msg: err.to_string(),
                };
            }
        };

        let authorized = match self.channels.get(&channel_id) {
            Some(ch) => ch.verify_owner_token(owner_token),
            None => {
                return ControlMsg::Error {
                    code: ErrorCode::ChannelNotFound,
                    msg: format!("channel '{channel_id}' not found"),
                };
            }
        };

        if !authorized {
            return ControlMsg::Error {
                code: ErrorCode::PermissionDenied,
                msg: "permission denied: invalid channel owner_token".to_string(),
            };
        }

        let Some((_, channel)) = self.channels.remove(&channel_id) else {
            return ControlMsg::Error {
                code: ErrorCode::ChannelNotFound,
                msg: format!("channel '{channel_id}' not found"),
            };
        };

        let peer_ids: Vec<PeerId> = channel.peers.keys().copied().collect();
        let mut disconnected_peers = 0u32;

        for pid in peer_ids {
            if pid == requester_id {
                if let Some(mut entry) = self.peers.get_mut(&pid) {
                    entry.peer.channel_id = None;
                    entry.peer.role = None;
                }
                continue;
            }
            self.peers.remove(&pid);
            disconnected_peers = disconnected_peers.saturating_add(1);
            if let Some(ep) = endpoint {
                let _ = ep.disconnect_peer(pid, "channel closed by owner");
            }
        }
        self.pressure.set_connection_counts(
            self.peers.len(),
            self.config.snapshot().max_total_connections,
        );

        ControlMsg::ChannelClosed {
            channel_id: channel_id.into_inner(),
            disconnected_peers,
        }
    }

    /// Handles owner-authenticated `ControlMsg::ReclaimChannelOwnership` during the grace window.
    fn handle_reclaim_ownership(
        &self,
        requester_id: PeerId,
        channel_id_raw: &str,
        owner_token: &[u8; 32],
    ) -> ControlMsg {
        let channel_id = match ChannelId::new(channel_id_raw) {
            Ok(id) => id,
            Err(err) => {
                return ControlMsg::Error {
                    code: ErrorCode::InvalidMessage,
                    msg: err.to_string(),
                };
            }
        };

        let peer_in_channel = self
            .peers
            .get(&requester_id)
            .and_then(|e| e.peer.channel_id.clone())
            .is_some_and(|cid| cid == channel_id);
        if !peer_in_channel {
            return ControlMsg::Error {
                code: ErrorCode::PermissionDenied,
                msg: "must join channel before reclaiming ownership".to_string(),
            };
        }

        let mut ch = match self.channels.get_mut(&channel_id) {
            Some(c) => c,
            None => {
                return ControlMsg::Error {
                    code: ErrorCode::ChannelNotFound,
                    msg: format!("channel '{channel_id}' not found"),
                };
            }
        };

        if !ch.verify_owner_token(owner_token) {
            return ControlMsg::Error {
                code: ErrorCode::PermissionDenied,
                msg: "permission denied: invalid channel owner_token".to_string(),
            };
        }

        ch.owner_peer_id = Some(requester_id);
        ch.owner_disconnected_at = None;
        ch.peers.insert(requester_id, PeerRole::Host);
        let remaining_ttl_secs = ch.remaining_ttl_secs(Instant::now());
        drop(ch);

        if let Some(mut entry) = self.peers.get_mut(&requester_id) {
            entry.peer.role = Some(PeerRole::Host);
        }

        ControlMsg::OwnershipReclaimed {
            channel_id: channel_id.into_inner(),
            effective_ttl_secs: remaining_ttl_secs,
        }
    }

    /// Adds `ip` to the live manual IP blocklist.
    pub fn ban_ip(&self, ip: IpAddr) {
        self.rate_limiter.ban_ip(ip);
    }

    /// Removes `ip` from the live manual IP blocklist.
    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        self.rate_limiter.unban_ip(ip)
    }

    /// Updates the global `max_total_connections` runtime limit lock-free via `ArcSwap`.
    pub fn set_max_total_connections(&self, max_connections: usize) -> Result<usize, HubError> {
        let updated = self.config.set_max_total_connections(max_connections)?;
        self.pressure.set_max_total_connections(updated);
        Ok(updated)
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

    /// Reloads `orbin.yaml` / `.orbin` / `hub.toml` live without dropping active QUIC connections.
    ///
    /// Applies updated connection limits, per-channel limits, rate-limit parameters,
    /// authentication policies, and `nickname_policy` atomically.
    pub fn reload_config(&self) -> Result<String, HubError> {
        let current = self.config.snapshot();
        let path = current
            .config_path
            .clone()
            .or_else(HubFileConfig::discover_default_path)
            .ok_or_else(|| {
                HubError::Config(
                    "no config file path configured or discovered (orbin.yaml / .orbin / hub.toml)"
                        .to_string(),
                )
            })?;

        let file_cfg = HubFileConfig::load_from_path(&path)?;
        let mut reload_overrides = HubCliOverrides::default();
        reload_overrides.config_path = Some(path.clone());
        let reloaded = HubConfig::from_layers(
            Some(file_cfg),
            reload_overrides,
            self.hasher.as_ref(),
        )?;

        self.rate_limiter.update_policy(
            reloaded.rate_limit_capacity,
            reloaded.rate_limit_refill_per_sec,
            reloaded.rate_limit_max_auth_strikes,
            reloaded.rate_limit_ban_secs,
        )?;
        self.config.apply_reloaded(reloaded);

        let applied = self.config.snapshot();
        self.pressure
            .set_connection_counts(self.peers.len(), applied.max_total_connections);
        self.pressure.set_bulk_cap_mbps(applied.bulk_cap_mbps);
        self.kdf_semaphore
            .store(Arc::new(Semaphore::new(applied.max_concurrent_kdf.max(1))));

        Ok(format!(
            "Reloaded {} (max_connections={}, max_peers={}, host_auth={}, hub_auth={}, nickname_policy={}, rate_limit={}/{}/s)",
            path.display(),
            applied.max_total_connections,
            applied.max_peers_per_channel,
            applied.require_host_auth,
            applied.require_hub_auth,
            applied.nickname_policy,
            applied.rate_limit_capacity,
            applied.rate_limit_refill_per_sec,
        ))
    }

    /// Produces a snapshot of active connections, privacy policy, banned IPs, and channels.
    pub fn status_snapshot(&self, active_bind_addr: std::net::SocketAddr) -> HubStatusSnapshot {
        let cfg = self.config.snapshot();
        let (rate_limit_capacity, rate_limit_refill_per_sec) = self.rate_limiter.current_limits();
        let show_nicknames = cfg.nickname_policy == NicknamePolicy::HubVisible;

        let mut channels: Vec<ChannelStatusSummary> = self
            .channels
            .iter()
            .map(|entry| {
                let ch = entry.value();
                let mut peers: Vec<PeerStatusSummary> = ch
                    .peers
                    .iter()
                    .map(|(pid, role)| {
                        let nickname = if show_nicknames {
                            self.peers
                                .get(pid)
                                .and_then(|p| p.peer.nickname.clone())
                        } else {
                            None
                        };
                        PeerStatusSummary {
                            peer_id: pid.as_u32(),
                            role: Some(*role),
                            nickname,
                        }
                    })
                    .collect();
                peers.sort_by_key(|p| p.peer_id);

                ChannelStatusSummary {
                    channel_id: ch.id.as_str().to_string(),
                    peer_count: ch.peers.len(),
                    max_peers: ch.rules.max_peers.min(cfg.max_peers_per_channel),
                    password_protected: ch.is_password_protected(),
                    peers,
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
            nickname_policy: cfg.nickname_policy,
            rate_limit_capacity,
            rate_limit_refill_per_sec,
            pressure_level: self.pressure.level(),
            active_express_streams: self.pressure.active_express_streams(),
            active_bulk_streams: self.pressure.active_bulk_streams(),
            evicted_idle_connections: self.pressure.evicted_idle_connections(),
            max_concurrent_kdf: cfg.max_concurrent_kdf,
            bulk_cap_mbps: cfg.bulk_cap_mbps,
            idle_session_timeout_secs: cfg.idle_session_timeout_secs,
            evict_idle_under_pressure: cfg.evict_idle_under_pressure,
            banned_ips: self.rate_limiter.banned_ips(),
            channels,
        }
    }

    /// Evaluates idle sessions and evicts:
    /// 1. Any peer exceeding explicit `idle_session_timeout_secs` (if configured), and
    /// 2. Under critical load (`Red` / `>= 90%` capacity) when `evict_idle_under_pressure = true`,
    ///    the longest-idle sessions that have been silent longer than `pressure_evict_min_idle`.
    ///
    /// Evicted peers receive an explicit `ErrorCode::IdleEvicted` control notice (best-effort)
    /// and a clear `IdleEvicted` QUIC connection close reason without disturbing active peers.
    pub fn sweep_idle_peers(&self, endpoint: &dyn RelayEndpointPort) -> Vec<PeerId> {
        let cfg = self.config.snapshot();
        let now_ms = now_epoch_ms();
        let mut evicted_ids = Vec::new();
        let mut already_marked = HashSet::new();

        // Snapshot peer activity timestamps without holding DashMap shard locks during eviction.
        let mut peer_activity: Vec<(PeerId, u64)> = self
            .peers
            .iter()
            .map(|e| (*e.key(), e.last_activity_epoch_ms.load(Ordering::Relaxed)))
            .collect();

        // Phase A: Explicit hard idle session timeout (`idle_session_timeout_secs: Some(N)`).
        if let Some(timeout_secs) = cfg.idle_session_timeout_secs {
            let timeout_ms = timeout_secs.saturating_mul(1000);
            for &(peer_id, last_ms) in &peer_activity {
                if now_ms.saturating_sub(last_ms) >= timeout_ms {
                    let reason = format!(
                        "IdleEvicted: session idle for >= {timeout_secs}s"
                    );
                    self.evict_single_idle_peer(peer_id, &reason, endpoint);
                    already_marked.insert(peer_id);
                    evicted_ids.push(peer_id);
                }
            }
        }

        // Phase B: Critical-pressure eviction (`Red` or `>= 90%` capacity) when enabled.
        if cfg.evict_idle_under_pressure && self.pressure.is_critical_pressure() {
            let min_idle_ms = self
                .pressure_evict_min_idle
                .as_millis()
                .min(u64::MAX as u128) as u64;

            peer_activity.retain(|(pid, last_ms)| {
                !already_marked.contains(pid) && now_ms.saturating_sub(*last_ms) >= min_idle_ms
            });
            // Longest-idle peer first (oldest timestamp).
            peer_activity.sort_by_key(|(pid, last_ms)| (*last_ms, pid.as_u32()));

            let remaining_active = self.peers.len();
            let target_below = (cfg.max_total_connections.saturating_mul(85)) / 100;
            let desired_evictions = if remaining_active > target_below {
                remaining_active.saturating_sub(target_below).max(1)
            } else {
                1
            };

            for (peer_id, _) in peer_activity.into_iter().take(desired_evictions) {
                let reason = "IdleEvicted: evicted longest-idle session under critical hub load";
                self.evict_single_idle_peer(peer_id, reason, endpoint);
                evicted_ids.push(peer_id);
            }
        }

        evicted_ids
    }

    fn evict_single_idle_peer(
        &self,
        peer_id: PeerId,
        reason: &str,
        endpoint: &dyn RelayEndpointPort,
    ) {
        if let Some(entry) = self.peers.get(&peer_id) {
            entry.sink.send_control(ControlMsg::Error {
                code: ErrorCode::IdleEvicted,
                msg: reason.to_string(),
            });
        }
        let _ = endpoint.disconnect_peer(peer_id, reason);
        self.on_peer_disconnected(peer_id, reason.to_string());
        self.pressure.inc_evicted_idle_connections();
    }

    async fn acquire_kdf_permit(&self) -> Result<OwnedSemaphorePermit, ControlMsg> {
        let sem = self.kdf_semaphore.load_full();
        match tokio::time::timeout(self.kdf_acquire_timeout, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(ControlMsg::Error {
                code: ErrorCode::ServerBusy,
                msg: "server Argon2id verification queue is busy; retry shortly".to_string(),
            }),
        }
    }

    /// Runs a constant-work dummy `Argon2id` verification through `kdf_semaphore` + `spawn_blocking`
    /// to equalize response latency between non-existent channels, missing passwords, and invalid passwords.
    async fn run_dummy_kdf(&self, candidate: Option<&str>) -> Result<(), ControlMsg> {
        let kdf_permit = self.acquire_kdf_permit().await?;
        let candidate_owned = Zeroizing::new(
            candidate
                .unwrap_or("orbinvexa-dummy-candidate-input")
                .to_string(),
        );
        let dummy_phc = Zeroizing::new((*self.dummy_phc).clone());
        let hasher = Arc::clone(&self.hasher);
        let _ = tokio::task::spawn_blocking(move || {
            let _permit = kdf_permit;
            let _ = hasher.verify_password(&candidate_owned, &dummy_phc);
        })
        .await;
        Ok(())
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
                let Some(phc) = cfg
                    .hub_password_hash
                    .as_ref()
                    .map(|h| Zeroizing::new(h.as_phc().to_string()))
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
                    if let Err(busy_msg) = self.run_dummy_kdf(None).await {
                        return (Some(busy_msg), RateLimitDecision::Allow);
                    }
                    let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                    if matches!(penalty, RateLimitDecision::Drop) {
                        return (None, RateLimitDecision::Drop);
                    }
                    return (
                        Some(ControlMsg::AuthResponse {
                            authenticated: false,
                            peer_id: None,
                            reason: Some(INVALID_CREDENTIALS_MSG.to_string()),
                        }),
                        penalty,
                    );
                };

                let kdf_permit = match self.acquire_kdf_permit().await {
                    Ok(p) => p,
                    Err(busy_msg) => return (Some(busy_msg), RateLimitDecision::Allow),
                };

                let candidate_owned = Zeroizing::new(candidate.to_string());
                let hasher = Arc::clone(&self.hasher);
                let verify_res = tokio::task::spawn_blocking(move || {
                    let _permit = kdf_permit;
                    hasher.verify_password(&candidate_owned, &phc)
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
                            reason: Some(INVALID_CREDENTIALS_MSG.to_string()),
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
                    reason: Some(INVALID_CREDENTIALS_MSG.to_string()),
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
        requested_ttl_secs: Option<u64>,
        is_v2: bool,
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

        if cfg.require_channel_password && password.is_none() {
            return ControlMsg::Error {
                code: ErrorCode::PolicyViolation,
                msg: "hub policy requires a channel password (require_channel_password=true)"
                    .to_string(),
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
            if let Err(err) = crypto::validate_password_strength(pw) {
                return ControlMsg::Error {
                    code: ErrorCode::InvalidMessage,
                    msg: format!("weak channel password: {err}"),
                };
            }
            let kdf_permit = match self.acquire_kdf_permit().await {
                Ok(p) => p,
                Err(busy_msg) => return busy_msg,
            };

            let pw_owned = Zeroizing::new(pw.to_string());
            let hasher = Arc::clone(&self.hasher);
            let hash_res = tokio::task::spawn_blocking(move || {
                let _permit = kdf_permit;
                hasher.hash_password(&pw_owned)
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

        let mut owner_token = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *owner_token);
        let owner_token_hash = *crypto::hash_bytes(&*owner_token).as_bytes();

        let effective_ttl = self
            .channel_ttl_override
            .or_else(|| cfg.resolve_effective_channel_ttl(requested_ttl_secs));
        let effective_ttl_secs = effective_ttl.map(|d| d.as_secs());

        let channel = Channel::new(
            channel_id.clone(),
            peer_id,
            rules,
            password_hash,
            owner_token_hash,
            effective_ttl,
        );
        self.channels.insert(channel_id.clone(), channel);

        if let Some(mut entry) = self.peers.get_mut(&peer_id) {
            entry.peer.channel_id = Some(channel_id.clone());
            entry.peer.role = Some(PeerRole::Host);
        }

        if is_v2 {
            ControlMsg::ChannelCreatedV2 {
                channel_id: channel_id.into_inner(),
                peer_id: peer_id.as_u32(),
                max_peers: rules.max_peers,
                chunk_size: rules.chunk_size,
                owner_token: *owner_token,
                effective_ttl_secs,
            }
        } else {
            ControlMsg::ChannelCreated {
                channel_id: channel_id.into_inner(),
                peer_id: peer_id.as_u32(),
                max_peers: rules.max_peers,
                chunk_size: rules.chunk_size,
            }
        }
    }

    async fn handle_join_channel(
        &self,
        peer_id: PeerId,
        remote_ip: IpAddr,
        channel_id_raw: &str,
        password: Option<&str>,
        role: PeerRole,
        raw_nickname: Option<&str>,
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

        let stored_hash: Option<Zeroizing<String>> = match self.channels.get(&channel_id) {
            Some(ch) => ch
                .password_hash
                .as_ref()
                .map(|h| Zeroizing::new(h.as_phc().to_string())),
            None => {
                // Anti-oracle timing equalization: execute dummy Argon2id through the KDF semaphore
                // and return the exact same error code & reason as an invalid channel password.
                if let Err(busy_msg) = self.run_dummy_kdf(password).await {
                    return (Some(busy_msg), RateLimitDecision::Allow);
                }
                let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                if matches!(penalty, RateLimitDecision::Drop) {
                    return (None, RateLimitDecision::Drop);
                }
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::AuthFailed,
                        msg: INVALID_CREDENTIALS_MSG.to_string(),
                    }),
                    penalty,
                );
            }
        };

        if let Some(phc) = stored_hash {
            let Some(candidate) = password else {
                if let Err(busy_msg) = self.run_dummy_kdf(None).await {
                    return (Some(busy_msg), RateLimitDecision::Allow);
                }
                let penalty = self.rate_limiter.record_auth_failure(remote_ip);
                if matches!(penalty, RateLimitDecision::Drop) {
                    return (None, RateLimitDecision::Drop);
                }
                return (
                    Some(ControlMsg::Error {
                        code: ErrorCode::AuthFailed,
                        msg: INVALID_CREDENTIALS_MSG.to_string(),
                    }),
                    penalty,
                );
            };

            let kdf_permit = match self.acquire_kdf_permit().await {
                Ok(p) => p,
                Err(busy_msg) => return (Some(busy_msg), RateLimitDecision::Allow),
            };

            let candidate_owned = Zeroizing::new(candidate.to_string());
            let hasher = Arc::clone(&self.hasher);
            let verify_res = tokio::task::spawn_blocking(move || {
                let _permit = kdf_permit;
                hasher.verify_password(&candidate_owned, &phc)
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
                        code: ErrorCode::AuthFailed,
                        msg: INVALID_CREDENTIALS_MSG.to_string(),
                    }),
                    penalty,
                );
            }
        }

        // Zero-trust nickname policy enforcement:
        // - Blind (default): discard any nickname completely; NEVER store, log, or echo it.
        // - HubVisible: accept bounded sanitized nickname for admin console visibility.
        let effective_nickname = match cfg.nickname_policy {
            NicknamePolicy::Blind => None,
            NicknamePolicy::HubVisible => raw_nickname
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(64).collect::<String>()),
        };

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
            entry.peer.nickname = effective_nickname.clone();
        }

        let joined_msg = ControlMsg::PeerJoined {
            channel_id: channel_id.as_str().to_string(),
            peer_id: peer_id.as_u32(),
            role,
            nickname: effective_nickname,
        };

        // Notify all existing peers in the channel about the newcomer,
        // and inform the newcomer about existing peers as well.
        for (other_id, other_role) in existing_peers {
            let other_nickname = if cfg.nickname_policy == NicknamePolicy::HubVisible {
                self.peers
                    .get(&other_id)
                    .and_then(|e| e.peer.nickname.clone())
            } else {
                None
            };
            if let Some(other_entry) = self.peers.get(&other_id) {
                other_entry.sink.send_control(joined_msg.clone());
            }
            if let Some(self_entry) = self.peers.get(&peer_id) {
                self_entry.sink.send_control(ControlMsg::PeerJoined {
                    channel_id: channel_id.as_str().to_string(),
                    peer_id: other_id.as_u32(),
                    role: other_role,
                    nickname: other_nickname,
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
