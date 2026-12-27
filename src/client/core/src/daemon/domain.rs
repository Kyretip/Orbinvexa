//! Domain types for the `orbinvexa` persistent background daemon and local Loopback IPC.

use proto::{ErrorCode, FsEntry, NicknamePolicy, ShellType};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::domain::{ExecResult, TransferReport};
use crate::error::ClientError;

/// Cryptographically random 32-byte (64-hex-char) local IPC bearer token.
///
/// Protected in memory via `ZeroizeOnDrop` and verified exclusively with
/// `subtle::ConstantTimeEq` to prevent timing side-channels on shared hosts.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IpcAuthToken(String);

impl IpcAuthToken {
    /// Generates a fresh 32-byte (256-bit) cryptographically secure hex IPC token.
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let mut hex = String::with_capacity(64);
        for b in raw {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        raw.zeroize();
        Self(hex)
    }

    /// Wraps an existing hex token read from `daemon.json`.
    pub fn from_existing(raw: String) -> Result<Self, ClientError> {
        let trimmed = raw.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ClientError::InvalidArgument(
                "daemon IPC token must be a 64-character hex string".to_string(),
            ));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Exposes the token string solely for writing `daemon.json` or building an IPC frame.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Verifies a candidate token in constant time (`subtle::ConstantTimeEq`).
    pub fn verify(&self, candidate: &str) -> bool {
        let expected = self.0.as_bytes();
        let actual = candidate.as_bytes();
        if expected.len() != actual.len() {
            return false;
        }
        bool::from(expected.ct_eq(actual))
    }
}

impl fmt::Debug for IpcAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpcAuthToken([REDACTED])")
    }
}

/// Default identity mode label when deserializing legacy `DaemonStatusReport` payloads.
#[inline]
pub fn default_identity_mode() -> String {
    "ephemeral".to_string()
}

/// On-disk JSON representation of a running `orbinvexa` background daemon (`daemon.json`).
#[derive(Clone, Serialize, Deserialize)]
pub struct DaemonStateFile {
    pub pid: u32,
    pub addr: SocketAddr,
    pub ipc_token: String,
    pub hub: String,
    pub channel_id: String,
    pub nickname_policy: NicknamePolicy,
    pub started_at_ms: u64,
    /// Optional path to a persisted `controller_identity.key` (only present when `--persist-identity` / `--identity-key` was used).
    #[serde(default)]
    pub identity_key_path: Option<PathBuf>,
}

impl Drop for DaemonStateFile {
    fn drop(&mut self) {
        self.ipc_token.zeroize();
    }
}

impl fmt::Debug for DaemonStateFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonStateFile")
            .field("pid", &self.pid)
            .field("addr", &self.addr)
            .field("ipc_token", &"[REDACTED]")
            .field("hub", &self.hub)
            .field("channel_id", &self.channel_id)
            .field("nickname_policy", &self.nickname_policy)
            .field("started_at_ms", &self.started_at_ms)
            .finish()
    }
}

/// Active `PeerRole::Node` tracked live by the persistent background daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedNodeInfo {
    pub peer_id: u32,
    pub nickname: Option<String>,
    pub join_order: u64,
    /// Human-verifiable 64-bit BLAKE3 Connection SAS (`XXXX-XXXX-XXXX-XXXX`) once authenticated.
    #[serde(default)]
    pub sas: Option<String>,
}

/// Live status snapshot returned by `orbinvexa status` and `orbinvexa up`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusReport {
    pub pid: u32,
    pub addr: SocketAddr,
    pub hub: String,
    pub channel_id: String,
    pub self_peer_id: u32,
    pub nickname_policy: NicknamePolicy,
    /// Optional Hub-advertised idle session timeout in seconds (`None` = unlimited when healthy).
    #[serde(default)]
    pub idle_session_timeout_secs: Option<u64>,
    /// Whether the Hub evicts longest-idle sessions under critical load pressure.
    #[serde(default = "proto::default_evict_idle_under_pressure")]
    pub evict_idle_under_pressure: bool,
    pub started_at_ms: u64,
    pub uptime_ms: u64,
    pub invite_key: Option<String>,
    /// Effective Hub-enforced channel TTL in seconds (`None` = unlimited or joined channel).
    #[serde(default)]
    pub session_ttl_secs: Option<u64>,
    /// Controller Ed25519 identity persistence mode (`"ephemeral"` or `"persistent"`).
    #[serde(default = "default_identity_mode")]
    pub identity_mode: String,
    pub nodes: Vec<ConnectedNodeInfo>,
}

impl Drop for DaemonStatusReport {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.invite_key {
            key.zeroize();
        }
    }
}

/// Compact pre-authentication frame verified BEFORE allocating any 16 MiB command buffer (`ORBX-09`).
#[derive(Serialize, Deserialize)]
pub struct IpcPreAuth {
    pub ipc_token: String,
}

impl Drop for IpcPreAuth {
    fn drop(&mut self) {
        self.ipc_token.zeroize();
    }
}

/// Authenticated envelope sent over local `127.0.0.1:<port>` TCP IPC.
#[derive(Serialize, Deserialize)]
pub struct AuthenticatedIpcRequest {
    pub ipc_token: String,
    pub command: IpcCommand,
}

impl Drop for AuthenticatedIpcRequest {
    fn drop(&mut self) {
        self.ipc_token.zeroize();
    }
}

/// Local IPC command dispatched by thin `orbinvexa` CLI invocations to the running daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcCommand {
    /// Lightweight liveness probe used to detect stale `daemon.json` files.
    Ping,
    /// Query live Hub/channel/node status.
    Status,
    /// Gracefully close persistent QUIC connection, delete `daemon.json`, and exit.
    Shutdown,
    /// Execute a command on a target Node over a fresh multiplexed QUIC + Double Ratchet stream.
    Exec {
        peer: Option<u32>,
        node: Option<String>,
        wait_secs: u64,
        shell: ShellType,
        command: String,
        #[serde(default)]
        expected_node_key: Option<[u8; 32]>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// List directory entries on a target Node.
    FsList {
        peer: Option<u32>,
        node: Option<String>,
        wait_secs: u64,
        path: String,
        #[serde(default)]
        expected_node_key: Option<[u8; 32]>,
    },
    /// Read file slice from a target Node.
    FsRead {
        peer: Option<u32>,
        node: Option<String>,
        wait_secs: u64,
        path: String,
        offset: u64,
        max_bytes: u32,
        #[serde(default)]
        expected_node_key: Option<[u8; 32]>,
    },
    /// Write file bytes to a target Node.
    FsWrite {
        peer: Option<u32>,
        node: Option<String>,
        wait_secs: u64,
        path: String,
        data: Vec<u8>,
        append: bool,
        #[serde(default)]
        expected_node_key: Option<[u8; 32]>,
    },
    /// Download file from a target Node on an isolated `FileTransfer` stream (resumable + BLAKE3).
    Pull {
        peer: Option<u32>,
        node: Option<String>,
        wait_secs: u64,
        remote_path: String,
        local_path: PathBuf,
        #[serde(default)]
        no_compress: bool,
        #[serde(default)]
        max_transfer_bytes: Option<u64>,
        #[serde(default)]
        expected_node_key: Option<[u8; 32]>,
    },
    /// Upload file to a target Node on an isolated `FileTransfer` stream (resumable + BLAKE3).
    Push {
        peer: Option<u32>,
        node: Option<String>,
        wait_secs: u64,
        local_path: PathBuf,
        remote_path: String,
        chunk_size: Option<usize>,
        #[serde(default)]
        no_compress: bool,
        #[serde(default)]
        max_transfer_bytes: Option<u64>,
        #[serde(default)]
        expected_node_key: Option<[u8; 32]>,
    },
    /// Stop the local daemon and remove `daemon.json` WITHOUT closing the channel on the Hub (`orbinvexa down --leave`).
    ShutdownLeave,
}

/// Response returned by the daemon over local Loopback IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Pong,
    Status(DaemonStatusReport),
    ShutdownAck,
    Exec(ExecResult),
    FsList(Vec<FsEntry>),
    FsRead { data: Vec<u8>, eof: bool },
    FsWrite { bytes_written: u64 },
    Transfer(TransferReport),
    Error { code: ErrorCode, msg: String },
}

/// Startup handshake result delivered over ephemeral loopback socket from detached `__daemon-serve` to `orbinvexa up`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DaemonBootResult {
    Ready(DaemonStatusReport),
    Failed { code: ErrorCode, msg: String },
}
