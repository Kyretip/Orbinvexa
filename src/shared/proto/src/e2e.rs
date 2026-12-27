//! End-to-end encrypted data messages (`E2eMsg`).
//!
//! These messages are encrypted exclusively between Host and Node peers.
//! `orbinvexa-hub` NEVER decodes or observes `E2eMsg` plaintext.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::ErrorCode;

/// Default remote command execution timeout in seconds (5 minutes).
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 300;

/// Fixed 64-byte serde helper for Ed25519 signatures (fixed tuple encoding = 64 raw bytes in bincode).
mod serde_sig64 {
    use serde::de::{self, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        let mut tup = serializer.serialize_tuple(64)?;
        for b in bytes {
            tup.serialize_element(b)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        struct Sig64Visitor;
        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }
        deserializer.deserialize_tuple(64, Sig64Visitor)
    }
}

/// Target shell interpreter for remote command execution.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShellType {
    /// POSIX `/bin/sh`.
    Sh,
    /// GNU Bash.
    Bash,
    /// Windows PowerShell / `pwsh`.
    PowerShell,
    /// Windows `cmd.exe`.
    Cmd,
    /// Custom interpreter binary path.
    Custom(String),
}

/// Directory entry metadata returned by `FsListResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub readonly: bool,
}

/// End-to-end messages exchanged solely between Host and Node.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum E2eMsg {
    /// Initiator's ephemeral X25519 public key to establish a Double Ratchet session.
    HandshakeInit { public_key: [u8; 32] },

    /// Responder's X25519 public key acknowledging the session handshake.
    HandshakeAck { public_key: [u8; 32] },

    /// Encrypted peer profile exchanged strictly inside Double Ratchet E2E streams.
    /// Enables zero-trust node discovery by nickname under `NicknamePolicy::Blind`.
    PeerProfile { nickname: String },

    /// Remote command execution request.
    ExecRequest {
        id: u64,
        shell: ShellType,
        command: String,
        /// Optional execution timeout in seconds (`None` = default 300s, `Some(0)` = unlimited).
        #[serde(default)]
        timeout_secs: Option<u64>,
    },

    /// Remote command execution result.
    ExecResponse {
        id: u64,
        stdout: String,
        stderr: String,
        exit_code: i32,
        duration_ms: u64,
    },

    /// List entries inside a remote directory.
    FsListRequest { id: u64, path: String },

    /// Directory listing result.
    FsListResponse { id: u64, entries: Vec<FsEntry> },

    /// Read a slice of a remote file.
    FsReadRequest {
        id: u64,
        path: String,
        offset: u64,
        max_bytes: u32,
    },

    /// File read result.
    FsReadResponse {
        id: u64,
        data: Vec<u8>,
        eof: bool,
    },

    /// Write bytes to a remote file.
    FsWriteRequest {
        id: u64,
        path: String,
        data: Vec<u8>,
        append: bool,
    },

    /// File write acknowledgement.
    FsWriteResponse { id: u64, bytes_written: u64 },

    /// Initiate a resumable file download from the remote peer.
    FilePullInit { path: String, offset: u64 },

    /// Initiate a verified file upload to the remote peer.
    FilePushInit {
        path: String,
        total_size: u64,
        blake3_hash: [u8; 32],
    },

    /// Sequential file data chunk.
    FileChunk { seq: u64, data: Vec<u8> },

    /// File transfer progress and integrity acknowledgement.
    FileAck { next_offset: u64, verified: bool },

    /// E2E-level application error for a specific request or stream.
    Error {
        id: Option<u64>,
        code: ErrorCode,
        msg: String,
    },

    /// Sequential LZ4-compressed file data chunk (strictly FileTransfer-only; never used on
    /// command/control/handshake planes). Receiver MUST validate `uncompressed_len` against
    /// `MAX_CHUNK_SIZE` and remaining `total_size` BEFORE decompressing (zip-bomb protection).
    FileChunkCompressed {
        seq: u64,
        uncompressed_len: u32,
        data: Vec<u8>,
    },

    /// Extended resumable file download initiation with explicit compression preference.
    /// Legacy `FilePullInit` remains valid and defaults to `allow_compression = true`.
    FilePullInitV2 {
        path: String,
        offset: u64,
        allow_compression: bool,
    },

    /// Authenticated initiator handshake (Phase 11 Zero-Trust): Controller signs
    /// `"orbinvexa-hs-init-v2" || channel_id || hub_pin_bytes || ephemeral_public_key`
    /// with its Ed25519 identity key.
    HandshakeInitV2 {
        ephemeral_public_key: [u8; 32],
        controller_public_key: [u8; 32],
        #[serde(with = "serde_sig64")]
        signature: [u8; 64],
    },

    /// Authenticated responder handshake (Phase 11 Zero-Trust): Node signs
    /// `"orbinvexa-hs-ack-v2" || channel_id || hub_pin_bytes || init_eph_pk || resp_eph_pk || controller_pk`
    /// with its Ed25519 identity key.
    HandshakeAckV2 {
        ephemeral_public_key: [u8; 32],
        node_public_key: [u8; 32],
        #[serde(with = "serde_sig64")]
        signature: [u8; 64],
    },

    /// Encrypted E2E keep-alive heartbeat exchanged periodically during long-running
    /// `ExecRequest` execution so Hub's blind-relay inactivity timeout never resets active streams.
    ExecHeartbeat { id: u64 },
}

impl fmt::Debug for E2eMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandshakeInit { .. } => f
                .debug_struct("HandshakeInit")
                .field("public_key", &"[32 bytes]")
                .finish(),
            Self::HandshakeAck { .. } => f
                .debug_struct("HandshakeAck")
                .field("public_key", &"[32 bytes]")
                .finish(),
            Self::PeerProfile { .. } => f
                .debug_struct("PeerProfile")
                .field("nickname", &"[REDACTED]")
                .finish(),
            Self::ExecRequest {
                id,
                shell,
                timeout_secs,
                ..
            } => f
                .debug_struct("ExecRequest")
                .field("id", id)
                .field("shell", shell)
                .field("timeout_secs", timeout_secs)
                .field("command", &"[REDACTED]")
                .finish(),
            Self::ExecResponse {
                id,
                stdout,
                stderr,
                exit_code,
                duration_ms,
            } => f
                .debug_struct("ExecResponse")
                .field("id", id)
                .field("stdout_len", &stdout.len())
                .field("stderr_len", &stderr.len())
                .field("exit_code", exit_code)
                .field("duration_ms", duration_ms)
                .finish(),
            Self::FsListRequest { id, .. } => f
                .debug_struct("FsListRequest")
                .field("id", id)
                .field("path", &"[REDACTED]")
                .finish(),
            Self::FsListResponse { id, entries } => f
                .debug_struct("FsListResponse")
                .field("id", id)
                .field("entry_count", &entries.len())
                .finish(),
            Self::FsReadRequest {
                id,
                offset,
                max_bytes,
                ..
            } => f
                .debug_struct("FsReadRequest")
                .field("id", id)
                .field("offset", offset)
                .field("max_bytes", max_bytes)
                .finish(),
            Self::FsReadResponse { id, data, eof } => f
                .debug_struct("FsReadResponse")
                .field("id", id)
                .field("data_len", &data.len())
                .field("eof", eof)
                .finish(),
            Self::FsWriteRequest {
                id, data, append, ..
            } => f
                .debug_struct("FsWriteRequest")
                .field("id", id)
                .field("data_len", &data.len())
                .field("append", append)
                .finish(),
            Self::FsWriteResponse { id, bytes_written } => f
                .debug_struct("FsWriteResponse")
                .field("id", id)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::FilePullInit { offset, .. } => f
                .debug_struct("FilePullInit")
                .field("offset", offset)
                .finish(),
            Self::FilePushInit { total_size, .. } => f
                .debug_struct("FilePushInit")
                .field("total_size", total_size)
                .finish(),
            Self::FileChunk { seq, data } => f
                .debug_struct("FileChunk")
                .field("seq", seq)
                .field("data_len", &data.len())
                .finish(),
            Self::FileAck {
                next_offset,
                verified,
            } => f
                .debug_struct("FileAck")
                .field("next_offset", next_offset)
                .field("verified", verified)
                .finish(),
            Self::Error { id, code, msg } => f
                .debug_struct("Error")
                .field("id", id)
                .field("code", code)
                .field("msg", msg)
                .finish(),
            Self::FileChunkCompressed {
                seq,
                uncompressed_len,
                data,
            } => f
                .debug_struct("FileChunkCompressed")
                .field("seq", seq)
                .field("uncompressed_len", uncompressed_len)
                .field("compressed_len", &data.len())
                .finish(),
            Self::FilePullInitV2 {
                offset,
                allow_compression,
                ..
            } => f
                .debug_struct("FilePullInitV2")
                .field("offset", offset)
                .field("allow_compression", allow_compression)
                .finish(),
            Self::HandshakeInitV2 { .. } => f
                .debug_struct("HandshakeInitV2")
                .field("ephemeral_public_key", &"[32 bytes]")
                .field("controller_public_key", &"[32 bytes]")
                .field("signature", &"[64 bytes]")
                .finish(),
            Self::HandshakeAckV2 { .. } => f
                .debug_struct("HandshakeAckV2")
                .field("ephemeral_public_key", &"[32 bytes]")
                .field("node_public_key", &"[32 bytes]")
                .field("signature", &"[64 bytes]")
                .finish(),
            Self::ExecHeartbeat { id } => f
                .debug_struct("ExecHeartbeat")
                .field("id", id)
                .finish(),
        }
    }
}
