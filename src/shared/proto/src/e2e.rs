//! End-to-end encrypted data messages (`E2eMsg`).
//!
//! These messages are encrypted exclusively between Host and Node peers.
//! `orbinvexa-hub` NEVER decodes or observes `E2eMsg` plaintext.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::ErrorCode;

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
            Self::ExecRequest { id, shell, .. } => f
                .debug_struct("ExecRequest")
                .field("id", id)
                .field("shell", shell)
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
        }
    }
}
