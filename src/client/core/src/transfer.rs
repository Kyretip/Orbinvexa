//! Resumable, Double-Ratchet encrypted, BLAKE3-verified File Transfer Engine
//! with automatic client-side adaptive `lz4_flex` compression and Zip-Bomb protection.
//!
//! Each transfer runs on its own isolated QUIC `StreamType::FileTransfer` stream
//! so large file uploads/downloads never block or interleave with command RPCs.
//!
//! Compression policy (strictly FileTransfer-only; never used on command/control/handshake planes):
//! - Files `< 64 KiB` (`COMPRESSION_MIN_FILE_BYTES`) are sent raw without compression overhead.
//! - Files `>= 64 KiB` test the first chunk with `lz4_flex`; if compressed output is not at least
//!   10% smaller than raw input (e.g. `.zip`, `.mp4`, `.jpg`, encrypted archives), Adaptive Skip
//!   switches the remainder of the transfer to raw mode automatically.
//! - Resume (`offset`) and `BLAKE3` verification always operate on original uncompressed bytes.
//! - Receiver strictly bounds every decompressed chunk by `MAX_TRANSFER_CHUNK_BYTES` (4 MiB) and
//!   remaining `total_size` BEFORE decompressing to defeat decompression / zip-bomb attacks.

use crypto::{Blake3Digest, StreamingHasher};
use proto::{E2eMsg, ErrorCode};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use crate::domain::{DEFAULT_TRANSFER_CHUNK_SIZE, TransferReport};
use crate::error::{ClientError, map_io_error_code};
use crate::session::E2eStreamSession;

/// Minimum total file size (64 KiB) required to attempt automatic adaptive LZ4 compression.
pub const COMPRESSION_MIN_FILE_BYTES: u64 = 64 * 1024;

/// Hard upper bound on any single uncompressed chunk size (4 MiB) for Zip-Bomb defense.
pub const MAX_TRANSFER_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Options controlling chunking and optional client-side LZ4 compression for `push`/`pull`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferOptions {
    /// Target uncompressed chunk size in bytes (clamped to `[1024, MAX_TRANSFER_CHUNK_BYTES]`).
    pub chunk_size: usize,
    /// When `true` (default), automatically enables adaptive LZ4 compression for files `>= 64 KiB`.
    pub allow_compression: bool,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            allow_compression: true,
        }
    }
}

/// Stateful per-transfer adaptive LZ4 encoder implementing the 64 KiB threshold and 10% Adaptive Skip rule.
struct AdaptiveLz4Encoder {
    active: bool,
    probed: bool,
}

impl AdaptiveLz4Encoder {
    fn new(total_size: u64, allow_compression: bool) -> Self {
        Self {
            active: allow_compression && total_size >= COMPRESSION_MIN_FILE_BYTES,
            probed: false,
        }
    }

    /// Encodes a raw chunk into either `FileChunkCompressed` or `FileChunk`, returning
    /// `(wire_msg, wire_payload_bytes, used_lz4)`.
    fn encode_chunk(&mut self, seq: u64, raw: &[u8]) -> (E2eMsg, u64, bool) {
        if !self.active || raw.is_empty() {
            return (
                E2eMsg::FileChunk {
                    seq,
                    data: raw.to_vec(),
                },
                raw.len() as u64,
                false,
            );
        }

        let compressed = lz4_flex::block::compress(raw);

        if !self.probed {
            self.probed = true;
            // Adaptive Skip: require at least 10% reduction on the initial probe chunk.
            let meets_savings = compressed.len().saturating_mul(100) <= raw.len().saturating_mul(90);
            if !meets_savings {
                self.active = false;
                return (
                    E2eMsg::FileChunk {
                        seq,
                        data: raw.to_vec(),
                    },
                    raw.len() as u64,
                    false,
                );
            }
        }

        if compressed.len() < raw.len()
            && let Ok(uncompressed_len) = u32::try_from(raw.len())
        {
            let wire_len = compressed.len() as u64;
            return (
                E2eMsg::FileChunkCompressed {
                    seq,
                    uncompressed_len,
                    data: compressed,
                },
                wire_len,
                true,
            );
        }

        (
            E2eMsg::FileChunk {
                seq,
                data: raw.to_vec(),
            },
            raw.len() as u64,
            false,
        )
    }
}

/// Strictly validates and decompresses an incoming `FileChunkCompressed` payload with Zip-Bomb armor.
///
/// Guarantees:
/// - `declared_uncompressed_len` is non-zero, `<= MAX_TRANSFER_CHUNK_BYTES`, and `<= remaining_bytes`.
/// - `lz4_flex::block::decompress` is strictly capped at `declared_uncompressed_len` so a malicious
///   stream expanding beyond the declared limit fails immediately without memory/disk exhaustion.
fn decompress_checked_chunk(
    compressed: &[u8],
    declared_uncompressed_len: u32,
    remaining_bytes: u64,
) -> Result<Vec<u8>, ClientError> {
    if declared_uncompressed_len == 0 {
        return Err(ClientError::Remote {
            code: ErrorCode::InvalidMessage,
            msg: "compressed file chunk declared zero uncompressed length".to_string(),
        });
    }

    let expected_len = declared_uncompressed_len as usize;
    if expected_len > MAX_TRANSFER_CHUNK_BYTES {
        return Err(ClientError::Remote {
            code: ErrorCode::PayloadTooLarge,
            msg: format!(
                "zip-bomb protection: chunk uncompressed_len {expected_len} exceeds max chunk limit {MAX_TRANSFER_CHUNK_BYTES}"
            ),
        });
    }

    if (expected_len as u64) > remaining_bytes {
        return Err(ClientError::Remote {
            code: ErrorCode::PayloadTooLarge,
            msg: format!(
                "zip-bomb protection: chunk uncompressed_len {expected_len} exceeds remaining file size {remaining_bytes}"
            ),
        });
    }

    let decompressed = lz4_flex::block::decompress(compressed, expected_len).map_err(|err| {
        ClientError::Remote {
            code: ErrorCode::PayloadTooLarge,
            msg: format!("zip-bomb / corrupt LZ4 block rejected: {err}"),
        }
    })?;

    if decompressed.len() != expected_len {
        return Err(ClientError::Remote {
            code: ErrorCode::InvalidMessage,
            msg: format!(
                "LZ4 decompressed length mismatch: expected {expected_len}, got {}",
                decompressed.len()
            ),
        });
    }

    Ok(decompressed)
}

/// Validates a raw uncompressed `FileChunk` against `MAX_TRANSFER_CHUNK_BYTES` and `remaining_bytes`.
fn validate_raw_chunk(data: &[u8], remaining_bytes: u64) -> Result<(), ClientError> {
    if data.len() > MAX_TRANSFER_CHUNK_BYTES {
        return Err(ClientError::Remote {
            code: ErrorCode::PayloadTooLarge,
            msg: format!(
                "file chunk length {} exceeds max chunk limit {MAX_TRANSFER_CHUNK_BYTES}",
                data.len()
            ),
        });
    }
    if (data.len() as u64) > remaining_bytes {
        return Err(ClientError::Remote {
            code: ErrorCode::PayloadTooLarge,
            msg: format!(
                "file chunk length {} exceeds remaining file size {remaining_bytes}",
                data.len()
            ),
        });
    }
    Ok(())
}

/// Host-side **PUSH** (upload local file -> remote Node) with resume, adaptive LZ4, & BLAKE3 verification.
pub async fn push_file_over_session(
    session: &mut E2eStreamSession,
    local_path: &Path,
    remote_path: String,
    chunk_size: usize,
) -> Result<TransferReport, ClientError> {
    push_file_over_session_with_options(
        session,
        local_path,
        remote_path,
        TransferOptions {
            chunk_size,
            allow_compression: true,
        },
    )
    .await
}

/// Host-side **PUSH** with explicit [`TransferOptions`] (e.g. `--no-compress`).
pub async fn push_file_over_session_with_options(
    session: &mut E2eStreamSession,
    local_path: &Path,
    remote_path: String,
    options: TransferOptions,
) -> Result<TransferReport, ClientError> {
    let start = Instant::now();
    let chunk_size = options.chunk_size.clamp(1024, MAX_TRANSFER_CHUNK_BYTES);

    let (total_size, digest) = hash_local_file(local_path)?;

    session
        .send_msg(&E2eMsg::FilePushInit {
            path: remote_path.clone(),
            total_size,
            blake3_hash: *digest.as_bytes(),
        })
        .await?;

    let ack = expect_file_ack(session).await?;
    let (resumed_from, already_verified) = ack;

    if already_verified && resumed_from == total_size {
        return Ok(TransferReport {
            path: remote_path,
            bytes_transferred: 0,
            total_bytes: total_size,
            resumed_from,
            blake3_hex: digest.to_hex(),
            verified: true,
            duration_ms: start.elapsed().as_millis() as u64,
            wire_bytes_transferred: 0,
            compression_used: false,
        });
    }

    let mut file = File::open(local_path)?;
    file.seek(SeekFrom::Start(resumed_from))?;

    let mut buf = vec![0u8; chunk_size];
    let mut seq: u64 = 0;
    let mut sent_bytes: u64 = 0;
    let mut wire_bytes: u64 = 0;
    let mut compression_used = false;
    let mut encoder = AdaptiveLz4Encoder::new(total_size, options.allow_compression);

    while resumed_from + sent_bytes < total_size {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let (msg, chunk_wire_len, used_lz4) = encoder.encode_chunk(seq, &buf[..n]);
        if used_lz4 {
            compression_used = true;
        }
        session.send_msg(&msg).await?;
        seq = seq.saturating_add(1);
        sent_bytes = sent_bytes.saturating_add(n as u64);
        wire_bytes = wire_bytes.saturating_add(chunk_wire_len);
    }

    let (final_offset, verified) = expect_file_ack(session).await?;
    if !verified || final_offset != total_size {
        return Err(ClientError::IntegrityMismatch {
            expected: digest.to_hex(),
            actual: format!("remote verified={verified}, offset={final_offset}/{total_size}"),
        });
    }

    Ok(TransferReport {
        path: remote_path,
        bytes_transferred: sent_bytes,
        total_bytes: total_size,
        resumed_from,
        blake3_hex: digest.to_hex(),
        verified: true,
        duration_ms: start.elapsed().as_millis() as u64,
        wire_bytes_transferred: wire_bytes,
        compression_used,
    })
}

/// Host-side **PULL** (download remote file -> local path) with resume, adaptive LZ4, & BLAKE3 verification.
pub async fn pull_file_over_session(
    session: &mut E2eStreamSession,
    remote_path: String,
    local_path: &Path,
) -> Result<TransferReport, ClientError> {
    pull_file_over_session_with_options(
        session,
        remote_path,
        local_path,
        TransferOptions::default(),
    )
    .await
}

/// Host-side **PULL** with explicit [`TransferOptions`] (e.g. `--no-compress`).
pub async fn pull_file_over_session_with_options(
    session: &mut E2eStreamSession,
    remote_path: String,
    local_path: &Path,
    options: TransferOptions,
) -> Result<TransferReport, ClientError> {
    let start = Instant::now();

    let existing_len = std::fs::metadata(local_path).map(|m| m.len()).unwrap_or(0);

    // Send legacy FilePullInit when compression is allowed (100% compatible with older peers),
    // and FilePullInitV2 when the user explicitly disabled compression (--no-compress).
    if options.allow_compression {
        session
            .send_msg(&E2eMsg::FilePullInit {
                path: remote_path.clone(),
                offset: existing_len,
            })
            .await?;
    } else {
        session
            .send_msg(&E2eMsg::FilePullInitV2 {
                path: remote_path.clone(),
                offset: existing_len,
                allow_compression: false,
            })
            .await?;
    }

    // Remote replies with FilePushInit manifest carrying total_size and full-file BLAKE3 digest.
    let (total_size, expected_digest) = match session.recv_msg().await? {
        Some(E2eMsg::FilePushInit {
            total_size,
            blake3_hash,
            ..
        }) => (total_size, Blake3Digest::new(blake3_hash)),
        Some(E2eMsg::Error { code, msg, .. }) => return Err(ClientError::Remote { code, msg }),
        other => {
            return Err(ClientError::InvalidArgument(format!(
                "expected FilePushInit manifest for pull, got {other:?}"
            )));
        }
    };

    // Determine effective resume offset on local disk (always in uncompressed file coordinates).
    let resumed_from = if existing_len == total_size && local_path.exists() {
        let (_, local_digest) = hash_local_file(local_path)?;
        if local_digest == expected_digest {
            session
                .send_msg(&E2eMsg::FileAck {
                    next_offset: total_size,
                    verified: true,
                })
                .await?;
            return Ok(TransferReport {
                path: remote_path,
                bytes_transferred: 0,
                total_bytes: total_size,
                resumed_from: total_size,
                blake3_hex: expected_digest.to_hex(),
                verified: true,
                duration_ms: start.elapsed().as_millis() as u64,
                wire_bytes_transferred: 0,
                compression_used: false,
            });
        }
        0
    } else if existing_len < total_size {
        existing_len
    } else {
        0
    };

    if let Some(parent) = local_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(resumed_from == 0)
        .open(local_path)?;
    file.seek(SeekFrom::Start(resumed_from))?;

    session
        .send_msg(&E2eMsg::FileAck {
            next_offset: resumed_from,
            verified: false,
        })
        .await?;

    let mut received: u64 = 0;
    let mut wire_bytes: u64 = 0;
    let mut compression_used = false;

    while resumed_from + received < total_size {
        let remaining = total_size.saturating_sub(resumed_from + received);
        match session.recv_msg().await? {
            Some(E2eMsg::FileChunk { data, .. }) => {
                if data.is_empty() {
                    break;
                }
                validate_raw_chunk(&data, remaining)?;
                file.write_all(&data)?;
                let len = data.len() as u64;
                received = received.saturating_add(len);
                wire_bytes = wire_bytes.saturating_add(len);
            }
            Some(E2eMsg::FileChunkCompressed {
                uncompressed_len,
                data,
                ..
            }) => {
                let raw_wire_len = data.len() as u64;
                let decompressed =
                    decompress_checked_chunk(&data, uncompressed_len, remaining)?;
                file.write_all(&decompressed)?;
                received = received.saturating_add(decompressed.len() as u64);
                wire_bytes = wire_bytes.saturating_add(raw_wire_len);
                compression_used = true;
            }
            Some(E2eMsg::Error { code, msg, .. }) => {
                return Err(ClientError::Remote { code, msg });
            }
            None => {
                return Err(ClientError::PeerDisconnected(
                    "remote peer disconnected during file pull".to_string(),
                ));
            }
            other => {
                return Err(ClientError::Transport(format!(
                    "unexpected message during file pull: {other:?}"
                )));
            }
        }
    }
    file.flush()?;
    drop(file);

    let (_, actual_digest) = hash_local_file(local_path)?;
    let verified = actual_digest == expected_digest;

    session
        .send_msg(&E2eMsg::FileAck {
            next_offset: resumed_from + received,
            verified,
        })
        .await?;

    if !verified {
        return Err(ClientError::IntegrityMismatch {
            expected: expected_digest.to_hex(),
            actual: actual_digest.to_hex(),
        });
    }

    Ok(TransferReport {
        path: remote_path,
        bytes_transferred: received,
        total_bytes: total_size,
        resumed_from,
        blake3_hex: actual_digest.to_hex(),
        verified: true,
        duration_ms: start.elapsed().as_millis() as u64,
        wire_bytes_transferred: wire_bytes,
        compression_used,
    })
}

/// Responder-side (Node) handler for an incoming `StreamType::FileTransfer` session.
///
/// Serves `FilePushInit` (receiving a file with resume + Zip-Bomb-guarded LZ4 + BLAKE3 check)
/// or `FilePullInit` / `FilePullInitV2` (sending a file with resume + adaptive LZ4 + BLAKE3 manifest).
pub async fn handle_incoming_transfer(
    session: &mut E2eStreamSession,
    chunk_size: usize,
) -> Result<(), ClientError> {
    let chunk_size = chunk_size.clamp(1024, MAX_TRANSFER_CHUNK_BYTES);
    let Some(first) = session.recv_msg().await? else {
        return Ok(());
    };

    match first {
        E2eMsg::FilePushInit {
            path,
            total_size,
            blake3_hash,
        } => {
            handle_node_receive_push(
                session,
                Path::new(&path),
                total_size,
                Blake3Digest::new(blake3_hash),
            )
            .await
        }
        E2eMsg::FilePullInit { path, offset } => {
            handle_node_serve_pull(session, Path::new(&path), offset, chunk_size, true).await
        }
        E2eMsg::FilePullInitV2 {
            path,
            offset,
            allow_compression,
        } => {
            handle_node_serve_pull(
                session,
                Path::new(&path),
                offset,
                chunk_size,
                allow_compression,
            )
            .await
        }
        _ => {
            session
                .send_msg(&E2eMsg::Error {
                    id: None,
                    code: ErrorCode::InvalidMessage,
                    msg: "expected FilePushInit or FilePullInit on FileTransfer stream".to_string(),
                })
                .await
        }
    }
}

async fn handle_node_receive_push(
    session: &mut E2eStreamSession,
    target_path: &Path,
    total_size: u64,
    expected_digest: Blake3Digest,
) -> Result<(), ClientError> {
    let existing_len = std::fs::metadata(target_path).map(|m| m.len()).unwrap_or(0);

    let resume_offset = if existing_len == total_size && target_path.exists() {
        match hash_local_file(target_path) {
            Ok((_, existing_digest)) if existing_digest == expected_digest => {
                session
                    .send_msg(&E2eMsg::FileAck {
                        next_offset: total_size,
                        verified: true,
                    })
                    .await?;
                return Ok(());
            }
            Ok(_) => 0,
            Err(err) => {
                send_io_error(session, &err).await?;
                return Ok(());
            }
        }
    } else if existing_len < total_size {
        existing_len
    } else {
        0
    };

    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        send_io_error(session, &ClientError::Io(err)).await?;
        return Ok(());
    }

    let mut file = match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(resume_offset == 0)
        .open(target_path)
    {
        Ok(f) => f,
        Err(err) => {
            send_io_error(session, &ClientError::Io(err)).await?;
            return Ok(());
        }
    };

    if let Err(err) = file.seek(SeekFrom::Start(resume_offset)) {
        send_io_error(session, &ClientError::Io(err)).await?;
        return Ok(());
    }

    session
        .send_msg(&E2eMsg::FileAck {
            next_offset: resume_offset,
            verified: false,
        })
        .await?;

    let mut current_offset = resume_offset;
    while current_offset < total_size {
        let remaining = total_size.saturating_sub(current_offset);
        match session.recv_msg().await? {
            Some(E2eMsg::FileChunk { data, .. }) => {
                if data.is_empty() {
                    break;
                }
                if let Err(err) = validate_raw_chunk(&data, remaining) {
                    send_io_error(session, &err).await?;
                    return Ok(());
                }
                if let Err(err) = file.write_all(&data) {
                    send_io_error(session, &ClientError::Io(err)).await?;
                    return Ok(());
                }
                current_offset = current_offset.saturating_add(data.len() as u64);
            }
            Some(E2eMsg::FileChunkCompressed {
                uncompressed_len,
                data,
                ..
            }) => {
                let decompressed = match decompress_checked_chunk(&data, uncompressed_len, remaining)
                {
                    Ok(buf) => buf,
                    Err(err) => {
                        send_io_error(session, &err).await?;
                        return Ok(());
                    }
                };
                if let Err(err) = file.write_all(&decompressed) {
                    send_io_error(session, &ClientError::Io(err)).await?;
                    return Ok(());
                }
                current_offset = current_offset.saturating_add(decompressed.len() as u64);
            }
            None => return Ok(()),
            _ => {
                session
                    .send_msg(&E2eMsg::Error {
                        id: None,
                        code: ErrorCode::InvalidMessage,
                        msg: "expected FileChunk or FileChunkCompressed during push".to_string(),
                    })
                    .await?;
                return Ok(());
            }
        }
    }

    if let Err(err) = file.flush() {
        send_io_error(session, &ClientError::Io(err)).await?;
        return Ok(());
    }
    drop(file);

    let verified = match hash_local_file(target_path) {
        Ok((_, actual_digest)) => actual_digest == expected_digest,
        Err(err) => {
            send_io_error(session, &err).await?;
            return Ok(());
        }
    };

    session
        .send_msg(&E2eMsg::FileAck {
            next_offset: current_offset,
            verified,
        })
        .await
}

async fn handle_node_serve_pull(
    session: &mut E2eStreamSession,
    source_path: &Path,
    _requested_offset: u64,
    chunk_size: usize,
    allow_compression: bool,
) -> Result<(), ClientError> {
    let (total_size, digest) = match hash_local_file(source_path) {
        Ok(res) => res,
        Err(err) => {
            send_io_error(session, &err).await?;
            return Ok(());
        }
    };

    session
        .send_msg(&E2eMsg::FilePushInit {
            path: source_path.to_string_lossy().into_owned(),
            total_size,
            blake3_hash: *digest.as_bytes(),
        })
        .await?;

    let (start_offset, already_verified) = expect_file_ack(session).await?;
    if already_verified && start_offset == total_size {
        return Ok(());
    }

    let mut file = match File::open(source_path) {
        Ok(f) => f,
        Err(err) => {
            send_io_error(session, &ClientError::Io(err)).await?;
            return Ok(());
        }
    };

    if let Err(err) = file.seek(SeekFrom::Start(start_offset)) {
        send_io_error(session, &ClientError::Io(err)).await?;
        return Ok(());
    }

    let mut buf = vec![0u8; chunk_size];
    let mut seq: u64 = 0;
    let mut sent: u64 = 0;
    let mut encoder = AdaptiveLz4Encoder::new(total_size, allow_compression);

    while start_offset + sent < total_size {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                send_io_error(session, &ClientError::Io(err)).await?;
                return Ok(());
            }
        };
        let (msg, _, _) = encoder.encode_chunk(seq, &buf[..n]);
        session.send_msg(&msg).await?;
        seq = seq.saturating_add(1);
        sent = sent.saturating_add(n as u64);
    }

    let _ = expect_file_ack(session).await?;
    Ok(())
}

/// Computes `(file_len, Blake3Digest)` streamingly from disk.
pub fn hash_local_file(path: &Path) -> Result<(u64, Blake3Digest), ClientError> {
    let mut file = File::open(path)?;
    let mut hasher = StreamingHasher::new();
    let total = hasher.update_reader(&mut file)?;
    Ok((total, hasher.finalize()))
}

async fn expect_file_ack(session: &mut E2eStreamSession) -> Result<(u64, bool), ClientError> {
    match session.recv_msg().await? {
        Some(E2eMsg::FileAck {
            next_offset,
            verified,
        }) => Ok((next_offset, verified)),
        Some(E2eMsg::Error { code, msg, .. }) => Err(ClientError::Remote { code, msg }),
        None => Err(ClientError::PeerDisconnected(
            "remote peer disconnected while awaiting FileAck".to_string(),
        )),
        other => Err(ClientError::Transport(format!(
            "expected FileAck, got {other:?}"
        ))),
    }
}

async fn send_io_error(session: &mut E2eStreamSession, err: &ClientError) -> Result<(), ClientError> {
    let code = match err {
        ClientError::Io(io_err) => map_io_error_code(io_err),
        other => other.error_code(),
    };
    session
        .send_msg(&E2eMsg::Error {
            id: None,
            code,
            msg: err.to_string(),
        })
        .await
}
