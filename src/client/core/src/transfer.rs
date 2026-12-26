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
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::domain::{DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_SIZE, TransferReport};
use crate::error::{ClientError, map_io_error_code};
use crate::session::E2eStreamSession;

static PART_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Minimum total file size (64 KiB) required to attempt automatic adaptive LZ4 compression.
pub const COMPRESSION_MIN_FILE_BYTES: u64 = 64 * 1024;

/// Hard upper bound on any single uncompressed chunk size (4 MiB) for Zip-Bomb defense.
pub const MAX_TRANSFER_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Options controlling chunking, size limits, and optional client-side LZ4 compression for `push`/`pull`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferOptions {
    /// Target uncompressed chunk size in bytes (clamped to `[1024, MAX_TRANSFER_CHUNK_BYTES]`).
    pub chunk_size: usize,
    /// When `true` (default), automatically enables adaptive LZ4 compression for files `>= 64 KiB`.
    pub allow_compression: bool,
    /// Hard maximum allowed single file transfer size in bytes (default: 16 GiB, `ORBX-08`).
    pub max_transfer_bytes: u64,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            allow_compression: true,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
        }
    }
}

/// Node-side policy governing incoming `FileTransfer` streams (`ORBX-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingTransferPolicy {
    pub chunk_size: usize,
    pub max_transfer_bytes: u64,
    pub root_dir: Option<PathBuf>,
}

impl Default for IncomingTransferPolicy {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            root_dir: None,
        }
    }
}

/// Resolves `requested` against an optional `--root-dir` confinement jail (`ORBX-08`).
///
/// Rejects `../` escapes, absolute paths outside `root_dir`, and symlinks pointing outside `root_dir`
/// with `ClientError::PolicyViolation`. When `allow_nonexistent_leaf` is `true` (writes/push),
/// canonicalizes the deepest existing ancestor and verifies it remains strictly within `root_dir`.
pub fn resolve_confined_path(
    root_dir: Option<&Path>,
    requested: &str,
    allow_nonexistent_leaf: bool,
) -> Result<PathBuf, ClientError> {
    if requested.is_empty() || requested.contains('\0') {
        return Err(ClientError::InvalidArgument(
            "filesystem path cannot be empty or contain NUL bytes".to_string(),
        ));
    }

    let req_path = Path::new(requested);
    let Some(root) = root_dir else {
        return Ok(req_path.to_path_buf());
    };

    let canonical_root = std::fs::canonicalize(root).map_err(|err| {
        ClientError::PolicyViolation(format!(
            "configured --root-dir '{}' cannot be canonicalized: {err}",
            root.display()
        ))
    })?;

    let candidate = if req_path.is_absolute() {
        req_path.to_path_buf()
    } else {
        canonical_root.join(req_path)
    };

    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        let canonical_target = std::fs::canonicalize(&candidate).map_err(|err| {
            ClientError::PolicyViolation(format!(
                "path '{}' rejected under --root-dir confinement: {err}",
                requested
            ))
        })?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(ClientError::PolicyViolation(format!(
                "path '{}' escapes configured --root-dir '{}'",
                requested,
                canonical_root.display()
            )));
        }
        if allow_nonexistent_leaf && meta.file_type().is_symlink() {
            return Err(ClientError::PolicyViolation(format!(
                "refusing to write through symlink destination '{}' under --root-dir",
                requested
            )));
        }
        return Ok(canonical_target);
    }

    if !allow_nonexistent_leaf {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("path not found: {requested}"),
        )));
    }

    let mut tail = Vec::new();
    let mut cur = candidate.as_path();
    while !cur.exists() {
        match cur.components().next_back() {
            Some(Component::Normal(seg)) => {
                tail.push(seg.to_os_string());
                cur = match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => {
                        return Err(ClientError::PolicyViolation(format!(
                            "path '{}' escapes configured --root-dir",
                            requested
                        )));
                    }
                };
            }
            _ => {
                return Err(ClientError::PolicyViolation(format!(
                    "path '{}' contains disallowed traversal outside --root-dir",
                    requested
                )));
            }
        }
    }

    let canonical_ancestor = std::fs::canonicalize(cur).map_err(|err| {
        ClientError::PolicyViolation(format!(
            "ancestor for path '{}' cannot be canonicalized: {err}",
            requested
        ))
    })?;
    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(ClientError::PolicyViolation(format!(
            "path '{}' escapes configured --root-dir '{}'",
            requested,
            canonical_root.display()
        )));
    }

    let mut resolved = canonical_ancestor;
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    if !resolved.starts_with(&canonical_root) {
        return Err(ClientError::PolicyViolation(format!(
            "path '{}' escapes configured --root-dir '{}'",
            requested,
            canonical_root.display()
        )));
    }
    Ok(resolved)
}

/// RAII cleanup guard ensuring temporary `.orbx.part` files are ALWAYS deleted on any error or
/// BLAKE3 integrity mismatch (`ORBX-08`).
struct PartFileGuard {
    path: PathBuf,
    armed: bool,
}

impl PartFileGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }

    fn cleanup_now(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
            self.armed = false;
        }
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn reject_if_symlink_or_dir(target: &Path) -> Result<(), ClientError> {
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(ClientError::PolicyViolation(format!(
                "refusing to write through symlink destination: {}",
                target.display()
            )));
        }
        if meta.is_dir() {
            return Err(ClientError::InvalidArgument(format!(
                "transfer destination is a directory: {}",
                target.display()
            )));
        }
    }
    Ok(())
}

fn create_unique_part_file(target: &Path) -> Result<(File, PartFileGuard), ClientError> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = PART_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "transfer".to_string());
    let part_name = format!(".{base_name}.{}.{nanos}.{seq}.orbx.part", std::process::id());
    let part_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(part_name),
        _ => PathBuf::from(part_name),
    };

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts.open(&part_path)?;
    Ok((
        file,
        PartFileGuard {
            path: part_path,
            armed: true,
        },
    ))
}

fn seed_part_file_from_existing(
    existing_path: &Path,
    part_file: &mut File,
    expected_len: u64,
) -> Result<u64, ClientError> {
    if expected_len == 0 {
        return Ok(0);
    }
    let mut src = File::open(existing_path)?;
    let mut copied = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    while copied < expected_len {
        let to_read = (expected_len - copied).min(buf.len() as u64) as usize;
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        part_file.write_all(&buf[..n])?;
        copied = copied.saturating_add(n as u64);
    }
    Ok(copied)
}

fn commit_verified_part_file(part_guard: &mut PartFileGuard, target: &Path) -> Result<(), ClientError> {
    reject_if_symlink_or_dir(target)?;
    if let Err(err) = std::fs::rename(&part_guard.path, target) {
        // On Windows, replacing an existing file can occasionally require removing target first.
        #[cfg(windows)]
        {
            reject_if_symlink_or_dir(target)?;
            let _ = std::fs::remove_file(target);
            std::fs::rename(&part_guard.path, target)?;
            let _ = err;
        }
        #[cfg(not(windows))]
        {
            return Err(ClientError::Io(err));
        }
    }
    part_guard.disarm();
    Ok(())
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
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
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
    let max_transfer_bytes = options.max_transfer_bytes.max(1);

    reject_if_symlink_or_dir(local_path)?;
    let existing_len = std::fs::symlink_metadata(local_path)
        .map(|m| m.len())
        .unwrap_or(0);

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

    // ORBX-08: Reject transfers exceeding max_transfer_bytes BEFORE writing a single byte to disk.
    if total_size > max_transfer_bytes {
        let msg = format!(
            "file transfer size {total_size} bytes exceeds max_transfer_bytes limit ({max_transfer_bytes} bytes)"
        );
        let _ = session
            .send_msg(&E2eMsg::Error {
                id: None,
                code: ErrorCode::PayloadTooLarge,
                msg: msg.clone(),
            })
            .await;
        return Err(ClientError::Remote {
            code: ErrorCode::PayloadTooLarge,
            msg,
        });
    }

    // Determine effective resume offset on local disk (always in uncompressed file coordinates).
    let candidate_resume = if existing_len == total_size && local_path.exists() {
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

    // ORBX-08: Always write incoming data into a fresh unique `.orbx.part` file, never directly to `local_path`.
    let (mut part_file, mut part_guard) = create_unique_part_file(local_path)?;
    let resumed_from = if candidate_resume > 0 {
        seed_part_file_from_existing(local_path, &mut part_file, candidate_resume)?
    } else {
        0
    };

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
        let remaining = total_size
            .saturating_sub(resumed_from + received)
            .min(max_transfer_bytes.saturating_sub(resumed_from + received));
        match session.recv_msg().await? {
            Some(E2eMsg::FileChunk { data, .. }) => {
                if data.is_empty() {
                    break;
                }
                validate_raw_chunk(&data, remaining)?;
                part_file.write_all(&data)?;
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
                part_file.write_all(&decompressed)?;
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
    part_file.flush()?;
    part_file.sync_all()?;
    drop(part_file);

    let (_, actual_digest) = hash_local_file(&part_guard.path)?;
    let verified = actual_digest == expected_digest;

    if !verified {
        part_guard.cleanup_now();
        let _ = session
            .send_msg(&E2eMsg::FileAck {
                next_offset: resumed_from + received,
                verified: false,
            })
            .await;
        return Err(ClientError::IntegrityMismatch {
            expected: expected_digest.to_hex(),
            actual: actual_digest.to_hex(),
        });
    }

    commit_verified_part_file(&mut part_guard, local_path)?;

    session
        .send_msg(&E2eMsg::FileAck {
            next_offset: resumed_from + received,
            verified: true,
        })
        .await?;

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
/// Serves `FilePushInit` (receiving a file with resume + Zip-Bomb-guarded LZ4 + atomic `.orbx.part` + BLAKE3)
/// or `FilePullInit` / `FilePullInitV2` (sending a file with resume + adaptive LZ4 + BLAKE3 manifest).
pub async fn handle_incoming_transfer(
    session: &mut E2eStreamSession,
    chunk_size: usize,
) -> Result<(), ClientError> {
    handle_incoming_transfer_with_options(
        session,
        IncomingTransferPolicy {
            chunk_size,
            ..IncomingTransferPolicy::default()
        },
    )
    .await
}

/// Responder-side (Node) transfer handler enforcing `max_transfer_bytes` and optional `--root-dir`
/// filesystem confinement (`ORBX-08`).
pub async fn handle_incoming_transfer_with_options(
    session: &mut E2eStreamSession,
    policy: IncomingTransferPolicy,
) -> Result<(), ClientError> {
    let chunk_size = policy.chunk_size.clamp(1024, MAX_TRANSFER_CHUNK_BYTES);
    let max_transfer_bytes = policy.max_transfer_bytes.max(1);
    let Some(first) = session.recv_msg().await? else {
        return Ok(());
    };

    match first {
        E2eMsg::FilePushInit {
            path,
            total_size,
            blake3_hash,
        } => {
            let resolved_target = match resolve_confined_path(policy.root_dir.as_deref(), &path, true) {
                Ok(p) => p,
                Err(err) => {
                    send_io_error(session, &err).await?;
                    return Ok(());
                }
            };
            handle_node_receive_push(
                session,
                &resolved_target,
                total_size,
                Blake3Digest::new(blake3_hash),
                max_transfer_bytes,
            )
            .await
        }
        E2eMsg::FilePullInit { path, offset } => {
            let resolved_source = match resolve_confined_path(policy.root_dir.as_deref(), &path, false) {
                Ok(p) => p,
                Err(err) => {
                    send_io_error(session, &err).await?;
                    return Ok(());
                }
            };
            handle_node_serve_pull(session, &resolved_source, offset, chunk_size, true).await
        }
        E2eMsg::FilePullInitV2 {
            path,
            offset,
            allow_compression,
        } => {
            let resolved_source = match resolve_confined_path(policy.root_dir.as_deref(), &path, false) {
                Ok(p) => p,
                Err(err) => {
                    send_io_error(session, &err).await?;
                    return Ok(());
                }
            };
            handle_node_serve_pull(
                session,
                &resolved_source,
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
    max_transfer_bytes: u64,
) -> Result<(), ClientError> {
    // ORBX-08: Reject oversized transfers BEFORE touching disk.
    if total_size > max_transfer_bytes {
        session
            .send_msg(&E2eMsg::Error {
                id: None,
                code: ErrorCode::PayloadTooLarge,
                msg: format!(
                    "push transfer size {total_size} bytes exceeds max_transfer_bytes limit ({max_transfer_bytes} bytes)"
                ),
            })
            .await?;
        return Ok(());
    }

    if let Err(err) = reject_if_symlink_or_dir(target_path) {
        send_io_error(session, &err).await?;
        return Ok(());
    }

    let existing_len = std::fs::symlink_metadata(target_path)
        .map(|m| m.len())
        .unwrap_or(0);

    let candidate_resume = if existing_len == total_size && target_path.exists() {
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

    // ORBX-08: Write exclusively to a unique `.orbx.part` file (create_new + O_NOFOLLOW);
    // rename atomically to `target_path` ONLY after BLAKE3 verification passes.
    let (mut part_file, mut part_guard) = match create_unique_part_file(target_path) {
        Ok(pair) => pair,
        Err(err) => {
            send_io_error(session, &err).await?;
            return Ok(());
        }
    };

    let resume_offset = if candidate_resume > 0 {
        match seed_part_file_from_existing(target_path, &mut part_file, candidate_resume) {
            Ok(copied) => copied,
            Err(err) => {
                part_guard.cleanup_now();
                send_io_error(session, &err).await?;
                return Ok(());
            }
        }
    } else {
        0
    };

    session
        .send_msg(&E2eMsg::FileAck {
            next_offset: resume_offset,
            verified: false,
        })
        .await?;

    let mut current_offset = resume_offset;
    while current_offset < total_size {
        let remaining = total_size
            .saturating_sub(current_offset)
            .min(max_transfer_bytes.saturating_sub(current_offset));
        match session.recv_msg().await? {
            Some(E2eMsg::FileChunk { data, .. }) => {
                if data.is_empty() {
                    break;
                }
                if let Err(err) = validate_raw_chunk(&data, remaining) {
                    part_guard.cleanup_now();
                    send_io_error(session, &err).await?;
                    return Ok(());
                }
                if let Err(err) = part_file.write_all(&data) {
                    part_guard.cleanup_now();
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
                        part_guard.cleanup_now();
                        send_io_error(session, &err).await?;
                        return Ok(());
                    }
                };
                if let Err(err) = part_file.write_all(&decompressed) {
                    part_guard.cleanup_now();
                    send_io_error(session, &ClientError::Io(err)).await?;
                    return Ok(());
                }
                current_offset = current_offset.saturating_add(decompressed.len() as u64);
            }
            None => {
                part_guard.cleanup_now();
                return Ok(());
            }
            _ => {
                part_guard.cleanup_now();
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

    if let Err(err) = part_file.flush().and_then(|_| part_file.sync_all()) {
        drop(part_file);
        part_guard.cleanup_now();
        send_io_error(session, &ClientError::Io(err)).await?;
        return Ok(());
    }
    drop(part_file);

    let verified = match hash_local_file(&part_guard.path) {
        Ok((_, actual_digest)) => actual_digest == expected_digest,
        Err(err) => {
            part_guard.cleanup_now();
            send_io_error(session, &err).await?;
            return Ok(());
        }
    };

    if verified {
        if let Err(err) = commit_verified_part_file(&mut part_guard, target_path) {
            part_guard.cleanup_now();
            send_io_error(session, &err).await?;
            return Ok(());
        }
    } else {
        part_guard.cleanup_now();
    }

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
