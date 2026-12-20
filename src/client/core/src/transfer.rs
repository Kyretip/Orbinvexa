//! Resumable, Double-Ratchet encrypted, BLAKE3-verified File Transfer Engine.
//!
//! Each transfer runs on its own isolated QUIC `StreamType::FileTransfer` stream
//! so large file uploads/downloads never block or interleave with command RPCs.

use crypto::{Blake3Digest, StreamingHasher};
use proto::{E2eMsg, ErrorCode};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use crate::domain::TransferReport;
use crate::error::{ClientError, map_io_error_code};
use crate::session::E2eStreamSession;

/// Host-side **PUSH** (upload local file -> remote Node) with resume & BLAKE3 verification.
pub async fn push_file_over_session(
    session: &mut E2eStreamSession,
    local_path: &Path,
    remote_path: String,
    chunk_size: usize,
) -> Result<TransferReport, ClientError> {
    let start = Instant::now();
    let chunk_size = chunk_size.max(1024);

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
        });
    }

    let mut file = File::open(local_path)?;
    file.seek(SeekFrom::Start(resumed_from))?;

    let mut buf = vec![0u8; chunk_size];
    let mut seq: u64 = 0;
    let mut sent_bytes: u64 = 0;

    while resumed_from + sent_bytes < total_size {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        session
            .send_msg(&E2eMsg::FileChunk {
                seq,
                data: buf[..n].to_vec(),
            })
            .await?;
        seq = seq.saturating_add(1);
        sent_bytes = sent_bytes.saturating_add(n as u64);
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
    })
}

/// Host-side **PULL** (download remote file -> local path) with resume & BLAKE3 verification.
pub async fn pull_file_over_session(
    session: &mut E2eStreamSession,
    remote_path: String,
    local_path: &Path,
) -> Result<TransferReport, ClientError> {
    let start = Instant::now();

    let existing_len = std::fs::metadata(local_path).map(|m| m.len()).unwrap_or(0);

    session
        .send_msg(&E2eMsg::FilePullInit {
            path: remote_path.clone(),
            offset: existing_len,
        })
        .await?;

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

    // Determine effective resume offset on local disk.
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
    while resumed_from + received < total_size {
        match session.recv_msg().await? {
            Some(E2eMsg::FileChunk { data, .. }) => {
                if data.is_empty() {
                    break;
                }
                file.write_all(&data)?;
                received = received.saturating_add(data.len() as u64);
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
    })
}

/// Responder-side (Node) handler for an incoming `StreamType::FileTransfer` session.
///
/// Serves either `FilePushInit` (receiving a file with resume + BLAKE3 check)
/// or `FilePullInit` (sending a file with resume + BLAKE3 manifest).
pub async fn handle_incoming_transfer(
    session: &mut E2eStreamSession,
    chunk_size: usize,
) -> Result<(), ClientError> {
    let chunk_size = chunk_size.max(1024);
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
            handle_node_serve_pull(session, Path::new(&path), offset, chunk_size).await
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
        match session.recv_msg().await? {
            Some(E2eMsg::FileChunk { data, .. }) => {
                if data.is_empty() {
                    break;
                }
                if let Err(err) = file.write_all(&data) {
                    send_io_error(session, &ClientError::Io(err)).await?;
                    return Ok(());
                }
                current_offset = current_offset.saturating_add(data.len() as u64);
            }
            None => return Ok(()),
            _ => {
                session
                    .send_msg(&E2eMsg::Error {
                        id: None,
                        code: ErrorCode::InvalidMessage,
                        msg: "expected FileChunk during push".to_string(),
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

    while start_offset + sent < total_size {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                send_io_error(session, &ClientError::Io(err)).await?;
                return Ok(());
            }
        };
        session
            .send_msg(&E2eMsg::FileChunk {
                seq,
                data: buf[..n].to_vec(),
            })
            .await?;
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
