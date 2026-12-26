//! UTF-8 filesystem operations with Windows file-lock (`ErrorCode::FileLocked`),
//! symlink write rejection, and optional `--root-dir` confinement (`ORBX-08`).

use orbinvexa_client_core::{map_io_error_code, resolve_confined_path};
use proto::{E2eMsg, ErrorCode, FsEntry};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Maximum read chunk served in a single `FsReadRequest` (4 MiB).
const MAX_FS_READ_BYTES: u32 = 4 * 1024 * 1024;

/// Lists directory entries using UTF-8 Rust `std::fs` (unconfined).
pub fn handle_fs_list(id: u64, path: &str) -> E2eMsg {
    handle_fs_list_in_root(id, path, None)
}

/// Lists directory entries enforcing optional `--root-dir` confinement (`ORBX-08`).
pub fn handle_fs_list_in_root(id: u64, path: &str, root_dir: Option<&Path>) -> E2eMsg {
    let resolved = match resolve_confined_path(root_dir, path, false) {
        Ok(p) => p,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: err.error_code(),
                msg: err.to_string(),
            };
        }
    };

    let dir = match std::fs::read_dir(&resolved) {
        Ok(d) => d,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: map_io_error_code(&err),
                msg: err.to_string(),
            };
        }
    };

    let mut entries = Vec::new();
    for entry_res in dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        let meta = entry.metadata();
        let (is_dir, size, readonly) = match meta {
            Ok(m) => (m.is_dir(), m.len(), m.permissions().readonly()),
            Err(_) => (false, 0, false),
        };
        entries.push(FsEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir,
            size,
            readonly,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    E2eMsg::FsListResponse { id, entries }
}

/// Reads a bounded byte range from a UTF-8 file path (unconfined).
pub fn handle_fs_read(id: u64, path: &str, offset: u64, max_bytes: u32) -> E2eMsg {
    handle_fs_read_in_root(id, path, offset, max_bytes, None)
}

/// Reads a bounded byte range from a UTF-8 file path enforcing optional `--root-dir` confinement (`ORBX-08`).
pub fn handle_fs_read_in_root(
    id: u64,
    path: &str,
    offset: u64,
    max_bytes: u32,
    root_dir: Option<&Path>,
) -> E2eMsg {
    let resolved = match resolve_confined_path(root_dir, path, false) {
        Ok(p) => p,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: err.error_code(),
                msg: err.to_string(),
            };
        }
    };

    let limit = if max_bytes == 0 {
        64 * 1024
    } else {
        max_bytes.min(MAX_FS_READ_BYTES)
    } as usize;

    let mut file = match File::open(&resolved) {
        Ok(f) => f,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: map_io_error_code(&err),
                msg: err.to_string(),
            };
        }
    };

    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if let Err(err) = file.seek(SeekFrom::Start(offset)) {
        return E2eMsg::Error {
            id: Some(id),
            code: map_io_error_code(&err),
            msg: err.to_string(),
        };
    }

    let mut buf = vec![0u8; limit];
    match file.read(&mut buf) {
        Ok(n) => {
            buf.truncate(n);
            let eof = n == 0 || offset.saturating_add(n as u64) >= file_len;
            E2eMsg::FsReadResponse { id, data: buf, eof }
        }
        Err(err) => E2eMsg::Error {
            id: Some(id),
            code: map_io_error_code(&err),
            msg: err.to_string(),
        },
    }
}

/// Writes or appends bytes to a UTF-8 file path (unconfined).
pub fn handle_fs_write(id: u64, path: &str, data: &[u8], append: bool) -> E2eMsg {
    handle_fs_write_in_root(id, path, data, append, None)
}

/// Writes or appends bytes to a UTF-8 file path, rejecting symlink destinations and enforcing
/// optional `--root-dir` confinement (`ORBX-08`).
pub fn handle_fs_write_in_root(
    id: u64,
    path: &str,
    data: &[u8],
    append: bool,
    root_dir: Option<&Path>,
) -> E2eMsg {
    let target = match resolve_confined_path(root_dir, path, true) {
        Ok(p) => p,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: err.error_code(),
                msg: err.to_string(),
            };
        }
    };

    if let Ok(meta) = std::fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::PolicyViolation,
            msg: format!("refusing to write through symlink destination: {}", target.display()),
        };
    }

    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        return E2eMsg::Error {
            id: Some(id),
            code: map_io_error_code(&err),
            msg: err.to_string(),
        };
    }

    let mut options = OpenOptions::new();
    options.create(true).write(true);
    if append {
        options.append(true);
    } else {
        options.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = match options.open(&target) {
        Ok(f) => f,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: map_io_error_code(&err),
                msg: err.to_string(),
            };
        }
    };

    if let Err(err) = file.write_all(data).and_then(|_| file.flush()) {
        return E2eMsg::Error {
            id: Some(id),
            code: map_io_error_code(&err),
            msg: err.to_string(),
        };
    }

    E2eMsg::FsWriteResponse {
        id,
        bytes_written: data.len() as u64,
    }
}
