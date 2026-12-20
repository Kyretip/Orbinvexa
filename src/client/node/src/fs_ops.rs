//! UTF-8 filesystem operations with Windows file-lock (`ErrorCode::FileLocked`) detection.

use proto::{E2eMsg, FsEntry};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use orbinvexa_client_core::map_io_error_code;

/// Maximum read chunk served in a single `FsReadRequest` (4 MiB).
const MAX_FS_READ_BYTES: u32 = 4 * 1024 * 1024;

/// Lists directory entries using UTF-8 Rust `std::fs`.
pub fn handle_fs_list(id: u64, path: &str) -> E2eMsg {
    let dir = match std::fs::read_dir(Path::new(path)) {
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

/// Reads a bounded byte range from a UTF-8 file path, returning `ErrorCode::FileLocked`
/// if locked by another Windows process (e.g. Excel/Word).
pub fn handle_fs_read(id: u64, path: &str, offset: u64, max_bytes: u32) -> E2eMsg {
    let limit = if max_bytes == 0 {
        64 * 1024
    } else {
        max_bytes.min(MAX_FS_READ_BYTES)
    } as usize;

    let mut file = match File::open(Path::new(path)) {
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

/// Writes or appends bytes to a UTF-8 file path, returning `ErrorCode::FileLocked`
/// if locked exclusively by another Windows application.
pub fn handle_fs_write(id: u64, path: &str, data: &[u8], append: bool) -> E2eMsg {
    let target = Path::new(path);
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

    let mut file = match options.open(target) {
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
