//! Zero-config local persistence for the Controller's Ed25519 identity key (`controller_identity.key`).
//!
//! Private key material NEVER leaves the Controller device and is NEVER sent to `orbinvexa-hub`.
//! Persisted with `0600` permissions on Unix (`0700` parent directory), with all intermediate
//! file/hex buffers scrubbed from RAM via `zeroize`.

use crypto::IdentityKeyPair;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

use crate::domain::TlsPinMode;
use crate::error::ClientError;

static SECRET_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Environment variable overriding the default Controller Ed25519 identity key path.
pub const IDENTITY_KEY_ENV: &str = "ORBINVEXA_IDENTITY_KEY";

/// Returns a user-scoped fallback runtime directory inside `std::env::temp_dir()` so shared temp
/// folders cannot be pre-squatted by another user (`ORBX-09`).
pub(crate) fn user_scoped_temp_dir() -> PathBuf {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        std::env::temp_dir().join(format!("orbinvexa-uid-{uid}"))
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME")
            .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
        let sanitized: String = user
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        std::env::temp_dir().join(format!("orbinvexa-{sanitized}"))
    }
}

/// Atomically writes secret material (`daemon.json`, `controller_identity.key`) without TOCTOU
/// permission windows (`0600` from creation on Unix, symlink rejection, `0x00` cleanup on failure)
/// (`ORBX-09`).
pub(crate) fn write_secret_file_atomic(path: &Path, secret_bytes: &[u8]) -> Result<(), ClientError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(ClientError::PolicyViolation(format!(
            "refusing to write secret file through symlink destination: {}",
            path.display()
        )));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_secret_parent_dir(parent)?;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SECRET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "secret".to_string());
    let tmp_name = format!(".{file_name}.{}.{nanos}.{seq}.tmp", std::process::id());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io(err));
        }
    }

    if let Err(err) = file.write_all(secret_bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = secure_purge_file_bytes(&tmp_path);
        return Err(ClientError::Io(err));
    }
    drop(file);

    // Re-verify destination is not a symlink immediately before rename.
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = secure_purge_file_bytes(&tmp_path);
        return Err(ClientError::PolicyViolation(format!(
            "refusing to replace symlink destination with secret file: {}",
            path.display()
        )));
    }

    if let Err(_err) = std::fs::rename(&tmp_path, path) {
        let _ = secure_purge_file_bytes(path);
        if let Err(retry_err) = std::fs::rename(&tmp_path, path) {
            let _ = secure_purge_file_bytes(&tmp_path);
            return Err(ClientError::Io(retry_err));
        }
    }

    Ok(())
}

/// Overwrites a secret file on disk with `0x00` bytes and deletes it (`ORBX-09`).
pub(crate) fn secure_purge_file_bytes(path: &Path) -> Result<bool, ClientError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(ClientError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(ClientError::PolicyViolation(format!(
            "refusing to purge symlink path: {}",
            path.display()
        )));
    }

    let len = (meta.len() as usize).clamp(64, 64 * 1024);
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        let zeros = vec![0u8; len];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

fn ensure_secret_parent_dir(parent: &Path) -> Result<(), ClientError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let created = if !parent.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(parent)?;
            true
        } else {
            false
        };

        let meta = std::fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() {
            return Err(ClientError::PolicyViolation(format!(
                "refusing to store secrets under symlink directory: {}",
                parent.display()
            )));
        }

        let current_uid = unsafe { libc::geteuid() };
        let temp_dir = std::env::temp_dir();
        let is_tmp_child = parent.starts_with(&temp_dir) || parent.starts_with("/tmp");
        let is_shared_tmp_root = parent == temp_dir || parent == Path::new("/tmp");

        if is_tmp_child && !is_shared_tmp_root && meta.uid() != current_uid {
            return Err(ClientError::PolicyViolation(format!(
                "refusing to write secrets into untrusted temp directory owned by uid {}: {}",
                meta.uid(),
                parent.display()
            )));
        }

        let dir_name_is_orbinvexa = parent
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("orbinvexa"));
        if (created || dir_name_is_orbinvexa) && !is_shared_tmp_root && meta.uid() == current_uid {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(parent)
            && meta.file_type().is_symlink()
        {
            return Err(ClientError::PolicyViolation(format!(
                "refusing to store secrets under symlink directory: {}",
                parent.display()
            )));
        }
        Ok(())
    }
}

/// Resolves the Controller Ed25519 key file path:
/// `explicit --identity-key > ORBINVEXA_IDENTITY_KEY > OS user local app/state directory`.
pub fn resolve_identity_key_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit
        && !path.as_os_str().is_empty()
    {
        return path.to_path_buf();
    }

    if let Some(env_val) = std::env::var_os(IDENTITY_KEY_ENV)
        && !env_val.is_empty()
    {
        return PathBuf::from(env_val);
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return PathBuf::from(local_app_data)
                .join("orbinvexa")
                .join("controller_identity.key");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("orbinvexa")
                .join("controller_identity.key");
        }
        user_scoped_temp_dir().join("controller_identity.key")
    }

    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg)
                .join("orbinvexa")
                .join("controller_identity.key");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("orbinvexa")
                .join("controller_identity.key");
        }
        if let Some(xdg_rt) = std::env::var_os("XDG_RUNTIME_DIR")
            && !xdg_rt.is_empty()
        {
            return PathBuf::from(xdg_rt)
                .join("orbinvexa")
                .join("controller_identity.key");
        }
        user_scoped_temp_dir().join("controller_identity.key")
    }
}

/// Loads an existing Ed25519 [`IdentityKeyPair`] from `path`, or generates and persists a new one
/// atomically on first run (`0600` permissions from creation on Unix, `ORBX-09`).
pub fn load_or_create_identity_key(path: &Path) -> Result<IdentityKeyPair, ClientError> {
    if path.exists() {
        let mut raw = std::fs::read(path)?;
        let secret_res = parse_identity_secret_bytes(&raw);
        raw.zeroize();
        let secret = secret_res?;
        return Ok(IdentityKeyPair::from_bytes(secret));
    }

    let keypair = IdentityKeyPair::generate();
    let secret = keypair.secret_bytes();
    let mut hex = encode_hex_32(&secret);
    let write_res = write_secret_file_atomic(path, hex.as_bytes());
    hex.zeroize();
    write_res?;

    Ok(keypair)
}

/// Generates a RAM-only ephemeral Ed25519 [`IdentityKeyPair`] without touching the filesystem.
///
/// Default mode for `orbinvexa up` / `create-channel` (Phase 12): scrubbed automatically from RAM
/// via `ZeroizeOnDrop` on exit, leaving zero key artifacts on disk.
#[inline]
pub fn generate_ephemeral_identity_key() -> IdentityKeyPair {
    IdentityKeyPair::generate()
}

/// Securely overwrites an on-disk `controller_identity.key` file with `0x00` bytes and removes it.
///
/// Returns `Ok(true)` if the file existed and was purged, or `Ok(false)` if no file was present.
pub fn secure_purge_identity_key(path: &Path) -> Result<bool, ClientError> {
    secure_purge_file_bytes(path)
}

/// Extracts the canonical 32-byte Hub TLS leaf certificate **SHA-256** digest used to bind
/// `HandshakeInitV2`, `HandshakeAckV2`, HKDF channel secrets, and 64-bit Connection SAS (`ORBX-07`).
///
/// Always prefers the active QUIC/TLS leaf certificate's SHA-256 digest (`peer_cert_sha256_hex`)
/// so mixed `--pin-sha256`, `--pin-blake3`, and `--insecure` peers connecting to the same Hub
/// compute identical canonical pin bytes.
pub fn resolve_hub_pin_bytes(pin_mode: &TlsPinMode, peer_cert_sha256_hex: Option<&str>) -> [u8; 32] {
    if let Some(cert_sha256) = peer_cert_sha256_hex
        && let Some(bytes) = decode_hex_32(cert_sha256)
    {
        return bytes;
    }

    match pin_mode {
        TlsPinMode::Sha256Fingerprint(fp) => decode_hex_32(fp).unwrap_or([0u8; 32]),
        TlsPinMode::Blake3Fingerprint(_) | TlsPinMode::InsecureSkipVerify => [0u8; 32],
    }
}

fn parse_identity_secret_bytes(raw: &[u8]) -> Result<[u8; 32], ClientError> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        ClientError::InvalidArgument("controller_identity.key is neither 32 raw bytes nor valid UTF-8 hex".to_string())
    })?;
    decode_hex_32(text).ok_or_else(|| {
        ClientError::InvalidArgument("controller_identity.key must contain 64 hex characters".to_string())
    })
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("blake3:"))
        .unwrap_or(raw.trim());
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t' | '\r' | '\n'))
        .collect();
    if cleaned.len() != 64 || !cleaned.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = cleaned.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
