//! Zero-config local persistence for the Controller's Ed25519 identity key (`controller_identity.key`).
//!
//! Private key material NEVER leaves the Controller device and is NEVER sent to `orbinvexa-hub`.
//! Persisted with `0600` permissions on Unix (`0700` parent directory), with all intermediate
//! file/hex buffers scrubbed from RAM via `zeroize`.

use crypto::IdentityKeyPair;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::domain::TlsPinMode;
use crate::error::ClientError;

/// Environment variable overriding the default Controller Ed25519 identity key path.
pub const IDENTITY_KEY_ENV: &str = "ORBINVEXA_IDENTITY_KEY";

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
        std::env::temp_dir()
            .join("orbinvexa")
            .join("controller_identity.key")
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
        std::env::temp_dir()
            .join("orbinvexa")
            .join("controller_identity.key")
    }
}

/// Loads an existing Ed25519 [`IdentityKeyPair`] from `path`, or generates and persists a new one
/// atomically on first run (`0600` permissions on Unix).
pub fn load_or_create_identity_key(path: &Path) -> Result<IdentityKeyPair, ClientError> {
    if path.exists() {
        let mut raw = std::fs::read(path)?;
        let secret_res = parse_identity_secret_bytes(&raw);
        raw.zeroize();
        let secret = secret_res?;
        return Ok(IdentityKeyPair::from_bytes(secret));
    }

    let keypair = IdentityKeyPair::generate();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let secret = keypair.secret_bytes();
    let mut hex = encode_hex_32(&secret);
    let tmp_path = path.with_extension(format!("key.tmp.{}", std::process::id()));
    let write_res = std::fs::write(&tmp_path, hex.as_bytes());
    hex.zeroize();
    write_res?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    if let Err(_err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(path);
        if let Err(retry_err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io(retry_err));
        }
    }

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
    use std::io::Write;

    if !path.exists() {
        return Ok(false);
    }

    let len = std::fs::metadata(path)
        .map(|m| (m.len() as usize).clamp(64, 4096))
        .unwrap_or(64);
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
        let zeros = vec![0u8; len];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

/// Extracts canonical 32-byte Hub TLS pin digest used to bind `HandshakeInitV2` / `HandshakeAckV2`.
pub fn resolve_hub_pin_bytes(pin_mode: &TlsPinMode, peer_cert_sha256_hex: Option<&str>) -> [u8; 32] {
    match pin_mode {
        TlsPinMode::Sha256Fingerprint(fp) | TlsPinMode::Blake3Fingerprint(fp) => {
            decode_hex_32(fp).unwrap_or([0u8; 32])
        }
        TlsPinMode::InsecureSkipVerify => peer_cert_sha256_hex
            .and_then(decode_hex_32)
            .unwrap_or([0u8; 32]),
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
