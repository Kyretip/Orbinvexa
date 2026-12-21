//! `daemon.json` path resolution, secure persistence, and stale-state auto-recovery.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::daemon::domain::{DaemonStateFile, IpcCommand, IpcResponse};
use crate::daemon::ipc::send_ipc_request_with_timeout;
use crate::error::ClientError;
use std::time::Duration;

/// Environment variable overriding the default `daemon.json` path.
pub const DAEMON_STATE_ENV: &str = "ORBINVEXA_DAEMON_STATE";

/// Resolves the `daemon.json` path with precedence:
/// `explicit --state-file > ORBINVEXA_DAEMON_STATE > OS-standard user runtime directory`.
///
/// - Windows default: `%LOCALAPPDATA%\orbinvexa\daemon.json`
/// - Unix default: `$XDG_RUNTIME_DIR/orbinvexa/daemon.json` (fallback: `~/.local/state/orbinvexa/daemon.json`)
pub fn resolve_state_file_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit
        && !path.as_os_str().is_empty()
    {
        return path.to_path_buf();
    }

    if let Some(env_val) = std::env::var_os(DAEMON_STATE_ENV)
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
                .join("daemon.json");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("orbinvexa")
                .join("daemon.json");
        }
        std::env::temp_dir().join("orbinvexa").join("daemon.json")
    }

    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("orbinvexa").join("daemon.json");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("orbinvexa")
                .join("daemon.json");
        }
        std::env::temp_dir().join("orbinvexa").join("daemon.json")
    }
}

/// Writes `daemon.json` atomically via a sibling temporary file with restricted permissions (`0600` on Unix).
pub fn write_state_file(path: &Path, state: &DaemonStateFile) -> Result<(), ClientError> {
    if state.addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(ClientError::InvalidArgument(
            "daemon IPC address must strictly bind to 127.0.0.1".to_string(),
        ));
    }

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

    let mut serialized = serde_json::to_string_pretty(state).map_err(|err| {
        ClientError::InvalidArgument(format!("failed to serialize daemon.json: {err}"))
    })?;

    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let write_res = std::fs::write(&tmp_path, serialized.as_bytes());
    serialized.zeroize();
    write_res?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        // On Windows, destination overwrite via rename can occasionally race; remove target and retry.
        let _ = std::fs::remove_file(path);
        if let Err(retry_err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io(retry_err));
        }
        let _ = err;
    }

    Ok(())
}

/// Reads and validates `daemon.json`, enforcing that `addr` is strictly `127.0.0.1:<port>`.
pub fn read_state_file(path: &Path) -> Result<DaemonStateFile, ClientError> {
    let mut raw = std::fs::read_to_string(path)?;
    let parsed_res: Result<DaemonStateFile, _> = serde_json::from_str(&raw);
    raw.zeroize();
    let state = parsed_res.map_err(|err| {
        ClientError::InvalidArgument(format!("malformed daemon state {}: {err}", path.display()))
    })?;

    if state.addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || state.addr.port() == 0 {
        return Err(ClientError::InvalidArgument(format!(
            "refusing non-loopback or invalid daemon IPC address '{}' in {}",
            state.addr,
            path.display()
        )));
    }
    Ok(state)
}

/// Removes `daemon.json` if it exists (idempotent).
pub fn remove_state_file(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Probes `daemon.json` at `path`.
///
/// - If `path` does not exist, returns `Ok(None)`.
/// - If `daemon.json` is malformed or points to a dead PID / unreachable loopback port,
///   automatically deletes the stale `daemon.json` and returns `Ok(None)`.
/// - If a live authenticated daemon responds `Pong`, returns `Ok(Some(state))`.
pub async fn probe_or_clean_state(path: &Path) -> Option<DaemonStateFile> {
    if !path.exists() {
        return None;
    }

    let state = match read_state_file(path) {
        Ok(s) => s,
        Err(_) => {
            remove_state_file(path);
            return None;
        }
    };

    let ping_res = send_ipc_request_with_timeout(
        state.addr,
        &state.ipc_token,
        IpcCommand::Ping,
        Duration::from_millis(600),
    )
    .await;

    match ping_res {
        Ok(IpcResponse::Pong) => Some(state),
        _ => {
            remove_state_file(path);
            None
        }
    }
}
