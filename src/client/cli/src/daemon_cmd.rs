//! CLI handlers for `orbinvexa up`, `status`, `down`, hidden `__daemon-serve`,
//! and transparent IPC command routing when an active daemon is present.

use orbinvexa_client_core::daemon::{
    DAEMON_STATE_ENV, DaemonBootResult, DaemonChannelMode, DaemonStartConfig, DaemonStateFile,
    DaemonStatusReport, IpcAuthToken, IpcCommand, IpcResponse, bind_loopback_listener,
    probe_or_clean_state, recv_boot_notification, remove_state_file, resolve_state_file_path,
    send_boot_notification, send_ipc_request, send_ipc_request_with_timeout, start_daemon,
};
use orbinvexa_client_core::{
    ClientError, HUB_VISIBLE_SECURITY_NOTICE, IDENTITY_KEY_ENV, ResolvedClientSettings, TlsPinMode,
    generate_ephemeral_identity_key, load_or_create_identity_key, resolve_identity_key_path,
    secure_purge_identity_key,
};
use proto::{NicknamePolicy, ShellType};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::output::AgentJsonOutput;

pub const BOOT_ADDR_ENV: &str = "ORBINVEXA_DAEMON_BOOT_ADDR";
pub const BOOT_NONCE_ENV: &str = "ORBINVEXA_DAEMON_BOOT_NONCE";
pub const NO_CHANNEL_PASSWORD_NOTICE: &str =
    "[NOTICE] Channel created without password (--no-channel-password)";

/// Resolves the Controller Ed25519 identity: RAM-only ephemeral by default (Phase 12),
/// or persistent on disk ONLY when `--persist-identity`, `--identity-key`, `ORBINVEXA_IDENTITY_KEY`,
/// or `identity_key_path` in `orbin.yaml` is explicitly set.
pub fn resolve_controller_identity(
    persist_identity: bool,
    explicit_path: Option<&Path>,
) -> Result<(Arc<crypto::IdentityKeyPair>, Option<PathBuf>), ClientError> {
    let env_set = std::env::var_os(IDENTITY_KEY_ENV).is_some_and(|v| !v.is_empty());
    if persist_identity || explicit_path.is_some() || env_set {
        let path = resolve_identity_key_path(explicit_path);
        let keypair = load_or_create_identity_key(&path)?;
        Ok((Arc::new(keypair), Some(path)))
    } else {
        Ok((Arc::new(generate_ephemeral_identity_key()), None))
    }
}

/// Parameters for `orbinvexa up` / `__daemon-serve`.
pub struct UpParams {
    pub create_channel: bool,
    pub channel_password: Option<String>,
    pub no_channel_password: bool,
    pub session_ttl_secs: Option<u64>,
    pub max_peers: u16,
    pub chunk_size: u32,
    pub detach: bool,
    pub foreground: bool,
    pub persist_identity: bool,
    pub startup_timeout_secs: u64,
    pub json_mode: bool,
    pub config_path: Option<PathBuf>,
    pub state_file: Option<PathBuf>,
}

/// Builds a [`DaemonStartConfig`] from resolved settings and `up` flags.
#[allow(clippy::too_many_arguments)]
pub fn build_daemon_start_config(
    resolved: &ResolvedClientSettings,
    create_channel: bool,
    channel_password: Option<String>,
    no_channel_password: bool,
    session_ttl_secs: Option<u64>,
    max_peers: u16,
    chunk_size: u32,
    persist_identity: bool,
    state_path: PathBuf,
) -> Result<DaemonStartConfig, ClientError> {
    let effective_pw = channel_password
        .map(Zeroizing::new)
        .or_else(|| resolved.password.clone());

    let channel_mode = if create_channel {
        let password = if no_channel_password {
            None
        } else {
            // Zero-config strong channel password: auto-generate 128-bit password if user omitted one.
            Some(effective_pw.unwrap_or_else(crypto::generate_strong_password))
        };
        DaemonChannelMode::Create {
            password,
            max_peers,
            chunk_size,
            requested_ttl_secs: session_ttl_secs,
        }
    } else {
        let channel_id = resolved.channel.clone().ok_or_else(|| {
            ClientError::InvalidArgument(
                "provide --create-channel, --channel <ID>, --key <orbx_...>, or set `channel:` in orbin.yaml"
                    .to_string(),
            )
        })?;
        DaemonChannelMode::Join {
            channel_id,
            password: effective_pw,
        }
    };

    let (controller_identity, persisted_path) =
        resolve_controller_identity(persist_identity, resolved.identity_key_path.as_deref())?;

    Ok(DaemonStartConfig {
        endpoint: resolved
            .to_endpoint_config()
            .with_controller_identity(controller_identity),
        channel_mode,
        chunk_size: if chunk_size > 0 {
            (chunk_size as usize).max(1024)
        } else {
            resolved.chunk_size
        },
        state_file: state_path,
        identity_key_path: persisted_path,
    })
}

/// Executes `orbinvexa up` (foreground by default for Docker/terminal lifecycle hygiene,
/// or detached background child when `-d` / `--detach` is explicitly passed).
pub async fn handle_up(
    resolved: ResolvedClientSettings,
    params: UpParams,
    started: Instant,
) -> Result<AgentJsonOutput, ClientError> {
    let state_path = resolve_state_file_path(params.state_file.as_deref());

    // Recover any stale daemon.json from a dead PID / closed port, or reject duplicate live daemon.
    if let Some(active) = probe_or_clean_state(&state_path).await {
        return Err(ClientError::InvalidArgument(format!(
            "daemon is already running (pid={}, ipc={}, channel={}); stop it with 'orbinvexa down' first",
            active.pid, active.addr, active.channel_id
        )));
    }

    let run_foreground = !params.detach || params.foreground;

    if run_foreground {
        let start_cfg = build_daemon_start_config(
            &resolved,
            params.create_channel,
            params.channel_password.clone(),
            params.no_channel_password,
            params.session_ttl_secs,
            params.max_peers,
            params.chunk_size,
            params.persist_identity,
            state_path.clone(),
        )?;

        let daemon = start_daemon(start_cfg).await?;
        if params.create_channel && params.no_channel_password {
            eprintln!("{NO_CHANNEL_PASSWORD_NOTICE}");
        }
        let report = daemon.status_report().await;
        let out = AgentJsonOutput::success(
            format_up_output(&report),
            String::new(),
            0,
            started.elapsed().as_millis() as u64,
        );
        if params.json_mode {
            println!("{}", out.to_json_line());
        } else {
            println!("{}", out.stdout);
        }
        let _ = std::io::stdout().flush();

        let signal_handle = tokio::spawn({
            let shutdown_addr = report.addr;
            let state_for_sig = state_path.clone();
            async move {
                wait_termination_signal().await;
                if let Ok(st) = orbinvexa_client_core::daemon::read_state_file(&state_for_sig)
                    && st.addr == shutdown_addr
                {
                    let _ = send_ipc_request_with_timeout(
                        st.addr,
                        &st.ipc_token,
                        IpcCommand::Shutdown,
                        Duration::from_secs(2),
                    )
                    .await;
                }
            }
        });

        let serve_res = daemon.serve().await;
        signal_handle.abort();
        serve_res?;

        return Ok(AgentJsonOutput::success(
            String::new(),
            String::new(),
            0,
            started.elapsed().as_millis() as u64,
        ));
    }

    // Detached background mode (`-d` / `--detach`): bind a one-shot loopback boot notification listener.
    let (boot_listener, boot_addr) = bind_loopback_listener().await?;
    let boot_nonce = IpcAuthToken::generate();

    spawn_detached_daemon_child(
        &resolved,
        &params,
        &state_path,
        boot_addr,
        boot_nonce.as_str(),
    )?;

    let boot_res = recv_boot_notification(
        &boot_listener,
        &boot_nonce,
        Duration::from_secs(params.startup_timeout_secs.max(2)),
    )
    .await?;

    match boot_res {
        DaemonBootResult::Ready(report) => {
            if params.create_channel && params.no_channel_password {
                eprintln!("{NO_CHANNEL_PASSWORD_NOTICE}");
            }
            if report.nickname_policy == NicknamePolicy::HubVisible {
                eprintln!("{HUB_VISIBLE_SECURITY_NOTICE}");
            }
            Ok(AgentJsonOutput::success(
                format_up_output(&report),
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            ))
        }
        DaemonBootResult::Failed { code, msg } => Err(ClientError::Remote { code, msg }),
    }
}

/// Internal hidden `__daemon-serve` worker executed by the detached background child process.
#[allow(clippy::too_many_arguments)]
pub async fn handle_hidden_daemon_serve(
    resolved: Result<ResolvedClientSettings, ClientError>,
    notify_target: Option<(SocketAddr, Zeroizing<String>)>,
    create_channel: bool,
    no_channel_password: bool,
    session_ttl_secs: Option<u64>,
    max_peers: u16,
    chunk_size: u32,
    persist_identity: bool,
    state_file: Option<PathBuf>,
) -> Result<(), ClientError> {
    let state_path = resolve_state_file_path(state_file.as_deref());

    let resolved = match resolved {
        Ok(r) => r,
        Err(err) => {
            notify_boot_failure(&notify_target, &err).await;
            return Err(err);
        }
    };

    let start_cfg = match build_daemon_start_config(
        &resolved,
        create_channel,
        None,
        no_channel_password,
        session_ttl_secs,
        max_peers,
        chunk_size,
        persist_identity,
        state_path,
    ) {
        Ok(cfg) => cfg,
        Err(err) => {
            notify_boot_failure(&notify_target, &err).await;
            return Err(err);
        }
    };

    let daemon = match start_daemon(start_cfg).await {
        Ok(d) => d,
        Err(err) => {
            notify_boot_failure(&notify_target, &err).await;
            return Err(err);
        }
    };

    if let Some((addr, ref nonce)) = notify_target {
        let report = daemon.status_report().await;
        let _ = send_boot_notification(addr, nonce, DaemonBootResult::Ready(report)).await;
    }

    daemon.serve().await
}

async fn wait_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Reads and scrubs detached boot-notification env vars synchronously while single-threaded
/// BEFORE starting the Tokio multi-thread runtime (`ORBX-10`).
pub fn take_boot_notify_env_single_threaded() -> Option<(SocketAddr, Zeroizing<String>)> {
    let addr = std::env::var(BOOT_ADDR_ENV)
        .ok()
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let nonce = std::env::var(BOOT_NONCE_ENV).ok().map(Zeroizing::new);
    // SAFETY: Called synchronously at the start of `fn main()` BEFORE any threads are spawned.
    unsafe {
        std::env::remove_var(BOOT_ADDR_ENV);
        std::env::remove_var(BOOT_NONCE_ENV);
    }
    match (addr, nonce) {
        (Some(a), Some(n)) => Some((a, n)),
        _ => None,
    }
}

async fn notify_boot_failure(
    notify_target: &Option<(SocketAddr, Zeroizing<String>)>,
    err: &ClientError,
) {
    if let Some((addr, nonce)) = notify_target {
        let _ = send_boot_notification(
            *addr,
            nonce.as_str(),
            DaemonBootResult::Failed {
                code: err.error_code(),
                msg: err.to_string(),
            },
        )
        .await;
    }
}

fn spawn_detached_daemon_child(
    resolved: &ResolvedClientSettings,
    params: &UpParams,
    state_path: &Path,
    boot_addr: SocketAddr,
    boot_nonce: &str,
) -> Result<(), ClientError> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        clear_windows_stdio_inheritance();
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    // Clear inherited ORBINVEXA_* overrides so resolved settings are authoritative,
    // and pass sensitive credentials strictly via environment (NEVER in process argv!).
    for var in [
        "ORBINVEXA_CONFIG",
        "ORBINVEXA_KEY",
        "ORBINVEXA_HUB",
        "ORBINVEXA_PIN_SHA256",
        "ORBINVEXA_PIN_BLAKE3",
        "ORBINVEXA_HOST_TOKEN",
        "ORBINVEXA_HUB_PASSWORD",
        "ORBINVEXA_CHANNEL",
        "ORBINVEXA_CHANNEL_PASSWORD",
        "ORBINVEXA_STRICT_BLIND",
        "ORBINVEXA_NODE_PUBKEY",
        "ORBINVEXA_MAX_TRANSFER_BYTES",
        IDENTITY_KEY_ENV,
        DAEMON_STATE_ENV,
    ] {
        cmd.env_remove(var);
    }

    if let Some(ref cfg_path) = params.config_path {
        cmd.arg("-c").arg(cfg_path);
    }
    cmd.arg("--state-file").arg(state_path);
    cmd.arg("--server-name").arg(&resolved.server_name);
    if !resolved.strict_blind {
        cmd.arg("--allow-hub-visible");
    }
    if let Some(ref id_path) = resolved.identity_key_path {
        cmd.arg("--identity-key").arg(id_path);
    }
    if params.persist_identity {
        cmd.arg("--persist-identity");
    }

    cmd.env("ORBINVEXA_HUB", resolved.hub.to_string());
    cmd.env(DAEMON_STATE_ENV, state_path);
    cmd.env(BOOT_ADDR_ENV, boot_addr.to_string());
    cmd.env(BOOT_NONCE_ENV, boot_nonce);

    match &resolved.tls_pin {
        TlsPinMode::Sha256Fingerprint(fp) => {
            cmd.env("ORBINVEXA_PIN_SHA256", fp);
        }
        TlsPinMode::Blake3Fingerprint(fp) => {
            cmd.env("ORBINVEXA_PIN_BLAKE3", fp);
        }
        TlsPinMode::InsecureSkipVerify => {
            cmd.arg("--insecure");
        }
    }

    if let Some(ref tok) = resolved.token {
        cmd.env("ORBINVEXA_HOST_TOKEN", tok.as_str());
    }
    if let Some(ref hpw) = resolved.hub_password {
        cmd.env("ORBINVEXA_HUB_PASSWORD", hpw.as_str());
    }
    if let Some(ref ch) = resolved.channel {
        cmd.env("ORBINVEXA_CHANNEL", ch);
    }
    if let Some(node_pk) = resolved.node_public_key {
        cmd.env("ORBINVEXA_NODE_PUBKEY", node_pk.to_hex());
    }
    cmd.env(
        "ORBINVEXA_MAX_TRANSFER_BYTES",
        resolved.max_transfer_bytes.to_string(),
    );
    let effective_pw = params
        .channel_password
        .as_deref()
        .or_else(|| resolved.password.as_ref().map(|p| p.as_str()));
    if let Some(pw) = effective_pw {
        cmd.env("ORBINVEXA_CHANNEL_PASSWORD", pw);
    }

    cmd.arg("__daemon-serve");
    if params.create_channel {
        cmd.arg("--create-channel");
    }
    if params.no_channel_password {
        cmd.arg("--no-channel-password");
    }
    if let Some(ttl) = params.session_ttl_secs {
        cmd.arg("--session-ttl").arg(ttl.to_string());
    }
    cmd.arg("--max-peers").arg(params.max_peers.to_string());
    cmd.arg("--chunk-size").arg(params.chunk_size.to_string());

    let _child = cmd.spawn()?;
    Ok(())
}

/// Clears `HANDLE_FLAG_INHERIT` on the parent CLI's stdin/stdout/stderr handles before spawning
/// the detached daemon child on Windows. Without this, `CreateProcessW(..., bInheritHandles=TRUE)`
/// leaks the caller's stdout capture pipe (PowerShell `& orbinvexa up`, Python `subprocess.run`,
/// etc.) into the long-lived daemon, causing callers capturing stdout to block until daemon exit.
#[cfg(windows)]
fn clear_windows_stdio_inheritance() {
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

    unsafe extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> *mut core::ffi::c_void;
        fn SetHandleInformation(
            hObject: *mut core::ffi::c_void,
            dwMask: u32,
            dwFlags: u32,
        ) -> i32;
    }

    for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: Querying standard handles and clearing their inherit bit affects only child
        // handle inheritance; writing to stdout/stderr in this process remains unaffected.
        unsafe {
            let h = GetStdHandle(std_id);
            if !h.is_null() && (h as isize) != -1 {
                let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Executes `orbinvexa status` against the active local daemon.
pub async fn handle_status(
    state_file: Option<&Path>,
    started: Instant,
) -> Result<AgentJsonOutput, ClientError> {
    let state_path = resolve_state_file_path(state_file);
    let Some(state) = probe_or_clean_state(&state_path).await else {
        return Err(ClientError::Remote {
            code: proto::ErrorCode::PeerDisconnected,
            msg: "no active orbinvexa daemon is running".to_string(),
        });
    };

    match send_ipc_request_with_timeout(
        state.addr,
        &state.ipc_token,
        IpcCommand::Status,
        Duration::from_secs(5),
    )
    .await?
    {
        IpcResponse::Status(report) => Ok(AgentJsonOutput::success(
            format_status_output(&report),
            String::new(),
            0,
            started.elapsed().as_millis() as u64,
        )),
        IpcResponse::Error { code, msg } => Err(ClientError::Remote { code, msg }),
        other => Err(ClientError::Transport(format!(
            "unexpected status IPC reply: {other:?}"
        ))),
    }
}

/// Executes `orbinvexa down` (`--leave` leaves the Hub channel open; `--purge` also scrubs any
/// persisted `controller_identity.key` file from disk).
pub async fn handle_down(
    state_file: Option<&Path>,
    leave: bool,
    purge: bool,
    explicit_identity_key: Option<&Path>,
    started: Instant,
) -> Result<AgentJsonOutput, ClientError> {
    let state_path = resolve_state_file_path(state_file);
    let active_state = probe_or_clean_state(&state_path).await;

    let mut persisted_key_from_state: Option<PathBuf> = None;
    let status_line = if let Some(state) = active_state {
        let pid = state.pid;
        let channel_id = state.channel_id.clone();
        persisted_key_from_state = state.identity_key_path.clone();

        let cmd = if leave {
            IpcCommand::ShutdownLeave
        } else {
            IpcCommand::Shutdown
        };

        match send_ipc_request_with_timeout(
            state.addr,
            &state.ipc_token,
            cmd,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(IpcResponse::ShutdownAck) => {}
            Ok(IpcResponse::Error { code, msg }) => return Err(ClientError::Remote { code, msg }),
            Ok(_) | Err(_) => {}
        }

        // Wait briefly for daemon to exit and delete daemon.json; ensure removal before returning.
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while state_path.exists() && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        remove_state_file(&state_path);

        let channel_action = if leave { "left_open" } else { "closed" };
        format!("daemon=stopped pid={pid} channel_id={channel_id} channel={channel_action}")
    } else {
        "daemon=already_stopped".to_string()
    };

    let final_line = if purge {
        let purge_target = persisted_key_from_state
            .or_else(|| explicit_identity_key.map(Path::to_path_buf))
            .unwrap_or_else(|| resolve_identity_key_path(None));
        let purged = secure_purge_identity_key(&purge_target)?;
        format!("{status_line} purged_identity={purged}")
    } else {
        status_line
    };

    Ok(AgentJsonOutput::success(
        final_line,
        String::new(),
        0,
        started.elapsed().as_millis() as u64,
    ))
}

/// Transparently executes a data/command operation (`exec`, `ls`, `read`, `write`, `pull`, `push`)
/// over the running local daemon's multiplexed QUIC connection.
pub async fn execute_via_daemon(
    state: &DaemonStateFile,
    ipc_cmd: IpcCommand,
    started: Instant,
) -> Result<AgentJsonOutput, ClientError> {
    match send_ipc_request(state.addr, &state.ipc_token, ipc_cmd).await? {
        IpcResponse::Exec(res) => Ok(AgentJsonOutput::success(
            res.stdout,
            res.stderr,
            res.exit_code,
            res.duration_ms,
        )),
        IpcResponse::FsList(entries) => {
            let mut lines = String::new();
            for e in entries {
                let kind = if e.is_dir { "DIR " } else { "FILE" };
                lines.push_str(&format!("{kind} {:>10} {}\n", e.size, e.name));
            }
            Ok(AgentJsonOutput::success(
                lines,
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            ))
        }
        IpcResponse::FsRead { data, .. } => {
            let text = String::from_utf8_lossy(&data).into_owned();
            Ok(AgentJsonOutput::success(
                text,
                String::new(),
                0,
                started.elapsed().as_millis() as u64,
            ))
        }
        IpcResponse::FsWrite { bytes_written } => Ok(AgentJsonOutput::success(
            format!("bytes_written={bytes_written}"),
            String::new(),
            0,
            started.elapsed().as_millis() as u64,
        )),
        IpcResponse::Transfer(report) => {
            // Match stateless pull/push output format cleanly.
            Ok(AgentJsonOutput::success(
                format!(
                    "path={} bytes_transferred={} wire_bytes={} compressed={} total={} resumed_from={} blake3={} verified={}",
                    report.path,
                    report.bytes_transferred,
                    report.wire_bytes_transferred,
                    report.compression_used,
                    report.total_bytes,
                    report.resumed_from,
                    report.blake3_hex,
                    report.verified
                ),
                String::new(),
                0,
                report.duration_ms,
            ))
        }
        IpcResponse::Error { code, msg } => Err(ClientError::Remote { code, msg }),
        other => Err(ClientError::Transport(format!(
            "unexpected daemon IPC response: {other:?}"
        ))),
    }
}

/// Normalizes a local filesystem path against the caller's working directory so the
/// detached background daemon resolves relative paths accurately.
pub fn absolutize_local_path(path: &Path) -> Result<PathBuf, ClientError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

pub fn format_up_output(report: &DaemonStatusReport) -> String {
    let ttl_str = match report.session_ttl_secs {
        Some(secs) => format!("{secs}s"),
        None => "unlimited".to_string(),
    };
    let base = format!(
        "daemon=online pid={} ipc={} hub={} channel_id={} peer_id={} nickname_policy={} session_ttl={} identity={}",
        report.pid,
        report.addr,
        report.hub,
        report.channel_id,
        report.self_peer_id,
        report.nickname_policy,
        ttl_str,
        report.identity_mode,
    );
    match &report.invite_key {
        Some(key) => format!("{base}\ninvite_key={key}"),
        None => base,
    }
}

pub fn format_status_output(report: &DaemonStatusReport) -> String {
    let idle_timeout = match report.idle_session_timeout_secs {
        Some(secs) => format!("{secs}s"),
        None => "none".to_string(),
    };
    let ttl_str = match report.session_ttl_secs {
        Some(secs) => format!("{secs}s"),
        None => "unlimited".to_string(),
    };
    let mut out = format!(
        "daemon=online pid={} ipc={}\nhub={} channel_id={} peer_id={} nickname_policy={} session_ttl={} identity={} idle_session_timeout={} evict_idle_under_pressure={} uptime_ms={}\nnodes={}",
        report.pid,
        report.addr,
        report.hub,
        report.channel_id,
        report.self_peer_id,
        report.nickname_policy,
        ttl_str,
        report.identity_mode,
        idle_timeout,
        report.evict_idle_under_pressure,
        report.uptime_ms,
        report.nodes.len()
    );
    for n in &report.nodes {
        let nick_part = match &n.nickname {
            Some(name) => name.as_str(),
            None => "<none>",
        };
        let sas_part = match &n.sas {
            Some(sas) => sas.as_str(),
            None => "<pending>",
        };
        out.push_str(&format!(
            "\n  - peer_id={} nickname={nick_part} sas={sas_part}",
            n.peer_id
        ));
    }
    if let Some(ref key) = report.invite_key {
        out.push_str(&format!("\ninvite_key={key}"));
    }
    out
}

/// Helper building an [`IpcCommand::Exec`] payload.
pub fn make_ipc_exec(
    peer: Option<u32>,
    node: Option<String>,
    wait_secs: u64,
    shell: ShellType,
    command: String,
    expected_node_key: Option<[u8; 32]>,
    timeout_secs: Option<u64>,
) -> IpcCommand {
    IpcCommand::Exec {
        peer,
        node,
        wait_secs,
        shell,
        command,
        expected_node_key,
        timeout_secs,
    }
}
