//! UTF-8 guaranteed remote command execution engine for `orbinvexa-node`.
//!
//! Enforces:
//! - Bounded concurrent `stdout` / `stderr` reading (`3 MiB` per stream, `6 MiB` combined cap)
//!   with excess-byte draining so large outputs never deadlock child OS pipes or exceed
//!   `MAX_E2E_FRAME_BYTES` (`8 MiB`).
//! - Configurable command timeout (`300s` default, `0` = unlimited) returning structured
//!   `ErrorCode::Timeout` after terminating the full child process tree.
//! - Encrypted E2E `ExecHeartbeat` keep-alive frames (`20s` default) with simultaneous stream
//!   disconnect/cancellation monitoring and immediate process-tree cleanup (`kill_on_drop(true)`
//!   + Unix process-group `SIGKILL` / Windows `taskkill /F /T /PID`).

use orbinvexa_client_core::{ClientError, E2eStreamSession, EXEC_HEARTBEAT_INTERVAL};
use proto::{DEFAULT_EXEC_TIMEOUT_SECS, E2eMsg, ErrorCode, ShellType};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

/// UTF-8 prelude automatically injected before PowerShell commands.
pub const POWERSHELL_UTF8_PRELUDE: &str =
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; ";

/// UTF-8 codepage prelude automatically injected before Windows CMD commands.
pub const CMD_UTF8_PRELUDE: &str = "chcp 65001 > nul && cmd.exe /D /C ";

/// Hard byte cap per output stream (`stdout` and `stderr` independently = 3 MiB each, 6 MiB max combined),
/// guaranteeing encrypted `ExecResponse` frames stay comfortably below `MAX_E2E_FRAME_BYTES` (8 MiB).
pub const MAX_EXEC_OUTPUT_BYTES_PER_STREAM: usize = 3 * 1024 * 1024;

/// Fixed scratch buffer size (8 KiB) for reading and draining child `stdout`/`stderr` pipes.
const PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Internal environment variable used on Windows to hand the literal user command
/// from the outer UTF-8 bootstrapper `cmd.exe` to the inner `cmd.exe /D /S /C`
/// via delayed expansion without double-parsing shell metacharacters or quotes.
#[cfg(windows)]
const WINDOWS_CMD_PAYLOAD_ENV: &str = "_ORBX_CMD";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Execution bounds for a single remote command invocation.
#[derive(Debug, Clone, Copy)]
pub struct ExecOptions {
    /// Maximum command execution time (`None` = unlimited).
    pub timeout: Option<Duration>,
    /// Hard byte cap applied independently to `stdout` and `stderr`.
    pub max_output_bytes_per_stream: usize,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            timeout: Some(Duration::from_secs(DEFAULT_EXEC_TIMEOUT_SECS)),
            max_output_bytes_per_stream: MAX_EXEC_OUTPUT_BYTES_PER_STREAM,
        }
    }
}

/// Resolves wire `timeout_secs` into an effective deadline:
/// - `None` => default 300s (`Some(Duration::from_secs(300))`)
/// - `Some(0)` => unlimited (`None`)
/// - `Some(secs)` => `Some(Duration::from_secs(secs))`
pub fn resolve_exec_timeout(timeout_secs: Option<u64>) -> Option<Duration> {
    match timeout_secs.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS) {
        0 => None,
        secs => Some(Duration::from_secs(secs)),
    }
}

/// Builds the UTF-8 safe command line string for the requested [`ShellType`].
pub fn wrap_command_utf8(shell: &ShellType, command: &str) -> String {
    match shell {
        ShellType::PowerShell => format!("{POWERSHELL_UTF8_PRELUDE}{command}"),
        ShellType::Cmd => format!("{CMD_UTF8_PRELUDE}{command}"),
        ShellType::Sh | ShellType::Bash | ShellType::Custom(_) => command.to_string(),
    }
}

/// Executes a command asynchronously with default bounds (`300s` timeout, `3 MiB` per output stream),
/// guaranteeing UTF-8 character fidelity on Windows PowerShell/CMD and decoding outputs safely.
pub async fn execute_command(id: u64, shell: ShellType, command: String) -> E2eMsg {
    execute_command_with_options(id, shell, command, ExecOptions::default()).await
}

/// Executes a command asynchronously with explicit [`ExecOptions`] (timeout & output byte cap).
pub async fn execute_command_with_options(
    id: u64,
    shell: ShellType,
    command: String,
    options: ExecOptions,
) -> E2eMsg {
    if command.contains('\0') {
        return E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::ExecutionFailed,
            msg: "command must not contain NUL bytes".to_string(),
        };
    }

    let start = Instant::now();
    let mut proc = build_shell_command(&shell, &command);
    let mut child = match proc.spawn() {
        Ok(child) => child,
        Err(err) => {
            return E2eMsg::Error {
                id: Some(id),
                code: ErrorCode::ExecutionFailed,
                msg: format!("failed to spawn shell ({shell:?}): {err}"),
            };
        }
    };

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let max_bytes = options.max_output_bytes_per_stream;

    enum Outcome {
        Completed(
            std::io::Result<std::process::ExitStatus>,
            BoundedPipeOutput,
            BoundedPipeOutput,
        ),
        TimedOut,
    }

    let outcome = {
        let run_fut = async {
            tokio::join!(
                child.wait(),
                read_bounded_pipe(stdout_pipe, max_bytes),
                read_bounded_pipe(stderr_pipe, max_bytes),
            )
        };
        tokio::pin!(run_fut);

        let timeout_fut = async {
            match options.timeout {
                Some(limit) => tokio::time::sleep(limit).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timeout_fut);

        tokio::select! {
            biased;
            (status, out, err) = &mut run_fut => Outcome::Completed(status, out, err),
            _ = &mut timeout_fut => Outcome::TimedOut,
        }
    };

    match outcome {
        Outcome::Completed(status_res, out, err) => {
            build_exec_response(id, &shell, start, status_res, out, err, max_bytes)
        }
        Outcome::TimedOut => {
            terminate_process_tree(&mut child, child_pid).await;
            build_timeout_error(id, options.timeout.unwrap_or_default())
        }
    }
}

/// Executes an `ExecRequest` over an active [`E2eStreamSession`], periodically transmitting
/// encrypted `E2eMsg::ExecHeartbeat` frames every `heartbeat_interval` while simultaneously
/// monitoring:
/// 1. Child process completion (with bounded concurrent `stdout`/`stderr` reading & draining),
/// 2. Command execution timeout (`options.timeout`), and
/// 3. Heartbeat send errors or remote peer stream closure (immediate cancellation).
///
/// On timeout or cancellation, the full child process tree is terminated before returning.
/// Returns `Ok(Some(msg))` when a response/error should be sent to the caller, `Ok(None)` when
/// the remote peer closed the stream mid-command, or `Err(err)` on transport/session failure.
pub async fn execute_command_streaming<F>(
    session: &mut E2eStreamSession,
    id: u64,
    shell: ShellType,
    command: String,
    options: ExecOptions,
    heartbeat_interval: Duration,
    mut on_activity: F,
) -> Result<Option<E2eMsg>, ClientError>
where
    F: FnMut(),
{
    if command.contains('\0') {
        return Ok(Some(E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::ExecutionFailed,
            msg: "command must not contain NUL bytes".to_string(),
        }));
    }

    let start = Instant::now();
    let mut proc = build_shell_command(&shell, &command);
    let mut child = match proc.spawn() {
        Ok(child) => child,
        Err(err) => {
            return Ok(Some(E2eMsg::Error {
                id: Some(id),
                code: ErrorCode::ExecutionFailed,
                msg: format!("failed to spawn shell ({shell:?}): {err}"),
            }));
        }
    };

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let max_bytes = options.max_output_bytes_per_stream;

    let interval = if heartbeat_interval.is_zero() {
        EXEC_HEARTBEAT_INTERVAL
    } else {
        heartbeat_interval
    };
    let mut hb_ticker = tokio::time::interval(interval);
    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    hb_ticker.tick().await; // consume immediate t=0 tick

    enum LoopExit {
        Completed(
            std::io::Result<std::process::ExitStatus>,
            BoundedPipeOutput,
            BoundedPipeOutput,
        ),
        TimedOut,
        PeerClosed,
        SessionError(ClientError),
    }

    let exit = {
        let run_fut = async {
            tokio::join!(
                child.wait(),
                read_bounded_pipe(stdout_pipe, max_bytes),
                read_bounded_pipe(stderr_pipe, max_bytes),
            )
        };
        tokio::pin!(run_fut);

        let timeout_fut = async {
            match options.timeout {
                Some(limit) => tokio::time::sleep(limit).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timeout_fut);

        loop {
            enum Event {
                Done(
                    std::io::Result<std::process::ExitStatus>,
                    BoundedPipeOutput,
                    BoundedPipeOutput,
                ),
                Timeout,
                HeartbeatTick,
                Incoming(Result<Option<E2eMsg>, ClientError>),
            }

            let event = tokio::select! {
                biased;
                (status, out, err) = &mut run_fut => Event::Done(status, out, err),
                _ = &mut timeout_fut => Event::Timeout,
                _ = hb_ticker.tick() => Event::HeartbeatTick,
                res = session.recv_msg() => Event::Incoming(res),
            };

            match event {
                Event::Done(status, out, err) => {
                    break LoopExit::Completed(status, out, err);
                }
                Event::Timeout => {
                    break LoopExit::TimedOut;
                }
                Event::HeartbeatTick => {
                    if let Err(err) = session.send_msg(&E2eMsg::ExecHeartbeat { id }).await {
                        break LoopExit::SessionError(err);
                    }
                    on_activity();
                }
                Event::Incoming(Ok(Some(E2eMsg::ExecHeartbeat { .. }))) => {
                    on_activity();
                }
                Event::Incoming(Ok(None)) => {
                    break LoopExit::PeerClosed;
                }
                Event::Incoming(Ok(Some(_unexpected))) => {
                    break LoopExit::SessionError(ClientError::InvalidArgument(
                        "unexpected message on Command stream during active exec".to_string(),
                    ));
                }
                Event::Incoming(Err(err)) => {
                    break LoopExit::SessionError(err);
                }
            }
        }
    };

    match exit {
        LoopExit::Completed(status_res, out, err) => Ok(Some(build_exec_response(
            id, &shell, start, status_res, out, err, max_bytes,
        ))),
        LoopExit::TimedOut => {
            terminate_process_tree(&mut child, child_pid).await;
            Ok(Some(build_timeout_error(
                id,
                options.timeout.unwrap_or_default(),
            )))
        }
        LoopExit::PeerClosed => {
            terminate_process_tree(&mut child, child_pid).await;
            Ok(None)
        }
        LoopExit::SessionError(err) => {
            terminate_process_tree(&mut child, child_pid).await;
            Err(err)
        }
    }
}

fn build_shell_command(shell: &ShellType, command: &str) -> Command {
    let wrapped = wrap_command_utf8(shell, command);

    let mut proc = match shell {
        ShellType::PowerShell => {
            #[cfg(windows)]
            let bin = "powershell.exe";
            #[cfg(not(windows))]
            let bin = "pwsh";

            let mut cmd = Command::new(bin);
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", &wrapped]);
            cmd
        }
        ShellType::Cmd => {
            #[cfg(windows)]
            {
                let mut cmd = Command::new("cmd.exe");
                // Run the outer `cmd.exe` in its own hidden console so `chcp 65001` never
                // mutates the parent terminal and always gives the inner `cmd.exe` a fresh
                // `CurrentCP = 65001` initialization, even on CP437/CP857 or headless hosts.
                // Delayed expansion (`!_ORBX_CMD!`) passes the command verbatim to the inner
                // `cmd.exe /D /S /C` without outer quote/metacharacter double-parsing.
                cmd.creation_flags(CREATE_NO_WINDOW);
                cmd.raw_arg(
                    r#"/D /V:ON /C "chcp 65001 > nul 2>&1 & if defined _ORBX_CMD cmd.exe /D /S /C "!_ORBX_CMD!"""#,
                );
                if command.is_empty() {
                    cmd.env_remove(WINDOWS_CMD_PAYLOAD_ENV);
                } else {
                    cmd.env(WINDOWS_CMD_PAYLOAD_ENV, command);
                }
                cmd
            }
            #[cfg(not(windows))]
            {
                let mut cmd = Command::new("cmd.exe");
                cmd.args(["/D", "/C", &wrapped]);
                cmd
            }
        }
        ShellType::Sh => {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &wrapped]);
            cmd
        }
        ShellType::Bash => {
            let mut cmd = Command::new("bash");
            cmd.args(["-c", &wrapped]);
            cmd
        }
        ShellType::Custom(binary) => {
            let mut cmd = Command::new(binary);
            cmd.args(["-c", &wrapped]);
            cmd
        }
    };

    // ORBX-10: Scrub ALL inherited `ORBINVEXA_*` environment variables so child shells/commands
    // can never read Hub/channel passwords, invite keys, or identity paths.
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("ORBINVEXA_")
        {
            proc.env_remove(&key);
        }
    }

    proc.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        proc.as_std_mut().process_group(0);
    }

    proc
}

struct BoundedPipeOutput {
    bytes: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

async fn read_bounded_pipe<R: AsyncRead + Unpin>(
    pipe: Option<R>,
    max_bytes: usize,
) -> BoundedPipeOutput {
    let Some(mut reader) = pipe else {
        return BoundedPipeOutput {
            bytes: Vec::new(),
            total_bytes: 0,
            truncated: false,
        };
    };

    let mut captured = Vec::new();
    let mut chunk = [0u8; PIPE_READ_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;
    let mut truncated = false;

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n as u64);
                if !truncated {
                    let remaining = max_bytes.saturating_sub(captured.len());
                    if n <= remaining {
                        captured.extend_from_slice(&chunk[..n]);
                    } else {
                        if remaining > 0 {
                            captured.extend_from_slice(&chunk[..remaining]);
                        }
                        truncated = true;
                    }
                }
                // Once capped, continue draining into the fixed 8 KiB stack buffer without storing
                // bytes in RAM so the child process never deadlocks on a full OS pipe buffer.
            }
            Err(_) => break,
        }
    }

    BoundedPipeOutput {
        bytes: captured,
        total_bytes,
        truncated,
    }
}

fn finalize_bounded_utf8(out: BoundedPipeOutput, max_bytes: usize) -> String {
    let mut text = String::from_utf8_lossy(&out.bytes).into_owned();
    let was_truncated = out.truncated || text.len() > max_bytes;
    if !was_truncated {
        return text;
    }

    let notice = format!(
        "\n[output truncated at {max_bytes} bytes; total {} bytes]",
        out.total_bytes
    );
    if max_bytes > notice.len() {
        truncate_utf8_to_budget(&mut text, max_bytes - notice.len());
        text.push_str(&notice);
    } else {
        truncate_utf8_to_budget(&mut text, max_bytes);
    }
    text
}

fn truncate_utf8_to_budget(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

fn build_exec_response(
    id: u64,
    shell: &ShellType,
    start: Instant,
    status_res: std::io::Result<std::process::ExitStatus>,
    out: BoundedPipeOutput,
    err: BoundedPipeOutput,
    max_bytes: usize,
) -> E2eMsg {
    match status_res {
        Ok(status) => {
            let stdout = finalize_bounded_utf8(out, max_bytes);
            let stderr = finalize_bounded_utf8(err, max_bytes);
            let exit_code = status.code().unwrap_or(-1);
            let duration_ms = start.elapsed().as_millis() as u64;

            E2eMsg::ExecResponse {
                id,
                stdout,
                stderr,
                exit_code,
                duration_ms,
            }
        }
        Err(io_err) => E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::ExecutionFailed,
            msg: format!("failed to await shell ({shell:?}): {io_err}"),
        },
    }
}

fn build_timeout_error(id: u64, timeout: Duration) -> E2eMsg {
    let timeout_desc = if timeout.subsec_millis() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    };
    E2eMsg::Error {
        id: Some(id),
        code: ErrorCode::Timeout,
        msg: format!("command timed out after {timeout_desc}"),
    }
}

#[cfg(windows)]
async fn terminate_process_tree(child: &mut tokio::process::Child, pid: Option<u32>) {
    if let Some(raw_pid) = pid
        && raw_pid > 0
    {
        let mut tk = Command::new("taskkill");
        tk.args(["/F", "/T", "/PID", &raw_pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .kill_on_drop(true);
        if let Ok(mut tk_child) = tk.spawn() {
            let _ = tokio::time::timeout(Duration::from_secs(5), tk_child.wait()).await;
        }
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

#[cfg(unix)]
async fn terminate_process_tree(child: &mut tokio::process::Child, pid: Option<u32>) {
    if let Some(raw_pid) = pid
        && let Ok(pgid) = libc::pid_t::try_from(raw_pid)
        && pgid > 1
    {
        // SAFETY: The child was spawned in a dedicated process group via `process_group(0)`,
        // so signaling `-pgid` kills strictly that command's process tree (never 0 or -1).
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

#[cfg(not(any(windows, unix)))]
async fn terminate_process_tree(child: &mut tokio::process::Child, _pid: Option<u32>) {
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}
