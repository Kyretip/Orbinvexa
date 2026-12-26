//! UTF-8 guaranteed remote command execution engine for `orbinvexa-node`.

use proto::{E2eMsg, ErrorCode, ShellType};
use std::time::Instant;
use tokio::process::Command;

/// UTF-8 prelude automatically injected before PowerShell commands.
pub const POWERSHELL_UTF8_PRELUDE: &str =
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; ";

/// UTF-8 codepage prelude automatically injected before Windows CMD commands.
pub const CMD_UTF8_PRELUDE: &str = "chcp 65001 > nul && ";

/// Builds the UTF-8 safe command line string for the requested [`ShellType`].
pub fn wrap_command_utf8(shell: &ShellType, command: &str) -> String {
    match shell {
        ShellType::PowerShell => format!("{POWERSHELL_UTF8_PRELUDE}{command}"),
        ShellType::Cmd => format!("{CMD_UTF8_PRELUDE}{command}"),
        ShellType::Sh | ShellType::Bash | ShellType::Custom(_) => command.to_string(),
    }
}

/// Executes a command asynchronously, guaranteeing UTF-8 Turkish character fidelity
/// on Windows PowerShell/CMD and decoding outputs safely via `String::from_utf8_lossy`.
pub async fn execute_command(id: u64, shell: ShellType, command: String) -> E2eMsg {
    let start = Instant::now();
    let wrapped = wrap_command_utf8(&shell, &command);

    let mut proc = match &shell {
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
            let mut cmd = Command::new("cmd.exe");
            cmd.args(["/C", &wrapped]);
            cmd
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

    match proc.output().await {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let exit_code = output.status.code().unwrap_or(-1);
            let duration_ms = start.elapsed().as_millis() as u64;

            E2eMsg::ExecResponse {
                id,
                stdout,
                stderr,
                exit_code,
                duration_ms,
            }
        }
        Err(err) => E2eMsg::Error {
            id: Some(id),
            code: ErrorCode::ExecutionFailed,
            msg: format!("failed to spawn shell ({shell:?}): {err}"),
        },
    }
}
