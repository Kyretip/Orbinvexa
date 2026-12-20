use proto::{E2eMsg, ErrorCode, ShellType};
use std::fs::OpenOptions;

use crate::exec::{CMD_UTF8_PRELUDE, POWERSHELL_UTF8_PRELUDE, execute_command, wrap_command_utf8};
use crate::fs_ops::{handle_fs_list, handle_fs_read, handle_fs_write};

#[test]
fn shell_command_wrapping_injects_utf8_preludes() {
    let ps = wrap_command_utf8(&ShellType::PowerShell, "Write-Output 'Şeker'");
    assert!(ps.starts_with(POWERSHELL_UTF8_PRELUDE));
    assert!(ps.ends_with("Write-Output 'Şeker'"));

    let cmd = wrap_command_utf8(&ShellType::Cmd, "echo Çiğdem");
    assert!(cmd.starts_with(CMD_UTF8_PRELUDE));
    assert!(cmd.ends_with("echo Çiğdem"));
}

#[tokio::test]
async fn exec_preserves_turkish_utf8_characters() {
    #[cfg(windows)]
    let resp = execute_command(1, ShellType::Cmd, "echo ğüşıİöçĞÜŞÖÇ".to_string()).await;
    #[cfg(not(windows))]
    let resp = execute_command(1, ShellType::Sh, "printf 'ğüşıİöçĞÜŞÖÇ'".to_string()).await;

    match resp {
        E2eMsg::ExecResponse {
            id,
            stdout,
            exit_code,
            ..
        } => {
            assert_eq!(id, 1);
            assert_eq!(exit_code, 0);
            assert!(
                stdout.contains("ğüşıİöçĞÜŞÖÇ"),
                "expected Turkish UTF-8 output, got: {stdout:?}"
            );
        }
        other => panic!("expected ExecResponse, got {other:?}"),
    }
}

#[test]
fn fs_utf8_roundtrip_and_windows_file_lock_detection() {
    let tmp_dir = std::env::temp_dir().join(format!("orbinvexa_node_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);

    let utf8_file = tmp_dir.join("şirket_raporu_ğüşıöç.txt");
    let utf8_path = utf8_file.to_string_lossy().into_owned();
    let content = "Merhaba Dünya — ğüşıİöçĞÜŞÖÇ".as_bytes();

    match handle_fs_write(1, &utf8_path, content, false) {
        E2eMsg::FsWriteResponse { bytes_written, .. } => {
            assert_eq!(bytes_written, content.len() as u64);
        }
        other => panic!("expected FsWriteResponse, got {other:?}"),
    }

    match handle_fs_read(2, &utf8_path, 0, 1024) {
        E2eMsg::FsReadResponse { data, eof, .. } => {
            assert!(eof);
            assert_eq!(data, content);
        }
        other => panic!("expected FsReadResponse, got {other:?}"),
    }

    match handle_fs_list(3, &tmp_dir.to_string_lossy()) {
        E2eMsg::FsListResponse { entries, .. } => {
            assert!(entries.iter().any(|e| e.name == "şirket_raporu_ğüşıöç.txt"));
        }
        other => panic!("expected FsListResponse, got {other:?}"),
    }

    // Windows exclusive lock test (simulates Excel/Word locking a file with share_mode(0))
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let locked_guard = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&utf8_file)
            .expect("open exclusively locked file");

        match handle_fs_read(4, &utf8_path, 0, 1024) {
            E2eMsg::Error { code, .. } => assert_eq!(code, ErrorCode::FileLocked),
            other => panic!("expected ErrorCode::FileLocked on locked file, got {other:?}"),
        }

        match handle_fs_write(5, &utf8_path, b"overwrite", false) {
            E2eMsg::Error { code, .. } => assert_eq!(code, ErrorCode::FileLocked),
            other => panic!("expected ErrorCode::FileLocked on locked write, got {other:?}"),
        }

        drop(locked_guard);
    }

    let _ = std::fs::remove_file(&utf8_file);
    let _ = std::fs::remove_dir(&tmp_dir);
}
