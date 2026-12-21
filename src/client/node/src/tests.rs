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

#[tokio::test]
async fn node_self_protection_ttl_and_idle_timeout_clean_exit() {
    use crypto::IdentityKeyPair;
    use orbinvexa_client_core::ports::BoxFuture;
    use orbinvexa_client_core::{
        ClientError, HubEndpointConfig, IncomingRelayStream, RelayStream, TlsPinMode, TransportPort,
    };
    use proto::{ControlMsg, NicknamePolicy, PeerId, StreamType};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::sync::{Mutex, mpsc, watch};

    use crate::runtime::{NodeConfig, NodeExitReason, run_node_with_transport};

    struct MockNodeTransport {
        inbound_rx: Mutex<mpsc::UnboundedReceiver<ControlMsg>>,
        inbound_tx: mpsc::UnboundedSender<ControlMsg>,
        closed: AtomicBool,
    }

    impl MockNodeTransport {
        fn new() -> Arc<Self> {
            let (tx, rx) = mpsc::unbounded_channel();
            let _ = tx.send(ControlMsg::ServerCapabilities {
                protocol_version: proto::PROTOCOL_VERSION,
                nickname_policy: NicknamePolicy::Blind,
                idle_session_timeout_secs: None,
                evict_idle_under_pressure: true,
            });
            Arc::new(Self {
                inbound_rx: Mutex::new(rx),
                inbound_tx: tx,
                closed: AtomicBool::new(false),
            })
        }
    }

    impl TransportPort for MockNodeTransport {
        fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
            Box::pin(async move {
                if let ControlMsg::JoinChannel { channel_id, role, .. } = msg {
                    let _ = self.inbound_tx.send(ControlMsg::PeerJoined {
                        channel_id,
                        peer_id: 42,
                        role,
                        nickname: None,
                    });
                }
                Ok(())
            })
        }

        fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
            Box::pin(async move {
                let mut rx = self.inbound_rx.lock().await;
                Ok(rx.recv().await)
            })
        }

        fn open_relay_stream(
            &self,
            _target: PeerId,
            _stream_type: StreamType,
        ) -> BoxFuture<'_, Result<RelayStream, ClientError>> {
            Box::pin(async { Err(ClientError::Transport("unused".to_string())) })
        }

        fn accept_relay_stream(
            &self,
        ) -> BoxFuture<'_, Result<Option<IncomingRelayStream>, ClientError>> {
            Box::pin(async {
                std::future::pending::<Result<Option<IncomingRelayStream>, ClientError>>().await
            })
        }

        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    let controller_kp = IdentityKeyPair::generate();
    let endpoint = HubEndpointConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        "localhost",
        TlsPinMode::InsecureSkipVerify,
        None,
    );

    // 1. Short local --ttl expires cleanly even while Hub stays open indefinitely.
    let transport_ttl = MockNodeTransport::new();
    let (_tx1, rx1) = watch::channel(false);
    let reason_ttl = tokio::time::timeout(
        Duration::from_secs(2),
        run_node_with_transport(
            Arc::clone(&transport_ttl) as Arc<dyn TransportPort>,
            NodeConfig {
                endpoint: endpoint.clone(),
                channel_id: "ch_node_ttl".to_string(),
                channel_password: None,
                chunk_size: 65_536,
                node_name: Some("ttl-node".to_string()),
                expected_controller_key: Some(controller_kp.public_key()),
                node_identity: None,
                allow_unpinned_controller: false,
                ttl: Some(Duration::from_millis(180)),
                idle_timeout: Some(Duration::from_secs(60)),
            },
            rx1,
        ),
    )
    .await
    .expect("ttl test completed promptly")
    .expect("clean ttl exit");
    assert_eq!(reason_ttl, NodeExitReason::TtlExpired);
    assert!(transport_ttl.closed.load(Ordering::SeqCst));

    // 2. Short local --idle-timeout expires cleanly when zero E2E streams arrive.
    let transport_idle = MockNodeTransport::new();
    let (_tx2, rx2) = watch::channel(false);
    let reason_idle = tokio::time::timeout(
        Duration::from_secs(2),
        run_node_with_transport(
            Arc::clone(&transport_idle) as Arc<dyn TransportPort>,
            NodeConfig {
                endpoint,
                channel_id: "ch_node_idle".to_string(),
                channel_password: None,
                chunk_size: 65_536,
                node_name: Some("idle-node".to_string()),
                expected_controller_key: Some(controller_kp.public_key()),
                node_identity: None,
                allow_unpinned_controller: false,
                ttl: Some(Duration::from_secs(60)),
                idle_timeout: Some(Duration::from_millis(180)),
            },
            rx2,
        ),
    )
    .await
    .expect("idle test completed promptly")
    .expect("clean idle exit");
    assert_eq!(reason_idle, NodeExitReason::IdleTimeout);
    assert!(transport_idle.closed.load(Ordering::SeqCst));
}
