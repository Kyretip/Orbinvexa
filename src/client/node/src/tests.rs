use proto::{E2eMsg, ErrorCode, ShellType};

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

#[cfg(windows)]
#[tokio::test]
async fn exec_cmd_preserves_quotes_metacharacters_exit_code_and_utf8() {
    // 1. Quotes, `&`, `|`, `!`, and Turkish UTF-8 characters pass cleanly without double-parsing.
    let resp = execute_command(
        2,
        ShellType::Cmd,
        r#"echo "hello & ğüşı!" && echo "öç | ŞİĞ" && exit /b 7"#.to_string(),
    )
    .await;
    match resp {
        E2eMsg::ExecResponse {
            id,
            stdout,
            exit_code,
            ..
        } => {
            assert_eq!(id, 2);
            assert_eq!(exit_code, 7);
            assert!(
                stdout.contains(r#""hello & ğüşı!""#),
                "expected quoted UTF-8 line 1, got: {stdout:?}"
            );
            assert!(
                stdout.contains(r#""öç | ŞİĞ""#),
                "expected quoted UTF-8 line 2, got: {stdout:?}"
            );
        }
        other => panic!("expected ExecResponse, got {other:?}"),
    }

    // 2. Empty command exits cleanly without error.
    let empty_resp = execute_command(3, ShellType::Cmd, String::new()).await;
    match empty_resp {
        E2eMsg::ExecResponse {
            id,
            stdout,
            stderr,
            exit_code,
            ..
        } => {
            assert_eq!(id, 3);
            assert_eq!(exit_code, 0);
            assert!(stdout.is_empty(), "expected empty stdout, got: {stdout:?}");
            assert!(stderr.is_empty(), "expected empty stderr, got: {stderr:?}");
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
        use std::fs::OpenOptions;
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
                max_transfer_bytes: 0,
                root_dir: None,
                handshake_timeout: None,
                exec_heartbeat_interval: None,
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
                max_transfer_bytes: 0,
                root_dir: None,
                handshake_timeout: None,
                exec_heartbeat_interval: None,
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

#[test]
fn orbx08_node_fs_ops_enforce_root_dir_confinement() {
    use crate::fs_ops::{handle_fs_list_in_root, handle_fs_read_in_root, handle_fs_write_in_root};

    let base = std::env::temp_dir().join(format!("orbinvexa_orbx08_fs_{}", std::process::id()));
    let jail = base.join("sandbox");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&jail).expect("mkdir jail");
    let outside = base.join("secret.txt");
    std::fs::write(&outside, b"OUTSIDE_SECRET").expect("write outside");

    // 1. Inside `--root-dir` write/read/ls succeed.
    assert!(matches!(
        handle_fs_write_in_root(1, "nested/ok.txt", b"inside-ok", false, Some(&jail)),
        E2eMsg::FsWriteResponse { bytes_written: 9, .. }
    ));
    assert!(matches!(
        handle_fs_read_in_root(2, "nested/ok.txt", 0, 1024, Some(&jail)),
        E2eMsg::FsReadResponse { ref data, eof: true, .. } if data == b"inside-ok"
    ));
    assert!(matches!(
        handle_fs_list_in_root(3, "nested", Some(&jail)),
        E2eMsg::FsListResponse { ref entries, .. } if entries.iter().any(|e| e.name == "ok.txt")
    ));

    // 2. `../` escape and absolute path outside `--root-dir` are rejected with PolicyViolation.
    assert!(matches!(
        handle_fs_read_in_root(4, "../secret.txt", 0, 1024, Some(&jail)),
        E2eMsg::Error { code: ErrorCode::PolicyViolation, .. }
    ));
    assert!(matches!(
        handle_fs_write_in_root(5, "../escaped.txt", b"evil", false, Some(&jail)),
        E2eMsg::Error { code: ErrorCode::PolicyViolation, .. }
    ));
    assert!(matches!(
        handle_fs_read_in_root(6, &outside.to_string_lossy(), 0, 1024, Some(&jail)),
        E2eMsg::Error { code: ErrorCode::PolicyViolation, .. }
    ));
    assert!(matches!(
        handle_fs_list_in_root(7, "..", Some(&jail)),
        E2eMsg::Error { code: ErrorCode::PolicyViolation, .. }
    ));

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn orbx10_node_exec_scrubs_all_orbinvexa_env_vars_from_child_process() {
    let secret_canary = "CANARY_SECRET_ORBX10_NEVER_LEAK";
    // SAFETY: Isolated unit-test env setup for child process inheritance verification.
    unsafe {
        std::env::set_var("ORBINVEXA_CHANNEL_PASSWORD", secret_canary);
        std::env::set_var("ORBINVEXA_KEY", "orbx_canary_key");
    }

    #[cfg(windows)]
    let resp = execute_command(
        10,
        ShellType::Cmd,
        "echo PW=%ORBINVEXA_CHANNEL_PASSWORD% KEY=%ORBINVEXA_KEY%".to_string(),
    )
    .await;
    #[cfg(not(windows))]
    let resp = execute_command(
        10,
        ShellType::Sh,
        "printf 'PW=%s KEY=%s' \"$ORBINVEXA_CHANNEL_PASSWORD\" \"$ORBINVEXA_KEY\"".to_string(),
    )
    .await;

    unsafe {
        std::env::remove_var("ORBINVEXA_CHANNEL_PASSWORD");
        std::env::remove_var("ORBINVEXA_KEY");
    }

    match resp {
        E2eMsg::ExecResponse {
            stdout, exit_code, ..
        } => {
            assert_eq!(exit_code, 0);
            assert!(
                !stdout.contains(secret_canary),
                "child command MUST NOT see ORBINVEXA_CHANNEL_PASSWORD, got: {stdout:?}"
            );
            assert!(
                !stdout.contains("orbx_canary_key"),
                "child command MUST NOT see ORBINVEXA_KEY, got: {stdout:?}"
            );
        }
        other => panic!("expected ExecResponse, got {other:?}"),
    }
}

#[tokio::test]
async fn orbx11_preauth_unauthenticated_streams_do_not_reset_idle_timeout_and_stalled_handshake_times_out() {
    use crypto::IdentityKeyPair;
    use orbinvexa_client_core::ports::BoxFuture;
    use orbinvexa_client_core::{
        ClientError, E2eStreamSession, HandshakeContext, HubEndpointConfig, IncomingRelayStream,
        RelayStream, TlsPinMode, TransportPort,
    };
    use proto::{ControlMsg, NicknamePolicy, PeerId, StreamType};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::sync::{Mutex, mpsc, watch};

    use crate::runtime::{NodeConfig, NodeExitReason, run_node_with_transport};

    struct RelayMockTransport {
        ctrl_rx: Mutex<mpsc::UnboundedReceiver<ControlMsg>>,
        ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
        relay_rx: Mutex<mpsc::UnboundedReceiver<IncomingRelayStream>>,
        relay_tx: mpsc::UnboundedSender<IncomingRelayStream>,
        closed: AtomicBool,
    }

    impl RelayMockTransport {
        fn new() -> Arc<Self> {
            let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
            let (relay_tx, relay_rx) = mpsc::unbounded_channel();
            let _ = ctrl_tx.send(ControlMsg::ServerCapabilities {
                protocol_version: proto::PROTOCOL_VERSION,
                nickname_policy: NicknamePolicy::Blind,
                idle_session_timeout_secs: None,
                evict_idle_under_pressure: true,
            });
            Arc::new(Self {
                ctrl_rx: Mutex::new(ctrl_rx),
                ctrl_tx,
                relay_rx: Mutex::new(relay_rx),
                relay_tx,
                closed: AtomicBool::new(false),
            })
        }

        fn inject_stream(&self, source_peer_id: PeerId, stream_type: StreamType) -> RelayStream {
            let (a_w, a_r) = tokio::io::duplex(64 * 1024);
            let (b_w, b_r) = tokio::io::duplex(64 * 1024);
            let _ = self.relay_tx.send(IncomingRelayStream {
                source_peer_id,
                stream_type,
                stream: RelayStream::new(b_w, a_r),
            });
            RelayStream::new(a_w, b_r)
        }
    }

    impl TransportPort for RelayMockTransport {
        fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
            Box::pin(async move {
                if let ControlMsg::JoinChannel { channel_id, role, .. } = msg {
                    let _ = self.ctrl_tx.send(ControlMsg::PeerJoined {
                        channel_id,
                        peer_id: 2,
                        role,
                        nickname: None,
                    });
                }
                Ok(())
            })
        }
        fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
            Box::pin(async move { Ok(self.ctrl_rx.lock().await.recv().await) })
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
            Box::pin(async move { Ok(self.relay_rx.lock().await.recv().await) })
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    let legit_ctrl = IdentityKeyPair::generate();
    let rogue_ctrl = IdentityKeyPair::generate();
    let endpoint = HubEndpointConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        "localhost",
        TlsPinMode::InsecureSkipVerify,
        None,
    );

    // 1. Spamming unauthorized handshakes every 60ms MUST NOT reset a 250ms --idle-timeout!
    let t_idle = RelayMockTransport::new();
    let t_idle_spam = Arc::clone(&t_idle);
    let (_sh_tx, sh_rx) = watch::channel(false);

    let spammer = tokio::spawn(async move {
        let ctx_bad = HandshakeContext {
            channel_id: "ch_orbx11".to_string(),
            hub_pin_bytes: [0u8; 32],
            self_peer_id: PeerId::new(9),
            e2e_psk: None,
        };
        for _ in 0..8 {
            let s = t_idle_spam.inject_stream(PeerId::new(9), StreamType::Command);
            let _ = E2eStreamSession::connect_initiator_authenticated(
                PeerId::new(2),
                StreamType::Command,
                s,
                &ctx_bad,
                &rogue_ctrl,
                None,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(55)).await;
        }
    });

    let reason = tokio::time::timeout(
        Duration::from_secs(2),
        run_node_with_transport(
            Arc::clone(&t_idle) as Arc<dyn TransportPort>,
            NodeConfig {
                endpoint: endpoint.clone(),
                channel_id: "ch_orbx11".to_string(),
                channel_password: None,
                chunk_size: 65_536,
                node_name: Some("idle-guard".to_string()),
                expected_controller_key: Some(legit_ctrl.public_key()),
                node_identity: None,
                allow_unpinned_controller: false,
                ttl: Some(Duration::from_secs(60)),
                idle_timeout: Some(Duration::from_millis(250)),
                max_transfer_bytes: 0,
                root_dir: None,
                handshake_timeout: Some(Duration::from_millis(120)),
                exec_heartbeat_interval: None,
            },
            sh_rx,
        ),
    )
    .await
    .expect("node MUST exit via idle_timeout despite unauthorized handshake spam")
    .expect("clean exit");
    spammer.abort();
    assert_eq!(reason, NodeExitReason::IdleTimeout);

    // 2. A half-open stalled stream that sends zero handshake bytes MUST time out and drop promptly!
    let t_stall = RelayMockTransport::new();
    let (sh_tx2, sh_rx2) = watch::channel(false);
    let node_handle = tokio::spawn(run_node_with_transport(
        Arc::clone(&t_stall) as Arc<dyn TransportPort>,
        NodeConfig {
            endpoint,
            channel_id: "ch_orbx11_stall".to_string(),
            channel_password: None,
            chunk_size: 65_536,
            node_name: None,
            expected_controller_key: Some(legit_ctrl.public_key()),
            node_identity: None,
            allow_unpinned_controller: false,
            ttl: Some(Duration::from_secs(60)),
            idle_timeout: Some(Duration::from_secs(60)),
            max_transfer_bytes: 0,
            root_dir: None,
            handshake_timeout: Some(Duration::from_millis(120)),
            exec_heartbeat_interval: None,
        },
        sh_rx2,
    ));

    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut stalled_client = t_stall.inject_stream(PeerId::new(1), StreamType::Command);
    // Client writes NOTHING; Node's handshake timeout (120ms) must close the stream!
    let mut buf = [0u8; 16];
    let eof_res = tokio::time::timeout(
        Duration::from_millis(800),
        stalled_client.recv.read(&mut buf),
    )
    .await
    .expect("stalled handshake must be evicted by handshake_timeout")
    .expect("read eof");
    assert_eq!(eof_res, 0, "node must close stalled handshake stream on timeout");

    let _ = sh_tx2.send(true);
    let exit = node_handle.await.expect("join").expect("clean shutdown");
    assert_eq!(exit, NodeExitReason::ShutdownSignal);
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    let out = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output()
        .expect("tasklist");
    let text = String::from_utf8_lossy(&out.stdout);
    text.contains(&format!(",\"{pid}\","))
}

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: Signal 0 performs an existence check without delivering a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

async fn wait_until_process_exits(pid: u32, max_wait: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        if !is_process_alive(pid) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn exec_streaming_emits_encrypted_heartbeats_and_delivers_final_response() {
    use orbinvexa_client_core::{E2eStreamSession, RelayStream};
    use proto::{PeerId, StreamType};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::exec::{ExecOptions, execute_command_streaming};

    let (a_w, a_r) = tokio::io::duplex(64 * 1024);
    let (b_w, b_r) = tokio::io::duplex(64 * 1024);
    let client_stream = RelayStream::new(a_w, b_r);
    let node_stream = RelayStream::new(b_w, a_r);

    let activity_ticks = Arc::new(AtomicUsize::new(0));
    let activity_ref = Arc::clone(&activity_ticks);

    let node_task = tokio::spawn(async move {
        let mut node_session =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
                .await
                .expect("node accept");

        let req = node_session
            .recv_msg()
            .await
            .expect("node recv")
            .expect("some req");
        let (id, shell, command, timeout_secs) = match req {
            E2eMsg::ExecRequest {
                id,
                shell,
                command,
                timeout_secs,
            } => (id, shell, command, timeout_secs),
            other => panic!("expected ExecRequest, got {other:?}"),
        };

        let opts = ExecOptions {
            timeout: crate::exec::resolve_exec_timeout(timeout_secs),
            ..ExecOptions::default()
        };
        let resp = execute_command_streaming(
            &mut node_session,
            id,
            shell,
            command,
            opts,
            Duration::from_millis(60),
            || {
                activity_ref.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .expect("streaming exec ok")
        .expect("exec response present");

        node_session.send_msg(&resp).await.expect("send final resp");
        node_session.shutdown().await;
    });

    let mut client_session =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::Command, client_stream)
            .await
            .expect("client connect");

    #[cfg(windows)]
    let (shell, cmd) = (
        ShellType::PowerShell,
        "Start-Sleep -Milliseconds 350; Write-Output 'heartbeat-done'".to_string(),
    );
    #[cfg(not(windows))]
    let (shell, cmd) = (
        ShellType::Sh,
        "sleep 0.35 && printf 'heartbeat-done'".to_string(),
    );

    client_session
        .send_msg(&E2eMsg::ExecRequest {
            id: 77,
            shell,
            command: cmd,
            timeout_secs: Some(30),
        })
        .await
        .expect("send exec req");

    let mut heartbeats_seen = 0usize;
    let final_msg = loop {
        match client_session
            .recv_msg()
            .await
            .expect("client recv")
            .expect("some msg")
        {
            E2eMsg::ExecHeartbeat { id } => {
                assert_eq!(id, 77);
                heartbeats_seen += 1;
                // Also reply once with a client-side heartbeat to verify bidirectional keep-alive.
                if heartbeats_seen == 1 {
                    client_session
                        .send_msg(&E2eMsg::ExecHeartbeat { id: 77 })
                        .await
                        .expect("send client heartbeat");
                }
            }
            other => break other,
        }
    };

    assert!(
        heartbeats_seen >= 2,
        "expected >= 2 encrypted ExecHeartbeat frames during long command, saw {heartbeats_seen}"
    );
    assert!(
        activity_ticks.load(Ordering::SeqCst) >= 2,
        "node heartbeat loop must mark activity"
    );
    match final_msg {
        E2eMsg::ExecResponse {
            id,
            stdout,
            exit_code,
            ..
        } => {
            assert_eq!(id, 77);
            assert_eq!(exit_code, 0);
            assert!(
                stdout.contains("heartbeat-done"),
                "expected final stdout, got: {stdout:?}"
            );
        }
        other => panic!("expected ExecResponse, got {other:?}"),
    }

    node_task.await.expect("node task ok");
}

#[tokio::test]
async fn exec_timeout_kills_sleeping_command_and_terminates_child_tree() {
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use crate::exec::{ExecOptions, execute_command_with_options, resolve_exec_timeout};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid_file = std::env::temp_dir().join(format!(
        "orbinvexa_exec_timeout_pid_{}_{nanos}.txt",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&pid_file);

    #[cfg(windows)]
    let (shell, cmd, timeout_secs, max_elapsed, exit_wait) = {
        let escaped = pid_file.to_string_lossy().replace('\'', "''");
        (
            ShellType::PowerShell,
            format!(
                "$psi = New-Object System.Diagnostics.ProcessStartInfo 'ping.exe', '-n 45 127.0.0.1'; \
                 $psi.UseShellExecute = $false; \
                 $psi.CreateNoWindow = $true; \
                 $p = [System.Diagnostics.Process]::Start($psi); \
                 [System.IO.File]::WriteAllText('{escaped}', [string]$p.Id); \
                 $p.WaitForExit()"
            ),
            6u64,
            Duration::from_secs(18),
            Duration::from_secs(10),
        )
    };
    #[cfg(not(windows))]
    let (shell, cmd, timeout_secs, max_elapsed, exit_wait) = {
        let escaped = pid_file.to_string_lossy().replace('\'', "'\\''");
        (
            ShellType::Sh,
            format!("sleep 30 & printf '%s' \"$!\" > '{escaped}'; wait"),
            2u64,
            Duration::from_secs(8),
            Duration::from_secs(5),
        )
    };

    let started = Instant::now();
    let resp = execute_command_with_options(
        88,
        shell,
        cmd,
        ExecOptions {
            timeout: resolve_exec_timeout(Some(timeout_secs)),
            ..ExecOptions::default()
        },
    )
    .await;
    let elapsed = started.elapsed();

    match resp {
        E2eMsg::Error { id, code, msg } => {
            assert_eq!(id, Some(88));
            assert_eq!(code, ErrorCode::Timeout);
            assert!(
                msg.contains("timed out"),
                "expected clear timeout message, got: {msg:?}"
            );
        }
        other => panic!("expected ErrorCode::Timeout, got {other:?}"),
    }
    assert!(
        elapsed < max_elapsed,
        "timed-out command took too long to terminate: {elapsed:?}"
    );

    let pid_raw = std::fs::read_to_string(&pid_file)
        .expect("grandchild process must write its PID before timeout fires");
    let grandchild_pid: u32 = pid_raw.trim().parse().expect("valid numeric grandchild pid");
    assert!(
        wait_until_process_exits(grandchild_pid, exit_wait).await,
        "grandchild process (pid={grandchild_pid}) must be terminated after exec timeout"
    );

    let _ = std::fs::remove_file(&pid_file);
}

#[tokio::test]
async fn exec_stream_close_cancels_command_and_terminates_child_tree() {
    use orbinvexa_client_core::{E2eStreamSession, RelayStream};
    use proto::{PeerId, StreamType};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use crate::exec::{ExecOptions, execute_command_streaming, resolve_exec_timeout};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid_file = std::env::temp_dir().join(format!(
        "orbinvexa_exec_cancel_pid_{}_{nanos}.txt",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&pid_file);

    let (a_w, a_r) = tokio::io::duplex(64 * 1024);
    let (b_w, b_r) = tokio::io::duplex(64 * 1024);
    let client_stream = RelayStream::new(a_w, b_r);
    let node_stream = RelayStream::new(b_w, a_r);

    let node_task = tokio::spawn(async move {
        let mut node_session =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
                .await
                .expect("node accept");
        let (id, shell, command, timeout_secs) = match node_session
            .recv_msg()
            .await
            .expect("recv")
            .expect("some")
        {
            E2eMsg::ExecRequest {
                id,
                shell,
                command,
                timeout_secs,
            } => (id, shell, command, timeout_secs),
            other => panic!("expected ExecRequest, got {other:?}"),
        };

        execute_command_streaming(
            &mut node_session,
            id,
            shell,
            command,
            ExecOptions {
                timeout: resolve_exec_timeout(timeout_secs),
                ..ExecOptions::default()
            },
            Duration::from_millis(100),
            || {},
        )
        .await
    });

    let mut client_session =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::Command, client_stream)
            .await
            .expect("client connect");

    #[cfg(windows)]
    let (shell, cmd, pid_wait, cancel_wait, exit_wait) = {
        let escaped = pid_file.to_string_lossy().replace('\'', "''");
        (
            ShellType::PowerShell,
            format!(
                "$psi = New-Object System.Diagnostics.ProcessStartInfo 'ping.exe', '-n 45 127.0.0.1'; \
                 $psi.UseShellExecute = $false; \
                 $psi.CreateNoWindow = $true; \
                 $p = [System.Diagnostics.Process]::Start($psi); \
                 [System.IO.File]::WriteAllText('{escaped}', [string]$p.Id); \
                 $p.WaitForExit()"
            ),
            Duration::from_secs(20),
            Duration::from_secs(15),
            Duration::from_secs(10),
        )
    };
    #[cfg(not(windows))]
    let (shell, cmd, pid_wait, cancel_wait, exit_wait) = {
        let escaped = pid_file.to_string_lossy().replace('\'', "'\\''");
        (
            ShellType::Sh,
            format!("sleep 30 & printf '%s' \"$!\" > '{escaped}'; wait"),
            Duration::from_secs(10),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
    };

    // Unlimited timeout (`Some(0)`) so ONLY client disconnect can stop the command.
    client_session
        .send_msg(&E2eMsg::ExecRequest {
            id: 89,
            shell,
            command: cmd,
            timeout_secs: Some(0),
        })
        .await
        .expect("send req");

    // Wait until the grandchild PID file appears and confirm the grandchild is alive.
    let deadline = tokio::time::Instant::now() + pid_wait;
    let grandchild_pid = loop {
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            break pid;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "grandchild PID file was not written in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        is_process_alive(grandchild_pid),
        "grandchild process must be running before cancellation"
    );

    // Simulate client cancellation / Ctrl-C by shutting down & dropping the stream.
    client_session.shutdown().await;

    let node_res = tokio::time::timeout(cancel_wait, node_task)
        .await
        .expect("node must stop promptly on client stream close")
        .expect("node task join")
        .expect("clean cancellation result");
    assert!(
        node_res.is_none(),
        "cancelled exec should return Ok(None), got {node_res:?}"
    );
    assert!(
        wait_until_process_exits(grandchild_pid, exit_wait).await,
        "grandchild process (pid={grandchild_pid}) must be terminated on stream cancellation"
    );

    let _ = std::fs::remove_file(&pid_file);
}

#[tokio::test]
async fn exec_caps_oversized_stdout_without_pipe_deadlock_below_e2e_frame_limit() {
    use crypto::{DhKeyPair, RatchetSession};
    use orbinvexa_client_core::adapters::framing::MAX_E2E_FRAME_BYTES;

    use crate::exec::{MAX_EXEC_OUTPUT_BYTES_PER_STREAM, execute_command};

    // Emit 4 MiB (> 3 MiB per-stream cap, and far larger than OS pipe buffers) to prove
    // concurrent draining prevents pipe deadlock and final encrypted frame stays < 8 MiB.
    #[cfg(windows)]
    let resp = execute_command(
        99,
        ShellType::PowerShell,
        "[Console]::Out.Write(('A' * 4194304))".to_string(),
    )
    .await;
    #[cfg(not(windows))]
    let resp = execute_command(
        99,
        ShellType::Sh,
        "dd if=/dev/zero bs=65536 count=64 2>/dev/null | tr '\\0' 'A'".to_string(),
    )
    .await;

    match &resp {
        E2eMsg::ExecResponse {
            id,
            stdout,
            exit_code,
            ..
        } => {
            assert_eq!(*id, 99);
            assert_eq!(*exit_code, 0);
            assert!(
                stdout.len() <= MAX_EXEC_OUTPUT_BYTES_PER_STREAM,
                "stdout length {} exceeded per-stream cap {}",
                stdout.len(),
                MAX_EXEC_OUTPUT_BYTES_PER_STREAM
            );
            assert!(
                stdout.contains("[output truncated at"),
                "expected truncation marker at end of stdout"
            );
        }
        other => panic!("expected capped ExecResponse, got {other:?}"),
    }

    // Verify full bincode + Double Ratchet encrypted wire frame stays strictly below MAX_E2E_FRAME_BYTES (8 MiB).
    let encoded = proto::encode_e2e(&resp).expect("encode capped ExecResponse");
    let init_kp = DhKeyPair::generate();
    let resp_kp = DhKeyPair::generate();
    let shared = init_kp
        .diffie_hellman(&resp_kp.public_key())
        .expect("dh");
    let mut ratchet = RatchetSession::init_initiator(shared, resp_kp.public_key()).expect("ratchet");
    let encrypted = ratchet
        .encrypt(&encoded, &[proto::StreamType::Command.as_u8()])
        .expect("encrypt");
    let wire = encrypted.to_bytes();
    assert!(
        wire.len() < MAX_E2E_FRAME_BYTES,
        "encrypted ExecResponse ({} bytes) must stay strictly below MAX_E2E_FRAME_BYTES ({})",
        wire.len(),
        MAX_E2E_FRAME_BYTES
    );
}

#[tokio::test]
async fn preauth_invalid_handshakes_survive_while_postauth_aead_tamper_and_replay_fail_closed() {
    use crypto::IdentityKeyPair;
    use orbinvexa_client_core::adapters::framing::{read_handshake_frame, write_handshake_frame};
    use orbinvexa_client_core::ports::BoxFuture;
    use orbinvexa_client_core::{
        ClientError, E2eStreamSession, HandshakeContext, HubEndpointConfig, IncomingRelayStream,
        RelayStream, TlsPinMode, TransportPort,
    };
    use proto::{ControlMsg, NicknamePolicy, PeerId, StreamType};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Mutex, mpsc, watch};

    use crate::runtime::{NodeConfig, run_node_with_transport};

    struct FailClosedMockTransport {
        ctrl_rx: Mutex<mpsc::UnboundedReceiver<ControlMsg>>,
        ctrl_tx: mpsc::UnboundedSender<ControlMsg>,
        relay_rx: Mutex<mpsc::UnboundedReceiver<IncomingRelayStream>>,
        relay_tx: mpsc::UnboundedSender<IncomingRelayStream>,
        closed: AtomicBool,
    }

    impl FailClosedMockTransport {
        fn new() -> Arc<Self> {
            let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
            let (relay_tx, relay_rx) = mpsc::unbounded_channel();
            let _ = ctrl_tx.send(ControlMsg::ServerCapabilities {
                protocol_version: proto::PROTOCOL_VERSION,
                nickname_policy: NicknamePolicy::Blind,
                idle_session_timeout_secs: None,
                evict_idle_under_pressure: true,
            });
            Arc::new(Self {
                ctrl_rx: Mutex::new(ctrl_rx),
                ctrl_tx,
                relay_rx: Mutex::new(relay_rx),
                relay_tx,
                closed: AtomicBool::new(false),
            })
        }

        fn inject_raw_stream(
            &self,
            source_peer_id: PeerId,
            stream_type: StreamType,
            node_side: RelayStream,
        ) {
            let _ = self.relay_tx.send(IncomingRelayStream {
                source_peer_id,
                stream_type,
                stream: node_side,
            });
        }

        fn inject_stream(&self, source_peer_id: PeerId, stream_type: StreamType) -> RelayStream {
            let (a_w, a_r) = tokio::io::duplex(64 * 1024);
            let (b_w, b_r) = tokio::io::duplex(64 * 1024);
            self.inject_raw_stream(source_peer_id, stream_type, RelayStream::new(b_w, a_r));
            RelayStream::new(a_w, b_r)
        }
    }

    impl TransportPort for FailClosedMockTransport {
        fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
            Box::pin(async move {
                if let ControlMsg::JoinChannel { channel_id, role, .. } = msg {
                    let _ = self.ctrl_tx.send(ControlMsg::PeerJoined {
                        channel_id,
                        peer_id: 2,
                        role,
                        nickname: None,
                    });
                }
                Ok(())
            })
        }
        fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
            Box::pin(async move { Ok(self.ctrl_rx.lock().await.recv().await) })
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
            Box::pin(async move { Ok(self.relay_rx.lock().await.recv().await) })
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    #[derive(Clone, Copy)]
    enum PostAuthAttack {
        TamperCiphertext,
        ReplayFrame,
    }

    async fn read_len_prefixed_raw<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
    ) -> ([u8; 4], Vec<u8>) {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await.expect("read frame len");
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .await
            .expect("read frame payload");
        (len_buf, payload)
    }

    let endpoint = HubEndpointConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        "localhost",
        TlsPinMode::InsecureSkipVerify,
        None,
    );

    for attack in [PostAuthAttack::TamperCiphertext, PostAuthAttack::ReplayFrame] {
        let legit_ctrl = IdentityKeyPair::generate();
        let rogue_ctrl = IdentityKeyPair::generate();
        let transport = FailClosedMockTransport::new();
        let (_sh_tx, sh_rx) = watch::channel(false);

        let node_handle = tokio::spawn(run_node_with_transport(
            Arc::clone(&transport) as Arc<dyn TransportPort>,
            NodeConfig {
                endpoint: endpoint.clone(),
                channel_id: "ch_failclosed_aead".to_string(),
                channel_password: None,
                chunk_size: 65_536,
                node_name: Some("failclosed-node".to_string()),
                expected_controller_key: Some(legit_ctrl.public_key()),
                node_identity: None,
                allow_unpinned_controller: false,
                ttl: Some(Duration::from_secs(60)),
                idle_timeout: Some(Duration::from_secs(60)),
                max_transfer_bytes: 0,
                root_dir: None,
                handshake_timeout: Some(Duration::from_secs(2)),
                exec_heartbeat_interval: None,
            },
            sh_rx,
        ));

        tokio::time::sleep(Duration::from_millis(30)).await;

        // 1. Pre-auth unauthorized Ed25519 key must be rejected per-stream without killing Node (ORBX-11).
        let rogue_stream = transport.inject_stream(PeerId::new(9), StreamType::Command);
        let rogue_ctx = HandshakeContext {
            channel_id: "ch_failclosed_aead".to_string(),
            hub_pin_bytes: [0u8; 32],
            self_peer_id: PeerId::new(9),
            e2e_psk: None,
        };
        let rogue_res = E2eStreamSession::connect_initiator_authenticated(
            PeerId::new(2),
            StreamType::Command,
            rogue_stream,
            &rogue_ctx,
            &rogue_ctrl,
            None,
        )
        .await;
        assert!(rogue_res.is_err(), "rogue controller handshake must fail");

        // 2. Pre-auth invalid Ed25519 signature (triggers ClientError::Crypto pre-auth) must also NOT kill Node.
        let mut bad_sig_stream = transport.inject_stream(PeerId::new(10), StreamType::Command);
        write_handshake_frame(
            &mut bad_sig_stream.send,
            &E2eMsg::HandshakeInitV2 {
                ephemeral_public_key: [0x22; 32],
                controller_public_key: *legit_ctrl.public_key().as_bytes(),
                signature: [0xBB; 64],
            },
        )
        .await
        .expect("send forged signature handshake");
        let err_frame = read_handshake_frame(&mut bad_sig_stream.recv)
            .await
            .expect("read auth error frame");
        assert!(
            matches!(
                err_frame,
                Some(E2eMsg::Error {
                    code: ErrorCode::AuthFailed,
                    ..
                })
            ),
            "expected AuthFailed for invalid pre-auth signature, got {err_frame:?}"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !node_handle.is_finished(),
            "Node must remain alive after pre-auth invalid handshakes"
        );
        assert!(
            !transport.closed.load(Ordering::SeqCst),
            "Hub connection must remain open after pre-auth rejections"
        );

        // 3. Establish a legitimate authenticated stream through a compromised-Hub MITM tap.
        let (ctrl_to_mitm_w, mut ctrl_to_mitm_r) = tokio::io::duplex(64 * 1024);
        let (mut mitm_to_node_w, mitm_to_node_r) = tokio::io::duplex(64 * 1024);
        let (node_to_ctrl_w, node_to_ctrl_r) = tokio::io::duplex(64 * 1024);

        transport.inject_raw_stream(
            PeerId::new(1),
            StreamType::Command,
            RelayStream::new(node_to_ctrl_w, mitm_to_node_r),
        );
        let ctrl_stream = RelayStream::new(ctrl_to_mitm_w, node_to_ctrl_r);

        let (release_attack_tx, release_attack_rx) = tokio::sync::oneshot::channel::<()>();
        let mitm_task = tokio::spawn(async move {
            // Forward Frame 1 (HandshakeInitV2) untouched.
            let (hs_len, hs_payload) = read_len_prefixed_raw(&mut ctrl_to_mitm_r).await;
            mitm_to_node_w.write_all(&hs_len).await.expect("fwd hs len");
            mitm_to_node_w
                .write_all(&hs_payload)
                .await
                .expect("fwd hs payload");
            mitm_to_node_w.flush().await.expect("flush hs");

            // Forward Frame 2 (first valid post-auth AEAD frame) untouched and capture it.
            let (msg_len, msg_payload) = read_len_prefixed_raw(&mut ctrl_to_mitm_r).await;
            mitm_to_node_w.write_all(&msg_len).await.expect("fwd msg len");
            mitm_to_node_w
                .write_all(&msg_payload)
                .await
                .expect("fwd msg payload");
            mitm_to_node_w.flush().await.expect("flush msg");

            // Wait until the controller confirms the authenticated session is active.
            let _ = release_attack_rx.await;

            // Inject tampered ciphertext or exact replay of the captured AEAD frame.
            let mut injected = msg_payload;
            if matches!(attack, PostAuthAttack::TamperCiphertext) {
                let last = injected.last_mut().expect("non-empty AEAD frame");
                *last ^= 0xFF;
            }
            mitm_to_node_w.write_all(&msg_len).await.expect("inj len");
            mitm_to_node_w
                .write_all(&injected)
                .await
                .expect("inj payload");
            mitm_to_node_w.flush().await.expect("flush inj");
        });

        let legit_ctx = HandshakeContext {
            channel_id: "ch_failclosed_aead".to_string(),
            hub_pin_bytes: [0u8; 32],
            self_peer_id: PeerId::new(1),
            e2e_psk: None,
        };
        let mut ctrl_session = E2eStreamSession::connect_initiator_authenticated(
            PeerId::new(2),
            StreamType::Command,
            ctrl_stream,
            &legit_ctx,
            &legit_ctrl,
            None,
        )
        .await
        .expect("legitimate controller handshake must succeed after pre-auth rejections");

        ctrl_session
            .send_msg(&E2eMsg::PeerProfile {
                nickname: "controller".to_string(),
            })
            .await
            .expect("send valid post-auth message");
        let reply = ctrl_session
            .recv_msg()
            .await
            .expect("recv valid reply")
            .expect("reply present");
        assert!(
            matches!(reply, E2eMsg::PeerProfile { ref nickname } if nickname == "failclosed-node"),
            "expected valid post-auth PeerProfile reply, got {reply:?}"
        );

        // Trigger the post-auth compromised-Hub attack and verify immediate fail-closed shutdown.
        let _ = release_attack_tx.send(());
        let node_result = tokio::time::timeout(Duration::from_secs(2), node_handle)
            .await
            .expect("Node must fail closed promptly on post-auth AEAD tampering/replay")
            .expect("Node task join");

        match node_result {
            Err(ClientError::PolicyViolation(msg)) => {
                assert_eq!(
                    msg,
                    "active Hub E2E tampering/replay detected on authenticated stream; failing closed"
                );
            }
            other => panic!("expected ClientError::PolicyViolation on post-auth attack, got {other:?}"),
        }
        assert!(
            transport.closed.load(Ordering::SeqCst),
            "Node must close Hub connection when failing closed"
        );
        mitm_task.await.expect("mitm task ok");
    }
}
