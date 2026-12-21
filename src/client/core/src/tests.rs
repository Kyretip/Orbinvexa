use proto::{
    ControlMsg, E2eMsg, ErrorCode, InviteKey, NicknamePolicy, PROTOCOL_VERSION, PeerId, PeerRole,
    PinKind, StreamType,
};
use std::collections::VecDeque;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::client::{OrbinvexaClient, select_latest_active_peer};
use crate::config::{
    ClientCliOverrides, ClientConfigSection, ClientFileConfig, resolve_client_settings,
};
use crate::domain::TlsPinMode;
use crate::error::{ClientError, classify_stream_io_error};
use crate::ports::{BoxFuture, IncomingRelayStream, RelayStream, TransportPort};
use crate::session::E2eStreamSession;
use crate::transfer::{
    handle_incoming_transfer, hash_local_file, pull_file_over_session, push_file_over_session,
};

fn duplex_pair() -> (RelayStream, RelayStream) {
    let (a_to_b_w, a_to_b_r) = tokio::io::duplex(512 * 1024);
    let (b_to_a_w, b_to_a_r) = tokio::io::duplex(512 * 1024);
    (
        RelayStream::new(a_to_b_w, b_to_a_r),
        RelayStream::new(b_to_a_w, a_to_b_r),
    )
}

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "orbinvexa_core_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

struct MockTransport {
    inbound: Mutex<VecDeque<ControlMsg>>,
    sent: Mutex<Vec<ControlMsg>>,
    relay_streams: Mutex<VecDeque<RelayStream>>,
    closed: AtomicBool,
}

impl MockTransport {
    fn new(inbound: Vec<ControlMsg>) -> Arc<Self> {
        Arc::new(Self {
            inbound: Mutex::new(inbound.into()),
            sent: Mutex::new(Vec::new()),
            relay_streams: Mutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
        })
    }

    async fn push_relay_stream(&self, stream: RelayStream) {
        self.relay_streams.lock().await.push_back(stream);
    }

    async fn sent_messages(&self) -> Vec<ControlMsg> {
        self.sent.lock().await.clone()
    }
}

impl TransportPort for MockTransport {
    fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            self.sent.lock().await.push(msg);
            Ok(())
        })
    }

    fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
        Box::pin(async move { Ok(self.inbound.lock().await.pop_front()) })
    }

    fn open_relay_stream(
        &self,
        _target: PeerId,
        _stream_type: StreamType,
    ) -> BoxFuture<'_, Result<RelayStream, ClientError>> {
        Box::pin(async move {
            self.relay_streams
                .lock()
                .await
                .pop_front()
                .ok_or_else(|| ClientError::Transport("no mock relay stream".to_string()))
        })
    }

    fn accept_relay_stream(
        &self,
    ) -> BoxFuture<'_, Result<Option<IncomingRelayStream>, ClientError>> {
        Box::pin(async move { Ok(None) })
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn ratchet_stream_session_e2e_roundtrip() {
    let (host_stream, node_stream) = duplex_pair();

    let node_task = tokio::spawn(async move {
        let mut node =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
                .await
                .expect("node accept");
        let req = node.recv_msg().await.expect("node recv").expect("some msg");
        assert!(matches!(req, E2eMsg::FsListRequest { id: 42, .. }));
        node.send_msg(&E2eMsg::FsListResponse {
            id: 42,
            entries: vec![],
        })
        .await
        .expect("node send");
    });

    let mut host =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::Command, host_stream)
            .await
            .expect("host connect");
    host.send_msg(&E2eMsg::FsListRequest {
        id: 42,
        path: "/".to_string(),
    })
    .await
    .expect("host send");
    let resp = host.recv_msg().await.expect("host recv").expect("resp");
    assert!(matches!(resp, E2eMsg::FsListResponse { id: 42, .. }));
    node_task.await.expect("node task");
}

#[tokio::test]
async fn push_and_pull_support_256kb_chunks_resume_and_blake3() {
    let dir = temp_test_dir("transfer");
    let src_file = dir.join("source_600kb.bin");
    let remote_file = dir.join("remote_target.bin");
    let pulled_file = dir.join("pulled_back.bin");

    // 600 KiB deterministic payload (> 2 x 256 KiB chunks)
    let payload: Vec<u8> = (0..(600 * 1024usize)).map(|i| ((i * 31) % 251) as u8).collect();
    fs::write(&src_file, &payload).expect("write src");

    // Pre-seed remote_file with the first 200 KiB to exercise resume on PUSH!
    let partial_len = 200 * 1024usize;
    fs::write(&remote_file, &payload[..partial_len]).expect("write partial remote");

    // 1. Resumed PUSH (Host -> Node)
    let (host_stream, node_stream) = duplex_pair();
    let node_push = tokio::spawn(async move {
        let mut node = E2eStreamSession::accept_responder(
            PeerId::new(1),
            StreamType::FileTransfer,
            node_stream,
        )
        .await
        .expect("node accept push");
        handle_incoming_transfer(&mut node, 256 * 1024)
            .await
            .expect("node handle push");
    });

    let mut host = E2eStreamSession::connect_initiator(
        PeerId::new(2),
        StreamType::FileTransfer,
        host_stream,
    )
    .await
    .expect("host connect push");

    let push_report = push_file_over_session(
        &mut host,
        &src_file,
        remote_file.to_string_lossy().into_owned(),
        256 * 1024,
    )
    .await
    .expect("push report");
    node_push.await.expect("node push task");

    assert!(push_report.verified);
    assert_eq!(push_report.resumed_from, partial_len as u64);
    assert_eq!(
        push_report.bytes_transferred,
        (payload.len() - partial_len) as u64
    );
    assert_eq!(push_report.total_bytes, payload.len() as u64);

    let (_, src_hash) = hash_local_file(&src_file).expect("hash src");
    let (_, remote_hash) = hash_local_file(&remote_file).expect("hash remote");
    assert_eq!(src_hash, remote_hash);

    // 2. Resumed PULL (Node -> Host): pre-seed pulled_file with first 128 KiB
    let pull_partial = 128 * 1024usize;
    fs::write(&pulled_file, &payload[..pull_partial]).expect("write partial pull");

    let (host_stream, node_stream) = duplex_pair();
    let node_pull = tokio::spawn(async move {
        let mut node = E2eStreamSession::accept_responder(
            PeerId::new(1),
            StreamType::FileTransfer,
            node_stream,
        )
        .await
        .expect("node accept pull");
        handle_incoming_transfer(&mut node, 256 * 1024)
            .await
            .expect("node handle pull");
    });

    let mut host = E2eStreamSession::connect_initiator(
        PeerId::new(2),
        StreamType::FileTransfer,
        host_stream,
    )
    .await
    .expect("host connect pull");

    let pull_report = pull_file_over_session(
        &mut host,
        remote_file.to_string_lossy().into_owned(),
        &pulled_file,
    )
    .await
    .expect("pull report");
    node_pull.await.expect("node pull task");

    assert!(pull_report.verified);
    assert_eq!(pull_report.resumed_from, pull_partial as u64);
    assert_eq!(
        pull_report.bytes_transferred,
        (payload.len() - pull_partial) as u64
    );
    assert_eq!(pull_report.blake3_hex, src_hash.to_hex());

    let (_, pulled_hash) = hash_local_file(&pulled_file).expect("hash pulled");
    assert_eq!(pulled_hash, src_hash);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn select_latest_active_peer_prefers_most_recent_node() {
    let peers = vec![
        (PeerId::new(1), PeerRole::Host),
        (PeerId::new(2), PeerRole::Node),
        (PeerId::new(5), PeerRole::Node),
        (PeerId::new(3), PeerRole::Node),
    ];
    assert_eq!(
        select_latest_active_peer(&peers, PeerRole::Node),
        Some(PeerId::new(5))
    );
    assert_eq!(
        select_latest_active_peer(&peers, PeerRole::Host),
        Some(PeerId::new(1))
    );
}

#[test]
fn stream_disconnect_errors_map_to_peer_disconnected() {
    let stopped = std::io::Error::new(
        std::io::ErrorKind::Other,
        "sending stopped by peer: error 0",
    );
    assert_eq!(
        classify_stream_io_error(stopped).error_code(),
        ErrorCode::PeerDisconnected
    );

    let reset_target = std::io::Error::new(
        std::io::ErrorKind::Other,
        "stream reset by peer: error 4",
    );
    assert_eq!(
        classify_stream_io_error(reset_target).error_code(),
        ErrorCode::PeerDisconnected
    );

    let broken = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe");
    assert_eq!(
        classify_stream_io_error(broken).error_code(),
        ErrorCode::PeerDisconnected
    );

    // Cross-channel denial (error 3) must NOT be misclassified as PeerDisconnected
    let cross_channel = std::io::Error::new(
        std::io::ErrorKind::Other,
        "stream reset by peer: error 3",
    );
    assert_ne!(
        classify_stream_io_error(cross_channel).error_code(),
        ErrorCode::PeerDisconnected
    );
}

#[test]
fn orbin_yaml_and_orbx_key_precedence_with_cli_overrides() {
    let dir = temp_test_dir("yaml_orbx");
    let yaml_path = dir.join("orbin.yaml");
    fs::write(
        &yaml_path,
        r#"
hub: "10.0.0.10:4433"
server_name: "yaml.local"
pin_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
channel: "ch_yaml"
password: "yaml_password"
strict_blind: true
node:
  name: "yaml-worker"
  chunk_size: 131072
"#,
    )
    .expect("write orbin.yaml");

    let file_cfg = ClientFileConfig::load_from_path(&yaml_path, ClientConfigSection::Node)
        .expect("load orbin.yaml");

    let pin_key = "1111111111111111111111111111111111111111111111111111111111111111";
    let invite = InviteKey::new(
        "127.0.0.1:5433",
        PinKind::Sha256,
        pin_key,
        "ch_invite",
        Some("invite_pw".to_string()),
        Some("invite_hub_pw".to_string()),
    )
    .expect("invite")
    .encode()
    .expect("encode");

    // 1. InviteKey overrides YAML; explicit CLI flags override InviteKey
    let resolved = resolve_client_settings(
        Some(file_cfg.clone()),
        ClientCliOverrides {
            key: Some(invite.as_str().to_string()),
            hub: Some("127.0.0.1:7777".parse::<SocketAddr>().expect("addr")),
            name: Some("cli-worker".to_string()),
            ..ClientCliOverrides::default()
        },
    )
    .expect("resolve");

    assert_eq!(resolved.hub.to_string(), "127.0.0.1:7777"); // CLI beats InviteKey & YAML
    assert_eq!(
        resolved.tls_pin,
        TlsPinMode::Sha256Fingerprint(pin_key.to_string())
    ); // InviteKey beats YAML
    assert_eq!(resolved.channel.as_deref(), Some("ch_invite")); // InviteKey beats YAML
    assert_eq!(
        resolved.password.as_ref().map(|p| p.as_str()),
        Some("invite_pw")
    );
    assert_eq!(
        resolved.hub_password.as_ref().map(|p| p.as_str()),
        Some("invite_hub_pw")
    );
    assert_eq!(resolved.name.as_deref(), Some("cli-worker")); // CLI beats YAML node.name
    assert!(resolved.strict_blind); // inherited from YAML
    assert_eq!(resolved.chunk_size, 131_072); // inherited from YAML node.chunk_size

    // 2. Invalid invite key is rejected cleanly
    let bad = resolve_client_settings(
        Some(file_cfg),
        ClientCliOverrides {
            key: Some("orbx_invalid_base64!!!".to_string()),
            ..ClientCliOverrides::default()
        },
    );
    assert!(bad.is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn strict_blind_rejects_hub_visible_before_sending_nickname_and_blind_uses_e2e_profile() {
    // Part A: --strict-blind against HubVisible -> immediate PolicyViolation, 0 frames sent!
    let mock_vis = MockTransport::new(vec![ControlMsg::ServerCapabilities {
        protocol_version: PROTOCOL_VERSION,
        nickname_policy: NicknamePolicy::HubVisible,
    }]);
    let mut client_strict = OrbinvexaClient::with_transport(Arc::clone(&mock_vis) as _);
    client_strict.set_local_nickname(Some("NEVER_LEAK_NICK".to_string()));

    let err = client_strict
        .negotiate_capabilities(true)
        .await
        .expect_err("strict-blind must reject hub_visible");
    assert_eq!(err.error_code(), ErrorCode::PolicyViolation);
    assert!(mock_vis.closed.load(Ordering::SeqCst));
    assert!(mock_vis.sent_messages().await.is_empty());

    // Part B: Under `blind`, join_channel NEVER sends local_nickname to Hub,
    // and Host discovers Node by nickname strictly over Double Ratchet E2E PeerProfile!
    let mock_blind = MockTransport::new(vec![
        ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::Blind,
        },
        ControlMsg::PeerJoined {
            channel_id: "ch_blind".to_string(),
            peer_id: 2,
            role: PeerRole::Node,
            nickname: None,
        },
        ControlMsg::PeerJoined {
            channel_id: "ch_blind".to_string(),
            peer_id: 3,
            role: PeerRole::Host,
            nickname: None,
        },
    ]);
    let (host_e2e, node_e2e) = duplex_pair();
    mock_blind.push_relay_stream(host_e2e).await;

    let node_responder = tokio::spawn(async move {
        let mut session =
            E2eStreamSession::accept_responder(PeerId::new(3), StreamType::Command, node_e2e)
                .await
                .expect("node accept");
        let req = session.recv_msg().await.expect("recv").expect("msg");
        assert!(matches!(req, E2eMsg::PeerProfile { .. }));
        session
            .send_msg(&E2eMsg::PeerProfile {
                nickname: "secret-gpu-box".to_string(),
            })
            .await
            .expect("send profile");
    });

    let mut host = OrbinvexaClient::with_transport(Arc::clone(&mock_blind) as _);
    host.set_local_nickname(Some("HOST_CANARY_NICK".to_string()));
    host.negotiate_capabilities(true)
        .await
        .expect("blind accepted by strict-blind");
    host.join_channel("ch_blind".to_string(), None, PeerRole::Host)
        .await
        .expect("join blind");

    // Verify wire JoinChannel sent to Hub had nickname == None (0 leakage!)
    let sent = mock_blind.sent_messages().await;
    assert_eq!(sent.len(), 1);
    match &sent[0] {
        ControlMsg::JoinChannel { nickname, .. } => assert_eq!(*nickname, None),
        other => panic!("expected JoinChannel, got {other:?}"),
    }

    // Resolve Node by encrypted E2E nickname
    let found = host
        .resolve_node_by_name("secret-gpu-box", Duration::from_secs(2))
        .await
        .expect("resolved by E2E nickname");
    assert_eq!(found, PeerId::new(2));
    node_responder.await.expect("node responder");
}
