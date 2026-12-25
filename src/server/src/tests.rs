use crypto::{Argon2idHasher, Argon2idParams};
use proto::{ControlMsg, ErrorCode, NicknamePolicy, PROTOCOL_VERSION, PeerId, PeerRole, StreamType};
use rustls::pki_types::CertificateDer;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;

use crate::adapters::console::{
    ConsoleCommand, execute_console_command, parse_console_command,
};
use crate::adapters::quic::framing::{
    read_control_frame, read_relay_header, write_control_frame, write_relay_header,
};
use crate::adapters::quic::{
    ORBINVEXA_ALPN, QuicHubServer, load_or_create_persistent_server_config,
};
use crate::adapters::rate_limiter::{RateLimiterConfig, TokenBucketRateLimiter};
use crate::application::HubService;
use crate::domain::{
    ChannelPasswordHash, ChannelRules, HubCliOverrides, HubConfig, HubFileConfig, MasterToken,
    SharedHubConfig,
};
use crate::ports::{RateLimitDecision, RateLimiterPort, RelayEndpointPort};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "orbinvexa_hub_test_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[allow(deprecated)]
fn build_test_client_endpoint(cert_der: &[u8]) -> quinn::Endpoint {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert_der.to_vec()))
        .expect("add hub self-signed cert");

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![ORBINVEXA_ALPN.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .expect("quinn client crypto");
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut endpoint =
        quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client socket");
    endpoint.set_default_client_config(client_cfg);
    endpoint
}

async fn open_control_and_read_caps(
    conn: &quinn::Connection,
) -> (quinn::SendStream, quinn::RecvStream, NicknamePolicy) {
    let mut cap_recv = conn
        .accept_uni()
        .await
        .expect("accept ServerCapabilities uni stream");
    let policy = match read_control_frame(&mut cap_recv)
        .await
        .expect("read ServerCapabilities")
    {
        Some(ControlMsg::ServerCapabilities {
            protocol_version,
            nickname_policy,
            ..
        }) => {
            assert_eq!(protocol_version, PROTOCOL_VERSION);
            nickname_policy
        }
        other => panic!("expected initial ServerCapabilities, got {other:?}"),
    };
    let (send, recv) = conn.open_bi().await.expect("open control stream");
    (send, recv, policy)
}

fn build_fast_test_hub_with_config(cfg: HubConfig) -> (Arc<HubService>, Arc<QuicHubServer>) {
    let shared_cfg = SharedHubConfig::new(cfg);
    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let limiter = Arc::new(TokenBucketRateLimiter::new(RateLimiterConfig {
        capacity: 100.0,
        refill_per_sec: 50.0,
        max_auth_strikes: 5,
        base_delay: Duration::from_millis(10),
        ban_duration: Duration::from_secs(5),
        max_tracked_ips: 1024,
    }));
    let hub = Arc::new(HubService::new(shared_cfg, hasher, limiter));
    let server = QuicHubServer::bind(
        Arc::clone(&hub),
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
    )
    .expect("bind test QUIC hub");
    (hub, server)
}

fn build_fast_test_hub(max_peers_per_channel: u16) -> (Arc<HubService>, Arc<QuicHubServer>) {
    build_fast_test_hub_with_config(HubConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        bind_port: 0,
        max_total_connections: 32,
        max_peers_per_channel,
        require_host_auth: false,
        host_master_token: None,
        auto_generated_master_token: false,
        require_hub_auth: false,
        hub_password_hash: None,
        local_open: true,
        nickname_policy: NicknamePolicy::Blind,
        ..HubConfig::default()
    })
}

#[test]
fn domain_config_layers_yaml_precedence_toml_compat_and_channel_rules() {
    let fast_hasher = Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    });

    // 1. Default parameterless startup MUST be secure: require_host_auth=true, nickname_policy=blind
    let default_secure =
        HubConfig::from_layers(None, HubCliOverrides::default(), &fast_hasher)
            .expect("secure default config");
    assert!(default_secure.require_host_auth);
    assert!(default_secure.auto_generated_master_token);
    assert_eq!(default_secure.nickname_policy, NicknamePolicy::Blind);
    let auto_tok = default_secure
        .host_master_token
        .as_ref()
        .expect("auto-generated token");
    assert!(auto_tok.reveal_for_banner().len() >= 32);
    assert!(!default_secure.local_open);
    assert_eq!(default_secure.rate_limit_capacity, 30.0);
    assert_eq!(default_secure.rate_limit_refill_per_sec, 6.0);

    // 2. --local-open disables both host_auth and hub_auth
    let mut ov_local = HubCliOverrides::default();
    ov_local.local_open = true;
    let local_open =
        HubConfig::from_layers(None, ov_local, &fast_hasher).expect("local-open config");
    assert!(local_open.local_open);
    assert!(!local_open.require_host_auth);
    assert!(!local_open.require_hub_auth);

    // 3. orbin.yaml (nested `hub:` section) + CLI override precedence
    let tmp = unique_temp_dir("yaml_precedence");
    let yaml_path = tmp.join("orbin.yaml");
    std::fs::write(
        &yaml_path,
        r#"
hub:
  bind_port: 5511
  max_total_connections: 256
  max_peers_per_channel: 6
  require_host_auth: true
  host_master_token: "yaml-master-token"
  require_hub_auth: true
  hub_password: "YamlHubPassword#2026"
  nickname_policy: hub_visible
  rate_limit_capacity: 42.0
  rate_limit_refill_per_sec: 9.0
  tls_cert_path: "certs/hub.pem"
  tls_key_path: "certs/hub.key"
client:
  strict_blind: true
"#,
    )
    .expect("write orbin.yaml");

    let yaml_file_cfg = HubFileConfig::load_from_path(&yaml_path).expect("load orbin.yaml");
    let mut ov_yaml = HubCliOverrides::default();
    ov_yaml.config_path = Some(yaml_path.clone());
    ov_yaml.bind_port = Some(6611);
    ov_yaml.nickname_policy = Some(NicknamePolicy::Blind);
    ov_yaml.ephemeral_tls = true;
    let yaml_cfg =
        HubConfig::from_layers(Some(yaml_file_cfg), ov_yaml, &fast_hasher).expect("layered yaml config");

    // CLI overrides win over orbin.yaml
    assert_eq!(yaml_cfg.bind_port, 6611);
    assert_eq!(yaml_cfg.nickname_policy, NicknamePolicy::Blind);
    assert!(yaml_cfg.ephemeral_tls);
    assert!(yaml_cfg.persistent_tls_paths().is_none());
    // Non-overridden fields come from orbin.yaml
    assert_eq!(yaml_cfg.max_total_connections, 256);
    assert_eq!(yaml_cfg.max_peers_per_channel, 6);
    assert!(yaml_cfg.require_host_auth);
    assert!(yaml_cfg.require_hub_auth);
    assert_eq!(yaml_cfg.rate_limit_capacity, 42.0);
    assert_eq!(yaml_cfg.rate_limit_refill_per_sec, 9.0);
    assert!(
        yaml_cfg
            .host_master_token
            .as_ref()
            .expect("master")
            .verify("yaml-master-token")
    );

    // 4. Backward-compatible legacy hub.toml loading
    let toml_path = tmp.join("hub.toml");
    std::fs::write(
        &toml_path,
        r#"
bind_port = 5500
max_total_connections = 128
max_peers_per_channel = 4
require_host_auth = true
host_master_token = "super-secret-master"
require_hub_auth = true
hub_password = "HubEntrySecret#2026"
rate_limit_capacity = 50.0
rate_limit_refill_per_sec = 10.0
rate_limit_max_auth_strikes = 7
rate_limit_ban_secs = 45
"#,
    )
    .expect("write hub.toml");

    let file_cfg = HubFileConfig::load_from_path(&toml_path).expect("load legacy hub.toml");
    let mut ov_toml = HubCliOverrides::default();
    ov_toml.bind_port = Some(6600);
    let cfg =
        HubConfig::from_layers(Some(file_cfg), ov_toml, &fast_hasher).expect("layered toml config");

    assert_eq!(cfg.bind_port, 6600);
    assert_eq!(cfg.max_total_connections, 128);
    assert_eq!(cfg.max_peers_per_channel, 4);
    assert!(cfg.require_host_auth);
    assert!(cfg.require_hub_auth);
    assert_eq!(cfg.rate_limit_capacity, 50.0);
    assert_eq!(cfg.rate_limit_refill_per_sec, 10.0);
    assert_eq!(cfg.rate_limit_max_auth_strikes, 7);
    assert_eq!(cfg.rate_limit_ban_secs, 45);

    let hub_hash = cfg.hub_password_hash.as_ref().expect("argon2id hub hash");
    assert!(hub_hash.as_phc().starts_with("$argon2id$"));
    assert!(!format!("{hub_hash:?}").contains("HubEntrySecret"));

    let token = cfg.host_master_token.as_ref().expect("token");
    assert!(token.verify("super-secret-master"));
    assert!(!token.verify("wrong"));
    assert!(!format!("{token:?}").contains("super-secret-master"));

    // Channel rule cannot exceed Hub global limit (4)
    assert!(ChannelRules::resolve(5, 65_536, 4).is_err());
    let resolved = ChannelRules::resolve(2, 65_536, 4).expect("valid 1v1 rule");
    assert_eq!(resolved.max_peers, 2);

    // MasterToken rejects empty string; ChannelPasswordHash enforces Argon2id
    assert!(MasterToken::new("   ".to_string()).is_err());
    assert!(ChannelPasswordHash::new("$argon2i$v=19$fake".to_string()).is_err());
    let phc = ChannelPasswordHash::new("$argon2id$v=19$m=8192,t=1,p=1$salt$hash".to_string())
        .expect("valid argon2id prefix");
    assert!(!format!("{phc:?}").contains("salt"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn persistent_tls_certificate_keeps_identical_sha256_across_restarts() {
    let tmp = unique_temp_dir("persistent_tls");
    let cert_path = tmp.join("tls").join("hub-cert.pem");
    let key_path = tmp.join("tls").join("hub-key.pem");
    let san = vec!["localhost".to_string(), "127.0.0.1".to_string()];

    // First boot: creates cert and key on disk
    let (_cfg1, info1) = load_or_create_persistent_server_config(&cert_path, &key_path, san.clone())
        .expect("first boot persistent TLS");
    assert!(info1.persistent);
    assert!(cert_path.exists());
    assert!(key_path.exists());

    // Second boot: reloads exact same cert & key -> identical SHA-256 and BLAKE3 pins!
    let (_cfg2, info2) = load_or_create_persistent_server_config(&cert_path, &key_path, san)
        .expect("second boot persistent TLS");
    assert!(info2.persistent);
    assert_eq!(info1.sha256_fingerprint, info2.sha256_fingerprint);
    assert_eq!(info1.blake3_fingerprint, info2.blake3_fingerprint);
    assert_eq!(info1.cert_der, info2.cert_der);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn token_bucket_rate_limiter_escalates_and_supports_manual_ban_unban() {
    let limiter = TokenBucketRateLimiter::new(RateLimiterConfig {
        capacity: 4.0,
        refill_per_sec: 0.01,
        max_auth_strikes: 3,
        base_delay: Duration::from_millis(50),
        ban_duration: Duration::from_secs(10),
        max_tracked_ips: 64,
    });

    let ip_spam = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(limiter.check_connection(ip_spam), RateLimitDecision::Allow);
    assert_eq!(limiter.check_connection(ip_spam), RateLimitDecision::Allow);
    assert!(matches!(
        limiter.check_connection(ip_spam),
        RateLimitDecision::Delay(_)
    ));
    assert!(matches!(
        limiter.check_connection(ip_spam),
        RateLimitDecision::Delay(_)
    ));
    assert_eq!(limiter.check_connection(ip_spam), RateLimitDecision::Drop);

    let ip_brute = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    assert!(matches!(
        limiter.record_auth_failure(ip_brute),
        RateLimitDecision::Delay(_)
    ));
    assert!(matches!(
        limiter.record_auth_failure(ip_brute),
        RateLimitDecision::Delay(_)
    ));
    assert_eq!(
        limiter.record_auth_failure(ip_brute),
        RateLimitDecision::Drop
    );
    assert_eq!(limiter.check_connection(ip_brute), RateLimitDecision::Drop);

    // Manual IP ban / unban
    let ip_manual = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    assert_eq!(limiter.check_connection(ip_manual), RateLimitDecision::Allow);
    limiter.ban_ip(ip_manual);
    assert_eq!(limiter.check_connection(ip_manual), RateLimitDecision::Drop);
    assert_eq!(
        limiter.check_control_request(ip_manual),
        RateLimitDecision::Drop
    );
    assert_eq!(limiter.banned_ips(), vec![ip_manual]);
    assert!(limiter.unban_ip(ip_manual));
    assert!(!limiter.unban_ip(ip_manual));
    assert_eq!(limiter.check_connection(ip_manual), RateLimitDecision::Allow);
}

#[test]
fn console_command_parser_handles_all_commands() {
    assert_eq!(
        parse_console_command("status"),
        Ok(Some(ConsoleCommand::Status))
    );
    assert_eq!(
        parse_console_command("kick 42"),
        Ok(Some(ConsoleCommand::Kick(42)))
    );
    assert_eq!(
        parse_console_command("close-channel ch_deadbeef"),
        Ok(Some(ConsoleCommand::CloseChannel("ch_deadbeef".to_string())))
    );
    assert_eq!(
        parse_console_command("ban 192.0.2.9"),
        Ok(Some(ConsoleCommand::Ban(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, 9
        )))))
    );
    assert_eq!(
        parse_console_command("unban 192.0.2.9"),
        Ok(Some(ConsoleCommand::Unban(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, 9
        )))))
    );
    assert_eq!(
        parse_console_command("set max_connections 512"),
        Ok(Some(ConsoleCommand::SetMaxConnections(512)))
    );
    assert_eq!(
        parse_console_command("set max_peers 8"),
        Ok(Some(ConsoleCommand::SetMaxPeers(8)))
    );
    assert_eq!(
        parse_console_command("set rate_limit 60 12.5"),
        Ok(Some(ConsoleCommand::SetRateLimit {
            capacity: 60.0,
            refill_per_sec: 12.5,
        }))
    );
    assert_eq!(
        parse_console_command("rebind 7443"),
        Ok(Some(ConsoleCommand::Rebind(7443)))
    );
    assert_eq!(
        parse_console_command("reload"),
        Ok(Some(ConsoleCommand::Reload))
    );
    assert_eq!(parse_console_command("   "), Ok(None));
    assert!(parse_console_command("rebind notaport").is_err());
    assert!(parse_console_command("ban not-an-ip").is_err());
    assert!(parse_console_command("unknown cmd").is_err());
}

#[tokio::test]
async fn quic_blind_relay_argon2id_disconnect_and_hot_reload_rebind() {
    let (hub, server) = build_fast_test_hub(2);
    let initial_addr = server.active_addr();
    assert!(!server.cert_info().sha256_fingerprint.is_empty());
    assert_eq!(server.cert_info().blake3_fingerprint.len(), 64);

    let client_ep = build_test_client_endpoint(&server.cert_info().cert_der);

    // 1. Peer A (Host) connects, receives ServerCapabilities(blind), and creates an Argon2id 1v1 channel
    let conn_a = client_ep
        .connect(initial_addr, "localhost")
        .expect("connect A")
        .await
        .expect("handshake A");
    let (mut ctrl_a_send, mut ctrl_a_recv, cap_a) = open_control_and_read_caps(&conn_a).await;
    assert_eq!(cap_a, NicknamePolicy::Blind);

    write_control_frame(
        &mut ctrl_a_send,
        &ControlMsg::CreateChannel {
            password: Some("channel-secret-99".to_string()),
            max_peers: 2,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("send create channel");

    let (channel_id, peer_a_id) = match read_control_frame(&mut ctrl_a_recv)
        .await
        .expect("read created")
    {
        Some(ControlMsg::ChannelCreated {
            channel_id,
            peer_id,
            max_peers,
            ..
        }) => {
            assert_eq!(max_peers, 2);
            (channel_id, PeerId::new(peer_id))
        }
        other => panic!("expected ChannelCreated, got {other:?}"),
    };

    // 2. Peer C tries joining with WRONG password -> rejected with InvalidPassword
    let conn_c = client_ep
        .connect(initial_addr, "localhost")
        .expect("connect C")
        .await
        .expect("handshake C");
    let (mut ctrl_c_send, mut ctrl_c_recv, _) = open_control_and_read_caps(&conn_c).await;
    write_control_frame(
        &mut ctrl_c_send,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: Some("wrong-pw".to_string()),
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("send bad join");

    match read_control_frame(&mut ctrl_c_recv)
        .await
        .expect("read error")
    {
        Some(ControlMsg::Error { code, msg }) => {
            assert_eq!(code, ErrorCode::AuthFailed);
            assert_eq!(msg, crate::application::hub_service::INVALID_CREDENTIALS_MSG);
        }
        other => panic!("expected anti-oracle AuthFailed, got {other:?}"),
    }

    // 3. Peer B (Node) joins with CORRECT password
    let conn_b = client_ep
        .connect(initial_addr, "localhost")
        .expect("connect B")
        .await
        .expect("handshake B");
    let (mut ctrl_b_send, mut ctrl_b_recv, _) = open_control_and_read_caps(&conn_b).await;
    write_control_frame(
        &mut ctrl_b_send,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: Some("channel-secret-99".to_string()),
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("send valid join");

    // Peer B receives PeerJoined for existing Peer A and for itself
    let mut peer_b_id = None;
    for _ in 0..2 {
        match read_control_frame(&mut ctrl_b_recv)
            .await
            .expect("read B join")
        {
            Some(ControlMsg::PeerJoined { peer_id, role, .. }) => {
                if role == PeerRole::Node {
                    peer_b_id = Some(PeerId::new(peer_id));
                }
            }
            other => panic!("expected PeerJoined on B, got {other:?}"),
        }
    }
    let peer_b_id = peer_b_id.expect("peer_b_id assigned");

    // Peer A receives PeerJoined notification for Peer B
    match read_control_frame(&mut ctrl_a_recv)
        .await
        .expect("read A notify")
    {
        Some(ControlMsg::PeerJoined { peer_id, role, .. }) => {
            assert_eq!(peer_id, peer_b_id.as_u32());
            assert_eq!(role, PeerRole::Node);
        }
        other => panic!("expected PeerJoined on A, got {other:?}"),
    }

    // 4. Peer C retries with CORRECT password, but channel is locked at 1v1 (2 peers) -> ChannelFull
    write_control_frame(
        &mut ctrl_c_send,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: Some("channel-secret-99".to_string()),
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("send full join");
    match read_control_frame(&mut ctrl_c_recv)
        .await
        .expect("read full err")
    {
        Some(ControlMsg::Error { code, .. }) => assert_eq!(code, ErrorCode::ChannelFull),
        other => panic!("expected ChannelFull, got {other:?}"),
    }
    conn_c.close(0u32.into(), b"done");

    // 5. Blind Router test: Peer A streams opaque E2E ciphertext to Peer B and receives echoed ciphertext
    let opaque_request = b"OPAQUE_E2E_CIPHERTEXT_REQ_0123456789".to_vec();
    let opaque_reply = b"OPAQUE_E2E_CIPHERTEXT_RESP_9876543210".to_vec();

    let expected_req = opaque_request.clone();
    let expected_rep = opaque_reply.clone();
    let conn_b_relay = conn_b.clone();
    let b_relay_task = tokio::spawn(async move {
        let (mut send, mut recv) = conn_b_relay.accept_bi().await.expect("B accept blind bi");
        let (from_peer, stream_type) = read_relay_header(&mut recv).await.expect("read relay hdr");
        assert_eq!(from_peer, peer_a_id);
        assert_eq!(stream_type, StreamType::Command);

        let mut received = Vec::new();
        AsyncReadExt::read_to_end(&mut recv, &mut received)
            .await
            .expect("read opaque bytes");
        assert_eq!(received, expected_req);

        send.write_all(&expected_rep)
            .await
            .expect("write opaque reply");
        send.finish().expect("finish reply");
    });

    let (mut a_send, mut a_recv) = conn_a.open_bi().await.expect("A open blind bi");
    write_relay_header(&mut a_send, peer_b_id, StreamType::Command)
        .await
        .expect("write relay hdr");
    a_send
        .write_all(&opaque_request)
        .await
        .expect("write opaque req");
    a_send.finish().expect("finish req");

    let mut got_reply = Vec::new();
    AsyncReadExt::read_to_end(&mut a_recv, &mut got_reply)
        .await
        .expect("read opaque reply");
    assert_eq!(got_reply, opaque_reply);
    b_relay_task.await.expect("B relay task");

    // 6. Hot-reload console: `set max_peers` + `rebind 0` (new ephemeral port without dropping A & B!)
    let (out_max, quit) =
        execute_console_command(ConsoleCommand::SetMaxPeers(8), &hub, server.as_ref()).await;
    assert!(!quit);
    assert!(out_max.contains("8"));
    assert_eq!(hub.config().snapshot().max_peers_per_channel, 8);

    let (out_rebind, quit) =
        execute_console_command(ConsoleCommand::Rebind(0), &hub, server.as_ref()).await;
    assert!(!quit);
    assert!(out_rebind.contains("Rebound"));
    let rebound_addr = server.active_addr();
    assert_ne!(rebound_addr.port(), initial_addr.port());

    // Existing Peer A -> Peer B connection MUST still work seamlessly after rebind!
    let conn_b_after = conn_b.clone();
    let b_after_task = tokio::spawn(async move {
        let mut recv = conn_b_after
            .accept_uni()
            .await
            .expect("B accept uni after rebind");
        let (from_peer, st) = read_relay_header(&mut recv).await.expect("uni hdr");
        assert_eq!(from_peer, peer_a_id);
        assert_eq!(st, StreamType::FileTransfer);
        let mut payload = Vec::new();
        AsyncReadExt::read_to_end(&mut recv, &mut payload)
            .await
            .expect("uni payload");
        assert_eq!(payload, b"STILL_ALIVE_AFTER_REBIND");
    });

    let mut a_uni = conn_a.open_uni().await.expect("A open uni after rebind");
    write_relay_header(&mut a_uni, peer_b_id, StreamType::FileTransfer)
        .await
        .expect("write uni hdr");
    a_uni
        .write_all(b"STILL_ALIVE_AFTER_REBIND")
        .await
        .expect("write uni payload");
    a_uni.finish().expect("finish uni");
    b_after_task.await.expect("B uni after rebind");

    // New Peer D connects cleanly on the NEW rebound port
    let conn_d = client_ep
        .connect(rebound_addr, "localhost")
        .expect("connect D on rebound port")
        .await
        .expect("handshake D on rebound port");
    let (mut ctrl_d_send, mut ctrl_d_recv, _) = open_control_and_read_caps(&conn_d).await;
    write_control_frame(
        &mut ctrl_d_send,
        &ControlMsg::AuthRequest {
            token: None,
            hub_password: None,
        },
    )
    .await
    .expect("send auth D");
    assert!(matches!(
        read_control_frame(&mut ctrl_d_recv).await.expect("auth D"),
        Some(ControlMsg::AuthResponse {
            authenticated: true,
            ..
        })
    ));

    // Hot-reload `set rate_limit` updates live TokenBucketRateLimiter
    let (rl_out, quit) = execute_console_command(
        ConsoleCommand::SetRateLimit {
            capacity: 80.0,
            refill_per_sec: 15.0,
        },
        &hub,
        server.as_ref(),
    )
    .await;
    assert!(!quit);
    assert!(rl_out.contains("80"));
    assert_eq!(hub.rate_limiter().current_limits(), (80.0, 15.0));

    // Console `status` reflects active bind, rate-limit, and channels
    let (status_text, _) =
        execute_console_command(ConsoleCommand::Status, &hub, server.as_ref()).await;
    assert!(status_text.contains(&rebound_addr.to_string()));
    assert!(status_text.contains(&channel_id));
    assert!(status_text.contains("capacity=80"));

    // 7. Peer B disconnects -> Peer A immediately receives PeerDisconnected on Stream 0
    conn_b.close(0u32.into(), b"peer b leaving");
    let disconnect_msg = tokio::time::timeout(
        Duration::from_secs(3),
        read_control_frame(&mut ctrl_a_recv),
    )
    .await
    .expect("timely PeerDisconnected")
    .expect("read PeerDisconnected");

    match disconnect_msg {
        Some(ControlMsg::PeerDisconnected { peer_id, .. }) => {
            assert_eq!(peer_id, peer_b_id.as_u32());
        }
        other => panic!("expected PeerDisconnected for B, got {other:?}"),
    }

    conn_a.close(0u32.into(), b"done");
    conn_d.close(0u32.into(), b"done");
    server.shutdown();
}

#[tokio::test]
async fn dual_layer_hub_password_and_host_token_enforcement() {
    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let mut ov_dual = HubCliOverrides::default();
    ov_dual.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov_dual.bind_port = Some(0);
    ov_dual.require_host_auth = Some(true);
    ov_dual.host_master_token = Some("MasterHostToken#99".to_string());
    ov_dual.require_hub_auth = Some(true);
    ov_dual.hub_password = Some("HubGatePass#77".to_string());
    ov_dual.rate_limit_capacity = Some(60.0);
    ov_dual.rate_limit_refill_per_sec = Some(20.0);
    let cfg = HubConfig::from_layers(None, ov_dual, hasher.as_ref()).expect("dual-layer config");

    let limiter = Arc::new(TokenBucketRateLimiter::new(
        RateLimiterConfig::from_hub_config(&cfg),
    ));
    let hub = Arc::new(HubService::new(SharedHubConfig::new(cfg), hasher, limiter));
    let server = QuicHubServer::bind(
        Arc::clone(&hub),
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
    )
    .expect("bind dual-auth hub");

    let client_ep = build_test_client_endpoint(&server.cert_info().cert_der);
    let addr = server.active_addr();

    // 1. Unauthenticated Host trying to create channel -> AuthFailed (hub_password required)
    let conn1 = client_ep
        .connect(addr, "localhost")
        .expect("c1")
        .await
        .expect("h1");
    let (mut s1, mut r1, _) = open_control_and_read_caps(&conn1).await;
    write_control_frame(
        &mut s1,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("send create without auth");
    assert!(matches!(
        read_control_frame(&mut r1).await.expect("resp1"),
        Some(ControlMsg::Error {
            code: ErrorCode::AuthFailed,
            ..
        })
    ));

    // 2. Host authenticates with BOTH valid hub_password AND valid host_master_token -> succeeds
    write_control_frame(
        &mut s1,
        &ControlMsg::AuthRequest {
            token: Some("MasterHostToken#99".to_string()),
            hub_password: Some("HubGatePass#77".to_string()),
        },
    )
    .await
    .expect("send dual auth");
    assert!(matches!(
        read_control_frame(&mut r1).await.expect("auth1"),
        Some(ControlMsg::AuthResponse {
            authenticated: true,
            ..
        })
    ));
    write_control_frame(
        &mut s1,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("send create after dual auth");
    let channel_id = match read_control_frame(&mut r1).await.expect("created") {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("expected ChannelCreated, got {other:?}"),
    };

    // 3. Node without hub_password cannot join -> AuthFailed
    let conn2 = client_ep
        .connect(addr, "localhost")
        .expect("c2")
        .await
        .expect("h2");
    let (mut s2, mut r2, _) = open_control_and_read_caps(&conn2).await;
    write_control_frame(
        &mut s2,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("node join without hub_password");
    assert!(matches!(
        read_control_frame(&mut r2).await.expect("node err"),
        Some(ControlMsg::Error {
            code: ErrorCode::AuthFailed,
            ..
        })
    ));

    // 4. Node authenticates with ONLY hub_password (no Host master token) -> joins channel cleanly!
    write_control_frame(
        &mut s2,
        &ControlMsg::AuthRequest {
            token: None,
            hub_password: Some("HubGatePass#77".to_string()),
        },
    )
    .await
    .expect("node hub_password auth");
    assert!(matches!(
        read_control_frame(&mut r2).await.expect("node auth ok"),
        Some(ControlMsg::AuthResponse {
            authenticated: true,
            ..
        })
    ));
    write_control_frame(
        &mut s2,
        &ControlMsg::JoinChannel {
            channel_id,
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("node join after hub_password");
    assert!(matches!(
        read_control_frame(&mut r2).await.expect("node joined"),
        Some(ControlMsg::PeerJoined { .. })
    ));

    conn1.close(0u32.into(), b"done");
    conn2.close(0u32.into(), b"done");
    server.shutdown();
}

#[tokio::test]
async fn zero_trust_blind_nickname_canary_has_zero_hub_leakage_vs_hub_visible() {
    // Part A: `blind` mode (default) MUST discard any canary nickname and leave zero trace in Hub status/events.
    let (hub_blind, srv_blind) = build_fast_test_hub(4);
    let ep_blind = build_test_client_endpoint(&srv_blind.cert_info().cert_der);
    let addr_blind = srv_blind.active_addr();

    let host_conn = ep_blind
        .connect(addr_blind, "localhost")
        .expect("host")
        .await
        .expect("host hs");
    let (mut hs, mut hr, cap) = open_control_and_read_caps(&host_conn).await;
    assert_eq!(cap, NicknamePolicy::Blind);

    write_control_frame(
        &mut hs,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create");
    let ch_id = match read_control_frame(&mut hr).await.expect("created") {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("unexpected: {other:?}"),
    };

    let node_conn = ep_blind
        .connect(addr_blind, "localhost")
        .expect("node")
        .await
        .expect("node hs");
    let (mut ns, mut nr, node_cap) = open_control_and_read_caps(&node_conn).await;
    assert_eq!(node_cap, NicknamePolicy::Blind);

    // Even if a rogue client sends a canary nickname under `blind`, Hub discards it!
    let canary = "ORBX_BLIND_CANARY_NICK_8842";
    write_control_frame(
        &mut ns,
        &ControlMsg::JoinChannel {
            channel_id: ch_id.clone(),
            password: None,
            role: PeerRole::Node,
            nickname: Some(canary.to_string()),
        },
    )
    .await
    .expect("join");

    // Check PeerJoined frames on both Node and Host have nickname == None
    for _ in 0..2 {
        match read_control_frame(&mut nr).await.expect("nr") {
            Some(ControlMsg::PeerJoined { nickname, .. }) => assert_eq!(nickname, None),
            other => panic!("expected PeerJoined, got {other:?}"),
        }
    }
    match read_control_frame(&mut hr).await.expect("hr") {
        Some(ControlMsg::PeerJoined { nickname, .. }) => assert_eq!(nickname, None),
        other => panic!("expected PeerJoined on host, got {other:?}"),
    }

    // Hub status snapshot & formatted console output MUST NOT contain canary anywhere!
    let snap = hub_blind.status_snapshot(addr_blind);
    assert!(!format!("{snap:?}").contains(canary));
    let (status_out, _) =
        execute_console_command(ConsoleCommand::Status, &hub_blind, srv_blind.as_ref()).await;
    assert!(!status_out.contains(canary));
    assert!(status_out.contains("Nickname Pol: blind"));

    host_conn.close(0u32.into(), b"done");
    node_conn.close(0u32.into(), b"done");
    srv_blind.shutdown();

    // Part B: `hub_visible` mode advertises `HubVisible` and surfaces nickname in `status` + `PeerJoined`.
    let (hub_vis, srv_vis) = build_fast_test_hub_with_config(HubConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        bind_port: 0,
        max_total_connections: 16,
        max_peers_per_channel: 4,
        require_host_auth: false,
        require_hub_auth: false,
        local_open: true,
        nickname_policy: NicknamePolicy::HubVisible,
        ..HubConfig::default()
    });
    let ep_vis = build_test_client_endpoint(&srv_vis.cert_info().cert_der);
    let addr_vis = srv_vis.active_addr();

    let h_conn = ep_vis
        .connect(addr_vis, "localhost")
        .expect("hv")
        .await
        .expect("hv hs");
    let (mut hvs, mut hvr, cap_v) = open_control_and_read_caps(&h_conn).await;
    assert_eq!(cap_v, NicknamePolicy::HubVisible);
    write_control_frame(
        &mut hvs,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create");
    let vis_ch = match read_control_frame(&mut hvr).await.expect("created") {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("unexpected: {other:?}"),
    };

    let n_conn = ep_vis
        .connect(addr_vis, "localhost")
        .expect("nv")
        .await
        .expect("nv hs");
    let (mut nvs, mut nvr, _) = open_control_and_read_caps(&n_conn).await;
    write_control_frame(
        &mut nvs,
        &ControlMsg::JoinChannel {
            channel_id: vis_ch,
            password: None,
            role: PeerRole::Node,
            nickname: Some("it-workstation-07".to_string()),
        },
    )
    .await
    .expect("join vis");

    let _ = read_control_frame(&mut nvr).await;
    let _ = read_control_frame(&mut nvr).await;
    match read_control_frame(&mut hvr).await.expect("hvr") {
        Some(ControlMsg::PeerJoined { nickname, .. }) => {
            assert_eq!(nickname.as_deref(), Some("it-workstation-07"));
        }
        other => panic!("expected PeerJoined with nickname, got {other:?}"),
    }

    let (vis_status, _) =
        execute_console_command(ConsoleCommand::Status, &hub_vis, srv_vis.as_ref()).await;
    assert!(vis_status.contains("Nickname Pol: hub_visible"));
    assert!(vis_status.contains("it-workstation-07"));

    h_conn.close(0u32.into(), b"done");
    n_conn.close(0u32.into(), b"done");
    srv_vis.shutdown();
}

#[tokio::test]
async fn live_admin_commands_kick_close_channel_ban_unban_max_conns_and_reload() {
    let tmp = unique_temp_dir("live_admin");
    let yaml_path = tmp.join("orbin.yaml");
    std::fs::write(
        &yaml_path,
        r#"
bind_ip: "127.0.0.1"
bind_port: 0
max_total_connections: 16
max_peers_per_channel: 4
local_open: true
nickname_policy: blind
rate_limit_capacity: 100.0
rate_limit_refill_per_sec: 50.0
"#,
    )
    .expect("write initial orbin.yaml");

    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let file_cfg = HubFileConfig::load_from_path(&yaml_path).expect("load yaml");
    let mut ov_admin = HubCliOverrides::default();
    ov_admin.config_path = Some(yaml_path.clone());
    let hub_cfg = HubConfig::from_layers(Some(file_cfg), ov_admin, hasher.as_ref()).expect("build cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::new(
        RateLimiterConfig::from_hub_config(&hub_cfg),
    ));
    let hub = Arc::new(HubService::new(
        SharedHubConfig::new(hub_cfg),
        hasher,
        limiter,
    ));
    let server = QuicHubServer::bind(
        Arc::clone(&hub),
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
    )
    .expect("bind");
    let ep = build_test_client_endpoint(&server.cert_info().cert_der);
    let addr = server.active_addr();

    // Connect Host + Node1 + Node2 into Channel 1
    let c_host = ep.connect(addr, "localhost").expect("h").await.expect("hs");
    let (mut hs, mut hr, _) = open_control_and_read_caps(&c_host).await;
    write_control_frame(
        &mut hs,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create");
    let ch1 = match read_control_frame(&mut hr).await.expect("created") {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("unexpected {other:?}"),
    };

    let c_n1 = ep.connect(addr, "localhost").expect("n1").await.expect("hs");
    let (mut n1s, mut n1r, _) = open_control_and_read_caps(&c_n1).await;
    write_control_frame(
        &mut n1s,
        &ControlMsg::JoinChannel {
            channel_id: ch1.clone(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("join n1");
    let _ = read_control_frame(&mut n1r).await;
    let _ = read_control_frame(&mut n1r).await;
    let n1_id = match read_control_frame(&mut hr).await.expect("hr n1") {
        Some(ControlMsg::PeerJoined { peer_id, .. }) => peer_id,
        other => panic!("unexpected {other:?}"),
    };

    // 1. `kick <n1_id>` immediately drops Node1 and notifies Host without harming Host
    let (kick_out, _) =
        execute_console_command(ConsoleCommand::Kick(n1_id), &hub, server.as_ref()).await;
    assert!(kick_out.contains(&format!("#{n1_id}")));

    let disc = tokio::time::timeout(Duration::from_secs(2), read_control_frame(&mut hr))
        .await
        .expect("host gets PeerDisconnected after kick")
        .expect("read frame");
    assert!(matches!(
        disc,
        Some(ControlMsg::PeerDisconnected { peer_id, .. }) if peer_id == n1_id
    ));
    // Node1's QUIC connection must be closed
    assert!(
        tokio::time::timeout(Duration::from_secs(2), c_n1.closed())
            .await
            .is_ok()
    );

    // 2. `set max_connections 2` updates ArcSwap lock-free
    let (mc_out, _) = execute_console_command(
        ConsoleCommand::SetMaxConnections(2),
        &hub,
        server.as_ref(),
    )
    .await;
    assert!(mc_out.contains("2"));
    assert_eq!(hub.config().snapshot().max_total_connections, 2);

    // 3. `ban <ip>` / `unban <ip>` live manual blocklist
    let test_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let (ban_out, _) =
        execute_console_command(ConsoleCommand::Ban(test_ip), &hub, server.as_ref()).await;
    assert!(ban_out.contains("Banned"));
    assert_eq!(
        hub.rate_limiter().check_connection(test_ip),
        RateLimitDecision::Drop
    );

    let (unban_out, _) =
        execute_console_command(ConsoleCommand::Unban(test_ip), &hub, server.as_ref()).await;
    assert!(unban_out.contains("Unbanned"));
    assert_eq!(
        hub.rate_limiter().check_connection(test_ip),
        RateLimitDecision::Allow
    );

    // 4. `reload` updates config live from disk WITHOUT dropping active Host connection!
    std::fs::write(
        &yaml_path,
        r#"
bind_ip: "127.0.0.1"
bind_port: 9999
max_total_connections: 64
max_peers_per_channel: 12
local_open: true
nickname_policy: hub_visible
rate_limit_capacity: 75.0
rate_limit_refill_per_sec: 15.0
"#,
    )
    .expect("rewrite orbin.yaml");

    let (reload_out, _) =
        execute_console_command(ConsoleCommand::Reload, &hub, server.as_ref()).await;
    assert!(reload_out.contains("Reloaded"));
    let updated = hub.config().snapshot();
    assert_eq!(updated.max_total_connections, 64);
    assert_eq!(updated.max_peers_per_channel, 12);
    assert_eq!(updated.nickname_policy, NicknamePolicy::HubVisible);
    assert_eq!(hub.rate_limiter().current_limits(), (75.0, 15.0));
    // Active Host connection is STILL alive after reload!
    assert!(c_host.close_reason().is_none());

    // 5. `close-channel <ch1>` disconnects Host and removes the channel
    let (close_out, _) = execute_console_command(
        ConsoleCommand::CloseChannel(ch1.clone()),
        &hub,
        server.as_ref(),
    )
    .await;
    assert!(close_out.contains("Closed channel"));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), c_host.closed())
            .await
            .is_ok()
    );
    assert!(hub.status_snapshot(addr).channels.is_empty());

    server.shutdown();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn express_vs_bulk_qos_isolation_under_mixed_load_and_retry() {
    use crate::domain::PressureLevel;

    // Configure Hub with a modest Bulk cap (4 Mbps = 500 KiB/s) so parallel 1 MiB Bulk transfers
    // take > 2 seconds while Express streams (< 256 KiB) must stay unthrottled and fast.
    let cfg = HubConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        bind_port: 0,
        max_total_connections: 32,
        max_peers_per_channel: 8,
        require_host_auth: false,
        host_master_token: None,
        auto_generated_master_token: false,
        require_hub_auth: false,
        hub_password_hash: None,
        local_open: true,
        bulk_cap_mbps: Some(4.0),
        ..HubConfig::default()
    };
    let (hub, server) = build_fast_test_hub_with_config(cfg);
    let addr = server.active_addr();
    let client_ep = build_test_client_endpoint(&server.cert_info().cert_der);

    // Connect Host (Peer A) and Node (Peer B)
    let c_host = client_ep
        .connect(addr, "localhost")
        .expect("connect host")
        .await
        .expect("handshake host");
    let (mut hs, mut hr, _) = open_control_and_read_caps(&c_host).await;
    write_control_frame(
        &mut hs,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create channel");
    let (channel_id, _host_id) = match read_control_frame(&mut hr).await.expect("created") {
        Some(ControlMsg::ChannelCreated {
            channel_id,
            peer_id,
            ..
        }) => (channel_id, PeerId::new(peer_id)),
        other => panic!("expected ChannelCreated, got {other:?}"),
    };

    // Enable Yellow pressure briefly to verify stateless QUIC Retry works seamlessly for a real peer!
    hub.pressure().set_forced_min_level(PressureLevel::Yellow);
    let c_node = client_ep
        .connect(addr, "localhost")
        .expect("connect node under retry")
        .await
        .expect("handshake node after stateless retry");
    hub.pressure().set_forced_min_level(PressureLevel::Green);

    let (mut ns, mut nr, _) = open_control_and_read_caps(&c_node).await;
    write_control_frame(
        &mut ns,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("join node");
    // Host receives PeerJoined notification for the newly joined Node.
    let node_id = match read_control_frame(&mut hr).await.expect("host sees node join") {
        Some(ControlMsg::PeerJoined {
            peer_id,
            role: PeerRole::Node,
            ..
        }) => PeerId::new(peer_id),
        other => panic!("expected PeerJoined(Node) on host ctrl stream, got {other:?}"),
    };
    let _ = read_control_frame(&mut nr).await;

    // Node acceptor echoes small Express streams immediately and hashes large Bulk streams.
    let node_conn = c_node.clone();
    let node_loop = tokio::spawn(async move {
        while let Ok((mut send, mut recv)) = node_conn.accept_bi().await {
            tokio::spawn(async move {
                let Ok((_src, stream_type)) = read_relay_header(&mut recv).await else {
                    return;
                };
                match stream_type {
                    StreamType::Command => {
                        let mut data = Vec::new();
                        if recv.read_to_end(64 * 1024).await.map(|v| data = v).is_ok() {
                            let _ = send.write_all(&data).await;
                            let _ = send.finish();
                        }
                    }
                    StreamType::FileTransfer => {
                        let mut hasher = crypto::StreamingHasher::new();
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            match recv.read(&mut buf).await {
                                Ok(Some(n)) => hasher.update(&buf[..n]),
                                Ok(None) => break,
                                Err(_) => return,
                            }
                        }
                        let digest = hasher.finalize();
                        let _ = send.write_all(digest.as_bytes()).await;
                        let _ = send.finish();
                    }
                    _ => {}
                }
            });
        }
    });

    // Launch 2 parallel 768 KiB Bulk uploads (total 1.5 MiB -> crosses 256 KiB threshold into Bulk cap)
    let bulk_payload = Arc::new(vec![0x5Au8; 768 * 1024]);
    let expected_digest = *crypto::hash_bytes(&bulk_payload).as_bytes();
    let bulk_start = std::time::Instant::now();
    let mut bulk_tasks = Vec::new();
    for _ in 0..2 {
        let conn = c_host.clone();
        let data = Arc::clone(&bulk_payload);
        bulk_tasks.push(tokio::spawn(async move {
            let (mut send, mut recv) = conn.open_bi().await.expect("open bulk bi");
            write_relay_header(&mut send, node_id, StreamType::FileTransfer)
                .await
                .expect("write bulk hdr");
            send.write_all(&data).await.expect("write bulk payload");
            send.finish().expect("finish bulk");
            let mut ack = [0u8; 32];
            recv.read_exact(&mut ack).await.expect("read bulk digest");
            assert_eq!(ack, expected_digest);
        }));
    }

    // Give Bulk streams a short head start so they cross 256 KiB and engage Bulk pacing.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Fire 10 Express command streams concurrently while Bulk streams are actively throttled.
    let express_start = std::time::Instant::now();
    let mut express_tasks = Vec::new();
    for i in 0..10u32 {
        let conn = c_host.clone();
        express_tasks.push(tokio::spawn(async move {
            let (mut send, mut recv) = conn.open_bi().await.expect("open express bi");
            write_relay_header(&mut send, node_id, StreamType::Command)
                .await
                .expect("write express hdr");
            let msg = format!("express-ping-{i:02}");
            send.write_all(msg.as_bytes())
                .await
                .expect("write express payload");
            send.finish().expect("finish express");
            let echoed = recv
                .read_to_end(4096)
                .await
                .expect("read express echo");
            assert_eq!(echoed, msg.as_bytes());
        }));
    }
    for t in express_tasks {
        t.await.expect("express task ok");
    }
    let express_elapsed = express_start.elapsed();

    for t in bulk_tasks {
        t.await.expect("bulk task ok");
    }
    let bulk_elapsed = bulk_start.elapsed();

    // Express burst must finish significantly faster than capped Bulk transfers with 0 drops.
    assert!(
        express_elapsed < Duration::from_secs(2),
        "express burst should remain responsive (took {express_elapsed:?})"
    );
    assert!(
        bulk_elapsed > Duration::from_millis(700),
        "bulk cap (4 Mbps) should pace 1.5 MiB bulk transfers (took {bulk_elapsed:?})"
    );
    assert!(
        express_elapsed < bulk_elapsed,
        "express ({express_elapsed:?}) must outpace capped bulk ({bulk_elapsed:?})"
    );

    node_loop.abort();
    server.shutdown();
}

#[tokio::test]
async fn fast_sender_to_slow_receiver_backpressure_completes_intact() {
    let (_hub, server) = build_fast_test_hub(4);
    let addr = server.active_addr();
    let client_ep = build_test_client_endpoint(&server.cert_info().cert_der);

    let c_sender = client_ep
        .connect(addr, "localhost")
        .expect("connect sender")
        .await
        .expect("handshake sender");
    let (mut ss, mut sr, _) = open_control_and_read_caps(&c_sender).await;
    write_control_frame(
        &mut ss,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create");
    let channel_id = match read_control_frame(&mut sr).await.expect("created") {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("expected ChannelCreated, got {other:?}"),
    };

    let c_slow = client_ep
        .connect(addr, "localhost")
        .expect("connect slow")
        .await
        .expect("handshake slow");
    let (mut rs, mut rr, _) = open_control_and_read_caps(&c_slow).await;
    write_control_frame(
        &mut rs,
        &ControlMsg::JoinChannel {
            channel_id,
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("join");
    let slow_id = match read_control_frame(&mut sr).await.expect("sender sees slow join") {
        Some(ControlMsg::PeerJoined {
            peer_id,
            role: PeerRole::Node,
            ..
        }) => PeerId::new(peer_id),
        other => panic!("expected PeerJoined(Node) on sender ctrl stream, got {other:?}"),
    };
    let _ = read_control_frame(&mut rr).await;

    // Payload is 2.5 MiB (> 1 MiB stream_receive_window), forcing real QUIC backpressure through Hub.
    let payload: Vec<u8> = (0..(2_560 * 1024usize))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let expected_hash = *crypto::hash_bytes(&payload).as_bytes();

    let slow_conn = c_slow.clone();
    let slow_reader = tokio::spawn(async move {
        let (mut send, mut recv) = slow_conn.accept_bi().await.expect("accept slow bi");
        let (_src, st) = read_relay_header(&mut recv).await.expect("hdr");
        assert_eq!(st, StreamType::FileTransfer);

        let mut hasher = crypto::StreamingHasher::new();
        let mut received = 0usize;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match recv.read(&mut buf).await.expect("slow read") {
                Some(n) => {
                    hasher.update(&buf[..n]);
                    received += n;
                    // Deliberately throttle reader to exert QUIC flow-control backpressure on Hub
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
                None => break,
            }
        }
        let digest = hasher.finalize();
        send.write_all(digest.as_bytes()).await.expect("ack hash");
        send.finish().expect("finish ack");
        received
    });

    let (mut tx, mut rx) = c_sender.open_bi().await.expect("open sender bi");
    write_relay_header(&mut tx, slow_id, StreamType::FileTransfer)
        .await
        .expect("hdr");
    tx.write_all(&payload).await.expect("fast write 2.5 MiB");
    tx.finish().expect("finish sender");

    let mut actual_hash = [0u8; 32];
    rx.read_exact(&mut actual_hash).await.expect("read hash");
    let received_len = slow_reader.await.expect("slow reader done");
    assert_eq!(received_len, payload.len());
    assert_eq!(actual_hash, expected_hash);

    server.shutdown();
}

#[tokio::test]
async fn argon2id_kdf_semaphore_shields_against_flood_without_blocking_active_peers() {
    use crypto::PasswordHasherPort;

    struct SlowMockHasher;
    impl PasswordHasherPort for SlowMockHasher {
        fn hash_password(&self, password: &str) -> Result<String, crypto::CryptoError> {
            Ok(format!("$argon2id$v=19$m=8192,t=1,p=1$salt${password}"))
        }
        fn verify_password(
            &self,
            password: &str,
            phc_hash: &str,
        ) -> Result<bool, crypto::CryptoError> {
            std::thread::sleep(Duration::from_millis(260));
            Ok(phc_hash.ends_with(&format!("${password}")))
        }
    }

    let hasher = Arc::new(SlowMockHasher);
    let mut ov_shield = HubCliOverrides::default();
    ov_shield.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov_shield.bind_port = Some(0);
    ov_shield.require_host_auth = Some(false);
    ov_shield.require_hub_auth = Some(true);
    ov_shield.hub_password = Some("ShieldPass#2026".to_string());
    ov_shield.max_concurrent_kdf = Some(1);
    let hub_cfg =
        HubConfig::from_layers(None, ov_shield, hasher.as_ref()).expect("build shielded config");

    let limiter = Arc::new(TokenBucketRateLimiter::new(RateLimiterConfig {
        capacity: 200.0,
        refill_per_sec: 100.0,
        max_auth_strikes: 20,
        base_delay: Duration::from_millis(5),
        ban_duration: Duration::from_secs(5),
        max_tracked_ips: 1024,
    }));
    let hub = Arc::new(
        HubService::new(SharedHubConfig::new(hub_cfg), hasher, limiter)
            .with_kdf_acquire_timeout(Duration::from_millis(80)),
    );

    struct NoopSink;
    impl crate::ports::PeerControlSink for NoopSink {
        fn send_control(&self, _msg: ControlMsg) {}
    }
    let sink: Arc<dyn crate::ports::PeerControlSink> = Arc::new(NoopSink);

    // 1. Authenticate one active peer first and create a channel so we can verify it stays unblocked.
    let active_peer = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), Arc::clone(&sink))
        .expect("reg active");
    let (auth_reply, _) = hub
        .handle_control_msg(
            active_peer,
            ControlMsg::AuthRequest {
                token: None,
                hub_password: Some("ShieldPass#2026".to_string()),
            },
        )
        .await;
    assert!(matches!(
        auth_reply,
        Some(ControlMsg::AuthResponse {
            authenticated: true,
            ..
        })
    ));
    let (ch_reply, _) = hub
        .handle_control_msg(
            active_peer,
            ControlMsg::CreateChannel {
                password: None,
                max_peers: 4,
                chunk_size: 65_536,
            },
        )
        .await;
    assert!(matches!(ch_reply, Some(ControlMsg::ChannelCreated { .. })));

    // 2. Flood 6 concurrent Argon2id auth requests while max_concurrent_kdf = 1 and timeout = 80ms.
    let mut flood_tasks = Vec::new();
    for i in 2..8u8 {
        let p = hub
            .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), Arc::clone(&sink))
            .expect("reg attacker");
        let h = Arc::clone(&hub);
        flood_tasks.push(tokio::spawn(async move {
            h.handle_control_msg(
                p,
                ControlMsg::AuthRequest {
                    token: None,
                    hub_password: Some("ShieldPass#2026".to_string()),
                },
            )
            .await
        }));
    }

    // 3. While the KDF queue is saturated, an active peer's non-KDF query returns immediately (< 50ms).
    tokio::time::sleep(Duration::from_millis(20)).await;
    let t0 = std::time::Instant::now();
    let snap = hub.status_snapshot(SocketAddr::from(([127, 0, 0, 1], 4433)));
    assert_eq!(snap.max_concurrent_kdf, 1);
    assert!(
        t0.elapsed() < Duration::from_millis(50),
        "active hub operations must not stall during KDF flood"
    );

    let mut authed_count = 0usize;
    let mut busy_count = 0usize;
    for task in flood_tasks {
        let (reply, _) = task.await.expect("flood task");
        match reply {
            Some(ControlMsg::AuthResponse {
                authenticated: true,
                ..
            }) => authed_count += 1,
            Some(ControlMsg::Error {
                code: ErrorCode::ServerBusy,
                ..
            }) => busy_count += 1,
            other => panic!("unexpected flood reply: {other:?}"),
        }
    }

    assert_eq!(authed_count, 1, "exactly 1 permit should succeed within 80ms");
    assert_eq!(
        busy_count, 5,
        "remaining 5 concurrent KDF requests must be cleanly rejected with ServerBusy"
    );
}

#[tokio::test]
async fn idle_eviction_and_server_capabilities_policy_advertisement() {
    // Part A: Explicit idle_session_timeout_secs advertised in ServerCapabilities & enforced.
    let cfg_timeout = HubConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        bind_port: 0,
        max_total_connections: 8,
        max_peers_per_channel: 4,
        require_host_auth: false,
        host_master_token: None,
        auto_generated_master_token: false,
        require_hub_auth: false,
        hub_password_hash: None,
        local_open: true,
        idle_session_timeout_secs: Some(1),
        evict_idle_under_pressure: true,
        ..HubConfig::default()
    };
    let (hub_a, server_a) = build_fast_test_hub_with_config(cfg_timeout);
    let addr_a = server_a.active_addr();
    let ep_a = build_test_client_endpoint(&server_a.cert_info().cert_der);

    let conn_idle = ep_a
        .connect(addr_a, "localhost")
        .expect("connect idle")
        .await
        .expect("hs idle");
    let mut cap_recv = conn_idle.accept_uni().await.expect("caps uni");
    let caps = read_control_frame(&mut cap_recv)
        .await
        .expect("read caps");
    assert_eq!(
        caps,
        Some(ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::Blind,
            idle_session_timeout_secs: Some(1),
            evict_idle_under_pressure: true,
        })
    );
    let (_cs_idle, _cr_idle) = conn_idle.open_bi().await.expect("open ctrl");

    // Wait > 1.2s so hard idle_session_timeout_secs=1 evicts the silent connection automatically.
    let closed_reason = tokio::time::timeout(Duration::from_secs(4), conn_idle.closed())
        .await
        .expect("idle peer must be evicted by sweeper");
    assert!(
        closed_reason.to_string().contains("IdleEvicted"),
        "QUIC close reason must clearly advertise IdleEvicted, got: {closed_reason}"
    );
    let snap_a = hub_a.status_snapshot(addr_a);
    assert!(snap_a.evicted_idle_connections >= 1);
    assert_eq!(snap_a.idle_session_timeout_secs, Some(1));
    assert!(snap_a.evict_idle_under_pressure);
    server_a.shutdown();

    // Part B: Critical pressure eviction (`max_total_connections = 2`, 2/2 = 100% -> Red)
    // evicts ONLY the oldest idle peer while keeping the active peer alive!
    let cfg_pressure = HubConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        bind_port: 0,
        max_total_connections: 2,
        max_peers_per_channel: 4,
        require_host_auth: false,
        host_master_token: None,
        auto_generated_master_token: false,
        require_hub_auth: false,
        hub_password_hash: None,
        local_open: true,
        idle_session_timeout_secs: None,
        evict_idle_under_pressure: true,
        ..HubConfig::default()
    };
    let shared_cfg = SharedHubConfig::new(cfg_pressure);
    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let limiter = Arc::new(TokenBucketRateLimiter::with_defaults());
    let hub_b = Arc::new(
        HubService::new(shared_cfg, hasher, limiter)
            .with_pressure_evict_min_idle(Duration::from_millis(120)),
    );
    let server_b = QuicHubServer::bind(
        Arc::clone(&hub_b),
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
    )
    .expect("bind hub_b");
    let addr_b = server_b.active_addr();
    let ep_b = build_test_client_endpoint(&server_b.cert_info().cert_der);

    let conn_old = ep_b
        .connect(addr_b, "localhost")
        .expect("connect old")
        .await
        .expect("hs old");
    let (mut old_s, mut old_r, _) = open_control_and_read_caps(&conn_old).await;
    write_control_frame(
        &mut old_s,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create");
    let old_peer_id = match read_control_frame(&mut old_r).await.expect("created") {
        Some(ControlMsg::ChannelCreated { peer_id, .. }) => PeerId::new(peer_id),
        other => panic!("expected ChannelCreated, got {other:?}"),
    };

    // Wait 180ms so Peer 1 becomes older than pressure_evict_min_idle (120ms)
    tokio::time::sleep(Duration::from_millis(180)).await;

    // Connect Peer 2 (active right now) -> hits 2/2 = 100% capacity -> critical Red pressure!
    let conn_active = ep_b
        .connect(addr_b, "localhost")
        .expect("connect active")
        .await
        .expect("hs active");
    let (_act_s, _act_r, _) = open_control_and_read_caps(&conn_active).await;

    // Sweep explicitly (or background sweeper): must evict old_peer_id while preserving conn_active.
    let evicted = hub_b.sweep_idle_peers(server_b.as_ref());
    if evicted.is_empty() {
        // Background 1s sweeper may have already evicted old_peer_id during connect
        let reason = tokio::time::timeout(Duration::from_secs(2), conn_old.closed())
            .await
            .expect("oldest idle peer closed");
        assert!(reason.to_string().contains("IdleEvicted"));
    } else {
        assert_eq!(evicted, vec![old_peer_id]);
        let reason = tokio::time::timeout(Duration::from_secs(2), conn_old.closed())
            .await
            .expect("oldest idle peer closed");
        assert!(reason.to_string().contains("IdleEvicted"));
    }

    assert!(
        conn_active.close_reason().is_none(),
        "active peer must NOT be evicted under pressure"
    );
    let snap_b = hub_b.status_snapshot(addr_b);
    assert_eq!(snap_b.active_connections, 1);
    assert_eq!(snap_b.evicted_idle_connections, 1);

    let (status_txt, _) =
        execute_console_command(ConsoleCommand::Status, &hub_b, server_b.as_ref()).await;
    assert!(status_txt.contains("Pressure    :"));
    assert!(status_txt.contains("evicted_idle=1"));
    assert!(status_txt.contains("evict_under_pressure=true"));

    server_b.shutdown();
}

#[tokio::test]
async fn anti_oracle_uniform_errors_dummy_kdf_and_password_strength() {
    use crate::application::hub_service::INVALID_CREDENTIALS_MSG;
    use crypto::PasswordHasherPort;

    // 1. Password strength enforcement on Hub config (`hub_password < 12` rejected)
    let fast_hasher = Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    });
    let mut weak_hub_ov = HubCliOverrides::default();
    weak_hub_ov.require_hub_auth = Some(true);
    weak_hub_ov.hub_password = Some("short11char".to_string());
    assert!(
        HubConfig::from_layers(None, weak_hub_ov, &fast_hasher).is_err(),
        "hub_password < 12 chars must be rejected"
    );

    // 2. Slow mock hasher with max_concurrent_kdf = 1 to verify BOTH uniform responses
    //    AND that non-existent channel probes trigger dummy Argon2id through kdf_semaphore!
    struct SlowMockHasher;
    impl PasswordHasherPort for SlowMockHasher {
        fn hash_password(&self, password: &str) -> Result<String, crypto::CryptoError> {
            Ok(format!("$argon2id$v=19$m=8192,t=1,p=1$salt${password}"))
        }
        fn verify_password(
            &self,
            password: &str,
            phc_hash: &str,
        ) -> Result<bool, crypto::CryptoError> {
            std::thread::sleep(Duration::from_millis(200));
            Ok(phc_hash.ends_with(&format!("${password}")))
        }
    }

    let hasher = Arc::new(SlowMockHasher);
    let mut ov = HubCliOverrides::default();
    ov.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov.bind_port = Some(0);
    ov.local_open = true;
    ov.max_concurrent_kdf = Some(1);
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::new(RateLimiterConfig {
        capacity: 500.0,
        refill_per_sec: 100.0,
        max_auth_strikes: 100,
        base_delay: Duration::from_millis(1),
        ban_duration: Duration::from_secs(5),
        max_tracked_ips: 1024,
    }));
    let hub = Arc::new(
        HubService::new(SharedHubConfig::new(cfg), hasher, limiter)
            .with_kdf_acquire_timeout(Duration::from_millis(60)),
    );

    struct NoopSink;
    impl crate::ports::PeerControlSink for NoopSink {
        fn send_control(&self, _msg: ControlMsg) {}
    }
    let sink: Arc<dyn crate::ports::PeerControlSink> = Arc::new(NoopSink);

    let host = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)), Arc::clone(&sink))
        .expect("reg host");

    // Weak channel password (< 12 chars) MUST be rejected on CreateChannel
    let (weak_ch_reply, _) = hub
        .handle_control_msg(
            host,
            ControlMsg::CreateChannel {
                password: Some("weak-pass!".to_string()),
                max_peers: 4,
                chunk_size: 65_536,
            },
        )
        .await;
    assert!(matches!(
        weak_ch_reply,
        Some(ControlMsg::Error {
            code: ErrorCode::InvalidMessage,
            ..
        })
    ));

    // Strong channel password (>= 12 chars) succeeds
    let (ok_ch_reply, _) = hub
        .handle_control_msg(
            host,
            ControlMsg::CreateChannel {
                password: Some("StrongChannelPass#2026".to_string()),
                max_peers: 4,
                chunk_size: 65_536,
            },
        )
        .await;
    let real_channel = match ok_ch_reply {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("expected ChannelCreated, got {other:?}"),
    };

    let probe_peer = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)), Arc::clone(&sink))
        .expect("reg probe");

    // Case A: Non-existent channel -> uniform AuthFailed + "invalid credentials"
    let (err_missing_ch, _) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::JoinChannel {
                channel_id: "ch_nonexistent_999".to_string(),
                password: Some("WrongPassword#2026".to_string()),
                role: PeerRole::Node,
                nickname: None,
            },
        )
        .await;

    // Case B: Existing channel + missing password -> exact same AuthFailed + "invalid credentials"
    let (err_no_pw, _) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::JoinChannel {
                channel_id: real_channel.clone(),
                password: None,
                role: PeerRole::Node,
                nickname: None,
            },
        )
        .await;

    // Case C: Existing channel + wrong password -> exact same AuthFailed + "invalid credentials"
    let (err_wrong_pw, _) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::JoinChannel {
                channel_id: real_channel,
                password: Some("WrongPassword#2026".to_string()),
                role: PeerRole::Node,
                nickname: None,
            },
        )
        .await;

    let expected = Some(ControlMsg::Error {
        code: ErrorCode::AuthFailed,
        msg: INVALID_CREDENTIALS_MSG.to_string(),
    });
    assert_eq!(err_missing_ch, expected);
    assert_eq!(err_no_pw, expected);
    assert_eq!(err_wrong_pw, expected);

    // Flood 4 concurrent joins for NON-EXISTENT channels: dummy KDF must engage kdf_semaphore
    // so excess concurrent fake-channel scans get ServerBusy (proving dummy KDF ran!).
    let mut scan_tasks = Vec::new();
    for i in 10..14u8 {
        let p = hub
            .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 1, i)), Arc::clone(&sink))
            .expect("reg scanner");
        let h = Arc::clone(&hub);
        scan_tasks.push(tokio::spawn(async move {
            h.handle_control_msg(
                p,
                ControlMsg::JoinChannel {
                    channel_id: format!("ch_fake_scan_{i}"),
                    password: Some("GuessPassword#2026".to_string()),
                    role: PeerRole::Node,
                    nickname: None,
                },
            )
            .await
        }));
    }
    let mut busy_hits = 0usize;
    let mut auth_fails = 0usize;
    for t in scan_tasks {
        let (reply, _) = t.await.expect("scan task");
        match reply {
            Some(ControlMsg::Error {
                code: ErrorCode::ServerBusy,
                ..
            }) => busy_hits += 1,
            Some(ControlMsg::Error {
                code: ErrorCode::AuthFailed,
                msg,
            }) => {
                assert_eq!(msg, INVALID_CREDENTIALS_MSG);
                auth_fails += 1;
            }
            other => panic!("unexpected fake-channel scan reply: {other:?}"),
        }
    }
    assert_eq!(auth_fails, 1, "only 1 dummy KDF permit fits within 60ms");
    assert_eq!(
        busy_hits, 3,
        "remaining 3 fake-channel probes must be throttled by kdf_semaphore (dummy KDF active)"
    );
}

// ---------------------------------------------------------------------------
// FAZ 12 — Channel Ownership (`CloseChannel`), Master Grace Period & Mandatory TTL
// ---------------------------------------------------------------------------

#[tokio::test]
async fn close_channel_owner_token_auth_and_immediate_termination() {
    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let mut ov = HubCliOverrides::default();
    ov.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov.bind_port = Some(0);
    ov.local_open = true;
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::new(RateLimiterConfig::from_hub_config(&cfg)));
    let hub = Arc::new(HubService::new(SharedHubConfig::new(cfg), hasher, limiter));
    let server = QuicHubServer::bind(Arc::clone(&hub), vec!["localhost".to_string()]).expect("bind");
    let addr = server.active_addr();

    let ep = build_test_client_endpoint(&server.cert_info().cert_der);

    // Master connects & creates channel via CreateChannelV2
    let conn_master = ep.connect(addr, "localhost").expect("c1").await.expect("hs1");
    let (mut m_send, mut m_recv, _) = open_control_and_read_caps(&conn_master).await;
    write_control_frame(
        &mut m_send,
        &ControlMsg::CreateChannelV2 {
            password: Some("CloseOwnerPass#2026".to_string()),
            max_peers: 4,
            chunk_size: 65_536,
            requested_ttl_secs: Some(1800),
        },
    )
    .await
    .expect("send create v2");

    let (channel_id, owner_token, effective_ttl) = match read_control_frame(&mut m_recv)
        .await
        .expect("read created v2")
    {
        Some(ControlMsg::ChannelCreatedV2 {
            channel_id,
            owner_token,
            effective_ttl_secs,
            ..
        }) => (channel_id, owner_token, effective_ttl_secs),
        other => panic!("expected ChannelCreatedV2, got {other:?}"),
    };
    assert_eq!(effective_ttl, Some(1800));

    // Node joins the channel
    let conn_node = ep.connect(addr, "localhost").expect("c2").await.expect("hs2");
    let (mut n_send, mut n_recv, _) = open_control_and_read_caps(&conn_node).await;
    write_control_frame(
        &mut n_send,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: Some("CloseOwnerPass#2026".to_string()),
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("node join");
    let _ = read_control_frame(&mut n_recv).await.expect("peer1");
    let _ = read_control_frame(&mut n_recv).await.expect("peer2");
    let _ = read_control_frame(&mut m_recv).await.expect("master notified");

    // 1. Unauthorized Node tries CloseChannel with fake owner_token -> uniform AuthFailed (ORBX-06)!
    let mut wrong_token = owner_token;
    wrong_token[0] ^= 0xFF;
    write_control_frame(
        &mut n_send,
        &ControlMsg::CloseChannel {
            channel_id: channel_id.clone(),
            owner_token: wrong_token,
        },
    )
    .await
    .expect("node close attempt");
    match read_control_frame(&mut n_recv).await.expect("read denied") {
        Some(ControlMsg::Error {
            code: ErrorCode::AuthFailed,
            msg,
        }) => {
            assert_eq!(msg, crate::application::hub_service::INVALID_CREDENTIALS_MSG);
        }
        other => panic!("expected anti-oracle AuthFailed for unauthorized CloseChannel, got {other:?}"),
    }
    assert_eq!(hub.status_snapshot(addr).channels.len(), 1);

    // 2. Authorized Master sends CloseChannel with real owner_token -> immediate wipe & Node drop!
    write_control_frame(
        &mut m_send,
        &ControlMsg::CloseChannel {
            channel_id: channel_id.clone(),
            owner_token,
        },
    )
    .await
    .expect("master close");
    match read_control_frame(&mut m_recv).await.expect("read closed") {
        Some(ControlMsg::ChannelClosed {
            channel_id: cid,
            disconnected_peers,
        }) => {
            assert_eq!(cid, channel_id);
            assert_eq!(disconnected_peers, 1);
        }
        other => panic!("expected ChannelClosed, got {other:?}"),
    }

    // Channel + Argon2id hash must be wiped from Hub RAM immediately
    assert!(hub.status_snapshot(addr).channels.is_empty());

    // Node's QUIC connection must close immediately
    let node_close_reason = tokio::time::timeout(Duration::from_secs(2), conn_node.closed())
        .await
        .expect("node dropped immediately on CloseChannel");
    assert!(
        node_close_reason.to_string().contains("channel closed by owner"),
        "unexpected node close reason: {node_close_reason}"
    );

    server.shutdown();
}

#[tokio::test]
async fn master_grace_period_reclaim_expiry_and_zero_peer_rule() {
    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let mut ov = HubCliOverrides::default();
    ov.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov.bind_port = Some(0);
    ov.local_open = true;
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::new(RateLimiterConfig::from_hub_config(&cfg)));
    let hub = Arc::new(
        HubService::new(SharedHubConfig::new(cfg), hasher, limiter)
            .with_master_grace_override(Duration::from_millis(350)),
    );
    let server = QuicHubServer::bind(Arc::clone(&hub), vec!["localhost".to_string()]).expect("bind");
    let addr = server.active_addr();
    let ep = build_test_client_endpoint(&server.cert_info().cert_der);

    // --- Sub-case A: Master drops unexpectedly -> Node survives during grace, then reaped after 350ms ---
    let conn_m1 = ep.connect(addr, "localhost").expect("m1").await.expect("hs");
    let (mut m1_s, mut m1_r, _) = open_control_and_read_caps(&conn_m1).await;
    write_control_frame(
        &mut m1_s,
        &ControlMsg::CreateChannelV2 {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
            requested_ttl_secs: Some(3600),
        },
    )
    .await
    .expect("create A");
    let ch_a = match read_control_frame(&mut m1_r).await.expect("r") {
        Some(ControlMsg::ChannelCreatedV2 { channel_id, .. }) => channel_id,
        other => panic!("expected ChannelCreatedV2, got {other:?}"),
    };

    let conn_n1 = ep.connect(addr, "localhost").expect("n1").await.expect("hs");
    let (mut n1_s, mut n1_r, _) = open_control_and_read_caps(&conn_n1).await;
    write_control_frame(
        &mut n1_s,
        &ControlMsg::JoinChannel {
            channel_id: ch_a.clone(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("join A");
    let _ = read_control_frame(&mut n1_r).await.expect("p1");
    let _ = read_control_frame(&mut n1_r).await.expect("p2");

    // Master crashes / drops without sending CloseChannel
    conn_m1.close(0u32.into(), b"master crashed");
    let _ = tokio::time::timeout(Duration::from_secs(1), read_control_frame(&mut n1_r)).await;

    // 100ms in: channel must still be alive inside grace window
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(hub.status_snapshot(addr).channels.len(), 1);
    assert!(conn_n1.close_reason().is_none());

    // After grace (350ms) + sweeper (200ms): Hub closes channel and disconnects orphaned Node!
    let n1_close = tokio::time::timeout(Duration::from_secs(2), conn_n1.closed())
        .await
        .expect("orphaned node dropped after master grace timeout");
    assert!(
        n1_close.to_string().contains("master grace period expired"),
        "unexpected grace close reason: {n1_close}"
    );
    assert!(hub.status_snapshot(addr).channels.is_empty());

    // --- Sub-case B: Master disconnects, reconnects within grace & reclaims ownership -> survives! ---
    let conn_m2 = ep.connect(addr, "localhost").expect("m2").await.expect("hs");
    let (mut m2_s, mut m2_r, _) = open_control_and_read_caps(&conn_m2).await;
    write_control_frame(
        &mut m2_s,
        &ControlMsg::CreateChannelV2 {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
            requested_ttl_secs: Some(3600),
        },
    )
    .await
    .expect("create B");
    let (ch_b, tok_b) = match read_control_frame(&mut m2_r).await.expect("r") {
        Some(ControlMsg::ChannelCreatedV2 {
            channel_id,
            owner_token,
            ..
        }) => (channel_id, owner_token),
        other => panic!("expected ChannelCreatedV2, got {other:?}"),
    };

    let conn_n2 = ep.connect(addr, "localhost").expect("n2").await.expect("hs");
    let (mut n2_s, mut n2_r, _) = open_control_and_read_caps(&conn_n2).await;
    write_control_frame(
        &mut n2_s,
        &ControlMsg::JoinChannel {
            channel_id: ch_b.clone(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("join B");
    let _ = read_control_frame(&mut n2_r).await.expect("p1");
    let _ = read_control_frame(&mut n2_r).await.expect("p2");

    // Master drops, immediately reconnects & reclaims ownership
    conn_m2.close(0u32.into(), b"transient drop");
    let _ = tokio::time::timeout(Duration::from_secs(1), read_control_frame(&mut n2_r)).await;

    let conn_m2_re = ep.connect(addr, "localhost").expect("m2_re").await.expect("hs");
    let (mut m2r_s, mut m2r_r, _) = open_control_and_read_caps(&conn_m2_re).await;
    write_control_frame(
        &mut m2r_s,
        &ControlMsg::JoinChannel {
            channel_id: ch_b.clone(),
            password: None,
            role: PeerRole::Host,
            nickname: None,
        },
    )
    .await
    .expect("rejoin B");
    let _ = read_control_frame(&mut m2r_r).await.expect("p1");
    let _ = read_control_frame(&mut m2r_r).await.expect("p2");
    write_control_frame(
        &mut m2r_s,
        &ControlMsg::ReclaimChannelOwnership {
            channel_id: ch_b.clone(),
            owner_token: tok_b,
        },
    )
    .await
    .expect("reclaim B");
    match read_control_frame(&mut m2r_r).await.expect("reclaimed") {
        Some(ControlMsg::OwnershipReclaimed { channel_id, .. }) => assert_eq!(channel_id, ch_b),
        other => panic!("expected OwnershipReclaimed, got {other:?}"),
    }

    // Wait well past 350ms grace -> channel & Node remain alive!
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(hub.status_snapshot(addr).channels.len(), 1);
    assert!(conn_n2.close_reason().is_none());

    // --- Sub-case C: 0-Peer Rule -> when last peer disconnects, channel is deleted immediately ---
    conn_m2_re.close(0u32.into(), b"bye");
    conn_n2.close(0u32.into(), b"bye");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !hub.status_snapshot(addr).channels.is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        hub.status_snapshot(addr).channels.is_empty(),
        "0-peer rule must delete channel immediately without waiting for grace"
    );

    server.shutdown();
}

#[tokio::test]
async fn channel_ttl_hub_cap_enforcement_expiry_and_require_channel_password() {
    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));

    // 1. Unit verification of TTL cap clamping & require_channel_password policy
    let mut ov_cap = HubCliOverrides::default();
    ov_cap.local_open = true;
    ov_cap.default_channel_ttl_secs = Some(300);
    ov_cap.max_channel_ttl_secs = Some(600);
    ov_cap.require_channel_password = Some(true);
    let cfg_cap = HubConfig::from_layers(None, ov_cap, hasher.as_ref()).expect("cfg_cap");
    assert_eq!(
        cfg_cap.resolve_effective_channel_ttl(None),
        Some(Duration::from_secs(300))
    );
    assert_eq!(
        cfg_cap.resolve_effective_channel_ttl(Some(9999)),
        Some(Duration::from_secs(600)),
        "requested TTL above max_channel_ttl_secs must be clamped to Hub cap"
    );
    assert_eq!(
        cfg_cap.resolve_effective_channel_ttl(Some(0)),
        Some(Duration::from_secs(600)),
        "requested unlimited (0) must be clamped to Hub cap when max_channel_ttl_secs > 0"
    );

    // Unlimited opt-in (`max_channel_ttl_secs = 0`)
    let mut ov_unlim = HubCliOverrides::default();
    ov_unlim.local_open = true;
    ov_unlim.max_channel_ttl_secs = Some(0);
    let cfg_unlim = HubConfig::from_layers(None, ov_unlim, hasher.as_ref()).expect("cfg_unlim");
    assert_eq!(cfg_unlim.resolve_effective_channel_ttl(Some(0)), None);

    // Test require_channel_password = true rejects passwordless channel creation
    let limiter_cap = Arc::new(TokenBucketRateLimiter::new(
        RateLimiterConfig::from_hub_config(&cfg_cap),
    ));
    let hub_cap = Arc::new(HubService::new(
        SharedHubConfig::new(cfg_cap),
        Arc::clone(&hasher) as _,
        limiter_cap,
    ));
    struct DummySink;
    impl crate::ports::PeerControlSink for DummySink {
        fn send_control(&self, _msg: ControlMsg) {}
    }
    let p_cap = hub_cap
        .register_peer(IpAddr::V4(Ipv4Addr::LOCALHOST), Arc::new(DummySink))
        .expect("reg");
    let (pw_req_reply, _) = hub_cap
        .handle_control_msg(
            p_cap,
            ControlMsg::CreateChannelV2 {
                password: None,
                max_peers: 2,
                chunk_size: 65_536,
                requested_ttl_secs: Some(9999),
            },
        )
        .await;
    match pw_req_reply {
        Some(ControlMsg::Error {
            code: ErrorCode::PolicyViolation,
            ..
        }) => {}
        other => panic!("expected PolicyViolation when require_channel_password=true, got {other:?}"),
    }

    // With password, requested_ttl_secs=9999 is clamped to 600s in ChannelCreatedV2
    let (clamped_reply, _) = hub_cap
        .handle_control_msg(
            p_cap,
            ControlMsg::CreateChannelV2 {
                password: Some("StrongPolicyPass#2026".to_string()),
                max_peers: 2,
                chunk_size: 65_536,
                requested_ttl_secs: Some(9999),
            },
        )
        .await;
    match clamped_reply {
        Some(ControlMsg::ChannelCreatedV2 {
            effective_ttl_secs, ..
        }) => assert_eq!(effective_ttl_secs, Some(600)),
        other => panic!("expected ChannelCreatedV2 clamped to 600s, got {other:?}"),
    }

    // 2. Live QUIC Hub with short 300ms TTL automatically closes channel & disconnects peers!
    let mut ov_live = HubCliOverrides::default();
    ov_live.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov_live.bind_port = Some(0);
    ov_live.local_open = true;
    let cfg_live = HubConfig::from_layers(None, ov_live, hasher.as_ref()).expect("cfg_live");
    let limiter_live = Arc::new(TokenBucketRateLimiter::new(
        RateLimiterConfig::from_hub_config(&cfg_live),
    ));
    let hub_live = Arc::new(
        HubService::new(SharedHubConfig::new(cfg_live), hasher, limiter_live)
            .with_channel_ttl_override(Duration::from_millis(300)),
    );
    let server =
        QuicHubServer::bind(Arc::clone(&hub_live), vec!["localhost".to_string()]).expect("bind");
    let addr = server.active_addr();
    let ep = build_test_client_endpoint(&server.cert_info().cert_der);

    let conn_master = ep.connect(addr, "localhost").expect("m").await.expect("hs");
    let (mut m_s, mut m_r, _) = open_control_and_read_caps(&conn_master).await;
    write_control_frame(
        &mut m_s,
        &ControlMsg::CreateChannelV2 {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
            requested_ttl_secs: Some(3600),
        },
    )
    .await
    .expect("create live");
    let ch_id = match read_control_frame(&mut m_r).await.expect("r") {
        Some(ControlMsg::ChannelCreatedV2 { channel_id, .. }) => channel_id,
        other => panic!("expected ChannelCreatedV2, got {other:?}"),
    };

    let conn_node = ep.connect(addr, "localhost").expect("n").await.expect("hs");
    let (mut n_s, mut n_r, _) = open_control_and_read_caps(&conn_node).await;
    write_control_frame(
        &mut n_s,
        &ControlMsg::JoinChannel {
            channel_id: ch_id,
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
    )
    .await
    .expect("join live");
    let _ = read_control_frame(&mut n_r).await.expect("p1");
    let _ = read_control_frame(&mut n_r).await.expect("p2");

    let master_closed = tokio::time::timeout(Duration::from_secs(2), conn_master.closed())
        .await
        .expect("master disconnected on TTL expiry");
    let node_closed = tokio::time::timeout(Duration::from_secs(2), conn_node.closed())
        .await
        .expect("node disconnected on TTL expiry");
    assert!(master_closed.to_string().contains("channel TTL expired"));
    assert!(node_closed.to_string().contains("channel TTL expired"));
    assert!(hub_live.status_snapshot(addr).channels.is_empty());

    server.shutdown();
}

// ---------------------------------------------------------------------------
// FAZ 13A — Hub Security Hardening (`ORBX-03`, `ORBX-04`, `ORBX-05`, `ORBX-06`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn orbx03_double_join_rejected_no_ghost_peers_and_kdf_disconnect_rollback() {
    use crypto::PasswordHasherPort;

    struct SlowKdfHasher;
    impl PasswordHasherPort for SlowKdfHasher {
        fn hash_password(&self, password: &str) -> Result<String, crypto::CryptoError> {
            std::thread::sleep(Duration::from_millis(80));
            Ok(format!("$argon2id$v=19$m=8192,t=1,p=1$salt${password}"))
        }
        fn verify_password(
            &self,
            password: &str,
            phc_hash: &str,
        ) -> Result<bool, crypto::CryptoError> {
            std::thread::sleep(Duration::from_millis(80));
            Ok(phc_hash.ends_with(&format!("${password}")))
        }
    }

    struct NoopSink;
    impl crate::ports::PeerControlSink for NoopSink {
        fn send_control(&self, _msg: ControlMsg) {}
    }

    let hasher = Arc::new(SlowKdfHasher);
    let mut ov = HubCliOverrides::default();
    ov.local_open = true;
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::with_defaults());
    let hub = Arc::new(HubService::new(SharedHubConfig::new(cfg), hasher, limiter));
    let sink: Arc<dyn crate::ports::PeerControlSink> = Arc::new(NoopSink);
    let dummy_addr = SocketAddr::from(([127, 0, 0, 1], 4433));

    // Create Channel A and Channel B via two separate Hosts.
    let host_a = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1)), Arc::clone(&sink))
        .expect("reg host_a");
    let host_b = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 2)), Arc::clone(&sink))
        .expect("reg host_b");

    let ch_a = match hub
        .handle_control_msg(
            host_a,
            ControlMsg::CreateChannel {
                password: None,
                max_peers: 4,
                chunk_size: 65_536,
            },
        )
        .await
        .0
    {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("expected ch_a created, got {other:?}"),
    };

    let ch_b = match hub
        .handle_control_msg(
            host_b,
            ControlMsg::CreateChannel {
                password: Some("ChannelBPass#2026".to_string()),
                max_peers: 4,
                chunk_size: 65_536,
            },
        )
        .await
        .0
    {
        Some(ControlMsg::ChannelCreated { channel_id, .. }) => channel_id,
        other => panic!("expected ch_b created, got {other:?}"),
    };

    // Node joins Channel A cleanly.
    let node = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 3)), Arc::clone(&sink))
        .expect("reg node");
    let (join_a_reply, _) = hub
        .handle_control_msg(
            node,
            ControlMsg::JoinChannel {
                channel_id: ch_a.clone(),
                password: None,
                role: PeerRole::Node,
                nickname: None,
            },
        )
        .await;
    assert!(matches!(join_a_reply, Some(ControlMsg::PeerJoined { .. })));

    // 1. Double JoinChannel: Node already in Channel A tries to join Channel B -> InvalidMessage!
    let (join_b_reply, _) = hub
        .handle_control_msg(
            node,
            ControlMsg::JoinChannel {
                channel_id: ch_b.clone(),
                password: Some("ChannelBPass#2026".to_string()),
                role: PeerRole::Node,
                nickname: None,
            },
        )
        .await;
    assert!(matches!(
        join_b_reply,
        Some(ControlMsg::Error {
            code: ErrorCode::InvalidMessage,
            ..
        })
    ));

    // Verify Channel B still has ONLY host_b (no cross-channel leak) and Channel A has host_a + node.
    let snap = hub.status_snapshot(dummy_addr);
    let sum_a = snap
        .channels
        .iter()
        .find(|c| c.channel_id == ch_a)
        .expect("ch_a present");
    let sum_b = snap
        .channels
        .iter()
        .find(|c| c.channel_id == ch_b)
        .expect("ch_b present");
    assert_eq!(sum_a.peer_count, 2);
    assert_eq!(sum_b.peer_count, 1);

    // 2. When host_a and node disconnect, Channel A must be deleted cleanly under 0-peer rule (zero ghosts).
    hub.on_peer_disconnected(node, "bye");
    hub.on_peer_disconnected(host_a, "bye");
    let snap_after = hub.status_snapshot(dummy_addr);
    assert!(
        snap_after.channels.iter().all(|c| c.channel_id != ch_a),
        "Channel A must be wiped immediately with zero ghost peers"
    );

    // 3. TOCTOU race during Argon2id KDF: peer disconnects mid-CreateChannel -> zero orphan channel!
    let racing_creator = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 4)), Arc::clone(&sink))
        .expect("reg racing_creator");
    let hub_c = Arc::clone(&hub);
    let create_task = tokio::spawn(async move {
        hub_c
            .handle_control_msg(
                racing_creator,
                ControlMsg::CreateChannel {
                    password: Some("RaceCreatePass#2026".to_string()),
                    max_peers: 4,
                    chunk_size: 65_536,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    hub.on_peer_disconnected(racing_creator, "dropped mid-kdf");
    let (create_race_reply, _) = create_task.await.expect("create_task");
    assert!(matches!(
        create_race_reply,
        Some(ControlMsg::Error {
            code: ErrorCode::PeerNotFound,
            ..
        })
    ));
    assert_eq!(
        hub.status_snapshot(dummy_addr).channels.len(),
        1,
        "only ch_b should remain; disconnected creator must NOT leak an orphan channel"
    );

    // 4. TOCTOU race during Argon2id KDF: peer disconnects mid-JoinChannel -> zero ghost peer in ch_b!
    let racing_joiner = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 5)), Arc::clone(&sink))
        .expect("reg racing_joiner");
    let hub_j = Arc::clone(&hub);
    let ch_b_clone = ch_b.clone();
    let join_task = tokio::spawn(async move {
        hub_j
            .handle_control_msg(
                racing_joiner,
                ControlMsg::JoinChannel {
                    channel_id: ch_b_clone,
                    password: Some("ChannelBPass#2026".to_string()),
                    role: PeerRole::Node,
                    nickname: None,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    hub.on_peer_disconnected(racing_joiner, "dropped mid-join-kdf");
    let (join_race_reply, _) = join_task.await.expect("join_task");
    assert!(matches!(
        join_race_reply,
        Some(ControlMsg::Error {
            code: ErrorCode::PeerNotFound,
            ..
        })
    ));
    let sum_b_after = hub
        .status_snapshot(dummy_addr)
        .channels
        .into_iter()
        .find(|c| c.channel_id == ch_b)
        .expect("ch_b present");
    assert_eq!(
        sum_b_after.peer_count, 1,
        "disconnected joiner must NOT leave a ghost peer in ch_b"
    );
}

#[tokio::test]
async fn orbx03_global_max_channels_limit_enforced() {
    struct NoopSink;
    impl crate::ports::PeerControlSink for NoopSink {
        fn send_control(&self, _msg: ControlMsg) {}
    }

    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));

    // Verify default is 1024 and invalid 0 is rejected.
    let default_cfg = HubConfig::default();
    assert_eq!(default_cfg.max_channels, 1024);
    assert_eq!(default_cfg.pre_auth_timeout_secs, 10);

    let mut invalid_ov = HubCliOverrides::default();
    invalid_ov.local_open = true;
    invalid_ov.max_channels = Some(0);
    assert!(HubConfig::from_layers(None, invalid_ov, hasher.as_ref()).is_err());

    // Configure Hub with global `max_channels = 2`.
    let mut ov = HubCliOverrides::default();
    ov.local_open = true;
    ov.max_channels = Some(2);
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    assert_eq!(cfg.max_channels, 2);

    let limiter = Arc::new(TokenBucketRateLimiter::with_defaults());
    let hub = Arc::new(HubService::new(SharedHubConfig::new(cfg), hasher, limiter));
    let sink: Arc<dyn crate::ports::PeerControlSink> = Arc::new(NoopSink);
    let dummy_addr = SocketAddr::from(([127, 0, 0, 1], 4433));

    for i in 1..=2u8 {
        let p = hub
            .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 4, i)), Arc::clone(&sink))
            .expect("reg");
        let (reply, _) = hub
            .handle_control_msg(
                p,
                ControlMsg::CreateChannel {
                    password: None,
                    max_peers: 2,
                    chunk_size: 65_536,
                },
            )
            .await;
        assert!(matches!(reply, Some(ControlMsg::ChannelCreated { .. })));
    }
    assert_eq!(hub.status_snapshot(dummy_addr).channels.len(), 2);

    // 3rd channel creation MUST be rejected with ErrorCode::RateLimited.
    let p3 = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 4, 3)), Arc::clone(&sink))
        .expect("reg p3");
    let (over_cap_reply, _) = hub
        .handle_control_msg(
            p3,
            ControlMsg::CreateChannel {
                password: None,
                max_peers: 2,
                chunk_size: 65_536,
            },
        )
        .await;
    assert!(matches!(
        over_cap_reply,
        Some(ControlMsg::Error {
            code: ErrorCode::RateLimited,
            ..
        })
    ));
    assert_eq!(hub.status_snapshot(dummy_addr).channels.len(), 2);
}

#[test]
fn orbx04_rate_limiter_ipv6_slash64_normalization_and_hard_max_tracked_ips_cap() {
    use std::net::Ipv6Addr;

    // 1. Different IPv6 addresses inside the SAME /64 subnet must share a single bucket!
    let limiter = TokenBucketRateLimiter::new(RateLimiterConfig {
        capacity: 4.0,
        refill_per_sec: 0.01,
        max_auth_strikes: 3,
        base_delay: Duration::from_millis(20),
        ban_duration: Duration::from_secs(10),
        max_tracked_ips: 16,
    });

    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0xabcd, 0x1234, 0xdead, 0xbeef, 0xcafe, 0x9999,
    ));
    let v6_other_subnet = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x5678, 0, 0, 0, 1));

    // Cost per check_connection is 2.0, capacity is 4.0 -> 2 calls from different hosts in same /64
    // exhaust the shared bucket, and the 3rd host in that /64 gets throttled!
    assert_eq!(limiter.check_connection(v6_a), RateLimitDecision::Allow);
    assert_eq!(limiter.check_connection(v6_b), RateLimitDecision::Allow);
    assert_eq!(
        limiter.tracked_ip_count(),
        1,
        "distinct IPv6 hosts in the same /64 MUST collapse into 1 bucket"
    );
    assert!(matches!(
        limiter.check_connection(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x1234, 1, 2, 3, 4
        ))),
        RateLimitDecision::Delay(_)
    ));

    // A different /64 subnet gets its own independent bucket.
    assert_eq!(
        limiter.check_connection(v6_other_subnet),
        RateLimitDecision::Allow
    );
    assert_eq!(limiter.tracked_ip_count(), 2);

    // 2. Hard `max_tracked_ips` ceiling under heavy unique-IP flood (even inside prune cooldown):
    //    `tracked_ip_count()` MUST NEVER exceed `max_tracked_ips` (16), and capacity pressure
    //    flag must engage so QUIC server forces stateless Retry.
    for i in 0..250u32 {
        let flood_ip = IpAddr::V4(Ipv4Addr::new(
            198,
            51,
            ((i / 250) % 255) as u8,
            (i % 250 + 1) as u8,
        ));
        let _ = limiter.check_connection(flood_ip);
        assert!(
            limiter.tracked_ip_count() <= 16,
            "tracked_ip_count ({}) must never exceed max_tracked_ips (16)",
            limiter.tracked_ip_count()
        );
    }
    assert!(
        limiter.is_under_capacity_pressure(),
        "saturated table must signal capacity pressure for stateless QUIC Retry"
    );
}

#[tokio::test]
async fn orbx05_pre_auth_slot_squatting_evicted_despite_invalid_message_spam() {
    use crate::domain::PressureLevel;

    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));
    let mut ov = HubCliOverrides::default();
    ov.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ov.bind_port = Some(0);
    ov.local_open = true;
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::new(RateLimiterConfig {
        capacity: 500.0,
        refill_per_sec: 100.0,
        max_auth_strikes: 100,
        base_delay: Duration::from_millis(5),
        ban_duration: Duration::from_secs(5),
        max_tracked_ips: 1024,
    }));
    let hub = Arc::new(
        HubService::new(SharedHubConfig::new(cfg), hasher, limiter)
            .with_pre_auth_timeout_override(Duration::from_millis(250))
            .with_pressure_evict_min_idle(Duration::from_millis(80)),
    );
    let server =
        QuicHubServer::bind(Arc::clone(&hub), vec!["localhost".to_string()]).expect("bind");
    let addr = server.active_addr();
    let ep = build_test_client_endpoint(&server.cert_info().cert_der);

    // 1. Legitimate peer connects and creates a channel -> stays alive well past pre_auth_timeout!
    let conn_legit = ep
        .connect(addr, "localhost")
        .expect("legit")
        .await
        .expect("hs legit");
    let (mut legit_s, mut legit_r, _) = open_control_and_read_caps(&conn_legit).await;
    write_control_frame(
        &mut legit_s,
        &ControlMsg::CreateChannel {
            password: None,
            max_peers: 4,
            chunk_size: 65_536,
        },
    )
    .await
    .expect("create legit");
    assert!(matches!(
        read_control_frame(&mut legit_r).await.expect("r legit"),
        Some(ControlMsg::ChannelCreated { .. })
    ));

    // 2. Squatter connects without joining any channel and periodically sends invalid messages
    //    trying to refresh activity and squat a slot indefinitely.
    let conn_squatter = ep
        .connect(addr, "localhost")
        .expect("squatter")
        .await
        .expect("hs squatter");
    let (mut sq_s, mut sq_r, _) = open_control_and_read_caps(&conn_squatter).await;

    let spam_task = tokio::spawn(async move {
        for _ in 0..8 {
            let _ = write_control_frame(
                &mut sq_s,
                &ControlMsg::Error {
                    code: ErrorCode::InvalidMessage,
                    msg: "keepalive-spam".to_string(),
                },
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_millis(50), read_control_frame(&mut sq_r))
                .await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    });

    // Even under Green pressure, background sweeper MUST evict the squatter after pre_auth_timeout!
    let closed_reason = tokio::time::timeout(Duration::from_secs(3), conn_squatter.closed())
        .await
        .expect("squatter MUST be evicted automatically at pre_auth_timeout");
    spam_task.abort();
    assert!(
        closed_reason.to_string().contains("IdleEvicted"),
        "expected IdleEvicted close reason, got: {closed_reason}"
    );
    assert!(
        conn_legit.close_reason().is_none(),
        "channel-attached peer must NOT be evicted by pre_auth_timeout"
    );

    // 3. Under Yellow pressure, an unattached peer (idle >= min_idle) is evicted with first
    //    priority while the older channel-attached peer remains untouched.
    let conn_unattached = ep
        .connect(addr, "localhost")
        .expect("unattached")
        .await
        .expect("hs unattached");
    let (_u_s, _u_r, _) = open_control_and_read_caps(&conn_unattached).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    hub.pressure().set_forced_min_level(PressureLevel::Yellow);
    let evicted = hub.sweep_idle_peers(server.as_ref());
    hub.pressure().set_forced_min_level(PressureLevel::Green);
    assert_eq!(evicted.len(), 1);
    let u_closed = tokio::time::timeout(Duration::from_secs(2), conn_unattached.closed())
        .await
        .expect("unattached peer evicted under Yellow pressure");
    assert!(u_closed.to_string().contains("IdleEvicted"));
    assert!(
        conn_legit.close_reason().is_none(),
        "attached peer must survive Yellow pressure eviction of unattached peers"
    );

    conn_legit.close(0u32.into(), b"done");
    server.shutdown();
}

#[tokio::test]
async fn orbx06_close_channel_and_reclaim_auth_lock_and_anti_oracle() {
    use crate::application::hub_service::INVALID_CREDENTIALS_MSG;

    struct NoopSink;
    impl crate::ports::PeerControlSink for NoopSink {
        fn send_control(&self, _msg: ControlMsg) {}
    }

    let hasher = Arc::new(Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    }));

    let mut ov = HubCliOverrides::default();
    ov.require_hub_auth = Some(true);
    ov.hub_password = Some("HubGateSecret#2026".to_string());
    ov.require_host_auth = Some(true);
    ov.host_master_token = Some("HostMasterToken#2026".to_string());
    ov.rate_limit_capacity = Some(500.0);
    ov.rate_limit_refill_per_sec = Some(100.0);
    ov.rate_limit_max_auth_strikes = Some(4);
    ov.rate_limit_ban_secs = Some(10);
    let cfg = HubConfig::from_layers(None, ov, hasher.as_ref()).expect("cfg");
    let limiter = Arc::new(TokenBucketRateLimiter::new(
        RateLimiterConfig::from_hub_config(&cfg),
    ));
    let hub = Arc::new(HubService::new(SharedHubConfig::new(cfg), hasher, limiter));
    let sink: Arc<dyn crate::ports::PeerControlSink> = Arc::new(NoopSink);

    // Authenticated Host creates a real channel.
    let host_peer = hub
        .register_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 6, 1)), Arc::clone(&sink))
        .expect("reg host");
    let (auth_ok, _) = hub
        .handle_control_msg(
            host_peer,
            ControlMsg::AuthRequest {
                token: Some("HostMasterToken#2026".to_string()),
                hub_password: Some("HubGateSecret#2026".to_string()),
            },
        )
        .await;
    assert!(matches!(
        auth_ok,
        Some(ControlMsg::AuthResponse {
            authenticated: true,
            ..
        })
    ));

    let (real_channel_id, real_owner_token) = match hub
        .handle_control_msg(
            host_peer,
            ControlMsg::CreateChannelV2 {
                password: None,
                max_peers: 4,
                chunk_size: 65_536,
                requested_ttl_secs: Some(600),
            },
        )
        .await
        .0
    {
        Some(ControlMsg::ChannelCreatedV2 {
            channel_id,
            owner_token,
            ..
        }) => (channel_id, owner_token),
        other => panic!("expected ChannelCreatedV2, got {other:?}"),
    };

    let expected_uniform = Some(ControlMsg::Error {
        code: ErrorCode::AuthFailed,
        msg: INVALID_CREDENTIALS_MSG.to_string(),
    });

    // 1. Unauthenticated client attempting CloseChannel & ReclaimChannelOwnership is rejected
    //    with uniform AuthFailed and accumulates auth failure strikes until silently dropped!
    let unauth_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 2));
    let unauth_peer = hub
        .register_peer(unauth_ip, Arc::clone(&sink))
        .expect("reg unauth");
    let (unauth_close, dec1) = hub
        .handle_control_msg(
            unauth_peer,
            ControlMsg::CloseChannel {
                channel_id: real_channel_id.clone(),
                owner_token: real_owner_token,
            },
        )
        .await;
    assert_eq!(unauth_close, expected_uniform);
    assert!(matches!(dec1, RateLimitDecision::Delay(_)));

    let (unauth_reclaim, dec2) = hub
        .handle_control_msg(
            unauth_peer,
            ControlMsg::ReclaimChannelOwnership {
                channel_id: real_channel_id.clone(),
                owner_token: real_owner_token,
            },
        )
        .await;
    assert_eq!(unauth_reclaim, expected_uniform);
    assert!(matches!(dec2, RateLimitDecision::Delay(_)));

    // 2. Authenticated attacker probing CloseChannel & ReclaimChannelOwnership:
    //    Non-existent channel vs existing channel with wrong owner_token MUST return
    //    byte-for-byte identical `ErrorCode::AuthFailed` ("invalid credentials") AND count strikes!
    let probe_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 3));
    let probe_peer = hub
        .register_peer(probe_ip, Arc::clone(&sink))
        .expect("reg probe");
    let (probe_auth, _) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::AuthRequest {
                token: Some("HostMasterToken#2026".to_string()),
                hub_password: Some("HubGateSecret#2026".to_string()),
            },
        )
        .await;
    assert!(matches!(
        probe_auth,
        Some(ControlMsg::AuthResponse {
            authenticated: true,
            ..
        })
    ));

    let mut wrong_token = real_owner_token;
    wrong_token[0] ^= 0x55;

    // Strike 1: CloseChannel on non-existent channel
    let (close_missing, d1) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::CloseChannel {
                channel_id: "ch_does_not_exist_1234".to_string(),
                owner_token: wrong_token,
            },
        )
        .await;
    // Strike 2: CloseChannel on existing channel with wrong owner_token
    let (close_wrong_tok, d2) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::CloseChannel {
                channel_id: real_channel_id.clone(),
                owner_token: wrong_token,
            },
        )
        .await;
    assert_eq!(close_missing, expected_uniform);
    assert_eq!(close_wrong_tok, expected_uniform);
    assert_eq!(close_missing, close_wrong_tok);
    assert!(matches!(d1, RateLimitDecision::Delay(_)));
    assert!(matches!(d2, RateLimitDecision::Delay(_)));

    // Join real channel as Host, then compare ReclaimChannelOwnership on missing vs wrong token
    let (joined_ok, _) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::JoinChannel {
                channel_id: real_channel_id.clone(),
                password: None,
                role: PeerRole::Host,
                nickname: None,
            },
        )
        .await;
    assert!(matches!(joined_ok, Some(ControlMsg::PeerJoined { .. })));

    // Strike 3: ReclaimChannelOwnership on non-existent channel
    let (reclaim_missing, d3) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::ReclaimChannelOwnership {
                channel_id: "ch_does_not_exist_9999".to_string(),
                owner_token: wrong_token,
            },
        )
        .await;
    assert_eq!(reclaim_missing, expected_uniform);
    assert!(matches!(d3, RateLimitDecision::Delay(_)));

    // Strike 4 (= max_auth_strikes): ReclaimChannelOwnership on existing channel with wrong token -> Drop!
    let (reclaim_wrong_tok, d4) = hub
        .handle_control_msg(
            probe_peer,
            ControlMsg::ReclaimChannelOwnership {
                channel_id: real_channel_id.clone(),
                owner_token: wrong_token,
            },
        )
        .await;
    assert_eq!(reclaim_wrong_tok, None);
    assert_eq!(d4, RateLimitDecision::Drop);

    // Real channel MUST still be intact and owned by host_peer.
    let snap = hub.status_snapshot(SocketAddr::from(([127, 0, 0, 1], 4433)));
    assert_eq!(snap.channels.len(), 1);
    assert_eq!(snap.channels[0].channel_id, real_channel_id);
}
