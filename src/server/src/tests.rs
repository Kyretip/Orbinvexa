use crypto::{Argon2idHasher, Argon2idParams};
use proto::{ControlMsg, ErrorCode, PeerId, PeerRole, StreamType};
use rustls::pki_types::CertificateDer;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

use crate::adapters::console::{
    ConsoleCommand, execute_console_command, parse_console_command,
};
use crate::adapters::quic::framing::{
    read_control_frame, read_relay_header, write_control_frame, write_relay_header,
};
use crate::adapters::quic::{QuicHubServer, ORBINVEXA_ALPN};
use crate::adapters::rate_limiter::{RateLimiterConfig, TokenBucketRateLimiter};
use crate::application::HubService;
use crate::domain::{
    ChannelPasswordHash, ChannelRules, HubCliOverrides, HubConfig, HubFileConfig, MasterToken,
    SharedHubConfig,
};
use crate::ports::{RateLimitDecision, RateLimiterPort, RelayEndpointPort};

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

fn build_fast_test_hub(max_peers_per_channel: u16) -> (Arc<HubService>, Arc<QuicHubServer>) {
    let cfg = HubConfig {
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
        ..HubConfig::default()
    };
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

#[test]
fn domain_config_layers_secure_defaults_local_open_and_channel_rules() {
    let fast_hasher = Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    });

    // 1. Default parameterless startup MUST be secure: require_host_auth=true + auto-generated >=32 char token
    let default_secure =
        HubConfig::from_layers(None, HubCliOverrides::default(), &fast_hasher)
            .expect("secure default config");
    assert!(default_secure.require_host_auth);
    assert!(default_secure.auto_generated_master_token);
    let auto_tok = default_secure
        .host_master_token
        .as_ref()
        .expect("auto-generated token");
    assert!(auto_tok.reveal_for_banner().len() >= 32);
    assert!(!default_secure.local_open);
    assert_eq!(default_secure.rate_limit_capacity, 30.0);
    assert_eq!(default_secure.rate_limit_refill_per_sec, 6.0);

    // 2. --local-open disables both host_auth and hub_auth
    let local_open = HubConfig::from_layers(
        None,
        HubCliOverrides {
            local_open: true,
            ..HubCliOverrides::default()
        },
        &fast_hasher,
    )
    .expect("local-open config");
    assert!(local_open.local_open);
    assert!(!local_open.require_host_auth);
    assert!(!local_open.require_hub_auth);

    // 3. hub.toml + CLI layers with hub_password (stored ONLY as Argon2id PHC) and rate-limit overrides
    let toml_raw = r#"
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
    "#;
    let file_cfg: HubFileConfig = toml::from_str(toml_raw).expect("parse toml");
    let cfg = HubConfig::from_layers(
        Some(file_cfg),
        HubCliOverrides {
            bind_port: Some(6600),
            ..HubCliOverrides::default()
        },
        &fast_hasher,
    )
    .expect("layered config");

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
}

#[test]
fn token_bucket_rate_limiter_escalates_allow_delay_drop() {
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
}

#[test]
fn console_command_parser_handles_all_commands() {
    assert_eq!(
        parse_console_command("status"),
        Ok(Some(ConsoleCommand::Status))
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
    assert_eq!(parse_console_command("   "), Ok(None));
    assert!(parse_console_command("rebind notaport").is_err());
    assert!(parse_console_command("unknown cmd").is_err());
}

#[tokio::test]
async fn quic_blind_relay_argon2id_disconnect_and_hot_reload_rebind() {
    let (hub, server) = build_fast_test_hub(2);
    let initial_addr = server.active_addr();
    assert!(!server.cert_info().sha256_fingerprint.is_empty());
    assert_eq!(server.cert_info().blake3_fingerprint.len(), 64);

    let client_ep = build_test_client_endpoint(&server.cert_info().cert_der);

    // 1. Peer A (Host) connects and creates an Argon2id-protected 1v1 channel
    let conn_a = client_ep
        .connect(initial_addr, "localhost")
        .expect("connect A")
        .await
        .expect("handshake A");
    let (mut ctrl_a_send, mut ctrl_a_recv) = conn_a.open_bi().await.expect("ctrl stream A");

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
    let (mut ctrl_c_send, mut ctrl_c_recv) = conn_c.open_bi().await.expect("ctrl stream C");
    write_control_frame(
        &mut ctrl_c_send,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: Some("wrong-pw".to_string()),
            role: PeerRole::Node,
        },
    )
    .await
    .expect("send bad join");

    match read_control_frame(&mut ctrl_c_recv)
        .await
        .expect("read error")
    {
        Some(ControlMsg::Error { code, .. }) => assert_eq!(code, ErrorCode::InvalidPassword),
        other => panic!("expected InvalidPassword, got {other:?}"),
    }

    // 3. Peer B (Node) joins with CORRECT password
    let conn_b = client_ep
        .connect(initial_addr, "localhost")
        .expect("connect B")
        .await
        .expect("handshake B");
    let (mut ctrl_b_send, mut ctrl_b_recv) = conn_b.open_bi().await.expect("ctrl stream B");
    write_control_frame(
        &mut ctrl_b_send,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: Some("channel-secret-99".to_string()),
            role: PeerRole::Node,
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
    let (mut ctrl_d_send, mut ctrl_d_recv) = conn_d.open_bi().await.expect("ctrl D");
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
    let cfg = HubConfig::from_layers(
        None,
        HubCliOverrides {
            bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            bind_port: Some(0),
            require_host_auth: Some(true),
            host_master_token: Some("MasterHostToken#99".to_string()),
            require_hub_auth: Some(true),
            hub_password: Some("HubGatePass#77".to_string()),
            rate_limit_capacity: Some(60.0),
            rate_limit_refill_per_sec: Some(20.0),
            ..HubCliOverrides::default()
        },
        hasher.as_ref(),
    )
    .expect("dual-layer config");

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
    let (mut s1, mut r1) = conn1.open_bi().await.expect("bi1");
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
    let (mut s2, mut r2) = conn2.open_bi().await.expect("bi2");
    write_control_frame(
        &mut s2,
        &ControlMsg::JoinChannel {
            channel_id: channel_id.clone(),
            password: None,
            role: PeerRole::Node,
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
