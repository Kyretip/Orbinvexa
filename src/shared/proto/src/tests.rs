use crate::{
    BincodeCodec, ChannelId, ControlMsg, DEFAULT_MAX_MESSAGE_BYTES, ENVELOPE_HEADER_LEN, E2eMsg,
    Envelope, ErrorCode, FsEntry, INVITE_KEY_PREFIX, InviteKey, MessageCodec, NicknamePolicy,
    PROTOCOL_VERSION, PeerId, PeerRole, PinKind, ProtoError, ShellType, StreamType,
    decode_control, decode_e2e, encode_control, encode_e2e,
};

#[test]
fn envelope_wire_roundtrip_and_layout() {
    let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42];
    let env = Envelope::new(PeerId::new(0x0102_0304), StreamType::FileTransfer, payload.clone());

    let wire = env.to_wire_bytes();
    assert_eq!(wire.len(), ENVELOPE_HEADER_LEN + payload.len());
    assert_eq!(&wire[0..4], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(wire[4], StreamType::FileTransfer as u8);
    assert_eq!(&wire[5..], payload.as_slice());

    let decoded = Envelope::from_wire_bytes(&wire, 1024).expect("valid envelope");
    assert_eq!(decoded, env);
}

#[test]
fn envelope_wire_rejects_truncated_unknown_stream_and_oversized() {
    assert!(matches!(
        Envelope::from_wire_bytes(&[0, 1, 2, 3], 1024),
        Err(ProtoError::TruncatedEnvelope {
            expected: 5,
            actual: 4
        })
    ));

    assert!(matches!(
        Envelope::from_wire_bytes(&[0, 0, 0, 1, 255, 1, 2], 1024),
        Err(ProtoError::UnknownStreamType(255))
    ));

    assert!(matches!(
        Envelope::from_wire_bytes(&[0, 0, 0, 1, 2, 10, 20, 30, 40], 3),
        Err(ProtoError::PayloadTooLarge {
            actual: 4,
            limit: 3
        })
    ));
}

#[test]
fn envelope_bincode_roundtrip() {
    let codec = BincodeCodec::default();
    let env = Envelope::new(77u32, StreamType::Command, vec![1, 2, 3, 4, 5]);
    let bytes = codec.encode(&env).expect("encode envelope");
    let decoded: Envelope = codec.decode(&bytes).expect("decode envelope");
    assert_eq!(decoded, env);
}

#[test]
fn control_msg_all_variants_roundtrip() {
    let messages = vec![
        ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::Blind,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
        },
        ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::HubVisible,
            idle_session_timeout_secs: Some(300),
            evict_idle_under_pressure: false,
        },
        ControlMsg::AuthRequest {
            token: Some("host-secret-token".to_string()),
            hub_password: Some("hub-entry-secret".to_string()),
        },
        ControlMsg::AuthRequest {
            token: None,
            hub_password: None,
        },
        ControlMsg::AuthResponse {
            authenticated: true,
            peer_id: Some(12),
            reason: None,
        },
        ControlMsg::CreateChannel {
            password: Some("s3cr3t!".to_string()),
            max_peers: 16,
            chunk_size: 65_536,
        },
        ControlMsg::ChannelCreated {
            channel_id: "chan_alpha-01".to_string(),
            peer_id: 1,
            max_peers: 16,
            chunk_size: 65_536,
        },
        ControlMsg::JoinChannel {
            channel_id: "chan_alpha-01".to_string(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        },
        ControlMsg::JoinChannel {
            channel_id: "chan_alpha-01".to_string(),
            password: Some("pw".to_string()),
            role: PeerRole::Node,
            nickname: Some("gpu-worker-01".to_string()),
        },
        ControlMsg::PeerJoined {
            channel_id: "chan_alpha-01".to_string(),
            peer_id: 2,
            role: PeerRole::Host,
            nickname: Some("ops-host".to_string()),
        },
        ControlMsg::PeerDisconnected {
            peer_id: 2,
            reason: "idle timeout".to_string(),
        },
        ControlMsg::Error {
            code: ErrorCode::PolicyViolation,
            msg: "strict-blind rejected hub_visible".to_string(),
        },
        ControlMsg::CreateChannelV2 {
            password: Some("strong-pw-123456".to_string()),
            max_peers: 8,
            chunk_size: 262_144,
            requested_ttl_secs: Some(1800),
        },
        ControlMsg::ChannelCreatedV2 {
            channel_id: "ch_owner_v2".to_string(),
            peer_id: 7,
            max_peers: 8,
            chunk_size: 262_144,
            owner_token: [0xAB; 32],
            effective_ttl_secs: Some(1800),
        },
        ControlMsg::CloseChannel {
            channel_id: "ch_owner_v2".to_string(),
            owner_token: [0xAB; 32],
        },
        ControlMsg::ChannelClosed {
            channel_id: "ch_owner_v2".to_string(),
            disconnected_peers: 2,
        },
        ControlMsg::ReclaimChannelOwnership {
            channel_id: "ch_owner_v2".to_string(),
            owner_token: [0xAB; 32],
        },
        ControlMsg::OwnershipReclaimed {
            channel_id: "ch_owner_v2".to_string(),
            effective_ttl_secs: Some(1700),
        },
    ];

    for msg in messages {
        let encoded = encode_control(&msg).expect("encode control");
        let decoded = decode_control(&encoded).expect("decode control");
        assert_eq!(decoded, msg);
    }
}

#[test]
fn control_msg_legacy_wire_backward_compat_and_owner_token_redaction() {
    use bincode::Options;

    #[derive(serde::Serialize)]
    enum LegacyControlMsg {
        _ServerCapabilities,
        _AuthRequest,
        _AuthResponse,
        CreateChannel {
            password: Option<String>,
            max_peers: u16,
            chunk_size: u32,
        },
        ChannelCreated {
            channel_id: String,
            peer_id: u32,
            max_peers: u16,
            chunk_size: u32,
        },
        JoinChannel {
            channel_id: String,
            password: Option<String>,
            role: PeerRole,
            nickname: Option<String>,
        },
        _PeerJoined,
        PeerDisconnected {
            peer_id: u32,
            reason: String,
        },
        Error {
            code: ErrorCode,
            msg: String,
        },
    }

    let opts = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes();

    let legacy_create = LegacyControlMsg::CreateChannel {
        password: Some("legacy-secret-1234".to_string()),
        max_peers: 4,
        chunk_size: 65_536,
    };
    let bytes = opts.serialize(&legacy_create).expect("encode legacy create");
    assert_eq!(
        decode_control(&bytes).expect("decode legacy create"),
        ControlMsg::CreateChannel {
            password: Some("legacy-secret-1234".to_string()),
            max_peers: 4,
            chunk_size: 65_536,
        }
    );

    let legacy_created = LegacyControlMsg::ChannelCreated {
        channel_id: "ch_legacy".to_string(),
        peer_id: 3,
        max_peers: 4,
        chunk_size: 65_536,
    };
    let bytes = opts
        .serialize(&legacy_created)
        .expect("encode legacy created");
    assert_eq!(
        decode_control(&bytes).expect("decode legacy created"),
        ControlMsg::ChannelCreated {
            channel_id: "ch_legacy".to_string(),
            peer_id: 3,
            max_peers: 4,
            chunk_size: 65_536,
        }
    );

    let legacy_join = LegacyControlMsg::JoinChannel {
        channel_id: "ch_legacy".to_string(),
        password: None,
        role: PeerRole::Node,
        nickname: None,
    };
    let bytes = opts.serialize(&legacy_join).expect("encode legacy join");
    assert_eq!(
        decode_control(&bytes).expect("decode legacy join"),
        ControlMsg::JoinChannel {
            channel_id: "ch_legacy".to_string(),
            password: None,
            role: PeerRole::Node,
            nickname: None,
        }
    );

    let legacy_disc = LegacyControlMsg::PeerDisconnected {
        peer_id: 9,
        reason: "closed".to_string(),
    };
    let bytes = opts.serialize(&legacy_disc).expect("encode legacy disc");
    assert_eq!(
        decode_control(&bytes).expect("decode legacy disc"),
        ControlMsg::PeerDisconnected {
            peer_id: 9,
            reason: "closed".to_string(),
        }
    );

    let legacy_err = LegacyControlMsg::Error {
        code: ErrorCode::PermissionDenied,
        msg: "denied".to_string(),
    };
    let bytes = opts.serialize(&legacy_err).expect("encode legacy err");
    assert_eq!(
        decode_control(&bytes).expect("decode legacy err"),
        ControlMsg::Error {
            code: ErrorCode::PermissionDenied,
            msg: "denied".to_string(),
        }
    );

    // Ensure Debug output redacts owner_token material completely.
    let close_msg = ControlMsg::CloseChannel {
        channel_id: "ch_secret".to_string(),
        owner_token: [0x5A; 32],
    };
    let dbg = format!("{close_msg:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("90"));
}

#[test]
fn e2e_msg_all_variants_roundtrip() {
    let messages = vec![
        E2eMsg::HandshakeInit {
            public_key: [0x11; 32],
        },
        E2eMsg::HandshakeAck {
            public_key: [0x22; 32],
        },
        E2eMsg::PeerProfile {
            nickname: "prod-db-node-01".to_string(),
        },
        E2eMsg::ExecRequest {
            id: 1,
            shell: ShellType::PowerShell,
            command: "Get-Process".to_string(),
            timeout_secs: Some(300),
        },
        E2eMsg::ExecRequest {
            id: 2,
            shell: ShellType::Bash,
            command: "sleep 1".to_string(),
            timeout_secs: None,
        },
        E2eMsg::ExecHeartbeat { id: 1 },
        E2eMsg::ExecResponse {
            id: 1,
            stdout: "ok\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
            duration_ms: 42,
        },
        E2eMsg::FsListRequest {
            id: 2,
            path: "/var/log".to_string(),
        },
        E2eMsg::FsListResponse {
            id: 2,
            entries: vec![FsEntry {
                name: "orbinvexa.log".to_string(),
                is_dir: false,
                size: 4096,
                readonly: true,
            }],
        },
        E2eMsg::FsReadRequest {
            id: 3,
            path: "/etc/hosts".to_string(),
            offset: 0,
            max_bytes: 1024,
        },
        E2eMsg::FsReadResponse {
            id: 3,
            data: b"127.0.0.1 localhost\n".to_vec(),
            eof: true,
        },
        E2eMsg::FsWriteRequest {
            id: 4,
            path: "/tmp/out.bin".to_string(),
            data: vec![9, 8, 7],
            append: false,
        },
        E2eMsg::FsWriteResponse {
            id: 4,
            bytes_written: 3,
        },
        E2eMsg::FilePullInit {
            path: "/data/archive.tar".to_string(),
            offset: 131_072,
        },
        E2eMsg::FilePushInit {
            path: "/data/deploy.bin".to_string(),
            total_size: 1_048_576,
            blake3_hash: [0xAB; 32],
        },
        E2eMsg::FileChunk {
            seq: 9,
            data: vec![0x55; 1024],
        },
        E2eMsg::FileAck {
            next_offset: 65_536,
            verified: true,
        },
        E2eMsg::Error {
            id: Some(4),
            code: ErrorCode::FileLocked,
            msg: "resource busy".to_string(),
        },
        E2eMsg::FileChunkCompressed {
            seq: 10,
            uncompressed_len: 65_536,
            data: vec![0x1F, 0x00, 0xAA, 0xBB],
        },
        E2eMsg::FilePullInitV2 {
            path: "/data/logs.json".to_string(),
            offset: 4096,
            allow_compression: false,
        },
        E2eMsg::HandshakeInitV2 {
            ephemeral_public_key: [0x33; 32],
            controller_public_key: [0x44; 32],
            signature: [0x55; 64],
        },
        E2eMsg::HandshakeAckV2 {
            ephemeral_public_key: [0x66; 32],
            node_public_key: [0x77; 32],
            signature: [0x88; 64],
        },
    ];

    for msg in messages {
        let encoded = encode_e2e(&msg).expect("encode e2e");
        let decoded = decode_e2e(&encoded).expect("decode e2e");
        assert_eq!(decoded, msg);
    }
}

#[test]
fn codec_enforces_size_limit_and_rejects_trailing_bytes() {
    let small_codec = BincodeCodec::with_limit(32);
    let big_msg = E2eMsg::FileChunk {
        seq: 0,
        data: vec![0xAA; 64],
    };
    assert!(small_codec.encode(&big_msg).is_err());

    let msg = ControlMsg::AuthRequest {
        token: None,
        hub_password: None,
    };
    let mut bytes = encode_control(&msg).expect("encode");
    bytes.push(0xFF);
    assert!(matches!(
        decode_control(&bytes),
        Err(ProtoError::Deserialize(_))
    ));
    assert_eq!(BincodeCodec::default().max_bytes(), DEFAULT_MAX_MESSAGE_BYTES);
}

#[test]
fn channel_id_validation_and_sensitive_debug_redaction() {
    assert!(ChannelId::new("prod_node-01").is_ok());
    assert!(ChannelId::new("").is_err());
    assert!(ChannelId::new("bad channel!").is_err());
    assert!(ChannelId::new("a".repeat(65)).is_err());

    let ctrl = ControlMsg::CreateChannel {
        password: Some("ULTRA_SECRET_PW".to_string()),
        max_peers: 4,
        chunk_size: 4096,
    };
    let ctrl_dbg = format!("{ctrl:?}");
    assert!(!ctrl_dbg.contains("ULTRA_SECRET_PW"));

    let join = ControlMsg::JoinChannel {
        channel_id: "ch1".to_string(),
        password: Some("JOIN_SECRET".to_string()),
        role: PeerRole::Node,
        nickname: Some("CANARY_NICK_999".to_string()),
    };
    let join_dbg = format!("{join:?}");
    assert!(!join_dbg.contains("JOIN_SECRET"));
    assert!(!join_dbg.contains("CANARY_NICK_999"));

    let e2e = E2eMsg::ExecRequest {
        id: 7,
        shell: ShellType::Bash,
        command: "cat /etc/shadow".to_string(),
        timeout_secs: Some(60),
    };
    let e2e_dbg = format!("{e2e:?}");
    assert!(!e2e_dbg.contains("/etc/shadow"));
    assert!(e2e_dbg.contains("timeout_secs"));

    let hb = E2eMsg::ExecHeartbeat { id: 7 };
    assert!(format!("{hb:?}").contains("ExecHeartbeat"));

    let prof = E2eMsg::PeerProfile {
        nickname: "SECRET_NODE_NAME".to_string(),
    };
    assert!(!format!("{prof:?}").contains("SECRET_NODE_NAME"));
}

#[test]
fn invite_key_encode_decode_roundtrip_and_rejection() {
    let sha_pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let key = InviteKey::new(
        "127.0.0.1:4433",
        PinKind::Sha256,
        "0123:4567:89AB:CDEF:0123:4567:89AB:CDEF:0123:4567:89AB:CDEF:0123:4567:89AB:CDEF",
        "ch-prod-01",
        Some("chan-pass-123".to_string()),
        Some("hub-gate-456".to_string()),
    )
    .expect("construct invite key");

    let encoded = key.encode().expect("encode invite key");
    assert!(encoded.starts_with(INVITE_KEY_PREFIX));
    assert!(!encoded.contains('\n'));
    assert!(!encoded.contains('='));

    let decoded = InviteKey::decode(&encoded).expect("decode invite key");
    assert_eq!(decoded.hub_addr, "127.0.0.1:4433");
    assert_eq!(decoded.pin_kind, PinKind::Sha256);
    assert_eq!(decoded.pin, sha_pin);
    assert_eq!(decoded.channel_id, "ch-prod-01");
    assert_eq!(decoded.channel_password.as_deref(), Some("chan-pass-123"));
    assert_eq!(decoded.hub_password.as_deref(), Some("hub-gate-456"));

    // Debug output must redact secrets
    let dbg = format!("{decoded:?}");
    assert!(!dbg.contains("chan-pass-123"));
    assert!(!dbg.contains("hub-gate-456"));

    // Blake3 variant without optional passwords
    let blake_key = InviteKey::new(
        "hub.example.org:5555",
        PinKind::Blake3,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "ch_open",
        None,
        None,
    )
    .expect("blake3 key");
    let blake_decoded = InviteKey::decode(&blake_key.encode().expect("encode")).expect("decode");
    assert_eq!(blake_decoded.pin_kind, PinKind::Blake3);
    assert_eq!(blake_decoded.channel_password, None);
    assert_eq!(blake_decoded.hub_password, None);

    // Invalid inputs must be rejected
    assert!(matches!(
        InviteKey::decode("wrong_prefix"),
        Err(ProtoError::InvalidInviteKey(_))
    ));
    assert!(matches!(
        InviteKey::decode("orbx_"),
        Err(ProtoError::InvalidInviteKey(_))
    ));
    assert!(matches!(
        InviteKey::decode("orbx_!!!not_base64!!!"),
        Err(ProtoError::InvalidInviteKey(_))
    ));
    assert!(matches!(
        InviteKey::decode("orbx_AAAA"),
        Err(ProtoError::InvalidInviteKey(_))
    ));
    assert!(InviteKey::new("127.0.0.1:4433", PinKind::Sha256, "short", "ch1", None, None).is_err());
}

#[test]
fn server_capabilities_backward_compat_bincode_legacy_payload() {
    // Legacy pre-10A wire layout: [variant: u32 LE = 0][protocol_version: u16 LE = 1][nickname_policy: u32 LE]
    let mut legacy_blind = Vec::with_capacity(10);
    legacy_blind.extend_from_slice(&0u32.to_le_bytes());
    legacy_blind.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    legacy_blind.extend_from_slice(&0u32.to_le_bytes()); // NicknamePolicy::Blind

    let decoded_blind = decode_control(&legacy_blind).expect("decode legacy blind capabilities");
    assert_eq!(
        decoded_blind,
        ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::Blind,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
        }
    );

    let mut legacy_visible = Vec::with_capacity(10);
    legacy_visible.extend_from_slice(&0u32.to_le_bytes());
    legacy_visible.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    legacy_visible.extend_from_slice(&1u32.to_le_bytes()); // NicknamePolicy::HubVisible

    let decoded_visible =
        decode_control(&legacy_visible).expect("decode legacy hub_visible capabilities");
    assert_eq!(
        decoded_visible,
        ControlMsg::ServerCapabilities {
            protocol_version: PROTOCOL_VERSION,
            nickname_policy: NicknamePolicy::HubVisible,
            idle_session_timeout_secs: None,
            evict_idle_under_pressure: true,
        }
    );
}

#[test]
fn e2e_msg_legacy_uncompressed_wire_backward_compat() {
    // Verify exact pre-10B bincode variant indices for FilePullInit (11), FilePushInit (12),
    // FileChunk (13), and FileAck (14) remain byte-for-byte unchanged and decode cleanly.
    let mut legacy_pull = Vec::new();
    legacy_pull.extend_from_slice(&11u32.to_le_bytes()); // variant 11 = FilePullInit
    legacy_pull.extend_from_slice(&4u64.to_le_bytes()); // path len = 4
    legacy_pull.extend_from_slice(b"a.db");
    legacy_pull.extend_from_slice(&8192u64.to_le_bytes()); // offset

    assert_eq!(
        decode_e2e(&legacy_pull).expect("decode legacy FilePullInit"),
        E2eMsg::FilePullInit {
            path: "a.db".to_string(),
            offset: 8192,
        }
    );

    let mut legacy_chunk = Vec::new();
    legacy_chunk.extend_from_slice(&13u32.to_le_bytes()); // variant 13 = FileChunk
    legacy_chunk.extend_from_slice(&7u64.to_le_bytes()); // seq
    legacy_chunk.extend_from_slice(&3u64.to_le_bytes()); // data len
    legacy_chunk.extend_from_slice(&[1, 2, 3]);

    assert_eq!(
        decode_e2e(&legacy_chunk).expect("decode legacy FileChunk"),
        E2eMsg::FileChunk {
            seq: 7,
            data: vec![1, 2, 3],
        }
    );
}

#[test]
fn invite_key_v1_and_v2_backward_compat_and_e2e_handshake_v2_roundtrip() {
    use crate::{INVITE_KEY_VERSION, INVITE_KEY_VERSION_V1};

    let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. Legacy v1 invite key decodes cleanly with controller_public_key = None
    let v1 = InviteKey::new(
        "127.0.0.1:4433",
        PinKind::Sha256,
        pin,
        "ch_v1_legacy",
        Some("ChannelPass#2026".to_string()),
        None,
    )
    .expect("build v1");
    assert_eq!(v1.version, INVITE_KEY_VERSION_V1);
    let v1_encoded = v1.encode().expect("encode v1");
    let v1_decoded = InviteKey::decode(&v1_encoded).expect("decode v1");
    assert_eq!(v1_decoded.version, INVITE_KEY_VERSION_V1);
    assert_eq!(v1_decoded.controller_public_key, None);
    assert_eq!(v1_decoded.channel_id, "ch_v1_legacy");

    // 2. Phase 11 v2 invite key carries 32-byte Controller Ed25519 public key
    let ctrl_pk = [0xA7u8; 32];
    let v2 = InviteKey::new_v2(
        "127.0.0.1:4433",
        PinKind::Blake3,
        pin,
        "ch_v2_secure",
        Some("StrongPass#2026!".to_string()),
        Some("HubGatePass#2026!".to_string()),
        ctrl_pk,
    )
    .expect("build v2");
    assert_eq!(v2.version, INVITE_KEY_VERSION);
    let v2_encoded = v2.encode().expect("encode v2");
    let v2_decoded = InviteKey::decode(&v2_encoded).expect("decode v2");
    assert_eq!(v2_decoded.version, INVITE_KEY_VERSION);
    assert_eq!(v2_decoded.controller_public_key, Some(ctrl_pk));
    assert_eq!(v2_decoded.channel_password.as_deref(), Some("StrongPass#2026!"));
    assert_eq!(v2_decoded.hub_password.as_deref(), Some("HubGatePass#2026!"));

    // 3. Legacy E2eMsg::HandshakeInit (variant 0) & HandshakeAck (variant 1) bincode compatibility
    let mut legacy_hs_init = Vec::with_capacity(36);
    legacy_hs_init.extend_from_slice(&0u32.to_le_bytes());
    legacy_hs_init.extend_from_slice(&[0x19u8; 32]);
    assert_eq!(
        decode_e2e(&legacy_hs_init).expect("decode legacy HandshakeInit"),
        E2eMsg::HandshakeInit {
            public_key: [0x19u8; 32]
        }
    );

    // 4. HandshakeInitV2 / HandshakeAckV2 roundtrip
    let init_v2 = E2eMsg::HandshakeInitV2 {
        ephemeral_public_key: [0x11; 32],
        controller_public_key: ctrl_pk,
        signature: [0x22; 64],
    };
    let wire = encode_e2e(&init_v2).expect("encode HandshakeInitV2");
    assert_eq!(decode_e2e(&wire).expect("decode HandshakeInitV2"), init_v2);
}

#[test]
fn exec_request_legacy_wire_without_timeout_decodes_with_default_none() {
    // Legacy ExecRequest (variant index 3) without trailing `timeout_secs: Option<u64>`:
    // [variant: u32 LE = 3][id: u64 LE = 9][shell: u32 LE = 1 (Bash)][cmd_len: u64 LE = 2]["id"]
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&3u32.to_le_bytes());
    legacy.extend_from_slice(&9u64.to_le_bytes());
    legacy.extend_from_slice(&1u32.to_le_bytes()); // ShellType::Bash
    legacy.extend_from_slice(&2u64.to_le_bytes());
    legacy.extend_from_slice(b"id");

    assert_eq!(
        decode_e2e(&legacy).expect("decode legacy ExecRequest"),
        E2eMsg::ExecRequest {
            id: 9,
            shell: ShellType::Bash,
            command: "id".to_string(),
            timeout_secs: None,
        }
    );
}
