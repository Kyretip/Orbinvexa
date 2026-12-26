use std::io::Cursor;

use crate::{
    Argon2idHasher, Argon2idParams, Blake3Digest, CryptoError, DhKeyPair, E2eCipherPort,
    EncryptedMessage, MAX_SKIP, PasswordHasherPort, PublicKeyBytes, RatchetSession,
    SecretKeyBytes, StreamingHasher, hash_bytes,
};

/// Helper simulating the initial X25519 handshake between Initiator (Host) and Responder (Node).
fn establish_pair() -> (RatchetSession, RatchetSession) {
    let init_ephemeral = DhKeyPair::generate();
    let resp_ratchet = DhKeyPair::generate();

    let init_shared = init_ephemeral
        .diffie_hellman(&resp_ratchet.public_key())
        .expect("initiator DH");
    let resp_shared = resp_ratchet
        .diffie_hellman(&init_ephemeral.public_key())
        .expect("responder DH");

    assert_eq!(init_shared.as_bytes(), resp_shared.as_bytes());

    let alice = RatchetSession::init_initiator(init_shared, resp_ratchet.public_key())
        .expect("init initiator");
    let bob = RatchetSession::init_responder(resp_shared, resp_ratchet).expect("init responder");

    (alice, bob)
}

#[test]
fn ratchet_100_consecutive_messages_each_direction_and_ping_pong() {
    let (mut alice, mut bob) = establish_pair();
    let ad = b"orbinvexa:peer-1:cmd";

    // 1. 100 consecutive messages Alice -> Bob (symmetric ratchet progression)
    let mut prev_ciphertext: Option<Vec<u8>> = None;
    for i in 0..100u32 {
        let plaintext = format!("chunk-{i:03}: identical-suffix");
        let enc = alice.encrypt(plaintext.as_bytes(), ad).expect("alice encrypt");

        // Even if ciphertext length is identical, unique per-message keys produce unique outputs.
        if let Some(prev) = &prev_ciphertext {
            assert_ne!(prev, &enc.ciphertext);
        }
        prev_ciphertext = Some(enc.ciphertext.clone());

        let wire = enc.to_bytes();
        let decoded_msg = EncryptedMessage::from_bytes(&wire).expect("decode wire");
        let dec = bob.decrypt(&decoded_msg, ad).expect("bob decrypt");
        assert_eq!(dec.as_slice(), plaintext.as_bytes());
    }
    assert_eq!(alice.send_count(), 100);
    assert_eq!(bob.recv_count(), 100);
    assert_eq!(bob.dh_ratchet_epochs(), 1);

    // 2. 100 consecutive messages Bob -> Alice (triggers DH ratchet turn change on Alice)
    for i in 0..100u32 {
        let plaintext = format!("reply-{i:03}");
        let enc = bob.encrypt(plaintext.as_bytes(), ad).expect("bob encrypt");
        let dec = alice.decrypt(&enc, ad).expect("alice decrypt");
        assert_eq!(dec.as_slice(), plaintext.as_bytes());
    }
    assert_eq!(bob.send_count(), 100);
    assert_eq!(alice.recv_count(), 100);
    assert_eq!(alice.dh_ratchet_epochs(), 2);

    // 3. 100 alternating turns verifying DH key rotation (Forward & Post-Compromise Secrecy)
    let mut alice_seen_pub = alice.local_public_key();
    for round in 0..50u32 {
        let a_msg = format!("ping-{round}");
        let enc_a = alice.encrypt(a_msg.as_bytes(), ad).expect("ping encrypt");
        let dec_a = bob.decrypt(&enc_a, ad).expect("ping decrypt");
        assert_eq!(dec_a.as_slice(), a_msg.as_bytes());

        let b_msg = format!("pong-{round}");
        let enc_b = bob.encrypt(b_msg.as_bytes(), ad).expect("pong encrypt");
        let dec_b = alice.decrypt(&enc_b, ad).expect("pong decrypt");
        assert_eq!(dec_b.as_slice(), b_msg.as_bytes());

        // Alice rotated her DH keypair upon receiving Bob's turn.
        assert_ne!(alice.local_public_key(), alice_seen_pub);
        alice_seen_pub = alice.local_public_key();
    }
    assert!(alice.dh_ratchet_epochs() >= 52);
    assert!(bob.dh_ratchet_epochs() >= 51);
}

#[test]
fn ratchet_detects_tampering_and_preserves_session_state() {
    let (mut alice, mut bob) = establish_pair();
    let ad = b"envelope-header";

    let valid_0 = alice.encrypt(b"hello-0", ad).expect("encrypt 0");
    assert_eq!(
        bob.decrypt(&valid_0, ad).expect("decrypt 0").as_slice(),
        b"hello-0"
    );

    let valid_1 = alice.encrypt(b"hello-1", ad).expect("encrypt 1");

    // 1. Flip a bit in ciphertext
    let mut bad_ct = valid_1.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(matches!(
        bob.decrypt(&bad_ct, ad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 2. Flip a bit in Poly1305 tag (last byte)
    let mut bad_tag = valid_1.clone();
    let last_idx = bad_tag.ciphertext.len() - 1;
    bad_tag.ciphertext[last_idx] ^= 0x80;
    assert!(matches!(
        bob.decrypt(&bad_tag, ad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 3. Tamper with authenticated header fields
    let mut bad_header = valid_1.clone();
    bad_header.header.msg_num = 99;
    assert!(matches!(
        bob.decrypt(&bad_header, ad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 4. Tamper with DH public key (forged DH ratchet step attempt)
    let mut forged_dh = valid_1.clone();
    forged_dh.header.dh_public = DhKeyPair::generate().public_key();
    assert!(matches!(
        bob.decrypt(&forged_dh, ad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 5. Tamper with external associated data
    assert!(matches!(
        bob.decrypt(&valid_1, b"wrong-header"),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 6. Replay of already-decrypted message 0 fails
    assert!(matches!(
        bob.decrypt(&valid_0, ad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 7. Live session must remain completely uncorrupted after all failed attacks!
    let dec_1 = bob
        .decrypt(&valid_1, ad)
        .expect("valid message 1 must still decrypt cleanly");
    assert_eq!(dec_1.as_slice(), b"hello-1");
}

#[test]
fn ratchet_handles_out_of_order_messages_and_enforces_max_skip() {
    let (mut alice, mut bob) = establish_pair();
    let ad = b"ooo-stream";

    let msgs: Vec<EncryptedMessage> = (0..5u32)
        .map(|i| alice.encrypt(format!("pkt-{i}").as_bytes(), ad).expect("enc"))
        .collect();

    // Deliver out of order: 3, 1, 4, 0, 2
    for &idx in &[3usize, 1, 4, 0, 2] {
        let pt = bob.decrypt(&msgs[idx], ad).expect("ooo decrypt");
        assert_eq!(pt.as_slice(), format!("pkt-{idx}").as_bytes());
    }

    // Replaying any already-consumed skipped message must fail
    assert!(matches!(
        bob.decrypt(&msgs[1], ad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Exceeding MAX_SKIP is rejected cleanly
    let mut too_far = alice.encrypt(b"future", ad).expect("enc");
    too_far.header.msg_num = bob.recv_count() + (MAX_SKIP as u32) + 5;
    assert!(matches!(
        bob.decrypt(&too_far, ad),
        Err(CryptoError::TooManySkippedMessages { .. })
    ));
}

#[test]
fn ratchet_responder_cannot_send_before_initial_receive_and_trait_port_works() {
    let (mut alice, mut bob) = establish_pair();
    assert!(matches!(
        bob.encrypt(b"premature", b""),
        Err(CryptoError::SessionNotReady)
    ));

    // Verify Hexagonal E2eCipherPort trait usage
    fn roundtrip_via_port(
        sender: &mut dyn E2eCipherPort,
        receiver: &mut dyn E2eCipherPort,
        data: &[u8],
    ) {
        let enc = sender.encrypt(data, b"port-ad").expect("port encrypt");
        let dec = receiver.decrypt(&enc, b"port-ad").expect("port decrypt");
        assert_eq!(dec.as_slice(), data);
    }

    roundtrip_via_port(&mut alice, &mut bob, b"via hexagonal cipher port");
    roundtrip_via_port(&mut bob, &mut alice, b"reply via port");
}

#[test]
fn weak_x25519_public_key_and_sensitive_debug_redaction() {
    let kp = DhKeyPair::generate();
    let all_zero_pub = PublicKeyBytes::new([0u8; 32]);
    assert!(matches!(
        kp.diffie_hellman(&all_zero_pub),
        Err(CryptoError::WeakSharedSecret)
    ));

    let secret = SecretKeyBytes::new([0xAB; 32]);
    let dbg = format!("{secret:?}");
    assert!(dbg.contains("REDACTED"));
    assert!(!dbg.contains("ab"));
}

#[test]
fn argon2id_hash_verify_and_algorithm_enforcement() {
    // Use lighter params in unit test for fast execution while exercising real Argon2id
    let hasher = Argon2idHasher::with_params(Argon2idParams {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    });

    let hash1 = hasher
        .hash_password("Orbinvexa-Super-Secret-Pass#2026")
        .expect("hash 1");
    let hash2 = hasher
        .hash_password("Orbinvexa-Super-Secret-Pass#2026")
        .expect("hash 2");

    assert!(hash1.starts_with("$argon2id$v=19$"));
    assert_ne!(hash1, hash2, "random salts must produce distinct PHC hashes");

    assert!(
        hasher
            .verify_password("Orbinvexa-Super-Secret-Pass#2026", &hash1)
            .expect("verify correct")
    );
    assert!(
        !hasher
            .verify_password("wrong-password", &hash1)
            .expect("verify wrong")
    );

    // Reject non-Argon2id PHC strings (algorithm downgrade protection)
    let fake_argon2i = hash1.replacen("$argon2id$", "$argon2i$", 1);
    assert!(matches!(
        hasher.verify_password("Orbinvexa-Super-Secret-Pass#2026", &fake_argon2i),
        Err(CryptoError::UnsupportedPasswordAlgorithm)
    ));
}

#[test]
fn blake3_streaming_hasher_matches_oneshot_and_detects_corruption() {
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let expected = hash_bytes(&data);

    // 1. Chunked update
    let mut chunk_hasher = StreamingHasher::new();
    for chunk in data.chunks(4096) {
        chunk_hasher.update(chunk);
    }
    assert_eq!(chunk_hasher.bytes_hashed(), data.len() as u64);
    assert!(chunk_hasher.verify(&expected));

    // 2. Streaming reader update (> 64 KiB buffer boundary)
    let mut reader_hasher = StreamingHasher::new();
    let mut cursor = Cursor::new(&data);
    let read_bytes = reader_hasher
        .update_reader(&mut cursor)
        .expect("stream reader");
    assert_eq!(read_bytes, data.len() as u64);
    assert_eq!(reader_hasher.finalize(), expected);

    // 3. Single-bit flip detection
    let mut corrupted = data.clone();
    corrupted[75_000] ^= 0x01;
    let corrupted_digest = hash_bytes(&corrupted);
    assert!(!chunk_hasher.verify(&corrupted_digest));

    // 4. Hex round-trip & invalid hex rejection
    let hex = expected.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(Blake3Digest::from_hex(&hex).expect("valid hex"), expected);
    assert!(matches!(
        Blake3Digest::from_hex("not-a-valid-hex"),
        Err(CryptoError::InvalidHexDigest)
    ));
}

#[test]
fn ed25519_identity_sign_verify_sas_password_strength_and_hardening() {
    use crate::{
        HANDSHAKE_INIT_V2_DOMAIN, IdentityKeyPair, IdentityPublicKey, MIN_PASSWORD_LEN,
        derive_connection_sas, generate_strong_password, harden_process_memory,
        validate_password_strength,
    };

    harden_process_memory();

    let ctrl = IdentityKeyPair::generate();
    let node = IdentityKeyPair::generate();
    let other_node = IdentityKeyPair::generate();

    // Ed25519 sign/verify + strict domain/tamper rejection
    let msg = b"channel-01-ephemeral-binding";
    let sig = ctrl.sign(HANDSHAKE_INIT_V2_DOMAIN, msg);
    assert!(ctrl.verify(HANDSHAKE_INIT_V2_DOMAIN, msg, &sig).is_ok());
    assert!(
        ctrl.public_key()
            .verify(HANDSHAKE_INIT_V2_DOMAIN, b"tampered-payload", &sig)
            .is_err()
    );
    assert!(
        ctrl.public_key()
            .verify(b"wrong-domain", msg, &sig)
            .is_err()
    );
    assert!(
        node.public_key()
            .verify(HANDSHAKE_INIT_V2_DOMAIN, msg, &sig)
            .is_err()
    );

    // Hex round-trip + Debug redaction
    let pk_hex = ctrl.public_key().to_hex();
    assert_eq!(pk_hex.len(), 64);
    assert_eq!(
        IdentityPublicKey::from_hex(&pk_hex).expect("parse hex pk"),
        ctrl.public_key()
    );
    assert!(format!("{ctrl:?}").contains("[REDACTED]"));

    // Connection SAS (ORBX-07): 64-bit XXXX-XXXX-XXXX-XXXX format, bound to hub_pin_bytes,
    // deterministic across sides, distinct across identities/channels/hubs
    let pin_a = [0x11u8; 32];
    let pin_b = [0x22u8; 32];
    let sas_a = derive_connection_sas(
        "ch_alpha",
        &pin_a,
        ctrl.public_key().as_bytes(),
        node.public_key().as_bytes(),
    );
    let sas_b = derive_connection_sas(
        "ch_alpha",
        &pin_a,
        ctrl.public_key().as_bytes(),
        node.public_key().as_bytes(),
    );
    let sas_other_pin = derive_connection_sas(
        "ch_alpha",
        &pin_b,
        ctrl.public_key().as_bytes(),
        node.public_key().as_bytes(),
    );
    let sas_other_node = derive_connection_sas(
        "ch_alpha",
        &pin_a,
        ctrl.public_key().as_bytes(),
        other_node.public_key().as_bytes(),
    );
    let sas_other_ch = derive_connection_sas(
        "ch_beta",
        &pin_a,
        ctrl.public_key().as_bytes(),
        node.public_key().as_bytes(),
    );

    assert_eq!(sas_a, sas_b);
    assert_eq!(sas_a.len(), 19);
    assert_eq!(&sas_a[4..5], "-");
    assert_eq!(&sas_a[9..10], "-");
    assert_eq!(&sas_a[14..15], "-");
    assert!(
        sas_a
            .split('-')
            .all(|seg| seg.len() == 4 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    assert_ne!(sas_a, sas_other_pin);
    assert_ne!(sas_a, sas_other_node);
    assert_ne!(sas_a, sas_other_ch);

    // Password strength rules
    assert!(matches!(
        validate_password_strength("short11char"),
        Err(CryptoError::WeakPassword { min_len: MIN_PASSWORD_LEN })
    ));
    assert!(validate_password_strength("            ").is_err());
    let gen_pw = generate_strong_password();
    assert!(gen_pw.len() >= 22);
    assert!(validate_password_strength(&gen_pw).is_ok());
}

#[test]
fn orbx01_channel_hkdf_separation_enforces_raw_strength_and_binds_psk_to_ratchet() {
    use crate::{derive_channel_secrets, MIN_PASSWORD_LEN};

    let hub_pin = [0x5Au8; 32];
    let other_pin = [0xA5u8; 32];

    // Weak raw password (< 12 chars) is rejected BEFORE HKDF expansion.
    assert!(matches!(
        derive_channel_secrets("short11char", &hub_pin),
        Err(CryptoError::WeakPassword {
            min_len: MIN_PASSWORD_LEN
        })
    ));

    let raw_pw = "Orbinvexa-Strong-Channel-Pass#2026";
    let mat_a = derive_channel_secrets(raw_pw, &hub_pin).expect("derive channel secrets");
    let mat_a2 = derive_channel_secrets(raw_pw, &hub_pin).expect("deterministic derive");
    let mat_b = derive_channel_secrets(raw_pw, &other_pin).expect("derive other pin");

    // Hub join secret differs from raw password, is 64-char hex, and is distinct from e2e_psk.
    assert_ne!(mat_a.hub_join_secret.as_str(), raw_pw);
    assert_eq!(mat_a.hub_join_secret.len(), 64);
    assert_eq!(mat_a.hub_join_secret.as_str(), mat_a2.hub_join_secret.as_str());
    assert_eq!(mat_a.e2e_psk.as_ref(), mat_a2.e2e_psk.as_ref());
    assert_ne!(mat_a.hub_join_secret.as_str(), mat_b.hub_join_secret.as_str());
    assert_ne!(mat_a.e2e_psk.as_ref(), mat_b.e2e_psk.as_ref());
    assert!(format!("{mat_a:?}").contains("[REDACTED]"));

    // Double Ratchet initialized with matching e2e_psk decrypts cleanly; mismatched/missing PSK fails.
    let init_eph = DhKeyPair::generate();
    let resp_kp = DhKeyPair::generate();
    let init_ss = init_eph
        .diffie_hellman(&resp_kp.public_key())
        .expect("init dh");
    let resp_ss = resp_kp
        .diffie_hellman(&init_eph.public_key())
        .expect("resp dh");
    let resp_ss_bad = SecretKeyBytes::new(*resp_ss.as_bytes());
    let resp_kp_bad = DhKeyPair::generate();

    let mut alice = RatchetSession::init_initiator_with_psk(
        init_ss,
        resp_kp.public_key(),
        Some(&*mat_a.e2e_psk),
    )
    .expect("alice psk");
    let mut bob = RatchetSession::init_responder_with_psk(
        resp_ss,
        resp_kp,
        Some(&*mat_a.e2e_psk),
    )
    .expect("bob psk");
    let mut rogue = RatchetSession::init_responder_with_psk(resp_ss_bad, resp_kp_bad, None)
        .expect("rogue no psk");

    let enc = alice.encrypt(b"secret-exec", b"ad").expect("enc");
    assert_eq!(bob.decrypt(&enc, b"ad").expect("bob dec").as_slice(), b"secret-exec");
    assert!(rogue.decrypt(&enc, b"ad").is_err());
}
