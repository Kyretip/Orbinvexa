//! Double Ratchet E2E encrypted stream session over a [`RelayStream`] with
//! mutual Ed25519 authentication, channel `e2e_psk` binding (`ORBX-01`), stream route binding
//! (`ORBX-02`), and 64-bit BLAKE3 Connection SAS (`XXXX-XXXX-XXXX-XXXX`, `ORBX-07`).

use crypto::{
    CryptoError, DhKeyPair, EncryptedMessage, HANDSHAKE_ACK_V2_DOMAIN, HANDSHAKE_INIT_V2_DOMAIN,
    IdentityKeyPair, IdentityPublicKey, PublicKeyBytes, RatchetSession,
    build_handshake_ack_v2_transcript, build_handshake_init_v2_transcript, derive_connection_sas,
};
use proto::{BincodeCodec, E2eMsg, ErrorCode, MessageCodec, PeerId, StreamType};
use std::fmt;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use crate::adapters::framing::{
    IncrementalFrameReader, MAX_E2E_FRAME_BYTES, read_handshake_frame, write_encrypted_frame,
    write_handshake_frame,
};
use crate::error::ClientError;
use crate::ports::RelayStream;

/// Default E2E `exec` keep-alive heartbeat interval (20s — strictly below Hub's 60s
/// blind-relay `STREAM_INACTIVITY_TIMEOUT` so both stream halves remain active).
pub const EXEC_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);

/// Channel, canonical Hub TLS pin, local PeerId, and optional `e2e_psk` context cryptographically
/// bound into `HandshakeInitV2` / `HandshakeAckV2` (`ORBX-01`, `ORBX-02`, `ORBX-07`).
#[derive(Clone)]
pub struct HandshakeContext {
    pub channel_id: String,
    pub hub_pin_bytes: [u8; 32],
    /// Local peer ID assigned by the Hub (`initiator_peer_id` on Controller, `target_peer_id` on Node).
    pub self_peer_id: PeerId,
    /// Domain-separated channel E2E pre-shared key (NEVER sent to Hub; `None` only for passwordless channels).
    pub e2e_psk: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for HandshakeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeContext")
            .field("channel_id", &self.channel_id)
            .field("self_peer_id", &self.self_peer_id)
            .field("has_e2e_psk", &self.e2e_psk.is_some())
            .finish()
    }
}

/// End-to-end encrypted bidirectional stream powered by Signal-like [`RatchetSession`].
///
/// Every message or file chunk sent over this stream advances the symmetric ratchet
/// (producing a single-use ChaCha20-Poly1305 key), and every turn switch rotates the
/// ephemeral X25519 DH keypair.
pub struct E2eStreamSession {
    peer_id: PeerId,
    stream_type: StreamType,
    stream: RelayStream,
    recv_reader: IncrementalFrameReader,
    ratchet: RatchetSession,
    codec: BincodeCodec,
    remote_identity: Option<IdentityPublicKey>,
    connection_sas: Option<String>,
}

impl E2eStreamSession {
    /// Zero-Trust **Initiator (Controller)** handshake (`HandshakeInitV2` -> `HandshakeAckV2`):
    /// - Signs channel + canonical Hub SHA-256 pin + `(initiator_peer_id, target_peer_id, stream_type)`
    ///   + ephemeral X25519 pubkey + optional `e2e_psk` with `controller_identity`.
    /// - Strictly verifies the Node's Ed25519 `HandshakeAckV2` signature (bound to `e2e_psk` & route).
    /// - Enforces Node identity pinning (`pinned_node_key`) to catch active Hub MITM.
    /// - Mixes `e2e_psk` into `RatchetSession` initial root key and derives the 64-bit Connection SAS.
    pub async fn connect_initiator_authenticated(
        peer_id: PeerId,
        stream_type: StreamType,
        mut stream: RelayStream,
        ctx: &HandshakeContext,
        controller_identity: &IdentityKeyPair,
        pinned_node_key: Option<IdentityPublicKey>,
    ) -> Result<Self, ClientError> {
        let initiator_peer_id = ctx.self_peer_id.as_u32();
        let target_peer_id = peer_id.as_u32();
        let stream_type_u8 = stream_type.as_u8();
        let psk_ref = ctx.e2e_psk.as_deref();

        if initiator_peer_id == 0 || target_peer_id == 0 || initiator_peer_id == target_peer_id {
            return Err(ClientError::PolicyViolation(format!(
                "invalid E2E handshake peer routing tuple (initiator={initiator_peer_id}, target={target_peer_id})"
            )));
        }

        let ephemeral = DhKeyPair::generate();
        let init_eph_bytes = *ephemeral.public_key().as_bytes();
        let ctrl_pk_bytes = *controller_identity.public_key().as_bytes();

        let init_transcript = build_handshake_init_v2_transcript(
            &ctx.channel_id,
            &ctx.hub_pin_bytes,
            initiator_peer_id,
            target_peer_id,
            stream_type_u8,
            &init_eph_bytes,
            psk_ref,
        );
        let init_sig = controller_identity.sign(HANDSHAKE_INIT_V2_DOMAIN, &init_transcript);

        write_handshake_frame(
            &mut stream.send,
            &E2eMsg::HandshakeInitV2 {
                ephemeral_public_key: init_eph_bytes,
                controller_public_key: ctrl_pk_bytes,
                signature: init_sig,
            },
        )
        .await?;

        let ack = read_handshake_frame(&mut stream.recv)
            .await?
            .ok_or_else(|| {
                ClientError::PeerDisconnected(
                    "peer closed stream during authenticated E2E handshake".to_string(),
                )
            })?;

        let (remote_eph_bytes, node_pk_bytes, node_sig) = match ack {
            E2eMsg::HandshakeAckV2 {
                ephemeral_public_key,
                node_public_key,
                signature,
            } => (ephemeral_public_key, node_public_key, signature),
            E2eMsg::Error { code, msg, .. } => return Err(ClientError::Remote { code, msg }),
            E2eMsg::HandshakeAck { .. } => {
                return Err(ClientError::PolicyViolation(
                    "remote peer replied with unauthenticated legacy HandshakeAck; Ed25519 HandshakeAckV2 required"
                        .to_string(),
                ));
            }
            _ => {
                return Err(ClientError::InvalidArgument(
                    "expected HandshakeAckV2 from remote peer".to_string(),
                ));
            }
        };

        let node_pk = IdentityPublicKey::new(node_pk_bytes);
        if let Some(expected_node_pk) = pinned_node_key
            && !expected_node_pk.ct_eq(&node_pk)
        {
            return Err(ClientError::PolicyViolation(format!(
                "possible Hub MITM detected: peer {peer_id} presented a different Node Ed25519 identity key"
            )));
        }

        let ack_transcript = build_handshake_ack_v2_transcript(
            &ctx.channel_id,
            &ctx.hub_pin_bytes,
            initiator_peer_id,
            target_peer_id,
            stream_type_u8,
            &init_eph_bytes,
            &remote_eph_bytes,
            &ctrl_pk_bytes,
            psk_ref,
        );
        node_pk.verify(HANDSHAKE_ACK_V2_DOMAIN, &ack_transcript, &node_sig)?;

        let remote_pub = PublicKeyBytes::new(remote_eph_bytes);
        let shared_secret = ephemeral.diffie_hellman(&remote_pub)?;
        let ratchet = RatchetSession::init_initiator_with_psk(shared_secret, remote_pub, psk_ref)?;
        let sas = derive_connection_sas(
            &ctx.channel_id,
            &ctx.hub_pin_bytes,
            &ctrl_pk_bytes,
            &node_pk_bytes,
        );

        Ok(Self {
            peer_id,
            stream_type,
            stream,
            recv_reader: IncrementalFrameReader::new(),
            ratchet,
            codec: BincodeCodec::with_limit(MAX_E2E_FRAME_BYTES as u64),
            remote_identity: Some(node_pk),
            connection_sas: Some(sas),
        })
    }

    /// Zero-Trust **Responder (Node)** handshake (`HandshakeInitV2` -> `HandshakeAckV2`):
    /// - Strictly rejects unsigned legacy `HandshakeInit` frames before Ratchet setup.
    /// - Verifies `controller_public_key == expected_controller_key` in constant time.
    /// - Enforces `(initiator_peer_id == incoming.source_peer_id, target_peer_id == self_peer_id, stream_type)`
    ///   and optional `e2e_psk` binding in Controller's Ed25519 signature (`ORBX-01`, `ORBX-02`).
    /// - Signs `HandshakeAckV2` with `node_identity` and derives the 64-bit Connection SAS (`ORBX-07`).
    pub async fn accept_responder_authenticated(
        peer_id: PeerId,
        stream_type: StreamType,
        mut stream: RelayStream,
        ctx: &HandshakeContext,
        node_identity: &IdentityKeyPair,
        expected_controller_key: IdentityPublicKey,
    ) -> Result<Self, ClientError> {
        let initiator_peer_id = peer_id.as_u32();
        let target_peer_id = ctx.self_peer_id.as_u32();
        let stream_type_u8 = stream_type.as_u8();
        let psk_ref = ctx.e2e_psk.as_deref();

        if initiator_peer_id == 0 || target_peer_id == 0 || initiator_peer_id == target_peer_id {
            let _ = write_handshake_frame(
                &mut stream.send,
                &E2eMsg::Error {
                    id: None,
                    code: ErrorCode::PolicyViolation,
                    msg: "invalid incoming relay stream peer routing tuple".to_string(),
                },
            )
            .await;
            return Err(ClientError::PolicyViolation(format!(
                "invalid incoming E2E stream peer routing tuple (initiator={initiator_peer_id}, target={target_peer_id})"
            )));
        }

        let init = read_handshake_frame(&mut stream.recv)
            .await?
            .ok_or_else(|| {
                ClientError::Transport(
                    "peer closed stream before authenticated HandshakeInitV2".to_string(),
                )
            })?;

        let (remote_eph_bytes, ctrl_pk_bytes, ctrl_sig) = match init {
            E2eMsg::HandshakeInitV2 {
                ephemeral_public_key,
                controller_public_key,
                signature,
            } => (ephemeral_public_key, controller_public_key, signature),
            E2eMsg::HandshakeInit { .. } => {
                let _ = write_handshake_frame(
                    &mut stream.send,
                    &E2eMsg::Error {
                        id: None,
                        code: ErrorCode::AuthFailed,
                        msg: "unauthenticated legacy HandshakeInit rejected; Ed25519 HandshakeInitV2 required"
                            .to_string(),
                    },
                )
                .await;
                return Err(ClientError::PolicyViolation(
                    "rejected unauthenticated legacy HandshakeInit on pinned Node".to_string(),
                ));
            }
            _ => {
                let _ = write_handshake_frame(
                    &mut stream.send,
                    &E2eMsg::Error {
                        id: None,
                        code: ErrorCode::InvalidMessage,
                        msg: "expected HandshakeInitV2 on incoming E2E stream".to_string(),
                    },
                )
                .await;
                return Err(ClientError::InvalidArgument(
                    "expected HandshakeInitV2 on incoming E2E stream".to_string(),
                ));
            }
        };

        let presented_ctrl_pk = IdentityPublicKey::new(ctrl_pk_bytes);
        if !expected_controller_key.ct_eq(&presented_ctrl_pk) {
            let _ = write_handshake_frame(
                &mut stream.send,
                &E2eMsg::Error {
                    id: None,
                    code: ErrorCode::AuthFailed,
                    msg: "unauthorized controller Ed25519 identity key".to_string(),
                },
            )
            .await;
            return Err(ClientError::PolicyViolation(
                "rejected unauthorized controller Ed25519 public key".to_string(),
            ));
        }

        let init_transcript = build_handshake_init_v2_transcript(
            &ctx.channel_id,
            &ctx.hub_pin_bytes,
            initiator_peer_id,
            target_peer_id,
            stream_type_u8,
            &remote_eph_bytes,
            psk_ref,
        );
        if expected_controller_key
            .verify(HANDSHAKE_INIT_V2_DOMAIN, &init_transcript, &ctrl_sig)
            .is_err()
        {
            let _ = write_handshake_frame(
                &mut stream.send,
                &E2eMsg::Error {
                    id: None,
                    code: ErrorCode::AuthFailed,
                    msg: "invalid controller Ed25519 handshake signature (possible stream misrouting or PSK mismatch)".to_string(),
                },
            )
            .await;
            return Err(ClientError::Crypto(CryptoError::SignatureVerificationFailed));
        }

        let remote_pub = PublicKeyBytes::new(remote_eph_bytes);
        let responder_kp = DhKeyPair::generate();
        let responder_eph_bytes = *responder_kp.public_key().as_bytes();
        let shared_secret = responder_kp.diffie_hellman(&remote_pub)?;
        let ratchet = RatchetSession::init_responder_with_psk(shared_secret, responder_kp, psk_ref)?;

        let node_pk_bytes = *node_identity.public_key().as_bytes();
        let ack_transcript = build_handshake_ack_v2_transcript(
            &ctx.channel_id,
            &ctx.hub_pin_bytes,
            initiator_peer_id,
            target_peer_id,
            stream_type_u8,
            &remote_eph_bytes,
            &responder_eph_bytes,
            &ctrl_pk_bytes,
            psk_ref,
        );
        let node_sig = node_identity.sign(HANDSHAKE_ACK_V2_DOMAIN, &ack_transcript);

        write_handshake_frame(
            &mut stream.send,
            &E2eMsg::HandshakeAckV2 {
                ephemeral_public_key: responder_eph_bytes,
                node_public_key: node_pk_bytes,
                signature: node_sig,
            },
        )
        .await?;

        let sas = derive_connection_sas(
            &ctx.channel_id,
            &ctx.hub_pin_bytes,
            &ctrl_pk_bytes,
            &node_pk_bytes,
        );

        Ok(Self {
            peer_id,
            stream_type,
            stream,
            recv_reader: IncrementalFrameReader::new(),
            ratchet,
            codec: BincodeCodec::with_limit(MAX_E2E_FRAME_BYTES as u64),
            remote_identity: Some(presented_ctrl_pk),
            connection_sas: Some(sas),
        })
    }

    /// Legacy/unpinned initiator handshake (`HandshakeInit` -> `HandshakeAck`) retained solely for
    /// explicit `--allow-unpinned-controller` opt-in and low-level ratchet unit tests.
    pub async fn connect_initiator(
        peer_id: PeerId,
        stream_type: StreamType,
        mut stream: RelayStream,
    ) -> Result<Self, ClientError> {
        let ephemeral = DhKeyPair::generate();
        write_handshake_frame(
            &mut stream.send,
            &E2eMsg::HandshakeInit {
                public_key: *ephemeral.public_key().as_bytes(),
            },
        )
        .await?;

        let ack = read_handshake_frame(&mut stream.recv)
            .await?
            .ok_or_else(|| {
                ClientError::PeerDisconnected(
                    "peer closed stream during E2E handshake".to_string(),
                )
            })?;

        let remote_pub = match ack {
            E2eMsg::HandshakeAck { public_key } => PublicKeyBytes::new(public_key),
            E2eMsg::Error { code, msg, .. } => return Err(ClientError::Remote { code, msg }),
            _ => {
                return Err(ClientError::InvalidArgument(
                    "expected HandshakeAck from remote peer".to_string(),
                ));
            }
        };

        let shared_secret = ephemeral.diffie_hellman(&remote_pub)?;
        let ratchet = RatchetSession::init_initiator(shared_secret, remote_pub)?;

        Ok(Self {
            peer_id,
            stream_type,
            stream,
            recv_reader: IncrementalFrameReader::new(),
            ratchet,
            codec: BincodeCodec::with_limit(MAX_E2E_FRAME_BYTES as u64),
            remote_identity: None,
            connection_sas: None,
        })
    }

    /// Legacy/unpinned responder handshake (`HandshakeInit` -> `HandshakeAck`) retained solely for
    /// explicit `--allow-unpinned-controller` opt-in and low-level ratchet unit tests.
    pub async fn accept_responder(
        peer_id: PeerId,
        stream_type: StreamType,
        mut stream: RelayStream,
    ) -> Result<Self, ClientError> {
        let init = read_handshake_frame(&mut stream.recv)
            .await?
            .ok_or_else(|| {
                ClientError::Transport("peer closed stream before HandshakeInit".to_string())
            })?;

        let remote_pub = match init {
            E2eMsg::HandshakeInit { public_key } => PublicKeyBytes::new(public_key),
            E2eMsg::HandshakeInitV2 {
                ephemeral_public_key,
                ..
            } => PublicKeyBytes::new(ephemeral_public_key),
            _ => {
                return Err(ClientError::InvalidArgument(
                    "expected HandshakeInit on incoming E2E stream".to_string(),
                ));
            }
        };

        let responder_kp = DhKeyPair::generate();
        let responder_pub = responder_kp.public_key();
        let shared_secret = responder_kp.diffie_hellman(&remote_pub)?;
        let ratchet = RatchetSession::init_responder(shared_secret, responder_kp)?;

        write_handshake_frame(
            &mut stream.send,
            &E2eMsg::HandshakeAck {
                public_key: *responder_pub.as_bytes(),
            },
        )
        .await?;

        Ok(Self {
            peer_id,
            stream_type,
            stream,
            recv_reader: IncrementalFrameReader::new(),
            ratchet,
            codec: BincodeCodec::with_limit(MAX_E2E_FRAME_BYTES as u64),
            remote_identity: None,
            connection_sas: None,
        })
    }

    /// Returns the remote peer ID bound to this session.
    #[inline]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Returns the stream type bound to this session's AEAD associated data.
    #[inline]
    pub const fn stream_type(&self) -> StreamType {
        self.stream_type
    }

    /// Returns the verified remote Ed25519 identity key (populated for `Handshake*V2` sessions).
    #[inline]
    pub const fn remote_identity(&self) -> Option<IdentityPublicKey> {
        self.remote_identity
    }

    /// Returns the derived 64-bit BLAKE3 Connection SAS (`XXXX-XXXX-XXXX-XXXX`), if authenticated.
    #[inline]
    pub fn connection_sas(&self) -> Option<&str> {
        self.connection_sas.as_deref()
    }

    /// Encrypts and transmits an [`E2eMsg`] through the Double Ratchet.
    pub async fn send_msg(&mut self, msg: &E2eMsg) -> Result<(), ClientError> {
        let plaintext = Zeroizing::new(self.codec.encode(msg)?);
        let ad = [self.stream_type.as_u8()];
        let encrypted = self.ratchet.encrypt(&plaintext, &ad)?;
        drop(plaintext);
        write_encrypted_frame(&mut self.stream.send, &encrypted).await
    }

    /// Receives and decrypts the next [`E2eMsg`] from the Double Ratchet.
    ///
    /// Returns `Ok(None)` cleanly on stream EOF. This method is cancellation-safe
    /// inside `tokio::select!` loops because partial frame reads are retained in `recv_reader`.
    pub async fn recv_msg(&mut self) -> Result<Option<E2eMsg>, ClientError> {
        let Some(wire) = self
            .recv_reader
            .read_frame(&mut self.stream.recv, MAX_E2E_FRAME_BYTES)
            .await?
        else {
            return Ok(None);
        };
        let encrypted = EncryptedMessage::from_bytes(&wire)?;
        let ad = [self.stream_type.as_u8()];
        let plaintext = self.ratchet.decrypt(&encrypted, &ad)?;
        let msg = self.codec.decode_e2e_compat(&plaintext)?;
        Ok(Some(msg))
    }

    /// Waits for the final response to an `ExecRequest` while:
    /// - Silently consuming incoming encrypted [`E2eMsg::ExecHeartbeat`] frames from the Node, and
    /// - Periodically transmitting encrypted [`E2eMsg::ExecHeartbeat`] frames every `heartbeat_interval`
    ///   so the Client→Node direction of Hub's blind relay also stays active beyond 60s.
    pub async fn recv_exec_response_with_heartbeat(
        &mut self,
        request_id: u64,
        heartbeat_interval: Duration,
    ) -> Result<Option<E2eMsg>, ClientError> {
        let interval = if heartbeat_interval.is_zero() {
            EXEC_HEARTBEAT_INTERVAL
        } else {
            heartbeat_interval
        };
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // consume immediate t=0 tick

        loop {
            enum Step {
                Msg(Result<Option<E2eMsg>, ClientError>),
                Tick,
            }

            let step = tokio::select! {
                biased;
                res = self.recv_msg() => Step::Msg(res),
                _ = ticker.tick() => Step::Tick,
            };

            match step {
                Step::Tick => {
                    self.send_msg(&E2eMsg::ExecHeartbeat { id: request_id })
                        .await?;
                }
                Step::Msg(res) => match res? {
                    Some(E2eMsg::ExecHeartbeat { .. }) => continue,
                    other => return Ok(other),
                },
            }
        }
    }

    /// Gracefully shuts down the write half of the underlying stream.
    pub async fn shutdown(mut self) {
        let _ = self.stream.send.shutdown().await;
    }
}
