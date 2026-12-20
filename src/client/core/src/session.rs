//! Double Ratchet E2E encrypted stream session over a [`RelayStream`].

use crypto::{DhKeyPair, PublicKeyBytes, RatchetSession};
use proto::{BincodeCodec, E2eMsg, MessageCodec, PeerId, StreamType};
use tokio::io::AsyncWriteExt;

use crate::adapters::framing::{
    MAX_E2E_FRAME_BYTES, read_encrypted_frame, read_handshake_frame, write_encrypted_frame,
    write_handshake_frame,
};
use crate::error::ClientError;
use crate::ports::RelayStream;

/// End-to-end encrypted bidirectional stream powered by Signal-like [`RatchetSession`].
///
/// Every message or file chunk sent over this stream advances the symmetric ratchet
/// (producing a single-use ChaCha20-Poly1305 key), and every turn switch rotates the
/// ephemeral X25519 DH keypair.
pub struct E2eStreamSession {
    peer_id: PeerId,
    stream_type: StreamType,
    stream: RelayStream,
    ratchet: RatchetSession,
    codec: BincodeCodec,
}

impl E2eStreamSession {
    /// Initiator side (Host): performs 1-RTT X25519 handshake (`HandshakeInit` -> `HandshakeAck`)
    /// and initializes the Double Ratchet session.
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
            ratchet,
            codec: BincodeCodec::with_limit(MAX_E2E_FRAME_BYTES as u64),
        })
    }

    /// Responder side (Node): receives `HandshakeInit`, sends `HandshakeAck`,
    /// and initializes the Double Ratchet responder session.
    pub async fn accept_responder(
        peer_id: PeerId,
        stream_type: StreamType,
        mut stream: RelayStream,
    ) -> Result<Self, ClientError> {
        let init = read_handshake_frame(&mut stream.recv)
            .await?
            .ok_or_else(|| ClientError::Transport("peer closed stream before HandshakeInit".to_string()))?;

        let remote_pub = match init {
            E2eMsg::HandshakeInit { public_key } => PublicKeyBytes::new(public_key),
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
            ratchet,
            codec: BincodeCodec::with_limit(MAX_E2E_FRAME_BYTES as u64),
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

    /// Encrypts and transmits an [`E2eMsg`] through the Double Ratchet.
    pub async fn send_msg(&mut self, msg: &E2eMsg) -> Result<(), ClientError> {
        let mut plaintext = self.codec.encode(msg)?;
        let ad = [self.stream_type.as_u8()];
        let encrypted = self.ratchet.encrypt(&plaintext, &ad)?;
        zeroize::Zeroize::zeroize(&mut plaintext);
        write_encrypted_frame(&mut self.stream.send, &encrypted).await
    }

    /// Receives and decrypts the next [`E2eMsg`] from the Double Ratchet.
    ///
    /// Returns `Ok(None)` cleanly on stream EOF.
    pub async fn recv_msg(&mut self) -> Result<Option<E2eMsg>, ClientError> {
        let Some(encrypted) = read_encrypted_frame(&mut self.stream.recv).await? else {
            return Ok(None);
        };
        let ad = [self.stream_type.as_u8()];
        let plaintext = self.ratchet.decrypt(&encrypted, &ad)?;
        let msg: E2eMsg = self.codec.decode(&plaintext)?;
        Ok(Some(msg))
    }

    /// Gracefully shuts down the write half of the underlying stream.
    pub async fn shutdown(mut self) {
        let _ = self.stream.send.shutdown().await;
    }
}
