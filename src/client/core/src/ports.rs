//! Hexagonal transport port isolating client logic from QUIC (`quinn`).

use proto::{ControlMsg, PeerId, StreamType};
use std::future::Future;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::ClientError;

/// Boxed future helper for object-safe async transport ports.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-agnostic bidirectional byte stream over a blind relay channel.
pub struct RelayStream {
    pub send: Pin<Box<dyn AsyncWrite + Send + Unpin>>,
    pub recv: Pin<Box<dyn AsyncRead + Send + Unpin>>,
}

impl RelayStream {
    /// Wraps any `AsyncWrite` + `AsyncRead` pair as a [`RelayStream`].
    pub fn new<W, R>(send: W, recv: R) -> Self
    where
        W: AsyncWrite + Send + Unpin + 'static,
        R: AsyncRead + Send + Unpin + 'static,
    {
        Self {
            send: Box::pin(send),
            recv: Box::pin(recv),
        }
    }
}

/// Incoming blind-relayed stream accepted from a remote peer via `orbinvexa-hub`.
pub struct IncomingRelayStream {
    pub source_peer_id: PeerId,
    pub stream_type: StreamType,
    pub stream: RelayStream,
}

/// Hexagonal port abstracting control-plane messaging and multiplexed blind-relay streams.
pub trait TransportPort: Send + Sync {
    /// Sends a control-plane message to the Hub (Stream 0).
    fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>>;

    /// Receives the next control-plane message from the Hub (Stream 0).
    fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>>;

    /// Opens a fresh isolated blind-relay stream targeting `target` with `stream_type`.
    fn open_relay_stream(
        &self,
        target: PeerId,
        stream_type: StreamType,
    ) -> BoxFuture<'_, Result<RelayStream, ClientError>>;

    /// Accepts the next incoming blind-relay stream forwarded by the Hub.
    fn accept_relay_stream(
        &self,
    ) -> BoxFuture<'_, Result<Option<IncomingRelayStream>, ClientError>>;

    /// Returns the connected Hub's leaf TLS certificate SHA-256 hex digest, if available.
    fn peer_cert_sha256_hex(&self) -> Option<String> {
        None
    }

    /// Closes the underlying transport connection cleanly.
    fn close(&self);
}
