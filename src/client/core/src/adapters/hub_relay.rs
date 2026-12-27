//! `quinn` QUIC implementation of [`TransportPort`] connecting to `orbinvexa-hub`.

use proto::{ControlMsg, PeerId, StreamType};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncRead;
use tokio::sync::Mutex;

use crate::adapters::framing::{
    read_control_frame, read_relay_header, write_control_frame, write_relay_header,
};
use crate::adapters::tls::build_quic_client_config;
use crate::domain::HubEndpointConfig;
use crate::error::ClientError;
use crate::ports::{BoxFuture, IncomingRelayStream, RelayStream, TransportPort};

/// Maximum duration allowed to read the 5-byte blind relay header on an accepted stream.
///
/// Consistent with `HANDSHAKE_TIMEOUT`, ensuring a compromised Hub transmitting 1-4 partial
/// bytes cannot stall the main stream accept loop indefinitely.
pub const RELAY_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Reads the 5-byte blind relay prefix within `timeout`, returning [`ClientError::Timeout`]
/// if the header does not complete before the deadline elapses.
pub async fn read_relay_header_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<(PeerId, StreamType), ClientError> {
    tokio::time::timeout(timeout, read_relay_header(reader))
        .await
        .map_err(|_| ClientError::Timeout)?
}

/// QUIC client adapter implementing [`TransportPort`] over `orbinvexa-hub`.
pub struct HubRelayTransport {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    pending_capabilities: Mutex<Option<ControlMsg>>,
    ctrl_send: Mutex<quinn::SendStream>,
    ctrl_recv: Mutex<quinn::RecvStream>,
    peer_cert_sha256: Option<String>,
}

impl HubRelayTransport {
    /// Connects to `orbinvexa-hub`, verifies TLS pin, receives mandatory `ServerCapabilities`
    /// BEFORE transmitting any client data, and prepares Stream 0 for Control messages.
    pub async fn connect(config: &HubEndpointConfig) -> Result<Arc<Self>, ClientError> {
        let client_cfg = build_quic_client_config(config.tls_pin.clone())?;

        let local_bind = match config.hub_addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };

        let mut endpoint = quinn::Endpoint::client(local_bind)
            .map_err(|err| ClientError::Transport(format!("failed to bind client UDP socket: {err}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(config.hub_addr, &config.server_name)
            .map_err(|err| ClientError::Transport(format!("QUIC connect error: {err}")))?;

        let connection = connecting
            .await
            .map_err(|err| ClientError::Transport(format!("QUIC handshake failed: {err}")))?;

        let peer_cert_sha256 = extract_peer_cert_sha256(&connection);

        // Mandatory transparency step: read the Hub's proactive ServerCapabilities uni stream
        // BEFORE opening Stream 0 or transmitting any auth/channel/nickname metadata.
        let mut cap_recv = connection.accept_uni().await.map_err(|err| {
            ClientError::Transport(format!(
                "hub did not send initial ServerCapabilities stream: {err}"
            ))
        })?;
        let capabilities = read_control_frame(&mut cap_recv).await?.ok_or_else(|| {
            ClientError::Transport("hub closed ServerCapabilities stream prematurely".to_string())
        })?;

        // Stream 0: dedicated Hub Control Stream (lazy in QUIC until first write).
        let (ctrl_send, ctrl_recv) = connection
            .open_bi()
            .await
            .map_err(|err| ClientError::Transport(format!("failed to open control stream: {err}")))?;

        Ok(Arc::new(Self {
            endpoint,
            connection,
            pending_capabilities: Mutex::new(Some(capabilities)),
            ctrl_send: Mutex::new(ctrl_send),
            ctrl_recv: Mutex::new(ctrl_recv),
            peer_cert_sha256,
        }))
    }
}

impl TransportPort for HubRelayTransport {
    fn send_control(&self, msg: ControlMsg) -> BoxFuture<'_, Result<(), ClientError>> {
        Box::pin(async move {
            let mut guard = self.ctrl_send.lock().await;
            write_control_frame(&mut *guard, &msg).await
        })
    }

    fn recv_control(&self) -> BoxFuture<'_, Result<Option<ControlMsg>, ClientError>> {
        Box::pin(async move {
            {
                let mut pending = self.pending_capabilities.lock().await;
                if let Some(caps) = pending.take() {
                    return Ok(Some(caps));
                }
            }
            let mut guard = self.ctrl_recv.lock().await;
            read_control_frame(&mut *guard).await
        })
    }

    fn open_relay_stream(
        &self,
        target: PeerId,
        stream_type: StreamType,
    ) -> BoxFuture<'_, Result<RelayStream, ClientError>> {
        Box::pin(async move {
            let (mut send, recv) = self.connection.open_bi().await.map_err(|err| {
                ClientError::Transport(format!("failed to open blind relay stream: {err}"))
            })?;
            write_relay_header(&mut send, target, stream_type).await?;
            Ok(RelayStream::new(send, recv))
        })
    }

    fn accept_relay_stream(
        &self,
    ) -> BoxFuture<'_, Result<Option<IncomingRelayStream>, ClientError>> {
        Box::pin(async move {
            let (mut send, mut recv) = match self.connection.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return Ok(None),
            };
            let (source_peer_id, stream_type) =
                match read_relay_header_with_timeout(&mut recv, RELAY_HEADER_TIMEOUT).await {
                    Ok(header) => header,
                    Err(err) => {
                        let _ = send.reset(1u32.into());
                        return Err(err);
                    }
                };
            Ok(Some(IncomingRelayStream {
                source_peer_id,
                stream_type,
                stream: RelayStream::new(send, recv),
            }))
        })
    }

    fn peer_cert_sha256_hex(&self) -> Option<String> {
        self.peer_cert_sha256.clone()
    }

    fn close(&self) {
        self.connection.close(0u32.into(), b"client closed");
        self.endpoint.close(0u32.into(), b"client closed");
    }
}

fn extract_peer_cert_sha256(connection: &quinn::Connection) -> Option<String> {
    let identity = connection.peer_identity()?;
    let certs = identity.downcast_ref::<Vec<CertificateDer<'static>>>()?;
    let leaf = certs.first()?;
    let digest = Sha256::digest(leaf.as_ref());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}
