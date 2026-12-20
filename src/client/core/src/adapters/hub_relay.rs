//! `quinn` QUIC implementation of [`TransportPort`] connecting to `orbinvexa-hub`.

use proto::{ControlMsg, PeerId, StreamType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::adapters::framing::{
    read_control_frame, read_relay_header, write_control_frame, write_relay_header,
};
use crate::adapters::tls::build_quic_client_config;
use crate::domain::HubEndpointConfig;
use crate::error::ClientError;
use crate::ports::{BoxFuture, IncomingRelayStream, RelayStream, TransportPort};

/// QUIC client adapter implementing [`TransportPort`] over `orbinvexa-hub`.
pub struct HubRelayTransport {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    ctrl_send: Mutex<quinn::SendStream>,
    ctrl_recv: Mutex<quinn::RecvStream>,
}

impl HubRelayTransport {
    /// Connects to `orbinvexa-hub`, verifies TLS pin, and opens Stream 0 for Control messages.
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

        // Stream 0: dedicated Hub Control Stream.
        let (ctrl_send, ctrl_recv) = connection
            .open_bi()
            .await
            .map_err(|err| ClientError::Transport(format!("failed to open control stream: {err}")))?;

        Ok(Arc::new(Self {
            endpoint,
            connection,
            ctrl_send: Mutex::new(ctrl_send),
            ctrl_recv: Mutex::new(ctrl_recv),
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
            let (send, mut recv) = match self.connection.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return Ok(None),
            };
            let (source_peer_id, stream_type) = read_relay_header(&mut recv).await?;
            Ok(Some(IncomingRelayStream {
                source_peer_id,
                stream_type,
                stream: RelayStream::new(send, recv),
            }))
        })
    }

    fn close(&self) {
        self.connection.close(0u32.into(), b"client closed");
        self.endpoint.close(0u32.into(), b"client closed");
    }
}
