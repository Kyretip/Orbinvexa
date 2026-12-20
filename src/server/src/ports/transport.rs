//! Transport abstraction ports for control notifications and endpoint lifecycle.

use proto::ControlMsg;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use crate::error::HubError;

/// Asynchronous control-plane sink for pushing [`ControlMsg`] notifications to a peer.
pub trait PeerControlSink: Send + Sync {
    /// Queues a control-plane message for delivery to the peer (non-blocking best-effort).
    fn send_control(&self, msg: ControlMsg);
}

/// Boxed future helper for object-safe async port methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Port exposed by the QUIC transport adapter to support runtime port rebinding.
pub trait RelayEndpointPort: Send + Sync {
    /// Returns the currently bound socket address accepting new connections.
    fn active_addr(&self) -> SocketAddr;

    /// Binds a new listener on `new_port`, redirects new connections there,
    /// and drains the previous endpoint without dropping existing peers.
    fn rebind(&self, new_port: u16) -> BoxFuture<'_, Result<SocketAddr, HubError>>;
}
