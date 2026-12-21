//! `quinn`-based QUIC blind relay transport adapter.

pub mod framing;
pub mod server;
pub mod tls;

pub use server::QuicHubServer;
pub use tls::{
    ORBINVEXA_ALPN, TlsCertInfo, generate_self_signed_server_config,
    load_or_create_persistent_server_config,
};
