//! `quinn`-based QUIC blind relay transport adapter.

pub mod framing;
pub mod server;
pub mod tls;

pub use server::QuicHubServer;
pub use tls::{
    ORBINVEXA_ALPN, QUIC_CONNECTION_RECEIVE_WINDOW_BYTES, QUIC_KEEP_ALIVE_INTERVAL,
    QUIC_MAX_CONCURRENT_BIDI_STREAMS, QUIC_MAX_CONCURRENT_UNI_STREAMS, QUIC_MAX_IDLE_TIMEOUT,
    QUIC_STREAM_RECEIVE_WINDOW_BYTES, QuicTransportTuning, TlsCertInfo,
    generate_self_signed_server_config, generate_self_signed_server_config_with_tuning,
    load_or_create_persistent_server_config, load_or_create_persistent_server_config_with_tuning,
};
