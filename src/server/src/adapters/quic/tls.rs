//! Self-signed TLS 1.3 certificate generation and fingerprint calculation for `orbinvexa-hub`.

use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

use crate::error::HubError;

/// ALPN protocol identifier negotiated over QUIC TLS 1.3.
pub const ORBINVEXA_ALPN: &[u8] = b"orbinvexa/1";

/// QUIC transport keep-alive interval (1 second).
pub const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// QUIC transport maximum idle timeout (3 seconds) for rapid disconnect detection.
pub const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(3);

/// Public certificate metadata printed on Hub startup for client pinning.
#[derive(Debug, Clone)]
pub struct TlsCertInfo {
    /// Colon-separated SHA-256 certificate fingerprint (standard TLS pin).
    pub sha256_fingerprint: String,
    /// Hex-encoded BLAKE3 certificate fingerprint.
    pub blake3_fingerprint: String,
    /// Raw DER-encoded X.509 certificate bytes (useful for tests/pinning).
    pub cert_der: Vec<u8>,
}

/// Generates a fresh self-signed TLS 1.3 certificate and constructs a `quinn::ServerConfig`.
///
/// Private key material is zeroized immediately after handoff to `rustls`.
#[allow(deprecated)]
pub fn generate_self_signed_server_config(
    subject_alt_names: Vec<String>,
) -> Result<(quinn::ServerConfig, TlsCertInfo), HubError> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|err| HubError::Tls(format!("rcgen self-signed cert failed: {err}")))?;

    let cert_der_bytes = certified.cert.der().to_vec();
    let mut key_der_bytes = certified.key_pair.serialize_der();

    let sha256_fingerprint = format_sha256_fingerprint(&cert_der_bytes);
    let blake3_fingerprint = crypto::hash_bytes(&cert_der_bytes).to_hex();

    let cert_chain = vec![CertificateDer::from(cert_der_bytes.clone())];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.clone()));
    key_der_bytes.zeroize();

    let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|err| HubError::Tls(format!("TLS 1.3 protocol version config failed: {err}")))?
    .with_no_client_auth()
    .with_single_cert(cert_chain, private_key)
    .map_err(|err| HubError::Tls(format!("rustls single cert config failed: {err}")))?;

    tls_config.alpn_protocols = vec![ORBINVEXA_ALPN.to_vec()];
    tls_config.max_early_data_size = 0;

    let quic_crypto = QuicServerConfig::try_from(tls_config)
        .map_err(|err| HubError::Tls(format!("quinn rustls server config failed: {err}")))?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE_INTERVAL));
    let idle_timeout = quinn::IdleTimeout::try_from(QUIC_MAX_IDLE_TIMEOUT)
        .map_err(|err| HubError::Transport(format!("invalid idle timeout: {err}")))?;
    transport.max_idle_timeout(Some(idle_timeout));
    server_config.transport_config(Arc::new(transport));

    Ok((
        server_config,
        TlsCertInfo {
            sha256_fingerprint,
            blake3_fingerprint,
            cert_der: cert_der_bytes,
        },
    ))
}

fn format_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 3);
    for (idx, byte) in digest.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}
