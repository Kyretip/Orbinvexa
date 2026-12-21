//! TLS 1.3 client configuration with SHA-256 / BLAKE3 certificate fingerprint pinning.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

use crate::domain::TlsPinMode;
use crate::error::ClientError;

/// ALPN protocol identifier matching `orbinvexa-hub`.
pub const ORBINVEXA_ALPN: &[u8] = b"orbinvexa/1";

/// QUIC client keep-alive interval matching Hub (10s) for brief network glitch resilience.
pub const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// QUIC client max idle timeout matching Hub (30s).
pub const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-stream QUIC receive window (1 MiB) providing symmetric backpressure.
pub const QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 1024 * 1024;

/// Per-connection QUIC receive window (4 MiB).
pub const QUIC_CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

/// Maximum concurrent bidirectional streams per connection.
pub const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = 64;

/// Maximum concurrent unidirectional streams per connection.
pub const QUIC_MAX_CONCURRENT_UNI_STREAMS: u32 = 32;

#[derive(Debug)]
struct PinnedCertVerifier {
    mode: TlsPinMode,
    provider: Arc<CryptoProvider>,
}

impl PinnedCertVerifier {
    fn verify_pin(&self, end_entity: &CertificateDer<'_>) -> Result<(), TlsError> {
        match &self.mode {
            TlsPinMode::InsecureSkipVerify => Ok(()),
            TlsPinMode::Sha256Fingerprint(expected_raw) => {
                let expected = normalize_hex(expected_raw);
                let actual = hex_lower(&Sha256::digest(end_entity.as_ref()));
                if constant_time_str_eq(&expected, &actual) {
                    Ok(())
                } else {
                    Err(TlsError::General(format!(
                        "Hub TLS SHA-256 fingerprint mismatch (got {actual})"
                    )))
                }
            }
            TlsPinMode::Blake3Fingerprint(expected_raw) => {
                let expected = normalize_hex(expected_raw);
                let actual = crypto::hash_bytes(end_entity.as_ref()).to_hex();
                if constant_time_str_eq(&expected, &actual) {
                    Ok(())
                } else {
                    Err(TlsError::General(format!(
                        "Hub TLS BLAKE3 fingerprint mismatch (got {actual})"
                    )))
                }
            }
        }
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verify_pin(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is disabled; TLS 1.3 required".to_string()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `quinn::ClientConfig` enforcing TLS 1.3, `orbinvexa/1` ALPN, and pin verification.
#[allow(deprecated)]
pub fn build_quic_client_config(pin_mode: TlsPinMode) -> Result<quinn::ClientConfig, ClientError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let _ = rustls::crypto::ring::default_provider().install_default();

    let verifier = Arc::new(PinnedCertVerifier {
        mode: pin_mode,
        provider: Arc::clone(&provider),
    });

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| ClientError::Tls(format!("TLS 1.3 config failed: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![ORBINVEXA_ALPN.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|err| ClientError::Tls(format!("quinn client TLS config failed: {err}")))?;

    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE_INTERVAL));
    let idle = quinn::IdleTimeout::try_from(QUIC_MAX_IDLE_TIMEOUT)
        .map_err(|err| ClientError::Transport(format!("invalid idle timeout: {err}")))?;
    transport.max_idle_timeout(Some(idle));
    transport.stream_receive_window(quinn::VarInt::from_u32(QUIC_STREAM_RECEIVE_WINDOW_BYTES));
    transport.receive_window(quinn::VarInt::from_u32(QUIC_CONNECTION_RECEIVE_WINDOW_BYTES));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(QUIC_MAX_CONCURRENT_UNI_STREAMS));
    client_cfg.transport_config(Arc::new(transport));

    Ok(client_cfg)
}

fn normalize_hex(input: &str) -> String {
    let trimmed = input
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| input.trim().strip_prefix("blake3:"))
        .unwrap_or(input.trim());
    trimmed
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}
