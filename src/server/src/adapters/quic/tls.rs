//! Self-signed and persistent TLS 1.3 certificate management for `orbinvexa-hub`.
//!
//! Supports both:
//! - Persistent PEM/DER certificate + PKCS#8 private key on disk (stable SHA-256 / BLAKE3 pin across restarts)
//! - Ephemeral in-memory self-signed certificate (`--ephemeral-tls` or when paths are omitted)
//!
//! Private key material is scrubbed from RAM via `zeroize` immediately after handoff to `rustls`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

use crate::error::HubError;

/// ALPN protocol identifier negotiated over QUIC TLS 1.3.
pub const ORBINVEXA_ALPN: &[u8] = b"orbinvexa/1";

/// Default QUIC transport keep-alive interval (10 seconds) for brief network glitch resilience.
pub const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Default QUIC transport maximum idle timeout (30 seconds).
pub const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Strict per-stream QUIC receive window (1 MiB) so slow receivers backpressure senders without Hub RAM bloat.
pub const QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 1024 * 1024;

/// Per-connection QUIC receive window cap (4 MiB).
pub const QUIC_CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

/// Maximum concurrent bidirectional streams per peer connection.
pub const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = 64;

/// Maximum concurrent unidirectional streams per peer connection.
pub const QUIC_MAX_CONCURRENT_UNI_STREAMS: u32 = 32;

/// Overridable QUIC transport tuning parameters (defaults to production 10s/30s + 1 MiB/4 MiB bounds).
#[derive(Debug, Clone, Copy)]
pub struct QuicTransportTuning {
    pub keep_alive_interval: Duration,
    pub max_idle_timeout: Duration,
    pub stream_receive_window: u32,
    pub receive_window: u32,
    pub max_concurrent_bidi_streams: u32,
    pub max_concurrent_uni_streams: u32,
}

impl Default for QuicTransportTuning {
    fn default() -> Self {
        Self {
            keep_alive_interval: QUIC_KEEP_ALIVE_INTERVAL,
            max_idle_timeout: QUIC_MAX_IDLE_TIMEOUT,
            stream_receive_window: QUIC_STREAM_RECEIVE_WINDOW_BYTES,
            receive_window: QUIC_CONNECTION_RECEIVE_WINDOW_BYTES,
            max_concurrent_bidi_streams: QUIC_MAX_CONCURRENT_BIDI_STREAMS,
            max_concurrent_uni_streams: QUIC_MAX_CONCURRENT_UNI_STREAMS,
        }
    }
}

/// Public certificate metadata printed on Hub startup for client pinning.
#[derive(Debug, Clone)]
pub struct TlsCertInfo {
    /// Colon-separated SHA-256 certificate fingerprint (standard TLS pin).
    pub sha256_fingerprint: String,
    /// Hex-encoded BLAKE3 certificate fingerprint.
    pub blake3_fingerprint: String,
    /// Raw DER-encoded X.509 certificate bytes (useful for tests/pinning).
    pub cert_der: Vec<u8>,
    /// Whether this certificate was loaded from / persisted to disk.
    pub persistent: bool,
}

/// Generates a fresh ephemeral in-memory self-signed TLS 1.3 certificate and constructs a `quinn::ServerConfig`.
///
/// Private key material is zeroized immediately after handoff to `rustls`.
pub fn generate_self_signed_server_config(
    subject_alt_names: Vec<String>,
) -> Result<(quinn::ServerConfig, TlsCertInfo), HubError> {
    generate_self_signed_server_config_with_tuning(
        subject_alt_names,
        QuicTransportTuning::default(),
    )
}

/// Generates an ephemeral self-signed `quinn::ServerConfig` with custom [`QuicTransportTuning`].
pub fn generate_self_signed_server_config_with_tuning(
    subject_alt_names: Vec<String>,
    tuning: QuicTransportTuning,
) -> Result<(quinn::ServerConfig, TlsCertInfo), HubError> {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|err| HubError::Tls(format!("rcgen self-signed cert failed: {err}")))?;

    let cert_der_bytes = certified.cert.der().to_vec();
    let mut key_der_bytes = certified.key_pair.serialize_der();

    build_quinn_server_config(cert_der_bytes, &mut key_der_bytes, false, tuning)
}

/// Loads an existing TLS certificate/key pair from disk, or generates and persists a new one
/// on first launch so the Hub's SHA-256 and BLAKE3 TLS pins remain constant across restarts.
///
/// Private key buffers (PEM strings and DER bytes) are zeroized immediately after use.
pub fn load_or_create_persistent_server_config(
    cert_path: &Path,
    key_path: &Path,
    subject_alt_names: Vec<String>,
) -> Result<(quinn::ServerConfig, TlsCertInfo), HubError> {
    load_or_create_persistent_server_config_with_tuning(
        cert_path,
        key_path,
        subject_alt_names,
        QuicTransportTuning::default(),
    )
}

/// Loads or creates a persistent TLS `quinn::ServerConfig` with custom [`QuicTransportTuning`].
pub fn load_or_create_persistent_server_config_with_tuning(
    cert_path: &Path,
    key_path: &Path,
    subject_alt_names: Vec<String>,
    tuning: QuicTransportTuning,
) -> Result<(quinn::ServerConfig, TlsCertInfo), HubError> {
    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();

    match (cert_exists, key_exists) {
        (true, true) => {
            let cert_raw = std::fs::read(cert_path).map_err(|err| {
                HubError::Tls(format!(
                    "failed to read persistent TLS cert {}: {err}",
                    cert_path.display()
                ))
            })?;
            let mut key_raw = std::fs::read(key_path).map_err(|err| {
                HubError::Tls(format!(
                    "failed to read persistent TLS key {}: {err}",
                    key_path.display()
                ))
            })?;

            let cert_der_bytes = decode_pem_or_der(&cert_raw, "CERTIFICATE")?;
            let key_der_res = decode_pem_or_der(&key_raw, "PRIVATE KEY");
            key_raw.zeroize();
            let mut key_der_bytes = key_der_res?;

            build_quinn_server_config(cert_der_bytes, &mut key_der_bytes, true, tuning)
        }
        (false, false) => {
            let certified = rcgen::generate_simple_self_signed(subject_alt_names)
                .map_err(|err| HubError::Tls(format!("rcgen self-signed cert failed: {err}")))?;

            if let Some(parent) = cert_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|err| {
                    HubError::Tls(format!(
                        "failed to create cert directory {}: {err}",
                        parent.display()
                    ))
                })?;
            }
            if let Some(parent) = key_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|err| {
                    HubError::Tls(format!(
                        "failed to create key directory {}: {err}",
                        parent.display()
                    ))
                })?;
            }

            let cert_pem = certified.cert.pem();
            let mut key_pem = certified.key_pair.serialize_pem();

            if let Err(err) = std::fs::write(cert_path, cert_pem.as_bytes()) {
                key_pem.zeroize();
                return Err(HubError::Tls(format!(
                    "failed to write persistent TLS cert {}: {err}",
                    cert_path.display()
                )));
            }

            let write_key_res = write_tls_private_key_secure(key_path, key_pem.as_bytes());
            key_pem.zeroize();
            write_key_res?;

            let cert_der_bytes = certified.cert.der().to_vec();
            let mut key_der_bytes = certified.key_pair.serialize_der();

            build_quinn_server_config(cert_der_bytes, &mut key_der_bytes, true, tuning)
        }
        (true, false) | (false, true) => Err(HubError::Tls(format!(
            "partial persistent TLS keypair detected (cert exists={cert_exists}, key exists={key_exists}); provide both or remove the orphan file"
        ))),
    }
}

#[allow(deprecated)]
fn build_quinn_server_config(
    cert_der_bytes: Vec<u8>,
    key_der_bytes: &mut Vec<u8>,
    persistent: bool,
    tuning: QuicTransportTuning,
) -> Result<(quinn::ServerConfig, TlsCertInfo), HubError> {
    let _ = rustls::crypto::ring::default_provider().install_default();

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
    transport.keep_alive_interval(Some(tuning.keep_alive_interval));
    let idle_timeout = quinn::IdleTimeout::try_from(tuning.max_idle_timeout)
        .map_err(|err| HubError::Transport(format!("invalid idle timeout: {err}")))?;
    transport.max_idle_timeout(Some(idle_timeout));
    transport.stream_receive_window(quinn::VarInt::from_u32(tuning.stream_receive_window));
    transport.receive_window(quinn::VarInt::from_u32(tuning.receive_window));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
        tuning.max_concurrent_bidi_streams,
    ));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(
        tuning.max_concurrent_uni_streams,
    ));
    server_config.transport_config(Arc::new(transport));

    Ok((
        server_config,
        TlsCertInfo {
            sha256_fingerprint,
            blake3_fingerprint,
            cert_der: cert_der_bytes,
            persistent,
        },
    ))
}

/// Decodes either a PEM-armored block or raw DER bytes.
fn decode_pem_or_der(raw: &[u8], expected_label: &str) -> Result<Vec<u8>, HubError> {
    if let Ok(text) = std::str::from_utf8(raw)
        && text.contains("-----BEGIN ")
    {
        let mut inside = false;
        let mut b64 = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
                if !trimmed.contains(expected_label) {
                    return Err(HubError::Tls(format!(
                        "unexpected PEM header '{trimmed}' (expected {expected_label})"
                    )));
                }
                inside = true;
                continue;
            }
            if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
                break;
            }
            if inside && !trimmed.is_empty() {
                b64.push_str(trimmed);
            }
        }
        let decoded = BASE64_STD
            .decode(b64.as_bytes())
            .map_err(|err| HubError::Tls(format!("invalid PEM base64 for {expected_label}: {err}")));
        b64.zeroize();
        let bytes = decoded?;
        if bytes.is_empty() {
            return Err(HubError::Tls(format!(
                "empty PEM block for {expected_label}"
            )));
        }
        return Ok(bytes);
    }

    if raw.is_empty() {
        return Err(HubError::Tls(format!(
            "empty DER file for {expected_label}"
        )));
    }
    Ok(raw.to_vec())
}

/// Atomically writes the Hub's persistent TLS private key without a `0644` TOCTOU window (`ORBX-09`):
/// - Rejects symlink destinations.
/// - Creates a unique sibling temp file with `0600` mode + `O_NOFOLLOW` on Unix from creation.
/// - Propagates any permission errors (never swallows them with `let _ =`).
fn write_tls_private_key_secure(key_path: &Path, key_bytes: &[u8]) -> Result<(), HubError> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    if let Ok(meta) = std::fs::symlink_metadata(key_path)
        && meta.file_type().is_symlink()
    {
        return Err(HubError::Tls(format!(
            "refusing to write persistent TLS key through symlink: {}",
            key_path.display()
        )));
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = key_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hub.key".to_string());
    let tmp_name = format!(".{base}.{}.{nanos}.tmp", std::process::id());
    let tmp_path = match key_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path).map_err(|err| {
        HubError::Tls(format!(
            "failed to create persistent TLS key temp file {}: {err}",
            tmp_path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(HubError::Tls(format!(
                "failed to enforce 0600 permissions on persistent TLS key {}: {err}",
                tmp_path.display()
            )));
        }
    }

    if let Err(err) = file.write_all(key_bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(HubError::Tls(format!(
            "failed to write persistent TLS key {}: {err}",
            key_path.display()
        )));
    }
    drop(file);

    if let Err(err) = std::fs::rename(&tmp_path, key_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(HubError::Tls(format!(
            "failed to commit persistent TLS key {}: {err}",
            key_path.display()
        )));
    }
    Ok(())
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
