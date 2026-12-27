//! Wire framing helpers for Hub Control Stream (Stream 0), blind relay headers,
//! and length-prefixed E2E frames.

use crypto::EncryptedMessage;
use proto::{
    BincodeCodec, ControlMsg, ENVELOPE_HEADER_LEN, E2eMsg, MessageCodec, PeerId, StreamType,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ClientError, classify_stream_io_error};

/// Maximum Hub control-plane frame size (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Maximum E2E encrypted or handshake frame size (8 MiB, safely accommodates up to 4 MiB chunks).
pub const MAX_E2E_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Writes a length-prefixed (`u32 BE`) bincode [`ControlMsg`] frame.
pub async fn write_control_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMsg,
) -> Result<(), ClientError> {
    let codec = BincodeCodec::with_limit(MAX_CONTROL_FRAME_BYTES as u64);
    let payload = codec.encode(msg)?;
    write_len_prefixed(writer, &payload).await
}

/// Reads a length-prefixed (`u32 BE`) bincode [`ControlMsg`] frame.
pub async fn read_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ControlMsg>, ClientError> {
    let Some(payload) = read_len_prefixed(reader, MAX_CONTROL_FRAME_BYTES).await? else {
        return Ok(None);
    };
    let codec = BincodeCodec::with_limit(MAX_CONTROL_FRAME_BYTES as u64);
    Ok(Some(codec.decode_control_compat(&payload)?))
}

/// Writes the 5-byte blind relay prefix `[PeerId (4B BE)][StreamType (1B)]`.
pub async fn write_relay_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    peer_id: PeerId,
    stream_type: StreamType,
) -> Result<(), ClientError> {
    let mut header = [0u8; ENVELOPE_HEADER_LEN];
    header[..4].copy_from_slice(&peer_id.as_u32().to_be_bytes());
    header[4] = stream_type.as_u8();
    writer.write_all(&header).await?;
    Ok(())
}

/// Reads the 5-byte blind relay prefix `[PeerId (4B BE)][StreamType (1B)]`.
pub async fn read_relay_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(PeerId, StreamType), ClientError> {
    let mut header = [0u8; ENVELOPE_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let peer_raw = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let stream_type = StreamType::from_u8(header[4])?;
    Ok((PeerId::new(peer_raw), stream_type))
}

/// Writes an unencrypted handshake [`E2eMsg`] frame (`HandshakeInit` / `HandshakeAck`).
pub async fn write_handshake_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &E2eMsg,
) -> Result<(), ClientError> {
    let codec = BincodeCodec::with_limit(4096);
    let payload = codec.encode(msg)?;
    write_relay_len_prefixed(writer, &payload).await
}

/// Reads an unencrypted handshake [`E2eMsg`] frame (`HandshakeInit` / `HandshakeAck`).
pub async fn read_handshake_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<E2eMsg>, ClientError> {
    let Some(payload) = read_relay_len_prefixed(reader, 4096).await? else {
        return Ok(None);
    };
    let codec = BincodeCodec::with_limit(4096);
    Ok(Some(codec.decode(&payload)?))
}

/// Writes a length-prefixed Double Ratchet [`EncryptedMessage`] frame.
pub async fn write_encrypted_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &EncryptedMessage,
) -> Result<(), ClientError> {
    let wire = msg.to_bytes();
    write_relay_len_prefixed(writer, &wire).await
}

/// Reads a length-prefixed Double Ratchet [`EncryptedMessage`] frame.
pub async fn read_encrypted_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<EncryptedMessage>, ClientError> {
    let Some(wire) = read_relay_len_prefixed(reader, MAX_E2E_FRAME_BYTES).await? else {
        return Ok(None);
    };
    Ok(Some(EncryptedMessage::from_bytes(&wire)?))
}

/// Cancellation-safe incremental reader for length-prefixed (`u32 BE`) relay frames.
///
/// Safe to drop and re-poll inside `tokio::select!` loops (e.g. while concurrently ticking
/// E2E `ExecHeartbeat` intervals) without losing partial header or payload bytes.
#[derive(Default)]
pub struct IncrementalFrameReader {
    len_buf: [u8; 4],
    len_read: usize,
    payload: Vec<u8>,
    payload_read: usize,
}

impl IncrementalFrameReader {
    /// Creates an empty incremental frame reader.
    #[inline]
    pub const fn new() -> Self {
        Self {
            len_buf: [0u8; 4],
            len_read: 0,
            payload: Vec::new(),
            payload_read: 0,
        }
    }

    /// Reads the next complete frame up to `max_bytes`.
    ///
    /// Returns `Ok(None)` on clean stream EOF between frames. If cancelled mid-read,
    /// already-received bytes remain buffered inside `self` for the next call.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        while self.len_read < 4 {
            match reader.read(&mut self.len_buf[self.len_read..]).await {
                Ok(0) => {
                    if self.len_read == 0 {
                        return Ok(None);
                    }
                    self.reset();
                    return Err(classify_stream_io_error(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated E2E frame length header",
                    )));
                }
                Ok(n) => {
                    self.len_read += n;
                    if self.len_read == 4 {
                        let len = u32::from_be_bytes(self.len_buf) as usize;
                        if len == 0 || len > max_bytes {
                            self.reset();
                            return Err(ClientError::Proto(proto::ProtoError::PayloadTooLarge {
                                actual: len,
                                limit: max_bytes,
                            }));
                        }
                        self.payload = vec![0u8; len];
                        self.payload_read = 0;
                    }
                }
                Err(err) => {
                    self.reset();
                    return Err(classify_stream_io_error(err));
                }
            }
        }

        while self.payload_read < self.payload.len() {
            match reader.read(&mut self.payload[self.payload_read..]).await {
                Ok(0) => {
                    self.reset();
                    return Err(classify_stream_io_error(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated E2E frame payload",
                    )));
                }
                Ok(n) => {
                    self.payload_read += n;
                }
                Err(err) => {
                    self.reset();
                    return Err(classify_stream_io_error(err));
                }
            }
        }

        self.len_read = 0;
        self.payload_read = 0;
        Ok(Some(std::mem::take(&mut self.payload)))
    }

    fn reset(&mut self) {
        self.len_read = 0;
        self.payload_read = 0;
        self.payload.clear();
    }
}

async fn write_relay_len_prefixed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), ClientError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ClientError::Transport("frame exceeds u32 length".to_string()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(classify_stream_io_error)?;
    writer
        .write_all(payload)
        .await
        .map_err(classify_stream_io_error)?;
    writer.flush().await.map_err(classify_stream_io_error)?;
    Ok(())
}

async fn read_relay_len_prefixed<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ClientError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(classify_stream_io_error(err)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(ClientError::Proto(proto::ProtoError::PayloadTooLarge {
            actual: len,
            limit: max_bytes,
        }));
    }

    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(classify_stream_io_error)?;
    Ok(Some(payload))
}

async fn write_len_prefixed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), ClientError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ClientError::Transport("frame exceeds u32 length".to_string()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_len_prefixed<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ClientError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(ClientError::Io(err)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(ClientError::Proto(proto::ProtoError::PayloadTooLarge {
            actual: len,
            limit: max_bytes,
        }));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}
