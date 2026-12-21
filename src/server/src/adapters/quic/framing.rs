//! Wire framing helpers for QUIC Control Stream (Stream 0) and Blind Relay stream headers.

use proto::{BincodeCodec, ControlMsg, ENVELOPE_HEADER_LEN, MessageCodec, PeerId, StreamType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::HubError;

/// Maximum serialized control-plane frame size (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Writes a length-prefixed (`u32 BE`) bincode [`ControlMsg`] frame to a QUIC stream.
pub async fn write_control_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMsg,
) -> Result<(), HubError> {
    let codec = BincodeCodec::with_limit(MAX_CONTROL_FRAME_BYTES as u64);
    let payload = codec.encode(msg)?;
    let len = u32::try_from(payload.len())
        .map_err(|_| HubError::Transport("control frame length exceeds u32".to_string()))?;

    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a length-prefixed (`u32 BE`) bincode [`ControlMsg`] frame from a QUIC stream.
///
/// Returns `Ok(None)` cleanly on graceful stream EOF.
pub async fn read_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ControlMsg>, HubError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(HubError::Io(err)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        return Err(HubError::Proto(proto::ProtoError::PayloadTooLarge {
            actual: len,
            limit: MAX_CONTROL_FRAME_BYTES,
        }));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;

    let codec = BincodeCodec::with_limit(MAX_CONTROL_FRAME_BYTES as u64);
    let msg: ControlMsg = codec.decode_control_compat(&payload)?;
    Ok(Some(msg))
}

/// Reads the fixed 5-byte blind relay prefix `[PeerId (4B BE)][StreamType (1B)]`.
pub async fn read_relay_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(PeerId, StreamType), HubError> {
    let mut header = [0u8; ENVELOPE_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let peer_raw = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let stream_type = StreamType::from_u8(header[4])?;
    Ok((PeerId::new(peer_raw), stream_type))
}

/// Writes the fixed 5-byte blind relay prefix `[PeerId (4B BE)][StreamType (1B)]`.
pub async fn write_relay_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    peer_id: PeerId,
    stream_type: StreamType,
) -> Result<(), HubError> {
    let mut header = [0u8; ENVELOPE_HEADER_LEN];
    header[..4].copy_from_slice(&peer_id.as_u32().to_be_bytes());
    header[4] = stream_type.as_u8();
    writer.write_all(&header).await?;
    Ok(())
}
