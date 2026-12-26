//! Local Loopback TCP (`127.0.0.1`) IPC framing, client calls, and detached boot handshake.

use bincode::Options;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroize;

use crate::daemon::domain::{
    DaemonBootResult, IpcAuthToken, IpcCommand, IpcPreAuth, IpcResponse,
};
use crate::error::ClientError;

/// Maximum local IPC frame size (16 MiB — comfortably accommodates 8 MiB `FsRead`/`FsWrite`/`Exec` payloads).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Strict pre-authentication IPC frame cap (256 bytes) enforced BEFORE verifying `ipc_token`
/// so unauthenticated local peers can never trigger 16 MiB allocations (`ORBX-09`).
pub const MAX_IPC_PREAUTH_FRAME_BYTES: usize = 256;

/// Short read timeout for the initial pre-auth token handshake (`ORBX-09`).
pub const IPC_PREAUTH_TIMEOUT: Duration = Duration::from_secs(2);

fn ipc_bincode_with_limit(limit: u64) -> impl Options {
    bincode::DefaultOptions::new()
        .with_limit(limit)
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

fn ipc_bincode() -> impl Options {
    ipc_bincode_with_limit(MAX_IPC_FRAME_BYTES as u64)
}

/// Binds a TCP listener strictly on `127.0.0.1:0` (OS-assigned ephemeral loopback port).
/// Never binds to `0.0.0.0` or external interfaces.
pub async fn bind_loopback_listener() -> Result<(TcpListener, SocketAddr), ClientError> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if local_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(ClientError::Transport(
            "IPC listener failed loopback invariant (expected 127.0.0.1)".to_string(),
        ));
    }
    Ok((listener, local_addr))
}

/// Writes a length-prefixed (`u32 BE`) bincode-serialized frame.
pub async fn write_ipc_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), ClientError>
where
    W: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    let mut payload = ipc_bincode()
        .serialize(msg)
        .map_err(|err| ClientError::Transport(format!("IPC serialize failed: {err}")))?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        payload.zeroize();
        return Err(ClientError::InvalidArgument(format!(
            "IPC frame exceeds maximum allowed size ({MAX_IPC_FRAME_BYTES} bytes)"
        )));
    }
    let len_hdr = (payload.len() as u32).to_be_bytes();
    let res = async {
        writer.write_all(&len_hdr).await?;
        writer.write_all(&payload).await?;
        writer.flush().await
    }
    .await;
    payload.zeroize();
    res?;
    Ok(())
}

/// Reads a length-prefixed (`u32 BE`) bincode-serialized frame bounded by `MAX_IPC_FRAME_BYTES`.
pub async fn read_ipc_frame<R, T>(reader: &mut R) -> Result<Option<T>, ClientError>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    read_ipc_frame_with_limit(reader, MAX_IPC_FRAME_BYTES).await
}

/// Reads a length-prefixed (`u32 BE`) bincode-serialized frame strictly capped at `max_bytes`
/// BEFORE allocating the receive buffer (`ORBX-09`).
pub async fn read_ipc_frame_with_limit<R, T>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<T>, ClientError>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut len_hdr = [0u8; 4];
    match reader.read_exact(&mut len_hdr).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(ClientError::Io(err)),
    }

    let frame_len = u32::from_be_bytes(len_hdr) as usize;
    if frame_len == 0 || frame_len > max_bytes {
        return Err(ClientError::InvalidArgument(format!(
            "invalid IPC frame length: {frame_len} (max {max_bytes})"
        )));
    }

    let mut buf = vec![0u8; frame_len];
    if let Err(err) = reader.read_exact(&mut buf).await {
        buf.zeroize();
        return Err(ClientError::Io(err));
    }

    let decoded_res = ipc_bincode_with_limit(max_bytes as u64).deserialize::<T>(&buf);
    buf.zeroize();
    let decoded = decoded_res
        .map_err(|err| ClientError::Transport(format!("IPC deserialize failed: {err}")))?;
    Ok(Some(decoded))
}

/// Sends a single authenticated [`IpcCommand`] to the local daemon at `addr` using the two-phase
/// pre-auth handshake (`<= 256 B` token frame first, then command frame, `ORBX-09`).
pub async fn send_ipc_request(
    addr: SocketAddr,
    ipc_token: &str,
    command: IpcCommand,
) -> Result<IpcResponse, ClientError> {
    if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(ClientError::InvalidArgument(
            "refusing to send IPC request to non-loopback address".to_string(),
        ));
    }

    let mut stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);

    let preauth = IpcPreAuth {
        ipc_token: ipc_token.to_string(),
    };
    write_ipc_frame(&mut stream, &preauth).await?;
    drop(preauth);

    // Wait for compact pre-auth decision before transmitting any potentially large command frame.
    match read_ipc_frame_with_limit::<_, IpcResponse>(&mut stream, 4096).await? {
        Some(IpcResponse::Pong) => {}
        Some(err_resp @ IpcResponse::Error { .. }) => return Ok(err_resp),
        Some(other) => {
            return Err(ClientError::Transport(format!(
                "unexpected IPC pre-auth reply: {other:?}"
            )));
        }
        None => {
            return Err(ClientError::Transport(
                "daemon closed IPC socket during pre-auth handshake".to_string(),
            ));
        }
    }

    write_ipc_frame(&mut stream, &command).await?;

    match read_ipc_frame::<_, IpcResponse>(&mut stream).await? {
        Some(resp) => Ok(resp),
        None => Err(ClientError::Transport(
            "daemon closed IPC socket without responding".to_string(),
        )),
    }
}

/// Sends an authenticated [`IpcCommand`] bounded by an overall `timeout`.
pub async fn send_ipc_request_with_timeout(
    addr: SocketAddr,
    ipc_token: &str,
    command: IpcCommand,
    timeout: Duration,
) -> Result<IpcResponse, ClientError> {
    tokio::time::timeout(timeout, send_ipc_request(addr, ipc_token, command))
        .await
        .map_err(|_| ClientError::Timeout)?
}

/// Sends a one-shot [`DaemonBootResult`] from detached `__daemon-serve` to the waiting `orbinvexa up` parent.
pub async fn send_boot_notification(
    notify_addr: SocketAddr,
    boot_nonce: &str,
    result: DaemonBootResult,
) -> Result<(), ClientError> {
    if notify_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(ClientError::InvalidArgument(
            "boot notification address must be 127.0.0.1".to_string(),
        ));
    }
    let mut stream = TcpStream::connect(notify_addr).await?;
    let _ = stream.set_nodelay(true);
    let preauth = IpcPreAuth {
        ipc_token: boot_nonce.to_string(),
    };
    write_ipc_frame(&mut stream, &preauth).await?;
    drop(preauth);
    write_ipc_frame(&mut stream, &result).await
}

/// Waits on `listener` for the detached `__daemon-serve` child to report its authenticated [`DaemonBootResult`].
pub async fn recv_boot_notification(
    listener: &TcpListener,
    expected_nonce: &IpcAuthToken,
    timeout: Duration,
) -> Result<DaemonBootResult, ClientError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::Timeout);
        }
        let (mut stream, peer_addr) = tokio::time::timeout(remaining, listener.accept())
            .await
            .map_err(|_| ClientError::Timeout)??;
        if peer_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            continue;
        }
        let _ = stream.set_nodelay(true);
        let preauth_res = tokio::time::timeout(
            IPC_PREAUTH_TIMEOUT,
            read_ipc_frame_with_limit::<_, IpcPreAuth>(&mut stream, MAX_IPC_PREAUTH_FRAME_BYTES),
        )
        .await;
        if let Ok(Ok(Some(preauth))) = preauth_res
            && expected_nonce.verify(&preauth.ipc_token)
            && let Ok(Ok(Some(result))) = tokio::time::timeout(
                Duration::from_secs(3),
                read_ipc_frame_with_limit::<_, DaemonBootResult>(&mut stream, 64 * 1024),
            )
            .await
        {
            return Ok(result);
        }
    }
}
