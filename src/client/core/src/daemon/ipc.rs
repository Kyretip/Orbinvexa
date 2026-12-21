//! Local Loopback TCP (`127.0.0.1`) IPC framing, client calls, and detached boot handshake.

use bincode::Options;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroize;

use crate::daemon::domain::{
    AuthenticatedIpcRequest, DaemonBootResult, IpcAuthToken, IpcCommand, IpcResponse,
};
use crate::error::ClientError;

/// Maximum local IPC frame size (16 MiB — comfortably accommodates 8 MiB `FsRead`/`FsWrite`/`Exec` payloads).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

fn ipc_bincode() -> impl Options {
    bincode::DefaultOptions::new()
        .with_limit(MAX_IPC_FRAME_BYTES as u64)
        .with_fixint_encoding()
        .reject_trailing_bytes()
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

/// Reads a length-prefixed (`u32 BE`) bincode-serialized frame.
pub async fn read_ipc_frame<R, T>(reader: &mut R) -> Result<Option<T>, ClientError>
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
    if frame_len == 0 || frame_len > MAX_IPC_FRAME_BYTES {
        return Err(ClientError::InvalidArgument(format!(
            "invalid IPC frame length: {frame_len}"
        )));
    }

    let mut buf = vec![0u8; frame_len];
    if let Err(err) = reader.read_exact(&mut buf).await {
        buf.zeroize();
        return Err(ClientError::Io(err));
    }

    let decoded_res = ipc_bincode().deserialize::<T>(&buf);
    buf.zeroize();
    let decoded = decoded_res
        .map_err(|err| ClientError::Transport(format!("IPC deserialize failed: {err}")))?;
    Ok(Some(decoded))
}

/// Sends a single authenticated [`IpcCommand`] to the local daemon at `addr`.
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

    let req = AuthenticatedIpcRequest {
        ipc_token: ipc_token.to_string(),
        command,
    };
    write_ipc_frame(&mut stream, &req).await?;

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

/// Authenticated boot-notification payload sent from detached `__daemon-serve` back to `orbinvexa up`.
#[derive(serde::Serialize, serde::Deserialize)]
struct AuthenticatedBootNotice {
    nonce: String,
    result: DaemonBootResult,
}

impl Drop for AuthenticatedBootNotice {
    fn drop(&mut self) {
        self.nonce.zeroize();
    }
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
    let payload = AuthenticatedBootNotice {
        nonce: boot_nonce.to_string(),
        result,
    };
    write_ipc_frame(&mut stream, &payload).await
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
        if let Ok(Ok(Some(notice))) = tokio::time::timeout(
            Duration::from_secs(3),
            read_ipc_frame::<_, AuthenticatedBootNotice>(&mut stream),
        )
        .await
            && expected_nonce.verify(&notice.nonce)
        {
            return Ok(notice.result.clone());
        }
    }
}
