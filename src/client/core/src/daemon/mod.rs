//! Persistent background daemon, local `127.0.0.1` authenticated IPC, and parallel QUIC stream multiplexer.

pub mod domain;
pub mod engine;
pub mod ipc;
pub mod state;

pub use domain::{
    AuthenticatedIpcRequest, ConnectedNodeInfo, DaemonBootResult, DaemonStateFile,
    DaemonStatusReport, IpcAuthToken, IpcCommand, IpcPreAuth, IpcResponse,
};
pub use engine::{
    DaemonChannelMode, DaemonStartConfig, MAX_CONCURRENT_IPC_CONNS, MAX_VERIFIED_NICKNAMES,
    RunningDaemon, start_daemon, start_daemon_with_transport,
};
pub use ipc::{
    IPC_PREAUTH_TIMEOUT, MAX_IPC_FRAME_BYTES, MAX_IPC_PREAUTH_FRAME_BYTES, bind_loopback_listener,
    read_ipc_frame, read_ipc_frame_with_limit, recv_boot_notification, send_boot_notification,
    send_ipc_request, send_ipc_request_with_timeout, write_ipc_frame,
};
pub use state::{
    DAEMON_STATE_ENV, probe_or_clean_state, read_state_file, remove_state_file,
    resolve_state_file_path, write_state_file,
};
