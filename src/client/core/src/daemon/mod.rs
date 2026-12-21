//! Persistent background daemon, local `127.0.0.1` authenticated IPC, and parallel QUIC stream multiplexer.

pub mod domain;
pub mod engine;
pub mod ipc;
pub mod state;

pub use domain::{
    AuthenticatedIpcRequest, ConnectedNodeInfo, DaemonBootResult, DaemonStateFile,
    DaemonStatusReport, IpcAuthToken, IpcCommand, IpcResponse,
};
pub use engine::{
    DaemonChannelMode, DaemonStartConfig, RunningDaemon, start_daemon, start_daemon_with_transport,
};
pub use ipc::{
    MAX_IPC_FRAME_BYTES, bind_loopback_listener, read_ipc_frame, recv_boot_notification,
    send_boot_notification, send_ipc_request, send_ipc_request_with_timeout, write_ipc_frame,
};
pub use state::{
    DAEMON_STATE_ENV, probe_or_clean_state, read_state_file, remove_state_file,
    resolve_state_file_path, write_state_file,
};
