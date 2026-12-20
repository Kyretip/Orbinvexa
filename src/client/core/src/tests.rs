use proto::{E2eMsg, PeerId, StreamType};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ports::RelayStream;
use crate::session::E2eStreamSession;
use crate::transfer::{
    handle_incoming_transfer, hash_local_file, pull_file_over_session, push_file_over_session,
};

fn duplex_pair() -> (RelayStream, RelayStream) {
    let (a_to_b_w, a_to_b_r) = tokio::io::duplex(512 * 1024);
    let (b_to_a_w, b_to_a_r) = tokio::io::duplex(512 * 1024);
    (
        RelayStream::new(a_to_b_w, b_to_a_r),
        RelayStream::new(b_to_a_w, a_to_b_r),
    )
}

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("orbinvexa_core_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

#[tokio::test]
async fn ratchet_stream_session_e2e_roundtrip() {
    let (host_stream, node_stream) = duplex_pair();

    let node_task = tokio::spawn(async move {
        let mut node =
            E2eStreamSession::accept_responder(PeerId::new(1), StreamType::Command, node_stream)
                .await
                .expect("node accept");
        let req = node.recv_msg().await.expect("node recv").expect("some msg");
        assert!(matches!(req, E2eMsg::FsListRequest { id: 42, .. }));
        node.send_msg(&E2eMsg::FsListResponse {
            id: 42,
            entries: vec![],
        })
        .await
        .expect("node send");
    });

    let mut host =
        E2eStreamSession::connect_initiator(PeerId::new(2), StreamType::Command, host_stream)
            .await
            .expect("host connect");
    host.send_msg(&E2eMsg::FsListRequest {
        id: 42,
        path: "/".to_string(),
    })
    .await
    .expect("host send");
    let resp = host.recv_msg().await.expect("host recv").expect("resp");
    assert!(matches!(resp, E2eMsg::FsListResponse { id: 42, .. }));
    node_task.await.expect("node task");
}

#[tokio::test]
async fn push_and_pull_support_256kb_chunks_resume_and_blake3() {
    let dir = temp_test_dir("transfer");
    let src_file = dir.join("source_600kb.bin");
    let remote_file = dir.join("remote_target.bin");
    let pulled_file = dir.join("pulled_back.bin");

    // 600 KiB deterministic payload (> 2 x 256 KiB chunks)
    let payload: Vec<u8> = (0..(600 * 1024usize)).map(|i| ((i * 31) % 251) as u8).collect();
    fs::write(&src_file, &payload).expect("write src");

    // Pre-seed remote_file with the first 200 KiB to exercise resume on PUSH!
    let partial_len = 200 * 1024usize;
    fs::write(&remote_file, &payload[..partial_len]).expect("write partial remote");

    // 1. Resumed PUSH (Host -> Node)
    let (host_stream, node_stream) = duplex_pair();
    let node_push = tokio::spawn(async move {
        let mut node = E2eStreamSession::accept_responder(
            PeerId::new(1),
            StreamType::FileTransfer,
            node_stream,
        )
        .await
        .expect("node accept push");
        handle_incoming_transfer(&mut node, 256 * 1024)
            .await
            .expect("node handle push");
    });

    let mut host = E2eStreamSession::connect_initiator(
        PeerId::new(2),
        StreamType::FileTransfer,
        host_stream,
    )
    .await
    .expect("host connect push");

    let push_report = push_file_over_session(
        &mut host,
        &src_file,
        remote_file.to_string_lossy().into_owned(),
        256 * 1024,
    )
    .await
    .expect("push report");
    node_push.await.expect("node push task");

    assert!(push_report.verified);
    assert_eq!(push_report.resumed_from, partial_len as u64);
    assert_eq!(
        push_report.bytes_transferred,
        (payload.len() - partial_len) as u64
    );
    assert_eq!(push_report.total_bytes, payload.len() as u64);

    let (_, src_hash) = hash_local_file(&src_file).expect("hash src");
    let (_, remote_hash) = hash_local_file(&remote_file).expect("hash remote");
    assert_eq!(src_hash, remote_hash);

    // 2. Resumed PULL (Node -> Host): pre-seed pulled_file with first 128 KiB
    let pull_partial = 128 * 1024usize;
    fs::write(&pulled_file, &payload[..pull_partial]).expect("write partial pull");

    let (host_stream, node_stream) = duplex_pair();
    let node_pull = tokio::spawn(async move {
        let mut node = E2eStreamSession::accept_responder(
            PeerId::new(1),
            StreamType::FileTransfer,
            node_stream,
        )
        .await
        .expect("node accept pull");
        handle_incoming_transfer(&mut node, 256 * 1024)
            .await
            .expect("node handle pull");
    });

    let mut host = E2eStreamSession::connect_initiator(
        PeerId::new(2),
        StreamType::FileTransfer,
        host_stream,
    )
    .await
    .expect("host connect pull");

    let pull_report = pull_file_over_session(
        &mut host,
        remote_file.to_string_lossy().into_owned(),
        &pulled_file,
    )
    .await
    .expect("pull report");
    node_pull.await.expect("node pull task");

    assert!(pull_report.verified);
    assert_eq!(pull_report.resumed_from, pull_partial as u64);
    assert_eq!(
        pull_report.bytes_transferred,
        (payload.len() - pull_partial) as u64
    );
    assert_eq!(pull_report.blake3_hex, src_hash.to_hex());

    let (_, pulled_hash) = hash_local_file(&pulled_file).expect("hash pulled");
    assert_eq!(pulled_hash, src_hash);

    let _ = fs::remove_dir_all(&dir);
}
