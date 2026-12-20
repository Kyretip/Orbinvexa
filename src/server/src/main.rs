//! `vex-hub` — Centralized QUIC blind relay server.
//!
//! Routes opaque encrypted envelopes without access to E2E keys or plaintext.

fn main() {
    let _proto = vex_proto::PROTOCOL_VERSION;
    println!("vex-hub initialized (proto v{})", vex_proto::PROTOCOL_VERSION);
}
