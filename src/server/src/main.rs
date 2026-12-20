//! `vex-hub` — Centralized QUIC blind relay server.
//!
//! Routes opaque encrypted envelopes without access to E2E keys or plaintext.

fn main() {
    println!("vex-hub initialized (proto v{})", proto::PROTOCOL_VERSION);
}
