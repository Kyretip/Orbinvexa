//! `vex-client-core` — Shared domain, E2E session engine, and Hexagonal ports
//! for VEX client applications (`vex` CLI and `vex-node`).

/// Returns the active `(protocol_version, crypto_suite_version)` tuple.
pub const fn core_versions() -> (u16, u16) {
    (vex_proto::PROTOCOL_VERSION, vex_crypto::CRYPTO_SUITE_VERSION)
}
