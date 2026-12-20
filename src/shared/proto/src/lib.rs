//! Shared wire protocol types and envelope framing for VEX.
//!
//! Domain types and transport-agnostic message contracts shared between
//! `vex-hub`, `vex-client-core`, `vex`, and `vex-node`.

/// Protocol version identifier for VEX wire frames.
pub const PROTOCOL_VERSION: u16 = 1;
