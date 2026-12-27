# ORBINVEXA — Project Overview

ORBINVEXA is a high-speed, end-to-end encrypted (E2E) remote command and file execution engine.
Communication is protected by Signal-style cryptographic privacy and forward secrecy principles.
The central component, `orbinvexa-hub`, is a QUIC-based blind relay that only forwards encrypted traffic.
The Hub can never inspect or decrypt carried commands, file contents, or encryption keys.
The client side is split into the shared `orbinvexa-client-core` library, the operator interface `orbinvexa` (CLI), and the target agent `orbinvexa-node`.
Protocol definitions live in the shared `proto` crate, while cryptographic primitives live in the shared `crypto` crate.
The entire system is built in Rust using Hexagonal Architecture (Ports & Adapters) and lightweight DDD principles.
Sensitive key material is wiped from memory with `zeroize`, and `Argon2id` is mandatory for password hashing and key derivation.
The goal is a low-latency, zero-trust, auditable, and modular remote execution infrastructure.
