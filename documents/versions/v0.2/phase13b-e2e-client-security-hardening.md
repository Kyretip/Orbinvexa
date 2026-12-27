# Phase 13B — E2E Crypto, Client, IPC, and Docker Security Hardening (`ORBX-01`, `02`, `07`–`11`)

## Modified Crates and Modules
- **`shared/crypto`**: `kdf.rs` (`derive_channel_secrets`, `ChannelSecretMaterial`, `kdf_initial_with_psk`), `ratchet.rs` (`init_initiator_with_psk`, `init_responder_with_psk`), `identity.rs` (64-bit `derive_connection_sas`, route- and `e2e_psk`-bound `HandshakeInitV2`/`AckV2` transcripts).
- **`client/core`**: `session.rs`, `client.rs`, `identity_store.rs`, `domain.rs`, `config.rs`, `transfer.rs`, `daemon/{domain.rs, ipc.rs, state.rs, engine.rs, mod.rs}`.
- **`client/cli`**: `main.rs`, `daemon_cmd.rs`.
- **`client/node`**: `main.rs`, `runtime.rs`, `exec.rs`, `fs_ops.rs`.
- **`server`**: `adapters/quic/tls.rs`.

## Resolved Security Findings and Protocol Decisions
- **`ORBX-01` (CRITICAL):** Raw channel passwords are validated against `MIN_PASSWORD_LEN` (`12`) and split via `HKDF-SHA256(hub_pin_bytes, raw_password)` into one-way `hub_join_secret` (sent to the Hub) and `e2e_psk` (kept strictly in RAM); `e2e_psk` is bound into both `HandshakeInitV2`/`AckV2` transcripts and the Double Ratchet initial root key. Added `--node-pubkey` (`ORBINVEXA_NODE_PUBKEY`); persisted daemon `verified_nicknames` mappings for the entire session lifetime so nickname shadowing fails closed with `PolicyViolation`.
- **`ORBX-02` (HIGH):** Bound `(initiator_peer_id, target_peer_id, stream_type)` into signed `HandshakeInitV2`/`AckV2` transcripts to defeat multi-Node cross-stream misrouting; enforced E2E `PeerProfile` verification even in `HubVisible` mode rather than trusting Hub `PeerJoined.nickname`.
- **`ORBX-07` (MEDIUM):** `resolve_hub_pin_bytes` always derives the canonical SHA-256 bytes of the active QUIC leaf certificate (`peer_cert_sha256_hex`); upgraded `derive_connection_sas` to include `hub_pin_bytes` and emit a session-stable 64-bit `XXXX-XXXX-XXXX-XXXX` code.
- **`ORBX-08` (MEDIUM):** Added `--max-transfer-bytes` (`ORBINVEXA_MAX_TRANSFER_BYTES`, default `16 GiB`) hard cap; incoming files write to a unique `.orbx.part` (`create_new` + symlink rejection) and atomically `rename` only after full-file BLAKE3 verification passes, with RAII cleanup on any error or mismatch. Added canonical path jail `--root-dir` (`ORBINVEXA_NODE_ROOT_DIR`) on the Node.
- **`ORBX-09` (MEDIUM):** Bounded daemon IPC concurrency with `Semaphore(32)` and mandated a `<= 256 B` / `2s` pre-auth token handshake before allocating 16 MiB frames. Hardened `daemon.json`, `controller_identity.key`, and Hub TLS `key_path` with TOCTOU-free atomic creation (`0600` + `O_NOFOLLOW` + uid ownership check + `0x00` purge).
- **`ORBX-10` (LOW):** `client/node/src/exec.rs` strips all `ORBINVEXA_*` environment variables from child shells; replaced `#[tokio::main]` in `client/cli` with synchronous `fn main()` so secret environment scrubbing runs single-threaded before the multi-threaded Tokio runtime starts.
- **`ORBX-11` (LOW):** Wrapped incoming Node E2E handshakes in `5s` `HANDSHAKE_TIMEOUT` and restricted `last_activity_ms` updates to occur strictly after cryptographic authentication succeeds.

## Verification
- `cargo test --workspace`: **77 PASS / 0 FAIL / 0 warnings** (0 new `unwrap()`/`expect()`/`panic!()` in production code).
