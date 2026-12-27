# Phase 10B — Client-Side Adaptive `lz4_flex` File Transfer Compression and Zip-Bomb Protection

## Added / Modified Crates and Modules
- **Dependency (`src/Cargo.toml`, `src/client/core/Cargo.toml`):** Added pure-Rust, `unsafe`-free `lz4_flex` (`0.11`, `safe-encode` + `safe-decode`) strictly on the client side (`orbinvexa-client-core`); `orbinvexa-hub` (`server`) takes no compression dependency (0 Hub CPU overhead, blind-relay preserved).
- **`proto` (`src/shared/proto/src/e2e.rs`):** Appended `FileChunkCompressed { seq, uncompressed_len, data }` and `FilePullInitV2 { path, offset, allow_compression }` to the end of `E2eMsg` without altering existing variant indices (100% bincode/wire backward-compatible).
- **`orbinvexa-client-core` (`transfer.rs`, `domain.rs`, `client.rs`, `daemon/`):**
  - `AdaptiveLz4Encoder`: Activates only on `push`/`pull` streams for files `>= 64 KiB`; if the first chunk does not shrink by at least `10%`, **Adaptive Skip** switches the remainder of the transfer to raw (`FileChunk`) mode.
  - `decompress_checked_chunk` (Zip-Bomb Protection): Enforces `uncompressed_len <= MAX_TRANSFER_CHUNK_BYTES` (4 MiB) and `uncompressed_len <= remaining_bytes` (`total_size`) prior to decompression, paired with upper-bounded `lz4_flex::block::decompress` so forged/inflated blocks fail immediately with `ErrorCode::PayloadTooLarge` without exhausting memory or disk.
  - Resume (`offset`) and `BLAKE3` integrity verification always operate on original uncompressed bytes; extended `TransferReport` with `#[serde(default)]` `wire_bytes_transferred` and `compression_used`.
- **`orbinvexa` CLI (`src/client/cli/src/main.rs`, `daemon_cmd.rs`):** Added optional `--no-compress` flag to `push` and `pull` (default: automatic adaptive compression enabled).

## Security and Verification Notes
- Compression runs strictly on the `StreamType::FileTransfer` (`push`/`pull`) lane before encryption / after decryption; it is never used on `exec`, `ls`, `read`, `write`, control, or handshake messages (0 CRIME/BREACH oracle surface).
- `cargo test --workspace`: 50/50 tests PASS, 0 errors / 0 warnings (verified compressible large files, high-entropy Adaptive Skip, `< 64 KiB` + `--no-compress`, `offset > 0` resume, 3-scenario Zip-Bomb rejection, and legacy `E2eMsg` bincode compatibility).
