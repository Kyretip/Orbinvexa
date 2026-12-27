# Phase 11 — Zero-Trust Security Hardening (Ed25519 Lock, SAS, Anti-Oracle, Strict-Blind, Memory Hygiene)

## Added / Modified Crates and Modules
- **`shared/crypto` (`identity.rs`, `hardening.rs`, `password.rs`, `error.rs`):**
  - Added pure-Rust `ed25519-dalek` (`rand_core` + `zeroize`) `IdentityKeyPair` (`ZeroizeOnDrop`) and `IdentityPublicKey` (`verify_strict`, `ConstantTimeEq`).
  - Added domain-separated `BLAKE3` (`"orbinvexa-sas-v1"`) 48-bit human-verifiable **Connection Signature (SAS)** (`derive_connection_sas` -> `XXXX-XXXX-XXXX`).
  - Added `MIN_PASSWORD_LEN = 12` password strength validation (`validate_password_strength`) and a 22-character Base64url random password generator (`generate_strong_password`).
  - Added `harden_process_memory()`: sets `RLIMIT_CORE = 0` on Unix, additionally calls `prctl(PR_SET_DUMPABLE, 0)` on Linux, and acts as a clean no-op on Windows.
- **`shared/proto` (`invite.rs`, `e2e.rs`):**
  - Added `orbx_` v2 (`INVITE_KEY_VERSION = 2`) carrying `controller_public_key: [u8; 32]`; `InviteKey::decode` preserves backward-compatible v1 (`None`) and v2 (`Some`) decoding.
  - Appended `HandshakeInitV2` and `HandshakeAckV2` to `E2eMsg` without breaking existing bincode variant indices.
- **`orbinvexa-hub` (`server/src/application/hub_service.rs`, `domain/config.rs`, `main.rs`):**
  - Anti-Oracle: `handle_join_channel` (missing channel / missing password / wrong password) and `handle_auth` return uniform `ErrorCode::AuthFailed` + `"invalid credentials"`; missing channels execute a pre-computed dummy `Argon2id` verification gated by `kdf_semaphore` + `spawn_blocking`.
  - Enforced `>= 12` characters for Hub passwords and non-empty channel passwords, `Zeroizing`/`Drop` cleanup, and startup `harden_process_memory()` (Hub remains a strict blind relay).
- **`orbinvexa-client-core`, `orbinvexa` CLI & `orbinvexa-node` (`identity_store.rs`, `session.rs`, `config.rs`, `client.rs`, `daemon/`, `cli/`, `node/`):**
  - Zero-config persistent `controller_identity.key` (`0600`, `--identity-key`) and v2 `orbx_` generation (`create-channel` / `up`, auto-generating a 22-char strong password if omitted).
  - Mutually Ed25519-signed E2E handshake: Node accepts only `HandshakeInitV2` on every stream and verifies `expected_controller_public_key` (`--controller-pubkey`, legacy opt-out `--allow-unpinned-controller`); Controller pins the Node key for the session lifetime and displays the `XXXX-XXXX-XXXX` SAS code in `orbinvexa status` + Node terminal output.
  - Changed default `strict_blind = true`; `HubVisible` servers require explicit opt-out via `--allow-hub-visible` (or `orbin.yaml` `strict_blind: false`).

## Verification
- `cargo test --workspace`: 56/56 tests PASS, 0 errors / 0 warnings (verified stolen `orbx_` & unsigned legacy rejection, active Hub MITM & Node key pinning + SAS, Anti-Oracle uniform errors & dummy KDF semaphore, password strength & default `strict_blind` / `--allow-hub-visible`, v1/v2 `orbx_` & bincode compatibility).
