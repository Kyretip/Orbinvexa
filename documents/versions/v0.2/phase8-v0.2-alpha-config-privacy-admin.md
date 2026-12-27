# Phase 8 (`v0.2-alpha`) — `orbin.yaml` Configuration, Persistent TLS Identity, `orbx_` Invite Key, Zero-Trust Nickname Policy, and Live Hub Administration

**Date:** 2026-12-21  
**Scope:** `src/shared/proto`, `src/server` (`orbinvexa-hub`), `src/client/core` (`orbinvexa-client-core`), `src/client/node` (`orbinvexa-node`), `src/client/cli` (`orbinvexa`), `.gitignore`

## 1. Unified Configuration Standard (`orbin.yaml` / `.orbin`) and Persistent TLS
- Added the MIT-licensed `serde_yaml_ng` (`0.10`) workspace dependency.
- All three binaries (`orbinvexa-hub`, `orbinvexa-node`, `orbinvexa`) load `orbin.yaml` or `.orbin` via `-c / --config <path>` (`ORBINVEXA_CONFIG`); when omitted, auto-discovery checks `orbin.yaml` -> `.orbin` in the working directory (plus backward-compatible `hub.toml` for the Hub).
- Unified `orbin.yaml` supports both flat keys and structured `hub:`, `client:`, `node:` sections.
- Enforces strict precedence order: `CLI arguments > Environment Variables (ORBINVEXA_*) > InviteKey (--key) > orbin.yaml / hub.toml > Secure Defaults`.
- Added `tls_cert_path`, `tls_key_path`, and `--ephemeral-tls` to `orbinvexa-hub` (`src/server/src/adapters/quic/tls.rs`):
  - When paths are configured and absent on disk, the certificate and key are generated once and persisted as PEM so TLS `SHA-256` and `BLAKE3` fingerprints remain stable across restarts.
  - Private key buffers (PEM + DER) are wiped from RAM with `zeroize` immediately after handover to `rustls`.
  - When `--ephemeral-tls` is set or no paths are given, in-memory ephemeral certificate mode is preserved.

## 2. Single-Line Invite Key (`orbx_...`)
- Added `InviteKey` in `src/shared/proto/src/invite.rs` (`orbx_` prefix + Base64url `URL_SAFE_NO_PAD` + compact `bincode` payload).
- Carried fields: `version (1)`, `hub_addr`, `pin_kind (Sha256 | Blake3)`, 32-byte raw TLS pin, `channel_id`, optional `channel_password`, optional `hub_password`.
- Decoded sensitive fields are cleared with `Zeroize` / `ZeroizeOnDrop`; passwords are redacted in `Debug` output.
- Added ready-to-use `invite_key=orbx_...` output to `orbinvexa create-channel` (emitted inside `stdout` while preserving the fixed 6-field `--json` contract).
- Both `orbinvexa-node` and `orbinvexa` accept `--key <orbx_...>` (`ORBINVEXA_KEY`); explicit CLI flags override token fields.

## 3. Zero-Trust Nickname Policy and Mandatory Transparency Notice
- Added `NicknamePolicy` (`blind` [default], `hub_visible`), `ControlMsg::ServerCapabilities`, `ErrorCode::PolicyViolation` (`1008`), and `E2eMsg::PeerProfile { nickname }` to `proto`.
- **Proactive QUIC Transparency Stream:** Immediately after TLS 1.3 handshake — before the client sends any identity, channel, or metadata — `QuicHubServer` sends `ControlMsg::ServerCapabilities` on a server-initiated uni stream.
- **`blind` (Default):** Clients never send plaintext nicknames to the Hub; the Hub also discards and `zeroize`s any supplied nickname (0 leakage in RAM/logs/status). Host and Node exchange nicknames (`orbinvexa-node --name <name>`, `orbinvexa --node <name>`) exclusively over encrypted Double Ratchet E2E `PeerProfile` messages.
- **`hub_visible` (Enterprise/IT Mode):** Clients print `[SECURITY NOTICE] Connected Hub can observe node nicknames (policy=hub_visible)` to `stderr` (preserving the `--json` `stdout` contract).
- **`--strict-blind` (`ORBINVEXA_STRICT_BLIND` / `orbin.yaml`):** When enabled, if the Hub advertises `hub_visible`, the client closes the connection immediately without sending any metadata and exits with `ErrorCode::PolicyViolation`.

## 4. Live Hub Administration (Hot-Reload) Commands
- Added 5 live administration commands in `src/server` (`RelayEndpointPort`, `RateLimiterPort`, `HubService`, `adapters/console/stdin.rs`) without disrupting other active connections:
  - `kick <peer_id>`: Immediately disconnects the target peer, removes it from its channel, and broadcasts `PeerDisconnected` to remaining peers.
  - `close-channel <channel_id>`: Disconnects all peers in the channel and closes it.
  - `ban <ip>` / `unban <ip>`: Dynamically manages the manual IP denylist (banned IPs are silently dropped like rate-limit bans).
  - `set max_connections <n>`: Updates global `max_total_connections` lock-free via `ArcSwap`.
  - `reload`: Re-reads `orbin.yaml` / `.orbin` / `hub.toml` and applies updated limits, rate-limit, auth, and `nickname_policy` live without dropping active QUIC connections.

## 5. Hygiene and Verification
- Added `*.pem`, `*.key`, `*.der`, `*.p12`, `*.pfx` protections to `.gitignore`; added `serde_yaml_ng` and `base64` to `server` and `client` branch workspace manifests.
- `cargo test --workspace`: **34/34 unit tests passed (0 errors / 0 warnings)** (`proto`: 8, `crypto`: 7, `orbinvexa-hub`: 8, `orbinvexa-client-core`: 6, `orbinvexa-node`: 3, `orbinvexa`: 2).
- `cargo build --release --workspace`: 0 errors / 0 warnings (`orbinvexa-hub.exe`: **4.91 MB**, `orbinvexa-node.exe`: **4.49 MB**, `orbinvexa.exe`: **3.47 MB**).
