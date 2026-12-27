# Configuration Reference

Orbinvexa uses a single unified YAML configuration format (`orbin.yaml` or `.orbin`) shared across `orbinvexa-hub`, `orbinvexa`, and `orbinvexa-node`. A fully commented template ships at [`../orbin.example.yaml`](../orbin.example.yaml).

---

## 1. File Discovery & Precedence Order

### Config File Auto-Discovery

If `--config` / `-c` and `ORBINVEXA_CONFIG` are not provided, each binary checks the current working directory in order:

- **`orbinvexa-hub`:** `orbin.yaml` → `.orbin` → `hub.toml` (legacy TOML compatibility)
- **`orbinvexa` and `orbinvexa-node`:** `orbin.yaml` → `.orbin`

### Strict Layer Precedence (Highest to Lowest)

- **Hub (`orbinvexa-hub`):**
  `CLI flags` → `ORBINVEXA_* env vars` → `orbin.yaml` (`hub:` section or flat keys) → `Secure Defaults`
- **Client & Node (`orbinvexa`, `orbinvexa-node`):**
  `CLI flags` → `ORBINVEXA_* env vars` → `--key` (`orbx_...` invite key) → `orbin.yaml` → `Secure Defaults`

Inside a unified `orbin.yaml`:
- `orbinvexa` merges top-level keys with the `client:` section.
- `orbinvexa-node` merges top-level keys, then `client:`, then `node:` on top.

> **Security Tip:** Never commit `orbin.yaml` or `.env` to version control (both are ignored by `.gitignore` and excluded by `.dockerignore`). Prefer passing secrets via `ORBINVEXA_*` environment variables or ephemeral `orbx_...` invite keys.

---

## 2. Hub Configuration (`hub:`) & Environment Variables

| YAML Key (`hub:`) | CLI Flag | Environment Variable | Default | Notes |
| :--- | :--- | :--- | :--- | :--- |
| — | `-c`, `--config` | `ORBINVEXA_CONFIG` | auto-discover | Path to `orbin.yaml`, `.orbin`, or `hub.toml` |
| `bind_ip` | `--bind-ip` | `ORBINVEXA_BIND_IP` | `0.0.0.0` | QUIC UDP bind address |
| `bind_port` | `-p`, `--bind-port` | `ORBINVEXA_BIND_PORT` | `4433` | QUIC UDP bind port (`443/udp` recommended on CGNAT / strict egress networks; UDP-only, no TCP/WS fallback) |
| `max_total_connections` | `--max-total-connections` | `ORBINVEXA_MAX_TOTAL_CONNECTIONS` | `1024` | Global active QUIC connection cap |
| `max_peers_per_channel` | `--max-peers-per-channel` | `ORBINVEXA_MAX_PEERS_PER_CHANNEL` | `16` | Global max peers per channel (`>= 2`) |
| `max_channels` | `--max-channels` | `ORBINVEXA_MAX_CHANNELS` | `1024` | Global concurrent active channel cap |
| `pre_auth_timeout_secs` | `--pre-auth-timeout-secs` | `ORBINVEXA_PRE_AUTH_TIMEOUT_SECS` | `10` | Max seconds an unattached peer may hold a connection slot |
| `require_host_auth` | `--require-host-auth` | `ORBINVEXA_REQUIRE_HOST_AUTH` | `true` | Require Host Master Token to create channels |
| `host_master_token` | `--host-master-token` | `ORBINVEXA_HOST_MASTER_TOKEN` | auto 48-hex | Random 192-bit token generated if omitted while `require_host_auth: true` |
| `require_hub_auth` | `--require-hub-auth` | `ORBINVEXA_REQUIRE_HUB_AUTH` | `false`* | Require Hub entry password (`true` automatically if `hub_password` is set; defaults to `true` in `docker-compose.yml`) |
| `hub_password` | `--hub-password` | `ORBINVEXA_HUB_PASSWORD` | none | Minimum 12 chars; hashed with Argon2id in RAM, plaintext zeroized |
| `local_open` | `--local-open` | — | `false` | Trusted LAN only: disables both Host Auth and Hub Auth |
| `nickname_policy` | `--nickname-policy` | `ORBINVEXA_NICKNAME_POLICY` | `blind` | `blind` (zero-trust default) or `hub_visible` |
| `tls_cert_path` | `--tls-cert-path` | `ORBINVEXA_TLS_CERT_PATH` | none | Persistent TLS cert (PEM/DER); auto-generated on first boot if absent |
| `tls_key_path` | `--tls-key-path` | `ORBINVEXA_TLS_KEY_PATH` | none | Persistent PKCS#8 key (`0600` + `O_NOFOLLOW`); must pair with `tls_cert_path` |
| `ephemeral_tls` | `--ephemeral-tls` | — | `false` | Force in-memory ephemeral TLS cert even if persistent paths are set |
| `rate_limit_capacity` | `--rate-limit-capacity` | — | `30.0` | Per-IP / IPv6-`/64` token bucket burst capacity |
| `rate_limit_refill_per_sec` | `--rate-limit-refill-per-sec` | — | `6.0` | Token bucket refill rate (tokens/sec) |
| `rate_limit_max_auth_strikes` | `--rate-limit-max-auth-strikes` | — | `5` | Failed auth attempts before silent-drop ban |
| `rate_limit_ban_secs` | `--rate-limit-ban-secs` | — | `30` | Temporary silent-drop ban duration in seconds |
| `max_concurrent_kdf` | `--max-concurrent-kdf` | `ORBINVEXA_MAX_CONCURRENT_KDF` | `clamp(1,4).min(2)` | Argon2id concurrency semaphore (`2` on multi-core hosts, `1` on 1-core VMs) |
| `bulk_cap_mbps` | `--bulk-cap-mbps` | `ORBINVEXA_BULK_CAP_MBPS` | none (unlimited in Green) | Optional aggregate Bulk-lane bandwidth cap in Mbps (Express never throttled) |
| `idle_session_timeout_secs` | `--idle-session-timeout-secs` | `ORBINVEXA_IDLE_SESSION_TIMEOUT_SECS` | none | Optional hard idle disconnect timeout for authenticated peers |
| `evict_idle_under_pressure` | `--evict-idle-under-pressure` | `ORBINVEXA_EVICT_IDLE_UNDER_PRESSURE` | `true` | Evict longest-idle peers under Red / `>= 90%` connection capacity |
| `default_channel_ttl_secs` | `--default-channel-ttl-secs` | `ORBINVEXA_DEFAULT_CHANNEL_TTL_SECS` | `3600` | Default channel lifetime (1h) when creator omits `--session-ttl` |
| `max_channel_ttl_secs` | `--max-channel-ttl-secs` | `ORBINVEXA_MAX_CHANNEL_TTL_SECS` | `86400` | Upper bound (24h) on channel TTL (`0` allows unlimited opt-in) |
| `master_grace_timeout_secs` | `--master-grace-timeout-secs` | `ORBINVEXA_MASTER_GRACE_TIMEOUT_SECS` | `180` | Grace window (3m) on unexpected Master drop (`0` = immediate close) |
| `require_channel_password` | `--require-channel-password` | `ORBINVEXA_REQUIRE_CHANNEL_PASSWORD` | `false` | When `true`, rejects `--no-channel-password` channel creation |

Logging verbosity is controlled via standard `RUST_LOG` (default: `info`).

---

## 3. Controller (`client:`) & Node (`node:`) Configuration

| YAML Key | Scope | CLI Flag | Environment Variable | Default | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| — | Both | `-c`, `--config` | `ORBINVEXA_CONFIG` | auto-discover | Path to `orbin.yaml` or `.orbin` |
| `hub` | `client:` | `--hub` | `ORBINVEXA_HUB` | `127.0.0.1:4433` | Hub QUIC socket address |
| `server_name` | `client:` | `--server-name` | — | `localhost` | TLS SNI server name |
| `pin_sha256` | `client:` | `--pin-sha256` | `ORBINVEXA_PIN_SHA256` | none (pin required) | Hub TLS SHA-256 fingerprint |
| `pin_blake3` | `client:` | `--pin-blake3` | `ORBINVEXA_PIN_BLAKE3` | none (pin required) | Hub TLS BLAKE3 fingerprint |
| `insecure` | `client:` | `--insecure` | — | `false` | Dev/test only; skips TLS pinning |
| `token` | `client:` | `--token` | `ORBINVEXA_HOST_TOKEN` | none | Host Master Token |
| `hub_password` | `client:` | `--hub-password` | `ORBINVEXA_HUB_PASSWORD` | none | Hub entry password |
| `channel` | `client:` | `--channel` | `ORBINVEXA_CHANNEL` | none | Target channel ID |
| `password` | `client:` | `-p`, `--password` | `ORBINVEXA_CHANNEL_PASSWORD` | none | Channel password (HKDF split client-side) |
| `key` | `client:` | `--key` | `ORBINVEXA_KEY` | none | Single-line `orbx_...` invite key |
| `strict_blind` | `client:` | `--strict-blind` / `--allow-hub-visible` | `ORBINVEXA_STRICT_BLIND` | `true` | Rejects `hub_visible` Hubs by default |
| `node` | `client:` | `--node` | — | auto-select newest node | Target Node nickname (E2E verified) |
| `node_pubkey` | `client:` | `--node-pubkey` | `ORBINVEXA_NODE_PUBKEY` | none | Optional Node Ed25519 pin (64 hex chars) |
| `identity_key_path` | `client:` | `--identity-key` | `ORBINVEXA_IDENTITY_KEY` | ephemeral (RAM-only) | Optional persistent Controller Ed25519 key path |
| — | CLI `exec` | `--timeout` | — | `300` (5m) | Per-command execution timeout in seconds (`0` = unlimited) |
| — | CLI only | `--state-file` | `ORBINVEXA_DAEMON_STATE` | OS user runtime dir | Path to `daemon.json` |
| `chunk_size` | `client:` / `node:` | `--chunk-size` | — | `262144` (256 KiB) | File transfer chunk size |
| `max_transfer_bytes` | `client:` / `node:` | `--max-transfer-bytes` | `ORBINVEXA_MAX_TRANSFER_BYTES` | `17179869184` (16 GiB) | Hard upper cap per single file transfer |
| `wait_secs` | `client:` | `--wait-secs` | — | `10` | Peer discovery wait timeout |
| `name` | `node:` | `--name` | `ORBINVEXA_NODE_NAME` | none | Node nickname (E2E-only under `blind`) |
| `controller_pubkey` | `node:` | `--controller-pubkey` | `ORBINVEXA_CONTROLLER_PUBKEY` | from v2 `orbx_` key | Mandatory Controller Ed25519 pin by default |
| `node_ttl_secs` | `node:` | `--ttl` | `ORBINVEXA_NODE_TTL_SECS` | `3600` (1h; `0` = unlimited) | Local Node self-termination TTL |
| `node_idle_timeout_secs` | `node:` | `--idle-timeout` | `ORBINVEXA_NODE_IDLE_TIMEOUT_SECS` | `900` (15m; `0` = disabled) | Local Node authenticated inactivity timeout |
| `node_root_dir` | `node:` | `--root-dir` | `ORBINVEXA_NODE_ROOT_DIR` | none (unrestricted) | Confines built-in file APIs (`ls`/`read`/`write`/`push`/`pull`) only — **not** `exec` |

---

## 4. Practical Profile Examples

### Profile 1 — Private LAN / Homelab (`orbin.yaml`, 24/7 Capable)

```yaml
hub:
  bind_ip: "0.0.0.0"
  bind_port: 4433
  local_open: true
  nickname_policy: blind
  tls_cert_path: "./certs/hub-cert.pem"
  tls_key_path: "./certs/hub-key.pem"
  default_channel_ttl_secs: 14400
  max_channel_ttl_secs: 86400

client:
  hub: "192.168.1.10:4433"
  pin_sha256: "<COPY_FROM_HUB_STARTUP_LOG>"
  strict_blind: true

node:
  name: "lab-runner"
  node_ttl_secs: 14400
  node_idle_timeout_secs: 1800
  node_root_dir: "/srv/orbinvexa-work"
```

### Profile 2 — External VPS / DMZ (Hardened Ephemeral "Open → Work → Close" Relay)

Pair this `orbin.yaml` with `.env` (see [`../.env.example`](../.env.example) and [`../docker-compose.yml`](../docker-compose.yml)) so `ORBINVEXA_HUB_PASSWORD` and `ORBINVEXA_HOST_MASTER_TOKEN` stay out of the YAML file. Set `bind_port: 443` (with matching Docker port mapping `443:443/udp`) if clients frequently connect through CGNAT or strict egress firewalls:

```yaml
hub:
  bind_ip: "0.0.0.0"
  bind_port: 4433
  max_total_connections: 256
  max_peers_per_channel: 4
  max_channels: 128
  pre_auth_timeout_secs: 10
  require_host_auth: true
  require_hub_auth: true
  require_channel_password: true
  local_open: false
  nickname_policy: blind
  tls_cert_path: "/var/lib/orbinvexa/certs/hub-cert.pem"
  tls_key_path: "/var/lib/orbinvexa/certs/hub-key.pem"
  rate_limit_capacity: 20.0
  rate_limit_refill_per_sec: 4.0
  rate_limit_max_auth_strikes: 4
  rate_limit_ban_secs: 120
  max_concurrent_kdf: 2
  bulk_cap_mbps: 100.0
  idle_session_timeout_secs: 1800
  evict_idle_under_pressure: true
  default_channel_ttl_secs: 3600
  max_channel_ttl_secs: 14400
  master_grace_timeout_secs: 120
```
