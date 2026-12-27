# Deployment Topologies & Operational Workflows

Because both `orbinvexa` (Controller) and `orbinvexa-node` (Target) initiate outbound-only QUIC connections to `orbinvexa-hub`, the same binaries serve both **ephemeral internet sessions ("Open → Work → Close")** and **24/7 private network (LAN) operations**.

---

## Operating Models at a Glance

| Operating Model | Hub Placement | Intended Lifecycle |
| :--- | :--- | :--- |
| **24/7 Continuous Operation** | Private LAN, internal corporate network, or homelab (no public internet exposure) | Persistent internal Hub with pinned self-signed TLS; Nodes run inside controlled internal hosts or build boxes. |
| **Ephemeral Internet Sessions ("Open → Work → Close")** | External VPS / VDS / DMZ | Owner- or IT-authorized on-demand access. Open a time-boxed channel, complete diagnostics or vendor maintenance, then close immediately (`orbinvexa down` / `Ctrl+C`). Never use as an unattended permanent internet-facing production backdoor. |

---

## 1. Private Network (LAN) & Homelab Operations (24/7 Capable)

Deploy `orbinvexa-hub` completely offline on an internal server, NAS, or workstation with zero internet exposure. All peers connect over the internal network, pin the Hub's persistent TLS 1.3 certificate, and encrypt every command and file transfer end-to-end.

```mermaid
flowchart LR
    Laptop["Internal Operator Host<br/>orbinvexa up -d"] <-->|"QUIC TLS 1.3 (LAN)<br/>+ Double Ratchet"| Hub["Private LAN Hub<br/>192.168.1.10:4433/udp"]
    Hub <-->|"E2E Stream"| Box1["Linux Server / Build Box<br/>orbinvexa-node --name linux"]
    Hub <-->|"E2E Stream"| Box2["Windows Workstation<br/>orbinvexa-node --name win"]
```

**Operational notes:**
- **Zero internet dependency:** No cloud service, external DNS, or outbound internet access is required.
- **Node OS network reachability vs. VPN:** Commands executed via `orbinvexa exec` run natively on the target host and can naturally query internal services reachable by that Node's OS (for example checking local databases, internal HTTP endpoints, or LAN DNS). However, Orbinvexa is **not** a VPN or general TCP/L3 tunnel — it does not create a virtual NIC or forward arbitrary TCP sockets.
- **Recommended settings:**
  - Configure persistent `--tls-cert-path` / `--tls-key-path` so certificate pins stay stable across Hub restarts.
  - Keep `require_host_auth: true` (default) on shared LANs, or use `--local-open` strictly on an isolated personal/homelab network.
  - Target machines cleanly with `orbinvexa --node linux ...` and `orbinvexa --node win ...`.

---

## 2. Remote IT Intervention & Temporary Vendor Support (Ephemeral Internet / VDS / DMZ)

For on-demand IT troubleshooting or temporary third-party software vendor maintenance against machines behind office firewalls, home routers, or ISP CGNAT — **without opening any inbound firewall ports on the target network**:

```mermaid
sequenceDiagram
    participant Op as IT Operator / Vendor (Controller)
    participant Hub as Isolated orbinvexa-hub (VPS / DMZ)
    participant Host as Target Machine (Behind NAT / Firewall)

    Op->>Hub: 1. orbinvexa up --create-channel --session-ttl 1800
    Note right of Op: Ephemeral RAM-only Ed25519 key<br/>+ 128-bit channel password
    Hub-->>Op: channel_id + v2 invite_key (orbx_...)
    Op-->>Host: 2. Share orbx_... out-of-band (with owner / IT approval)
    Host->>Hub: 3. orbinvexa-node --key orbx_... --ttl 1800 --idle-timeout 600
    Note left of Host: Outbound-only QUIC (UDP)<br/>Zero inbound ports opened
    Op<<->>Host: 4. Mutual Ed25519 + Double Ratchet (verify 64-bit SAS)
    Op<<->>Host: 5. Diagnose, intervene & verify (exec / ls / read / push / pull)
    Op->>Hub: 6. Ctrl+C or orbinvexa down (CloseChannel)
    Hub-->>Host: Channel destroyed immediately; Node exits (no auto-reconnect)
```

### Standard 5-Step "Open → Work → Close" Workflow

1. **Open an isolated time-boxed channel:** Start `orbinvexa up --create-channel --session-ttl 1800` (foreground by default, RAM-only ephemeral Ed25519 key, auto-generated 128-bit channel password).
2. **Share the v2 `orbx_` invite out-of-band:** Deliver the single-line `orbx_...` key over an approved private channel to the local system owner or IT staff. Because it is a v2 key, it cryptographically pins both the Hub TLS certificate and the inviting Controller's Ed25519 public key.
3. **Outbound Node join (zero inbound ports):** The target machine runs `orbinvexa-node --key "<ORBX>" --name ticket-host --ttl 1800 --idle-timeout 600` (optionally adding `--root-dir` to confine built-in file operations). No inbound firewall rule, port forwarding, or OS service installation is required.
4. **Verify identity & intervene:** Confirm the 64-bit `BLAKE3` SAS (`XXXX-XXXX-XXXX-XXXX`) printed by `orbinvexa status` against the Node terminal (and optionally pin `--node-pubkey`), then execute native diagnostic commands (`exec --timeout ...`), inspect files (`ls`, `read`), or transfer patches/logs (`push`, `pull`).
5. **Close the door:** Press `Ctrl+C` (foreground) or run `orbinvexa down` (detached). `CloseChannel` destroys the channel immediately on the Hub and disconnects the Node. Because `orbinvexa-node` has **no automatic reconnect**, installs no background service, and enforces local `--ttl` / `--idle-timeout` guards independently, no lingering access remains.

### Multi-Channel Public VPS Relay

A single hardened `orbinvexa-hub` container on a VPS can safely serve multiple independent ephemeral channels simultaneously:

```mermaid
flowchart LR
    subgraph ChA["Channel A (IT Session 1)"]
        CtrlA["Controller A<br/>(Ed25519 Key A)"]
        NodeA["Target A<br/>(Behind CGNAT)"]
    end

    subgraph VPS["External VPS / DMZ (Docker, Non-Root 10001)"]
        Hub["orbinvexa-hub<br/>UDP/443 or 4433 + Hub Auth (Argon2id)<br/>Blind Relay (blind policy)"]
    end

    subgraph ChB["Channel B (Vendor Maintenance 2)"]
        CtrlB["Controller B<br/>(Ed25519 Key B)"]
        NodeB["Target B<br/>(Behind Office NAT)"]
    end

    CtrlA <==>|"Encrypted Channel A"| Hub
    Hub <==>|"Encrypted Channel A"| NodeA
    CtrlB <==>|"Encrypted Channel B"| Hub
    Hub <==>|"Encrypted Channel B"| NodeB
```

- Deploy via [`../docker-compose.yml`](../docker-compose.yml) with `ORBINVEXA_REQUIRE_HOST_AUTH=true`, `ORBINVEXA_REQUIRE_HUB_AUTH=true`, and `require_channel_password: true`.
- Keep `nickname_policy: blind` on the Hub and `strict_blind: true` (default) on all clients.
- Each channel derives its own `HKDF-SHA256` `e2e_psk` and enforces per-channel `authorize_blind_route` isolation plus Controller Ed25519 pinning.

---

## 3. AI Agent Integration (`--json`) & Remote Build / Test Offloading

External AI agents, diagnostic orchestrators, and CI runners can use `orbinvexa` as a deterministic, end-to-end encrypted execution and file-inspection backend:

```mermaid
flowchart LR
    Agent["External AI Agent / CI Orchestrator<br/>(Reasoning, Approvals, Reporting, Audit)"] <-->|"Single-line --json stdout"| CLI["orbinvexa CLI"]
    CLI <-->|"127.0.0.1 IPC<br/>(32B token)"| Daemon["orbinvexa Daemon"]
    Daemon <==>|"Multiplexed QUIC<br/>Express: exec/ls/read<br/>Bulk: push/pull (LZ4)"| Hub["orbinvexa-hub"]
    Hub <==>|"Double Ratchet E2E"| Runner["Target / Build Host<br/>orbinvexa-node --root-dir /srv/work"]
```

**Architectural separation of responsibilities:**
- **Orbinvexa's role (Execution Layer):** Encrypted transport, mutual Ed25519 authentication, bounded command execution (`--timeout`, `20s` keep-alives, `3 MiB/stream` output cap, process-tree cleanup), confined file APIs, and fixed-schema single-line `--json` responses (`{ok, exit_code, stdout, stderr, error_code, duration_ms}`).
- **Upper-layer role (Agent / CI / Ops Platform):** AI reasoning, human-in-the-loop command approvals, ticket/ITSM correlation, external report generation, and centralized audit logging. Orbinvexa does **not** ship an LLM, approval engine, or centralized audit server.

**Why this pattern works cleanly:**
- `orbinvexa up -d` keeps a single authenticated QUIC connection alive locally so multi-step diagnostic chains (`exec`, `ls`, `read`, `pull`) execute without repeating TLS + `Argon2id` + channel-join overhead on every step.
- Hub Express (`+10`) vs. Bulk (`-10`) QoS keeps short diagnostic commands responsive while build logs or artifacts transfer on isolated `FileTransfer` streams.
- Run `orbinvexa-node` under a dedicated least-privilege user, container, or VM; remember `--root-dir` confines only `ls`/`read`/`write`/`push`/`pull`, not `exec`.

---

## 4. Practical Network & Operational Limits

Plan deployments around these concrete protocol and runtime boundaries:

1. **CGNAT & Restrictive Egress Firewalls (`443/udp` Recommended):**
   - While `orbinvexa-hub` defaults to `4433/udp`, many ISP CGNAT gateways (including mobile and regional broadband CGNAT networks) and corporate egress firewalls restrict non-standard UDP ports while allowing `443/udp` (standard QUIC/HTTP3). Binding the Hub to `--bind-port 443` (or `ORBINVEXA_BIND_PORT=443`) typically improves connectivity across CGNAT and strict NATs.
2. **UDP-Only Transport (No TCP / WebSocket Fallback):**
   - Orbinvexa communicates strictly via QUIC (RFC 9000 over UDP). There is **no TCP or WebSocket fallback**. On networks where all outbound UDP is hard-blocked by policy, peers cannot connect.
3. **File Transfer Practical Sizing (`push` / `pull`):**
   - Built-in transfers are designed for everyday and medium-sized files (configs, logs, patches, scripts, build artifacts).
   - Every incoming transfer writes into a unique `.orbx.part` staging file and renames atomically only after full-file `BLAKE3` verification succeeds. On any network disconnect, timeout, or integrity mismatch, `PartFileGuard` intentionally **deletes** the `.orbx.part` file to prevent partial/corrupt files on disk.
   - Consequently, while byte-offset resume works against an already-committed prefix file at the destination path, an interrupted fresh transfer restarts from byte `0`. **Transferring very large `4–10 GB` archives over unstable WAN links is not recommended**; use a chunked object store or split archives for multi-gigabyte media/backups.
4. **Intentional No Auto-Reconnect:**
   - Neither `orbinvexa-node` nor the local daemon automatically reconnects after a channel closes, expires, or drops. On transient link drops, re-establish a fresh session intentionally rather than leaving silent retry loops running in the background.
5. **Buffered `exec` Output & Non-Interactive Execution:**
   - `exec` captures up to `3 MiB` of `stdout` and `3 MiB` of `stderr` (`6 MiB` total) per command and returns once the command completes or times out (`--timeout`, default `300s`). It is not an interactive PTY terminal (`vim`/`top`-style curses UIs are not supported).
