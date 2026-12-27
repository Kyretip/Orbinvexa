# Deployment Topologies & Use Cases

Because both `orbinvexa` (Controller) and `orbinvexa-node` (Target) initiate outbound QUIC connections to `orbinvexa-hub`, the same binaries adapt cleanly to LANs, public VPS relays, automated build runners, and short-lived support sessions.

---

## 1. Local LAN / Homelab Management

Keep all traffic inside your local network by running `orbinvexa-hub` on a home server, NAS, or workstation. Clients pin the Hub's persistent TLS certificate and encrypt every command and transfer end-to-end.

```mermaid
flowchart LR
    Laptop["Workstation<br/>orbinvexa up -d"] <-->|"QUIC TLS 1.3 (LAN)<br/>+ Double Ratchet"| Hub["Homelab Hub<br/>192.168.1.10:4433/udp"]
    Hub <-->|"E2E Stream"| Box1["Linux Build Box<br/>orbinvexa-node --name linux"]
    Hub <-->|"E2E Stream"| Box2["Windows PC<br/>orbinvexa-node --name win"]
```

**Recommended settings:**
- Persistent `--tls-cert-path` / `--tls-key-path` so pins never drift.
- Either `require_host_auth: true` (default) or `--local-open` on a strictly trusted LAN.
- Select targets cleanly with `orbinvexa --node linux ...` and `orbinvexa --node win ...`.

---

## 2. Multi-Channel Blind Relay on a Public VPS

Host a single hardened `orbinvexa-hub` container on a low-cost VPS (`4433/udp`) to reach nodes behind home routers, mobile CGNAT, or restrictive office NATs — with **zero** inbound ports opened on any target machine.

```mermaid
flowchart LR
    subgraph ChA["Channel A (Team / Project 1)"]
        CtrlA["Controller A<br/>(Ed25519 Key A)"]
        NodeA["Target A<br/>(Behind CGNAT)"]
    end

    subgraph VPS["Public VPS (Docker, Non-Root 10001)"]
        Hub["orbinvexa-hub<br/>UDP/4433 + Hub Auth (Argon2id)<br/>Blind Relay (blind policy)"]
    end

    subgraph ChB["Channel B (Personal / Project 2)"]
        CtrlB["Controller B<br/>(Ed25519 Key B)"]
        NodeB["Target B<br/>(Behind Office NAT)"]
    end

    CtrlA <==>|"Encrypted Channel A"| Hub
    Hub <==>|"Encrypted Channel A"| NodeA
    CtrlB <==>|"Encrypted Channel B"| Hub
    Hub <==>|"Encrypted Channel B"| NodeB
```

**Recommended settings:**
- Deploy via [`../docker-compose.yml`](../docker-compose.yml) with `ORBINVEXA_REQUIRE_HOST_AUTH=true`, `ORBINVEXA_REQUIRE_HUB_AUTH=true`, and `require_channel_password: true`.
- Keep `nickname_policy: blind` on the Hub and `strict_blind: true` (default) on all clients.
- Each channel has its own HKDF-derived `e2e_psk` and Controller Ed25519 key lock — peers in Channel A cannot reach or decrypt Channel B.

---

## 3. Coding Agent & CI Remote Build Offloading

An automated coding agent or CI job running on a lightweight laptop or container can keep a persistent local `orbinvexa up -d` daemon connected to a dedicated build/GPU machine, invoking commands via `--json` and transferring artifacts over isolated Bulk streams without stalling fast command calls.

```mermaid
flowchart LR
    Agent["Coding Agent / CI Script"] <-->|"--json single-line output"| CLI["orbinvexa CLI"]
    CLI <-->|"127.0.0.1 IPC<br/>(32B token)"| Daemon["orbinvexa Daemon"]
    Daemon <==>|"Single Multiplexed QUIC<br/>Express: exec/ls/read<br/>Bulk: push/pull (LZ4)"| Hub["orbinvexa-hub"]
    Hub <==>|"Double Ratchet E2E"| Runner["Remote Build Host<br/>orbinvexa-node --root-dir /srv/builds"]
```

**Why this works well:**
- The persistent daemon avoids paying TLS + Argon2id + channel-join overhead on every agent tool call.
- `--json` returns deterministic `{ok, exit_code, stdout, stderr, error_code, duration_ms}` lines.
- Hub Express vs. Bulk QoS keeps short `exec`/`ls` calls responsive even while large build artifacts are being pushed or pulled.
- Run `orbinvexa-node` under a dedicated build user or container with `--root-dir` confining file transfers to the workspace directory.

---

## 4. Ephemeral / Time-Boxed Support Sessions

For one-off troubleshooting or temporary remote assistance where no persistent keys, accounts, or lingering daemons should remain after the session ends:

```mermaid
sequenceDiagram
    participant Op as Operator (Controller)
    participant Hub as orbinvexa-hub
    participant Peer as Remote Host (Node)

    Op->>Hub: orbinvexa up --create-channel --session-ttl 1800
    Note right of Op: Ephemeral RAM-only Ed25519 key<br/>+ 128-bit channel password
    Hub-->>Op: channel_id + invite_key (orbx_v2)
    Op-->>Peer: Share invite_key out-of-band
    Peer->>Hub: orbinvexa-node --key orbx_... --ttl 1800 --idle-timeout 300
    Op<<->>Peer: Mutual Ed25519 + X25519 Double Ratchet (verify 64-bit SAS)
    Op->>Hub: Ctrl+C / orbinvexa down (CloseChannel)
    Hub-->>Peer: Channel closed immediately (Node exits)
```

**Built-in lifecycle safeguards:**
- Controller runs in the foreground by default (`orbinvexa up`), uses a RAM-only ephemeral Ed25519 identity (zero key files on disk), and sends `CloseChannel` immediately on Ctrl+C or `orbinvexa down`.
- If the Operator drops unexpectedly, the Hub closes the channel after `master_grace_timeout_secs` (`180s` default) or when `--session-ttl` expires.
- Even if the Hub were unreachable or uncooperative, `orbinvexa-node` enforces its own local `--ttl` (`3600s` default) and `--idle-timeout` (`900s` default) and exits cleanly on its own.
