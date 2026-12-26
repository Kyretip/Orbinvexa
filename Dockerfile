# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1 — Builder (Rust 2024 edition; builds only `orbinvexa-hub`)
# Compatible with both `main` (full workspace) and `server` (without `src/client/`)
# ==============================================================================
FROM rust:1-bookworm AS builder

WORKDIR /build

COPY src/ /build/src/

WORKDIR /build/src

RUN cargo build --release --locked -p orbinvexa-hub --bin orbinvexa-hub \
    && strip /build/src/target/release/orbinvexa-hub 2>/dev/null || true

# ==============================================================================
# Stage 2 — Minimal Hardened Non-Root Runtime
# ==============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system orbinvexa \
    && useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/orbinvexa --shell /usr/sbin/nologin orbinvexa \
    && install -d -m 0755 -o 10001 -g 10001 /etc/orbinvexa \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/orbinvexa \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/orbinvexa/certs

COPY --from=builder --chown=0:0 --chmod=0755 /build/src/target/release/orbinvexa-hub /usr/local/bin/orbinvexa-hub

WORKDIR /var/lib/orbinvexa

USER 10001:10001

EXPOSE 4433/udp

ENTRYPOINT ["/usr/local/bin/orbinvexa-hub"]
