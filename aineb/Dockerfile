# syntax=docker/dockerfile:1.7
# Costorah AINEB engine: one image with every program (gateway, revocation authority, identity service, tools).
# The service a container runs is chosen by its command, for example:
#   docker run ghcr.io/muhammedimrans/aineb aineb-gateway /etc/aineb/gateway.json
# Build:  docker build -t aineb .        (from this folder)

FROM rust:1.97-bookworm AS build
# aws-lc-rs (TLS, post-quantum key exchange) builds C code; cmake keeps that build independent of the crate's defaults.
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bins \
 && mkdir /out \
 && find target/release -maxdepth 1 -type f -name 'aineb-*' -perm -u+x -exec cp {} /out/ \;

FROM debian:bookworm-slim
# curl: health checks and the trial script talk to the admin APIs. Nothing else is installed.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --user-group --home-dir /var/lib/aineb --create-home aineb \
 && mkdir -p /etc/aineb && chown aineb:aineb /etc/aineb
COPY --from=build /out/ /usr/local/bin/
COPY models /usr/share/aineb/models
COPY gateway.example.json /usr/share/aineb/gateway.example.json
USER aineb
WORKDIR /var/lib/aineb
EXPOSE 8443 8444 7000 7001
LABEL org.opencontainers.image.title="Costorah AINEB" \
      org.opencontainers.image.description="AI agent security gateway: per-request proof of possession, live revocation, MCP enforcement, signed audit" \
      org.opencontainers.image.source="https://github.com/muhammedimrans/Costorah_AINEB" \
      org.opencontainers.image.licenses="NOASSERTION"
CMD ["aineb-gateway", "/etc/aineb/gateway.json"]
