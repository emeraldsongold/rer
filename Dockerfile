# syntax=docker/dockerfile:1
#
# Multi-architecture Dockerfile for RER (RER Engineering Relay)
# Target architectures: linux/amd64, linux/arm64
# Canonical Dockerfile is located at deploy/docker/Dockerfile
#
# Security & Operational Constraints (SPEC §16.B, §17):
# - Minimal distroless base image (gcr.io/distroless/cc-debian12:nonroot)
# - Runs as unprivileged user nonroot (UID:GID 65532:65532)
# - Zero added capabilities (cap_drop: ALL)
# - No shell (/bin/sh, /bin/bash) in runtime image
# - No package manager (apt, dpkg, apk) in runtime image
# - Real application healthcheck via exec ["/usr/local/bin/rer", "health"]
# - Graceful SIGTERM shutdown
# - OCI image annotations matching binary version

ARG RUST_VERSION=1.88
ARG BUILDPLATFORM=linux/amd64

# ============================================================================
# Stage 1: Build binary
# ============================================================================
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-slim-bookworm AS builder

ARG TARGETARCH
ARG TARGETOS
ARG VERSION=0.1.1

WORKDIR /build

# Install build dependencies (including arm64 cross-toolchain when targeting linux/arm64)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    pkg-config \
    ca-certificates \
    && if [ "$TARGETARCH" = "arm64" ] && [ "$(uname -m)" != "aarch64" ]; then \
        apt-get install -y --no-install-recommends \
            gcc-aarch64-linux-gnu \
            libc6-dev-arm64-cross; \
    fi \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/

# Build release binary for the requested target architecture
RUN mkdir -p /build/out /build/rootfs/etc/rer /build/rootfs/var/lib/rer \
    && case "${TARGETARCH:-amd64}" in \
        amd64) \
            cargo build --release --locked --package rer \
            && cp /build/target/release/rer /build/out/rer \
            ;; \
        arm64) \
            if [ "$(uname -m)" != "aarch64" ]; then \
                rustup target add aarch64-unknown-linux-gnu \
                && CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
                   CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
                   cargo build --release --locked --package rer --target aarch64-unknown-linux-gnu \
                && cp /build/target/aarch64-unknown-linux-gnu/release/rer /build/out/rer; \
            else \
                cargo build --release --locked --package rer \
                && cp /build/target/release/rer /build/out/rer; \
            fi \
            ;; \
        *) \
            echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2 \
            && exit 1 \
            ;; \
    esac

# ============================================================================
# Stage 2: Minimal runtime image (no shell, no package manager, non-root)
# ============================================================================
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

ARG VERSION=0.1.1

# OCI standard annotations and version metadata (SPEC §16.E)
LABEL org.opencontainers.image.title="rer" \
      org.opencontainers.image.description="RER Engineering Relay — resilient network telemetry forwarder" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/emeraldsongold/rer" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Ronald Edward Reeves Jr"

# Copy binary to standard path
COPY --from=builder --chown=65532:65532 /build/out/rer /usr/local/bin/rer

# Copy pre-created config and state directories owned by nonroot (65532:65532)
COPY --from=builder --chown=65532:65532 /build/rootfs/etc/rer /etc/rer
COPY --from=builder --chown=65532:65532 /build/rootfs/var/lib/rer /var/lib/rer

# Non-root user (nonroot: 65532)
USER 65532:65532

# Working directory and volumes for explicit configuration and state mounts
WORKDIR /var/lib/rer
VOLUME ["/etc/rer", "/var/lib/rer"]

# Exec-form health check exercising real application health without shell
HEALTHCHECK --interval=5s --timeout=3s --start-period=2s --retries=3 \
  CMD ["/usr/local/bin/rer", "health"]

# Default entrypoint and arguments
ENTRYPOINT ["/usr/local/bin/rer"]
CMD ["run", "--config", "/etc/rer/rer.yaml"]
