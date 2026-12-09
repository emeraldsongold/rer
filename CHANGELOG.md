# Changelog

All notable changes to RER (RER Engineering Relay) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

### Changed

### Fixed

### Documentation

### Testing
- Added end-to-end `rer` binary paced UDP/TCP conversion (`<= 500 pps`), mixed/UDP fan-out error resilience, and multi-hop chained-instance management-counter correlation tests in `crates/rer/tests/udp_relay_tests.rs`, `crates/rer/tests/tcp_relay_tests.rs`, and `crates/rer/tests/multi_relay_tests.rs` (`RER-F-104`).
- Added end-to-end CLI daemon lifecycle, management JSON (`status`, `streams`, `metrics`), and `SIGTERM`/`SIGINT` clean-shutdown integration tests in `crates/rer/tests/cli_tests.rs`.
- Paced UDP generation (`rate: 5000.0`, `burst: 10`) in `test_simulation_harness_duplicate_scenario` to prevent intermittent OS `SO_RCVBUF` packet drops during unthrottled 1000-packet bursts on busy CI runners.
- Extended `test_packaging_script_and_artifact_generation` in `crates/rer/tests/packaging_tests.rs` to extract the generated tarball, run `rer validate` on the packaged `config/rer.yaml`, and verify `SHA256SUMS` with `sha256sum -c`.
- Extended `crates/rer/tests/docker_compose_tests.rs` and `crates/rer/tests/helm_tests.rs` to also verify root `Dockerfile` non-root/version parity and ensure Helm overlay values files do not weaken non-root `securityContext` defaults.
- Added end-to-end protocol inspection, drop/passthrough integration tests (`quic_integration_tests.rs`, `dnp3_integration_tests.rs`, `modbus_integration_tests.rs`, `kiss_integration_tests.rs`) and TCP fragmented/concatenated framing tests (`tcp_relay_tests.rs`, `dnp3_framing_tests.rs`, `modbus_tcp_framing_tests.rs`).

## [0.1.1] - 2026-12-03

First versioned release completing the initial v0.1 roadmap (`RER-F-001` through `RER-F-080`).

### Summary
- **Core Relay Engine**: Bounded-memory, non-blocking UDP/TCP packet forwarding, fan-out, and length-prefixed TCP stream framing.
- **Protocol Inspection & Framing**: Zero-dependency in-tree parsers, diagnostic events, and TCP framing for CCSDS, BPv7, LTP, SRT, AX.25/KISS, MAVLink, Modbus, DNP3, MQTT, RTP, and QUIC.
- **Diagnostics, Capture & Simulation**: Bounded non-blocking diagnostic event ring buffer, capture/replay tooling, management CLI/Unix-socket API, and deterministic multi-hop simulation & fault-injection suites.
- **Release & Deployment Packaging**: Single-source versioning (`Cargo.toml` synced via `scripts/sync-version.sh`), deb/rpm/tarball packaging, non-root Docker/Compose/Helm manifests, and tag-driven draft release workflow.

For the full v0.1 milestone-by-milestone history, see [docs/archive/v0.1/CHANGELOG.md](docs/archive/v0.1/CHANGELOG.md) and [docs/archive/v0.1/ROADMAP.md](docs/archive/v0.1/ROADMAP.md).
