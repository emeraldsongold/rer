# RER — RER Engineering Relay

RER (RER Engineering Relay) is an open-source, Rust-based network relay, telemetry/command routing, and distributed network diagnostics tool. It is designed to help engineers connect, observe, test, and diagnose telemetry and command traffic across Linux hosts, containers, and multi-hop network topologies.

## Current Status

RER **v0.1.1** completes the initial v0.1 roadmap (`RER-F-001` through `RER-F-080`). Implemented capabilities include:

- **Core Relay Engine**: Bounded-memory UDP and TCP forwarding across all four transport combinations (UDP/TCP), logical interfaces with directional `tx_stream`/`rx_stream` pairing, resilient fan-out, explicit drop policies (`drop_oldest`, `drop_newest`, `reject`), IPv4/IPv6 (including scoped zone identifiers), IPv4/IPv6 multicast, and graceful `SIGINT`/`SIGTERM` shutdown.
- **Protocol Inspection & TCP Framing**: Zero-dependency in-tree parsers and passive inspectors for **CCSDS**, **BPv7**, **LTP**, **SRT**, **AX.25/KISS**, **MAVLink**, **Modbus**, **DNP3**, **MQTT**, **RTP**, and **QUIC**, plus seven TCP framing modes (`length_prefix`, `ccsds`, `mavlink`, `mqtt`, `kiss`, `modbus_tcp`, `dnp3`).
- **Diagnostics, Capture Replay & Simulation**: Production/debug/test diagnostic modes with a bounded event ring buffer, sequence extraction and continuity tracking, versioned JSON management API (`v1`) over Unix domain sockets or authenticated TLS remote endpoints, PCAP/PCAPNG capture parsing and replay, and deterministic multi-hop simulation, benchmarking, and fault-injection suites.
- **CLI Subcommands**: `rer validate`, `rer inspect`, `rer run`, `rer test`, `rer status`, `rer health`, `rer streams`, `rer metrics`, `rer diagnose`, `rer replay`, and `rer version`. (`rer capture` is a planned placeholder that exits with status 1; see [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md).)
- **Packaging & Deployment Targets**: `.deb`, `.rpm`, and standalone `.tar.gz` packages with systemd unit and safe defaults, non-root distroless container images ([`Dockerfile`](Dockerfile), [`deploy/docker/`](deploy/docker/)), Docker Compose topologies ([`deploy/compose/`](deploy/compose/)), and a Kubernetes Helm chart ([`deploy/helm/rer/`](deploy/helm/rer/)).

Ongoing post-v0.1.1 verification, code review, and documentation milestones are tracked in [`ROADMAP.md`](ROADMAP.md) against [`docs/SPEC.md`](docs/SPEC.md).

## Documentation Index

- [`ARCHITECTURE.md`](ARCHITECTURE.md): Architectural design, crate layout, and runtime principles.
- [`AGENTS.md`](AGENTS.md): Operational boundaries and guidelines for implementation agents.
- [`DECISIONS.md`](DECISIONS.md): Architectural Decision Records (ADRs), including license confirmation.
- [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md): Current limitations, unimplemented features, and tracking notes.
- [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md): Target platforms, supported architectures, and compatibility tiers.
- [`INSTALL`](INSTALL): Installation procedures across supported deployment targets.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): Contribution guidelines, code standards, and verification workflow.
- [`SECURITY.md`](SECURITY.md): Security policy, vulnerability reporting, and design boundaries.
- [`CHANGELOG.md`](CHANGELOG.md): History of changes and milestone completions.
- [`ROADMAP.md`](ROADMAP.md): Sequenced implementation milestones derived from [`FEATURES.yaml`](FEATURES.yaml).
- [`docs/SPEC.md`](docs/SPEC.md): Master technical specification.
- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md): YAML configuration syntax and the catalog of 6 configuration examples in the examples directory.
- [`docs/USAGE.md`](docs/USAGE.md): Command-line interface (CLI) usage and execution reference.

## Building and Testing

RER requires a stable Rust toolchain (managed via [`rust-toolchain.toml`](rust-toolchain.toml)).

```bash
# Check formatting
cargo fmt --all --check

# Check compilation across all targets and features
cargo check --all-targets --all-features --locked

# Run linter
cargo clippy --all-targets --all-features --locked -- -D warnings

# Run tests
cargo test --all-features --locked

# Build workspace
cargo build --locked

# Build deployment packages (.deb, .rpm, standalone tarballs)
./packaging/package.sh --build
```

No local compilation is required for issue tracking or reviews; all builds and checks run on GitHub Actions hosted Linux runners.

## Author

RER was created and is maintained by Ronald Edward Reeves Jr, the project author and copyright holder ([ronaldreeves.com](https://ronaldreeves.com)).

## License

This project is licensed under the Apache License, Version 2.0. Copyright 2026 Ronald Edward Reeves Jr. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for details.
