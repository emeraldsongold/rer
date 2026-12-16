# ARCHITECTURE.md — RER Architecture and Design

This document details the architecture of RER (RER Engineering Relay), distinguishing implemented foundation components from planned roadmap features.

## 1. System Overview

RER is designed to connect, observe, test, and diagnose telemetry and command traffic across heterogeneous Linux networks, containers, and multi-hop relay topologies. Rather than acting solely as a passive forwarder, RER provides deep diagnostic visibility into packet paths, sequence continuity, transport boundaries, and relay decisions.

## 2. Implemented Architecture (v0.1.1)

In **v0.1.1** (`RER-F-001` through `RER-F-080`), the implemented architecture encompasses the workspace scaffold, CI quality gates, strict configuration/validation, UDP and TCP relay engines with framing, IPv4/IPv6 and multicast support, protocol-aware inspection, bounded diagnostics, versioned management API, capture replay, simulation/fault-injection harness, and deployment packaging:

```
rer/
├── Cargo.toml             # Virtual workspace configuration and shared package metadata (v0.1.1)
├── Cargo.lock             # Deterministic dependency lockfile
├── Dockerfile             # Multi-arch non-root distroless container build
├── rust-toolchain.toml    # Toolchain specification (channel: stable, clippy, rustfmt)
├── crates/
│   └── rer/               # Core executable and library entry point
│       ├── Cargo.toml     # Member manifest inheriting workspace metadata
│       ├── src/
│       │   ├── lib.rs         # Library interface exporting all public modules and types
│       │   ├── main.rs        # Executable entry point
│       │   ├── cli.rs         # CLI parser and subcommands (validate, inspect, version, run, health, status, diagnose, streams, metrics, capture [placeholder], replay, test)
│       │   ├── config.rs      # Strict YAML models, semantic validation, and JSON schema generation
│       │   ├── relay.rs       # UDP/TCP relay engine, bounded queues, drop policies, IPv6/multicast, and counters
│       │   ├── framing.rs     # TCP framing engine (length_prefix, ccsds, mavlink, mqtt, kiss, modbus_tcp, dnp3)
│       │   ├── diagnostics.rs # Production/debug/test modes, bounded event ring buffer, and sequence tracking
│       │   ├── management.rs  # Versioned JSON management API (v1) over UDS or TLS+token remote endpoints
│       │   ├── health.rs      # Lightweight health probe client/server support
│       │   ├── capture.rs     # PCAP/PCAPNG capture file parser and packet decoder
│       │   ├── replay.rs      # Timed/throttled capture replay engine over UDP/TCP
│       │   ├── secret.rs      # SecretString wrapper protecting sensitive parameters
│       │   ├── signals.rs     # POSIX SIGINT and SIGTERM graceful shutdown handlers
│       │   ├── sim/           # Deterministic traffic generator, receiver, harness, multi-hop topology, fault injection, benchmarks, and stability tests
│       │   └── {ax25,bpv7,ccsds,dnp3,ltp,mavlink,modbus,mqtt,quic,rtp,srt}.rs
│       │                      # Zero-dependency in-tree protocol parsers and passive inspectors
│       └── tests/             # 44 integration test suites (CLI, config/schema, UDP/TCP/IPv6/multicast relay, protocols, framing, diagnostics, management, capture/replay, multi-relay, fault injection, packaging, Docker Compose, Helm, legacy compat)
├── deploy/
│   ├── compose/           # Docker Compose single-instance and relay-chain topologies
│   ├── docker/            # Canonical multi-arch Dockerfile, SBOM, and vulnerability scan artifacts
│   └── helm/rer/          # Kubernetes Helm chart with values schema and smoke tests
├── docs/
│   ├── BENCHMARKS.md      # Repeatable benchmark methodology and baselines
│   ├── CONFIGURATION.md   # YAML configuration format reference
│   ├── SPEC.md            # Master project specification
│   └── USAGE.md           # CLI usage and execution reference
├── examples/              # Functional example YAML configurations (6 examples)
│   ├── minimal.yaml
│   ├── paired_streams.yaml
│   ├── multi_instance.yaml
│   ├── multi_interface.yaml
│   ├── fan_out.yaml
│   └── management_auth.yaml
├── packaging/             # .deb, .rpm, .tar.gz build scripts, systemd unit, and compatibility tests
└── schema/
    └── rer-config.schema.json # JSON Schema for RER configuration
```

### 2.1 Workspace Structure

- **Virtual Workspace**: Root `Cargo.toml` coordinates member crates under `crates/*` using Cargo resolver 2. Shared metadata (edition 2021, rust-version 1.80, Apache-2.0 license, authors, repository) is centralized in `[workspace.package]`.
- **`crates/rer`**: The primary package providing the CLI binary and library interfaces.

### 2.2 Configuration and Validation Subsystem (`RER-F-002`)

- **Strict YAML Model**: Validates instance definitions, stream topologies, network endpoints (UDP and TCP), logical interface pairings, management interfaces, and queue/buffer bounds.
- **Path-Attributed Error Diagnostics**: Reports exact structural paths (e.g. `instances[0].streams[1].source.address`) and explanations for all syntax and semantic errors. Rejects unknown fields, duplicate identities, and conflicting configurations.
- **Secret Redaction**: Protects sensitive operational data via `SecretString`, guaranteeing that `rer validate --effective` and `rer inspect` redact secret tokens to `[REDACTED]`.
- **Machine-Readable Automation**: Emits structured JSON validation reports (`--json` / `--format json`).
- **Schema Enforcement**: Maintains `schema/rer-config.schema.json` and automatically validates all project examples against the schema in CI tests.

### 2.3 UDP Relay Engine Subsystem (`RER-F-003`)

- **Datagram Preservation**: Preserves UDP datagram boundaries and payload bytes without framing corruption, verified via loopback tests.
- **Bounded Queues & Drop Policies**: Protects memory with thread-safe bounded FIFO queues (`BoundedQueue`). Enforces explicit drop policies (`drop_oldest`, `drop_newest`, `reject`) and bounds max packet size. Drops are strictly accounted for and logged—never silent.
- **Destination Resilience & Fan-out**: Forwards to single destinations or fan-out lists. Unreachable destinations or socket errors are logged and increment per-stream error counters without halting or panicking the relay.
- **Graceful Lifecycle Management**: `rer run` requires valid configuration before launch, installs signal handlers for `SIGINT` and `SIGTERM`, drains active queues on shutdown, and reports stream statistics upon exit with status 0.

### 2.4 TCP Relay & Framing Engine Subsystem (`RER-F-005`)

- **Four Transport Conversion Combinations**: Full configurable forwarding across UDP-to-UDP, UDP-to-TCP, TCP-to-UDP, and TCP-to-TCP stream topologies.
- **Explicit Framing Protocol**: Converts between continuous TCP byte streams and discrete datagrams using an explicit length-prefixed framing format:
  - Header: 4-byte big-endian unsigned 32-bit integer (`uint32`) indicating payload byte length `N`.
  - Body: Exactly `N` payload bytes.
  - Oversized frames exceeding `max_packet_size` are dropped before queuing and accounted under `drops_oversized`.
  - Transparent stream defragmentation handles chunked TCP reads.
- **TCP Connection Lifecycle & Resilience**:
  - Connect and reconnect with exponential backoff against destination outages at startup and during active streaming.
  - Sockets configure explicit connect timeouts, write timeouts, and read timeouts.
  - Unreachable destinations or connection drops increment `destination_errors` and `socket_errors` without panicking or halting the relay.
  - In single TCP destination streams, datagrams arriving during destination outages are buffered in bounded memory and delivered upon reconnection.
- **Slow Reader Backpressure**:
  - Memory usage is strictly bounded by `max_queue_size` and `max_packet_size`.
  - When slow TCP readers cause socket write stalls or write timeouts, backpressure events are tracked in `backpressure_events`.
  - Queue saturation drops are strictly accounted for under `drops_queue_full` and `dropped_packets` according to the configured drop policy.

### 2.5 Simulation & Verification Harness (`RER-F-004`)

- Deterministic traffic generator (`TrafficGenerator`) and test receiver (`TrafficReceiver`) verifying expected counts and SHA-256 payload hashes.
- Unprivileged simulation harness (`SimulationHarness`) testing all four transport combinations, impairments, and queue policies in CI.

### 2.6 Logical Interfaces, Paired Streams, and Fan-Out (`RER-F-006`)

- **Logical Interfaces**: Model related directional communication paths as logical interfaces containing one direction (`tx_stream` or `rx_stream`) or two (`tx_stream` and `rx_stream`).
- **Pairing as Configuration Context**: Directional pairing represents administrative and operator configuration context, **not** packet correlation. Received datagrams on an RX stream are never assumed to associate with a particular command or request sent on a TX stream.
- **Directional Independence**: Each direction maintains independent counters (`received_packets`, `forwarded_packets`, `dropped_packets`, `destination_errors`, `socket_errors`, `backpressure_events`), endpoints, transport combinations, queue bounds, and routing behavior.
- **Multiple Simultaneous Interfaces**: Multiple logical interfaces run concurrently on a single relay instance without interference.
- **Resilient Fan-Out**: Streams forward datagrams across multiple destinations (`destinations`), isolating destination errors so that an outage at one destination does not block or halt delivery to functioning destinations.
- **CLI Inspection**: `rer streams` displays streams, logical interfaces, directional configurations, and pairing context as human-readable text or machine-readable JSON.

### 2.7 Management Plane, Telemetry & Versioned API (`RER-F-007`)

- **Dedicated Management Plane**: Runs on isolated background threads with independent socket lifecycle and panic containment (`panic::catch_unwind`), guaranteeing that control-plane socket errors, malicious inputs, or client aborts cannot halt the data forwarding plane.
- **Default Local Management (UDS)**: Enabled by default on local Unix domain sockets (default `/tmp/relay_health.sock` or instance-configured endpoint), secured via OS filesystem permissions.
- **Remote Management Security**: Off by default. When enabled across non-loopback network interfaces, configuration validation strictly requires authentication (`auth_token`) and encryption (`tls` with cert and key). Unauthenticated or plaintext remote endpoints are rejected.
- **Versioned JSON Wire Protocol**: Requests and responses adhere to versioned schema envelope (`MGMT_API_VERSION = "v1"`). Mismatched versions return a structured error without touching relay state.
- **Role and Operation Separation**: Operations are partitioned into `ReadOnly` (`status`, `health`, `streams`, `metrics`, `version`, `inspect_config`) and `BehaviorChanging` (`set_log_level`, `trigger_test`). Read-only clients are barred from behavior-changing operations. Arbitrary shell command execution and code injection are strictly prohibited.
- **CLI Commands**:
  - `rer status`: Reports overall instance health, binary version, daemon uptime, and aggregate/stream counters as formatted text or machine-readable JSON.
  - `rer streams`: Displays static configuration models or active runtime stream states, endpoints, and directional interface counters.
  - `rer metrics`: Reports point-in-time packet, byte, drop, queue depth, error, and uptime counters in JSON, tabular text, or Prometheus/OpenMetrics exposition format.

### 2.8 Diagnostics, Sequence Tracking & Protocol Inspection (`RER-F-008`, `RER-F-009`, `RER-F-026`–`RER-F-080`)

- **Operational Diagnostic Modes (`diagnostics.rs`)**:
  - **Production mode**: Quiet by default (no per-packet forwarding logs); maintains a bounded recent-event ring buffer recording significant failures, queue drops, and health transitions.
  - **Debug mode**: Emits structured per-packet lifecycle events (`received`, `accepted`, `routed_or_queued`, `send_attempted`, `send_succeeded`) with stream IDs, timestamps, endpoints, and packet lengths.
  - **Test mode**: Bounded diagnostic run (up to 86,400 seconds and 1,000,000 events) stamping events with a configured correlation ID and reverting automatically on expiry or limit.
  - **CLI & API**: `rer diagnose` queries recent diagnostic events via the management API; `rer inspect` reports sequence continuity (gaps, duplicates, out-of-order, rollovers) and opt-in length-bounded hex/ASCII payload previews.
- **Zero-Dependency Protocol Parsers & Passive Inspectors**:
  - In-tree parsers and inspectors for **CCSDS** (`ccsds.rs`), **BPv7** (`bpv7.rs`), **LTP** (`ltp.rs`), **SRT** (`srt.rs`), **AX.25/KISS** (`ax25.rs`), **MAVLink** (`mavlink.rs`), **Modbus** (`modbus.rs`), **DNP3** (`dnp3.rs`), **MQTT** (`mqtt.rs`), **RTP** (`rtp.rs`), and **QUIC** (`quic.rs`).
  - **TCP Framing Modes (`framing.rs`)**: Supports `length_prefix` (4-byte big-endian default), `ccsds`, `mavlink`, `mqtt`, `kiss`, `modbus_tcp`, and `dnp3`.

### 2.9 Capture Parsing & Replay (`capture.rs`, `replay.rs`)

- Parses offline **PCAP** and **PCAPNG** capture files (`capture.rs`) and replays captured packets over UDP or TCP (`replay.rs`) via `rer replay` with original timing, speed multipliers, max-rate throttling, or unthrottled bursts.

### 2.10 Packaging & Deployment Targets (`RER-F-013`, `RER-F-014`, `RER-F-015`)

- **OS Packages (`packaging/`)**: `.deb`, `.rpm`, and portable `.tar.gz` artifacts built via `packaging/package.sh` with systemd service unit (`packaging/systemd/rer.service`) and safe defaults.
- **Containers & Compose (`Dockerfile`, `deploy/docker/`, `deploy/compose/`)**: Multi-arch (`linux/amd64`, `linux/arm64`) non-root distroless image (`gcr.io/distroless/cc-debian12:nonroot`, UID/GID `65532:65532`, `cap_drop: ALL`, `rer health` probe), SBOM/vulnerability scan artifacts, and single/relay-chain Compose topologies.
- **Kubernetes (`deploy/helm/rer/`)**: Helm chart with `values.schema.json`, hardened non-root `securityContext`, configurable services/ports, and smoke-test tooling.

### 2.11 CI and Quality Pipeline

- **Hosted Execution**: Builds on standard GitHub Actions Linux runners (`ubuntu-latest`) via [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and tag-driven draft releases via [`.github/workflows/release.yml`](.github/workflows/release.yml).
- **Enforced Quality Gates**:
  - `cargo fmt --all --check`
  - `cargo check --all-targets --all-features --locked`
  - `cargo clippy --all-targets --all-features --locked -- -D warnings`
  - `cargo nextest run --all-features --locked --profile ci` and `cargo test --doc --all-features --locked`
  - `cargo deny --all-features check advisories bans licenses sources`
- **Cache Strategy**: Caching covers Cargo registry indexes, git database, and build target outputs, keyed on `cargo-${{ runner.os }}-${{ hashFiles('rust-toolchain*', 'Cargo.lock') }}`.

## 3. Planned Architecture (Remaining Roadmap Scope)

With v0.1.1 complete, the remaining unimplemented CLI feature is:

1. **Live Packet Capture (`rer capture`)**:
   Currently a planned placeholder subcommand that exits with status 1 (see [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)); offline PCAP/PCAPNG parsing and `rer replay` are already implemented.

Ongoing post-v0.1.1 verification, code review, and documentation milestones (`RER-F-101` through `RER-F-118`) are tracked in [`ROADMAP.md`](ROADMAP.md) against [`docs/SPEC.md`](docs/SPEC.md).
