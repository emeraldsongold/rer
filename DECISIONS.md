# DECISIONS.md — Architecture Decision Records (ADRs)

This document records architectural, licensing, and governance decisions for RER (RER Engineering Relay).

---

## ADR-0001: Adoption and Owner Confirmation of Apache-2.0 License

- **Status**: Accepted (Confirmed by Owner)
- **Date**: 2026-10-09
- **Deciders**: Ronald Edward Reeves Jr (Project Owner)

### Context
SPEC §3 recommends the Apache License, Version 2.0 for RER, allowing commercial and non-commercial use, modification, and redistribution while preserving attribution. SPEC §3 explicitly required that the owner confirm the license choice before the `LICENSE` and `NOTICE` files were finalized, and that this confirmation be recorded.

### Decision
The owner, Ronald Edward Reeves Jr, confirmed the selection of the Apache License 2.0 as the project's permanent open-source license:
1. The copyright notice "Copyright 2026 Ronald Edward Reeves Jr" was populated in `LICENSE` via pull request #2 (commit `ea37aec`).
2. The `NOTICE` file required under Apache-2.0 section 4(d) was added via pull request #24 (commit `a518001`).
3. All source code, crate metadata, and future contributions are governed by Apache-2.0.

### Consequences
- Downstream users and contributors have explicit Apache-2.0 rights and obligations.
- `LICENSE` and `NOTICE` are finalized and protected from automated agent modification.

---

## ADR-0002: Virtual Cargo Workspace Layout

- **Status**: Accepted
- **Date**: 2026-10-09
- **Deciders**: Ronald Edward Reeves Jr, Implementation Agent

### Context
SPEC §1 and §18 require a maintainable, modular Rust architecture that builds on hosted Linux runners without local compilation prerequisites. Future milestones require distinct capabilities (core relay, configuration, testing harness, protocol modules).

### Decision
Adopt a Cargo virtual workspace at the repository root:
1. Root `Cargo.toml` defines `[workspace]` and coordinates member crates located in `crates/*`.
2. Shared metadata (`edition = "2021"`, `rust-version = "1.80"`, `license = "Apache-2.0"`, authors, repository) is centralized under `[workspace.package]`.
3. The primary crate `crates/rer` houses the main executable CLI and library interfaces.
4. Toolchain requirements are pinned via `rust-toolchain.toml` to stable Rust with `clippy` and `rustfmt`.

### Consequences
- Modular crates can be added in subsequent milestones without altering root build ergonomics.
- Unified `Cargo.lock` ensures deterministic builds across CI runners (`--locked`).

---

## ADR-0003: CI Workflow Boundaries and Agent Constraints

- **Status**: Accepted
- **Date**: 2026-10-09
- **Deciders**: Ronald Edward Reeves Jr, Implementation Agent

### Context
SPEC §1, §18, and §19 require reproducible GitHub Actions CI on public hosted Linux runners within standard free-tier quotas. Autonomous implementation agents need clear boundaries to prevent security and pipeline misconfigurations.

### Decision
1. CI workflows located in `.github/workflows/` are managed exclusively by the owner through reviewed pull requests (established in pull request #25, commit `b7e9a62`).
2. Implementation agents are strictly prohibited from creating or editing files in `.github/`, `LICENSE`, and `NOTICE`.
3. The fast-profile CI workflow executes `cargo fmt --check`, `cargo check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features` on push and PR.
4. Caches are keyed on `rust-toolchain*` and `Cargo.lock`.

### Consequences
- Pipeline stability and security are maintained under owner control.
- Changes cannot silently bypass quality gates.

---

## ADR-0004: Versioned JSON Management API, Transports, and Authentication Design

- **Status**: Accepted (Approved by Project Owner)
- **Date**: 2026-10-12
- **Deciders**: Ronald Edward Reeves Jr (Project Owner), Implementation Agent

### Context
SPEC §7, §9, §17 require a versioned JSON management API separate from the data forwarding plane. Management plane failures must never disrupt or stop the data plane. Local management via Unix-domain sockets (UDS) must be active by default. Remote management must be off by default and strictly authenticated and encrypted when enabled. Read-only diagnostics must be separated from behavior-changing operations, and no command may execute shell commands or arbitrary code.

### Decision
The project owner approved the design for the versioned JSON management API, its transports, operational roles, and authentication scheme (`crates/rer/src/management.rs`, `crates/rer/src/config.rs`):
1. **Transports**:
   - **Local Management (Default)**: Enabled by default using local Unix-domain sockets (UDS, default `/tmp/relay_health.sock` or instance-configured endpoint). Protected by host filesystem permissions, with optional `auth_token`.
   - **Remote Management**: Off by default. Configuration validation (`Config::validate`) requires both `auth_token` and `tls` (`cert_file`, `key_file`) for untrusted/non-loopback remote endpoints, and `ManagementServer::start_from_config` only starts a remote listener when both are configured and the certificate/key files exist on disk. **v0.1.1 Implementation Note**: `ManagementServer::start_remote_internal` currently binds a plain `TcpListener` and exchanges newline-delimited JSON with `auth_token` verification without performing an in-process TLS handshake (no TLS library is included in `Cargo.toml`). Operators exposing remote management over untrusted networks must terminate TLS in front of RER (e.g., via a local reverse proxy or SSH/mTLS tunnel) until native TLS transport is added.
   - **Metrics Endpoint**: Optional HTTP endpoint (`MetricsServer`, default `127.0.0.1:9100`, path `/metrics`, `500 ms` read/write timeouts) serving Prometheus/OpenMetrics text on `GET`.
2. **Versioned JSON Protocol (`MGMT_API_VERSION = "v1"`)**:
   - Newline-delimited JSON with an explicit version envelope (`"version": "v1"`) on all requests and responses. Mismatched or unsupported API versions return a structured `unsupported_version` error without affecting relay state.
   - Request structure: `{"version": "v1", "action": "<action>", "auth_token": "...", "role": "...", "params": { ... }}` (`auth_token`, `role`, and `params` are optional).
   - Response structure: `{"version": "v1", "status": "ok"|"error", "action": "...", "data": { ... }, "error": { "code": "...", "message": "..." }}`.
   - Backward compatibility: Preserves compatibility with legacy `HealthReport` probes by including top-level `uptime_seconds` and `streams` fields on applicable responses.
3. **Operational Separation and Security**:
   - Implemented `ReadOnly` actions: `status`, `health`, `streams`, `metrics`, `version`, `inspect` (returns `InspectReport` with per-stream `SequenceState`s), and `events` / `recent_events` / `diagnostics` (returns bounded `DiagnosticEventsReport`, default limit `100`, max `1000`). Note: `inspect_config` is listed in `OperationType::ReadOnly` but is not dispatched in `process_management_request` (returns `invalid_action`); static and effective configuration inspection is performed via `rer inspect` and `rer validate --effective`.
   - `BehaviorChanging` actions (`role: "readonly"` is rejected with `permission_denied`): `set_log_level` and `trigger_test` are recognized by the wire protocol and return structured acknowledgment payloads, but in v0.1.1 they are protocol-level stubs that do not dynamically alter the relay's configured operational mode or schedule background test runs (dynamic runtime mode switching is out of scope; see `KNOWN_ISSUES.md`).
   - Strict prohibition against arbitrary shell commands and code execution: actions containing `exec`, `shell`, `sh`, `bash`, `cmd`, `run`, `eval`, or `system` are explicitly denied with `forbidden`.
4. **Data-Plane Isolation and Fault Containment**:
   - The management plane executes in background threads isolated from the packet forwarding loops, with bounded socket timeouts (`50 ms` read / `2 s` write on local UDS; `200 ms` read / `2 s` write on remote TCP).
   - Connection handling wraps request execution in panic catches (`std::panic::catch_unwind`). Client disconnects, malformed JSON, timeouts, and management thread panics cannot disrupt packet forwarding or corrupt relay counters.

### Consequences
- Operators and automated systems have unified JSON and CLI access to instance health, stream state, counters, sequence states, and recent diagnostic events.
- Forwarding availability remains isolated from control-plane socket faults or malformed requests.
- Remote management requires an external TLS terminator when exposed beyond loopback until native TLS handshake support is implemented.

---

## ADR-0005: Passive, Zero-Dependency Protocol Inspection and TCP Framing

- **Status**: Accepted
- **Date**: 2026-12-03
- **Deciders**: Ronald Edward Reeves Jr (Project Owner), Implementation Agent

### Context
SPEC §5, §8, and §14 call for protocol-aware diagnostics (CCSDS, BPv7, LTP, and industrial/telemetry protocols) without turning RER into a full spacecraft ground system, DTN bundle agent, or stateful protocol stack, and without introducing heavy or license-incompatible third-party protocol dependencies.

### Decision
1. **Zero-Dependency In-Tree Parsers**: Implement protocol inspection for 11 protocols (`ax25`, `bpv7`, `ccsds`, `dnp3`, `ltp`, `mavlink`, `modbus`, `mqtt`, `quic`, `rtp`, `srt`) as self-contained, zero-dependency modules in `crates/rer/src/`.
2. **Passive, Stateless Inspection**: Parsers operate strictly on packet/frame headers and structural metadata (e.g., APIDs, sequence numbers, SSRC, session/connection IDs, CRCs, length fields). Forwarded payloads are preserved byte-for-byte; RER does not terminate sessions, decrypt payloads, generate protocol acknowledgments/retransmissions, or act as a broker/bundle agent.
3. **Configurable TCP Framing**: `crates/rer/src/framing.rs` supports 7 TCP framing modes (`length_prefix` 4-byte big-endian default, `ccsds`, `mavlink`, `mqtt`, `kiss`, `modbus_tcp`, `dnp3`) to reconstruct discrete messages from TCP byte streams.
4. **Bounded Non-Blocking Diagnostics**: Inspection events and sequence tracking states feed into `DiagnosticBuffer` and `RelayHealthHandle` without blocking the forwarding path, and malformed packets are counted/dropped or passed through according to explicit configuration without panicking.

### Consequences
- RER maintains a minimal dependency footprint (`Cargo.toml` / `deny.toml`) and deterministic behavior under malformed inputs.
- Protocol support is explicitly bounded to passive header/frame inspection and sequence continuity rather than full stateful protocol conformance.

---

## ADR-0006: Deterministic Simulation, Fault Injection, and CI vs. Sandbox Testing Boundaries

- **Status**: Accepted
- **Date**: 2026-12-03
- **Deciders**: Ronald Edward Reeves Jr (Project Owner), Implementation Agent

### Context
SPEC §13 and §19 require a fast, unprivileged simulation and fault-injection suite that runs reliably in both GitHub-hosted CI runners and restricted container sandboxes (e.g., gVisor) without requiring elevated privileges (`tc netem`), IPv6 loopback interfaces, or external hardware.

### Decision
1. **Unprivileged In-Process & Loopback Suite (`crates/rer/src/sim/`)**: Implement `TrafficGenerator`, `TrafficReceiver`, `SimulationHarness`, `SimulatedChannel`, `TopologyHarness`, `TestController`, `FaultInjectionRunner` (8 scenarios: `loss`, `delay`, `jitter`, `reorder`, `disconnect`, `slow-reader`, `saturation`, `restart`), `BenchmarkRunner`, and `LongDurationRunner` using deterministic seeds and unprivileged sockets.
2. **IPv4 Loopback Baseline & Explicit Runtime Skips**: Core simulation, fault-injection, and end-to-end `rer` binary tests bind to IPv4 loopback (`127.0.0.1:0`). Tests requiring IPv6 loopback (`[::1]`), scoped IPv6 (`[::1%lo]`), multicast membership, or container/Kubernetes daemons probe platform support at runtime and emit explicit `SKIPPED:` diagnostics when unavailable rather than failing or silently passing.
3. **Paced UDP Rates**: End-to-end `rer` binary conversion, fan-out, and multi-hop correlation tests pace UDP traffic (typically `<= 500 pps`, e.g., 3–5 ms intervals; `test_simulation_harness_duplicate_scenario` uses `5000 pps` with `burst: 10`) to prevent non-deterministic kernel `SO_RCVBUF` drops on busy CI runners and gVisor sandboxes.
4. **CI vs. Sandbox Verification Roles**:
   - **Sandbox**: Verifies formatting, compilation, clippy, unit tests, and IPv4 loopback simulation/fault-injection/binary/config/packaging/Helm-template tests under `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`.
   - **GitHub Actions CI (`.github/workflows/ci.yml`)**: Serves as the authoritative gate on `ubuntu-latest` for `cargo fmt --all --check`, `cargo check`, `cargo clippy -- -D warnings`, `cargo nextest run`, `cargo test --doc`, `cargo deny`, and IPv6 loopback tests; owner-managed workflows cover multi-arch Docker builds and cluster smoke tests.

### Consequences
- `cargo test --all-features --locked` runs deterministically and without elevated privileges in both sandboxes and CI.
- Platform-specific capabilities (IPv6 loopback, multicast, container runtimes) are verified in CI without blocking local or sandbox development.

