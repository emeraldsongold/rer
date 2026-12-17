# RER — RER Engineering Relay
## Master Project Specification (v0.1.1)

This document is the durable project specification for RER (RER Engineering Relay), an open-source, Rust-based network relay, telemetry/command routing, and distributed network-diagnostics tool.

RER prioritizes correctness, diagnostic truthfulness, reliable testing, security, portability, and simple deployment. Where a capability is planned or partially implemented in v0.1.1, this specification explicitly distinguishes implemented behavior from remaining roadmap scope (see [`ARCHITECTURE.md`](../ARCHITECTURE.md) and [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)).

## 1. Operating constraints

The project owner develops and releases RER using open-source tooling and hosted CI without requiring specialized hardware or paid build infrastructure.

- Use Rust (`edition = "2021"`, `rust-version = "1.80"`, pinned to `stable` in `rust-toolchain.toml`).
- Use GitHub as the canonical repository, issue tracker, source of truth, CI environment, and release platform.
- Use GitHub Actions and standard free hosted capabilities available to public repositories. Verify applicable quotas and restrictions; never assume unlimited usage.
- Use GitHub-hosted builds for Linux binaries, OS packages, Docker images, deployment artifacts, and release validation wherever feasible.
- Docker Compose and Helm artifacts must be buildable and testable through CI without requiring paid infrastructure.
- External orchestration systems (such as Windmill) may drive bounded development and testing workflows only through supported interfaces.
- Do not require specialized aerospace hardware, commercial VxWorks tooling, or paid services for routine development or testing.
- If a required interface or service is unavailable in a given environment, document the limitation and provide an unprivileged or offline fallback.

## 2. Product mission

RER helps engineers connect, observe, test, and diagnose telemetry and command traffic across Linux hosts, containers, and multi-hop network topologies.

Its primary differentiator is not merely forwarding packets. It is answering questions such as:

- Did this relay receive the packet?
- Which logical interface and directional stream handled it?
- What routing decision was made?
- Was an output send attempted or successful?
- Did the next relay actually observe the packet?
- Where did a sequence gap, duplicate, delay, or payload mismatch first appear?
- Can this failure be reproduced from a recorded capture?
- Can the entire test be run and reported without logging into every relay?

Target users include aerospace integration and test engineers, telemetry and command-system developers, network engineers, and developers working with distributed, intermittent, or difficult-to-debug links.

RER is not a replacement for a spacecraft ground system, a full network packet broker, or a stateful Delay-Tolerant Networking implementation.

## 3. Licensing and attribution

The project author and copyright holder is Ronald Edward Reeves Jr ([ronaldreeves.com](https://ronaldreeves.com)).

License: **Apache License 2.0** (confirmed by the project owner in [`DECISIONS.md`](../DECISIONS.md) ADR-0001, with finalized [`LICENSE`](../LICENSE) and [`NOTICE`](../NOTICE)).

The governing policy is:

- Commercial use is permitted.
- Free use is permitted.
- Modification, redistribution, and inclusion in commercial products are permitted under Apache-2.0.
- Required copyright, license, `NOTICE`, and attribution information must be preserved as applicable.
- Clearly identify the original RER project and copyright holder (Ronald Edward Reeves Jr, [ronaldreeves.com](https://ronaldreeves.com)) in project documentation.
- Do not impose custom attribution restrictions that could undermine standard open-source licensing without explicit owner approval and legal advice.
- Do not promise royalties or control over downstream products unless separately agreed.
- Track third-party dependencies and their licenses (`deny.toml` enforced via `cargo deny`). Avoid incompatible dependencies and retain required notices.
- The project owner retains control of official releases and project-level policy decisions.

## 4. Initial platform scope

Official Tier 1 targets (see [`PLATFORM_SUPPORT.md`](../PLATFORM_SUPPORT.md)):

- Linux x86-64 (`x86_64-unknown-linux-gnu`).
- Linux ARM64/AArch64 (`aarch64-unknown-linux-gnu`).

Legacy systems evaluated as best-effort compatibility targets via `packaging/legacy-compat-test.sh` (`crates/rer/tests/legacy_compat_tests.rs`):

- Debian 10 Buster.
- Ubuntu 20.04 LTS.
- RHEL 7 and compatible derivatives (CentOS 7).

Legacy compatibility is never promised solely from compilation; glibc ABI mismatches and systemd sandboxing directive differences on older distributions are documented in [`PLATFORM_SUPPORT.md`](../PLATFORM_SUPPORT.md).

RER does not depend on Xiphos hardware, specialized aerospace processors, or VxWorks. Future ports may be pursued by community contributors or customer-funded work using the portable source code as a starting point.

## 5. Core networking functionality

Implemented configurable stream forwarding (`crates/rer/src/relay.rs`, `crates/rer/src/framing.rs`) across all four transport combinations:

- UDP to UDP.
- UDP to TCP.
- TCP to UDP.
- TCP to TCP.

Implemented capabilities:

- Multiple simultaneous logical interfaces and directional streams.
- Multiple inputs and outputs with fan-out to multiple destinations and isolated per-destination error accounting.
- Multiple RER instances in a topology with clear stream and instance identities.
- IPv4 and IPv6 endpoints (bracketed literals `[::1]`, `[::]`, scoped zone identifiers via `if_nametoindex`, explicit `IPV6_V6ONLY` isolation—dual-stack requires two explicit endpoints).
- Portable Any-Source Multicast (ASM) via `IP_ADD_MEMBERSHIP` / `IPV6_ADD_MEMBERSHIP` with configurable TTL/hop limit, interface, and loopback; kernel Source-Specific Multicast (SSM) is not implemented (see [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)).
- UDP datagram-boundary preservation and 7 configurable TCP framing modes (`length_prefix` 4-byte big-endian default, `ccsds`, `mavlink`, `mqtt`, `kiss`, `modbus_tcp`, `dnp3`).
- Explicit TCP connection lifecycle with connect/read/write timeouts and exponential-backoff reconnect.
- Bounded memory queues (`BoundedQueue`) with `max_queue_size`, `max_packet_size`, and explicit drop policies (`drop_oldest`, `drop_newest`, `reject`)—no unbounded queues or silent drops.
- Graceful startup (refusing invalid config) and `SIGINT`/`SIGTERM` shutdown (`crates/rer/src/signals.rs`).

## 6. Logical interfaces and paired directional streams

Logical interfaces (`LogicalInterfaceConfig`) model related command/response or uplink/downlink paths containing one direction (`tx_stream` or `rx_stream`) or two (`tx_stream` and `rx_stream`).

- Directions can use different transport types and maintain independent counters, endpoints, errors, routing, and diagnostics.
- Pairing is a configuration and operator-context relationship, **not** automatic UDP request/response correlation.
- Pairing is surfaced in YAML configuration, `rer streams` CLI output, and management reports.

## 7. Configuration and CLI

RER uses a strict YAML configuration format (`crates/rer/src/config.rs`, `docs/CONFIGURATION.md`) validated against `schema/rer-config.schema.json` with path-attributed error diagnostics, `SecretString` redaction (`[REDACTED]`), and example configurations in `examples/`.

Implemented CLI subcommands (`crates/rer/src/cli.rs`, `docs/USAGE.md`):

- `rer run`: Run the relay after configuration validation.
- `rer validate`: Validate YAML configuration and optionally emit effective config (`--effective`) or JSON (`--json`).
- `rer inspect`: Inspect static/effective configuration or query per-stream sequence/preview state from a running instance.
- `rer diagnose`: Query recent bounded diagnostic events and operational mode from a running instance.
- `rer status`: Query overall instance health, uptime, and aggregate/stream counters.
- `rer streams`: Display configured or live logical interfaces and directional streams.
- `rer metrics`: Query counters in text, JSON, or Prometheus/OpenMetrics exposition format.
- `rer replay`: Replay packets from offline PCAP/PCAPNG captures with timing/rate controls and safe destination checks.
- `rer test`: Run unprivileged simulation, traffic generator/receiver, fault-injection, benchmark, and long-duration stability suites.
- `rer version`: Print version information.
- `rer capture` *(planned placeholder)*: Exits with status `1` (see [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)); live packet capture is not yet implemented.

## 8. Packet inspection and diagnostic truthfulness

Packet-level diagnostics are a core product feature.

Where applicable, report:

- Wall-clock and monotonic timestamps.
- Instance, logical-interface, stream, and test-run identifiers.
- Source and destination endpoints.
- Transport protocol.
- Packet or payload length.
- Hexadecimal and ASCII previews when enabled.
- Sequence number and rollover behavior when configured.
- Missing packets, duplicates, out-of-order packets, and payload mismatches when measurable.
- Routing decisions, queue drops, socket errors, and destination failures.
- Capture and replay status.

Provide configurable sequence extraction because protocols use different packet formats. Do not assume every packet has a standard sequence field.

Maintain an explicit distinction between:

1. Packet observed at a host or capture point.
2. Packet received by a RER socket.
3. Packet classified and accepted by RER.
4. Packet routed or queued.
5. Output send attempted.
6. Output send call succeeded.
7. Packet independently observed by a downstream relay or test receiver.
8. Packet acknowledged or processed by the destination application, if an appropriate protocol provides that evidence.

Never report downstream delivery solely because a local socket send succeeded. TCP send success does not prove that the receiving application processed the data; UDP provides no inherent delivery acknowledgment.

## 9. Management and diagnostics interface on every instance

Every RER instance provides an optional management plane (`crates/rer/src/management.rs`) isolated from the data forwarding plane.

The management plane is never required for normal forwarding, and management failures cannot take down the data plane: background threads handle connections with bounded socket timeouts (`50 ms` read / `2 s` write on local UDS; `200 ms` read / `2 s` write on remote TCP) and wrap request processing in `std::panic::catch_unwind`.

### Implemented Wire Protocol (`MGMT_API_VERSION = "v1"`)

- **Framing**: Newline-delimited JSON over a local Unix-domain socket (default `DEFAULT_MANAGEMENT_SOCKET = "/tmp/relay_health.sock"`, active by default) or an optional remote TCP endpoint (off by default).
- **Request envelope**: `{"version": "v1", "action": "<action>", "auth_token": "...", "role": "...", "params": { ... }}` (`auth_token`, `role`, and `params` are optional). Unsupported versions return `unsupported_version`.
- **Response envelope**: `{"version": "v1", "status": "ok"|"error", "action": "...", "data": { ... }, "error": { "code": "...", "message": "..." }}`, plus top-level `uptime_seconds` and `streams` fields where applicable for legacy `HealthReport` compatibility.
- **Implemented `ReadOnly` actions**:
  - `status`, `health`, `streams`, `metrics`, `version`
  - `inspect` (returns per-stream `SequenceState`s via `InspectReport`)
  - `events` / `recent_events` / `diagnostics` (returns bounded `DiagnosticEventsReport`, `DEFAULT_EVENTS_LIMIT = 100`, `MAX_EVENTS_LIMIT = 1000`)
  - Note: `inspect_config` is classified as `ReadOnly` in `OperationType` but is not dispatched in `process_management_request` (returns `invalid_action`); configuration inspection is performed via `rer inspect` and `rer validate --effective`.
- **`BehaviorChanging` actions** (`role: "readonly"` is rejected with `permission_denied`):
  - `set_log_level` and `trigger_test` are accepted by the wire protocol and return structured acknowledgment payloads, but in v0.1.1 they are protocol-level stubs that do not dynamically alter the configured operational mode or schedule background test runs (dynamic runtime mode switching is out of scope; see [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)).
- **Forbidden actions**: Any action containing `exec`, `shell`, `sh`, `bash`, `cmd`, `run`, `eval`, or `system` is rejected with `forbidden`.
- **Remote management security**: `Config::validate` requires `auth_token` and `tls` (`cert_file`, `key_file`) for untrusted/non-loopback remote endpoints, and `ManagementServer::start_from_config` starts the remote listener only when both are configured and the certificate/key files exist on disk. **v0.1.1 Transport Caveat**: `ManagementServer::start_remote_internal` currently binds a plain `TcpListener` and exchanges newline-delimited JSON with `auth_token` verification without performing an in-process TLS handshake; operators exposing remote management beyond loopback must terminate TLS externally (e.g., via a local reverse proxy or tunnel) until native TLS transport is implemented.
- **Metrics endpoint**: Optional `MetricsServer` (`metrics.endpoint`, default `127.0.0.1:9100`, `metrics.path`, default `/metrics`, `500 ms` read/write timeouts) serves Prometheus/OpenMetrics text over HTTP (`GET`).

## 10. Production, debug, and test modes

RER supports three statically configured diagnostic profiles (`OperationalMode` in `crates/rer/src/config.rs`, `crates/rer/src/diagnostics.rs`):

- **Production mode** (default): Quiet by default (no per-packet forwarding logs), maintains counters and a bounded recent-event ring buffer (`DiagnosticBuffer`), and records significant failures and health transitions without logging payload contents or secrets.
- **Debug mode**: Emits structured per-packet lifecycle events (`received`, `accepted`, `routed_or_queued`, `send_attempted`, `send_succeeded`) with stream IDs, timestamps, endpoints, packet lengths, sequence info, drop/error reasons, and opt-in length-bounded hex/ASCII previews (`max_preview_bytes`).
- **Test mode**: Collects bounded events (defaults: `DEFAULT_TEST_DURATION_SECONDS = 300`, `DEFAULT_TEST_MAX_EVENTS = 10_000`; upper bounds: `MAX_TEST_DURATION_SECONDS = 86_400` and `MAX_TEST_EVENTS = 1_000_000`) stamped with a correlation ID, reverting to the prior mode upon expiry or limit.

All buffers and rates are bounded, dropped diagnostic events are counted (`dropped_count`), and emission is non-blocking on the forwarding path. Operational mode is configured in YAML; dynamic runtime switching is out of scope ([`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)).

## 11. Distributed test coordination

`TopologyHarness` and `TestController` (`crates/rer/src/sim/topology.rs`) coordinate multi-hop relay topologies with unique run IDs, per-hop observations, expected packet counts, SHA-256 payload verification, and identification of the first observed point of divergence (`DivergencePoint`), distinguishing failed, incomplete, and unknown outcomes without turning missing evidence into a pass.

Independent RER instances continue normal forwarding even when no controller or management client is connected.

## 12. Packet capture and replay

Offline PCAP/PCAPNG parsing (`crates/rer/src/capture.rs`) and interface-level replay (`crates/rer/src/replay.rs`, `rer replay`) are implemented:

- Parses PCAP and PCAPNG files (including Ethernet, loopback, and Linux cooked capture link types), validates record lengths, and rejects malformed or unsupported inputs safely.
- Filters by stream, source/destination endpoints, time range, and packet limits; replays over UDP or TCP at original relative timing, speed multipliers, `--pps` throttling, or `--max-rate`.
- Refuses non-test/production destinations by default unless `--allow-non-test-destinations` is explicitly passed, and emits machine-readable JSON reports.
- **Remaining gap**: Live packet capture (`rer capture`) is currently a placeholder subcommand exiting with status `1` ([`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)).

## 13. Network simulation and testing

Simulation and fault injection (`crates/rer/src/sim/`, `rer test`) are core implemented capabilities:

- **Traffic generation & verification**: `TrafficGenerator` (deterministic PRNG seed, unique packet IDs, sequence numbers, configurable size, rate, burst, duration) and `TrafficReceiver` (expected counts, SHA-256 payload hashes, gaps, duplicates, reordering, rollover).
- **Harnesses & scenarios**: `SimulationHarness`, `SimulatedChannel` (in-memory impairments), `TopologyHarness`, `FaultInjectionRunner` (8 scenarios: `loss`, `delay`, `jitter`, `reorder`, `disconnect`, `slow-reader`, `saturation`, `restart`), `BenchmarkRunner` (`rer test benchmark`, baselines in `docs/BENCHMARKS.md`), and `LongDurationRunner` (`rer test long-duration`).
- **Unprivileged execution**: The standard simulation and integration suite runs unprivileged without kernel `tc netem` or elevated capabilities.

### Sandbox and CI Testing Constraints

- **IPv4 loopback baseline (`127.0.0.1`)**: Restricted container sandboxes (such as gVisor) often lack IPv6 loopback (`::1`) or multicast kernel routing. Core simulation, fault-injection, and end-to-end binary tests bind to `127.0.0.1:0` ephemeral ports. IPv6 (`[::1]`, `[::1%lo]`) and multicast integration tests probe platform support at runtime and emit explicit `SKIPPED:` diagnostics when unavailable rather than failing or silently passing.
- **Paced UDP rates**: On shared CI runners and gVisor sandboxes, unthrottled UDP bursts can overflow kernel `SO_RCVBUF` socket buffers and cause non-deterministic OS-level drops unrelated to RER's `BoundedQueue`. End-to-end `rer` binary conversion, fan-out, and multi-hop correlation tests pace UDP traffic (typically `<= 500 pps`, e.g., 3–5 ms intervals; `test_simulation_harness_duplicate_scenario` uses `5000 pps` with `burst: 10`), and `LongDurationRunner` tests use paced rates (e.g., `500 pps`).
- **CI vs. sandbox roles**:
  - **Sandbox**: Runs `cargo fmt`, `cargo check`, `cargo clippy`, and `cargo test --all-features --locked` (unit tests and IPv4 loopback simulation/fault-injection/binary/config/packaging/Helm-template checks) under `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`.
  - **GitHub Actions CI (`.github/workflows/ci.yml`)**: Runs the authoritative gate on `ubuntu-latest` (`cargo fmt --all --check`, `cargo check --all-targets --all-features --locked`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `cargo nextest run --all-features --locked --profile ci`, `cargo test --doc --all-features --locked`, and `cargo deny --all-features check advisories bans licenses sources`), including IPv6 loopback tests; owner-managed release/deploy workflows cover multi-arch Docker builds, package smoke tests, and Kubernetes cluster checks.

## 14. Passive protocol inspection scope

RER implements **zero-dependency, in-tree, passive header/frame parsers and inspectors** (`crates/rer/src/{ax25,bpv7,ccsds,dnp3,ltp,mavlink,modbus,mqtt,quic,rtp,srt}.rs`) alongside 7 TCP framing modes (`crates/rer/src/framing.rs`). Payloads are forwarded byte-for-byte without modification, and malformed packets are counted/dropped or passed through according to stream configuration without panicking.

Implemented passive inspection scope:

- **CCSDS** (`ccsds.rs`): Primary header parsing (APID, sequence count/flags, packet length validation) and per-APID sequence tracking.
- **BPv7** (`bpv7.rs`): Primary block CBOR header inspection (version 7, flags, endpoint IDs, creation timestamp, lifetime, CRC-16 X.25 / CRC-32C validation). RER is **not** a DTN bundle agent or store-and-forward router.
- **LTP** (`ltp.rs`): Segment header inspection (version 0, segment type, session ID, SDNV decoding, extension TLVs, reception claims). RER does **not** implement a stateful LTP session, timer, or retransmission engine.
- **SRT** (`srt.rs`): Data and control packet header inspection (handshake types, sequence/timestamp/socket IDs); no SRT ARQ, congestion control, or encryption.
- **AX.25 / KISS** (`ax25.rs`, `framing.rs`): KISS framing and AX.25 address/control/PID header parsing; no connected-mode AX.25 state machine.
- **MAVLink** (`mavlink.rs`): v1/v2 header parsing, signature presence check, CRC/length validation, per-source sequence tracking; no command/parameter state machine.
- **Modbus** (`modbus.rs`): MBAP header + PDU function code/exception inspection and `modbus_tcp` framing; no master/slave register engine.
- **DNP3** (`dnp3.rs`): Link-layer FT3 header, CRC-16 validation, transport header, user data blocks, and TCP framing; no outstation/master stack.
- **MQTT** (`mqtt.rs`): Fixed header packet type, flags, variable-byte remaining-length decoding, and TCP framing; no broker or session state machine.
- **RTP** (`rtp.rs`): Fixed header (version 2, payload type, marker, sequence number, SSRC, CSRC, extensions) and per-SSRC sequence tracking; no RTCP, RTSP, or media decoding.
- **QUIC** (`quic.rs`): Long/short header form, version, packet type, varint decoding, and DCID/SCID extraction; no TLS 1.3 handshake or payload decryption.

## 15. Observability and integrations

Provide structured logs, health reporting, per-stream counters, and Prometheus/OpenMetrics-compatible metrics.

Possible later integrations include OpenTelemetry, NATS, InfluxDB, and Grafana. Keep the forwarding data plane independent of these services. No external observability service should be mandatory for normal operation.

## 16. Deployment artifacts: all are first-class deliverables

RER must support four deployment paths:

### A. Standalone Linux artifacts

Produce:

- Linux x86-64 binary.
- Linux ARM64 binary.
- Debian/Ubuntu `.deb` packages.
- RPM packages for suitable RHEL-compatible distributions.
- Checksums, release notes, and version metadata.

Package installation should include the binary, documentation, example configuration, systemd service unit where supported, and appropriate directory ownership and permissions.

Use standard paths where appropriate:

- `/etc/rer/` for configuration.
- `/var/lib/rer/` for persistent application state when required.
- `/var/log/` only when file logging is explicitly configured; prefer normal service-manager logging by default.

Installation must use safe defaults. Do not auto-start a relay with unreviewed network configuration. Upgrades must preserve operator configuration. Uninstallation must explain what happens to configuration and state and must not silently destroy user data.

### B. Docker image

Publish versioned images with release tags and an appropriate immutable digest.

Requirements:

- Minimal suitable base image.
- Non-root execution.
- No unnecessary capabilities.
- Explicit configuration and state mounts.
- Documented environment-variable behavior, if supported.
- Health checks that test actual application health without generating excessive traffic.
- Graceful shutdown.
- Clear signal handling.
- No hard-coded mission IP addresses or credentials.
- No unnecessary shell or package manager in the runtime image.
- Multi-architecture images for Linux AMD64 and ARM64 where CI tooling permits.
- SBOM and image/dependency security scanning where feasible with free tooling.

### C. Docker Compose

Provide a complete, documented Compose deployment, not just an example fragment.

Include:

- A working single-instance example.
- A multi-instance example showing a simple relay chain.
- Versioned image references.
- Explicit configuration mounts.
- Appropriate port mappings.
- Health checks.
- Non-root and security settings.
- Resource limits where supported.
- Clear persistence behavior.
- An example `.env` file only if genuinely needed, with no secrets committed.
- Commands for validation, startup, status, logs, shutdown, and upgrade.

The examples must be reproducible and tested in CI. Use local test traffic or safe test endpoints. Do not require the user to compile RER.

### D. Helm chart

Create a maintained Helm chart with chart metadata, values, templates, and documentation.

Include configurable:

- Image repository, tag, digest, and pull policy.
- Replica count where the architecture supports it.
- Resource requests and limits.
- Security context and non-root execution.
- Container ports.
- Service types and port mappings.
- ConfigMap-backed example/configuration settings, with a documented alternative for sensitive settings.
- Liveness, readiness, and startup probes as appropriate.
- ServiceAccount and RBAC only where required.
- Pod disruption and scheduling settings where useful.
- Metrics service and ServiceMonitor only as an optional integration where supported.
- Node selectors, affinity, and tolerations where relevant.
- Persistent storage only when the product needs it.
- Clear upgrade and rollback instructions.

Do not claim that scaling replicas preserves UDP/TCP routing semantics automatically. Document stateful-stream behavior, port ownership, and deployment topology. Use a StatefulSet or other controller only if the actual design requires it; choose the simplest correct Kubernetes resource.

Include a Helm values example for a simple deployment and a multi-instance/topology example where practical.

Test chart rendering and schema validation in CI. Run deployment smoke tests on free CI infrastructure when feasible. Do not require a paid Kubernetes service.

### E. Release consistency

All deployment artifacts must represent the same RER version and use consistent defaults and configuration semantics. CI must validate the binary, OS packages, Docker image, Compose examples, Helm chart, and documentation before an official release.

## 17. Security and operational safety

- Never log secrets by default.
- Treat captures, issue attachments, YAML, and test input as potentially untrusted.
- Bound memory, queues, log buffers, capture sizes, and replay rates.
- Validate lengths and configuration input.
- Use safe deserialization and avoid unsafe code unless justified and reviewed.
- Run containers as non-root.
- Avoid unnecessary Linux capabilities and privileges.
- Authenticate and encrypt remote management.
- Restrict operations that change runtime behavior.
- Never expose shell execution through the management API.
- Never replay packets to mission/production networks by default.
- Document the limits of diagnostics and end-to-end delivery claims.
- Include security review and dependency auditing in CI.

## 18. Project structure and durable documentation

Create and maintain, as appropriate:

- `README.md`
- `AGENTS.md`
- `ARCHITECTURE.md`
- `ROADMAP.md`
- `FEATURES.yaml`
- `DECISIONS.md`
- `KNOWN_ISSUES.md`
- `PLATFORM_SUPPORT.md`
- `CONTRIBUTING.md`
- `SECURITY.md`
- `CHANGELOG.md`
- `LICENSE` after owner confirmation
- `NOTICE` where appropriate
- `docs/`
- `deploy/docker/`
- `deploy/compose/`
- `deploy/helm/`
- `.github/workflows/`

Keep documentation synchronized with actual behavior. Do not claim a feature is complete merely because its roadmap description exists.

Use stable task identifiers and structured metadata. Suggested task states:

BACKLOG, RESEARCH, DESIGN, READY, IMPLEMENTING, TESTING, REVIEW, HARDENING, DOCUMENTATION, COMPLETE, BLOCKED, FAILED.

## 19. CI and quality gates

Use free, publicly available GitHub Actions capabilities where applicable. Confirm current usage policies and do not assume unlimited minutes or storage.

At minimum, CI should run relevant checks such as:

- `cargo fmt --check`
- `cargo check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test`
- Integration and simulation tests.
- Configuration validation.
- Package smoke tests.
- Docker build and smoke tests.
- Docker Compose configuration validation and smoke tests.
- Helm lint and template/schema checks.
- Dependency and security checks.
- Documentation validation.

Use a practical matrix that balances coverage with free-tier limits. Avoid needlessly rebuilding every artifact for every minor change. Cache safely and key caches correctly.

Keep privileged network-emulation tests separate from the ordinary unprivileged CI suite.

Releases must be tag-driven, validated, and gated. Do not publish a release automatically without the owner's approval until an explicit release policy is approved.

## 20. Implementation sequence

The initial v0.1.1 implementation sequence (`RER-F-001` through `RER-F-080`) is complete (see [`docs/archive/v0.1/ROADMAP.md`](archive/v0.1/ROADMAP.md) and [`ARCHITECTURE.md`](../ARCHITECTURE.md)):

1. Repository bootstrap, project policy, architecture, CI, and license confirmation.
2. Configuration model and validation.
3. Basic UDP relay and unit/integration tests.
4. Initial traffic generator and simulation harness.
5. TCP relay and the four UDP/TCP conversion combinations.
6. Logical interfaces, paired directional streams, multiple streams, and fan-out.
7. Management API and CLI status/health/counters.
8. Structured diagnostic events, production/debug/test modes.
9. Sequence tracking and packet inspection.
10. Multi-instance topology simulation and distributed test correlation.
11. Capture import, controlled replay, and destination-side verification.
12. Prometheus/OpenMetrics metrics.
13. Complete Docker image and Docker Compose deployment.
14. Helm chart and Kubernetes deployment tests.
15. Complete `.deb`, `.rpm`, and standalone binary packaging.
16. CCSDS parsing module and passive protocol inspectors (`bpv7`, `ltp`, `srt`, `ax25`, `mavlink`, `modbus`, `dnp3`, `mqtt`, `rtp`, `quic`).
17. Long-duration, adversarial, fault-injection, and performance testing.
18. Legacy OS compatibility experiments and documented results.
19. BPv7 and LTP research proposals and passive inspection modules.
20. Release hardening, security review, documentation, and tag-driven draft release process.

Ongoing post-v0.1.1 verification, code review, and documentation tasks (`RER-F-101` through `RER-F-118`) are tracked in [`ROADMAP.md`](../ROADMAP.md).

## 21. Definition of done

A task is complete only when:

- Acceptance criteria are explicit and satisfied.
- Relevant tests pass in the actual CI environment.
- A regression test exists for reproduced bugs where feasible.
- Resource limits and failure behavior are addressed.
- Security implications have been considered.
- Documentation and examples reflect real behavior.
- Deployment artifacts remain consistent where applicable.
- Diagnostic output distinguishes observed facts from assumptions.
- Test evidence is available and linked to the task.
- Known limitations are recorded.
- The roadmap and project state are updated.

For a performance change, include measured before/after results where feasible. For a protocol feature, document its exact supported subset. For an installation artifact, test a clean installation and a basic operational smoke test.

## 22. Verification and reporting discipline

All development and documentation updates must adhere to strict factual reporting:

- Never claim a command ran when it did not, or report a test as passed without its actual result.
- Never silently omit failures or environment skips (`SKIPPED:` diagnostics).
- Keep documentation synchronized with the actual codebase (`crates/rer/src/`), `Cargo.toml`, and `.github/workflows/ci.yml`.
- Respect protected owner-controlled paths (`.github/`, `LICENSE`, `NOTICE`, `deny.toml`, `rust-toolchain.toml`, `FEATURES.yaml`, `ROADMAP.md`) as defined in [`AGENTS.md`](../AGENTS.md).

