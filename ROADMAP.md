<!-- Generated from FEATURES.yaml by rer-wm-pipeline (scripts/render_roadmap.py).
     Do not edit by hand: change FEATURES.yaml and re-render. -->

# RER Roadmap

Status, dependencies and autonomy controls for each roadmap item. Acceptance
criteria live in `FEATURES.yaml`; `§` references point into `docs/SPEC.md`.

## Milestones

| # | ID | Title | Status | Type | Risk | Autonomy | Depends on | Spec |
|---|----|-------|--------|------|------|----------|------------|------|
| 101 | RER-F-101 | End-to-end CLI and daemon lifecycle testing in the agent environment | COMPLETE | test | medium | needs-impl-approval | — | §7, §9, §13, §17 |
| 102 | RER-F-102 | Packaging build and non-root artifact verification in the agent environment | COMPLETE | test | medium | needs-impl-approval | — | §16, §17 |
| 103 | RER-F-103 | Container, Docker Compose, and Helm deployment manifest verification | COMPLETE | test | medium | needs-impl-approval | — | §16, §17 |
| 104 | RER-F-104 | End-to-end UDP/TCP relay conversion, fan-out, and multi-hop chain tests | COMPLETE | test | medium | needs-impl-approval | — | §5, §6, §13 |
| 105 | RER-F-105 | End-to-end protocol inspection and framing test matrix in the agent environment | COMPLETE | test | medium | needs-impl-approval | — | §5, §8, §14 |
| 106 | RER-F-106 | Fault-injection, backpressure, and long-duration stability verification | COMPLETE | test | medium | needs-impl-approval | — | §5, §13, §21 |
| 107 | RER-F-107 | Code review of core relay engine, framing, signals, and health modules | COMPLETE | research | low | investigate-only | — | §5, §6, §17 |
| 108 | RER-F-108 | Code review of configuration, CLI, management API, and secrets handling | COMPLETE | research | low | investigate-only | — | §7, §9, §17 |
| 109 | RER-F-109 | Code review of diagnostics, capture, replay, and simulation harness | COMPLETE | research | low | investigate-only | — | §8, §10, §13 |
| 110 | RER-F-110 | Code review of space and DTN protocol modules (CCSDS, BPv7, LTP) | COMPLETE | research | low | investigate-only | — | §8, §14 |
| 111 | RER-F-111 | Code review of telemetry and industrial protocol modules (MAVLink, Modbus, DNP3, MQTT) | COMPLETE | research | low | investigate-only | — | §8, §14 |
| 112 | RER-F-112 | Code review of media, radio, and encrypted UDP protocol modules (SRT, RTP, AX.25, QUIC) | COMPLETE | research | low | investigate-only | — | §8, §14 |
| 113 | RER-F-113 | Code review of packaging, deployment, and legacy compatibility | COMPLETE | research | low | investigate-only | — | §16, §17 |
| 114 | RER-F-114 | Security review and dependency audit of the relay and deployment artifacts | COMPLETE | research | medium | investigate-only | — | §7, §9, §16, §17 |
| 115 | RER-F-115 | Audit and update top-level project docs (README, ARCHITECTURE, PLATFORM_SUPPORT, KNOWN_ISSUES) | COMPLETE | docs | low | needs-impl-approval | — | §18, §21 |
| 116 | RER-F-116 | Expand USAGE.md and CONFIGURATION.md with complete CLI and protocol reference | COMPLETE | docs | low | needs-impl-approval | — | §7, §14, §18 |
| 117 | RER-F-117 | Update INSTALL, SECURITY.md, and deploy guides for v0.1.1 operations | COMPLETE | docs | low | needs-impl-approval | — | §16, §17, §18 |
| 118 | RER-F-118 | Reconcile SPEC.md and DECISIONS.md with implemented v0.1.1 architecture and testing | COMPLETE | docs | low | needs-impl-approval | — | §13, §18, §21 |
| 119 | RER-F-119 | Bound TCP Listen client threads, remove blocking peek, and fix receiver health and query bounds | BACKLOG | bug | medium | needs-impl-approval | — | §5, §6, §17 |
| 120 | RER-F-120 | Deduplicate framing/UDP send paths, harden mutex/signal handling, and expand core unit and backpressure tests | BACKLOG | refactor | medium | needs-impl-approval | RER-F-119 | §5, §6, §13, §17 |
| 121 | RER-F-121 | Integrate rustls for remote management TLS, constant-time auth token check, and SecretString zeroization | BACKLOG | security | high | needs-impl-approval | — | §9, §17 |
| 122 | RER-F-122 | Bound management and metrics line readers, enforce UDS 0600 permissions, fix role authz, and add RER_AUTH_TOKEN | BACKLOG | security | medium | needs-impl-approval | — | §7, §9, §17 |
| 123 | RER-F-123 | Replace serde_yaml package alias with direct yaml_serde imports, fix Config::validate gaps, bound YAML size, and unify CLI errors | BACKLOG | security | medium | needs-impl-approval | — | §7, §17, §19 |
| 124 | RER-F-124 | Fix PCAPNG SHB slice panic, TCP data_offset and UDP length validation, and is_test_endpoint .sock bypass | BACKLOG | bug | medium | needs-impl-approval | — | §8, §12, §17 |
| 125 | RER-F-125 | Bound simulation memory, eliminate TOCTOU port races, and align DiagnosticBuffer and FaultType scenarios | BACKLOG | test | medium | needs-impl-approval | RER-F-124 | §8, §10, §13, §17 |
| 126 | RER-F-126 | Fix LTP integer overflow and truncation, and BPv7 CBOR map overflow and indefinite-length CRC handling | BACKLOG | bug | medium | needs-impl-approval | — | §8, §14, §17 |
| 127 | RER-F-127 | Fix CCSDS out-of-order tracker pollution, bound APID and LTP claim allocations, and expand space/DTN edge tests | BACKLOG | refactor | medium | needs-impl-approval | RER-F-126 | §8, §14 |
| 128 | RER-F-128 | Fix Modbus truncated-MBAP misclassification, replace panicking DNP3 assert, and add industrial/telemetry edge tests | BACKLOG | bug | medium | needs-impl-approval | — | §5, §8, §14, §17 |
| 129 | RER-F-129 | Fix QUIC Initial Token Length truncation, SRT handshake ambiguity and constants, and add media/radio edge tests | BACKLOG | bug | medium | needs-impl-approval | — | §8, §14, §17 |
| 130 | RER-F-130 | Align QUIC Short Header filtering and CID preview redaction, bound RTP allocations, and add AX.25 mod-128 support | BACKLOG | feature | medium | needs-impl-approval | RER-F-129 | §8, §14, §17 |
| 131 | RER-F-131 | Fix deb/rpm upgrade-safety regressions and Dockerfile linux/arm64 cross-compilation | BACKLOG | packaging | medium | needs-impl-approval | — | §16, §17 |
| 132 | RER-F-132 | Make packaging/package.sh builds reproducible with SOURCE_DATE_EPOCH and add non-root smoke-test mode | BACKLOG | packaging | medium | needs-impl-approval | RER-F-131 | §16, §17 |
| 133 | RER-F-133 | Fix Helm RollingUpdate RWO PVC deadlock and ServiceMonitor port, harden Compose/SBOM scripts, and fix legacy-compat tests | BACKLOG | packaging | medium | needs-impl-approval | — | §4, §16, §17 |
| 134 | RER-F-134 | Verify pullable GHCR container image metadata, non-root binary execution, and Compose smoke tests | BACKLOG | test | low | needs-impl-approval | — | §16, §17 |

## Cross-cutting tracks

| ID | Title | Applies to |
|----|-------|------------|
| RER-T-001 | Simulation and agent-environment test coverage grows with every review finding | Every code review or security finding that uncovers a gap adds deterministic regression tests in the sandbox-compatible suite. |
| RER-T-002 | Documentation and project state stay in sync with behavior | Every task that changes behavior updates relevant docs, CHANGELOG.md ([Unreleased]), and KNOWN_ISSUES.md with linked evidence (FEATURES.yaml and ROADMAP.md are owner-controlled; task state lives on GitHub issues). |

## Dependency order

One valid implementation order that respects every dependency:

RER-F-101 → RER-F-102 → RER-F-103 → RER-F-104 → RER-F-105 → RER-F-106 → RER-F-107 → RER-F-108 → RER-F-109 → RER-F-110 → RER-F-111 → RER-F-112 → RER-F-113 → RER-F-114 → RER-F-115 → RER-F-116 → RER-F-117 → RER-F-118 → RER-F-119 → RER-F-120 → RER-F-121 → RER-F-122 → RER-F-123 → RER-F-124 → RER-F-125 → RER-F-126 → RER-F-127 → RER-F-128 → RER-F-129 → RER-F-130 → RER-F-131 → RER-F-132 → RER-F-133 → RER-F-134
