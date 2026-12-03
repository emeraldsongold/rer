<!-- Generated from FEATURES.yaml by rer-wm-pipeline (scripts/render_roadmap.py).
     Do not edit by hand: change FEATURES.yaml and re-render. -->

# RER Roadmap

Status, dependencies and autonomy controls for each roadmap item. Acceptance
criteria live in `FEATURES.yaml`; `§` references point into `docs/SPEC.md`.

## Milestones

| # | ID | Title | Status | Type | Risk | Autonomy | Depends on | Spec |
|---|----|-------|--------|------|------|----------|------------|------|
| 101 | RER-F-101 | End-to-end CLI and daemon lifecycle testing in the agent environment | BACKLOG | test | medium | needs-impl-approval | — | §7, §9, §13, §17 |
| 102 | RER-F-102 | Packaging build and non-root artifact verification in the agent environment | BACKLOG | test | medium | needs-impl-approval | — | §16, §17 |
| 103 | RER-F-103 | Container, Docker Compose, and Helm deployment manifest verification | BACKLOG | test | medium | needs-impl-approval | — | §16, §17 |
| 104 | RER-F-104 | End-to-end UDP/TCP relay conversion, fan-out, and multi-hop chain tests | BACKLOG | test | medium | needs-impl-approval | — | §5, §6, §13 |
| 105 | RER-F-105 | End-to-end protocol inspection and framing test matrix in the agent environment | BACKLOG | test | medium | needs-impl-approval | — | §5, §8, §14 |
| 106 | RER-F-106 | Fault-injection, backpressure, and long-duration stability verification | BACKLOG | test | medium | needs-impl-approval | — | §5, §13, §21 |
| 107 | RER-F-107 | Code review of core relay engine, framing, signals, and health modules | BACKLOG | research | low | investigate-only | — | §5, §6, §17 |
| 108 | RER-F-108 | Code review of configuration, CLI, management API, and secrets handling | BACKLOG | research | low | investigate-only | — | §7, §9, §17 |
| 109 | RER-F-109 | Code review of diagnostics, capture, replay, and simulation harness | BACKLOG | research | low | investigate-only | — | §8, §10, §13 |
| 110 | RER-F-110 | Code review of space and DTN protocol modules (CCSDS, BPv7, LTP) | BACKLOG | research | low | investigate-only | — | §8, §14 |
| 111 | RER-F-111 | Code review of telemetry and industrial protocol modules (MAVLink, Modbus, DNP3, MQTT) | BACKLOG | research | low | investigate-only | — | §8, §14 |
| 112 | RER-F-112 | Code review of media, radio, and encrypted UDP protocol modules (SRT, RTP, AX.25, QUIC) | BACKLOG | research | low | investigate-only | — | §8, §14 |
| 113 | RER-F-113 | Code review of packaging, deployment, and legacy compatibility | BACKLOG | research | low | investigate-only | — | §16, §17 |
| 114 | RER-F-114 | Security review and dependency audit of the relay and deployment artifacts | BACKLOG | research | medium | investigate-only | — | §7, §9, §16, §17 |
| 115 | RER-F-115 | Audit and update top-level project docs (README, ARCHITECTURE, PLATFORM_SUPPORT, KNOWN_ISSUES) | BACKLOG | docs | low | needs-impl-approval | — | §18, §21 |
| 116 | RER-F-116 | Expand USAGE.md and CONFIGURATION.md with complete CLI and protocol reference | BACKLOG | docs | low | needs-impl-approval | — | §7, §14, §18 |
| 117 | RER-F-117 | Update INSTALL, SECURITY.md, and deploy guides for v0.1.1 operations | BACKLOG | docs | low | needs-impl-approval | — | §16, §17, §18 |
| 118 | RER-F-118 | Reconcile SPEC.md and DECISIONS.md with implemented v0.1.1 architecture and testing | BACKLOG | docs | low | needs-impl-approval | — | §13, §18, §21 |

## Cross-cutting tracks

| ID | Title | Applies to |
|----|-------|------------|
| RER-T-001 | Simulation and agent-environment test coverage grows with every review finding | Every code review or security finding that uncovers a gap adds deterministic regression tests in the sandbox-compatible suite. |
| RER-T-002 | Documentation and project state stay in sync with behavior | Every task that changes behavior updates relevant docs, CHANGELOG.md ([Unreleased]), and KNOWN_ISSUES.md with linked evidence (FEATURES.yaml and ROADMAP.md are owner-controlled; task state lives on GitHub issues). |

## Dependency order

One valid implementation order that respects every dependency:

RER-F-101 → RER-F-102 → RER-F-103 → RER-F-104 → RER-F-105 → RER-F-106 → RER-F-107 → RER-F-108 → RER-F-109 → RER-F-110 → RER-F-111 → RER-F-112 → RER-F-113 → RER-F-114 → RER-F-115 → RER-F-116 → RER-F-117 → RER-F-118
