# KNOWN_ISSUES.md — Known Issues and Current Limitations

This document tracks known limitations, pending features, and current operational constraints for RER (RER Engineering Relay).

## 1. Release Status: v0.1.1 (Milestones RER-F-001 through RER-F-080)

RER **v0.1.1** completes the initial v0.1 roadmap (`RER-F-001` through `RER-F-080`), including:
- Core UDP/TCP relay engine across all four transport combinations, bounded queues, explicit drop policies, fan-out resilience, logical interfaces, IPv4/IPv6 (including scoped zone identifiers), IPv4/IPv6 multicast, and graceful `SIGINT`/`SIGTERM` shutdown.
- Zero-dependency in-tree protocol parsers and passive inspectors for **CCSDS**, **BPv7**, **LTP**, **SRT**, **AX.25/KISS**, **MAVLink**, **Modbus**, **DNP3**, **MQTT**, **RTP**, and **QUIC**, plus seven TCP framing modes (`length_prefix`, `ccsds`, `mavlink`, `mqtt`, `kiss`, `modbus_tcp`, `dnp3`).
- Production/debug/test diagnostic modes with a bounded event ring buffer, sequence continuity tracking, opt-in length-bounded hex/ASCII previews, and versioned JSON management API (`v1`) over UDS or remote endpoints with in-process `rustls` TLS termination, constant-time token verification (`subtle`), and `SecretString` memory zeroization (`zeroize`).
- Offline PCAP/PCAPNG capture parsing and `rer replay`, deterministic multi-hop simulation, benchmarking, and fault-injection suites (`rer test`).
- `.deb`, `.rpm`, and `.tar.gz` packaging with systemd unit, non-root distroless Docker/Compose deployments, Kubernetes Helm chart, and legacy OS compatibility evaluation.

## 2. Unimplemented Features and Operational Constraints

- **Live Packet Capture (`rer capture`)**:
  `rer capture` is currently a planned placeholder subcommand (exits with status `1`, referencing `RER-F-011` and `KNOWN_ISSUES.md`). Offline PCAP/PCAPNG capture file parsing and `rer replay` are implemented.
- **Runtime Diagnostic Mode Switching**:
  All three diagnostic operational modes (`production`, `debug`, and `test`, bounded up to 86,400 seconds and 1,000,000 events) and sequence inspection (`rer inspect`, `rer diagnose`) are implemented. Operational mode and bounds are established via configuration; dynamic runtime switching of the operational mode is out of scope.
- **Kernel Source-Specific Multicast (SSM)**:
  RER implements portable Any-Source Multicast (ASM) via `IP_ADD_MEMBERSHIP` and `IPV6_ADD_MEMBERSHIP` rather than kernel-level SSM (`IP_ADD_SOURCE_MEMBERSHIP` / `MCAST_JOIN_SOURCE_GROUP`), using application-level source filtering where required (see [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md)).


## 3. Tooling and CI Tracking

- **Configuration Schema CI Step**:
  JSON schema validation for all example configurations is enforced via automated integration tests (`crates/rer/tests/config_validation.rs`). Direct workflow integration in `.github/workflows/` remains pending owner integration due to agent boundaries.
- **Docker Multi-Arch & SBOM CI Step**:
  Docker multi-arch image builds, healthchecks, Compose configurations, and security scanning tooling are verified via automated integration tests (`crates/rer/tests/docker_compose_tests.rs`). Direct workflow integration in `.github/workflows/` remains pending owner integration due to agent boundaries.
- **Packaging and Multi-Architecture CI Workflows**:
  Package assembly and specification validation are enforced via automated integration tests (`crates/rer/tests/packaging_tests.rs`) and `packaging/package.sh`. Multi-architecture CI release jobs and automated container smoke test runs (`packaging/smoke-test.sh`) in `.github/workflows/` remain pending owner workflow integration due to agent path boundaries.
- **Helm Chart and Kubernetes Deployment Tests (`RER-F-014`)**:
  Helm chart packaging (`deploy/helm/rer`), values schema validation, security context hardening, and template rendering are verified via automated integration tests (`crates/rer/tests/helm_tests.rs`) and `deploy/helm/smoke-test.sh`. Cluster deployment smoke tests require a running Kubernetes cluster (such as kind on GitHub-hosted runners); in environments without container/kernel cluster capabilities, deployment smoke tests fall back to chart linting, schema validation, and template verification as documented.
- **Legacy OS Compatibility Evaluation (`RER-F-018`)**:
  Evaluation of packaged artifacts across legacy OS baselines (Debian 10 Buster, Ubuntu 20.04 LTS, and RHEL 7 / CentOS 7) is codified via `packaging/legacy-compat-test.sh` and integration tests (`crates/rer/tests/legacy_compat_tests.rs`). Because container runtime availability varies across execution environments, tests automatically detect container daemon capabilities and verify static ELF ABI constraints, documenting glibc incompatibility on legacy systems and confirming that compilation alone is never claimed as support.

