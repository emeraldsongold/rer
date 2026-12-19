# SECURITY.md — Security Policy and Operational Safety

This document defines the security policy and operational safety requirements for RER (RER Engineering Relay).

## 1. Reporting a Vulnerability

If you discover a security vulnerability in RER, please report it privately rather than opening a public issue.

- **Primary Contact**: Project maintainer Ronald Edward Reeves Jr at `rer@ronaldreeves.com`
- **GitHub Security**: Use GitHub Private Vulnerability Reporting on the [rer repository](https://github.com/emeraldsongold/rer/security/advisories).

Please include:
- A description of the vulnerability and its potential impact.
- Step-by-step instructions or proof-of-concept code to reproduce the issue.
- Any suggested mitigations or patches.

Reports will be acknowledged promptly, investigated, and coordinated through a responsible disclosure timeline.

### Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.1` | Yes |
| `< 0.1.1` | No (upgrade to `0.1.1`) |

## 2. Core Security Principles (SPEC §17)

All implementations and contributions in RER must adhere to the following principles:

1. **Safe by Default**:
   - Prefer safe Rust. Unsafe code is prohibited unless strictly necessary, documented, and reviewed.
   - Avoid unbounded memory allocations, queues, log buffers, or packet capture buffers.
2. **Untrusted Inputs**:
   - Treat network packets, configuration files (YAML), packet captures (PCAP), and API inputs as untrusted data.
   - Enforce strict size and length limits before deserialization or parsing.
3. **Confidentiality & Secret Handling**:
   - Never log secrets, passwords, or authentication tokens by default.
   - Mask sensitive values in effective-configuration views and error outputs.
4. **Principle of Least Privilege**:
   - Container images and system services must run as non-root users.
   - Do not require elevated Linux capabilities (`CAP_NET_ADMIN`, `CAP_SYS_ADMIN`) unless running explicitly designated low-level network emulation scenarios.
5. **No Shell Execution**:
   - Never expose shell command execution through the management API, CLI, or diagnostic endpoints.
6. **Production Safety**:
   - Replay mechanisms must never replay packets to mission or production destinations without explicit operator intent.
   - Diagnostic claims must reflect observed reality and not fabricate success.

## 3. Supported Security Controls (v0.1.1)

RER `0.1.1` enforces the following operational and build-time security controls:

- **Least-Privilege Runtime**:
  - **Systemd / Host Packages (`.deb`, `.rpm`)**: Run under unprivileged system user/group `rer:rer` with `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, and `NoNewPrivileges=true` in `packaging/systemd/rer.service`.
  - **Distroless Containers**: Built on `gcr.io/distroless/cc-debian12:nonroot` with no shell or package manager, running as UID:GID `65532:65532` with `--read-only`, `--cap-drop=ALL`, and `--security-opt no-new-privileges:true`.
- **Safe-by-Default Activation**:
  - Installing `.deb` or `.rpm` packages does not auto-enable or auto-start `rer.service`.
  - Remote management listeners are disabled by default.
- **Strict Input & Resource Bounds**:
  - Configuration schemas reject unknown fields (`#[serde(deny_unknown_fields)]`) and validate transport/endpoint invariants via `rer validate`.
  - Data-plane queues and diagnostic event ring buffers are bounded with explicit drop policies.
  - Neither the CLI nor the management API exposes shell execution.
- **Artifact Integrity & Supply-Chain Auditing**:
  - Release packages and tarballs are accompanied by `SHA256SUMS` and `metadata.json`.
  - Container releases include an SPDX 2.3 SBOM (`deploy/docker/rer.spdx.json`) and Trivy vulnerability scan report (`deploy/docker/vulnerability-scan.json`).

## 4. Management API Authentication and TLS Expectations

RER provides a versioned JSON management API (`v1`, `crates/rer/src/management.rs`):

- **Local Unix Domain Socket (Default)**:
  - Configuring `management.endpoint` as a local socket path (e.g., `/run/rer/mgmt.sock`) restricts access via host filesystem permissions. `management.auth_token` is optional for local sockets and, when configured, is enforced on every request.
- **Remote Network Endpoints**:
  - All remote TCP endpoints (including loopback TCP endpoints such as `127.0.0.1:<port>` and `[::1]:<port>`) require both a non-empty `management.auth_token` and `management.tls` (`cert_file` and `key_file`) in both configuration validation (`rer validate`) and server startup (`ManagementServer::start_from_config`).
  - At startup, `ManagementServer::start_remote_internal` loads and parses the PEM certificate chain and private key into a `rustls::ServerConfig` (backed by the `ring` crypto provider) and performs a real in-process TLS handshake on every accepted TCP connection. Plaintext TCP clients and failed TLS handshakes are rejected without returning any plaintext application response.
  - Authentication tokens in `ManagementRequest` are wrapped in `SecretString` and verified in constant time using `subtle::ConstantTimeEq`. Missing or invalid tokens are rejected with an `"unauthorized"` error over the established TLS session.
  - Remote client helpers (`query_management_raw` / `query_management_raw_with_ca`) establish a real `rustls` TLS session using the system root certificate store (or an explicit CA PEM file) before transmitting the request payload.

## 5. Secret Redaction Behavior

- **Configuration and Request Secrets (`SecretString`)**:
  - Sensitive configuration fields such as `management.auth_token` and `ManagementRequest::auth_token` are wrapped in `SecretString` (`crates/rer/src/secret.rs`).
  - `SecretString` masks values in `Debug` (`SecretString([REDACTED])`), `Display` (`[REDACTED]`), and `Serialize` (`"[REDACTED]"`), and zeroes its backing memory on drop via `zeroize`.
  - Effective configuration commands (`rer validate --effective`, `rer inspect --effective`, and `Config::to_effective()`) always output `"[REDACTED]"` for secret fields rather than plaintext.
- **Protocol & Diagnostic Privacy**:
  - QUIC Connection IDs can be redacted in emitted diagnostic events by setting `quic.redact_connection_ids: true` (off by default).
  - Diagnostic payload previews (`hex`/`ascii`) are opt-in and length-bounded, and authentication tokens are never emitted in standard logs.
