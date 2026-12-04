# RER-F-114: Security Review and Dependency Audit of the Relay and Deployment Artifacts

## Summary

This proposal documents a read-only security review and dependency audit of the RER relay codebase, configuration and capture parsers, management plane, secret-redaction mechanisms, and deployment artifacts (Dockerfiles, systemd unit, and Debian/RPM packaging) against SPEC §7, §9, §16, and §17.

The review identified **one Critical finding** (remote management endpoints in `crates/rer/src/management.rs` validate that TLS certificate and key files exist on disk but serve plaintext TCP without performing a TLS handshake, exposing bearer `auth_token` credentials in cleartext), **one High finding** (unbounded `BufReader::read_line` in management and metrics servers allowing unauthenticated OOM denial of service), **three Medium findings** (unrestricted Unix-domain socket permissions and TOCTOU unlink race in `management.rs`, `--auth-token` CLI argument exposure in `cli.rs`, and the deprecated/unmaintained `serde_yaml` dependency in `crates/rer/Cargo.toml`), and **four Low/Informational findings**. Because `cargo` and `cargo-deny` are not installed in the audit environment, `cargo deny check` could not be executed and remains an unmet verification step.

## Findings

### 1. Control-Socket and Management-API Authentication & TLS Handling

- **Finding F-01 (Critical): Remote management listener serves plaintext TCP instead of TLS**
  - **Evidence**: `crates/rer/src/management.rs:1012-1090` (`ManagementServer::start_remote_internal`) checks `Path::new(&cert_file).exists()` and `Path::new(&key_file).exists()` (`lines 1021-1032`), then binds a plain TCP listener via `crate::relay::bind_tcp_listener(bind_addr)` (`line 1035`) and reads plaintext JSON lines directly from `TcpStream` (`BufReader::new(&stream)`, `reader.read_line(&mut line)` at `lines 1050-1052`). `crates/rer/Cargo.toml` contains no TLS dependency (`rustls`, `native-tls`, or `openssl`). Although `crates/rer/src/config.rs:1758` requires `tls` (`cert_file` and `key_file`) for remote endpoints, both `auth_token` and management payloads are transmitted in cleartext ([CWE-319](https://cwe.mitre.org/data/definitions/319.html)).
  - **Recommended fix**: Integrate a TLS server stack such as [rustls](https://github.com/rustls/rustls) (licence not checked) in `ManagementServer::start_remote_internal` and the remote management client in `crates/rer/src/management.rs`, or disable remote TCP binding until TLS is implemented and documented as a known limitation in `KNOWN_ISSUES.md`.

- **Finding F-02 (High): Unbounded `read_line` on management and metrics sockets**
  - **Evidence**: `crates/rer/src/management.rs:921` (`start_local_internal`), `line 1052` (`start_remote_internal`), `line 1307` (`MetricsServer`), and `lines 1424, 1436` (client helpers) call `BufReader::read_line(&mut line)` without a byte cap. An unauthenticated peer can send a stream without `\n` to force unbounded heap growth ([CWE-770](https://cwe.mitre.org/data/definitions/770.html)).
  - **Recommended fix**: Wrap the reader with `std::io::Read::take(MAX_MGMT_LINE_BYTES)` (e.g., 64 KiB) and reject oversized lines with an explicit error response.

- **Finding F-03 (Medium): Default `umask` permissions and TOCTOU unlink on local Unix socket**
  - **Evidence**: `crates/rer/src/management.rs:882-903` checks `socket_path.exists()`, tests `UnixStream::connect`, calls `fs::remove_file(socket_path)`, and then binds `UnixListener::bind(socket_path)` without setting restrictive permissions (e.g., `0o600` or `0o660`) via `std::os::unix::fs::PermissionsExt`. Depending on process `umask`, other local users may connect to the control socket.
  - **Recommended fix**: Set socket file permissions explicitly (e.g., `0o600` by default, configurable if group access is needed) immediately after binding, or configure a restrictive parent directory (`0o700` owned by `rer`).

- **Finding F-04 (Low): Non-constant-time token comparison and single-threaded accept loop**
  - **Evidence**: `crates/rer/src/management.rs:594` compares `t == expected_token` using standard string equality rather than constant-time comparison. Additionally, `start_local_internal` (`lines 909-980`) and `start_remote_internal` (`lines 1041-1110`) process each accepted connection inline on the accept thread.
  - **Recommended fix**: Use constant-time comparison for `auth_token` verification and bound per-connection work or offload active connections to a bounded worker pool.
  - **Positive controls observed**: Management handlers are isolated with `std::panic::catch_unwind` (`lines 918, 1049`), remote endpoints reject missing `auth_token` (`lines 609-620`), and no shell execution is exposed.

### 2. Capture-File and Configuration Parsing

- **Finding F-05 (Medium): Deprecated/unmaintained `serde_yaml` dependency and unbounded YAML input size**
  - **Evidence**: `crates/rer/Cargo.toml:14` and `crates/rer/src/config.rs:1638` use `serde_yaml`. Upstream `serde_yaml` is deprecated/unmaintained, and its `yaml-rust` / `unsafe-libyaml` backends are covered by [RUSTSEC-2024-0320](https://rustsec.org/advisories/RUSTSEC-2024-0320.html) and [RUSTSEC-2024-0449](https://rustsec.org/advisories/RUSTSEC-2024-0449.html). In addition, `config.rs` does not enforce an explicit maximum YAML file size before deserialization.
  - **Recommended fix**: Enforce a maximum configuration file size (e.g., 1 MiB) before reading/parsing in `crates/rer/src/config.rs`, and plan migration from `serde_yaml` to a maintained Rust YAML parser.
  - **Positive controls observed**: `crates/rer/src/capture.rs` enforces strict bounds prior to allocation: `MAX_CAPTURE_FILE_SIZE` (128 MiB, `line 24`), `MAX_PACKET_SIZE` (1 MiB, `line 26`), `MAX_BLOCK_SIZE` (16 MiB, `line 28`), and `MAX_PACKETS` (1,000,000, `line 30`), validated at `lines 231-234, 313, 390, 478`. `crates/rer/src/replay.rs` defaults `allow_non_test_destinations` to `false` (`line 90`) and blocks non-test endpoints via `is_test_endpoint` (`line 363`).

### 3. Untrusted-Input Paths in Protocol Parsers

- **Finding F-06 (Low): Pre-allocation sizing from parsed extension counts in LTP**
  - **Evidence**: `crates/rer/src/ltp.rs:1030` (`Vec::with_capacity(header_extensions_count as usize)`) and `line 1246` (`Vec::with_capacity(trailer_extensions_count as usize)`) pre-allocate vectors using parsed extension counts.
  - **Recommended fix**: Cap extension counts against remaining input slice length (or a documented `LTP_MAX_EXTENSIONS` constant) before `Vec::with_capacity`.
  - **Positive controls observed**: Protocol parsers in `ax25.rs`, `dnp3.rs`, `modbus.rs`, `mqtt.rs`, `quic.rs`, `rtp.rs`, and `framing.rs` enforce explicit upper bounds before allocating (`AX25_MAX_DIGIPEATERS = 8`, `DNP3_MAX_FRAME_LEN = 292`, `MODBUS_MAX_FRAME_LEN = 260`, `MQTT_MAX_VARINT_BYTES = 4`, `QUIC_MAX_CID_LEN = 20`, `RTP_MAX_CSRC_COUNT = 15`, `DNP3_MAX_SYNC_SEARCH_BYTES = 4096`). Only 5 `unsafe` blocks exist in `crates/rer/src/` (`sim/stability.rs:28,39,41`, `signals.rs:30`, `relay.rs:67`), all wrapping `libc` FFI calls and none in protocol parsers.

### 4. Secret Redaction in Logs, Diagnostics, and CLI

- **Finding F-07 (Medium): `--auth-token` CLI flag exposes secrets in process listings**
  - **Evidence**: `crates/rer/src/cli.rs:107, 172, 195, 226, 268` accepts `auth_token: Option<String>` as a command-line argument (`--auth-token`). On multi-user systems, CLI arguments are visible to other local users via `ps` or `/proc/<pid>/cmdline` ([CWE-214](https://cwe.mitre.org/data/definitions/214.html)).
  - **Recommended fix**: Support reading the management token from an environment variable (e.g., `RER_AUTH_TOKEN`) or a `0o600` token file (`--auth-token-file`), and deprecate passing raw tokens on the command line.

- **Finding F-08 (Low): QUIC Connection ID redaction disabled by default**
  - **Evidence**: `crates/rer/src/config.rs:832-834` sets `quic.redact_connection_ids` default to `false`.
  - **Recommended fix**: Document the privacy/tracking trade-off in `docs/CONFIGURATION.md` or consider defaulting `redact_connection_ids` to `true` in production mode.
  - **Positive controls observed**: `SecretString` (`crates/rer/src/secret.rs:9-53`) redacts `Debug`, `Display`, and `Serialize` outputs to `"[REDACTED]"`, `config.rs:240` wraps `auth_token` in `SecretString`, and `cli.rs:82-84, 670-672` provides `--effective` to inspect resolved configuration without leaking secrets.

### 5. Non-Root Assumptions in Packaging and Dockerfiles

- **Finding F-09 (Low): Bind-mounted volume ownership assumptions in distroless container**
  - **Evidence**: `Dockerfile` and `deploy/docker/Dockerfile` run as `USER 65532:65532` (`gcr.io/distroless/cc-debian12:nonroot`) with `VOLUME ["/etc/rer", "/var/lib/rer"]`. If host bind mounts for `/etc/rer`, `/var/lib/rer`, or a Unix control socket are owned by `root` with `0o700` permissions, the non-root container cannot read config or write state/sockets.
  - **Recommended fix**: Document host UID/GID `65532:65532` ownership requirements in `deploy/docker/README.md` and `deploy/compose/README.md`.
  - **Positive controls observed**: Both Dockerfiles use distroless non-root images with no shell or package manager and exec-form `HEALTHCHECK`. `packaging/systemd/rer.service` runs as `User=rer`, `Group=rer` with `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, and `NoNewPrivileges=true`. `packaging/deb/postinst` creates the `rer` system user with `/usr/sbin/nologin`.

### 6. Dependency Audit (`cargo deny check`)

- **`cargo deny check` status**: Not runnable in the audit environment (`cargo` and `cargo-deny` binaries are absent). Based on `deny.toml` (`[advisories] version = 2`, `yanked = "deny"`) and [cargo-deny advisories documentation](https://embarkstudios.github.io/cargo-deny/checks/advisories/index.html), running `cargo deny check advisories` against the RustSec database is expected to flag `serde_yaml` / `yaml-rust` ([RUSTSEC-2024-0320](https://rustsec.org/advisories/RUSTSEC-2024-0320.html)).

### 7. Dispositions for `SECURITY.md` and `KNOWN_ISSUES.md`

- **`KNOWN_ISSUES.md`**: Until F-01 is resolved, document that remote management endpoints (`management.endpoint` over TCP) do **not** currently perform a TLS handshake despite validating `tls.cert_file` and `tls.key_file` existence, and advise operators to use local Unix-domain sockets or an external TLS-terminating tunnel/SSH forward.
- **`SECURITY.md`**: Reference the bounded-input guarantees in `capture.rs` and `replay.rs`, and note the policy against passing `--auth-token` on the command line in shared environments once an env/file alternative is added.

### Sources checked

- `https://rustsec.org/advisories/RUSTSEC-2024-0320.html` — HTTP 200
- `https://rustsec.org/advisories/RUSTSEC-2024-0449.html` — HTTP 200
- `https://github.com/rustls/rustls` — HTTP 200
- `https://embarkstudios.github.io/cargo-deny/checks/advisories/index.html` — HTTP 200
- `https://cwe.mitre.org/data/definitions/319.html` — HTTP 200
- `https://cwe.mitre.org/data/definitions/770.html` — HTTP 200
- `https://cwe.mitre.org/data/definitions/214.html` — HTTP 200

## Proposal

1. **Smallest first step (Release-blocking)**: Update `KNOWN_ISSUES.md` to disclose that remote TCP management does not yet perform TLS encryption (F-01), or reject remote TCP management startup with `ErrorKind::Unsupported` until TLS is implemented.
2. **Hardening increment 1 (Management plane)**:
   - Implement TLS termination in `ManagementServer::start_remote_internal` (`crates/rer/src/management.rs`) and TLS client support in `query_*` using a pure-Rust TLS library such as `rustls`.
   - Cap `BufReader::read_line` with `.take(MAX_MGMT_LINE_BYTES)` across `management.rs` (F-02).
   - Set explicit `0o600` permissions on local Unix-domain sockets after bind (F-03) and use constant-time token comparison (F-04).
3. **Hardening increment 2 (CLI, Config, & Parsers)**:
   - Add `RER_AUTH_TOKEN` / `--auth-token-file` in `crates/rer/src/cli.rs` (F-07).
   - Cap YAML config file size in `crates/rer/src/config.rs` and migrate off `serde_yaml` (F-05).
   - Cap `ltp.rs` extension pre-allocations against remaining slice length (F-06).
4. **CI Gate**: Run `cargo deny check --locked` in CI on a runner with `cargo-deny` installed.

## Not claimed

- This proposal does **not** claim that RER's remote management plane is currently encrypted or safe to expose on untrusted networks; Finding F-01 establishes the opposite.
- This proposal does **not** claim that `cargo deny check` passes on the current `Cargo.lock`, as `cargo` and `cargo-deny` were unavailable in the audit environment.
- This proposal does **not** claim exhaustive fuzzing or formal verification of all protocol parsers, nor does it establish runtime compatibility or performance of any proposed dependency changes.

## Open questions

1. **Remote management disposition**: Should remote TCP management be temporarily disabled (`Unsupported`) until `rustls` integration lands, or documented in `KNOWN_ISSUES.md` as requiring an external tunnel?
2. **`serde_yaml` replacement**: Which maintained YAML crate (`serde_yaml_ng`, `serde_yml`, or `yaml-rust2`-backed alternatives) does the owner prefer for `crates/rer/Cargo.toml` and `deny.toml` compliance?
3. **Unix socket permissions**: Should local management sockets default to `0o600` (owner-only) or `0o660` (owner + `rer` group) to support group-based local administration?
