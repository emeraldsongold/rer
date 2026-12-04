# RER-F-108: Code Review of Configuration, CLI, Management API, and Secrets Handling

## Summary

This proposal documents a static code review of `crates/rer/src/config.rs`, `crates/rer/src/cli.rs`, `crates/rer/src/management.rs`, and `crates/rer/src/secret.rs` against SPEC §7, §9, and §17. The review identifies **4 High**, **10 Medium**, and **6 Low** severity findings across configuration validation, CLI exit-code and output consistency, management-plane isolation and authentication, and secrets redaction.

Key conclusions:
- **Effective-config redaction** works for `ManagementConfig::auth_token` in YAML and JSON via `SecretString::serialize`, but `ManagementRequest::auth_token` uses plain `String`, and `SecretString` lacks memory zeroization on drop.
- **Remote management TLS** is validated in configuration but **not implemented** on the wire in `ManagementServer::start_remote_internal` or `query_management_raw`, leaving remote tokens and payloads in cleartext.
- **Management-plane isolation** is weakened by unbounded `BufReader::read_line` allocations and single-threaded accept loops that can stall or exhaust process memory.
- **CLI exit codes and JSON error schemas** vary across subcommands, and `--auth-token` is exposed on the command line without an environment-variable fallback.

## Findings

### High Severity

1. **Remote management TLS is configured and checked on disk but not implemented on the wire (`crates/rer/src/management.rs`, `ManagementServer::start_remote_internal` lines 1012–1122; `query_management_raw` lines 1414–1425).**
   - `start_remote_internal` checks `Path::new(&cert_file).exists()` and `Path::new(&key_file).exists()` (lines 1021–1032), then binds a raw `TcpListener` (line 1035) and reads plaintext `TcpStream` connections (lines 1043–1052). `query_management_raw` likewise opens a plaintext `TcpStream::connect_timeout` (lines 1416–1425).
   - Remote `ManagementRequest` payloads—including `auth_token`—are transmitted in cleartext ([CWE-319: Cleartext Transmission of Sensitive Information](https://cwe.mitre.org/data/definitions/319.html)), violating SPEC §9 and §17.

2. **Loopback remote management endpoints bypass `auth_token` and `tls` validation and are silently skipped at startup (`crates/rer/src/config.rs`, `Config::validate` lines 1739–1763, `is_untrusted_remote_endpoint` lines 2790–2813; `crates/rer/src/management.rs`, `ManagementServer::start_from_config` lines 1147–1159).**
   - `Config::validate` only requires `auth_token` and `tls` when `is_untrusted_remote_endpoint(&mgmt.endpoint)` returns `true`. Endpoints such as `127.0.0.1:9090`, `localhost:9090`, or `[::1]:9090` pass validation without `auth_token` or `tls`, yet `start_from_config` only starts a remote listener when `if let (Some(token), Some(tls)) = (&mgmt.auth_token, &mgmt.tls)` matches (line 1149), silently dropping the configured endpoint.
   - Additionally, `is_untrusted_remote_endpoint` (lines 2810–2812) uses exact string comparisons (`"127.0.0.1"`, `"localhost"`, `"::1"`) rather than `IpAddr::is_loopback()`, misclassifying `127.0.0.2` or expanded IPv6 loopback addresses.

3. **Unbounded `read_line` and single-threaded accept loops threaten management-plane isolation (`crates/rer/src/management.rs`, `ManagementServer::start_local_internal` lines 908–981, `start_remote_internal` lines 1040–1115, `MetricsServer::start_listener` lines 1296–1348).**
   - `reader.read_line(&mut line)` (lines 921, 1052, 1307) reads an unbounded `String` until `\n` or EOF. A peer sending a large stream without a newline can trigger unbounded heap allocation (OOM), taking down the data plane in the same process and violating SPEC §9 and §17.
   - Each listener handles connections inline inside a single accept loop, so one slow client stalls all other management or metrics queries.

4. **Client-asserted `role` allows privilege escalation on `BehaviorChanging` actions, and `inspect_config` is unimplemented (`crates/rer/src/management.rs`, `ManagementRequest::operation_type` lines 87–96, `process_management_request` lines 661–677, action dispatch lines 680–851).**
   - `process_management_request` only denies `BehaviorChanging` operations (`set_log_level`, `trigger_test`) when `request.role.as_deref() == Some("readonly")` (line 661). Because `role` is a client-supplied field on `ManagementRequest` (line 37) not bound to `auth_token` or server policy, any client can omit `role` or pass `"admin"`.
   - `"inspect_config"` is listed as `OperationType::ReadOnly` in `operation_type()` (line 89), but has no arm in the `match request.action.as_str()` block (lines 680–851), so it always returns `invalid_action`.

### Medium Severity

5. **`ManagementRequest::auth_token` is stored as plain `String`, risking accidental secret exposure (`crates/rer/src/management.rs`, `ManagementRequest` lines 26–41, `query_management_raw` lines 1447–1455).**
   - Unlike `ManagementConfig::auth_token: Option<SecretString>` (`crates/rer/src/config.rs` line 240), `ManagementRequest::auth_token` is `Option<String>` (line 34) on a struct deriving `Debug` and `Serialize` (line 26). Any debug logging of `ManagementRequest` would print the plaintext token.
   - In `query_management_raw` (lines 1451–1452), malformed server responses are echoed verbatim in the `io::Error` message (`raw: '{}'`), which could surface unexpected server data in CLI output.

6. **Non-constant-time token comparison (`crates/rer/src/management.rs`, `process_management_request` lines 590–595).**
   - Token verification uses `t == expected_token` (line 594), which short-circuits on the first differing byte and is susceptible to timing side-channels on remote endpoints ([CWE-208: Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)).

7. **CLI `--auth-token` flag exposes secrets in process arguments (`crates/rer/src/cli.rs`, `InspectArgs` line 107, `StatusArgs` line 172, `DiagnoseArgs` line 195, `MetricsArgs` line 226, `StreamsArgs` line 268).**
   - Passing `--auth-token` on the command line exposes the token in `ps` output and shell history, with no `RER_AUTH_TOKEN` environment variable or file-based fallback.

8. **`MetricsConfig` endpoint and path are not validated (`crates/rer/src/config.rs`, `Config::validate` lines 1780–1789, `MetricsConfig` lines 89–102).**
   - `Config::validate` only checks `metrics.enabled && metrics.endpoint.trim().is_empty()`. It does not call `validate_endpoint_address`, does not validate `metrics.path` (e.g., leading `/`, no whitespace/CRLF), and does not warn or reject non-loopback bind addresses lacking authentication.

9. **Cross-instance duplicate stream ID check is dead code (`crates/rer/src/config.rs`, `Config::validate` lines 1854–1859).**
   - `global_stream_ids.insert(stream.id.clone())` is called, but the body of `if !global_stream_ids.insert(...)` contains only an empty `if` block and never pushes a `ValidationError`.

10. **Unbounded buffer, preview, and frame-size configuration fields (`crates/rer/src/config.rs`, `Config::validate` lines 1935–1952, 2131–2160, `validate_buffer` lines 2362–2379).**
    - `SequenceConfig::max_preview_bytes`, `InspectionConfig::max_preview_bytes`, `ModbusConfig::max_frame_size`, `Dnp3Config::max_frame_size`, `BufferConfig::max_queue_size`, and `BufferConfig::max_packet_size` only reject `0` and have no upper-bound checks (unlike `MqttConfig::max_packet_size` at line 2104), conflicting with SPEC §17 memory-bounding requirements.

11. **Incomplete `test_mode`, `framing`, and `multicast` validation (`crates/rer/src/config.rs`, `Config::validate` lines 1797–1834, 2254–2256, `validate_multicast` lines 2406–2423).**
    - `test_mode` bounds (`expiry_seconds`, `max_events`) are only checked when `inst.mode == OperationalMode::Test` (line 1797), and `prior_mode` is not prevented from being `OperationalMode::Test`.
    - `StreamConfig::framing` and `EndpointConfig::framing` are not validated against `TransportType::Udp`.
    - `validate_multicast` does not validate `MulticastConfig::interface`, nor does `validate_endpoint` reject `multicast:` settings on non-multicast UDP addresses.

12. **Inconsistent CLI exit codes and JSON error handling across subcommands (`crates/rer/src/cli.rs`, `execute_metrics` lines 1261, `execute_streams` line 1683, `execute_test` helpers lines 1384–1613).**
    - `execute_health` (lines 1020–1024) and `execute_status` (lines 1086–1090) return `ExitCode::from(1)` when the instance is unhealthy, whereas `execute_metrics` (line 1261) and `execute_streams` (line 1683) return `ExitCode::SUCCESS` regardless of `report.healthy` or `report.status`.
    - JSON errors are printed to `stdout` in `validate`, `inspect`, `health`, `status`, `diagnose`, `metrics`, `streams`, and `replay` with differing schemas (`{"error": ...}`, `{"status": "unhealthy", ...}`, `{"status": "unknown", ...}`, `{"success": false, ...}`), while `run_harness_cli`, `run_generate_cli`, `run_receive_cli`, `run_fault_injection_cli`, `run_benchmark_cli`, and `run_long_duration_cli` ignore `--json` on errors and print plain text to `stderr`.
    - `execute_inspect` (lines 843–878) ignores `--effective` when querying a running instance via `--socket` or `--endpoint`.

13. **Overly broad `is_forbidden_action` substring filter and stubbed mutating actions (`crates/rer/src/management.rs`, `ManagementRequest::is_forbidden_action` lines 100–110, `set_log_level` lines 785–805, `trigger_test` lines 806–826).**
    - `is_forbidden_action` blocks any action containing `"sh"` or `"run"`, which would block legitimate future actions such as `"flush"`, `"refresh"`, or `"test_run"`.
    - `set_log_level` and `trigger_test` return `"ok"` without validating parameters or altering runtime state.

14. **Default Unix socket in `/tmp` without explicit permissions (`crates/rer/src/management.rs`, `DEFAULT_MANAGEMENT_SOCKET` line 23, `start_local_internal` lines 882–902).**
    - Binding `/tmp/relay_health.sock` via `UnixListener::bind` relies on process umask and places a management socket in a world-writable directory, allowing other local users to connect if umask is permissive.

### Low Severity

15. **Effective-config redaction is consistent for `auth_token`, but `SecretString` does not zeroize memory (`crates/rer/src/secret.rs`, `SecretString` lines 8–53; `crates/rer/src/config.rs`, `Config::to_effective` lines 2316–2359).**
    - **Verification result**: `Config::to_effective`, `to_effective_yaml`, and `to_effective_json` (used by `rer validate --effective` and `rer inspect --effective`) serialize `ManagementConfig::auth_token` through `SecretString::serialize` (`secret.rs` lines 45–53), consistently emitting `"[REDACTED]"`. Current management API responses do not return configuration or secret fields.
    - However, `SecretString` does not implement drop-time memory zeroization, and `ManagementServer::start_from_config` (`management.rs` lines 1153, 1166) clones secrets into plain `String`s.

16. **`Config::validate` does not check `version` against supported values (`crates/rer/src/config.rs`, lines 1670–1675).**
    - Only `!self.version.trim().is_empty()` is checked; arbitrary strings are accepted.

17. **Disabled `ManagementConfig` and UDS path length are not validated (`crates/rer/src/config.rs`, lines 1725–1738).**
    - Local Unix socket paths are not checked for control characters or `sun_path` length limits.

18. **Inconsistent socket/env-var precedence and `--json` defaults in CLI (`crates/rer/src/cli.rs`, `TestArgs` line 390, `HarnessArgs` line 490, `execute_status` lines 1047–1051, `execute_metrics` lines 1203–1207).**
    - `TestArgs` and `HarnessArgs` default `--json` to `true`, while all other subcommands default `--json` to `false`.
    - `execute_status` and `execute_metrics` evaluate `RER_MGMT_SOCKET`/`RER_HEALTH_SOCKET` before `args.socket`, so environment variables silently override an explicit `--socket` flag; `execute_health` ignores `RER_MGMT_SOCKET`, and `execute_inspect` ignores `RER_HEALTH_SOCKET`.

19. **Unchecked `.unwrap()` calls on serialization in CLI (`crates/rer/src/cli.rs`, lines 590, 611, 644, 672, 817, 836, 855, 1006, 1032, 1056, 1098, 1126, 1214, 1412, 1486, 1524, 1636, 1802).**
    - Serialization failures panic instead of returning `ExitCode::from(1)`.

20. **Unescaped `stream_id` in Prometheus exposition (`crates/rer/src/management.rs`, `generate_prometheus_text` lines 359–472).**
    - `s.stream_id` is formatted directly into `stream="{}"` without escaping quotes, backslashes, or newlines.

### Sources checked

- `https://cwe.mitre.org/data/definitions/319.html` — HTTP 200
- `https://cwe.mitre.org/data/definitions/208.html` — HTTP 200
- `https://docs.rs/zeroize/latest/zeroize/` — HTTP 200
- `https://docs.rs/subtle/latest/subtle/` — HTTP 200
- `https://github.com/rustls/rustls` — HTTP 200
- `https://github.com/rustls/rustls/blob/main/LICENSE-APACHE` — HTTP 200
- `https://github.com/dalek-cryptography/subtle` — HTTP 200

## Proposal

RER could address these findings in bounded, incremental steps:

1. **Smallest first step (no new dependencies):**
   - Fix `Config::validate` in `crates/rer/src/config.rs` to: (a) require `auth_token` and `tls` for all remote management endpoints (`is_remote_endpoint`), or explicitly document loopback rules and use `IpAddr::is_loopback()`; (b) validate `MetricsConfig::endpoint` and `MetricsConfig::path`; (c) finish or remove the dead `global_stream_ids` check; and (d) enforce upper bounds on `BufferConfig` and `max_preview_bytes`.
   - Fix `ManagementServer` in `crates/rer/src/management.rs` to bound `BufReader` line reads (e.g., `take(MAX_MGMT_LINE_BYTES)`) so management clients cannot OOM the data plane, change `ManagementRequest::auth_token` to `Option<SecretString>`, and align `inspect_config` / `is_forbidden_action` with an explicit allowlist.
   - Standardize CLI `--socket` vs. `RER_MGMT_SOCKET` precedence and JSON error reporting in `crates/rer/src/cli.rs`, and add `RER_AUTH_TOKEN` env fallback.

2. **Follow-up security hardening (requires owner approval for new dependencies):**
   - Integrate TLS on `ManagementServer::start_remote_internal` and `query_management_raw` using [`rustls`](https://github.com/rustls/rustls) (Apache-2.0 / MIT / ISC; Apache-2.0 verified at [LICENSE-APACHE](https://github.com/rustls/rustls/blob/main/LICENSE-APACHE)).
   - Add constant-time token comparison using [`subtle`](https://docs.rs/subtle/latest/subtle/) (licence not checked) and drop-time memory zeroization for `SecretString` in `crates/rer/src/secret.rs` using [`zeroize`](https://docs.rs/zeroize/latest/zeroize/) (licence not checked).

## Not claimed

- This proposal does **not** implement any code changes, add any dependencies, or modify any existing behavior.
- It does **not** claim that any configuration validation, TLS transport, authentication, constant-time comparison, or CLI exit-code fix has been tested or verified at runtime.
- It does **not** claim compatibility, performance, or security guarantees for any proposed crate (`rustls`, `subtle`, `zeroize`) or for any parts of RER outside `config.rs`, `cli.rs`, `management.rs`, and `secret.rs`.

## Open questions

1. Should loopback remote management endpoints (e.g., `127.0.0.1:9090`) require `auth_token` and `tls` just like non-loopback endpoints, or should `ManagementServer::start_from_config` allow unencrypted loopback with `auth_token` only?
2. Which TLS crate (`rustls` vs. another TLS backend) is approved under project dependency policy (`deny.toml`) for `ManagementServer::start_remote_internal` and `query_management_raw`?
3. Should `SecretString` zeroization (`zeroize`) and constant-time comparison (`subtle`) be added as dependencies, or implemented with minimal in-crate primitives?
4. Should `rer metrics` and `rer streams` return non-zero exit codes when the queried instance reports `healthy == false`, matching `rer health` and `rer status`?
5. Should `rer test` / `rer test harness` keep `--json` defaulting to `true` for backward compatibility, or align with all other subcommands (`false`)?
6. Should `DEFAULT_MANAGEMENT_SOCKET` move from `/tmp/relay_health.sock` to a runtime directory (e.g., `/run/rer/`) with restricted `0600` socket permissions?
