# RER-F-109: Code Review of Diagnostics, Capture, Replay, and Simulation Harness

## Summary

This proposal presents a targeted code review of RER's diagnostic event pipeline (`crates/rer/src/diagnostics.rs`), capture file parser (`crates/rer/src/capture.rs`), capture replay engine (`crates/rer/src/replay.rs`), and network simulation harness (`crates/rer/src/sim/`), evaluated against SPEC §8, §10, and §13.

The review identifies:
- **3 High-severity findings**: an unchecked slice-index panic in PCAPNG Section Header Block (SHB) parsing, unvalidated TCP `data_offset` in packet decoding, and unbounded in-memory buffering in `SimulatedChannel` and `TrafficReceiver`.
- **9 Medium-severity findings**: spin-wait/mutex contention and missing `Production` mode suppression in `DiagnosticBuffer::emit`, silent packet truncation at `MAX_PACKETS`, substring matching bypasses in `is_test_endpoint`, non-determinism and TOCTOU port races in `sim/`, and gaps in both `DiagnosticEvent` / `DiagnosticStage` schemas and `FaultType` / `TopologyConfig` scenarios.
- **4 Low-severity findings**: blocking `snapshot()`, hardcoded `SequenceTracker` window size, full-file capture buffering, and unused `LongDurationConfig::seed`.

The proposal outlines a minimal, incremental remediation plan starting with the High-severity capture-parser safety fixes.

## Findings

### 1. Diagnostics (`crates/rer/src/diagnostics.rs`)

- **[Medium] Spin-wait retry loop and `std::sync::Mutex` poisoning handling in `DiagnosticBuffer::emit`** (`crates/rer/src/diagnostics.rs:5170-5204`):
  `DiagnosticBuffer::emit` attempts `self.inner.try_lock()` up to 256 times with `std::hint::spin_loop()` before dropping the event and incrementing `dropped_count` (lines 5184-5195). While bounded, spinning 256 iterations on a forwarding thread when a reader holds `self.inner.lock()` (e.g., `DiagnosticBuffer::snapshot` at lines 5412-5416) introduces forwarding-path jitter. Furthermore, [`std::sync::Mutex`](https://doc.rust-lang.org/std/sync/struct.Mutex.html) poisoning is silently masked by `unwrap_or_default()` in `snapshot()` (line 5416) and `map_or(0, ...)` in `len()` and `capacity()` (lines 5107, 5119).
- **[Medium] `DiagnosticBuffer::emit` does not enforce `OperationalMode::Production` suppression** (`crates/rer/src/diagnostics.rs:5170-5204`):
  Although `DiagnosticTestState::should_emit_packet_events` (lines 4799-4804) and `DiagnosticBuffer::should_emit_packet_events` (lines 5071-5075) exist, `DiagnosticBuffer::emit` (lines 5173-5182) only checks `ts.current_mode() == OperationalMode::Test` to attach `correlation_id`. Any caller that invokes `emit()` without an external mode check can still fill the buffer or exhaust the `RateLimiter` in `Production` mode (SPEC §10).
- **[Medium] Diagnostic event schema gaps vs. SPEC §8** (`crates/rer/src/diagnostics.rs:28-83`, `2621-3126`):
  - `DiagnosticStage` (lines 28-83) covers lifecycle stages 2–6 (`Received`, `Accepted`, `RoutedOrQueued`, `SendAttempted`, `SendSucceeded`) plus `Dropped`, `Failure`, `HealthTransition`, and protocol inspections, but has no variants for SPEC §8 stage 1 (observed at host/capture point), stage 7 (independently observed by downstream relay/receiver), or stage 8 (acknowledged/processed by destination application).
  - `DiagnosticEvent` (lines 2621-3126) lacks top-level fields specified by SPEC §8 ("where applicable"): instance identifier, logical-interface identifier, distinct test-run identifier (separate from `correlation_id`), and capture/replay provenance status.
- **[Low] `DiagnosticBuffer::snapshot` blocks on `self.inner.lock()` and clones the entire deque** (`crates/rer/src/diagnostics.rs:5402-5419`):
  `snapshot()` acquires a blocking `Mutex` lock (lines 5406, 5414) and clones all stored `DiagnosticEvent`s. Additionally, `pending_end_event` from `DiagnosticTestState::take_pending_end_event` is pushed via `push_event_locked` (lines 5405-5408), subjecting the test-end health transition event to the `RateLimiter` where it can be dropped under load.
- **[Low] `SequenceTracker::remember_seen` hardcodes a 10,000-entry deduplication window** (`crates/rer/src/diagnostics.rs:5810-5818`):
  `recent_seen_queue` and `recent_seen_set` are bounded to `10_000` entries (line 5811), which bounds memory but is not configurable per stream.

### 2. Capture Parsing (`crates/rer/src/capture.rs`)

- **[High] Out-of-bounds slice panic in `parse_pcapng` Section Header Block (SHB) parsing** (`crates/rer/src/capture.rs:361-363`, `414-424`):
  In `parse_pcapng`, `is_shb` checks `buf.len() - offset < 16` (line 361) and `block_len < 12` (line 380). If a crafted PCAPNG file has an SHB with `block_len == 12` or `16`, `body = &buf[offset + 8..offset + block_len - 4]` (line 412) has length `0` or `4`. Subsequent indexing `read_u16(&body[4..6], is_big_endian)` and `read_u16(&body[6..8], is_big_endian)` (lines 416-417) will panic. Per [draft-ietf-opsawg-pcapng](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/), a valid SHB has a minimum total block length of 28 bytes (`body.len() >= 16`).
- **[High] Unvalidated TCP `data_offset` and malformed UDP length handling in `decode_packet`** (`crates/rer/src/capture.rs:709-768`, `820-868`):
  For both IPv4 TCP (line 742) and IPv6 TCP (line 847), `data_offset = ((tcp_bytes[12] >> 4) * 4) as usize` is not validated to be `>= 20`. A malformed packet with `data_offset < 20` causes `payload_start` to point inside the TCP header, silently leaking header bytes into `CapturedPacket.payload`. Similarly, for UDP (`udp_len < 8` at lines 715-719 and 825), malformed lengths fall back silently instead of returning `CaptureError::MalformedPacket`.
- **[Medium] Silent truncation at `MAX_PACKETS` in `parse_pcap` and `parse_pcapng`** (`crates/rer/src/capture.rs:338-340`, `498-500`, `523-525`):
  When `index >= MAX_PACKETS` (1,000,000), both parsers `break` and return `Ok(packets)` without signaling that the capture was truncated.
- **[Medium] Unbounded `interfaces` allocation and silent option truncation in `parse_pcapng`** (`crates/rer/src/capture.rs:436-457`):
  `parse_pcapng` does not bound `interfaces.len()`, allowing a crafted capture with many minimal Interface Description Blocks (IDBs) to allocate millions of `InterfaceInfo` entries up to `MAX_CAPTURE_FILE_SIZE` (128 MB). Truncated IDB options (line 446) also break silently rather than returning `CaptureError::MalformedBlock`.
- **[Low] Full-file in-memory ingestion and IPv6 extension header payload length** (`crates/rer/src/capture.rs:224-237`, `798-818`):
  `parse_capture_file` reads the entire file (up to `MAX_CAPTURE_FILE_SIZE` = 128 MB) into a `Vec<u8>` and returns `Vec<CapturedPacket>` rather than streaming records. In IPv6 decoding (lines 798-818), extension header length `(raw_bytes[curr_offset + 1] as usize + 1) * 8` (per [RFC 8200](https://datatracker.ietf.org/doc/rfc8200/)) safely advances by at least 8 bytes, but the IPv6 `Payload Length` field (`ip_bytes[4..6]`) is not used to bound transport payloads as `total_ip_len` is in IPv4 (line 686). Note also that `Simple Packet Block` (SPB, line 519) assigns `Duration::ZERO` timestamps per [draft-ietf-opsawg-pcapng](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/).

### 3. Capture Replay (`crates/rer/src/replay.rs`)

- **[Medium] `is_test_endpoint` substring `.sock` bypass** (`crates/rer/src/replay.rs:154-168`):
  Line 165 checks `ep.contains(".sock")`, which returns `true` for any production hostname containing `.sock` as a substring (e.g., `relay.socket-gw.example.com:5000`), bypassing the non-test destination refusal required by SPEC §12 and §17. Additionally, `is_test_endpoint` validates [RFC 5737](https://datatracker.ietf.org/doc/rfc5737/) / [RFC 6761](https://datatracker.ietf.org/doc/rfc6761/) syntax on the input string before `to_socket_addrs()` (line 430) rather than also validating resolved IP addresses.
- **[Low] Full-capture buffering and wall-clock pacing in `execute_replay_session`** (`crates/rer/src/replay.rs:370-408`, `483-501`, `537-558`):
  `execute_replay_session` loads all parsed packets into memory before filtering, and uses `Instant::now()` + `thread::sleep()` for pacing, which is subject to OS scheduler jitter. (`ReplayReport.errors` is properly bounded to 10 entries at lines 512 and 565.)

### 4. Simulation Harness (`crates/rer/src/sim/`)

- **[High] Unbounded buffering in `SimulatedChannel` and `TrafficReceiver`** (`crates/rer/src/sim/channel.rs:283`, `426`, `463`, `476`; `crates/rer/src/sim/receiver.rs:93-102`, `169-223`, `265-268`):
  - `SimulatedChannel::outage_buffer` (`channel.rs:283`, pushed at line 426) and `outage_udp_buf` in `forward_udp_loop` (`channel.rs:463`, pushed at line 476) have no capacity bound when `buffer_during_outage` is `true`.
  - `TrafficReceiver` stores every unique payload in `received_packets: Vec<StoredPacket>` (`receiver.rs:93`, `202`) and all sequence numbers in `seen_sequences`, `duplicates`, `reordered`, and `corrupted`, then concatenates all payloads in `report()` (lines 265-268) to compute `sha256_hex`. High-rate or long-duration tests can exhaust memory.
- **[Medium] Non-determinism, fixed sleeps, and TOCTOU port races in `sim/`** (`crates/rer/src/sim/channel.rs:470`, `500`; `crates/rer/src/sim/fault.rs:385`, `420-423`, `620-622`; `crates/rer/src/sim/harness.rs:148-161`, `276`; `crates/rer/src/sim/topology.rs:627-634`, `670-686`, `844`):
  - `SimulatedChannel::forward_udp_loop` (`channel.rs:470`, `500`) uses `Instant::now()` for outage windows and `thread::sleep` for delay/jitter, making live UDP proxy runs non-deterministic.
  - `TestController::run` (`topology.rs:627-634`) mixes `SystemTime::now()` into `test_id` generation when `test_id` is `None`.
  - `FaultInjectionRunner::run_disconnect` (`fault.rs:420-423`), `run_saturation` (`fault.rs:620-622`), `SimulationHarness::run` (`harness.rs:148-161`), and `TestController::run` (`topology.rs:670-686`) bind ephemeral ports, drop the sockets, and later re-bind them (TOCTOU race). Fixed `thread::sleep` calls (`harness.rs:276`, `topology.rs:844`, `fault.rs:385`) can flake under CI load.
- **[Medium] Full-stream payload accumulation in `TrafficGenerator`** (`crates/rer/src/sim/generator.rs:154-165`, `233`, `241`, `317`, `326`):
  `expected_stream_hash`, `run_udp`, and `run_tcp` buffer all emitted payloads in `all_payloads: Vec<u8>` instead of using an incremental SHA-256 hasher.
- **[Medium] Simulation fault scenario and topology gaps vs. SPEC §13** (`crates/rer/src/sim/fault.rs:26-43`; `crates/rer/src/sim/topology.rs:318-346`):
  - `FaultType` (`fault.rs:26-43`) defines 8 scenarios (`Loss`, `Delay`, `Jitter`, `Reorder`, `Disconnect`, `SlowReader`, `Saturation`, `Restart`) but omits: **packet duplication** (`duplicate_rate` exists in `ImpairmentConfig` but has no `FaultType` scenario), **unavailable destinations** (permanent failure vs. reconnect), **slow writers**, **fan-out / high stream counts** (`TopologyConfig` only models a linear `Vec<RelayHopConfig>` chain with one stream per relay), **partial mid-run multi-hop failures** (`simulate_unreachable` only prevents startup), and **payload corruption** injection.
  - `TopologyConfig` defines `capture_fixture` and `replay_config` (`topology.rs:340-345`), but `TestController::run` never reads them.
- **[Low] Unused `LongDurationConfig::seed`** (`crates/rer/src/sim/stability.rs:144`, `224`):
  `LongDurationRunner::run` ignores `config.seed` and sends a constant `vec![0xaa; config.packet_size]` payload.

### Sources checked

- [PCAP Now Generic (pcapng) Capture File Format (`draft-ietf-opsawg-pcapng`)](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/) — HTTP 200
- [PCAP Capture File Format (`draft-ietf-opsawg-pcap`)](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/) — HTTP 200
- [RFC 8200: Internet Protocol, Version 6 (IPv6) Specification](https://datatracker.ietf.org/doc/rfc8200/) — HTTP 200
- [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://datatracker.ietf.org/doc/rfc5737/) — HTTP 200
- [RFC 6761: Special-Use Domain Names](https://datatracker.ietf.org/doc/rfc6761/) — HTTP 200
- [Rust `std::sync::Mutex` documentation](https://doc.rust-lang.org/std/sync/struct.Mutex.html) — HTTP 200

## Proposal

1. **Smallest first step (High-severity capture parser safety)**:
   In `crates/rer/src/capture.rs`:
   - Enforce `body.len() >= 16` in `parse_pcapng` SHB handling (`capture.rs:414-424`) and return `CaptureError::MalformedBlock` when shorter.
   - Validate `data_offset >= 20` in `decode_packet` for IPv4/IPv6 TCP (`capture.rs:742`, `847`) and `udp_len >= 8` for UDP (`capture.rs:715`, `825`), returning `CaptureError::MalformedPacket` on invalid header lengths.
   - Add unit tests with truncated SHB blocks and `data_offset = 0` TCP packets.

2. **Bounded buffering in `sim/` and `replay.rs`**:
   - Add `max_outage_buffer: Option<usize>` to `ImpairmentConfig` (`crates/rer/src/sim/channel.rs:222-246`) and enforce it in `SimulatedChannel::apply` and `forward_udp_loop`.
   - Replace `all_payloads: Vec<u8>` in `TrafficGenerator` (`crates/rer/src/sim/generator.rs`) and `TrafficReceiver` (`crates/rer/src/sim/receiver.rs`) with incremental SHA-256 hashing and bounded/summary sequence tracking.
   - Tighten `is_test_endpoint` (`crates/rer/src/replay.rs:165`) to avoid substring `.contains(".sock")` matches on hostnames.

3. **Diagnostics and simulation schema/scenario alignment (SPEC §8, §10, §13)**:
   - Enforce `OperationalMode::Production` suppression inside `DiagnosticBuffer::emit` (`crates/rer/src/diagnostics.rs:5170`) or document and test a dedicated `emit_packet_event` gate.
   - Extend `DiagnosticStage` and `DiagnosticEvent` (`crates/rer/src/diagnostics.rs`) with `instance_id`, `logical_interface`, `test_run_id`, and stages 1/7/8 where applicable.
   - Add `FaultType::Duplicate`, `FaultType::SlowWriter`, `FaultType::UnavailableDestination`, and fan-out / capture-fixture support in `crates/rer/src/sim/fault.rs` and `crates/rer/src/sim/topology.rs`.

## Not claimed

- This proposal is a static code review only; no code was compiled, modified, or executed, and no runtime tests or benchmarks were run.
- No compatibility, throughput, latency, or memory-usage guarantees are claimed for any proposed change.
- No claim is made that all edge cases in other modules outside `diagnostics.rs`, `capture.rs`, `replay.rs`, and `sim/` were audited.

## Open questions

1. Should `parse_pcap` and `parse_pcapng` (`crates/rer/src/capture.rs`) return an explicit error (e.g., `CaptureError::TooManyPackets`) when `MAX_PACKETS` is reached, or return a summary flag indicating truncation?
2. For `DiagnosticBuffer::emit` (`crates/rer/src/diagnostics.rs`), should `OperationalMode::Production` filtering happen inside `emit()` (requiring an explicit `emit_health_or_failure()` bypass for significant failures per SPEC §10), or remain the caller's responsibility?
3. In `TrafficReceiver` (`crates/rer/src/sim/receiver.rs`), is it acceptable to replace full `received_packets` payload retention with incremental hashing and bounded `lost_sequences`/`duplicate_sequences` lists?
4. Which missing SPEC §13 fault scenarios (`Duplicate`, `SlowWriter`, `UnavailableDestination`, fan-out, mid-run partial hop failure) should be prioritized for the next implementation increment?
