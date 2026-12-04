# RER-F-107: Code Review of Core Relay Engine, Framing, Signals, and Health Modules

## Summary

This proposal documents a static code review of RER's core data-plane and lifecycle modules: `crates/rer/src/relay.rs`, `crates/rer/src/framing.rs`, `crates/rer/src/signals.rs`, and `crates/rer/src/health.rs` (checked at commit `ece89a1be4bd4628da41e52684975aaf1f8f77ca`). The review targets concurrency bugs, unbounded allocations, panic paths, dead or duplicated code, and unit/integration test gaps for error-handling and backpressure paths against SPEC §5, §6, and §17.

Key findings include two High-severity concurrency/resource issues in `crates/rer/src/relay.rs`—unbounded accumulation of client `JoinHandle`s in TCP `Listen` mode and a 50 ms blocking `peek()` on every TCP destination write—alongside `Mutex::lock().unwrap()` panic propagation across threads, unpropagated receiver-thread death in `RelayHealthHandle`, an unbounded `read_line` in `crates/rer/src/health.rs`, and zero unit tests in `crates/rer/src/signals.rs` and `crates/rer/src/health.rs`. No code is changed by this proposal; a minimal, incremental remediation sequence is proposed for owner review.

## Findings

All findings below are classified by severity (**High**, **Medium**, **Low**) and cite exact file paths, symbol names, and line numbers.

### 1. Concurrency Bugs

1. **[High] Unbounded thread and `JoinHandle` accumulation in TCP `Listen` mode**
   - **Location**: `crates/rer/src/relay.rs` — `StreamRunner::start_with_buffer` (`client_threads` at lines 3903, 4528, 4555–4557; `thread::spawn` at line 3938).
   - **Detail**: In `ConnectionMode::Listen`, the accept loop spawns a new OS thread per accepted TCP connection and pushes its `JoinHandle` into `client_threads: Vec<JoinHandle<()>>` (line 4528). Finished handles are never joined or pruned until `recv_shutdown` becomes `true` (lines 4555–4557). Under repeated client connects/disconnects or a connection flood, `client_threads` and kernel thread-exit metadata grow without bound, violating SPEC §5 ("No unbounded queues or silent loss under resource exhaustion") and SPEC §17 ("Bound memory, queues...").

2. **[High] 50 ms blocking `TcpStream::peek` on every TCP destination write**
   - **Location**: `crates/rer/src/relay.rs` — `TcpDestinationConnection::try_connect` (line 684) and `TcpDestinationConnection::send` (lines 726–741).
   - **Detail**: `try_connect` sets `set_read_timeout(Some(Duration::from_millis(50)))` (line 684). Before every write, `send` calls `s.peek(&mut buf)` (line 728). When a unidirectional TCP destination sends no bytes back, `peek` blocks for the full 50 ms read timeout on every packet before falling into `_ => {}` (line 739), capping TCP egress throughput at ~20 packets/s per destination and stalling the forwarder thread (including any fan-out siblings on the same stream).

3. **[Medium] Receiver-thread death is invisible to `RelayHealthHandle`**
   - **Location**: `crates/rer/src/relay.rs` — `StreamRunner::is_healthy` (lines 5703–5707), `RelayHealthHandle::is_healthy` (lines 5870–5880), `RelayHealthHandle::stream_health_snapshots` (lines 5890–5904), and forwarder exit at line 5651; `crates/rer/src/health.rs` — `generate_health_report` (lines 90–127).
   - **Detail**: `StreamRunner::is_healthy` checks `self.threads.iter().all(|t| !t.is_finished())` (line 5706), using [`std::thread::JoinHandle::is_finished`](https://doc.rust-lang.org/std/thread/struct.JoinHandle.html). However, `RelayHealthHandle` only inspects `r.is_active` and `r.shutdown_flag` (lines 5878, 5896), and `is_active` is only cleared when the *forwarder* thread exits (line 5651). If a receiver thread panics or exits early, `generate_health_report` continues reporting `STATUS_HEALTHY` (`"healthy"`).

4. **[Medium] Non-atomic multi-field `StreamStats::snapshot` and 250 ms polling loop**
   - **Location**: `crates/rer/src/relay.rs` — `StreamStats::snapshot` (lines 556–572), `RelayHealthHandle::stream_stats` (lines 5914–5940), and `Relay::stream_stats` (lines 6188–6214).
   - **Detail**: `StreamStats::snapshot` loads 13 `AtomicU64` fields independently, which can observe torn intermediate states between receiver and forwarder threads (and mixes `Ordering::Relaxed` writers with `Ordering::SeqCst` readers). `stream_stats` compensates with a `for _ in 0..50 { sleep(5ms); ... }` loop (up to 250 ms per stream), blocking callers such as `logical_interface_stats` and management queries whenever packets are in-flight.

5. **[Medium] `StreamRunner::stop` does not wake `condvar`; busy-sleep polling in TCP accept/reconnect**
   - **Location**: `crates/rer/src/relay.rs` — `StreamRunner::stop` (lines 5710–5715), forwarder wait loop (lines 5309–5326), TCP accept `WouldBlock` sleep (lines 4530–4535), and `held_datagram` backoff sleep (lines 5291–5303).
   - **Detail**: `StreamRunner::stop` sets `shutdown_flag` without calling `condvar.notify_all()`, leaving the forwarder asleep in `wait_timeout(q, 100ms)` (line 5317) for up to 100 ms per stream. Nonblocking `accept()` polls every 10 ms (line 4531).

6. **[Low] `libc::signal` used instead of `sigaction` and mixed atomic orderings**
   - **Location**: `crates/rer/src/signals.rs` — `is_shutdown_requested` (lines 7–9), `request_shutdown` (lines 12–14), `register_signal_handlers` (lines 25–48).
   - **Detail**: `register_signal_handlers` calls `libc::signal` (lines 31, 38) rather than `sigaction`. Per [`signal(2)`](https://man7.org/linux/man-pages/man2/signal.2.html), `signal()` has non-portable disposition/restart behavior across Unix platforms and `sigaction(2)` is preferred. In addition, `is_shutdown_requested` uses `Ordering::Relaxed` (line 8) while `request_shutdown` and `handle_signal` use `Ordering::SeqCst` (lines 13, 27), and [`signal-safety(7)`](https://man7.org/linux/man-pages/man7/signal-safety.7.html) requires async-signal-safe operations in handlers.

### 2. Unbounded Allocations

1. **[High] Unbounded `client_threads` vector in TCP `Listen` mode**
   - **Location**: `crates/rer/src/relay.rs` — `StreamRunner::start_with_buffer` (lines 3903, 4528).
   - **Detail**: See Concurrency Bug #1; each accepted TCP connection appends to `client_threads` with no cap or reaping until shutdown.

2. **[Medium] `BoundedQueue` bounds packet count only, not total queued bytes, and has no cap on `max_queue_size`**
   - **Location**: `crates/rer/src/relay.rs` — `BoundedQueue::new` (lines 474–485) and `DEFAULT_MAX_QUEUE_SIZE` / `DEFAULT_MAX_PACKET_SIZE` (lines 50–53).
   - **Detail**: `BoundedQueue` bounds `VecDeque` length by packet count, not byte volume (up to ~64 MiB per stream at defaults, or arbitrarily more if `max_packet_size` is raised). `VecDeque::with_capacity(capacity)` (line 481) eagerly allocates based on `max_queue_size` with no upper bound check.

3. **[Medium] Upfront full-frame allocation in framing readers and per-packet heap allocations**
   - **Location**: `crates/rer/src/framing.rs` — `read_frame` (line 119), `read_ccsds_frame` (line 164), `read_mavlink_frame` (lines 236, 280), `read_mqtt_frame` (line 390), `read_modbus_frame` (line 582), `read_dnp3_frame` (line 712), `read_kiss_frame` (line 462), `encode_frame` (line 39), `encode_kiss_frame` (line 428).
   - **Detail**: While all length-based readers validate `total_packet_length <= max_frame_size` before allocating, `vec![0u8; total_packet_length]` allocates the entire declared size before reading payload bytes; if `max_frame_size` is configured large, a peer sending only a header triggers upfront allocation. `read_kiss_frame` starts with `Vec::new()` (line 462) and reads 1 byte at a time, causing repeated reallocations up to `max_frame_size`.

4. **[Low] Unbounded `BufReader::read_line` in `health::query_health`**
   - **Location**: `crates/rer/src/health.rs` — `query_health` (lines 145–147).
   - **Detail**: `reader.read_line(&mut response_line)?` (line 147) reads until `\n` with no maximum byte limit. An untrusted or malfunctioning Unix socket peer (SPEC §17) sending data without a newline causes unbounded heap growth in `response_line`.

5. **[Low] Silent `usize` to `u32` truncation in `framing::encode_frame`**
   - **Location**: `crates/rer/src/framing.rs` — `encode_frame` (line 38).
   - **Detail**: `let len = payload.len() as u32;` silently truncates payloads larger than `u32::MAX` on 64-bit targets.

### 3. Panic Paths

1. **[High] `Mutex::lock().unwrap()` and `Condvar::wait_timeout(...).unwrap()` poison propagation**
   - **Location**: `crates/rer/src/relay.rs` — `process_ccsds_ingress` (lines 865, 945), `process_mavlink_ingress` (lines 1109, 1217), `process_rtp_ingress` (line 1461), `StreamRunner::start_with_buffer` (lines 3514, 3746, 4114, 4341, 4795, 5003, 5309, 5318), and `RelayHealthHandle::sequence_states` (lines 5815, 5819, 5827).
   - **Detail**: Per [`std::sync::Mutex`](https://doc.rust-lang.org/std/sync/struct.Mutex.html), a panic while holding a mutex poisons it, causing every subsequent `.lock().unwrap()` to panic. A single panic in a receiver or tracker thread will cascade into the forwarder thread and into `RelayHealthHandle::sequence_states` callers (management/health endpoints).

2. **[Medium] Unchecked `.unwrap()` on `Option` in hot paths**
   - **Location**: `crates/rer/src/relay.rs` — `TcpDestinationConnection::send` (`self.stream.as_mut().unwrap()` at line 750) and `process_rtp_ingress` (`header_opt.unwrap()` at line 1442).
   - **Detail**: Both rely on preceding control-flow invariants (lines 743–748 and line 1368); replacing them with `let Some(...) = ... else { ... }` removes latent panic paths if those invariants are refactored.

3. **[Low] `VecDeque::with_capacity` overflow panic and `unreachable!()`**
   - **Location**: `crates/rer/src/relay.rs` — `BoundedQueue::new` (line 481); `crates/rer/src/framing.rs` — `read_dnp3_frame` (line 665).
   - **Detail**: `VecDeque::with_capacity(capacity)` panics if `capacity` exceeds `isize::MAX` bytes (see [`std::vec::Vec`](https://doc.rust-lang.org/std/vec/struct.Vec.html) capacity rules). `read_dnp3_frame` uses `unreachable!()` for `sync_state` at line 665.

### 4. Dead Code and Redundant Paths

1. **[Low] `framing::write_frame` / `write_frame_with_mode` bypassed by `TcpDestinationConnection::send`**
   - **Location**: `crates/rer/src/framing.rs` — `write_frame` (lines 758–761) and `write_frame_with_mode` (lines 764–778); `crates/rer/src/relay.rs` — `TcpDestinationConnection::send` (lines 752–766).
   - **Detail**: `TcpDestinationConnection::send` duplicates the `FramingMode` write dispatch inline instead of calling `framing::write_frame_with_mode`, leaving `write_frame_with_mode` and `write_frame` unused in production relay code (exercised only in tests).

2. **[Low] `relay::forward_udp_datagram` unused by forwarder loop**
   - **Location**: `crates/rer/src/relay.rs` — `forward_udp_datagram` (lines 375–400) vs. forwarder loop (lines 5358–5419).
   - **Detail**: `forward_udp_datagram` is only called in a single unit test (`relay.rs:7771`), while the production forwarder duplicates multicast TTL/loopback setup and `send_to` inline.

3. **[Low] `signals::request_shutdown` and `signals::reset_shutdown` unused in crate; `query_health` discards write errors**
   - **Location**: `crates/rer/src/signals.rs` — `request_shutdown` (lines 12–14), `reset_shutdown` (lines 17–19); `crates/rer/src/health.rs` — `query_health` (lines 142–143).
   - **Detail**: `request_shutdown` and `reset_shutdown` have no callers in `crates/`. In `health::query_health`, `let _ = writeln!(stream, "{req}");` and `let _ = stream.flush();` silently ignore write/flush failures, masking the root I/O error behind a subsequent `read_line` EOF/JSON error.

### 5. Unit and Integration Test Gaps (Error-Handling & Backpressure)

- **`crates/rer/src/signals.rs` (0 unit tests)**: No tests cover `request_shutdown`, `reset_shutdown`, `is_shutdown_requested`, or `register_signal_handlers`.
- **`crates/rer/src/health.rs` (0 unit tests)**: `tests/docker_compose_tests.rs` exercises `HealthServer::start` and `query_health` only for `STATUS_HEALTHY`. No tests cover `generate_health_report` returning `STATUS_UNHEALTHY` or `STATUS_SHUTTING_DOWN`, nor `query_health` error paths (connection refused, timeout, malformed JSON, write failure, or unterminated response).
- **`crates/rer/src/framing.rs` (46 unit tests)**: No tests cover `read_exact_interruptible` (lines 51–92) for `WouldBlock`/`TimedOut` at `pos == 0`, mid-frame `WouldBlock` followed by `shutdown = true` returning `TimedOut`, or `ErrorKind::Interrupted` (`EINTR`) retry; no tests cover `read_dnp3_frame` hitting `DNP3_MAX_SYNC_SEARCH_BYTES` (lines 668–675) or `shutdown` during sync scan.
- **`crates/rer/src/relay.rs` (37 unit tests) & integration tests**:
  - `BoundedQueue::new` fallback when `max_queue_size == 0` (lines 475–479) is untested.
  - `TcpDestinationConnection::send` slow-reader `WouldBlock`/`TimedOut` backpressure, `peek()` EOF/reset detection, and exponential-backoff reconnect are not unit-tested directly.
  - Live slow-reader backpressure integration tests (`tests/tcp_relay_tests.rs:558`) only exercise `DropPolicy::DropOldest`; `DropPolicy::Reject` and `DropPolicy::DropNewest` under live TCP backpressure, multi-destination fan-out with one failing TCP destination (`held_datagram` at lines 5635–5640 is skipped when `dest_specs.len() > 1`), TCP `Listen` mode under repeated client disconnects, and `RelayHealthHandle::is_healthy` when a receiver thread exits early are all untested.

### Sources checked

- `https://doc.rust-lang.org/std/sync/struct.Mutex.html` — HTTP 200
- `https://doc.rust-lang.org/std/vec/struct.Vec.html` — HTTP 200
- `https://doc.rust-lang.org/std/thread/struct.JoinHandle.html` — HTTP 200
- `https://man7.org/linux/man-pages/man2/signal.2.html` — HTTP 200
- `https://man7.org/linux/man-pages/man7/signal-safety.7.html` — HTTP 200

## Proposal

Address the findings incrementally in small, reviewable PRs rather than a single rewrite:

1. **Smallest first step (bounds & panic safety, low risk)**:
   - In `crates/rer/src/relay.rs`, prune finished handles from `client_threads` on each `accept()` iteration in `StreamRunner::start_with_buffer` and enforce a configurable `max_tcp_clients` cap (defaulting to a safe bound, e.g. 256) so TCP `Listen` mode cannot leak threads or `JoinHandle`s.
   - Replace `self.stream.as_mut().unwrap()` (line 750) and `header_opt.unwrap()` (line 1442) with explicit pattern matching, and add `condvar.notify_all()` to `StreamRunner::stop` (line 5711).
   - In `crates/rer/src/health.rs`, propagate `writeln!`/`flush` errors in `query_health` (lines 142–143) and bound `read_line` (line 147) via `BufRead::take`.
   - Add unit tests in `crates/rer/src/signals.rs`, `crates/rer/src/health.rs`, and `crates/rer/src/framing.rs` covering the identified error and shutdown paths.
2. **Follow-up step (TCP egress latency & health accuracy)**:
   - Remove the blocking 50 ms `peek()` in `TcpDestinationConnection::send` (or temporarily switch the socket to nonblocking for `peek()` / rely on `write_all` error handling), and add a shared `receiver_healthy: Arc<AtomicBool>` flag updated on receiver exit so `RelayHealthHandle::is_healthy` reflects receiver-thread failures.
   - Add live backpressure integration tests for `DropPolicy::Reject`, `DropPolicy::DropNewest`, and multi-destination TCP fan-out.
3. **Follow-up step (cleanup & signal hardening)**:
   - Deduplicate `TcpDestinationConnection::send` to use `framing::write_frame_with_mode`, consider `sigaction` in `crates/rer/src/signals.rs`, and add an upper bound on `max_queue_size` / queued bytes in `BoundedQueue`.

## Not claimed

- This proposal does not modify any source code, configuration, or tests; no build or test suite was executed.
- No runtime performance, throughput, latency, or memory-footprint numbers are claimed or benchmarked.
- No compatibility or behavioral guarantees are claimed for any proposed change until implemented and verified via `cargo test --all-features --locked`.
- Modules outside `relay.rs`, `framing.rs`, `signals.rs`, and `health.rs` (such as `management.rs`, `diagnostics.rs`, and protocol parsers) were not audited in this review.

## Open questions

1. **TCP `Listen` client limit**: Should `max_tcp_clients` be a per-stream YAML configuration option (with a documented default) or a compile-time constant, and should excess connections be rejected immediately after `accept()` or left in the OS listen backlog?
2. **`Mutex` poison policy**: Should `.lock().unwrap()` on `queue` and sequence trackers be replaced with `unwrap_or_else(|e| e.into_inner())` to recover, or should a poisoned lock mark the stream unhealthy and trigger an orderly `StreamRunner` stop?
3. **Byte-level queue bound**: Should `BoundedQueue` enforce a `max_queue_bytes` limit alongside `max_queue_size` (packet count), and if so, what default byte cap aligns with SPEC §5 and §17?
4. **Multi-destination TCP retry semantics**: When `dest_specs.len() > 1` includes a disconnected TCP destination, is dropping the datagram for that destination (current behavior, since `held_datagram` only retries for `is_single_tcp_dest`) intended, or should per-destination queues be considered?
5. **Signal handling**: Is `libc::signal` acceptable for the supported Linux/macOS targets, or should `crates/rer/src/signals.rs` migrate to `sigaction` (or `signal-hook` if a dependency is acceptable)?
