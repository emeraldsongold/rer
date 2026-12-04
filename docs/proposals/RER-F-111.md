# RER-F-111: Code Review of Telemetry and Industrial Protocol Modules (MAVLink, Modbus, DNP3, MQTT)

## Summary

This proposal documents a static code review of RER's four telemetry and industrial protocol inspection modules—`crates/rer/src/mavlink.rs`, `crates/rer/src/modbus.rs`, `crates/rer/src/dnp3.rs`, and `crates/rer/src/mqtt.rs`—along with their stream-framing entry points in `crates/rer/src/framing.rs`, evaluated against SPEC §8 (Packet inspection and diagnostic truthfulness) and SPEC §14 (specialized protocol modularity and conformance). Across the four modules, bounds checking on fixed headers and length fields is generally sound, but two **High**-severity issues were identified: `parse_modbus_frame` in `crates/rer/src/modbus.rs` misclassifies truncated Modbus TCP headers whose first byte has bit 7 set (`transaction_id >= 0x8000`) as bare PDU exception frames, and `encode_dnp3_frame` in `crates/rer/src/dnp3.rs` panics via `assert!` when `user_data.len() > 250`. Additional **Medium** and **Low** findings cover missing CRC validation in MAVLink and DNP3 stream framing, unvalidated oversized blocks in `parse_user_data_block`, non-minimal MQTT variable-byte integer acceptance, and gaps in edge-case test coverage for truncated frames, oversized lengths, and invalid headers.

## Findings

### MAVLink (`crates/rer/src/mavlink.rs` and `crates/rer/src/framing.rs`)

- **Medium — No CRC-16/MCRF4XX validation or unvalidated-CRC indicator**: `parse_mavlink_header` (`crates/rer/src/mavlink.rs:558-632`) and `evaluate_mavlink_header` (`crates/rer/src/mavlink.rs:639-662`) account for the 2-octet checksum in `MAVLINK_V1_OVERHEAD` (`crates/rer/src/mavlink.rs:30`) and `MAVLINK_V2_OVERHEAD_UNSIGNED` / `MAVLINK_V2_OVERHEAD_SIGNED` (`crates/rer/src/mavlink.rs:34-38`), but never verify the checksum bytes. Per the [MAVLink Serialization Guide](https://mavlink.io/en/guide/serialization.html), MAVLink CRC-16/MCRF4XX includes a message-specific `CRC_EXTRA` seed derived from XML message definitions, which a header-only parser does not possess; however, `MavlinkParseStatus::Valid` (`crates/rer/src/mavlink.rs:207`) and `evaluate_payload` (`crates/rer/src/mavlink.rs:666-668`) report `Valid` without distinguishing header-syntax validity from checksum verification (SPEC §8).
- **Medium — No stream resynchronization on invalid magic byte**: `read_mavlink_frame` (`crates/rer/src/framing.rs:200-302`) reads a single byte at `crates/rer/src/framing.rs:205-211` and immediately returns `io::ErrorKind::InvalidData` at `crates/rer/src/framing.rs:294-300` if it is neither `MAVLINK_STX_V1` (`0xFE`) nor `MAVLINK_STX_V2` (`0xFD`), with no bounded scan to resynchronize on a noisy stream.
- **Low — Unknown incompatibility flags ignored during stream framing**: `MavlinkHeader::warning` (`crates/rer/src/mavlink.rs:443-451`) flags unknown MAVLink 2 incompatibility bits, whereas `read_mavlink_frame` (`crates/rer/src/framing.rs:260-268`) only inspects `MAVLINK_IFLAG_SIGNED` (`0x01`) and does not surface a warning or error if future incompatibility bits alter framing.
- **Bounds checking & panic safety**: `parse_mavlink_header` (`crates/rer/src/mavlink.rs:558-632`) and `MavlinkSourceSequenceTracker::record_sequence` (`crates/rer/src/mavlink.rs:734-822`) guard all slice accesses with `is_empty()` / `len() < ...` checks and perform widening conversions (`usize::from`, `u32::from`) before arithmetic; no panicking `unwrap()`, `expect()`, or unchecked indexing was found in non-test code.

### Modbus (`crates/rer/src/modbus.rs` and `crates/rer/src/framing.rs`)

- **High — Truncated MBAP headers with `transaction_id >= 0x8000` misclassified as bare PDU exception frames**: In `parse_modbus_frame` (`crates/rer/src/modbus.rs:589-622`), when `raw.len() < MBAP_HEADER_LEN` (7 octets), lines 593–620 check `if raw.len() >= 2 && (raw[0] & 0x80) != 0` and return `Ok(ModbusFrame { ... })` with synthesized zeroed MBAP fields (`transaction_id: 0`, `protocol_id: 0`, `unit_id: 0`). Any truncated Modbus TCP frame of 2 to 6 bytes whose transaction ID high byte has bit 7 set is silently accepted as a valid exception frame instead of returning `Err(ModbusParseError::TruncatedHeader)`.
- **Low — `encode_modbus_frame` does not validate PDU length**: `encode_modbus_frame` (`crates/rer/src/modbus.rs:704-719`) casts `(1 + 1 + pdu_data.len()) as u16` at line 710 without checking that `pdu_data.len() <= 252` (the [Modbus](https://en.wikipedia.org/wiki/Modbus) TCP ADU limit of 260 bytes: 7-octet MBAP header + 253-octet PDU, registered on TCP port 502 per [IANA Service Name and Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=modbus)). Oversized inputs produce invalid MBAP lengths (`> 254`) or wrap `u16`.
- **Low — `parse_mbap_header` on exact 7-octet input and `parse_mbap_header_with_fc` exception fields**: `parse_mbap_header` (`crates/rer/src/modbus.rs:551`) defaults `function_code` to `0` when `raw.len() == 7`, and `parse_mbap_header_with_fc` (`crates/rer/src/modbus.rs:573-581`) updates `function_code` and `is_exception` without populating `exception_code` or `exception`.
- **CRC & resynchronization**: Modbus TCP (MBAP) has no link-layer CRC (relying on TCP), and `read_modbus_frame` (`crates/rer/src/framing.rs:545-594`) rejects non-zero `protocol_id` or out-of-range `length` (`!(2..=254)`) before allocating `vec![0u8; total_frame_length]`. No panic-inducing paths were found in `modbus.rs` or `read_modbus_frame`.

### DNP3 (`crates/rer/src/dnp3.rs` and `crates/rer/src/framing.rs`)

- **High — `encode_dnp3_frame` panics on oversized user data**: `encode_dnp3_frame` (`crates/rer/src/dnp3.rs:983-1005`) executes `assert!(user_data.len() <= 250, "DNP3 user data cannot exceed 250 octets")` at lines 984–987 instead of returning a `Result`, causing a panic if called with more than 250 octets.
- **Medium — `parse_user_data_block` skips CRC on oversized blocks and never errors on CRC mismatch**: In `parse_user_data_block` (`crates/rer/src/dnp3.rs:767-795`), lines 772–783 only check the trailing 2-octet CRC when `block.len() > 2 && block.len() <= 18`. For `block.len() <= 2` or `block.len() > 18`, it returns `Ok(...)` with `crc: None` and `crc_valid: true`. Even when `block.len()` is in `3..=18` and the CRC fails, it returns `Ok(...)` with `crc_valid: false` rather than `Err(Dnp3ParseError::BlockCrcFailure { .. })`.
- **Medium — `read_dnp3_frame` does not verify header CRC during sync scanning**: `read_dnp3_frame` (`crates/rer/src/framing.rs:622-728`) scans up to `max_frame_size.max(DNP3_MAX_SYNC_SEARCH_BYTES)` (4096 bytes) for `[0x05, 0x64]` (`crates/rer/src/framing.rs:632-676`) and trusts `header_rest[0]` (`length`) at lines 687–710 without verifying the 10-octet FT3 header CRC (`calculate_crc` over the first 8 octets). A false `[0x05, 0x64]` in stream noise can cause `read_dnp3_frame` to consume up to 292 bytes (the maximum [IEEE Std 1815-2012](https://standards.ieee.org/standard/1815-2012.html) / [DNP3](https://www.dnp.org/About/Overview-of-DNP3-Protocol) FT3 LPDU wire length) before returning a corrupted frame.
- **CRC & bounds checking**: `calculate_crc` (`crates/rer/src/dnp3.rs:102-109`) implements the IEEE 1815-2012 16-bit CRC (bit-reflected polynomial `0xA653` from `0x3D65`, initial `0x0000`, final inversion `!crc`). `parse_ft3_header` (`crates/rer/src/dnp3.rs:702-747`) and `parse_dnp3_frame` (`crates/rer/src/dnp3.rs:809-951`) properly bounds-check `DNP3_HEADER_LEN`, `DNP3_MIN_LENGTH`, and `total_wire_length` before slicing.

### MQTT (`crates/rer/src/mqtt.rs` and `crates/rer/src/framing.rs`)

- **Low — Non-minimal Variable Byte Integer encodings accepted**: `decode_variable_byte_integer` (`crates/rer/src/mqtt.rs:489-519`) decodes overlong encodings such as `[0x80, 0x00]` (encoding `0` in 2 bytes) without error, whereas [OASIS MQTT Version 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html) §1.5.5 (`[MQTT-1.5.5-1]`) and [OASIS MQTT Version 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html) §2.2.3 require the minimum number of bytes necessary.
- **Low — `read_mqtt_frame` does not validate fixed-header flags and `validate_flags` omits `PUBLISH` `DUP`/`QoS 0` rule**: `read_mqtt_frame` (`crates/rer/src/framing.rs:326-403`) rejects `packet_type == 0` and varint overflow (`> 4` octets) and checks `max_frame_size` before allocating, but does not call `validate_flags` (`crates/rer/src/mqtt.rs:587-612`). Separately, `validate_flags` (`crates/rer/src/mqtt.rs:596-601`) rejects `QoS == 3` on `PUBLISH` but does not flag `DUP == 1` when `QoS == 0` (forbidden in MQTT 3.1.1 §3.3.1.2 and MQTT 5.0 §3.3.1.2).
- **Bounds checking & panic safety**: All slice accesses and arithmetic in `decode_variable_byte_integer` (`crates/rer/src/mqtt.rs:489-519`), `encode_variable_byte_integer` (`crates/rer/src/mqtt.rs:538-566`), and `parse_mqtt_fixed_header_internal` (`crates/rer/src/mqtt.rs:636-682`) are bounds-checked (`checked_add` at line 666; `bytes_read > MQTT_MAX_VARINT_BYTES` before `multiplier *= 128`); no panicking paths exist.

### Missing Edge-Case Tests

| Module | Truncated frames | Oversized lengths | Invalid headers |
| --- | --- | --- | --- |
| `mavlink.rs` | `payload_length == 255` truncated by 1 byte; `evaluate_mavlink_header` on truncated buffers | `payload_length == 255` (max 263/267/280 wire bytes) | `compat_flags != 0`; `read_mavlink_frame` with non-magic leading noise |
| `modbus.rs` | `raw.len() < 7` (empty, 1–6 bytes, and 2–6 bytes with `raw[0] >= 0x80`); `TruncatedPayload` in `parse_modbus_frame`; `parse_modbus_pdu(&[])` | `parse_modbus_frame` with `length > 254`; `LengthExceedsMaximum` variant; `encode_modbus_frame` with `pdu_data.len() > 252` | `parse_mbap_header` on exact 7-octet slice (no FC byte); `parse_mbap_header_with_fc` exception code consistency |
| `dnp3.rs` | `TruncatedHeader` (`< 10` bytes); `TruncatedPayload` (`length > 5` with short buffer); `EmptyUserData` (`parse_user_data_block(&[])`) | `length == 255` (292 wire bytes); `encode_dnp3_frame` with `user_data.len() > 250`; `parse_user_data_block` with `block.len() > 18` | `InvalidSync` (non-`0x05 0x64`); `LengthOutOfRange` (`0..=4`); `BlockCrcFailure` (valid header CRC, bad block CRC) |
| `mqtt.rs` | 1-octet buffer `[0x30]` (missing remaining length); `parse_mqtt_fixed_header_prefix` on truncated varint | `remaining_length == 268_435_455` (`[0x30, 0xFF, 0xFF, 0xFF, 0x7F]`) on short buffer (no OOM); `read_mqtt_frame` exceeding `max_frame_size` | Non-zero flags on `CONNACK`/`PUBACK`/`PINGREQ`/`DISCONNECT`/`AUTH`; flags != `0b0010` on `PUBREL`/`SUBSCRIBE`/`UNSUBSCRIBE`; overlong varint `[0x80, 0x00]` |

### Sources checked

- `https://mavlink.io/en/guide/serialization.html` — HTTP 200
- `https://en.wikipedia.org/wiki/Modbus` — HTTP 200
- `https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=modbus` — HTTP 200
- `https://standards.ieee.org/standard/1815-2012.html` — HTTP 200
- `https://www.dnp.org/About/Overview-of-DNP3-Protocol` — HTTP 200
- `https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html` — HTTP 200
- `https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html` — HTTP 200

## Proposal

Address the findings incrementally without changing RER's passive-inspection scope (SPEC §14):

1. **Smallest first step (High-severity fixes + edge-case tests)**:
   - Remove or gate the bare-PDU fallback in `parse_modbus_frame` (`crates/rer/src/modbus.rs:590-621`) behind an explicit `parse_modbus_pdu` / `parse_modbus_exception_pdu` API so `parse_modbus_frame` always returns `Err(ModbusParseError::TruncatedHeader)` when `raw.len() < MBAP_HEADER_LEN`.
   - Add a fallible `try_encode_dnp3_frame(...) -> Result<Vec<u8>, Dnp3ParseError>` in `crates/rer/src/dnp3.rs` (or cap/return `LengthExceedsMaximum`) and deprecate the panicking `assert!` in `encode_dnp3_frame` (`crates/rer/src/dnp3.rs:984-987`).
   - Add the missing unit tests for truncated frames, oversized lengths, and invalid headers in `mavlink.rs`, `modbus.rs`, `dnp3.rs`, and `mqtt.rs`.
2. **Follow-up hardening (Medium/Low items)**:
   - Validate the 10-octet FT3 header CRC inside `read_dnp3_frame` (`crates/rer/src/framing.rs:678-693`) before reading `total_frame_length` bytes, and optionally continue scanning on false sync.
   - Make `parse_user_data_block` (`crates/rer/src/dnp3.rs:767-795`) return `Err(Dnp3ParseError::BlockCrcFailure { .. })` or `LengthExceedsMaximum` when block length or CRC is invalid.
   - Document in `MavlinkHeader` / `MavlinkParseStatus` (`crates/rer/src/mavlink.rs`) that `Valid` reflects header-syntax and length checks without CRC-16/MCRF4XX verification.
   - Decide whether `decode_variable_byte_integer` (`crates/rer/src/mqtt.rs:489-519`) should reject non-minimal encodings under strict mode.

## Not claimed

- This proposal does **not** claim runtime verification, compilation, or test execution; all findings are from static source inspection of the four protocol modules and `crates/rer/src/framing.rs`.
- This proposal does **not** claim full protocol conformance, interoperability, or performance for MAVLink, Modbus TCP, DNP3, or MQTT.
- This proposal does **not** establish whether downstream callers in `crates/rer` rely on `parse_modbus_frame` accepting bare 2-octet exception PDUs.

## Open questions

1. **Modbus bare-PDU fallback**: Do any callers or integration tests rely on `parse_modbus_frame` (`crates/rer/src/modbus.rs:590-621`) accepting 2-to-6-octet bare exception PDUs, or can `parse_modbus_frame` strictly require `MBAP_HEADER_LEN` (7 octets) while directing bare PDUs to `parse_modbus_pdu`?
2. **`encode_dnp3_frame` API compatibility**: Should `encode_dnp3_frame` (`crates/rer/src/dnp3.rs:983`) be changed to return `Result<Vec<u8>, Dnp3ParseError>` (breaking signature) or kept alongside a new `try_encode_dnp3_frame`?
3. **DNP3 framing CRC resynchronization**: Should `read_dnp3_frame` (`crates/rer/src/framing.rs:622-728`) discard false `[0x05, 0x64]` sync matches that fail the 10-octet header CRC and continue scanning, or immediately return `InvalidData`?
4. **MQTT strictness**: Should `decode_variable_byte_integer` (`crates/rer/src/mqtt.rs:489-519`) and `read_mqtt_frame` (`crates/rer/src/framing.rs:326-403`) reject overlong varints and invalid fixed-header flags by default, or only under a strict-validation mode?
