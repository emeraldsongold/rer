# RER-F-110: Code Review of Space and DTN Protocol Modules (CCSDS, BPv7, LTP)

## Summary

This proposal documents a static code review of RER's three passive space and Delay-Tolerant Networking (DTN) protocol inspection modules: `crates/rer/src/ccsds.rs` (CCSDS Space Packet Primary Header and per-APID sequence tracking), `crates/rer/src/bpv7.rs` (Bundle Protocol Version 7 primary block CBOR parser and CRC verifier), and `crates/rer/src/ltp.rs` (Licklider Transmission Protocol SDNV codec and segment header parser). The review evaluates integer overflow, recursion/nesting bounds, CBOR/SDNV parsing safety, specification conformance (SPEC §8, §14), and missing edge-case test coverage.

The review identified **3 High**, **7 Medium**, and **7 Low** severity findings. The most urgent issues are unchecked `usize` additions and `u64 as usize` truncations in `crates/rer/src/ltp.rs` (`parse_segment_internal`), an unchecked `cnt_usize * 2` multiplication in `crates/rer/src/bpv7.rs` (`CborCursor::skip_item`), and primary-block CRC verification exclusion of the closing CBOR break byte for indefinite-length primary blocks in `crates/rer/src/bpv7.rs` (`parse_primary_block` / `verify_primary_block_crc`). No code was modified in this task; this document proposes a small, incremental hardening and test-expansion plan for owner approval.

## Findings

### 1. `crates/rer/src/ccsds.rs` (CCSDS 133.0-B-2)

Per [CCSDS 133.0-B-2 (Space Packet Protocol)](https://ccsds.org/Pubs/133x0b2e2.pdf), the Space Packet Primary Header is a fixed 6-octet structure with a 14-bit Packet Sequence Count (modulo 16384) and an 11-bit APID.

- **Medium — Out-of-order packets pollute `recent_seen_set` and large gaps lock the tracker (`ApidSequenceTracker::record_sequence`, lines 281–370)**:
  - At line 309, `self.remember_seen(seq)` is called *before* checking whether `seq` is within the forward/rollover window (`dist_forward < half_modulus` at line 313, `dist_rollover < half_modulus` at line 344, where `half_modulus = 8192` at line 298). If `seq` is classified as `OutOfOrder` (lines 332–338, 361–368), it is still inserted into `recent_seen_queue` / `recent_seen_set` (lines 372–380), causing a subsequent legitimate packet with that sequence number to be misclassified as `Duplicate`.
  - Additionally, when a genuine gap of `>= 8192` packets occurs (or an exact half-modulus jump of `8192`), `last_sequence` is not updated in the `OutOfOrder` branches (lines 332–338, 361–368), locking `ApidSequenceTracker` into reporting `OutOfOrder` for all subsequent packets until `reset_apid` is called or the sequence wraps back into `[last + 1, last + 8191]`.
- **Medium — Unbounded per-APID tracker allocation (`CcsdsSequenceTracker::record_sequence`, lines 504–523; `ApidSequenceTracker::new`, lines 265–278)**:
  - When `allowed_apids` is `None`, `CcsdsSequenceTracker::trackers` (`HashMap<u16, ApidSequenceTracker>`, line 430) allocates a new `ApidSequenceTracker` for every distinct 11-bit APID observed (up to 2,048 APIDs). Each tracker pre-allocates `VecDeque::with_capacity(1024)` and `HashSet::with_capacity(1024)` (lines 275–276) and grows up to 2,048 entries (`remember_seen`, line 373), allowing untrusted traffic to trigger tens of megabytes of state allocation without a configurable tracker cap.
- **Low — Idle packet sequence flags and out-of-range field masking (`parse_ccsds_primary_header_relaxed`, lines 172–212; `CcsdsPrimaryHeader::to_bytes`, lines 104–123)**:
  - `parse_ccsds_primary_header_relaxed` does not check the [CCSDS 133.0-B-2](https://ccsds.org/Pubs/133x0b2e2.pdf) §4.1.3.3.2 rule that Idle Packets (`APID = 2047`) carry `sequence_flags == 3` (`11`).
  - `CcsdsPrimaryHeader::to_bytes` (lines 107–121) silently bit-masks `version`, `packet_type`, `apid`, `sequence_flags`, and `sequence_count` rather than rejecting out-of-range values in public fields.
- **Low — Unchecked `u64` counter accumulation (`ApidSequenceTracker::record_sequence`, lines 283, 303, 324, 333, 345, 355, 363; `CcsdsSequenceTracker::total_*`, lines 633–653)**:
  - Counters use unchecked `+=` and `.sum()`, which would wrap in release builds or panic in debug builds at `u64::MAX` (practically unreachable, but `saturating_add` / `saturating_sum` avoids overflow).

### 2. `crates/rer/src/bpv7.rs` (RFC 9171 / RFC 8949)

Per [RFC 9171 (Bundle Protocol Version 7)](https://www.rfc-editor.org/info/rfc9171/) and [RFC 8949 (CBOR)](https://www.rfc-editor.org/info/rfc8949/), BPv7 bundles use an indefinite-length CBOR array containing definite-length CBOR block arrays encoded using Core Deterministic Encoding.

- **High — Integer overflow in CBOR map skipping (`CborCursor::skip_item`, line 1198)**:
  - In `CborCursor::skip_item` (lines 1147–1217), major type 5 (CBOR map) executes `for _ in 0..cnt_usize * 2` (line 1198) where `cnt_usize` is converted from a 64-bit CBOR header integer (lines 1195–1197). A crafted CBOR map header with `cnt >= usize::MAX / 2 + 1` overflows `cnt_usize * 2`, panicking in debug builds (DoS) or wrapping to a small iteration count in release builds and corrupting `is_well_formed_cbor` (lines 1220–1227).
- **High — Indefinite-length primary block CRC slice excludes closing break byte (`parse_primary_block`, lines 781–792; `verify_primary_block_crc`, lines 930–951)**:
  - In `parse_primary_block`, `block_end_offset` is captured at line 781 immediately after reading the CRC byte string, *before* `cursor.read_break()?` at line 791 when `declared_block_items.is_none()`. Consequently, `block_slice` (line 782) omits the `0xFF` break byte of an indefinite-length primary block array, causing `verify_primary_block_crc` (lines 936–938) to compute the CRC over an incomplete CBOR item and fail verification against an indefinite-length block.
- **Medium — Non-canonical CBOR and indefinite-length inner structures accepted (`CborCursor::read_header`, lines 1043–1080; `parse_primary_block`, lines 720–755; `read_eid`, lines 849–901)**:
  - `CborCursor::read_header` accepts overlong integer encodings (e.g., encoding `7` with additional info `24..=27`), violating [RFC 9171](https://www.rfc-editor.org/info/rfc9171/) §4.1 / [RFC 8949](https://www.rfc-editor.org/info/rfc8949/) §4.2 deterministic encoding requirements.
  - `parse_primary_block` and `read_eid` accept indefinite-length CBOR arrays for the primary block, creation timestamp, and EIDs, whereas RFC 9171 §4.1–4.2 requires these inner structures to be definite-length arrays.
  - `is_well_formed_cbor` (lines 1220–1227) only validates the first CBOR item in `data` and ignores trailing malformed bytes, misclassifying payloads like `[0x01, 0xFF]` as `NotBpv7` instead of `MalformedCbor`.
- **Medium — `EndpointId` round-trip and `Other` scheme handling (`EndpointId::from_str`, lines 226–253; `read_eid`, lines 860–920; `encode_cbor_eid`, lines 1301–1334)**:
  - `read_eid` formats unknown schemes as `"scheme-{other}:{ssp}"` or `"scheme-{other}:unknown"`, and `encode_cbor_eid` (line 1331) encodes `eid.uri` verbatim as a CBOR text string, which does not round-trip non-text SSPs or `"scheme-N:"` prefixes.
  - `read_eid` passes `dtn:` text-string SSPs through `EndpointId::dtn(ssp)` (line 878), converting text `"none"` into `dtn:none` (whose CBOR encoding in RFC 9171 §4.2.5.1.1 is unsigned integer `0`, not text `"none"`).
- **Low — Missing >4 GiB branch in `encode_cbor_byte_string_header` (lines 1286–1299) and unchecked fragment invariants (`parse_primary_block`, lines 762–768)**:
  - `encode_cbor_byte_string_header` omits the `else` branch for `len > 0xFFFF_FFFF` (present in `encode_cbor_array_header` at lines 1259–1262), silently writing no header if `len > u32::MAX` on 64-bit targets.
  - `parse_primary_block` does not flag semantically contradictory `BUNDLE_IS_FRAGMENT | BUNDLE_MUST_NOT_BE_FRAGMENTED` combinations or `fragment_offset >= total_application_data_unit_length`.
  - Note on recursion bounds: `CborCursor::skip_item` enforces `depth > 32` (line 1148), bounding recursion depth to 33 frames; because every recursive step consumes at least 1 byte via `read_header`, iteration is bounded by `data.len()`.

### 3. `crates/rer/src/ltp.rs` (RFC 5326 / CCSDS 734.1-B-1)

Per [RFC 5326 (Licklider Transmission Protocol - Specification)](https://www.rfc-editor.org/info/rfc5326/) and [CCSDS 734.1-B-1 (Licklider Transmission Protocol for CCSDS)](https://ccsds.org/Pubs/734x1b1.pdf), LTP uses Self-Delimiting Numeric Values (SDNVs) for variable-length integer fields and a 4-bit extension count for header and trailer TLVs.

- **High — Integer overflow and 32-bit truncation in `parse_segment_internal` (lines 1044–1045, 1232–1233, 1263–1264)**:
  - At lines 1044 (header extensions), 1232 (data segment `length`), and 1263 (trailer extensions), `u64` SDNV lengths are cast via `as usize`, silently truncating values `>= 2^32` on 32-bit targets and bypassing length checks.
  - At lines 1045 (`cursor + ext_len_usize > data.len()`), 1233 (`cursor + decl_len_usize > data.len()`), and 1264 (`cursor + ext_len_usize > data.len()`), unchecked `usize` addition overflows when `ext_len_usize` or `decl_len_usize` is near `usize::MAX` (e.g., `u64::MAX` encoded as a 10-byte SDNV). In debug builds this panics immediately (DoS); in release builds it wraps below `data.len()`, passes the bounds check, and panics on the subsequent slice index (lines 1052, 1240, 1274).
- **Medium — Unbounded `claim_cnt` in Report Segments (`parse_segment_internal`, lines 1175–1201)**:
  - `claim_cnt` is decoded from an arbitrary 64-bit SDNV (line 1175) and iterated at line 1178 without an upper bound. While each iteration consumes at least 2 bytes (bounds-checked at lines 1179 and 1188), a large crafted buffer of `0x00` bytes yields `data.len() / 2` `ReceptionClaim` entries (16 bytes each), causing ~8x memory amplification.
- **Medium — Non-canonical SDNV acceptance and `parse_segment_header` trailer handling (`decode_sdnv`, lines 846–881; `parse_segment_internal`, lines 1230–1282)**:
  - `decode_sdnv` accepts non-minimal SDNVs with leading `0x80` bytes (e.g., `[0x80, 0x01]` for `1`) and classifies 10+ leading `0x80` bytes as `SdnvOverflow` (line 871) rather than non-canonical encoding.
  - When `require_full_payload == false` (`parse_segment_header`, line 918), if `client_data` is truncated, `parse_segment_internal` still attempts to parse `trailer_extensions` at `cursor` (lines 1247–1282) and propagates `decode_sdnv` errors (line 1260) even though lines 1249 and 1265 `break` on truncation.
- **Low — `SegmentType` undefined variants and `LtpSegmentHeader::to_bytes` consistency (`SegmentType`, lines 23–56; `to_bytes`, lines 498–557)**:
  - `SegmentType` exposes `GreenDataUndefined5`, `GreenDataUndefined6`, `ControlUndefined10`, and `ControlUndefined11` as public enum variants even though `SegmentType::from_u8` (lines 86–102) rejects them per RFC 5326 §3.1.2.
  - `LtpSegmentHeader::to_bytes` writes `self.header_extensions_count` / `self.trailer_extensions_count` (lines 510–512) and `self.length` (lines 525–527) rather than the actual `Vec` lengths, allowing callers to serialize inconsistent headers.
  - Report Segment bounds (`report_upper_bound >= report_lower_bound`, claim offsets within bounds) and Cancel reason code ranges (RFC 5326 §3.2.4) are not validated.

### 4. Missing Edge-Case Tests

- **`crates/rer/src/ccsds.rs`**:
  - Boundary `packet_data_length = 0` (7-octet minimum packet) and `packet_data_length = u16::MAX` (65,542 octets).
  - `parse_ccsds_primary_header_relaxed` with `validate_version = false` / `validate_length = false`, and `parse_and_validate_ccsds_packet` with `CcsdsConfig`.
  - Sequence wraparound boundaries: exact half-modulus jump (`dist_forward == 8192`, `dist_rollover == 8192`), `8191` vs `8193`, eviction from `recent_seen_queue` after 2,048 packets, and `OutOfOrder` interaction with `recent_seen_set`.
  - `CcsdsSequenceTracker::with_allowed_apids` and `apid_state` snapshots.
- **`crates/rer/src/bpv7.rs`**:
  - CBOR map overflow in `CborCursor::skip_item` (`cnt >= usize::MAX / 2 + 1`).
  - Recursion depth limit (`depth > 32`) in `skip_item`.
  - Indefinite-length primary block array with CRC-16 and CRC-32 verification.
  - Non-canonical (overlong) CBOR integers, invalid CRC byte-string lengths (e.g., 1, 3, 5 bytes), unsupported `CrcType` (`>= 3`), and unknown EID schemes with non-text SSPs.
  - Fragmented primary block malformed cases (`is_frag = true` with 8/9 items, `fragment_offset >= total_adu_length`).
- **`crates/rer/src/ltp.rs`**:
  - SDNV 64-bit boundaries: `u64::MAX` (10 bytes), 10-byte overflow, `> 10` bytes, and overlong `[0x80, 0x00]`.
  - Crafted `ext_len = u64::MAX` and data `length = u64::MAX` triggering the `usize` addition overflow in `parse_segment_internal`.
  - Untested segment types: Report Segment (type 8) with multiple/zero/large `claim_cnt`, Report-Ack (type 9), Cancel/Cancel-Ack (types 12–15), and segments with header/trailer `ExtensionTlv` entries.
  - `parse_segment_header` (`require_full_payload = false`) with truncated payload and truncated trailer extensions.

### Sources checked

- [CCSDS 133.0-B-2: Space Packet Protocol](https://ccsds.org/Pubs/133x0b2e2.pdf) — HTTP 200
- [RFC 9171: Bundle Protocol Version 7](https://www.rfc-editor.org/info/rfc9171/) — HTTP 200
- [RFC 8949: Concise Binary Object Representation (CBOR)](https://www.rfc-editor.org/info/rfc8949/) — HTTP 200
- [RFC 5326: Licklider Transmission Protocol - Specification](https://www.rfc-editor.org/info/rfc5326/) — HTTP 200
- [CCSDS 734.1-B-1: Licklider Transmission Protocol (LTP) for CCSDS](https://ccsds.org/Pubs/734x1b1.pdf) — HTTP 200

## Proposal

RER should address the High and Medium safety and conformance findings in two small, bounded implementation increments without changing RER's passive-inspection scope (SPEC §14):

1. **Smallest first step — Arithmetic safety and edge-case tests in `crates/rer/src/ltp.rs` and `crates/rer/src/bpv7.rs`**:
   - Replace `as usize` casts and unchecked `cursor + len` additions in `crates/rer/src/ltp.rs` (`parse_segment_internal`, lines 1044–1045, 1232–1233, 1263–1264) with `usize::try_from(...)` and `cursor.checked_add(...)` returning `LtpParseError::Truncated` or `LtpParseError::Malformed`.
   - Replace `cnt_usize * 2` in `crates/rer/src/bpv7.rs` (`CborCursor::skip_item`, line 1198) with `cnt_usize.checked_mul(2)` returning `Bpv7ParseError::MalformedCbor`.
   - Fix `block_end_offset` in `crates/rer/src/bpv7.rs` (`parse_primary_block`, lines 781–792) so indefinite-length primary blocks include the closing `0xFF` break byte before `verify_primary_block_crc` is called (or reject indefinite-length inner primary blocks per RFC 9171 §4.1 if strict mode is chosen).
   - Add unit tests for all High-severity overflow/CRC cases and the missing segment/header edge cases listed in Findings §4.
2. **Follow-up step — Tracker bounds and configurable strictness (`crates/rer/src/ccsds.rs`, `crates/rer/src/config.rs`)**:
   - Fix `ApidSequenceTracker::record_sequence` in `crates/rer/src/ccsds.rs` so `OutOfOrder` packets do not insert into `recent_seen_set` before window classification, and define recovery behavior for gaps `>= 8192`.
   - Add an optional `max_tracked_apids` bound to `CcsdsSequenceTracker` (and `CcsdsConfig` in `crates/rer/src/config.rs` if exposed via config) and consider strict canonical CBOR/SDNV validation options.

## Not claimed

- This proposal does **not** claim runtime verification, fuzzing, or test execution; all findings are from static code inspection of the repository at commit `639a47fa`.
- This proposal does **not** claim full protocol conformance, interoperability, or compatibility with CCSDS 133.0-B-2, RFC 9171, or RFC 5326/CCSDS 734.1-B-1.
- This proposal does **not** claim performance characteristics, memory bounds under production traffic, or completeness of the findings beyond the four review areas requested.

## Open questions

1. **Indefinite-length inner CBOR structures in `crates/rer/src/bpv7.rs`**: Should `parse_primary_block` and `read_eid` strictly reject indefinite-length primary block, timestamp, and EID arrays per RFC 9171 §4.1 (and require canonical shortest-form CBOR integers), or continue accepting them in passive inspection mode (with `verify_primary_block_crc` updated to cover the closing `0xFF` break byte)?
2. **Large-gap recovery in `crates/rer/src/ccsds.rs`**: When `ApidSequenceTracker::record_sequence` observes a sequence jump `>= 8192` (half-modulus), should it remain `OutOfOrder` without advancing `last_sequence`, or advance/resynchronize after a configurable threshold?
3. **Resource caps in `crates/rer/src/ccsds.rs` and `crates/rer/src/ltp.rs`**: What default upper bounds should RER enforce for `CcsdsSequenceTracker` APID table size and `LtpSegmentHeader` `reception_claims` count (`claim_cnt`), and should those caps be configurable via `CcsdsConfig` / a new `LtpConfig` in `crates/rer/src/config.rs`?
