# RER-F-112: Code Review of Media, Radio, and Encrypted UDP Protocol Modules (SRT, RTP, AX.25, QUIC)

## Summary

This proposal documents a security and correctness code review of RER's four passive media, amateur-radio, and encrypted-UDP header inspection modules: `crates/rer/src/srt.rs`, `crates/rer/src/rtp.rs`, `crates/rer/src/ax25.rs`, and `crates/rer/src/quic.rs`, together with their filtering and redaction integration in `crates/rer/src/config.rs`, `crates/rer/src/relay.rs`, and `crates/rer/src/diagnostics.rs` (SPEC §8, §14).

Across the four modules, basic fixed-header bounds checks are generally present, but several **High** and **Medium** issues remain around extension/varint bounds and allocation limits, truncated Initial/Handshake handling, silent `u16` truncation on encode, QUIC filter interactions with Short Header (`1-RTT`) packets, and incomplete metadata redaction when packet previews or non-QUIC identifiers are emitted. In addition, `crates/rer/src/srt.rs` has minimal unit test coverage (two tests) and all four modules lack edge-case tests for malformed headers, short-header limits, and filtering rules.

## Findings

### 1. Bounds Checking and Parsing Limits

#### High

1. **Unbounded RTP header extension allocation and duplicate buffer cloning (`crates/rer/src/rtp.rs`)**
   - **Location**: `parse_rtp_header` (`crates/rer/src/rtp.rs:604-620`)
   - **Detail**: Per [RFC 3550 §5.3.1](https://www.rfc-editor.org/rfc/rfc3550), the 16-bit `length` field counts 32-bit words (`length_words * 4`, up to 262,140 bytes). `parse_rtp_header` computes `ext_data_len = length_words * 4` (`line 605`) with no configurable or protocol-profile cap, allocates `ext_bytes = data[offset..offset + ext_data_len].to_vec()` (`line 612`), and immediately clones it (`ext_bytes.clone()`, `line 616`) into both `RtpHeader::extension_data` and `RtpHeader::header_extension`, doubling per-packet heap allocation for large extensions.

2. **QUIC Initial packet truncated after SCID is accepted without `Token Length` varint (`crates/rer/src/quic.rs`)**
   - **Location**: `parse_long_header` (`crates/rer/src/quic.rs:427-441`)
   - **Detail**: Per [RFC 9000 §17.2.2](https://www.rfc-editor.org/rfc/rfc9000), an Initial packet always carries a `Token Length` varint immediately following SCID. `parse_long_header` guards the varint read with `if packet_type == QuicPacketType::Initial && after_scid < input.len()` (`line 427`). When `after_scid == input.len()`, the parser returns `Ok(QuicMetadata { token_len: None, ... })` instead of `QuicParseError::TruncatedHeader` or `TruncatedVarint`. It also does not parse the `Length` varint on Initial/0-RTT/Handshake packets ([RFC 9000 §17.2](https://www.rfc-editor.org/rfc/rfc9000)) or validate the 16-byte Retry Integrity Tag on Retry packets ([RFC 9000 §17.2.5](https://www.rfc-editor.org/rfc/rfc9000)).

#### Medium

3. **SRT handshake extension truncation silently ignored and unbounded (`crates/rer/src/srt.rs`)**
   - **Location**: `parse_handshake` (`crates/rer/src/srt.rs:1211-1234`), `parse_header` (`crates/rer/src/srt.rs:1335-1345`)
   - **Detail**: In `parse_handshake`, when `cursor + ext_len_bytes > payload_bytes.len()` (`line 1221`), the loop executes `break;` instead of returning `SrtParseError::Truncated` or `SrtParseError::InvalidHandshake`. There is no cap on extension block count or `SRT_CMD_SID` length (whereas [draft-sharabayko-srt-01 §3.2.1.3](https://datatracker.ietf.org/doc/html/draft-sharabayko-srt-01) specifies a 512-byte Stream ID limit). Furthermore, `parse_header` (`line 1336`) ignores `parse_handshake` errors (`if let Ok(hs) = parse_handshake(data)`), returning `Ok(SrtHeader)` with `handshake: None` on malformed handshake payloads.

4. **SRT 48..63-byte control packet ambiguity in `parse_handshake` (`crates/rer/src/srt.rs`)**
   - **Location**: `parse_handshake` (`crates/rer/src/srt.rs:1139-1154`)
   - **Detail**: If a 48..63-byte buffer begins with bit 7 set (`0x80`, indicating a Control packet header followed by a truncated `< 48`-byte handshake payload), `data.len() >= SRT_HANDSHAKE_MIN_LEN` (`line 1139`) is false, so control falls through to `else if data.len() >= SRT_HANDSHAKE_PAYLOAD_LEN` (`line 1146`), misinterpreting the 16-byte control header as the start of a raw handshake payload instead of returning `SrtParseError::Truncated`.

5. **Silent `u16` truncation and alignment loss on header encoding (`crates/rer/src/rtp.rs`, `crates/rer/src/srt.rs`)**
   - **Location**: `RtpHeaderExtension::length_words` (`crates/rer/src/rtp.rs:254`), `RtpHeader::to_bytes` (`crates/rer/src/rtp.rs:476, 482`), `encode_rtp_header` (`crates/rer/src/rtp.rs:726, 748`), `SrtHandshake::to_payload_bytes` (`crates/rer/src/srt.rs:711`)
   - **Detail**: `RtpHeader::to_bytes` and `encode_rtp_header` compute `(data.len() / 4) as u16` without checking 4-byte alignment or `u16::MAX` overflow, and `encode_rtp_header` masks `(csrc_list.len() & 0x0F) as u8` (`line 726`) while still serializing all elements of `csrc_list` (`lines 742-744`). Similarly, `SrtHandshake::to_payload_bytes` casts `(total_len / 4) as u16` (`line 711`) without enforcing the 512-byte Stream ID bound.

6. **RTP `evaluate_payload` / `evaluate_rtp_header` skip padding validation (`crates/rer/src/rtp.rs`)**
   - **Location**: `parse_rtp_packet` (`crates/rer/src/rtp.rs:664-674`), `evaluate_rtp_header` / `evaluate_payload` (`crates/rer/src/rtp.rs:691-704`)
   - **Detail**: `parse_rtp_packet` checks `pad_len == 0 || pad_len > (data.len() - header.payload_offset)` (`line 669`), but `evaluate_payload` and `evaluate_rtp_header` only invoke `parse_rtp_header`, so packets with `P=1` and invalid padding length are classified as `RtpParseStatus::Valid`.

7. **AX.25 modulo-128 control fields and duplicate payload allocation (`crates/rer/src/ax25.rs`)**
   - **Location**: `parse_ax25_frame` (`crates/rer/src/ax25.rs:599-632`)
   - **Detail**: `parse_ax25_frame` assumes a 1-octet control field (`line 599`) for all frames and does not account for [AX.25 v2.2](https://www.ax25.net/AX25.2.2-Jul%2098-2.pdf) modulo-128 2-octet I/S control fields, shifting `pid` and `payload_offset` by 1 byte when modulo-128 frames are inspected. It also clones `payload` into `info` (`line 632`) without a frame-size bound.

#### Low

8. **QUIC `VersionNegotiation` unbounded `supported_versions` vector and non-canonical varints (`crates/rer/src/quic.rs`)**
   - **Location**: `parse_quic_varint` (`crates/rer/src/quic.rs:220-242`), `parse_long_header` (`crates/rer/src/quic.rs:392-403`)
   - **Detail**: `parse_long_header` collects all 4-byte chunks into `supported_versions: Vec<u32>` (`lines 399-402`) without an upper bound on count. `parse_quic_varint` accepts non-canonical (overlong) encodings without reporting encoding length efficiency ([RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000)).

9. **SRT handshake extension constant collisions (`crates/rer/src/srt.rs`)**
   - **Location**: `SRT_CMD_HSREQ`, `SRT_CMD_HSRSP`, `SRT_CMD_KMREQ`, `SRT_CMD_KMRSP`, `SRT_CMD_SID` (`crates/rer/src/srt.rs:52-56`)
   - **Detail**: `SRT_CMD_HSREQ` and `SRT_CMD_HSRSP` are both defined as `0x0001`, and `SRT_CMD_KMREQ` and `SRT_CMD_KMRSP` are both defined as `0x0002` (in [draft-sharabayko-srt-01 §3.2.1.2](https://datatracker.ietf.org/doc/html/draft-sharabayko-srt-01), `HSREQ=1`, `HSRSP=2`, `KMREQ=3`, `KMRSP=4`, `SID=5`). Also `evaluate_payload` (`crates/rer/src/srt.rs:1450-1488`) does not validate non-handshake control packet payload lengths.

10. **RTP `RtpSessionSequenceTracker` unbounded SSRC map (`crates/rer/src/rtp.rs`)**
    - **Location**: `RtpSequenceTracker::new` (`crates/rer/src/rtp.rs:798-799`), `RtpSessionSequenceTracker` (`crates/rer/src/rtp.rs:1021-1041`)
    - **Detail**: Each new SSRC inserts a `RtpSequenceTracker` pre-allocating `VecDeque::with_capacity(2048)` and `HashSet::with_capacity(2048)` (`lines 798-799`) with no SSRC table cap or eviction policy.

11. **AX.25 `c_bit` / `repeated` aliasing (`crates/rer/src/ax25.rs`)**
    - **Location**: `parse_address_subfield` (`crates/rer/src/ax25.rs:506-507`)
    - **Detail**: Both `repeated` and `c_bit` are unconditionally set from `(ssid_byte & 0x80) != 0` on every address subfield, rather than distinguishing C-bit (destination/source) from H-bit (digipeaters) per [AX.25 v2.2 §2.2.13](https://www.ax25.net/AX25.2.2-Jul%2098-2.pdf).

### 2. Filtering Rules and Short-Header Limits

#### Medium

12. **QUIC `filter_connection_ids` and `filter_versions` drop Short Header (`1-RTT`) packets (`crates/rer/src/relay.rs`, `crates/rer/src/config.rs`, `crates/rer/src/quic.rs`)**
    - **Location**: `parse_short_header` (`crates/rer/src/quic.rs:457-498`), `QuicConfig` (`crates/rer/src/config.rs:811-853`), `process_quic_ingress` (`crates/rer/src/relay.rs:3005-3022`)
    - **Detail**:
      - When `QuicConfig::fixed_short_dcid_len` is `None` (default, `config.rs:845`), `parse_short_header` returns `destination_cid: None` and `header_len: 1` (`quic.rs:483`) without checking the minimum 1-RTT packet size needed for packet number + 16-byte header-protection sample ([RFC 9000 §5.4.2](https://www.rfc-editor.org/rfc/rfc9000)).
      - In `process_quic_ingress`, if `filter_connection_ids` is configured while `fixed_short_dcid_len` is `None`, `quic_cid_matches_allowlist(None, allowlist)` (`relay.rs:2971-2972`) returns `false` and drops every Short Header packet. `config.rs:2172-2224` does not warn or reject this combination.
      - Similarly, Short Header packets have `version: None` (`quic.rs:489`), so `filter_versions` (`relay.rs:3016`: `!metadata.version.is_some_and(...)`) drops all `1-RTT` data packets after the handshake.

### 3. Metadata Redaction

#### Medium

13. **QUIC `redact_connection_ids` bypassed when packet previews are enabled (`crates/rer/src/relay.rs`, `crates/rer/src/diagnostics.rs`)**
    - **Location**: `QuicInspection::redact_connection_ids` (`crates/rer/src/diagnostics.rs:2571-2581`), `DiagnosticEvent::redact_connection_ids` (`crates/rer/src/diagnostics.rs:4505-4518`), `attach_diag` (`crates/rer/src/relay.rs:3664-3678`)
    - **Detail**: While `DiagnosticEvent::redact_connection_ids` replaces `quic_dcid`, `quic_scid`, `quic_metadata` CIDs, and `quic_inspection` CIDs with `QUIC_REDACTED_CID` (`"[REDACTED]"`, `diagnostics.rs:2468`), `relay.rs:3673-3678` still attaches `hex_preview` and `ascii_preview` from the raw datagram, which exposes unredacted CID bytes in the same `DiagnosticEvent`.

#### Low

14. **No redaction controls for SRT `stream_id`/`peer_ip`, RTP `ssrc`/`csrc_list`/`extension_data`, or AX.25 callsigns (`crates/rer/src/srt.rs`, `crates/rer/src/rtp.rs`, `crates/rer/src/ax25.rs`, `crates/rer/src/diagnostics.rs`)**
    - **Location**: `SrtHandshake` (`crates/rer/src/srt.rs:640-644`), `RtpHeader` (`crates/rer/src/rtp.rs:278-289`), `Ax25Frame` (`crates/rer/src/ax25.rs:325-341`), `DiagnosticEvent::with_ax25_frame` (`crates/rer/src/diagnostics.rs:4035`)
    - **Detail**: Unlike `QuicConfig::redact_connection_ids`, SRT `stream_id` (often carrying access-control identifiers or tokens) and `peer_ip`, RTP `ssrc`/`csrc_list`/`extension_data`, and AX.25 callsigns have no redaction flags or helpers in diagnostics.

### 4. Missing Edge-Case Tests

- **Malformed headers**:
  - `crates/rer/src/srt.rs` (currently only 2 unit tests): truncated `< 16`-byte buffers, `parse_handshake` with 48..63-byte `0x80`-prefixed control packets, truncated `SRT_CMD_SID` extension (`ext_words` past end of buffer), non-UTF-8 `SRT_CMD_SID`, reserved `kk == 0b11` in `evaluate_payload`, and `parse_header` behavior on malformed handshake payloads.
  - `crates/rer/src/rtp.rs`: `X=1` with `< 4` bytes (`TruncatedExtensionHeader`), `length_words * 4` exceeding buffer (`TruncatedExtensionData`), `P=1` with `pad_len == 0` or `pad_len > remaining` (`TruncatedPadding`), `csrc_list.len() > 15` in `encode_rtp_header`, and non-4-byte-aligned extension data in `RtpHeader::to_bytes`.
  - `crates/rer/src/ax25.rs`: `dest_last == true` (`InvalidAddress`), `> 8` digipeaters without E-bit (`TooManyDigipeaters` on decode), non-trailing spaces and all-space callsigns (`InvalidCallsign`), and modulo-128 2-byte control frames.
  - `crates/rer/src/quic.rs`: Initial packet truncated immediately after SCID (`after_scid == input.len()`), Initial packet with truncated `Token Length` varint or `token_len` past buffer end, `VersionNegotiation` with trailing bytes not divisible by 4 (`InvalidVersionNegotiation`), and 4-byte/8-byte truncated varints.
- **Short-header limits**:
  - `crates/rer/src/quic.rs`: Short Header (`1-RTT`) with `fixed_short_dcid_len: Some(21)` (`InvalidCidLength`), `fixed_short_dcid_len: Some(8)` on `< 9`-byte buffer (`TruncatedHeader`), `fixed_short_dcid_len: Some(0)` on 1-byte buffer, and minimum-length behavior when `fixed_short_dcid_len` is `None`.
- **Filtering rules**:
  - `crates/rer/src/relay.rs` and `crates/rer/src/config.rs`: `QuicConfig` with `filter_connection_ids` and `fixed_short_dcid_len: None` on Short Header packets, `filter_versions` on Short Header packets, `filter_packet_types` for `"zero_rtt"`, `"version_negotiation"`, and `"short"`, and `redact_connection_ids: true` combined with stream packet previews (`hex_preview` / `ascii_preview`).

### Sources checked

- `https://datatracker.ietf.org/doc/html/draft-sharabayko-srt-01` — HTTP 200
- `https://www.rfc-editor.org/rfc/rfc3550` — HTTP 200
- `https://www.rfc-editor.org/rfc/rfc9000` — HTTP 200
- `https://www.rfc-editor.org/rfc/rfc9369` — HTTP 200
- `https://www.ax25.net/AX25.2.2-Jul%2098-2.pdf` — HTTP 200

## Proposal

RER should address these findings incrementally in bounded, test-backed changes without altering forwarded datagram bytes (SPEC §8, §14):

1. **Smallest first step (QUIC & SRT parser correctness + edge-case tests)**:
   - In `crates/rer/src/quic.rs` (`parse_long_header`), require `Token Length` varint presence on `QuicPacketType::Initial` even when `after_scid == input.len()`, and add a bounded `supported_versions` cap for `VersionNegotiation`.
   - In `crates/rer/src/srt.rs` (`parse_handshake`), reject 48..63-byte `0x80`-prefixed control packets as `SrtParseError::Truncated` and return `SrtParseError::Truncated` instead of `break` when an extension block overruns `payload_bytes`.
   - Add unit tests in `srt.rs`, `rtp.rs`, `ax25.rs`, and `quic.rs` covering all malformed-header and short-header-limit cases listed above.
2. **QUIC filtering & preview redaction alignment (`crates/rer/src/config.rs`, `crates/rer/src/relay.rs`)**:
   - Validate or explicitly document in `config.rs` when `filter_connection_ids` is set without `fixed_short_dcid_len`, and clarify/handle `filter_versions` behavior on versionless `1-RTT` Short Headers.
   - Ensure `redact_connection_ids: true` suppresses or masks CID bytes in `hex_preview`/`ascii_preview` on QUIC `DiagnosticEvent`s.
3. **Extension/allocation bounds and encoding validation (`crates/rer/src/rtp.rs`, `crates/rer/src/srt.rs`)**:
   - Bound `RtpHeaderExtension` size and eliminate the duplicate `extension_data` clone if feasible; validate `csrc_list.len() <= 15` and 4-byte extension alignment on encode.
   - Fix `SRT_CMD_HSRSP`/`SRT_CMD_KMREQ`/`SRT_CMD_KMRSP`/`SRT_CMD_SID` constants in `crates/rer/src/srt.rs` against `draft-sharabayko-srt-01`.

## Not claimed

- This proposal does **not** claim implementation, compilation, or runtime verification of any fix; no source code or tests were modified.
- It does **not** claim full protocol conformance or stateful engine support for SRT, RTP/RTCP, AX.25 connected-mode, or QUIC/TLS 1.3 (SPEC §14).
- It does **not** claim performance benchmarks or memory-usage guarantees for any proposed bound or refactor.

## Open questions

1. **QUIC `filter_versions` and `filter_connection_ids` on Short Headers**: Should `filter_versions` pass Short Header (`1-RTT`) packets by default (since they carry no version field), or should a separate `allow_short_headers` / `filter_packet_types` rule be required? Should `config.rs` reject `filter_connection_ids` when `fixed_short_dcid_len` is `None`?
2. **QUIC `redact_connection_ids` vs. packet previews**: When `redact_connection_ids: true` is set on a stream that also enables `hex_preview` or `ascii_preview`, should previews be suppressed for QUIC packets or have CID byte ranges masked?
3. **SRT `stream_id` redaction and constant fixes**: Should `SrtHandshake::stream_id` have an opt-in redaction flag (similar to `QuicConfig::redact_connection_ids`), and should `SRT_CMD_SID` (`0x0003` vs `0x0005` in `draft-sharabayko-srt-01`) be updated if any existing tests or fixtures depend on `0x0003`?
4. **RTP extension size cap**: What maximum `length_words` (or byte limit) should `parse_rtp_header` enforce by default for `RtpHeaderExtension`?
