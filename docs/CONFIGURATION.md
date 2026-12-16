# RER Configuration Guide

This document describes the YAML configuration format, schema structure, field definitions, and validation rules for RER (RER Engineering Relay).

## 1. Overview

RER uses YAML for instance and network relay definitions. Every configuration is strictly validated before execution, rejecting unknown fields, duplicate identities, and conflicting parameters.

A formal JSON schema representing this structure is maintained at [`schema/rer-config.schema.json`](../schema/rer-config.schema.json).

## 2. Top-Level Structure

A configuration file specifies a format `version` and one or more relay `instances`:

```yaml
version: "1"
instances:
  - id: "relay-node-1"
    name: "Primary Gateway"
    mode: "production"
    management:
      enabled: true
      endpoint: "127.0.0.1:9090"
    streams:
      - id: "telem-in"
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
          mode: "listen"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
          mode: "connect"
```

### Top-Level Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `version` | string | Yes | Configuration version string (e.g. `"1"` or `"1.0"`). |
| `instances` | array | Yes* | List of RER relay instance objects. |
| `instance` | object | No* | Alternative single-instance definition (conflicts with `instances`). |

*Note: Exactly one of `instances` or `instance` must be specified. Defining both results in a conflicting settings error.*

## 3. Instance Configuration (`InstanceConfig`)

| Field | Type | Default | Description |
|---|---|---|---|
| `id` | string | (required) | Unique identifier for this instance across the configuration. |
| `name` | string | `null` | Optional human-readable name or description. |
| `mode` | string | `"production"` | Operational profile: `"production"`, `"debug"`, or `"test"`. |
| `test_mode` | object | `null` | Optional test mode configuration block (see Test Mode Configuration below). |
| `correlation_id` | string | `null` | Run correlation ID (also configurable inside `test_mode`). Required when `mode` is `"test"`. |
| `expiry_seconds` | integer | `300` (in test mode) | Maximum test run duration in seconds (1 to 86,400). |
| `max_events` | integer | `10000` (in test mode) | Maximum diagnostic events to emit before ending run (1 to 1,000,000). |
| `prior_mode` | string | `"production"` | Diagnostic mode to revert to after test run ends (`"production"` or `"debug"`). |
| `management` | object | `null` | Optional management plane settings. |
| `metrics` | object | `null` | Optional Prometheus/OpenMetrics metrics endpoint settings (see Section 8). |
| `streams` | array | `[]` | Forwarding streams configured on this instance. |
| `logical_interfaces` | array | `[]` | Directional stream pairs (command/telemetry). |
| `buffer` | object | `null` | Instance-level buffer queue bounding. |

### Operational Diagnostic Modes

RER supports three distinct operational diagnostic modes:

1. **Production Mode (`"production"`)**:
   - Quiet by default; no per-packet forwarding log output.
   - Retains a bounded ring buffer of recent diagnostic events for significant failures, queue drops, and health state transitions.
   - Default mode for production forwarding instances.

2. **Debug Mode (`"debug"`)**:
   - Emits detailed per-packet lifecycle events across forwarding stages: received, accepted, routed/queued, send-attempted, and send-succeeded.
   - Includes stream IDs, nanosecond-precision timestamps, endpoints, packet lengths, and sequence information.
   - Explains drops, rejection reasons, and destination errors.

3. **Test Mode (`"test"`)**:
   - Collects detailed diagnostic events for a bounded test run.
   - Every event recorded during the run carries the run's configured `correlation_id` across relay instances.
   - Strictly bounded in both duration (`expiry_seconds`, maximum 86,400 seconds / 24 hours) and event count (`max_events`, maximum 1,000,000 events).
   - When a bound is reached or duration expires, the run ends, emits an end-of-run event explaining why (`"duration_expired"` or `"event_limit_reached"`), and the instance automatically returns to its configured `prior_mode` (default `"production"`).
   - Changing modes dynamically at runtime is out of scope; test mode parameters are established via configuration.

#### Test Mode Configuration (`TestModeConfig`)

| Field | Type | Default | Bounds / Description |
|---|---|---|---|
| `correlation_id` | string | (required) | Non-empty correlation identifier stamped on all events in the test run. |
| `expiry_seconds` | integer | `300` | Run duration timeout in seconds (min: 1, max: 86,400 / 24 hours). |
| `max_events` | integer | `10000` | Maximum diagnostic events to record (min: 1, max: 1,000,000). |
| `prior_mode` | string | `"production"` | Diagnostic level to restore upon completion: `"production"` or `"debug"`. |

## 4. Management Plane (`ManagementConfig`)

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables management API listeners. |
| `endpoint` | string | (required) | Network address or Unix domain socket path. |
| `auth_token` | string | `null` | Optional authentication token. Never displayed in effective configuration output. |
| `tls` | object | `null` | Optional TLS certificate and key paths (`cert_file`, `key_file`). |

## 5. Forwarding Streams (`StreamConfig`)

Each stream specifies forwarding from a `source` to one or more destinations:

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | Yes | Unique stream identity within the instance. |
| `description` | string | No | Optional description of data flow. |
| `source` | object | Yes | Ingress endpoint (`EndpointConfig`). |
| `destination` | object | No* | Single egress endpoint. Conflicts with `destinations`. |
| `destinations` | array | No* | List of egress endpoints for fan-out. Conflicts with `destination`. |
| `buffer` | object | No | Stream-level buffer limits (`max_queue_size`, `max_packet_size`, `drop_policy`). |
| `sequence` | object | No | Optional generic sequence extraction and tracking (`SequenceConfig`). Off by default. |
| `inspection` | object | No | Optional packet inspection and preview configuration (`InspectionConfig`, alias `preview`). Off by default. |
| `ccsds` | object | No | Optional CCSDS Space Packet parsing, validation, and per-APID sequence tracking (`CcsdsConfig`). Off by default. |
| `mavlink` | object | No | Optional MAVLink packet inspection, validation, and per-`(sysid, compid)` sequence tracking (`MavlinkConfig`). Off by default. |
| `rtp` | boolean/object | No | Optional RTP packet inspection, validation, and per-SSRC sequence tracking (`RtpConfig`). Off by default. |
| `mqtt` | boolean/object | No | Optional MQTT packet parsing, validation, and framing (`MqttConfig`). Off by default. |
| `kiss` | boolean/object | No | Optional KISS framing and passive AX.25 inspection (`KissConfig`). Off by default. |
| `modbus` | boolean/object | No | Optional Modbus TCP MBAP framing, inspection, and filtering (`ModbusConfig`). Off by default. |
| `dnp3` | boolean/object | No | Optional DNP3 FT3 framing, CRC validation, inspection, and filtering (`Dnp3Config`). Off by default. |
| `quic` | boolean/object | No | Optional QUIC packet inspection, filtering, and Connection ID redaction (`QuicConfig`). Off by default; requires UDP source. |
| `framing` | string | No | Optional stream-level framing mode override for TCP endpoints (`"length_prefix"`, `"ccsds"`, `"mavlink"`, `"mqtt"`, `"kiss"`, `"modbus_tcp"`, or `"dnp3"`). Defaults to `"length_prefix"`. |
| `multicast` | boolean/object | No | Optional stream-level multicast socket and egress configuration (`MulticastConfig`). Off by default. |

*Note: Either `destination` or `destinations` must be specified, but not both.*

### Generic Sequence Extraction (`SequenceConfig`)

Configures generic binary sequence number extraction and continuity tracking for arbitrary packet formats (SPEC §8). Off by default.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables sequence extraction and tracking when the `sequence` block is present. |
| `offset` | integer | `0` | Zero-indexed byte offset of the sequence number in the packet payload. |
| `width` | integer | `4` | Width of the sequence field in bytes (`1`, `2`, `4`, or `8`). |
| `byte_order` | string | `"big_endian"` | Byte order: `"big_endian"` (aliases: `"big"`, `"be"`, `"network"`) or `"little_endian"` (aliases: `"little"`, `"le"`). |
| `rollover_threshold` | integer | `null` | Optional sequence rollover modulus (e.g. `65536` for 16-bit). Defaults to $2^{8 \times \text{width}}$. Must be `> 0`. |
| `hex_preview` | boolean | `null` | Optional hexadecimal payload preview override for sequence diagnostic events. |
| `ascii_preview` | boolean | `null` | Optional ASCII payload preview override for sequence diagnostic events. |
| `max_preview_bytes` | integer | `null` | Optional maximum preview length in bytes (must be `> 0`). |

```yaml
version: "1"
instances:
  - id: "seq-relay"
    streams:
      - id: "generic-seq-stream"
        sequence:
          enabled: true
          offset: 2
          width: 2
          byte_order: "big_endian"
          rollover_threshold: 65536
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
          mode: "listen"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
          mode: "connect"
```

*Note: Enabling `sequence.enabled: true` alongside `ccsds.track_sequences: true`, `mavlink.track_sequences: true`, or `rtp.track_sequences: true` on the same stream is rejected by `rer validate`.*

### CCSDS Space Packet Configuration (`CcsdsConfig`)

Configures parsing, validation, and sequence tracking for CCSDS Space Packets (CCSDS 133.0-B-2, SPEC §14).

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables CCSDS primary header parsing and validation. |
| `validate_version` | boolean | `true` | Enforces packet version number == 0 (Space Packets). Aliases: `version`. |
| `validate_length` | boolean | `true` | Validates that datagram length is at least packet data length + 7. Aliases: `length`. |
| `track_sequences` | boolean | `true` | Tracks sequence continuity independently per APID modulo 16,384. Aliases: `sequence_tracking`, `track_sequence`. |
| `filter_apids` | array | `null` | Optional allowlist of APIDs (0–2047) to accept/track. Aliases: `allowed_apids`, `apids`. |
| `ignore_idle_apid` | boolean | `true` | Excludes idle packets (APID 2047 / 0x7FF) from sequence tracking and gap alerts. Aliases: `ignore_idle`, `filter_idle`. |
| `passthrough_on_error` | boolean | `false` | When `true`, datagrams failing CCSDS validation are forwarded unchanged while emitting a diagnostic failure event and recording the error. When `false` (default), invalid datagrams are dropped with a `DiagnosticStage::Dropped` event. Alias: `passthrough`. |
| `framing` | string | `null` | Optional framing mode override (`"length_prefix"`, `"ccsds"`, etc.). |

```yaml
version: "1"
instances:
  - id: "ccsds-relay"
    streams:
      - id: "space-packets"
        ccsds:
          enabled: true
          validate_version: true
          validate_length: true
          track_sequences: true
          filter_apids: [100, 200]
          ignore_idle_apid: true
          passthrough_on_error: false
          framing: "ccsds"
        source:
          transport: "tcp"
          address: "127.0.0.1:5100"
          mode: "listen"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5101"
          mode: "connect"
```

*Note: A configuration specifying active CCSDS sequence tracking (`ccsds.track_sequences: true`) alongside `sequence.enabled: true`, `mavlink.track_sequences: true`, or `rtp.track_sequences: true` on the same stream is rejected by `rer validate` with a conflicting sequence tracking error.*

### MAVLink Configuration (`MavlinkConfig`)

Configures MAVLink 1 and MAVLink 2 packet inspection, validation, filtering, and per-`(sysid, compid)` sequence tracking (SPEC §14, §8).

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables MAVLink packet inspection and validation. |
| `track_sequences` | boolean | `true` | Tracks sequence continuity independently per `(sysid, compid)` endpoint. Aliases: `sequence_tracking`, `track_sequence`. |
| `validate_magic` | boolean | `true` | Enforces valid MAVLink magic start byte (`0xFE` for v1, `0xFD` for v2). |
| `filter_systems` | array | `null` | Optional allowlist of System IDs (`1`–`255`). ID `0` is rejected by `rer validate`. Aliases: `allowed_systems`, `systems`. |
| `filter_components` | array | `null` | Optional allowlist of Component IDs (`1`–`255`). ID `0` is rejected by `rer validate`. Aliases: `allowed_components`, `components`. |
| `passthrough_on_error` | boolean | `false` | When `true`, datagrams failing MAVLink validation are forwarded unchanged. Alias: `passthrough`. |
| `framing` | string | `null` | Optional framing mode override (`"length_prefix"`, `"ccsds"`, `"mavlink"`, etc.). |

```yaml
version: "1"
instances:
  - id: "mavlink-relay"
    streams:
      - id: "uav-telemetry"
        mavlink:
          enabled: true
          track_sequences: true
          validate_magic: true
          filter_systems: [1, 2]
          filter_components: [1]
          passthrough_on_error: false
          framing: "mavlink"
        source:
          transport: "tcp"
          address: "127.0.0.1:5200"
          mode: "listen"
        destination:
          transport: "udp"
          address: "127.0.0.1:5201"
          mode: "connect"
```

### RTP Configuration (`RtpConfig`)

Configures Real-time Transport Protocol (RTP) packet inspection, payload-type filtering, and per-SSRC sequence tracking (SPEC §5, §8, §14). Accepts a boolean (`rtp: true`/`false`), `null` (`rtp:`), or a configuration mapping.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables RTP packet inspection and validation. |
| `payload_type` | integer | `null` | Optional expected RTP payload type (`0`–`127`). Values `> 127` are rejected by `rer validate`. |
| `track_sequences` | boolean | `true` | Tracks sequence continuity independently per SSRC. Aliases: `sequence_tracking`, `track_sequence`. |
| `passthrough_on_error` | boolean | `false` | When `true`, datagrams failing RTP validation are forwarded unchanged. Alias: `passthrough`. |

```yaml
version: "1"
instances:
  - id: "rtp-relay"
    streams:
      - id: "audio-rtp"
        rtp:
          enabled: true
          payload_type: 96
          track_sequences: true
          passthrough_on_error: false
        source:
          transport: "udp"
          address: "127.0.0.1:5300"
          mode: "listen"
        destination:
          transport: "udp"
          address: "127.0.0.1:5301"
          mode: "connect"
```

### MQTT Configuration (`MqttConfig`)

Configures OASIS MQTT 3.1.1 and MQTT 5.0 packet parsing, header flag validation, and TCP framing (SPEC §5, §8, §14). Accepts a boolean (`mqtt: true`/`false`), `null` (`mqtt:`), or a configuration mapping.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables MQTT header parsing and validation. |
| `validate_flags` | boolean | `true` | Validates packet type flags strictly against OASIS MQTT specifications. Aliases: `strict_flags`, `validate_header_flags`. |
| `max_packet_size` | integer | `65536` | Maximum allowed MQTT packet length in octets (must be `> 0` and `<= 268435455`). Aliases: `max_size`, `max_frame_size`. |
| `passthrough_on_error` | boolean | `false` | When `true`, packets failing MQTT validation are forwarded unchanged. Alias: `passthrough`. |
| `framing` | string | `null` | Optional framing mode override (`"mqtt"`, `"length_prefix"`, etc.). |

```yaml
version: "1"
instances:
  - id: "mqtt-relay"
    streams:
      - id: "broker-uplink"
        mqtt:
          enabled: true
          validate_flags: true
          max_packet_size: 65536
          passthrough_on_error: false
          framing: "mqtt"
        source:
          transport: "tcp"
          address: "127.0.0.1:1883"
          mode: "listen"
        destination:
          transport: "tcp"
          address: "127.0.0.1:1884"
          mode: "connect"
```

### KISS Framing and AX.25 Inspection Configuration (`KissConfig`)

Configures KISS TNC framing (`FEND`-delimited with byte escaping) and passive AX.25 frame inspection for amateur radio and APRS traffic (SPEC §5, §8, §14). Accepts a boolean (`kiss: true`/`false`), `null` (`kiss:`), or a configuration mapping.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables KISS framing and processing. |
| `inspect_ax25` | boolean | `true` | Enables passive AX.25 packet inspection (callsigns, SSIDs, control, PID). Aliases: `ax25`, `inspect`, `inspect_ax25`. |
| `port_filter` | integer | `null` | Optional KISS TNC port filter (`0`–`15`). Values `> 15` are rejected by `rer validate`. Aliases: `port`, `filter_port`. |
| `passthrough_on_error` | boolean | `false` | When `true`, packets failing AX.25 validation are forwarded unchanged. Alias: `passthrough`. |
| `framing` | string | `null` | Optional framing mode override (`"kiss"`, `"length_prefix"`, etc.). |

```yaml
version: "1"
instances:
  - id: "ax25-relay"
    streams:
      - id: "tnc-kiss"
        kiss:
          enabled: true
          inspect_ax25: true
          port_filter: 0
          passthrough_on_error: false
          framing: "kiss"
        source:
          transport: "tcp"
          address: "127.0.0.1:8001"
          mode: "listen"
        destination:
          transport: "tcp"
          address: "127.0.0.1:8002"
          mode: "connect"
```

### Modbus TCP Configuration (`ModbusConfig`)

Configures Modbus TCP MBAP framing, header validation, and unit/function-code filtering (SPEC §5, §8, §14). Accepts a boolean (`modbus: true`/`false`), `null` (`modbus:`), or a configuration mapping.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables Modbus TCP MBAP inspection and validation. |
| `validate_protocol_id` | boolean | `true` | Enforces MBAP Protocol ID == `0x0000`. Alias: `protocol_id`. |
| `validate_length` | boolean | `true` | Validates MBAP length field bounds (`2`–`254`) and frame length consistency. Alias: `length`. |
| `filter_unit_ids` | array | `null` | Optional allowlist of Unit IDs (`0`–`255`) to accept. Aliases: `allowed_unit_ids`, `unit_ids`, `filter_units`. |
| `filter_function_codes` | array | `null` | Optional allowlist of Modbus function codes (`0`–`127`) to accept. Values `> 127` are rejected. Aliases: `allowed_function_codes`, `function_codes`, `allowed_functions`. |
| `max_frame_size` | integer | `260` | Maximum allowed Modbus TCP ADU length in octets (must be `> 0`). Aliases: `max_size`, `max_packet_size`. |
| `passthrough_on_error` | boolean | `false` | When `true`, frames failing Modbus validation are forwarded unchanged. Alias: `passthrough`. |
| `framing` | string | `null` | Optional framing mode override (`"modbus_tcp"`, `"length_prefix"`, etc.). |

```yaml
version: "1"
instances:
  - id: "scada-relay"
    streams:
      - id: "plc-modbus"
        modbus:
          enabled: true
          validate_protocol_id: true
          validate_length: true
          filter_unit_ids: [1, 2]
          filter_function_codes: [1, 3, 4]
          max_frame_size: 260
          passthrough_on_error: false
          framing: "modbus_tcp"
        source:
          transport: "tcp"
          address: "127.0.0.1:5020"
          mode: "listen"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5021"
          mode: "connect"
```

### DNP3 Configuration (`Dnp3Config`)

Configures DNP3 FT3 link-layer framing, 16-bit CRC validation, inspection, and station address filtering (SPEC §5, §8, §14). Accepts a boolean (`dnp3: true`/`false`), `null` (`dnp3:`), or a configuration mapping.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables DNP3 FT3 inspection and validation. |
| `validate_crc` | boolean | `true` | Validates 16-bit CRCs on FT3 header and user data blocks. Alias: `crc`. |
| `filter_sources` | array | `null` | Optional allowlist of DNP3 source station addresses (`0`–`65535`). Aliases: `allowed_sources`, `sources`. |
| `filter_destinations` | array | `null` | Optional allowlist of DNP3 destination station addresses (`0`–`65535`). Aliases: `allowed_destinations`, `destinations`. |
| `max_frame_size` | integer | `292` | Maximum allowed DNP3 FT3 LPDU length in octets (must be `> 0`). Aliases: `max_size`, `max_packet_size`. |
| `passthrough_on_error` | boolean | `false` | When `true`, frames failing DNP3 validation are forwarded unchanged. Alias: `passthrough`. |
| `framing` | string | `null` | Optional framing mode override (`"dnp3"`, `"length_prefix"`, etc.). |

```yaml
version: "1"
instances:
  - id: "dnp3-relay"
    streams:
      - id: "substation-dnp3"
        dnp3:
          enabled: true
          validate_crc: true
          filter_sources: [10]
          filter_destinations: [1]
          max_frame_size: 292
          passthrough_on_error: false
          framing: "dnp3"
        source:
          transport: "tcp"
          address: "127.0.0.1:20000"
          mode: "listen"
        destination:
          transport: "tcp"
          address: "127.0.0.1:20001"
          mode: "connect"
```

### QUIC Configuration (`QuicConfig`)

Configures passive QUIC header inspection, Connection ID/version/packet-type filtering, and Connection ID redaction (SPEC §8, §14). Accepts a boolean (`quic: true`/`false`), `null` (`quic:`), or a configuration mapping.

**Requirement**: `stream.source.transport` must be `"udp"`. Configuring `quic` on a TCP source is rejected by `rer validate`.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables QUIC packet inspection. |
| `fixed_short_dcid_len` | integer | `null` | Optional fixed length in bytes of Destination Connection IDs in Short Header (`1-RTT`) packets (`0`–`20`). |
| `filter_connection_ids` | array | `null` | Optional allowlist of Connection IDs as hexadecimal strings (optional `0x` prefix, even hex digit count, max 20 bytes / 40 hex chars). |
| `filter_versions` | array | `null` | Optional allowlist of 32-bit QUIC versions to forward (e.g. `[1]`). |
| `filter_packet_types` | array | `null` | Optional allowlist of packet types: `"initial"`, `"0rtt"` (or `"zero_rtt"`), `"handshake"`, `"retry"`, `"version_negotiation"`, `"short"`. |
| `redact_connection_ids` | boolean | `false` | Redacts Connection ID strings in emitted diagnostic events. |
| `passthrough_on_error` | boolean | `false` | When `true`, datagrams with malformed QUIC headers are forwarded unmodified. Alias: `passthrough`. |

```yaml
version: "1"
instances:
  - id: "quic-relay"
    streams:
      - id: "quic-udp"
        quic:
          enabled: true
          fixed_short_dcid_len: 8
          filter_connection_ids: ["0x0102030405060708"]
          filter_versions: [1]
          filter_packet_types: ["initial", "handshake", "short"]
          redact_connection_ids: true
          passthrough_on_error: false
        source:
          transport: "udp"
          address: "127.0.0.1:4433"
          mode: "listen"
        destination:
          transport: "udp"
          address: "127.0.0.1:4434"
          mode: "connect"
```

### Multicast Configuration (`MulticastConfig`)

Configures UDP multicast group membership, Source-Specific Multicast (SSM), TTL/Hop Limit, and local loopback (SPEC §5). Can be set at the stream level (`stream.multicast`) or per endpoint (`endpoint.multicast`). Accepts a boolean (`true` for defaults, `false` to disable), `null`, or a configuration mapping.

**Requirement**: Multicast addresses and `multicast` configuration blocks are supported only on UDP endpoints (`transport: "udp"`). Configuring multicast on TCP endpoints is rejected by `rer validate`.

| Field | Type | Default | Description |
|---|---|---|---|
| `interface` | string | `null` | Local network interface IP address or interface name for multicast membership or transmission (e.g. `"0.0.0.0"` or `"192.168.1.10"`). |
| `source` | string | `null` | Source IP address for Source-Specific Multicast (SSM / IGMPv3, RFC 4607). Must be a valid IP address. |
| `ttl` | integer | `null` (`1`) | Multicast Time-to-Live (IPv4) or Hop Limit (IPv6) for egress datagrams (`1`–`255`). |
| `loopback` | boolean | `false` | Enables loopback of transmitted multicast datagrams to local host sockets. |

```yaml
version: "1"
instances:
  - id: "mcast-relay"
    streams:
      - id: "mcast-telemetry"
        source:
          transport: "udp"
          address: "239.1.2.3:5400"
          mode: "listen"
          multicast:
            interface: "0.0.0.0"
        destination:
          transport: "udp"
          address: "239.1.2.4:5401"
          mode: "connect"
          multicast:
            interface: "0.0.0.0"
            ttl: 4
            loopback: false
```

### Packet Inspection and Protocol Inspection Configuration (`InspectionConfig`, `Bpv7InspectionConfig`, `LtpInspectionConfig`, `SrtInspectionConfig`)

Configures optional packet inspection previews and passive protocol inspection for Bundle Protocol Version 7 (BPv7, RFC 9171), Licklider Transmission Protocol (LTP, RFC 5326), and Secure Reliable Transport (SRT, draft-sharabayko-srt) (SPEC §14, §8).

| Field | Type | Default | Description |
|---|---|---|---|
| `hex_preview` | boolean | `false` | Enables hexadecimal payload preview in diagnostic events. |
| `ascii_preview` | boolean | `false` | Enables ASCII payload preview in diagnostic events. |
| `max_preview_bytes` | integer | `64` | Maximum length in bytes for payload previews (length-bounded). |
| `bpv7` | object | `null` | Optional passive BPv7 bundle inspection settings (`Bpv7InspectionConfig`). Disabled by default. |
| `ltp` | object | `null` | Optional passive LTP segment inspection settings (`LtpInspectionConfig`). Disabled by default. |
| `srt` | object | `null` | Optional passive SRT packet inspection settings (`SrtInspectionConfig`). Disabled by default. |

#### BPv7 Passive Bundle Inspection (`Bpv7InspectionConfig`)

When stream option inspection (`stream.inspection.bpv7`) is configured, RER performs passive inspection of BPv7 primary blocks on incoming datagrams and streams:

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables passive BPv7 inspection when the `bpv7` section is present. |
| `max_inspect_bytes` | integer | `4096` | Maximum bytes of the payload to inspect for CBOR primary blocks (must be > 0). |
| `extract_eids` | boolean | `true` | Extracts destination and source endpoint identifiers (EIDs, supporting `dtn:` and `ipn:` schemes). |

**Scope and Non-Claims:**
BPv7 support performs passive metadata inspection without bundle storage, routing, BPSec verification, or TCPCLv4 convergence layer framing:
- **No Bundle Storage**: RER does not buffer or store bundles across contact opportunities or act as a DTN bundle storage agent.
- **No Routing**: Forwarding decisions remain strictly transport-level according to RER stream configuration. RER does not interpret bundle routing tables or make bundle-layer routing decisions.
- **No BPSec Verification**: Cryptographic validation of Bundle Protocol Security (RFC 9172) blocks (BIB/BCB) is not performed.
- **No TCPCLv4 Framing**: RER does not implement RFC 9174 TCPCLv4 convergence layer session handshakes, contact headers, or session framing. Bundles forwarded over TCP use standard RER stream framing or transparent stream forwarding.
- **Transparent and Non-Blocking**: Stream option inspection operates strictly in observation mode. Forwarded payload bytes are transmitted to destination sockets completely unmodified, and inspection diagnostics never block or stall forwarding threads. When a relay stream receives malformed CBOR or non-BPv7 traffic, the relay forwards the payload unmodified and records a diagnostic event with a status indicating unparsed traffic without stalling the forwarding thread.

#### LTP Passive Segment Inspection (`LtpInspectionConfig`)

When stream option inspection (`stream.inspection.ltp`) is configured, RER performs passive inspection of Licklider Transmission Protocol (LTP) segment headers on incoming datagrams (RFC 5326, CCSDS 734.1-B-1, SPEC §14, §8):

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables passive LTP inspection when the `ltp` section is present. |
| `max_inspect_bytes` | integer | `4096` | Maximum bytes of the payload to inspect for LTP headers (must be > 0). |

**Scope and Non-Claims:**
LTP support performs passive metadata inspection without session management, retransmissions, or timer handling:
- **No Session Management**: RER does not maintain LTP session states, block reassembly buffers, or transmission state machines.
- **No Retransmissions**: RER does not track report segments, report-acknowledgments, or issue retransmissions of red-part data.
- **No Timer Handling**: RER does not manage countdown timers, compute one-way light times, or execute timer suspension/resumption during contact outages.
- **Explicit Stream Configuration Required**: Inspection is strictly opt-in per stream (`stream.inspection.ltp`). RER does not automatically enable LTP inspection based merely on UDP port 1113 (`ltp-deepspace`). A stream on port 1113 without explicit inspection configuration forwards datagrams transparently without emitting LTP inspection events.
- **Transparent and Non-Blocking**: Stream option inspection operates strictly in observation mode. Forwarded payload bytes are transmitted to destination sockets completely unmodified, and inspection diagnostics never block or stall forwarding threads. When an inspected stream receives non-LTP datagram traffic or malformed LTP segments, the relay forwards the payload unmodified and records a diagnostic event indicating unparsed traffic without interrupting relay operation.

#### SRT Passive Packet Inspection (`SrtInspectionConfig`)

When stream option inspection (`stream.inspection.srt`) is configured, RER performs passive inspection of Secure Reliable Transport (SRT) packet headers on incoming datagrams (draft-sharabayko-srt, SPEC §14, §8):

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables passive SRT inspection when the `srt` section is present. |
| `max_inspect_bytes` | integer | `512` | Maximum bytes of the payload to inspect for SRT headers and extensions (must be > 0). |
| `extract_stream_id` | boolean | `true` | Extracts Stream ID (SID) strings from handshake extension records. |

**Scope and Non-Claims:**
SRT support performs passive metadata inspection without stream termination, encryption management, or retransmission recovery:
- **No Stream Termination**: RER does not act as an SRT caller, listener, or rendezvous endpoint, negotiate handshakes, maintain connection states, or terminate SRT connections.
- **No Encryption Management**: RER does not manage keys, process Key Material (KM) extension blocks, derive secrets from passphrases, or decrypt payloads. Encrypted packet payloads remain intact ciphertext.
- **No Retransmission Recovery**: RER does not maintain packet loss lists, schedule ARQ periodic or immediate NAKs, generate ACKs/ACKACKs, or buffer packets for retransmission.
- **Explicit Stream Configuration Required**: Inspection is strictly opt-in per stream (`stream.inspection.srt`). A UDP stream without option srt configured forwards datagrams byte-identically without emitting SrtInspection diagnostic events.
- **Transparent and Non-Blocking**: Stream option inspection operates strictly in observation mode. Forwarded UDP datagram payload bytes are transmitted to destination sockets completely unmodified, and inspection diagnostics never block or stall forwarding threads. When an inspected stream receives non-SRT or truncated datagrams, the relay forwards the payload unmodified and records a diagnostic event indicating unparsed traffic without interrupting relay operation.

### Endpoint Configuration (`EndpointConfig`)

| Field | Type | Default | Description |
|---|---|---|---|
| `transport` | string | (required) | Transport protocol: `"udp"` or `"tcp"`. |
| `address` | string | (required) | Network address in `host:port` format (e.g. `127.0.0.1:5000` or `[::1]:5000`). Port must be between 1 and 65535. |
| `mode` | string | `"listen"` for source, `"connect"` for dest | Connection mode: `"listen"` or `"connect"`. |
| `framing` | string | `"length_prefix"` | Optional framing mode for TCP endpoints: `"length_prefix"`, `"ccsds"`, `"mavlink"`, `"mqtt"`, `"kiss"`, `"modbus_tcp"`, or `"dnp3"`. |
| `multicast` | boolean/object | `null` | Optional multicast configuration for UDP endpoints (`MulticastConfig`). Not supported on TCP endpoints. |

#### Address Formats and IPv6 Support

Endpoints accept IPv4 literals (`127.0.0.1:5000`), bracketed IPv6 literals (`[::1]:5000`, `[::]:5000`), and syntactically valid hostnames (`localhost:5000`). Unbracketed IPv6 literals (`::1:5000`) are rejected during validation.

IPv6 endpoints are fully supported for both UDP and TCP across all four transport conversion combinations (UDP to UDP, UDP to TCP, TCP to UDP, and TCP to TCP), as well as multi-destination fan-out. IPv4-only configurations behave exactly as before.

#### Hostname Address Family Selection Rule

When an endpoint address specifies a hostname (such as `localhost:5000`) that resolves to addresses in both IPv4 and IPv6 families:
- **Selection Rule**: RER deterministically selects the first IPv4 address returned by the system resolver to preserve backward compatibility with existing IPv4 network deployments and configurations.
- **Fallback**: If the hostname resolves exclusively to IPv6 addresses, RER selects the first resolved IPv6 address.
- **Explicit Literals**: Explicit bracketed IPv6 literals (`[::1]:5000`) always use IPv6, and IPv4 literals (`127.0.0.1:5000`) always use IPv4 without ambiguity.

#### IPv6 Listener Isolation (`IPV6_V6ONLY`)

All IPv6 listeners (both TCP listening endpoints and UDP receiver sockets) explicitly set the `IPV6_V6ONLY` socket option using the `socket2` crate:
- `[::]` accepts IPv6 connections and datagrams only; IPv4 traffic is refused.
- `0.0.0.0` accepts IPv4 traffic only.
- Dual-stack operation requires configuring two explicit endpoints (one IPv4, one IPv6). Implicit dual-stack wildcard sockets are prohibited by architectural invariant.

#### Destination Error Handling and Multi-Destination Fan-Out

In multi-destination streams (`destinations`), an unresolvable hostname or unreachable destination (such as an unreachable IPv6 host or closed TCP port) is recorded under `destination_errors` and `socket_errors` and logged to diagnostics. It does not stop, interrupt, or degrade forwarding to other reachable destinations.

#### Tested Scope of IPv6 Support

Tested IPv6 support in continuous integration covers bracketed IPv6 literals (`[::1]` and `[::]`) and scoped IPv6 addresses with zone identifiers (`[fe80::1%eth0]:5000` and `[fe80::1%2]:5000`) for UDP and TCP, all four transport conversions, cross-family forwarding (IPv4 to IPv6 and IPv6 to IPv4), multi-destination fan-out, and explicit `IPV6_V6ONLY` listener isolation.

### Transport Conversion and TCP Framing Protocol

RER supports all four transport conversion combinations across ingress and egress:
- **UDP to UDP**: Preserves discrete UDP datagram boundaries.
- **UDP to TCP**: Ingress UDP datagrams are framed into TCP byte streams using the configured framing mode (default: 4-byte big-endian length prefix).
- **TCP to UDP**: Ingress framed TCP messages are decoded using the configured framing mode and transmitted as individual UDP datagrams.
- **TCP to TCP**: End-to-end framed stream forwarding.

**Framing Precedence**: Effective framing for an endpoint is resolved in order from most specific to least specific:
1. Endpoint-level `framing` (`source.framing` or `destination.framing`)
2. Stream-level `framing` (`stream.framing`)
3. Protocol block `framing` (`ccsds.framing`, `mavlink.framing`, `mqtt.framing`, `kiss.framing`, `modbus.framing`, `dnp3.framing`)
4. Default (`"length_prefix"`)

#### TCP Wire Framing Format

##### 1. Default Length-Prefix Framing (`framing: "length_prefix"`)

Aliases: `"default"`, `"length_prefixed"`.

```text
+---------------------------+------------------------------------+
| Length Prefix (4 bytes)   | Payload Bytes (N bytes)            |
| uint32 big-endian (N)     | [u8; N]                            |
+---------------------------+------------------------------------+
```

##### 2. CCSDS Length-Based Framing (`framing: "ccsds"`)

Alias: `"CCSDS"`. For TCP streams carrying CCSDS Space Packets (SPEC §14, §5), setting `framing: "ccsds"` on the endpoint or stream enables native length-based framing without RER's 4-byte length prefix:

```text
+-----------------------------------+------------------------------------+
| CCSDS Primary Header (6 octets)   | Packet Data Field (C + 1 octets)   |
| bytes 4..5: big-endian uint16 (C) | user payload / secondary header    |
+-----------------------------------+------------------------------------+
<----------------- Total Packet Length = C + 7 octets ------------------>
```

- **Packet Boundary Detection**: Ingress parses packet boundaries directly from the 6-byte CCSDS primary header's Packet Data Length field $C$, yielding total packet size $C + 7$ octets.
- **Defragmentation**: Reassembles Space Packets arriving across fragmented reads delivering one byte at a time into complete individual Space Packets matching sent payloads.
- **Concatenation Separation**: When multiple concatenated Space Packets arrive in a single read buffer, RER separates and yields each packet individually at its declared $C + 7$ byte boundary.
- **Bounded Buffering**: A declared packet length exceeding the configured `max_packet_size` causes the connection to reject the frame and increment `drops_oversized` and `dropped_packets` counters without crashing the relay.

##### 3. MAVLink Self-Delimiting Framing (`framing: "mavlink"`)

Aliases: `"MAVLink"`, `"mavlink1"`, `"mavlink2"`. For TCP streams carrying MAVLink 1 or MAVLink 2 frames (SPEC §14, §5), setting `framing: "mavlink"` on the endpoint or stream enables native self-delimiting framing without RER's 4-byte length prefix:

```text
+-----------------------+---------------------------------------+
| MAVLink Header        | Payload & Checksum (optional sig)     |
| v1: 6 octets (0xFE)   | len + 2 octets                        |
| v2: 10 octets (0xFD)  | len + 2 octets (+ 13 octets if signed)|
+-----------------------+---------------------------------------+
```

- **Packet Boundary Detection**: Ingress parses packet boundaries directly from MAVLink headers (6-byte header + payload + 2 CRC bytes for MAVLink 1; 10-byte header + payload + 2 CRC bytes + optional 13-byte signature for MAVLink 2).
- **Defragmentation**: Reassembles MAVLink frames arriving across fragmented reads delivering one byte at a time into complete individual frames matching original transmitted bytes.
- **Concatenation Separation**: When multiple concatenated MAVLink frames arrive in a single read buffer, RER separates and yields each frame individually at its calculated frame length boundary.
- **Bounded Buffering**: A declared packet length exceeding the configured `max_packet_size` returns an invalid data error without panicking, rejecting the oversized frame safely.

##### 4. MQTT Variable-Length Framing (`framing: "mqtt"`)

Alias: `"MQTT"`. For TCP streams carrying OASIS MQTT 3.1.1 or MQTT 5.0 packets, setting `framing: "mqtt"` parses the 1-byte fixed header plus 1-to-4-byte variable-length Remaining Length field to delimit each MQTT control packet without an external length prefix.

##### 5. KISS Delimited Framing (`framing: "kiss"`)

Alias: `"KISS"`. For TCP streams carrying KISS TNC frames (e.g. AX.25 / APRS), setting `framing: "kiss"` delimits frames using `FEND` (`0xC0`) boundaries with standard `FESC` (`0xDB`) byte escaping.

##### 6. Modbus TCP MBAP Framing (`framing: "modbus_tcp"`)

Aliases: `"MODBUS"`, `"modbus"`, `"MODBUS_TCP"`, `"ModbusTcp"`. For TCP streams carrying Modbus TCP Application Data Units, setting `framing: "modbus_tcp"` parses the 7-octet MBAP header (Transaction ID, Protocol ID, 16-bit Length, Unit ID) to delimit each ADU.

##### 7. DNP3 FT3 Link Framing (`framing: "dnp3"`)

Aliases: `"DNP3"`, `"dnp3_tcp"`, `"Dnp3"`. For TCP streams carrying DNP3 FT3 link-layer frames, setting `framing: "dnp3"` synchronizes on the `0x05 0x64` start octets, reads the length octet, and validates block CRCs to delimit each LPDU.

Frames with length exceeding `max_packet_size` are dropped at ingress and tracked under `drops_oversized`. Destination outages trigger automatic reconnection with exponential backoff. Slow TCP readers that stall transmission cause bounded queue saturation and explicit drop policy enforcement without unbounded memory growth.

## 6. Logical Interfaces (`LogicalInterfaceConfig`)

Logical interfaces associate related directional streams, such as command TX and telemetry RX paths (SPEC §6):

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | Yes | Unique identifier for the logical interface. |
| `name` | string | No | Optional human-readable interface name. |
| `tx_stream` | string | No* | Stream ID for the transmit/uplink direction. |
| `rx_stream` | string | No* | Stream ID for the receive/downlink direction. |

*Note: A logical interface may contain one direction (`tx_stream` only or `rx_stream` only) or two (`tx_stream` and `rx_stream`). They cannot reference the same stream ID.*

### Pairing as Configuration Context (Not Packet Correlation)

Directional pairing represents an administrative and operator-context relationship, **not** in-band packet correlation (SPEC §6).

- **No Implicit Association**: RER does not assume that received datagrams on an RX stream correlate with a particular command, request, or packet previously sent on a TX stream. In UDP and generic transport forwarding, pairing provides operational context for monitoring and managing related communication paths together.
- **Directional Independence**: Each direction maintains completely independent:
  - **Endpoints and Transports**: TX and RX can use different transports (e.g. TX over TCP, RX over UDP), addresses, and connection modes (`listen` vs. `connect`).
  - **Counters**: Separate `received_packets`, `forwarded_packets`, `dropped_packets`, and byte counters.
  - **Error Accounting**: Destination unreachable errors or socket faults in one direction do not impact or increment error counters in the other direction.
  - **Routing and Queue Bounds**: Each direction has its own bounded queue, capacity, and overload drop policy.
- **Multiple Simultaneous Interfaces**: A single relay instance can host multiple concurrent logical interfaces (paired and single-direction), processing bidirectional traffic simultaneously without cross-talk.
- **Fan-Out Support**: Any stream within an interface or standalone can configure multiple destinations (`destinations`), forwarding datagrams to all endpoints concurrently while isolating destination errors so that a failure at one destination does not halt delivery to the others.

## 7. Buffer and Queue Limits (`BufferConfig`)

Enforces memory and queue bounds (SPEC §17):

| Field | Type | Default | Description |
|---|---|---|---|
| `max_queue_size` | integer | `1024` | Maximum queue size in packets (must be > 0). |
| `max_packet_size` | integer | `65535` | Maximum packet size in bytes (must be > 0). |
| `drop_policy` | string | `"drop_oldest"` | Overflow drop behavior: `"drop_oldest"`, `"drop_newest"`, or `"reject"`. |

### Overload Drop Policy and Queue Bounding

All relay queues are strictly bounded. Unbounded queues and silent data loss are prohibited by architectural invariant (SPEC §5, §17).

- **Queue Bounding**: Buffers are bounded by `max_queue_size` (packets) and `max_packet_size` (bytes). When configured at both instance and stream levels, the stream-level setting takes precedence. If omitted, defaults of 1024 packets and 65535 bytes apply.
- **Overload Policies**:
  - `drop_oldest` (default): Evicts and drops the oldest queued packet to accommodate newly arriving packets. Suitable for real-time telemetry where the freshest reading is most valuable.
  - `drop_newest`: Drops the newly arrived packet when the queue is full, preserving earlier received packets.
  - `reject`: Rejects and drops incoming packets immediately upon queue exhaustion.
- **Oversized Datagrams**: Datagrams exceeding `max_packet_size` are dropped at ingress before entering the queue and tracked under `drops_oversized`.
- **Accounting and Visibility (Never Silent)**: Every dropped packet increments `dropped_packets` and specific reason counters (`drops_queue_full`, `drops_oversized`) and is logged to diagnostics with the stream ID and queue capacity. Packet loss is never silent.

## 8. Metrics Endpoint Configuration (`metrics`)

RER supports an optional OpenMetrics / Prometheus HTTP endpoint for metrics scraping.
The metrics endpoint is optional, bound to loopback (`127.0.0.1:9100`) by default, and never required for forwarding.

```yaml
instances:
  - id: "telemetry-relay-1"
    metrics:
      enabled: true
      endpoint: "127.0.0.1:9100"
      path: "/metrics"
```

Configuration fields:
- `enabled`: Whether the metrics HTTP/TCP endpoint is enabled (`true` or `false`).
- `endpoint`: Bind address in `host:port` format. Defaults to `127.0.0.1:9100` (loopback).
- `path`: HTTP request path for scraping. Defaults to `/metrics`.

### OpenMetrics Specification, Metric Names, and Labels

Metrics are exposed in standard OpenMetrics text format (RFC 9457), grouped by metric family, ending with the mandatory `# EOF` terminator.

#### Aggregate and Instance Metrics

| Metric Name | Type | Description | Labels |
|---|---|---|---|
| `rer_uptime_seconds` | gauge | Daemon uptime in seconds | none |
| `rer_healthy` | gauge | Relay health status (1 = healthy, 0 = degraded/unhealthy) | none |
| `rer_received_packets_total` | counter | Total packets received across all streams | none |
| `rer_received_bytes_total` | counter | Total bytes received across all streams | none |
| `rer_forwarded_packets_total` | counter | Total packets forwarded across all streams | none |
| `rer_forwarded_bytes_total` | counter | Total bytes forwarded across all streams | none |
| `rer_dropped_packets_total` | counter | Total packets dropped across all streams | none |
| `rer_socket_errors_total` | counter | Total socket errors encountered across all streams | none |
| `rer_destination_errors_total` | counter | Total destination errors encountered across all streams | none |
| `rer_backpressure_events_total` | counter | Total backpressure events recorded across all streams | none |

#### Per-Stream Metrics

Per-stream metrics carry the `stream` label containing the stream's unique configured identifier:

| Metric Name | Type | Description | Labels |
|---|---|---|---|
| `rer_stream_received_packets_total` | counter | Total packets received on the stream | `stream="<id>"` |
| `rer_stream_received_bytes_total` | counter | Total bytes received on the stream | `stream="<id>"` |
| `rer_stream_forwarded_packets_total` | counter | Total packets forwarded on the stream | `stream="<id>"` |
| `rer_stream_forwarded_bytes_total` | counter | Total bytes forwarded on the stream | `stream="<id>"` |
| `rer_stream_dropped_packets_total` | counter | Total packets dropped on the stream | `stream="<id>"` |
| `rer_stream_drops_queue_full_total` | counter | Total packets dropped due to queue buffer exhaustion | `stream="<id>"` |
| `rer_stream_drops_oversized_total` | counter | Total packets dropped exceeding maximum packet size | `stream="<id>"` |
| `rer_stream_queue_depth` | gauge | Current number of datagrams queued in stream buffer | `stream="<id>"` |
| `rer_stream_destination_errors_total` | counter | Total destination resolution and transmission errors | `stream="<id>"` |
| `rer_stream_socket_errors_total` | counter | Total socket errors encountered for the stream | `stream="<id>"` |
| `rer_stream_backpressure_events_total` | counter | Total backpressure events recorded for the stream | `stream="<id>"` |
| `rer_stream_healthy` | gauge | Whether the stream runner is currently healthy (1) or degraded (0) | `stream="<id>"` |

## 9. Diagnostic Events Management Operation (`events` / `recent_events`)

The management plane provides a read-only diagnostics query operation (`events` or `recent_events`) over the management JSON socket/endpoint to inspect recent diagnostic events:

- **Request**:
  ```json
  {"action": "events", "limit": 100}
  ```
  The `limit` parameter is optional (defaults to 100, clamped to a maximum of 1,000 events).
- **Response**:
  Returns a `DiagnosticEventsReport` containing:
  - `events`: Array of recent structured diagnostic events ordered chronologically (bounded, newest last).
  - `dropped_count` / `dropped_events`: Cumulative count of diagnostic events dropped due to buffer capacity bounds.
  - `mode`: Current operational diagnostic mode (`"production"`, `"debug"`, or `"test"`).
  - `expiry`: Unix timestamp in seconds when test mode expires (or `null`).
  - `expiry_seconds`: Configured test duration in seconds (or `null`).
  - `correlation_id`: Active test run correlation ID (or `null`).
  - `end_reason`: If a test run has terminated, records why (`"duration_expired"`, `"event_limit_reached"`).
- **Access Control**: Classified as `OperationType::ReadOnly`. Unauthenticated or unauthorized callers are refused with an error response.

## 10. Safety and Secret Handling

Sensitive fields (such as `auth_token`) are typed as `SecretString` and are masked as `[REDACTED]` when printing effective configuration via `rer validate --effective` or `rer inspect`. Remote management across network interfaces requires authentication and TLS encryption (SPEC §9, §17).

## 11. Configuration Examples Catalog

The repository includes a catalog of 6 configuration examples in the `examples/` directory:

### 1. `minimal.yaml` — Minimal UDP Relay

The simplest valid configuration defining a single relay instance forwarding UDP datagrams:
- **Instance**: `relay-minimal` operating in `production` mode.
- **Data Flow**: Ingress UDP stream listening on `127.0.0.1:5000` (`mode: "listen"`) forwarding datagrams to egress UDP destination `127.0.0.1:5001` (`mode: "connect"`).
- **Use Case**: Quick smoke testing, loopback verification, and baseline forwarding with default buffer bounds and quiet logging.

### 2. `paired_streams.yaml` — Paired Directional Streams

Models command uplink and telemetry downlink as a paired logical interface (SPEC §6):
- **Instance**: `relay-paired` operating in `debug` mode.
- **Streams**:
  - `cmd-uplink`: Command transmission converting TCP listening on `127.0.0.1:6001` to UDP connect at `127.0.0.1:6002`, with a `reject` overload drop policy and bounded queue of 1,024 packets.
  - `telem-downlink`: Telemetry reception converting UDP listening on `127.0.0.1:7001` to TCP connect at `127.0.0.1:7002`, with a `drop_oldest` overload drop policy and bounded queue of 4,096 packets.
- **Logical Interface**: `spacecraft-link-0` pairs `cmd-uplink` as `tx_stream` and `telem-downlink` as `rx_stream`.
- **Key Concept**: Directional pairing establishes operational and administrative context for monitoring. It does not perform in-band packet correlation; TX and RX paths retain independent endpoints, transports, queue bounds, and error accounting.

### 3. `fan_out.yaml` — Multi-Destination Fan-Out

Distributes incoming datagrams from a single ingress endpoint to multiple independent destinations (SPEC §5):
- **Instance**: `relay-fanout` operating in `production` mode.
- **Data Flow**: Stream `telem-fanout` listens for UDP on `127.0.0.1:9000` and replicates incoming packets across three destinations concurrently:
  - UDP to `127.0.0.1:9001` (primary telemetry recorder).
  - UDP to `127.0.0.1:9002` (real-time operator display).
  - TCP to `127.0.0.1:9003` (length-prefixed stream observer).
- **Key Concept**: Egress endpoints are configured via the `destinations` list instead of `destination`. Destination fault isolation ensures network errors or slow consumers on one destination do not block forwarding to the remaining destinations.

### 4. `multi_instance.yaml` — Multi-Instance Topology

Defines multiple independent relay instances within a single configuration file (SPEC §5):
- **Instance 1**: `relay-gateway-edge` binds an edge UDP receiver on `0.0.0.0:8001`, forwards over TCP to `10.0.1.5:8002`, and exposes an isolated management endpoint on `127.0.0.1:9091`.
- **Instance 2**: `relay-core-hub` receives the forwarded TCP stream on `0.0.0.0:8002`, redistributes to internal UDP destination `10.0.2.10:8003`, and exposes an isolated management endpoint on `127.0.0.1:9092`.
- **Key Concept**: Multiple distinct instances run concurrently with isolated queues, separate stream topologies, and independent management listeners.

### 5. `multi_interface.yaml` — Multiple Simultaneous Logical Interfaces

Demonstrates complex ground-station routing with multiple concurrent logical interfaces and fan-out on a single relay instance (SPEC §5, §6):
- **Instance**: `relay-multi-iface` in `debug` mode.
- **Logical Interfaces**:
  - `primary-comm-link`: Paired bidirectional interface linking `primary-cmd-uplink` (TCP to UDP) and `primary-telem-downlink` (UDP to TCP).
  - `emergency-cmd-link`: Single-direction interface for emergency UHF uplink (`tx_stream: "backup-cmd-uplink"`, UDP to UDP).
  - `payload-downlink`: Single-direction interface for science payload data (`rx_stream: "science-payload-fanout"`), utilizing fan-out to forward UDP to both `127.0.0.1:8402` and `127.0.0.1:8403`.
- **Key Concept**: A single relay instance seamlessly handles multiple logical interfaces of differing topologies (paired TX/RX, TX-only, and RX-only with fan-out) without crosstalk.

### 6. `management_auth.yaml` — Authenticated and Encrypted Management Plane

Demonstrates securing the management control plane with authentication and TLS encryption (SPEC §9, §17):
- **Instance**: `relay-secure-mgmt` with management plane enabled on `127.0.0.1:9443`.
- **Security Configuration**:
  - `auth_token`: Bearer token required for all management operations (`SecretString`, masked in effective configuration displays).
  - `tls`: Configures server TLS certificate (`cert_file`) and private key (`key_file`) paths.
- **Streams**: Accompanied by standard UDP forwarding on ports 4000 to 4001.
- **Key Concept**: Remote management across non-loopback network interfaces requires authentication and TLS encryption to prevent unauthorized inspection or control.
