use std::collections::HashSet;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::secret::SecretString;

/// Top-level configuration for RER.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Configuration format version (e.g. "1" or "1.0").
    pub version: String,

    /// Single instance configuration (alternative to `instances`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<InstanceConfig>,

    /// List of RER relay instances.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<InstanceConfig>,
}

/// Configuration for an individual RER relay instance.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstanceConfig {
    /// Unique identity of the instance.
    pub id: String,

    /// Human-readable name or label for the instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Diagnostic and operational profile ("production", "debug", or "test").
    #[serde(default = "default_operational_mode")]
    pub mode: OperationalMode,

    /// Management and diagnostics interface configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<ManagementConfig>,

    /// Prometheus/OpenMetrics metrics endpoint configuration (SPEC §15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<MetricsConfig>,

    /// Forwarding streams configured on this instance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<StreamConfig>,

    /// Logical interfaces pairing directional streams.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logical_interfaces: Vec<LogicalInterfaceConfig>,

    /// Instance-level bounded buffer and queue limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer: Option<BufferConfig>,

    /// Test mode configuration (correlation ID, expiry, bounds, prior mode) (SPEC §10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_mode: Option<TestModeConfig>,

    /// Direct correlation ID on instance (alternative to test_mode.correlation_id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,

    /// Direct expiry in seconds on instance (alternative to test_mode.expiry_seconds).
    #[serde(
        default,
        alias = "expiry",
        alias = "duration_seconds",
        skip_serializing_if = "Option::is_none"
    )]
    pub expiry_seconds: Option<u64>,

    /// Direct max events on instance (alternative to test_mode.max_events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events: Option<u64>,

    /// Direct prior mode on instance (alternative to test_mode.prior_mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_mode: Option<OperationalMode>,
}

/// Prometheus and OpenMetrics metrics endpoint configuration (SPEC §15).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Whether the metrics HTTP/TCP endpoint is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Bind address for the metrics endpoint (e.g. "127.0.0.1:9100").
    /// Bound to loopback by default.
    #[serde(default = "default_metrics_endpoint")]
    pub endpoint: String,

    /// HTTP request path for metrics scraping (e.g. "/metrics"). Defaults to "/metrics".
    #[serde(default = "default_metrics_path")]
    pub path: String,
}

fn default_metrics_endpoint() -> String {
    "127.0.0.1:9100".to_string()
}

fn default_metrics_path() -> String {
    "/metrics".to_string()
}

/// Operational diagnostic modes (SPEC §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationalMode {
    Production,
    Debug,
    Test,
}

impl fmt::Display for OperationalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Production => write!(f, "production"),
            Self::Debug => write!(f, "debug"),
            Self::Test => write!(f, "test"),
        }
    }
}

fn default_operational_mode() -> OperationalMode {
    OperationalMode::Production
}

/// Documented maximum test run duration in seconds (24 hours = 86,400s).
pub const MAX_TEST_DURATION_SECONDS: u64 = 86_400;

/// Default test run duration in seconds if not specified (5 minutes = 300s).
pub const DEFAULT_TEST_DURATION_SECONDS: u64 = 300;

/// Documented maximum events recorded in a test run before reaching bound (1,000,000 events).
pub const MAX_TEST_EVENTS: u64 = 1_000_000;

/// Default maximum events recorded in a test run (10,000 events).
pub const DEFAULT_TEST_MAX_EVENTS: u64 = 10_000;

/// Maximum allowed YAML configuration file size in bytes (1 MiB).
pub const MAX_CONFIG_YAML_BYTES: usize = 1024 * 1024;

/// Maximum allowed queue size in packets for `BufferConfig`.
pub const MAX_BUFFER_QUEUE_SIZE: usize = 1_000_000;

/// Maximum allowed packet size in bytes for `BufferConfig` (16 MiB).
pub const MAX_BUFFER_PACKET_SIZE: usize = 16 * 1024 * 1024;

/// Maximum allowed preview length in bytes for sequence and inspection previews (64 KiB).
pub const MAX_PREVIEW_BYTES: usize = 65_536;

/// Maximum allowed protocol inspection depth in bytes (1 MiB).
pub const MAX_INSPECT_BYTES: usize = 1024 * 1024;

/// Test mode configuration parameters (SPEC §10).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TestModeConfig {
    /// Correlation identifier spanning multiple relays.
    #[serde(
        default,
        alias = "correlation",
        skip_serializing_if = "Option::is_none"
    )]
    pub correlation_id: Option<String>,

    /// Configured test run expiry / duration in seconds.
    #[serde(
        default,
        alias = "expiry",
        alias = "duration",
        alias = "duration_seconds",
        skip_serializing_if = "Option::is_none"
    )]
    pub expiry_seconds: Option<u64>,

    /// Configured event limit for the test run before reaching bound.
    #[serde(
        default,
        alias = "events_bound",
        alias = "event_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_events: Option<u64>,

    /// Diagnostic profile to revert to upon expiry or reaching bounds (defaults to production).
    #[serde(
        default,
        alias = "revert_to",
        alias = "prior_level",
        skip_serializing_if = "Option::is_none"
    )]
    pub prior_mode: Option<OperationalMode>,
}

impl InstanceConfig {
    /// Resolved correlation identifier for test mode.
    #[must_use]
    pub fn resolved_correlation_id(&self) -> Option<&str> {
        self.test_mode
            .as_ref()
            .and_then(|t| t.correlation_id.as_deref())
            .or(self.correlation_id.as_deref())
    }

    /// Resolved expiry in seconds for test mode.
    #[must_use]
    pub fn resolved_expiry_seconds(&self) -> Option<u64> {
        self.test_mode
            .as_ref()
            .and_then(|t| t.expiry_seconds)
            .or(self.expiry_seconds)
    }

    /// Resolved max events bound for test mode.
    #[must_use]
    pub fn resolved_max_events(&self) -> Option<u64> {
        self.test_mode
            .as_ref()
            .and_then(|t| t.max_events)
            .or(self.max_events)
    }

    /// Resolved prior operational mode to return to upon test expiry.
    #[must_use]
    pub fn resolved_prior_mode(&self) -> OperationalMode {
        self.test_mode
            .as_ref()
            .and_then(|t| t.prior_mode)
            .or(self.prior_mode)
            .unwrap_or(OperationalMode::Production)
    }
}

/// Management plane configuration (SPEC §9).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManagementConfig {
    /// Whether the management plane is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Bind address or socket path (e.g. "127.0.0.1:9090" or "/run/rer/mgmt.sock").
    pub endpoint: String,

    /// Optional authentication token for remote management.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<SecretString>,

    /// Optional TLS configuration for remote management.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
}

fn default_true() -> bool {
    true
}

/// TLS configuration for management traffic encryption.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Path to TLS certificate file.
    pub cert_file: String,

    /// Path to TLS private key file.
    pub key_file: String,
}

/// Configuration for a forwarding stream (SPEC §5).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    /// Unique identity of the stream.
    pub id: String,

    /// Optional description of the stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Stream forwarding source.
    pub source: EndpointConfig,

    /// Stream destination endpoint (conflicts with `destinations`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<EndpointConfig>,

    /// Multiple destination endpoints for fan-out (conflicts with `destination`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destinations: Option<Vec<EndpointConfig>>,

    /// Optional stream-level buffer and queue limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer: Option<BufferConfig>,

    /// Optional sequence extraction and tracking configuration (SPEC §8). Off by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<SequenceConfig>,

    /// Optional packet inspection and preview configuration (SPEC §8). Off by default.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "preview")]
    pub inspection: Option<InspectionConfig>,

    /// Optional CCSDS Space Packet parsing, validation, and sequence tracking configuration (SPEC §14). Off by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccsds: Option<CcsdsConfig>,

    /// Optional MAVLink packet inspection, validation, and sequence tracking configuration (SPEC §14, §8). Off by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mavlink: Option<MavlinkConfig>,

    /// Optional RTP packet inspection, validation, and sequence tracking configuration (SPEC §5, §8, §14). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_rtp_config"
    )]
    pub rtp: Option<RtpConfig>,

    /// Optional MQTT packet inspection and framing configuration (SPEC §5, §8, §14). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_mqtt_config"
    )]
    pub mqtt: Option<MqttConfig>,

    /// Optional KISS framing and AX.25 inspection configuration (SPEC §5, §8, §14). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_kiss_config"
    )]
    pub kiss: Option<KissConfig>,

    /// Optional Modbus TCP MBAP framing, inspection, and filtering configuration (SPEC §5, §8, §14). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_modbus_config"
    )]
    pub modbus: Option<ModbusConfig>,

    /// Optional DNP3 FT3 framing, CRC validation, inspection, and filtering configuration (SPEC §5, §8, §14). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_dnp3_config"
    )]
    pub dnp3: Option<Dnp3Config>,

    /// Optional QUIC packet inspection, filtering, and redaction configuration (SPEC §8, §14). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_quic_config"
    )]
    pub quic: Option<QuicConfig>,

    /// Optional framing mode for TCP streams ("length_prefix", "ccsds", "mavlink", "mqtt", "kiss", "modbus_tcp", or "dnp3"). Defaults to length_prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,

    /// Optional multicast socket and egress configuration (SPEC §5). Off by default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_multicast_config"
    )]
    pub multicast: Option<MulticastConfig>,
}

const fn default_mqtt_max_packet_size() -> usize {
    65_536
}

/// Configuration for MQTT packet parsing, validation, and framing (SPEC §5, §8, §14, Task RER-F-058).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MqttConfig {
    /// Enable MQTT header parsing and validation. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Validate packet type flags strictly against OASIS specifications. Defaults to true.
    #[serde(
        default = "default_true",
        alias = "strict_flags",
        alias = "validate_header_flags"
    )]
    pub validate_flags: bool,

    /// Maximum allowed packet length in octets (bounds buffer allocations). Defaults to 65,536.
    #[serde(
        default = "default_mqtt_max_packet_size",
        alias = "max_size",
        alias = "max_frame_size"
    )]
    pub max_packet_size: usize,

    /// When true, packets failing validation are forwarded unchanged to destinations. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,

    /// Optional framing mode override ("length_prefix", "ccsds", "mavlink", or "mqtt").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,
}

impl Default for MqttConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            validate_flags: true,
            max_packet_size: 65_536,
            passthrough_on_error: false,
            framing: None,
        }
    }
}

impl MqttConfig {
    /// Returns true if validation is enabled for MQTT packets.
    #[must_use]
    pub fn is_validation_enabled(&self) -> bool {
        self.enabled && self.validate_flags
    }
}

fn deserialize_optional_mqtt_config<'de, D>(deserializer: D) -> Result<Option<MqttConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MqttConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for MqttConfigVisitor {
        type Value = Option<MqttConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or an MQTT configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(MqttConfig::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(MqttConfig::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(MqttConfig {
                enabled: v,
                ..MqttConfig::default()
            }))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config =
                MqttConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(MqttConfigVisitor)
}

/// Configuration for KISS framing and AX.25 packet inspection (SPEC §5, §8, §14, Task RER-F-062).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KissConfig {
    /// Enable KISS framing and processing. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Enable passive AX.25 packet inspection for amateur radio, APRS, etc. Defaults to true.
    #[serde(
        default = "default_true",
        alias = "ax25",
        alias = "inspect",
        alias = "inspect_ax25"
    )]
    pub inspect_ax25: bool,

    /// Optional KISS TNC port filter (0–15). If set, only frames matching this port are forwarded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "port",
        alias = "filter_port"
    )]
    pub port_filter: Option<u32>,

    /// When true, packets failing AX.25 validation are forwarded unchanged to destinations. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,

    /// Optional framing mode override ("length_prefix", "ccsds", "mavlink", "mqtt", or "kiss").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,
}

impl Default for KissConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            inspect_ax25: true,
            port_filter: None,
            passthrough_on_error: false,
            framing: None,
        }
    }
}

fn deserialize_optional_kiss_config<'de, D>(deserializer: D) -> Result<Option<KissConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct KissConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for KissConfigVisitor {
        type Value = Option<KissConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or a KISS configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(KissConfig::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(KissConfig::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(KissConfig {
                enabled: v,
                ..KissConfig::default()
            }))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config =
                KissConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(KissConfigVisitor)
}

const fn default_modbus_max_frame_size() -> usize {
    crate::modbus::MODBUS_MAX_FRAME_LEN
}

/// Configuration for Modbus TCP MBAP framing, inspection, and filtering (SPEC §5, §8, §14, Task RER-F-076).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModbusConfig {
    /// Enable Modbus TCP MBAP inspection and validation. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Enforce Protocol ID == 0x0000. Defaults to true.
    #[serde(default = "default_true", alias = "protocol_id")]
    pub validate_protocol_id: bool,

    /// Validate MBAP length field bounds (2..=254) and frame length consistency. Defaults to true.
    #[serde(default = "default_true", alias = "length")]
    pub validate_length: bool,

    /// Optional allowlist of Unit IDs (0..=255) to accept. If None, all unit IDs are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_unit_ids",
        alias = "unit_ids",
        alias = "filter_units"
    )]
    pub filter_unit_ids: Option<Vec<u8>>,

    /// Optional allowlist of Modbus function codes (0..=127) to accept. If None, all function codes are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_function_codes",
        alias = "function_codes",
        alias = "allowed_functions"
    )]
    pub filter_function_codes: Option<Vec<u8>>,

    /// Maximum allowed Modbus TCP ADU length in octets. Defaults to 260 (`MODBUS_MAX_FRAME_LEN`).
    #[serde(
        default = "default_modbus_max_frame_size",
        alias = "max_size",
        alias = "max_packet_size"
    )]
    pub max_frame_size: usize,

    /// When true, frames failing Modbus validation are forwarded unchanged to destinations. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,

    /// Optional framing mode override ("modbus_tcp", "length_prefix", etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,
}

impl Default for ModbusConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            validate_protocol_id: true,
            validate_length: true,
            filter_unit_ids: None,
            filter_function_codes: None,
            max_frame_size: crate::modbus::MODBUS_MAX_FRAME_LEN,
            passthrough_on_error: false,
            framing: None,
        }
    }
}

fn deserialize_optional_modbus_config<'de, D>(
    deserializer: D,
) -> Result<Option<ModbusConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ModbusConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for ModbusConfigVisitor {
        type Value = Option<ModbusConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or a Modbus configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(ModbusConfig::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(ModbusConfig::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(ModbusConfig {
                enabled: v,
                ..ModbusConfig::default()
            }))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config =
                ModbusConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(ModbusConfigVisitor)
}

const fn default_dnp3_max_frame_size() -> usize {
    crate::dnp3::DNP3_MAX_FRAME_LEN
}

/// Configuration for DNP3 FT3 framing, CRC validation, inspection, and filtering (SPEC §5, §8, §14, Task RER-F-076).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Dnp3Config {
    /// Enable DNP3 FT3 inspection and validation. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Validate 16-bit CRCs on FT3 header and user data blocks. Defaults to true.
    #[serde(default = "default_true", alias = "crc")]
    pub validate_crc: bool,

    /// Optional allowlist of DNP3 source station addresses (0..=65535). If None, all sources are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_sources",
        alias = "sources"
    )]
    pub filter_sources: Option<Vec<u16>>,

    /// Optional allowlist of DNP3 destination station addresses (0..=65535). If None, all destinations are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_destinations",
        alias = "destinations"
    )]
    pub filter_destinations: Option<Vec<u16>>,

    /// Maximum allowed DNP3 FT3 LPDU length in octets. Defaults to 292 (`DNP3_MAX_FRAME_LEN`).
    #[serde(
        default = "default_dnp3_max_frame_size",
        alias = "max_size",
        alias = "max_packet_size"
    )]
    pub max_frame_size: usize,

    /// When true, frames failing DNP3 validation are forwarded unchanged to destinations. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,

    /// Optional framing mode override ("dnp3", "length_prefix", etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,
}

impl Default for Dnp3Config {
    fn default() -> Self {
        Self {
            enabled: true,
            validate_crc: true,
            filter_sources: None,
            filter_destinations: None,
            max_frame_size: crate::dnp3::DNP3_MAX_FRAME_LEN,
            passthrough_on_error: false,
            framing: None,
        }
    }
}

fn deserialize_optional_dnp3_config<'de, D>(deserializer: D) -> Result<Option<Dnp3Config>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Dnp3ConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for Dnp3ConfigVisitor {
        type Value = Option<Dnp3Config>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or a DNP3 configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(Dnp3Config::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(Dnp3Config::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(Dnp3Config {
                enabled: v,
                ..Dnp3Config::default()
            }))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config =
                Dnp3Config::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(Dnp3ConfigVisitor)
}

/// Configuration for QUIC packet inspection, filtering, and Connection ID redaction (SPEC §8, §14).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuicConfig {
    /// Enable QUIC packet inspection. Defaults to true when `quic` is configured.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Optional fixed length in bytes of Destination Connection IDs in Short Header (1-RTT) packets (0..=20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_short_dcid_len: Option<usize>,

    /// Optional allowlist of Connection IDs (as hexadecimal strings) to forward.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_connection_ids: Option<Vec<String>>,

    /// Optional allowlist of 32-bit QUIC versions to forward (e.g. `[1]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_versions: Option<Vec<u32>>,

    /// Optional allowlist of packet types ("initial", "0rtt", "handshake", "retry", "version_negotiation", "short").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_packet_types: Option<Vec<String>>,

    /// Redact Connection ID strings in emitted diagnostic events. Defaults to false.
    #[serde(default)]
    pub redact_connection_ids: bool,

    /// Forward datagrams unmodified when QUIC parsing encounters malformed headers. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            fixed_short_dcid_len: None,
            filter_connection_ids: None,
            filter_versions: None,
            filter_packet_types: None,
            redact_connection_ids: false,
            passthrough_on_error: false,
        }
    }
}

fn deserialize_optional_quic_config<'de, D>(deserializer: D) -> Result<Option<QuicConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct QuicConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for QuicConfigVisitor {
        type Value = Option<QuicConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or a QUIC configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(QuicConfig::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(QuicConfig::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(QuicConfig {
                enabled: v,
                ..QuicConfig::default()
            }))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config =
                QuicConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(QuicConfigVisitor)
}

/// Configuration for MAVLink packet inspection, validation, and sequence tracking (SPEC §14, §8).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MavlinkConfig {
    /// Enable MAVLink packet inspection and validation. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Track sequence continuity independently per (sysid, compid) endpoint. Defaults to true.
    #[serde(
        default = "default_true",
        alias = "sequence_tracking",
        alias = "track_sequence"
    )]
    pub track_sequences: bool,

    /// Enforce valid MAVLink magic start byte (0xFE for v1, 0xFD for v2). Defaults to true.
    #[serde(default = "default_true")]
    pub validate_magic: bool,

    /// Optional allowlist of System IDs (sysid) to accept and track. If None, all are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_systems",
        alias = "systems"
    )]
    pub filter_systems: Option<Vec<u8>>,

    /// Optional allowlist of Component IDs (compid) to accept and track. If None, all are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_components",
        alias = "components"
    )]
    pub filter_components: Option<Vec<u8>>,

    /// When true, datagrams failing MAVLink validation are forwarded unchanged to destination. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,

    /// Optional framing mode override ("length_prefix", "ccsds", or "mavlink").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,
}

impl Default for MavlinkConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            track_sequences: true,
            validate_magic: true,
            filter_systems: None,
            filter_components: None,
            passthrough_on_error: false,
            framing: None,
        }
    }
}

impl MavlinkConfig {
    /// Returns true if sequence tracking is enabled for MAVLink.
    #[must_use]
    pub fn is_sequence_tracking_enabled(&self) -> bool {
        self.enabled && self.track_sequences
    }
}

/// Configuration for RTP packet inspection, validation, and sequence tracking (SPEC §5, §8, §14).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RtpConfig {
    /// Enable RTP packet inspection and validation. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Optional expected payload type (0 to 127).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_type: Option<u8>,

    /// Track sequence continuity independently per SSRC. Defaults to true.
    #[serde(
        default = "default_true",
        alias = "sequence_tracking",
        alias = "track_sequence"
    )]
    pub track_sequences: bool,

    /// When true, datagrams failing RTP validation are forwarded unchanged to destination. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,
}

impl Default for RtpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            payload_type: None,
            track_sequences: true,
            passthrough_on_error: false,
        }
    }
}

impl RtpConfig {
    /// Returns true if sequence tracking is enabled for RTP.
    #[must_use]
    pub fn is_sequence_tracking_enabled(&self) -> bool {
        self.enabled && self.track_sequences
    }
}

fn deserialize_optional_rtp_config<'de, D>(deserializer: D) -> Result<Option<RtpConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct RtpConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for RtpConfigVisitor {
        type Value = Option<RtpConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or an RTP configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(RtpConfig::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(RtpConfig::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(RtpConfig {
                enabled: v,
                ..RtpConfig::default()
            }))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config = RtpConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(RtpConfigVisitor)
}

/// Multicast socket and egress configuration options (SPEC §5).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct MulticastConfig {
    /// Local network interface IP address or interface name for multicast membership or transmission (e.g. "192.168.1.10" or "0.0.0.0").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,

    /// Source IP address for Source-Specific Multicast (SSM / IGMPv3, RFC 4607).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,

    /// Multicast Time-to-Live (IPv4) or Hop Limit (IPv6) for egress datagrams (1..=255). Defaults to 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,

    /// Enable loopback of transmitted multicast datagrams to local host sockets. Defaults to false.
    #[serde(default)]
    pub loopback: bool,
}

fn deserialize_optional_multicast_config<'de, D>(
    deserializer: D,
) -> Result<Option<MulticastConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MulticastConfigVisitor;

    impl<'de> serde::de::Visitor<'de> for MulticastConfigVisitor {
        type Value = Option<MulticastConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, null, or a multicast configuration mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(MulticastConfig::default()))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(MulticastConfig::default()))
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v {
                Ok(Some(MulticastConfig::default()))
            } else {
                Ok(None)
            }
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let config =
                MulticastConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(Some(config))
        }
    }

    deserializer.deserialize_any(MulticastConfigVisitor)
}

/// Configuration for CCSDS Space Packet parsing, validation, and sequence tracking (SPEC §14).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CcsdsConfig {
    /// Enable CCSDS primary header parsing and validation. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Enforce Packet Version Number == 0. Defaults to true.
    #[serde(default = "default_true", alias = "version")]
    pub validate_version: bool,

    /// Validate that datagram size matches Packet Data Length + 7. Defaults to true.
    #[serde(default = "default_true", alias = "length")]
    pub validate_length: bool,

    /// Track sequence continuity independently per APID. Defaults to true.
    #[serde(
        default = "default_true",
        alias = "sequence_tracking",
        alias = "track_sequence"
    )]
    pub track_sequences: bool,

    /// Optional allowlist of APIDs to accept/track. If None, all APIDs are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed_apids",
        alias = "apids"
    )]
    pub filter_apids: Option<Vec<u16>>,

    /// Exclude idle packets (APID 2047 / 0x7FF) from sequence tracking and gap alerts. Defaults to true.
    #[serde(default = "default_true", alias = "ignore_idle", alias = "filter_idle")]
    pub ignore_idle_apid: bool,

    /// When true, datagrams failing CCSDS validation are forwarded unchanged to destination. Defaults to false.
    #[serde(default, alias = "passthrough")]
    pub passthrough_on_error: bool,

    /// Optional framing mode override ("length_prefix" or "ccsds").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,
}

impl Default for CcsdsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            validate_version: true,
            validate_length: true,
            track_sequences: true,
            filter_apids: None,
            ignore_idle_apid: true,
            passthrough_on_error: false,
            framing: None,
        }
    }
}

impl StreamConfig {
    /// Returns the effective framing mode for the source endpoint.
    #[must_use]
    pub fn source_framing(&self) -> FramingMode {
        self.source
            .framing
            .or(self.framing)
            .or_else(|| self.ccsds.as_ref().and_then(|c| c.framing))
            .or_else(|| self.mavlink.as_ref().and_then(|m| m.framing))
            .or_else(|| self.mqtt.as_ref().and_then(|m| m.framing))
            .or_else(|| self.kiss.as_ref().and_then(|k| k.framing))
            .or_else(|| self.modbus.as_ref().and_then(|m| m.framing))
            .or_else(|| self.dnp3.as_ref().and_then(|d| d.framing))
            .unwrap_or_default()
    }

    /// Returns the effective framing mode for a destination endpoint.
    #[must_use]
    pub fn destination_framing(&self, dest: &EndpointConfig) -> FramingMode {
        dest.framing
            .or(self.framing)
            .or_else(|| self.ccsds.as_ref().and_then(|c| c.framing))
            .or_else(|| self.mavlink.as_ref().and_then(|m| m.framing))
            .or_else(|| self.mqtt.as_ref().and_then(|m| m.framing))
            .or_else(|| self.kiss.as_ref().and_then(|k| k.framing))
            .or_else(|| self.modbus.as_ref().and_then(|m| m.framing))
            .or_else(|| self.dnp3.as_ref().and_then(|d| d.framing))
            .unwrap_or_default()
    }
}

/// Supported byte orders for binary sequence extraction (SPEC §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    #[default]
    #[serde(alias = "big", alias = "be", alias = "network")]
    BigEndian,
    #[serde(alias = "little", alias = "le")]
    LittleEndian,
}

impl fmt::Display for ByteOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BigEndian => write!(f, "big_endian"),
            Self::LittleEndian => write!(f, "little_endian"),
        }
    }
}

/// Configuration for packet sequence extraction and continuity tracking (SPEC §8).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SequenceConfig {
    /// Whether sequence tracking is enabled. Defaults to true when this section is present.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Byte offset of the sequence number in packet payload (0-indexed). Defaults to 0.
    #[serde(default)]
    pub offset: usize,

    /// Width of the sequence field in bytes (1, 2, 4, or 8). Defaults to 4.
    #[serde(default = "default_sequence_width")]
    pub width: usize,

    /// Byte order of the sequence number field. Defaults to big-endian (network byte order).
    #[serde(default)]
    pub byte_order: ByteOrder,

    /// Optional sequence rollover / modulus value (e.g. 65536 for 16-bit). Defaults to 2^(8*width).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollover_threshold: Option<u64>,

    /// Opt-in hexadecimal preview of payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex_preview: Option<bool>,

    /// Opt-in ASCII preview of payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ascii_preview: Option<bool>,

    /// Maximum length in bytes for previews (length-bounded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_preview_bytes: Option<usize>,
}

pub fn default_sequence_width() -> usize {
    4
}

/// Opt-in packet inspection and payload preview configuration (SPEC §8, §14).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InspectionConfig {
    /// Whether hexadecimal payload previews are enabled. Defaults to false (opt-in).
    #[serde(default, alias = "hex")]
    pub hex_preview: bool,

    /// Whether ASCII payload previews are enabled. Defaults to false (opt-in).
    #[serde(default, alias = "ascii")]
    pub ascii_preview: bool,

    /// Maximum length in bytes for previews (length-bounded). Defaults to 64 bytes.
    #[serde(
        default = "default_max_preview_bytes",
        alias = "max_bytes",
        alias = "max_length"
    )]
    pub max_preview_bytes: usize,

    /// Optional BPv7 passive bundle inspection configuration (SPEC §14, §8). Defaults to None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bpv7: Option<Bpv7InspectionConfig>,

    /// Optional LTP passive segment inspection configuration (SPEC §14, §8). Defaults to None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ltp: Option<LtpInspectionConfig>,

    /// Optional SRT passive inspection configuration (SPEC §14, §8). Defaults to None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srt: Option<SrtInspectionConfig>,
}

pub fn default_max_preview_bytes() -> usize {
    64
}

pub fn default_max_inspect_bytes() -> usize {
    4096
}

/// Opt-in BPv7 passive inspection configuration (SPEC §14, §8).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bpv7InspectionConfig {
    /// Whether BPv7 inspection is enabled. Defaults to true when bpv7 section is present.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Maximum number of bytes to inspect for BPv7 headers. Defaults to 4096.
    #[serde(
        default = "default_max_inspect_bytes",
        alias = "max_bytes",
        alias = "max_inspect"
    )]
    pub max_inspect_bytes: usize,

    /// Whether to extract destination and source endpoint identifiers (EIDs). Defaults to true.
    #[serde(default = "default_true")]
    pub extract_eids: bool,
}

impl Default for Bpv7InspectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_inspect_bytes: default_max_inspect_bytes(),
            extract_eids: true,
        }
    }
}

/// Opt-in LTP passive inspection configuration (SPEC §14, §8).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LtpInspectionConfig {
    /// Whether LTP inspection is enabled. Defaults to true when ltp section is present.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Maximum number of bytes to inspect for LTP headers. Defaults to 4096.
    #[serde(
        default = "default_max_inspect_bytes",
        alias = "max_bytes",
        alias = "max_inspect"
    )]
    pub max_inspect_bytes: usize,
}

impl Default for LtpInspectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_inspect_bytes: default_max_inspect_bytes(),
        }
    }
}

pub fn default_srt_max_inspect_bytes() -> usize {
    512
}

/// Opt-in SRT passive inspection configuration (SPEC §14, §8).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SrtInspectionConfig {
    /// Whether SRT inspection is enabled. Defaults to true when srt section is present.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Maximum number of bytes to inspect for SRT headers and extensions. Defaults to 512.
    #[serde(
        default = "default_srt_max_inspect_bytes",
        alias = "max_bytes",
        alias = "max_inspect"
    )]
    pub max_inspect_bytes: usize,

    /// Whether to extract Stream ID (SID) strings from handshake extension records. Defaults to true.
    #[serde(default = "default_true")]
    pub extract_stream_id: bool,
}

impl Default for SrtInspectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_inspect_bytes: default_srt_max_inspect_bytes(),
            extract_stream_id: true,
        }
    }
}

impl Default for SequenceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            offset: 0,
            width: 4,
            byte_order: ByteOrder::BigEndian,
            rollover_threshold: None,
            hex_preview: None,
            ascii_preview: None,
            max_preview_bytes: None,
        }
    }
}

impl Default for InspectionConfig {
    fn default() -> Self {
        Self {
            hex_preview: false,
            ascii_preview: false,
            max_preview_bytes: 64,
            bpv7: None,
            ltp: None,
            srt: None,
        }
    }
}

/// Network endpoint configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    /// Transport protocol ("udp" or "tcp").
    pub transport: TransportType,

    /// Network endpoint address in "host:port" format (e.g. "127.0.0.1:5000").
    pub address: String,

    /// Connection mode ("listen" or "connect").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ConnectionMode>,

    /// Optional framing mode for TCP endpoints ("length_prefix", "ccsds", "mavlink", "mqtt", or "kiss"). Defaults to length_prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framing: Option<FramingMode>,

    /// Optional multicast configuration for UDP endpoints (SPEC §5).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_multicast_config"
    )]
    pub multicast: Option<MulticastConfig>,
}

/// Framing modes for TCP streams (SPEC §5, §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum FramingMode {
    /// Standard 4-byte big-endian length prefix (default).
    #[default]
    #[serde(alias = "default", alias = "length_prefix", alias = "length_prefixed")]
    LengthPrefix,
    /// CCSDS Space Packet length-based framing (packet data length field + 7 bytes).
    #[serde(alias = "CCSDS")]
    Ccsds,
    /// MAVLink self-delimiting packet framing (MAVLink 1 and MAVLink 2).
    #[serde(
        alias = "MAVLink",
        alias = "mavlink",
        alias = "mavlink1",
        alias = "mavlink2"
    )]
    Mavlink,
    /// MQTT packet framing (OASIS MQTT 3.1.1 and MQTT 5.0).
    #[serde(alias = "MQTT", alias = "mqtt")]
    Mqtt,
    /// KISS framing (FEND-delimited with byte escaping).
    #[serde(alias = "KISS", alias = "kiss")]
    Kiss,
    /// Modbus TCP MBAP framing (7-octet MBAP header with 16-bit length field).
    #[serde(
        alias = "MODBUS",
        alias = "modbus",
        alias = "modbus_tcp",
        alias = "MODBUS_TCP",
        alias = "ModbusTcp"
    )]
    ModbusTcp,
    /// DNP3 FT3 link framing (sync octets 0x05 0x64 with CRC verification).
    #[serde(alias = "DNP3", alias = "dnp3", alias = "dnp3_tcp", alias = "Dnp3")]
    Dnp3,
}

impl fmt::Display for FramingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthPrefix => write!(f, "length_prefix"),
            Self::Ccsds => write!(f, "ccsds"),
            Self::Mavlink => write!(f, "mavlink"),
            Self::Mqtt => write!(f, "mqtt"),
            Self::Kiss => write!(f, "kiss"),
            Self::ModbusTcp => write!(f, "modbus_tcp"),
            Self::Dnp3 => write!(f, "dnp3"),
        }
    }
}

/// Supported transport protocols (SPEC §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransportType {
    Udp,
    Tcp,
}

impl fmt::Display for TransportType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Udp => write!(f, "udp"),
            Self::Tcp => write!(f, "tcp"),
        }
    }
}

/// Connection modes for endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    Listen,
    Connect,
}

/// Logical interface pairing directional streams (SPEC §6).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LogicalInterfaceConfig {
    /// Unique identity of the logical interface.
    pub id: String,

    /// Human-readable label or description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Transmit / uplink stream identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_stream: Option<String>,

    /// Receive / downlink stream identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_stream: Option<String>,
}

/// Buffer and queue bounding configuration (SPEC §17).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BufferConfig {
    /// Maximum queue size in packets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queue_size: Option<usize>,

    /// Maximum packet size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_packet_size: Option<usize>,

    /// Drop policy under queue exhaustion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_policy: Option<DropPolicy>,
}

/// Drop policies under queue exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DropPolicy {
    DropOldest,
    DropNewest,
    Reject,
}

/// A validation error reporting the exact path and reason for the failure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationError {
    /// Path to the invalid field (e.g. "instances[0].streams[1].source.address").
    pub path: String,
    /// Explanation of why the field or configuration is invalid.
    pub reason: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.reason)
    }
}

/// Machine-readable validation report for automation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationReport {
    /// True if configuration is valid; false if any errors exist.
    pub valid: bool,
    /// List of validation errors.
    pub errors: Vec<ValidationError>,
    /// Effective configuration with defaults resolved and secrets redacted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_config: Option<Config>,
}

impl Config {
    /// Reads a YAML configuration file while enforcing `MAX_CONFIG_YAML_BYTES`.
    pub fn load_yaml_file(path: &std::path::Path) -> Result<String, ValidationError> {
        use std::io::Read;

        let file = std::fs::File::open(path).map_err(|err| ValidationError {
            path: "file".to_string(),
            reason: format!("failed to read '{}': {}", path.display(), err),
        })?;

        if let Ok(meta) = file.metadata() {
            if meta.len() > MAX_CONFIG_YAML_BYTES as u64 {
                return Err(ValidationError {
                    path: "file".to_string(),
                    reason: format!(
                        "configuration file '{}' size ({} bytes) exceeds maximum allowed size ({} bytes)",
                        path.display(),
                        meta.len(),
                        MAX_CONFIG_YAML_BYTES
                    ),
                });
            }
        }

        let mut buf = Vec::new();
        file.take((MAX_CONFIG_YAML_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|err| ValidationError {
                path: "file".to_string(),
                reason: format!("failed to read '{}': {}", path.display(), err),
            })?;

        if buf.len() > MAX_CONFIG_YAML_BYTES {
            return Err(ValidationError {
                path: "file".to_string(),
                reason: format!(
                    "configuration file '{}' exceeds maximum allowed size ({} bytes)",
                    path.display(),
                    MAX_CONFIG_YAML_BYTES
                ),
            });
        }

        String::from_utf8(buf).map_err(|err| ValidationError {
            path: "file".to_string(),
            reason: format!("failed to read '{}' as UTF-8: {}", path.display(), err),
        })
    }

    /// Parses and deserializes configuration from a YAML string.
    ///
    /// Unknown fields are rejected and reported with their path and reason.
    pub fn from_yaml_str(yaml_str: &str) -> Result<Self, Vec<ValidationError>> {
        if yaml_str.len() > MAX_CONFIG_YAML_BYTES {
            return Err(vec![ValidationError {
                path: "file".to_string(),
                reason: format!(
                    "configuration YAML size ({} bytes) exceeds maximum allowed size ({} bytes)",
                    yaml_str.len(),
                    MAX_CONFIG_YAML_BYTES
                ),
            }]);
        }

        let deserializer = yaml_serde::Deserializer::from_str(yaml_str);
        match serde_path_to_error::deserialize::<_, Self>(deserializer) {
            Ok(config) => Ok(config),
            Err(err) => {
                let path = err.path().to_string();
                let path = if path.is_empty() || path == "." {
                    "file".to_string()
                } else {
                    path
                };
                let reason = err.inner().to_string();
                Err(vec![ValidationError { path, reason }])
            }
        }
    }

    /// Resolves and returns all configured instances (supporting both `instances` and `instance`).
    pub fn all_instances(&self) -> Vec<InstanceConfig> {
        if let Some(inst) = &self.instance {
            vec![inst.clone()]
        } else {
            self.instances.clone()
        }
    }

    /// Performs semantic validation across the configuration.
    ///
    /// Validates duplicate instance/stream IDs, conflicting settings,
    /// endpoint addresses, and referenced stream identities.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errors = Vec::new();

        if self.version.trim().is_empty() {
            errors.push(ValidationError {
                path: "version".to_string(),
                reason: "version must not be empty".to_string(),
            });
        }

        // Validate instance vs instances
        if self.instance.is_some() && !self.instances.is_empty() {
            errors.push(ValidationError {
                path: "instances".to_string(),
                reason: "conflicting settings: cannot specify both 'instance' and 'instances'"
                    .to_string(),
            });
        } else if self.instance.is_none() && self.instances.is_empty() {
            errors.push(ValidationError {
                path: "instances".to_string(),
                reason: "at least one instance must be configured".to_string(),
            });
            return errors;
        }

        let instances_to_check = if let Some(inst) = &self.instance {
            vec![(None, inst)]
        } else {
            self.instances
                .iter()
                .enumerate()
                .map(|(i, inst)| (Some(i), inst))
                .collect()
        };

        let mut seen_instance_ids = HashSet::new();
        let mut global_stream_ids = HashSet::new();

        for (idx_opt, inst) in instances_to_check {
            let inst_prefix = match idx_opt {
                Some(i) => format!("instances[{}]", i),
                None => "instance".to_string(),
            };

            // Check instance ID
            if inst.id.trim().is_empty() {
                errors.push(ValidationError {
                    path: format!("{}.id", inst_prefix),
                    reason: "instance id must not be empty".to_string(),
                });
            } else if !seen_instance_ids.insert(inst.id.clone()) {
                errors.push(ValidationError {
                    path: format!("{}.id", inst_prefix),
                    reason: format!("duplicate instance identity '{}'", inst.id),
                });
            }

            // Check management
            if let Some(mgmt) = &inst.management {
                let mgmt_prefix = format!("{}.management", inst_prefix);
                if mgmt.enabled && mgmt.endpoint.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{}.endpoint", mgmt_prefix),
                        reason: "management endpoint must not be empty when enabled".to_string(),
                    });
                } else if mgmt.enabled && is_remote_endpoint(&mgmt.endpoint) {
                    validate_endpoint_address(
                        &mgmt.endpoint,
                        &format!("{}.endpoint", mgmt_prefix),
                        &mut errors,
                    );
                }
                if mgmt.enabled && is_remote_endpoint(&mgmt.endpoint) {
                    if mgmt
                        .auth_token
                        .as_ref()
                        .map(|t| t.expose_secret().trim().is_empty())
                        .unwrap_or(true)
                    {
                        errors.push(ValidationError {
                            path: format!("{}.auth_token", mgmt_prefix),
                            reason: format!(
                                "remote management endpoint '{}' requires authentication; 'auth_token' must be configured",
                                mgmt.endpoint
                            ),
                        });
                    }
                    if mgmt.tls.is_none() {
                        errors.push(ValidationError {
                            path: format!("{}.tls", mgmt_prefix),
                            reason: format!(
                                "remote management endpoint '{}' requires encryption; 'tls' with cert_file and key_file must be configured",
                                mgmt.endpoint
                            ),
                        });
                    }
                }
                if let Some(tls) = &mgmt.tls {
                    if tls.cert_file.trim().is_empty() {
                        errors.push(ValidationError {
                            path: format!("{}.tls.cert_file", mgmt_prefix),
                            reason: "cert_file must not be empty".to_string(),
                        });
                    }
                    if tls.key_file.trim().is_empty() {
                        errors.push(ValidationError {
                            path: format!("{}.tls.key_file", mgmt_prefix),
                            reason: "key_file must not be empty".to_string(),
                        });
                    }
                }
            }

            // Check metrics configuration
            if let Some(metrics) = &inst.metrics {
                let metrics_prefix = format!("{}.metrics", inst_prefix);
                if metrics.enabled {
                    if metrics.endpoint.trim().is_empty() {
                        errors.push(ValidationError {
                            path: format!("{}.endpoint", metrics_prefix),
                            reason: "metrics endpoint must not be empty when enabled".to_string(),
                        });
                    } else {
                        validate_endpoint_address(
                            &metrics.endpoint,
                            &format!("{}.endpoint", metrics_prefix),
                            &mut errors,
                        );
                    }
                    let path_trimmed = metrics.path.trim();
                    if path_trimmed.is_empty() {
                        errors.push(ValidationError {
                            path: format!("{}.path", metrics_prefix),
                            reason: "metrics path must not be empty when enabled".to_string(),
                        });
                    } else if !path_trimmed.starts_with('/') {
                        errors.push(ValidationError {
                            path: format!("{}.path", metrics_prefix),
                            reason: format!("metrics path '{}' must start with '/'", metrics.path),
                        });
                    } else if path_trimmed
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control())
                    {
                        errors.push(ValidationError {
                            path: format!("{}.path", metrics_prefix),
                            reason: format!(
                                "metrics path '{}' must not contain whitespace or control characters",
                                metrics.path
                            ),
                        });
                    }
                }
            }

            // Check instance buffer
            if let Some(buf) = &inst.buffer {
                validate_buffer(buf, &format!("{}.buffer", inst_prefix), &mut errors);
            }

            // Check test mode bounds and invariants whenever configured
            if let Some(dur) = inst.resolved_expiry_seconds() {
                if dur > MAX_TEST_DURATION_SECONDS {
                    errors.push(ValidationError {
                        path: format!("{}.test_mode.expiry_seconds", inst_prefix),
                        reason: format!(
                            "configured test mode duration ({}s) exceeds maximum allowed duration ({}s)",
                            dur, MAX_TEST_DURATION_SECONDS
                        ),
                    });
                }
                if dur == 0 {
                    errors.push(ValidationError {
                        path: format!("{}.test_mode.expiry_seconds", inst_prefix),
                        reason: "configured test mode duration must be greater than 0".to_string(),
                    });
                }
            }
            if let Some(evs) = inst.resolved_max_events() {
                if evs > MAX_TEST_EVENTS {
                    errors.push(ValidationError {
                        path: format!("{}.test_mode.max_events", inst_prefix),
                        reason: format!(
                            "configured test mode max_events ({}) exceeds maximum allowed ({})",
                            evs, MAX_TEST_EVENTS
                        ),
                    });
                }
                if evs == 0 {
                    errors.push(ValidationError {
                        path: format!("{}.test_mode.max_events", inst_prefix),
                        reason: "configured test mode max_events must be greater than 0"
                            .to_string(),
                    });
                }
            }
            if let Some(corr) = inst.resolved_correlation_id() {
                if corr.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{}.test_mode.correlation_id", inst_prefix),
                        reason: "configured test mode correlation_id must not be empty".to_string(),
                    });
                }
            }

            // Check streams
            let mut inst_stream_ids = HashSet::new();
            for (s_idx, stream) in inst.streams.iter().enumerate() {
                let stream_prefix = format!("{}.streams[{}]", inst_prefix, s_idx);

                // Stream ID check
                if stream.id.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{}.id", stream_prefix),
                        reason: "stream id must not be empty".to_string(),
                    });
                } else {
                    let inserted_in_instance = inst_stream_ids.insert(stream.id.clone());
                    if !inserted_in_instance {
                        errors.push(ValidationError {
                            path: format!("{}.id", stream_prefix),
                            reason: format!("duplicate stream identity '{}'", stream.id),
                        });
                    } else if !global_stream_ids.insert(stream.id.clone()) {
                        errors.push(ValidationError {
                            path: format!("{}.id", stream_prefix),
                            reason: format!(
                                "duplicate stream identity '{}' across instances",
                                stream.id
                            ),
                        });
                    }
                }

                // Stream destination conflicts
                if stream.destination.is_some() && stream.destinations.is_some() {
                    errors.push(ValidationError {
                        path: stream_prefix.clone(),
                        reason: "conflicting settings: cannot specify both 'destination' and 'destinations'".to_string(),
                    });
                } else if stream.destination.is_none() && stream.destinations.is_none() {
                    errors.push(ValidationError {
                        path: stream_prefix.clone(),
                        reason: "missing destination: either 'destination' or 'destinations' must be specified".to_string(),
                    });
                } else if let Some(dests) = &stream.destinations {
                    if dests.is_empty() {
                        errors.push(ValidationError {
                            path: format!("{}.destinations", stream_prefix),
                            reason: "'destinations' list cannot be empty".to_string(),
                        });
                    }
                }

                // Validate source endpoint
                validate_endpoint(
                    &stream.source,
                    &format!("{}.source", stream_prefix),
                    true,
                    &mut errors,
                );

                // Validate destination endpoint(s)
                if let Some(dest) = &stream.destination {
                    validate_endpoint(
                        dest,
                        &format!("{}.destination", stream_prefix),
                        false,
                        &mut errors,
                    );
                }
                if let Some(dests) = &stream.destinations {
                    for (d_idx, dest) in dests.iter().enumerate() {
                        validate_endpoint(
                            dest,
                            &format!("{}.destinations[{}]", stream_prefix, d_idx),
                            false,
                            &mut errors,
                        );
                    }
                }

                // Validate stream buffer
                if let Some(buf) = &stream.buffer {
                    validate_buffer(buf, &format!("{}.buffer", stream_prefix), &mut errors);
                }

                // Validate sequence tracking configuration
                if let Some(ref seq) = stream.sequence {
                    if seq.width != 1 && seq.width != 2 && seq.width != 4 && seq.width != 8 {
                        errors.push(ValidationError {
                            path: format!("{}.sequence.width", stream_prefix),
                            reason: format!(
                                "sequence width {} is invalid; must be 1, 2, 4, or 8 bytes",
                                seq.width
                            ),
                        });
                    }
                    if let Some(thresh) = seq.rollover_threshold {
                        if thresh == 0 {
                            errors.push(ValidationError {
                                path: format!("{}.sequence.rollover_threshold", stream_prefix),
                                reason: "sequence rollover_threshold must be greater than 0"
                                    .to_string(),
                            });
                        }
                    }
                    if let Some(max_bytes) = seq.max_preview_bytes {
                        if max_bytes == 0 {
                            errors.push(ValidationError {
                                path: format!("{}.sequence.max_preview_bytes", stream_prefix),
                                reason: "max_preview_bytes must be greater than 0".to_string(),
                            });
                        } else if max_bytes > MAX_PREVIEW_BYTES {
                            errors.push(ValidationError {
                                path: format!("{}.sequence.max_preview_bytes", stream_prefix),
                                reason: format!(
                                    "max_preview_bytes ({max_bytes}) exceeds maximum allowed ({MAX_PREVIEW_BYTES})"
                                ),
                            });
                        }
                    }
                }

                // Validate packet inspection configuration
                if let Some(ref insp) = stream.inspection {
                    if insp.max_preview_bytes == 0 {
                        errors.push(ValidationError {
                            path: format!("{}.inspection.max_preview_bytes", stream_prefix),
                            reason: "max_preview_bytes must be greater than 0".to_string(),
                        });
                    } else if insp.max_preview_bytes > MAX_PREVIEW_BYTES {
                        errors.push(ValidationError {
                            path: format!("{}.inspection.max_preview_bytes", stream_prefix),
                            reason: format!(
                                "max_preview_bytes ({}) exceeds maximum allowed ({MAX_PREVIEW_BYTES})",
                                insp.max_preview_bytes
                            ),
                        });
                    }
                    if let Some(ref bpv7) = insp.bpv7 {
                        if bpv7.max_inspect_bytes == 0 {
                            errors.push(ValidationError {
                                path: format!("{}.inspection.bpv7.max_inspect_bytes", stream_prefix),
                                reason: "invalid inspection size limit: max_inspect_bytes must be greater than 0".to_string(),
                            });
                        } else if bpv7.max_inspect_bytes > MAX_INSPECT_BYTES {
                            errors.push(ValidationError {
                                path: format!("{}.inspection.bpv7.max_inspect_bytes", stream_prefix),
                                reason: format!(
                                    "invalid inspection size limit: max_inspect_bytes ({}) exceeds maximum allowed ({MAX_INSPECT_BYTES})",
                                    bpv7.max_inspect_bytes
                                ),
                            });
                        }
                    }
                    if let Some(ref ltp) = insp.ltp {
                        if ltp.max_inspect_bytes == 0 {
                            errors.push(ValidationError {
                                path: format!("{}.inspection.ltp.max_inspect_bytes", stream_prefix),
                                reason: "invalid inspection size limit: max_inspect_bytes must be greater than 0".to_string(),
                            });
                        } else if ltp.max_inspect_bytes > MAX_INSPECT_BYTES {
                            errors.push(ValidationError {
                                path: format!("{}.inspection.ltp.max_inspect_bytes", stream_prefix),
                                reason: format!(
                                    "invalid inspection size limit: max_inspect_bytes ({}) exceeds maximum allowed ({MAX_INSPECT_BYTES})",
                                    ltp.max_inspect_bytes
                                ),
                            });
                        }
                    }
                    if let Some(ref srt) = insp.srt {
                        if srt.max_inspect_bytes == 0 {
                            errors.push(ValidationError {
                                path: format!("{}.inspection.srt.max_inspect_bytes", stream_prefix),
                                reason: "invalid inspection size limit: max_inspect_bytes must be greater than 0".to_string(),
                            });
                        } else if srt.max_inspect_bytes > MAX_INSPECT_BYTES {
                            errors.push(ValidationError {
                                path: format!("{}.inspection.srt.max_inspect_bytes", stream_prefix),
                                reason: format!(
                                    "invalid inspection size limit: max_inspect_bytes ({}) exceeds maximum allowed ({MAX_INSPECT_BYTES})",
                                    srt.max_inspect_bytes
                                ),
                            });
                        }
                    }
                }

                // Validate CCSDS configuration and check conflicting sequence tracking
                if let Some(ref ccsds) = stream.ccsds {
                    let ccsds_seq_enabled = ccsds.enabled && ccsds.track_sequences;
                    let generic_seq_enabled = stream.sequence.as_ref().is_some_and(|s| s.enabled);

                    if ccsds_seq_enabled && generic_seq_enabled {
                        errors.push(ValidationError {
                            path: format!("{}.ccsds.track_sequences", stream_prefix),
                            reason: "conflicting sequence tracking: both CCSDS sequence tracking and generic sequence tracking cannot be enabled simultaneously".to_string(),
                        });
                    }

                    if let Some(ref apids) = ccsds.filter_apids {
                        for apid in apids {
                            if *apid > 2047 {
                                errors.push(ValidationError {
                                    path: format!("{}.ccsds.filter_apids", stream_prefix),
                                    reason: format!(
                                        "invalid APID {}: APID must be between 0 and 2047",
                                        apid
                                    ),
                                });
                            }
                        }
                    }
                }

                // Validate MAVLink configuration and check conflicting sequence tracking
                if let Some(ref mavlink) = stream.mavlink {
                    let mavlink_seq_enabled = mavlink.enabled && mavlink.track_sequences;
                    let generic_seq_enabled = stream.sequence.as_ref().is_some_and(|s| s.enabled);

                    if mavlink_seq_enabled && generic_seq_enabled {
                        errors.push(ValidationError {
                            path: format!("{}.mavlink.track_sequences", stream_prefix),
                            reason: "conflicting sequence tracking: both MAVLink sequence tracking and generic sequence tracking cannot be enabled simultaneously".to_string(),
                        });
                    }

                    if let Some(ref ccsds) = stream.ccsds {
                        let ccsds_seq_enabled = ccsds.enabled && ccsds.track_sequences;
                        if mavlink_seq_enabled && ccsds_seq_enabled {
                            errors.push(ValidationError {
                                path: format!("{}.mavlink.track_sequences", stream_prefix),
                                reason: "conflicting sequence tracking: both MAVLink sequence tracking and CCSDS sequence tracking cannot be enabled simultaneously".to_string(),
                            });
                        }
                    }

                    if let Some(ref systems) = mavlink.filter_systems {
                        for sysid in systems {
                            if *sysid == 0 {
                                errors.push(ValidationError {
                                    path: format!("{}.mavlink.filter_systems", stream_prefix),
                                    reason: "invalid system ID 0: MAVLink system ID must be between 1 and 255".to_string(),
                                });
                            }
                        }
                    }

                    if let Some(ref components) = mavlink.filter_components {
                        for compid in components {
                            if *compid == 0 {
                                errors.push(ValidationError {
                                    path: format!("{}.mavlink.filter_components", stream_prefix),
                                    reason: "invalid component ID 0: MAVLink component ID must be between 1 and 255".to_string(),
                                });
                            }
                        }
                    }
                }

                // Validate RTP configuration and check conflicting sequence tracking
                if let Some(ref rtp) = stream.rtp {
                    let rtp_seq_enabled = rtp.enabled && rtp.track_sequences;
                    let generic_seq_enabled = stream.sequence.as_ref().is_some_and(|s| s.enabled);

                    if rtp_seq_enabled && generic_seq_enabled {
                        errors.push(ValidationError {
                            path: format!("{}.rtp.track_sequences", stream_prefix),
                            reason: "conflicting sequence tracking: both RTP sequence tracking and generic sequence tracking cannot be enabled simultaneously".to_string(),
                        });
                    }

                    if let Some(ref ccsds) = stream.ccsds {
                        let ccsds_seq_enabled = ccsds.enabled && ccsds.track_sequences;
                        if rtp_seq_enabled && ccsds_seq_enabled {
                            errors.push(ValidationError {
                                path: format!("{}.rtp.track_sequences", stream_prefix),
                                reason: "conflicting sequence tracking: both RTP sequence tracking and CCSDS sequence tracking cannot be enabled simultaneously".to_string(),
                            });
                        }
                    }

                    if let Some(ref mavlink) = stream.mavlink {
                        let mavlink_seq_enabled = mavlink.enabled && mavlink.track_sequences;
                        if rtp_seq_enabled && mavlink_seq_enabled {
                            errors.push(ValidationError {
                                path: format!("{}.rtp.track_sequences", stream_prefix),
                                reason: "conflicting sequence tracking: both RTP sequence tracking and MAVLink sequence tracking cannot be enabled simultaneously".to_string(),
                            });
                        }
                    }

                    if let Some(pt) = rtp.payload_type {
                        if pt > 127 {
                            errors.push(ValidationError {
                                path: format!("{}.rtp.payload_type", stream_prefix),
                                reason: format!(
                                    "invalid payload type {}: RTP payload type must be between 0 and 127",
                                    pt
                                ),
                            });
                        }
                    }
                }

                // Validate MQTT configuration
                if let Some(ref mqtt) = stream.mqtt {
                    if mqtt.max_packet_size == 0 {
                        errors.push(ValidationError {
                            path: format!("{}.mqtt.max_packet_size", stream_prefix),
                            reason: "max_packet_size must be greater than 0".to_string(),
                        });
                    }
                    if mqtt.max_packet_size > crate::mqtt::MQTT_MAX_PACKET_SIZE {
                        errors.push(ValidationError {
                            path: format!("{}.mqtt.max_packet_size", stream_prefix),
                            reason: format!(
                                "max_packet_size {} exceeds maximum allowed MQTT packet size {}",
                                mqtt.max_packet_size,
                                crate::mqtt::MQTT_MAX_PACKET_SIZE
                            ),
                        });
                    }
                }

                // Validate KISS configuration
                if let Some(ref kiss) = stream.kiss {
                    if let Some(port) = kiss.port_filter {
                        if port > 15 {
                            errors.push(ValidationError {
                                path: format!("{}.kiss.port_filter", stream_prefix),
                                reason: format!(
                                    "invalid port number {port}: KISS port number must be between 0 and 15"
                                ),
                            });
                        }
                    }
                }

                // Validate Modbus configuration
                if let Some(ref modbus) = stream.modbus {
                    if modbus.max_frame_size == 0 {
                        errors.push(ValidationError {
                            path: format!("{}.modbus.max_frame_size", stream_prefix),
                            reason: "max_frame_size must be greater than 0".to_string(),
                        });
                    } else if modbus.max_frame_size > crate::modbus::MODBUS_MAX_FRAME_LEN {
                        errors.push(ValidationError {
                            path: format!("{}.modbus.max_frame_size", stream_prefix),
                            reason: format!(
                                "max_frame_size {} exceeds maximum allowed Modbus frame size {}",
                                modbus.max_frame_size,
                                crate::modbus::MODBUS_MAX_FRAME_LEN
                            ),
                        });
                    }
                    if let Some(ref fcs) = modbus.filter_function_codes {
                        for &fc in fcs {
                            if fc > 127 {
                                errors.push(ValidationError {
                                    path: format!("{}.modbus.filter_function_codes", stream_prefix),
                                    reason: format!(
                                        "invalid function code {fc}: Modbus function code must be between 0 and 127"
                                    ),
                                });
                            }
                        }
                    }
                }

                // Validate DNP3 configuration
                if let Some(ref dnp3) = stream.dnp3 {
                    if dnp3.max_frame_size == 0 {
                        errors.push(ValidationError {
                            path: format!("{}.dnp3.max_frame_size", stream_prefix),
                            reason: "max_frame_size must be greater than 0".to_string(),
                        });
                    } else if dnp3.max_frame_size > crate::dnp3::DNP3_MAX_FRAME_LEN {
                        errors.push(ValidationError {
                            path: format!("{}.dnp3.max_frame_size", stream_prefix),
                            reason: format!(
                                "max_frame_size {} exceeds maximum allowed DNP3 frame size {}",
                                dnp3.max_frame_size,
                                crate::dnp3::DNP3_MAX_FRAME_LEN
                            ),
                        });
                    }
                }

                // Validate QUIC configuration
                if let Some(ref quic) = stream.quic {
                    if stream.source.transport != TransportType::Udp {
                        errors.push(ValidationError {
                            path: format!("{}.quic", stream_prefix),
                            reason: "QUIC inspection requires UDP transport on stream source"
                                .to_string(),
                        });
                    }

                    if let Some(len) = quic.fixed_short_dcid_len {
                        if len > crate::quic::QUIC_MAX_CID_LEN {
                            errors.push(ValidationError {
                                path: format!("{}.quic.fixed_short_dcid_len", stream_prefix),
                                reason: format!(
                                    "invalid fixed_short_dcid_len {len}: exceeds maximum {} bytes",
                                    crate::quic::QUIC_MAX_CID_LEN
                                ),
                            });
                        }
                    }

                    if let Some(ref cids) = quic.filter_connection_ids {
                        for (c_idx, cid) in cids.iter().enumerate() {
                            let hex = cid
                                .strip_prefix("0x")
                                .or_else(|| cid.strip_prefix("0X"))
                                .unwrap_or(cid);
                            if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                                errors.push(ValidationError {
                                    path: format!(
                                        "{}.quic.filter_connection_ids[{}]",
                                        stream_prefix, c_idx
                                    ),
                                    reason: format!(
                                        "invalid connection ID '{cid}': must be a valid hexadecimal string"
                                    ),
                                });
                            } else if hex.len() % 2 != 0 {
                                errors.push(ValidationError {
                                    path: format!(
                                        "{}.quic.filter_connection_ids[{}]",
                                        stream_prefix, c_idx
                                    ),
                                    reason: format!(
                                        "invalid connection ID '{cid}': hexadecimal string must have an even number of digits"
                                    ),
                                });
                            } else if hex.len() > crate::quic::QUIC_MAX_CID_LEN * 2 {
                                errors.push(ValidationError {
                                    path: format!(
                                        "{}.quic.filter_connection_ids[{}]",
                                        stream_prefix, c_idx
                                    ),
                                    reason: format!(
                                        "invalid connection ID '{cid}': exceeds maximum {} bytes ({} hex characters)",
                                        crate::quic::QUIC_MAX_CID_LEN,
                                        crate::quic::QUIC_MAX_CID_LEN * 2
                                    ),
                                });
                            }
                        }
                    }

                    if let Some(ref packet_types) = quic.filter_packet_types {
                        for (p_idx, pt) in packet_types.iter().enumerate() {
                            let normalized = pt.to_ascii_lowercase();
                            if !matches!(
                                normalized.as_str(),
                                "initial"
                                    | "0rtt"
                                    | "zero_rtt"
                                    | "handshake"
                                    | "retry"
                                    | "version_negotiation"
                                    | "short"
                            ) {
                                errors.push(ValidationError {
                                    path: format!(
                                        "{}.quic.filter_packet_types[{}]",
                                        stream_prefix, p_idx
                                    ),
                                    reason: format!(
                                        "invalid QUIC packet type '{pt}': expected one of initial, 0rtt, zero_rtt, handshake, retry, version_negotiation, short"
                                    ),
                                });
                            }
                        }

                        if quic.filter_connection_ids.is_some()
                            && quic.fixed_short_dcid_len.is_none()
                            && packet_types
                                .iter()
                                .any(|pt| pt.eq_ignore_ascii_case("short"))
                        {
                            errors.push(ValidationError {
                                path: format!("{}.quic.fixed_short_dcid_len", stream_prefix),
                                reason: "fixed_short_dcid_len must be set when filtering Short Header ('short') packets with filter_connection_ids".to_string(),
                            });
                        }
                    }
                }

                // Validate stream-level framing invariant
                if stream.framing.is_some() {
                    let has_tcp_endpoint = stream.source.transport == TransportType::Tcp
                        || stream
                            .destination
                            .as_ref()
                            .is_some_and(|d| d.transport == TransportType::Tcp)
                        || stream
                            .destinations
                            .as_ref()
                            .is_some_and(|ds| ds.iter().any(|d| d.transport == TransportType::Tcp));
                    if !has_tcp_endpoint {
                        errors.push(ValidationError {
                            path: format!("{}.framing", stream_prefix),
                            reason: "framing configuration requires at least one TCP endpoint on the stream".to_string(),
                        });
                    }
                }

                // Validate multicast configuration
                if let Some(ref mc) = stream.multicast {
                    let has_udp_endpoint = stream.source.transport == TransportType::Udp
                        || stream
                            .destination
                            .as_ref()
                            .is_some_and(|d| d.transport == TransportType::Udp)
                        || stream
                            .destinations
                            .as_ref()
                            .is_some_and(|ds| ds.iter().any(|d| d.transport == TransportType::Udp));
                    if !has_udp_endpoint {
                        errors.push(ValidationError {
                            path: format!("{}.multicast", stream_prefix),
                            reason: "multicast configuration is not supported over TCP: rejecting multicast over TCP".to_string(),
                        });
                    }
                    validate_multicast(mc, &format!("{}.multicast", stream_prefix), &mut errors);
                }
            }

            // Check logical interfaces
            let mut iface_ids = HashSet::new();
            for (l_idx, iface) in inst.logical_interfaces.iter().enumerate() {
                let iface_prefix = format!("{}.logical_interfaces[{}]", inst_prefix, l_idx);

                if iface.id.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{}.id", iface_prefix),
                        reason: "logical interface id must not be empty".to_string(),
                    });
                } else if !iface_ids.insert(iface.id.clone()) {
                    errors.push(ValidationError {
                        path: format!("{}.id", iface_prefix),
                        reason: format!("duplicate logical interface identity '{}'", iface.id),
                    });
                }

                if iface.tx_stream.is_none() && iface.rx_stream.is_none() {
                    errors.push(ValidationError {
                        path: iface_prefix.clone(),
                        reason: "logical interface must specify at least one directional stream ('tx_stream' or 'rx_stream')".to_string(),
                    });
                }

                if let (Some(tx), Some(rx)) = (&iface.tx_stream, &iface.rx_stream) {
                    if tx == rx {
                        errors.push(ValidationError {
                            path: iface_prefix.clone(),
                            reason: "conflicting settings: 'tx_stream' and 'rx_stream' cannot reference the same stream ID".to_string(),
                        });
                    }
                }

                if let Some(tx) = &iface.tx_stream {
                    if !inst_stream_ids.contains(tx) {
                        errors.push(ValidationError {
                            path: format!("{}.tx_stream", iface_prefix),
                            reason: format!("stream ID '{}' referenced by logical interface not found in instance streams", tx),
                        });
                    }
                }

                if let Some(rx) = &iface.rx_stream {
                    if !inst_stream_ids.contains(rx) {
                        errors.push(ValidationError {
                            path: format!("{}.rx_stream", iface_prefix),
                            reason: format!("stream ID '{}' referenced by logical interface not found in instance streams", rx),
                        });
                    }
                }
            }
        }

        errors
    }

    /// Returns the effective configuration with all defaults resolved and secrets redacted.
    pub fn to_effective(&self) -> Self {
        let instances = self
            .all_instances()
            .into_iter()
            .map(|mut inst| {
                // Apply default mode
                // For endpoints, apply default mode if not present
                for stream in &mut inst.streams {
                    if stream.source.mode.is_none() {
                        stream.source.mode = Some(ConnectionMode::Listen);
                    }
                    if let Some(dest) = &mut stream.destination {
                        if dest.mode.is_none() {
                            dest.mode = Some(ConnectionMode::Connect);
                        }
                    }
                    if let Some(dests) = &mut stream.destinations {
                        for dest in dests.iter_mut() {
                            if dest.mode.is_none() {
                                dest.mode = Some(ConnectionMode::Connect);
                            }
                        }
                    }
                }
                inst
            })
            .collect();

        Self {
            version: self.version.clone(),
            instance: None,
            instances,
        }
    }

    /// Serializes effective configuration as YAML.
    pub fn to_effective_yaml(&self) -> Result<String, yaml_serde::Error> {
        yaml_serde::to_string(&self.to_effective())
    }

    /// Serializes effective configuration as JSON.
    pub fn to_effective_json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self.to_effective())
    }
}

fn validate_buffer(buf: &BufferConfig, path: &str, errors: &mut Vec<ValidationError>) {
    if let Some(q) = buf.max_queue_size {
        if q == 0 {
            errors.push(ValidationError {
                path: format!("{}.max_queue_size", path),
                reason: "max_queue_size must be greater than 0".to_string(),
            });
        } else if q > MAX_BUFFER_QUEUE_SIZE {
            errors.push(ValidationError {
                path: format!("{}.max_queue_size", path),
                reason: format!(
                    "max_queue_size ({q}) exceeds maximum allowed ({MAX_BUFFER_QUEUE_SIZE})"
                ),
            });
        }
    }
    if let Some(p) = buf.max_packet_size {
        if p == 0 {
            errors.push(ValidationError {
                path: format!("{}.max_packet_size", path),
                reason: "max_packet_size must be greater than 0".to_string(),
            });
        } else if p > MAX_BUFFER_PACKET_SIZE {
            errors.push(ValidationError {
                path: format!("{}.max_packet_size", path),
                reason: format!(
                    "max_packet_size ({p}) exceeds maximum allowed ({MAX_BUFFER_PACKET_SIZE})"
                ),
            });
        }
    }
}

/// Returns true if the endpoint address string parses to a multicast IP address.
#[must_use]
pub fn endpoint_ip_is_multicast(addr_str: &str) -> bool {
    let addr = addr_str.trim();
    if addr.starts_with('[') {
        if let Some(close_idx) = addr.find(']') {
            let mut host = &addr[1..close_idx];
            if let Some((ip_part, _)) = host.split_once('%') {
                host = ip_part;
            }
            if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
                return ipv6.is_multicast();
            }
        }
    } else if let Some((host, _)) = addr.split_once(':') {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return ip.is_multicast();
        }
    } else if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
        return ip.is_multicast();
    }
    false
}

/// Validates multicast configuration settings offline and deterministically.
pub fn validate_multicast(mc: &MulticastConfig, path: &str, errors: &mut Vec<ValidationError>) {
    if let Some(ref iface) = mc.interface {
        let trimmed = iface.trim();
        if trimmed.is_empty() {
            errors.push(ValidationError {
                path: format!("{}.interface", path),
                reason: "multicast interface must not be empty".to_string(),
            });
        } else if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            errors.push(ValidationError {
                path: format!("{}.interface", path),
                reason: format!(
                    "invalid multicast interface '{}': must not contain whitespace or control characters",
                    iface
                ),
            });
        }
    }
    if let Some(ttl) = mc.ttl {
        if ttl == 0 || ttl > 255 {
            errors.push(ValidationError {
                path: format!("{}.ttl", path),
                reason: "out-of-range TTL: multicast ttl must be between 1 and 255; rejecting an out-of-range TTL".to_string(),
            });
        }
    }
    if let Some(ref src) = mc.source {
        if src.trim().parse::<std::net::IpAddr>().is_err() {
            errors.push(ValidationError {
                path: format!("{}.source", path),
                reason: "invalid source address: must be a valid IP address".to_string(),
            });
        }
    }
}

fn validate_endpoint(
    ep: &EndpointConfig,
    path: &str,
    is_source: bool,
    errors: &mut Vec<ValidationError>,
) {
    validate_endpoint_address(&ep.address, &format!("{}.address", path), errors);

    // Conflicting modes
    if is_source && ep.transport == TransportType::Udp && ep.mode == Some(ConnectionMode::Connect) {
        errors.push(ValidationError {
            path: format!("{}.mode", path),
            reason: "conflicting settings: UDP source cannot be in 'connect' mode".to_string(),
        });
    }

    // Framing is only supported for TCP endpoints
    if ep.transport == TransportType::Udp && ep.framing.is_some() {
        errors.push(ValidationError {
            path: format!("{}.framing", path),
            reason: "framing configuration is only supported for TCP endpoints".to_string(),
        });
    }

    // Multicast validation
    let is_mcast = endpoint_ip_is_multicast(&ep.address);
    if ep.transport == TransportType::Tcp && is_mcast {
        errors.push(ValidationError {
            path: format!("{}.address", path),
            reason: "multicast address is not supported over TCP: rejecting multicast over TCP"
                .to_string(),
        });
    }
    if ep.transport == TransportType::Tcp && ep.multicast.is_some() {
        errors.push(ValidationError {
            path: format!("{}.multicast", path),
            reason:
                "multicast configuration is not supported over TCP: rejecting multicast over TCP"
                    .to_string(),
        });
    }
    if let Some(ref mc) = ep.multicast {
        validate_multicast(mc, &format!("{}.multicast", path), errors);
    }
}

/// Validates an endpoint address string offline and deterministically.
///
/// An endpoint address must be `host:port` where `host` is:
/// - an IPv4 literal (e.g. `127.0.0.1`),
/// - a bracketed IPv6 literal (e.g. `[::1]`), optionally with a zone identifier (e.g. `[fe80::1%eth0]`),
/// - or a syntactically valid hostname (e.g. `localhost`, `relay-1.example.com`).
///
/// Ports must be an integer between 1 and 65535.
pub fn validate_endpoint_address(addr_str: &str, path: &str, errors: &mut Vec<ValidationError>) {
    let addr = addr_str.trim();
    if addr.is_empty() {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: "address must not be empty".to_string(),
        });
        return;
    }

    // Unix-domain-socket paths keep their current handling and are not run through host validation.
    if !is_remote_endpoint(addr) {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: "invalid address format: expected 'host:port' (e.g. '127.0.0.1:5000')"
                .to_string(),
        });
        return;
    }

    if addr.starts_with('[') {
        let Some(close_idx) = addr.find(']') else {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "malformed bracketed IPv6 address: missing closing ']'".to_string(),
            });
            return;
        };

        let raw_host = &addr[1..close_idx];
        let remainder = &addr[close_idx + 1..];

        if remainder.is_empty() {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "invalid address format: expected 'host:port' (missing port after bracketed IPv6)".to_string(),
            });
            return;
        }

        if !remainder.starts_with(':') {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!(
                    "invalid characters after closing bracket: '{}'; expected ':port'",
                    remainder
                ),
            });
            return;
        }

        let port_str = &remainder[1..];
        validate_port(port_str, path, errors);
        validate_bracketed_ipv6_host(raw_host, path, errors);
    } else {
        let colon_count = addr.matches(':').count();
        if colon_count == 0 {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "invalid address format: expected 'host:port' (e.g. '127.0.0.1:5000')"
                    .to_string(),
            });
            return;
        }

        if colon_count > 1 {
            // Unbracketed IPv6 literal or multiple colons
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "IPv6 literals must be bracketed in address (e.g. '[::1]:80')".to_string(),
            });
            return;
        }

        // Exactly one colon
        let (host, port_str) = addr.split_once(':').unwrap();
        validate_port(port_str, path, errors);
        validate_unbracketed_host(host, path, errors);
    }
}

fn validate_port(port_str: &str, path: &str, errors: &mut Vec<ValidationError>) {
    if port_str.is_empty() {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: "port must not be empty; must be an integer between 1 and 65535".to_string(),
        });
        return;
    }

    if port_str.starts_with('-') {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!(
                "negative port '{}' is invalid; must be between 1 and 65535",
                port_str
            ),
        });
        return;
    }

    if !port_str.chars().all(|c| c.is_ascii_digit()) {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!(
                "non-numeric port '{}' is invalid; must be an integer between 1 and 65535",
                port_str
            ),
        });
        return;
    }

    match port_str.parse::<u64>() {
        Ok(0) => {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "port 0 is invalid; must be between 1 and 65535".to_string(),
            });
        }
        Ok(p) if p > 65535 => {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!("port {} is out of valid range 1..=65535", p),
            });
        }
        Ok(_) => {}
        Err(_) => {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!("port '{}' is out of valid range 1..=65535", port_str),
            });
        }
    }
}

fn validate_bracketed_ipv6_host(raw_host: &str, path: &str, errors: &mut Vec<ValidationError>) {
    if raw_host.is_empty() {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: "IPv6 address inside brackets cannot be empty".to_string(),
        });
        return;
    }

    if raw_host.contains('%') {
        let percent_count = raw_host.matches('%').count();
        if percent_count > 1 {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "IPv6 literal cannot contain multiple zone identifiers ('%')".to_string(),
            });
            return;
        }

        let (ip_part, zone_part) = raw_host.split_once('%').unwrap();
        // Validate zone identifier
        if zone_part.is_empty() {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: "IPv6 zone identifier cannot be empty".to_string(),
            });
            return;
        }
        if zone_part.len() > 15 {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!(
                    "IPv6 zone identifier '{}' exceeds maximum length of 15 bytes",
                    zone_part
                ),
            });
            return;
        }
        if zone_part
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!(
                    "IPv6 zone identifier '{}' contains whitespace or control characters",
                    zone_part
                ),
            });
            return;
        }

        // Validate IP part
        if ip_part.parse::<std::net::Ipv6Addr>().is_err() {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!("invalid IPv6 address '{}'", ip_part),
            });
        }
    } else if raw_host.parse::<std::net::Ipv6Addr>().is_err() {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!("invalid IPv6 address '{}'", raw_host),
        });
    }
}

fn validate_unbracketed_host(host: &str, path: &str, errors: &mut Vec<ValidationError>) {
    if host.is_empty() {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: "address host part must not be empty".to_string(),
        });
        return;
    }

    if host.contains('[') || host.contains(']') {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!("malformed host '{}': unbracketed brackets", host),
        });
        return;
    }

    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!("host '{}' contains spaces or control characters", host),
        });
        return;
    }

    // Check if valid IPv4 literal
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return;
    }

    // Not a valid IPv4 literal; check if it's an invalid IPv4 literal or a hostname
    let labels: Vec<&str> = host.split('.').collect();
    let all_labels_numeric = labels
        .iter()
        .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()));
    if all_labels_numeric {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!("invalid IPv4 address '{}'", host),
        });
        return;
    }

    // Validate as hostname
    if host.len() > 253 {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!("hostname '{}' exceeds maximum length of 253 bytes", host),
        });
        return;
    }

    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        errors.push(ValidationError {
            path: path.to_string(),
            reason: format!("hostname '{}' contains empty label", host),
        });
        return;
    }

    if let Some(last_label) = labels.last() {
        if last_label.chars().all(|c| c.is_ascii_digit()) {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!("hostname '{}' has an all-numeric top-level domain", host),
            });
            return;
        }
    }

    for label in &labels {
        if label.is_empty() {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!("hostname '{}' contains empty label", host),
            });
            return;
        }
        if label.len() > 63 {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!(
                    "hostname label '{}' exceeds maximum length of 63 bytes",
                    label
                ),
            });
            return;
        }
        if label.starts_with('-') || label.ends_with('-') {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!(
                    "hostname label '{}' cannot start or end with a hyphen",
                    label
                ),
            });
            return;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            errors.push(ValidationError {
                path: path.to_string(),
                reason: format!("hostname label '{}' contains invalid character", label),
            });
            return;
        }
    }
}

/// Returns true if an endpoint string is a network endpoint (TCP/IP).
#[must_use]
pub fn is_remote_endpoint(endpoint: &str) -> bool {
    let ep = endpoint.trim();
    !(ep.starts_with('/') || ep.starts_with("./") || ep.ends_with(".sock") || ep.contains(".sock"))
}

/// Returns true if an endpoint points to an untrusted remote network (i.e. not local Unix domain socket and not loopback).
#[must_use]
pub fn is_untrusted_remote_endpoint(endpoint: &str) -> bool {
    if !is_remote_endpoint(endpoint) {
        return false;
    }
    let host = endpoint
        .trim()
        .trim_start_matches("tcp://")
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let host_part = if host.starts_with('[') {
        if let Some(close_idx) = host.find(']') {
            &host[1..close_idx]
        } else {
            host
        }
    } else if let Some(idx) = host.rfind(':') {
        &host[..idx]
    } else {
        host
    };
    let h = host_part.trim_matches('[').trim_matches(']');
    let h_clean = h.split('%').next().unwrap_or(h);
    h_clean != "127.0.0.1" && h_clean != "localhost" && h_clean != "::1"
}

/// Generates the canonical JSON Schema for RER configuration.
pub fn generate_schema() -> schemars::schema::RootSchema {
    let mut schema = schemars::schema_for!(Config);
    if let Some(ref mut meta) = schema.schema.metadata {
        meta.title = Some("RER Configuration Schema".to_string());
        meta.description = Some("Configuration schema for RER (RER Engineering Relay)".to_string());
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_schema_matches_generated() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let schema_path = repo_root.join("schema").join("rer-config.schema.json");
        let generated = serde_json::to_string_pretty(&generate_schema()).unwrap() + "\n";

        if !schema_path.exists() {
            std::fs::create_dir_all(schema_path.parent().unwrap()).unwrap();
            std::fs::write(&schema_path, &generated).unwrap();
        }

        let existing = std::fs::read_to_string(&schema_path).unwrap();
        assert_eq!(
            existing.trim(),
            generated.trim(),
            "schema/rer-config.schema.json is out of date with Config models."
        );
    }

    #[test]
    fn test_framing_mode_mavlink_deserialization() {
        // Acceptance criterion: In crates/rer/src/config.rs, configuring option framing
        // with value mavlink deserializes into FramingMode::Mavlink.
        let yaml_stream = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        framing: mavlink
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_stream).expect("valid config with framing mavlink");
        assert_eq!(
            config.instances[0].streams[0].framing,
            Some(FramingMode::Mavlink)
        );
        assert_eq!(
            config.instances[0].streams[0].source_framing(),
            FramingMode::Mavlink
        );

        let yaml_endpoint = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
          framing: mavlink
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
          framing: mavlink
"#;
        let config_ep = Config::from_yaml_str(yaml_endpoint)
            .expect("valid config with endpoint framing mavlink");
        assert_eq!(
            config_ep.instances[0].streams[0].source.framing,
            Some(FramingMode::Mavlink)
        );
        let dest = config_ep.instances[0].streams[0]
            .destination
            .as_ref()
            .unwrap();
        assert_eq!(dest.framing, Some(FramingMode::Mavlink));
        assert_eq!(
            config_ep.instances[0].streams[0].destination_framing(dest),
            FramingMode::Mavlink
        );

        // Direct deserialization
        let mode: FramingMode = serde_json::from_str("\"mavlink\"").unwrap();
        assert_eq!(mode, FramingMode::Mavlink);
        assert_eq!(mode.to_string(), "mavlink");
    }

    #[test]
    fn test_framing_mode_mqtt_deserialization() {
        // Acceptance criterion: In crates/rer/src/config.rs, configuring option framing
        // with value mqtt deserializes into FramingMode::Mqtt.
        let yaml_stream = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        framing: mqtt
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_stream).expect("valid config with framing mqtt");
        assert_eq!(
            config.instances[0].streams[0].framing,
            Some(FramingMode::Mqtt)
        );
        assert_eq!(
            config.instances[0].streams[0].source_framing(),
            FramingMode::Mqtt
        );

        let yaml_endpoint = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
          framing: mqtt
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
          framing: mqtt
"#;
        let config_ep =
            Config::from_yaml_str(yaml_endpoint).expect("valid config with endpoint framing mqtt");
        assert_eq!(
            config_ep.instances[0].streams[0].source.framing,
            Some(FramingMode::Mqtt)
        );
        let dest = config_ep.instances[0].streams[0]
            .destination
            .as_ref()
            .unwrap();
        assert_eq!(dest.framing, Some(FramingMode::Mqtt));
        assert_eq!(
            config_ep.instances[0].streams[0].destination_framing(dest),
            FramingMode::Mqtt
        );

        // Direct deserialization
        let mode: FramingMode = serde_json::from_str("\"mqtt\"").unwrap();
        assert_eq!(mode, FramingMode::Mqtt);
        assert_eq!(mode.to_string(), "mqtt");
    }

    #[test]
    fn test_criterion1_mqtt_config_deserialization_defaults() {
        // Acceptance criterion: In crates/rer/src/config.rs, configuring option mqtt
        // deserializes into MqttConfig with default validation settings.
        let yaml_empty_mapping = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        mqtt: {}
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_empty_mapping).expect("valid config with mqtt: {}");
        let mqtt = config.instances[0].streams[0]
            .mqtt
            .as_ref()
            .expect("mqtt should be Some(MqttConfig)");
        assert!(mqtt.enabled);
        assert!(mqtt.validate_flags);
        assert!(mqtt.is_validation_enabled());
        assert_eq!(mqtt.max_packet_size, 65_536);
        assert!(!mqtt.passthrough_on_error);
        assert_eq!(mqtt.framing, None);

        // Also test with empty scalar
        let yaml_scalar = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        mqtt:
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config_scalar = Config::from_yaml_str(yaml_scalar).expect("valid config with mqtt:");
        let mqtt_scalar = config_scalar.instances[0].streams[0]
            .mqtt
            .as_ref()
            .expect("mqtt should be Some(MqttConfig)");
        assert!(mqtt_scalar.enabled);
        assert!(mqtt_scalar.validate_flags);
    }

    #[test]
    fn test_criterion2_stream_config_source_framing_with_mqtt_framing() {
        // Acceptance criterion: In crates/rer/src/config.rs, calling source_framing
        // on a StreamConfig configured with option mqtt specifying framing mqtt returns FramingMode::Mqtt.
        let yaml_mqtt_framing = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        mqtt:
          framing: mqtt
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config =
            Config::from_yaml_str(yaml_mqtt_framing).expect("valid config with mqtt framing");
        let stream = &config.instances[0].streams[0];
        assert_eq!(stream.source_framing(), FramingMode::Mqtt);
        let dest = stream.destination.as_ref().unwrap();
        assert_eq!(stream.destination_framing(dest), FramingMode::Mqtt);
    }

    #[test]
    fn test_criterion5_omitting_mqtt_defaults_to_none_and_preserves_values() {
        // Acceptance criterion: In crates/rer/src/config.rs, deserializing a stream
        // configuration YAML omitting option mqtt defaults field mqtt to None and
        // preserves existing stream configuration values.
        let yaml_omitted = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config =
            Config::from_yaml_str(yaml_omitted).expect("valid config omitting option mqtt");
        let stream = &config.instances[0].streams[0];
        assert_eq!(stream.mqtt, None);
        assert_eq!(stream.id, "s1");
        assert_eq!(stream.source.transport, TransportType::Tcp);
        assert_eq!(stream.source.address, "127.0.0.1:5000");
        assert_eq!(stream.source_framing(), FramingMode::LengthPrefix);
        let dest = stream.destination.as_ref().unwrap();
        assert_eq!(dest.address, "127.0.0.1:5001");
        assert_eq!(stream.destination_framing(dest), FramingMode::LengthPrefix);
    }

    #[test]
    fn test_framing_mode_kiss_deserialization() {
        // Acceptance criterion: In crates/rer/src/config.rs, configuring option framing
        // with value kiss deserializes into FramingMode::Kiss.
        let yaml_stream = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        framing: kiss
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_stream).expect("valid config with framing kiss");
        assert_eq!(
            config.instances[0].streams[0].framing,
            Some(FramingMode::Kiss)
        );
        assert_eq!(
            config.instances[0].streams[0].source_framing(),
            FramingMode::Kiss
        );

        let yaml_endpoint = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
          framing: kiss
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
          framing: kiss
"#;
        let config_ep =
            Config::from_yaml_str(yaml_endpoint).expect("valid config with endpoint framing kiss");
        assert_eq!(
            config_ep.instances[0].streams[0].source.framing,
            Some(FramingMode::Kiss)
        );
        let dest = config_ep.instances[0].streams[0]
            .destination
            .as_ref()
            .unwrap();
        assert_eq!(dest.framing, Some(FramingMode::Kiss));
        assert_eq!(
            config_ep.instances[0].streams[0].destination_framing(dest),
            FramingMode::Kiss
        );

        // Direct deserialization
        let mode: FramingMode = serde_json::from_str("\"kiss\"").unwrap();
        assert_eq!(mode, FramingMode::Kiss);
        let mode_upper: FramingMode = serde_json::from_str("\"KISS\"").unwrap();
        assert_eq!(mode_upper, FramingMode::Kiss);
        assert_eq!(mode.to_string(), "kiss");
    }

    #[test]
    fn test_criterion1_kiss_config_deserialization_defaults() {
        // Acceptance criterion: Deserializing a configuration YAML containing stream option kiss
        // defaults field enabled to true and field inspect_ax25 to true.
        let yaml_empty = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        kiss: {}
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_empty).expect("valid config with kiss: {}");
        let kiss = config.instances[0].streams[0]
            .kiss
            .as_ref()
            .expect("kiss should be Some(KissConfig)");
        assert!(kiss.enabled, "field enabled must default to true");
        assert!(kiss.inspect_ax25, "field inspect_ax25 must default to true");
        assert_eq!(kiss.port_filter, None);
        assert!(!kiss.passthrough_on_error);
        assert_eq!(kiss.framing, None);

        // Also test with empty scalar (kiss:)
        let yaml_scalar = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        kiss:
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config_scalar =
            Config::from_yaml_str(yaml_scalar).expect("valid config with kiss: scalar");
        let kiss_scalar = config_scalar.instances[0].streams[0]
            .kiss
            .as_ref()
            .expect("kiss should be Some(KissConfig)");
        assert!(kiss_scalar.enabled);
        assert!(kiss_scalar.inspect_ax25);

        // Also test with boolean true (kiss: true)
        let yaml_bool = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        kiss: true
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config_bool = Config::from_yaml_str(yaml_bool).expect("valid config with kiss: true");
        let kiss_bool = config_bool.instances[0].streams[0]
            .kiss
            .as_ref()
            .expect("kiss should be Some(KissConfig)");
        assert!(kiss_bool.enabled);
        assert!(kiss_bool.inspect_ax25);
    }

    #[test]
    fn test_criterion2_kiss_port_filter_greater_than_15_returns_validation_error() {
        // Acceptance criterion: Running rer validate on a configuration with option kiss containing
        // a port filter value greater than 15 returns a validation error reporting an invalid port number.
        let yaml_invalid_port = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        kiss:
          port_filter: 16
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_invalid_port).expect("parse yaml");
        let errors = config.validate();
        assert!(
            !errors.is_empty(),
            "port filter > 15 must produce validation error"
        );
        let port_err = errors
            .iter()
            .find(|e| e.reason.contains("invalid port number"));
        assert!(
            port_err.is_some(),
            "expected error reporting an invalid port number, got: {:?}",
            errors
        );

        // Valid port 15 should pass
        let yaml_valid_port = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        kiss:
          port_filter: 15
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config_valid = Config::from_yaml_str(yaml_valid_port).expect("parse yaml");
        assert!(config_valid.validate().is_empty());
    }

    #[test]
    fn test_criterion5_omitting_kiss_defaults_to_none_and_preserves_behavior() {
        // Acceptance criterion: Deserializing a configuration YAML containing a stream without
        // option kiss defaults to None and preserves existing configuration behavior.
        let yaml_omitted = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5001"
"#;
        let config =
            Config::from_yaml_str(yaml_omitted).expect("valid config omitting option kiss");
        let stream = &config.instances[0].streams[0];
        assert_eq!(stream.kiss, None);
        assert_eq!(stream.id, "s1");
        assert_eq!(stream.source.transport, TransportType::Tcp);
        assert_eq!(stream.source.address, "127.0.0.1:5000");
        assert_eq!(stream.source_framing(), FramingMode::LengthPrefix);
        assert!(config.validate().is_empty());
    }

    #[test]
    fn test_criterion1_rtp_config_yaml_deserialization_defaults_enabled_true() {
        // Acceptance criterion: In crates/rer/src/config.rs, deserializing a YAML configuration
        // with an rtp mapping on a stream populates RtpConfig with default enabled set to true.
        let yaml_mapping = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        rtp: {}
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml_mapping).expect("valid config with rtp mapping");
        let stream = &config.instances[0].streams[0];
        let rtp = stream.rtp.as_ref().expect("rtp config present");
        assert!(rtp.enabled);
        assert!(rtp.track_sequences);
        assert!(!rtp.passthrough_on_error);
        assert_eq!(rtp.payload_type, None);

        // Also test with fields specified in mapping
        let yaml_with_fields = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        rtp:
          payload_type: 96
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config2 =
            Config::from_yaml_str(yaml_with_fields).expect("valid config with rtp payload_type");
        let rtp2 = config2.instances[0].streams[0]
            .rtp
            .as_ref()
            .expect("rtp config present");
        assert!(rtp2.enabled);
        assert_eq!(rtp2.payload_type, Some(96));
        assert!(rtp2.track_sequences);
        assert!(!rtp2.passthrough_on_error);

        // Also test unit rtp:
        let yaml_unit = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        rtp:
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config3 = Config::from_yaml_str(yaml_unit).expect("valid config with unit rtp");
        let rtp3 = config3.instances[0].streams[0]
            .rtp
            .as_ref()
            .expect("rtp config present");
        assert!(rtp3.enabled);
    }

    #[test]
    fn test_criterion2_rtp_config_validation_invalid_payload_type() {
        // Acceptance criterion: In crates/rer/src/config.rs, calling validate on a Config
        // containing an RtpConfig with payload_type value 128 returns a ValidationError
        // reporting an invalid payload type.
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        rtp:
          payload_type: 128
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        assert_eq!(
            config.instances[0].streams[0]
                .rtp
                .as_ref()
                .unwrap()
                .payload_type,
            Some(128)
        );
        let errors = config.validate();
        assert!(!errors.is_empty());
        let err = errors
            .iter()
            .find(|e| e.path.contains("rtp.payload_type"))
            .expect("validation error for rtp.payload_type");
        assert!(
            err.reason.contains("invalid payload type"),
            "expected error reporting invalid payload type, got: {}",
            err.reason
        );
    }

    #[test]
    fn test_criterion1_validate_tcp_endpoint_multicast_rejected() {
        // Acceptance criterion: In crates/rer/src/config.rs, calling validate on a Config
        // where an endpoint with transport set to TransportType::Tcp specifies a multicast address
        // returns a ValidationError rejecting multicast over TCP.
        let yaml_v4 = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "239.255.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config_v4 = Config::from_yaml_str(yaml_v4).expect("deserializes successfully");
        let errors_v4 = config_v4.validate();
        assert!(
            !errors_v4.is_empty(),
            "expected validation errors for IPv4 multicast over TCP"
        );
        let err_v4 = errors_v4
            .iter()
            .find(|e| {
                e.path.contains("source")
                    && (e.reason.contains("rejecting multicast over TCP")
                        || e.reason.contains("multicast over TCP"))
            })
            .expect("validation error rejecting multicast over TCP for IPv4");
        assert!(
            err_v4.reason.contains("rejecting multicast over TCP")
                || err_v4.reason.contains("multicast")
        );

        let yaml_v6 = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "tcp"
          address: "[ff02::1]:5001"
"#;
        let config_v6 = Config::from_yaml_str(yaml_v6).expect("deserializes successfully");
        let errors_v6 = config_v6.validate();
        assert!(
            !errors_v6.is_empty(),
            "expected validation errors for IPv6 multicast over TCP"
        );
        let err_v6 = errors_v6
            .iter()
            .find(|e| {
                e.path.contains("destination")
                    && (e.reason.contains("rejecting multicast over TCP")
                        || e.reason.contains("multicast over TCP"))
            })
            .expect("validation error rejecting multicast over TCP for IPv6");
        assert!(
            err_v6.reason.contains("rejecting multicast over TCP")
                || err_v6.reason.contains("multicast")
        );
    }

    #[test]
    fn test_criterion2_validate_multicast_config_ttl_zero_rejected() {
        // Acceptance criterion: In crates/rer/src/config.rs, calling validate on a Config
        // containing a MulticastConfig with a ttl value of 0 returns a ValidationError rejecting an out-of-range TTL.
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "239.255.0.1:5000"
          multicast:
            ttl: 0
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let errors = config.validate();
        assert!(
            !errors.is_empty(),
            "expected validation error for multicast ttl 0"
        );
        let err = errors
            .iter()
            .find(|e| {
                e.path.contains("ttl")
                    && (e.reason.contains("out-of-range TTL")
                        || e.reason.contains("rejecting an out-of-range TTL"))
            })
            .expect("validation error rejecting an out-of-range TTL");
        assert!(
            err.reason.contains("out-of-range TTL")
                || err.reason.contains("rejecting an out-of-range TTL")
        );
    }

    #[test]
    fn test_modbus_config_deserialization_enabled_true() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5020"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5021"
        modbus:
          filter_unit_ids: [1, 2]
          filter_function_codes: [3, 4]
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let stream = &config.instances[0].streams[0];
        let modbus = stream.modbus.as_ref().expect("modbus config present");
        assert!(modbus.enabled);
        assert!(modbus.validate_protocol_id);
        assert!(modbus.validate_length);
        assert_eq!(modbus.filter_unit_ids.as_deref(), Some(&[1, 2][..]));
        assert_eq!(modbus.filter_function_codes.as_deref(), Some(&[3, 4][..]));

        // Also test boolean shorthand `modbus: true` and null shorthand `modbus:`
        let yaml_bool = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5020"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5021"
        modbus: true
"#;
        let config_bool = Config::from_yaml_str(yaml_bool).expect("deserializes bool modbus");
        assert!(
            config_bool.instances[0].streams[0]
                .modbus
                .as_ref()
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn test_dnp3_config_deserialization_validate_crc_true() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:20000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:20001"
        dnp3:
          filter_sources: [10]
          filter_destinations: [1]
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let stream = &config.instances[0].streams[0];
        let dnp3 = stream.dnp3.as_ref().expect("dnp3 config present");
        assert!(dnp3.enabled);
        assert!(dnp3.validate_crc);
        assert_eq!(dnp3.filter_sources.as_deref(), Some(&[10][..]));
        assert_eq!(dnp3.filter_destinations.as_deref(), Some(&[1][..]));

        // Also test boolean shorthand `dnp3: true`
        let yaml_bool = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:20000"
        destination:
          transport: "tcp"
          address: "127.0.0.1:20001"
        dnp3: true
"#;
        let config_bool = Config::from_yaml_str(yaml_bool).expect("deserializes bool dnp3");
        assert!(
            config_bool.instances[0].streams[0]
                .dnp3
                .as_ref()
                .unwrap()
                .validate_crc
        );
    }

    #[test]
    fn test_modbus_config_validation_rejects_function_code_gt_127() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:5020"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5021"
        modbus:
          filter_function_codes: [3, 128]
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let errors = config.validate();
        assert!(
            !errors.is_empty(),
            "expected validation error for modbus function code > 127"
        );
        let err = errors
            .iter()
            .find(|e| e.reason.contains("invalid function code"))
            .expect("expected validation error reporting invalid function code");
        assert!(err.path.contains("modbus"));
    }

    #[test]
    fn test_quic_config_deserializes_with_defaults() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:4433"
        destination:
          transport: "udp"
          address: "127.0.0.1:4434"
        quic: {}
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes quic mapping");
        let quic = config.instances[0].streams[0]
            .quic
            .as_ref()
            .expect("quic config present");
        assert_eq!(*quic, QuicConfig::default());
        assert!(quic.enabled);
        assert_eq!(quic.fixed_short_dcid_len, None);
        assert_eq!(quic.filter_connection_ids, None);
        assert_eq!(quic.filter_versions, None);
        assert_eq!(quic.filter_packet_types, None);
        assert!(!quic.redact_connection_ids);
        assert!(!quic.passthrough_on_error);
        assert!(config.validate().is_empty());

        let yaml_bool = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:4433"
        destination:
          transport: "udp"
          address: "127.0.0.1:4434"
        quic: true
"#;
        let config_bool = Config::from_yaml_str(yaml_bool).expect("deserializes bool quic");
        assert_eq!(
            config_bool.instances[0].streams[0].quic.as_ref(),
            Some(&QuicConfig::default())
        );
    }

    #[test]
    fn test_quic_config_validation_rejects_short_dcid_len_gt_20() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:4433"
        destination:
          transport: "udp"
          address: "127.0.0.1:4434"
        quic:
          fixed_short_dcid_len: 21
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let errors = config.validate();
        let err = errors
            .iter()
            .find(|e| e.path.contains("fixed_short_dcid_len"))
            .expect("expected validation error for fixed_short_dcid_len > 20");
        assert!(err.reason.contains("20"));
    }

    #[test]
    fn test_quic_config_validation_rejects_non_hex_connection_id() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:4433"
        destination:
          transport: "udp"
          address: "127.0.0.1:4434"
        quic:
          filter_connection_ids: ["0102zz04"]
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let errors = config.validate();
        let err = errors
            .iter()
            .find(|e| e.path.contains("filter_connection_ids"))
            .expect("expected validation error for non-hex connection ID");
        assert!(err.reason.contains("hexadecimal"));
    }

    #[test]
    fn test_quic_config_validation_requires_udp_transport() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    streams:
      - id: "s1"
        source:
          transport: "tcp"
          address: "127.0.0.1:4433"
        destination:
          transport: "tcp"
          address: "127.0.0.1:4434"
        quic: true
"#;
        let config = Config::from_yaml_str(yaml).expect("deserializes successfully");
        let errors = config.validate();
        let err = errors
            .iter()
            .find(|e| e.path.ends_with(".quic"))
            .expect("expected validation error requiring UDP transport");
        assert!(err.reason.contains("UDP"));
    }

    #[test]
    fn test_from_yaml_str_rejects_oversized_yaml() {
        let oversized = "a".repeat(MAX_CONFIG_YAML_BYTES + 1);
        let errs = Config::from_yaml_str(&oversized).expect_err("oversized yaml must fail");
        assert!(errs
            .iter()
            .any(|e| e.path == "file" && e.reason.contains("exceeds maximum allowed size")));
    }

    #[test]
    fn test_global_stream_ids_duplicate_across_instances_rejected() {
        let yaml = r#"
version: "1"
instances:
  - id: "inst-a"
    streams:
      - id: "shared-stream"
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
  - id: "inst-b"
    streams:
      - id: "shared-stream"
        source:
          transport: "udp"
          address: "127.0.0.1:5002"
        destination:
          transport: "udp"
          address: "127.0.0.1:5003"
"#;
        let config = Config::from_yaml_str(yaml).expect("parse yaml");
        let errors = config.validate();
        assert!(errors.iter().any(
            |e| e.path == "instances[1].streams[0].id" && e.reason.contains("across instances")
        ));
    }

    #[test]
    fn test_metrics_config_validates_endpoint_and_path() {
        let yaml = r#"
version: "1"
instances:
  - id: "i1"
    metrics:
      enabled: true
      endpoint: "not-a-valid-endpoint"
      path: "metrics"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
        let config = Config::from_yaml_str(yaml).expect("parse yaml");
        let errors = config.validate();
        assert!(errors.iter().any(|e| e.path.ends_with(".metrics.endpoint")));
        assert!(
            errors
                .iter()
                .any(|e| e.path.ends_with(".metrics.path")
                    && e.reason.contains("must start with '/'"))
        );
    }

    #[test]
    fn test_upper_bounds_and_invariants_enforced() {
        let yaml = format!(
            r#"
version: "1"
instances:
  - id: "i1"
    mode: "production"
    test_mode:
      correlation_id: "   "
      expiry_seconds: 0
      max_events: {}
    buffer:
      max_queue_size: {}
      max_packet_size: {}
    streams:
      - id: "s1"
        framing: "ccsds"
        multicast:
          interface: "   "
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
          framing: "length_prefix"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
        sequence:
          max_preview_bytes: {}
        inspection:
          max_preview_bytes: {}
          bpv7:
            max_inspect_bytes: {}
        modbus:
          max_frame_size: {}
        dnp3:
          max_frame_size: {}
      - id: "s2"
        multicast: true
        source:
          transport: "tcp"
          address: "127.0.0.1:5010"
        destination:
          transport: "tcp"
          address: "127.0.0.1:5011"
"#,
            MAX_TEST_EVENTS + 1,
            MAX_BUFFER_QUEUE_SIZE + 1,
            MAX_BUFFER_PACKET_SIZE + 1,
            MAX_PREVIEW_BYTES + 1,
            MAX_PREVIEW_BYTES + 1,
            MAX_INSPECT_BYTES + 1,
            crate::modbus::MODBUS_MAX_FRAME_LEN + 1,
            crate::dnp3::DNP3_MAX_FRAME_LEN + 1,
        );
        let config = Config::from_yaml_str(&yaml).expect("parse yaml");
        let errors = config.validate();
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".test_mode.correlation_id")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".test_mode.expiry_seconds")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".test_mode.max_events")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".buffer.max_queue_size")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".buffer.max_packet_size")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".sequence.max_preview_bytes")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".inspection.max_preview_bytes")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".inspection.bpv7.max_inspect_bytes")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".modbus.max_frame_size")));
        assert!(errors
            .iter()
            .any(|e| e.path.ends_with(".dnp3.max_frame_size")));
        assert!(errors
            .iter()
            .any(|e| e.path == "instances[0].streams[0].framing"));
        assert!(errors
            .iter()
            .any(|e| e.path == "instances[0].streams[0].source.framing"));
        assert!(errors
            .iter()
            .any(|e| e.path == "instances[0].streams[0].multicast.interface"));
        assert!(errors
            .iter()
            .any(|e| e.path == "instances[0].streams[1].multicast"));
    }
}
