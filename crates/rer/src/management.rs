use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::config::OperationalMode;
use crate::diagnostics::DiagnosticEvent;
use crate::health::{generate_health_report, StreamHealthReport};
use crate::relay::{LogicalInterfaceStats, RelayHealthHandle};
use crate::secret::SecretString;

/// Management API wire protocol version (SPEC §9).
pub const MGMT_API_VERSION: &str = "v1";

/// Default Unix domain socket path for local management.
pub const DEFAULT_MANAGEMENT_SOCKET: &str = "/tmp/relay_health.sock";

/// Request envelope for the versioned JSON management API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ManagementRequest {
    /// Wire protocol version (must be "v1").
    pub version: String,
    /// Requested operation name.
    pub action: String,
    /// Optional authentication token for protected operations and remote endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<SecretString>,
    /// Optional role restriction ("readonly" or "admin").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Optional action parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// Response envelope for the versioned JSON management API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ManagementResponse {
    /// Wire protocol version.
    pub version: String,
    /// Execution status: "ok" or "error".
    pub status: String,
    /// Action that was executed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Structured payload for successful responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// Structured error information for failed responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ManagementError>,
    /// Legacy compatibility fields for clients expecting HealthReport layout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub streams: Option<Vec<StreamHealthReport>>,
}

/// Structured error payload for management API failures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagementError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
}

/// Classification of management operations (SPEC §9, §17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationType {
    /// Read-only diagnostics and status inspection.
    ReadOnly,
    /// Operations that can alter runtime relay behavior.
    BehaviorChanging,
}

/// Maximum size (in bytes) of a single management or metrics protocol line.
pub const MAX_MGMT_LINE_BYTES: u64 = 64 * 1024;

/// Maximum number of concurrent management or metrics connections handled at once.
const MAX_CONCURRENT_MGMT_CONNECTIONS: usize = 32;

/// Explicit server-side allowlist of read-only management actions.
pub const ALLOWED_READ_ONLY_ACTIONS: &[&str] = &[
    "status",
    "health",
    "streams",
    "metrics",
    "version",
    "inspect",
    "events",
    "recent_events",
    "diagnostics",
];

/// Explicit server-side allowlist of behavior-changing management actions.
pub const ALLOWED_BEHAVIOR_CHANGING_ACTIONS: &[&str] = &["set_log_level", "trigger_test"];

/// Allowed runtime log levels for `set_log_level`.
const VALID_LOG_LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

/// Runtime log level index into `VALID_LOG_LEVELS` (defaults to index 2 = "info").
static CURRENT_LOG_LEVEL: AtomicU8 = AtomicU8::new(2);

/// Returns the current runtime management log level.
#[must_use]
pub fn current_log_level() -> &'static str {
    let idx = CURRENT_LOG_LEVEL.load(Ordering::Relaxed) as usize;
    VALID_LOG_LEVELS.get(idx).copied().unwrap_or("info")
}

/// Outcome of reading a single length-bounded line from a stream.
enum BoundedRead {
    Line(String),
    Eof,
    TooLarge,
    IoError(io::Error),
}

/// Reads a single line capped at `max_bytes` using `Read::take`.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: u64) -> BoundedRead {
    let mut line = String::new();
    match reader
        .by_ref()
        .take(max_bytes.saturating_add(1))
        .read_line(&mut line)
    {
        Ok(0) => BoundedRead::Eof,
        Ok(n) if (n as u64) > max_bytes => BoundedRead::TooLarge,
        Ok(_) => BoundedRead::Line(line),
        Err(e) => BoundedRead::IoError(e),
    }
}

/// RAII guard tracking active connection count so slow clients cannot exhaust threads.
struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_connection(active: &Arc<AtomicUsize>) -> Option<ConnectionGuard> {
    loop {
        let current = active.load(Ordering::Acquire);
        if current >= MAX_CONCURRENT_MGMT_CONNECTIONS {
            return None;
        }
        if active
            .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(ConnectionGuard(Arc::clone(active)));
        }
    }
}

impl ManagementRequest {
    /// Categorizes this operation into read-only or behavior-changing using explicit allowlists.
    #[must_use]
    pub fn operation_type(&self) -> Option<OperationType> {
        if ALLOWED_READ_ONLY_ACTIONS.contains(&self.action.as_str()) {
            Some(OperationType::ReadOnly)
        } else if ALLOWED_BEHAVIOR_CHANGING_ACTIONS.contains(&self.action.as_str()) {
            Some(OperationType::BehaviorChanging)
        } else {
            None
        }
    }

    /// Returns true if the requested action is not in the server-side allowlist.
    #[must_use]
    pub fn is_forbidden_action(&self) -> bool {
        self.operation_type().is_none()
    }
}

/// Aggregate packet, byte, and error counters across all streams.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AggregateCounters {
    pub received_packets: u64,
    pub received_bytes: u64,
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub dropped_packets: u64,
    pub drops_queue_full: u64,
    pub drops_oversized: u64,
    pub destination_errors: u64,
    pub socket_errors: u64,
    pub backpressure_events: u64,
}

/// Point-in-time status and counters for an individual stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamStatusReport {
    pub stream_id: String,
    pub healthy: bool,
    pub state: String,
    pub received_packets: u64,
    pub received_bytes: u64,
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub dropped_packets: u64,
    pub drops_queue_full: u64,
    pub drops_oversized: u64,
    #[serde(default)]
    pub queue_depth: u64,
    pub destination_errors: u64,
    pub socket_errors: u64,
    pub backpressure_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<crate::diagnostics::SequenceState>,
}

/// Status payload returned by `status` action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusReport {
    pub version: String,
    pub status: String,
    pub uptime_seconds: u64,
    pub healthy: bool,
    pub streams_count: usize,
    pub streams: Vec<StreamStatusReport>,
    pub aggregate_counters: AggregateCounters,
}

/// Streams inspection payload returned by `streams` action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamsManagementReport {
    pub version: String,
    pub status: String,
    pub uptime_seconds: u64,
    pub streams: Vec<StreamStatusReport>,
    pub logical_interfaces: Vec<LogicalInterfaceStats>,
}

/// Stream inspection report containing per-stream sequence and preview states (SPEC §8).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectReport {
    pub streams: Vec<crate::diagnostics::SequenceState>,
}

/// Metrics payload returned by `metrics` action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetricsReport {
    pub version: String,
    pub status: String,
    pub uptime_seconds: u64,
    pub healthy: bool,
    pub counters: AggregateCounters,
    pub streams: BTreeMap<String, StreamStatusReport>,
    pub prometheus_text: String,
}

/// Version report payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionReport {
    pub name: String,
    pub version: String,
    pub api_version: String,
}

/// Maximum number of recent events returned by the management API in a single query.
pub const MAX_EVENTS_LIMIT: usize = 1000;

/// Default number of recent events returned by the management API if limit is unspecified.
pub const DEFAULT_EVENTS_LIMIT: usize = 100;

/// Diagnostic events report payload returned by `events` / `recent_events` action (SPEC §9, §10).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiagnosticEventsReport {
    /// Diagnostic events in arrival order (bounded limit, newest last).
    pub events: Vec<DiagnosticEvent>,
    /// Number of diagnostic events dropped due to capacity, contention, or rate limits.
    pub dropped_count: u64,
    /// Alias for dropped_count.
    pub dropped_events: u64,
    /// Current operational mode (returns prior mode if test mode expired).
    pub mode: OperationalMode,
    /// Configured expiry seconds if currently in test mode, or None if expired or not in test mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry: Option<u64>,
    /// Configured expiry seconds if currently in test mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_seconds: Option<u64>,
    /// Correlation ID if configured for the test run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Reason why the test run ended (if ended).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
}

/// Computes aggregate counters from stream snapshots.
#[must_use]
pub fn compute_aggregate_counters(
    snapshots: &[crate::relay::StreamHealthSnapshot],
) -> AggregateCounters {
    let mut agg = AggregateCounters::default();
    for s in snapshots {
        agg.received_packets += s.stats.received_packets;
        agg.received_bytes += s.stats.received_bytes;
        agg.forwarded_packets += s.stats.forwarded_packets;
        agg.forwarded_bytes += s.stats.forwarded_bytes;
        agg.dropped_packets += s.stats.dropped_packets;
        agg.drops_queue_full += s.stats.drops_queue_full;
        agg.drops_oversized += s.stats.drops_oversized;
        agg.destination_errors += s.stats.destination_errors;
        agg.socket_errors += s.stats.socket_errors;
        agg.backpressure_events += s.stats.backpressure_events;
    }
    agg
}

/// Converts stream snapshots into stream status reports.
#[must_use]
pub fn convert_stream_reports(
    snapshots: &[crate::relay::StreamHealthSnapshot],
) -> Vec<StreamStatusReport> {
    snapshots
        .iter()
        .map(|s| StreamStatusReport {
            stream_id: s.stream_id.clone(),
            healthy: s.is_healthy,
            state: if s.is_healthy {
                "active".to_string()
            } else {
                "degraded".to_string()
            },
            received_packets: s.stats.received_packets,
            received_bytes: s.stats.received_bytes,
            forwarded_packets: s.stats.forwarded_packets,
            forwarded_bytes: s.stats.forwarded_bytes,
            dropped_packets: s.stats.dropped_packets,
            drops_queue_full: s.stats.drops_queue_full,
            drops_oversized: s.stats.drops_oversized,
            queue_depth: s.stats.queue_depth,
            destination_errors: s.stats.destination_errors,
            socket_errors: s.stats.socket_errors,
            backpressure_events: s.stats.backpressure_events,
            sequence: None,
        })
        .collect()
}

/// Escapes a label value according to the OpenMetrics / Prometheus exposition format.
fn escape_prometheus_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Builds OpenMetrics / Prometheus exposition text for current counters.
#[must_use]
pub fn generate_prometheus_text(
    health_handle: &RelayHealthHandle,
    snapshots: &[crate::relay::StreamHealthSnapshot],
    agg: &AggregateCounters,
) -> String {
    let mut out = String::new();
    out.push_str("# HELP rer_uptime_seconds Daemon uptime in seconds\n");
    out.push_str("# TYPE rer_uptime_seconds gauge\n");
    out.push_str(&format!(
        "rer_uptime_seconds {}\n",
        health_handle.uptime_seconds()
    ));

    out.push_str("# HELP rer_healthy Whether the relay instance is healthy (1) or unhealthy (0)\n");
    out.push_str("# TYPE rer_healthy gauge\n");
    out.push_str(&format!(
        "rer_healthy {}\n",
        if health_handle.is_healthy() { 1 } else { 0 }
    ));

    out.push_str("# HELP rer_received_packets_total Total packets received across all streams\n");
    out.push_str("# TYPE rer_received_packets_total counter\n");
    out.push_str(&format!(
        "rer_received_packets_total {}\n",
        agg.received_packets
    ));

    out.push_str("# HELP rer_received_bytes_total Total bytes received across all streams\n");
    out.push_str("# TYPE rer_received_bytes_total counter\n");
    out.push_str(&format!(
        "rer_received_bytes_total {}\n",
        agg.received_bytes
    ));

    out.push_str("# HELP rer_forwarded_packets_total Total packets forwarded across all streams\n");
    out.push_str("# TYPE rer_forwarded_packets_total counter\n");
    out.push_str(&format!(
        "rer_forwarded_packets_total {}\n",
        agg.forwarded_packets
    ));

    out.push_str("# HELP rer_forwarded_bytes_total Total bytes forwarded across all streams\n");
    out.push_str("# TYPE rer_forwarded_bytes_total counter\n");
    out.push_str(&format!(
        "rer_forwarded_bytes_total {}\n",
        agg.forwarded_bytes
    ));

    out.push_str("# HELP rer_dropped_packets_total Total packets dropped across all streams\n");
    out.push_str("# TYPE rer_dropped_packets_total counter\n");
    out.push_str(&format!(
        "rer_dropped_packets_total {}\n",
        agg.dropped_packets
    ));

    out.push_str("# HELP rer_socket_errors_total Total socket errors encountered\n");
    out.push_str("# TYPE rer_socket_errors_total counter\n");
    out.push_str(&format!("rer_socket_errors_total {}\n", agg.socket_errors));

    out.push_str("# HELP rer_destination_errors_total Total destination errors encountered\n");
    out.push_str("# TYPE rer_destination_errors_total counter\n");
    out.push_str(&format!(
        "rer_destination_errors_total {}\n",
        agg.destination_errors
    ));

    out.push_str("# HELP rer_backpressure_events_total Total backpressure events recorded\n");
    out.push_str("# TYPE rer_backpressure_events_total counter\n");
    out.push_str(&format!(
        "rer_backpressure_events_total {}\n",
        agg.backpressure_events
    ));

    let escaped_ids: Vec<String> = snapshots
        .iter()
        .map(|s| escape_prometheus_label_value(&s.stream_id))
        .collect();

    // Per-stream metrics grouped by metric family
    out.push_str("# HELP rer_stream_received_packets_total Total packets received on stream\n");
    out.push_str("# TYPE rer_stream_received_packets_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_received_packets_total{{stream=\"{sid}\"}} {}\n",
            s.stats.received_packets
        ));
    }

    out.push_str("# HELP rer_stream_received_bytes_total Total bytes received on stream\n");
    out.push_str("# TYPE rer_stream_received_bytes_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_received_bytes_total{{stream=\"{sid}\"}} {}\n",
            s.stats.received_bytes
        ));
    }

    out.push_str("# HELP rer_stream_forwarded_packets_total Total packets forwarded on stream\n");
    out.push_str("# TYPE rer_stream_forwarded_packets_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_forwarded_packets_total{{stream=\"{sid}\"}} {}\n",
            s.stats.forwarded_packets
        ));
    }

    out.push_str("# HELP rer_stream_forwarded_bytes_total Total bytes forwarded on stream\n");
    out.push_str("# TYPE rer_stream_forwarded_bytes_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_forwarded_bytes_total{{stream=\"{sid}\"}} {}\n",
            s.stats.forwarded_bytes
        ));
    }

    out.push_str("# HELP rer_stream_dropped_packets_total Total packets dropped on stream\n");
    out.push_str("# TYPE rer_stream_dropped_packets_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_dropped_packets_total{{stream=\"{sid}\"}} {}\n",
            s.stats.dropped_packets
        ));
    }

    out.push_str(
        "# HELP rer_stream_drops_queue_full_total Total packets dropped due to queue full\n",
    );
    out.push_str("# TYPE rer_stream_drops_queue_full_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_drops_queue_full_total{{stream=\"{sid}\"}} {}\n",
            s.stats.drops_queue_full
        ));
    }

    out.push_str(
        "# HELP rer_stream_drops_oversized_total Total packets dropped due to oversized datagram\n",
    );
    out.push_str("# TYPE rer_stream_drops_oversized_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_drops_oversized_total{{stream=\"{sid}\"}} {}\n",
            s.stats.drops_oversized
        ));
    }

    out.push_str(
        "# HELP rer_stream_queue_depth Current number of datagrams queued in stream buffer\n",
    );
    out.push_str("# TYPE rer_stream_queue_depth gauge\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_queue_depth{{stream=\"{sid}\"}} {}\n",
            s.stats.queue_depth
        ));
    }

    out.push_str("# HELP rer_stream_destination_errors_total Total destination errors encountered for stream\n");
    out.push_str("# TYPE rer_stream_destination_errors_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_destination_errors_total{{stream=\"{sid}\"}} {}\n",
            s.stats.destination_errors
        ));
    }

    out.push_str(
        "# HELP rer_stream_socket_errors_total Total socket errors encountered for stream\n",
    );
    out.push_str("# TYPE rer_stream_socket_errors_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_socket_errors_total{{stream=\"{sid}\"}} {}\n",
            s.stats.socket_errors
        ));
    }

    out.push_str("# HELP rer_stream_backpressure_events_total Total backpressure events recorded for stream\n");
    out.push_str("# TYPE rer_stream_backpressure_events_total counter\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_backpressure_events_total{{stream=\"{sid}\"}} {}\n",
            s.stats.backpressure_events
        ));
    }

    out.push_str("# HELP rer_stream_healthy Whether the stream is healthy (1) or degraded (0)\n");
    out.push_str("# TYPE rer_stream_healthy gauge\n");
    for (s, sid) in snapshots.iter().zip(&escaped_ids) {
        out.push_str(&format!(
            "rer_stream_healthy{{stream=\"{sid}\"}} {}\n",
            if s.is_healthy { 1 } else { 0 }
        ));
    }

    out.push_str("# EOF\n");
    out
}

/// Generates a status report from current handle snapshots.
#[must_use]
pub fn generate_status_report(handle: &RelayHealthHandle) -> StatusReport {
    let snapshots = handle.stream_health_snapshots();
    let aggregate = compute_aggregate_counters(&snapshots);
    let streams = convert_stream_reports(&snapshots);
    let is_shutting_down = crate::signals::is_shutdown_requested();
    let is_healthy = handle.is_healthy();

    let status = if is_shutting_down {
        crate::health::STATUS_SHUTTING_DOWN
    } else if is_healthy {
        crate::health::STATUS_HEALTHY
    } else {
        crate::health::STATUS_UNHEALTHY
    };

    StatusReport {
        version: crate::version().to_string(),
        status: status.to_string(),
        uptime_seconds: handle.uptime_seconds(),
        healthy: is_healthy && !is_shutting_down,
        streams_count: streams.len(),
        streams,
        aggregate_counters: aggregate,
    }
}

/// Generates a streams report from current handle snapshots and logical interfaces.
#[must_use]
pub fn generate_streams_report(handle: &RelayHealthHandle) -> StreamsManagementReport {
    let snapshots = handle.stream_health_snapshots();
    let streams = convert_stream_reports(&snapshots);
    let logical_interfaces = handle.logical_interface_stats();
    let status_str = if handle.is_healthy() {
        crate::health::STATUS_HEALTHY
    } else {
        crate::health::STATUS_UNHEALTHY
    };

    StreamsManagementReport {
        version: crate::version().to_string(),
        status: status_str.to_string(),
        uptime_seconds: handle.uptime_seconds(),
        streams,
        logical_interfaces,
    }
}

/// Generates an inspect report with per-stream sequence tracking and preview states (SPEC §8).
#[must_use]
pub fn generate_inspect_report(handle: &RelayHealthHandle) -> InspectReport {
    InspectReport {
        streams: handle.sequence_states(),
    }
}

/// Generates a metrics report from current handle snapshots.
#[must_use]
pub fn generate_metrics_report(handle: &RelayHealthHandle) -> MetricsReport {
    let snapshots = handle.stream_health_snapshots();
    let agg = compute_aggregate_counters(&snapshots);
    let prom = generate_prometheus_text(handle, &snapshots, &agg);
    let mut streams_map = BTreeMap::new();
    for s in convert_stream_reports(&snapshots) {
        streams_map.insert(s.stream_id.clone(), s);
    }
    let status_str = if handle.is_healthy() {
        crate::health::STATUS_HEALTHY
    } else {
        crate::health::STATUS_UNHEALTHY
    };

    MetricsReport {
        version: crate::version().to_string(),
        status: status_str.to_string(),
        uptime_seconds: handle.uptime_seconds(),
        healthy: handle.is_healthy(),
        counters: agg,
        streams: streams_map,
        prometheus_text: prom,
    }
}

/// Executes a management request safely, returning a structured response envelope.
#[must_use]
pub fn process_management_request(
    request: &ManagementRequest,
    health_handle: &RelayHealthHandle,
    expected_auth_token: Option<&str>,
    is_remote: bool,
) -> ManagementResponse {
    // 1. Version validation
    if request.version != MGMT_API_VERSION {
        return ManagementResponse {
            version: MGMT_API_VERSION.to_string(),
            status: "error".to_string(),
            action: Some(request.action.clone()),
            data: None,
            error: Some(ManagementError {
                code: "unsupported_version".to_string(),
                message: format!(
                    "Unsupported API version '{}'; supported version is '{}'",
                    request.version, MGMT_API_VERSION
                ),
            }),
            uptime_seconds: None,
            streams: None,
        };
    }

    // 2. Authentication check (constant-time comparison to resist timing side-channels)
    if let Some(expected_token) = expected_auth_token {
        let token_valid = request.auth_token.as_ref().is_some_and(|t| {
            bool::from(
                t.expose_secret()
                    .as_bytes()
                    .ct_eq(expected_token.as_bytes()),
            )
        });
        if !token_valid {
            return ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "error".to_string(),
                action: Some(request.action.clone()),
                data: None,
                error: Some(ManagementError {
                    code: "unauthorized".to_string(),
                    message: "Authentication failed: missing or invalid auth_token".to_string(),
                }),
                uptime_seconds: None,
                streams: None,
            };
        }
    } else if is_remote {
        // Remote endpoints MUST require authentication by architectural invariant (SPEC §9, §17)
        return ManagementResponse {
            version: MGMT_API_VERSION.to_string(),
            status: "error".to_string(),
            action: Some(request.action.clone()),
            data: None,
            error: Some(ManagementError {
                code: "unauthorized".to_string(),
                message: "Remote management requires authentication token configuration"
                    .to_string(),
            }),
            uptime_seconds: None,
            streams: None,
        };
    }

    // 3. Explicit server-side allowlist check (prohibits arbitrary commands and shell execution)
    let op_type = match request.operation_type() {
        Some(op) => op,
        None => {
            return ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "error".to_string(),
                action: Some(request.action.clone()),
                data: None,
                error: Some(ManagementError {
                    code: "forbidden".to_string(),
                    message: format!(
                        "Action '{}' is not permitted; arbitrary command execution and shell commands are strictly prohibited by SPEC §9 and §17",
                        request.action
                    ),
                }),
                uptime_seconds: None,
                streams: None,
            };
        }
    };

    // 4. Server-side authorization: never trust client-asserted elevated roles.
    //    - "readonly" restricts even authenticated callers to read-only operations.
    //    - "admin" does NOT bypass authentication or grant mutating access without a server-verified auth token.
    //    - Unknown role values are rejected.
    if let Some(ref role) = request.role {
        match role.as_str() {
            "readonly" => {
                if op_type == OperationType::BehaviorChanging {
                    return ManagementResponse {
                        version: MGMT_API_VERSION.to_string(),
                        status: "error".to_string(),
                        action: Some(request.action.clone()),
                        data: None,
                        error: Some(ManagementError {
                            code: "permission_denied".to_string(),
                            message: format!(
                                "Operation '{}' is behavior-changing; read-only role cannot execute this operation",
                                request.action
                            ),
                        }),
                        uptime_seconds: None,
                        streams: None,
                    };
                }
            }
            "admin" => {
                if op_type == OperationType::BehaviorChanging && expected_auth_token.is_none() {
                    return ManagementResponse {
                        version: MGMT_API_VERSION.to_string(),
                        status: "error".to_string(),
                        action: Some(request.action.clone()),
                        data: None,
                        error: Some(ManagementError {
                            code: "permission_denied".to_string(),
                            message: format!(
                                "Operation '{}' requires server-configured authentication; client-asserted 'admin' role cannot grant access",
                                request.action
                            ),
                        }),
                        uptime_seconds: None,
                        streams: None,
                    };
                }
            }
            other => {
                return ManagementResponse {
                    version: MGMT_API_VERSION.to_string(),
                    status: "error".to_string(),
                    action: Some(request.action.clone()),
                    data: None,
                    error: Some(ManagementError {
                        code: "permission_denied".to_string(),
                        message: format!("Invalid or unrecognized role '{other}'"),
                    }),
                    uptime_seconds: None,
                    streams: None,
                };
            }
        }
    }

    if op_type == OperationType::BehaviorChanging && expected_auth_token.is_none() {
        return ManagementResponse {
            version: MGMT_API_VERSION.to_string(),
            status: "error".to_string(),
            action: Some(request.action.clone()),
            data: None,
            error: Some(ManagementError {
                code: "permission_denied".to_string(),
                message: format!(
                    "Operation '{}' is behavior-changing and requires server-configured authentication",
                    request.action
                ),
            }),
            uptime_seconds: None,
            streams: None,
        };
    }

    // 5. Action dispatch
    match request.action.as_str() {
        "status" => {
            let rep = generate_status_report(health_handle);
            let legacy_streams = generate_health_report(health_handle).streams;
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some("status".to_string()),
                data: serde_json::to_value(&rep).ok(),
                error: None,
                uptime_seconds: Some(rep.uptime_seconds),
                streams: Some(legacy_streams),
            }
        }
        "health" => {
            let legacy_report = generate_health_report(health_handle);
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some("health".to_string()),
                data: serde_json::to_value(&legacy_report).ok(),
                error: None,
                uptime_seconds: Some(legacy_report.uptime_seconds),
                streams: Some(legacy_report.streams),
            }
        }
        "streams" => {
            let rep = generate_streams_report(health_handle);
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some("streams".to_string()),
                data: serde_json::to_value(&rep).ok(),
                error: None,
                uptime_seconds: Some(rep.uptime_seconds),
                streams: None,
            }
        }
        "metrics" => {
            let rep = generate_metrics_report(health_handle);
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some("metrics".to_string()),
                data: serde_json::to_value(&rep).ok(),
                error: None,
                uptime_seconds: Some(rep.uptime_seconds),
                streams: None,
            }
        }
        "version" => {
            let rep = VersionReport {
                name: "rer".to_string(),
                version: crate::version().to_string(),
                api_version: MGMT_API_VERSION.to_string(),
            };
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some("version".to_string()),
                data: serde_json::to_value(&rep).ok(),
                error: None,
                uptime_seconds: None,
                streams: None,
            }
        }
        "events" | "recent_events" | "diagnostics" => {
            let limit = request
                .params
                .as_ref()
                .and_then(|p| p.get("limit"))
                .and_then(|v| v.as_u64())
                .map(|v| (v as usize).min(MAX_EVENTS_LIMIT))
                .unwrap_or(DEFAULT_EVENTS_LIMIT);

            let snapshot = health_handle.event_buffer().snapshot();
            let total_events = snapshot.events.len();
            let start_idx = total_events.saturating_sub(limit);
            let recent_events: Vec<DiagnosticEvent> = snapshot.events[start_idx..].to_vec();
            let current_mode = health_handle.current_mode();
            let expiry = health_handle.current_expiry();
            let end_reason = health_handle.test_end_reason();
            let correlation_id = health_handle.correlation_id();

            let report = DiagnosticEventsReport {
                events: recent_events,
                dropped_count: snapshot.dropped_count,
                dropped_events: snapshot.dropped_count,
                mode: current_mode,
                expiry,
                expiry_seconds: expiry,
                correlation_id,
                end_reason,
            };

            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some(request.action.clone()),
                data: serde_json::to_value(&report).ok(),
                error: None,
                uptime_seconds: Some(health_handle.uptime_seconds()),
                streams: None,
            }
        }
        "set_log_level" => {
            let requested_level = request
                .params
                .as_ref()
                .and_then(|p| p.get("level"))
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase);
            let new_idx = requested_level
                .as_deref()
                .and_then(|lvl| VALID_LOG_LEVELS.iter().position(|&v| v == lvl));
            match new_idx {
                Some(idx) => {
                    let prev_idx = CURRENT_LOG_LEVEL.swap(idx as u8, Ordering::AcqRel) as usize;
                    let prev = VALID_LOG_LEVELS.get(prev_idx).copied().unwrap_or("info");
                    let curr = VALID_LOG_LEVELS[idx];
                    ManagementResponse {
                        version: MGMT_API_VERSION.to_string(),
                        status: "ok".to_string(),
                        action: Some("set_log_level".to_string()),
                        data: Some(serde_json::json!({
                            "previous_level": prev,
                            "current_level": curr,
                        })),
                        error: None,
                        uptime_seconds: None,
                        streams: None,
                    }
                }
                None => ManagementResponse {
                    version: MGMT_API_VERSION.to_string(),
                    status: "error".to_string(),
                    action: Some("set_log_level".to_string()),
                    data: None,
                    error: Some(ManagementError {
                        code: "invalid_params".to_string(),
                        message: format!(
                            "Invalid or missing 'level' parameter; expected one of: {}",
                            VALID_LOG_LEVELS.join(", ")
                        ),
                    }),
                    uptime_seconds: None,
                    streams: None,
                },
            }
        }
        "trigger_test" => {
            if let Some(test_id) = request
                .params
                .as_ref()
                .and_then(|p| p.get("test_id"))
                .and_then(|v| v.as_str())
            {
                let valid_id = !test_id.is_empty()
                    && test_id.len() <= 64
                    && test_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                if !valid_id {
                    return ManagementResponse {
                        version: MGMT_API_VERSION.to_string(),
                        status: "error".to_string(),
                        action: Some("trigger_test".to_string()),
                        data: None,
                        error: Some(ManagementError {
                            code: "invalid_params".to_string(),
                            message: "Parameter 'test_id' must be 1..=64 ASCII alphanumeric, '-', or '_' characters".to_string(),
                        }),
                        uptime_seconds: None,
                        streams: None,
                    };
                }
            }
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "error".to_string(),
                action: Some("trigger_test".to_string()),
                data: None,
                error: Some(ManagementError {
                    code: "not_implemented".to_string(),
                    message: "trigger_test is not supported: no runtime test scheduler is configured"
                        .to_string(),
                }),
                uptime_seconds: None,
                streams: None,
            }
        }
        "inspect" => {
            let rep = generate_inspect_report(health_handle);
            ManagementResponse {
                version: MGMT_API_VERSION.to_string(),
                status: "ok".to_string(),
                action: Some("inspect".to_string()),
                data: serde_json::to_value(&rep).ok(),
                error: None,
                uptime_seconds: Some(health_handle.uptime_seconds()),
                streams: None,
            }
        }
        _ => ManagementResponse {
            version: MGMT_API_VERSION.to_string(),
            status: "error".to_string(),
            action: Some(request.action.clone()),
            data: None,
            error: Some(ManagementError {
                code: "forbidden".to_string(),
                message: format!(
                    "Action '{}' is not permitted; arbitrary command execution and shell commands are strictly prohibited by SPEC §9 and §17",
                    request.action
                ),
            }),
            uptime_seconds: None,
            streams: None,
        },
    }
}

/// A background management server supporting local Unix sockets and optional authenticated remote TCP.
pub struct ManagementServer {
    socket_path: Option<PathBuf>,
    shutdown_flag: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl ManagementServer {
    /// Starts a local Unix domain socket management server.
    ///
    /// # Errors
    /// Returns `io::Error` if binding the Unix listener fails.
    pub fn start_local(
        socket_path: &Path,
        health_handle: RelayHealthHandle,
        auth_token: Option<String>,
    ) -> io::Result<Self> {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        Self::start_local_internal(socket_path, health_handle, auth_token, shutdown_flag)
    }

    fn start_local_internal(
        socket_path: &Path,
        health_handle: RelayHealthHandle,
        auth_token: Option<String>,
        shutdown_flag: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        // If socket file already exists, check if another process is active; if not, unlink it.
        if socket_path.exists() {
            if UnixStream::connect(socket_path).is_err() {
                let _ = fs::remove_file(socket_path);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "management socket '{}' is already in use by another instance",
                        socket_path.display()
                    ),
                ));
            }
        }

        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                let _ = fs::create_dir_all(parent);
            }
        }

        let listener = UnixListener::bind(socket_path)?;
        let mut perms = fs::metadata(socket_path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(socket_path, perms)?;
        listener.set_nonblocking(true)?;

        let worker_shutdown = Arc::clone(&shutdown_flag);
        let path_clone = socket_path.to_path_buf();
        let active_connections = Arc::new(AtomicUsize::new(0));

        let thread_handle = thread::spawn(move || {
            while !worker_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let Some(conn_guard) = try_acquire_connection(&active_connections) else {
                            continue;
                        };
                        let h_handle = health_handle.clone();
                        let token_clone = auth_token.clone();
                        thread::spawn(move || {
                            let _guard = conn_guard;
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                            // Handle connection isolated inside catch_unwind to ensure management failures never affect data plane
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                move || {
                                    let mut reader = BufReader::new(&stream);
                                    match read_bounded_line(&mut reader, MAX_MGMT_LINE_BYTES) {
                                        BoundedRead::TooLarge => {
                                            let resp = ManagementResponse {
                                            version: MGMT_API_VERSION.to_string(),
                                            status: "error".to_string(),
                                            action: None,
                                            data: None,
                                            error: Some(ManagementError {
                                                code: "request_too_large".to_string(),
                                                message: format!(
                                                    "Request line exceeds maximum allowed length of {MAX_MGMT_LINE_BYTES} bytes"
                                                ),
                                            }),
                                            uptime_seconds: None,
                                            streams: None,
                                        };
                                            if let Ok(j) = serde_json::to_string(&resp) {
                                                let _ = writeln!(stream, "{j}");
                                                let _ = stream.flush();
                                            }
                                        }
                                        BoundedRead::Eof | BoundedRead::IoError(_) => {
                                            // Empty or legacy probe: return default HealthReport for backwards compatibility
                                            let rep = generate_health_report(&h_handle);
                                            if let Ok(j) = serde_json::to_string(&rep) {
                                                let _ = writeln!(stream, "{j}");
                                                let _ = stream.flush();
                                            }
                                        }
                                        BoundedRead::Line(line) => {
                                            let trimmed = line.trim();
                                            if trimmed.is_empty() {
                                                let rep = generate_health_report(&h_handle);
                                                if let Ok(j) = serde_json::to_string(&rep) {
                                                    let _ = writeln!(stream, "{j}");
                                                    let _ = stream.flush();
                                                }
                                            } else {
                                                let resp = match serde_json::from_str::<
                                                    ManagementRequest,
                                                >(
                                                    trimmed
                                                ) {
                                                    Ok(req) => process_management_request(
                                                        &req,
                                                        &h_handle,
                                                        token_clone.as_deref(),
                                                        false,
                                                    ),
                                                    Err(err) => ManagementResponse {
                                                        version: MGMT_API_VERSION.to_string(),
                                                        status: "error".to_string(),
                                                        action: None,
                                                        data: None,
                                                        error: Some(ManagementError {
                                                            code: "invalid_json".to_string(),
                                                            message: format!(
                                                                "Malformed request JSON: {err}"
                                                            ),
                                                        }),
                                                        uptime_seconds: None,
                                                        streams: None,
                                                    },
                                                };
                                                if let Ok(j) = serde_json::to_string(&resp) {
                                                    let _ = writeln!(stream, "{j}");
                                                    let _ = stream.flush();
                                                }
                                            }
                                        }
                                    }
                                },
                            ));
                        });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            let _ = fs::remove_file(&path_clone);
        });

        Ok(Self {
            socket_path: Some(socket_path.to_path_buf()),
            shutdown_flag,
            threads: vec![thread_handle],
        })
    }

    /// Starts an authenticated, TLS-encrypted remote management TCP listener.
    ///
    /// # Errors
    /// Returns `io::Error` if TLS material is invalid/missing or binding fails.
    pub fn start_remote(
        addr: &str,
        health_handle: RelayHealthHandle,
        auth_token: String,
        cert_file: String,
        key_file: String,
    ) -> io::Result<Self> {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        Self::start_remote_internal(
            addr,
            health_handle,
            auth_token,
            cert_file,
            key_file,
            shutdown_flag,
        )
    }

    fn start_remote_internal(
        addr: &str,
        health_handle: RelayHealthHandle,
        auth_token: String,
        cert_file: String,
        key_file: String,
        shutdown_flag: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        if auth_token.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "remote management requires a non-empty auth_token",
            ));
        }
        let tls_config = load_tls_server_config(Path::new(&cert_file), Path::new(&key_file))?;
        let auth_token = SecretString::new(auth_token);

        let bind_addr = crate::relay::resolve_endpoint(addr)?;
        let listener = crate::relay::bind_tcp_listener(bind_addr)?;
        listener.set_nonblocking(true)?;

        let worker_shutdown = Arc::clone(&shutdown_flag);
        let active_connections = Arc::new(AtomicUsize::new(0));

        let thread_handle = thread::spawn(move || {
            while !worker_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let Some(conn_guard) = try_acquire_connection(&active_connections) else {
                            continue;
                        };
                        let h_handle = health_handle.clone();
                        let token_clone = auth_token.clone();
                        let tls_cfg = Arc::clone(&tls_config);
                        thread::spawn(move || {
                            let _guard = conn_guard;
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                move || {
                                    let mut conn = match ServerConnection::new(tls_cfg) {
                                        Ok(c) => c,
                                        Err(_) => return,
                                    };
                                    let mut tls_stream =
                                        rustls::Stream::new(&mut conn, &mut stream);
                                    let mut reader = BufReader::new(&mut tls_stream);
                                    match read_bounded_line(&mut reader, MAX_MGMT_LINE_BYTES) {
                                        BoundedRead::TooLarge => {
                                            let resp = ManagementResponse {
                                            version: MGMT_API_VERSION.to_string(),
                                            status: "error".to_string(),
                                            action: None,
                                            data: None,
                                            error: Some(ManagementError {
                                                code: "request_too_large".to_string(),
                                                message: format!(
                                                    "Request line exceeds maximum allowed length of {MAX_MGMT_LINE_BYTES} bytes"
                                                ),
                                            }),
                                            uptime_seconds: None,
                                            streams: None,
                                        };
                                            if let Ok(j) = serde_json::to_string(&resp) {
                                                let _ = writeln!(tls_stream, "{j}");
                                                let _ = tls_stream.flush();
                                            }
                                        }
                                        BoundedRead::Eof => {
                                            // Valid TLS connection closed/empty: return explicit unauthorized error over TLS
                                            let resp = ManagementResponse {
                                            version: MGMT_API_VERSION.to_string(),
                                            status: "error".to_string(),
                                            action: None,
                                            data: None,
                                            error: Some(ManagementError {
                                                code: "unauthorized".to_string(),
                                                message:
                                                    "Authentication required for remote management"
                                                        .to_string(),
                                            }),
                                            uptime_seconds: None,
                                            streams: None,
                                        };
                                            if let Ok(j) = serde_json::to_string(&resp) {
                                                let _ = writeln!(tls_stream, "{j}");
                                                let _ = tls_stream.flush();
                                            }
                                        }
                                        BoundedRead::IoError(_) => {
                                            // TLS handshake failure, plaintext connection, or read error:
                                            // terminate connection without sending any plaintext application data.
                                        }
                                        BoundedRead::Line(line) => {
                                            let trimmed = line.trim();
                                            let resp = match serde_json::from_str::<ManagementRequest>(
                                                trimmed,
                                            ) {
                                                Ok(req) => process_management_request(
                                                    &req,
                                                    &h_handle,
                                                    Some(token_clone.expose_secret()),
                                                    true,
                                                ),
                                                Err(err) => ManagementResponse {
                                                    version: MGMT_API_VERSION.to_string(),
                                                    status: "error".to_string(),
                                                    action: None,
                                                    data: None,
                                                    error: Some(ManagementError {
                                                        code: "invalid_json".to_string(),
                                                        message: format!(
                                                            "Malformed request JSON: {err}"
                                                        ),
                                                    }),
                                                    uptime_seconds: None,
                                                    streams: None,
                                                },
                                            };
                                            if let Ok(j) = serde_json::to_string(&resp) {
                                                let _ = writeln!(tls_stream, "{j}");
                                                let _ = tls_stream.flush();
                                            }
                                        }
                                    }
                                },
                            ));
                        });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self {
            socket_path: None,
            shutdown_flag,
            threads: vec![thread_handle],
        })
    }

    /// Starts management servers based on configuration and CLI args.
    ///
    /// By default (SPEC §9), starts local Unix-domain socket management.
    /// Remote management is off by default and started only when explicitly configured with auth and TLS.
    pub fn start_from_config(
        config: &crate::config::Config,
        health_handle: RelayHealthHandle,
        fallback_socket_path: &Path,
    ) -> io::Result<Self> {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let mut socket_path = None;

        // Check if any instance configured management
        let mut local_socket_started = false;
        for inst in config.all_instances() {
            if let Some(mgmt) = &inst.management {
                if !mgmt.enabled {
                    continue;
                }
                let endpoint = mgmt.endpoint.trim();
                let is_remote = crate::config::is_remote_endpoint(endpoint);

                if is_remote {
                    // All remote endpoints (including loopback TCP) require auth_token and TLS
                    let token = mgmt.auth_token.as_ref().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "remote management endpoint '{endpoint}' requires 'auth_token'"
                            ),
                        )
                    })?;
                    if token.expose_secret().trim().is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "remote management endpoint '{endpoint}' requires a non-empty 'auth_token'"
                            ),
                        ));
                    }
                    let tls = mgmt.tls.as_ref().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "remote management endpoint '{endpoint}' requires 'tls' with cert_file and key_file"
                            ),
                        )
                    })?;
                    let mut srv = Self::start_remote_internal(
                        endpoint,
                        health_handle.clone(),
                        token.expose_secret().to_string(),
                        tls.cert_file.clone(),
                        tls.key_file.clone(),
                        Arc::clone(&shutdown_flag),
                    )?;
                    threads.append(&mut srv.threads);
                } else {
                    // Local Unix domain socket
                    let sock_path = PathBuf::from(endpoint);
                    let token = mgmt
                        .auth_token
                        .as_ref()
                        .map(|t| t.expose_secret().to_string());
                    let mut srv = Self::start_local_internal(
                        &sock_path,
                        health_handle.clone(),
                        token,
                        Arc::clone(&shutdown_flag),
                    )?;
                    if socket_path.is_none() {
                        socket_path = srv.socket_path.take();
                    }
                    threads.append(&mut srv.threads);
                    local_socket_started = true;
                }
            }
        }

        // Local Unix domain socket is enabled by default if no instance configured a local UDS
        if !local_socket_started {
            let mut srv = Self::start_local_internal(
                fallback_socket_path,
                health_handle.clone(),
                None,
                Arc::clone(&shutdown_flag),
            )?;
            if socket_path.is_none() {
                socket_path = srv.socket_path.take();
            }
            threads.append(&mut srv.threads);
        }

        // Optional metrics servers
        for inst in config.all_instances() {
            if let Some(metrics) = &inst.metrics {
                if metrics.enabled {
                    match MetricsServer::start_listener(
                        &metrics.endpoint,
                        &metrics.path,
                        health_handle.clone(),
                        Arc::clone(&shutdown_flag),
                    ) {
                        Ok((t, _addr)) => {
                            threads.push(t);
                        }
                        Err(err) => {
                            eprintln!(
                                "Warning: metrics server failed to bind to '{}': {} (forwarding continues)",
                                metrics.endpoint, err
                            );
                            health_handle.event_buffer().emit(
                                crate::diagnostics::DiagnosticEvent::new(
                                    health_handle.event_buffer().clock().monotonic_nanos(),
                                    health_handle.event_buffer().clock().wall_clock_nanos(),
                                    format!("instance.{}.metrics", inst.id),
                                    crate::diagnostics::DiagnosticStage::Failure,
                                    crate::config::TransportType::Tcp,
                                    0,
                                )
                                .with_destination(&metrics.endpoint)
                                .with_reason(format!(
                                    "Warning: metrics server failed to bind to '{}': {} (forwarding continues)",
                                    metrics.endpoint, err
                                )),
                            );
                        }
                    }
                }
            }
        }

        Ok(Self {
            socket_path,
            shutdown_flag,
            threads,
        })
    }

    /// Stops the management server and joins background worker threads.
    pub fn stop(mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        if let Some(ref path) = self.socket_path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Standalone metrics server exposing OpenMetrics exposition text over HTTP/TCP (SPEC §15).
pub struct MetricsServer {
    endpoint: String,
    shutdown_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MetricsServer {
    /// Starts the metrics server on the given endpoint (e.g. "127.0.0.1:9100").
    ///
    /// # Errors
    /// Returns `io::Error` if binding fails.
    pub fn start(endpoint: &str, path: &str, health_handle: RelayHealthHandle) -> io::Result<Self> {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let (thread, bound_endpoint) =
            Self::start_listener(endpoint, path, health_handle, Arc::clone(&shutdown_flag))?;

        Ok(Self {
            endpoint: bound_endpoint,
            shutdown_flag,
            thread: Some(thread),
        })
    }

    fn start_listener(
        endpoint: &str,
        path: &str,
        health_handle: RelayHealthHandle,
        shutdown_flag: Arc<AtomicBool>,
    ) -> io::Result<(JoinHandle<()>, String)> {
        let bind_addr = crate::relay::resolve_endpoint(endpoint)?;
        let listener = crate::relay::bind_tcp_listener(bind_addr)?;
        listener.set_nonblocking(true)?;
        let bound_addr = listener.local_addr()?.to_string();

        let req_path = if path.trim().is_empty() {
            "/metrics".to_string()
        } else {
            path.trim().to_string()
        };

        let flag_clone = Arc::clone(&shutdown_flag);
        let active_connections = Arc::new(AtomicUsize::new(0));
        let thread_handle = thread::spawn(move || {
            while !flag_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let Some(conn_guard) = try_acquire_connection(&active_connections) else {
                            continue;
                        };
                        let h = health_handle.clone();
                        let p = req_path.clone();
                        thread::spawn(move || {
                            let _guard = conn_guard;
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                move || {
                                    let _ =
                                        stream.set_read_timeout(Some(Duration::from_millis(500)));
                                    let _ =
                                        stream.set_write_timeout(Some(Duration::from_millis(500)));
                                    let mut reader = BufReader::new(&stream);
                                    let (is_http, req_line) = match read_bounded_line(
                                        &mut reader,
                                        MAX_MGMT_LINE_BYTES,
                                    ) {
                                        BoundedRead::TooLarge => {
                                            let too_large = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                            let _ = stream.write_all(too_large.as_bytes());
                                            let _ = stream.flush();
                                            return;
                                        }
                                        BoundedRead::Line(line) => (line.starts_with("GET "), line),
                                        BoundedRead::Eof | BoundedRead::IoError(_) => {
                                            (false, String::new())
                                        }
                                    };

                                    let snapshots = h.stream_health_snapshots();
                                    let agg = compute_aggregate_counters(&snapshots);
                                    let body = generate_prometheus_text(&h, &snapshots, &agg);

                                    if is_http {
                                        let parts: Vec<&str> =
                                            req_line.split_whitespace().collect();
                                        let target_path = parts.get(1).unwrap_or(&"/");
                                        if *target_path == p
                                            || *target_path == "/metrics"
                                            || *target_path == "/"
                                        {
                                            let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/openmetrics-text; version=1.0.0; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(),
                                            body
                                        );
                                            let _ = stream.write_all(resp.as_bytes());
                                        } else {
                                            let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                            let _ = stream.write_all(not_found.as_bytes());
                                        }
                                    } else {
                                        let _ = stream.write_all(body.as_bytes());
                                    }
                                    let _ = stream.flush();
                                },
                            ));
                        });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });

        Ok((thread_handle, bound_addr))
    }

    /// Stops the metrics server and joins background worker thread.
    pub fn stop(mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// Returns the bound endpoint address.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for MetricsServer {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.shutdown_flag.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for ManagementServer {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            self.shutdown_flag.store(true, Ordering::SeqCst);
            for handle in self.threads.drain(..) {
                let _ = handle.join();
            }
            if let Some(ref path) = self.socket_path {
                let _ = fs::remove_file(path);
            }
        }
    }
}

// ============================================================================
// TLS helpers (rustls + ring)
// ============================================================================

// rustls >= 0.23.48 deprecated ring::default_provider() ("no support for post-quantum algorithms")
// while also deprecating ServerConfig/ClientConfig::builder(). Using ring keeps builds free of
// cmake/aws-lc dependencies and preserves MSRV 1.80 compatibility.
#[allow(deprecated)]
fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn load_tls_server_config(cert_file: &Path, key_file: &Path) -> io::Result<Arc<ServerConfig>> {
    if !cert_file.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("TLS cert_file not found: '{}'", cert_file.display()),
        ));
    }
    if !key_file.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("TLS key_file not found: '{}'", key_file.display()),
        ));
    }

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to read TLS cert_file '{}': {e}",
                    cert_file.display()
                ),
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to parse PEM certificates in '{}': {e}",
                    cert_file.display()
                ),
            )
        })?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "no PEM certificates found in TLS cert_file '{}'",
                cert_file.display()
            ),
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_file).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "failed to load TLS private key from '{}': {e}",
                key_file.display()
            ),
        )
    })?;

    let provider = tls_crypto_provider();
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS config error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid TLS certificate/key pair: {e}"),
            )
        })?;

    Ok(Arc::new(server_config))
}

/// Builds a `rustls::ClientConfig` trusting either the specified CA certificate PEM file
/// or the operating system's native root certificate store.
fn build_tls_client_config(ca_cert_path: Option<&Path>) -> io::Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    if let Some(ca_path) = ca_cert_path {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to read CA cert file '{}': {e}", ca_path.display()),
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to parse CA cert PEM '{}': {e}", ca_path.display()),
                )
            })?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no certificates found in CA file '{}'", ca_path.display()),
            ));
        }
        let (added, _) = root_store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "no valid root certificates could be loaded from '{}'",
                    ca_path.display()
                ),
            ));
        }
    } else {
        let loaded = rustls_native_certs::load_native_certs();
        if loaded.certs.is_empty() && !loaded.errors.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "failed to load native root certificates: {:?}",
                    loaded.errors
                ),
            ));
        }
        root_store.add_parsable_certificates(loaded.certs);
    }

    let provider = tls_crypto_provider();
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS config error: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(Arc::new(client_config))
}

/// Extracts the TLS `ServerName` (DNS name or IP address) from a remote endpoint string.
fn extract_tls_server_name(endpoint: &str) -> io::Result<ServerName<'static>> {
    let stripped = endpoint
        .trim()
        .trim_start_matches("tcp://")
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let host_part = if stripped.starts_with('[') {
        if let Some(close_idx) = stripped.find(']') {
            &stripped[1..close_idx]
        } else {
            stripped
        }
    } else if let Some(idx) = stripped.rfind(':') {
        &stripped[..idx]
    } else {
        stripped
    };
    let clean_host = host_part
        .trim_matches('[')
        .trim_matches(']')
        .split('%')
        .next()
        .unwrap_or(host_part);

    ServerName::try_from(clean_host.to_string()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS server name extracted from endpoint '{endpoint}': {e}"),
        )
    })
}

/// Wire-only representation of `ManagementRequest` that exposes `auth_token` strictly
/// when serializing an outbound request over TLS or a local Unix domain socket.
#[derive(Serialize)]
struct WireManagementRequest<'a> {
    version: &'a str,
    action: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a serde_json::Value>,
}

// ============================================================================
// Client query functions
// ============================================================================

/// Sends a management request to the endpoint (Unix domain socket or TLS-encrypted TCP)
/// using the operating system root certificate store for remote endpoints.
///
/// # Errors
/// Returns `io::Error` if connection, TLS handshake, serialization, or request fails.
pub fn query_management_raw(
    endpoint: &str,
    request: &ManagementRequest,
    timeout: Duration,
) -> io::Result<ManagementResponse> {
    query_management_raw_with_ca(endpoint, request, timeout, None)
}

/// Sends a management request to the endpoint (Unix domain socket or TLS-encrypted TCP),
/// optionally trusting a custom CA certificate PEM file for remote TLS verification.
///
/// # Errors
/// Returns `io::Error` if connection, TLS handshake, serialization, or request fails.
pub fn query_management_raw_with_ca(
    endpoint: &str,
    request: &ManagementRequest,
    timeout: Duration,
    ca_cert_path: Option<&Path>,
) -> io::Result<ManagementResponse> {
    let wire_req = WireManagementRequest {
        version: &request.version,
        action: &request.action,
        auth_token: request.auth_token.as_ref().map(SecretString::expose_secret),
        role: request.role.as_deref(),
        params: request.params.as_ref(),
    };
    let req_json = serde_json::to_string(&wire_req).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to serialize request: {e}"),
        )
    })?;

    let is_remote = crate::config::is_remote_endpoint(endpoint);
    let response_line = if is_remote {
        let server_name = extract_tls_server_name(endpoint)?;
        let client_config = build_tls_client_config(ca_cert_path)?;
        let target_addr = crate::relay::resolve_endpoint(endpoint)?;
        let mut tcp = TcpStream::connect_timeout(&target_addr, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;

        let mut conn = ClientConnection::new(client_config, server_name).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to initialize TLS client connection: {e}"),
            )
        })?;
        let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
        writeln!(tls_stream, "{req_json}")?;
        tls_stream.flush()?;

        let mut reader = BufReader::new(tls_stream);
        match read_bounded_line(&mut reader, MAX_MGMT_LINE_BYTES) {
            BoundedRead::Line(line) => line,
            BoundedRead::Eof => String::new(),
            BoundedRead::TooLarge => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "management response line exceeds maximum allowed length of {MAX_MGMT_LINE_BYTES} bytes"
                    ),
                ));
            }
            BoundedRead::IoError(e) => return Err(e),
        }
    } else {
        let sock_path = Path::new(endpoint);
        let mut stream = UnixStream::connect(sock_path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        writeln!(stream, "{req_json}")?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        match read_bounded_line(&mut reader, MAX_MGMT_LINE_BYTES) {
            BoundedRead::Line(line) => line,
            BoundedRead::Eof => String::new(),
            BoundedRead::TooLarge => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "management response line exceeds maximum allowed length of {MAX_MGMT_LINE_BYTES} bytes"
                    ),
                ));
            }
            BoundedRead::IoError(e) => return Err(e),
        }
    };

    if response_line.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "management endpoint returned empty response",
        ));
    }

    serde_json::from_str::<ManagementResponse>(&response_line).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid management response JSON: {err} (raw: '{}')",
                response_line.trim()
            ),
        )
    })
}

/// Queries relay instance status and counters via management API.
pub fn query_status(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
) -> io::Result<StatusReport> {
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "status".to_string(),
        auth_token: auth_token.map(SecretString::new),
        role: None,
        params: None,
    };
    let resp = query_management_raw(endpoint, &req, timeout)?;
    if resp.status != "ok" {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown error".to_string());
        return Err(io::Error::other(msg));
    }

    let data = resp.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 'data' field in status response",
        )
    })?;

    serde_json::from_value::<StatusReport>(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode StatusReport: {e}"),
        )
    })
}

/// Queries streams and logical interface state and counters via management API.
pub fn query_streams(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
) -> io::Result<StreamsManagementReport> {
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "streams".to_string(),
        auth_token: auth_token.map(SecretString::new),
        role: None,
        params: None,
    };
    let resp = query_management_raw(endpoint, &req, timeout)?;
    if resp.status != "ok" {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown error".to_string());
        return Err(io::Error::other(msg));
    }

    let data = resp.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 'data' field in streams response",
        )
    })?;

    serde_json::from_value::<StreamsManagementReport>(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode StreamsManagementReport: {e}"),
        )
    })
}

/// Queries stream inspection and sequence continuity state via management API (SPEC §8).
pub fn query_inspect(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
) -> io::Result<InspectReport> {
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "inspect".to_string(),
        auth_token: auth_token.map(SecretString::new),
        role: None,
        params: None,
    };
    let resp = query_management_raw(endpoint, &req, timeout)?;
    if resp.status != "ok" {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown error".to_string());
        return Err(io::Error::other(msg));
    }

    let data = resp.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 'data' field in inspect response",
        )
    })?;

    serde_json::from_value::<InspectReport>(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode InspectReport: {e}"),
        )
    })
}

/// Queries Prometheus / OpenMetrics and structured counters via management API.
pub fn query_metrics(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
) -> io::Result<MetricsReport> {
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "metrics".to_string(),
        auth_token: auth_token.map(SecretString::new),
        role: None,
        params: None,
    };
    let resp = query_management_raw(endpoint, &req, timeout)?;
    if resp.status != "ok" {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown error".to_string());
        return Err(io::Error::other(msg));
    }

    let data = resp.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 'data' field in metrics response",
        )
    })?;

    serde_json::from_value::<MetricsReport>(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode MetricsReport: {e}"),
        )
    })
}

/// Queries version information via management API.
pub fn query_version(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
) -> io::Result<VersionReport> {
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "version".to_string(),
        auth_token: auth_token.map(SecretString::new),
        role: None,
        params: None,
    };
    let resp = query_management_raw(endpoint, &req, timeout)?;
    if resp.status != "ok" {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown error".to_string());
        return Err(io::Error::other(msg));
    }

    let data = resp.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 'data' field in version response",
        )
    })?;

    serde_json::from_value::<VersionReport>(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode VersionReport: {e}"),
        )
    })
}

/// Queries recent diagnostic events, dropped count, current mode and expiry via management API.
pub fn query_events(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
    limit: Option<usize>,
) -> io::Result<DiagnosticEventsReport> {
    let params = limit.map(|l| serde_json::json!({ "limit": l }));
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "events".to_string(),
        auth_token: auth_token.map(SecretString::new),
        role: None,
        params,
    };
    let resp = query_management_raw(endpoint, &req, timeout)?;
    if resp.status != "ok" {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown error".to_string());
        return Err(io::Error::other(msg));
    }

    let data = resp.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 'data' field in events response",
        )
    })?;

    serde_json::from_value::<DiagnosticEventsReport>(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode DiagnosticEventsReport: {e}"),
        )
    })
}

/// Alias for `query_events`.
pub fn query_recent_events(
    endpoint: &str,
    timeout: Duration,
    auth_token: Option<&str>,
    limit: Option<usize>,
) -> io::Result<DiagnosticEventsReport> {
    query_events(endpoint, timeout, auth_token, limit)
}
