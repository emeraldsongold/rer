use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use rer::config::{Config, OperationalMode};
use rer::management::{
    query_events, query_management_raw_with_ca, query_status, ManagementRequest,
    ManagementResponse, ManagementServer, OperationType, MGMT_API_VERSION,
};
use rer::relay::Relay;
use rer::secret::SecretString;
use rer::sim::{GeneratorConfig, Packet, TrafficGenerator, TrafficReceiver};

fn rer_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rer"))
}

fn pick_unused_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP");
    sock.local_addr().expect("local addr").port()
}

fn generate_test_tls_cert(tag: &str, port: u16) -> (PathBuf, PathBuf) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate self-signed test cert");
    let cert_file = std::env::temp_dir().join(format!("rer_test_cert_{tag}_{port}.pem"));
    let key_file = std::env::temp_dir().join(format!("rer_test_key_{tag}_{port}.pem"));
    fs::write(&cert_file, cert.cert.pem()).expect("write cert PEM");
    fs::write(&key_file, cert.key_pair.serialize_pem()).expect("write key PEM");
    (cert_file, key_file)
}

// ============================================================================
// 1. Acceptance Criterion 3: Management plane failure cannot stop data plane
// ============================================================================

#[test]
fn test_management_plane_failure_cannot_stop_data_plane() {
    let src_port = pick_unused_port();
    let dest_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "fault-isolation-relay"
    streams:
      - id: "mission-traffic"
        source:
          transport: "udp"
          address: "127.0.0.1:{src_port}"
        destination:
          transport: "udp"
          address: "127.0.0.1:{dest_port}"
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");

    let sock_path =
        std::env::temp_dir().join(format!("rer_fault_test_{}.sock", pick_unused_port()));
    let mgmt_server = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start management server");

    thread::sleep(Duration::from_millis(50));

    // Create destination receiver
    let dest_sock = UdpSocket::bind(format!("127.0.0.1:{dest_port}")).expect("bind receiver");
    dest_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("timeout");

    // Phase 1: Induce aggressive management failures:
    // a) Garbage / non-JSON binary bytes abruptly closed
    for _ in 0..5 {
        if let Ok(mut s) = UnixStream::connect(&sock_path) {
            let _ = s.write_all(b"\xFF\xFE\x00\x01\xDE\xAD\xBE\xEF\n");
            let _ = s.flush();
        }
    }

    // b) Rapid connect / immediate abort
    for _ in 0..10 {
        let _ = UnixStream::connect(&sock_path);
    }

    // c) Malformed JSON payloads
    for _ in 0..5 {
        if let Ok(mut s) = UnixStream::connect(&sock_path) {
            let _ = s.write_all(b"{\"invalid\": truncated json\n");
            let _ = s.flush();
        }
    }

    // d) Unsupported API version and forbidden action attempts
    for _ in 0..5 {
        if let Ok(mut s) = UnixStream::connect(&sock_path) {
            let _ = s.write_all(b"{\"version\":\"v99\",\"action\":\"status\"}\n");
            let _ = s.flush();
        }
    }

    // Phase 2: Send data plane packets concurrently during management errors
    let mut gen = TrafficGenerator::new(GeneratorConfig {
        seed: 42,
        packet_size: 128,
        count: Some(50),
        ..Default::default()
    });
    let packets = gen.emit_all();

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    for pkt in &packets {
        sender
            .send_to(&pkt.to_bytes(), format!("127.0.0.1:{src_port}"))
            .expect("send data plane packet");
    }

    // Phase 3: Continue hammering management plane while verifying data forwarding
    for _ in 0..5 {
        if let Ok(mut s) = UnixStream::connect(&sock_path) {
            let _ =
                s.write_all(b"{\"version\":\"v1\",\"action\":\"exec\",\"params\":\"rm -rf /\"}\n");
            let _ = s.flush();
        }
    }

    // Collect and verify received packets
    let mut receiver = TrafficReceiver::new(Some(50), None);
    let mut buf = vec![0u8; 65536];
    for _ in 0..50 {
        match dest_sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                let pkt = Packet::from_bytes(&buf[..n]).expect("decode packet");
                receiver.record_packet(&pkt);
            }
            Err(e) => panic!("Data plane packet dropped due to management failure: {e}"),
        }
    }

    let report = receiver.report();
    assert_eq!(
        report.received_count, 50,
        "All data plane packets must arrive intact despite management plane faults"
    );
    assert_eq!(report.lost_count, 0, "Zero loss on data plane");
    assert!(report.payload_hashes_verified);

    // Verify management server is still operational for valid requests
    let status = query_status(sock_path.to_str().unwrap(), Duration::from_secs(1), None)
        .expect("management query after faults");
    assert_eq!(status.status, "healthy");
    assert_eq!(status.aggregate_counters.received_packets, 50);
    assert_eq!(status.aggregate_counters.forwarded_packets, 50);

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

// ============================================================================
// 2. Acceptance Criterion 4: rer status, rer streams and rer metrics CLI output
// ============================================================================

#[test]
fn test_cli_status_streams_metrics_json_and_text() {
    let src_port = pick_unused_port();
    let dest_port = pick_unused_port();
    let sock_path = std::env::temp_dir().join(format!("rer_cli_mgmt_{}.sock", pick_unused_port()));

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "telemetry-gateway"
    name: "Mission Telemetry Gateway"
    streams:
      - id: "tlm-stream-1"
        source:
          transport: "udp"
          address: "127.0.0.1:{src_port}"
        destination:
          transport: "udp"
          address: "127.0.0.1:{dest_port}"
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt_server = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start management server");

    thread::sleep(Duration::from_millis(50));

    // Send 10 packets to generate non-zero counters
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    for i in 0..10 {
        sender
            .send_to(
                format!("packet-{i}").as_bytes(),
                format!("127.0.0.1:{src_port}"),
            )
            .expect("send packet");
    }
    thread::sleep(Duration::from_millis(50));

    // Test 1: rer status --json
    let out = Command::new(rer_bin())
        .args(["status", "--socket", sock_path.to_str().unwrap(), "--json"])
        .output()
        .expect("rer status --json");
    assert!(out.status.success(), "rer status --json must succeed");
    let status_val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from rer status");
    assert_eq!(status_val["status"], "healthy");
    assert_eq!(status_val["version"], rer::version());
    assert_eq!(status_val["healthy"], true);
    assert_eq!(
        status_val["aggregate_counters"]["received_packets"], 10,
        "Must record received packet counter"
    );
    assert!(!status_val["streams"].as_array().unwrap().is_empty());
    assert_eq!(status_val["streams"][0]["stream_id"], "tlm-stream-1");
    assert_eq!(status_val["streams"][0]["received_packets"], 10);

    // Test 2: rer status text
    let out = Command::new(rer_bin())
        .args(["status", "--socket", sock_path.to_str().unwrap()])
        .output()
        .expect("rer status");
    assert!(out.status.success());
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(txt.contains("RER Relay Status: healthy"));
    assert!(txt.contains("Overall Counters:"));
    assert!(txt.contains("tlm-stream-1"));

    // Test 3: rer streams --socket <SOCK> --json
    let out = Command::new(rer_bin())
        .args(["streams", "--socket", sock_path.to_str().unwrap(), "--json"])
        .output()
        .expect("rer streams --socket --json");
    assert!(
        out.status.success(),
        "rer streams --socket --json must succeed"
    );
    let streams_val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from rer streams");
    assert_eq!(streams_val["status"], "healthy");
    assert!(!streams_val["streams"].as_array().unwrap().is_empty());
    assert_eq!(streams_val["streams"][0]["stream_id"], "tlm-stream-1");
    assert_eq!(streams_val["streams"][0]["received_packets"], 10);

    // Test 4: rer streams --socket <SOCK> text
    let out = Command::new(rer_bin())
        .args(["streams", "--socket", sock_path.to_str().unwrap()])
        .output()
        .expect("rer streams --socket");
    assert!(out.status.success());
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(txt.contains("Streams and Logical Interfaces (Runtime Status):"));
    assert!(txt.contains("tlm-stream-1"));

    // Test 5: rer metrics --socket <SOCK> --json
    let out = Command::new(rer_bin())
        .args(["metrics", "--socket", sock_path.to_str().unwrap(), "--json"])
        .output()
        .expect("rer metrics --socket --json");
    assert!(
        out.status.success(),
        "rer metrics --socket --json must succeed"
    );
    let metrics_val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from rer metrics");
    assert_eq!(metrics_val["status"], "healthy");
    assert_eq!(metrics_val["counters"]["received_packets"], 10);
    assert!(metrics_val["streams"]["tlm-stream-1"].is_object());
    assert_eq!(
        metrics_val["streams"]["tlm-stream-1"]["received_packets"],
        10
    );

    // Test 6: rer metrics --socket <SOCK> --format prometheus
    let out = Command::new(rer_bin())
        .args([
            "metrics",
            "--socket",
            sock_path.to_str().unwrap(),
            "--format",
            "prometheus",
        ])
        .output()
        .expect("rer metrics --format prometheus");
    assert!(out.status.success());
    let prom = String::from_utf8(out.stdout).unwrap();
    assert!(prom.contains("rer_received_packets_total 10"));
    assert!(prom.contains("rer_stream_received_packets_total{stream=\"tlm-stream-1\"} 10"));
    assert!(prom.contains("rer_healthy 1"));

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

// ============================================================================
// 3. Acceptance Criterion 5: Separation of read-only vs behavior-changing ops
//    and prohibition of shell / code execution (SPEC §9, §17)
// ============================================================================

#[test]
fn test_read_only_and_behavior_changing_operation_separation() {
    let sock_path = std::env::temp_dir().join(format!("rer_ops_test_{}.sock", pick_unused_port()));

    let yaml = r#"
version: "1"
instances:
  - id: "ops-test-node"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:3901"
        destination:
          transport: "udp"
          address: "127.0.0.1:3902"
"#;

    let config = Config::from_yaml_str(yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt_server = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start management server");

    thread::sleep(Duration::from_millis(50));

    // 1. Read-only operations succeed for read-only role
    let mut stream = UnixStream::connect(&sock_path).expect("connect");
    let req = serde_json::json!({
        "version": MGMT_API_VERSION,
        "action": "status",
        "role": "readonly"
    });
    writeln!(stream, "{req}").expect("write");
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).expect("read");
    let resp: ManagementResponse = serde_json::from_str(&resp_line).expect("parse response");
    assert_eq!(
        resp.status, "ok",
        "Read-only operation must succeed for read-only role"
    );

    // 2. Behavior-changing operation rejected for read-only role
    let mut stream = UnixStream::connect(&sock_path).expect("connect");
    let req = serde_json::json!({
        "version": MGMT_API_VERSION,
        "action": "set_log_level",
        "role": "readonly",
        "params": { "level": "debug" }
    });
    writeln!(stream, "{req}").expect("write");
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).expect("read");
    let resp: ManagementResponse = serde_json::from_str(&resp_line).expect("parse response");
    assert_eq!(
        resp.status, "error",
        "Behavior-changing op must be rejected for readonly role"
    );
    assert_eq!(resp.error.unwrap().code, "permission_denied");

    // 3. Arbitrary shell commands or code execution strictly prohibited (SPEC §9, §17)
    for forbidden_action in ["exec", "shell", "bash", "sh", "system", "run_command"] {
        let mut stream = UnixStream::connect(&sock_path).expect("connect");
        let req = serde_json::json!({
            "version": MGMT_API_VERSION,
            "action": forbidden_action,
            "params": { "cmd": "whoami" }
        });
        writeln!(stream, "{req}").expect("write");
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).expect("read");
        let resp: ManagementResponse = serde_json::from_str(&resp_line).expect("parse response");
        assert_eq!(
            resp.status, "error",
            "Forbidden action '{}' must be rejected",
            forbidden_action
        );
        let err = resp.error.unwrap();
        assert_eq!(err.code, "forbidden");
        assert!(err.message.contains("strictly prohibited"));
    }

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

// ============================================================================
// 4. Acceptance Criterion 2: Remote management authentication and encryption
// ============================================================================

#[test]
fn test_remote_management_authentication_and_encryption() {
    let port = pick_unused_port();
    let remote_addr = format!("127.0.0.1:{port}");

    // Generate real self-signed TLS certificate and private key for loopback
    let (cert_file, key_file) = generate_test_tls_cert("mgmt", port);

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "remote-mgmt-node"
    management:
      enabled: true
      endpoint: "{remote_addr}"
      auth_token: "super-secret-token"
      tls:
        cert_file: "{}"
        key_file: "{}"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:4901"
        destination:
          transport: "udp"
          address: "127.0.0.1:4902"
"#,
        cert_file.display(),
        key_file.display()
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    assert!(
        config.validate().is_empty(),
        "Configuration with auth and TLS must validate"
    );

    let relay = Relay::start(&config).expect("start relay");
    let fallback_sock = std::env::temp_dir().join(format!("fallback_{}.sock", port));
    let mgmt_server =
        ManagementServer::start_from_config(&config, relay.health_handle(), &fallback_sock)
            .expect("start management server");

    thread::sleep(Duration::from_millis(50));

    // Case 0: Plaintext TCP request (no TLS handshake) MUST be rejected without plaintext JSON response
    let mut plain_tcp = TcpStream::connect(&remote_addr).expect("connect remote TCP");
    plain_tcp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    let plain_req = serde_json::json!({
        "version": MGMT_API_VERSION,
        "action": "status",
        "auth_token": "super-secret-token"
    });
    let _ = writeln!(plain_tcp, "{plain_req}");
    let _ = plain_tcp.flush();
    let mut plain_buf = [0u8; 256];
    let plain_res = std::io::Read::read(&mut plain_tcp, &mut plain_buf);
    match plain_res {
        Ok(0) | Err(_) => {
            // Expected: server terminated connection or failed TLS handshake
        }
        Ok(n) => {
            let received = &plain_buf[..n];
            assert!(
                serde_json::from_slice::<ManagementResponse>(received).is_err(),
                "Remote management must never return plaintext JSON response to a non-TLS client"
            );
        }
    }

    // Case 1: Unauthenticated request over TLS -> Rejected with "unauthorized"
    let unauth_req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "status".to_string(),
        auth_token: None,
        role: None,
        params: None,
    };
    let resp = query_management_raw_with_ca(
        &remote_addr,
        &unauth_req,
        Duration::from_secs(2),
        Some(&cert_file),
    )
    .expect("TLS request without token should return unauthorized envelope");
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "unauthorized");

    // Case 2: Request with wrong token over TLS -> Rejected with "unauthorized"
    let wrong_token_req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "status".to_string(),
        auth_token: Some(SecretString::new("wrong-token")),
        role: None,
        params: None,
    };
    let resp = query_management_raw_with_ca(
        &remote_addr,
        &wrong_token_req,
        Duration::from_secs(2),
        Some(&cert_file),
    )
    .expect("TLS request with wrong token should return unauthorized envelope");
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "unauthorized");

    // Case 3: Request with valid auth token over TLS -> Succeeds
    let auth_req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "status".to_string(),
        auth_token: Some(SecretString::new("super-secret-token")),
        role: None,
        params: None,
    };
    let resp = query_management_raw_with_ca(
        &remote_addr,
        &auth_req,
        Duration::from_secs(2),
        Some(&cert_file),
    )
    .expect("TLS request with valid token must succeed");
    assert_eq!(resp.status, "ok", "Authorized remote request must succeed");
    assert_eq!(resp.action.unwrap(), "status");

    // Case 4: Client that does NOT trust the self-signed cert must fail TLS handshake
    let untrusted_res =
        query_management_raw_with_ca(&remote_addr, &auth_req, Duration::from_secs(2), None);
    assert!(
        untrusted_res.is_err(),
        "TLS client must reject untrusted self-signed certificate when no CA is configured"
    );

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&cert_file);
    let _ = fs::remove_file(&key_file);
    let _ = fs::remove_file(&fallback_sock);
}

#[test]
fn test_unauthenticated_or_unencrypted_remote_management_rejected_by_validator() {
    // Untrusted remote endpoint without auth token
    let bad_yaml_no_auth = r#"
version: "1"
instances:
  - id: "insecure-node"
    management:
      enabled: true
      endpoint: "0.0.0.0:9090"
      tls:
        cert_file: "/etc/rer/certs/server.crt"
        key_file: "/etc/rer/certs/server.key"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
    let config = Config::from_yaml_str(bad_yaml_no_auth).expect("parse");
    let errors = config.validate();
    assert!(
        errors
            .iter()
            .any(|e| e.reason.contains("requires authentication")),
        "Validator must reject remote management without auth_token"
    );

    // Untrusted remote endpoint without TLS
    let bad_yaml_no_tls = r#"
version: "1"
instances:
  - id: "insecure-node"
    management:
      enabled: true
      endpoint: "0.0.0.0:9090"
      auth_token: "my-token"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:5000"
        destination:
          transport: "udp"
          address: "127.0.0.1:5001"
"#;
    let config = Config::from_yaml_str(bad_yaml_no_tls).expect("parse");
    let errors = config.validate();
    assert!(
        errors
            .iter()
            .any(|e| e.reason.contains("requires encryption")),
        "Validator must reject remote management without TLS"
    );
}

// ============================================================================
// 5. RER-F-028: Read-only events management operation and authorization
// ============================================================================

#[test]
fn test_management_events_classification_and_authorization() {
    // 1. Classification as read-only
    let req_events = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "events".to_string(),
        auth_token: None,
        role: None,
        params: None,
    };
    assert_eq!(
        req_events.operation_type(),
        Some(OperationType::ReadOnly),
        "'events' operation must be classified as ReadOnly"
    );

    let req_recent_events = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "recent_events".to_string(),
        auth_token: None,
        role: None,
        params: None,
    };
    assert_eq!(
        req_recent_events.operation_type(),
        Some(OperationType::ReadOnly),
        "'recent_events' operation must be classified as ReadOnly"
    );

    // 2. Readonly role caller is allowed
    let port = pick_unused_port();
    let sock_path = std::env::temp_dir().join(format!("rer_mgmt_events_auth_{}.sock", port));
    let yaml = format!(
        r#"
version: "1"
instance:
  id: "mgmt-auth-node"
  mode: "test"
  test_mode:
    correlation_id: "test-auth-corr"
    duration_seconds: 60
  management:
    enabled: true
    endpoint: "{}"
  streams:
    - id: "s1"
      source:
        transport: "udp"
        address: "127.0.0.1:4801"
      destination:
        transport: "udp"
        address: "127.0.0.1:4802"
"#,
        sock_path.display()
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt_server = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start mgmt server");

    thread::sleep(Duration::from_millis(50));

    // Caller with role="readonly" can execute read-only events op
    let mut stream = UnixStream::connect(&sock_path).expect("connect");
    let req = serde_json::json!({
        "version": MGMT_API_VERSION,
        "action": "events",
        "role": "readonly"
    });
    writeln!(stream, "{req}").expect("write");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read");
    let resp: ManagementResponse = serde_json::from_str(&line).expect("parse response");
    assert_eq!(
        resp.status, "ok",
        "ReadOnly role must be permitted to call 'events' action"
    );

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn test_management_events_unauthorized_caller_refused() {
    let port = pick_unused_port();
    let remote_addr = format!("127.0.0.1:{port}");
    let (cert_file, key_file) = generate_test_tls_cert("unauth_events", port);

    let yaml = format!(
        r#"
version: "1"
instance:
  id: "remote-unauth-events-node"
  mode: "test"
  test_mode:
    correlation_id: "corr-unauth"
  management:
    enabled: true
    endpoint: "{remote_addr}"
    auth_token: "secret-token-123"
    tls:
      cert_file: "{}"
      key_file: "{}"
  streams:
    - id: "s1"
      source:
        transport: "udp"
        address: "127.0.0.1:4811"
      destination:
        transport: "udp"
        address: "127.0.0.1:4812"
"#,
        cert_file.display(),
        key_file.display()
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let fallback_sock = std::env::temp_dir().join(format!("fallback_unauth_{}.sock", port));
    let mgmt_server =
        ManagementServer::start_from_config(&config, relay.health_handle(), &fallback_sock)
            .expect("start mgmt server");

    thread::sleep(Duration::from_millis(50));

    // Remote caller without auth_token over TLS must be refused
    let unauth_req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "events".to_string(),
        auth_token: None,
        role: None,
        params: None,
    };
    let resp = query_management_raw_with_ca(
        &remote_addr,
        &unauth_req,
        Duration::from_secs(2),
        Some(&cert_file),
    )
    .expect("TLS request without token");
    assert_eq!(
        resp.status, "error",
        "Unauthorized remote caller to 'events' must be refused"
    );
    assert_eq!(resp.error.unwrap().code, "unauthorized");

    // Remote caller with wrong token over TLS must be refused
    let wrong_req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "recent_events".to_string(),
        auth_token: Some(SecretString::new("wrong-token")),
        role: None,
        params: None,
    };
    let resp = query_management_raw_with_ca(
        &remote_addr,
        &wrong_req,
        Duration::from_secs(2),
        Some(&cert_file),
    )
    .expect("TLS request with wrong token");
    assert_eq!(
        resp.status, "error",
        "Remote caller with wrong token to 'recent_events' must be refused"
    );
    assert_eq!(resp.error.unwrap().code, "unauthorized");

    // Remote caller with valid auth token over TLS must succeed
    let auth_req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "events".to_string(),
        auth_token: Some(SecretString::new("secret-token-123")),
        role: None,
        params: None,
    };
    let resp = query_management_raw_with_ca(
        &remote_addr,
        &auth_req,
        Duration::from_secs(2),
        Some(&cert_file),
    )
    .expect("TLS request with valid token");
    assert_eq!(
        resp.status, "ok",
        "Authorized remote caller to 'events' must succeed"
    );

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&cert_file);
    let _ = fs::remove_file(&key_file);
    let _ = fs::remove_file(&fallback_sock);
}

#[test]
fn test_management_events_endpoint_returns_recent_events_mode_expiry_and_drops() {
    let src_port = pick_unused_port();
    let dst_port = pick_unused_port();
    let mgmt_port = pick_unused_port();
    let sock_path = std::env::temp_dir().join(format!("rer_mgmt_events_data_{}.sock", mgmt_port));

    let yaml = format!(
        r#"
version: "1"
instance:
  id: "mgmt-data-node"
  mode: "test"
  test_mode:
    correlation_id: "corr-mgmt-data"
    duration_seconds: 180
    prior_mode: "production"
  management:
    enabled: true
    endpoint: "{}"
  streams:
    - id: "s-mgmt-test"
      source:
        transport: "udp"
        address: "127.0.0.1:{src_port}"
      destination:
        transport: "udp"
        address: "127.0.0.1:{dst_port}"
"#,
        sock_path.display()
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt_server = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start mgmt server");

    thread::sleep(Duration::from_millis(50));

    // Send a packet through data plane to generate events
    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
    let dst_sock = std::net::UdpSocket::bind(format!("127.0.0.1:{dst_port}")).expect("bind dst");
    dst_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("timeout");

    client
        .send_to(b"test-mgmt-event-packet", format!("127.0.0.1:{src_port}"))
        .expect("send");
    let mut buf = [0u8; 128];
    let (n, _) = dst_sock.recv_from(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"test-mgmt-event-packet");

    thread::sleep(Duration::from_millis(50));

    // Query events via client helper function
    let rep = query_events(
        &sock_path.to_string_lossy(),
        Duration::from_secs(2),
        None,
        None,
    )
    .expect("query_events");

    assert_eq!(rep.mode, OperationalMode::Test);
    assert_eq!(rep.expiry, Some(180));
    assert_eq!(rep.dropped_count, 0);
    assert!(!rep.events.is_empty(), "Should return recorded events");

    // Verify ordering: newest is last
    if rep.events.len() >= 2 {
        for w in rep.events.windows(2) {
            assert!(
                w[0].monotonic_timestamp <= w[1].monotonic_timestamp,
                "Events must be ordered newest last (arrival order)"
            );
        }
    }

    // Verify correlation ID on events
    for ev in &rep.events {
        assert_eq!(ev.correlation_id.as_deref(), Some("corr-mgmt-data"));
    }

    // Test with bounded limit
    let rep_limited = query_events(
        &sock_path.to_string_lossy(),
        Duration::from_secs(2),
        None,
        Some(2),
    )
    .expect("query_events with limit");
    assert_eq!(rep_limited.events.len(), 2, "Must respect limit parameter");
    // Newest last check on limited result
    assert!(rep_limited.events[0].monotonic_timestamp <= rep_limited.events[1].monotonic_timestamp);

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

// ============================================================================
// Acceptance Criteria for RER-F-030: rer diagnose CLI command
// ============================================================================

#[test]
fn test_cli_diagnose_running_relay() {
    let src_port = pick_unused_port();
    let dst_port = pick_unused_port();
    let mgmt_port = pick_unused_port();
    let sock_path = std::env::temp_dir().join(format!("rer_cli_diagnose_{}.sock", mgmt_port));

    let yaml = format!(
        r#"
version: "1"
instance:
  id: "diagnose-test-node"
  mode: "test"
  test_mode:
    correlation_id: "corr-diag-123"
    duration_seconds: 300
    prior_mode: "production"
  management:
    enabled: true
    endpoint: "{}"
  streams:
    - id: "s-diag-test"
      source:
        transport: "udp"
        address: "127.0.0.1:{src_port}"
      destination:
        transport: "udp"
        address: "127.0.0.1:{dst_port}"
"#,
        sock_path.display()
    );

    let config = Config::from_yaml_str(&yaml).expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt_server = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start mgmt server");

    thread::sleep(Duration::from_millis(50));

    // Send packets through data plane to generate multiple diagnostic events
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    let dst_sock = UdpSocket::bind(format!("127.0.0.1:{dst_port}")).expect("bind dst");
    dst_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("timeout");

    for i in 0..2 {
        client
            .send_to(
                format!("packet-{i}").as_bytes(),
                format!("127.0.0.1:{src_port}"),
            )
            .expect("send");
        let mut buf = [0u8; 128];
        let (n, _) = dst_sock.recv_from(&mut buf).expect("recv");
        assert_eq!(&buf[..n], format!("packet-{i}").as_bytes());
        thread::sleep(Duration::from_millis(50));
    }

    thread::sleep(Duration::from_millis(50));

    // Criterion 1 & Criterion 4: Running rer diagnose with option --socket outputs
    // mode, dropped event count, recorded diagnostic events in arrival order,
    // correlation ID and expiry seconds, exiting with status 0.
    let out = Command::new(rer_bin())
        .args(["diagnose", "--socket", sock_path.to_str().unwrap()])
        .output()
        .expect("rer diagnose --socket");
    assert!(out.status.success(), "rer diagnose must exit with status 0");
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Operational Mode: test") || stdout.contains("test"));
    assert!(stdout.contains("Dropped Events: 0") || stdout.contains("Dropped Event Count: 0"));
    assert!(
        stdout.contains("corr-diag-123"),
        "outputs configured correlation ID"
    );
    assert!(stdout.contains("300"), "outputs configured expiry seconds");
    assert!(stdout.contains("Recorded Diagnostic Events"));

    // Criterion 2: Running rer diagnose with options --socket and --json outputs
    // a valid JSON object matching DiagnosticEventsReport containing mode, dropped_count, and events,
    // exiting with status 0.
    let out_json = Command::new(rer_bin())
        .args([
            "diagnose",
            "--socket",
            sock_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("rer diagnose --socket --json");
    assert!(
        out_json.status.success(),
        "rer diagnose --json must exit with status 0"
    );
    let report: rer::management::DiagnosticEventsReport =
        serde_json::from_slice(&out_json.stdout).expect("valid DiagnosticEventsReport JSON");
    assert_eq!(report.mode, OperationalMode::Test);
    assert_eq!(report.dropped_count, 0);
    assert!(!report.events.is_empty());
    assert_eq!(report.correlation_id.as_deref(), Some("corr-diag-123"));
    assert_eq!(report.expiry_seconds, Some(300));

    // Events in arrival order: monotonic timestamps non-decreasing
    if report.events.len() >= 2 {
        for w in report.events.windows(2) {
            assert!(
                w[0].monotonic_timestamp <= w[1].monotonic_timestamp,
                "Events must be in arrival order (newest last)"
            );
        }
    }

    // Criterion 3: Running rer diagnose with option --limit and a value of 2 returns
    // at most 2 diagnostic events, with the newest event ordered last.
    let out_limit = Command::new(rer_bin())
        .args([
            "diagnose",
            "--socket",
            sock_path.to_str().unwrap(),
            "--limit",
            "2",
            "--json",
        ])
        .output()
        .expect("rer diagnose --limit 2 --json");
    assert!(out_limit.status.success());
    let rep_limited: rer::management::DiagnosticEventsReport =
        serde_json::from_slice(&out_limit.stdout).expect("valid DiagnosticEventsReport JSON");
    assert_eq!(rep_limited.events.len(), 2, "Must return at most 2 events");
    assert!(
        rep_limited.events[0].monotonic_timestamp <= rep_limited.events[1].monotonic_timestamp,
        "Newest event must be ordered last"
    );

    // Text limit test
    let out_limit_txt = Command::new(rer_bin())
        .args([
            "diagnose",
            "--socket",
            sock_path.to_str().unwrap(),
            "--limit",
            "2",
        ])
        .output()
        .expect("rer diagnose --limit 2");
    assert!(out_limit_txt.status.success());
    let txt = String::from_utf8(out_limit_txt.stdout).expect("utf8");
    assert!(txt.contains("Recorded Diagnostic Events (2)"));

    mgmt_server.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn test_cli_diagnose_nonexistent_socket() {
    let non_existent =
        std::env::temp_dir().join(format!("nonexistent_mgmt_sock_{}.sock", pick_unused_port()));
    let out = Command::new(rer_bin())
        .args(["diagnose", "--socket", non_existent.to_str().unwrap()])
        .output()
        .expect("rer diagnose --socket nonexistent");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
    assert!(!stderr.is_empty(), "must print error to stderr");
    assert!(stderr.contains("cannot connect") || stderr.contains("Error:"));
}

#[test]
fn test_loopback_remote_management_validation_and_startup_consistency() {
    let port = pick_unused_port();
    let yaml_no_tls_or_auth = format!(
        r#"
version: "1"
instances:
  - id: "loopback-no-tls"
    management:
      enabled: true
      endpoint: "127.0.0.1:{port}"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#
    );
    let config = Config::from_yaml_str(&yaml_no_tls_or_auth).expect("parse config");
    let errors = config.validate();
    assert!(
        errors
            .iter()
            .any(|e| e.reason.contains("requires authentication")),
        "Loopback remote management without auth_token must fail validation: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.reason.contains("requires encryption")),
        "Loopback remote management without tls must fail validation: {errors:?}"
    );

    let relay = Relay::start(&config).expect("start relay");
    let fallback_sock = std::env::temp_dir().join(format!("fallback_loopback_{port}.sock"));
    let start_err =
        ManagementServer::start_from_config(&config, relay.health_handle(), &fallback_sock);
    assert!(
        start_err.is_err(),
        "start_from_config must fail consistently for loopback remote endpoint missing auth_token/tls"
    );
    relay.stop();
    let _ = fs::remove_file(&fallback_sock);
}

#[test]
fn test_management_request_auth_token_redaction_and_invalid_tls_files() {
    let secret_token = "ultra-secret-bearer-token-42";
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "status".to_string(),
        auth_token: Some(SecretString::new(secret_token)),
        role: None,
        params: None,
    };

    let dbg = format!("{req:?}");
    assert!(!dbg.contains(secret_token), "Debug must redact auth_token");
    assert!(dbg.contains("[REDACTED]"));

    let serialized = serde_json::to_string(&req).expect("serialize request");
    assert!(
        !serialized.contains(secret_token),
        "Serialize must redact auth_token"
    );
    assert!(serialized.contains("[REDACTED]"));

    // Invalid (non-PEM) cert/key files must be rejected at startup
    let port = pick_unused_port();
    let cert_file = std::env::temp_dir().join(format!("bad_cert_{port}.pem"));
    let key_file = std::env::temp_dir().join(format!("bad_key_{port}.pem"));
    fs::write(&cert_file, "NOT_A_VALID_PEM_CERT").expect("write bad cert");
    fs::write(&key_file, "NOT_A_VALID_PEM_KEY").expect("write bad key");

    let config = Config::from_yaml_str(
        r#"
version: "1"
instances:
  - id: "bad-tls-node"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#,
    )
    .expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let res = ManagementServer::start_remote(
        &format!("127.0.0.1:{port}"),
        relay.health_handle(),
        secret_token.to_string(),
        cert_file.display().to_string(),
        key_file.display().to_string(),
    );
    assert!(
        res.is_err(),
        "start_remote must reject invalid non-PEM cert/key files"
    );

    relay.stop();
    let _ = fs::remove_file(&cert_file);
    let _ = fs::remove_file(&key_file);
}

#[test]
fn test_uds_socket_permissions_0600() {
    use std::os::unix::fs::PermissionsExt;

    let sock_path =
        std::env::temp_dir().join(format!("rer_perms_test_{}.sock", pick_unused_port()));
    let config = Config::from_yaml_str(
        r#"
version: "1"
instances:
  - id: "perms-node"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#,
    )
    .expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start local management server");

    let mode = fs::metadata(&sock_path)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "UDS socket must have 0600 permissions");

    mgmt.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn test_oversized_line_rejection_mgmt_and_metrics() {
    let sock_path =
        std::env::temp_dir().join(format!("rer_oversize_test_{}.sock", pick_unused_port()));
    let config = Config::from_yaml_str(
        r#"
version: "1"
instances:
  - id: "oversize-node"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#,
    )
    .expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt = ManagementServer::start_local(&sock_path, relay.health_handle(), None)
        .expect("start local mgmt");
    let metrics =
        rer::management::MetricsServer::start("127.0.0.1:0", "/metrics", relay.health_handle())
            .expect("start metrics server");
    let metrics_addr = metrics.endpoint().to_string();

    thread::sleep(Duration::from_millis(50));

    // ManagementServer: send oversized JSON line
    let mut stream = UnixStream::connect(&sock_path).expect("connect mgmt");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let big_payload = "x".repeat(rer::management::MAX_MGMT_LINE_BYTES as usize + 128);
    let _ = writeln!(
        stream,
        "{{\"version\":\"v1\",\"action\":\"status\",\"pad\":\"{big_payload}\"}}"
    );
    let _ = stream.flush();
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).expect("read mgmt error");
    let resp: ManagementResponse = serde_json::from_str(&resp_line).expect("parse mgmt response");
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "request_too_large");

    // MetricsServer: send oversized GET line
    let mut tcp = TcpStream::connect(&metrics_addr).expect("connect metrics");
    tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let big_path = "a".repeat(rer::management::MAX_MGMT_LINE_BYTES as usize + 128);
    let _ = write!(tcp, "GET /{big_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = tcp.flush();
    let mut http_resp = String::new();
    let mut http_reader = BufReader::new(tcp);
    http_reader
        .read_line(&mut http_resp)
        .expect("read metrics status line");
    assert!(
        http_resp.contains("413 Payload Too Large"),
        "expected 413 response, got: {http_resp}"
    );

    metrics.stop();
    mgmt.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn test_prometheus_label_escaping_for_stream_id() {
    let config = Config::from_yaml_str(
        r#"
version: "1"
instances:
  - id: "esc-node"
    streams:
      - id: 'bad"stream\id'
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#,
    )
    .expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let h = relay.health_handle();
    let snapshots = h.stream_health_snapshots();
    let agg = rer::management::compute_aggregate_counters(&snapshots);
    let text = rer::management::generate_prometheus_text(&h, &snapshots, &agg);
    assert!(
        text.contains(r#"stream="bad\"stream\\id""#),
        "expected escaped stream_id in prometheus text, got:\n{text}"
    );
    relay.stop();
}

#[test]
fn test_management_authz_allowlist_and_mutating_actions() {
    let config = Config::from_yaml_str(
        r#"
version: "1"
instances:
  - id: "authz-node"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#,
    )
    .expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let h = relay.health_handle();

    // inspect_config is removed and rejected by explicit allowlist
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "inspect_config".to_string(),
        auth_token: None,
        role: None,
        params: None,
    };
    let resp = rer::management::process_management_request(&req, &h, None, false);
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "forbidden");

    // Client-asserted "admin" role cannot bypass missing server auth for mutating op
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "set_log_level".to_string(),
        auth_token: None,
        role: Some("admin".to_string()),
        params: Some(serde_json::json!({ "level": "debug" })),
    };
    let resp = rer::management::process_management_request(&req, &h, None, false);
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "permission_denied");

    // Unrecognized role is rejected
    let req = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "status".to_string(),
        auth_token: None,
        role: Some("superadmin".to_string()),
        params: None,
    };
    let resp = rer::management::process_management_request(&req, &h, None, false);
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "permission_denied");

    // set_log_level validates parameter and updates state truthfully when authenticated
    let bad_lvl = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "set_log_level".to_string(),
        auth_token: Some(SecretString::new("tok")),
        role: None,
        params: Some(serde_json::json!({ "level": "verbose" })),
    };
    let resp = rer::management::process_management_request(&bad_lvl, &h, Some("tok"), false);
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "invalid_params");

    let good_lvl = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "set_log_level".to_string(),
        auth_token: Some(SecretString::new("tok")),
        role: None,
        params: Some(serde_json::json!({ "level": "debug" })),
    };
    let resp = rer::management::process_management_request(&good_lvl, &h, Some("tok"), false);
    assert_eq!(resp.status, "ok");
    let data = resp.data.unwrap();
    assert_eq!(data["current_level"], "debug");
    assert_eq!(rer::management::current_log_level(), "debug");

    // Reset back to info and verify previous_level is truthfully "debug"
    let reset_lvl = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "set_log_level".to_string(),
        auth_token: Some(SecretString::new("tok")),
        role: None,
        params: Some(serde_json::json!({ "level": "info" })),
    };
    let resp = rer::management::process_management_request(&reset_lvl, &h, Some("tok"), false);
    assert_eq!(resp.status, "ok");
    let data = resp.data.unwrap();
    assert_eq!(data["previous_level"], "debug");
    assert_eq!(data["current_level"], "info");

    // trigger_test rejects invalid test_id and reports not_implemented truthfully for valid test_id
    let trig_bad = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "trigger_test".to_string(),
        auth_token: Some(SecretString::new("tok")),
        role: None,
        params: Some(serde_json::json!({ "test_id": "bad id; rm -rf /" })),
    };
    let resp = rer::management::process_management_request(&trig_bad, &h, Some("tok"), false);
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "invalid_params");

    let trig_ok = ManagementRequest {
        version: MGMT_API_VERSION.to_string(),
        action: "trigger_test".to_string(),
        auth_token: Some(SecretString::new("tok")),
        role: None,
        params: Some(serde_json::json!({ "test_id": "valid-test_1" })),
    };
    let resp = rer::management::process_management_request(&trig_ok, &h, Some("tok"), false);
    assert_eq!(resp.status, "error");
    assert_eq!(resp.error.unwrap().code, "not_implemented");

    relay.stop();
}

#[test]
fn test_cli_auth_token_env_and_file() {
    let sock_path = std::env::temp_dir().join(format!("rer_cli_tok_{}.sock", pick_unused_port()));
    let tok_file = std::env::temp_dir().join(format!("rer_cli_tok_{}.txt", pick_unused_port()));
    let secret = "file-and-env-secret-token";
    fs::write(&tok_file, format!("{secret}\n")).expect("write token file");

    let config = Config::from_yaml_str(
        r#"
version: "1"
instances:
  - id: "cli-tok-node"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:0"
"#,
    )
    .expect("parse config");
    let relay = Relay::start(&config).expect("start relay");
    let mgmt =
        ManagementServer::start_local(&sock_path, relay.health_handle(), Some(secret.to_string()))
            .expect("start local mgmt");
    thread::sleep(Duration::from_millis(50));

    // RER_AUTH_TOKEN env var
    let out = Command::new(rer_bin())
        .args(["status", "--socket", sock_path.to_str().unwrap(), "--json"])
        .env("RER_AUTH_TOKEN", secret)
        .output()
        .expect("run rer status with RER_AUTH_TOKEN");
    assert!(
        out.status.success(),
        "rer status with RER_AUTH_TOKEN failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // --auth-token-file flag
    let out = Command::new(rer_bin())
        .args([
            "status",
            "--socket",
            sock_path.to_str().unwrap(),
            "--auth-token-file",
            tok_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run rer status with --auth-token-file");
    assert!(
        out.status.success(),
        "rer status with --auth-token-file failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    mgmt.stop();
    relay.stop();
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&tok_file);
}
