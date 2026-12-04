use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn rer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rer")
}

#[test]
fn test_cli_version() {
    let output = Command::new(rer_bin())
        .arg("version")
        .output()
        .expect("failed to execute rer version");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("rer "));
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn test_cli_validate_example_text() {
    let example = repo_root().join("examples").join("minimal.yaml");
    let output = Command::new(rer_bin())
        .arg("validate")
        .arg(&example)
        .output()
        .expect("failed to execute rer validate");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("is valid"));
}

#[test]
fn test_cli_validate_example_json() {
    let example = repo_root().join("examples").join("minimal.yaml");
    let output = Command::new(rer_bin())
        .arg("validate")
        .arg("--json")
        .arg(&example)
        .output()
        .expect("failed to execute rer validate --json");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    assert_eq!(val["valid"], true);
    assert!(val["errors"].as_array().unwrap().is_empty());
}

#[test]
fn test_cli_validate_invalid_config_text() {
    let temp_dir = std::env::temp_dir();
    let bad_config = temp_dir.join("test_bad_config.yaml");
    std::fs::write(
        &bad_config,
        r#"
version: "1"
instances:
  - id: "node1"
    streams:
      - id: "s1"
        source:
          transport: "udp"
          address: "127.0.0.1:0"
        destination:
          transport: "udp"
          address: "127.0.0.1:5000"
"#,
    )
    .unwrap();

    let output = Command::new(rer_bin())
        .arg("validate")
        .arg(&bad_config)
        .output()
        .expect("failed to execute rer validate");

    let _ = std::fs::remove_file(&bad_config);

    assert!(
        !output.status.success(),
        "invalid config must exit non-zero"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("is invalid"));
    assert!(stderr.contains("instances[0].streams[0].source.address"));
    assert!(stderr.contains("port 0 is invalid"));
}

#[test]
fn test_cli_validate_invalid_config_json() {
    let temp_dir = std::env::temp_dir();
    let bad_config = temp_dir.join("test_bad_config_json.yaml");
    std::fs::write(
        &bad_config,
        r#"
version: "1"
instances:
  - id: "node1"
    unknown_field: 42
"#,
    )
    .unwrap();

    let output = Command::new(rer_bin())
        .arg("validate")
        .arg("--json")
        .arg(&bad_config)
        .output()
        .expect("failed to execute rer validate --json");

    let _ = std::fs::remove_file(&bad_config);

    assert!(
        !output.status.success(),
        "invalid config must exit non-zero"
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    assert_eq!(val["valid"], false);
    let errors = val["errors"].as_array().expect("errors array");
    assert!(!errors.is_empty());
    assert_eq!(errors[0]["path"], "instances[0].unknown_field");
    assert!(errors[0]["reason"]
        .as_str()
        .unwrap()
        .contains("unknown field `unknown_field`"));
}

#[test]
fn test_cli_effective_config_redacts_secrets() {
    let example = repo_root().join("examples").join("management_auth.yaml");
    let output = Command::new(rer_bin())
        .arg("validate")
        .arg("--effective")
        .arg(&example)
        .output()
        .expect("failed to execute rer validate --effective");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("example-token-for-testing"));
    assert!(stdout.contains("[REDACTED]"));

    // Also test rer inspect
    let inspect_output = Command::new(rer_bin())
        .arg("inspect")
        .arg(&example)
        .output()
        .expect("failed to execute rer inspect");

    assert!(inspect_output.status.success());
    let inspect_stdout = String::from_utf8(inspect_output.stdout).unwrap();
    assert!(!inspect_stdout.contains("example-token-for-testing"));
    assert!(inspect_stdout.contains("[REDACTED]"));
}

#[test]
fn test_cli_test_harness_json() {
    let output = Command::new(rer_bin())
        .arg("test")
        .arg("--count")
        .arg("20")
        .arg("--size")
        .arg("128")
        .arg("--seed")
        .arg("12345")
        .arg("--json")
        .output()
        .expect("failed to execute rer test");

    assert!(output.status.success(), "rer test must exit 0 on success");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    assert_eq!(val["pass"], true);
    assert_eq!(val["expected_count"], 20);
    assert_eq!(val["received_count"], 20);
    assert_eq!(val["lost_count"], 0);
    assert_eq!(val["duplicate_count"], 0);
    assert_eq!(val["reordered_count"], 0);
    assert_eq!(val["payload_hashes_verified"], true);
}

#[test]
fn test_cli_streams_paired_text() {
    let example = repo_root().join("examples").join("paired_streams.yaml");
    let output = Command::new(rer_bin())
        .arg("streams")
        .arg(&example)
        .output()
        .expect("failed to execute rer streams");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Streams and Logical Interfaces:"));
    assert!(stdout.contains("spacecraft-link-0"));
    assert!(stdout.contains("Primary Spacecraft Comm Link"));
    assert!(stdout.contains("Paired directional streams (TX + RX)"));
    assert!(stdout.contains("cmd-uplink"));
    assert!(stdout.contains("telem-downlink"));
    assert!(stdout.contains("Configuration and operator context"));
    assert!(stdout.contains("no automatic packet correlation"));
}

#[test]
fn test_cli_streams_paired_json() {
    let example = repo_root().join("examples").join("paired_streams.yaml");
    let output = Command::new(rer_bin())
        .arg("streams")
        .arg("--json")
        .arg(&example)
        .output()
        .expect("failed to execute rer streams --json");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    let instances = val["instances"].as_array().expect("instances array");
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0]["id"], "relay-paired");

    let ifaces = instances[0]["logical_interfaces"]
        .as_array()
        .expect("logical_interfaces array");
    assert_eq!(ifaces.len(), 1);
    assert_eq!(ifaces[0]["id"], "spacecraft-link-0");
    assert_eq!(ifaces[0]["pairing_type"], "paired");
    assert_eq!(ifaces[0]["tx_stream"], "cmd-uplink");
    assert_eq!(ifaces[0]["rx_stream"], "telem-downlink");
    assert!(ifaces[0]["pairing_context"]
        .as_str()
        .unwrap()
        .contains("without automatic packet correlation"));
    assert_eq!(ifaces[0]["tx"]["id"], "cmd-uplink");
    assert_eq!(ifaces[0]["rx"]["id"], "telem-downlink");
}

#[test]
fn test_cli_streams_multi_interface_json() {
    let example = repo_root().join("examples").join("multi_interface.yaml");
    let output = Command::new(rer_bin())
        .arg("streams")
        .arg("--json")
        .arg(&example)
        .output()
        .expect("failed to execute rer streams --json on multi_interface.yaml");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    let instances = val["instances"].as_array().expect("instances array");
    let ifaces = instances[0]["logical_interfaces"]
        .as_array()
        .expect("logical_interfaces array");
    assert_eq!(ifaces.len(), 3);

    // Primary paired link
    assert_eq!(ifaces[0]["id"], "primary-comm-link");
    assert_eq!(ifaces[0]["pairing_type"], "paired");

    // Emergency single-direction (TX only)
    assert_eq!(ifaces[1]["id"], "emergency-cmd-link");
    assert_eq!(ifaces[1]["pairing_type"], "tx_only");
    assert_eq!(ifaces[1]["tx_stream"], "backup-cmd-uplink");
    assert!(ifaces[1]["rx_stream"].is_null());

    // Payload single-direction (RX only with fanout)
    assert_eq!(ifaces[2]["id"], "payload-downlink");
    assert_eq!(ifaces[2]["pairing_type"], "rx_only");
    assert!(ifaces[2]["tx_stream"].is_null());
    assert_eq!(ifaces[2]["rx_stream"], "science-payload-fanout");
    assert_eq!(ifaces[2]["rx"]["destinations"].as_array().unwrap().len(), 2);
}

#[test]
fn test_cli_streams_missing_file_error() {
    let output = Command::new(rer_bin())
        .arg("streams")
        .output()
        .expect("failed to execute rer streams without file");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("missing configuration file argument"));
}

#[test]
fn test_cli_inspect_text_format() {
    let example = repo_root().join("examples").join("minimal.yaml");
    let output = Command::new(rer_bin())
        .arg("inspect")
        .arg(&example)
        .arg("--format")
        .arg("text")
        .output()
        .expect("failed to execute rer inspect --format text");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Per-Stream Sequence Tracking and Inspection:"));
    assert!(stdout.contains("udp-forwarder"));
    assert!(stdout.contains("Sequence tracking: disabled (off by default)"));
}

#[test]
fn test_cli_inspect_json_format() {
    let example = repo_root().join("examples").join("minimal.yaml");
    let output = Command::new(rer_bin())
        .arg("inspect")
        .arg(&example)
        .arg("--format")
        .arg("json")
        .output()
        .expect("failed to execute rer inspect --format json");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    let streams = val["streams"].as_array().expect("streams array");
    assert!(!streams.is_empty());
    assert_eq!(streams[0]["stream_id"], "udp-forwarder");
    assert_eq!(streams[0]["enabled"], false);
}

#[test]
fn test_cli_inspect_json_flag() {
    let example = repo_root().join("examples").join("minimal.yaml");
    let output = Command::new(rer_bin())
        .arg("inspect")
        .arg(&example)
        .arg("--json")
        .output()
        .expect("failed to execute rer inspect --json");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    let streams = val["streams"].as_array().expect("streams array");
    assert!(!streams.is_empty());
    assert_eq!(streams[0]["stream_id"], "udp-forwarder");
}

#[test]
fn test_cli_diagnose_exit_1() {
    let non_existent_sock = std::env::temp_dir().join("test_nonexistent_diagnose.sock");
    let output = Command::new(rer_bin())
        .arg("diagnose")
        .arg("--socket")
        .arg(&non_existent_sock)
        .output()
        .expect("failed to execute rer diagnose");
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("cannot connect") || stderr.contains("Error:"));
}

#[test]
fn test_cli_capture_exit_1() {
    let output = Command::new(rer_bin())
        .arg("capture")
        .output()
        .expect("failed to execute rer capture");
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("rer capture is not yet implemented"));
}

#[test]
fn test_cli_health_connection_failure_exit_1() {
    let non_existent_sock = std::env::temp_dir().join("test_nonexistent_health.sock");
    let output = Command::new(rer_bin())
        .arg("health")
        .arg("--socket")
        .arg(&non_existent_sock)
        .output()
        .expect("failed to execute rer health");
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn test_cli_docs_acceptance_criteria() {
    let config_md = std::fs::read_to_string(repo_root().join("docs").join("CONFIGURATION.md"))
        .expect("failed to read docs/CONFIGURATION.md");
    let usage_md = std::fs::read_to_string(repo_root().join("docs").join("USAGE.md"))
        .expect("failed to read docs/USAGE.md");
    let readme_md =
        std::fs::read_to_string(repo_root().join("README.md")).expect("failed to read README.md");

    // Acceptance criterion: docs/CONFIGURATION.md does not contain ## 8. Relay Execution and Validation CLI Usage
    assert!(
        !config_md.contains("## 8. Relay Execution and Validation CLI Usage"),
        "docs/CONFIGURATION.md must not contain ## 8. Relay Execution and Validation CLI Usage"
    );

    // Acceptance criterion: docs/CONFIGURATION.md does not contain command headings for rer run, validate, inspect, health, status, streams, metrics, test, version
    let command_headings = [
        "rer run",
        "rer validate",
        "rer inspect",
        "rer health",
        "rer status",
        "rer streams",
        "rer metrics",
        "rer test",
        "rer version",
    ];
    for heading in &command_headings {
        for line in config_md.lines() {
            if line.trim_start().starts_with('#') {
                assert!(
                    !line.contains(heading),
                    "docs/CONFIGURATION.md heading must not contain command '{heading}': {line}"
                );
            }
        }
    }

    // Acceptance criterion: docs/CONFIGURATION.md does not contain rer health, rer status, or rer test
    assert!(
        !config_md.contains("rer health"),
        "docs/CONFIGURATION.md must not contain 'rer health'"
    );
    assert!(
        !config_md.contains("rer status"),
        "docs/CONFIGURATION.md must not contain 'rer status'"
    );
    assert!(
        !config_md.contains("rer test"),
        "docs/CONFIGURATION.md must not contain 'rer test'"
    );

    // Acceptance criterion: USAGE document contains commands rer run, rer validate, rer inspect, rer health, rer status, rer streams, rer metrics, rer test, and rer version
    assert!(usage_md.contains("rer run"));
    assert!(usage_md.contains("rer validate"));
    assert!(usage_md.contains("rer inspect"));
    assert!(usage_md.contains("rer health"));
    assert!(usage_md.contains("rer status"));
    assert!(usage_md.contains("rer streams"));
    assert!(usage_md.contains("rer metrics"));
    assert!(usage_md.contains("rer test"));
    assert!(usage_md.contains("rer version"));

    // Detailed options and flags documented in USAGE
    assert!(usage_md.contains("--socket"));
    assert!(usage_md.contains("--timeout"));
    assert!(usage_md.contains("--json"));
    assert!(usage_md.contains("exit code 0 on healthy status"));
    assert!(usage_md.contains("non-zero exit code on unhealthy status or connection failure"));

    assert!(usage_md.contains("--config"));
    assert!(usage_md.contains("--format"));
    assert!(usage_md.contains("--effective"));
    assert!(usage_md.contains("--endpoint"));
    assert!(usage_md.contains("--auth-token"));
    assert!(usage_md.contains("Effective configuration output"));
    assert!(usage_md.contains("Sequence tracking inspection reports"));

    assert!(usage_md.contains("harness"));
    assert!(usage_md.contains("generate"));
    assert!(usage_md.contains("receive"));
    assert!(usage_md.contains("--count"));
    assert!(usage_md.contains("--size"));
    assert!(usage_md.contains("--rate"));
    assert!(usage_md.contains("--burst"));
    assert!(usage_md.contains("--duration"));
    assert!(usage_md.contains("--seed"));
    assert!(usage_md.contains("--loss-rate"));
    assert!(usage_md.contains("--duplicate-rate"));
    assert!(usage_md.contains("--reorder-rate"));
    assert!(usage_md.contains("--target"));
    assert!(usage_md.contains("--bind"));

    assert!(usage_md.contains("--health-socket"));
    assert!(usage_md.contains("--metrics-endpoint"));
    assert!(usage_md.contains("RER_MGMT_SOCKET"));
    assert!(usage_md.contains("RER_HEALTH_SOCKET"));

    assert!(usage_md.contains("rer diagnose"));
    assert!(usage_md.contains("rer capture"));
    assert!(usage_md.contains("rer replay"));
    assert!(usage_md.contains("prints binary version information and exits with status 0"));
    assert!(usage_md.contains("exit with status 1 as planned roadmap features"));

    assert!(usage_md.contains("--scenario"));
    assert!(usage_md.contains("--pps"));
    assert!(usage_md.contains("--max-rate"));
    assert!(usage_md.contains("fault-injection"));
    assert!(usage_md.contains("benchmark"));
    assert!(usage_md.contains("long-duration"));

    // Acceptance criterion: README.md documentation list references USAGE document alongside CONFIGURATION.md and SPEC.md
    assert!(readme_md.contains("docs/USAGE.md"));
    assert!(readme_md.contains("docs/CONFIGURATION.md"));
    assert!(readme_md.contains("docs/SPEC.md"));

    // README.md CLI summary
    assert!(readme_md.contains("rer validate"));
    assert!(readme_md.contains("rer inspect"));
    assert!(readme_md.contains("rer run"));
    assert!(readme_md.contains("rer test"));
    assert!(readme_md.contains("rer status"));
    assert!(readme_md.contains("rer health"));
    assert!(readme_md.contains("rer streams"));
    assert!(readme_md.contains("rer metrics"));
    assert!(readme_md.contains("rer diagnose"));
    assert!(readme_md.contains("rer replay"));
    assert!(readme_md.contains("rer version"));

    // Author attribution and website
    assert!(readme_md.contains("ronaldreeves.com"));
    assert!(readme_md.contains("Ronald Edward Reeves Jr"));

    // Acceptance criterion: docs/CONFIGURATION.md contains the 6 configuration example filenames
    let example_filenames = [
        "minimal.yaml",
        "paired_streams.yaml",
        "fan_out.yaml",
        "multi_instance.yaml",
        "multi_interface.yaml",
        "management_auth.yaml",
    ];
    for filename in &example_filenames {
        assert!(
            config_md.contains(filename),
            "docs/CONFIGURATION.md must contain example filename '{filename}'"
        );
    }

    // Acceptance criterion: docs/SPEC.md Section 3 includes author name and website
    let spec_md = std::fs::read_to_string(repo_root().join("docs").join("SPEC.md"))
        .expect("failed to read docs/SPEC.md");
    assert!(spec_md.contains("Ronald Edward Reeves Jr"));
    assert!(spec_md.contains("ronaldreeves.com"));

    // Acceptance criterion: README.md describes YAML syntax and catalog of 6 configuration examples
    assert!(readme_md.contains("YAML configuration syntax"));
    assert!(readme_md.contains("catalog of 6 configuration examples in the examples directory"));
}

#[test]
fn test_cli_replay_missing_file_error() {
    let output = Command::new(rer_bin())
        .arg("replay")
        .arg("--destination")
        .arg("127.0.0.1:5000")
        .output()
        .expect("failed to execute rer replay");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("missing capture file"));
}

#[test]
fn test_cli_replay_missing_destination_error() {
    let temp_file = std::env::temp_dir().join("test_cli_missing_dest.pcap");
    std::fs::write(&temp_file, b"dummy content").unwrap();

    let output = Command::new(rer_bin())
        .arg("replay")
        .arg(&temp_file)
        .output()
        .expect("failed to execute rer replay");

    let _ = std::fs::remove_file(&temp_file);

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("explicit destination endpoint"));
}

#[test]
fn test_cli_replay_non_test_destination_refused_by_default() {
    let pkts = vec![rer::capture::SyntheticPacket {
        timestamp: std::time::Duration::ZERO,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        src_port: 5000,
        dst_port: 6000,
        payload: b"cli-safety-check".to_vec(),
    }];
    let pcap = rer::capture::build_synthetic_pcap(rer::capture::LinkType::Ethernet, &pkts, false);
    let temp_file = std::env::temp_dir().join("test_cli_safety.pcap");
    std::fs::write(&temp_file, &pcap).unwrap();

    let output = Command::new(rer_bin())
        .arg("replay")
        .arg(&temp_file)
        .arg("--destination")
        .arg("8.8.8.8:53")
        .output()
        .expect("failed to execute rer replay");

    let _ = std::fs::remove_file(&temp_file);

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("refusing to replay capture to non-test endpoint"));
}

#[test]
fn test_cli_replay_json_output() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener");
    let port = socket.local_addr().unwrap().port();
    let dest = format!("127.0.0.1:{port}");

    let pkts = vec![
        rer::capture::SyntheticPacket {
            timestamp: std::time::Duration::ZERO,
            src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            src_port: 5001,
            dst_port: port,
            payload: b"json-packet-1".to_vec(),
        },
        rer::capture::SyntheticPacket {
            timestamp: std::time::Duration::from_millis(10),
            src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            src_port: 5002,
            dst_port: port,
            payload: b"json-packet-2".to_vec(),
        },
    ];
    let pcap = rer::capture::build_synthetic_pcap(rer::capture::LinkType::Ethernet, &pkts, false);
    let temp_file = std::env::temp_dir().join(format!("test_cli_json_{}.pcap", port));
    std::fs::write(&temp_file, &pcap).unwrap();

    let output = Command::new(rer_bin())
        .arg("replay")
        .arg(&temp_file)
        .arg("--destination")
        .arg(&dest)
        .arg("--max-rate")
        .arg("--json")
        .output()
        .expect("failed to execute rer replay --json");

    let _ = std::fs::remove_file(&temp_file);

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON expected");
    assert_eq!(val["selected"], 2);
    assert_eq!(val["attempted"], 2);
    assert_eq!(val["injected"], 2);
    assert_eq!(val["failed"], 0);
    assert_eq!(val["success"], true);
}

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rer_{}_{}_{}", prefix, std::process::id(), id));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn free_udp_port() -> u16 {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn spawn_rer_run(config_path: &Path, sock_path: &Path) -> Self {
        let child = Command::new(rer_bin())
            .arg("run")
            .arg(config_path)
            .arg("--health-socket")
            .arg(sock_path)
            .env_remove("RER_MGMT_SOCKET")
            .env_remove("RER_HEALTH_SOCKET")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("failed to spawn rer run");
        Self(Some(child))
    }

    fn wait_until_socket_ready(&mut self, sock_path: &Path, timeout: std::time::Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if let Some(ref mut child) = self.0 {
                if let Some(status) = child.try_wait().expect("try_wait failed") {
                    let out = self.0.take().unwrap().wait_with_output().unwrap();
                    panic!(
                        "rer run exited prematurely with {:?}\nstdout: {}\nstderr: {}",
                        status,
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
            }
            if sock_path.exists() && std::os::unix::net::UnixStream::connect(sock_path).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!(
            "timed out waiting for management socket '{}' to become ready",
            sock_path.display()
        );
    }

    fn send_signal_and_wait(
        mut self,
        signal: libc::c_int,
        timeout: std::time::Duration,
    ) -> std::process::ExitStatus {
        let mut child = self.0.take().expect("child already consumed");
        let pid = child.id() as libc::pid_t;
        let rc = unsafe { libc::kill(pid, signal) };
        assert_eq!(
            rc,
            0,
            "failed to send signal {} to pid {}: {}",
            signal,
            pid,
            std::io::Error::last_os_error()
        );

        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait().expect("try_wait failed") {
                return status;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "rer run did not exit within {:?} after signal {}",
            timeout, signal
        );
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn write_test_relay_config(dir: &Path, src_port: u16, dst_port: u16) -> PathBuf {
    let config_path = dir.join("relay.yaml");
    let yaml = format!(
        r#"version: "1"
instances:
  - id: "cli-e2e-node"
    name: "CLI E2E Test Node"
    mode: "production"
    streams:
      - id: "e2e-udp-stream"
        source:
          transport: "udp"
          address: "127.0.0.1:{src_port}"
          mode: "listen"
        destination:
          transport: "udp"
          address: "127.0.0.1:{dst_port}"
          mode: "connect"
"#
    );
    std::fs::write(&config_path, yaml).expect("write test relay config");
    config_path
}

#[test]
fn test_cli_run_management_json_and_sigterm_shutdown() {
    let dir = TempTestDir::new("e2e_sigterm");
    let src_port = free_udp_port();
    let dst_port = free_udp_port();
    let config_path = write_test_relay_config(&dir.path, src_port, dst_port);
    let sock_path = dir.path.join("mgmt.sock");

    let mut proc = ChildGuard::spawn_rer_run(&config_path, &sock_path);
    proc.wait_until_socket_ready(&sock_path, std::time::Duration::from_secs(5));

    // 1. Verify `rer status --socket <sock> --json`
    let status_out = Command::new(rer_bin())
        .arg("status")
        .arg("--socket")
        .arg(&sock_path)
        .arg("--json")
        .env_remove("RER_MGMT_SOCKET")
        .env_remove("RER_HEALTH_SOCKET")
        .output()
        .expect("failed to execute rer status");
    assert!(
        status_out.status.success(),
        "rer status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_out.stdout).expect("valid JSON from rer status");
    assert_eq!(status_json["healthy"], true);
    assert_eq!(status_json["status"], "healthy");
    assert_eq!(status_json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(status_json["streams_count"], 1);
    assert_eq!(status_json["streams"][0]["stream_id"], "e2e-udp-stream");

    // 2. Verify `rer streams --socket <sock> --json`
    let streams_out = Command::new(rer_bin())
        .arg("streams")
        .arg("--socket")
        .arg(&sock_path)
        .arg("--json")
        .env_remove("RER_MGMT_SOCKET")
        .env_remove("RER_HEALTH_SOCKET")
        .output()
        .expect("failed to execute rer streams");
    assert!(
        streams_out.status.success(),
        "rer streams failed: {}",
        String::from_utf8_lossy(&streams_out.stderr)
    );
    let streams_json: serde_json::Value =
        serde_json::from_slice(&streams_out.stdout).expect("valid JSON from rer streams");
    assert_eq!(streams_json["status"], "healthy");
    let streams_arr = streams_json["streams"]
        .as_array()
        .expect("streams array in rer streams JSON");
    assert_eq!(streams_arr.len(), 1);
    assert_eq!(streams_arr[0]["stream_id"], "e2e-udp-stream");

    // 3. Verify `rer metrics --socket <sock> --json`
    let metrics_out = Command::new(rer_bin())
        .arg("metrics")
        .arg("--socket")
        .arg(&sock_path)
        .arg("--json")
        .env_remove("RER_MGMT_SOCKET")
        .env_remove("RER_HEALTH_SOCKET")
        .output()
        .expect("failed to execute rer metrics");
    assert!(
        metrics_out.status.success(),
        "rer metrics failed: {}",
        String::from_utf8_lossy(&metrics_out.stderr)
    );
    let metrics_json: serde_json::Value =
        serde_json::from_slice(&metrics_out.stdout).expect("valid JSON from rer metrics");
    assert_eq!(metrics_json["healthy"], true);
    assert_eq!(metrics_json["version"], env!("CARGO_PKG_VERSION"));
    assert!(metrics_json["counters"]["received_packets"].is_u64());
    assert!(metrics_json["counters"]["forwarded_packets"].is_u64());
    assert!(metrics_json["streams"]["e2e-udp-stream"].is_object());
    assert!(!metrics_json["prometheus_text"]
        .as_str()
        .unwrap_or_default()
        .is_empty());

    // 4. Send SIGTERM and verify exit status 0 + socket cleanup
    let exit_status = proc.send_signal_and_wait(libc::SIGTERM, std::time::Duration::from_secs(5));
    assert!(
        exit_status.success(),
        "expected exit status 0 on SIGTERM, got {:?}",
        exit_status
    );
    assert!(
        !sock_path.exists(),
        "management socket '{}' should be removed on clean shutdown",
        sock_path.display()
    );
}

#[test]
fn test_cli_run_sigint_clean_shutdown() {
    let dir = TempTestDir::new("e2e_sigint");
    let src_port = free_udp_port();
    let dst_port = free_udp_port();
    let config_path = write_test_relay_config(&dir.path, src_port, dst_port);
    let sock_path = dir.path.join("mgmt.sock");

    let mut proc = ChildGuard::spawn_rer_run(&config_path, &sock_path);
    proc.wait_until_socket_ready(&sock_path, std::time::Duration::from_secs(5));

    let exit_status = proc.send_signal_and_wait(libc::SIGINT, std::time::Duration::from_secs(5));
    assert!(
        exit_status.success(),
        "expected exit status 0 on SIGINT, got {:?}",
        exit_status
    );
    assert!(
        !sock_path.exists(),
        "management socket '{}' should be removed on SIGINT shutdown",
        sock_path.display()
    );
}
