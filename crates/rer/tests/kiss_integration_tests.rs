use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use rer::ax25::{encode_ax25_frame, Ax25Address, AX25_CTRL_UI, AX25_PID_NO_LAYER_3};
use rer::config::Config;
use rer::diagnostics::DiagnosticStage;
use rer::relay::Relay;

fn pick_unused_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

#[test]
fn test_kiss_ax25_valid_packet_forwarded_and_emits_diagnostic_event() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-kiss-valid"
    mode: "debug"
    streams:
      - id: "s-kiss-valid"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        kiss:
          enabled: true
          inspect_ax25: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid KISS config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let dest = Ax25Address::new("CQ", 0);
    let src = Ax25Address::new("W1AW", 2);
    let digi = Ax25Address::new("RELAY", 0);
    let ax25_bytes = encode_ax25_frame(
        &dest,
        &src,
        &[digi],
        AX25_CTRL_UI,
        Some(AX25_PID_NO_LAYER_3),
        b"APRS telemetry",
    )
    .expect("encode ax25");
    // KISS data frame payload: [0x00 (port 0, data), ax25_bytes...]
    let mut kiss_frame = vec![0x00u8];
    kiss_frame.extend_from_slice(&ax25_bytes);

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&kiss_frame, format!("127.0.0.1:{listen_port}"))
        .expect("send KISS frame");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv KISS frame");
    assert_eq!(&buf[..n], kiss_frame.as_slice());

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-kiss-valid").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);

    let snap = relay.event_buffer().snapshot();
    let ev = snap
        .events
        .iter()
        .find(|e| e.stage == DiagnosticStage::KissInspection)
        .expect("expected KissInspection diagnostic event");
    assert_eq!(ev.kiss_port, Some(0));
    assert_eq!(ev.kiss_command, Some(0));
    assert_eq!(ev.ax25_source_callsign.as_deref(), Some("W1AW"));
    assert_eq!(ev.ax25_destination_callsign.as_deref(), Some("CQ"));
    assert_eq!(ev.ax25_source_ssid, Some(2));

    relay.stop();
}

#[test]
fn test_kiss_malformed_ax25_dropped_with_incremented_counters() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-kiss-drop"
    streams:
      - id: "s-kiss-drop"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        kiss:
          enabled: true
          inspect_ax25: true
          passthrough_on_error: false
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid KISS config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    // Truncated AX.25 payload inside KISS data frame (< 15 bytes)
    let kiss_frame = [0x00u8, 0x01, 0x02, 0x03];
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&kiss_frame, format!("127.0.0.1:{listen_port}"))
        .expect("send malformed KISS");

    let mut buf = [0u8; 512];
    assert!(
        sink.recv_from(&mut buf).is_err(),
        "malformed AX.25-in-KISS packet must be dropped by default"
    );

    thread::sleep(Duration::from_millis(40));

    let stats = relay.stream_stats("s-kiss-drop").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 0);
    assert_eq!(stats.dropped_packets, 1);
    assert_eq!(stats.drops_validation, 1);
    assert_eq!(stats.validation_errors, 1);

    relay.stop();
}

#[test]
fn test_kiss_malformed_ax25_passthrough_on_error_forwards_unchanged() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-kiss-pass"
    streams:
      - id: "s-kiss-pass"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        kiss:
          enabled: true
          inspect_ax25: true
          passthrough_on_error: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid KISS config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let kiss_frame = [0x00u8, 0x01, 0x02, 0x03];
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&kiss_frame, format!("127.0.0.1:{listen_port}"))
        .expect("send malformed KISS");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv passthrough KISS");
    assert_eq!(&buf[..n], &kiss_frame);

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-kiss-pass").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);
    assert_eq!(stats.drops_validation, 0);

    relay.stop();
}
