use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use rer::config::Config;
use rer::diagnostics::DiagnosticStage;
use rer::modbus::encode_modbus_frame;
use rer::relay::Relay;

fn pick_unused_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

#[test]
fn test_modbus_valid_packet_forwarded_and_emits_diagnostic_event() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-modbus-valid"
    mode: "debug"
    streams:
      - id: "s-modbus-valid"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        modbus: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid Modbus config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let frame = encode_modbus_frame(42, 7, 3, &[0x00, 0x64, 0x00, 0x0A]);
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&frame, format!("127.0.0.1:{listen_port}"))
        .expect("send Modbus");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv Modbus");
    assert_eq!(&buf[..n], frame.as_slice());

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-modbus-valid").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);

    let snap = relay.event_buffer().snapshot();
    let ev = snap
        .events
        .iter()
        .find(|e| e.stage == DiagnosticStage::ModbusInspection)
        .expect("expected ModbusInspection diagnostic event");
    assert_eq!(ev.modbus_transaction_id, Some(42));
    assert_eq!(ev.modbus_unit_id, Some(7));
    assert_eq!(ev.modbus_function_code, Some(3));

    relay.stop();
}

#[test]
fn test_modbus_malformed_and_truncated_dropped_with_incremented_counters() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-modbus-drop"
    streams:
      - id: "s-modbus-drop"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        modbus:
          enabled: true
          passthrough_on_error: false
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid Modbus config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");

    // 1. Truncated MBAP header (< 8 bytes)
    let truncated = [0x00, 0x01, 0x00, 0x00];
    sender
        .send_to(&truncated, format!("127.0.0.1:{listen_port}"))
        .expect("send truncated Modbus");

    // 2. Non-zero protocol ID (invalid MBAP)
    let bad_proto = [
        0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01,
    ];
    sender
        .send_to(&bad_proto, format!("127.0.0.1:{listen_port}"))
        .expect("send bad proto Modbus");

    let mut buf = [0u8; 512];
    assert!(
        sink.recv_from(&mut buf).is_err(),
        "malformed/truncated Modbus packets must be dropped by default"
    );

    thread::sleep(Duration::from_millis(40));

    let stats = relay.stream_stats("s-modbus-drop").expect("stats");
    assert_eq!(stats.received_packets, 2);
    assert_eq!(stats.forwarded_packets, 0);
    assert_eq!(stats.dropped_packets, 2);
    assert_eq!(stats.drops_validation, 2);
    assert_eq!(stats.validation_errors, 2);

    relay.stop();
}

#[test]
fn test_modbus_malformed_passthrough_on_error_forwards_unchanged() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-modbus-pass"
    streams:
      - id: "s-modbus-pass"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        modbus:
          enabled: true
          passthrough_on_error: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid Modbus config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let truncated = [0x00, 0x01, 0x00, 0x00];
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&truncated, format!("127.0.0.1:{listen_port}"))
        .expect("send truncated Modbus");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv passthrough Modbus");
    assert_eq!(&buf[..n], &truncated);

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-modbus-pass").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);
    assert_eq!(stats.drops_validation, 0);

    relay.stop();
}
