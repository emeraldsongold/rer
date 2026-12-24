use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use rer::config::Config;
use rer::diagnostics::DiagnosticStage;
use rer::dnp3::encode_dnp3_frame;
use rer::relay::Relay;

fn pick_unused_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

#[test]
fn test_dnp3_valid_packet_forwarded_and_emits_diagnostic_event() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-dnp3-valid"
    mode: "debug"
    streams:
      - id: "s-dnp3-valid"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        dnp3:
          enabled: true
          validate_crc: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid DNP3 config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let frame = encode_dnp3_frame(0xC0, 10, 1, &[0xC0, 0x01, 0x02]);
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&frame, format!("127.0.0.1:{listen_port}"))
        .expect("send DNP3");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv DNP3");
    assert_eq!(&buf[..n], frame.as_slice());

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-dnp3-valid").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);

    let snap = relay.event_buffer().snapshot();
    let ev = snap
        .events
        .iter()
        .find(|e| e.stage == DiagnosticStage::Dnp3Inspection)
        .expect("expected Dnp3Inspection diagnostic event");
    assert_eq!(ev.dnp3_destination, Some(10));
    assert_eq!(ev.dnp3_source, Some(1));
    assert_eq!(ev.dnp3_control_function, Some(0x00));
    assert_eq!(ev.dnp3_crc_valid, Some(true));

    relay.stop();
}

#[test]
fn test_dnp3_malformed_and_truncated_dropped_with_incremented_counters() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-dnp3-drop"
    streams:
      - id: "s-dnp3-drop"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        dnp3:
          enabled: true
          validate_crc: true
          passthrough_on_error: false
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid DNP3 config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");

    // 1. Truncated DNP3 header (< 10 bytes)
    let truncated = [0x05, 0x64, 0x05, 0xC0];
    sender
        .send_to(&truncated, format!("127.0.0.1:{listen_port}"))
        .expect("send truncated DNP3");

    // 2. Corrupted CRC on valid DNP3 frame
    let mut bad_crc = encode_dnp3_frame(0xC0, 10, 1, &[0xC0, 0x01]);
    bad_crc[8] ^= 0xFF;
    sender
        .send_to(&bad_crc, format!("127.0.0.1:{listen_port}"))
        .expect("send bad CRC DNP3");

    let mut buf = [0u8; 512];
    assert!(
        sink.recv_from(&mut buf).is_err(),
        "malformed/truncated DNP3 packets must be dropped by default"
    );

    thread::sleep(Duration::from_millis(40));

    let stats = relay.stream_stats("s-dnp3-drop").expect("stats");
    assert_eq!(stats.received_packets, 2);
    assert_eq!(stats.forwarded_packets, 0);
    assert_eq!(stats.dropped_packets, 2);
    assert_eq!(stats.drops_validation, 2);
    assert_eq!(stats.validation_errors, 2);

    relay.stop();
}

#[test]
fn test_dnp3_malformed_passthrough_on_error_forwards_unchanged() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-dnp3-pass"
    streams:
      - id: "s-dnp3-pass"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        dnp3:
          enabled: true
          validate_crc: true
          passthrough_on_error: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid DNP3 config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let truncated = [0x05, 0x64, 0x05, 0xC0];
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&truncated, format!("127.0.0.1:{listen_port}"))
        .expect("send truncated DNP3");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv passthrough DNP3");
    assert_eq!(&buf[..n], &truncated);

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-dnp3-pass").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);
    assert_eq!(stats.drops_validation, 0);

    relay.stop();
}
