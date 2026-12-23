use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use rer::config::Config;
use rer::diagnostics::DiagnosticStage;
use rer::quic::{encode_quic_varint, QuicPacketType, QuicParseStatus};
use rer::relay::Relay;

fn pick_unused_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

fn build_quic_initial_packet(dcid: &[u8], scid: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::new();
    // Long Header (0x80) | Fixed Bit (0x40) | Packet Type = Initial (0x00)
    pkt.push(0xC0);
    // Version = 1 (RFC 9000)
    pkt.extend_from_slice(&1u32.to_be_bytes());
    // DCID Len + DCID
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    // SCID Len + SCID
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    // Token Length = 0
    pkt.push(0x00);
    // Remaining Length (varint)
    let len_bytes = encode_quic_varint(payload.len() as u64).expect("encode varint");
    pkt.extend_from_slice(&len_bytes);
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn test_quic_valid_initial_and_short_packets_forwarded_and_emit_diagnostics() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-quic-valid"
    mode: "debug"
    streams:
      - id: "s-quic-valid"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        quic: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid QUIC config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let dcid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let scid = [0xAA, 0xBB, 0xCC, 0xDD];
    let initial_pkt = build_quic_initial_packet(&dcid, &scid, b"quic-initial-payload");

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&initial_pkt, format!("127.0.0.1:{listen_port}"))
        .expect("send QUIC Initial");

    let mut buf = [0u8; 512];
    let (n, _) = sink.recv_from(&mut buf).expect("recv QUIC Initial");
    assert_eq!(&buf[..n], initial_pkt.as_slice());

    // Also send a valid QUIC Short Header (1-RTT) packet: Form=0, Fixed=1, Spin=1, KeyPhase=1
    let mut short_pkt = vec![0x64];
    short_pkt.extend_from_slice(&dcid);
    short_pkt.extend_from_slice(b"1rtt-encrypted-payload");
    sender
        .send_to(&short_pkt, format!("127.0.0.1:{listen_port}"))
        .expect("send QUIC Short");

    let (n2, _) = sink.recv_from(&mut buf).expect("recv QUIC Short");
    assert_eq!(&buf[..n2], short_pkt.as_slice());

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-quic-valid").expect("stats");
    assert_eq!(stats.received_packets, 2);
    assert_eq!(stats.forwarded_packets, 2);
    assert_eq!(stats.dropped_packets, 0);

    let snap = relay.event_buffer().snapshot();
    let quic_events: Vec<_> = snap
        .events
        .iter()
        .filter(|e| e.stage == DiagnosticStage::QuicInspection)
        .collect();
    assert_eq!(quic_events.len(), 2);

    assert_eq!(
        quic_events[0].quic_packet_type,
        Some(QuicPacketType::Initial)
    );
    assert_eq!(quic_events[0].quic_version, Some(1));
    assert_eq!(
        quic_events[0].quic_dcid.as_deref(),
        Some("0102030405060708")
    );
    assert_eq!(quic_events[0].quic_scid.as_deref(), Some("aabbccdd"));
    assert_eq!(
        quic_events[0].quic_parse_status,
        Some(QuicParseStatus::Valid)
    );

    assert_eq!(quic_events[1].quic_packet_type, Some(QuicPacketType::Short));
    assert_eq!(quic_events[1].quic_spin_bit, Some(true));
    assert_eq!(quic_events[1].quic_key_phase, Some(true));
    assert_eq!(
        quic_events[1].quic_parse_status,
        Some(QuicParseStatus::Valid)
    );

    relay.stop();
}

#[test]
fn test_quic_malformed_and_truncated_dropped_with_incremented_counters() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-quic-drop"
    streams:
      - id: "s-quic-drop"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        quic:
          enabled: true
          passthrough_on_error: false
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    // 1. Invalid fixed bit on Long Header
    let invalid_fixed_bit = [0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
    sender
        .send_to(&invalid_fixed_bit, format!("127.0.0.1:{listen_port}"))
        .expect("send invalid fixed bit");

    // 2. Truncated Long Header
    let truncated = [0xC0, 0x00, 0x00];
    sender
        .send_to(&truncated, format!("127.0.0.1:{listen_port}"))
        .expect("send truncated");

    let mut buf = [0u8; 256];
    assert!(
        sink.recv_from(&mut buf).is_err(),
        "malformed/truncated QUIC packets must be dropped by default"
    );

    thread::sleep(Duration::from_millis(40));

    let stats = relay.stream_stats("s-quic-drop").expect("stats");
    assert_eq!(stats.received_packets, 2);
    assert_eq!(stats.forwarded_packets, 0);
    assert_eq!(stats.dropped_packets, 2);
    assert_eq!(stats.drops_validation, 2);
    assert_eq!(stats.validation_errors, 2);

    let snap = relay.event_buffer().snapshot();
    let dropped_count = snap
        .events
        .iter()
        .filter(|e| e.stage == DiagnosticStage::Dropped)
        .count();
    assert_eq!(dropped_count, 2);

    relay.stop();
}

#[test]
fn test_quic_malformed_passthrough_on_error_forwards_unchanged() {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let listen_port = pick_unused_port();

    let yaml = format!(
        r#"
version: "1"
instances:
  - id: "i-quic-pass"
    streams:
      - id: "s-quic-pass"
        source:
          transport: "udp"
          address: "127.0.0.1:{listen_port}"
        destination:
          transport: "udp"
          address: "{sink_addr}"
        quic:
          enabled: true
          passthrough_on_error: true
"#
    );

    let config = Config::from_yaml_str(&yaml).expect("valid config");
    let relay = Relay::start(&config).expect("start relay");
    thread::sleep(Duration::from_millis(40));

    let malformed = [0xC0, 0x00, 0x00];
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender
        .send_to(&malformed, format!("127.0.0.1:{listen_port}"))
        .expect("send malformed");

    let mut buf = [0u8; 256];
    let (n, _) = sink.recv_from(&mut buf).expect("recv passthrough");
    assert_eq!(&buf[..n], &malformed);

    thread::sleep(Duration::from_millis(30));

    let stats = relay.stream_stats("s-quic-pass").expect("stats");
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.dropped_packets, 0);
    assert_eq!(stats.drops_validation, 0);
    assert_eq!(stats.validation_errors, 1);

    let snap = relay.event_buffer().snapshot();
    let warn_ev = snap
        .events
        .iter()
        .find(|e| e.stage == DiagnosticStage::Failure)
        .expect("expected Failure/warning event on passthrough");
    assert_eq!(
        warn_ev.quic_parse_status,
        Some(QuicParseStatus::TruncatedHeader)
    );

    relay.stop();
}
