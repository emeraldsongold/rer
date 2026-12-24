use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{TcpListener, UdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::packet::{Packet, PacketError};
use super::sha256::Sha256Hasher;

/// Details about a packet that arrived out of sequential order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReorderedPacket {
    /// The sequence number of the out-of-order packet
    pub sequence: u64,
    /// The zero-based arrival index of the packet
    pub received_index: usize,
    /// The highest sequence number seen before this packet arrived
    pub previous_highest_seq: u64,
}

/// JSON-serializable report of verification results.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReceiverReport {
    /// Optional identifier for this test run
    pub test_id: Option<String>,
    /// Expected number of packets, if configured
    pub expected_count: Option<u64>,
    /// Total number of packets received
    pub received_count: u64,
    /// Total number of distinct packet sequences received
    pub unique_received_count: u64,
    /// Number of expected packets that were never received
    pub lost_count: u64,
    /// Number of duplicate packets received
    pub duplicate_count: u64,
    /// Number of packets received out of sequential order
    pub reordered_count: u64,
    /// Number of sequence rollovers detected
    #[serde(default)]
    pub rollover_count: u64,
    /// Number of sequence gaps detected (equivalent to lost_count)
    #[serde(default)]
    pub gap_count: u64,
    /// Number of packets whose payload hash did not match their payload
    pub corrupted_count: u64,
    /// Packet loss rate as a fraction between 0.0 and 1.0
    pub loss_rate: f64,
    /// True if all received payloads matched their hashes and stream hash matched
    pub payload_hashes_verified: bool,
    /// Expected SHA-256 digest of concatenated ordered payloads, if known
    pub expected_stream_hash: Option<String>,
    /// Actual SHA-256 digest of concatenated ordered payloads
    pub actual_stream_hash: Option<String>,
    /// List of sequence numbers that were lost
    pub lost_sequences: Vec<u64>,
    /// List of sequence numbers that arrived multiple times
    pub duplicate_sequences: Vec<u64>,
    /// List of packets that arrived out of order
    pub reordered_sequences: Vec<ReorderedPacket>,
    /// List of sequence numbers that arrived as rollovers
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollover_sequences: Vec<u64>,
    /// Duration of the test in milliseconds
    pub duration_ms: u64,
    /// Whether the test met all verification criteria without flaws
    pub pass: bool,
}

impl ReceiverReport {
    /// Serializes this report to a formatted JSON string.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// Deserializes a report from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Default maximum number of out-of-order sequence numbers tracked above the contiguous watermark.
pub const DEFAULT_MAX_SEQUENCE_WINDOW: usize = 65_536;

/// Default maximum number of out-of-order packet payloads buffered for incremental stream hashing.
pub const DEFAULT_MAX_REORDER_BUFFER: usize = 4_096;

/// Test receiver that verifies packet counts, payload hashes, and reports
/// loss, duplication, and reordering as JSON.
pub struct TrafficReceiver {
    test_id: Option<String>,
    expected_count: Option<u64>,
    expected_stream_hash: Option<String>,
    stream_hasher: Sha256Hasher,
    next_hash_seq: u64,
    pending_payloads: BTreeMap<u64, Vec<u8>>,
    max_reorder_buffer: usize,
    stream_hash_incomplete: bool,
    contiguous_seq: u64,
    out_of_order_seen: BTreeSet<u64>,
    max_sequence_window: usize,
    unique_received_count: u64,
    highest_seq_seen: Option<u64>,
    duplicates: Vec<u64>,
    reordered: Vec<ReorderedPacket>,
    rollover_sequences: Vec<u64>,
    rollover_count: u64,
    rollover_threshold: Option<u64>,
    sequence_tracker: Option<crate::diagnostics::SequenceTracker>,
    corrupted: Vec<u64>,
    total_received: u64,
    start_time: Option<Instant>,
    end_time: Option<Instant>,
}

impl TrafficReceiver {
    /// Creates a new receiver with optional expected count and expected stream hash.
    pub fn new(expected_count: Option<u64>, expected_stream_hash: Option<String>) -> Self {
        Self {
            test_id: None,
            expected_count,
            expected_stream_hash,
            stream_hasher: Sha256Hasher::new(),
            next_hash_seq: 0,
            pending_payloads: BTreeMap::new(),
            max_reorder_buffer: DEFAULT_MAX_REORDER_BUFFER,
            stream_hash_incomplete: false,
            contiguous_seq: 0,
            out_of_order_seen: BTreeSet::new(),
            max_sequence_window: DEFAULT_MAX_SEQUENCE_WINDOW,
            unique_received_count: 0,
            highest_seq_seen: None,
            duplicates: Vec::new(),
            reordered: Vec::new(),
            rollover_sequences: Vec::new(),
            rollover_count: 0,
            rollover_threshold: None,
            sequence_tracker: None,
            corrupted: Vec::new(),
            total_received: 0,
            start_time: None,
            end_time: None,
        }
    }

    /// Sets an identifier for this test run.
    pub fn set_test_id(&mut self, test_id: String) {
        self.test_id = Some(test_id);
    }

    /// Sets the expected sequence rollover threshold.
    pub fn set_rollover_threshold(&mut self, threshold: u64) {
        self.rollover_threshold = Some(threshold);
    }

    /// Configures sequence tracking on this receiver.
    pub fn set_sequence_config(&mut self, config: crate::config::SequenceConfig) {
        if let Some(t) = config.rollover_threshold {
            self.rollover_threshold = Some(t);
        }
        self.sequence_tracker = Some(crate::diagnostics::SequenceTracker::new(
            "receiver",
            Some(&config),
            None,
        ));
    }

    /// Returns the number of sequence rollovers detected.
    pub fn rollover_count(&self) -> u64 {
        self.rollover_count
    }

    fn has_seen(&self, seq: u64) -> bool {
        seq < self.contiguous_seq || self.out_of_order_seen.contains(&seq)
    }

    fn mark_seen(&mut self, seq: u64) {
        if seq == self.contiguous_seq {
            self.contiguous_seq = self.contiguous_seq.saturating_add(1);
            while self.out_of_order_seen.remove(&self.contiguous_seq) {
                self.contiguous_seq = self.contiguous_seq.saturating_add(1);
            }
        } else if seq > self.contiguous_seq {
            self.out_of_order_seen.insert(seq);
            while self.out_of_order_seen.len() > self.max_sequence_window {
                if let Some(evicted) = self.out_of_order_seen.pop_first() {
                    self.contiguous_seq = evicted.saturating_add(1);
                    while self.out_of_order_seen.remove(&self.contiguous_seq) {
                        self.contiguous_seq = self.contiguous_seq.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
        }
    }

    fn record_payload_for_hash(&mut self, seq: u64, payload: &[u8]) {
        if seq == self.next_hash_seq {
            self.stream_hasher.update(payload);
            self.next_hash_seq = self.next_hash_seq.saturating_add(1);
            while let Some(pending) = self.pending_payloads.remove(&self.next_hash_seq) {
                self.stream_hasher.update(&pending);
                self.next_hash_seq = self.next_hash_seq.saturating_add(1);
            }
        } else if seq > self.next_hash_seq {
            if self.max_reorder_buffer == 0 {
                self.stream_hash_incomplete = true;
                return;
            }
            if self.pending_payloads.len() >= self.max_reorder_buffer {
                if let Some((evicted_seq, evicted_payload)) = self.pending_payloads.pop_first() {
                    self.stream_hasher.update(&evicted_payload);
                    self.next_hash_seq = evicted_seq.saturating_add(1);
                    while let Some(pending) = self.pending_payloads.remove(&self.next_hash_seq) {
                        self.stream_hasher.update(&pending);
                        self.next_hash_seq = self.next_hash_seq.saturating_add(1);
                    }
                }
            }
            self.pending_payloads.insert(seq, payload.to_vec());
        } else {
            self.stream_hash_incomplete = true;
        }
    }

    /// Records an incoming packet and checks its payload hash, sequence ordering, and duplication.
    pub fn record_packet(&mut self, packet: &Packet) {
        if self.start_time.is_none() {
            self.start_time = Some(Instant::now());
        }
        self.end_time = Some(Instant::now());

        let idx = self.total_received as usize;
        self.total_received += 1;

        // Verify individual packet payload hash
        if !packet.verify_hash() {
            self.corrupted.push(packet.sequence);
        }

        // Check for rollover first so wrapped sequences are not falsely marked as duplicates
        let is_rollover = if let Some(highest) = self.highest_seq_seen {
            if packet.sequence < highest {
                if let Some(thresh) = self.rollover_threshold {
                    let dist_rollover =
                        (packet.sequence as u128 + thresh as u128) - highest as u128;
                    dist_rollover < (thresh as u128) / 2
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if is_rollover {
            self.rollover_count += 1;
            self.rollover_sequences.push(packet.sequence);
            self.highest_seq_seen = Some(packet.sequence);
            while let Some((_, pending)) = self.pending_payloads.pop_first() {
                self.stream_hasher.update(&pending);
            }
            self.next_hash_seq = packet.sequence;
            self.contiguous_seq = 0;
            self.out_of_order_seen.clear();
            self.unique_received_count = 0;
        }

        // Check for duplication
        if self.has_seen(packet.sequence) {
            self.duplicates.push(packet.sequence);
        } else {
            self.mark_seen(packet.sequence);
            self.unique_received_count += 1;
            self.record_payload_for_hash(packet.sequence, &packet.payload);
        }

        // Check for reordering if not a rollover
        if !is_rollover {
            if let Some(highest) = self.highest_seq_seen {
                if packet.sequence < highest {
                    self.reordered.push(ReorderedPacket {
                        sequence: packet.sequence,
                        received_index: idx,
                        previous_highest_seq: highest,
                    });
                } else {
                    self.highest_seq_seen = Some(packet.sequence);
                }
            } else {
                self.highest_seq_seen = Some(packet.sequence);
            }
        }
    }

    /// Decodes raw packet bytes and records the packet.
    pub fn record_bytes(&mut self, bytes: &[u8]) -> Result<(), PacketError> {
        if let Some(ref mut tracker) = self.sequence_tracker {
            if tracker.is_enabled() {
                let _ = tracker.process_packet(bytes);
            }
        }
        let pkt = Packet::from_bytes(bytes)?;
        self.record_packet(&pkt);
        Ok(())
    }

    /// Generates a comprehensive verification report.
    pub fn report(&self) -> ReceiverReport {
        let expected_total = self
            .expected_count
            .or_else(|| self.highest_seq_seen.map(|h| h + 1));

        let mut lost_sequences = Vec::new();
        if let Some(max_expected) = expected_total {
            for seq in self.contiguous_seq..max_expected {
                if !self.out_of_order_seen.contains(&seq) {
                    lost_sequences.push(seq);
                }
            }
        }

        let lost_count = lost_sequences.len() as u64;
        let expected_denom = expected_total.unwrap_or(0);
        let loss_rate = if expected_denom > 0 {
            lost_count as f64 / expected_denom as f64
        } else {
            0.0
        };

        // Finalize incremental stream hash, folding any remaining out-of-order payloads in sequence order
        let mut hasher = self.stream_hasher.clone();
        for payload in self.pending_payloads.values() {
            hasher.update(payload);
        }
        let actual_stream_hash = Some(hasher.finalize_hex());

        let stream_hash_matches = match (&self.expected_stream_hash, &actual_stream_hash) {
            (Some(exp), Some(act)) => exp == act,
            (None, _) => true,
            _ => false,
        };

        let payload_hashes_verified =
            self.corrupted.is_empty() && !self.stream_hash_incomplete && stream_hash_matches;

        let counts_match = match self.expected_count {
            Some(exp) => self.total_received == exp && lost_count == 0,
            None => lost_count == 0,
        };

        let pass = counts_match
            && self.duplicates.is_empty()
            && self.reordered.is_empty()
            && self.corrupted.is_empty()
            && payload_hashes_verified;

        let duration_ms = match (self.start_time, self.end_time) {
            (Some(s), Some(e)) if e >= s => (e - s).as_millis() as u64,
            _ => 0,
        };

        ReceiverReport {
            test_id: self.test_id.clone(),
            expected_count: self.expected_count,
            received_count: self.total_received,
            unique_received_count: self.unique_received_count,
            lost_count,
            gap_count: lost_count,
            duplicate_count: self.duplicates.len() as u64,
            reordered_count: self.reordered.len() as u64,
            rollover_count: self.rollover_count,
            corrupted_count: self.corrupted.len() as u64,
            loss_rate,
            payload_hashes_verified,
            expected_stream_hash: self.expected_stream_hash.clone(),
            actual_stream_hash,
            lost_sequences,
            duplicate_sequences: self.duplicates.clone(),
            reordered_sequences: self.reordered.clone(),
            rollover_sequences: self.rollover_sequences.clone(),
            duration_ms,
            pass,
        }
    }

    /// Returns true if an expected packet count was configured and every expected sequence
    /// number from 0 up to `expected_count - 1` has been received at least once.
    pub fn all_expected_received(&self) -> bool {
        match self.expected_count {
            Some(exp) => {
                if self.unique_received_count < exp {
                    return false;
                }
                self.contiguous_seq >= exp
                    || (self.contiguous_seq..exp).all(|seq| self.out_of_order_seen.contains(&seq))
            }
            None => false,
        }
    }

    /// Listens on `socket` for datagrams until `timeout` has elapsed without receiving a packet,
    /// or until every expected sequence number has been received.
    pub fn listen_udp(
        &mut self,
        socket: &UdpSocket,
        timeout: Duration,
    ) -> io::Result<ReceiverReport> {
        socket.set_read_timeout(Some(timeout))?;
        let mut buf = vec![0u8; 65536];

        loop {
            match socket.recv_from(&mut buf) {
                Ok((len, _addr)) => {
                    let _ = self.record_bytes(&buf[..len]);
                    if self.all_expected_received() {
                        break;
                    }
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        Ok(self.report())
    }

    /// Listens on `listener` for incoming TCP connection(s) and reads framed packets until
    /// `timeout` has elapsed without receiving a packet, or until every expected sequence
    /// number has been received.
    pub fn listen_tcp(
        &mut self,
        listener: &TcpListener,
        timeout: Duration,
    ) -> io::Result<ReceiverReport> {
        listener.set_nonblocking(true)?;
        let start_listen = Instant::now();
        let shutdown = std::sync::atomic::AtomicBool::new(false);
        let mut active_stream = None;

        // Accept loop: wait for incoming connection within timeout
        while active_stream.is_none() {
            match listener.accept() {
                Ok((s, _)) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                    let _ = s.set_nodelay(true);
                    active_stream = Some(s);
                    break;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if start_listen.elapsed() >= timeout {
                        return Ok(self.report());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }

        let mut stream = active_stream.unwrap();
        let mut last_packet_time = Instant::now();

        loop {
            match crate::framing::read_frame(&mut stream, 1024 * 1024, &shutdown) {
                Ok(Some(frame_bytes)) => {
                    let _ = self.record_bytes(&frame_bytes);
                    last_packet_time = Instant::now();
                    if self.all_expected_received() {
                        break;
                    }
                }
                Ok(None) => {
                    // Clean EOF from client
                    break;
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if last_packet_time.elapsed() >= timeout {
                        break;
                    }
                }
                Err(_) => {
                    // Socket disconnect or read error
                    break;
                }
            }
        }

        Ok(self.report())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_receiver_verifies_intact_stream() {
        let mut receiver = TrafficReceiver::new(Some(3), None);
        let p0 = Packet::new("p0".into(), 0, 0, b"data0".to_vec());
        let p1 = Packet::new("p1".into(), 1, 0, b"data1".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"data2".to_vec());

        receiver.record_packet(&p0);
        receiver.record_packet(&p1);
        receiver.record_packet(&p2);

        let report = receiver.report();
        assert!(report.pass);
        assert_eq!(report.received_count, 3);
        assert_eq!(report.lost_count, 0);
        assert_eq!(report.duplicate_count, 0);
        assert_eq!(report.reordered_count, 0);
        assert!(report.payload_hashes_verified);
    }

    #[test]
    fn test_receiver_detects_loss_duplication_and_reordering() {
        let mut receiver = TrafficReceiver::new(Some(4), None);
        // Packets: 0, 2, 1, 2 (loss of 3, duplicate 2, reordering of 1)
        let p0 = Packet::new("p0".into(), 0, 0, b"data0".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"data2".to_vec());
        let p1 = Packet::new("p1".into(), 1, 0, b"data1".to_vec());
        let p2_dup = Packet::new("p2".into(), 2, 0, b"data2".to_vec());

        receiver.record_packet(&p0);
        receiver.record_packet(&p2);
        receiver.record_packet(&p1); // reordered (seq 1 after highest 2)
        receiver.record_packet(&p2_dup); // duplicate

        let report = receiver.report();
        assert!(!report.pass);
        assert_eq!(report.received_count, 4);
        assert_eq!(report.lost_count, 1);
        assert_eq!(report.lost_sequences, vec![3]);
        assert_eq!(report.duplicate_count, 1);
        assert_eq!(report.duplicate_sequences, vec![2]);
        assert_eq!(report.reordered_count, 1);
        assert_eq!(report.reordered_sequences[0].sequence, 1);
    }

    #[test]
    fn test_receiver_report_json_serialization() {
        let mut receiver = TrafficReceiver::new(Some(2), None);
        let p0 = Packet::new("p0".into(), 0, 0, b"a".to_vec());
        receiver.record_packet(&p0);

        let report = receiver.report();
        let json = report.to_json();
        assert!(json.contains("\"expected_count\": 2"));
        assert!(json.contains("\"lost_count\": 1"));

        let deserialized = ReceiverReport::from_json(&json).expect("parse json");
        assert_eq!(report, deserialized);
    }

    #[test]
    fn test_receiver_duplicates_do_not_hide_last_originals() {
        let mut receiver = TrafficReceiver::new(Some(5), None);
        // Originals: 0, 1, 2, 3, 4
        // Duplicates of 0, 1, 3 arrive before the last original 4
        let p0 = Packet::new("p0".into(), 0, 0, b"data0".to_vec());
        let p1 = Packet::new("p1".into(), 1, 0, b"data1".to_vec());
        let p0_dup = Packet::new("p0".into(), 0, 0, b"data0".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"data2".to_vec());
        let p1_dup = Packet::new("p1".into(), 1, 0, b"data1".to_vec());
        let p3 = Packet::new("p3".into(), 3, 0, b"data3".to_vec());
        let p3_dup = Packet::new("p3".into(), 3, 0, b"data3".to_vec());
        let p4 = Packet::new("p4".into(), 4, 0, b"data4".to_vec());

        receiver.record_packet(&p0);
        receiver.record_packet(&p1);
        receiver.record_packet(&p0_dup);
        receiver.record_packet(&p2);
        receiver.record_packet(&p1_dup);
        receiver.record_packet(&p3);
        receiver.record_packet(&p3_dup);
        receiver.record_packet(&p4);

        let report = receiver.report();
        assert!(!report.pass, "duplicates must result in pass = false");
        assert_eq!(report.expected_count, Some(5));
        assert_eq!(report.received_count, 8);
        assert_eq!(report.unique_received_count, 5);
        assert_eq!(report.lost_count, 0);
        assert!(report.lost_sequences.is_empty());
        assert_eq!(report.duplicate_count, 3);
        assert_eq!(report.duplicate_sequences, vec![0, 1, 3]);
        assert!(receiver.all_expected_received());
    }

    #[test]
    fn test_receiver_genuinely_missing_sequence() {
        let mut receiver = TrafficReceiver::new(Some(4), None);
        // Originals: 0, 1, 3 (sequence 2 is missing)
        let p0 = Packet::new("p0".into(), 0, 0, b"data0".to_vec());
        let p1 = Packet::new("p1".into(), 1, 0, b"data1".to_vec());
        let p1_dup = Packet::new("p1".into(), 1, 0, b"data1".to_vec());
        let p3 = Packet::new("p3".into(), 3, 0, b"data3".to_vec());

        receiver.record_packet(&p0);
        receiver.record_packet(&p1);
        receiver.record_packet(&p1_dup);
        receiver.record_packet(&p3);

        let report = receiver.report();
        assert!(!report.pass);
        assert_eq!(report.lost_count, 1);
        assert_eq!(report.lost_sequences, vec![2]);
        assert_eq!(report.unique_received_count, 3);
        assert_eq!(report.duplicate_count, 1);
        assert!(!receiver.all_expected_received());
    }

    #[test]
    fn test_udp_receiver_stops_on_all_expected_with_duplicates() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let port = socket.local_addr().expect("port").port();
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        sender
            .connect(format!("127.0.0.1:{}", port))
            .expect("connect");

        let p0 = Packet::new("p0".into(), 0, 0, b"d0".to_vec());
        let p1 = Packet::new("p1".into(), 1, 0, b"d1".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"d2".to_vec());

        // Send: 0, 0 (dup), 1, 1 (dup), 2
        // Total datagrams: 5, expected unique: 3
        sender.send(&p0.to_bytes()).unwrap();
        sender.send(&p0.to_bytes()).unwrap();
        sender.send(&p1.to_bytes()).unwrap();
        sender.send(&p1.to_bytes()).unwrap();
        sender.send(&p2.to_bytes()).unwrap();

        let mut receiver = TrafficReceiver::new(Some(3), None);
        let report = receiver
            .listen_udp(&socket, Duration::from_secs(5))
            .expect("listen_udp");

        assert_eq!(report.lost_count, 0);
        assert_eq!(report.unique_received_count, 3);
        assert_eq!(report.received_count, 5);
        assert_eq!(report.duplicate_count, 2);
    }

    #[test]
    fn test_udp_receiver_missing_sequence_ends_at_timeout() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let port = socket.local_addr().expect("port").port();
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        sender
            .connect(format!("127.0.0.1:{}", port))
            .expect("connect");

        let p0 = Packet::new("p0".into(), 0, 0, b"d0".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"d2".to_vec());

        // Send: 0, 2 (sequence 1 missing)
        sender.send(&p0.to_bytes()).unwrap();
        sender.send(&p2.to_bytes()).unwrap();

        let mut receiver = TrafficReceiver::new(Some(3), None);
        let report = receiver
            .listen_udp(&socket, Duration::from_millis(50))
            .expect("listen_udp");

        assert_eq!(report.lost_count, 1);
        assert_eq!(report.lost_sequences, vec![1]);
        assert_eq!(report.unique_received_count, 2);
        assert_eq!(report.received_count, 2);
    }

    #[test]
    fn test_tcp_receiver_stops_on_all_expected_with_duplicates() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("port").port();

        let p0 = Packet::new("p0".into(), 0, 0, b"d0".to_vec());
        let p1 = Packet::new("p1".into(), 1, 0, b"d1".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"d2".to_vec());

        let t = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let b0 = p0.to_bytes();
            let b1 = p1.to_bytes();
            let b2 = p2.to_bytes();

            crate::framing::write_frame(&mut stream, &b0).unwrap();
            crate::framing::write_frame(&mut stream, &b0).unwrap();
            crate::framing::write_frame(&mut stream, &b1).unwrap();
            crate::framing::write_frame(&mut stream, &b2).unwrap();
        });

        let mut receiver = TrafficReceiver::new(Some(3), None);
        let report = receiver
            .listen_tcp(&listener, Duration::from_secs(5))
            .expect("listen_tcp");

        t.join().unwrap();

        assert_eq!(report.lost_count, 0);
        assert_eq!(report.unique_received_count, 3);
        assert_eq!(report.received_count, 4);
        assert_eq!(report.duplicate_count, 1);
    }

    #[test]
    fn test_tcp_receiver_missing_sequence_ends_at_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("port").port();

        let p0 = Packet::new("p0".into(), 0, 0, b"d0".to_vec());
        let p2 = Packet::new("p2".into(), 2, 0, b"d2".to_vec());

        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            crate::framing::write_frame(&mut stream, &p0.to_bytes()).unwrap();
            crate::framing::write_frame(&mut stream, &p2.to_bytes()).unwrap();
            let _ = rx.recv();
        });

        let mut receiver = TrafficReceiver::new(Some(3), None);
        let report = receiver
            .listen_tcp(&listener, Duration::from_millis(150))
            .expect("listen_tcp");

        let _ = tx.send(());
        t.join().unwrap();

        assert_eq!(report.lost_count, 1);
        assert_eq!(report.lost_sequences, vec![1]);
        assert_eq!(report.unique_received_count, 2);
    }

    #[test]
    fn test_receiver_incremental_hash_and_bounded_tracking() {
        let mut expected_hasher = Sha256Hasher::new();
        let mut receiver = TrafficReceiver::new(Some(10), None);
        for seq in 0..10u64 {
            let payload = format!("pkt-{}", seq).into_bytes();
            expected_hasher.update(&payload);
            let pkt = Packet::new(format!("p{}", seq), seq, seq, payload);
            receiver.record_packet(&pkt);
        }
        assert!(receiver.pending_payloads.is_empty());
        assert!(receiver.out_of_order_seen.is_empty());
        assert_eq!(receiver.contiguous_seq, 10);
        let report = receiver.report();
        assert!(report.pass);
        assert_eq!(
            report.actual_stream_hash,
            Some(expected_hasher.finalize_hex())
        );

        // Enforce bounds when a gap prevents advancing the contiguous watermark.
        let mut bounded = TrafficReceiver::new(Some(20), None);
        bounded.max_reorder_buffer = 3;
        bounded.max_sequence_window = 4;
        for seq in 1..=10u64 {
            let pkt = Packet::new(format!("p{}", seq), seq, seq, vec![seq as u8]);
            bounded.record_packet(&pkt);
            assert!(bounded.pending_payloads.len() <= 3);
            assert!(bounded.out_of_order_seen.len() <= 4);
        }
    }
}
