use super::*;

const SRC_MAC: Mac = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];
const DST_MAC: Mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
const SRC_IP: Ip = [192, 168, 0, 1];
const DST_IP: Ip = [192, 168, 0, 199];

/// A frame with a datagram from port 4321 to port 53. The checksums were
/// worked out by another program.
const KNOWN: &[u8] = &[
    // Ethernet
    0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc, 0x52, 0x54, 0x00, 0x11, 0x22, 0x33, 0x08, 0x00,
    // IPv4
    0x45, 0x00, 0x00, 0x21, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0xb3, 192, 168, 0, 1, 192,
    168, 0, 199, // UDP
    0x10, 0xe1, 0x00, 0x35, 0x00, 0x0d, 0x1c, 0xbd, b'q', b'u', b'e', b'r', b'y',
];
const IPV4_AT: usize = 14;
const UDP_AT: usize = IPV4_AT + 20;

/// The payload of a frame that is right in every layer.
fn open(frame: &[u8]) -> Option<(Mac, Ip, u16, u16, &[u8])> {
    let eth = parse_eth(frame)?;
    let ip = parse_ipv4(eth.payload)?;
    let udp = parse_udp(&ip)?;
    Some((eth.src, ip.src, udp.src_port, udp.dst_port, udp.payload))
}

fn framed(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let (mut inner, mut outer) = ([0; 2048], [0; 2048]);
    let length = build_udp(&SRC_IP, &DST_IP, src_port, dst_port, payload, &mut outer).unwrap();
    let segment = &outer[..length];
    let length = build_ipv4(&SRC_IP, &DST_IP, PROTO_UDP, segment, &mut inner).unwrap();
    let packet = &inner[..length];
    let length = build_eth(&DST_MAC, &SRC_MAC, ETHERTYPE_IPV4, packet, &mut outer).unwrap();
    outer[..length].to_vec()
}

/// Have the IPv4 header's checksum be right again.
fn mend(frame: &mut [u8]) {
    frame[IPV4_AT + 10..IPV4_AT + 12].fill(0);
    let sum = checksum(&[&frame[IPV4_AT..UDP_AT]]);
    frame[IPV4_AT + 10..IPV4_AT + 12].copy_from_slice(&sum.to_be_bytes());
}

#[test]
fn a_known_frame_comes_out_as_others_make_it() {
    assert_eq!(framed(4321, 53, b"query"), KNOWN);
    assert_eq!(
        open(KNOWN),
        Some((SRC_MAC, SRC_IP, 4321, 53, &b"query"[..]))
    );
    assert_eq!(parse_eth(KNOWN).unwrap().dst, DST_MAC);
}

#[test]
fn padding_is_not_part_of_a_packet() {
    let mut frame = KNOWN.to_vec();
    frame.resize(60, 0);
    assert_eq!(open(&frame), open(KNOWN));
}

#[test]
fn no_changed_or_missing_byte_gets_through() {
    for at in IPV4_AT..KNOWN.len() {
        for bit in 0..8 {
            let mut frame = KNOWN.to_vec();
            frame[at] ^= 1 << bit;
            assert_eq!(open(&frame), None, "bit {bit} of byte {at}");
        }
    }
    for length in 0..KNOWN.len() {
        assert_eq!(open(&KNOWN[..length]), None, "{length} bytes");
    }
}

#[test]
fn what_rook_would_not_send_is_refused() {
    // Each of these has the right checksum.
    for (what, at, value) in [
        ("another version of IP", 0, 0x65),
        ("a header with options", 0, 0x46),
        ("a header that is too short", 0, 0x44),
        ("the first part of a packet", 6, 0x20),
        ("another part of one", 7, 0x01),
        ("one that is longer than it is", 3, 0x22),
        ("one that is shorter than its header", 3, 0x13),
        ("another protocol", 9, 6),
    ] {
        let mut frame = KNOWN.to_vec();
        frame[IPV4_AT + at] = value;
        mend(&mut frame);
        assert_eq!(open(&frame), None, "{what}");
    }
    // A datagram without a checksum, and one that is shorter than its header.
    for (at, value) in [(6, [0, 0]), (4, [0, 7])] {
        let mut frame = KNOWN.to_vec();
        frame[UDP_AT + at..UDP_AT + at + 2].copy_from_slice(&value);
        assert_eq!(open(&frame), None);
    }
}

#[test]
fn a_checksum_of_zero_is_sent_as_all_ones() {
    // These two bytes bring the sum to what makes the checksum 0.
    let (port, ends) = (7665, [0u8; 2]);
    let plain = framed(port, port, &ends);
    let sum = [plain[UDP_AT + 6], plain[UDP_AT + 7]];
    let frame = framed(port, port, &sum);
    assert_eq!(frame[UDP_AT + 6..UDP_AT + 8], [0xff, 0xff]);
    assert_eq!(open(&frame).unwrap().4, sum);
}

#[test]
fn what_does_not_fit_is_not_written() {
    let mut room = [0; 100];
    for (layer, header) in [(0, 14), (1, 20), (2, 8)] {
        let mut build = |payload: &[u8], size: usize| {
            let out = &mut room[..size];
            match layer {
                0 => build_eth(&DST_MAC, &SRC_MAC, ETHERTYPE_IPV4, payload, out),
                1 => build_ipv4(&SRC_IP, &DST_IP, PROTO_UDP, payload, out),
                _ => build_udp(&SRC_IP, &DST_IP, 1, 2, payload, out),
            }
        };
        assert_eq!(build(&[7; 30], header + 30), Some(header + 30));
        assert_eq!(build(&[7; 30], header + 29), None);
    }
    let mut room = vec![0; 70_000];
    let long = vec![0; 65_535];
    assert_eq!(build_udp(&SRC_IP, &DST_IP, 1, 2, &long, &mut room), None);
    assert_eq!(
        build_ipv4(&SRC_IP, &DST_IP, PROTO_UDP, &long, &mut room),
        None
    );
}

/// Random numbers that are the same every time.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n`.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn a_datagram_of_any_length_arrives() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for _ in 0..20_000 {
        let length = rng.below(1473);
        let payload = rng.bytes(length);
        let (from, to) = (rng.next() as u16, rng.next() as u16);
        let frame = framed(from, to, &payload);
        assert_eq!(
            open(&frame),
            Some((SRC_MAC, SRC_IP, from, to, &payload[..]))
        );
    }
}

/// Whatever comes in, the worst that happens is that it is ignored.
#[test]
fn no_bytes_at_all_bring_it_down() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..100_000 {
        let length = rng.below(128);
        let mut noise = rng.bytes(length);
        assert_eq!(open(&noise), None);
        // With a header that is right, it gets further in.
        if length >= UDP_AT {
            noise[IPV4_AT] = PLAIN_IPV4;
            noise[IPV4_AT + 2] = 0;
            noise[IPV4_AT + 3] %= 128;
            noise[IPV4_AT + 6..IPV4_AT + 8].fill(0);
            noise[IPV4_AT + 9] = PROTO_UDP;
            mend(&mut noise);
            let _ = open(&noise);
        }
    }
}
