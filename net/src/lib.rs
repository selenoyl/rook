//! Packets: Ethernet, IPv4 and UDP, read and written.
//!
//! This is the first code that sees what strangers put on the wire. It takes
//! only what Rook itself would send: no IPv4 options, no fragments, and every
//! checksum right. Anything else is no packet at all.
//!
//! Nothing here keeps state, so all of it can be tested without a network.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// It reads what strangers send it, and must not panic.
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use gatehouse::{Reader, Writer};

/// The address of a network card.
pub type Mac = [u8; 6];
/// An IPv4 address.
pub type Ip = [u8; 4];

/// Every card on the network.
pub const BROADCAST: Mac = [0xff; 6];

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const PROTO_UDP: u8 = 17;

const IPV4_HEADER: u16 = 20;
const UDP_HEADER: u16 = 8;
/// Version 4, and a header of five words.
const PLAIN_IPV4: u8 = 0x45;
/// What is set in all but the only part of a packet: that more parts follow,
/// or where this one goes.
const IN_PARTS: u16 = 0x3fff;
const NEVER_IN_PARTS: u16 = 0x4000;

/// The Internet checksum of these parts, one after the other. All but the
/// last have an even length. It is 0 if the right checksum is among them.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u16;
    for part in parts {
        let (pairs, last) = part.as_chunks();
        let last = last.first().map(|&byte| [byte, 0]);
        for pair in pairs.iter().copied().chain(last) {
            let (added, carry) = sum.overflowing_add(u16::from_be_bytes(pair));
            sum = added.wrapping_add(carry.into());
        }
    }
    !sum
}

/// An Ethernet frame.
pub struct Eth<'a> {
    pub dst: Mac,
    pub src: Mac,
    pub ethertype: u16,
    /// A short one is followed by padding.
    pub payload: &'a [u8],
}

pub fn parse_eth(frame: &[u8]) -> Option<Eth<'_>> {
    let mut from = Reader(frame);
    Some(Eth {
        dst: *from.array()?,
        src: *from.array()?,
        ethertype: u16::from_be_bytes(*from.array()?),
        payload: from.rest(),
    })
}

/// Write a frame into `out`, and return its length. None if it doesn't fit,
/// as with the other two.
pub fn build_eth(
    dst: &Mac,
    src: &Mac,
    ethertype: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut out = Writer::new(out);
    out.put(dst)?;
    out.put(src)?;
    out.put(&ethertype.to_be_bytes())?;
    out.put(payload)?;
    Some(out.used())
}

/// An IPv4 packet.
pub struct Ipv4<'a> {
    pub src: Ip,
    pub dst: Ip,
    pub protocol: u8,
    pub payload: &'a [u8],
}

/// Read a packet. What follows it is ignored: that is a short frame's
/// padding.
pub fn parse_ipv4(bytes: &[u8]) -> Option<Ipv4<'_>> {
    let header = bytes.first_chunk::<{ IPV4_HEADER as usize }>()?;
    let mut from = Reader(header);
    let [first, _] = *from.array()?;
    let length = u16::from_be_bytes(*from.array()?);
    let _id = from.u16()?;
    let parts = u16::from_be_bytes(*from.array()?);
    let [_time_to_live, protocol, _, _] = *from.array()?;
    if first != PLAIN_IPV4 || parts & IN_PARTS != 0 || checksum(&[header]) != 0 {
        return None;
    }
    Some(Ipv4 {
        src: *from.array()?,
        dst: *from.array()?,
        protocol,
        payload: bytes.get(IPV4_HEADER.into()..length.into())?,
    })
}

pub fn build_ipv4(
    src: &Ip,
    dst: &Ip,
    protocol: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let length = u16::try_from(payload.len()).ok()?;
    let length = length.checked_add(IPV4_HEADER)?;
    let mut header = [0; IPV4_HEADER as usize];
    let mut write = |sum: u16| {
        let mut out = Writer::new(&mut header);
        out.put(&[PLAIN_IPV4, 0])?;
        out.put(&length.to_be_bytes())?;
        // Every packet is whole, so none needs a number to tell its parts by.
        out.put(&[0, 0])?;
        out.put(&NEVER_IN_PARTS.to_be_bytes())?;
        out.put(&[64, protocol])?;
        out.put(&sum.to_be_bytes())?;
        out.put(src)?;
        out.put(dst)?;
        Some(checksum(&[&header]))
    };
    let sum = write(0)?;
    write(sum)?;
    let mut out = Writer::new(out);
    out.put(&header)?;
    out.put(payload)?;
    Some(out.used())
}

/// A UDP datagram.
pub struct Udp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// What goes into a datagram's checksum besides the datagram.
fn pseudo_header([a, b, c, d]: Ip, [e, f, g, h]: Ip, length: u16) -> [u8; 12] {
    let [i, j] = length.to_be_bytes();
    [a, b, c, d, e, f, g, h, 0, PROTO_UDP, i, j]
}

/// Read the datagram in a packet.
pub fn parse_udp<'a>(packet: &Ipv4<'a>) -> Option<Udp<'a>> {
    let mut from = Reader(packet.payload);
    let src_port = u16::from_be_bytes(*from.array()?);
    let dst_port = u16::from_be_bytes(*from.array()?);
    let length = u16::from_be_bytes(*from.array()?);
    let whole = packet.payload.get(..length.into())?;
    let pseudo = pseudo_header(packet.src, packet.dst, length);
    if packet.protocol != PROTO_UDP || checksum(&[&pseudo, whole]) != 0 {
        return None;
    }
    Some(Udp {
        src_port,
        dst_port,
        payload: whole.get(UDP_HEADER.into()..)?,
    })
}

pub fn build_udp(
    src: &Ip,
    dst: &Ip,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let length = u16::try_from(payload.len()).ok()?;
    let length = length.checked_add(UDP_HEADER)?;
    let ([a, b], [c, d], [e, f]) = (
        src_port.to_be_bytes(),
        dst_port.to_be_bytes(),
        length.to_be_bytes(),
    );
    let header = |[g, h]: [u8; 2]| [a, b, c, d, e, f, g, h];
    let pseudo = pseudo_header(*src, *dst, length);
    let sum = match checksum(&[&pseudo, &header([0, 0]), payload]) {
        // That would mean there is none. This means the same number.
        0 => 0xffff,
        sum => sum,
    };
    let mut out = Writer::new(out);
    out.put(&header(sum.to_be_bytes()))?;
    out.put(payload)?;
    Some(out.used())
}

#[cfg(test)]
mod tests;
