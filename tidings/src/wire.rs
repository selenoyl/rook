//! What goes over the wire, and where it goes.
//!
//! It all travels as UDP over IPv4 over Ethernet, which any network carries.
//! A Rook asks nobody for an address, and doesn't tell anyone its own. It
//! makes one up from its card's, of the kind that is there for this
//! (169.254.x.y). Two Rooks that end up with the same one still tell each
//! other apart, as they go by the cards' addresses, and trust only the keys.

use crate::castling::{Attempt, Parcel, Which};
use drawbridge::resume::{HELLO_LEN, REPLY_LEN};
use gatehouse::{Reader, Writer};
use net::{BROADCAST, ETHERTYPE_IPV4, Ip, Mac, PROTO_UDP};

/// The UDP port: "ROOK" on the keys of a telephone.
pub const PORT: u16 = 7665;
/// The longest Ethernet frame.
pub const MAX_FRAME: usize = 1514;

const EVERYWHERE: Ip = [255; 4];

/// Where a machine can be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    mac: Mac,
    ip: Ip,
    port: u16,
}

impl Address {
    /// Everyone on the same network.
    pub const EVERYONE: Address = Address {
        mac: BROADCAST,
        ip: EVERYWHERE,
        port: PORT,
    };

    /// The address of the machine that has this card.
    pub fn of(card: Mac) -> Address {
        let [.., a, b] = card;
        Address {
            mac: card,
            // The first and the last 256 of these are set aside.
            ip: [169, 254, (a % 254).saturating_add(1), b],
            port: PORT,
        }
    }
}

/// Everything one Rook sends another.
pub enum Datagram<'a> {
    /// One that wants to talk to an ally.
    Call(&'a [u8; HELLO_LEN]),
    /// The ally's reply.
    Reply(&'a [u8; REPLY_LEN]),
    /// What they then say to each other.
    Packet(&'a [u8]),
    /// Part of a message between two machines that are castling.
    Parcel(Parcel<'a>),
    /// The last of them has arrived.
    Receipt {
        attempt: &'a Attempt,
        tag: &'a [u8; 16],
    },
}

impl<'a> Datagram<'a> {
    fn write(&self, out: &mut Writer) -> Option<()> {
        match self {
            Datagram::Call(hello) => {
                out.put(&[0x11])?;
                out.put(*hello)
            }
            Datagram::Reply(reply) => {
                out.put(&[0x12])?;
                out.put(*reply)
            }
            Datagram::Packet(packet) => {
                out.put(&[0x13])?;
                out.put(packet)
            }
            Datagram::Parcel(parcel) => {
                out.put(&[0x14, parcel.which as u8])?;
                out.put(parcel.attempt)?;
                out.put(&[parcel.index])?;
                out.put(parcel.part)
            }
            Datagram::Receipt { attempt, tag } => {
                out.put(&[0x15])?;
                out.put(*attempt)?;
                out.put(*tag)
            }
        }
    }

    fn read(bytes: &'a [u8]) -> Option<Datagram<'a>> {
        let mut from = Reader(bytes);
        let datagram = match from.u8()? {
            0x11 => Datagram::Call(from.array()?),
            0x12 => Datagram::Reply(from.array()?),
            0x13 => Datagram::Packet(from.rest()),
            0x14 => Datagram::Parcel(Parcel {
                which: Which::from_byte(from.u8()?)?,
                attempt: from.array()?,
                index: from.u8()?,
                part: from.rest(),
            }),
            0x15 => Datagram::Receipt {
                attempt: from.array()?,
                tag: from.array()?,
            },
            _ => return None,
        };
        from.end()?;
        Some(datagram)
    }
}

/// Put a datagram into a frame. Returns the frame's length.
pub fn wrap(
    from: &Address,
    to: &Address,
    datagram: &Datagram,
    frame: &mut [u8; MAX_FRAME],
) -> Option<usize> {
    let (mut inner, mut outer) = ([0; MAX_FRAME], [0; MAX_FRAME]);
    let mut payload = Writer::new(&mut inner);
    datagram.write(&mut payload)?;
    let length = payload.used();
    let payload = inner.get(..length)?;
    let length = net::build_udp(&from.ip, &to.ip, from.port, to.port, payload, &mut outer)?;
    let segment = outer.get(..length)?;
    let length = net::build_ipv4(&from.ip, &to.ip, PROTO_UDP, segment, &mut inner)?;
    let packet = inner.get(..length)?;
    net::build_eth(&to.mac, &from.mac, ETHERTYPE_IPV4, packet, frame)
}

/// Take a datagram out of a frame, and see who sent it. None if it is for
/// someone else, or isn't one of ours.
pub fn unwrap<'a>(me: &Address, frame: &'a [u8]) -> Option<(Address, Datagram<'a>)> {
    let eth = net::parse_eth(frame)?;
    let to_us = eth.dst == me.mac || eth.dst == BROADCAST;
    // A card's own address never has this bit set, but that of a group does.
    let [group, ..] = eth.src;
    if !to_us || group & 1 != 0 || eth.src == me.mac || eth.ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = net::parse_ipv4(eth.payload)?;
    if ip.dst != me.ip && ip.dst != EVERYWHERE {
        return None;
    }
    let udp = net::parse_udp(&ip)?;
    if udp.dst_port != PORT {
        return None;
    }
    let from = Address {
        mac: eth.src,
        ip: ip.src,
        port: udp.src_port,
    };
    Some((from, Datagram::read(udp.payload)?))
}
