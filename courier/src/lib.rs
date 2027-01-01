//! Courier: reliable messages over a link that isn't.
//!
//! A link such as UDP loses packets, repeats them and lets them overtake each
//! other. Courier makes of it a few independent **streams**, modelled on QUIC
//! rather than TCP. Each is a run of messages that arrive complete and in
//! order, and a loss on one doesn't hold up another.
//!
//! - Each message is resent until the other end says it has it, and it says
//!   so only once it has room for it.
//! - Each packet is sealed with ChaCha20-Poly1305, with its number as the
//!   nonce. Packets may come in any order, so this asks nothing of the link.
//! - Each packet counts once, and one that others have overtaken only if it
//!   brings something new. So a stranger who recorded some, or held them back,
//!   gets no answer for them.
//! - The keys, one for each direction, come from a Drawbridge handshake.
//!
//! Courier does no waiting and no sending of its own: whoever holds it asks
//! for the next packet to send, and hands it those that came in. Time is
//! counted in ticks of 10 ms, and comes from them too.
//!
//! There is no flow or congestion control beyond a fixed number of messages
//! on their way at once. Like the cryptography beneath it, this has not been
//! audited.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// It reads what other machines send it, and must not panic.
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use crypto::{aead_open, aead_seal};
use gatehouse::{Reader, Writer};

/// Streams in each direction, numbered from 0.
pub const MAX_STREAMS: usize = 4;
/// The most bytes in one message.
pub const MAX_MSG: usize = 1024;
/// How many messages may be on their way at once, and how many the other end
/// has room for.
pub const WINDOW: usize = 12;

/// Ticks until a message is sent again, if nothing is heard of it. Each time
/// it waits twice as long, up to the second number.
const RESEND: u64 = 20;
const RESEND_MOST: u64 = 160;

/// A packet is its number, a sealed frame, and the seal's tag. A frame is its
/// kind, and then either
/// - a message: stream u8 ‖ number u32 ‖ length u16 ‖ its bytes, or
/// - word of messages that arrived: count u8 ‖ count × (stream u8 ‖ number u32).
///
/// The packet's number is big-endian, as a nonce is written. The others are
/// little-endian.
const MESSAGE: u8 = 1;
const ARRIVED: u8 = 2;
const NUMBER: usize = 8;
const HEADER: usize = 1 + 1 + 4 + 2;
const TAG: usize = 16;
/// The longest packet.
pub const MAX_PACKET: usize = NUMBER + HEADER + MAX_MSG + TAG;

/// Why Courier refused something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// There is no such stream.
    BadStream,
    /// The message is longer than `MAX_MSG`.
    TooLong,
    /// Too many messages are on their way. One of them has to arrive first.
    WouldBlock,
    /// The stream has run out of numbers.
    Exhausted,
    /// A packet that the other end didn't seal, that makes no sense, or that
    /// was here before.
    BadPacket,
}

/// A message on a stream.
#[derive(Clone, Copy)]
pub struct Message {
    pub stream: u8,
    number: u32,
    length: usize,
    bytes: [u8; MAX_MSG],
}

impl Message {
    fn new(stream: u8, number: u32, bytes: &[u8]) -> Option<Message> {
        let mut room = [0; MAX_MSG];
        room.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Message {
            stream,
            number,
            length: bytes.len(),
            bytes: room,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }
}

/// A message on its way: sent again when `due`, and if it has to be, once
/// more after `wait`.
struct Underway {
    message: Message,
    due: u64,
    wait: u64,
}

/// What became of a message that came in.
enum Kept {
    New,
    Already,
    /// The other end must not hear that it arrived, and will send it again.
    NoRoom,
}

/// One end of a connection.
pub struct Courier {
    send_key: [u8; 32],
    receive_key: [u8; 32],
    /// The number of the next packet, which is also its nonce.
    next_packet: u64,
    /// The next message's number, for each stream: to be sent, and to be
    /// handed out.
    next_out: [u32; MAX_STREAMS],
    next_in: [u32; MAX_STREAMS],
    underway: [Option<Underway>; WINDOW],
    /// Messages that came in, and wait for their turn.
    held: [Option<Message>; WINDOW],
    /// What came in that the other end has yet to hear of.
    arrived: [Option<(u8, u32)>; WINDOW],
    seen: Seen,
}

/// The numbers of the packets that came in.
struct Seen {
    /// One more than the highest.
    next: u64,
    /// A bit for each of the 128 before that, the highest first. Of older
    /// ones it can't be told whether they were here. If one wasn't, its
    /// message is on its way again in a newer packet.
    bits: u128,
}

impl Seen {
    /// Add one. Returns whether it is the highest yet, or None if it was here
    /// before, as far as can be told.
    fn add(&mut self, number: u64) -> Option<bool> {
        if let Some(below) = self.next.checked_sub(number).filter(|&below| below > 0) {
            let bit = 1u128.checked_shl(u32::try_from(below.saturating_sub(1)).ok()?)?;
            let new = self.bits & bit == 0;
            self.bits |= bit;
            return new.then_some(false);
        }
        let after = number.checked_add(1)?;
        let moved = u32::try_from(after.saturating_sub(self.next)).unwrap_or(u32::MAX);
        self.bits = self.bits.checked_shl(moved).unwrap_or(0) | 1;
        self.next = after;
        Some(true)
    }
}

impl Courier {
    /// This end seals with `send_key` and opens with `receive_key`. The other
    /// end has them the other way around. They must be new: each key and
    /// packet number is used once.
    pub fn new(send_key: [u8; 32], receive_key: [u8; 32]) -> Courier {
        Courier {
            send_key,
            receive_key,
            next_packet: 0,
            next_out: [0; MAX_STREAMS],
            next_in: [0; MAX_STREAMS],
            underway: [const { None }; WINDOW],
            held: [None; WINDOW],
            arrived: [None; WINDOW],
            seen: Seen { next: 0, bits: 0 },
        }
    }

    /// How many more messages can be on their way.
    pub fn room(&self) -> usize {
        self.underway.iter().filter(|slot| slot.is_none()).count()
    }

    /// Put a message on its way. It arrives after those sent before it on the
    /// same stream.
    pub fn send(&mut self, stream: u8, bytes: &[u8]) -> Result<(), Error> {
        let next = self
            .next_out
            .get_mut(usize::from(stream))
            .ok_or(Error::BadStream)?;
        let message = Message::new(stream, *next, bytes).ok_or(Error::TooLong)?;
        let slot = self.underway.iter_mut().find(|slot| slot.is_none());
        let slot = slot.ok_or(Error::WouldBlock)?;
        *next = next.checked_add(1).ok_or(Error::Exhausted)?;
        *slot = Some(Underway {
            message,
            due: 0,
            wait: RESEND,
        });
        Ok(())
    }

    /// Write the next packet to send into `out` and return its length, or
    /// None if there is nothing to send `now`.
    pub fn poll_transmit(&mut self, now: u64, out: &mut [u8; MAX_PACKET]) -> Option<usize> {
        let mut frame = Writer::new(out.get_mut(NUMBER..)?);
        if self.arrived.iter().any(Option::is_some) {
            let count = self.arrived.iter().flatten().count();
            frame.put(&[ARRIVED, u8::try_from(count).ok()?])?;
            for (stream, number) in self.arrived.iter_mut().filter_map(Option::take) {
                frame.put(&[stream])?;
                frame.put(&number.to_le_bytes())?;
            }
        } else {
            let mut underway = self.underway.iter_mut().flatten();
            let next = underway.find(|underway| underway.due <= now)?;
            next.due = now.saturating_add(next.wait);
            next.wait = next.wait.saturating_mul(2).min(RESEND_MOST);
            let message = &next.message;
            frame.put(&[MESSAGE, message.stream])?;
            frame.put(&message.number.to_le_bytes())?;
            frame.put(&u16::try_from(message.length).ok()?.to_le_bytes())?;
            frame.put(message.bytes())?;
        }
        let length = frame.used();

        let number = self.next_packet;
        self.next_packet = number.checked_add(1)?;
        let (head, rest) = out.split_at_mut_checked(NUMBER)?;
        let (frame, tail) = rest.split_at_mut_checked(length)?;
        head.copy_from_slice(&number.to_be_bytes());
        let tag = aead_seal(&self.send_key, &nonce(number), head, frame);
        tail.get_mut(..TAG)?.copy_from_slice(&tag);
        NUMBER.checked_add(length)?.checked_add(TAG)
    }

    /// Take a packet that came in. Returns whether it is the newest yet: if
    /// it is, and it came from somewhere new, that is where the other end is
    /// now. An older one may have been held back by a stranger.
    pub fn on_packet(&mut self, packet: &[u8]) -> Result<bool, Error> {
        let mut room = [0; MAX_PACKET];
        let (number, frame) = open(&self.receive_key, packet, &mut room).ok_or(Error::BadPacket)?;
        let newest = self.seen.add(number).ok_or(Error::BadPacket)?;
        self.on_frame(frame, newest).ok_or(Error::BadPacket)?;
        Ok(newest)
    }

    fn on_frame(&mut self, frame: &[u8], newest: bool) -> Option<()> {
        let mut from = Reader(frame);
        match from.u8()? {
            ARRIVED => {
                let count = from.u8()?;
                for _ in 0..count {
                    let arrived = (from.u8()?, from.u32()?);
                    for slot in &mut self.underway {
                        if let Some(Underway { message, .. }) = slot
                            && (message.stream, message.number) == arrived
                        {
                            *slot = None;
                        }
                    }
                }
                from.end()
            }
            MESSAGE => {
                let (stream, number, length) = (from.u8()?, from.u32()?, from.u16()?);
                let bytes = from.slice(length.into())?;
                from.end()?;
                let answer = match self.keep(Message::new(stream, number, bytes)?)? {
                    Kept::New => true,
                    // The other end hasn't heard yet that it arrived, or else
                    // this is from before it did.
                    Kept::Already => newest,
                    Kept::NoRoom => false,
                };
                if answer && let Some(slot) = self.arrived.iter_mut().find(|slot| slot.is_none()) {
                    *slot = Some((stream, number));
                }
                Some(())
            }
            _ => None,
        }
    }

    /// Hold a message until it is its turn. None if there is no such stream.
    fn keep(&mut self, message: Message) -> Option<Kept> {
        let next = *self.next_in.get(usize::from(message.stream))?;
        let same = |held: &Message| (held.stream, held.number) == (message.stream, message.number);
        if message.number < next || self.held.iter().flatten().any(same) {
            return Some(Kept::Already);
        }
        // Those whose turn it isn't yet leave room for the next one on every
        // stream. Without it, nothing might ever move again.
        let free = self.held.iter().filter(|slot| slot.is_none()).count();
        if message.number > next && free <= MAX_STREAMS {
            return Some(Kept::NoRoom);
        }
        let Some(slot) = self.held.iter_mut().find(|slot| slot.is_none()) else {
            return Some(Kept::NoRoom);
        };
        *slot = Some(message);
        Some(Kept::New)
    }

    /// The next message, from any stream that has one.
    pub fn receive(&mut self) -> Option<Message> {
        for slot in &mut self.held {
            if let Some(message) = slot
                && let Some(next) = self.next_in.get_mut(usize::from(message.stream))
                && message.number == *next
            {
                *next = next.saturating_add(1);
                return slot.take();
            }
        }
        None
    }
}

/// Whether a packet was sealed with `key`.
pub fn opens(key: &[u8; 32], packet: &[u8]) -> bool {
    open(key, packet, &mut [0; MAX_PACKET]).is_some()
}

/// Open a packet. Returns its number, and its frame, which goes to `room`.
fn open<'a>(
    key: &[u8; 32],
    packet: &[u8],
    room: &'a mut [u8; MAX_PACKET],
) -> Option<(u64, &'a [u8])> {
    let (head, rest) = packet.split_first_chunk::<NUMBER>()?;
    let (sealed, tag) = rest.split_last_chunk::<TAG>()?;
    let frame = room.get_mut(..sealed.len())?;
    frame.copy_from_slice(sealed);
    let number = u64::from_be_bytes(*head);
    aead_open(key, &nonce(number), head, frame, tag).then_some((number, frame))
}

/// Four zero bytes, and the packet's number.
fn nonce(number: u64) -> [u8; 12] {
    let [a, b, c, d, e, f, g, h] = number.to_be_bytes();
    [0, 0, 0, 0, a, b, c, d, e, f, g, h]
}

#[cfg(test)]
mod tests;
