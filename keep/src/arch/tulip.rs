//! The part of a network card's driver that can't be left to a program.
//!
//! The DEC 21140 moves frames to and from memory by itself, and goes by two
//! lists that say where. Whoever can write those lists, or tell the card
//! where they are, can reach all of memory through it. So the Keep holds
//! them, and the buffers they name, in frames that nobody else ever gets.
//! The driver proper is a program (`user/src/tulip.rs`). Through its Card
//! Writ it can set the card's mode, and have frames put on the lists and
//! taken off, but nothing it does names a place in memory.
//!
//! Hyper-V has this card as its legacy network adapter, and QEMU has the one
//! that came after it, the 21143, as `tulip`.

use super::paging::{PAGE_SIZE, phys_to_virt};
use super::port::{inl, outl};
use super::sync::Exclusive;
use super::{pci, pit};
use crate::frames::{Pool, Range};
use abi::card::{MAX_FRAME, MODE, ROM, STATUS};

/// The 21140 and the 21143.
const IDS: [u32; 2] = [0x0009_1011, 0x0019_1011];
/// Where a PCI device says at which ports it answers, and the bit that says
/// that these are ports.
const ADDRESS: u32 = 0x10;
const IS_PORTS: u32 = 1;
/// The card has 16 registers, 8 ports apart.
const PORTS: u64 = 0x80;

// The registers that the driver never gets: see also `abi::card`.
const BUS: u64 = 0;
const SEND_NOW: u64 = 1;
const RECEIVE_NOW: u64 = 2;
const RECEIVE_LIST: u64 = 3;
const SEND_LIST: u64 = 4;

/// In `BUS`: start over.
const RESET: u32 = 1;
/// In `BUS`: up to 8 words at a time, aligned to as many, and no gaps
/// between the entries of a list.
const IN_EIGHTS: u32 = 0x4800;
/// In `MODE`: use the port that has the cable. Some cards want to know that
/// before a reset.
const PORT: u32 = 1 << 18;

/// The lists: first the frames that come in, and then those that go out. An
/// entry is four words: whose it is and how it went, what it is, and the
/// address of its buffer. The last isn't used.
const COMING_IN: u64 = 32;
const GOING_OUT: u64 = 16;
const ENTRY: u64 = 16;
/// Every buffer has half a page, and the card fills this much of it, which
/// is more than the longest frame and its checksum.
const SPACING: u64 = PAGE_SIZE / 2;
const BUFFER: u32 = 1536;
/// The frames of memory all that takes, in a row: a page for the lists, and
/// then the buffers.
pub const PAGES: u64 = 1 + (COMING_IN + GOING_OUT) / 2;

// An entry's first word.
/// The card has it now. Otherwise the Keep does.
const CARDS: u32 = 1 << 31;
const LENGTH_AT: u32 = 16;
const LENGTH: u32 = 0x3FFF;
const BROKEN: u32 = 1 << 15;
const STARTS: u32 = 1 << 9;
const ENDS: u32 = 1 << 8;
// Its second, with a length in the low bits.
/// The list starts again after this one.
const LAST: u32 = 1 << 25;
/// A frame that goes out, from beginning to end.
const WHOLE: u32 = 1 << 30 | 1 << 29;
/// This isn't a frame, but tells the card which ones to listen to.
const FILTER: u32 = 1 << 27;

struct Card {
    /// Its first port.
    ports: u16,
    /// Where the memory for it starts.
    memory: u32,
    /// The next entry of each list to look at.
    next_in: u64,
    next_out: u64,
}

/// The card this machine has, if it is one of these.
static CARD: Exclusive<Option<Card>> = Exclusive::new(None);

/// Read a word of the lists or the buffers.
fn word(at: u64) -> u32 {
    // SAFETY: `at` is always in the frames that `take` was given, which are
    // nobody else's and mapped in the window. Volatile, as the card writes
    // there too; so this is done in the order it says here.
    unsafe { (phys_to_virt(at) as *const u32).read_volatile() }
}

fn set_word(at: u64, value: u32) {
    // SAFETY: as for `word`. No Rust object lives there.
    unsafe { (phys_to_virt(at) as *mut u32).write_volatile(value) }
}

/// Whether this machine has the card.
pub fn is_here() -> bool {
    pci::find(&IDS).is_some()
}

/// Stop the card, whatever the firmware had it do, and give it this memory,
/// which has to be `PAGES` frames. False if that can't be done.
pub fn take(memory: Pool) -> bool {
    let Some(slot) = pci::find(&IDS) else {
        return false;
    };
    let address = pci::read(slot, ADDRESS);
    let (ports, Range { start, end }) = (u64::from(address & !3), memory.range());
    // Ports have 16-bit numbers, and the card knows no address above 4 GiB.
    let is_ready = address & IS_PORTS != 0 && ports != 0 && ports + PORTS <= 1 << 16;
    if !is_ready || end - start < PAGES * PAGE_SIZE || end > 1 << 32 {
        return false;
    }
    let mut card = Card {
        ports: ports as u16,
        memory: start as u32,
        next_in: 0,
        next_out: 0,
    };
    // What was there before is none of the driver's business.
    for at in (start..end).step_by(4) {
        set_word(at, 0);
    }
    // SAFETY: it may not touch memory until its lists are in place.
    unsafe { pci::allow(slot, pci::PORTS) };
    card.reset();
    // SAFETY: `reset` stopped the card and told it where its lists are. They
    // name only buffers in `memory`, which was set aside for the card alone,
    // and is here to stay. Only the Keep can write to the lists or move them.
    unsafe { pci::allow(slot, pci::PORTS | pci::MEMORY) };
    CARD.with(|place| *place = Some(card));
    true
}

fn with<R>(f: impl FnOnce(&mut Card) -> R) -> Option<R> {
    CARD.with(|card| card.as_mut().map(f)).flatten()
}

/// Stop the card and empty its lists. It does nothing more until it is given
/// a mode. False if there is none.
pub fn reset() -> bool {
    with(Card::reset).is_some()
}

/// Whether a driver may have this register, as nothing in it can have the
/// card read or write other memory than it does.
fn is_harmless(register: u64) -> bool {
    matches!(register, STATUS | MODE | ROM)
}

/// Read a register. None if the driver may not.
pub fn get(register: u64) -> Option<u32> {
    if !is_harmless(register) {
        return None;
    }
    with(|card| card.get(register))
}

/// Write to a register. False if the driver may not.
pub fn set(register: u64, value: u32) -> bool {
    is_harmless(register) && with(|card| card.set(register, value)).is_some()
}

/// Have the card send a frame, or listen by this filter. False if it still
/// has too many to send.
pub fn send(frame: &[u8], is_filter: bool) -> bool {
    with(|card| card.send(frame, is_filter)).unwrap_or(false)
}

/// Take the next frame that came in. Returns its length, 0 if there is none.
pub fn receive(room: &mut [u8]) -> usize {
    with(|card| card.receive(room)).unwrap_or(0)
}

impl Card {
    fn port(&self, register: u64) -> u16 {
        self.ports + (register as u16 & 15) * 8
    }

    fn get(&self, register: u64) -> u32 {
        // SAFETY: this is one of the card's registers, which `take` found.
        // Reading one has no effect on memory.
        unsafe { inl(self.port(register)) }
    }

    fn set(&self, register: u64, value: u32) {
        // SAFETY: this is one of the card's registers. What can lead it to
        // other memory, `BUS` and the places of the lists, is written only
        // in `reset`. The others start what it does with its own lists.
        unsafe { outl(self.port(register), value) }
    }

    /// Where entry `n` is, counted through both lists, and where its buffer.
    fn entry(&self, n: u64) -> (u64, u32) {
        let buffer = PAGE_SIZE + n * SPACING;
        (
            u64::from(self.memory) + n * ENTRY,
            self.memory + buffer as u32,
        )
    }

    fn reset(&mut self) {
        self.set(MODE, PORT);
        self.set(BUS, RESET);
        pit::wait(1);
        self.set(BUS, IN_EIGHTS);
        pit::wait(1);
        for n in 0..COMING_IN + GOING_OUT {
            let (at, buffer) = self.entry(n);
            let (whose, room) = if n < COMING_IN {
                (CARDS, BUFFER)
            } else {
                (0, 0)
            };
            set_word(at + 4, last(n) | room);
            set_word(at + 8, buffer);
            set_word(at, whose);
        }
        self.set(RECEIVE_LIST, self.memory);
        self.set(SEND_LIST, self.entry(COMING_IN).0 as u32);
        (self.next_in, self.next_out) = (0, 0);
    }

    fn send(&mut self, frame: &[u8], is_filter: bool) -> bool {
        let n = COMING_IN + self.next_out;
        let (at, buffer) = self.entry(n);
        if frame.len() > MAX_FRAME || word(at) & CARDS != 0 {
            return false;
        }
        for (to, part) in (u64::from(buffer)..).step_by(4).zip(frame.chunks(4)) {
            let mut bytes = [0; 4];
            bytes[..part.len()].copy_from_slice(part);
            set_word(to, u32::from_le_bytes(bytes));
        }
        let kind = if is_filter { FILTER } else { WHOLE };
        set_word(at + 4, last(n) | kind | frame.len() as u32);
        // Only now, as from here on the card may read it.
        set_word(at, CARDS);
        self.set(SEND_NOW, 1);
        self.next_out = (self.next_out + 1) % GOING_OUT;
        true
    }

    fn receive(&mut self, room: &mut [u8]) -> usize {
        // At most once around the list.
        for _ in 0..COMING_IN {
            let (at, buffer) = self.entry(self.next_in);
            let status = word(at);
            if status & CARDS != 0 {
                break;
            }
            // One that is longer than a buffer comes in parts, and no frame
            // that Rook wants is.
            let is_good = status & (STARTS | ENDS | BROKEN) == STARTS | ENDS;
            let length = (status >> LENGTH_AT & LENGTH).min(BUFFER) as usize;
            let length = if is_good { length.min(room.len()) } else { 0 };
            let parts = room[..length].chunks_mut(4);
            for (from, part) in (u64::from(buffer)..).step_by(4).zip(parts) {
                part.copy_from_slice(&word(from).to_le_bytes()[..part.len()]);
            }
            // It is the card's again, which may have run out of them.
            set_word(at, CARDS);
            self.set(RECEIVE_NOW, 1);
            self.next_in = (self.next_in + 1) % COMING_IN;
            if length > 0 {
                return length;
            }
        }
        0
    }
}

/// What to say of entry `n` if it is the last of its list.
fn last(n: u64) -> u32 {
    let is_last = n == COMING_IN - 1 || n == COMING_IN + GOING_OUT - 1;
    if is_last { LAST } else { 0 }
}
