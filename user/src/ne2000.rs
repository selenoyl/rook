//! The NE2000 network card, driven from ring 3.
//!
//! The driver reaches the card through an I/O Writ for its 32 ports, and has
//! no other rights. It looks at the card when it is asked to, without
//! interrupts, and the CPU moves every byte. QEMU's `ne2k_isa` sits at the
//! usual place, port 0x300.
//!
//! The card has 16 KiB of memory of its own, in pages of 256 bytes. One
//! frame to send goes to page 0x40. Those that come in fill a ring from page
//! 0x46 to 0x80, each behind a header of four bytes that the card writes.
//!
//! A network loses frames anyway, so whenever the card does something odd,
//! the driver sets it up afresh and goes on.

use crate::TICKS_PER_SECOND;

const BASE: u16 = 0x300;
/// The command register. It also picks one of two pages for those after it.
const CR: u16 = BASE;
const DATA: u16 = BASE + 0x10;
const RESET: u16 = BASE + 0x1F;

// Page 0.
const PSTART: u16 = BASE + 0x01;
const PSTOP: u16 = BASE + 0x02;
/// The last page of the ring that was read.
const BNRY: u16 = BASE + 0x03;
const TPSR: u16 = BASE + 0x04;
const TBCR0: u16 = BASE + 0x05;
const TBCR1: u16 = BASE + 0x06;
const ISR: u16 = BASE + 0x07;
const RSAR0: u16 = BASE + 0x08;
const RSAR1: u16 = BASE + 0x09;
const RBCR0: u16 = BASE + 0x0A;
const RBCR1: u16 = BASE + 0x0B;
const RCR: u16 = BASE + 0x0C;
const TCR: u16 = BASE + 0x0D;
const DCR: u16 = BASE + 0x0E;
const IMR: u16 = BASE + 0x0F;

// Page 1.
/// The card's address, six registers.
const PAR: u16 = BASE + 0x01;
/// The page of the ring that the card will write to next.
const CURR: u16 = BASE + 0x07;
/// The groups it listens to, eight registers.
const MAR: u16 = BASE + 0x08;

// Commands. Each also says what its data port does.
const STOP: u8 = 0x21;
const START: u8 = 0x22;
const SEND: u8 = 0x26;
const FETCH: u8 = 0x0A;
const STORE: u8 = 0x12;
const PAGE_1: u8 = 0x40;

// What has happened, in `ISR`.
const SENT: u8 = 0x02;
const NOT_SENT: u8 = 0x08;
const RING_FULL: u8 = 0x10;
const MOVED: u8 = 0x40;
const WAS_RESET: u8 = 0x80;
const EVERYTHING: u8 = 0xFF;

const SEND_PAGE: u8 = 0x40;
const RING_START: u8 = 0x46;
const RING_END: u8 = 0x80;

const SHORTEST: usize = 60;
const LONGEST: usize = 1514;
const HEADER: u16 = 4;
/// The card reads as this many bytes at address 0: its own address and the
/// letters "WW", with every byte twice.
const ABOUT: usize = 32;

/// How long to wait for the card, in ticks. It takes a few milliseconds at
/// most, and more only if the network is very busy.
const PATIENCE: u64 = TICKS_PER_SECOND / 10;

/// The most bytes that one call moves.
const AT_ONCE: usize = abi::MAX_IO_WORDS as usize * 2;

/// The card doesn't do what it should.
struct Stuck;

pub struct Ne2000 {
    writ: u64,
    mac: [u8; 6],
    /// The page of the ring to read next.
    next: u8,
}

impl Ne2000 {
    /// Look for the card through the I/O Writ at `writ`, and have it listen.
    /// None if there is none.
    pub fn open(writ: u64) -> Option<Ne2000> {
        let mut card = Ne2000 {
            writ,
            mac: [0; 6],
            next: 0,
        };
        card.find().ok()?;
        Some(card)
    }

    /// The card's address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn find(&mut self) -> Result<(), Stuck> {
        // Where there is no device, every port reads as all ones. Look before
        // writing anything.
        if self.get(CR)? == 0xFF {
            return Err(Stuck);
        }
        let any = self.get(RESET)?;
        self.put(RESET, any)?;
        self.wait_for(WAS_RESET)?;
        self.start()?;

        let mut about = [0; ABOUT];
        self.fetch(0, &mut about)?;
        let mut once = about.iter().step_by(2).copied();
        self.mac = core::array::from_fn(|_| once.next().unwrap_or(0));
        // The address of a group is no card's own.
        let is_a_card = self.mac != [0; 6] && self.mac[0] & 1 == 0;
        if !is_a_card || about[28] != b'W' || about[30] != b'W' {
            return Err(Stuck);
        }
        self.start()
    }

    /// Set the card up, with an empty ring, and have it listen.
    fn start(&mut self) -> Result<(), Stuck> {
        for (register, value) in [
            (CR, STOP),
            (DCR, 0x49), // Data moves in words.
            (RBCR0, 0),
            (RBCR1, 0),
            (RCR, 0x20), // Nothing comes in yet,
            (TCR, 0x02), // or goes out.
            (TPSR, SEND_PAGE),
            (PSTART, RING_START),
            (BNRY, RING_START),
            (PSTOP, RING_END),
            (IMR, 0),
            (CR, STOP | PAGE_1),
            (CURR, RING_START + 1),
        ] {
            self.put(register, value)?;
        }
        for (register, byte) in (PAR..).zip(self.mac) {
            self.put(register, byte)?;
        }
        for register in MAR..MAR + 8 {
            self.put(register, 0)?;
        }
        self.next = RING_START + 1;
        for (register, value) in [
            (CR, STOP),
            (ISR, EVERYTHING),
            (RCR, 0x04), // What is for this card, or for everyone.
            (TCR, 0),
            (CR, START),
        ] {
            self.put(register, value)?;
        }
        Ok(())
    }

    /// Send a frame, or lose it, as a network might.
    pub fn send(&mut self, frame: &[u8]) {
        if self.try_to_send(frame).is_err() {
            let _ = self.start();
        }
    }

    fn try_to_send(&mut self, frame: &[u8]) -> Result<(), Stuck> {
        let mut whole = [0; LONGEST];
        let Some(room) = whole.get_mut(..frame.len()) else {
            return Ok(());
        };
        room.copy_from_slice(frame);
        let length = frame.len().max(SHORTEST);
        let whole = &whole[..length.next_multiple_of(2)];

        self.move_data(STORE, u16::from(SEND_PAGE) << 8, whole.len())?;
        for part in whole.chunks(AT_ONCE) {
            crate::io_write(self.writ, DATA, part).map_err(|_| Stuck)?;
        }
        self.wait_for(MOVED)?;

        let [low, high] = (length as u16).to_le_bytes();
        self.put(TBCR0, low)?;
        self.put(TBCR1, high)?;
        self.put(ISR, SENT | NOT_SENT)?;
        self.put(CR, SEND)?;
        // The next frame goes to the same place, so this one has to be out.
        self.wait_for(SENT | NOT_SENT)
    }

    /// Take the next frame that came in. Returns its length.
    pub fn receive(&mut self, room: &mut [u8; LONGEST]) -> Option<usize> {
        self.next_frame(room).unwrap_or_else(|Stuck| {
            let _ = self.start();
            None
        })
    }

    fn next_frame(&mut self, room: &mut [u8; LONGEST]) -> Result<Option<usize>, Stuck> {
        // Once the ring has run over, the card hears nothing more.
        if self.get(ISR)? & RING_FULL != 0 {
            return Err(Stuck);
        }
        self.put(CR, START | PAGE_1)?;
        let end = self.get(CURR)?;
        self.put(CR, START)?;
        if end == self.next {
            return Ok(None);
        }

        let at = u16::from(self.next) << 8;
        let mut header = [0; HEADER as usize];
        self.fetch(at, &mut header)?;
        let [_, next, low, high] = header;
        // The length counts the header as well.
        let length = u16::from_le_bytes([low, high]).saturating_sub(HEADER);
        let words = usize::from(length).next_multiple_of(2);
        let room = room.get_mut(..words).ok_or(Stuck)?;
        if !(RING_START..RING_END).contains(&next) {
            return Err(Stuck);
        }

        // At the end of the ring it goes on at the start.
        let start = at + HEADER;
        let before_end = usize::from((u16::from(RING_END) << 8) - start);
        let (first, rest) = room.split_at_mut(before_end.min(words));
        self.fetch(start, first)?;
        self.fetch(u16::from(RING_START) << 8, rest)?;

        self.next = next;
        let last_read = if next == RING_START { RING_END } else { next } - 1;
        self.put(BNRY, last_read)?;
        Ok(Some(length.into()))
    }

    /// Read from the card's memory.
    fn fetch(&self, from: u16, room: &mut [u8]) -> Result<(), Stuck> {
        if room.is_empty() {
            return Ok(());
        }
        self.move_data(FETCH, from, room.len())?;
        for part in room.chunks_mut(AT_ONCE) {
            crate::io_read(self.writ, DATA, part).map_err(|_| Stuck)?;
        }
        self.wait_for(MOVED)
    }

    /// Have the data port lead to `length` bytes of the card's memory.
    fn move_data(&self, command: u8, at: u16, length: usize) -> Result<(), Stuck> {
        let ([low, high], [from, page]) = ((length as u16).to_le_bytes(), at.to_le_bytes());
        self.put(ISR, MOVED)?;
        self.put(RBCR0, low)?;
        self.put(RBCR1, high)?;
        self.put(RSAR0, from)?;
        self.put(RSAR1, page)?;
        self.put(CR, command)
    }

    /// Wait for one of these to happen.
    fn wait_for(&self, any: u8) -> Result<(), Stuck> {
        let start = crate::now();
        loop {
            for _ in 0..100 {
                if self.get(ISR)? & any != 0 {
                    return Ok(());
                }
            }
            if crate::now() - start > PATIENCE {
                return Err(Stuck);
            }
        }
    }

    fn get(&self, register: u16) -> Result<u8, Stuck> {
        crate::io_in(self.writ, register).map_err(|_| Stuck)
    }

    fn put(&self, register: u16, value: u8) -> Result<(), Stuck> {
        crate::io_out(self.writ, register, value).map_err(|_| Stuck)
    }
}
