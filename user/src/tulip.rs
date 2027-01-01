//! The DEC 21140 network card, driven from ring 3.
//!
//! The card moves frames to and from memory by itself, and goes by two lists
//! that say where. Told wrong, it could reach all of memory, so those lists
//! are the Keep's (`keep/src/arch/tulip.rs`). The rest is done here, through
//! a Card Writ: finding out the card's address, telling it what to listen
//! to, and starting over when it is stuck. Like the other driver, it looks at
//! the card when it is asked to, without interrupts.
//!
//! Hyper-V calls this card its legacy network adapter. QEMU has the one that
//! came after it, the 21143, as `tulip`.

use crate::TICKS_PER_SECOND;
use abi::card::{MAX_FRAME, MODE, ROM, STATUS};

// In `MODE`.
/// Both ways at once, at 100 megabits. Nobody else's frames, and nothing for
/// groups. A virtual card has no cable that this could be wrong for.
const ON: u32 = 0x038C_0200;
const SENDING: u32 = 1 << 13;
const LISTENING: u32 = 1 << 1;

/// In `STATUS`: the card couldn't reach memory, and does nothing more.
const BUS_ERROR: u32 = 1 << 13;

// In `ROM`: the wires to a small chip that knows the card's address. It takes
// a bit, and gives one, each time the clock goes up.
const WIRES: u32 = 0x4800;
const SELECT: u32 = 1 << 0;
const CLOCK: u32 = 1 << 1;
const TO_ROM: u32 = 1 << 2;
const FROM_ROM: u32 = 1 << 3;
/// The command to read a word.
const READ: u32 = 0b110;
/// The first of the three words that hold the address.
const ADDRESS: u32 = 10;

/// What the card listens to: 16 addresses, each in three words, of which it
/// reads only the low halves.
const FILTER: usize = 192;
const LAST_ENTRY: usize = FILTER - 12;

/// How long the card may have too much to send before it counts as stuck, in
/// ticks. All of it takes a few milliseconds.
const PATIENCE: u64 = TICKS_PER_SECOND / 10;

/// The card doesn't do what it should.
struct Stuck;

pub struct Tulip {
    writ: u64,
    mac: [u8; 6],
    /// What `MODE` says of sending and listening as long as all is well.
    mode: u32,
    /// When it last started.
    started: u64,
    /// When it last took a frame to send.
    sent: u64,
}

impl Tulip {
    /// Drive the card through the Card Writ at `writ`. None if that is
    /// another kind, or the card doesn't say what its address is.
    pub fn open(writ: u64) -> Option<Tulip> {
        let mut card = Tulip {
            writ,
            mac: [0; 6],
            mode: 0,
            started: 0,
            sent: 0,
        };
        card.find_address().and_then(|()| card.start()).ok()?;
        Some(card)
    }

    /// The card's address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn find_address(&mut self) -> Result<(), Stuck> {
        // A small ROM numbers its words in 6 bits, a larger one in 8. Once it
        // has heard the whole number, it says 0.
        let after_six = self.read_rom(0xFF, 8)? >> 18 & 1;
        let width = if after_six == 0 { 6 } else { 8 };
        let mut mac = [0; 6];
        for (pair, word) in mac.chunks_mut(2).zip(ADDRESS..) {
            let value = self.read_rom(word, width)? as u16;
            pair.copy_from_slice(&value.to_le_bytes());
        }
        // The address of a group is no card's own.
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(Stuck);
        }
        self.mac = mac;
        Ok(())
    }

    /// Read a word of the ROM, whose number has `width` bits. It is the low
    /// half of what this returns. Above that is what the ROM said while it
    /// was being asked.
    fn read_rom(&self, word: u32, width: u32) -> Result<u32, Stuck> {
        let question = READ << width | word;
        let question = (0..width + 5).rev().map(|n| question >> n & 1);
        let mut said = 0;
        self.set(ROM, WIRES)?;
        for bit in question.chain([0; 16]) {
            let wires = WIRES | SELECT | (bit * TO_ROM);
            self.set(ROM, wires)?;
            self.set(ROM, wires | CLOCK)?;
            let bit = self.get(ROM)? & FROM_ROM != 0;
            said = said << 1 | u32::from(bit);
        }
        self.set(ROM, WIRES)?;
        Ok(said)
    }

    /// Have the card start over, and listen.
    fn start(&mut self) -> Result<(), Stuck> {
        crate::card_reset(self.writ).map_err(|_| Stuck)?;
        // To everyone's address, and to its own.
        let mut filter = [0xFF; FILTER];
        for (word, pair) in filter[LAST_ENTRY..].chunks_mut(4).zip(self.mac.chunks(2)) {
            word[..2].copy_from_slice(pair);
        }
        self.set(MODE, ON | SENDING)?;
        crate::card_send(self.writ, &filter, true).map_err(|_| Stuck)?;
        // It may not hear anything before it has read that.
        crate::sleep(1).map_err(|_| Stuck)?;
        self.set(MODE, ON | SENDING | LISTENING)?;
        self.mode = self.get(MODE)? & (SENDING | LISTENING);
        self.started = crate::now();
        self.sent = self.started;
        Ok(())
    }

    /// Send a frame, or lose it, as a network might.
    pub fn send(&mut self, frame: &[u8]) {
        let now = crate::now();
        match crate::card_send(self.writ, frame, false) {
            Ok(true) => self.sent = now,
            Ok(false) if now - self.sent > PATIENCE => {
                let _ = self.start();
            }
            _ => {}
        }
    }

    /// Take the next frame that came in. Returns its length, or a few bytes
    /// more.
    pub fn receive(&mut self, room: &mut [u8; MAX_FRAME]) -> Option<usize> {
        if let Ok(length @ 1..) = crate::card_receive(self.writ, room) {
            return Some(length);
        }
        // One that never looks well still works most of the time.
        if !self.is_well() && crate::now() - self.started > TICKS_PER_SECOND {
            let _ = self.start();
        }
        None
    }

    fn is_well(&self) -> bool {
        self.get(STATUS).is_ok_and(|s| s & BUS_ERROR == 0)
            && self
                .get(MODE)
                .is_ok_and(|m| m & (SENDING | LISTENING) == self.mode)
    }

    fn get(&self, register: u64) -> Result<u32, Stuck> {
        crate::card_get(self.writ, register).map_err(|_| Stuck)
    }

    fn set(&self, register: u64, value: u32) -> Result<(), Stuck> {
        crate::card_set(self.writ, register, value).map_err(|_| Stuck)
    }
}
