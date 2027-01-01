//! A small ATA (IDE) disk driver, in ring 3.
//!
//! It reaches the controller only through an I/O Writ for the primary bus's
//! ports. It is as simple as a disk driver gets: the first drive on the
//! bus, 28-bit addresses, one block at a time, and the CPU moves every word.
//! Nothing interrupts it; it looks at the drive's status until it is ready,
//! and gives up on one that takes too long.

use crate::TICKS_PER_SECOND;
use vault::{BLOCK, BlockDevice, Error};

// The bus's registers.
const DATA: u16 = 0x1F0;
/// How many blocks, and the low, middle and high byte of the first one's
/// number. Its top four bits go into `DRIVE`.
const ADDRESS: [u16; 4] = [0x1F2, 0x1F3, 0x1F4, 0x1F5];
const DRIVE: u16 = 0x1F6;
/// Read for the status, written with a command.
const STATUS: u16 = 0x1F7;

const READ: u8 = 0x20;
const WRITE: u8 = 0x30;
const FLUSH_CACHE: u8 = 0xE7;
const IDENTIFY: u8 = 0xEC;

const BUSY: u8 = 0x80;
const FAULT: u8 = 0x20;
const HAS_DATA: u8 = 0x08;
const FAILED: u8 = 0x01;

/// What the status reads as when there is no bus at all.
const NO_BUS: u8 = 0xFF;
/// The most blocks 28 bits can address.
const MAX_BLOCKS: u32 = 1 << 28;

/// How long a drive may take over a block, as it may have to spin up, and
/// over writing out all it holds in its cache.
const PATIENCE: u64 = 10 * TICKS_PER_SECOND;
const FLUSH_PATIENCE: u64 = 30 * TICKS_PER_SECOND;

/// The first drive on the primary bus.
pub struct Ata {
    writ: u64,
    blocks: u32,
    /// Whether it has a cache to flush.
    caches: bool,
}

impl Ata {
    /// Look for a drive, through the I/O Writ at `writ`. None if there is
    /// none, or if it isn't a hard disk.
    pub fn open(writ: u64) -> Option<Ata> {
        let mut drive = Ata {
            writ,
            blocks: 0,
            caches: false,
        };
        if drive.status().ok()? == NO_BUS {
            return None;
        }
        drive.command(0xA0, [0; 4], IDENTIFY).ok()?;
        if drive.status().ok()? == 0 {
            return None;
        }
        drive.wait_for_data().ok()?;
        let mut answer = [0; BLOCK];
        crate::io_read(writ, DATA, &mut answer).ok()?;
        let word = |i: usize| u16::from_le_bytes([answer[2 * i], answer[2 * i + 1]]);
        let blocks = u32::from(word(60)) | u32::from(word(61)) << 16;
        drive.blocks = blocks.min(MAX_BLOCKS);
        // Bits 14 and 15 say that the rest of the word means something.
        drive.caches = word(83) >> 14 == 0b01 && word(83) & 1 << 12 != 0;
        Some(drive)
    }

    fn status(&self) -> Result<u8, Error> {
        crate::io_in(self.writ, STATUS).map_err(|_| Error::Device)
    }

    fn set(&self, register: u16, value: u8) -> Result<(), Error> {
        crate::io_out(self.writ, register, value).map_err(|_| Error::Device)
    }

    /// Give the drive a command, with what goes into `DRIVE` and `ADDRESS`.
    fn command(&self, drive: u8, registers: [u8; 4], command: u8) -> Result<(), Error> {
        self.set(DRIVE, drive)?;
        for (register, value) in ADDRESS.into_iter().zip(registers) {
            self.set(register, value)?;
        }
        self.set(STATUS, command)?;
        // Its status means nothing for the next 400 ns. Each look at it
        // takes at least 100.
        for _ in 0..4 {
            self.status()?;
        }
        Ok(())
    }

    /// Give the drive a command about block `at`.
    fn block_command(&self, at: u64, command: u8) -> Result<(), Error> {
        let at = u32::try_from(at).ok().filter(|&at| at < self.blocks);
        let [low, mid, high, top] = at.ok_or(Error::Device)?.to_le_bytes();
        self.wait(PATIENCE)?;
        self.command(0xE0 | top, [1, low, mid, high], command)
    }

    /// Wait until the drive is no longer busy, and return its status.
    fn wait(&self, patience: u64) -> Result<u8, Error> {
        let start = crate::now();
        loop {
            let status = self.status()?;
            if status & BUSY == 0 {
                return Ok(status);
            }
            match crate::now().saturating_sub(start) {
                // Most often it takes no time at all.
                0 => {}
                waited if waited < patience => {
                    let _ = crate::sleep(1);
                }
                _ => return Err(Error::Device),
            }
        }
    }

    /// Wait for the drive to be done, and see whether it did it.
    fn finish(&self, patience: u64) -> Result<u8, Error> {
        let status = self.wait(patience)?;
        if status & (FAILED | FAULT) != 0 {
            return Err(Error::Device);
        }
        Ok(status)
    }

    /// Wait until the drive has a block to give, or wants one.
    fn wait_for_data(&self) -> Result<(), Error> {
        if self.finish(PATIENCE)? & HAS_DATA == 0 {
            return Err(Error::Device);
        }
        Ok(())
    }
}

impl BlockDevice for Ata {
    fn blocks(&self) -> u64 {
        self.blocks.into()
    }

    fn read_block(&mut self, at: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        self.block_command(at, READ)?;
        self.wait_for_data()?;
        crate::io_read(self.writ, DATA, buf).map_err(|_| Error::Device)
    }

    fn write_block(&mut self, at: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        self.block_command(at, WRITE)?;
        self.wait_for_data()?;
        crate::io_write(self.writ, DATA, buf).map_err(|_| Error::Device)?;
        self.finish(PATIENCE).map(drop)
    }

    fn flush(&mut self) -> Result<(), Error> {
        if !self.caches {
            return Ok(());
        }
        self.wait(PATIENCE)?;
        self.command(0xE0, [0; 4], FLUSH_CACHE)?;
        self.finish(FLUSH_PATIENCE).map(drop)
    }
}
