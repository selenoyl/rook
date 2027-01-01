//! The screen, for the one task that holds a Console Writ.

use crate::{Refused, abi};
use abi::{call, console};
use core::fmt::{self, Write};

/// The text console, reached through the Console Writ at a handle.
#[derive(Clone, Copy)]
pub struct Console {
    writ: u64,
}

impl Console {
    pub const fn new(writ: u64) -> Console {
        Console { writ }
    }

    /// Write bytes to the screen; `abi::console` says what the control
    /// bytes do. Sent in as many calls as it takes.
    pub fn bytes(self, bytes: &[u8]) -> Result<(), Refused> {
        for part in bytes.chunks(abi::MAX_PRINT as usize) {
            crate::call(
                call::PRINT,
                [self.writ, part.as_ptr() as u64, part.len() as u64],
            )?;
        }
        Ok(())
    }

    /// How many columns and rows of characters the screen has.
    pub fn size(self) -> (usize, usize) {
        let size = crate::call(call::PRINT, [self.writ]).unwrap_or(0);
        ((size >> 32) as usize, size as u32 as usize)
    }

    /// Write text in `color`, one of the colors in `abi::console`.
    pub fn colored(self, color: u8, text: &str) {
        self.color(color);
        self.print(text);
    }

    /// Draw what follows in `color`.
    pub fn color(self, color: u8) {
        let _ = self.bytes(&[console::COLOR + (color & 0x0f)]);
    }

    pub fn print(self, text: &str) {
        let _ = self.bytes(text.as_bytes());
    }

    pub fn clear(self) {
        let _ = self.bytes(&[console::CLEAR]);
    }

    /// Erase the last `count` characters.
    pub fn erase(self, count: usize) {
        for _ in 0..count {
            let _ = self.bytes(&[console::BACKSPACE]);
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.bytes(s.as_bytes()).map_err(|_| fmt::Error)
    }
}
