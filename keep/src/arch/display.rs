//! The graphics screen: video memory the display reads its pixels from.
//!
//! GRUB turns the graphics mode on and says where its memory is. QEMU's
//! `-kernel` shortcut doesn't, so there the Keep turns on the mode of
//! QEMU's own display adapter. Anything else leaves the VGA text mode.

use super::layout::FRAMEBUFFER_VIRT;
use super::port::{inl, inw, outl, outw};
use crate::bootinfo::Framebuffer;
use core::ops::Range;

/// The size of the picture the Keep draws. A bigger screen shows it in the
/// middle, and a smaller one cuts it off.
pub const WIDTH: usize = 1024;
pub const HEIGHT: usize = 768;

/// QEMU's standard display adapter: vendor 0x1234, device 0x1111.
const QEMU_ADAPTER: u32 = 0x1111_1234;
/// The adapter's mode registers: an index port and a data port.
const MODE_INDEX: u16 = 0x1CE;
const MODE_DATA: u16 = 0x1CF;
const MODE_ID: u16 = 0;
const MODE_WIDTH: u16 = 1;
const MODE_HEIGHT: u16 = 2;
const MODE_DEPTH: u16 = 3;
const MODE_ENABLE: u16 = 4;

/// Turn on the graphics mode of QEMU's display adapter, if that is the one
/// this machine has.
pub fn qemu_adapter() -> Option<Framebuffer> {
    let slot = (0..32).find(|&slot| pci_read(slot, 0) == QEMU_ADAPTER)?;
    // Its first address register is where its memory is: a 32-bit address,
    // with flags in the low 4 bits.
    let address = u64::from(pci_read(slot, 0x10) & !0xF);
    if address == 0 || mode_read(MODE_ID) & 0xFFF0 != 0xB0C0 {
        return None;
    }
    mode_write(MODE_ENABLE, 0);
    mode_write(MODE_WIDTH, WIDTH as u16);
    mode_write(MODE_HEIGHT, HEIGHT as u16);
    mode_write(MODE_DEPTH, 32);
    mode_write(MODE_ENABLE, 0x41); // on, with all its memory in one piece
    Some(Framebuffer {
        address,
        pitch: WIDTH * 4,
        width: WIDTH,
        height: HEIGHT,
        pixel_bytes: 4,
        colors: [(16, 8), (8, 8), (0, 8)],
    })
}

/// Read a register of the device in `slot` of the first PCI bus. All ones
/// if there is none.
fn pci_read(slot: u32, register: u32) -> u32 {
    // SAFETY: 0xCF8 picks a PCI configuration register and 0xCFC reads it.
    // Reading the ID and address registers, all that is done here, has no
    // side effects.
    unsafe {
        outl(0xCF8, 1 << 31 | slot << 11 | register);
        inl(0xCFC)
    }
}

fn mode_read(register: u16) -> u16 {
    // SAFETY: called only once QEMU's adapter was found, whose mode
    // registers these ports are. Reading one has no side effects.
    unsafe {
        outw(MODE_INDEX, register);
        inw(MODE_DATA)
    }
}

fn mode_write(register: u16, value: u16) {
    // SAFETY: as for `mode_read`. Writing one changes how the adapter reads
    // its own memory for display, and nothing else.
    unsafe {
        outw(MODE_INDEX, register);
        outw(MODE_DATA, value);
    }
}

/// Copy `rows` of the picture (`WIDTH` x `HEIGHT` pixels, 0xRRGGBB) to the
/// screen.
pub fn show(screen: &Framebuffer, picture: &[u32], rows: Range<usize>) {
    let (left, top) = (
        screen.width.saturating_sub(WIDTH) / 2,
        screen.height.saturating_sub(HEIGHT) / 2,
    );
    let end = rows.end.min(HEIGHT).min(screen.height);
    let lines = picture.chunks_exact(WIDTH).enumerate();
    for (y, line) in lines.take(end).skip(rows.start) {
        let start = (top + y) * screen.pitch + left * screen.pixel_bytes;
        for (x, &rgb) in line.iter().take(screen.width).enumerate() {
            let [red, green, blue] = screen.colors;
            // Each color's top bits, as many as the mode has, in its place.
            let channel = |from: u32, (low, size)| (rgb >> from & 0xFF) >> (8 - size) << low;
            let pixel = channel(16, red) | channel(8, green) | channel(0, blue);
            let at = FRAMEBUFFER_VIRT + (start + x * screen.pixel_bytes) as u64;
            // SAFETY: the Keep mapped the whole framebuffer, `pitch` times
            // `height` bytes, at FRAMEBUFFER_VIRT before the screen was set
            // up. The row is below `height` and the pixel ends within
            // `width`, which `pitch` covers, so this stays inside. Volatile,
            // because it is device memory; no Rust object lives there. 2-
            // and 4-byte pixels are aligned, as the address and pitch are.
            unsafe {
                match screen.pixel_bytes {
                    4 => (at as *mut u32).write_volatile(pixel),
                    2 => (at as *mut u16).write_volatile(pixel as u16),
                    _ => {
                        let [a, b, c, _] = pixel.to_le_bytes();
                        (at as *mut [u8; 3]).write_volatile([a, b, c]);
                    }
                }
            }
        }
    }
}
