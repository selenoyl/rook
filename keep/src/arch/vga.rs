//! The VGA text screen: 80x25 cells of a code page 437 character and a
//! color attribute, at physical address 0xB8000.

use super::paging::phys_to_virt;
use super::port::{inb, outb};
use super::sync::Exclusive;

pub const WIDTH: usize = 80;
pub const HEIGHT: usize = 25;
/// Physical address of the text buffer.
pub const BUFFER_PHYS: u64 = 0xB8000;

/// Physical address of the font, while `load_glyphs` has it switched in.
const FONT_PHYS: u64 = 0xA0000;
/// The font holds 32 bytes for each character, of which 16 are used.
const GLYPH_STRIDE: usize = 32;
pub const GLYPH_ROWS: usize = 16;

/// The text console's color until it is told another: white on black.
const TEXT_ATTR: u8 = 0x0f;

/// Where the next console character goes, and its color.
struct Cursor {
    row: usize,
    col: usize,
    attr: u8,
}

static CURSOR: Exclusive<Cursor> = Exclusive::new(Cursor {
    row: 0,
    col: 0,
    attr: TEXT_ATTR,
});

/// Start the text console at the left of `row`, leaving what is above it
/// on screen, with a blinking cursor.
pub fn start_console(row: usize) {
    CURSOR.with(|c| {
        c.row = row.min(HEIGHT - 1);
        c.col = 0;
        c.attr = TEXT_ATTR;
        show_cursor(c.row, c.col);
    });
}

/// Read one text cell (character and attribute together).
fn get(row: usize, col: usize) -> u16 {
    let cell = (phys_to_virt(BUFFER_PHYS) as *const u16).wrapping_add(row * WIDTH + col);
    // SAFETY: callers pass row < HEIGHT and col < WIDTH, so `cell` is inside
    // the text buffer, mapped through the physical-memory window. Volatile,
    // because it is device memory.
    unsafe { cell.read_volatile() }
}

/// Write bytes to the text console at the cursor, advancing it: `\n` ends a
/// line, `\r` returns to column 0, backspace (0x08) erases one cell,
/// form-feed (0x0c) clears the screen, and 0x10 to 0x1f pick one of the 16
/// colors for what follows. The screen scrolls when the cursor runs off the
/// bottom. This is what the `print` system call drives.
pub fn console_write(bytes: &[u8]) {
    CURSOR.with(|c| {
        for &b in bytes {
            write_byte(c, b);
        }
        show_cursor(c.row, c.col);
    });
}

fn write_byte(c: &mut Cursor, b: u8) {
    match b {
        b'\n' => newline(c),
        b'\r' => c.col = 0,
        0x0c => {
            clear(TEXT_ATTR);
            c.row = 0;
            c.col = 0;
            c.attr = TEXT_ATTR;
        }
        0x08 => {
            if c.col > 0 {
                c.col -= 1;
            } else if c.row > 0 {
                // The line wrapped here: step back to the row above.
                c.row -= 1;
                c.col = WIDTH - 1;
            }
            put(c.row, c.col, b' ', c.attr);
        }
        0x10..=0x1f => c.attr = b & 0x0f,
        0x20..=0x7e => {
            put(c.row, c.col, b, c.attr);
            c.col += 1;
            if c.col >= WIDTH {
                newline(c);
            }
        }
        _ => {}
    }
}

fn newline(c: &mut Cursor) {
    c.col = 0;
    if c.row + 1 >= HEIGHT {
        scroll();
    } else {
        c.row += 1;
    }
}

/// Move every row up one, clearing the bottom row: the console has reached
/// the foot of the screen.
fn scroll() {
    for row in 1..HEIGHT {
        for col in 0..WIDTH {
            let cell = get(row, col);
            put(row - 1, col, cell as u8, (cell >> 8) as u8);
        }
    }
    for col in 0..WIDTH {
        put(HEIGHT - 1, col, b' ', TEXT_ATTR);
    }
}

/// Put one character on screen. Positions off screen are ignored.
pub fn put(row: usize, col: usize, ch: u8, attr: u8) {
    if row >= HEIGHT || col >= WIDTH {
        return;
    }
    let cell = (phys_to_virt(BUFFER_PHYS) as *mut u16).wrapping_add(row * WIDTH + col);
    // SAFETY: row and col are checked above, so `cell` is inside the text
    // buffer, which is mapped at phys_to_virt(BUFFER_PHYS): by the boot
    // identity map, then by the physical-memory window. Volatile, because
    // the buffer is device memory.
    unsafe { cell.write_volatile(u16::from(attr) << 8 | u16::from(ch)) };
}

/// Fill the screen with blanks in one color.
pub fn clear(attr: u8) {
    for row in 0..HEIGHT {
        for col in 0..WIDTH {
            put(row, col, b' ', attr);
        }
    }
}

/// Set one of the 16 text colors to an exact 24-bit RGB value.
pub fn set_color(color: u8, rgb: u32) {
    // In text mode the attribute controller maps the 16 text colors to
    // these entries of the DAC, the VGA's color table.
    const DAC_ENTRY: [u8; 16] = [0, 1, 2, 3, 4, 5, 20, 7, 56, 57, 58, 59, 60, 61, 62, 63];
    let Some(&entry) = DAC_ENTRY.get(usize::from(color)) else {
        return;
    };
    let channel = |shift: u32| (rgb >> shift) as u8 >> 2; // the DAC takes 6 bits
    // SAFETY: 0x3C8 selects a DAC entry and 0x3C9 then takes its red,
    // green and blue in turn. This changes how a color looks on screen
    // and nothing else.
    unsafe {
        outb(0x3C8, entry);
        outb(0x3C9, channel(16));
        outb(0x3C9, channel(8));
        outb(0x3C9, channel(0));
    }
}

/// Write one register of an index/data port pair, as the VGA's sequencer
/// (0x3C4), graphics (0x3CE) and CRT (0x3D4) controllers have.
fn write_register(index_port: u16, index: u8, value: u8) {
    // SAFETY: only this module calls it, and only with the VGA's own
    // register pairs, which decide how the screen is drawn and which part
    // of video memory shows at 0xA0000, and nothing else.
    unsafe {
        outb(index_port, index);
        outb(index_port + 1, value);
    }
}

const SEQUENCER: u16 = 0x3C4;
const GRAPHICS: u16 = 0x3CE;
const CRT: u16 = 0x3D4;

/// Draw cells 8 dots wide, not the text mode's usual 9, whose extra dot is
/// blank for most characters and would leave seams through the crest.
pub fn narrow_cells() {
    write_register(SEQUENCER, 0, 1); // hold the sequencer while the clock changes
    // SAFETY: 0x3CC reads the VGA's miscellaneous register and 0x3C2 writes
    // it; bits 2 and 3 pick the dot clock, and 0 is the 25 MHz one that 8-dot
    // cells need. Reading 0x3DA readies 0x3C0 for an index: entry 0x13 is the
    // sideways shift, which is 0 for 8-dot cells. Display timing only.
    unsafe {
        outb(0x3C2, inb(0x3CC) & !0x0C);
        inb(0x3DA);
        outb(0x3C0, 0x13 | 0x20);
        outb(0x3C0, 0);
    }
    write_register(SEQUENCER, 1, 0x01); // 8 dots a cell
    write_register(SEQUENCER, 0, 3);
}

/// Load glyphs into the font: 17 bytes each, a character code and then its
/// 16 rows. Returns whether they read back as written, since a virtual
/// machine's screen may not really keep its font in video memory.
pub fn load_glyphs(glyphs: &[u8]) -> bool {
    // Show plane 2, where the font is, at 0xA0000, one byte after another.
    write_register(SEQUENCER, 2, 0x04);
    write_register(SEQUENCER, 4, 0x07);
    write_register(GRAPHICS, 4, 0x02);
    write_register(GRAPHICS, 5, 0x00);
    write_register(GRAPHICS, 6, 0x04);
    let font = phys_to_virt(FONT_PHYS) as *mut u8;
    let rows = || {
        glyphs.chunks_exact(1 + GLYPH_ROWS).flat_map(|glyph| {
            let start = usize::from(glyph[0]) * GLYPH_STRIDE;
            glyph[1..]
                .iter()
                .enumerate()
                .map(move |(i, &b)| (start + i, b))
        })
    };
    for (at, bits) in rows() {
        // SAFETY: `at` is below 256 * GLYPH_STRIDE = 8 KiB, inside the 64 KiB
        // of video memory now showing at FONT_PHYS, which is mapped through
        // the physical-memory window. Volatile, because it is device memory.
        unsafe { font.wrapping_add(at).write_volatile(bits) };
    }
    let kept = rows().all(|(at, bits)| {
        // SAFETY: as for the write above.
        unsafe { font.wrapping_add(at).read_volatile() == bits }
    });
    // Back to text: planes 0 and 1, interleaved, at 0xB8000.
    write_register(SEQUENCER, 2, 0x03);
    write_register(SEQUENCER, 4, 0x03);
    write_register(GRAPHICS, 4, 0x00);
    write_register(GRAPHICS, 5, 0x10);
    write_register(GRAPHICS, 6, 0x0E);
    kept
}

/// Show the blinking hardware cursor at a cell.
fn show_cursor(row: usize, col: usize) {
    let at = (row * WIDTH + col) as u16;
    write_register(CRT, 0x0A, 14); // an underline: rows 14 and 15 of the cell
    write_register(CRT, 0x0B, 15);
    write_register(CRT, 0x0E, (at >> 8) as u8);
    write_register(CRT, 0x0F, at as u8);
}

/// Hide the blinking hardware cursor.
pub fn hide_cursor() {
    write_register(CRT, 0x0A, 0x20);
}
