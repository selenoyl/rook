//! The screen: a grid of characters, drawn either in a graphics mode, with
//! smooth letters and the Keep's art, or in VGA text mode where there is no
//! graphics mode to be had.
//!
//! In a graphics mode everything is drawn into a picture in the Keep's own
//! memory first, and the rows that changed are then copied to the display.

#![forbid(unsafe_code)]

use crate::arch::display::{self, HEIGHT, WIDTH};
use crate::arch::sync::Exclusive;
use crate::arch::vga;
use crate::banner;
use crate::bootinfo::Framebuffer;
use abi::console;
use core::ops::Range;

/// The art and the letters, made by tools/screen_art.py, which describes
/// both formats.
const HERO: &[u8] = include_bytes!("../assets/hero.bin");
/// Which piece of the art is the line under the name, and which is the same
/// with light on it: the last one.
const RULE: usize = 2;
const LIGHT: usize = 4;
const FONT: &[u8] = include_bytes!("../assets/font.bin");
/// A letter's cell, in pixels.
const CELL_W: usize = 10;
const CELL_H: usize = 20;

/// The grid in a graphics mode, and the margins around it, in pixels.
const COLS: usize = 98;
const ROWS: usize = 37;
const LEFT: usize = 22;
const TOP: usize = 14;

/// The 16 colors: the crest's near-black field and golds, warm grays, and a
/// few to signal with. `abi::console` names them.
const PALETTE: [u32; 16] = [
    0x15_17_1B, 0x5A_48_1A, 0xB8_92_2E, 0xF2_C2_30, 0xA0_45_3E, 0x8A_6F_9E, 0x8A_6E_26, 0xC9_C5_BA,
    0x80_7D_75, 0x7A_9E_C9, 0x7F_C9_8B, 0x7F_C4_C4, 0xE8_6F_62, 0xC9_9A_DE, 0xF0_D9_80, 0xF4_EF_E3,
];

/// A character in code page 437, and its colors: background in the high
/// four bits, foreground in the low four.
#[derive(Clone, Copy)]
struct Cell {
    ch: u8,
    attr: u8,
}

const BLANK: Cell = Cell { ch: b' ', attr: 0 };

pub struct Screen {
    /// The graphics mode, or None for VGA text.
    graphics: Option<Framebuffer>,
    cells: [[Cell; COLS]; ROWS],
    /// Where the console writes next, and its color.
    row: usize,
    col: usize,
    attr: u8,
    /// Whether a program has the screen, for its console. Until then it is
    /// the Keep's own.
    console: bool,
    /// The task that had the art of the loading screen put there again, and
    /// writes below it.
    crest: Option<usize>,
    /// The rows of the picture that the display hasn't been sent.
    stale: Range<usize>,
}

static SCREEN: Exclusive<Screen> = Exclusive::new(Screen {
    graphics: None,
    cells: [[BLANK; COLS]; ROWS],
    row: 0,
    col: 0,
    attr: console::WHITE,
    console: false,
    crest: None,
    stale: 0..0,
});

/// What the graphics screen shows, a 0xRRGGBB for each pixel.
static PICTURE: Exclusive<[u32; WIDTH * HEIGHT]> = Exclusive::new([0; WIDTH * HEIGHT]);

/// Take over the screen: in the graphics mode `graphics` describes, whose
/// memory must be mapped, or in VGA text mode.
pub fn init(graphics: Option<Framebuffer>) {
    SCREEN.with(|s| s.graphics = graphics);
    if graphics.is_none() {
        for (color, &rgb) in (0..).zip(&PALETTE) {
            vga::set_color(color, rgb);
        }
        vga::hide_cursor();
    }
    draw(|pen| pen.clear());
}

/// Draw on the screen; what `f` changed is shown once it is done.
pub fn draw(f: impl FnOnce(&mut Pen)) {
    SCREEN.with(|screen| {
        PICTURE.with(|picture| {
            let mut pen = Pen { screen, picture };
            f(&mut pen);
            pen.show();
        })
    });
}

/// Write a task's bytes to the text console at the cursor, as `abi::console`
/// says. That first clears away the loading screen, whether the Keep put it
/// there or another task did. Returns how many columns and rows the screen
/// has. This is what the `print` system call drives.
pub fn console_write(task: usize, bytes: &[u8]) -> (usize, usize) {
    let mut size = (0, 0);
    draw(|pen| {
        if !pen.screen.console || pen.screen.crest.is_some_and(|by| by != task) {
            pen.type_byte(task, console::CLEAR);
            pen.screen.console = true;
        }
        pen.cursor(false);
        for &b in bytes {
            pen.type_byte(task, b);
        }
        pen.cursor(true);
        size = (pen.cols(), pen.rows());
    });
    size
}

/// The screen and the picture on it, while drawing.
pub struct Pen<'a> {
    screen: &'a mut Screen,
    picture: &'a mut [u32; WIDTH * HEIGHT],
}

impl Pen<'_> {
    pub fn is_graphics(&self) -> bool {
        self.screen.graphics.is_some()
    }

    /// Whether a program has the screen now.
    pub fn is_console(&self) -> bool {
        self.screen.console
    }

    pub fn cols(&self) -> usize {
        if self.is_graphics() { COLS } else { vga::WIDTH }
    }

    pub fn rows(&self) -> usize {
        if self.is_graphics() {
            ROWS
        } else {
            vga::HEIGHT
        }
    }

    /// Blank the whole screen.
    pub fn clear(&mut self) {
        self.picture.fill(PALETTE[0]);
        self.screen.stale = 0..HEIGHT;
        self.screen.cells = [[BLANK; COLS]; ROWS];
        if !self.is_graphics() {
            self.redraw_text();
        }
    }

    /// Put one character on screen. Positions off screen are ignored.
    pub fn put(&mut self, row: usize, col: usize, ch: u8, attr: u8) {
        if row >= self.rows() || col >= self.cols() {
            return;
        }
        self.screen.cells[row][col] = Cell { ch, attr };
        if self.is_graphics() {
            self.draw_letter(row, col);
        } else {
            vga::put(row, col, ch, attr);
        }
    }

    fn redraw_text(&self) {
        for (row, cells) in self.screen.cells.iter().take(vga::HEIGHT).enumerate() {
            for (col, cell) in cells.iter().take(vga::WIDTH).enumerate() {
                vga::put(row, col, cell.ch, cell.attr);
            }
        }
    }

    /// Draw the cell at `row` and `col` into the picture.
    fn draw_letter(&mut self, row: usize, col: usize) {
        let Cell { ch, attr } = self.screen.cells[row][col];
        let front = PALETTE[usize::from(attr & 0xF)];
        let back = PALETTE[usize::from(attr >> 4)];
        // The font has printable ASCII, then the middle dot.
        let glyph = match ch {
            0x20..=0x7E => usize::from(ch - 0x20),
            0xFA => 0x7F - 0x20,
            _ => 0,
        };
        let (x, y) = (LEFT + col * CELL_W, TOP + row * CELL_H);
        let masks = FONT.chunks_exact(CELL_W).skip(glyph * CELL_H);
        for (line, mask) in masks.take(CELL_H).enumerate() {
            let start = (y + line) * WIDTH + x;
            for (pixel, &cover) in self.picture[start..start + CELL_W].iter_mut().zip(mask) {
                *pixel = blend(back, front, cover);
            }
        }
        self.touch(y..y + CELL_H);
    }

    /// Note that these rows of the picture changed.
    fn touch(&mut self, rows: Range<usize>) {
        let stale = &mut self.screen.stale;
        *stale = if stale.start >= stale.end {
            rows
        } else {
            stale.start.min(rows.start)..stale.end.max(rows.end)
        };
    }

    /// Send the display what changed.
    fn show(&mut self) {
        let rows = core::mem::take(&mut self.screen.stale);
        if let Some(graphics) = &self.screen.graphics {
            display::show(graphics, self.picture, rows);
        }
    }

    /// Draw the art, `down` pixels lower than it was made: the crest, the
    /// name, the line under it and the motto. Only for a graphics mode.
    pub fn hero(&mut self, down: usize) {
        for piece in pieces().take(LIGHT) {
            self.stencil(&piece, down, |_| true);
        }
    }

    /// Draw the line under the name again, with light on it from the middle
    /// out: `lit` of `all` the way.
    pub fn light(&mut self, down: usize, lit: usize, all: usize) {
        if let Some(rule) = pieces().nth(RULE) {
            self.stencil(&rule, down, |_| true);
        }
        if let Some(light) = pieces().nth(LIGHT) {
            let middle = light.width / 2;
            let reach = middle * lit / all;
            self.stencil(&light, down, |x| x.abs_diff(middle) < reach);
        }
    }

    /// Paint the columns of a piece of the art that `shown` picks on the
    /// bare field, `down` pixels lower than it was made.
    fn stencil(&mut self, piece: &Piece, down: usize, shown: impl Fn(usize) -> bool) {
        let top = piece.y + down;
        let mut at = 0;
        let mut bytes = piece.mask.iter();
        while let Some(&cover) = bytes.next() {
            let run = match cover {
                0 | 255 => bytes.next().map_or(0, |&n| usize::from(n)),
                _ => 1,
            };
            for i in at..at + run {
                let (row, col) = (i / piece.width, i % piece.width);
                let place = (top + row) * WIDTH + piece.x + col;
                if let Some(pixel) = self.picture.get_mut(place)
                    && shown(col)
                {
                    *pixel = blend(PALETTE[0], piece.color, cover);
                }
            }
            at += run;
        }
        self.touch(top..top + piece.height);
    }

    fn type_byte(&mut self, task: usize, b: u8) {
        match b {
            b'\n' => self.newline(),
            b'\r' => self.screen.col = 0,
            console::CLEAR => {
                self.clear();
                self.screen.row = 0;
                self.screen.col = 0;
                self.screen.attr = console::WHITE;
                self.screen.crest = None;
            }
            console::CREST => {
                self.screen.row = banner::draw_crest(self);
                self.screen.col = 0;
                self.screen.crest = Some(task);
            }
            console::BACKSPACE => {
                if self.screen.col > 0 {
                    self.screen.col -= 1;
                } else if self.screen.row > 0 {
                    // The line wrapped here: step back to the row above.
                    self.screen.row -= 1;
                    self.screen.col = self.cols() - 1;
                }
                self.put(self.screen.row, self.screen.col, b' ', self.screen.attr);
            }
            console::COLOR..=0x1F => self.screen.attr = b - console::COLOR,
            0x20..=0x7E => {
                self.put(self.screen.row, self.screen.col, b, self.screen.attr);
                self.screen.col += 1;
                if self.screen.col >= self.cols() {
                    self.newline();
                }
            }
            _ => {}
        }
    }

    fn newline(&mut self) {
        self.screen.col = 0;
        if self.screen.row + 1 < self.rows() {
            self.screen.row += 1;
            return;
        }
        // The foot of the screen: move everything up a row.
        let last = self.rows() - 1;
        self.screen.cells[..=last].rotate_left(1);
        self.screen.cells[last] = [BLANK; COLS];
        if self.is_graphics() {
            let end = TOP + ROWS * CELL_H;
            self.picture
                .copy_within((TOP + CELL_H) * WIDTH..end * WIDTH, TOP * WIDTH);
            self.picture[(end - CELL_H) * WIDTH..end * WIDTH].fill(PALETTE[0]);
            self.touch(0..HEIGHT);
        } else {
            self.redraw_text();
        }
    }

    /// Show or hide the cursor, a line under the cell the console writes to
    /// next.
    fn cursor(&mut self, on: bool) {
        let (row, col) = (self.screen.row, self.screen.col);
        if !self.screen.console {
            return;
        }
        if !self.is_graphics() {
            vga::show_cursor(row, col);
            return;
        }
        self.draw_letter(row, col);
        if on {
            for line in CELL_H - 2..CELL_H {
                let start = (TOP + row * CELL_H + line) * WIDTH + LEFT + col * CELL_W;
                self.picture[start..start + CELL_W].fill(PALETTE[usize::from(console::GOLD)]);
            }
        }
    }
}

/// A piece of the art: a mask, and what color goes through it where.
struct Piece {
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    color: u32,
    mask: &'static [u8],
}

/// The pieces of the art, from the top down.
fn pieces() -> impl Iterator<Item = Piece> {
    let mut rest = HERO;
    core::iter::from_fn(move || {
        let (header, after) = rest.split_first_chunk::<16>()?;
        let word = |at: usize| usize::from(u16::from_le_bytes([header[at], header[at + 1]]));
        let length = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let (mask, next) = after.split_at_checked(length as usize)?;
        rest = next;
        Some(Piece {
            x: word(0),
            y: word(2),
            width: word(4),
            height: word(6),
            color: u32::from_be_bytes([0, header[8], header[9], header[10]]),
            mask,
        })
    })
}

/// `front` over `back`, covering it by `cover` out of 255.
fn blend(back: u32, front: u32, cover: u8) -> u32 {
    let cover = u32::from(cover);
    let channel = |shift: u32| {
        let (b, f) = (back >> shift & 0xFF, front >> shift & 0xFF);
        ((b * (255 - cover) + f * cover + 127) / 255) << shift
    };
    channel(16) | channel(8) | channel(0)
}
