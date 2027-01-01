//! The boot banner on the VGA text screen: the Rook crest beside the ROOK
//! wordmark, then the motto and the boot report.

#![forbid(unsafe_code)]

use crate::arch::vga;
// The golds take over three of the 16 text colors. A cell's background can
// only be one of the first eight, and the crest needs its gold there too.
use abi::console::{
    DARK_GRAY, GOLD, GOLD_DARK, GOLD_DEEP, LIGHT_GRAY, LIGHT_GREEN, LIGHT_RED, WHITE,
};
use core::fmt::{self, Write};

/// The Rook crest, three rooks standing watch around one point, as VGA
/// glyphs: which character goes in each cell, then the glyphs to load.
/// Drawn from assets/rook-crest.png by tools/crest_art.py, which describes
/// the format.
const CREST: &[u8] = include_bytes!("../assets/crest.bin");
const CREST_COLS: usize = 22;
const CREST_ROWS: usize = 11;
/// The wordmark, in block and box-drawing characters.
const WORDMARK: &str = include_str!("../assets/wordmark.txt");
const BAR: &str = "·  ·░░▒▒▓▓████████████████████████████████████████▓▓▒▒░░·  ·";
const MOTTO: &str = "Nisi Dominus custodierit civitatem, frustra vigilat qui custodit eam";
const CREDIT: &str = "░▒▓  Designed by Ryan Raikes  ▓▒░";

const CREST_ROW: usize = 1;
const CREST_COL: usize = 9;
const WORDMARK_ROW: usize = 2;
const WORDMARK_COL: usize = 37;
const CREDIT_ROW: usize = 10;
const BAR_ROW: usize = 13;
const MOTTO_ROW: usize = 15;
const STATUS_ROW: usize = 17;
const REPORT_ROW: usize = 19;
const REPORT_COL: usize = 4;
const VALUE_COL: usize = REPORT_COL + 10;

/// The first row below the header, where the console starts.
pub const BELOW_HEADER: usize = 17;

/// The crest's gold, with two darker shades of it.
const GOLD_RGB: u32 = 0xF2_C2_30;
const GOLD_DARK_RGB: u32 = 0xA8_84_24;
const GOLD_DEEP_RGB: u32 = 0x4A_3A_12;

/// The wordmark darkens row by row, ending in shadow and a deep-gold
/// reflection.
const WORDMARK_COLORS: [u8; 7] = [
    WHITE, WHITE, LIGHT_GRAY, LIGHT_GRAY, DARK_GRAY, DARK_GRAY, GOLD_DEEP,
];

pub struct Summary {
    pub usable_mib: u64,
    pub free_mib: u64,
    pub stack_guards: usize,
    pub ticks_per_second: u64,
    /// The ring-0/ring-3 walls (SMEP, SMAP, UMIP) all went up.
    pub walls: bool,
    pub nx: bool,
    pub check_ok: bool,
}

/// The VGA font is code page 437; map the characters the banner uses.
fn cp437(c: char) -> u8 {
    match c {
        ' '..='~' => c as u8,
        '█' => 0xDB,
        '▀' => 0xDF,
        '▄' => 0xDC,
        '▓' => 0xB2,
        '▒' => 0xB1,
        '░' => 0xB0,
        '·' => 0xFA,
        '═' => 0xCD,
        '║' => 0xBA,
        '╔' => 0xC9,
        '╗' => 0xBB,
        '╚' => 0xC8,
        '╝' => 0xBC,
        _ => b'?',
    }
}

/// Shades fade: solid is brightest, the lightest shade darkest.
fn shade_color(c: char) -> u8 {
    match c {
        '█' => GOLD,
        '▓' => GOLD_DARK,
        '▒' | '░' | '·' => GOLD_DEEP,
        _ => LIGHT_GRAY,
    }
}

/// Load the crest's glyphs and draw it. If the display won't take glyphs,
/// its place stays empty: better no crest than a scrambled one.
fn draw_crest() {
    let Some((cells, glyphs)) = CREST.split_at_checked(CREST_COLS * CREST_ROWS * 2) else {
        return;
    };
    vga::narrow_cells();
    if !vga::load_glyphs(glyphs) {
        kprintln!("[keep] banner: the display did not take the crest's glyphs; leaving it out");
        return;
    }
    for (i, cell) in cells.chunks_exact(2).enumerate() {
        let (row, col) = (i / CREST_COLS, i % CREST_COLS);
        let attr = if cell[1] == 0 { GOLD } else { GOLD << 4 };
        vga::put(CREST_ROW + row, CREST_COL + col, cell[0], attr);
    }
}

/// Draw block art one line per row, each row in its own color.
fn draw_shaded(art: &str, row: usize, col: usize, colors: &[u8]) {
    for (i, line) in art.lines().enumerate() {
        let color = colors.get(i).copied().unwrap_or(DARK_GRAY);
        text(row.saturating_add(i), col, line, |_| color);
    }
}

/// Draw text, coloring each character; returns the column after it.
fn text(row: usize, col: usize, s: &str, color: impl Fn(char) -> u8) -> usize {
    let mut col = col;
    for c in s.chars() {
        vga::put(row, col, cp437(c), color(c));
        col = col.saturating_add(1);
    }
    col
}

fn centered(row: usize, s: &str, color: impl Fn(char) -> u8) {
    let col = vga::WIDTH.saturating_sub(s.chars().count()) / 2;
    text(row, col, s, color);
}

/// A line of text built with `write!`, at most one screen row long.
struct Line {
    chars: [char; vga::WIDTH],
    len: usize,
}

impl Line {
    fn new() -> Line {
        Line {
            chars: [' '; vga::WIDTH],
            len: 0,
        }
    }

    fn draw(&self, row: usize, col: usize, attr: u8) -> usize {
        let mut col = col;
        for &c in self.chars.iter().take(self.len) {
            vga::put(row, col, cp437(c), attr);
            col = col.saturating_add(1);
        }
        col
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if let Some(slot) = self.chars.get_mut(self.len) {
                *slot = c;
                self.len = self.len.saturating_add(1);
            }
        }
        Ok(())
    }
}

fn report_line(row: usize, label: &str, value: &str, color: u8) {
    text(row, REPORT_COL, label, |_| DARK_GRAY);
    text(row, VALUE_COL, value, |_| color);
}

/// Blank a report row's value.
fn clear_value(row: usize) {
    for col in VALUE_COL..vga::WIDTH {
        vga::put(row, col, b' ', LIGHT_GRAY);
    }
}

/// The last two report rows: the self-checks, and Rufus's verdict.
/// `ring3` is the ring-3 test program's result, None until it has run.
pub fn draw_checks(breakpoint_ok: bool, ring3: Option<bool>) {
    let (check, watch) = (REPORT_ROW + 4, REPORT_ROW + 5);
    clear_value(check);
    clear_value(watch);
    text(check, REPORT_COL, "check", |_| DARK_GRAY);
    let col = match breakpoint_ok {
        true => text(check, VALUE_COL, "breakpoint trap handled", |_| LIGHT_GRAY),
        false => text(check, VALUE_COL, "breakpoint trap FAILED", |_| WHITE),
    };
    let col = text(check, col, " · ", |_| LIGHT_GRAY);
    match ring3 {
        None => text(check, col, "ring 3 starting", |_| DARK_GRAY),
        Some(true) => text(check, col, "ring 3 + IPC", |_| LIGHT_GRAY),
        Some(false) => text(check, col, "ring 3 FAILED", |_| WHITE),
    };
    let (verdict, color) = match (breakpoint_ok, ring3) {
        (false, _) | (_, Some(false)) => ("Rufus raised the alarm", LIGHT_RED),
        (true, None) => ("Rufus is keeping watch", DARK_GRAY),
        (true, Some(true)) => ("Rufus reports all quiet", GOLD),
    };
    report_line(watch, "watch", verdict, color);
}

/// Clear the screen and draw the top of it: the crest, the wordmark and the
/// motto.
pub fn draw_header() {
    vga::clear(LIGHT_GRAY);
    vga::hide_cursor();
    vga::set_color(GOLD, GOLD_RGB);
    vga::set_color(GOLD_DARK, GOLD_DARK_RGB);
    vga::set_color(GOLD_DEEP, GOLD_DEEP_RGB);

    draw_crest();
    draw_shaded(WORDMARK, WORDMARK_ROW, WORDMARK_COL, &WORDMARK_COLORS);
    text(CREDIT_ROW, WORDMARK_COL, CREDIT, |c| match c {
        '░' | '▒' | '▓' => GOLD_DARK,
        _ => LIGHT_GRAY,
    });
    centered(BAR_ROW, BAR, shade_color);
    centered(MOTTO_ROW, MOTTO, |_| GOLD_DARK);
}

/// The whole boot screen: the header and the boot report.
pub fn draw(summary: &Summary) {
    draw_header();

    // "Keep v0.1.0 · x86-64 · 127 MiB · Drawbridge raised"
    let mut status = Line::new();
    let _ = write!(
        status,
        "Keep v{} · x86-64 · {} MiB · ",
        crate::VERSION,
        summary.usable_mib
    );
    let col = status.draw(STATUS_ROW, REPORT_COL, DARK_GRAY);
    text(STATUS_ROW, col, "Drawbridge raised", |_| LIGHT_GREEN);

    let mut cpu = Line::new();
    let _ = write!(
        cpu,
        "x86-64 · no-execute {} · ring 0/3 walls {}",
        if summary.nx { "on" } else { "OFF" },
        if summary.walls { "up" } else { "OFF" }
    );
    text(REPORT_ROW, REPORT_COL, "cpu", |_| DARK_GRAY);
    cpu.draw(REPORT_ROW, VALUE_COL, LIGHT_GRAY);

    let mut memory = Line::new();
    let _ = write!(
        memory,
        "{} MiB usable · {} MiB free after boot",
        summary.usable_mib, summary.free_mib
    );
    text(REPORT_ROW + 1, REPORT_COL, "memory", |_| DARK_GRAY);
    memory.draw(REPORT_ROW + 1, VALUE_COL, LIGHT_GRAY);

    let mut paging = Line::new();
    let _ = write!(
        paging,
        "W^X kernel · null unmapped · {} stack guards",
        summary.stack_guards
    );
    text(REPORT_ROW + 2, REPORT_COL, "paging", |_| DARK_GRAY);
    paging.draw(REPORT_ROW + 2, VALUE_COL, LIGHT_GRAY);

    let mut traps = Line::new();
    let _ = write!(
        traps,
        "32 exception gates · {} Hz APIC timer",
        summary.ticks_per_second
    );
    text(REPORT_ROW + 3, REPORT_COL, "traps", |_| DARK_GRAY);
    traps.draw(REPORT_ROW + 3, VALUE_COL, LIGHT_GRAY);

    draw_checks(summary.check_ok, None);
}
