//! The start page: the Rook crest, the name and the motto, with the boot
//! report or the console below.

#![forbid(unsafe_code)]

use crate::arch::vga;
use crate::screen::{self, Pen};
use abi::console::{DARK_GRAY, GOLD, GOLD_DARK, LIGHT_GRAY, LIGHT_RED, WHITE};
use core::fmt::{self, Write};

/// For a display with only text mode, the crest as VGA glyphs: which
/// character goes in each cell, then the glyphs to load. Made from
/// assets/rook-crest.png by tools/screen_art.py, which describes the format.
const CREST: &[u8] = include_bytes!("../assets/crest.bin");
const CREST_COLS: usize = 22;
const CREST_ROWS: usize = 11;
const MOTTO: &str = "Nisi Dominus custodierit civitatem, frustra vigilat qui custodit eam.";

/// Where things go below the header, by row.
struct Layout {
    /// The boot report's first row, and the column it starts at.
    report: (usize, usize),
    credit: usize,
    console: usize,
}

const GRAPHICS: Layout = Layout {
    report: (24, 23),
    credit: 35,
    console: 22,
};
const TEXT: Layout = Layout {
    report: (16, 12),
    credit: 24,
    console: 16,
};

/// The width of the boot report's labels.
const LABEL: usize = 10;

fn layout(pen: &Pen) -> Layout {
    if pen.is_graphics() { GRAPHICS } else { TEXT }
}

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

/// A line of text built with `write!`, at most one screen row long.
struct Line {
    chars: [u8; 98],
    len: usize,
}

impl Line {
    fn new(args: fmt::Arguments) -> Line {
        let mut line = Line {
            chars: [b' '; 98],
            len: 0,
        };
        let _ = line.write_fmt(args);
        line
    }

    fn draw(&self, pen: &mut Pen, row: usize, col: usize, color: u8) -> usize {
        for (i, &ch) in self.chars.iter().take(self.len).enumerate() {
            pen.put(row, col + i, ch, color);
        }
        col + self.len
    }

    fn center(&self, pen: &mut Pen, row: usize, color: u8) {
        let col = pen.cols().saturating_sub(self.len) / 2;
        self.draw(pen, row, col, color);
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if let Some(slot) = self.chars.get_mut(self.len) {
                // The screen's characters are code page 437.
                *slot = match c {
                    ' '..='~' => c as u8,
                    '·' => 0xFA,
                    _ => b'?',
                };
                self.len += 1;
            }
        }
        Ok(())
    }
}

/// Draw text, returning the column after it.
fn text(pen: &mut Pen, row: usize, col: usize, s: &str, color: u8) -> usize {
    Line::new(format_args!("{s}")).draw(pen, row, col, color)
}

/// Clear the screen and draw the top of the page.
fn draw_header(pen: &mut Pen) {
    pen.clear();
    if pen.is_graphics() {
        pen.hero();
        return;
    }
    draw_text_crest(pen);
    Line::new(format_args!("R  O  O  K")).center(pen, 12, WHITE);
    Line::new(format_args!("{MOTTO}")).center(pen, 14, GOLD_DARK);
}

/// Load the crest's glyphs and draw it in text mode. If the display won't
/// take glyphs, its place stays empty: better no crest than a scrambled one.
fn draw_text_crest(pen: &mut Pen) {
    let Some((cells, glyphs)) = CREST.split_at_checked(CREST_COLS * CREST_ROWS * 2) else {
        return;
    };
    vga::narrow_cells();
    if !vga::load_glyphs(glyphs) {
        kprintln!("[keep] screen: the display did not take the crest's glyphs; leaving it out");
        return;
    }
    let left = (pen.cols() - CREST_COLS) / 2;
    for (i, cell) in cells.chunks_exact(2).enumerate() {
        let attr = if cell[1] == 0 { GOLD } else { GOLD << 4 };
        pen.put(i / CREST_COLS, left + i % CREST_COLS, cell[0], attr);
    }
}

/// The start page with the text console below it, for the shell.
pub fn start_console() {
    screen::draw(|pen| {
        draw_header(pen);
        pen.start_console(layout(pen).console);
    });
}

/// One row of the boot report, over whatever was there.
fn report(pen: &mut Pen, index: usize, label: &str, value: fmt::Arguments, color: u8) {
    let (row, col) = layout(pen).report;
    let row = row + index;
    for at in col..pen.cols() {
        pen.put(row, at, b' ', LIGHT_GRAY);
    }
    text(pen, row, col, label, DARK_GRAY);
    Line::new(value).draw(pen, row, col + LABEL, color);
}

/// The last two rows of the boot report: the self-checks, and the verdict of
/// Rufus, the watchman. `ring3` is the ring-3 test program's result, None
/// until it has run.
pub fn draw_checks(breakpoint_ok: bool, ring3: Option<bool>) {
    let trap = if breakpoint_ok { "handled" } else { "FAILED" };
    let programs = match ring3 {
        None => "starting",
        Some(true) => "+ IPC",
        Some(false) => "FAILED",
    };
    let (verdict, color) = match (breakpoint_ok, ring3) {
        (false, _) | (_, Some(false)) => ("Rufus raised the alarm", LIGHT_RED),
        (true, None) => ("Rufus is keeping watch", DARK_GRAY),
        (true, Some(true)) => ("Rufus reports all quiet", GOLD),
    };
    screen::draw(|pen| {
        let checks = format_args!("breakpoint trap {trap} · ring 3 {programs}");
        report(pen, 4, "check", checks, LIGHT_GRAY);
        report(pen, 5, "watch", format_args!("{verdict}"), color);
    });
}

/// The start page with the boot report below it.
pub fn draw(s: &Summary) {
    screen::draw(|pen| {
        draw_header(pen);
        let nx = if s.nx { "on" } else { "OFF" };
        let walls = if s.walls { "up" } else { "OFF" };
        let rows = [
            (
                "cpu",
                format_args!("x86-64 · no-execute {nx} · ring 0/3 walls {walls}"),
            ),
            (
                "memory",
                format_args!("{} MiB usable · {} MiB free", s.usable_mib, s.free_mib),
            ),
            (
                "paging",
                format_args!("W^X · null unmapped · {} stack guards", s.stack_guards),
            ),
            (
                "traps",
                format_args!("32 exception gates · {} Hz timer", s.ticks_per_second),
            ),
        ];
        for (i, (label, value)) in rows.into_iter().enumerate() {
            report(pen, i, label, value, LIGHT_GRAY);
        }
        let credit = layout(pen).credit;
        let version = crate::VERSION;
        Line::new(format_args!("Rook {version} · Designed by Ryan Raikes"))
            .center(pen, credit, DARK_GRAY);
    });
    draw_checks(s.check_ok, None);
}
