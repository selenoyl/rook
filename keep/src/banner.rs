//! What the Keep itself puts on the screen: the crest, the name and the
//! motto, either alone as the loading screen, or with the boot report below.
//! A program can have the art of the loading screen too, and write below it.

#![forbid(unsafe_code)]

use crate::arch::vga;
use crate::screen::{self, Pen};
use crate::{arch::cpu, sched};
use abi::console::{DARK_GRAY, GOLD, GOLD_DARK, GOLD_DEEP, LIGHT_GRAY, LIGHT_RED, LOADING, WHITE};
use core::fmt::{self, Write};

/// For a display with only text mode, the crest as VGA glyphs: which
/// character goes in each cell, then the glyphs to load. Made from
/// assets/rook-crest.png by tools/screen_art.py, which describes the format.
const CREST: &[u8] = include_bytes!("../assets/crest.bin");
const CREST_COLS: usize = 22;
const CREST_ROWS: usize = 11;
const MOTTO: &str = "Nisi Dominus custodierit civitatem, frustra vigilat qui custodit eam.";

/// How many ticks the light on the loading screen takes to run out along the
/// line, and when it starts over. It is there a moment before the shell is.
const LIGHT: u64 = LOADING - 20;
const LIGHT_AGAIN: u64 = LOADING + 50;

/// The line under the name in text mode: its character, where it goes, and
/// how long each half is.
const LINE: u8 = 0xC4;
const LINE_ROW: usize = 13;
const LINE_HALF: usize = 28;

/// Where things go: rows, and for the art on the loading screen, how much
/// lower it is than in the boot report. That is in rows too in text mode,
/// and otherwise in pixels.
struct Layout {
    /// The boot report's first row, and the column it starts at.
    report: (usize, usize),
    credit: usize,
    loading: usize,
    /// The first row below the art on the loading screen, after a gap.
    below: usize,
}

const GRAPHICS: Layout = Layout {
    report: (24, 23),
    credit: 35,
    loading: 148,
    below: 30,
};
const TEXT: Layout = Layout {
    report: (16, 12),
    credit: 24,
    loading: 5,
    below: 22,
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

/// Clear the screen and draw the art, `down` from where it is in the boot
/// report.
fn draw_art(pen: &mut Pen, down: usize) {
    pen.clear();
    if pen.is_graphics() {
        pen.hero(down);
        return;
    }
    draw_text_crest(pen, down);
    Line::new(format_args!("R  O  O  K")).center(pen, down + 12, WHITE);
    Line::new(format_args!("{MOTTO}")).center(pen, down + 14, GOLD_DARK);
}

/// Load the crest's glyphs and draw it in text mode. If the display won't
/// take glyphs, its place stays empty: better no crest than a scrambled one.
fn draw_text_crest(pen: &mut Pen, down: usize) {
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
        pen.put(down + i / CREST_COLS, left + i % CREST_COLS, cell[0], attr);
    }
}

/// The loading screen: the art alone, in the middle.
pub fn draw_loading() {
    screen::draw(|pen| {
        draw_art(pen, layout(pen).loading);
        draw_light(pen, 0);
    });
}

/// Draw the art of the loading screen, with all of its line lit, for a program
/// that has the screen. Returns the row below it.
pub fn draw_crest(pen: &mut Pen) -> usize {
    let Layout { loading, below, .. } = layout(pen);
    draw_art(pen, loading);
    draw_light(pen, LIGHT);
    below
}

/// Keep the loading screen alive: light runs out along the line under the
/// name, again and again if it takes long. Returns once a program has the
/// screen.
pub fn keep_loading() {
    let mut shown = 0;
    let mut loading = true;
    while loading {
        let lit = (sched::now() % LIGHT_AGAIN).min(LIGHT);
        // Nobody can take the screen while this has it, so what a program
        // wrote is never drawn over.
        screen::draw(|pen| {
            loading = !pen.is_console();
            if loading && lit != shown {
                draw_light(pen, lit);
            }
        });
        shown = lit;
        cpu::wait_for_interrupt();
    }
}

/// The line under the name on the loading screen, `lit` out of `LIGHT`.
fn draw_light(pen: &mut Pen, lit: u64) {
    let down = layout(pen).loading;
    let (lit, all) = (lit as usize, LIGHT as usize);
    if pen.is_graphics() {
        pen.light(down, lit, all);
        return;
    }
    let middle = pen.cols() / 2;
    for i in 0..LINE_HALF {
        let color = if i < LINE_HALF * lit / all {
            GOLD
        } else {
            GOLD_DEEP
        };
        for col in [middle - 1 - i, middle + i] {
            pen.put(down + LINE_ROW, col, LINE, color);
        }
    }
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

/// The boot report, below the art.
pub fn draw(s: &Summary) {
    screen::draw(|pen| {
        draw_art(pen, 0);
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
