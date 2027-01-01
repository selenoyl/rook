//! Reading what a person types, a line or a key at a time.

use crate::SCREEN;
use user::abi::console::DARK_GRAY;
use user::ps2::{Key, Keyboard};

/// The longest line.
const MAX_LINE: usize = 120;

#[derive(Clone, Copy)]
pub struct Line {
    bytes: [u8; MAX_LINE],
    len: usize,
}

impl Line {
    const EMPTY: Line = Line {
        bytes: [0; MAX_LINE],
        len: 0,
    };

    /// The line as it was typed.
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

/// The last few lines typed, newest first.
pub struct History {
    lines: [Line; 16],
    len: usize,
}

impl History {
    pub const fn new() -> History {
        History {
            lines: [Line::EMPTY; 16],
            len: 0,
        }
    }

    pub fn add(&mut self, line: Line) {
        if line.text().trim().is_empty() || (self.len > 0 && self.lines[0].text() == line.text()) {
            return;
        }
        self.lines.rotate_right(1);
        self.lines[0] = line;
        self.len = (self.len + 1).min(self.lines.len());
    }
}

/// Wait for a key.
pub fn read_key(keyboard: &mut Keyboard) -> Key {
    loop {
        if let Some(key) = keyboard.poll() {
            return key;
        }
        let _ = user::sleep(1);
    }
}

/// Read a line, echoing it. Backspace erases, the up and down arrows go
/// through the history, and Ctrl-L clears the screen. None if Ctrl-C dropped
/// the line.
pub fn read_line(keyboard: &mut Keyboard, history: &History) -> Option<Line> {
    let mut line = Line::EMPTY;
    // How far back in the history we are; 0 is the new line.
    let mut back = 0;
    loop {
        match read_key(keyboard) {
            Key::Enter => {
                SCREEN.print("\n");
                return Some(line);
            }
            Key::Char(c) if line.len < MAX_LINE => {
                line.bytes[line.len] = c;
                line.len += 1;
                let _ = SCREEN.bytes(&[c]);
            }
            Key::Backspace if line.len > 0 => {
                line.len -= 1;
                SCREEN.erase(1);
            }
            key @ (Key::Up | Key::Down) => {
                back = match key {
                    Key::Up => (back + 1).min(history.len),
                    _ => back.saturating_sub(1),
                };
                SCREEN.erase(line.len);
                line = match back {
                    0 => Line::EMPTY,
                    n => history.lines[n - 1],
                };
                let _ = SCREEN.bytes(&line.bytes[..line.len]);
            }
            Key::Ctrl(b'c') => {
                SCREEN.colored(DARK_GRAY, "^C\n");
                return None;
            }
            Key::Ctrl(b'l') => {
                SCREEN.clear();
                return Some(Line::EMPTY);
            }
            _ => {}
        }
    }
}
