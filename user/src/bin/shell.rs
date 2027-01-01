//! The shell: where a person talks to Rook. It reads the keyboard through a
//! PS/2 driver, draws on the screen, and runs a handful of commands that
//! put the Keep through its paces. It needs no disk and no network card, so
//! it is what the GRUB ISO boots into on a plain PC or VM.
//!
//! It is an ordinary ring-3 task, and if it falls Michael brings it back:
//! `crash` shows that.
//!
//! The Keep seeds its capability table at boot:
//!   handle 0  an I/O Writ for the PS/2 keyboard ports
//!   handle 1  a Console Writ, for the screen
//!   handle 2  ask Michael

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Write;
use seal::{Approval, Kind, Manifest, RoundTable, SeatKeys, image_hash, verify_image};
use user::TICKS_PER_SECOND;
use user::abi::arg;
use user::abi::console::{DARK_GRAY, GOLD, GOLD_DARK, LIGHT_GRAY, LIGHT_GREEN, LIGHT_RED, WHITE};
use user::angels::{self, MAX_LIST, State};
use user::console::Console;
use user::ps2::{Key, Keyboard};

const KEYBOARD: u64 = 0;
const SCREEN: Console = Console::new(1);
const MICHAEL: u64 = 2;

/// Print a line to the screen.
macro_rules! say {
    ($($arg:tt)*) => {{
        let _ = writeln!({ SCREEN }, $($arg)*);
    }};
}

user::program!(main);

fn main(arg: u64) -> ! {
    let falls = arg::falls(arg);
    if falls > 0 {
        SCREEN.colored(LIGHT_GREEN, "Michael brought the shell back.");
        SCREEN.color(DARK_GRAY);
        say!("  Falls so far: {falls}. The Keep never stopped.\n");
    }

    let mut keyboard = Keyboard::new(KEYBOARD);
    let mut history = History::new();
    loop {
        SCREEN.colored(GOLD, "rook> ");
        SCREEN.color(WHITE);
        let line = read_line(&mut keyboard, &history);
        SCREEN.colored(LIGHT_GRAY, "\n");
        history.add(line);
        run(line.text());
    }
}

/// The longest command line.
const MAX_LINE: usize = 120;

#[derive(Clone, Copy)]
struct Line {
    bytes: [u8; MAX_LINE],
    len: usize,
}

impl Line {
    const EMPTY: Line = Line {
        bytes: [0; MAX_LINE],
        len: 0,
    };

    fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len])
            .unwrap_or("")
            .trim()
    }
}

/// The last few lines typed, newest first.
struct History {
    lines: [Line; 16],
    len: usize,
}

impl History {
    fn new() -> History {
        History {
            lines: [Line::EMPTY; 16],
            len: 0,
        }
    }

    fn add(&mut self, line: Line) {
        if line.text().is_empty() || (self.len > 0 && self.lines[0].text() == line.text()) {
            return;
        }
        self.lines.rotate_right(1);
        self.lines[0] = line;
        self.len = (self.len + 1).min(self.lines.len());
    }
}

/// Read a line, echoing it. Backspace erases, the up and down arrows go
/// through the history, Ctrl-C drops the line and Ctrl-L clears the screen.
fn read_line(keyboard: &mut Keyboard, history: &History) -> Line {
    let mut line = Line::EMPTY;
    // How far back in the history we are; 0 is the new line.
    let mut back = 0;
    loop {
        let Some(key) = keyboard.poll() else {
            let _ = user::sleep(1);
            continue;
        };
        match key {
            Key::Enter => return line,
            Key::Char(c) if line.len < MAX_LINE => {
                line.bytes[line.len] = c;
                line.len += 1;
                let _ = SCREEN.bytes(&[c]);
            }
            Key::Backspace if line.len > 0 => {
                line.len -= 1;
                SCREEN.erase(1);
            }
            Key::Up | Key::Down => {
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
                SCREEN.colored(DARK_GRAY, "^C");
                return Line::EMPTY;
            }
            Key::Ctrl(b'l') => {
                SCREEN.clear();
                return Line::EMPTY;
            }
            _ => {}
        }
    }
}

const COMMANDS: [(&str, &str); 11] = [
    ("help", "this list"),
    ("about", "what Rook is"),
    ("angels", "who stands watch"),
    (
        "crypto",
        "check the cryptography against its official vectors",
    ),
    ("drawbridge", "run a post-quantum handshake"),
    ("seal", "have a Round Table seal an update, and check it"),
    ("rand", "draw random bytes from the Keep"),
    ("uptime", "how long the Keep has stood"),
    ("echo TEXT", "print TEXT back"),
    ("crash", "bring the shell down, and watch Michael heal it"),
    ("clear", "clear the screen"),
];

/// Run one command line.
fn run(line: &str) {
    let (command, rest) = line.split_once(' ').unwrap_or((line, ""));
    match command {
        "" => {}
        "help" => help(),
        "about" => about(),
        "angels" => angel_list(),
        "crypto" => {
            SCREEN.colored(DARK_GRAY, "checking...\n");
            verdict(
                crypto::self_test(),
                "SHA-2, SHA-3, ChaCha20-Poly1305, X25519, Ed25519,\n\
                 \x20   ML-KEM-1024, ML-DSA-87 and SLH-DSA match their vectors",
            );
        }
        "drawbridge" => verdict(
            drawbridge::self_test(),
            "both ends proved who they are and agreed on a key",
        ),
        "seal" => seal_demo(),
        "rand" => rand_demo(),
        "uptime" => uptime(),
        "echo" => {
            say!("{}", rest.trim_start());
        }
        "crash" => {
            SCREEN.colored(LIGHT_RED, "The shell is going down.\n");
            user::sys::crash();
        }
        "clear" => SCREEN.clear(),
        _ => {
            SCREEN.colored(LIGHT_RED, "no such command: ");
            SCREEN.color(LIGHT_GRAY);
            say!("{command}  (try 'help')");
        }
    }
}

/// Say whether a check passed, and if so, what that shows.
fn verdict(ok: bool, good: &str) {
    if ok {
        SCREEN.colored(LIGHT_GREEN, "ok  ");
        SCREEN.color(LIGHT_GRAY);
        say!("{good}");
    } else {
        SCREEN.colored(LIGHT_RED, "FAILED\n");
    }
}

fn help() {
    for (command, what) in COMMANDS {
        SCREEN.color(GOLD_DARK);
        let _ = write!({ SCREEN }, "  {command:<12}");
        SCREEN.color(LIGHT_GRAY);
        say!("{what}");
    }
    SCREEN.colored(
        DARK_GRAY,
        "  Up and Down recall lines, Ctrl-C drops one, Ctrl-L clears.\n",
    );
}

fn about() {
    say!(
        "Rook is an operating system written from scratch in Rust, security first.\n\
         The Keep, its kernel, stays small; drivers, storage and this shell are\n\
         ordinary programs that can do only what the Keep gave them a Writ for.\n\
         This shell holds three: the keyboard, the screen, and word with Michael."
    );
    SCREEN.colored(
        DARK_GRAY,
        "Experimental, and not audited. Designed by Ryan Raikes.\n",
    );
}

/// Ask Michael who stands watch.
fn angel_list() {
    let mut room = [0; MAX_LIST];
    let Ok(list) = angels::ask_for_list(MICHAEL, &mut room) else {
        SCREEN.colored(LIGHT_RED, "Michael doesn't answer.\n");
        return;
    };
    for angel in angels::angels(list) {
        SCREEN.color(GOLD_DARK);
        let _ = write!({ SCREEN }, "  {:<12}", angel.name());
        SCREEN.color(LIGHT_GRAY);
        let _ = write!({ SCREEN }, "{:<12}", angel.role());
        match angel.state {
            State::Standing => SCREEN.colored(LIGHT_GREEN, "standing"),
            State::Done => SCREEN.colored(DARK_GRAY, "done"),
            State::Fallen => SCREEN.colored(LIGHT_RED, "fallen"),
        }
        SCREEN.color(DARK_GRAY);
        match angel.falls {
            0 => say!(""),
            1 => say!(", after 1 fall"),
            n => say!(", after {n} falls"),
        }
    }
}

/// Have one seat of a throwaway Round Table sign a manifest, and verify the
/// Great Seal: the check Raphael makes before an update.
fn seal_demo() {
    SCREEN.colored(DARK_GRAY, "signing...\n");
    let one = SeatKeys::from_secret(&[0xc1; 32]);
    let two = SeatKeys::from_secret(&[0xc2; 32]);
    let Some(table) = RoundTable::new(1, 1, &[one.public(), two.public()]) else {
        verdict(false, "");
        return;
    };
    let hash = image_hash(b"rook console demo image");
    let manifest = Manifest {
        kind: Kind::Image,
        payload_hash: hash,
        version: 1,
        table_version: 1,
        expiry: u64::MAX,
    };
    let sig = one.approve(&manifest);
    let approvals = [Approval { seat: 0, sig: &sig }];
    let other = image_hash(b"some other image");
    let now = user::now();
    verdict(
        verify_image(&table, &manifest, &hash, &approvals, now, 0).is_ok()
            && verify_image(&table, &manifest, &other, &approvals, now, 0).is_err(),
        "the seal holds for its image, and for no other",
    );
}

/// Show sixteen random bytes from the Keep's CSPRNG.
fn rand_demo() {
    let mut bytes = [0u8; 16];
    if user::random(&mut bytes).is_err() {
        verdict(false, "");
        return;
    }
    for byte in bytes {
        let _ = write!({ SCREEN }, "{byte:02x}");
    }
    say!("");
}

fn uptime() {
    let seconds = user::now() / TICKS_PER_SECOND;
    let (hours, minutes) = (seconds / 3600, seconds / 60 % 60);
    say!("{hours}h {minutes:02}m {:02}s", seconds % 60);
}
