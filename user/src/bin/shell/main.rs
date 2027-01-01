//! The shell: where a person talks to Rook. It gets their keys from the
//! porter, draws on the screen, keeps files in the Vault, and has a handful
//! of commands that put the Keep through its paces. It gets by without a
//! disk, so it is what the GRUB ISO boots into on a plain PC or VM.
//!
//! It never sees a password. What takes one is the porter's to do, and the
//! shell only asks him to. When he locks the Vault, it starts over with its
//! memory as new, as there may be something from a file in it.
//!
//! It is an ordinary ring-3 task, and if it falls Michael brings it back:
//! `crash` shows that.
//!
//! The Keep seeds its capability table at boot:
//!   handle 0  ask the porter
//!   handle 1  a Console Writ, for the screen
//!   handle 2  ask Michael
//!   handle 3  ask the Vault
//!   handle 4  ask Raphael
//!   handle 5  ask Gabriel

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{Arguments, Write};
use files::Pager;
use line::{History, read_line};
use seal::{Approval, Kind, Manifest, RoundTable, SeatKeys, image_hash, verify_image};
use user::TICKS_PER_SECOND;
use user::abi::console::{
    DARK_GRAY, GOLD, GOLD_DARK, LIGHT_GRAY, LIGHT_GREEN, LIGHT_RED, LOADING, WHITE,
};
use user::abi::{INTERFACE, RELEASE, arg, exit};
use user::angels::{self, MAX_LIST, State};
use user::console::Console;
use user::porter::{Porter, Wish};

const KEYBOARD: Porter = Porter::through(0);
const SCREEN: Console = Console::new(1);
const MICHAEL: u64 = 2;

/// Print a line to the screen.
macro_rules! say {
    ($($arg:tt)*) => {{
        let _ = writeln!({ SCREEN }, $($arg)*);
    }};
}

// These use the macro above.
mod allies;
mod files;
mod line;

user::program!(main);

fn main(arg: u64) -> ! {
    // What it says first takes the place of the loading screen, where the
    // porter may still ask for the password.
    let _ = user::sleep(LOADING.saturating_sub(user::now()));
    let _ = KEYBOARD.please(Wish::Screen);
    greet(arg);
    let mut history = History::new();
    loop {
        SCREEN.colored(GOLD, "rook> ");
        SCREEN.color(WHITE);
        // A shell that gets this far works, as far as it can tell.
        let _ = user::check_in();
        let line = read_line(&history);
        SCREEN.color(LIGHT_GRAY);
        if let Some(line) = line {
            history.add(line);
            run(line.text().trim());
        }
    }
}

/// Say why the shell is new here, if it isn't just the machine starting, and
/// what is wrong with the disk.
fn greet(arg: u64) {
    let falls = arg::falls(arg);
    if falls > 0 {
        SCREEN.colored(LIGHT_GREEN, "Michael brought the shell back.");
        SCREEN.color(DARK_GRAY);
        say!("  Falls so far: {falls}. The Keep never stopped.\n");
    }
    match arg::news(arg) {
        arg::UPDATED => {
            SCREEN.color(LIGHT_GREEN);
            say!("The shell is now release {RELEASE}.\n");
        }
        arg::BACK => {
            SCREEN.color(LIGHT_RED);
            say!("A newer shell didn't work, so Raphael went back to release {RELEASE}.\n");
        }
        _ => {}
    }
    files::greet();
}

const COMMANDS: [(&str, &str); 24] = [
    ("help", "this list"),
    ("about", "what Rook is"),
    ("angels", "who stands watch"),
    ("files", "list the files in the Vault"),
    ("read NAME", "show a file"),
    ("write NAME", "write a file, from the lines you type"),
    ("remove NAME", "delete a file"),
    ("disk", "what the disk holds"),
    ("format", "make a blank disk a Vault, with a password"),
    ("lock", "lock the Vault, until someone types the password"),
    ("password", "change the password"),
    ("spare", "make a new spare key, for a forgotten password"),
    ("allies", "list the Rooks this one trusts"),
    ("castle NAME", "make another Rook on the network an ally"),
    ("forget NAME", "forget an ally"),
    ("update", "get a newer release from an ally"),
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
    let rest = rest.trim_start();
    match command {
        "" => {}
        "help" => help(),
        "about" => about(),
        "angels" => angel_list(),
        "files" | "ls" => files::list(),
        "read" | "cat" => files::read(rest),
        "write" => files::write(rest),
        "remove" | "rm" => files::remove(rest),
        "disk" => files::disk(),
        "format" => drop(porter(Wish::Format)),
        "lock" => {
            if porter(Wish::Lock) {
                user::exit(exit::AGAIN);
            }
        }
        "password" => drop(porter(Wish::Password)),
        "spare" => drop(porter(Wish::Spare)),
        "allies" => allies::list(),
        "castle" => allies::castle(rest),
        "forget" => allies::forget(rest),
        "update" => allies::update(),
        "crypto" => {
            SCREEN.colored(DARK_GRAY, "checking...\n");
            verdict(
                crypto::self_test(),
                format_args!(
                    "SHA-2, SHA-3, ChaCha20-Poly1305, Argon2id, X25519, Ed25519,\n\
                     \x20   ML-KEM-1024, ML-DSA-87 and SLH-DSA match their vectors"
                ),
            );
        }
        "drawbridge" => verdict(
            drawbridge::self_test(),
            format_args!("both ends proved who they are and agreed on a key"),
        ),
        "seal" => seal_demo(),
        "rand" => rand_demo(),
        "uptime" => uptime(),
        "echo" => {
            say!("{rest}");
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

/// Say whether something worked, and if so, what that shows.
fn verdict(ok: bool, good: Arguments) {
    if ok {
        SCREEN.colored(LIGHT_GREEN, "ok  ");
        SCREEN.color(LIGHT_GRAY);
        say!("{good}");
    } else {
        SCREEN.colored(LIGHT_RED, "FAILED\n");
    }
}

/// Say what didn't work.
fn failed(why: Arguments) {
    SCREEN.color(LIGHT_RED);
    say!("{why}");
}

/// Have the porter do what takes a password. Returns whether he locked the
/// Vault.
fn porter(wish: Wish) -> bool {
    KEYBOARD.please(wish).unwrap_or_else(|_| {
        failed(format_args!("the porter doesn't answer"));
        false
    })
}

fn help() {
    let mut page = Pager::new();
    for (command, what) in COMMANDS {
        page.color(GOLD_DARK);
        let _ = write!(page, "  {command:<12}");
        page.color(LIGHT_GRAY);
        let _ = writeln!(page, "{what}");
    }
    page.color(DARK_GRAY);
    let _ = writeln!(
        page,
        "  Up and Down recall lines, Ctrl-C drops one, Ctrl-L clears."
    );
}

fn about() {
    SCREEN.color(GOLD_DARK);
    say!("Rook {RELEASE}");
    SCREEN.color(LIGHT_GRAY);
    say!(
        "Rook is an operating system written from scratch in Rust, security first.\n\
         The Keep, its kernel, stays small; drivers, storage and this shell are\n\
         ordinary programs that can do only what the Keep gave them a Writ for.\n\
         This shell holds six: the screen, and word with the porter, the Vault,\n\
         Michael, Raphael and Gabriel. Passwords are the porter's business, and\n\
         it never sees one."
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
        return failed(format_args!("Michael doesn't answer."));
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
            State::Held => SCREEN.colored(DARK_GRAY, "held back"),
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
        return verdict(false, format_args!(""));
    };
    let Some(demo) = Kind::image("demo", INTERFACE) else {
        return verdict(false, format_args!(""));
    };
    let hash = image_hash(b"rook console demo image");
    let manifest = Manifest {
        kind: demo,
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
        verify_image(&table, &manifest, demo, &hash, &approvals, now, 0).is_ok()
            && verify_image(&table, &manifest, demo, &other, &approvals, now, 0).is_err(),
        format_args!("the seal holds for its image, and for no other"),
    );
}

/// Show sixteen random bytes from the Keep's CSPRNG.
fn rand_demo() {
    let mut bytes = [0u8; 16];
    if user::random(&mut bytes).is_err() {
        return verdict(false, format_args!(""));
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
