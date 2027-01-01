//! Raphael, the healer: he picks the release that each program he looks after
//! runs, and goes back if a new one doesn't work.
//!
//! How he decides is in the `remedy` crate. What it rests on: the Keep
//! measures the same bytes it would run, so the code whose seal he checked is
//! the code that runs. He holds only the Table's public keys, so he can
//! recognize a seal but never make one. The Keep takes his word for it: he
//! alone holds an Update Writ, and the Keep itself doesn't check seals.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0  ask the Vault
//!   handle 1  a Console Writ, for when there is no shell to speak for him
//!   handle 2  an Update Writ for the shell

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{Arguments, Write};
use remedy::{Barred, Healer, Keep, Program};
use user::abi::console::{DARK_GRAY, LIGHT_GRAY, LIGHT_RED};
use user::abi::{HASH_LEN, RELEASE};
use user::console::Console;
use user::round_table::round_table;
use user::{TICKS_PER_SECOND, files};

const VAULT: u64 = 0;
const SCREEN: Console = Console::new(1);
const SHELL: Program = Program {
    name: "shell",
    writ: 2,
};

user::program!(main);

fn main(_: u64) -> ! {
    let Some(table) = round_table() else {
        let _ = user::log("the Round Table is malformed");
        user::exit(1)
    };
    // Most often there is no wait. If there is, a person should know why
    // they still see the loading screen.
    if !files::answers(VAULT, 2 * TICKS_PER_SECOND) {
        SCREEN.colored(DARK_GRAY, "Waiting for the disk...\n");
    }
    let healer = Healer {
        files: files::through(VAULT),
        keep: Hands,
        table,
    };
    if let Err(Barred { oldest }) = healer.raise(SHELL) {
        user::logln!("shell: {RELEASE} is too old to start, as {oldest} has run here");
        SCREEN.colored(LIGHT_RED, "This Rook is too old to start here.\n");
        SCREEN.color(LIGHT_GRAY);
        let _ = writeln!(
            { SCREEN },
            "Rook {oldest} has run on this machine, and Rook never goes back to an\n\
             older release, as that would bring back its holes. This is {RELEASE}.\n\
             Start the machine with Rook {oldest} or a newer one."
        );
    }
    user::exit(0)
}

/// What he does, he does through the Keep.
struct Hands;

impl Keep for Hands {
    fn watch(&self, writ: u64) -> u64 {
        user::watch(writ).unwrap_or(0)
    }

    fn start(&self, writ: u64) -> bool {
        user::restart(writ, 0).is_ok()
    }

    fn stage(&self, writ: u64, offset: u64, part: &[u8]) -> bool {
        user::stage(writ, offset, part).is_ok()
    }

    fn measure(&self, writ: u64) -> Option<[u8; HASH_LEN]> {
        user::measure(writ).ok()
    }

    fn swap(&self, writ: u64, news: u64) -> bool {
        user::update(writ, news).is_ok()
    }

    fn now(&self) -> u64 {
        user::now()
    }

    fn wait(&self) {
        let _ = user::sleep(2);
    }

    fn log(&self, line: Arguments) {
        let _ = user::logf(line);
    }
}
