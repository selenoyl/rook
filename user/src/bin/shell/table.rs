//! The commands for the Round Table, which approves updates.

use crate::files::name_in;
use crate::{KEYBOARD, SCREEN, failed, verdict};
use chancery::{Client, Shared, Trouble};
use core::fmt::Write;
use seal::Fingerprint;
use user::abi::console::{DARK_GRAY, LIGHT_GRAY, WHITE};
use user::files::{Name, ThroughWrit};
use user::ps2::Key;
use user::{FOREVER, TICKS_PER_SECOND, allies};

/// The chancellor. He may have to wait for a person, and they may take as long
/// as they like.
const CHANCELLOR: Client<ThroughWrit> = Client(ThroughWrit::new(6, FOREVER));

/// How long to wait for somebody at the other Rook.
const LIMIT: u64 = 120 * TICKS_PER_SECOND;

/// Say which Round Table this Rook goes by.
pub fn show() {
    match CHANCELLOR.look() {
        Ok(Some(table)) => say!("{table}"),
        Ok(None) => SCREEN.colored(
            DARK_GRAY,
            "no Round Table yet; 'table NAME' shares one with an ally\n",
        ),
        Err(why) => failed(format_args!("{why}")),
    }
}

/// Go by the same Round Table as this ally, together with whoever sits there.
pub fn share(name: &str) {
    let Some(name) = name_in(name) else { return };
    let end = user::now().saturating_add(LIMIT);
    let mut waiting = false;
    loop {
        match CHANCELLOR.share(name) {
            Ok(Shared::NotYet) => {}
            // It may be gone for a moment only.
            Err(Trouble::Ally(allies::Trouble::NoAnswer)) if waiting => {}
            Ok(shared) => return tell(name, shared),
            Err(why) => return failed(format_args!("{why}")),
        }
        if !waiting {
            waiting = true;
            SCREEN.color(DARK_GRAY);
            say!(
                "Now type 'table' and this Rook's name on {name}, within two minutes.\n\
                 Ctrl-C stops."
            );
        }
        for _ in 0..10 {
            if KEYBOARD.key() == Some(Key::Ctrl(b'c')) {
                return SCREEN.colored(DARK_GRAY, "^C\n");
            }
            let _ = user::sleep(5);
        }
        if user::now() >= end {
            return failed(format_args!("nobody did the same on {name}"));
        }
    }
}

/// Say what came of it.
fn tell(name: Name, shared: Shared) {
    match shared {
        Shared::Done { seated: true } => verdict(
            true,
            format_args!("this Rook and {name} share a Round Table now"),
        ),
        Shared::Done { seated: false } => verdict(
            true,
            format_args!("this Rook goes by the Round Table of {name} now"),
        ),
        Shared::Already => say!("This Rook and {name} go by the same Round Table already."),
        Shared::TheirTurn { code } => {
            say!("This Rook has its Round Table. {name} must show the same code for it:");
            SCREEN.color(WHITE);
            say!("\n    {}\n", Fingerprint(code));
            SCREEN.color(LIGHT_GRAY);
        }
        Shared::Declined | Shared::NotYet => nothing(),
    }
}

/// Approve the release that came with the boot image, for the allies.
pub fn seal() {
    match CHANCELLOR.seal() {
        Ok(true) => verdict(
            true,
            format_args!("the release is sealed, and allies get it with 'update'"),
        ),
        Ok(false) => nothing(),
        Err(why) => failed(format_args!("{why}")),
    }
}

/// Go by no Round Table any more.
pub fn leave() {
    match CHANCELLOR.leave() {
        Ok(true) => verdict(true, format_args!("this Rook has no Round Table any more")),
        Ok(false) => nothing(),
        Err(why) => failed(format_args!("{why}")),
    }
}

fn nothing() {
    SCREEN.colored(DARK_GRAY, "Nothing has changed.\n");
}
