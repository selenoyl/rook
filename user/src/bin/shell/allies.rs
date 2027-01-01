//! The commands for allies, the other Rooks on the network, and for the
//! updates that come from them.

use crate::files::name_in;
use crate::line::read_key;
use crate::{SCREEN, failed, verdict};
use core::fmt::Write;
use user::TICKS_PER_SECOND;
use user::abi::console::{DARK_GRAY, GOLD_DARK, LIGHT_GRAY, WHITE};
use user::allies::{Allies, Progress, through};
use user::ps2::{Key, Keyboard};

/// The handle to ask Raphael.
const RAPHAEL: u64 = 4;
/// The handle to ask Gabriel.
const ALLIES: Allies = through(5);

/// Longer than Raphael spends on an update.
const UPDATE: u64 = 15 * 60 * TICKS_PER_SECOND;

pub fn list() {
    let mut from = 0;
    loop {
        match ALLIES.ally(from) {
            Ok(Some((place, name))) => {
                SCREEN.color(GOLD_DARK);
                say!("  {name}");
                from = place.saturating_add(1);
            }
            Ok(None) => break,
            Err(why) => return failed(format_args!("{why}")),
        }
    }
    if from == 0 {
        SCREEN.colored(DARK_GRAY, "no allies yet; 'castle NAME' makes one\n");
    }
}

/// Make another machine an ally by this name, together with whoever sits at
/// that one.
pub fn castle(keyboard: &mut Keyboard, name: &str) {
    if name.is_empty() {
        return failed(format_args!(
            "give the other Rook a name, as in 'castle tower'"
        ));
    }
    let Some(name) = name_in(name) else { return };
    if let Err(why) = ALLIES.castle(name) {
        return failed(format_args!("{why}"));
    }
    SCREEN.colored(
        DARK_GRAY,
        "Now castle on the other Rook too, within two minutes. Ctrl-C stops.\n",
    );
    let mut found = false;
    let code = loop {
        match ALLIES.castling() {
            Ok(Progress::Agreed(code)) => break code,
            Ok(Progress::Found) if !found => {
                found = true;
                SCREEN.colored(DARK_GRAY, "Found one.\n");
            }
            Ok(Progress::Seeking | Progress::Found) => {}
            Ok(Progress::Idle) => return failed(format_args!("there was no other Rook")),
            Err(why) => return failed(format_args!("{why}")),
        }
        if keyboard.poll() == Some(Key::Ctrl(b'c')) {
            let _ = ALLIES.cancel();
            return SCREEN.colored(DARK_GRAY, "^C\n");
        }
        let _ = user::sleep(5);
    };

    SCREEN.color(WHITE);
    say!("\n    {code}\n");
    SCREEN.color(LIGHT_GRAY);
    let _ = write!({ SCREEN }, "Does the other Rook show the same? (y/n) ");
    let same = loop {
        match read_key(keyboard) {
            Key::Char(b'y' | b'Y') => break true,
            Key::Char(b'n' | b'N') | Key::Ctrl(b'c') => break false,
            _ => {}
        }
    };
    say!("{}", if same { "y" } else { "n" });
    if !same {
        let _ = ALLIES.cancel();
        return failed(format_args!(
            "Then someone may be in between. Nothing was kept."
        ));
    }
    match ALLIES.accept() {
        Ok(kept) => {
            verdict(true, format_args!("{name} is an ally now"));
            if !kept {
                SCREEN.colored(
                    DARK_GRAY,
                    "There is no Vault to remember it in, so only until the restart.\n",
                );
            }
        }
        Err(why) => failed(format_args!("{why}")),
    }
}

pub fn forget(name: &str) {
    let Some(name) = name_in(name) else { return };
    match ALLIES.forget(name) {
        Ok(()) => verdict(true, format_args!("{name} is no ally any more")),
        Err(why) => failed(format_args!("{why}")),
    }
}

/// Have Raphael look for a newer shell. He tells the person how it goes, and
/// if he finds one, it takes the place of this one.
pub fn update() {
    SCREEN.colored(DARK_GRAY, "Asking the allies...\n");
    if user::ask(RAPHAEL, b"shell", &mut [], UPDATE).is_err() {
        failed(format_args!("Raphael doesn't answer"));
    }
}
