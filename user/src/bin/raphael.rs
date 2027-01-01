//! Raphael, the healer: he picks the release that each program he looks after
//! runs, and goes back if a new one doesn't work. When he is asked to, he
//! looks for a newer one among the allies.
//!
//! How he decides is in the `remedy` crate. What it rests on: the Keep
//! measures the same bytes it would run, so the code whose seal he checked is
//! the code that runs. He may read which Round Table this machine goes by, but
//! not the secret of its seat, so he can recognize a seal and never make one.
//! The Keep takes his word for it: he alone holds an Update Writ, and the Keep
//! itself doesn't check seals.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0  ask the Vault
//!   handle 1  a Console Writ, for when the shell can't speak for him
//!   handle 2  an Update Writ for the shell
//!   handle 3  listen: whoever asks names the program to update
//!   handle 4  ask Gabriel

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{Arguments, Write};
use remedy::{Barred, Event, Healer, Keep, Outcome, Program};
use user::abi::console::{DARK_GRAY, LIGHT_GRAY, LIGHT_RED};
use user::abi::{HASH_LEN, RELEASE, Release};
use user::console::Console;
use user::files::{Files, Name, ThroughWrit};
use user::{FOREVER, TICKS_PER_SECOND, allies, files};

const VAULT: Files = files::through(0);
const SCREEN: Console = Console::new(1);
const SHELL: Program = Program {
    name: "shell",
    writ: 2,
};
const ASKED: u64 = 3;
const ALLIES: allies::Allies = allies::through(4);

user::program!(main);

fn main(_: u64) -> ! {
    let healer = Healer {
        files: VAULT,
        keep: Hands,
    };
    if let Err(Barred { oldest }) = healer.raise(SHELL) {
        user::logln!("shell: {RELEASE} is too old to start, as {oldest} has run here");
        SCREEN.colored(LIGHT_RED, "This Rook is too old to start here.\n");
        say(
            LIGHT_GRAY,
            format_args!(
                "Rook {oldest} has run on this machine, and Rook never goes back to an\n\
                 older release, as that would bring back its holes. This is {RELEASE}.\n\
                 Start the machine with Rook {oldest} or a newer one."
            ),
        );
    }

    let mut question = [0; files::MAX_NAME];
    loop {
        let Ok((_, length)) = user::listen(ASKED, &mut question, FOREVER) else {
            let _ = user::sleep(TICKS_PER_SECOND);
            continue;
        };
        if question[..length] == *SHELL.name.as_bytes() {
            // Who the allies are is a secret once the Vault is locked.
            user::without_a_trace(|| update(&healer));
        }
        // After an update, whoever asked isn't there any more.
        let _ = user::answer(&[]);
    }
}

fn say(color: u8, line: Arguments) {
    SCREEN.color(color);
    let _ = writeln!({ SCREEN }, "{line}");
}

/// Look for a newer shell among the allies, and tell the person at the
/// screen how it goes. They asked the shell, which has to wait.
fn update(healer: &Healer<ThroughWrit, Hands>) {
    let mut arriving = Arriving(None);
    let outcome = healer.update(SHELL, &ALLIES, &mut |event| match event {
        Event::Arriving {
            from,
            release,
            done,
            length,
        } => arriving.show(from, release, 100 * done / length),
        event => {
            arriving.end();
            tell(&event);
        }
    });
    arriving.end();
    match outcome {
        // The shell says it itself.
        Ok(Outcome::Updated(_) | Outcome::WentBack) => {}
        Ok(Outcome::UpToDate(release)) => {
            say(
                LIGHT_GRAY,
                format_args!("Nobody has a newer one than release {release}, which runs here."),
            );
            SCREEN.colored(
                DARK_GRAY,
                "On a newer Rook, 'seal' approves its release for the others.\n",
            );
        }
        Ok(Outcome::NoneArrived) => say(
            LIGHT_GRAY,
            format_args!("There was no newer one to be had. Nothing has changed."),
        ),
        Ok(Outcome::Alone) => {
            SCREEN.colored(
                DARK_GRAY,
                "there are no allies to ask; 'castle NAME' makes one\n",
            );
        }
        Ok(Outcome::NoTable(None)) => SCREEN.colored(
            DARK_GRAY,
            "there is no Round Table here yet; 'table NAME' shares one with an ally\n",
        ),
        Ok(Outcome::NoTable(Some(why))) => {
            say(LIGHT_RED, format_args!("no Round Table to go by: {why}"))
        }
        Err(why) => say(LIGHT_RED, format_args!("{why}")),
    }
}

fn tell(event: &Event) {
    match event {
        Event::Heard(ally, Ok(Some(release))) => {
            say(LIGHT_GRAY, format_args!("  {ally:<12}  has {release}"));
        }
        Event::Heard(ally, Ok(None)) => say(
            LIGHT_GRAY,
            format_args!("  {ally:<12}  has none that would run here"),
        ),
        Event::Heard(ally, Err(why)) => {
            say(LIGHT_GRAY, format_args!("  {ally:<12}  {why}"));
        }
        Event::Lost(ally) => say(LIGHT_RED, format_args!("{ally} doesn't answer any more")),
        Event::Refused(ally, why) => say(
            LIGHT_RED,
            format_args!("What {ally} sent was refused: {why}"),
        ),
        Event::Fleeting(why) => say(
            DARK_GRAY,
            format_args!("It will be gone after a restart, as there is no place to keep it: {why}"),
        ),
        Event::Trying(_) => say(
            LIGHT_GRAY,
            format_args!("The Round Table's seal is good. Starting it..."),
        ),
        Event::Arriving { .. } => {}
    }
}

/// The line that shows how much of a release is here, in percent.
struct Arriving(Option<u64>);

impl Arriving {
    fn show(&mut self, from: &Name, release: Release, percent: u64) {
        if self.0.replace(percent) != Some(percent) {
            SCREEN.color(LIGHT_GRAY);
            let _ = write!({ SCREEN }, "\rGetting {release} from {from}: {percent}%");
        }
    }

    /// Something else comes next.
    fn end(&mut self) {
        if self.0.take().is_some() {
            SCREEN.print("\n");
        }
    }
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
