//! The porter: he minds the keyboard, and opens the Vault to whoever knows its
//! password.
//!
//! He alone sees what is typed. While the Vault is open he hands the keys on
//! to the shell. While it is locked nobody gets any: he shows the crest, and
//! asks for the password below it. All else that takes a password goes through
//! him too, so the shell never sees one.
//!
//! The password is also how a person says yes to what the chancellor is about
//! to do. The porter says what that is, in words of his own. So the shell can
//! ask for it, but nobody can agree to it without a person.
//!
//! What is typed before he asks for a password isn't taken for one, and isn't
//! handed on either. In a password Caps Lock doesn't count, as nobody can see
//! that it is on.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0  an I/O Writ for the PS/2 keyboard ports
//!   handle 1  a Console Writ, for the screen
//!   handle 2  listen: the shell asks for keys, and for what takes a password,
//!             and the chancellor asks whether a person agrees
//!   handle 3  ask the Vault, as the one who may open and lock it

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use chancery::Request;
use core::fmt::{Display, Write};
use crypto::wipe;
use seal::Fingerprint;
use user::abi::console::{
    BACKSPACE, COLOR, CREST, DARK_GRAY, GOLD, LIGHT_GRAY, LIGHT_GREEN, LIGHT_RED, LOADING, WHITE,
};
use user::console::Console;
use user::files::{self, Error, Files, SpareKey};
use user::porter::{Wish, write_key};
use user::ps2::{Key, Keyboard};
use user::{Error as Refusal, TICKS_PER_SECOND, abi::badge};
use vault::{MAX_PASSWORD, MIN_PASSWORD};

const KEYBOARD: u64 = 0;
const SCREEN: Console = Console::new(1);
const ASKED: u64 = 2;
const VAULT: Files = files::through(3);

/// Keys that nobody has asked for yet.
const MAX_TYPED: usize = 64;

user::program!(main);

fn main(_: u64) -> ! {
    let mut porter = Porter {
        keyboard: Keyboard::new(KEYBOARD),
        typed: [Key::Enter; MAX_TYPED],
        count: 0,
    };
    // Most often there is no wait. If there is, a person should know why they
    // still see the loading screen.
    if !files::answers(VAULT, 2 * TICKS_PER_SECOND) {
        under_the_crest(DARK_GRAY, "Waiting for the disk...");
    }
    if VAULT.info() == Err(Error::Locked) {
        user::without_a_trace(|| porter.open_the_vault());
    }

    let mut question = [0; Request::MAX];
    loop {
        let heard = user::listen(ASKED, &mut question, 1);
        porter.watch_the_keys();
        match heard {
            Ok((who, length)) => porter.serve(who, &question[..length]),
            Err(Some(Refusal::TimedOut)) => {}
            Err(_) => {
                let _ = user::sleep(1);
            }
        }
    }
}

/// A password, as far as it is typed. It is wiped when it isn't needed any
/// more.
struct Typed {
    bytes: [u8; MAX_PASSWORD],
    length: usize,
}

impl Typed {
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl Drop for Typed {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

/// Where a password shows while it is typed.
enum Place<'a> {
    /// In the middle of its line.
    Middle,
    /// After this.
    After(&'a str),
}

struct Porter {
    keyboard: Keyboard,
    /// What was typed, the oldest first.
    typed: [Key; MAX_TYPED],
    count: usize,
}

impl Porter {
    /// Take what was typed, for whoever asks for it. If that is too much, the
    /// rest is lost.
    fn watch_the_keys(&mut self) {
        while let Some(key) = self.keyboard.poll() {
            if let Some(slot) = self.typed.get_mut(self.count) {
                *slot = key;
                self.count += 1;
            }
        }
    }

    fn next_typed(&mut self) -> Option<Key> {
        let key = *self.typed[..self.count].first()?;
        self.typed[..self.count].rotate_left(1);
        self.count -= 1;
        Some(key)
    }

    /// Do what the program with this badge asked for, if that is any of its
    /// business.
    fn serve(&mut self, who: u64, question: &[u8]) {
        match who {
            badge::SHELL => match Wish::read(question) {
                Some(Wish::Key) => {
                    let key = self.next_typed().map(write_key);
                    let _ = user::answer(key.as_ref().map_or(&[], |key| key));
                }
                Some(wish) => user::without_a_trace(|| self.grant(wish)),
                None => drop(user::answer(&[])),
            },
            badge::CHANCELLOR => {
                let agreed = Request::read(question)
                    .is_some_and(|request| user::without_a_trace(|| self.confirm(&request)));
                let _ = user::answer(if agreed { &[1] } else { &[] });
            }
            _ => drop(user::answer(&[])),
        }
    }

    /// Drop all that was typed until now.
    fn start_afresh(&mut self) {
        self.watch_the_keys();
        self.typed.fill(Key::Enter);
        self.count = 0;
    }

    /// Wait for a key that is meant for himself.
    fn next_key(&mut self) -> Key {
        self.keyboard.heeds_caps = false;
        let key = loop {
            if let Some(key) = self.keyboard.poll() {
                break key;
            }
            let _ = user::sleep(1);
        };
        self.keyboard.heeds_caps = true;
        key
    }

    /// Let a while pass, in which nothing that is typed counts.
    fn wait(&mut self, ticks: u64) {
        let end = user::now().saturating_add(ticks);
        while user::now() < end {
            self.start_afresh();
            let _ = user::sleep(1);
        }
    }

    /// Show the crest, and ask for the password until it opens the Vault. The
    /// crest stays until someone else has something to show.
    fn open_the_vault(&mut self) {
        // First the light runs out along the line.
        self.wait(LOADING.saturating_sub(user::now()));
        let mut wrong = 0;
        let (mut color, mut line) = (DARK_GRAY, "Password");
        loop {
            under_the_crest(color, line);
            SCREEN.print("\n");
            self.start_afresh();
            let Some(password) = self.read_password(Place::Middle) else {
                continue;
            };
            under_the_crest(DARK_GRAY, "Opening...");
            let opened = VAULT.unlock(password.bytes());
            drop(password);
            match opened {
                Ok(()) => return,
                // It isn't locked, or no password will do any better. The
                // shell tells what is wrong with it.
                Err(Error::BadQuestion | Error::Altered | Error::Damaged) => return,
                Err(Error::WrongPassword) => {
                    wrong += 1;
                    color = LIGHT_RED;
                    line = match wrong {
                        1 | 2 => "That is not the password.",
                        _ => "That is not the password. The spare key works here too.",
                    };
                    self.hold_up(wrong);
                }
                Err(why) => (color, line) = (LIGHT_RED, why.text()),
            }
        }
    }

    /// Whoever guesses has to wait, and longer each time.
    fn hold_up(&mut self, wrong: u32) {
        let seconds = match wrong {
            0..3 => 0,
            3..7 => 1 << (wrong - 2),
            _ => 30,
        };
        for left in (1..=seconds).rev() {
            under_the_crest(LIGHT_RED, "That is not the password.");
            SCREEN.print("\n");
            to_the_middle("Next try in 99 s".len());
            SCREEN.color(DARK_GRAY);
            let _ = write!({ SCREEN }, "Next try in {left} s");
            self.wait(TICKS_PER_SECOND);
        }
    }

    /// Read a password. It shows as stars, or as it is after Tab. None if
    /// Ctrl-C dropped it.
    fn read_password(&mut self, place: Place) -> Option<Typed> {
        let mut typed = Typed {
            bytes: [0; MAX_PASSWORD],
            length: 0,
        };
        let mut hidden = true;
        loop {
            place.show(typed.bytes(), hidden);
            match self.next_key() {
                Key::Enter if typed.length > 0 => return Some(typed),
                Key::Char(c) => {
                    if let Some(slot) = typed.bytes.get_mut(typed.length) {
                        *slot = c;
                        typed.length += 1;
                    }
                }
                Key::Backspace => typed.length = typed.length.saturating_sub(1),
                Key::Tab => hidden = !hidden,
                Key::Ctrl(b'c') => return None,
                _ => {}
            }
        }
    }

    /// Ask for a password on a line of its own.
    fn ask_for(&mut self, label: &str) -> Option<Typed> {
        let typed = self.read_password(Place::After(label));
        SCREEN.print(if typed.is_some() { "\n" } else { "  ^C\n" });
        typed
    }

    /// Have someone choose a password, and type it twice.
    fn ask_for_new(&mut self) -> Option<Typed> {
        loop {
            let password = self.ask_for("New password:  ")?;
            if password.length < MIN_PASSWORD {
                trouble(Error::BadPassword);
                continue;
            }
            let again = self.ask_for("Once more:     ")?;
            if password.bytes() == again.bytes() {
                return Some(password);
            }
            SCREEN.colored(LIGHT_RED, "Those were not the same.\n");
        }
    }

    /// Do what the shell asked for.
    fn grant(&mut self, wish: Wish) {
        if wish == Wish::Screen {
            let _ = user::answer(&[]);
            return;
        }
        self.start_afresh();
        let result = match wish {
            Wish::Lock => match lock() {
                Ok(()) => {
                    // So that the shell can go too, with all that it knows.
                    let _ = user::answer(&[1]);
                    return self.open_the_vault();
                }
                Err(why) => Err(why),
            },
            Wish::Format => self.format(),
            Wish::Password => self.change_the_password(),
            Wish::Spare => self.change_the_spare_key(),
            Wish::Key | Wish::Screen => Ok(()),
        };
        if let Err(why) = result {
            trouble(why);
        }
        let _ = user::answer(&[]);
    }

    /// Say what the chancellor is about to do, and ask for the password.
    /// Returns whether it was right.
    fn confirm(&mut self, request: &Request) -> bool {
        self.start_afresh();
        explain(request);
        // A typing error is no reason to start over.
        for _ in 0..3 {
            let Some(password) = self.ask_for("Password:  ") else {
                return false;
            };
            SCREEN.colored(DARK_GRAY, "Checking...\n");
            match VAULT.recognize(password.bytes()) {
                Ok(()) => return true,
                Err(Error::WrongPassword) => trouble(Error::WrongPassword),
                Err(why) => {
                    trouble(why);
                    return false;
                }
            }
        }
        false
    }

    fn format(&mut self) -> Result<(), Error> {
        match VAULT.info() {
            Err(Error::Blank) => {}
            Ok(_) => {
                SCREEN.colored(LIGHT_RED, "the disk is a Vault already\n");
                return Ok(());
            }
            Err(why) => return Err(why),
        }
        SCREEN.colored(
            DARK_GRAY,
            "Choose a password. Tab shows what you type, Ctrl-C stops.\n",
        );
        let Some(password) = self.ask_for_new() else {
            return Ok(());
        };
        SCREEN.colored(DARK_GRAY, "Making the keys...\n");
        let spare = VAULT.format(password.bytes())?;
        self.hand_over(&spare);
        good("the disk is a Vault now, and all that goes in is encrypted");
        Ok(())
    }

    fn change_the_password(&mut self) -> Result<(), Error> {
        VAULT.info()?;
        let Some(old) = self.ask_for("Password now:  ") else {
            return Ok(());
        };
        let Some(new) = self.ask_for_new() else {
            return Ok(());
        };
        SCREEN.colored(DARK_GRAY, "Making the key...\n");
        VAULT.set_password(old.bytes(), new.bytes())?;
        good("the password is changed; the spare key is still the same");
        Ok(())
    }

    fn change_the_spare_key(&mut self) -> Result<(), Error> {
        VAULT.info()?;
        let Some(password) = self.ask_for("Password:  ") else {
            return Ok(());
        };
        SCREEN.colored(DARK_GRAY, "Making the key...\n");
        let spare = VAULT.new_spare(password.bytes())?;
        self.hand_over(&spare);
        good("the spare key from before opens nothing any more");
        Ok(())
    }

    /// Show a spare key until someone has written it down.
    fn hand_over(&mut self, spare: &SpareKey) {
        SCREEN.colored(
            LIGHT_GRAY,
            "\nIf the password is ever forgotten, this spare key opens the Vault too:\n\n",
        );
        SCREEN.color(WHITE);
        let _ = write!({ SCREEN }, "    {spare}\n\n");
        SCREEN.colored(
            LIGHT_GRAY,
            "Write it down, and keep it in a safe place. It is not shown again.\n",
        );
        SCREEN.colored(DARK_GRAY, "Press Enter when you have it.");
        self.start_afresh();
        while self.next_key() != Key::Enter {}
        SCREEN.clear();
    }
}

/// Say what a person is about to agree to.
fn explain(request: &Request) {
    SCREEN.color(LIGHT_GRAY);
    match request {
        Request::Table {
            with,
            summary,
            code,
        } => {
            let _ = writeln!(
                { SCREEN },
                "\nA Round Table to share with {with}:\n{summary}"
            );
            SCREEN.color(WHITE);
            let _ = writeln!({ SCREEN }, "\n    {}\n", Fingerprint(*code));
            SCREEN.color(LIGHT_GRAY);
            let _ = writeln!(
                { SCREEN },
                "On {with}, 'table' and this Rook's name show a code too. If it is the same,\n\
                 type the password. If not, somebody is in between the two: Ctrl-C stops."
            );
        }
        Request::Seal {
            program,
            release,
            hash,
        } => {
            let _ = writeln!(
                { SCREEN },
                "\nThis approves release {release} of the {program}, as it came with this Rook,\n\
                 for every Rook that goes by the same Round Table. Ctrl-C stops."
            );
            SCREEN.color(DARK_GRAY);
            let _ = writeln!({ SCREEN }, "Its image is {}", Fingerprint(*hash));
        }
        Request::Leave { seated } => {
            let seat = if *seated {
                ", and gives up its seat there for good"
            } else {
                ""
            };
            let _ = writeln!(
                { SCREEN },
                "\nThis Rook leaves its Round Table{seat}.\n\
                 Without one it gets no updates from its allies. Ctrl-C stops."
            );
        }
    }
}

/// Lock the Vault. It is fine if it is locked already, as it is after a fall.
fn lock() -> Result<(), Error> {
    match VAULT.info() {
        Ok(_) => VAULT.lock(),
        Err(Error::Locked) => Ok(()),
        Err(why) => Err(why),
    }
}

impl Place<'_> {
    /// Show what is typed so far, over what was there a key ago.
    fn show(&self, typed: &[u8], hidden: bool) {
        // All in one go, or the line would flicker.
        let mut line = [0; 2 * MAX_PASSWORD];
        let mut count = 0;
        let mut put = |bytes: &[u8]| {
            for &byte in bytes {
                if let Some(slot) = line.get_mut(count) {
                    *slot = byte;
                    count += 1;
                }
            }
        };

        let (cols, _) = SCREEN.size();
        let (label, room) = match self {
            Place::Middle => ("", cols),
            Place::After(label) => (*label, cols.saturating_sub(label.len())),
        };
        // The end of it, if it is too long for the line.
        let shown = typed.len().min(room.saturating_sub(4));
        put(&[b'\r', COLOR + LIGHT_GRAY]);
        put(label.as_bytes());
        if let Place::Middle = self {
            (0..(cols - shown) / 2).for_each(|_| put(b" "));
        }
        put(&[COLOR + GOLD]);
        for &byte in &typed[typed.len() - shown..] {
            put(&[if hidden { b'*' } else { byte }]);
        }
        // The line may have been one character longer.
        put(&[b' ', BACKSPACE]);
        let _ = SCREEN.bytes(&line[..count]);
        wipe(&mut line);
    }
}

/// Show the crest, and a line of text below it. There is room for another one.
fn under_the_crest(color: u8, text: &str) {
    let _ = SCREEN.bytes(&[CREST]);
    to_the_middle(text.len());
    SCREEN.colored(color, text);
}

/// Go to where a text of this length has to start, to be in the middle.
fn to_the_middle(length: usize) {
    let (cols, _) = SCREEN.size();
    let _ = write!({ SCREEN }, "{:1$}", "", cols.saturating_sub(length) / 2);
}

/// Say that something worked.
fn good(what: impl Display) {
    SCREEN.colored(LIGHT_GREEN, "ok  ");
    SCREEN.color(LIGHT_GRAY);
    let _ = writeln!({ SCREEN }, "{what}");
}

/// Say what went wrong, and what can be done about it.
fn trouble(why: Error) {
    SCREEN.color(LIGHT_RED);
    let _ = writeln!({ SCREEN }, "{why}");
    if let Some(advice) = files::advice(why) {
        SCREEN.colored(DARK_GRAY, advice);
        SCREEN.print("\n");
    }
}
