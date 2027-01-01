//! Remedy: sealed updates, tried before they are trusted.
//!
//! This is what Raphael goes by. Each program he looks after has the release
//! that came with the boot image, and may have a newer one in the Vault. When
//! the machine starts he picks the newest that may run, and when he is asked
//! to, he gets one that is newer still from an ally (see `update`).
//!
//! **Sealed.** Such a release runs only if enough of this machine's Round
//! Table signed it, for this program and this version of the Keep's calls.
//! What is compared with the seal is the Keep's own hash of the image it would
//! run. That happens when it arrives, and only one that is good gets into the
//! Vault, where nobody but Raphael can put one.
//!
//! **Never back.** The ledger holds a counter for each program: the newest
//! release that has worked here. Nothing older starts again, whoever signed
//! it, so an old hole can't be reopened with an old release.
//!
//! **Tried first.** A release above the counter is on trial. It has a while
//! to check in with the Keep. If it does, the counter moves up to it. If it
//! doesn't, the one before it comes back, and the counter stays.
//!
//! **What this rests on.** The counter is a file in the Vault, where nobody
//! without the password can change it. But whoever has the disk can put back
//! all of an older state of it, or a blank disk in its place. Stopping that
//! takes hardware that counts.
//!
//! Everything here can be tested without a machine: the Keep is a trait, and
//! so is the way to the Vault. Like the cryptography beneath it, it has not
//! been audited.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// It reads what a disk and other machines send it, and must not panic.
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod package;
mod update;

pub use package::{Package, Refusal, Word};
pub use update::{Allies, Event, Outcome};

use abi::{HASH_LEN, RELEASE, Release, TICKS_PER_SECOND, arg, status};
use core::fmt::Arguments;
use vault::client::{Ask, Client};
use vault::{Area, Name};

/// How long a release on trial has to check in.
pub const TRIAL: u64 = 10 * TICKS_PER_SECOND;

/// The calls Raphael makes to the Keep. Each `writ` is the handle of an
/// Update Writ.
pub trait Keep {
    /// How the program is doing, as in `abi::status`.
    fn watch(&self, writ: u64) -> u64;
    /// Start it on the side it is on. False if the Keep refused.
    fn start(&self, writ: u64) -> bool;
    /// Put part of an image on its other side.
    fn stage(&self, writ: u64, offset: u64, part: &[u8]) -> bool;
    /// The hash of the image there.
    fn measure(&self, writ: u64) -> Option<[u8; HASH_LEN]>;
    /// Have it run that image, with `news` from `abi::arg`.
    fn swap(&self, writ: u64, news: u64) -> bool;
    /// Ticks since the Keep started.
    fn now(&self) -> u64;
    /// Let a moment pass.
    fn wait(&self);
    /// Write a line to the log.
    fn log(&self, line: Arguments);
}

/// A program that can be updated.
#[derive(Clone, Copy)]
pub struct Program {
    /// Also what its files in the Vault are called.
    pub name: &'static str,
    /// The handle of the Update Writ for it.
    pub writ: u64,
}

impl Program {
    fn file(&self) -> Result<Name, vault::Error> {
        Name::new(self.name.as_bytes())
    }
}

/// Every release of a program that is at hand is older than one that has run
/// here, so none may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Barred {
    /// The oldest that may.
    pub oldest: Release,
}

/// Where the image for one of a program's two sides came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    BootImage,
    Vault,
}

impl core::fmt::Display for Origin {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(match self {
            Origin::BootImage => "from the boot image",
            Origin::Vault => "from the Vault",
        })
    }
}

/// Raphael's judgment, with the Writs to act on it.
pub struct Healer<A, K> {
    pub files: Client<A>,
    pub keep: K,
}

impl<A: Ask, K: Keep> Healer<A, K> {
    /// Start a program in the newest release that may run.
    ///
    /// While the Vault is locked nobody knows which one that is, so this
    /// waits until someone has opened it. Without a Vault there is nothing to
    /// go by, and the one that came with the boot image starts.
    pub fn raise(&self, program: Program) -> Result<(), Barred> {
        let Program { name, writ } = program;
        if status::kind(self.keep.watch(writ)) != status::HELD {
            // It is up already, and it is Raphael who fell.
            return Ok(());
        }
        let counter = loop {
            match self.counter(program) {
                Err(vault::Error::Locked) => self.keep.wait(),
                known => break known,
            }
        };
        let counter = match counter {
            Ok(counter) => counter,
            Err(why) => {
                self.keep.log(format_args!(
                    "{name}: {RELEASE}, as there is no Vault: {why}"
                ));
                self.keep.start(writ);
                return Ok(());
            }
        };

        // The newest goes first, and the other one is there to go back to.
        let built_in = (RELEASE >= counter).then_some((RELEASE, Origin::BootImage));
        let stored = self.stored(program, counter).map(|r| (r, Origin::Vault));
        let mut choices = [built_in, stored];
        if stored.is_some_and(|(release, _)| release > RELEASE) {
            choices.reverse();
        }
        if built_in.or(stored).is_none() {
            return Err(Barred { oldest: counter });
        }

        // The image on the side it starts out on, and the news for whatever
        // starts next.
        let (mut side, mut news) = (Origin::BootImage, 0);
        for (release, origin) in choices.into_iter().flatten() {
            self.keep.log(format_args!("{name}: {release}, {origin}"));
            let started = if origin == side {
                self.keep.start(writ)
            } else {
                let swapped = self.keep.swap(writ, news);
                if swapped {
                    side = origin;
                }
                swapped
            };
            if started && (release == counter || self.checks_in(writ, release)) {
                if release > counter {
                    self.advance(program, release);
                }
                if origin == Origin::BootImage && stored.is_some() {
                    self.forget(program);
                }
                return Ok(());
            }
            self.keep
                .log(format_args!("{name}: {release} didn't check in"));
            news = arg::BACK;
        }
        // None of them checked in. The last one stays, for Michael to raise
        // if it falls: with nothing else to go back to, it is the best there
        // is.
        Ok(())
    }

    /// Whether a program that was just started checks in as `release` in
    /// time, and doesn't end before that.
    fn checks_in(&self, writ: u64, release: Release) -> bool {
        let deadline = self.keep.now().saturating_add(TRIAL);
        loop {
            let seen = self.keep.watch(writ);
            match (status::kind(seen), status::detail(seen)) {
                (status::ALIVE, 0) => {}
                (status::ALIVE, as_release) => return as_release == release.0,
                _ => return false,
            }
            if self.keep.now() >= deadline {
                return false;
            }
            self.keep.wait();
        }
    }

    /// The oldest release of a program that may run, which is 0.0.0 if none
    /// has run here yet. An error if there is no Vault to ask.
    fn counter(&self, program: Program) -> Result<Release, vault::Error> {
        let mut room = [0; ledger::LENGTH];
        let read = match self.files.load(Area::Ledger, &program.file()?, &mut room) {
            Ok(entry) => ledger::read(entry),
            Err(vault::Error::NotFound) => return Ok(Release::default()),
            Err(vault::Error::TooLong) => None,
            Err(why) => return Err(why),
        };
        if read.is_none() {
            // Whoever wrote that could have written anything. What can still
            // be said is that the newest release at hand is the best choice.
            let name = program.name;
            self.keep.log(format_args!(
                "{name}: its entry in the ledger makes no sense"
            ));
        }
        Ok(read.unwrap_or_default())
    }

    /// Note that a release has worked here, so that nothing older will start.
    fn advance(&self, program: Program, release: Release) {
        let name = program.name;
        let noted = program.file().and_then(|file| {
            self.files
                .save(Area::Ledger, &file, &ledger::entry(release))
        });
        match noted {
            Ok(()) => self.keep.log(format_args!(
                "{name}: {release} works; nothing older will run here from now on"
            )),
            Err(why) => self.keep.log(format_args!(
                "{name}: {release} works, but the ledger doesn't say so: {why}"
            )),
        }
    }

    /// Remove the release in the Vault.
    fn forget(&self, program: Program) {
        let name = program.name;
        let removed = program
            .file()
            .and_then(|file| self.files.remove(Area::Releases, &file));
        match removed {
            Ok(()) => self
                .keep
                .log(format_args!("{name}: removed the release in the Vault")),
            Err(why) => self.keep.log(format_args!(
                "{name}: the release in the Vault stays there: {why}"
            )),
        }
    }

    /// The release of a program that is in the Vault, if there is one that
    /// may run. Its image is then on the program's other side.
    fn stored(&self, program: Program, counter: Release) -> Option<Release> {
        let read = || {
            let file = self.files.find(Area::Releases, &program.file()?)?;
            let mut package = Package::new(program, counter, file.length);
            loop {
                let (offset, room) = package.wants();
                let got = self.files.read(&file, offset, room)?;
                if got == 0 {
                    // All of it is here, and it isn't even a header.
                    return Err(Refusal::Foreign);
                }
                if let Some(release) = package.take(got, Word::Vault, &self.keep)? {
                    return Ok(release);
                }
            }
        };
        match read() {
            Ok(release) => Some(release),
            Err(Refusal::Vault(vault::Error::NotFound)) => None,
            Err(why) => {
                let name = program.name;
                self.keep.log(format_args!(
                    "{name}: REFUSED the release in the Vault: {why}"
                ));
                None
            }
        }
    }
}

/// An entry in the ledger: what it is, and the counter as a little-endian
/// u64.
mod ledger {
    use abi::Release;

    const MAGIC: &[u8; 8] = b"ROOKLDG1";
    pub const LENGTH: usize = 16;

    pub fn entry(counter: Release) -> [u8; LENGTH] {
        let number = counter.0.to_le_bytes();
        let mut entry = [0; LENGTH];
        for (to, from) in entry.iter_mut().zip(MAGIC.iter().chain(&number)) {
            *to = *from;
        }
        entry
    }

    pub fn read(entry: &[u8]) -> Option<Release> {
        let (magic, counter) = entry.split_first_chunk()?;
        let counter = u64::from_le_bytes(counter.try_into().ok()?);
        (magic == MAGIC).then_some(Release(counter))
    }
}

#[cfg(test)]
mod tests;
