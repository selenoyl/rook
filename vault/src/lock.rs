//! The lock on a Vault: its password, and a spare key in case that is
//! forgotten.
//!
//! The files are encrypted under a master key, which is made at random and
//! never shown to anyone. The disk holds it twice, each time encrypted in
//! turn: under a key made from the password, and under one made from the
//! spare key. So a password can be changed without writing every file anew.
//!
//! Argon2id makes those keys. It is there to take long and to need much
//! memory, for everyone who wants to try a password, here or on a computer
//! built for guessing.

use crate::{Error, MAGIC};
use core::fmt::{Display, Formatter, Write};
use crypto::{Argon2Block, Argon2Cost, aead_open, aead_seal, argon2id, wipe};
use gatehouse::{Reader, Writer};

/// How long a new password may be, in bytes.
pub const MIN_PASSWORD: usize = 8;
pub const MAX_PASSWORD: usize = 128;

/// How often the memory is filled for one try, and in how many lanes: with
/// 64 MiB, this is the second of the two choices RFC 9106 recommends.
const PASSES: u32 = 3;
const LANES: u32 = 4;
/// A disk that asks for more than this was made to keep someone waiting.
const MOST_PASSES: u32 = 16;
const MOST_LANES: u32 = 16;

pub(crate) const KEY: usize = 32;
pub(crate) const TAG: usize = 16;
const SALT: usize = 16;

/// The nonce for every key that encrypts one thing only, and only once. That
/// is all of them but a file's.
pub(crate) const NONCE: [u8; 12] = [0; 12];

/// Whoever makes a Vault's keys needs these.
pub struct Locksmith<'a> {
    /// Gives 32 random bytes, or none if the machine has no source of them.
    pub random: Random,
    /// For Argon2id to fill. A new Vault will need as much of it each time
    /// it is opened.
    pub memory: &'a mut [Argon2Block],
}

pub type Random = fn() -> Option<[u8; KEY]>;

pub(crate) fn draw(random: Random) -> Result<[u8; KEY], Error> {
    random().ok_or(Error::NoRandom)
}

/// A key. It is wiped when it isn't needed any more.
pub(crate) struct Secret(pub [u8; KEY]);

impl Secret {
    /// Make a key from what someone knows.
    fn stretch(
        text: &[u8],
        salt: &[u8; SALT],
        cost: Argon2Cost,
        memory: &mut [Argon2Block],
    ) -> Result<Secret, Error> {
        let mut key = Secret([0; KEY]);
        // It fails if there isn't as much memory as the disk asks for.
        argon2id(text, salt, &[], &[], cost, memory, &mut key.0)
            .then_some(key)
            .ok_or(Error::Damaged)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The master key, encrypted under a key made from something that a person
/// knows.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Slot {
    salt: [u8; SALT],
    key: [u8; KEY],
    tag: [u8; TAG],
}

impl Slot {
    fn new(
        master: &Secret,
        text: &[u8],
        cost: Argon2Cost,
        smith: &mut Locksmith,
    ) -> Result<Slot, Error> {
        let random = draw(smith.random)?;
        let salt = *random.first_chunk().ok_or(Error::NoRandom)?;
        let under = Secret::stretch(text, &salt, cost, smith.memory)?;
        let mut key = master.0;
        let tag = aead_seal(&under.0, &NONCE, MAGIC, &mut key);
        Ok(Slot { salt, key, tag })
    }

    fn open(&self, text: &[u8], cost: Argon2Cost, smith: &mut Locksmith) -> Result<Secret, Error> {
        let under = Secret::stretch(text, &self.salt, cost, smith.memory)?;
        let mut master = Secret(self.key);
        aead_open(&under.0, &NONCE, MAGIC, &mut master.0, &self.tag)
            .then_some(master)
            .ok_or(Error::WrongPassword)
    }

    fn write(&self, out: &mut Writer) -> Option<()> {
        out.put(&self.salt)?;
        out.put(&self.key)?;
        out.put(&self.tag)
    }

    fn read(from: &mut Reader) -> Option<Slot> {
        Some(Slot {
            salt: *from.array()?,
            key: *from.array()?,
            tag: *from.array()?,
        })
    }
}

/// What the disk says about how it is opened. None of it is secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lock {
    cost: Argon2Cost,
    password: Slot,
    spare: Slot,
}

impl Lock {
    pub const LEN: usize = 3 * 4 + 2 * (SALT + KEY + TAG);

    /// A lock that opens with this password, and the spare key for it.
    pub fn new(
        master: &Secret,
        password: &[u8],
        smith: &mut Locksmith,
    ) -> Result<(Lock, SpareKey), Error> {
        check(password)?;
        let cost = Argon2Cost {
            memory: u32::try_from(smith.memory.len()).unwrap_or(u32::MAX),
            passes: PASSES,
            lanes: LANES,
        };
        let spare = SpareKey::new(smith.random)?;
        let lock = Lock {
            cost,
            password: Slot::new(master, password, cost, smith)?,
            spare: Slot::new(master, &spare.0, cost, smith)?,
        };
        Ok((lock, spare))
    }

    /// Open it, with the password or with the spare key. Returns the master
    /// key.
    pub fn open(&self, text: &[u8], smith: &mut Locksmith) -> Result<Secret, Error> {
        match (
            self.password.open(text, self.cost, smith),
            SpareKey::read(text),
        ) {
            (Err(Error::WrongPassword), Some(spare)) => self.spare.open(&spare.0, self.cost, smith),
            (opened, _) => opened,
        }
    }

    /// The same lock with another password.
    pub fn with_password(
        &self,
        master: &Secret,
        password: &[u8],
        smith: &mut Locksmith,
    ) -> Result<Lock, Error> {
        check(password)?;
        Ok(Lock {
            password: Slot::new(master, password, self.cost, smith)?,
            ..*self
        })
    }

    /// The same lock with another spare key.
    pub fn with_spare(
        &self,
        master: &Secret,
        smith: &mut Locksmith,
    ) -> Result<(Lock, SpareKey), Error> {
        let spare = SpareKey::new(smith.random)?;
        let lock = Lock {
            spare: Slot::new(master, &spare.0, self.cost, smith)?,
            ..*self
        };
        Ok((lock, spare))
    }

    /// memory u32 ‖ passes u32 ‖ lanes u32 ‖ 2 × (salt [16] ‖ key [32] ‖ tag [16])
    pub fn write(&self, out: &mut Writer) -> Option<()> {
        let Argon2Cost {
            memory,
            passes,
            lanes,
        } = self.cost;
        for number in [memory, passes, lanes] {
            out.put(&number.to_le_bytes())?;
        }
        self.password.write(out)?;
        self.spare.write(out)
    }

    /// None if it makes no sense.
    pub fn read(from: &mut Reader) -> Option<Lock> {
        let cost = Argon2Cost {
            memory: from.u32()?,
            passes: from.u32()?,
            lanes: from.u32()?,
        };
        let lock = Lock {
            cost,
            password: Slot::read(from)?,
            spare: Slot::read(from)?,
        };
        let sane = cost.passes <= MOST_PASSES && cost.lanes <= MOST_LANES;
        sane.then_some(lock)
    }
}

/// Whether someone may choose this password.
fn check(password: &[u8]) -> Result<(), Error> {
    (MIN_PASSWORD..=MAX_PASSWORD)
        .contains(&password.len())
        .then_some(())
        .ok_or(Error::BadPassword)
}

/// What opens a Vault when its password is forgotten: 125 random bits, as
/// letters and digits that are hard to mix up. They are shown once, for
/// someone to write down.
#[derive(PartialEq, Eq)]
pub struct SpareKey([u8; SPARE]);

const SPARE: usize = 25;
/// They are shown in groups of this many.
const GROUP: usize = 5;
/// Crockford's base 32: no I, L, O or U.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

impl SpareKey {
    fn new(random: Random) -> Result<SpareKey, Error> {
        let random = Secret(draw(random)?);
        let mut key = [0; SPARE];
        for (letter, byte) in key.iter_mut().zip(random.0) {
            *letter = letter_for(byte).ok_or(Error::NoRandom)?;
        }
        Ok(SpareKey(key))
    }

    /// Read a spare key as someone typed it: in capitals or not, with dashes
    /// and spaces or without, and with an O for a zero. None if it isn't one.
    pub fn read(text: &[u8]) -> Option<SpareKey> {
        let mut key = SpareKey([0; SPARE]);
        let mut letters = text.iter().filter(|&&byte| byte != b'-' && byte != b' ');
        for slot in &mut key.0 {
            let letter = match letters.next()?.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                letter => letter,
            };
            *slot = LETTERS.contains(&letter).then_some(letter)?;
        }
        letters.next().is_none().then_some(key)
    }

    /// It without the dashes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn letter_for(random: u8) -> Option<u8> {
    LETTERS.get(usize::from(random & 31)).copied()
}

impl Display for SpareKey {
    fn fmt(&self, f: &mut Formatter) -> core::fmt::Result {
        for (i, group) in self.0.chunks(GROUP).enumerate() {
            if i > 0 {
                f.write_char('-')?;
            }
            f.write_str(str::from_utf8(group).unwrap_or_default())?;
        }
        Ok(())
    }
}

impl Drop for SpareKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
