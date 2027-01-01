//! The book of allies: who this machine is, and which others it knows.
//!
//! It is one file in the Vault's `keys`, which only Gabriel may read, and the
//! Vault writes it all or not at all:
//!
//! ```text
//! magic "ROOKALY1" ‖ secret [32] ‖ count u8
//!   ‖ count × (name [32] ‖ identity [32] ‖ ours [32] ‖ theirs [32]
//!              ‖ next u8 ‖ next [32])
//! ```
//!
//! Like everything in the Vault it is encrypted there, and only while the Vault
//! is open is it in memory here.

use crypto::sha3_256;
use drawbridge::{ID_LEN, SavedKey, SavedKeys};
use gatehouse::{Reader, Writer};
use vault::client::{Ask, Client};
use vault::{Area, Error, Name};

/// The most allies one machine can have.
pub const MAX_ALLIES: usize = 16;

const MAGIC: &[u8; 8] = b"ROOKALY1";
const RECORD: usize = 4 * 32 + 1 + 32;
const LONGEST: usize = 8 + 32 + 1 + MAX_ALLIES * RECORD;

/// Another machine, whose people know ours.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ally {
    pub name: Name,
    /// The hash of its identity.
    pub identity: [u8; 32],
    /// The key for our calls to it.
    pub ours: SavedKey,
    /// The one it may have in place of that, if our last call ended before
    /// we heard back.
    pub next: Option<SavedKey>,
    /// The key for its calls to us.
    pub theirs: SavedKey,
}

impl Ally {
    pub fn new(name: Name, peer: &[u8; ID_LEN], saved: SavedKeys) -> Ally {
        Ally {
            name,
            identity: sha3_256(peer),
            ours: saved.ours,
            next: None,
            theirs: saved.theirs,
        }
    }
}

pub(crate) struct Book {
    /// What this machine's identity is made from.
    pub secret: [u8; 32],
    /// An ally keeps its place for as long as it is one.
    pub allies: [Option<Ally>; MAX_ALLIES],
    /// Whether the Vault has this. Without a disk there is none, and the
    /// book lasts until the machine restarts.
    kept: bool,
}

impl Book {
    /// Read the book from the Vault, or start one with this `secret`.
    pub fn open<A: Ask>(files: &Client<A>, secret: [u8; 32]) -> Result<Book, Error> {
        let mut room = [0; LONGEST];
        match files.load(Area::Keys, &file()?, &mut room) {
            Ok(bytes) => Book::read(bytes).ok_or(Error::Damaged),
            Err(Error::NotFound) => Ok(Book::new(secret, true)),
            // There is nothing to lose, and nowhere to keep it.
            Err(
                Error::NoDisk | Error::Blank | Error::Foreign | Error::Outdated | Error::TooSmall,
            ) => Ok(Book::new(secret, false)),
            Err(why) => Err(why),
        }
    }

    fn new(secret: [u8; 32], kept: bool) -> Book {
        Book {
            secret,
            allies: [None; MAX_ALLIES],
            kept,
        }
    }

    pub fn is_kept(&self) -> bool {
        self.kept
    }

    /// Put a book that isn't in the Vault there, if there is a Vault by now.
    /// An error if this copy must not be used any more, as the Vault is
    /// locked or has failed.
    pub fn look_after<A: Ask>(&mut self, files: &Client<A>) -> Result<(), Error> {
        match files.find(Area::Keys, &file()?) {
            Err(Error::Locked) => Err(Error::Locked),
            Err(Error::NotFound) if !self.kept => self.save(files),
            _ => Ok(()),
        }
    }

    /// Write the book to the Vault. After an error nobody knows what the
    /// Vault holds, so this copy must not be used any more.
    pub fn save<A: Ask>(&mut self, files: &Client<A>) -> Result<(), Error> {
        if !self.kept {
            // Perhaps somebody has formatted the disk since.
            match files.find(Area::Keys, &file()?) {
                Err(Error::NotFound) => self.kept = true,
                _ => return Ok(()),
            }
        }
        let mut room = [0; LONGEST];
        let length = self.write(&mut room).ok_or(Error::TooLong)?;
        let bytes = room.get(..length).ok_or(Error::TooLong)?;
        files.save(Area::Keys, &file()?, bytes)
    }

    fn write(&self, room: &mut [u8]) -> Option<usize> {
        let mut out = Writer::new(room);
        out.put(MAGIC)?;
        out.put(&self.secret)?;
        out.put(&[u8::try_from(self.allies.iter().flatten().count()).ok()?])?;
        for ally in self.allies.iter().flatten() {
            out.put(ally.name.padded())?;
            out.put(&ally.identity)?;
            out.put(&ally.ours.0)?;
            out.put(&ally.theirs.0)?;
            out.put(&[ally.next.is_some().into()])?;
            out.put(&ally.next.map_or([0; 32], |key| key.0))?;
        }
        Some(out.used())
    }

    pub fn read(bytes: &[u8]) -> Option<Book> {
        let mut from = Reader(bytes);
        if from.array()? != MAGIC {
            return None;
        }
        let mut book = Book::new(*from.array()?, true);
        let count = from.u8()?;
        for index in 0..usize::from(count) {
            let (name, identity) = (Name::from_padded(from.array()?)?, *from.array()?);
            let (ours, theirs) = (SavedKey(*from.array()?), SavedKey(*from.array()?));
            let (has_next, next) = (from.u8()?, SavedKey(*from.array()?));
            *book.allies.get_mut(index)? = Some(Ally {
                name,
                identity,
                ours,
                next: (has_next == 1).then_some(next),
                theirs,
            });
        }
        from.end()?;
        Some(book)
    }
}

fn file() -> Result<Name, Error> {
    Name::new(b"allies")
}
