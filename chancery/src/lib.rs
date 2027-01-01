//! Chancery: the office of the chancellor, who keeps this machine's seat at
//! the Round Table and seals with it.
//!
//! An update runs only if the Round Table approved it (see `seal`), and every
//! machine goes by a Table of its own choice. This is where that choice is
//! made, and where approvals come from.
//!
//! **Founding.** Two allies found a Table together. Each makes a secret, and
//! tells the other only the public half of the seat that comes from it. With
//! the same two seats, both have the same Table, and either seat is enough to
//! approve an update. An ally who comes later can go by that Table too, without
//! a seat.
//!
//! **Comparing.** What an ally says came through the network, and through the
//! one program here that a stranger could reach. So a Table counts only once a
//! person has compared a code on both screens, and typed the password. It is a
//! fingerprint of the Table, and of the seat that the ally has in mind for
//! itself if that isn't one of the Table's. So it can't be the same on both
//! screens if the two don't mean the same thing: say, if one believes that the
//! other has a seat, and somebody else has it.
//!
//! **Sealing.** The chancellor approves one thing only: the shell that came
//! with this machine's own boot image, once a person has seen what it is and
//! typed the password. Nobody can hand him anything else to sign. The secret of
//! the seat never leaves the machine, and is in memory only while he signs.
//!
//! What he shows to a person, he shows through the porter, who alone sees the
//! password. So the shell can ask for all this, but it can't say yes.
//!
//! Everything here can be tested without a machine. Like the cryptography
//! beneath it, it has not been audited.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// It reads what other machines send it, and must not panic.
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod request;
mod service;

pub use request::{Request, Summary};
pub use service::{Client, MAX_ANSWER, MAX_QUESTION, Shared, Trouble};

use abi::{INTERFACE, RELEASE};
use core::fmt::Arguments;
use crypto::{Sha3_256, wipe};
use seal::package::{APPROVAL_LEN, HEADER_LEN, write_seal};
use seal::{Approval, Kind, Manifest, RoundTable, Seat, SeatKeys, table_hash, verify_image};
use tidings::table::{self, Invitation, Reply};
use vault::client::Ask;
use vault::service::PART;
use vault::{Area, Name};

/// The program that he can approve, which is the one that can be updated.
const PROGRAM: &str = "shell";

/// What the chancellor needs around him.
pub trait Host {
    /// Fresh random bytes, if the machine has any.
    fn random(&self) -> Option<[u8; 32]>;
    /// Read from the shell that came with the boot image, from `offset` on.
    /// Returns how many bytes that was.
    fn image(&self, offset: u64, room: &mut [u8]) -> usize;
    /// Show this to the person at the machine, and have them type the
    /// password if they want it. Returns whether they do.
    fn approves(&self, request: &Request) -> bool;
    /// Write a line to the log.
    fn log(&self, line: Arguments);
}

/// The allies, whom the chancellor reaches through Gabriel.
pub trait Allies {
    /// The first ally whose place is `from` or after it, and that place.
    fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, tidings::Trouble>;
    /// What the ally in this place says of its Round Table.
    fn table(&self, place: u8) -> Result<Option<Reply>, tidings::Trouble>;
}

impl<A: Ask> Allies for tidings::Client<A> {
    fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, tidings::Trouble> {
        self.ally(from)
    }

    fn table(&self, place: u8) -> Result<Option<Reply>, tidings::Trouble> {
        self.table(place)
    }
}

/// The chancellor's judgment, with what it takes to act on it.
pub struct Chancellor<A, B, H> {
    pub files: vault::client::Client<A>,
    pub allies: B,
    pub host: H,
}

/// What a seat is made from.
struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl<A: Ask, B: Allies, H: Host> Chancellor<A, B, H> {
    /// The Table that this machine goes by, if it has one.
    fn look(&self) -> Result<Option<Summary>, Trouble> {
        let Some(table) = table::load(&self.files)? else {
            return Ok(None);
        };
        let seated = self.seat_at(&table)?.is_some();
        Ok(Some(Summary::of(&table, seated)))
    }

    /// Go by the same Table as an ally. One try: if the ally says nothing of
    /// a Table, somebody has to ask for the same over there.
    fn share(&self, with: Name) -> Result<Shared, Trouble> {
        let place = self.place_of(&with)?;
        if let Some(ours) = table::load(&self.files)? {
            return match self.allies.table(place)? {
                None => Ok(Shared::NotYet),
                Some(Reply::Table(theirs)) if theirs == ours => Ok(Shared::Already),
                Some(Reply::Table(_)) => Err(Trouble::AnotherTable),
                Some(Reply::Seat(theirs)) => Ok(Shared::TheirTurn {
                    code: code(&ours, &theirs),
                }),
            };
        }

        // From here on the ally can hear of our seat.
        let seat = self.seat_beside(with)?;
        let table = match self.allies.table(place)? {
            None => return Ok(Shared::NotYet),
            Some(Reply::Table(table)) => table,
            Some(Reply::Seat(theirs)) => {
                RoundTable::of_two(seat, theirs).ok_or(Trouble::BadTable)?
            }
        };
        // It may have founded this one with us already, and we were too late
        // to hear our people say yes.
        let seated = table.seats().contains(&seat);
        let request = Request::Table {
            with,
            summary: Summary::of(&table, seated),
            code: code(&table, &seat),
        };
        if !self.host.approves(&request) {
            return Ok(Shared::Declined);
        }
        table::save(&self.files, Some(&table))?;
        if !seated {
            self.give_up_the_seat()?;
        }
        self.host.log(format_args!(
            "this machine goes by the Round Table of {with} now"
        ));
        Ok(Shared::Done { seated })
    }

    /// Approve the shell that came with the boot image, and have it there for
    /// the allies. Returns whether the person wanted that.
    fn seal(&self) -> Result<bool, Trouble> {
        let table = table::load(&self.files)?.ok_or(Trouble::NoTable)?;
        let seat = self.seat_at(&table)?.ok_or(Trouble::NoSeat)?;
        if table.threshold() > 1 {
            return Err(Trouble::MoreSeats);
        }
        let (length, hash) = self.measure().ok_or(Trouble::NoImage)?;
        let manifest = Manifest {
            kind: Kind::image(PROGRAM, INTERFACE).ok_or(Trouble::NoImage)?,
            payload_hash: hash,
            version: RELEASE.0,
            table_version: table.version(),
            // Rook doesn't know what day it is.
            expiry: u64::MAX,
        };
        let request = Request::Seal {
            program: program()?,
            release: RELEASE,
            hash,
        };
        if !self.host.approves(&request) {
            return Ok(false);
        }

        let sig = SeatKeys::from_secret(&self.secret()?.0).approve(&manifest);
        let approvals = [Approval { seat, sig: &sig }];
        // If that went wrong, it is better to know it now than when an ally
        // refuses it.
        verify_image(&table, &manifest, manifest.kind, &hash, &approvals, 0, 0)
            .map_err(|_| Trouble::BadSeal)?;
        let mut seal = [0; HEADER_LEN + APPROVAL_LEN];
        write_seal(&manifest, length, &approvals, &mut seal).ok_or(Trouble::BadSeal)?;
        self.store(&seal, length)?;
        self.host
            .log(format_args!("sealed {PROGRAM} {RELEASE} for the allies"));
        Ok(true)
    }

    /// Have no Table any more, and no seat. Returns whether the person wanted
    /// that.
    fn leave(&self) -> Result<bool, Trouble> {
        let seated = match table::load(&self.files) {
            Ok(None) => return Err(Trouble::NoTable),
            Ok(Some(table)) => matches!(self.seat_at(&table), Ok(Some(_))),
            // It is no use, so it may go as well.
            Err(vault::Error::Damaged) => false,
            Err(why) => return Err(why.into()),
        };
        if !self.host.approves(&Request::Leave { seated }) {
            return Ok(false);
        }
        table::save(&self.files, None)?;
        // What was sealed for it is worth nothing at another one.
        table::gone(self.files.remove(Area::Table, &program()?))?;
        self.give_up_the_seat()?;
        self.host.log(format_args!(
            "this machine doesn't go by a Round Table any more"
        ));
        Ok(true)
    }

    /// The place of the ally by this name.
    fn place_of(&self, name: &Name) -> Result<u8, Trouble> {
        let mut from = 0;
        while let Some((place, ally)) = self.allies.ally(from)? {
            if ally == *name {
                return Ok(place);
            }
            from = place.checked_add(1).ok_or(tidings::Trouble::NoAlly)?;
        }
        Err(tidings::Trouble::NoAlly.into())
    }

    /// Which seat of this Table is ours, if any.
    fn seat_at(&self, table: &RoundTable) -> Result<Option<usize>, Trouble> {
        let ours = Invitation::load(&self.files)?;
        Ok(ours.and_then(|ours| table.seats().iter().position(|seat| *seat == ours.seat)))
    }

    /// The seat to have at a Table with this ally. It is made the first time,
    /// and stays the same until there is one to be had with somebody else.
    fn seat_beside(&self, with: Name) -> Result<Seat, Trouble> {
        if let Ok(Some(there)) = Invitation::load(&self.files)
            && there.with == with
        {
            return Ok(there.seat);
        }
        // In this order, so that after a power cut nobody hears of a seat
        // whose secret isn't there.
        Invitation::save(&self.files, None)?;
        let secret = Secret(self.host.random().ok_or(Trouble::NoRandom)?);
        self.files.save(Area::Seat, &seat_file()?, &secret.0)?;
        let seat = SeatKeys::from_secret(&secret.0).public();
        Invitation::save(&self.files, Some(&Invitation { seat, with }))?;
        Ok(seat)
    }

    fn secret(&self) -> Result<Secret, Trouble> {
        let mut secret = Secret([0; 32]);
        let read = self
            .files
            .load(Area::Seat, &seat_file()?, &mut secret.0)
            .map(<[u8]>::len);
        match read {
            Ok(32) => Ok(secret),
            Ok(_) | Err(vault::Error::NotFound | vault::Error::TooLong) => Err(Trouble::NoSeat),
            Err(why) => Err(why.into()),
        }
    }

    fn give_up_the_seat(&self) -> Result<(), Trouble> {
        Invitation::save(&self.files, None)?;
        Ok(table::gone(self.files.remove(Area::Seat, &seat_file()?))?)
    }

    /// The length of the shell that came with the boot image, and its hash.
    fn measure(&self) -> Option<(u32, [u8; 32])> {
        let mut hash = Sha3_256::new();
        let (mut offset, mut room) = (0u64, [0; PART]);
        loop {
            let got = self.host.image(offset, &mut room);
            let part = room.get(..got)?;
            if part.is_empty() {
                break;
            }
            hash.update(part);
            offset = offset.checked_add(part.len() as u64)?;
        }
        let length = u32::try_from(offset).ok().filter(|&length| length > 0)?;
        Some((length, hash.finalize()))
    }

    /// Put a package in the Vault: this seal, and the image that came with the
    /// boot image.
    fn store(&self, seal: &[u8], image: u32) -> Result<(), Trouble> {
        let length = (seal.len() as u64).saturating_add(image.into());
        self.files.begin(Area::Table, &program()?, length)?;
        let mut from = seal;
        let (mut done, mut read, mut room) = (0u64, 0u64, [0; PART]);
        while done < length {
            let left = usize::try_from(length.saturating_sub(done)).unwrap_or(usize::MAX);
            let part = room.get_mut(..left.min(PART)).unwrap_or_default();
            // First what is left of the seal, and the image after it.
            let (now, later) = from.split_at_checked(part.len()).unwrap_or((from, &[]));
            let (start, rest) = part.split_at_mut(now.len());
            start.copy_from_slice(now);
            from = later;
            if self.host.image(read, rest) != rest.len() {
                return Err(Trouble::NoImage);
            }
            read = read.saturating_add(rest.len() as u64);
            self.files.put(done, part)?;
            done = done.saturating_add(part.len() as u64);
        }
        Ok(self.files.commit()?)
    }
}

/// What people compare before a machine goes by this Table: both have to mean
/// the same one, and the same seat for the machine that is new to it. Shown as
/// a `seal::Fingerprint`.
fn code(table: &RoundTable, newcomer: &Seat) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"Rook: a Round Table to compare");
    hash.update(&table_hash(table));
    if !table.seats().contains(newcomer) {
        hash.update(&newcomer.bytes());
    }
    hash.finalize()
}

fn program() -> Result<Name, vault::Error> {
    Name::new(PROGRAM.as_bytes())
}

fn seat_file() -> Result<Name, vault::Error> {
    Name::new(b"seat")
}

#[cfg(test)]
mod tests;
