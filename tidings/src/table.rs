//! The Round Table that this machine goes by, as it is in the Vault, and what
//! one ally tells another of it.
//!
//! Its seats approve updates (see `seal`). Two allies found it: each makes a
//! seat, tells the other one, and with the same two seats both have the same
//! Table. A third one can take on a Table that is there already.
//!
//! In the Vault's `table` area are:
//!
//! - `table`, the Table, as `seal` writes it;
//! - `seat`, the public half of the seat that this machine has or wants to
//!   have, and the ally it was made for: magic "ROOKSEAT" ‖ seat [64] ‖
//!   name [32];
//! - and by the name of its program each release that this machine has sealed
//!   for the Table.
//!
//! Only the chancellor writes there. None of it is a secret. What an ally says
//! can't be believed without more: the people have to compare the Table's
//! fingerprint.

use gatehouse::{Reader, Writer};
use seal::{MAX_TABLE, RoundTable, SEAT_LEN, Seat};
use vault::client::{Ask, Client};
use vault::{Area, Error, Name};

const SEAT: &[u8; 8] = b"ROOKSEAT";

/// What an ally says when it is asked for its Round Table.
#[derive(Clone, PartialEq, Eq)]
#[expect(clippy::large_enum_variant, reason = "there is no heap to put it on")]
pub enum Reply {
    /// It goes by this one.
    Table(RoundTable),
    /// It has none yet, and would found one with us, where this is its seat.
    Seat(Seat),
}

impl Reply {
    pub(crate) fn write(&self, room: &mut [u8]) -> Option<usize> {
        match self {
            Reply::Table(table) => table.write(room),
            Reply::Seat(seat) => {
                let mut out = Writer::new(room);
                out.put(SEAT)?;
                out.put(&seat.bytes())?;
                Some(out.used())
            }
        }
    }

    /// Read an ally's answer. None if it makes no sense.
    pub fn read(answer: &[u8]) -> Option<Reply> {
        if let Some(table) = RoundTable::read(answer) {
            return Some(Reply::Table(table));
        }
        let mut from = Reader(answer);
        if from.array()? != SEAT {
            return None;
        }
        let seat = Seat::from_bytes(from.array()?)?;
        from.end()?;
        Some(Reply::Seat(seat))
    }
}

/// What to tell the ally by this name. Nothing if this machine has no Table,
/// and doesn't want one with that ally either.
pub fn tell(files: &Client<impl Ask>, ally: &Name) -> Option<Reply> {
    if let Some(table) = load(files).ok()? {
        return Some(Reply::Table(table));
    }
    let Invitation { seat, with } = Invitation::load(files).ok()??;
    (with == *ally).then_some(Reply::Seat(seat))
}

/// The Table that this machine goes by, if it has one.
pub fn load(files: &Client<impl Ask>) -> Result<Option<RoundTable>, Error> {
    let mut room = [0; MAX_TABLE];
    let bytes = match files.load(Area::Table, &Name::new(b"table")?, &mut room) {
        Err(Error::NotFound) => return Ok(None),
        // It was never written like that.
        Err(Error::TooLong) => return Err(Error::Damaged),
        read => read?,
    };
    RoundTable::read(bytes).ok_or(Error::Damaged).map(Some)
}

/// Go by this one from now on, or by none.
pub fn save(files: &Client<impl Ask>, table: Option<&RoundTable>) -> Result<(), Error> {
    let name = Name::new(b"table")?;
    let Some(table) = table else {
        return gone(files.remove(Area::Table, &name));
    };
    let mut room = [0; MAX_TABLE];
    let length = table.write(&mut room).ok_or(Error::TooLong)?;
    let bytes = room.get(..length).ok_or(Error::TooLong)?;
    files.save(Area::Table, &name, bytes)
}

/// It is fine if it wasn't there.
pub fn gone(removed: Result<(), Error>) -> Result<(), Error> {
    match removed {
        Err(Error::NotFound) => Ok(()),
        removed => removed,
    }
}

/// The seat that this machine has at a Table it founded with an ally, or wants
/// to have at one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Invitation {
    pub seat: Seat,
    pub with: Name,
}

impl Invitation {
    const LENGTH: usize = 8 + SEAT_LEN + 32;

    pub fn load(files: &Client<impl Ask>) -> Result<Option<Invitation>, Error> {
        let mut room = [0; Invitation::LENGTH];
        match files.load(Area::Table, &Name::new(b"seat")?, &mut room) {
            Err(Error::NotFound) => Ok(None),
            Err(Error::TooLong) => Err(Error::Damaged),
            read => Invitation::read(read?).ok_or(Error::Damaged).map(Some),
        }
    }

    /// Have allies hear of this one, or of none.
    pub fn save(files: &Client<impl Ask>, this: Option<&Invitation>) -> Result<(), Error> {
        let name = Name::new(b"seat")?;
        let Some(Invitation { seat, with }) = this else {
            return gone(files.remove(Area::Table, &name));
        };
        let mut room = [0; Invitation::LENGTH];
        let mut out = Writer::new(&mut room);
        for field in [&SEAT[..], &seat.bytes(), with.padded()] {
            out.put(field).ok_or(Error::TooLong)?;
        }
        files.save(Area::Table, &name, &room)
    }

    fn read(bytes: &[u8]) -> Option<Invitation> {
        let mut from = Reader(bytes);
        if from.array()? != SEAT {
            return None;
        }
        let (seat, with) = (Seat::from_bytes(from.array()?)?, from.array()?);
        from.end()?;
        Some(Invitation {
            seat,
            with: Name::from_padded(with)?,
        })
    }
}
