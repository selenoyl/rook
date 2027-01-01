//! What the chancellor has the porter ask the person at the machine.
//!
//! The porter gets the facts, and says them in his own words. So nobody can
//! have him show a text that says something else.

use abi::Release;
use gatehouse::{Reader, Writer};
use seal::RoundTable;
use vault::Name;

/// A Round Table, as far as a person wants to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub seats: u8,
    /// How many of them it takes to approve an update.
    pub needed: u8,
    /// Whether one of them is this machine's.
    pub seated: bool,
}

impl Summary {
    pub fn of(table: &RoundTable, seated: bool) -> Summary {
        Summary {
            seats: u8::try_from(table.seats().len()).unwrap_or(u8::MAX),
            needed: table.threshold(),
            seated,
        }
    }

    pub(crate) fn write(&self, out: &mut Writer) -> Option<()> {
        out.put(&[self.seats, self.needed, self.seated.into()])
    }

    pub(crate) fn read(from: &mut Reader) -> Option<Summary> {
        Some(Summary {
            seats: from.u8()?,
            needed: from.u8()?,
            seated: read_bool(from)?,
        })
    }
}

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let Summary {
            seats,
            needed,
            seated,
        } = self;
        let ours = if *seated { "one" } else { "none" };
        write!(f, "{seats} seats, and {ours} of them is this Rook's. ")?;
        match (needed, seats) {
            (1, 2) => f.write_str("Either can approve an update."),
            (1, _) => f.write_str("Any of them can approve an update."),
            _ => write!(f, "It takes {needed} to approve an update."),
        }
    }
}

/// Something that takes a person, and the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Go by this Round Table, like the ally by this name, if that one shows
    /// the same `seal::Fingerprint` of this code.
    Table {
        with: Name,
        summary: Summary,
        code: [u8; 32],
    },
    /// Approve a release, for everyone who goes by the same Table.
    Seal {
        program: Name,
        release: Release,
        /// The hash of its image.
        hash: [u8; 32],
    },
    /// Go by no Table any more, and give up the seat, if there is one.
    Leave { seated: bool },
}

impl Request {
    /// The longest one, as bytes.
    pub const MAX: usize = 1 + 32 + 8 + 32;

    /// Write it into `room`. Returns its length, or None if it doesn't fit.
    pub fn write(&self, room: &mut [u8]) -> Option<usize> {
        let mut out = Writer::new(room);
        match self {
            Request::Table {
                with,
                summary,
                code,
            } => {
                out.put(&[1])?;
                out.put(with.padded())?;
                summary.write(&mut out)?;
                out.put(code)?;
            }
            Request::Seal {
                program,
                release,
                hash,
            } => {
                out.put(&[2])?;
                out.put(program.padded())?;
                out.put(&release.0.to_le_bytes())?;
                out.put(hash)?;
            }
            Request::Leave { seated } => out.put(&[3, (*seated).into()])?,
        }
        Some(out.used())
    }

    /// Read one. None if it isn't one.
    pub fn read(bytes: &[u8]) -> Option<Request> {
        let mut from = Reader(bytes);
        let request = match from.u8()? {
            1 => Request::Table {
                with: Name::from_padded(from.array()?)?,
                summary: Summary::read(&mut from)?,
                code: *from.array()?,
            },
            2 => Request::Seal {
                program: Name::from_padded(from.array()?)?,
                release: Release(from.u64()?),
                hash: *from.array()?,
            },
            3 => Request::Leave {
                seated: read_bool(&mut from)?,
            },
            _ => return None,
        };
        from.end()?;
        Some(request)
    }
}

pub(crate) fn read_bool(from: &mut Reader) -> Option<bool> {
    match from.u8()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}
