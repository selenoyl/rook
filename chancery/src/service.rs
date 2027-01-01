//! What the chancellor does for the shell, and how it asks him.
//!
//! A question is its kind, one byte, and what goes with it. An answer is 0 and
//! what was asked for, or else says what went wrong: a [`Trouble`], and the
//! Vault's or Gabriel's own trouble after it if it was theirs.

use crate::request::read_bool;
use crate::{Allies, Chancellor, Host, Summary};
use abi::badge;
use core::fmt::{Display, Formatter};
use gatehouse::{Reader, Writer};
use vault::Name;
use vault::client::Ask;

/// The longest question, and the longest answer.
pub const MAX_QUESTION: usize = 1 + 32;
pub const MAX_ANSWER: usize = 1 + 1 + 32;

enum Question {
    /// Which Round Table does this machine go by?
    Look,
    /// Go by the same one as the ally by this name.
    Share { with: Name },
    /// Approve the release that came with the boot image.
    Seal,
    /// Go by none any more.
    Leave,
}

impl Question {
    fn write(&self, room: &mut [u8]) -> Option<usize> {
        let mut out = Writer::new(room);
        match self {
            Question::Look => out.put(&[0])?,
            Question::Share { with } => {
                out.put(&[1])?;
                out.put(with.padded())?;
            }
            Question::Seal => out.put(&[2])?,
            Question::Leave => out.put(&[3])?,
        }
        Some(out.used())
    }

    fn read(question: &[u8]) -> Option<Question> {
        let mut from = Reader(question);
        let question = match from.u8()? {
            0 => Question::Look,
            1 => Question::Share {
                with: Name::from_padded(from.array()?)?,
            },
            2 => Question::Seal,
            3 => Question::Leave,
            _ => return None,
        };
        from.end()?;
        Some(question)
    }
}

/// How it went with the ally's Round Table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shared {
    /// The ally says nothing of a Table yet. Somebody has to ask for the same
    /// at that machine.
    NotYet,
    /// Both go by the same one already.
    Already,
    /// This machine goes by one, and it is up to the person at the ally now,
    /// where the same `seal::Fingerprint` of this code has to be.
    TheirTurn { code: [u8; 32] },
    /// Both go by the same one now.
    Done { seated: bool },
    /// The person at this machine didn't want that.
    Declined,
}

impl Shared {
    fn write(self, out: &mut Writer) -> Option<()> {
        match self {
            Shared::NotYet => out.put(&[0]),
            Shared::Already => out.put(&[1]),
            Shared::TheirTurn { code } => {
                out.put(&[2])?;
                out.put(&code)
            }
            Shared::Done { seated } => out.put(&[3, seated.into()]),
            Shared::Declined => out.put(&[4]),
        }
    }

    fn read(from: &mut Reader) -> Option<Shared> {
        Some(match from.u8()? {
            0 => Shared::NotYet,
            1 => Shared::Already,
            2 => Shared::TheirTurn {
                code: *from.array()?,
            },
            3 => Shared::Done {
                seated: read_bool(from)?,
            },
            4 => Shared::Declined,
            _ => return None,
        })
    }
}

/// Why the chancellor couldn't do what he was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    Vault(vault::Error),
    Ally(tidings::Trouble),
    /// This machine goes by no Round Table.
    NoTable,
    /// None of its seats is this machine's.
    NoSeat,
    /// The ally goes by another one.
    AnotherTable,
    /// What the ally wants for a Table can't be one.
    BadTable,
    /// It takes more than one seat to approve, and there is no way to gather
    /// them yet.
    MoreSeats,
    /// A seal that was just made doesn't hold.
    BadSeal,
    /// There is nothing to approve.
    NoImage,
    /// The machine has no random numbers, so he can make no seat.
    NoRandom,
    /// Whoever asks has no right to do that.
    NotAllowed,
    /// The question makes no sense.
    BadQuestion,
    /// The chancellor doesn't answer.
    Silent,
}

impl From<vault::Error> for Trouble {
    fn from(why: vault::Error) -> Trouble {
        Trouble::Vault(why)
    }
}

impl From<tidings::Trouble> for Trouble {
    fn from(why: tidings::Trouble) -> Trouble {
        Trouble::Ally(why)
    }
}

impl Trouble {
    /// Those that are his own, from number 3 on.
    const OWN: [Trouble; 11] = [
        Trouble::NoTable,
        Trouble::NoSeat,
        Trouble::AnotherTable,
        Trouble::BadTable,
        Trouble::MoreSeats,
        Trouble::BadSeal,
        Trouble::NoImage,
        Trouble::NoRandom,
        Trouble::NotAllowed,
        Trouble::BadQuestion,
        Trouble::Silent,
    ];

    fn bytes(self) -> [u8; 2] {
        match self {
            Trouble::Vault(why) => [1, why as u8],
            Trouble::Ally(why) => [2, why as u8],
            own => {
                let mut numbers = (3..).zip(Trouble::OWN);
                let found = numbers.find(|(_, trouble)| *trouble == own);
                [found.map_or(u8::MAX, |(number, _)| number), 0]
            }
        }
    }

    fn from_bytes(bytes: [u8; 2]) -> Option<Trouble> {
        match bytes {
            [1, why] => vault::Error::from_byte(why).map(Trouble::Vault),
            [2, why] => tidings::Trouble::from_byte(why).map(Trouble::Ally),
            [number, 0] => {
                let own = usize::from(number).checked_sub(3)?;
                Trouble::OWN.get(own).copied()
            }
            _ => None,
        }
    }
}

impl Display for Trouble {
    fn fmt(&self, f: &mut Formatter) -> core::fmt::Result {
        f.write_str(match self {
            Trouble::Vault(why) => return why.fmt(f),
            Trouble::Ally(why) => return why.fmt(f),
            Trouble::NoTable => {
                "there is no Round Table here yet; 'table NAME' shares one with an ally"
            }
            Trouble::NoSeat => "this Rook has no seat at its Round Table, so it can't approve",
            Trouble::AnotherTable => "that ally has another Round Table; 'leave' yours to join it",
            Trouble::BadTable => "the seat that ally wants to have is this Rook's own",
            Trouble::MoreSeats => "this takes more than one seat, and Rook can't gather them yet",
            Trouble::BadSeal => "the seal went wrong, so nothing was sealed",
            Trouble::NoImage => "the release in the boot image can't be read",
            Trouble::NoRandom => "this processor has no random numbers to make a key from",
            Trouble::NotAllowed => "that is not allowed",
            Trouble::BadQuestion => "the chancellor did not understand",
            Trouble::Silent => "the chancellor doesn't answer",
        })
    }
}

impl core::error::Error for Trouble {}

impl<A: Ask, B: Allies, H: Host> Chancellor<A, B, H> {
    /// Answer the program with this badge. The answer goes into `room`;
    /// returns its length. That can take as long as a person takes.
    pub fn serve(&self, who: u64, question: &[u8], room: &mut [u8; MAX_ANSWER]) -> usize {
        let mut out = Writer::new(room);
        let _ = out.put(&[0]);
        let done = match Question::read(question) {
            _ if who != badge::SHELL => Err(Trouble::NotAllowed),
            Some(question) => self.answer(question, &mut out),
            None => Err(Trouble::BadQuestion),
        };
        let length = out.used();
        let Err(why) = done else {
            return length;
        };
        let mut out = Writer::new(room);
        let _ = out.put(&why.bytes());
        out.used()
    }

    fn answer(&self, question: Question, out: &mut Writer) -> Result<(), Trouble> {
        let written = match question {
            Question::Look => match self.look()? {
                Some(table) => table.write(out),
                None => Some(()),
            },
            Question::Share { with } => self.share(with)?.write(out),
            Question::Seal => out.put(&[self.seal()?.into()]),
            Question::Leave => out.put(&[self.leave()?.into()]),
        };
        written.ok_or(Trouble::BadQuestion)
    }
}

/// The chancellor, as the shell sees him.
#[derive(Clone, Copy)]
pub struct Client<A>(pub A);

impl<A: Ask> Client<A> {
    /// Ask, and have `read` make sense of the answer.
    fn ask<T>(
        &self,
        question: Question,
        read: impl FnOnce(&mut Reader) -> Option<T>,
    ) -> Result<T, Trouble> {
        let mut message = [0; MAX_QUESTION];
        let length = question.write(&mut message).ok_or(Trouble::BadQuestion)?;
        let question = message.get(..length).ok_or(Trouble::BadQuestion)?;
        let mut room = [0; MAX_ANSWER];
        let length = self.0.ask(question, &mut room).ok_or(Trouble::Silent)?;
        let answer = room.get(..length).ok_or(Trouble::Silent)?;
        match answer.split_first() {
            Some((0, answer)) => {
                let mut from = Reader(answer);
                let done = read(&mut from).ok_or(Trouble::Silent)?;
                from.end().ok_or(Trouble::Silent)?;
                Ok(done)
            }
            _ => {
                let why = answer.try_into().ok().and_then(Trouble::from_bytes);
                Err(why.unwrap_or(Trouble::Silent))
            }
        }
    }

    /// The Round Table that this machine goes by, if there is one.
    pub fn look(&self) -> Result<Option<Summary>, Trouble> {
        self.ask(Question::Look, |from| match from.end() {
            Some(()) => Some(None),
            None => Summary::read(from).map(Some),
        })
    }

    /// Go by the same Table as this ally. If the ally has none either, the two
    /// found one. Either way somebody has to ask for the same over there: until
    /// then, ask again.
    pub fn share(&self, with: Name) -> Result<Shared, Trouble> {
        self.ask(Question::Share { with }, Shared::read)
    }

    /// Approve the release that came with the boot image. Returns whether the
    /// person at the machine did.
    pub fn seal(&self) -> Result<bool, Trouble> {
        self.ask(Question::Seal, read_bool)
    }

    /// Go by no Table any more. Returns whether the person at the machine
    /// wanted that.
    pub fn leave(&self) -> Result<bool, Trouble> {
        self.ask(Question::Leave, read_bool)
    }
}
