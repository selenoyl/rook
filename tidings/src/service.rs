//! What Gabriel does for the other programs on this machine, and for whom.
//!
//! The shell has him castle, and keeps the list of allies. Raphael asks the
//! allies for newer releases, and the chancellor for their Round Table. None
//! of them ever sees a key.
//!
//! A question is its kind, one byte, and what goes with it. An answer is 0
//! and what was asked for, or the number of a [`Trouble`].

use crate::castling::Progress;
use crate::table::Reply;
use crate::trade::{self, MAX_QUESTION, Offer};
use abi::{INTERFACE, MAX_MESSAGE, Release, badge};
use drawbridge::Code;
use gatehouse::{Reader, Writer};
use vault::Name;
use vault::client::Ask;

/// The longest question or answer.
const MAX: usize = MAX_MESSAGE as usize;

/// What a program asks Gabriel.
pub(crate) enum Question<'a> {
    /// Is there a network card?
    Card,
    /// Look for a machine that is castling, and make it an ally by this name.
    Castle {
        name: Name,
    },
    /// How far has that come?
    Castling,
    /// The code is the same on both screens.
    Accept,
    /// It isn't, or nobody wants to wait any longer.
    Cancel,
    /// The first ally whose place is `from` or after it.
    Ally {
        from: u8,
    },
    Forget {
        name: Name,
    },
    /// Put a question to an ally.
    Ask {
        place: u8,
        question: &'a [u8],
    },
}

impl<'a> Question<'a> {
    fn write(&self, room: &mut [u8]) -> Option<usize> {
        let mut out = Writer::new(room);
        match self {
            Question::Card => out.put(&[0])?,
            Question::Castle { name } => {
                out.put(&[1])?;
                out.put(name.padded())?;
            }
            Question::Castling => out.put(&[2])?,
            Question::Accept => out.put(&[3])?,
            Question::Cancel => out.put(&[4])?,
            Question::Ally { from } => out.put(&[5, *from])?,
            Question::Forget { name } => {
                out.put(&[6])?;
                out.put(name.padded())?;
            }
            Question::Ask { place, question } => {
                out.put(&[7, *place])?;
                out.put(question)?;
            }
        }
        Some(out.used())
    }

    pub fn read(question: &'a [u8]) -> Option<Question<'a>> {
        let mut from = Reader(question);
        let question = match from.u8()? {
            0 => Question::Card,
            1 => Question::Castle {
                name: Name::from_padded(from.array()?)?,
            },
            2 => Question::Castling,
            3 => Question::Accept,
            4 => Question::Cancel,
            5 => Question::Ally { from: from.u8()? },
            6 => Question::Forget {
                name: Name::from_padded(from.array()?)?,
            },
            7 => Question::Ask {
                place: from.u8()?,
                question: from.rest(),
            },
            _ => return None,
        };
        from.end()?;
        Some(question)
    }

    /// Whether the program with this badge may ask that.
    pub fn is_for(&self, who: u64) -> bool {
        match self {
            Question::Card => true,
            Question::Ally { .. } => {
                matches!(who, badge::SHELL | badge::RAPHAEL | badge::CHANCELLOR)
            }
            Question::Ask { .. } => who == badge::RAPHAEL || who == badge::CHANCELLOR,
            _ => who == badge::SHELL,
        }
    }
}

/// Why Gabriel couldn't do what he was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Trouble {
    NoCard = 1,
    /// There is no such ally.
    NoAlly = 2,
    /// Another ally has that name.
    NameTaken = 3,
    /// There are as many allies as there can be.
    Full = 4,
    /// The ally doesn't answer.
    NoAnswer = 5,
    /// The book of allies can't be read or written.
    Book = 6,
    /// There is no code to accept.
    NoCode = 7,
    /// Whoever asks has no right to do that.
    NotAllowed = 8,
    /// The question makes no sense.
    BadQuestion = 9,
    /// Gabriel doesn't answer.
    Silent = 10,
    /// The machine has no random numbers, so he can keep no secrets.
    NoRandom = 11,
}

impl Trouble {
    const ALL: [Trouble; 11] = [
        Trouble::NoCard,
        Trouble::NoAlly,
        Trouble::NameTaken,
        Trouble::Full,
        Trouble::NoAnswer,
        Trouble::Book,
        Trouble::NoCode,
        Trouble::NotAllowed,
        Trouble::BadQuestion,
        Trouble::Silent,
        Trouble::NoRandom,
    ];

    pub fn from_byte(byte: u8) -> Option<Trouble> {
        Trouble::ALL.into_iter().find(|&t| t as u8 == byte)
    }
}

impl core::fmt::Display for Trouble {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(match self {
            Trouble::NoCard => {
                "there is no network card that Rook can use; in Hyper-V, add a legacy adapter"
            }
            Trouble::NoAlly => "there is no ally by that name",
            Trouble::NameTaken => "another ally has that name",
            Trouble::Full => "there is no room for another ally",
            Trouble::NoAnswer => "the ally doesn't answer",
            Trouble::Book => "the disk failed, so the allies can't be reached",
            Trouble::NoCode => "there is nothing to accept any more",
            Trouble::NotAllowed => "that is not allowed",
            Trouble::BadQuestion => "Gabriel did not understand",
            Trouble::Silent => "Gabriel doesn't answer",
            Trouble::NoRandom => "this processor has no random numbers to make keys from",
        })
    }
}

impl core::error::Error for Trouble {}

/// What [`Progress`] looks like in an answer: its number, and the code.
pub(crate) fn write_progress(progress: Progress, out: &mut Writer) -> Option<()> {
    match progress {
        Progress::Idle => out.put(&[0]),
        Progress::Seeking => out.put(&[1]),
        Progress::Found => out.put(&[2]),
        Progress::Agreed(Code(code)) => {
            out.put(&[3])?;
            out.put(&code.to_le_bytes())
        }
    }
}

fn read_progress(from: &mut Reader) -> Option<Progress> {
    Some(match from.u8()? {
        0 => Progress::Idle,
        1 => Progress::Seeking,
        2 => Progress::Found,
        3 => Progress::Agreed(Code(from.u32()?)),
        _ => return None,
    })
}

/// Gabriel, as another program sees him.
#[derive(Clone, Copy)]
pub struct Client<A>(pub A);

impl<A: Ask> Client<A> {
    /// Ask, and have `read` make sense of the answer.
    fn ask_him<T>(
        &self,
        question: Question,
        read: impl FnOnce(&mut Reader) -> Option<T>,
    ) -> Result<T, Trouble> {
        let mut message = [0; MAX_QUESTION + 2];
        let length = question.write(&mut message).ok_or(Trouble::BadQuestion)?;
        let question = message.get(..length).ok_or(Trouble::BadQuestion)?;
        let mut room = [0; MAX];
        let length = self.0.ask(question, &mut room).ok_or(Trouble::Silent)?;
        let mut answer = Reader(room.get(..length).ok_or(Trouble::Silent)?);
        match answer.u8().ok_or(Trouble::Silent)? {
            0 => {
                let done = read(&mut answer).ok_or(Trouble::Silent)?;
                answer.end().ok_or(Trouble::Silent)?;
                Ok(done)
            }
            trouble => Err(Trouble::from_byte(trouble).unwrap_or(Trouble::Silent)),
        }
    }

    /// Whether there is a network card. It is trouble if there is none.
    pub fn card(&self) -> Result<(), Trouble> {
        self.ask_him(Question::Card, |_| Some(()))
    }

    /// Look for a machine whose people are castling too, to have it as an
    /// ally by this name.
    pub fn castle(&self, name: Name) -> Result<(), Trouble> {
        self.ask_him(Question::Castle { name }, |_| Some(()))
    }

    pub fn castling(&self) -> Result<Progress, Trouble> {
        self.ask_him(Question::Castling, read_progress)
    }

    /// The same code is on both screens, say the people. Returns whether the
    /// ally will still be known after a restart.
    pub fn accept(&self) -> Result<bool, Trouble> {
        self.ask_him(Question::Accept, |answer| Some(answer.u8()? == 1))
    }

    pub fn cancel(&self) -> Result<(), Trouble> {
        self.ask_him(Question::Cancel, |_| Some(()))
    }

    /// The first ally whose place is `from` or after it, and that place.
    pub fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, Trouble> {
        self.ask_him(Question::Ally { from }, |answer| {
            if answer.end().is_some() {
                return Some(None);
            }
            Some(Some((answer.u8()?, Name::from_padded(answer.array()?)?)))
        })
    }

    pub fn forget(&self, name: Name) -> Result<(), Trouble> {
        self.ask_him(Question::Forget { name }, |_| Some(()))
    }

    /// Ask the ally in this place which Round Table it goes by. None if it has
    /// none, and doesn't want to found one with us.
    pub fn table(&self, place: u8) -> Result<Option<Reply>, Trouble> {
        self.ask_ally(place, trade::Question::Table, |it| {
            if it.is_empty() {
                return Some(None);
            }
            Some(Some(Reply::read(it)?))
        })
    }

    /// Ask the ally in this place which release of a program it has.
    pub fn offer(&self, place: u8, program: Name) -> Result<Option<Offer>, Trouble> {
        let interface = INTERFACE;
        self.ask_ally(place, trade::Question::Offer { program, interface }, |it| {
            if it.is_empty() {
                return Some(None);
            }
            Some(Some(Offer::read(it)?))
        })
    }

    /// Have the ally in this place send part of a release's package. Returns
    /// how many bytes of `room` it filled.
    pub fn part(
        &self,
        place: u8,
        program: Name,
        release: Release,
        offset: u64,
        room: &mut [u8],
    ) -> Result<usize, Trouble> {
        let part = trade::Question::Part {
            program,
            release,
            offset,
            length: u16::try_from(room.len()).unwrap_or(u16::MAX),
        };
        self.ask_ally(place, part, |bytes| {
            room.get_mut(..bytes.len())?.copy_from_slice(bytes);
            Some(bytes.len())
        })
    }

    fn ask_ally<T>(
        &self,
        place: u8,
        question: trade::Question,
        read: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<T, Trouble> {
        let mut message = [0; MAX_QUESTION];
        let length = question.write(&mut message).ok_or(Trouble::BadQuestion)?;
        let question = message.get(..length).ok_or(Trouble::BadQuestion)?;
        self.ask_him(Question::Ask { place, question }, |answer| {
            read(answer.rest())
        })
    }
}
