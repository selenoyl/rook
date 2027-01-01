//! The other side of [`service`](crate::service): asking the Vault for
//! files, whole or in parts.

use crate::bytes::Reader;
use crate::service::{Info, Listed, MAX_MESSAGE, PART, Question};
use crate::{Area, Error, Name};

/// Carries a question to the Vault and the answer back into `room`. Returns
/// the answer's length, or None if there was none.
pub trait Ask {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize>;
}

/// A file as it was when it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    area: Area,
    name: Name,
    stamp: u64,
    /// In bytes.
    pub length: u64,
}

/// The Vault, as another program sees it.
#[derive(Clone, Copy)]
pub struct Client<A>(pub A);

impl<A: Ask> Client<A> {
    /// Ask, and have `read` make sense of the answer.
    fn ask<T>(
        &self,
        question: Question,
        read: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<T, Error> {
        let mut message = [0; MAX_MESSAGE];
        let length = question.write(&mut message).ok_or(Error::BadQuestion)?;
        let mut room = [0; MAX_MESSAGE];
        let question = message.get(..length).unwrap_or_default();
        let length = self.0.ask(question, &mut room).ok_or(Error::Silent)?;
        let answer = room.get(..length).ok_or(Error::Silent)?;
        match answer.split_first().ok_or(Error::Silent)? {
            (0, answer) => read(answer).ok_or(Error::Silent),
            (&error, _) => Err(Error::from_byte(error).unwrap_or(Error::Silent)),
        }
    }

    pub fn info(&self) -> Result<Info, Error> {
        self.ask(Question::Info, Info::read)
    }

    /// Call `each` for every file in an area.
    pub fn list(&self, area: Area, mut each: impl FnMut(&Listed)) -> Result<(), Error> {
        let mut from = 0;
        loop {
            let next = self.ask(Question::List { area, from }, |answer| {
                let mut records = Reader(answer);
                let mut next = None;
                while records.end().is_none() {
                    let file = Listed::read(&mut records)?;
                    each(&file);
                    next = Some(file.next);
                }
                Some(next)
            })?;
            match next {
                // Always further on, so that this ends whatever is answered.
                Some(next) if next > from => from = next,
                _ => return Ok(()),
            }
        }
    }

    pub fn find(&self, area: Area, name: &Name) -> Result<Found, Error> {
        let name = *name;
        self.ask(Question::Find { area, name }, |answer| {
            let mut from = Reader(answer);
            let (length, stamp) = (from.u64()?, from.u64()?);
            from.end()?;
            Some(Found {
                area,
                name,
                stamp,
                length,
            })
        })
    }

    /// Read a file from byte `offset` on, as far as it or `out` goes.
    /// Returns how many bytes that was. An error if the file isn't the one
    /// that was found any more.
    pub fn read(&self, file: &Found, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        let mut done: usize = 0;
        for part in out.chunks_mut(PART) {
            let question = Question::Read {
                area: file.area,
                name: file.name,
                stamp: file.stamp,
                offset: offset.saturating_add(done as u64),
                length: u16::try_from(part.len()).unwrap_or(u16::MAX),
            };
            let length = self.ask(question, |answer| {
                part.get_mut(..answer.len())?.copy_from_slice(answer);
                Some(answer.len())
            })?;
            done = done.saturating_add(length);
            if length < part.len() {
                break;
            }
        }
        Ok(done)
    }

    /// Read all of a file that fits into `room`.
    pub fn load<'a>(&self, area: Area, name: &Name, room: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let file = self.find(area, name)?;
        let length = usize::try_from(file.length).map_err(|_| Error::TooLong)?;
        let room = room.get_mut(..length).ok_or(Error::TooLong)?;
        if self.read(&file, 0, room)? != length {
            return Err(Error::Changed);
        }
        Ok(room)
    }

    /// Write a whole file, in place of the one by that name if there is one.
    pub fn save(&self, area: Area, name: &Name, bytes: &[u8]) -> Result<(), Error> {
        self.begin(area, name, bytes.len() as u64)?;
        let mut offset: u64 = 0;
        for part in bytes.chunks(PART) {
            self.put(offset, part)?;
            offset = offset.saturating_add(part.len() as u64);
        }
        self.commit()
    }

    /// Start to write a file of `length` bytes; `put` its parts and `commit`.
    /// Until then the one by that name stays.
    pub fn begin(&self, area: Area, name: &Name, length: u64) -> Result<(), Error> {
        let name = *name;
        self.ask(Question::Begin { area, name, length }, nothing)
    }

    /// The next part, at most `PART` bytes. All but the last are whole blocks.
    pub fn put(&self, offset: u64, part: &[u8]) -> Result<(), Error> {
        self.ask(Question::Put { offset, part }, nothing)
    }

    pub fn commit(&self) -> Result<(), Error> {
        self.ask(Question::Commit, nothing)
    }

    pub fn remove(&self, area: Area, name: &Name) -> Result<(), Error> {
        let name = *name;
        self.ask(Question::Remove { area, name }, nothing)
    }

    /// Make a blank disk a Vault.
    pub fn format(&self) -> Result<(), Error> {
        self.ask(Question::Format, nothing)
    }
}

fn nothing(answer: &[u8]) -> Option<()> {
    answer.is_empty().then_some(())
}
