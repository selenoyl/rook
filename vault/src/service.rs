//! What other programs may ask of the Vault, and how it answers.
//!
//! A question is one byte that says what is wanted, then the fields that
//! [`Question`] lists. An answer is one byte, 0 if all went well or else an
//! [`Error`], and then what was asked for. Whoever asks is known by the badge
//! the Keep put on their Writ, and [`may`] says what each is allowed.

use crate::bytes::{Reader, Writer};
use crate::{Area, BlockDevice, Error, File, MAX_NAME, Name, Vault};
use abi::badge;

/// The longest question and the longest answer.
pub const MAX_MESSAGE: usize = abi::MAX_MESSAGE as usize;
/// How much of a file to send or ask for at once: a whole number of blocks
/// that fits in a message with the fields around it.
pub const PART: usize = 15 * crate::BLOCK;

/// Something asked of the Vault. Names are a length byte and the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question<'a> {
    /// What the disk holds. Answer: an [`Info`].
    Info,
    /// The files in an area, from the directory's entry `from` on. Answer: as
    /// many [`Listed`] as fit; ask again from the last one's `next`.
    List {
        area: Area,
        from: u16,
    },
    /// Answer: the file's length u64 and its stamp u64.
    Find {
        area: Area,
        name: Name,
    },
    /// Part of the file with that stamp. Answer: its bytes from `offset` on,
    /// at most `length`.
    Read {
        area: Area,
        name: Name,
        stamp: u64,
        offset: u64,
        length: u16,
    },
    /// Here comes a file of `length` bytes. It takes the place of the one by
    /// that name once it is complete. Each program has one under way at most.
    Begin {
        area: Area,
        name: Name,
        length: u64,
    },
    /// The next part of it. Every part but the last is whole blocks.
    Put {
        offset: u64,
        part: &'a [u8],
    },
    /// That was all of it.
    Commit,
    Remove {
        area: Area,
        name: Name,
    },
    /// Make the blank disk a Vault.
    Format,
}

impl<'a> Question<'a> {
    /// Write the question into `room`. Returns its length, or None if it
    /// doesn't fit.
    pub fn write(&self, room: &mut [u8]) -> Option<usize> {
        let mut out = Writer::new(room);
        let named = |out: &mut Writer, kind: u8, area: Area, name: &Name| {
            let name = name.as_bytes();
            out.put(&[kind, area as u8, u8::try_from(name.len()).ok()?])?;
            out.put(name)
        };
        match self {
            Question::Info => out.put(&[0])?,
            Question::List { area, from } => {
                out.put(&[1, *area as u8])?;
                out.put(&from.to_le_bytes())?;
            }
            Question::Find { area, name } => named(&mut out, 2, *area, name)?,
            Question::Read {
                area,
                name,
                stamp,
                offset,
                length,
            } => {
                named(&mut out, 3, *area, name)?;
                out.put(&stamp.to_le_bytes())?;
                out.put(&offset.to_le_bytes())?;
                out.put(&length.to_le_bytes())?;
            }
            Question::Begin { area, name, length } => {
                named(&mut out, 4, *area, name)?;
                out.put(&length.to_le_bytes())?;
            }
            Question::Put { offset, part } => {
                out.put(&[5])?;
                out.put(&offset.to_le_bytes())?;
                out.put(part)?;
            }
            Question::Commit => out.put(&[6])?,
            Question::Remove { area, name } => named(&mut out, 7, *area, name)?,
            Question::Format => out.put(&[8])?,
        }
        Some(out.used())
    }

    /// Read a question. None if it isn't one.
    pub fn read(question: &'a [u8]) -> Option<Question<'a>> {
        let mut from = Reader(question);
        let kind = from.u8()?;
        let area = |from: &mut Reader| Area::from_byte(from.u8()?);
        let name = |from: &mut Reader| {
            let length = from.u8()?;
            Name::new(from.slice(length.into())?).ok()
        };
        let question = match kind {
            0 => Question::Info,
            1 => Question::List {
                area: area(&mut from)?,
                from: from.u16()?,
            },
            2 => Question::Find {
                area: area(&mut from)?,
                name: name(&mut from)?,
            },
            3 => Question::Read {
                area: area(&mut from)?,
                name: name(&mut from)?,
                stamp: from.u64()?,
                offset: from.u64()?,
                length: from.u16()?,
            },
            4 => Question::Begin {
                area: area(&mut from)?,
                name: name(&mut from)?,
                length: from.u64()?,
            },
            5 => Question::Put {
                offset: from.u64()?,
                part: from.rest(),
            },
            6 => Question::Commit,
            7 => Question::Remove {
                area: area(&mut from)?,
                name: name(&mut from)?,
            },
            8 => Question::Format,
            _ => return None,
        };
        from.end()?;
        Some(question)
    }
}

/// How the Vault is doing. In an answer: three u64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    /// Bytes for files, in all, and those not used yet.
    pub capacity: u64,
    pub free: u64,
    /// Files, in every area.
    pub files: u64,
}

impl Info {
    pub(crate) fn read(answer: &[u8]) -> Option<Info> {
        let mut from = Reader(answer);
        let info = Info {
            capacity: from.u64()?,
            free: from.u64()?,
            files: from.u64()?,
        };
        from.end()?;
        Some(info)
    }
}

/// A file in a listing. In an answer: next u16 ‖ length u64 ‖ name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    pub name: Name,
    pub length: u64,
    /// The directory's entry to go on from.
    pub next: u16,
}

impl Listed {
    /// The longest one is in an answer.
    const MAX: usize = 2 + 8 + 1 + MAX_NAME;

    fn write(&self, out: &mut Writer) -> Option<()> {
        let mut record = [0; Listed::MAX];
        let mut field = Writer::new(&mut record);
        let name = self.name.as_bytes();
        field.put(&self.next.to_le_bytes())?;
        field.put(&self.length.to_le_bytes())?;
        field.put(&[u8::try_from(name.len()).ok()?])?;
        field.put(name)?;
        let length = field.used();
        // All of it or nothing.
        out.put(record.get(..length)?)
    }

    pub(crate) fn read(from: &mut Reader) -> Option<Listed> {
        let (next, length, name) = (from.u16()?, from.u64()?, from.u8()?);
        let name = Name::new(from.slice(name.into())?).ok()?;
        Some(Listed { name, length, next })
    }
}

/// Whether the program with this badge may read an area's files, or change
/// them. Anything not said here is not allowed.
fn may(who: u64, area: Area, change: bool) -> bool {
    match (area, who) {
        (Area::Home, badge::SHELL | badge::CHECK) => true,
        // Raphael puts a release here once he has checked its seal, and
        // Gabriel offers it to other machines.
        (Area::Releases, badge::RAPHAEL) => true,
        (Area::Releases, badge::GABRIEL) => !change,
        (Area::Ledger, badge::RAPHAEL) => true,
        (Area::Keys, badge::GABRIEL) => true,
        _ => false,
    }
}

/// Which upload belongs to the program with this badge.
fn upload_of(who: u64) -> Result<usize, Error> {
    match who {
        badge::SHELL => Ok(0),
        badge::RAPHAEL => Ok(1),
        badge::GABRIEL => Ok(2),
        badge::CHECK => Ok(3),
        _ => Err(Error::NotAllowed),
    }
}

/// The Vault, answering questions.
pub struct Service<D> {
    disk: Option<D>,
    /// The Vault on the disk, or why there is none.
    vault: Result<Vault, Error>,
}

impl<D: BlockDevice> Service<D> {
    /// Open the Vault on `disk`, if there is a disk.
    pub fn new(mut disk: Option<D>) -> Service<D> {
        let vault = match &mut disk {
            Some(disk) => Vault::open(disk),
            None => Err(Error::NoDisk),
        };
        Service { disk, vault }
    }

    /// The Vault, or why there is none.
    pub fn vault(&self) -> Result<&Vault, Error> {
        self.vault.as_ref().map_err(|&e| e)
    }

    /// Answer a question from the program with the badge `who`. The answer
    /// goes into `room`; returns its length.
    pub fn answer(&mut self, who: u64, question: &[u8], room: &mut [u8; MAX_MESSAGE]) -> usize {
        let mut out = Writer::new(room);
        let _ = out.put(&[0]);
        let result = match Question::read(question) {
            Some(question) => self.carry_out(who, question, &mut out),
            None => Err(Error::BadQuestion),
        };
        let used = out.used();
        match result {
            Ok(()) => used,
            Err(e) => {
                room[0] = e as u8;
                1
            }
        }
    }

    fn carry_out(&mut self, who: u64, question: Question, out: &mut Writer) -> Result<(), Error> {
        let disk = self.disk.as_mut().ok_or(Error::NoDisk)?;
        let allow = |area: Area, change: bool| {
            may(who, area, change)
                .then_some(())
                .ok_or(Error::NotAllowed)
        };
        // Every answer but a part of a file is far shorter than the room.
        let mut put = |bytes: &[u8]| out.put(bytes).ok_or(Error::BadQuestion);
        match question {
            Question::Info => {
                // A disk that failed before may be well again.
                if matches!(self.vault, Err(Error::Device)) {
                    self.vault = Vault::open(disk);
                }
                let vault = self.vault.as_ref().map_err(|&e| e)?;
                let bytes = |blocks: u64| blocks.saturating_mul(crate::BLOCK as u64);
                put(&bytes(vault.capacity()).to_le_bytes())?;
                put(&bytes(vault.free_blocks()).to_le_bytes())?;
                put(&(vault.files().count() as u64).to_le_bytes())
            }
            Question::List { area, from } => {
                allow(area, false)?;
                let vault = self.vault.as_ref().map_err(|&e| e)?;
                for (next, file) in (1..).zip(vault.entries()).skip(from.into()) {
                    let Some(File { name, length, .. }) = file.filter(|f| f.area == area) else {
                        continue;
                    };
                    let listed = Listed { name, length, next };
                    if listed.write(out).is_none() {
                        break;
                    }
                }
                Ok(())
            }
            Question::Find { area, name } => {
                allow(area, false)?;
                let vault = self.vault.as_ref().map_err(|&e| e)?;
                let file = vault.find(area, &name)?;
                put(&file.length.to_le_bytes())?;
                put(&file.stamp.to_le_bytes())
            }
            Question::Read {
                area,
                name,
                stamp,
                offset,
                length,
            } => {
                allow(area, false)?;
                let vault = self.vault.as_ref().map_err(|&e| e)?;
                let file = vault.find(area, &name)?;
                if file.stamp != stamp {
                    return Err(Error::Changed);
                }
                out.fill(|room| {
                    let length = room.len().min(length.into());
                    let room = room.get_mut(..length).unwrap_or_default();
                    vault.read(disk, &file, offset, room)
                })
            }
            Question::Begin { area, name, length } => {
                allow(area, true)?;
                let vault = self.vault.as_mut().map_err(|e| *e)?;
                vault.begin(upload_of(who)?, area, &name, length)
            }
            Question::Put { offset, part } => {
                let vault = self.vault.as_mut().map_err(|e| *e)?;
                vault.put(disk, upload_of(who)?, offset, part)
            }
            Question::Commit => {
                let vault = self.vault.as_mut().map_err(|e| *e)?;
                let result = vault.commit(disk, upload_of(who)?);
                self.settle(result)
            }
            Question::Remove { area, name } => {
                allow(area, true)?;
                let vault = self.vault.as_mut().map_err(|e| *e)?;
                let result = vault.remove(disk, area, &name);
                self.settle(result)
            }
            Question::Format => {
                // Only for a person to decide.
                if who != badge::SHELL {
                    return Err(Error::NotAllowed);
                }
                self.vault = Ok(Vault::format(disk)?);
                Ok(())
            }
        }
    }

    /// If the disk failed in the middle of a change, see what it holds now.
    fn settle(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        if result == Err(Error::Device)
            && let Some(disk) = &mut self.disk
        {
            self.vault = Vault::open(disk);
        }
        result
    }
}

#[cfg(test)]
impl<D> Service<D> {
    pub fn into_disk(self) -> Option<D> {
        self.disk
    }

    pub fn disk_mut(&mut self) -> Option<&mut D> {
        self.disk.as_mut()
    }
}
