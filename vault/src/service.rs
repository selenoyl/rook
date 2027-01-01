//! What other programs may ask of the Vault, and how it answers.
//!
//! A question is one byte that says what is wanted, then the fields that
//! [`Question`] lists. An answer is one byte, 0 if all went well or else an
//! [`Error`], and then what was asked for. Whoever asks is known by the badge
//! the Keep put on their Writ, and [`may`] says what each is allowed.

use crate::{Area, BlockDevice, DATA, Error, File, Locksmith, MAX_NAME, Name, Vault};
use abi::badge;
use gatehouse::{Reader, Writer};

/// The longest question and the longest answer.
pub const MAX_MESSAGE: usize = abi::MAX_MESSAGE as usize;
/// How much of a file to send or ask for at once: what a whole number of
/// blocks hold, and it fits in a message with the fields around it.
pub const PART: usize = 16 * DATA;

/// Something asked of the Vault. Names and passwords are a length byte and
/// then the text. It can't be printed, as it may hold a password.
#[derive(Clone, Copy, PartialEq, Eq)]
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
    /// The next part of it. Every part but the last is a multiple of `DATA`.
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
    /// Make the blank disk a Vault with this password. Answer: its spare key.
    Format {
        password: &'a [u8],
    },
    /// Open the Vault with its password or its spare key.
    Unlock {
        password: &'a [u8],
    },
    /// Forget every key, until someone unlocks it again. Files that are
    /// arriving are dropped.
    Lock,
    /// Give the Vault another password.
    SetPassword {
        old: &'a [u8],
        new: &'a [u8],
    },
    /// Make a new spare key, and have the old one open nothing any more.
    /// Answer: the new one.
    NewSpare {
        password: &'a [u8],
    },
    /// Is this the password, or the spare key?
    Recognize {
        password: &'a [u8],
    },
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
        let secret = |out: &mut Writer, password: &[u8]| {
            out.put(&[u8::try_from(password.len()).ok()?])?;
            out.put(password)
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
            Question::Format { password } => {
                out.put(&[8])?;
                secret(&mut out, password)?;
            }
            Question::Unlock { password } => {
                out.put(&[9])?;
                secret(&mut out, password)?;
            }
            Question::Lock => out.put(&[10])?,
            Question::SetPassword { old, new } => {
                out.put(&[11])?;
                secret(&mut out, old)?;
                secret(&mut out, new)?;
            }
            Question::NewSpare { password } => {
                out.put(&[12])?;
                secret(&mut out, password)?;
            }
            Question::Recognize { password } => {
                out.put(&[13])?;
                secret(&mut out, password)?;
            }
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
        let secret = |from: &mut Reader<'a>| {
            let length = from.u8()?;
            from.slice(length.into())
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
            8 => Question::Format {
                password: secret(&mut from)?,
            },
            9 => Question::Unlock {
                password: secret(&mut from)?,
            },
            10 => Question::Lock,
            11 => Question::SetPassword {
                old: secret(&mut from)?,
                new: secret(&mut from)?,
            },
            12 => Question::NewSpare {
                password: secret(&mut from)?,
            },
            13 => Question::Recognize {
                password: secret(&mut from)?,
            },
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
        // Raphael goes by the Table, and Gabriel tells allies about it. Both
        // take it from the chancellor, and nobody but him has use for a seat.
        (Area::Table, badge::RAPHAEL | badge::GABRIEL) => !change,
        (Area::Table | Area::Seat, badge::CHANCELLOR) => true,
        _ => false,
    }
}

/// Whether the program with this badge may lock the Vault and change how it
/// opens. Only the porter may, as he is the one who sees passwords.
fn keeps_the_key(who: u64) -> Result<(), Error> {
    match who {
        badge::PORTER => Ok(()),
        _ => Err(Error::NotAllowed),
    }
}

/// Which upload belongs to the program with this badge.
fn upload_of(who: u64) -> Result<usize, Error> {
    match who {
        badge::SHELL => Ok(0),
        badge::RAPHAEL => Ok(1),
        badge::GABRIEL => Ok(2),
        badge::CHECK => Ok(3),
        badge::CHANCELLOR => Ok(4),
        _ => Err(Error::NotAllowed),
    }
}

/// The Vault, answering questions.
pub struct Service<'a, D> {
    disk: Option<D>,
    /// The Vault on the disk, or why it isn't open.
    vault: Result<Vault, Error>,
    smith: Locksmith<'a>,
}

impl<'a, D: BlockDevice> Service<'a, D> {
    /// See what is on `disk`, if there is a disk.
    pub fn new(mut disk: Option<D>, smith: Locksmith<'a>) -> Service<'a, D> {
        let vault = Err(match &mut disk {
            Some(disk) => Vault::look(disk),
            None => Error::NoDisk,
        });
        Service { disk, vault, smith }
    }

    /// The Vault, or why it isn't open.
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
        let Service { disk, vault, smith } = self;
        let disk = disk.as_mut().ok_or(Error::NoDisk)?;
        // A disk that failed before may be well again. To see that may take
        // long, so not every question is worth it.
        match vault {
            Err(why @ Error::Device) if question == Question::Info => *why = Vault::look(disk),
            Ok(vault) if !vault.is_settled() => match question {
                Question::Info => vault.settle(disk)?,
                _ => return Err(Error::Device),
            },
            _ => {}
        }
        let allow = |area: Area, change: bool| {
            may(who, area, change)
                .then_some(())
                .ok_or(Error::NotAllowed)
        };
        // Every answer but a part of a file is far shorter than the room.
        let mut put = |bytes: &[u8]| out.put(bytes).ok_or(Error::BadQuestion);
        match question {
            Question::Info => {
                let vault = vault.as_ref().map_err(|e| *e)?;
                let bytes = |blocks: u64| blocks.saturating_mul(DATA as u64);
                put(&bytes(vault.capacity()).to_le_bytes())?;
                put(&bytes(vault.free_blocks()).to_le_bytes())?;
                put(&(vault.files().count() as u64).to_le_bytes())
            }
            Question::List { area, from } => {
                allow(area, false)?;
                let vault = vault.as_ref().map_err(|e| *e)?;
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
                let vault = vault.as_ref().map_err(|e| *e)?;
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
                let vault = vault.as_ref().map_err(|e| *e)?;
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
                let vault = vault.as_mut().map_err(|e| *e)?;
                vault.begin(upload_of(who)?, area, &name, length)
            }
            Question::Put { offset, part } => {
                let vault = vault.as_mut().map_err(|e| *e)?;
                vault.put(disk, upload_of(who)?, offset, part)
            }
            Question::Commit => {
                let vault = vault.as_mut().map_err(|e| *e)?;
                vault.commit(disk, upload_of(who)?)
            }
            Question::Remove { area, name } => {
                allow(area, true)?;
                let vault = vault.as_mut().map_err(|e| *e)?;
                vault.remove(disk, area, &name)
            }
            Question::Format { password } => {
                keeps_the_key(who)?;
                match Vault::format(disk, password, smith) {
                    Ok((new, spare)) => {
                        *vault = Ok(new);
                        put(spare.as_bytes())
                    }
                    Err(why) => {
                        if why == Error::Device {
                            *vault = Err(Vault::look(disk));
                        }
                        Err(why)
                    }
                }
            }
            Question::Unlock { password } => {
                keeps_the_key(who)?;
                if !matches!(vault, Err(Error::Locked)) {
                    return Err(Error::BadQuestion);
                }
                match Vault::open(disk, password, smith) {
                    Ok(open) => *vault = Ok(open),
                    Err(why) => {
                        // No other password will do any better. After all
                        // else it stays locked.
                        if matches!(why, Error::Altered | Error::Damaged) {
                            *vault = Err(why);
                        }
                        return Err(why);
                    }
                }
                Ok(())
            }
            Question::Lock => {
                keeps_the_key(who)?;
                if vault.is_ok() {
                    *vault = Err(Error::Locked);
                }
                Ok(())
            }
            Question::SetPassword { old, new } => {
                keeps_the_key(who)?;
                let vault = vault.as_mut().map_err(|e| *e)?;
                vault.recognizes(old, smith)?;
                vault.set_password(disk, new, smith)
            }
            Question::NewSpare { password } => {
                keeps_the_key(who)?;
                let vault = vault.as_mut().map_err(|e| *e)?;
                vault.recognizes(password, smith)?;
                put(vault.new_spare(disk, smith)?.as_bytes())
            }
            Question::Recognize { password } => {
                keeps_the_key(who)?;
                vault.as_ref().map_err(|e| *e)?.recognizes(password, smith)
            }
        }
    }
}

#[cfg(test)]
impl<D> Service<'_, D> {
    pub fn into_disk(self) -> Option<D> {
        self.disk
    }

    pub fn disk_mut(&mut self) -> Option<&mut D> {
        self.disk.as_mut()
    }
}
