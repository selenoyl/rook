//! What allies ask each other: which release of a program the other one has,
//! then for the release itself, part by part, and which Round Table it goes by.
//!
//! An ally is believed in nothing. Whoever asks gets a package that carries
//! the Round Table's seal, and it is up to them to check it (see `remedy`).
//! So a release can pass through any number of hands.
//!
//! A question is `version u8 ‖ kind u8`, and then
//! - for an offer: program [32] ‖ interface u32;
//! - for a part: program [32] ‖ release u64 ‖ offset u64 ‖ length u16;
//! - for the Table: nothing.
//!
//! An offer is answered with the release and the length of its package, two
//! u64, a part with its bytes, and the Table with a [`Reply`]. No bytes at all
//! mean that there is none, or that the question made no sense.
//!
//! [`Reply`]: crate::table::Reply

use crate::table;
use abi::Release;
use gatehouse::{Reader, Writer};
use seal::Kind;
use seal::package::{HEADER_LEN, Header};
use vault::client::{Ask, Client, Found};
use vault::{Area, Error, Name};

const VERSION: u8 = 1;

/// What one ally asks another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    /// Which release of this program do you have, for this version of the
    /// Keep's calls?
    Offer { program: Name, interface: u32 },
    /// Let me have this part of its package. An answer can hold `PART` bytes.
    Part {
        program: Name,
        release: Release,
        offset: u64,
        length: u16,
    },
    /// Which Round Table do you go by? If you have none, do you want to found
    /// one with me?
    Table,
}

/// The longest question.
pub const MAX_QUESTION: usize = 2 + 32 + 8 + 8 + 2;

impl Question {
    pub fn write(&self, room: &mut [u8]) -> Option<usize> {
        let mut out = Writer::new(room);
        match self {
            Question::Offer { program, interface } => {
                out.put(&[VERSION, 1])?;
                out.put(program.padded())?;
                out.put(&interface.to_le_bytes())?;
            }
            Question::Part {
                program,
                release,
                offset,
                length,
            } => {
                out.put(&[VERSION, 2])?;
                out.put(program.padded())?;
                out.put(&release.0.to_le_bytes())?;
                out.put(&offset.to_le_bytes())?;
                out.put(&length.to_le_bytes())?;
            }
            Question::Table => out.put(&[VERSION, 3])?,
        }
        Some(out.used())
    }

    pub fn read(question: &[u8]) -> Option<Question> {
        let mut from = Reader(question);
        let (version, kind) = (from.u8()?, from.u8()?);
        let program = |from: &mut Reader| Name::from_padded(from.array()?);
        let question = match (version, kind) {
            (VERSION, 1) => Question::Offer {
                program: program(&mut from)?,
                interface: from.u32()?,
            },
            (VERSION, 2) => Question::Part {
                program: program(&mut from)?,
                release: Release(from.u64()?),
                offset: from.u64()?,
                length: from.u16()?,
            },
            (VERSION, 3) => Question::Table,
            _ => return None,
        };
        from.end()?;
        Some(question)
    }
}

/// A release that an ally has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offer {
    pub release: Release,
    /// How long its package is, in bytes.
    pub length: u64,
}

impl Offer {
    pub fn read(answer: &[u8]) -> Option<Offer> {
        let mut from = Reader(answer);
        let offer = Offer {
            release: Release(from.u64()?),
            length: from.u64()?,
        };
        from.end()?;
        Some(offer)
    }
}

/// A package this machine can pass on.
#[derive(Clone, Copy)]
struct Package {
    program: Name,
    offer: Offer,
    file: Found,
}

/// What this machine has to offer.
#[derive(Default)]
pub(crate) struct Shelf {
    /// The package that an ally is reading.
    open: Option<Package>,
}

impl Shelf {
    /// Answer the ally by this name. Returns the answer's length.
    pub fn answer(
        &mut self,
        ally: &Name,
        question: &[u8],
        files: &Client<impl Ask>,
        room: &mut [u8],
    ) -> usize {
        let answer = match Question::read(question) {
            Some(Question::Offer { program, interface }) => newest(files, &program, interface)
                .and_then(|offer| {
                    let mut out = Writer::new(room);
                    out.put(&offer.release.0.to_le_bytes())?;
                    out.put(&offer.length.to_le_bytes())?;
                    Some(out.used())
                }),
            Some(Question::Part {
                program,
                release,
                offset,
                length,
            }) => room
                .get_mut(..length.into())
                .and_then(|room| self.part(files, &program, release, offset, room)),
            Some(Question::Table) => table::tell(files, ally).and_then(|it| it.write(room)),
            None => None,
        };
        answer.unwrap_or(0)
    }

    fn part(
        &mut self,
        files: &Client<impl Ask>,
        program: &Name,
        release: Release,
        offset: u64,
        room: &mut [u8],
    ) -> Option<usize> {
        let is_it = |p: &Package| p.program == *program && p.offer.release == release;
        if !self.open.as_ref().is_some_and(is_it) {
            self.open = packages(files, program)
                .into_iter()
                .flatten()
                .find(|(package, _)| is_it(package))
                .map(|(package, _)| package);
        }
        let got = files.read(&self.open?.file, offset, room);
        if got.is_err() {
            // It was replaced, or the disk failed. Look again the next time.
            self.open = None;
        }
        got.ok()
    }
}

/// The newest release of a program that is here, for a Keep with this
/// interface.
fn newest(files: &Client<impl Ask>, program: &Name, interface: u32) -> Option<Offer> {
    packages(files, program)
        .into_iter()
        .flatten()
        .filter(|(_, built_for)| *built_for == interface)
        .map(|(package, _)| package.offer)
        .max_by_key(|offer| offer.release)
}

/// The packages of a program, each with the interface it was built for: the
/// one that this machine got from an ally, and the one that it has sealed.
fn packages(files: &Client<impl Ask>, program: &Name) -> [Option<(Package, u32)>; 2] {
    let package = |area| {
        let read = || -> Result<_, Error> {
            let file = files.find(area, program)?;
            let mut header = [0; HEADER_LEN];
            files.read(&file, 0, &mut header)?;
            Ok((file, header))
        };
        let (file, header) = read().ok()?;
        let header = Header::read(&header)?;
        let Kind::Image { interface, .. } = header.manifest.kind else {
            return None;
        };
        let kind = Kind::image(program.as_str(), interface)?;
        if header.manifest.kind != kind || header.package_len() != file.length {
            return None;
        }
        let offer = Offer {
            release: Release(header.manifest.version),
            length: header.package_len(),
        };
        let package = Package {
            program: *program,
            offer,
            file,
        };
        Some((package, interface))
    };
    [Area::Releases, Area::Table].map(package)
}
