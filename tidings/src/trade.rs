//! What allies ask each other: which release of a program the other one has,
//! and then for the release itself, part by part.
//!
//! An ally is believed in nothing. Whoever asks gets a package that carries
//! the Round Table's seal, and it is up to them to check it (see `remedy`).
//! So a release can pass through any number of hands.
//!
//! A question is `version u8 ‖ kind u8 ‖ program [32]`, and then
//! - for an offer: interface u32;
//! - for a part: release u64 ‖ offset u64 ‖ length u16.
//!
//! An offer is answered with the release and the length of its package, two
//! u64, and a part with its bytes. No bytes at all mean that there is none,
//! or that the question made no sense.

use crate::Host;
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
        }
        Some(out.used())
    }

    pub fn read(question: &[u8]) -> Option<Question> {
        let mut from = Reader(question);
        let (version, kind) = (from.u8()?, from.u8()?);
        let program = Name::from_padded(from.array()?)?;
        let question = match (version, kind) {
            (VERSION, 1) => Question::Offer {
                program,
                interface: from.u32()?,
            },
            (VERSION, 2) => Question::Part {
                program,
                release: Release(from.u64()?),
                offset: from.u64()?,
                length: from.u16()?,
            },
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

/// Where a package is.
#[derive(Clone, Copy)]
enum Place {
    /// It came with the boot image.
    BootImage,
    /// This machine has accepted it, and it works here.
    Vault(Found),
}

/// A package this machine can pass on.
#[derive(Clone, Copy)]
struct Package {
    program: Name,
    offer: Offer,
    place: Place,
}

/// What this machine has to offer.
#[derive(Default)]
pub(crate) struct Shelf {
    /// The package that an ally is reading.
    open: Option<Package>,
}

impl Shelf {
    /// Answer an ally. Returns the answer's length.
    pub fn answer(
        &mut self,
        question: &[u8],
        files: &Client<impl Ask>,
        host: &impl Host,
        room: &mut [u8],
    ) -> usize {
        let answer = match Question::read(question) {
            Some(Question::Offer { program, interface }) => {
                newest(files, host, &program, interface).and_then(|offer| {
                    let mut out = Writer::new(room);
                    out.put(&offer.release.0.to_le_bytes())?;
                    out.put(&offer.length.to_le_bytes())?;
                    Some(out.used())
                })
            }
            Some(Question::Part {
                program,
                release,
                offset,
                length,
            }) => room
                .get_mut(..length.into())
                .and_then(|room| self.part(files, host, &program, release, offset, room)),
            None => None,
        };
        answer.unwrap_or(0)
    }

    fn part(
        &mut self,
        files: &Client<impl Ask>,
        host: &impl Host,
        program: &Name,
        release: Release,
        offset: u64,
        room: &mut [u8],
    ) -> Option<usize> {
        let is_it = |p: &Package| p.program == *program && p.offer.release == release;
        if !self.open.as_ref().is_some_and(is_it) {
            self.open = packages(files, host, program)
                .into_iter()
                .flatten()
                .find(|(package, _)| is_it(package))
                .map(|(package, _)| package);
        }
        let got = match self.open?.place {
            Place::BootImage => Ok(host.built_in(offset, room)),
            Place::Vault(file) => files.read(&file, offset, room),
        };
        if got.is_err() {
            // It was replaced, or the disk failed. Look again the next time.
            self.open = None;
        }
        got.ok()
    }
}

/// The newest release of a program that is here, for a Keep with this
/// interface.
fn newest(
    files: &Client<impl Ask>,
    host: &impl Host,
    program: &Name,
    interface: u32,
) -> Option<Offer> {
    packages(files, host, program)
        .into_iter()
        .flatten()
        .filter(|(_, built_for)| *built_for == interface)
        .map(|(package, _)| package.offer)
        .max_by_key(|offer| offer.release)
}

/// The packages of a program, each with the interface it was built for: the
/// one that came with the boot image, and the one in the Vault.
fn packages(
    files: &Client<impl Ask>,
    host: &impl Host,
    program: &Name,
) -> [Option<(Package, u32)>; 2] {
    let package = |header: &[u8], place| {
        let header = Header::read(header)?;
        let Kind::Image { interface, .. } = header.manifest.kind else {
            return None;
        };
        if Kind::image(program.as_str(), interface) != Some(header.manifest.kind) {
            return None;
        }
        let offer = Offer {
            release: Release(header.manifest.version),
            length: header.package_len(),
        };
        let package = Package {
            program: *program,
            offer,
            place,
        };
        Some((package, interface))
    };
    let mut header = [0; HEADER_LEN];
    let got = host.built_in(0, &mut header);
    let built_in = package(header.get(..got).unwrap_or_default(), Place::BootImage);
    let mut in_vault = || -> Result<_, Error> {
        let file = files.find(Area::Releases, program)?;
        let got = files.read(&file, 0, &mut header)?;
        Ok(package(
            header.get(..got).unwrap_or_default(),
            Place::Vault(file),
        ))
    };
    [built_in, in_vault().ok().flatten()]
}
