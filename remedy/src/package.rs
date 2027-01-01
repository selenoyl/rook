//! A package on its way in, checked as it arrives.
//!
//! It comes in order, in parts. First its seal, and nothing is done with a
//! single byte of the image until that is good: who it is for, which release
//! it is, and who signed it. Then the image goes to the Keep, part by part,
//! and the Keep's hash of it has to be the one that was sealed.
//!
//! One that comes from the Vault has been through all that before. So there it
//! doesn't matter who signed it, and it still starts on a machine that goes by
//! another Round Table since.

use crate::{Keep, Program};
use abi::{INTERFACE, MAX_IMAGE, Release};
use seal::package::{HEADER_LEN, Header, MAX_SEAL, approval};
use seal::{Approval, Kind, RoundTable, SealError, Tally};
use vault::service::PART;

/// Room for the longest seal, and a part after it.
const ROOM: usize = MAX_SEAL + PART;

/// Why a release was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It isn't a package.
    Foreign,
    /// It ends somewhere else than its header says.
    Length,
    /// It was built for another version of the Keep's calls.
    Interface,
    /// The Keep has no room for so large an image.
    TooLarge,
    Seal(SealError),
    /// The Keep wouldn't take the image.
    Keep,
    Vault(vault::Error),
}

impl From<SealError> for Refusal {
    fn from(e: SealError) -> Refusal {
        Refusal::Seal(e)
    }
}

impl From<vault::Error> for Refusal {
    fn from(e: vault::Error) -> Refusal {
        Refusal::Vault(e)
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(match self {
            Refusal::Foreign => "it isn't a release at all",
            Refusal::Length => "some of it is missing, or there is more than there should be",
            Refusal::Interface => "it needs another version of the Keep",
            Refusal::TooLarge => "it is too large",
            Refusal::Seal(e) => return e.fmt(f),
            Refusal::Keep => "the Keep would not take it",
            Refusal::Vault(e) => return e.fmt(f),
        })
    }
}

/// Who says that a release is good.
#[derive(Clone, Copy)]
pub enum Word<'a> {
    /// The Round Table, if enough of it signed.
    Table(&'a RoundTable),
    /// The Vault, which only Raphael puts releases in, and only good ones.
    Vault,
}

/// A package, as far as it has arrived.
pub struct Package {
    program: Program,
    /// Releases older than this are refused.
    floor: Release,
    /// How long all of it is, in bytes.
    length: u64,
    header: Option<Header>,
    /// Whether the seal is all here, and good.
    sealed: bool,
    /// What has arrived and isn't dealt with yet.
    room: [u8; ROOM],
    held: usize,
    /// Where in the package that starts.
    start: u64,
}

impl Package {
    /// A package of `length` bytes that has yet to arrive. It should be for
    /// `program`, and of a release that is at least `floor`.
    pub fn new(program: Program, floor: Release, length: u64) -> Package {
        Package {
            program,
            floor,
            length,
            header: None,
            sealed: false,
            room: [0; ROOM],
            held: 0,
            start: 0,
        }
    }

    /// What to read now: from where in the package, and room for it. There is
    /// none once it is all here.
    pub fn wants(&mut self) -> (u64, &mut [u8]) {
        let offset = self.start.saturating_add(self.held as u64);
        let left = self.length.saturating_sub(offset);
        let length = usize::try_from(left).unwrap_or(usize::MAX).min(PART);
        let room = self.room.get_mut(self.held..).unwrap_or_default();
        (offset, room.get_mut(..length).unwrap_or_default())
    }

    /// The first `got` bytes of that room have been filled. Returns the
    /// release once the package is complete, and the image on the program's
    /// other side is the one that was sealed.
    pub fn take(
        &mut self,
        got: usize,
        word: Word,
        keep: &impl Keep,
    ) -> Result<Option<Release>, Refusal> {
        let got = got.min(self.wants().1.len());
        self.held = self.held.saturating_add(got);
        let held = self.room.get(..self.held).unwrap_or_default();

        let header = match self.header {
            Some(header) => header,
            None if held.len() < HEADER_LEN => return Ok(None),
            None => {
                let header = Header::read(held).ok_or(Refusal::Foreign)?;
                check(&header, word, self.program, self.floor)?;
                if header.package_len() != self.length {
                    return Err(Refusal::Length);
                }
                *self.header.insert(header)
            }
        };
        if !self.sealed {
            let Some(seal) = held.get(..header.seal_len()) else {
                return Ok(None);
            };
            if let Word::Table(table) = word {
                check_signatures(seal, &header, table)?;
            }
            self.sealed = true;
        }

        // The seal is good, so what there is of the image goes to the Keep.
        let seal_len = header.seal_len() as u64;
        let skip = usize::try_from(seal_len.saturating_sub(self.start)).unwrap_or(usize::MAX);
        let image = held.get(skip..).unwrap_or_default();
        let offset = self.start.saturating_sub(seal_len);
        if !keep.stage(self.program.writ, offset, image) {
            return Err(Refusal::Keep);
        }
        self.start = self.start.saturating_add(held.len() as u64);
        self.held = 0;
        if self.start < self.length {
            return Ok(None);
        }

        let hash = keep.measure(self.program.writ).ok_or(Refusal::Keep)?;
        if hash != header.manifest.payload_hash {
            return Err(SealError::HashMismatch.into());
        }
        Ok(Some(Release(header.manifest.version)))
    }
}

/// Whether a package with this header is worth reading on.
fn check(header: &Header, word: Word, program: Program, floor: Release) -> Result<(), Refusal> {
    let wanted = Kind::image(program.name, INTERFACE).ok_or(Refusal::Foreign)?;
    if let (Kind::Image { program: a, .. }, Kind::Image { program: b, .. }) =
        (header.manifest.kind, wanted)
        && a == b
        && header.manifest.kind != wanted
    {
        return Err(Refusal::Interface);
    }
    // There is no clock yet to go by.
    let now = 0;
    match word {
        Word::Table(table) => header.manifest.applies(table, wanted, now, floor.0)?,
        Word::Vault if header.manifest.kind != wanted => return Err(SealError::WrongKind.into()),
        Word::Vault if header.manifest.version < floor.0 => {
            return Err(SealError::Rollback.into());
        }
        Word::Vault => {}
    }
    if u64::from(header.image_len) > MAX_IMAGE {
        return Err(Refusal::TooLarge);
    }
    Ok(())
}

/// Whether enough of the Round Table signed.
fn check_signatures(seal: &[u8], header: &Header, table: &RoundTable) -> Result<(), Refusal> {
    let mut tally = Tally::default();
    for index in 0..header.approvals {
        let (seat, sig) = approval(seal, index).ok_or(Refusal::Foreign)?;
        tally.count(table, &header.manifest, &Approval { seat, sig: &sig })?;
    }
    Ok(tally.enough(table)?)
}
