//! What a file is called, and which part of the Vault it belongs to.

use crate::Error;

/// The longest file name, in bytes.
pub const MAX_NAME: usize = 32;

/// A file name: 1 to 32 printable ASCII characters, with no space or slash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    /// Padded with zeros.
    bytes: [u8; MAX_NAME],
}

impl Name {
    pub fn new(name: &[u8]) -> Result<Name, Error> {
        let good = |&b: &u8| b.is_ascii_graphic() && b != b'/';
        if name.is_empty() || name.len() > MAX_NAME || !name.iter().all(good) {
            return Err(Error::BadName);
        }
        let mut bytes = [0; MAX_NAME];
        for (slot, &byte) in bytes.iter_mut().zip(name) {
            *slot = byte;
        }
        Ok(Name { bytes })
    }

    /// Read a name padded with zeros, as the disk holds it.
    pub fn from_padded(bytes: &[u8; MAX_NAME]) -> Option<Name> {
        let length = bytes.iter().position(|&b| b == 0).unwrap_or(MAX_NAME);
        let (name, padding) = bytes.split_at_checked(length)?;
        if padding.iter().any(|&b| b != 0) {
            return None;
        }
        Name::new(name).ok()
    }

    pub fn padded(&self) -> &[u8; MAX_NAME] {
        &self.bytes
    }

    pub fn as_bytes(&self) -> &[u8] {
        let length = self.bytes.iter().position(|&b| b == 0);
        self.bytes
            .get(..length.unwrap_or(MAX_NAME))
            .unwrap_or_default()
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }
}

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.pad(self.as_str())
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// A part of the Vault with rights of its own; `service` says who has
/// which. The same name can be in several.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Area {
    /// A person's own files.
    Home = 1,
    /// Sealed updates this machine has accepted, and passes on to others.
    Releases = 2,
    /// Raphael's notes: which versions may no longer run.
    Ledger = 3,
    /// Gabriel's keys: who this machine is, and which others it knows.
    Keys = 4,
    /// The Round Table, and what this machine has sealed for it.
    Table = 5,
    /// The secret of this machine's seat there.
    Seat = 6,
}

impl Area {
    pub const ALL: [Area; 6] = [
        Area::Home,
        Area::Releases,
        Area::Ledger,
        Area::Keys,
        Area::Table,
        Area::Seat,
    ];

    pub(crate) fn from_byte(byte: u8) -> Option<Area> {
        Area::ALL.into_iter().find(|&area| area as u8 == byte)
    }

    pub fn name(self) -> &'static str {
        match self {
            Area::Home => "home",
            Area::Releases => "releases",
            Area::Ledger => "ledger",
            Area::Keys => "keys",
            Area::Table => "table",
            Area::Seat => "seat",
        }
    }
}
