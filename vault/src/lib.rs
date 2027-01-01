//! The Vault: Rook's filesystem.
//!
//! Small files and large ones, encrypted, and kept so that a power cut at any
//! moment leaves every file either as it was or as it was to become, never in
//! between. It sits on any [`BlockDevice`]: the ATA driver on a real machine,
//! an array in the tests.
//!
//! **Layout.** The disk starts with two copies of the directory, and the
//! rest is files. A copy is a header block and 256 entries of 160 bytes. An
//! entry holds a file's name, its length, its key and up to eight runs of
//! blocks, its extents.
//!
//! **Changing a file** never touches the old one. The new bytes go to free
//! blocks. Once they are safely on the disk, the entry is changed in memory
//! and the directory is written over the *older* of its two copies. That one
//! write is the moment the change happens. Each copy carries a generation
//! number and a checksum, and the newest copy that is whole is the one that
//! counts, so a copy cut short by a crash is as if it never was.
//!
//! **Free space** isn't stored. It is whatever no entry claims, so it can't
//! disagree with the directory.
//!
//! **Encryption** is ChaCha20-Poly1305, which also shows whether anything was
//! changed. No key ever encrypts two things in the same way: a file gets a
//! new key each time it is written, and so does the directory. The files'
//! keys are in the directory. The directory's comes from the master key, and
//! that one from the password, as [`lock`] tells.
//!
//! **Whoever has the disk but not the password** learns how large it is, how
//! much of it was ever used, and when it changes if they look again and again.
//! They can't read a name or a byte of a file, nor change one without the
//! Vault noticing. But they can put back an older state of the whole disk,
//! and nothing on the disk itself could show that.
//!
//! **The disk is untrusted.** Every number read from it is checked before
//! the directory is used at all. A disk that holds something else is never
//! written to, not even to format it: that takes a blank one.

#![cfg_attr(not(any(test, feature = "testing")), no_std)]
#![forbid(unsafe_code)]
// It reads what a disk and other programs send it, and must not panic.
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

pub mod client;
mod directory;
mod lock;
mod names;
pub mod service;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use directory::{DATA, File, MAX_FILES, MIN_BLOCKS, Vault};
pub use lock::{Locksmith, MAX_PASSWORD, MIN_PASSWORD, Random, SpareKey};
pub use names::{Area, MAX_NAME, Name};

/// How each copy of the directory starts.
const MAGIC: &[u8; 8] = b"ROOKVLT3";

/// Bytes in a block. The disk is read and written a block at a time.
pub const BLOCK: usize = 512;

/// A disk.
pub trait BlockDevice {
    /// How many blocks it holds.
    fn blocks(&self) -> u64;
    /// Read block `at` into `buf`.
    fn read_block(&mut self, at: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error>;
    /// Write `buf` to block `at`. It may reach the disk later, or in another
    /// order, until `flush` returns.
    fn write_block(&mut self, at: u64, buf: &[u8; BLOCK]) -> Result<(), Error>;
    /// Return once everything written so far is on the disk for good.
    fn flush(&mut self) -> Result<(), Error>;
}

/// Why the Vault couldn't do what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Error {
    /// The disk didn't read or write what it should have.
    Device = 1,
    /// There is no disk.
    NoDisk = 2,
    /// The disk is blank. It can be formatted.
    Blank = 3,
    /// The disk holds something that isn't a Vault.
    Foreign = 4,
    /// The disk holds a Vault, but both copies of its directory are damaged.
    Damaged = 5,
    /// The disk is smaller than `MIN_BLOCKS`.
    TooSmall = 6,
    BadName = 7,
    NotFound = 8,
    /// Every entry of the directory is taken.
    DirectoryFull = 9,
    /// Not enough free blocks, or only in too many pieces.
    NoSpace = 10,
    /// The file isn't the one it was any more.
    Changed = 11,
    /// There is no upload to add to or finish, or the part doesn't follow
    /// the last one, or some of the file is missing.
    BadUpload = 12,
    /// Whoever asks has no right to do that.
    NotAllowed = 13,
    /// The question makes no sense.
    BadQuestion = 14,
    /// The Vault doesn't answer.
    Silent = 15,
    /// The file is longer than whoever asks has room for.
    TooLong = 16,
    /// Nobody has opened the Vault with its password yet.
    Locked = 17,
    /// That is neither the password nor the spare key.
    WrongPassword = 18,
    /// Nobody may choose so short a password, or so long a one.
    BadPassword = 19,
    /// The password is right, but what the disk holds isn't what the Vault
    /// wrote there.
    Altered = 20,
    /// The disk holds a Vault from before they were encrypted.
    Outdated = 21,
    /// The machine has no source of random numbers, so no key can be made.
    NoRandom = 22,
}

impl Error {
    const ALL: [Error; 22] = [
        Error::Device,
        Error::NoDisk,
        Error::Blank,
        Error::Foreign,
        Error::Damaged,
        Error::TooSmall,
        Error::BadName,
        Error::NotFound,
        Error::DirectoryFull,
        Error::NoSpace,
        Error::Changed,
        Error::BadUpload,
        Error::NotAllowed,
        Error::BadQuestion,
        Error::Silent,
        Error::TooLong,
        Error::Locked,
        Error::WrongPassword,
        Error::BadPassword,
        Error::Altered,
        Error::Outdated,
        Error::NoRandom,
    ];

    pub fn from_byte(byte: u8) -> Option<Error> {
        Error::ALL.into_iter().find(|&e| e as u8 == byte)
    }

    /// What it means, in a few words for a person.
    pub fn text(self) -> &'static str {
        match self {
            Error::Device => "the disk failed to read or write",
            Error::NoDisk => "there is no disk",
            Error::Blank => "the disk is blank",
            Error::Foreign => "the disk holds something that isn't a Vault",
            Error::Damaged => "the Vault on the disk is damaged",
            Error::TooSmall => "the disk is too small",
            Error::BadName => "a name is up to 32 letters, digits and signs, without spaces or /",
            Error::NotFound => "there is no such file",
            Error::DirectoryFull => "there is no room for another name",
            Error::NoSpace => "there is not enough room on the disk",
            Error::Changed => "the file has changed meanwhile",
            Error::BadUpload => "the file arrived incomplete",
            Error::NotAllowed => "that is not allowed",
            Error::BadQuestion => "the Vault did not understand",
            Error::Silent => "the Vault doesn't answer",
            Error::TooLong => "the file is too long for that",
            Error::Locked => "the Vault is locked",
            Error::WrongPassword => "that is not the password",
            Error::BadPassword => "a password has 8 to 128 characters",
            Error::Altered => "what is on the disk is not what Rook wrote there",
            Error::Outdated => "the disk holds a Vault of an older Rook, which is not encrypted",
            Error::NoRandom => "this processor has no random numbers to make keys from",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(self.text())
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests;
