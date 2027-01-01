//! What the porter does for others. For the shell he hands on the keys that a
//! person types, and does what takes a password, so that the shell never sees
//! one. And for the chancellor he finds out whether a person agrees.

use crate::ps2::Key;
use crate::{FOREVER, Refused};
use chancery::Request;

/// What the shell may ask of him, in one byte.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Wish {
    /// The next key that was typed. The answer is empty if there is none.
    Key = 0,
    /// Nothing, but he only answers once he is done with the screen.
    Screen = 1,
    /// Lock the Vault. The answer is empty if there is nothing to lock. If
    /// there was, he asks for the password next, and until he has it he
    /// answers nobody.
    Lock = 2,
    /// Make a blank disk a Vault with a password.
    Format = 3,
    /// Change the password.
    Password = 4,
    /// Make a new spare key.
    Spare = 5,
}

impl Wish {
    pub fn read(question: &[u8]) -> Option<Wish> {
        [
            Wish::Key,
            Wish::Screen,
            Wish::Lock,
            Wish::Format,
            Wish::Password,
            Wish::Spare,
        ]
        .into_iter()
        .find(|&wish| question == [wish as u8])
    }
}

/// The porter, reached through the Ask Writ at a handle.
#[derive(Clone, Copy)]
pub struct Porter {
    writ: u64,
}

impl Porter {
    pub const fn through(writ: u64) -> Porter {
        Porter { writ }
    }

    /// The next key that was typed, if there is one.
    pub fn key(self) -> Option<Key> {
        let mut room = [0; KEY];
        let length = crate::ask(self.writ, &[Wish::Key as u8], &mut room, FOREVER).ok()?;
        (length == KEY).then(|| read_key(room)).flatten()
    }

    /// Wait for a key.
    pub fn next_key(self) -> Key {
        loop {
            if let Some(key) = self.key() {
                return key;
            }
            let _ = crate::sleep(1);
        }
    }

    /// Have him do something. He says on the screen how it goes. Returns
    /// whether he locked the Vault.
    pub fn please(self, wish: Wish) -> Result<bool, Refused> {
        let length = crate::ask(self.writ, &[wish as u8], &mut [0; 1], FOREVER)?;
        Ok(length > 0)
    }

    /// Have him tell the person at the machine what the chancellor is about to
    /// do. Returns whether they typed the password, which means yes.
    pub fn confirm(self, request: &Request) -> bool {
        let mut question = [0; Request::MAX];
        let Some(length) = request.write(&mut question) else {
            return false;
        };
        crate::ask(self.writ, &question[..length], &mut [0; 1], FOREVER) == Ok(1)
    }
}

/// How long a key is in an answer: what it is, and which character.
pub const KEY: usize = 2;

pub fn write_key(key: Key) -> [u8; KEY] {
    match key {
        Key::Char(c) => [0, c],
        Key::Ctrl(c) => [1, c],
        Key::Enter => [2, 0],
        Key::Backspace => [3, 0],
        Key::Tab => [4, 0],
        Key::Up => [5, 0],
        Key::Down => [6, 0],
    }
}

fn read_key([kind, c]: [u8; KEY]) -> Option<Key> {
    Some(match kind {
        0 => Key::Char(c),
        1 => Key::Ctrl(c),
        2 => Key::Enter,
        3 => Key::Backspace,
        4 => Key::Tab,
        5 => Key::Up,
        6 => Key::Down,
        _ => return None,
    })
}
