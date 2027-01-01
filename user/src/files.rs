//! Files in the Vault, for a program with a Writ to ask it.

use crate::TICKS_PER_SECOND;
use vault::client::{Ask, Client};

pub use vault::client::Found;
pub use vault::service::{Info, Listed, PART};
pub use vault::{Area, Error, MAX_FILES, MAX_NAME, Name};

/// How long to wait for an answer: longer than the Vault gives its disk.
const PATIENCE: u64 = 45 * TICKS_PER_SECOND;

/// Asks the Vault through the Ask Writ at a handle.
#[derive(Clone, Copy)]
pub struct ThroughWrit {
    writ: u64,
    patience: u64,
}

impl Ask for ThroughWrit {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        crate::ask(self.writ, question, room, self.patience).ok()
    }
}

pub type Files = Client<ThroughWrit>;

/// The Vault that the Ask Writ at `handle` leads to.
pub const fn through(handle: u64) -> Files {
    Client(ThroughWrit {
        writ: handle,
        patience: PATIENCE,
    })
}

/// Whether the Vault that the Ask Writ at `handle` leads to says anything
/// within `patience` ticks, if only that there is no disk.
pub fn answers(handle: u64, patience: u64) -> bool {
    let vault = Client(ThroughWrit {
        writ: handle,
        patience,
    });
    vault.info() != Err(Error::Silent)
}
