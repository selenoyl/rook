//! Allies, for a program with a Writ to ask Gabriel about them.

use crate::TICKS_PER_SECOND;
use crate::files::ThroughWrit;
use tidings::Client;

pub use tidings::{Progress, Trouble};

/// How long to wait for an answer: longer than Gabriel gives an ally.
const PATIENCE: u64 = 60 * TICKS_PER_SECOND;

pub type Allies = Client<ThroughWrit>;

/// The allies that Gabriel knows, whom the Ask Writ at `handle` leads to.
pub const fn through(handle: u64) -> Allies {
    Client(ThroughWrit::new(handle, PATIENCE))
}
