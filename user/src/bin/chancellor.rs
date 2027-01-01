//! The chancellor, who keeps this Rook's seat at the Round Table. He makes sure
//! that it goes by the same Table as its allies, and seals releases for them.
//!
//! What he does, and why it is safe, is in the `chancery` crate, where it can
//! be tested without a machine. He alone can get at the secret of the seat. So
//! he has as little to do with others as he can: what is on the network only
//! reaches him through Gabriel, what a person types only reaches the porter,
//! and of the boot image he can read the shell, which is all that he can seal.
//!
//! The secret is in his memory only while he signs.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0  ask the Vault
//!   handle 1  listen: the shell asks
//!   handle 2  ask the porter whether a person agrees
//!   handle 3  ask Gabriel
//!   handle 4  read the shell that came with the boot image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use chancery::{Chancellor, Host, MAX_ANSWER, MAX_QUESTION, Request};
use core::fmt::Arguments;
use user::porter::Porter;
use user::{FOREVER, allies, files};

const VAULT: u64 = 0;
const ASKED: u64 = 1;
const PORTER: Porter = Porter::through(2);
const ALLIES: u64 = 3;
const IMAGE: u64 = 4;

user::program!(main);

fn main(_: u64) -> ! {
    let chancellor = Chancellor {
        files: files::through(VAULT),
        allies: allies::through(ALLIES),
        host: Office,
    };
    let (mut question, mut room) = ([0; MAX_QUESTION], [0; MAX_ANSWER]);
    loop {
        let Ok((who, length)) = user::listen(ASKED, &mut question, FOREVER) else {
            let _ = user::sleep(1);
            continue;
        };
        let question = &question[..length];
        let length = user::without_a_trace(|| chancellor.serve(who, question, &mut room));
        let _ = user::answer(&room[..length]);
    }
}

/// What he works with.
struct Office;

impl Host for Office {
    fn random(&self) -> Option<[u8; 32]> {
        let mut bytes = [0; 32];
        user::random(&mut bytes).ok()?;
        Some(bytes)
    }

    fn image(&self, offset: u64, room: &mut [u8]) -> usize {
        user::read(IMAGE, offset, room).unwrap_or(0)
    }

    fn approves(&self, request: &Request) -> bool {
        PORTER.confirm(request)
    }

    fn log(&self, line: Arguments) {
        let _ = user::logf(line);
    }
}
