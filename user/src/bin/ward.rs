//! ward: the next version of the ward in the live-update test. It is a
//! program of its own, so when it runs, new code really has been swapped
//! in, and only its hash is under the Round Table's seal.
//!
//! The Keep seeds its capability table at boot, and the update keeps it:
//!   handle 0  listen for Raphael

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use user::FOREVER;

const ASKED: u64 = 0;

user::program!(main);

/// Say hello, then echo Raphael's two questions, which come in order.
fn main(_: u64) -> ! {
    let _ = user::log("version 2 running: new code, sealed by the Round Table");
    for expected in 1..=2 {
        let mut question = [0u8; 1];
        let heard = user::listen(ASKED, &mut question, FOREVER);
        if !matches!(heard, Ok((_, 1))) || question[0] != expected {
            user::logln!("question {expected} was lost in the update");
            user::exit(1);
        }
        let _ = user::answer(&question);
    }
    let _ = user::log("heard both questions, in order, where version 1 was listening");
    user::exit(0)
}
