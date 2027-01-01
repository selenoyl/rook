//! ward: what the self-check swaps its peer for, to see that a live update
//! works. It is a program of its own, so whoever answers where the peer was
//! listening can't be the peer. It answers every question with the news it
//! was started with.
//!
//! It never checks in. So it also stands in for an update that starts, and
//! then does nothing.
//!
//! Its one Writ is the peer's:
//!   handle 0  listen

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use user::abi::arg;
use user::{FOREVER, TICKS_PER_SECOND};

const ASKED: u64 = 0;

user::program!(main);

fn main(arg: u64) -> ! {
    let _ = user::log("running, in place of another program");
    // Whoever waits for the program before this one must not get an answer
    // from this one.
    let _ = user::answer(b"?");
    loop {
        if user::listen(ASKED, &mut [0; 8], FOREVER).is_ok() {
            let _ = user::answer(&[arg::news(arg) as u8]);
        } else {
            let _ = user::sleep(TICKS_PER_SECOND);
        }
    }
}
