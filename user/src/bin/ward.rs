//! ward: the next version of the ward in the live-update test. It is a
//! program of its own, so when it runs, new code really has been swapped
//! in, and only its hash is under the Round Table's seal.
//!
//! The Keep seeds its capability table at boot, and the update keeps it:
//!   handle 0  hear from Raphael

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

const FROM_RAPHAEL: u64 = 0;

user::program!(main);

/// Say hello, then take Raphael's two messages in order. The old version
/// was waiting on this endpoint when it was swapped out. If the Keep had
/// left it in the queue, the second message would land on top of the first.
fn main(_: u64) -> ! {
    let _ = user::log("version 2 running: new code, sealed by the Round Table");
    for expected in 1..=2 {
        match user::recv(FROM_RAPHAEL) {
            Ok((_, [word, ..])) if word == expected => {}
            _ => {
                user::logln!("message {expected} was lost in the update");
                user::exit(1);
            }
        }
    }
    let _ = user::log("heard both messages, in order, where version 1 was waiting");
    user::exit(0)
}
