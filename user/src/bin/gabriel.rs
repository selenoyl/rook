//! Gabriel, the messenger: the only one on this machine who hears from
//! outside it.
//!
//! He drives the network card, and speaks for this Rook on the network: to
//! its allies, and to nobody else. What he says and how is in the `tidings`
//! crate, where it can be tested without a machine. If there is no card that
//! he can drive, he tells whoever asks just that.
//!
//! When the Vault is locked, he starts over with his memory as new. So there
//! is no key left in it, wherever it may have been copied to.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0  the network card: a Card Writ, or an I/O Writ for its ports
//!   handle 1  listen for questions
//!   handle 2  ask the Vault, where he keeps the book of allies
//!   handle 3  read the shell's package, which came with the boot image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Arguments;
use tidings::wire::MAX_FRAME;
use tidings::{Host, Messenger, Trouble, write_trouble};
use user::abi::{MAX_MESSAGE, exit};
use user::files;
use user::ne2000::Ne2000;
use user::tulip::Tulip;
use user::{Error, FOREVER};

const CARD: u64 = 0;
const ASKED: u64 = 1;
const VAULT: u64 = 2;
const PACKAGE: u64 = 3;

/// Room for the longest question, which is a short one.
const QUESTION: usize = 256;
const ANSWER: usize = MAX_MESSAGE as usize;

user::program!(main);

fn main(_: u64) -> ! {
    if user::random(&mut [0; 32]).is_err() {
        // Without secrets he is no use, and it is better to say nothing.
        let _ = user::log("there are no random numbers here, so he stays silent");
        idle(Trouble::NoRandom);
    }
    // Only one of them goes with his Writ.
    let card = Tulip::open(CARD)
        .map(Card::Tulip)
        .or_else(|| Ne2000::open(CARD).map(Card::Ne2000));
    match card {
        Some(card) => stand_watch(card),
        None => {
            let _ = user::log("there is no network card that he can drive");
            idle(Trouble::NoCard)
        }
    }
}

/// Tell whoever asks why he does nothing.
fn idle(why: Trouble) -> ! {
    serve(FOREVER, |_, _, room| write_trouble(why, room), || {})
}

fn stand_watch(card: Card) -> ! {
    let (kind, mac) = match &card {
        Card::Tulip(card) => ("a DEC 21140", card.mac()),
        Card::Ne2000(card) => ("an NE2000", card.mac()),
    };
    let [a, b, c, d, e, f] = mac;
    user::logln!("the network card, {kind}, is {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}");
    let messenger =
        core::cell::RefCell::new(Messenger::new(files::through(VAULT), Post { card }, mac));
    // He looks at the card after every question, and every tick.
    serve(
        1,
        |who, question, room| messenger.borrow_mut().serve(who, question, room),
        || messenger.borrow_mut().turn(),
    )
}

/// Answer whoever asks. After every question, and every time that nobody
/// asked for `patience` ticks, do what there is to do besides.
fn serve(
    patience: u64,
    mut answer: impl FnMut(u64, &[u8], &mut [u8]) -> usize,
    mut besides: impl FnMut(),
) -> ! {
    let (mut question, mut room) = ([0; QUESTION], [0; ANSWER]);
    loop {
        match user::listen(ASKED, &mut question, patience) {
            Ok((who, length)) => {
                let length = answer(who, &question[..length], &mut room);
                // If whoever asked has given up, the answer goes nowhere.
                let _ = user::answer(&room[..length]);
            }
            Err(Some(Error::TimedOut)) => {}
            Err(_) => {
                let _ = user::sleep(1);
            }
        }
        besides();
    }
}

/// The network card, whichever this machine has.
enum Card {
    Tulip(Tulip),
    Ne2000(Ne2000),
}

/// What he works with.
struct Post {
    card: Card,
}

impl Host for Post {
    fn send(&mut self, frame: &[u8]) {
        match &mut self.card {
            Card::Tulip(card) => card.send(frame),
            Card::Ne2000(card) => card.send(frame),
        }
    }

    fn receive(&mut self, room: &mut [u8; MAX_FRAME]) -> Option<usize> {
        match &mut self.card {
            Card::Tulip(card) => card.receive(room),
            Card::Ne2000(card) => card.receive(room),
        }
    }

    fn now(&self) -> u64 {
        user::now()
    }

    fn wait(&mut self) {
        let _ = user::sleep(1);
    }

    fn random(&mut self) -> [u8; 32] {
        let mut bytes = [0; 32];
        if user::random(&mut bytes).is_err() {
            // It did at first.
            let _ = user::log("the Keep gives him no random bytes any more");
            user::exit(1);
        }
        bytes
    }

    fn built_in(&self, offset: u64, room: &mut [u8]) -> usize {
        user::read(PACKAGE, offset, room).unwrap_or(0)
    }

    fn log(&self, line: Arguments) {
        let _ = user::logf(line);
    }

    fn forget(&mut self) {
        user::exit(exit::AGAIN)
    }
}
