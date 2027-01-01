//! check: the Keep's user-mode test program, run at every boot.
//!
//! It checks that the system calls work, that the Keep refuses bad
//! arguments and Writs it wasn't given, that messages arrive whole and no
//! wait outlasts its limit, and that the services answer. Then it exits with
//! 0, or with 1 after naming the check that failed. Its other roles are in
//! `abi::check`.
//!
//! The Keep seeds its capability table at boot:
//!   handle 0  ask Michael
//!   handle 1  ask the Vault
//!   handle 2  ask the peer, another copy of this program
//!   handle 3  an Update Writ for the peer
//!   handle 4  a Restart Writ for a third copy, which the peer leaves waiting
//!   handle 5  read the ward's image, to swap the peer for
//!   handle 6  ask Gabriel
//!   handle 7  ask the Vault as the porter does, who may open it
//!
//! The peer's one Writ is to listen at handle 0, and the third copy's to ask
//! the peer, at handle 0 too. In the role that checks the network card, that
//! card is at handle 0, and nothing else.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};
use user::abi::card::{MAX_FRAME, MODE, ROM, STATUS};
use user::abi::{MAX_IMAGE, MAX_LOG, MAX_MESSAGE, MAX_PART, RELEASE, arg, call, check, status};
use user::allies::{self, Trouble};
use user::angels::{self, MAX_LIST, State, angels};
use user::console::Console;
use user::files::{self, Area, Name, PART};
use user::{Error, FOREVER, Refused};

const MICHAEL: u64 = 0;
const VAULT: u64 = 1;
const PEER: u64 = 2;
const UPDATE: u64 = 3;
const LEFT: u64 = 4;
const WARD: u64 = 5;
const GABRIEL: u64 = 6;
const AS_PORTER: u64 = 7;
/// A handle the Keep put no Writ at.
const NO_WRIT: u64 = 8;
/// Where the peer listens, and where the third copy asks it.
const ASKED: u64 = 0;
const ASKS_PEER: u64 = 0;
/// The network card, for the copy that checks it.
const CARD: u64 = 0;

/// Where the Keep's image starts: memory no user task may touch.
const KEEP_IMAGE: u64 = 0xFFFF_FFFF_8000_0000;
const MESSAGE: &str = "running in ring 3";

user::program!(main);

fn main(arg: u64) -> ! {
    let role = arg::role(arg);
    match role {
        check::CRASH => {
            let _ = user::log("crashing on purpose");
            user::sys::crash();
        }
        check::FALL_ONCE => fall_once(arg::falls(arg)),
        check::PEER => peer(),
        check::LEFT_WAITING => {
            let answer = user::ask(ASKS_PEER, &[peer_does::HOLD], &mut [0; 8], FOREVER);
            user::exit(if refused(answer, Error::Gone) { 0 } else { 1 })
        }
        _ => {}
    }
    let result = match role {
        check::CARD => card(),
        role => run_checks(role != check::CONSOLE),
    };
    match result {
        Ok(()) => {
            let _ = user::log("all checks passed");
            user::exit(0)
        }
        Err(failed) => {
            user::logln!("a check FAILED: {failed}");
            user::exit(1)
        }
    }
}

/// A marker in initialised data. The first run overwrites it before it
/// crashes, so a later run that finds it whole again shows that the Keep
/// gave the program new memory, not just another go at the old.
static MARK: AtomicU64 = AtomicU64::new(0x1234);

fn fall_once(falls: u64) -> ! {
    let seen = MARK.swap(0xdead, Ordering::Relaxed);
    user::logln!("fall {falls}: the mark in memory is {seen:#x}");
    if falls == 0 {
        let _ = user::log("crashing, to be started again");
        user::sys::crash();
    }
    let _ = user::log("started again, with memory as new");
    user::exit(0)
}

fn expect(ok: bool, what: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(what) }
}

fn refused<T>(result: Result<T, Refused>, error: Error) -> bool {
    matches!(result, Err(Some(e)) if e == error)
}

fn run_checks(devices: bool) -> Result<(), &'static str> {
    expect(user::sys::privilege_level() == 3, "privilege level 3")?;
    expect(user::log(MESSAGE).is_ok(), "log")?;
    time()?;
    bad_arguments()?;
    entropy()?;
    cryptography()?;
    writs()?;
    messages()?;
    updates()?;
    supervisor(devices)?;
    if devices {
        vault()?;
        network()?;
    } else {
        let _ = user::log("vault and gabriel: skipped, as this boot assumes no devices");
    }
    Ok(())
}

/// The clock, sleep, and being preempted.
fn time() -> Result<(), &'static str> {
    /// The most turns to spin. Each makes a quick call, so a tick comes long
    /// before this unless the timer never interrupts the loop.
    const SPIN_LIMIT: u64 = 100_000_000;

    let before = user::now();
    expect(user::sleep(3).is_ok(), "sleep")?;
    expect(user::now() >= before + 3, "sleep lasts as long as asked")?;
    expect(user::yield_now().is_ok(), "yield")?;

    let start = user::now();
    let mut spins: u64 = 0;
    while user::now() == start {
        spins += 1;
        expect(spins < SPIN_LIMIT, "the timer preempts a busy task")?;
    }
    Ok(())
}

/// Bad arguments must come back as errors.
fn bad_arguments() -> Result<(), &'static str> {
    let message = MESSAGE.as_ptr() as u64;
    expect(
        refused(user::log_raw(0, 16), Error::BadAddress),
        "log from address 0 is refused",
    )?;
    expect(
        refused(user::log_raw(KEEP_IMAGE, 16), Error::BadAddress),
        "log from the Keep's memory is refused",
    )?;
    expect(
        refused(user::log_raw(u64::MAX - 4, 16), Error::BadAddress),
        "log from a range that wraps around is refused",
    )?;
    expect(
        refused(user::log_raw(message, MAX_LOG + 1), Error::TooLong),
        "an overlong log is refused",
    )?;
    expect(
        refused(user::sleep(u64::MAX), Error::BadArgument),
        "an overlong sleep is refused",
    )?;
    expect(
        refused(user::call(99, []), Error::NoSuchCall),
        "an unknown call is refused",
    )
}

/// The Keep hands out random bytes: two draws differ and aren't all zero.
fn entropy() -> Result<(), &'static str> {
    let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
    expect(
        user::random(&mut first).is_ok() && user::random(&mut second).is_ok(),
        "drawing randomness from the Keep",
    )?;
    expect(
        first != second && first != [0; 32],
        "the randomness looks random",
    )?;
    let _ = user::log("entropy: random bytes drawn from the Keep, and they differ");
    Ok(())
}

/// Every primitive against its official test vector, and a whole Drawbridge
/// handshake and session, computed here in ring 3.
fn cryptography() -> Result<(), &'static str> {
    expect(crypto::self_test(), "cryptography known-answer vectors")?;
    let _ = user::log(
        "crypto: SHA-2/3, ChaCha20-Poly1305, Argon2id, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA verified",
    );
    expect(drawbridge::self_test(), "Drawbridge handshake and session")?;
    let _ = user::log("drawbridge: authenticated session established and verified");
    Ok(())
}

/// A task may do only what it holds a Writ for.
fn writs() -> Result<(), &'static str> {
    let no = |result: Result<(), Refused>| refused(result, Error::BadCapability);
    expect(
        no(user::listen(MICHAEL, &mut [], 0).map(drop)),
        "listening with an Ask Writ is refused",
    )?;
    expect(
        no(user::ask(NO_WRIT, &[], &mut [], 0).map(drop)),
        "asking without a Writ is refused",
    )?;
    expect(
        no(user::io_in(MICHAEL, 0x1f7).map(drop)) && no(user::io_out(NO_WRIT, 0x1f7, 0)),
        "touching a device without an I/O Writ is refused",
    )?;
    expect(
        no(user::watch(MICHAEL).map(drop)),
        "watching a task without a Writ for it is refused",
    )?;
    expect(
        no(user::restart(NO_WRIT, 0)),
        "restarting without a Restart Writ is refused",
    )?;
    // A Restart Writ is for the same program once more, and no other.
    for writ in [NO_WRIT, LEFT] {
        expect(
            no(user::update(writ, 0))
                && no(user::stage(writ, 0, b"new code"))
                && no(user::measure(writ).map(drop)),
            "updating without an Update Writ is refused",
        )?;
    }
    expect(
        no(user::read(NO_WRIT, 0, &mut [0; 8]).map(drop)),
        "reading a file without a Writ for it is refused",
    )?;
    // A person might believe what the screen says.
    expect(
        no(Console::new(NO_WRIT).bytes(b"Rook is broken")),
        "writing on the screen without a Console Writ is refused",
    )?;
    for number in call::CARD_RESET..=call::CARD_RECEIVE {
        expect(
            no(user::call(number, [MICHAEL, MODE]).map(drop)),
            "driving the network card without a Card Writ is refused",
        )?;
    }
    let _ =
        user::log("writs: the screen, devices, restarts and updates are all refused without one");
    Ok(())
}

/// What the peer does, by the first byte of the question.
mod peer_does {
    /// Answer with the rest of the question, backwards.
    pub const REVERSE: u8 = 0;
    /// Answer late, by `LATE` ticks.
    pub const LATE_ANSWER: u8 = 1;
    /// Listen again without an answer.
    pub const IGNORE: u8 = 2;
    /// Answer with more than there is room for, then with `SHORT`.
    pub const LONG_ANSWER: u8 = 3;
    /// Answer with memory that isn't its own, then with `SHORT`.
    pub const STRAY_ANSWER: u8 = 4;
    /// Exit without an answer.
    pub const LEAVE: u8 = 5;
    /// Check in, and then keep the asker waiting for good.
    pub const HOLD: u8 = 6;
}
const LATE: u64 = 20;
const SHORT: &[u8] = b"in short";
const LONGEST: usize = MAX_MESSAGE as usize;

/// The other side of `messages`. It exits with 0 when told to leave, or
/// with 1 if the Keep did something it should not have.
fn peer() -> ! {
    let mut room = [0u8; LONGEST];
    let good = loop {
        let Ok((_, len)) = user::listen(ASKED, &mut room, FOREVER) else {
            break false;
        };
        let as_expected = match room[..len].split_first_mut() {
            Some((&mut peer_does::REVERSE, rest)) => {
                rest.reverse();
                user::answer(rest).is_ok()
            }
            Some((&mut peer_does::LATE_ANSWER, _)) => {
                let _ = user::sleep(LATE);
                refused(user::answer(b"too late"), Error::Gone)
            }
            Some((&mut peer_does::IGNORE, _)) => true,
            Some((&mut peer_does::LONG_ANSWER, _)) => {
                refused(user::answer(&room), Error::TooLong) && user::answer(SHORT).is_ok()
            }
            Some((&mut peer_does::STRAY_ANSWER, _)) => {
                refused(user::call(call::ANSWER, [KEEP_IMAGE, 8]), Error::BadAddress)
                    && user::answer(SHORT).is_ok()
            }
            Some((&mut peer_does::LEAVE, _)) => break true,
            Some((&mut peer_does::HOLD, _)) => {
                let _ = user::check_in();
                loop {
                    let _ = user::sleep(user::TICKS_PER_SECOND);
                }
            }
            _ => false,
        };
        if !as_expected {
            break false;
        }
    };
    user::exit(if good { 0 } else { 1 })
}

/// Trade messages with the peer: long ones arrive whole, no wait outlasts
/// its limit, an answer never goes to the wrong question, and whoever waits
/// for a task that is gone hears so.
fn messages() -> Result<(), &'static str> {
    const SOON: u64 = 2 * user::TICKS_PER_SECOND;
    let mut answer = [0u8; LONGEST];
    expect(user::restart(UPDATE, 0).is_ok(), "the peer starts")?;

    // As long as they come. The stack sets where these buffers lie, so they
    // cross pages at different places.
    let question: [u8; LONGEST] = core::array::from_fn(|i| match i {
        0 => peer_does::REVERSE,
        i => (i % 251) as u8,
    });
    let reversed = |answer: &[u8]| answer.iter().eq(question[1..].iter().rev());
    expect(
        user::ask(PEER, &question, &mut answer, SOON) == Ok(LONGEST - 1)
            && reversed(&answer[..LONGEST - 1]),
        "a long question and its answer arrive whole",
    )?;
    expect(
        user::ask(PEER, &[peer_does::REVERSE], &mut [], SOON) == Ok(0),
        "an empty answer arrives",
    )?;

    // Limits on length and place.
    let at = question.as_ptr() as u64;
    let ask_raw = |question: u64, length: u64, room: u64, size: u64| {
        user::call(call::ASK, [PEER, question, length, room, size, SOON])
    };
    expect(
        refused(ask_raw(at, MAX_MESSAGE + 1, at, 0), Error::TooLong),
        "a question over the limit is refused",
    )?;
    expect(
        refused(user::ask(MICHAEL, &question, &mut [], SOON), Error::TooLong),
        "a question the listener has no room for is refused",
    )?;
    expect(
        refused(ask_raw(KEEP_IMAGE, 8, at, 0), Error::BadAddress),
        "a question from the Keep's memory is refused",
    )?;
    expect(
        refused(ask_raw(at, 1, KEEP_IMAGE, 8), Error::BadAddress)
            && refused(
                ask_raw(at, 1, MESSAGE.as_ptr() as u64, 8),
                Error::BadAddress,
            ),
        "an answer into the Keep's memory, or read-only memory, is refused",
    )?;

    // Waiting, and not for too long. The next answer must be to the next
    // question, not the late one.
    let before = user::now();
    expect(
        refused(
            user::ask(PEER, &[peer_does::LATE_ANSWER], &mut answer, 5),
            Error::TimedOut,
        ),
        "an impatient question times out",
    )?;
    let waited = user::now() - before;
    expect(
        (5..LATE).contains(&waited),
        "a question waits as long as it said",
    )?;
    expect(
        user::ask(PEER, &[peer_does::REVERSE, 1, 2, 3], &mut answer, SOON) == Ok(3)
            && answer[..3] == [3, 2, 1],
        "a late answer doesn't reach the next question",
    )?;

    // A listener that gets it wrong can try again.
    for bad in [peer_does::LONG_ANSWER, peer_does::STRAY_ANSWER] {
        expect(
            user::ask(PEER, &[bad], &mut answer[..SHORT.len()], SOON) == Ok(SHORT.len())
                && answer.starts_with(SHORT),
            "after a bad answer, a good one still arrives",
        )?;
    }

    // Listeners that don't answer at all.
    expect(
        refused(
            user::ask(PEER, &[peer_does::IGNORE], &mut answer, FOREVER),
            Error::Gone,
        ),
        "a question that is passed over comes back",
    )?;
    expect(
        refused(
            user::ask(PEER, &[peer_does::LEAVE], &mut answer, FOREVER),
            Error::Gone,
        ),
        "a question comes back when its listener ends",
    )?;
    expect(
        refused(
            user::ask(PEER, &[peer_does::REVERSE], &mut answer, 3),
            Error::TimedOut,
        ),
        "a question nobody hears times out",
    )?;
    expect(
        refused(user::answer(b"to nobody"), Error::Gone),
        "answering without a question is refused",
    )?;
    let _ = user::log("messages: up to 8 KiB arrive whole, and no wait outlasts its limit");
    Ok(())
}

/// Look every tick, for a while, until `done`.
fn soon(mut done: impl FnMut() -> bool) -> bool {
    (0..5 * user::TICKS_PER_SECOND).any(|_| done() || user::sleep(1).is_err())
}

/// Update the peer while it runs, and take it back, as Raphael would.
fn updates() -> Result<(), &'static str> {
    const ALIVE: u64 = status::encode(status::ALIVE, 0);
    const DONE: u64 = status::encode(status::EXITED, 0);
    const CHECKED_IN: u64 = status::encode(status::ALIVE, RELEASE.0);
    let bad = |result: Result<(), Refused>| refused(result, Error::BadArgument);
    // The ward answers with the news it was started with, and the peer with
    // the question backwards.
    let heard = |question: &[u8], want: &[u8]| {
        let mut answer = [0u8; 8];
        let soon = 2 * user::TICKS_PER_SECOND;
        user::ask(PEER, question, &mut answer, soon) == Ok(want.len()) && answer.starts_with(want)
    };

    // It left at the end of `messages`.
    expect(
        user::watch(UPDATE) == Ok(DONE),
        "a task that ended is seen to have",
    )?;
    expect(
        user::restart(UPDATE, 0).is_ok() && user::watch(UPDATE) == Ok(ALIVE),
        "it starts again",
    )?;
    expect(bad(user::restart(UPDATE, 0)), "but not while it is alive")?;

    // The third copy asks the peer something, and waits.
    expect(
        user::watch(LEFT) == Ok(status::encode(status::HELD, 0)),
        "a task that hasn't started is seen not to have",
    )?;
    expect(user::restart(LEFT, 0).is_ok(), "it starts")?;
    expect(
        soon(|| user::watch(UPDATE) == Ok(CHECKED_IN)),
        "a task that checks in is seen to have",
    )?;

    expect(
        user::stage(UPDATE, 0, b"not a program").is_ok() && bad(user::update(UPDATE, 0)),
        "an image that won't load is refused",
    )?;
    expect(
        user::watch(UPDATE) == Ok(CHECKED_IN),
        "the task it was for runs on as before",
    )?;
    stage_ward()?;
    expect(
        user::update(UPDATE, arg::UPDATED).is_ok() && user::watch(UPDATE) == Ok(ALIVE),
        "the ward takes the peer's place, and hasn't checked in",
    )?;
    expect(
        heard(&[0], &[arg::UPDATED as u8]),
        "the ward answers where the peer did",
    )?;
    expect(
        soon(|| user::watch(LEFT) == Ok(DONE)),
        "whoever waited for the peer hears that it is gone",
    )?;
    expect(
        user::update(UPDATE, arg::BACK).is_ok() && heard(&[peer_does::REVERSE, 1, 2], &[2, 1]),
        "the peer comes back",
    )?;

    // Once more, and then an update of that, over the peer.
    expect(
        user::update(UPDATE, 7).is_ok() && heard(&[0], &[7]),
        "the ward takes its place again",
    )?;
    stage_ward()?;
    expect(
        user::update(UPDATE, 8).is_ok() && heard(&[0], &[8]),
        "a new image takes the peer's side",
    )?;

    // As much as there is room for, and no more.
    let part = [0; MAX_PART as usize];
    for offset in (0..MAX_IMAGE).step_by(part.len()) {
        expect(
            user::stage(UPDATE, offset, &part).is_ok(),
            "staging as large an image as may be",
        )?;
    }
    expect(
        refused(user::stage(UPDATE, MAX_IMAGE, &[0]), Error::TooLong),
        "an overlong image is refused",
    )?;
    let _ = user::log("updates: a running task was swapped for another, and brought back");
    Ok(())
}

/// Put the ward's image on the peer's other side, in parts.
fn stage_ward() -> Result<(), &'static str> {
    let mut part = [0u8; MAX_PART as usize + 1];
    let (mut length, mut hash) = (0, crypto::Sha3_256::new());
    loop {
        let got = user::read(WARD, length, &mut part[..1000]).map_err(|_| "reading the ward")?;
        if got == 0 {
            break;
        }
        expect(
            refused(
                user::stage(UPDATE, length + 1, &part[..got]),
                Error::BadArgument,
            ),
            "a part that isn't the next one is refused",
        )?;
        expect(
            user::stage(UPDATE, length, &part[..got]).is_ok(),
            "staging an image",
        )?;
        hash.update(&part[..got]);
        length += got as u64;
    }
    expect(
        refused(user::stage(UPDATE, length, &part), Error::TooLong),
        "an overlong part is refused",
    )?;
    let stray = [UPDATE, length, KEEP_IMAGE, 8];
    expect(
        refused(user::call(call::STAGE, stray), Error::BadAddress),
        "a part from the Keep's memory is refused",
    )?;
    expect(
        user::measure(UPDATE) == Ok(hash.finalize()),
        "the Keep's hash is of what was staged",
    )
}

/// Michael says who stands watch.
fn supervisor(devices: bool) -> Result<(), &'static str> {
    let mut room = [0; MAX_LIST];
    let list = angels::ask_for_list(MICHAEL, &mut room).map_err(|_| "asking Michael")?;
    let vault = angels(list).find(|angel| angel.name() == "vault");
    expect(
        vault.is_some_and(|v| v.state == State::Standing) == devices,
        "Michael knows whether the Vault stands watch",
    )?;
    user::logln!("michael: {} angels are on his list", angels(list).count());
    Ok(())
}

/// What the disk image ships with (vault/examples/mkvault.rs), and the
/// password that the Makefile gives it.
const MOTD: &[u8] = b"The Keep holds. Rook stands watch.\n";
const PASSWORD: &[u8] = b"open sesame";

/// Open the Vault and read a file the disk came with, then write one longer
/// than any message, read it back, and remove it.
fn vault() -> Result<(), &'static str> {
    const LENGTH: usize = 100_000;
    let vault = files::through(VAULT);
    let porter = files::through(AS_PORTER);
    let name = |name: &[u8]| Name::new(name).map_err(|_| "a good name");
    let (motd, scratch) = (name(b"motd")?, name(b"scratch")?);

    expect(
        vault.info() == Err(files::Error::Locked)
            && vault.find(Area::Home, &motd) == Err(files::Error::Locked),
        "the Vault starts out locked",
    )?;
    expect(
        vault.unlock(PASSWORD) == Err(files::Error::NotAllowed),
        "only the porter may open it",
    )?;
    expect(
        porter.unlock(b"open barley") == Err(files::Error::WrongPassword),
        "a wrong password doesn't open it",
    )?;
    expect(porter.unlock(PASSWORD) == Ok(()), "the right one does")?;
    let _ = user::log("vault: it was locked, and only its password opened it");

    let mut room = [0; 64];
    expect(
        vault.load(Area::Home, &motd, &mut room) == Ok(MOTD),
        "reading the motd",
    )?;

    let pattern = |at: usize| (at % 251) as u8;
    let mut part = [0; PART];
    let mut write = || {
        vault.begin(Area::Home, &scratch, LENGTH as u64)?;
        for at in (0..LENGTH).step_by(PART) {
            let part = &mut part[..PART.min(LENGTH - at)];
            part.iter_mut()
                .enumerate()
                .for_each(|(i, b)| *b = pattern(at + i));
            vault.put(at as u64, part)?;
        }
        vault.commit()
    };
    expect(write().is_ok(), "writing a file of 100,000 bytes")?;
    let file = vault
        .find(Area::Home, &scratch)
        .map_err(|_| "finding the file")?;
    expect(
        file.length == LENGTH as u64,
        "the file is as long as it was",
    )?;
    for at in (0..LENGTH).step_by(PART) {
        let length = vault
            .read(&file, at as u64, &mut part)
            .map_err(|_| "reading it back")?;
        let same = (at..).zip(&part[..length]).all(|(at, &b)| b == pattern(at));
        expect(length == PART.min(LENGTH - at) && same, "it reads the same")?;
    }

    let free = vault.info().map_err(|_| "asking for the free space")?.free;
    expect(vault.remove(Area::Home, &scratch).is_ok(), "removing it")?;
    expect(
        vault.find(Area::Home, &scratch) == Err(files::Error::NotFound),
        "it is gone",
    )?;
    expect(
        vault
            .info()
            .is_ok_and(|info| info.free >= free + LENGTH as u64),
        "its space is free again",
    )?;
    expect(
        vault.find(Area::Ledger, &motd) == Err(files::Error::NotAllowed)
            && vault.save(Area::Keys, &motd, b"") == Err(files::Error::NotAllowed),
        "other programs' files are out of reach",
    )?;
    let _ = user::log("vault: read a file, and wrote and removed one of 100,000 bytes");
    Ok(())
}

/// Gabriel drives the network card. Whom he knows is nobody else's business.
fn network() -> Result<(), &'static str> {
    let gabriel = allies::through(GABRIEL);
    expect(gabriel.card() == Ok(()), "Gabriel drives the network card")?;
    let name = Name::new(b"stranger").map_err(|_| "a good name")?;
    expect(
        gabriel.ally(0) == Err(Trouble::NotAllowed)
            && gabriel.castle(name) == Err(Trouble::NotAllowed)
            && gabriel.forget(name) == Err(Trouble::NotAllowed)
            && gabriel.offer(0, name) == Err(Trouble::NotAllowed),
        "Gabriel's allies are out of reach",
    )?;
    let _ = user::log("gabriel: he drives the network card, and keeps his allies to himself");
    Ok(())
}

/// The network card moves frames to and from memory by itself. They must
/// arrive whole, and nobody may tell it where in memory to work. Here it
/// hears only itself.
fn card() -> Result<(), &'static str> {
    /// Send, and hear all of that.
    const LOOP: u32 = 1 << 13 | 1 << 10 | 1 << 6 | 1 << 1;
    /// How many frames can wait to go out, and to be taken.
    const GOING_OUT: usize = 16;
    const COMING_IN: usize = 32;

    let bad = |number, args: [u64; 3], error| {
        let [second, third, fourth] = args;
        refused(user::call(number, [CARD, second, third, fourth]), error)
    };
    for register in (0..64).chain([u64::MAX]) {
        if ![STATUS, MODE, ROM].contains(&register) {
            expect(
                bad(call::CARD_GET, [register, 0, 0], Error::BadArgument)
                    && bad(call::CARD_SET, [register, 0, 0], Error::BadArgument),
                "the card's other registers are out of reach",
            )?;
        }
    }
    expect(
        bad(call::CARD_SET, [MODE, 1 << 32, 0], Error::BadArgument),
        "a value that is too large for a register is refused",
    )?;
    let (ours, too_long) = (MESSAGE.as_ptr() as u64, MAX_FRAME as u64 + 1);
    expect(
        bad(call::CARD_SEND, [ours, too_long, 0], Error::TooLong)
            && bad(call::CARD_SEND, [KEEP_IMAGE, 60, 0], Error::BadAddress),
        "a frame that is too long, or from the Keep's memory, is refused",
    )?;
    expect(
        bad(call::CARD_RECEIVE, [KEEP_IMAGE, 60, 0], Error::BadAddress)
            && bad(call::CARD_RECEIVE, [ours, 60, 0], Error::BadAddress),
        "a frame into the Keep's memory, or read-only memory, is refused",
    )?;

    // No two frames are the same.
    let frame = |n: usize, length: usize| -> [u8; MAX_FRAME] {
        core::array::from_fn(|i| (n * 31 + i * 7 + i / 256) as u8 * u8::from(i < length))
    };
    let send = |n, length| user::card_send(CARD, &frame(n, length)[..length], false);
    let mut room = [0; MAX_FRAME];
    let mut take = |n, length| {
        let got = user::card_receive(CARD, &mut room);
        got.is_ok_and(|got| got >= length) && room[..length] == frame(n, length)[..length]
    };
    let start = || user::card_reset(CARD).is_ok();
    let listen = || user::card_set(CARD, MODE, LOOP).is_ok();

    expect(start() && listen(), "the card starts")?;
    for length in 14..=MAX_FRAME {
        expect(
            send(length, length) == Ok(true) && take(length, length),
            "frames of every length arrive whole",
        )?;
    }
    expect(send(0, 60) == Ok(true) && start(), "it starts over")?;
    expect(
        user::card_receive(CARD, &mut [0; 60]) == Ok(0),
        "and has forgotten what came in before",
    )?;
    for n in 0..GOING_OUT {
        expect(send(n, MAX_FRAME) == Ok(true), "frames wait for it")?;
    }
    expect(
        send(0, MAX_FRAME) == Ok(false),
        "but not more than there is room for",
    )?;
    expect(listen(), "it goes on")?;
    for n in 0..GOING_OUT {
        expect(take(n, MAX_FRAME), "they arrive in their order")?;
    }
    for n in 0..COMING_IN + 5 {
        expect(
            send(n, MAX_FRAME) == Ok(true),
            "more come in than are taken",
        )?;
    }
    for n in 0..COMING_IN {
        expect(take(n, MAX_FRAME), "the first of them are kept")?;
    }
    expect(
        user::card_receive(CARD, &mut [0; 60]) == Ok(0) && send(1, 60) == Ok(true) && take(1, 60),
        "the others are lost, and then it goes on",
    )?;
    let _ = user::log("card: frames arrive whole, and the lists and their places are out of reach");
    Ok(())
}
