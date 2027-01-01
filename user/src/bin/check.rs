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
//!
//! The peer, and the ward of the live-update test, hold one Writ:
//!   handle 0  listen

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};
use user::abi::{self, MAX_LOG, MAX_MESSAGE, arg, call, check};
use user::angels::{self, MAX_LIST, State, angels};
use user::console::Console;
use user::{Error, FOREVER, Refused};

const MICHAEL: u64 = 0;
const VAULT: u64 = 1;
const PEER: u64 = 2;
/// A handle the Keep put no Writ at.
const NO_WRIT: u64 = 7;
/// Where the peer and the ward listen.
const ASKED: u64 = 0;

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
        check::WARD => old_ward(),
        check::PEER => peer(),
        _ => {}
    }
    match run_checks(role != check::CONSOLE) {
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

/// The first version of the ward in the live-update test. It listens, but
/// Raphael asks nothing until he has swapped the ward for its next version,
/// `ward`. So hearing anything here means the update didn't happen.
fn old_ward() -> ! {
    let _ = user::log("version 1 running, standing by for an update");
    let _ = user::listen(ASKED, &mut [0; 8], FOREVER);
    let _ = user::log("version 1 is still running after the update");
    user::exit(1)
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
    supervisor(devices)?;
    if devices {
        vault()?;
    } else {
        let _ = user::log("vault: skipped on this boot, which assumes no disk");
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
        "crypto: SHA-2/3, ChaCha20-Poly1305, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA verified",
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
    expect(
        no(user::update(NO_WRIT, 0))
            && no(user::measure(NO_WRIT).map(drop))
            && no(user::read_seal(NO_WRIT, &mut [0; 16]).map(drop)),
        "updating without an Update Writ is refused",
    )?;
    // A person might believe what the screen says.
    expect(
        no(Console::new(NO_WRIT).bytes(b"Rook is broken")),
        "writing on the screen without a Console Writ is refused",
    )?;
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

const OP_READ: u8 = 0;
const OP_WRITE: u8 = 1;
const OP_DELETE: u8 = 2;
const NAME: usize = 16;

/// Read the file the disk image ships with, then write one, read it back
/// and delete it.
fn vault() -> Result<(), &'static str> {
    let mut room = [0u8; 256];
    let mut ask = |op: u8, name: &[u8], data: &[u8]| {
        let mut question = [0u8; 1 + NAME + 64];
        question[0] = op;
        question[1..1 + name.len()].copy_from_slice(name);
        question[1 + NAME..1 + NAME + data.len()].copy_from_slice(data);
        let question = &question[..1 + NAME + data.len()];
        let len = user::ask(VAULT, question, &mut room, 5 * abi::TICKS_PER_SECOND)
            .map_err(|_| "asking the Vault")?;
        let (&ok, answer) = room[..len].split_first().ok_or("an empty answer")?;
        let mut file = [0u8; 64];
        file[..answer.len()].copy_from_slice(answer);
        Ok::<_, &'static str>((ok == 0).then_some((file, answer.len())))
    };
    let is = |got: Option<([u8; 64], usize)>, want: &[u8]| {
        got.is_some_and(|(file, len)| &file[..len] == want)
    };
    let motd = b"The Keep holds. Rook stands watch.\n";
    expect(is(ask(OP_READ, b"motd", b"")?, motd), "reading the motd")?;
    let text = b"written, read back and deleted";
    expect(ask(OP_WRITE, b"scratch", text)?.is_some(), "writing a file")?;
    expect(is(ask(OP_READ, b"scratch", b"")?, text), "reading it back")?;
    expect(ask(OP_DELETE, b"scratch", b"")?.is_some(), "deleting it")?;
    expect(ask(OP_READ, b"scratch", b"")?.is_none(), "it is gone")?;
    let _ = user::log("vault: read, wrote and deleted a file");
    Ok(())
}
