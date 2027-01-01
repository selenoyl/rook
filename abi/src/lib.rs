//! The system call interface between the Keep and user programs.
//!
//! A task calls the Keep with `int 0x80`: the call number in rax, its
//! arguments in rdi, rsi, rdx, r10, r8 and r9. The result comes back in
//! rax, as a value or, for a call the Keep refuses, as an error: a small
//! negative number. `LISTEN` returns a second value, in rdx. Every other
//! register comes back unchanged.
//!
//! Tasks talk in questions and answers. One **asks** at an endpoint and
//! waits; another **listens** there, hears the question and **answers** it.
//! The Keep copies the bytes from one to the other and tells the listener
//! who is asking. Every wait has a limit, so nobody hangs on a task that
//! died.
//!
//! A task reaches another task only through an **endpoint**, and only if
//! it holds a **Writ** for it: an unforgeable capability the Keep placed
//! in the task's capability table. A task names a Writ by a small handle
//! (its index in that table); it can't make one up.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod release;

pub use release::Release;

/// The version of this interface: the calls below, and what the services say
/// to each other. An update names the one it was built for, and runs on no
/// other.
pub const INTERFACE: u32 = 4;

/// The release this was built as. The tests build newer ones by setting
/// `ROOK_RELEASE`.
pub const RELEASE: Release = match Release::parse(match option_env!("ROOK_RELEASE") {
    Some(release) => release,
    None => env!("CARGO_PKG_VERSION"),
}) {
    Some(release) => release,
    None => panic!("a release is three numbers, like 0.10.1"),
};

/// The interrupt vector for system calls.
pub const VECTOR: u8 = 0x80;

/// How often the Keep's clock ticks.
pub const TICKS_PER_SECOND: u64 = 100;

/// Call numbers.
pub mod call {
    /// Write a message to the boot log: `(address, length)`. The Keep
    /// prints it under the task's name, with anything but printable ASCII
    /// replaced.
    pub const LOG: u64 = 0;
    /// Let other tasks run.
    pub const YIELD: u64 = 1;
    /// Sleep for `(ticks)` timer ticks, at most `MAX_SLEEP`.
    pub const SLEEP: u64 = 2;
    /// End the task with `(code)`.
    pub const EXIT: u64 = 3;
    /// Timer ticks since the scheduler started.
    pub const NOW: u64 = 4;
    /// ASK(handle, question, length, room, size, patience): put a question,
    /// `length` bytes at `question`, to whoever listens at an endpoint, and
    /// wait for the answer. It goes to `room`, which has `size` bytes, and
    /// its length is the result. `patience` is how many ticks to wait in
    /// all, or `FOREVER`. Needs an Ask Writ.
    pub const ASK: u64 = 5;
    /// LISTEN(handle, room, size, patience): wait for a question at an
    /// endpoint. It is copied to `room`. Returns its length, and in rdx the
    /// asker's badge. A question heard earlier and never answered is given
    /// up first: its asker gets `Gone`. Needs a Listen Writ.
    pub const LISTEN: u64 = 6;
    /// ANSWER(message, length): answer the question heard last. Never waits:
    /// if the asker has given up, the result is `Gone`. Needs no Writ, as
    /// only a listener has a question to answer.
    pub const ANSWER: u64 = 7;
    /// WATCH(handle): ask after the task that a Restart or Update Writ at
    /// `handle` names. Returns its status (see `status`).
    pub const WATCH: u64 = 8;
    /// Read one byte from a device register: `(handle, port)`. Returns the
    /// byte. Needs an I/O Writ whose range covers `port`.
    pub const IO_IN: u64 = 9;
    /// Write one byte to a device register: `(handle, port, value)`. Needs
    /// an I/O Writ whose range covers `port`.
    pub const IO_OUT: u64 = 10;
    /// Read `words` 16-bit words from a device data port into a buffer:
    /// `(handle, port, address, words)`. Needs an I/O Writ covering `port`.
    pub const IO_READ: u64 = 11;
    /// Write `words` 16-bit words from a buffer out to a device data port:
    /// `(handle, port, address, words)`. Needs an I/O Writ covering `port`.
    pub const IO_WRITE: u64 = 12;
    /// Fill a buffer with cryptographically-random bytes: `(address,
    /// length)`. Needs no Writ; randomness is safe for any task to ask for.
    /// The result is `NoRandom` on a processor that has no source of it.
    pub const RANDOM: u64 = 13;
    /// RESTART(handle, falls): start the task that a Restart or Update Writ
    /// at `handle` names, with its memory as new. It must have ended, or not
    /// have started yet. It gets its role, and `falls` (see `arg`).
    pub const RESTART: u64 = 14;
    /// UPDATE(handle, news): have the task that an Update Writ at `handle`
    /// names run the image on its other side, whatever it is doing now, with
    /// its memory as new. It gets its role, and `news` (see `arg`). Once more
    /// takes it back to what it ran before. If the image can't run, the
    /// result is `BadArgument` and the task is left alone.
    pub const UPDATE: u64 = 15;
    /// PRINT(handle, address, length): write text on the screen at the
    /// cursor (see `console`), and return the screen's size in characters:
    /// its columns in the high 32 bits, its rows in the low. Needs a Console
    /// Writ, so only the task the Keep gave the screen to can put words on
    /// it.
    pub const PRINT: u64 = 16;
    /// READ(handle, offset, address, length): copy part of the file that a
    /// File Writ at `handle` names, which came with the boot image. Returns
    /// how many bytes it copied, 0 past the end.
    pub const READ: u64 = 17;
    /// MEASURE(handle, address): write the SHA3-256 hash of the image on the
    /// other side of the task that an Update Writ at `handle` names, 32
    /// bytes, to `address`. That is the very image UPDATE would run.
    pub const MEASURE: u64 = 18;
    /// STAGE(handle, offset, address, length): put part of an image on the
    /// other side of the task that an Update Writ at `handle` names. The
    /// parts come in order; the one at offset 0 starts over.
    pub const STAGE: u64 = 19;
    /// CHECK_IN(release): say that this task is up and working, and which
    /// release it is. Whoever watches it can see that.
    pub const CHECK_IN: u64 = 20;
    /// CARD_RESET(handle): have a network card that moves frames to and from
    /// memory by itself start over. It is silent until it is given a mode.
    /// The lists that tell it where in memory to work are the Keep's, and no
    /// call reaches them. This one and those below need a Card Writ.
    pub const CARD_RESET: u64 = 21;
    /// CARD_GET(handle, register): read one of the card's registers (see
    /// `card`).
    pub const CARD_GET: u64 = 22;
    /// CARD_SET(handle, register, value): write to one of them.
    pub const CARD_SET: u64 = 23;
    /// CARD_SEND(handle, address, length, filter): have the card send a
    /// frame or, if `filter` isn't 0, listen by it. Returns 1, or 0 if it
    /// still has too many to send.
    pub const CARD_SEND: u64 = 24;
    /// CARD_RECEIVE(handle, address, size): take the next frame that came in,
    /// as much of it as fits. What follows the frame's end may be there too.
    /// Returns how many bytes that is, 0 if none came in.
    pub const CARD_RECEIVE: u64 = 25;
}

/// The network card that the `CARD_` calls are for, a DEC 21140.
pub mod card {
    /// The longest frame.
    pub const MAX_FRAME: usize = 1514;
    // The registers that CARD_GET and CARD_SET reach, by their numbers.
    pub const STATUS: u64 = 5;
    pub const MODE: u64 = 6;
    pub const ROM: u64 = 9;
}

/// What the text console makes of the bytes PRINT sends it. Printable
/// ASCII is drawn, `\n` and `\r` move the cursor, these do as they say,
/// and anything else is ignored.
pub mod console {
    /// Erase the character before the cursor.
    pub const BACKSPACE: u8 = 0x08;
    /// Clear the screen.
    pub const CLEAR: u8 = 0x0c;
    /// Show only the art of the loading screen, and put the cursor below it,
    /// at the start of a line with at least another one after it. Once another
    /// task prints something, all of this makes way for it, as the loading
    /// screen itself does.
    pub const CREST: u8 = 0x0e;
    /// Add one of the 16 colors to this to draw what follows in it.
    pub const COLOR: u8 = 0x10;

    /// How long it takes until the light on the loading screen has run out
    /// along its line, in ticks since the scheduler started. The first `PRINT`
    /// takes its place, so a program that isn't in a hurry waits until then.
    pub const LOADING: u64 = 2 * super::TICKS_PER_SECOND;

    // The colors Rook's screens use. The golds are the crest's.
    pub const GOLD_DEEP: u8 = 0x1;
    pub const GOLD_DARK: u8 = 0x2;
    pub const GOLD: u8 = 0x3;
    pub const LIGHT_GRAY: u8 = 0x7;
    pub const DARK_GRAY: u8 = 0x8;
    pub const LIGHT_GREEN: u8 = 0xa;
    pub const LIGHT_RED: u8 = 0xc;
    pub const WHITE: u8 = 0xf;
}

/// The most bytes one `READ` or `STAGE` call copies.
pub const MAX_PART: u64 = 8192;
/// The longest image `STAGE` takes.
pub const MAX_IMAGE: u64 = 512 * 1024;
/// The length of the hash `MEASURE` writes.
pub const HASH_LEN: usize = 32;

/// The most bytes one `PRINT` call writes, bounding the Keep's buffer.
pub const MAX_PRINT: u64 = 256;

/// The most bytes one `RANDOM` call fills, bounding the Keep's buffer.
pub const MAX_RANDOM: u64 = 256;

/// The most 16-bit words one `IO_READ` or `IO_WRITE` may move: a 512-byte
/// block. The Keep buffers the transfer, so this bounds that buffer.
pub const MAX_IO_WORDS: u64 = 256;

/// The longest message LOG takes, in bytes.
pub const MAX_LOG: u64 = 200;
/// The longest sleep, in ticks: an hour.
pub const MAX_SLEEP: u64 = TICKS_PER_SECOND * 60 * 60;
/// The longest question or answer, in bytes: two pages.
pub const MAX_MESSAGE: u64 = 8192;
/// As the patience of `ASK` or `LISTEN`: wait as long as it takes.
pub const FOREVER: u64 = u64::MAX;

/// Why the Keep refused a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoSuchCall = 1,
    /// Memory the call names isn't the task's own, mapped for it to read.
    BadAddress = 2,
    TooLong = 3,
    BadArgument = 4,
    /// The handle names no Writ, or one of the wrong kind.
    BadCapability = 5,
    /// Patience ran out before anyone answered, or asked.
    TimedOut = 6,
    /// The other side is gone: the listener ended or moved on without
    /// answering, or the asker gave up before the answer came.
    Gone = 7,
    /// The processor has no source of random numbers.
    NoRandom = 8,
}

impl Error {
    /// This error as a result in rax: its number, negated.
    pub const fn to_raw(self) -> u64 {
        (self as u64).wrapping_neg()
    }
}

/// Decode a result from rax. Values with the top bit set are errors.
pub fn result(raw: u64) -> Result<u64, Option<Error>> {
    if raw >> 63 == 0 {
        return Ok(raw);
    }
    Err(match raw.wrapping_neg() {
        1 => Some(Error::NoSuchCall),
        2 => Some(Error::BadAddress),
        3 => Some(Error::TooLong),
        4 => Some(Error::BadArgument),
        5 => Some(Error::BadCapability),
        6 => Some(Error::TimedOut),
        7 => Some(Error::Gone),
        8 => Some(Error::NoRandom),
        _ => None,
    })
}

/// How a watched task is doing, as WATCH returns it: a kind in the high 32
/// bits, and in the low 32 what goes with it.
pub mod status {
    /// With the release it checked in as, or 0 if it hasn't.
    pub const ALIVE: u64 = 0;
    /// With its exit code.
    pub const EXITED: u64 = 1;
    pub const FAULTED: u64 = 2;
    /// It hasn't started: whoever may update it picks what it runs.
    pub const HELD: u64 = 3;

    pub const fn encode(kind: u64, detail: u64) -> u64 {
        kind << 32 | (detail & 0xffff_ffff)
    }
    pub const fn kind(status: u64) -> u64 {
        status >> 32
    }
    pub const fn detail(status: u64) -> u64 {
        status & 0xffff_ffff
    }
}

/// What Michael makes of how an angel ends. Any other code means that it has
/// fallen.
pub mod exit {
    /// It is done, and he leaves it be.
    pub const DONE: u64 = 0;
    /// Nothing is wrong, but it wants to start over, as what was in its memory
    /// must not stay there. The Keep gives it back as new.
    pub const AGAIN: u64 = 2;
}

/// The badges the Keep puts on each program's Ask Writs, so that whoever it
/// asks knows who that is.
pub mod badge {
    pub const SHELL: u64 = 1;
    pub const RAPHAEL: u64 = 2;
    pub const GABRIEL: u64 = 3;
    pub const CHECK: u64 = 4;
    pub const PORTER: u64 = 5;
    pub const CHANCELLOR: u64 = 6;
}

/// The one argument a program starts with: its role in the low byte, above
/// that news for it in another, and then how many times it has fallen and
/// been started again.
pub mod arg {
    /// It is a newer version than ran before.
    pub const UPDATED: u64 = 1;
    /// A newer version didn't work, so this one is back.
    pub const BACK: u64 = 2;

    pub const fn new(role: u64, news: u64, falls: u64) -> u64 {
        falls << 16 | (news & 0xff) << 8 | role & 0xff
    }
    pub const fn role(arg: u64) -> u64 {
        arg & 0xff
    }
    pub const fn news(arg: u64) -> u64 {
        arg >> 8 & 0xff
    }
    pub const fn falls(arg: u64) -> u64 {
        arg >> 16
    }
}

/// Roles for `check`, the Keep's user-mode test program.
pub mod check {
    /// Check the system calls, Writs, messages and services, then exit
    /// with 0.
    pub const CALLS: u64 = 0;
    /// Crash on purpose, to show the Keep ends a crashed task cleanly and
    /// keeps running.
    pub const CRASH: u64 = 1;
    /// Crash the first time. Started again after that, log a marker in
    /// `.data` that shows its memory is as new, and exit with 0.
    pub const FALL_ONCE: u64 = 2;
    /// Ask the peer something it won't answer, and exit with 0 once it is
    /// gone.
    pub const LEFT_WAITING: u64 = 3;
    /// Like `CALLS`, but skip the parts that need real devices, so that it
    /// runs on a machine that has none of them.
    pub const CONSOLE: u64 = 4;
    /// The other side of the message checks: listen, and do as asked.
    pub const PEER: u64 = 5;
    /// Check the calls for the network card that moves frames to and from
    /// memory by itself, with a Card Writ and nothing else.
    pub const CARD: u64 = 6;
}
