//! The system call interface between the Keep and user programs.
//!
//! A task calls the Keep with `int 0x80`: the call number in rax, its
//! arguments in rdi, rsi, rdx and r10 (and r8 for the fourth message
//! word). The result comes back in rax, as a value or, for a call the
//! Keep refuses, as an error: a small negative number. Message words
//! travel in rsi, rdx, r10 and r8. Every other register comes back
//! unchanged.
//!
//! A task reaches another task only through an **endpoint**, and only if
//! it holds a **Writ** for it: an unforgeable capability the Keep placed
//! in the task's capability table. A task names a Writ by a small handle
//! (its index in that table); it can't make one up.

#![no_std]
#![forbid(unsafe_code)]

/// The interrupt vector for system calls.
pub const VECTOR: u8 = 0x80;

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
    /// Send a message through an endpoint: `(handle, w0, w1, w2, w3)`.
    /// Blocks until a task receives it. Needs a Writ with the send right.
    pub const SEND: u64 = 5;
    /// Receive a message from an endpoint: `(handle)`. Blocks until a
    /// task sends one; returns the sender's badge in rax and the four
    /// words in rsi, rdx, r10, r8. Needs a Writ with the receive right.
    pub const RECV: u64 = 6;
    /// Ask after a task a Task Writ names: `(handle)`. Returns its status
    /// (see `status`). Needs a Task Writ.
    pub const WATCH: u64 = 7;
    /// Read one byte from a device register: `(handle, port)`. Returns the
    /// byte. Needs an I/O Writ whose range covers `port`.
    pub const IO_IN: u64 = 8;
    /// Write one byte to a device register: `(handle, port, value)`. Needs
    /// an I/O Writ whose range covers `port`.
    pub const IO_OUT: u64 = 9;
    /// Read `words` 16-bit words from a device data port into a buffer:
    /// `(handle, port, address, words)`. Needs an I/O Writ covering `port`.
    pub const IO_READ: u64 = 10;
    /// Write `words` 16-bit words from a buffer out to a device data port:
    /// `(handle, port, address, words)`. Needs an I/O Writ covering `port`.
    pub const IO_WRITE: u64 = 11;
    /// Fill a buffer with cryptographically-random bytes: `(address,
    /// length)`. Needs no Writ; randomness is safe for any task to ask for.
    pub const RANDOM: u64 = 12;
    /// RESTART(handle, arg): heal the task a Restart Writ at `handle` names,
    /// reloading its image and restarting it with `arg`. Needs that Writ,
    /// and the target must have ended.
    pub const RESTART: u64 = 13;
    /// UPDATE(handle, arg): live-update the task an Update Writ at `handle`
    /// names, swapping it into its second (B) image and starting it with
    /// `arg`. Needs that Writ. Raphael calls it once a Great Seal verifies.
    pub const UPDATE: u64 = 14;
    /// PRINT(handle, address, length): write text to the VGA console at the
    /// cursor (see `console`). Needs a Console Writ, so only the task the
    /// Keep gave the screen to can put words on it.
    pub const PRINT: u64 = 15;
    /// READ_SEAL(handle, offset, address, length): copy part of the Great
    /// Seal that came with the update an Update Writ at `handle` names.
    /// Returns how many bytes it copied, 0 past the end.
    pub const READ_SEAL: u64 = 16;
    /// MEASURE(handle, address): write the SHA3-256 hash of the very image
    /// an Update Writ at `handle` would swap in, 32 bytes, to `address`.
    pub const MEASURE: u64 = 17;
}

/// What the text console makes of the bytes PRINT sends it. Printable
/// ASCII is drawn, `\n` and `\r` move the cursor, these do as they say,
/// and anything else is ignored.
pub mod console {
    /// Erase the character before the cursor.
    pub const BACKSPACE: u8 = 0x08;
    /// Clear the screen.
    pub const CLEAR: u8 = 0x0c;
    /// Add one of the 16 colors to this to draw what follows in it.
    pub const COLOR: u8 = 0x10;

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

/// The most bytes one `READ_SEAL` call copies, bounding the Keep's buffer.
pub const MAX_READ_SEAL: u64 = 512;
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
/// The longest sleep, in ticks: an hour at 100 ticks a second.
pub const MAX_SLEEP: u64 = 100 * 60 * 60;
/// Words in a message passed through an endpoint.
pub const MSG_WORDS: usize = 4;

/// Why the Keep refused a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoSuchCall = 1,
    /// Memory the call names isn't the task's own, mapped for it to read.
    BadAddress = 2,
    TooLong = 3,
    BadArgument = 4,
    /// The handle names no Writ, or one of the wrong kind or rights.
    BadCapability = 5,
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
        _ => None,
    })
}

/// How a watched task is doing, as WATCH returns it: a kind in the high
/// 32 bits and, for an exited task, its code in the low 32.
pub mod status {
    pub const ALIVE: u64 = 0;
    pub const EXITED: u64 = 1;
    pub const FAULTED: u64 = 2;

    /// Pack a kind and code into a status word.
    pub const fn encode(kind: u64, code: u64) -> u64 {
        kind << 32 | (code & 0xffff_ffff)
    }
    /// The kind of a status word (`ALIVE`, `EXITED`, `FAULTED`).
    pub const fn kind(status: u64) -> u64 {
        status >> 32
    }
    /// The exit code in a status word.
    pub const fn code(status: u64) -> u64 {
        status & 0xffff_ffff
    }
}

/// Modes for `check`, the Keep's user-mode test program.
pub mod check {
    /// Check the system calls, capabilities and message passing, then
    /// exit with 0.
    pub const CALLS: u64 = 0;
    /// Crash on purpose, to show the Keep ends a crashed task cleanly and
    /// keeps running.
    pub const CRASH: u64 = 1;
    /// Self-healing: crash on generation 0, then on each restart log a
    /// `.data` marker proving memory was re-initialised, and exit once past
    /// generation 0. The generation rides in the argument above the low
    /// byte (`RESTART | generation << 8`).
    pub const RESTART: u64 = 2;
    /// The ward of the live-update test: wait on an endpoint to be updated.
    /// Its next version is a different program, `ward`.
    pub const WARD: u64 = 3;
    /// Like `CALLS`, but skip the parts that need real devices — the Vault's
    /// disk above all — so the self-check runs on hardware that has none.
    /// Used by the console boot (a GRUB ISO on a plain PC or VM).
    pub const CONSOLE: u64 = 4;
}

/// Roles for `michael`, the supervisor, chosen with the task's start
/// argument.
pub mod michael {
    /// Watch the ward over a Drawbridge session and report how it ends.
    pub const WATCH: u64 = 0;
    /// Heal mode: watch a ward and, when it falls, restart it through a
    /// Restart Writ until it recovers.
    pub const HEAL: u64 = 1;
    /// Guard mode: watch a ward for good, restarting it through a Restart
    /// Writ every time it falls. Its argument is how often it has fallen.
    pub const GUARD: u64 = 2;
}

/// Roles for `gabriel`, the network messenger, chosen with the task's
/// start argument.
pub mod gabriel {
    /// Bring the card up and prove the link locally: ARP the gateway and
    /// a DHCP round-trip over QEMU's user network.
    pub const DHCP: u64 = 0;
    /// Listen on a point-to-point link for another Rook and answer it: the
    /// Drawbridge responder, then echo over Courier.
    pub const SERVER: u64 = 1;
    /// Dial another Rook over a point-to-point link: the Drawbridge
    /// initiator, then a Courier exchange.
    pub const CLIENT: u64 = 2;
}

/// Exit codes of `raphael`, who applies updates.
pub mod raphael {
    /// The update was not sealed by the Round Table, so it was not applied.
    pub const REFUSED: u64 = 2;
}
