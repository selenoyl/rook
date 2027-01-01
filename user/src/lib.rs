//! What every Rook user program shares: its entry point, the system
//! calls, and what to do on a panic.
//!
//! The Keep starts a program in ring 3 at `_start(arg)`, with a stack of
//! its own and `arg` from whoever started it. A program names its main
//! function with `program!(main)`.

#![no_std]

// The only module allowed to use `unsafe`; see UNSAFE.md.
#[allow(unsafe_code)]
pub mod sys;

pub mod allies;
pub mod angels;
pub mod ata;
pub mod console;
pub mod files;
pub mod ne2000;
pub mod porter;
pub mod ps2;
pub mod round_table;
pub mod tulip;

pub use abi;
use abi::call;
pub use abi::{Error, FOREVER, TICKS_PER_SECOND};
use core::fmt::{self, Write};

/// A call the Keep refused, with the error it gave, if it gave a known
/// one.
pub type Refused = Option<Error>;

/// Make a call of up to six arguments.
pub fn call<const N: usize>(number: u64, args: [u64; N]) -> Result<u64, Refused> {
    let mut all = [0; 6];
    for (slot, arg) in all.iter_mut().zip(args) {
        *slot = arg;
    }
    abi::result(sys::call(number, all).0)
}

/// Write `message` to the boot log, under this task's name.
pub fn log(message: &str) -> Result<(), Refused> {
    log_raw(message.as_ptr() as u64, message.len() as u64)
}

/// A fixed buffer to format one log line into, no longer than the Keep
/// takes.
struct Line {
    bytes: [u8; abi::MAX_LOG as usize],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &byte in s.as_bytes() {
            if self.len < self.bytes.len() {
                self.bytes[self.len] = byte;
                self.len += 1;
            }
        }
        Ok(())
    }
}

/// Log a formatted line. Used through the `logln!` macro.
pub fn logf(args: fmt::Arguments) -> Result<(), Refused> {
    let mut line = Line {
        bytes: [0; abi::MAX_LOG as usize],
        len: 0,
    };
    let _ = line.write_fmt(args);
    log_raw(line.bytes.as_ptr() as u64, line.len as u64)
}

/// Log a formatted line, like `kprintln!` but from a user program.
#[macro_export]
macro_rules! logln {
    ($($arg:tt)*) => {{ let _ = $crate::logf(format_args!($($arg)*)); }};
}

/// LOG with any address and length, valid or not.
pub fn log_raw(address: u64, length: u64) -> Result<(), Refused> {
    call(call::LOG, [address, length]).map(drop)
}

/// Let other tasks run.
pub fn yield_now() -> Result<(), Refused> {
    call(call::YIELD, []).map(drop)
}

/// Sleep for `ticks` timer ticks.
pub fn sleep(ticks: u64) -> Result<(), Refused> {
    call(call::SLEEP, [ticks]).map(drop)
}

/// Timer ticks since the scheduler started.
pub fn now() -> u64 {
    call(call::NOW, []).unwrap_or(0)
}

/// End this task.
pub fn exit(code: u64) -> ! {
    // The Keep never returns from EXIT; if it somehow did, keep asking.
    loop {
        let _ = call(call::EXIT, [code]);
    }
}

/// Put `question` to whoever listens at the endpoint an Ask Writ at `handle`
/// names, and wait for the answer, for `patience` ticks in all. It goes into
/// `room`; returns its length.
pub fn ask(handle: u64, question: &[u8], room: &mut [u8], patience: u64) -> Result<usize, Refused> {
    let (ask, len) = (question.as_ptr() as u64, question.len() as u64);
    let (answer, size) = (room.as_mut_ptr() as u64, room.len() as u64);
    call(call::ASK, [handle, ask, len, answer, size, patience]).map(|length| length as usize)
}

/// Wait for a question at the endpoint a Listen Writ at `handle` names, for
/// `patience` ticks at most. It goes into `room`; returns who asks, by their
/// badge, and the question's length. `answer` it before listening again:
/// its asker is waiting.
pub fn listen(handle: u64, room: &mut [u8], patience: u64) -> Result<(u64, usize), Refused> {
    let (address, size) = (room.as_mut_ptr() as u64, room.len() as u64);
    let (result, badge) = sys::call(call::LISTEN, [handle, address, size, patience, 0, 0]);
    abi::result(result).map(|length| (badge, length as usize))
}

/// Answer the question heard last. Refused with `Gone` if its asker has
/// given up, and with `TooLong` if it has no room for so long an answer: then
/// it is still waiting, for a shorter one.
pub fn answer(message: &[u8]) -> Result<(), Refused> {
    let (address, length) = (message.as_ptr() as u64, message.len() as u64);
    call(call::ANSWER, [address, length]).map(drop)
}

/// How the task that a Restart or Update Writ at `handle` names is doing.
/// Decode the result with `abi::status`.
pub fn watch(handle: u64) -> Result<u64, Refused> {
    call(call::WATCH, [handle])
}

/// Say that this program is up and working, whoever is watching.
pub fn check_in() -> Result<(), Refused> {
    call(call::CHECK_IN, [abi::RELEASE.0]).map(drop)
}

/// Start the task that a Restart or Update Writ at `handle` names, with its
/// memory as new, and tell it that it has fallen `falls` times. Refused while
/// it is alive.
pub fn restart(handle: u64, falls: u64) -> Result<(), Refused> {
    call(call::RESTART, [handle, falls]).map(drop)
}

/// Have the task that an Update Writ at `handle` names run the image on its
/// other side, and give it `news` of that (see `abi::arg`). Once more takes
/// it back. Whoever calls this has checked that image's Great Seal.
pub fn update(handle: u64, news: u64) -> Result<(), Refused> {
    call(call::UPDATE, [handle, news]).map(drop)
}

/// Put `part` of an image, at most `abi::MAX_PART` bytes, on the other side
/// of the task that an Update Writ at `handle` names. The parts come in
/// order, and the one at offset 0 starts over.
pub fn stage(handle: u64, offset: u64, part: &[u8]) -> Result<(), Refused> {
    let (address, length) = (part.as_ptr() as u64, part.len() as u64);
    call(call::STAGE, [handle, offset, address, length]).map(drop)
}

/// The hash of the image on the other side of the task that an Update Writ at
/// `handle` names, as the Keep has it.
pub fn measure(handle: u64) -> Result<[u8; abi::HASH_LEN], Refused> {
    let mut hash = [0u8; abi::HASH_LEN];
    call(call::MEASURE, [handle, hash.as_mut_ptr() as u64])?;
    Ok(hash)
}

/// Read from the file that a File Writ at `handle` names, from byte `offset`
/// on, as far as it goes or `room` does. Returns how many bytes that was.
pub fn read(handle: u64, offset: u64, room: &mut [u8]) -> Result<usize, Refused> {
    let mut done = 0;
    for part in room.chunks_mut(abi::MAX_PART as usize) {
        let (address, length) = (part.as_mut_ptr() as u64, part.len() as u64);
        let got = call(call::READ, [handle, offset + done as u64, address, length])? as usize;
        done += got;
        if got < part.len() {
            break;
        }
    }
    Ok(done)
}

/// Read one byte from a device register through an I/O Writ.
pub fn io_in(handle: u64, port: u16) -> Result<u8, Refused> {
    call(call::IO_IN, [handle, u64::from(port)]).map(|v| v as u8)
}

/// Write one byte to a device register through an I/O Writ.
pub fn io_out(handle: u64, port: u16, value: u8) -> Result<(), Refused> {
    call(call::IO_OUT, [handle, u64::from(port), u64::from(value)]).map(drop)
}

/// Read `buf.len()/2` 16-bit words from a device data port into `buf`
/// through an I/O Writ. `buf` must have an even length, at most
/// `2 * abi::MAX_IO_WORDS` bytes.
pub fn io_read(handle: u64, port: u16, buf: &mut [u8]) -> Result<(), Refused> {
    let (address, words) = (buf.as_mut_ptr() as u64, (buf.len() / 2) as u64);
    call(call::IO_READ, [handle, u64::from(port), address, words]).map(drop)
}

/// Write `buf.len()/2` 16-bit words from `buf` out to a device data port
/// through an I/O Writ.
pub fn io_write(handle: u64, port: u16, buf: &[u8]) -> Result<(), Refused> {
    let (address, words) = (buf.as_ptr() as u64, (buf.len() / 2) as u64);
    call(call::IO_WRITE, [handle, u64::from(port), address, words]).map(drop)
}

/// Have the network card that a Card Writ at `handle` names start over, and
/// be silent.
pub fn card_reset(handle: u64) -> Result<(), Refused> {
    call(call::CARD_RESET, [handle]).map(drop)
}

/// Read one of its registers, of those in `abi::card`.
pub fn card_get(handle: u64, register: u64) -> Result<u32, Refused> {
    call(call::CARD_GET, [handle, register]).map(|value| value as u32)
}

/// Write to one of them.
pub fn card_set(handle: u64, register: u64, value: u32) -> Result<(), Refused> {
    call(call::CARD_SET, [handle, register, value.into()]).map(drop)
}

/// Have it send a frame, or listen by this filter. False if it still has too
/// many to send.
pub fn card_send(handle: u64, frame: &[u8], is_filter: bool) -> Result<bool, Refused> {
    let (address, length) = (frame.as_ptr() as u64, frame.len() as u64);
    call(call::CARD_SEND, [handle, address, length, is_filter.into()]).map(|taken| taken != 0)
}

/// Take the next frame that came in, as much of it as there is room for.
/// Returns its length, or a few bytes more; 0 if none came in.
pub fn card_receive(handle: u64, room: &mut [u8]) -> Result<usize, Refused> {
    let (address, size) = (room.as_mut_ptr() as u64, room.len() as u64);
    call(call::CARD_RECEIVE, [handle, address, size]).map(|length| length as usize)
}

/// Fill `buf` with cryptographically-random bytes from the Keep. No Writ
/// is needed.
pub fn random(buf: &mut [u8]) -> Result<(), Refused> {
    for chunk in buf.chunks_mut(abi::MAX_RANDOM as usize) {
        let (address, length) = (chunk.as_mut_ptr() as u64, chunk.len() as u64);
        call(call::RANDOM, [address, length])?;
    }
    Ok(())
}

/// Do something that has to do with a secret, and then overwrite the part of
/// the stack that it used. What was in memory for a moment only is easily left
/// behind there.
pub fn without_a_trace<R>(errand: impl FnOnce() -> R) -> R {
    let result = apart(errand);
    scrub();
    result
}

/// The errand gets a part of the stack for itself, as whatever the compiler
/// makes of it stays below the caller's own part.
#[inline(never)]
fn apart<R>(errand: impl FnOnce() -> R) -> R {
    errand()
}

/// Overwrite the unused part of the stack, as far as an errand can have got:
/// tools/stack.py checks that this is enough.
#[inline(never)]
fn scrub() {
    crypto::wipe(&mut [0u64; 256 * 1024 / 8]);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let _ = log("panicked");
    exit(101)
}
