//! System calls: the narrow set of things a user task may ask the Keep
//! to do. The task enters through `int 0x80`; the trap entry hands the
//! saved registers here as a `SyscallFrame`.
//!
//! Everything a task passes is checked before it is trusted. A buffer the
//! task names is confirmed to lie in the task's own memory before the
//! Keep reads it, so a task can't aim a call at the Keep's memory or
//! another task's. Anything the Keep refuses comes back as a small
//! negative error, never a fault.

#![forbid(unsafe_code)]

use crate::arch;
use crate::arch::cpu;
use crate::arch::paging::AddressSpace;
use crate::arch::task::{Context, SyscallFrame};
use crate::arch::tulip;
use crate::garrison;
use crate::sched::{self, Span};
use abi::card::MAX_FRAME;
use abi::{
    Error, HASH_LEN, MAX_IO_WORDS, MAX_LOG, MAX_MESSAGE, MAX_PART, MAX_PRINT, MAX_RANDOM,
    MAX_SLEEP, call,
};

/// Handle one system call and return the task to run next: the caller
/// again for a call that just returns a value, or another task for one
/// that sleeps, yields or exits.
pub fn handle(frame: SyscallFrame) -> Context {
    let args = frame.args();
    match frame.number() {
        call::LOG => {
            frame.set_result(log(args[0], args[1]));
            frame.context()
        }
        call::NOW => {
            frame.set_result(sched::now());
            frame.context()
        }
        call::YIELD => {
            frame.set_result(0);
            sched::switch(frame.context())
        }
        call::SLEEP => match checked_sleep(args[0]) {
            Ok(ticks) => {
                frame.set_result(0);
                sched::sleep_current(ticks, frame.context())
            }
            Err(e) => {
                frame.set_result(e.to_raw());
                frame.context()
            }
        },
        call::EXIT => sched::exit_current(args[0], frame.context()),
        call::ASK => {
            let [handle, question, length, room, size, patience] = args;
            match (message(question, length), message_room(room, size)) {
                (Ok(question), Ok(room)) => {
                    sched::ask(handle, question, room, patience, frame.context())
                }
                (Err(e), _) | (_, Err(e)) => {
                    frame.set_result(e.to_raw());
                    frame.context()
                }
            }
        }
        call::LISTEN => match message_room(args[1], args[2]) {
            Ok(room) => sched::listen(args[0], room, args[3], frame.context()),
            Err(e) => {
                frame.set_result(e.to_raw());
                frame.context()
            }
        },
        call::ANSWER => {
            frame.set_result(match message(args[0], args[1]) {
                Ok(message) => sched::answer(message),
                Err(e) => e.to_raw(),
            });
            frame.context()
        }
        call::WATCH => {
            frame.set_result(watch(args[0]));
            frame.context()
        }
        call::IO_IN => {
            frame.set_result(io_in(args[0], args[1]));
            frame.context()
        }
        call::IO_OUT => {
            frame.set_result(io_out(args[0], args[1], args[2]));
            frame.context()
        }
        call::IO_READ => {
            frame.set_result(io_read(args[0], args[1], args[2], args[3]));
            frame.context()
        }
        call::IO_WRITE => {
            frame.set_result(io_write(args[0], args[1], args[2], args[3]));
            frame.context()
        }
        call::RANDOM => {
            frame.set_result(random(args[0], args[1]));
            frame.context()
        }
        call::RESTART => {
            frame.set_result(restart(args[0], args[1]));
            frame.context()
        }
        call::UPDATE => {
            frame.set_result(update(args[0], args[1]));
            frame.context()
        }
        call::PRINT => {
            frame.set_result(print(args[0], args[1], args[2]));
            frame.context()
        }
        call::READ => {
            frame.set_result(read(args[0], args[1], args[2], args[3]));
            frame.context()
        }
        call::MEASURE => {
            frame.set_result(measure(args[0], args[1]));
            frame.context()
        }
        call::STAGE => {
            frame.set_result(stage(args[0], args[1], args[2], args[3]));
            frame.context()
        }
        call::CHECK_IN => {
            frame.set_result(check_in(args[0]));
            frame.context()
        }
        number @ call::CARD_RESET..=call::CARD_RECEIVE => {
            frame.set_result(card(number, args));
            frame.context()
        }
        _ => {
            frame.set_result(Error::NoSuchCall.to_raw());
            frame.context()
        }
    }
}

/// LOG: write the task's message to the boot log, under its name, with
/// anything but printable ASCII replaced by a dot.
fn log(address: u64, length: u64) -> u64 {
    if length == 0 {
        return 0;
    }
    if length > MAX_LOG {
        return Error::TooLong.to_raw();
    }
    // The buffer is in the task's own space, which is the one now loaded.
    if !AddressSpace::current().user_range_ok(address, length) {
        return Error::BadAddress.to_raw();
    }
    let mut buffer = [0u8; MAX_LOG as usize];
    let message = &mut buffer[..length as usize];
    cpu::copy_from_user(message, address);
    for byte in message.iter_mut() {
        if !(0x20..=0x7e).contains(byte) {
            *byte = b'.';
        }
    }
    let text = core::str::from_utf8(message).unwrap_or("");
    let name = sched::running_task().map_or("task", |(_, name)| name);
    kprintln!("[{name}] {text}");
    0
}

/// The message a task names, if it isn't too long and is the task's own
/// memory.
fn message(address: u64, length: u64) -> Result<Span, Error> {
    if length > MAX_MESSAGE {
        return Err(Error::TooLong);
    }
    if !AddressSpace::current().user_range_ok(address, length) {
        return Err(Error::BadAddress);
    }
    Ok(Span { address, length })
}

/// The room a task has for a message: its own memory, and writable. It may
/// have more than a message can fill.
fn message_room(address: u64, size: u64) -> Result<Span, Error> {
    let length = size.min(MAX_MESSAGE);
    if !AddressSpace::current().user_range_writable(address, length) {
        return Err(Error::BadAddress);
    }
    Ok(Span { address, length })
}

/// PRINT: write the task's text on the screen at the cursor, if it holds a
/// Console Writ. What the screen says is what a person trusts, so no other
/// task may write there.
fn print(handle: u64, address: u64, length: u64) -> u64 {
    let Some((task, _)) = sched::running_task().filter(|_| sched::console_allows(handle)) else {
        return Error::BadCapability.to_raw();
    };
    if length > MAX_PRINT {
        return Error::TooLong.to_raw();
    }
    if !AddressSpace::current().user_range_ok(address, length) {
        return Error::BadAddress.to_raw();
    }
    let mut buffer = [0u8; MAX_PRINT as usize];
    let bytes = &mut buffer[..length as usize];
    cpu::copy_from_user(bytes, address);
    let (cols, rows) = crate::screen::console_write(task, bytes);
    // It may have been a password, as some want to see what they type.
    crypto::wipe(bytes);
    (cols as u64) << 32 | rows as u64
}

fn checked_sleep(ticks: u64) -> Result<u64, Error> {
    if ticks > MAX_SLEEP {
        Err(Error::BadArgument)
    } else {
        Ok(ticks)
    }
}

/// A port argument as a `u16`, or `BadArgument` if it doesn't fit.
fn port_of(arg: u64) -> Result<u16, Error> {
    u16::try_from(arg).map_err(|_| Error::BadArgument)
}

/// IO_IN: read one byte from a device register, if the task's I/O Writ
/// covers the port.
fn io_in(handle: u64, port: u64) -> u64 {
    let port = match port_of(port) {
        Ok(p) => p,
        Err(e) => return e.to_raw(),
    };
    if !sched::io_allows(handle, port) {
        return Error::BadCapability.to_raw();
    }
    u64::from(arch::reg_in8(port))
}

/// IO_OUT: write one byte to a device register, if the task's I/O Writ
/// covers the port.
fn io_out(handle: u64, port: u64, value: u64) -> u64 {
    let port = match port_of(port) {
        Ok(p) => p,
        Err(e) => return e.to_raw(),
    };
    let Ok(byte) = u8::try_from(value) else {
        return Error::BadArgument.to_raw();
    };
    if !sched::io_allows(handle, port) {
        return Error::BadCapability.to_raw();
    }
    arch::reg_out8(port, byte);
    0
}

/// IO_READ: move `words` 16-bit words from a device data port into the
/// task's buffer. The Keep reads into its own buffer, then copies out, so
/// the device never writes user memory directly.
fn io_read(handle: u64, port: u64, address: u64, words: u64) -> u64 {
    let port = match port_of(port) {
        Ok(p) => p,
        Err(e) => return e.to_raw(),
    };
    if words == 0 || words > MAX_IO_WORDS {
        return Error::BadArgument.to_raw();
    }
    if !sched::io_allows(handle, port) {
        return Error::BadCapability.to_raw();
    }
    let len = words as usize * 2;
    if !AddressSpace::current().user_range_writable(address, len as u64) {
        return Error::BadAddress.to_raw();
    }
    let mut buffer = [0u8; MAX_IO_WORDS as usize * 2];
    let slice = &mut buffer[..len];
    arch::drain_port(port, slice);
    cpu::copy_to_user(address, slice);
    0
}

/// IO_WRITE: move `words` 16-bit words from the task's buffer out to a
/// device data port. The Keep copies into its own buffer first.
fn io_write(handle: u64, port: u64, address: u64, words: u64) -> u64 {
    let port = match port_of(port) {
        Ok(p) => p,
        Err(e) => return e.to_raw(),
    };
    if words == 0 || words > MAX_IO_WORDS {
        return Error::BadArgument.to_raw();
    }
    if !sched::io_allows(handle, port) {
        return Error::BadCapability.to_raw();
    }
    let len = words as usize * 2;
    if !AddressSpace::current().user_range_ok(address, len as u64) {
        return Error::BadAddress.to_raw();
    }
    let mut buffer = [0u8; MAX_IO_WORDS as usize * 2];
    let slice = &mut buffer[..len];
    cpu::copy_from_user(slice, address);
    arch::fill_port(port, slice);
    0
}

/// RANDOM: fill a user buffer with cryptographically-random bytes. No Writ
/// is needed; randomness is safe for any task to ask for.
fn random(address: u64, length: u64) -> u64 {
    if length == 0 {
        return 0;
    }
    if length > MAX_RANDOM {
        return Error::TooLong.to_raw();
    }
    if !AddressSpace::current().user_range_writable(address, length) {
        return Error::BadAddress.to_raw();
    }
    let mut buffer = [0u8; MAX_RANDOM as usize];
    let slice = &mut buffer[..length as usize];
    if !crate::random::fill(slice) {
        return Error::NoRandom.to_raw();
    }
    cpu::copy_to_user(address, slice);
    crypto::wipe(&mut buffer);
    0
}

/// What a call that either worked or didn't returns.
fn done(worked: bool) -> u64 {
    if worked {
        0
    } else {
        Error::BadArgument.to_raw()
    }
}

/// WATCH: how the task that a Restart or Update Writ at `handle` names is
/// doing.
fn watch(handle: u64) -> u64 {
    match sched::watched(handle) {
        Some(slot) => sched::status(slot),
        None => Error::BadCapability.to_raw(),
    }
}

/// CHECK_IN: the task is up, and says which release it is. No Writ is
/// needed, as it speaks only for itself.
fn check_in(release: u64) -> u64 {
    // It has to fit in a status.
    let fits = (1..=u64::from(u32::MAX)).contains(&release);
    if fits {
        sched::check_in(release);
    }
    done(fits)
}

/// RESTART: start the task that a Restart or Update Writ at `handle` names,
/// and tell it how often it has fallen. Refused while it is alive: a running
/// task isn't reset with this.
fn restart(handle: u64, falls: u64) -> u64 {
    match sched::watched(handle) {
        Some(slot) => done(garrison::start(slot, falls)),
        None => Error::BadCapability.to_raw(),
    }
}

/// UPDATE: have the task that an Update Writ at `handle` names run the image
/// on its other side. A task can't do that to itself.
fn update(handle: u64, news: u64) -> u64 {
    match sched::updated(handle) {
        Some(slot) => done(garrison::swap(slot, news)),
        None => Error::BadCapability.to_raw(),
    }
}

/// STAGE: put part of an image on the other side of the task that an Update
/// Writ at `handle` names.
fn stage(handle: u64, offset: u64, address: u64, length: u64) -> u64 {
    let Some(slot) = sched::updated(handle) else {
        return Error::BadCapability.to_raw();
    };
    if length > MAX_PART {
        return Error::TooLong.to_raw();
    }
    if !AddressSpace::current().user_range_ok(address, length) {
        return Error::BadAddress.to_raw();
    }
    let staged = garrison::stage(slot, offset, length as usize, |part| {
        cpu::copy_from_user(part, address);
    });
    staged.map_or_else(Error::to_raw, |()| 0)
}

/// MEASURE: the hash of the image on the other side of the task that an
/// Update Writ at `handle` names. The Keep takes it from the bytes it would
/// load, so a seal checked against it is a seal on the code that will run.
fn measure(handle: u64, address: u64) -> u64 {
    let Some(slot) = sched::updated(handle) else {
        return Error::BadCapability.to_raw();
    };
    if !AddressSpace::current().user_range_writable(address, HASH_LEN as u64) {
        return Error::BadAddress.to_raw();
    }
    let Some(hash) = garrison::measure(slot) else {
        return Error::BadArgument.to_raw();
    };
    cpu::copy_to_user(address, &hash);
    0
}

/// READ: copy part of the file that a File Writ at `handle` names. Returns
/// how many bytes were copied.
fn read(handle: u64, offset: u64, address: u64, length: u64) -> u64 {
    let Some(file) = sched::file(handle) else {
        return Error::BadCapability.to_raw();
    };
    if length > MAX_PART {
        return Error::TooLong.to_raw();
    }
    let rest = usize::try_from(offset)
        .ok()
        .and_then(|offset| file.get(offset..))
        .unwrap_or(&[]);
    let part = &rest[..rest.len().min(length as usize)];
    if !AddressSpace::current().user_range_writable(address, part.len() as u64) {
        return Error::BadAddress.to_raw();
    }
    cpu::copy_to_user(address, part);
    part.len() as u64
}

/// CARD_RESET to CARD_RECEIVE: drive the network card, with a Card Writ at
/// the handle that comes first.
fn card(number: u64, [handle, second, third, fourth, ..]: [u64; 6]) -> u64 {
    if !sched::card_allows(handle) {
        return Error::BadCapability.to_raw();
    }
    match number {
        call::CARD_RESET => done(tulip::reset()),
        call::CARD_GET => tulip::get(second).map_or(Error::BadArgument.to_raw(), u64::from),
        call::CARD_SET => done(u32::try_from(third).is_ok_and(|value| tulip::set(second, value))),
        call::CARD_SEND => card_send(second, third, fourth != 0),
        _ => card_receive(second, third),
    }
}

fn card_send(address: u64, length: u64, is_filter: bool) -> u64 {
    let mut buffer = [0u8; MAX_FRAME];
    if length > MAX_FRAME as u64 {
        return Error::TooLong.to_raw();
    }
    if !AddressSpace::current().user_range_ok(address, length) {
        return Error::BadAddress.to_raw();
    }
    let frame = &mut buffer[..length as usize];
    cpu::copy_from_user(frame, address);
    tulip::send(frame, is_filter).into()
}

fn card_receive(address: u64, size: u64) -> u64 {
    let size = size.min(MAX_FRAME as u64);
    if !AddressSpace::current().user_range_writable(address, size) {
        return Error::BadAddress.to_raw();
    }
    let mut buffer = [0u8; MAX_FRAME];
    let length = tulip::receive(&mut buffer[..size as usize]);
    cpu::copy_to_user(address, &buffer[..length]);
    length as u64
}
