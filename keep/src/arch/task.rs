//! Saved task state.
//!
//! A task that isn't running is a `Context`: its registers, saved as a
//! trap frame, or built by `new_kernel`/`new_user` for a task that hasn't
//! started. The frame always lives on the task's kernel stack (the slot
//! it was given); a user task resumes through the trap entry's `iretq`,
//! which drops to ring 3 on the user stack the frame names. A Context
//! can't be copied or made from an address, and resuming one consumes it,
//! so each saved state is resumed at most once and only real frames are.

use super::gdt::{KERNEL_CODE, KERNEL_DATA, USER_CODE, USER_DATA};
use super::idt::TrapFrame;
use super::layout::{TASK_SLOTS, stack_top};
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

/// Interrupts on (bit 9), plus bit 1, which is always set.
const START_FLAGS: u64 = 1 << 9 | 1 << 1;

/// Task stack slots already given to a task. Slot 0 is the idle task's,
/// which runs on the boot stack, so it starts taken.
static TAKEN: AtomicU32 = AtomicU32::new(1);

pub struct Context {
    frame: u64,
}

/// Where a task's first frame goes and what it holds.
struct Start {
    rip: u64,
    cs: u16,
    ss: u16,
    /// The stack the task runs on after the first return.
    rsp: u64,
    arg: u64,
}

/// The bit for stack slot `slot` in `TAKEN`, unless it is the idle task's or
/// out of range.
fn bit(slot: usize) -> Option<u32> {
    (1..TASK_SLOTS).contains(&slot).then(|| 1 << slot)
}

/// Claim stack slot `slot` for a new task, for good. Returns false if it is
/// out of range or already taken.
pub fn claim(slot: usize) -> bool {
    bit(slot).is_some_and(|bit| TAKEN.fetch_or(bit, Ordering::Relaxed) & bit == 0)
}

impl Context {
    /// A new kernel task in stack slot `slot`, which will start running
    /// `entry(arg)` in ring 0 on its own stack. Returns None if `slot` is
    /// out of range or already used.
    pub fn new_kernel(slot: usize, entry: extern "C" fn(u64) -> !, arg: u64) -> Option<Context> {
        if !claim(slot) {
            return None;
        }
        // The task starts as if `entry` had just been called: a zero
        // return address below the top of its stack (returning would jump
        // to the unmapped null page and fault), then the frame below that.
        let rsp = stack_top(slot) - 8;
        let frame = rsp - size_of::<TrapFrame>() as u64;
        // SAFETY: `claim` just took this slot, so nothing runs on its
        // stack, which `memory::build` mapped read-write. The zero slot
        // and the frame are in the stack's top ~184 bytes, 8-aligned.
        unsafe { (rsp as *mut u64).write(0) };
        write_frame(
            frame,
            Start {
                rip: entry as usize as u64,
                cs: KERNEL_CODE,
                ss: KERNEL_DATA,
                rsp,
                arg,
            },
        );
        Some(Context { frame })
    }

    /// The start of a ring-3 task: at `entry`, on `user_stack_top` in its own
    /// address space. Stack slot `slot`, which it claimed before, is where it
    /// traps. It may have run before, but must not be running now: whatever
    /// was on that stack is gone. Returns None if the slot isn't claimed.
    pub fn new_user(slot: usize, entry: u64, user_stack_top: u64, arg: u64) -> Option<Context> {
        if TAKEN.load(Ordering::Relaxed) & bit(slot)? == 0 {
            return None;
        }
        // The frame sits at the very top of the kernel stack, so once the
        // trap entry returns to ring 3 the kernel stack is empty for the
        // next trap. The user stack's own return slot is already zero.
        let frame = stack_top(slot) - size_of::<TrapFrame>() as u64;
        write_frame(
            frame,
            Start {
                rip: entry,
                cs: USER_CODE,
                ss: USER_DATA,
                rsp: user_stack_top - 8,
                arg,
            },
        );
        Some(Context { frame })
    }

    /// The registers the trap entry just saved at `frame`.
    pub(super) fn saved(frame: *mut TrapFrame) -> Context {
        Context {
            frame: frame as u64,
        }
    }

    /// Give the frame back to the trap entry, to restore.
    pub(super) fn resume(self) -> *mut TrapFrame {
        self.frame as *mut TrapFrame
    }

    /// Set the value a task gets back from its call (rax).
    pub(crate) fn set_result(&self, value: u64) {
        // SAFETY: `frame` points at a saved frame on a task's kernel
        // stack, which lives as long as the task.
        unsafe { (*(self.frame as *mut TrapFrame)).rax = value };
    }

    /// Tell a listener who asked (rdx).
    pub(crate) fn set_badge(&self, badge: u64) {
        // SAFETY: as for `set_result`.
        unsafe { (*(self.frame as *mut TrapFrame)).rdx = badge };
    }
}

/// A system call as the trap entry saw it: its number and arguments, read
/// from the registers the user task left in its saved frame, and a way to
/// set the value it gets back.
pub struct SyscallFrame {
    frame: *mut TrapFrame,
}

impl SyscallFrame {
    pub(super) fn new(frame: *mut TrapFrame) -> SyscallFrame {
        SyscallFrame { frame }
    }

    /// The call number (rax).
    pub fn number(&self) -> u64 {
        // SAFETY: the trap entry passed a frame on the current kernel
        // stack, which stays in place until this syscall returns a frame.
        unsafe { (*self.frame).rax }
    }

    /// The six arguments (rdi, rsi, rdx, r10, r8, r9).
    pub fn args(&self) -> [u64; 6] {
        // SAFETY: as for `number`.
        unsafe {
            [
                (*self.frame).rdi,
                (*self.frame).rsi,
                (*self.frame).rdx,
                (*self.frame).r10,
                (*self.frame).r8,
                (*self.frame).r9,
            ]
        }
    }

    /// Set the value the task gets back (rax).
    pub fn set_result(&self, value: u64) {
        // SAFETY: as for `number`; sets rax in the saved frame.
        unsafe { (*self.frame).rax = value };
    }

    /// The saved registers, to resume this task if it keeps running.
    pub fn context(self) -> Context {
        Context::saved(self.frame)
    }
}

/// Write a task's first frame at `frame` on its kernel stack.
fn write_frame(frame: u64, start: Start) {
    let regs = TrapFrame {
        rdi: start.arg,
        rip: start.rip,
        cs: u64::from(start.cs),
        rflags: START_FLAGS,
        rsp: start.rsp,
        ss: u64::from(start.ss),
        ..TrapFrame::ZERO
    };
    // SAFETY: the callers pass a `frame` in the top bytes of a claimed stack
    // slot whose task isn't running, so nothing else is on it. It is mapped
    // read-write, and 8-aligned.
    unsafe { (frame as *mut TrapFrame).write(regs) };
}
