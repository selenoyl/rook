//! The low-level part of the user programs: the program entry point, the
//! instruction that calls the Keep, and two small helpers for the test
//! program. Every unsafe block is listed in UNSAFE.md.

use core::arch::asm;

/// Define `_start`, where the Keep starts the program, to run `$main`, a
/// `fn(u64) -> !`.
#[macro_export]
macro_rules! program {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn _start(arg: u64) -> ! {
            $main(arg)
        }
    };
}

/// Call the Keep. Returns the result, and the second value that `LISTEN`
/// gives back.
pub fn call(number: u64, args: [u64; 6]) -> (u64, u64) {
    let (result, second);
    // SAFETY: `int 0x80` enters the Keep, which reads the call from these
    // registers, puts the result in rax (and, for LISTEN, the badge in rdx)
    // and comes back here with every other register as it was. It runs on
    // the Keep's own stack, so this stack is untouched. Not `nomem`: the
    // Keep reads and writes the memory the call names.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") number => result,
            in("rdi") args[0],
            in("rsi") args[1],
            inlateout("rdx") args[2] => second,
            in("r10") args[3],
            in("r8") args[4],
            in("r9") args[5],
            options(nostack),
        );
    }
    (result, second)
}

/// The privilege level this code runs at: 3 for user mode.
pub fn privilege_level() -> u16 {
    let cs: u16;
    // SAFETY: reading CS has no side effects.
    unsafe { asm!("mov {:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags)) };
    cs & 3
}

/// Crash: run an undefined instruction.
pub fn crash() -> ! {
    // SAFETY: `ud2` always raises an invalid-opcode fault, and the Keep
    // ends a task that faults. It never returns.
    unsafe { asm!("ud2", options(nomem, nostack, noreturn)) }
}
