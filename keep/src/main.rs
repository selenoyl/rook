//! The Keep: Rook's microkernel.
//!
//! Boot: `arch::boot` brings the CPU into 64-bit mode in the higher half
//! and calls `keep_main`, which moves the legacy interrupt controllers
//! out of the way, installs the GDT and IDT, checks that traps come back,
//! replaces the boot page tables with the Keep's own, gives the user
//! programs their posts, raises the walls between ring 0 and ring 3, and
//! starts the timer. Then the boot thread becomes the idle task and the
//! scheduler runs everything else, in ring 3. What that is depends on the
//! command line (see `muster`).

#![no_std]
#![no_main]

#[macro_use]
mod log;

// The only module allowed to use `unsafe`; see UNSAFE.md.
#[allow(unsafe_code)]
mod arch;

mod banner;
mod bootinfo;
mod frames;
mod garrison;
mod memory;
mod muster;
mod programs;
mod random;
mod sched;
mod screen;
mod syscall;
mod trap;
mod user;

use bootinfo::BootInfo;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use frames::{Frames, Range};
use muster::{Watch, muster};
use sched::Outcome;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Memory below 1 MiB belongs to the BIOS and devices.
const LOW_MEMORY: u64 = 1 << 20;
/// The boot identity map reaches this far, so boot allocations stay
/// below it.
const BOOT_MAP_LIMIT: u64 = 1 << 30;

/// The scheduler's tick.
use abi::TICKS_PER_SECOND;
const TICK_MS: u32 = 1000 / TICKS_PER_SECOND as u32;

/// Set by `selftest` on the kernel command line: report the result to
/// QEMU and exit instead of idling.
static SELFTEST: AtomicBool = AtomicBool::new(false);

/// Set if every check the Keep makes of itself before starting user mode
/// passed.
static BOOT_OK: AtomicBool = AtomicBool::new(false);

/// A `ret` instruction in writable data, for the no-execute test.
static NX_PROBE: AtomicU8 = AtomicU8::new(0xC3);

/// Called by `arch::boot` once the CPU is in 64-bit mode, with the serial
/// log working and the boot loader's information copied out.
pub fn keep_main(multiboot: bool, boot: BootInfo) -> ! {
    kprintln!("[keep] Rook Keep v{VERSION} starting");
    if !multiboot {
        kprintln!("[keep] boot: not started by a Multiboot loader; stopping");
        fail_closed();
    }
    SELFTEST.store(boot.has_word("selftest"), Ordering::Relaxed);
    kprintln!("[keep] boot: command line \"{}\"", boot.cmdline());
    log_memory_map(&boot);

    let long_mode = arch::cpu::long_mode_active();
    let nx = arch::cpu::nx_enabled();
    kprintln!(
        "[keep] cpu: long mode {}, no-execute {}",
        on_off(long_mode),
        on_off(nx)
    );

    arch::pic::disable();
    arch::gdt::init();
    kprintln!("[keep] gdt: ring-0 and ring-3 segments, TSS and double-fault stack ready");
    arch::idt::init();
    kprintln!("[keep] idt: 32 exception gates, plus timer, yield, syscall and spurious");

    let check_ok = self_check();
    kprintln!(
        "[keep] self-check: {}",
        if check_ok { "passed" } else { "FAILED" }
    );

    let apic = match arch::apic::phys_base() {
        Ok(base) => base,
        Err(e) => {
            kprintln!("[keep] timer: {e}; stopping");
            fail_closed();
        }
    };
    // The loader's graphics mode, or QEMU's own, unless told `text`.
    let (graphics, source) = if boot.has_word("text") {
        (None, "VGA text, as asked")
    } else if let Some(mode) = boot.framebuffer() {
        (Some(mode), "graphics, from the boot loader")
    } else if let Some(mode) = arch::display::qemu_adapter() {
        (Some(mode), "graphics, on QEMU's adapter")
    } else {
        (None, "VGA text, as there is no graphics mode")
    };
    kprintln!("[keep] screen: {source}");
    if graphics.is_none() && boot.framebuffer_given() && !boot.has_word("text") {
        // Perhaps just a description of text mode, perhaps one of a mode the
        // Keep can't draw in, and then the screen stays dark.
        kprintln!("[keep] screen: the loader described a screen the Keep can't use for graphics");
    }
    let (mut frames, guards) = setup_memory(&boot, apic, graphics.as_ref());
    let watch = muster(&boot, &mut frames);
    frames.seal();
    kprintln!(
        "[keep] memory: {} KiB set aside at boot, {} MiB free; allocator sealed",
        frames.used_bytes() >> 10,
        frames.free_bytes() >> 20
    );
    screen::init(graphics);
    let for_shell = matches!(watch, Watch::Shell);
    if for_shell {
        banner::draw_loading();
    }
    let tick_counts = setup_timer();

    let walls = arch::cpu::harden();
    kprintln!(
        "[keep] walls: no-user-execute {}, no-user-access {}, hide-tables {}; floating-point off",
        on_off(walls.no_user_execute),
        on_off(walls.no_user_access),
        on_off(walls.hide_tables)
    );
    let walls_ok = walls.no_user_execute && walls.no_user_access && walls.hide_tables;
    BOOT_OK.store(
        check_ok && long_mode && nx && walls_ok && frames.free_bytes() > 0,
        Ordering::Relaxed,
    );

    match random::seed() {
        Some(source) => kprintln!("[keep] entropy: CSPRNG seeded from the CPU ({source})"),
        None => kprintln!("[keep] entropy: no hardware RNG; CSPRNG seeded weakly from the clock"),
    }

    if !for_shell {
        banner::draw(&banner::Summary {
            usable_mib: boot.usable_bytes() >> 20,
            free_mib: frames.free_bytes() >> 20,
            stack_guards: guards,
            ticks_per_second: TICKS_PER_SECOND,
            walls: walls_ok,
            nx,
            check_ok,
        });
    }

    // The kernel-wall attacks run in ring 0 and never reach user mode.
    if let Some(name @ ("null" | "wx" | "nx" | "stray" | "stack")) = boot.value("test") {
        attack(name);
    }

    arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
    kprintln!(
        "[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second; the boot thread is now the idle task"
    );

    match watch {
        Watch::Peace => sched::become_idle(),
        Watch::Shell => {
            kprintln!("[keep] console: the keyboard and screen are the shell's");
            banner::keep_loading();
            sched::become_idle()
        }
        Watch::Checks { check, gabriel } => {
            let passed = outcome_of(check) == Outcome::Exited(0);
            kprintln!(
                "[keep] user: the ring-3 test program {}",
                if passed {
                    "ran its checks, and all of them passed"
                } else {
                    "FAILED"
                }
            );
            // Gabriel drives the network card meanwhile.
            report(check_ok, passed, gabriel.is_none_or(wait_for_gabriel))
        }
        Watch::Crash { check, michael } => {
            let passed = outcome_of(check) == Outcome::Faulted && sched::is_alive(michael);
            kprintln!(
                "[keep] user: the ring-3 test program {}",
                if passed {
                    "crashed; the Keep ended it, and Michael is still on watch"
                } else {
                    "should have crashed, and only itself"
                }
            );
            report(check_ok, passed, true)
        }
        Watch::Healing(angel) => {
            while outcome_of(angel) != Outcome::Exited(0) {
                arch::cpu::wait_for_interrupt();
            }
            kprintln!(
                "[keep] supervise: Michael healed the fallen angel; Rook stands watch over itself"
            );
            arch::qemu::exit(arch::qemu::EXIT_SUCCESS);
        }
        Watch::Network(gabriel) => arch::qemu::exit(if wait_for_gabriel(gabriel) {
            arch::qemu::EXIT_SUCCESS
        } else {
            arch::qemu::EXIT_FAILURE
        }),
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "OFF" }
}

/// Wait for the task in `slot` to end, and return how it did.
fn outcome_of(slot: usize) -> Outcome {
    loop {
        if let Some(outcome) = sched::outcome(slot) {
            return outcome;
        }
        arch::cpu::wait_for_interrupt();
    }
}

/// Say whether ring 3 works, on the screen too, and in self-test mode end
/// the run. Stop if anything failed.
fn report(check_ok: bool, ring3: bool, network: bool) -> ! {
    kprintln!(
        "[keep] user: ring 3 {}",
        if ring3 { "works" } else { "FAILED" }
    );
    banner::draw_checks(check_ok, Some(ring3));
    let passed = ring3 && network;
    if SELFTEST.load(Ordering::Relaxed) {
        let selftest = BOOT_OK.load(Ordering::Relaxed) && passed;
        kprintln!(
            "[keep] selftest: {}",
            if selftest { "passed" } else { "failed" }
        );
        arch::qemu::exit(if selftest {
            arch::qemu::EXIT_SUCCESS
        } else {
            arch::qemu::EXIT_FAILURE
        });
    }
    if !passed {
        fail_closed();
    }
    kprintln!("[keep] all quiet. Drawbridge raised.");
    sched::become_idle()
}

fn log_memory_map(boot: &BootInfo) {
    for r in boot.regions() {
        kprintln!(
            "[keep] memory: {:#011x}..{:#011x} {:>9} KiB {}",
            r.start,
            r.start.saturating_add(r.len),
            r.len >> 10,
            if r.usable { "usable" } else { "reserved" }
        );
    }
    if boot.dropped() > 0 {
        kprintln!("[keep] memory: {} more regions ignored", boot.dropped());
    }
    kprintln!("[keep] memory: {} MiB usable", boot.usable_bytes() >> 20);
}

/// Replace the boot page tables with the Keep's own. `apic` is the local
/// APIC's register page, which the new tables map. Returns the rest of the
/// memory, and how many stacks have an unmapped guard below them.
fn setup_memory(
    boot: &BootInfo,
    apic: u64,
    screen: Option<&bootinfo::Framebuffer>,
) -> (Frames, usize) {
    let layout = arch::layout::kernel();
    let reserved = [
        Range {
            start: 0,
            end: LOW_MEMORY,
        },
        Range {
            start: layout.phys_start,
            end: layout.phys_end,
        },
    ];
    let mut frames = Frames::new(boot, &reserved, BOOT_MAP_LIMIT);
    let kernel = match memory::build(&mut frames, boot.top_of_ram(), apic, screen) {
        Ok(kernel) => kernel,
        Err(e) => {
            kprintln!("[keep] memory: could not build page tables: {e}");
            fail_closed();
        }
    };
    if let Err(e) = arch::paging::load_kernel_space(&kernel.space, &arch::must_stay_mapped()) {
        kprintln!("[keep] memory: not switching page tables: {e}");
        fail_closed();
    }
    sched::set_kernel_space(kernel.space.root());
    garrison::set_kernel_space(kernel.space);
    kprintln!(
        "[keep] memory: own page tables loaded: code read+execute, constants read-only, data no-execute"
    );
    kprintln!(
        "[keep] memory: lower half and null page unmapped, {} stack guard pages, {} MiB physical window",
        kernel.guard_pages,
        kernel.window_bytes >> 20
    );
    kprintln!(
        "[keep] memory: {} task stacks of {} KiB, each above a {} KiB unmapped gap; local APIC uncached",
        kernel.task_stacks,
        arch::layout::STACK_SIZE >> 10,
        (arch::layout::STACK_SLOT - arch::layout::STACK_SIZE) >> 10
    );
    (frames, kernel.guard_pages + kernel.task_stacks)
}

/// Turn on the local APIC and measure its timer against the PIT. Returns
/// the count for one tick; the timer starts with the scheduler.
fn setup_timer() -> u32 {
    arch::apic::init(arch::idt::SPURIOUS_VECTOR);
    match arch::apic::calibrate(TICK_MS) {
        Ok(counts) => {
            let bus_mhz = u64::from(counts) * arch::apic::DIVIDER / (u64::from(TICK_MS) * 1000);
            kprintln!(
                "[keep] timer: local APIC timer calibrated against the PIT: {counts} counts per {TICK_MS} ms tick, {bus_mhz} MHz bus"
            );
            counts
        }
        Err(e) => {
            kprintln!("[keep] timer: {e}; stopping");
            fail_closed();
        }
    }
}

/// Wait for Gabriel to finish driving the network card and report how it
/// went, returning whether he exited cleanly. He bounds his own polling to
/// a couple of seconds, so this waits generously but not forever; never
/// finishing counts as a failure rather than hanging the machine.
fn wait_for_gabriel(gabriel: usize) -> bool {
    const WAIT_TICKS: u64 = 25 * TICKS_PER_SECOND;
    for _ in 0..WAIT_TICKS {
        if let Some(outcome) = sched::outcome(gabriel) {
            let ok = outcome == Outcome::Exited(0);
            kprintln!(
                "[keep] user: gabriel {}",
                if ok {
                    "carried traffic on a real link"
                } else {
                    "could not use the network"
                }
            );
            return ok;
        }
        arch::cpu::wait_for_interrupt();
    }
    kprintln!("[keep] user: gabriel did not finish in time");
    false
}

/// The kernel-task-stack test: recurse until the task's stack runs out.
extern "C" fn overflow(_: u64) -> ! {
    let depth = recurse(0);
    kprintln!("[keep] test: recursion ended at depth {depth}");
    kprintln!("[keep] test: taskstack: the access was NOT stopped");
    fail_closed()
}

/// Raise a breakpoint and check the trap handler saw it and came back.
fn self_check() -> bool {
    let before = trap::breakpoints();
    arch::cpu::breakpoint();
    trap::breakpoints() == before.wrapping_add(1)
}

/// Deliberate attacks on the Keep's own protections, chosen with
/// `test=NAME` on the command line. Each should end in a fault that stops
/// the machine; getting past one means a protection is missing.
fn attack(name: &str) -> ! {
    match name {
        "null" => {
            kprintln!("[keep] test: reading address 0");
            arch::cpu::read_test(0);
        }
        "wx" => {
            let code = keep_main as fn(bool, BootInfo) -> ! as usize as u64;
            kprintln!("[keep] test: writing to the Keep's code at {code:#x}");
            arch::cpu::write_test(code);
        }
        "nx" => {
            let data = core::ptr::addr_of!(NX_PROBE) as u64;
            kprintln!("[keep] test: executing data at {data:#x}");
            arch::cpu::exec_test(data);
        }
        "stray" => {
            kprintln!("[keep] test: raising an interrupt nothing handles");
            arch::cpu::stray_interrupt_test();
        }
        "stack" => {
            kprintln!("[keep] test: overflowing the stack");
            let depth = recurse(0);
            kprintln!("[keep] test: recursion ended at depth {depth}");
        }
        _ => kprintln!("[keep] test: there is no test named {name:?}"),
    }
    kprintln!("[keep] test: {name}: the access was NOT stopped");
    fail_closed()
}

/// Recurse until the stack runs into its guard page.
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    let frame = core::hint::black_box([depth; 32]);
    if core::hint::black_box(depth) == u64::MAX {
        return 0;
    }
    recurse(depth + 1).wrapping_add(frame[0])
}

/// Stop safely. In self-test mode, tell QEMU the run failed.
pub fn fail_closed() -> ! {
    if SELFTEST.load(Ordering::Relaxed) {
        arch::qemu::exit(arch::qemu::EXIT_FAILURE);
    }
    arch::cpu::halt_forever()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    kprintln!("[keep] panic: {info}");
    fail_closed()
}
