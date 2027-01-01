//! The Keep: Rook's microkernel.
//!
//! Boot: `arch::boot` brings the CPU into 64-bit mode in the higher half
//! and calls `keep_main`, which moves the legacy interrupt controllers
//! out of the way, installs the GDT and IDT, checks that traps come back,
//! replaces the boot page tables with the Keep's own, loads the first
//! user programs, raises the walls between ring 0 and ring 3, and starts
//! the timer. Then the boot thread becomes the idle task and the
//! scheduler runs everything else, in ring 3. What that is depends on the
//! command line: the self-check with its services, the shell, the network
//! demo, or one of the tests.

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
mod memory;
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
use sched::{Outcome, UpdateRecipe, Writ};

/// The two endpoints the Keep sets aside to connect the supervisor and
/// the task it watches: one for requests, one for replies.
const REQUEST_EP: usize = 0;
const REPLY_EP: usize = 1;

/// The endpoints a task uses to ask the Vault for a file and hear back.
const VAULT_REQUEST_EP: usize = 2;
const VAULT_REPLY_EP: usize = 3;

/// Where the ward of the live-update test waits for word from Raphael.
const WARD_EP: usize = 4;

/// The primary ATA bus's I/O ports (0x1F0..0x1F8), which the Vault's I/O
/// Writ covers so the storage service can drive the disk from ring 3.
const ATA_IO_BASE: u16 = 0x1F0;
const ATA_IO_COUNT: u16 = 8;

/// The NE2000 network card's I/O ports (0x300..0x320), which Gabriel's I/O
/// Writ covers so the messenger can drive the card from ring 3.
const NIC_IO_BASE: u16 = 0x300;
const NIC_IO_COUNT: u16 = 0x20;

/// The PS/2 keyboard controller's ports (0x60 data, 0x64 status), covered by
/// the shell's I/O Writ so it can read the keyboard from ring 3.
const KBD_IO_BASE: u16 = 0x60;
const KBD_IO_COUNT: u16 = 0x05;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Memory below 1 MiB belongs to the BIOS and devices.
const LOW_MEMORY: u64 = 1 << 20;
/// The boot identity map reaches this far, so boot allocations stay
/// below it.
const BOOT_MAP_LIMIT: u64 = 1 << 30;

/// The scheduler's tick.
const TICK_MS: u32 = 10;
const TICKS_PER_SECOND: u64 = 1000 / TICK_MS as u64;

/// Set by `selftest` on the kernel command line: report the result to
/// QEMU and exit instead of idling.
static SELFTEST: AtomicBool = AtomicBool::new(false);

/// Set if every check the Keep makes of itself before starting user mode
/// passed.
static BOOT_OK: AtomicBool = AtomicBool::new(false);

/// A `ret` instruction in writable data, for the no-execute test.
static NX_PROBE: AtomicU8 = AtomicU8::new(0xC3);

/// What the ring-3 test program should do, and so what counts as success.
#[derive(Clone, Copy)]
enum Watch {
    /// Run its checks and exit with 0.
    Checks,
    /// Crash on purpose; the Keep should end it and keep Michael running.
    Crash,
}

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
    let booted = setup_memory(&boot, apic, graphics.as_ref());
    screen::init(graphics);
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
        check_ok && long_mode && nx && walls_ok && booted.free_bytes > 0,
        Ordering::Relaxed,
    );

    match random::seed() {
        Some(source) => kprintln!("[keep] entropy: CSPRNG seeded from the CPU ({source})"),
        None => kprintln!("[keep] entropy: no hardware RNG; CSPRNG seeded weakly from the clock"),
    }

    banner::draw(&banner::Summary {
        usable_mib: boot.usable_bytes() >> 20,
        free_mib: booted.free_bytes >> 20,
        stack_guards: booted.stack_guards,
        ticks_per_second: TICKS_PER_SECOND,
        walls: walls_ok,
        nx,
        check_ok,
    });

    // The kernel-wall attacks run in ring 0 and never reach user mode.
    if let Some(name @ ("null" | "wx" | "nx" | "stray" | "stack")) = boot.value("test") {
        attack(name);
    }

    // Networking mode (net=server|client): two Keeps are wired to one
    // Ethernet and Gabriel talks to the other Rook over the wire. Only he
    // runs; the self-test services stay down. The Keep exits with his
    // result once he finishes.
    if let Some(role) = boot.value("net") {
        let arg = match role {
            "server" => abi::gabriel::SERVER,
            "client" => abi::gabriel::CLIENT,
            _ => abi::gabriel::DHCP,
        };
        let gabriel = spawn_gabriel(&booted.gabriel, arg);
        arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
        kprintln!("[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second");
        let ok = wait_for_gabriel(gabriel);
        arch::qemu::exit(if ok {
            arch::qemu::EXIT_SUCCESS
        } else {
            arch::qemu::EXIT_FAILURE
        });
    }

    // Self-healing (test=restart): a ring-3 task that crashes is reloaded
    // into its own frames and restarted in place, with nothing allocated
    // after boot. Only that task runs; the Keep exits once it is healed.
    if boot.value("test") == Some("restart") {
        run_restart_test(&booted.check, tick_counts);
    }

    // Supervised healing (test=supervise): Michael watches a crashing angel
    // and, through a Restart Writ, brings it back — the capability-gated
    // form of self-healing, driven by the supervisor rather than the Keep.
    if boot.value("test") == Some("supervise") {
        run_supervise_test(&booted.check, &booted.michael, tick_counts);
    }

    // Live update (test=update): Raphael verifies an update's Great Seal and
    // then swaps the running ward from its A image into a second one loaded
    // at boot (A/B), with nothing allocated after boot. With test=unsealed
    // the image is not the one the seal is for, and he must refuse it.
    if let (Some(update), Some(raphael)) = (booted.update.as_ref(), booted.raphael.as_ref()) {
        run_update_test(&booted.check, update, raphael, tick_counts);
    }

    // The interactive console (the GRUB ISO boots here): a shell on the
    // keyboard and the screen, with Writs for those two and nothing else,
    // and Michael to bring it back if it ever falls.
    if let Some(shell) = booted.shell.as_ref() {
        banner::start_console();
        let task = spawn_user(
            "shell",
            shell,
            0,
            &[
                Writ::Io {
                    base: KBD_IO_BASE,
                    count: KBD_IO_COUNT,
                },
                Writ::Console,
            ],
        );
        spawn_user(
            "michael",
            &booted.michael,
            abi::michael::GUARD,
            &[
                Writ::Task { slot: task },
                restart_writ(task, shell, programs::SHELL),
            ],
        );
        arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
        kprintln!("[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second");
        kprintln!("[keep] console: shell ready on the keyboard and screen (task {task})");
        sched::become_idle();
    }

    // Everything else runs under the scheduler. Michael comes first, with
    // Writs to hear from and reply to the task he watches.
    let michael = spawn_user(
        "michael",
        &booted.michael,
        0,
        &[
            Writ::Endpoint {
                endpoint: REQUEST_EP,
                send: false,
                recv: true,
                badge: 0,
            },
            Writ::Endpoint {
                endpoint: REPLY_EP,
                send: true,
                recv: false,
                badge: 0,
            },
        ],
    );

    let watch = match boot.value("test") {
        Some("taskstack") => {
            // A kernel task that overflows its stack: a ring-0 fault, so
            // the Keep stops rather than ending just the task.
            kprintln!("[keep] test: overflowing a kernel task's stack");
            spawn_kernel("overflow", overflow, 0);
            None
        }
        Some("crash") => Some((
            spawn_check(&booted.check, abi::check::CRASH, michael),
            Watch::Crash,
            None,
        )),
        // Console boot (a GRUB ISO on a plain PC or VM): bring up the Keep,
        // the supervisor and the ring-3 self-check, but nothing that needs
        // QEMU's emulated devices — no Vault (no disk) and no Gabriel (no
        // NE2000). The self-check runs its device-free parts and the Keep
        // idles at the banner.
        _ if boot.has_word("console") => {
            let check = spawn_check(&booted.check, abi::check::CONSOLE, michael);
            Some((check, Watch::Checks, None))
        }
        _ => {
            let check = spawn_check(&booted.check, abi::check::CALLS, michael);
            spawn_vault(&booted.vault);
            let gabriel = spawn_gabriel(&booted.gabriel, abi::gabriel::DHCP);
            Some((check, Watch::Checks, Some(gabriel)))
        }
    };

    arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
    kprintln!(
        "[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second; the boot thread is now the idle task"
    );

    match watch {
        Some((check, how, gabriel)) => supervise(michael, check, how, check_ok, gabriel),
        None => sched::become_idle(),
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "OFF" }
}

/// Watch the ring-3 test program finish, report the result, and in
/// self-test mode end the run.
fn supervise(
    michael: usize,
    check: usize,
    how: Watch,
    check_ok: bool,
    gabriel: Option<usize>,
) -> ! {
    let outcome = loop {
        arch::cpu::wait_for_interrupt();
        if let Some(outcome) = sched::outcome(check) {
            break outcome;
        }
    };
    let michael_alive = sched::is_alive(michael);
    let passed = match how {
        Watch::Checks => outcome == Outcome::Exited(0),
        Watch::Crash => outcome == Outcome::Faulted && michael_alive,
    };
    match (how, outcome) {
        (Watch::Checks, Outcome::Exited(code)) => {
            kprintln!("[keep] user: the ring-3 test program ran its checks and exited with {code}")
        }
        (Watch::Crash, Outcome::Faulted) => kprintln!(
            "[keep] user: the ring-3 test program crashed; the Keep ended it, and Michael is {}",
            if michael_alive {
                "still on watch"
            } else {
                "GONE"
            }
        ),
        (_, Outcome::Exited(code)) => {
            kprintln!("[keep] user: the ring-3 test program exited with {code}, unexpectedly")
        }
        (_, Outcome::Faulted) => {
            kprintln!("[keep] user: the ring-3 test program faulted, unexpectedly")
        }
    }
    kprintln!(
        "[keep] user: ring 3 {}",
        if passed { "works" } else { "FAILED" }
    );
    banner::draw_checks(check_ok, Some(passed));

    // Gabriel drives the network card concurrently; wait for him to finish
    // his proof before tearing the machine down, so his result reaches the
    // log. He bounds his own polling, so this cannot hang the Keep.
    let net_ok = match gabriel {
        Some(g) => wait_for_gabriel(g),
        None => true,
    };
    let passed = passed && net_ok;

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

struct Booted {
    free_bytes: u64,
    /// Stacks with an unmapped guard below them.
    stack_guards: usize,
    michael: user::Program,
    check: user::Program,
    vault: user::Program,
    gabriel: user::Program,
    /// The ward's next version, for the live-update tests: the "B" slot an
    /// update swaps the ward into. It is loaded at boot, since nothing can
    /// be allocated once the frame allocator is sealed.
    update: Option<Update>,
    /// Raphael, the healer, loaded only for the live-update demo.
    raphael: Option<user::Program>,
    /// The interactive shell, loaded only for the console/ISO boot.
    shell: Option<user::Program>,
}

/// An update waiting to be applied: its program, loaded into an address
/// space of its own, and the hash of the image that came from.
struct Update {
    program: user::Program,
    image_hash: [u8; abi::HASH_LEN],
}

/// Replace the boot page tables with the Keep's own, load the user
/// programs into address spaces of their own, then seal the frame
/// allocator: from here on the Keep allocates nothing. `apic` is the local
/// APIC's register page, which the new tables map.
fn setup_memory(boot: &BootInfo, apic: u64, screen: Option<&bootinfo::Framebuffer>) -> Booted {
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
    kprintln!(
        "[keep] memory: own page tables loaded: code read+execute, constants read-only, data no-execute"
    );
    kprintln!(
        "[keep] memory: lower half and null page unmapped, {} stack guard pages, {} MiB physical window",
        kernel.guard_pages,
        kernel.window_bytes >> 20
    );

    let michael = load_program("michael", programs::MICHAEL, &kernel.space, &mut frames);
    let check = load_program("check", programs::CHECK, &kernel.space, &mut frames);
    let vault = load_program("vault", programs::VAULT, &kernel.space, &mut frames);
    let gabriel = load_program("gabriel", programs::GABRIEL, &kernel.space, &mut frames);
    // For the live-update tests, load — while the allocator is still open —
    // the ward's next version and Raphael, who decides whether it may run.
    let new_image = match boot.value("test") {
        Some("update") => Some(programs::WARD),
        Some("unsealed") => Some(programs::CHECK),
        _ => None,
    };
    let update = new_image.map(|image| Update {
        program: load_program("ward", image, &kernel.space, &mut frames),
        image_hash: crypto::sha3_256(image),
    });
    let raphael = update
        .is_some()
        .then(|| load_program("raphael", programs::RAPHAEL, &kernel.space, &mut frames));
    // The interactive console, loaded only when asked for (the GRUB ISO).
    let shell = boot
        .has_word("shell")
        .then(|| load_program("shell", programs::SHELL, &kernel.space, &mut frames));

    frames.seal();
    kprintln!(
        "[keep] memory: {} task stacks of {} KiB, each above a {} KiB unmapped gap; local APIC uncached",
        kernel.task_stacks,
        arch::layout::STACK_SIZE >> 10,
        (arch::layout::STACK_SLOT - arch::layout::STACK_SIZE) >> 10
    );
    kprintln!(
        "[keep] memory: {} KiB set aside at boot, {} MiB free; allocator sealed",
        frames.used_bytes() >> 10,
        frames.free_bytes() >> 20
    );
    Booted {
        free_bytes: frames.free_bytes(),
        stack_guards: kernel.guard_pages + kernel.task_stacks,
        michael,
        check,
        vault,
        gabriel,
        update,
        raphael,
        shell,
    }
}

/// Load one embedded user program, or stop if it won't load.
fn load_program(
    name: &str,
    elf: &[u8],
    kernel: &arch::paging::AddressSpace,
    frames: &mut Frames,
) -> user::Program {
    match user::load(elf, kernel, frames) {
        Ok(program) => {
            kprintln!(
                "[keep] user: loaded {name}: entry {:#x}, stack top {:#x}",
                program.entry,
                program.stack_top
            );
            program
        }
        Err(e) => {
            kprintln!("[keep] user: can't load {name}: {e}; stopping");
            fail_closed();
        }
    }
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

/// Start a kernel task, or stop if there's no slot for it.
fn spawn_kernel(name: &'static str, entry: extern "C" fn(u64) -> !, arg: u64) -> usize {
    match sched::spawn(name, entry, arg) {
        Some(slot) => slot,
        None => {
            kprintln!("[keep] sched: no free slot for task {name}; stopping");
            fail_closed();
        }
    }
}

/// Start a user task with the Writs in `caps`, or stop if there's no slot
/// for it.
fn spawn_user(name: &'static str, program: &user::Program, arg: u64, caps: &[Writ]) -> usize {
    match sched::spawn_user(name, program, arg, caps) {
        Some(slot) => {
            kprintln!("[keep] sched: task {slot} ({name}) ready in ring 3");
            slot
        }
        None => {
            kprintln!("[keep] sched: no free slot for task {name}; stopping");
            fail_closed();
        }
    }
}

/// The right to restart the task in `slot`, which runs `program`, loaded
/// from `image`.
fn restart_writ(slot: usize, program: &user::Program, image: &'static [u8]) -> Writ {
    Writ::Restart {
        slot,
        entry: program.entry,
        stack_top: program.stack_top,
        space_root: program.space.root(),
        image,
    }
}

/// Start the `check` task in `mode`, give it Writs to trade messages with
/// the supervisor, and give the supervisor a Task Writ to watch it. Its
/// send badge is its own slot, so the supervisor learns who reported in.
fn spawn_check(program: &user::Program, mode: u64, michael: usize) -> usize {
    let check = spawn_user("check", program, mode, &[]);
    sched::grant(
        check,
        0,
        Writ::Endpoint {
            endpoint: REQUEST_EP,
            send: true,
            recv: false,
            badge: check as u64,
        },
    );
    sched::grant(
        check,
        1,
        Writ::Endpoint {
            endpoint: REPLY_EP,
            send: false,
            recv: true,
            badge: 0,
        },
    );
    // Writs to ask the Vault for a file (handle 2) and hear back (handle 3).
    sched::grant(
        check,
        2,
        Writ::Endpoint {
            endpoint: VAULT_REQUEST_EP,
            send: true,
            recv: false,
            badge: check as u64,
        },
    );
    sched::grant(
        check,
        3,
        Writ::Endpoint {
            endpoint: VAULT_REPLY_EP,
            send: false,
            recv: true,
            badge: 0,
        },
    );
    sched::grant(michael, 2, Writ::Task { slot: check });
    check
}

/// Start the `vault` storage service: an I/O Writ for the ATA bus, a Writ
/// to receive file requests, and one to send replies. Handles, in order:
///   0  the ATA bus          1  receive requests          2  send replies
fn spawn_vault(program: &user::Program) -> usize {
    spawn_user(
        "vault",
        program,
        0,
        &[
            Writ::Io {
                base: ATA_IO_BASE,
                count: ATA_IO_COUNT,
            },
            Writ::Endpoint {
                endpoint: VAULT_REQUEST_EP,
                send: false,
                recv: true,
                badge: 0,
            },
            Writ::Endpoint {
                endpoint: VAULT_REPLY_EP,
                send: true,
                recv: false,
                badge: 0,
            },
        ],
    )
}

/// Start the `gabriel` messenger in the given role: an I/O Writ for the
/// network card's ports (handle 0) and nothing else, so the NIC driver runs
/// in ring 3.
fn spawn_gabriel(program: &user::Program, role: u64) -> usize {
    spawn_user(
        "gabriel",
        program,
        role,
        &[Writ::Io {
            base: NIC_IO_BASE,
            count: NIC_IO_COUNT,
        }],
    )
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

/// Self-healing: run the check program in RESTART mode, and each time it
/// crashes, reload its image into its existing frames and restart it in
/// place — nothing allocated after boot. The machine exits with success
/// once the restarted task runs cleanly, proving a crashed task can be
/// healed. This is the mechanism Michael and Raphael will drive.
fn run_restart_test(check: &user::Program, tick_counts: u32) -> ! {
    // A broken program that never stops crashing must not loop forever.
    const MAX_RESTARTS: u64 = 3;

    let Some(slot) = sched::spawn_user("check", check, abi::check::RESTART, &[]) else {
        kprintln!("[keep] restart: no task slot for the test");
        arch::qemu::exit(arch::qemu::EXIT_FAILURE);
    };
    arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
    kprintln!("[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second");

    let mut generation = 0u64;
    loop {
        let outcome = loop {
            arch::cpu::wait_for_interrupt();
            if let Some(outcome) = sched::outcome(slot) {
                break outcome;
            }
        };
        match outcome {
            Outcome::Faulted if generation < MAX_RESTARTS => {
                generation += 1;
                kprintln!(
                    "[keep] restart: task {slot} (check) crashed; reloading its image and restarting it (generation {generation})"
                );
                if let Err(e) = user::reload(&check.space, programs::CHECK) {
                    kprintln!("[keep] restart: could not reload the task: {e}");
                    arch::qemu::exit(arch::qemu::EXIT_FAILURE);
                }
                let arg = abi::check::RESTART | (generation << 8);
                if !sched::restart(slot, check.entry, check.stack_top, arg) {
                    kprintln!("[keep] restart: could not restart the task");
                    arch::qemu::exit(arch::qemu::EXIT_FAILURE);
                }
            }
            Outcome::Exited(0) => {
                kprintln!(
                    "[keep] restart: the reloaded task ran to completion; Rook healed itself"
                );
                arch::qemu::exit(arch::qemu::EXIT_SUCCESS);
            }
            _ => {
                kprintln!("[keep] restart: the task did not recover; stopping");
                arch::qemu::exit(arch::qemu::EXIT_FAILURE);
            }
        }
    }
}

/// Supervised self-healing: Michael, in heal mode, watches a flaky angel
/// and restarts it through a Restart Writ when it falls. The Keep spawns
/// both, then waits for Michael, who exits cleanly once the angel is back.
/// This proves the supervisor — not only the Keep — can heal a fallen task.
fn run_supervise_test(check: &user::Program, michael: &user::Program, tick_counts: u32) -> ! {
    // The flaky angel: the check program in RESTART mode, which crashes on
    // generation 0 and recovers once restarted a generation on.
    let angel = spawn_user("check", check, abi::check::RESTART, &[]);
    // Michael holds a Task Writ to watch the angel and a Restart Writ that
    // carries the recipe to reload it — and nothing else.
    let supervisor = spawn_user(
        "michael",
        michael,
        abi::michael::HEAL,
        &[
            Writ::Task { slot: angel },
            restart_writ(angel, check, programs::CHECK),
        ],
    );
    arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
    kprintln!("[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second");

    let outcome = loop {
        arch::cpu::wait_for_interrupt();
        if let Some(outcome) = sched::outcome(supervisor) {
            break outcome;
        }
    };
    match outcome {
        Outcome::Exited(0) => {
            kprintln!(
                "[keep] supervise: Michael healed the fallen angel; Rook stands watch over itself"
            );
            arch::qemu::exit(arch::qemu::EXIT_SUCCESS);
        }
        _ => {
            kprintln!("[keep] supervise: the supervisor could not heal the angel; stopping");
            arch::qemu::exit(arch::qemu::EXIT_FAILURE);
        }
    }
}

/// Live update, driven by Raphael. The ward runs its A image and waits on
/// an endpoint. Raphael asks the Keep for the hash of the new image and for
/// the seal it came with, and only if the Round Table sealed that hash does
/// he swap the ward into it. The new version then hears from Raphael at the
/// same endpoint and exits. If the seal is for another image, Raphael must
/// refuse and the ward must stay as it was.
fn run_update_test(
    ward: &user::Program,
    update: &Update,
    raphael: &user::Program,
    tick_counts: u32,
) -> ! {
    let endpoint = |send: bool| Writ::Endpoint {
        endpoint: WARD_EP,
        send,
        recv: !send,
        badge: 0,
    };
    let ward = spawn_user("ward", ward, abi::check::WARD, &[endpoint(false)]);
    let raphael = spawn_user(
        "raphael",
        raphael,
        0,
        &[
            Writ::Update(UpdateRecipe {
                slot: ward,
                space_root: update.program.space.root(),
                entry: update.program.entry,
                stack_top: update.program.stack_top,
                image_hash: update.image_hash,
                seal: programs::WARD_SEAL,
            }),
            endpoint(true),
        ],
    );
    arch::apic::start_timer(arch::idt::TIMER_VECTOR, tick_counts);
    kprintln!("[keep] sched: timer on, {TICKS_PER_SECOND} ticks a second");

    let sealed = update.image_hash == crypto::sha3_256(programs::WARD);
    let passed = loop {
        arch::cpu::wait_for_interrupt();
        match (sched::outcome(ward), sched::outcome(raphael)) {
            (Some(ended), _) => break sealed && ended == Outcome::Exited(0),
            (None, Some(ended)) if ended != Outcome::Exited(0) => {
                break !sealed && ended == Outcome::Exited(abi::raphael::REFUSED);
            }
            _ => {}
        }
    };
    match (passed, sealed) {
        (true, true) => kprintln!("[keep] update: the ward runs its sealed new version"),
        (true, false) => {
            kprintln!("[keep] update: the unsealed image never ran, and the ward is untouched")
        }
        (false, _) => kprintln!("[keep] update: the update went wrong; stopping"),
    }
    arch::qemu::exit(if passed {
        arch::qemu::EXIT_SUCCESS
    } else {
        arch::qemu::EXIT_FAILURE
    });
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
