<sub>[Rook](../README.md) · [The Keep](keep.md) · [Security](security.md) · [Services](services.md) · [Building and booting](building.md)</sub>

# The Keep

The Keep is Rook's microkernel. Only scheduling, memory, interrupts and
message passing run with full privilege. Everything else, drivers included,
is a program in ring 3 that can do only what the Keep gave it a **Writ** for.

## Booting

- Boots as a Multiboot kernel, from GRUB or QEMU. A short assembly
  trampoline clears .bss, maps the first GiB twice (identity, and the
  higher half at `0xFFFFFFFF80000000`, where the Keep is linked), turns on
  long mode, no-execute and paging, and jumps to Rust in the higher half.
- Logs to the serial port (COM1).
- Reads the boot loader's memory map, command line and graphics mode.
  They're parsed under the design's input-handling rules: bounds-checked, no
  panics, and malformed data is dropped.
- Moves the legacy 8259 interrupt controllers off the CPU exception
  vectors and masks them, then installs a GDT with ring-0 and ring-3
  segments, a TSS, and an IDT: the 32 exception gates plus the timer,
  yield, system-call and spurious-interrupt gates.
- Builds a frame allocator from the memory map and its own page tables:
  - code is read+execute, constants read-only, data and stacks
    read+write but never executable (write-xor-execute);
  - the lower half, including the null page, is unmapped;
  - the page under each stack is left unmapped, so an overflow faults
    instead of silently overwriting memory;
  - the local APIC's registers and the screen's memory are mapped uncached;
  - all RAM is mapped, no-execute, in a window at `0xFFFF800000000000`.
- Checks the new tables map everything the CPU touches before switching
  to them, then seals the allocator: the Keep allocates nothing after
  boot.
- Calibrates the local APIC timer against the PIT and runs it at 100
  ticks a second; the scheduler is round robin over a fixed table of 16
  slots, and the timer preempts the running task every tick.

## Running programs

- **Runs programs in ring 3.** The Keep ships its user programs as separate,
  unprivileged ELF executables embedded in its image:
  - a **Gatehouse ELF loader** parses each one as untrusted input and
    refuses anything malformed — no segment that is both writable and
    executable, nothing outside user space, nothing misaligned;
  - each program gets an **address space of its own** that shares the
    Keep's higher half (so the Keep stays mapped) and has the program's
    segments and a guard-paged stack in the lower half;
  - a program reaches the Keep only through **system calls** (`int 0x80`):
    twenty-six of them, listed in `abi/src/lib.rs`. Every argument is
    checked; a buffer a task names is confirmed to lie in the task's own
    memory before the Keep reads it, and anything refused comes back as an
    error, never a fault.
- **Raises the walls between ring 0 and ring 3**: SMEP (ring 0 can't run
  ring-3 code), SMAP (ring 0 can't read ring-3 memory except through one
  checked window), UMIP (ring 3 can't read the descriptor-table
  registers), and the floating-point unit off (no FP state to leak
  between tasks).
- **Isolates faults.** A fault in a user task ends just that task and
  the Keep carries on; only a fault in the Keep's own code stops the
  machine. The log names the faulting address, whether it hit a stack
  guard, and which task was running.
- **Hands out randomness.** A ChaCha20 CSPRNG backs a `random` system call. For
  every draw, the Keep mixes in fresh numbers from the CPU's hardware generator
  (RDSEED, else RDRAND), so that a virtual machine that was copied or set back
  doesn't draw the same ones twice. It changes its key each time too, so earlier
  output can't be recovered from a later key. On a CPU without such a generator
  nobody gets any, as keys that could be guessed are worse than none. Then Rook
  formats no disk, and Gabriel stays silent.

## Writs and messages

- **Passes messages between tasks**, gated by **Writs** (capabilities):
  - a task holds a small table of Writs the Keep placed there and names
    one by a handle; it can't forge one or reach anything it has no Writ
    for;
  - tasks meet at **endpoints**, and talk in questions and answers. One with
    an **Ask Writ** puts a question and waits; one with a **Listen Writ**
    hears it, along with a badge that says who is asking, and answers. The
    Keep copies the bytes, up to 8 KiB each way, straight from one task's
    memory to the other's;
  - **no wait lasts for ever unless it asks to.** Every question and every
    listener says how long it will wait. If the listener ends, or moves on
    without an answer, the asker hears so at once, and a late answer never
    lands on the next question;
  - an **I/O Writ** grants a task a range of I/O ports, so a driver can
    run in ring 3 and reach only its own device;
  - a **Card Writ** is for a network card that moves frames to and from memory
    by itself. Told wrong, such a card could reach all of memory. So the lists
    that tell it where to work stay with the Keep, in memory that nobody else
    gets, and the driver does the rest from ring 3. Rook doesn't use an IOMMU
    yet, which would hold the card itself to that memory;
  - a **Console Writ** lets a task write on the screen. What the screen says
    is what a person trusts, so nobody else can;
  - **Restart** and **Update Writs** let one task watch and heal another, or
    update it.
- The Keep allocates nothing for any of this. Who waits for whom is written
  only in the tasks' own slots, so a task that ends leaves nothing stale
  behind.

## Healing and updating

- **Every start is a fresh one.** Each task has frames of its own, set aside at
  boot. To start it, the Keep builds its address space in them from its image,
  from scratch. Nothing of an earlier run is left, and nothing is allocated
  after boot.
- **Heals a crashed task.** A **Restart Writ** lets Michael, from ring 3, see
  how an angel is doing and start it again once it has fallen: that one and no
  other. A boot test has a program scribble on its memory and crash; Michael
  starts it again, and it finds its memory as new. He guards the shell the same
  way: type `crash` and watch.
- **Updates a running task.** A task that may be updated has two sides, each
  with frames and room for an image. An **Update Writ** lets Raphael put a new
  image on the side that isn't in use, have the Keep take its hash, and switch
  the task over, whatever it is doing. The side it left keeps its image, so he can
  switch back, but nothing that was in its memory. A program that is up and working says so by *checking in*,
  which is how he knows whether to. The self-check updates a running program
  and brings it back; see also [Services](services.md#raphael-sealed-updates).

## The screen

![The boot report](images/boot.png)

- Rook draws in a 1024×768 graphics mode, which GRUB turns on and describes.
  The description is untrusted input like any other: a mode whose memory
  would be on top of RAM is refused. QEMU's `-kernel` shortcut offers no
  graphics mode, so there the Keep turns on QEMU's own adapter.
- While the Keep and its programs start, the screen shows the crest, the name
  and the motto, and light runs out along the line under the name. The first
  program to write something gets the whole screen. That is the shell, and it
  waits until two seconds have passed, so that there is time to look. If there is a
  password to ask for, the porter has the Keep show the same art again, and writes
  below it. That makes way too, as soon as another program writes something.
- The crest, the name, the motto and the letters are kept as masks of how
  much of each pixel they cover, which is what makes the edges smooth. The
  Keep blends them into a picture in its own memory and copies the rows that
  changed to the display.
- Where there is no graphics mode, or with `text` on the command line, there
  is a plain VGA text page, with the crest as custom VGA characters.

## Rules this code follows

- Toolchain pinned to Rust 1.97.0; no external crates.
- Release profile: `overflow-checks = true`, `panic = "abort"`,
  `lto = "fat"`, `codegen-units = 1`, `opt-level = 3`.
- `unsafe` only in `keep/src/arch` and `user/src/sys.rs`. Every block
  carries a `// SAFETY:` comment, enforced by clippy, and a row in
  `UNSAFE.md`, enforced by `tools/check.py`. Everything else uses
  `#![forbid(unsafe_code)]`.
- The code that reads untrusted input — the boot-info parser and the ELF
  loader — denies `clippy::indexing_slicing`,
  `clippy::arithmetic_side_effects`, `unwrap_used` and `expect_used`.
- Assembly only for boot and interrupt entry. Task switching happens in
  the interrupt entry path, which restores whichever saved frame the
  scheduler hands back.

## Where things are

| Path | What it is |
| --- | --- |
| `keep/src/main.rs` | Boot sequence, self-checks, the protection attacks, fail-closed policy |
| `keep/src/muster.rs` | Who takes a post at boot, and every Writ they get |
| `keep/src/garrison.rs` | What each user task runs and the memory it runs in: starting it, updating it, going back |
| `keep/src/arch/` | Everything low-level: boot assembly, CPU and the ring-0/3 walls, GDT, IDT and entry stubs, page tables, the virtual memory layout, the graphics screen, the local APIC and its timer, the legacy PIC and PIT, saved task and syscall state, the interrupt-safe cell, port I/O, the PCI bus, the lists of the network card, serial, VGA, Multiboot access. One of the two places `unsafe` is allowed |
| `keep/linker.ld` | Places the Keep in the higher half, each section on its own pages |
| `keep/src/bootinfo.rs` | Parser for the boot loader's memory map, command line and graphics mode |
| `keep/src/frames.rs` | The boot-time frame allocator |
| `keep/src/memory.rs` | Builds the Keep's address space: section permissions, guard pages, task stacks, device registers, the physical window |
| `keep/src/sched.rs` | The scheduler: kernel and user tasks, address-space and kernel-stack switching, Writs, endpoints and message passing |
| `keep/src/user.rs` | The Gatehouse ELF loader that builds a user program's address space |
| `keep/src/syscall.rs` | The system calls, each argument and Writ checked |
| `keep/src/random.rs` | The ChaCha20 CSPRNG, fed from the CPU's hardware RNG |
| `keep/src/programs.rs` | The user programs' ELF images, embedded by `keep/build.rs` |
| `keep/src/trap.rs` | What to do on each CPU exception |
| `keep/src/screen.rs` | The screen: letters, art and the text console, in graphics or VGA text |
| `keep/src/banner.rs` | The loading screen and the boot report |
| `abi/` | The system-call interface (call numbers, errors, message and status encodings), shared by the Keep and the user programs |
| `user/` | Rook's user programs: Michael the supervisor, `check` the ring-3 test program, `vault` the storage service, `gabriel` the messenger, `raphael` the healer, `porter` who sees what is typed, `ward` for testing updates, and `shell` the console; `ata.rs`, `tulip.rs`, `ne2000.rs` and `ps2.rs` in `user/src/` are the ring-3 disk, network and keyboard drivers. `user/src/sys.rs` is the other place `unsafe` is allowed |
| `crypto/` | Rook's cryptography, from the specs: SHA-2, SHA-3/SHAKE, HMAC, HKDF, ChaCha20-Poly1305, BLAKE2b, Argon2id, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA, verified against the official vectors. No `unsafe`, no external crates |
| `drawbridge/` | How two Rooks prove who they are and agree on keys: the first handshake with its code to compare, and resuming after that. Built on `crypto`. No `unsafe` |
| `seal/` | The Great Seal: the Round Table policy and k-of-n Ed25519 + SLH-DSA signatures over software updates, built on `crypto`. No `unsafe` |
| `remedy/` | Raphael's judgment: which release may run, its trial, going back, and getting a newer one from an ally. Host-tested, with power cuts. No `unsafe` |
| `signet/` | The Signet: MAC and full-signature approvals of sensitive actions from a Knight, built on `crypto` and `drawbridge`. No `unsafe` |
| `tidings/` | Gabriel's judgment: castling, calls between allies, and what they ask each other. Host-tested, with bad networks, power cuts and strangers. No `unsafe` |
| `courier/` | Courier: reliable, multi-stream delivery over a link that loses packets, each packet sealed. No `unsafe` |
| `net/` | Packet framing: Ethernet, IPv4 and UDP, and nothing else. No `unsafe` |
| `gatehouse/` | How bytes become the fields of a message, and back. Everything that reads a disk, a packet or a question goes through it. No `unsafe` |
| `vault/` | The Vault: the filesystem, its encryption and its lock, and the questions other programs may ask of it. Host-tested, with power cuts and someone who changes the disk. No `unsafe` |
| `tools/screen_art.py` | Turns the crest and the fonts into what the Keep draws, in `keep/assets/` |
| `assets/` | The Rook crest; Rufus, the watchman; and the fonts, [Cinzel](https://github.com/NDISCOVER/Cinzel) and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), both under the SIL Open Font License |
| `UNSAFE.md` | Every unsafe use, and why it is sound |
| `tools/check.py` | Review checks: unsafe only in the low-level modules and listed in UNSAFE.md; the Keep under 10,000 lines |
| `tools/stack.py` | Checks that nothing can run out of stack, and that no secret stays behind on one |
| `tests/` | The tests that run Rook in QEMU: booting, the shell, and allies on a network |
