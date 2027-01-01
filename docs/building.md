<sub>[Rook](../README.md) · [The Keep](keep.md) · [Security](security.md) · [Services](services.md) · [Building and booting](building.md)</sub>

# Building and booting

You need rustup (the pinned toolchain in `rust-toolchain.toml` installs
itself), QEMU (`qemu-system-x86_64`), binutils (`objcopy`) and Python 3.
On Debian or Ubuntu, `make iso` also needs `grub-pc-bin`, `grub-common`,
`xorriso` and `mtools`. Pillow is optional, for screenshots and for changing
the art.

| Command | What it does |
| --- | --- |
| `make` | Builds the user programs, then `build/keep.bin` with them embedded |
| `make run` | Boots it in a QEMU window, with the boot log in your terminal |
| `make pair` | Boots two Rooks on a network of their own, in a window each |
| `make test` | Format and clippy checks, the review checks, the host tests, and every test in QEMU |
| `make iso-test` | The shell test on the ISO, through the BIOS and GRUB |
| `make screen` | Boots headless and saves the screen to `build/screen.png` |
| `make iso` | Builds a bootable GRUB ISO, `build/rook.iso`, for a real VM |
| `make run-iso` | Boots that ISO in QEMU through BIOS + GRUB, not `-kernel` |

## Two Rooks

`make pair` starts two machines, the *cottage* and the *tower*. Both ask for a
password, which is *open sesame*. To make them allies, type `castle tower` at the
cottage and `castle cottage` at the tower, compare the codes, and press `y` at
both. The tower runs a later release, made up for this, so `update` at the
cottage gets it from there. Both start with a new disk every time.

## On a virtual machine or a PC

`make iso` builds `build/rook.iso`, which boots through an ordinary BIOS and
GRUB, as a CD or from a USB stick. It goes straight to the loading screen and
the shell. It needs no disk and no network card.

**Hyper-V:** make a **Generation 1** machine with at least 128 MB of memory, and
attach `rook.iso` as its DVD. Generation 2 is UEFI only, which Rook doesn't support
yet. For the boot log, point a COM port at a named pipe.

**To keep files,** give the machine a new hard disk as the first drive on its
first IDE controller, and type `format` once. Choose a password, and write down the
spare key that Rook shows you: without one of the two, nobody can open the disk
again. Rook writes only to a disk that was blank when you did that. One from Rook
0.11 or before isn't encrypted, so this Rook doesn't use it, and leaves it as it is.

**Before you make a checkpoint** of the machine, type `lock`. A checkpoint holds all
of its memory, and while the disk is open its key is in there.

**To castle and update,** it needs a network card that Rook can drive. In Hyper-V
that is the **Legacy Network Adapter**. Shut the machine down, and add one under
*Settings → Add Hardware*. Put both machines on the same virtual switch. In QEMU
it is `-device tulip` or `-device ne2k_isa`. VirtualBox and VMware have neither.
There, `castle` and `update` say so, and the rest works as it does with one.

If the screen stays dark, press Esc as the machine starts and pick *Rook, on a
plain text screen*. The third entry checks the machine and shows the boot
report instead of the shell.

The tests run in QEMU: the ISO with the standard, Cirrus and VMware display
adapters, and the driver for the legacy network adapter with `tulip`, which is
nearly the same card. In Hyper-V itself that driver is still untested. The QEMU
commands use `-cpu max`, so that SMEP, SMAP and UMIP are there; on a CPU without
them, the boot report says the walls are OFF.

## On the command line

The Keep reads these words from its kernel command line:

| Word | What it does |
| --- | --- |
| *(none)* | The self-check, with the Vault and Gabriel. Needs a disk and a network card, which `make run` attaches, and stops safely without them |
| `shell` | The loading screen and the shell |
| `console` | The self-check, without a disk or network card |
| `text` | Use the plain text screen |
| `selftest` | Leave QEMU with the result when done |
| `test=NAME` | One of the tests below |

## The tests

`make test` runs them all. The suites in QEMU run side by side, and take about a
minute. To play just one part of the shell test or the network test, give it
`--only` and the part's name.

- **Host tests** cover each library: the official cryptographic vectors, every
  refusal the protocols must make, random and corrupted packets, and a power cut
  at every moment that matters.
- **Boot tests** (`tests/boot_test.py`) start the Keep with a command line and
  check its log and how it ended. Five must succeed: the full self-check, the
  console boot, a crashed task the Keep ends, one Michael heals, and a network
  card that moves frames to and from memory by itself. That one must lose none of
  them, and its driver must have no way to send it elsewhere in memory. Six attack
  the Keep's own protections and must be stopped:

| Test | The attack | What stops it |
| --- | --- | --- |
| `null` | Read address 0 | The null page is unmapped |
| `wx` | Write to the Keep's own code | Code pages are read-only |
| `nx` | Execute a `ret` stored in data | Data pages are no-execute |
| `stack` | Recurse until the boot stack runs out | The guard page faults; the double fault runs on its own stack |
| `taskstack` | Recurse in a kernel task until its stack runs out | The unmapped gap below it faults, and the log names the task |
| `stray` | Raise interrupt 0x40, which has no gate | The empty IDT entry raises a general protection fault |

- **The network test** (`tests/net_test.py`) has Rooks castle and update each
  other on a network that loses, repeats and delays frames, the same way each time
  for the same `--seed`. Some have one kind of network card and some the other. In
  between, it cuts the power and stops the cards. It also plays a stranger, who
  sends them everything they ever said and must not hear a word, and bad allies,
  who offer forged and broken releases or leave halfway
  (`tidings/examples/ally.rs`). And it locks one, which then has to forget its
  allies and not answer them either.
- **The shell test** (`tests/shell_test.py`) types on the keyboard and reads the
  letters back out of the pixels, in graphics and in text mode. It also checks
  the loading screen pixel for pixel, cuts the power to see that files are
  still there, and makes sure a disk with something else on it stays untouched.
  It tries passwords, right and wrong, and searches the disk and the machine's
  memory for what shouldn't be there. It changes bits on the disk. And it puts newer
  shells there for Raphael: one that works, one that isn't sealed, and one that
  hangs.
- **The stack check** (`tools/stack.py`) follows every call in the machine code
  and adds up what the deepest path needs, so that no task can run out of stack,
  in ring 3 or in the Keep, whatever a stranger sends. It also checks that what has
  to do with a secret uses no more of it than is overwritten afterwards.
- **Review checks** (`tools/check.py`): `unsafe` only where it is allowed and
  listed in [UNSAFE.md](../UNSAFE.md), and the Keep under 10,000 lines.

## Why a flat image

QEMU's Multiboot loader only accepts 32-bit ELF files, and a 32-bit ELF
can't describe code linked at `0xFFFFFFFF80000000`. So the build ships a
flat image, `build/keep.bin`, whose Multiboot header gives the load
addresses; the loader parses no ELF at all.
