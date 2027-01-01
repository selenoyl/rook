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
| `make test` | Format and clippy checks, the review checks, the host tests, and every test in QEMU |
| `make iso-test` | The shell test on the ISO, through the BIOS and GRUB |
| `make screen` | Boots headless and saves the screen to `build/screen.png` |
| `make iso` | Builds a bootable GRUB ISO, `build/rook.iso`, for a real VM |
| `make run-iso` | Boots that ISO in QEMU through BIOS + GRUB, not `-kernel` |


## On a virtual machine or a PC

`make iso` builds `build/rook.iso`, which boots through an ordinary BIOS and
GRUB, as a CD or from a USB stick. It goes straight to the loading screen and
the shell. It needs no disk and no network card.

**Hyper-V:** make a **Generation 1** machine and attach `rook.iso` as its DVD.
Generation 2 is UEFI only, which Rook doesn't support yet. For the boot log,
point a COM port at a named pipe.

**To keep files,** give the machine a new hard disk as the first drive on its
first IDE controller, and type `format` once. Rook writes only to a disk that
was blank when you did that.

If the screen stays dark, press Esc as the machine starts and pick *Rook, on a
plain text screen*. The third entry checks the machine and shows the boot
report instead of the shell.

The ISO is tested in QEMU, with its standard, Cirrus and VMware display
adapters. The QEMU commands use `-cpu max`, so that SMEP, SMAP and UMIP are there; on a
CPU without them, the boot report says the walls are OFF.

## On the command line

The Keep reads these words from its kernel command line:

| Word | What it does |
| --- | --- |
| *(none)* | Everything: the self-check, the Vault and Gabriel. Needs the disk and the NE2000 network card that `make run` attaches, and stops safely without them |
| `shell` | The loading screen and the shell |
| `console` | The self-check, without a disk or network card |
| `net=server`, `net=client` | One side of the two-machine network demo |
| `text` | Use the plain text screen |
| `selftest` | Leave QEMU with the result when done |
| `test=NAME` | One of the tests below |

## The tests

`make test` runs them all. The suites in QEMU run side by side, and take well
under a minute.

- **Host tests** cover each library: the official cryptographic vectors, every
  refusal the protocols must make, and random and corrupted packets.
- **Boot tests** (`tests/boot_test.py`) start the Keep with a command line and
  check its log and how it ended. Four must succeed: the full self-check, the
  console boot, a crashed task the Keep ends, and one Michael heals. Six attack
  the Keep's own protections and must be stopped:

| Test | The attack | What stops it |
| --- | --- | --- |
| `null` | Read address 0 | The null page is unmapped |
| `wx` | Write to the Keep's own code | Code pages are read-only |
| `nx` | Execute a `ret` stored in data | Data pages are no-execute |
| `stack` | Recurse until the boot stack runs out | The guard page faults; the double fault runs on its own stack |
| `taskstack` | Recurse in a kernel task until its stack runs out | The unmapped gap below it faults, and the log names the task |
| `stray` | Raise interrupt 0x40, which has no gate | The empty IDT entry raises a general protection fault |

- **The network test** (`tests/net_test.py`) puts two Rooks on one wire.
- **The shell test** (`tests/shell_test.py`) types on the keyboard and reads the
  letters back out of the pixels, in graphics and in text mode. It also checks
  the loading screen pixel for pixel, cuts the power to see that files are
  still there, and makes sure a disk with something else on it stays untouched.
  And it puts newer shells on the disk for Raphael: one that works, one with a
  bit changed, and one that hangs.
- **Review checks** (`tools/check.py`): `unsafe` only where it is allowed and
  listed in [UNSAFE.md](../UNSAFE.md), and the Keep under 10,000 lines.

## Why a flat image

QEMU's Multiboot loader only accepts 32-bit ELF files, and a 32-bit ELF
can't describe code linked at `0xFFFFFFFF80000000`. So the build ships a
flat image, `build/keep.bin`, whose Multiboot header gives the load
addresses; the loader parses no ELF at all.
