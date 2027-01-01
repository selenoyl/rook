# Rook: build, run and test the Keep and its user programs.
#   make          build build/keep.bin
#   make run      boot it in a QEMU window (serial log in this terminal)
#   make test     lints, review checks, and every test in QEMU
#   make screen   boot headless and save the screen to build/screen.png
#   make iso      build a bootable GRUB ISO (build/rook.iso) for a real VM
#   make run-iso  boot that ISO in QEMU through BIOS + GRUB (serial here)

KERNEL   := target/x86_64-unknown-none/release/keep
USER_DIR := target/x86_64-unknown-none/release
HOST     := x86_64-unknown-linux-gnu
IMAGE    := build/keep.bin
DISK     := build/disk.img
TEST_DISK := build/test.img
MKVAULT  := cargo run --quiet --release -p vault --example mkvault --target $(HOST) --
SEAL     := cargo run --quiet --release -p seal --example great_seal --target $(HOST) --
ISO      := build/rook.iso
QEMU     := qemu-system-x86_64 -cpu max -m 128M -no-reboot
DRIVE    := -drive file=$(DISK),format=raw,if=ide
NET      := -netdev user,id=n0 -device ne2k_isa,netdev=n0

# What the tests update to: a release that is yet to come.
NEXT     := 99.0.0
UPDATES  := build/updates

.PHONY: all build user updates run test boot-test net-test shell-test text-test iso-test check screen iso run-iso disk clean FORCE

all: build

# The user programs are built first: the Keep embeds their ELF images.
user:
	cargo build --release -p user

# The boot image is a flat binary of the ELF file, starting at 1 MiB; its
# Multiboot header says where everything goes. The ELF file keeps the
# symbols, for debugging.
build: $(IMAGE)

$(IMAGE): user FORCE
	ROOK_USER_DIR=$(abspath $(USER_DIR)) cargo build --release -p keep
	mkdir -p build
	objcopy -O binary $(KERNEL) $(IMAGE)

# A disk for the Vault, with a few files on it. What you write there stays;
# delete it to start over. The tests have one of their own, always new.
disk: $(DISK)

$(DISK):
	mkdir -p build
	$(MKVAULT) $(DISK)

$(TEST_DISK): FORCE
	mkdir -p build
	$(MKVAULT) $(TEST_DISK)

# Updates for the tests, sealed by the development Round Table: the shell as
# a later release, and a program that starts and then does nothing.
updates: user
	mkdir -p $(UPDATES)
	ROOK_RELEASE=$(NEXT) CARGO_TARGET_DIR=target/next cargo build --release -p user --bin shell
	$(SEAL) shell $(NEXT) target/next/x86_64-unknown-none/release/shell $(UPDATES)/shell
	$(SEAL) shell $(NEXT) $(USER_DIR)/ward $(UPDATES)/silent

run: build $(DISK)
	$(QEMU) -kernel $(IMAGE) $(DRIVE) $(NET) -serial stdio

check:
	cargo fmt --check
	cargo clippy --release -- -D warnings
	cargo clippy --release -p seal -p vault --examples --target $(HOST) -- -D warnings
	cargo test -p abi -p courier -p crypto -p drawbridge -p net -p remedy -p seal -p signet -p vault --target $(HOST)
	python3 tools/check.py

# The QEMU suites don't depend on each other, so they run together.
test: build check updates $(TEST_DISK)
	$(MAKE) --no-print-directory -j4 --output-sync=target boot-test net-test shell-test text-test

boot-test:
	python3 tests/boot_test.py $(IMAGE) $(TEST_DISK)

net-test:
	python3 tests/net_test.py $(IMAGE)

shell-test:
	python3 tests/shell_test.py $(IMAGE)

text-test:
	python3 tests/shell_test.py $(IMAGE) --text

# The same through the BIOS and GRUB; needs what `make iso` needs.
iso-test: $(ISO) updates
	python3 tests/shell_test.py $(ISO)

screen: build $(TEST_DISK)
	python3 tools/screenshot.py $(IMAGE) $(TEST_DISK) build/screen.png

# A bootable GRUB ISO: GRUB loads the Keep as a Multiboot kernel and boots
# the shell (no disk or NIC assumed). For a BIOS VM such as Hyper-V Gen 1 or
# VirtualBox, or a PC; not only QEMU's -kernel.
iso: $(ISO)

$(ISO): build tools/grub.cfg
	rm -rf build/iso
	mkdir -p build/iso/boot/grub
	cp $(IMAGE) build/iso/boot/keep.bin
	cp tools/grub.cfg build/iso/boot/grub/grub.cfg
	grub-mkrescue --install-modules="multiboot normal all_video" -o $(ISO) build/iso
	@echo "built $(ISO)"

# Boot the ISO the way a real machine would: BIOS firmware, then GRUB, then
# the Keep — no -kernel shortcut. Serial log in this terminal.
run-iso: $(ISO)
	$(QEMU) -cdrom $(ISO) -serial stdio

clean:
	cargo clean
	rm -rf build

FORCE:
