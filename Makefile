# Rook: build, run and test the Keep and its user programs.
#   make          build build/keep.bin
#   make run      boot it in a QEMU window (serial log in this terminal)
#   make pair     two of them on a network of their own, in a window each
#   make test     lints, review checks, and every test in QEMU
#   make screen   boot headless and save the screen to build/screen.png
#   make iso      build a bootable GRUB ISO (build/rook.iso) for a real VM
#   make run-iso  boot that ISO in QEMU through BIOS + GRUB (serial here)

KERNEL   := target/x86_64-unknown-none/release/keep
USER_DIR := target/x86_64-unknown-none/release
HOST     := x86_64-unknown-linux-gnu
IMAGE    := build/keep.bin
DISK     := build/vault.img
TEST_DISK := build/test.img
MKVAULT  := cargo run --quiet --release -p vault --example mkvault --target $(HOST) --
# What opens the disks that are made here.
PASSWORD := open sesame
SEAL     := cargo run --quiet --release -p seal --example great_seal --target $(HOST) --
ISO      := build/rook.iso
QEMU     := qemu-system-x86_64 -cpu max -m 128M -no-reboot
DRIVE    := -drive file=$(DISK),format=raw,if=ide
NET      := -netdev user,id=n0 -device ne2k_isa,netdev=n0

RELEASE  := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
# What the tests update to: a release that is yet to come.
NEXT     := 99.0.0
NEXT_DIR := target/next/x86_64-unknown-none/release
NEXT_CARGO := ROOK_RELEASE=$(NEXT) CARGO_TARGET_DIR=target/next ROOK_USER_DIR=$(abspath $(NEXT_DIR)) cargo
UPDATES  := build/updates

# Cargo's lines start with a +, so that all of them share make's job slots.

# What can be checked without QEMU.
CHECKS   := style lints example-lints host-test review
# Run parts that don't depend on each other at the same time.
TOGETHER := $(MAKE) --no-print-directory --output-sync=target

.PHONY: all build user updates ally run pair test boot-test net-test shell-test text-test iso-test check $(CHECKS) screen iso run-iso disk clean FORCE

all: build

# The user programs are built first: the Keep embeds their ELF images. The
# shell's is sealed like an update, so that other machines can have it.
user:
	+cargo build --release -p user
	+$(SEAL) shell $(RELEASE) $(USER_DIR)/shell $(USER_DIR)/shell.package

# The boot image is a flat binary of the ELF file, starting at 1 MiB; its
# Multiboot header says where everything goes. The ELF file keeps the
# symbols, for debugging.
build: $(IMAGE)

$(IMAGE): user FORCE
	+ROOK_USER_DIR=$(abspath $(USER_DIR)) cargo build --release -p keep
	mkdir -p build
	objcopy -O binary $(KERNEL) $(IMAGE)

# A disk for the Vault, with a few files on it. What you write there stays;
# delete it to start over. The tests have one of their own, always new.
disk: $(DISK)

$(DISK):
	mkdir -p build
	+$(MKVAULT) $(DISK) "$(PASSWORD)"

$(TEST_DISK): FORCE
	mkdir -p build
	+$(MKVAULT) --quick $(TEST_DISK) "$(PASSWORD)"

# What the tests update to, sealed by the development Round Table: the shell
# as a later release, a program that starts and then does nothing, and a boot
# image of that later release.
updates: user
	mkdir -p $(UPDATES)
	+$(SEAL) shell $(NEXT) $(USER_DIR)/ward $(UPDATES)/silent
	+$(NEXT_CARGO) build --release -p user
	+$(SEAL) shell $(NEXT) $(NEXT_DIR)/shell $(NEXT_DIR)/shell.package
	cp $(NEXT_DIR)/shell.package $(UPDATES)/shell
	+$(NEXT_CARGO) build --release -p keep
	objcopy -O binary $(NEXT_DIR)/keep $(UPDATES)/keep.bin

run: build $(DISK)
	$(QEMU) -kernel $(IMAGE) $(DRIVE) $(NET) -serial stdio

# Two Rooks on a network of their own, each with a new disk, and each with
# another kind of network card. The tower is a later release, so once they are
# allies, the cottage can update from it.
PAIR = $(QEMU) -name $(1) -append shell -serial file:build/$(1).log \
	-drive file=build/$(1).img,format=raw,if=ide \
	-netdev socket,id=n0,localaddr=127.0.0.1:$(2),udp=127.0.0.1:$(3) \
	-device $(5),netdev=n0,mac=52:54:00:12:34:$(4)

pair: build updates
	+$(MKVAULT) build/cottage.img "$(PASSWORD)"
	+$(MKVAULT) build/tower.img "$(PASSWORD)"
	$(call PAIR,cottage,7001,7002,01,ne2k_isa) -kernel $(IMAGE) & \
	$(call PAIR,tower,7002,7001,02,tulip) -kernel $(UPDATES)/keep.bin & \
	wait

check: user
	$(TOGETHER) -j4 $(CHECKS)

style:
	+cargo fmt --check

lints:
	+cargo clippy --release -- -D warnings

example-lints:
	+cargo clippy --release -p seal -p tidings -p vault --examples --target $(HOST) -- -D warnings

host-test:
	+cargo test -p abi -p courier -p crypto -p drawbridge -p gatehouse -p net -p remedy -p seal -p signet -p tidings -p vault --target $(HOST)

review:
	python3 tools/check.py

# A stand-in for another Rook, for the network test.
ally:
	+cargo build --release -p tidings --example ally --target $(HOST)

# The QEMU suites don't depend on each other, so they run together. But with
# all four at once, the clocks of so many machines may fall behind.
test: build
	$(TOGETHER) -j4 $(CHECKS) updates ally $(TEST_DISK)
	python3 tools/stack.py
	$(TOGETHER) -j3 boot-test net-test shell-test text-test

boot-test:
	python3 tests/boot_test.py $(IMAGE) $(TEST_DISK)

net-test:
	python3 tests/net_test.py $(IMAGE) $(UPDATES)/keep.bin

shell-test:
	python3 tests/shell_test.py $(IMAGE)

text-test:
	python3 tests/shell_test.py $(IMAGE) --text

# The same through the BIOS and GRUB, with each of three display adapters. It
# needs what `make iso` needs.
ISO_TESTS := iso-test-std iso-test-cirrus iso-test-vmware
.PHONY: $(ISO_TESTS)

iso-test: $(ISO) updates
	$(TOGETHER) -j3 $(ISO_TESTS)

$(ISO_TESTS): iso-test-%:
	python3 tests/shell_test.py $(ISO) --vga $*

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
