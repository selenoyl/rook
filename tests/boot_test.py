#!/usr/bin/env python3
"""Boot tests for the Keep, run in QEMU without a window.

Usage: boot_test.py KERNEL DISK

Each case boots the Keep with a kernel command line, waits for it to exit
QEMU through the isa-debug-exit device, and checks the exit status and
the serial log. QEMU exits with (code << 1) | 1: 33 means the Keep
reported success, 35 that it stopped on a failure. As many cases run at
once as there are CPUs.
"""
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

TIMEOUT = 30
PASSED, STOPPED = 33, 35


class Case(NamedTuple):
    name: str
    words: str
    status: int
    lines: list
    card: str = "ne2k_isa"


CASES = [
    Case(
        "boots, raises the ring-0/3 walls, runs ring 3, and passes its self-test",
        "selftest",
        PASSED,
        [
            "[keep] Rook Keep v",
            "[keep] memory: 127 MiB usable",
            "[keep] gdt: ring-0 and ring-3 segments",
            "[keep] idt: 32 exception gates, plus timer, yield, syscall and spurious",
            "[keep] self-check: passed",
            "[keep] memory: own page tables loaded",
            "[keep] user: task 1 (michael) ready in ring 3",
            "allocator sealed",
            "walls: no-user-execute on, no-user-access on, hide-tables on",
            "[keep] sched: timer on, 100 ticks a second",
            "[michael] supervisor, standing watch",
            "[check] running in ring 3",
            "[keep] entropy: CSPRNG fed from the CPU (RDSEED)",
            "[check] entropy: random bytes drawn from the Keep, and they differ",
            "[check] crypto: SHA-2/3, ChaCha20-Poly1305, Argon2id, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA verified",
            "[check] drawbridge: authenticated session established and verified",
            "[check] messages: up to 8 KiB arrive whole, and no wait outlasts its limit",
            "[peer] running, in place of another program",
            "[check] updates: a running task was swapped for another, and brought back",
            "[check] michael: 2 angels are on his list",
            "[vault] locked",
            "[check] vault: it was locked, and only its password opened it",
            "[vault] open: 3 files, 3888 KiB free of 3889",
            "[check] vault: read a file, and wrote and removed one of 100,000 bytes",
            "[gabriel] the network card, an NE2000, is 52:54:00:12:34:56",
            "[check] gabriel: he drives the network card, and keeps his allies to himself",
            "[check] writs: the screen, devices, restarts and updates are all refused without one",
            "[check] all checks passed",
            "the ring-3 test program ran its checks, and all of them passed",
            "[keep] user: ring 3 works",
            "[keep] selftest: passed",
        ],
    ),
    Case(
        "a ring-3 task that crashes is ended, and the Keep keeps running",
        "selftest test=crash",
        PASSED,
        [
            "[check] crashing on purpose",
            "invalid opcode (vector 6)",
            "ending the task",
            "the Keep ended it, and Michael is still on watch",
            "[keep] user: ring 3 works",
            "[keep] selftest: passed",
        ],
    ),
    Case(
        "Michael starts a fallen angel again, with its memory as new",
        "selftest test=supervise",
        PASSED,
        [
            "[check] fall 0: the mark in memory is 0x1234",
            "invalid opcode (vector 6)",
            "[michael] check has fallen; starting it again (fall 1)",
            # The first run overwrote the mark, so its memory was set up anew.
            "[check] fall 1: the mark in memory is 0x1234",
            "[keep] supervise: Michael healed the fallen angel; Rook stands watch over itself",
        ],
    ),
    Case(
        "the console boot runs the device-free self-check (the GRUB ISO path)",
        "selftest console",
        PASSED,
        [
            "[check] crypto: SHA-2/3, ChaCha20-Poly1305, Argon2id, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA verified",
            "[check] messages: up to 8 KiB arrive whole, and no wait outlasts its limit",
            "[check] vault and gabriel: skipped, as this boot assumes no devices",
            "[check] all checks passed",
            "[keep] selftest: passed",
        ],
    ),
    Case(
        "a card that reaches memory by itself can't be told where, and loses nothing",
        "selftest test=card",
        PASSED,
        [
            "[check] card: frames arrive whole, and the lists and their places are out of reach",
            "[check] all checks passed",
            "[keep] selftest: passed",
        ],
        "tulip",
    ),
    Case(
        "reading the null page faults and fails closed",
        "selftest test=null",
        STOPPED,
        ["[keep] test: reading address 0", "touching 0x0 (error 0x0); stopping"],
    ),
    Case(
        "writing to the Keep's code faults (W^X)",
        "selftest test=wx",
        STOPPED,
        ["[keep] test: writing to the Keep's code", "(error 0x3); stopping"],
    ),
    Case(
        "executing data faults (no-execute)",
        "selftest test=nx",
        STOPPED,
        ["[keep] test: executing data", "(error 0x11); stopping"],
    ),
    Case(
        "an interrupt with no gate fails closed",
        "selftest test=stray",
        STOPPED,
        [
            "[keep] test: raising an interrupt nothing handles",
            "general protection fault (vector 13)",
            "interrupt 0x40 arrived, and it has no gate",
        ],
    ),
    Case(
        "overflowing the boot stack hits its guard page and double-faults safely",
        "selftest test=stack",
        STOPPED,
        [
            "[keep] test: overflowing the stack",
            "double fault (vector 8)",
            "is in the guard page below the boot stack: a stack overflow",
        ],
    ),
    Case(
        "overflowing a kernel task's stack hits its guard and stops the machine",
        "selftest test=taskstack",
        STOPPED,
        [
            "[keep] test: overflowing a kernel task's stack",
            "double fault (vector 8)",
            "is in the guard below task 2's stack: a stack overflow",
            "[keep] trap: task 2 (overflow) was running",
        ],
    ),
]


def run(kernel, disk, case, log):
    if os.path.exists(log):
        os.remove(log)
    command = [
        "qemu-system-x86_64", "-cpu", "max", "-kernel", kernel, "-append", case.words,
        "-m", "128M", "-display", "none", "-no-reboot",
        "-serial", f"file:{log}",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        # A network card on QEMU's user network, so Gabriel has one to drive.
        "-netdev", "user,id=n0",
        "-device", f"{case.card},netdev=n0",
        # A snapshot, so the cases can share the disk and none changes it.
        "-drive", f"file={disk},format=raw,if=ide,snapshot=on",
    ]
    try:
        proc = subprocess.run(command, timeout=TIMEOUT)
        status = proc.returncode
    except subprocess.TimeoutExpired:
        status = None
    output = open(log, errors="replace").read() if os.path.exists(log) else ""
    return status, output


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    kernel, disk = sys.argv[1:]
    log_dir = os.path.join(os.path.dirname(os.path.abspath(kernel)), "test-logs")
    os.makedirs(log_dir, exist_ok=True)

    logs = [os.path.join(log_dir, f"case{i}.log") for i in range(len(CASES))]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        runs = list(pool.map(lambda case, log: run(kernel, disk, case, log), CASES, logs))

    failures = 0
    for case, log, (status, output) in zip(CASES, logs, runs):
        problems = []
        if status is None:
            problems.append(f"timed out after {TIMEOUT}s")
        elif status != case.status:
            problems.append(f"exit status {status}, expected {case.status}")
        problems += [f"missing {line!r}" for line in case.lines if line not in output]
        if problems:
            failures += 1
            print(f"FAIL  {case.name}")
            for p in problems:
                print(f"      {p}")
            print(f"      serial log: {log}")
        else:
            print(f"ok    {case.name}")
    print(f"{len(CASES) - failures} of {len(CASES)} boot tests passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
