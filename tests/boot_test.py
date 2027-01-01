#!/usr/bin/env python3
"""Boot tests for the Keep, run in QEMU without a window.

Usage: boot_test.py KERNEL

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

TIMEOUT = 30
PASSED, STOPPED = 33, 35

CASES = [
    (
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
            "[keep] user: loaded michael",
            "[keep] user: loaded check",
            "allocator sealed",
            "walls: no-user-execute on, no-user-access on, hide-tables on",
            "[keep] sched: task 1 (michael) ready in ring 3",
            "[keep] sched: timer on, 100 ticks a second",
            "[michael] supervisor, standing watch",
            "[check] running in ring 3",
            "[keep] entropy: CSPRNG seeded from the CPU (RDSEED)",
            "[check] entropy: random bytes drawn from the Keep, and they differ",
            "[check] crypto: SHA-2/3, ChaCha20-Poly1305, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA verified",
            "[check] drawbridge: authenticated session established and verified",
            "[check] drawbridge over IPC: sealed channel with the supervisor",
            "[michael] drawbridge: authenticated task 2, opened its sealed report",
            "[michael] task 2 is alive and well",
            "[vault] disk: write and read-back verified",
            "[vault] disk 256 blocks, filesystem has 3 file(s), 252 blocks free",
            "[vault] motd: The Keep holds. Rook stands watch.",
            "[vault] drawbridge: secure channel open with the client",
            "[check] vault: read, wrote and deleted a file over a sealed Drawbridge channel",
            "[gabriel] gabriel: ARP reply, gateway 10.0.2.2 is at",
            "[gabriel] gabriel: DHCP offer of 10.0.2.15, IPv4/UDP datagrams round-trip",
            "[gabriel] gabriel: network card sends and receives on a real link",
            "[keep] user: gabriel carried traffic on a real link",
            "[check] writs: the screen, devices, restarts and updates are all refused without one",
            "[check] all checks passed",
            "the ring-3 test program ran its checks and exited with 0",
            "[keep] user: ring 3 works",
            "[keep] selftest: passed",
        ],
    ),
    (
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
    (
        "a crashed ring-3 task is reloaded into its frames and restarted — Rook heals itself",
        "selftest test=restart",
        PASSED,
        [
            "[check] restart: generation 0, data mark 0x1234",
            "[check] restart: crashing to force a restart",
            "invalid opcode (vector 6)",
            "reloading its image and restarting it (generation 1)",
            # Generation 1 sees the .data marker back at its initial value:
            # the task's memory was re-initialised, not merely re-entered.
            "[check] restart: generation 1, data mark 0x1234",
            "[check] restart: the reloaded task runs with fresh memory",
            "[keep] restart: the reloaded task ran to completion; Rook healed itself",
        ],
    ),
    (
        "a fallen angel is restarted by the supervisor through a capability",
        "selftest test=supervise",
        PASSED,
        [
            "[check] restart: generation 0, data mark 0x1234",
            "[michael] supervisor, watching over an angel to heal it",
            "[michael] an angel has fallen; restarting it (restart 1)",
            "[check] restart: generation 1, data mark 0x1234",
            "[michael] the angel recovered and exited with 0",
            "[keep] supervise: Michael healed the fallen angel; Rook stands watch over itself",
        ],
    ),
    (
        "Raphael swaps the ward into a new image the Round Table sealed",
        "selftest test=update",
        PASSED,
        [
            "[ward] version 1 running, standing by for an update",
            "[raphael] the Round Table sealed this very image (Ed25519 + SLH-DSA, 2 of 3 seats)",
            "[raphael] the same seal with one bit changed is refused",
            "[raphael] update applied; the ward comes up anew",
            "[ward] version 2 running: new code, sealed by the Round Table",
            # Version 1 was blocked on this endpoint when it was swapped out.
            "[ward] heard both messages, in order, where version 1 was waiting",
            "[keep] update: the ward runs its sealed new version",
        ],
    ),
    (
        "Raphael refuses an image the seal is not for, and the ward is untouched",
        "selftest test=unsealed",
        PASSED,
        [
            "[ward] version 1 running, standing by for an update",
            "[raphael] REFUSED: the seal is for a different image; the ward stays as it is",
            "[keep] update: the unsealed image never ran, and the ward is untouched",
        ],
    ),
    (
        "the console boot runs the device-free self-check (the GRUB ISO path)",
        "selftest console",
        PASSED,
        [
            "[check] crypto: SHA-2/3, ChaCha20-Poly1305, X25519, Ed25519, ML-KEM-1024, ML-DSA-87, SLH-DSA verified",
            "[check] drawbridge over IPC: sealed channel with the supervisor",
            "[check] vault: skipped on the console boot (no disk assumed)",
            "[check] all checks passed",
            "[keep] selftest: passed",
        ],
    ),
    (
        "reading the null page faults and fails closed",
        "selftest test=null",
        STOPPED,
        ["[keep] test: reading address 0", "touching 0x0 (error 0x0); stopping"],
    ),
    (
        "writing to the Keep's code faults (W^X)",
        "selftest test=wx",
        STOPPED,
        ["[keep] test: writing to the Keep's code", "(error 0x3); stopping"],
    ),
    (
        "executing data faults (no-execute)",
        "selftest test=nx",
        STOPPED,
        ["[keep] test: executing data", "(error 0x11); stopping"],
    ),
    (
        "an interrupt with no gate fails closed",
        "selftest test=stray",
        STOPPED,
        [
            "[keep] test: raising an interrupt nothing handles",
            "general protection fault (vector 13)",
            "interrupt 0x40 arrived, and it has no gate",
        ],
    ),
    (
        "overflowing the boot stack hits its guard page and double-faults safely",
        "selftest test=stack",
        STOPPED,
        [
            "[keep] test: overflowing the stack",
            "double fault (vector 8)",
            "is in the guard page below the boot stack: a stack overflow",
        ],
    ),
    (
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


def run(kernel, cmdline, log):
    if os.path.exists(log):
        os.remove(log)
    command = [
        "qemu-system-x86_64", "-cpu", "max", "-kernel", kernel, "-append", cmdline,
        "-m", "128M", "-display", "none", "-no-reboot",
        "-serial", f"file:{log}",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        # A NE2000 NIC on QEMU's user network, so Gabriel has a card to drive.
        "-netdev", "user,id=n0",
        "-device", "ne2k_isa,netdev=n0",
    ]
    # Attach the Vault's disk image if it was built next to the kernel, so
    # the storage service has a disk to drive.
    disk = os.path.join(os.path.dirname(os.path.abspath(kernel)), "disk.img")
    if os.path.exists(disk):
        # A snapshot, so the cases can share the image and none changes it.
        command += ["-drive", f"file={disk},format=raw,if=ide,snapshot=on"]
    try:
        proc = subprocess.run(command, timeout=TIMEOUT)
        status = proc.returncode
    except subprocess.TimeoutExpired:
        status = None
    output = open(log, errors="replace").read() if os.path.exists(log) else ""
    return status, output


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    kernel = sys.argv[1]
    log_dir = os.path.join(os.path.dirname(os.path.abspath(kernel)), "test-logs")
    os.makedirs(log_dir, exist_ok=True)

    logs = [os.path.join(log_dir, f"case{i}.log") for i in range(len(CASES))]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        runs = list(pool.map(lambda case, log: run(kernel, case[1], log), CASES, logs))

    failures = 0
    for (name, _, want_status, want_lines), log, (status, output) in zip(CASES, logs, runs):
        problems = []
        if status is None:
            problems.append(f"timed out after {TIMEOUT}s")
        elif status != want_status:
            problems.append(f"exit status {status}, expected {want_status}")
        problems += [f"missing {line!r}" for line in want_lines if line not in output]
        if problems:
            failures += 1
            print(f"FAIL  {name}")
            for p in problems:
                print(f"      {p}")
            print(f"      serial log: {log}")
        else:
            print(f"ok    {name}")
    print(f"{len(CASES) - failures} of {len(CASES)} boot tests passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
