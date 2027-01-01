#!/usr/bin/env python3
"""Check that nothing can run out of stack.

Usage: stack.py   (from the repository root, after `make build`)

Every stack has a fixed size and a guard below it, so a program that needs
more is stopped. That would be a way for a stranger on the network to bring
Gabriel down. So this follows every call in the machine code, adds up the
frames along the deepest path, and compares that with the stack there is.

It assumes the worst: a call through a pointer could go to any function whose
address is taken. What it can't see is how often functions call themselves in
a circle. Here only text formatting does, with small frames, and some room is
left for that.
"""
# The stacks are those of the tasks: each has one in ring 3, and a small one
# for the Keep. The boot stack isn't checked, as every boot needs as much of
# it as the last.
import re
import subprocess
import sys

PROGRAMS = "target/x86_64-unknown-none/release"
USERS = ["michael", "raphael", "gabriel", "vault", "shell", "check", "ward"]
LAYOUT = open("keep/src/arch/layout.rs", encoding="utf-8").read()
# Room that must stay free.
USER_MARGIN, KEEP_MARGIN = 32 * 1024, 2 * 1024
# Their addresses are taken, but not to call them from just anywhere: the CPU
# goes through the gates, a task begins at the entries, and one of the boot
# tests writes to `keep_main`.
NEVER_CALLED = re.compile(r"isr_|keep_entry|_start|__|keep::keep_main|keep::overflow")


def size_of(name):
    return int(re.search(rf"const {name}: u64 = (\d+) \* 1024;", LAYOUT)[1]) * 1024


class Function:
    def __init__(self, name):
        self.name = name
        self.frame = 8  # where to return to
        self.calls = set()
        self.calls_a_pointer = False
        self.names = set()  # every number in its code, as some are addresses


def objdump(path, *options):
    return subprocess.run(["objdump", *options, path], capture_output=True, text=True, check=True).stdout.splitlines()


def functions(path):
    """The functions in an ELF file, by address."""
    found, f, probing = {}, None, False
    for line in objdump(path, "-d", "-C", "--no-show-raw-insn"):
        if start := re.match(r"([0-9a-f]+) <(.*)>:$", line):
            f, probing = found.setdefault(int(start[1], 16), Function(start[2])), False
            continue
        code = re.match(r"\s*[0-9a-f]+:\s+(\S+)\s*(.*)", line)
        if not code:
            continue
        op, args = code.groups()
        f.names |= {int(n, 16) for n in re.findall(r"(?:\$0x|# )([0-9a-f]+)", args)}
        if op.startswith("push"):
            f.frame += 8
        elif size := op == "sub" and re.match(r"\$0x([0-9a-f]+),%r(11|sp)$", args):
            if size[2] == "11":
                # A large frame is taken a page at a time, in a loop that ends here.
                f.frame += int(size[1], 16)
                probing = True
            elif probing:
                probing = False  # one turn of that loop
            else:
                f.frame += int(size[1], 16)
        elif op in ("sub", "lea") and args.endswith(",%rsp") and not args.startswith("-0x"):
            sys.exit(f"stack: {path}: {f.name} has a frame of no fixed size: {line.strip()}")
        elif op.startswith(("call", "j")):
            if target := re.match(r"([0-9a-f]+)", args):
                f.calls.add(int(target[1], 16))
            else:
                f.calls_a_pointer = True
    return found


def words(path):
    """Every 8 bytes in the data, as some are addresses."""
    found = set()
    for line in objdump(path, "-s"):
        if dump := re.match(r" [0-9a-f]+ ((?:[0-9a-f]{2,8} ){1,4})", line):
            row = bytes.fromhex(dump[1])
            found |= {int.from_bytes(row[i:i + 8], "little") for i in range(0, len(row) - 7, 8)}
    return found


def deepest(path, entry):
    """The most stack that `entry` can need, and the calls that get there."""
    found = functions(path)
    numbers = words(path).union(*(f.names for f in found.values()))
    pointed_at = {at for at, f in found.items() if at in numbers and not NEVER_CALLED.match(f.name)}
    known, under_way = {}, set()

    def depth(at):
        if at in known or at in under_way or at not in found:
            return known.get(at, (0, []))
        f = found[at]
        under_way.add(at)
        targets = f.calls | (pointed_at if f.calls_a_pointer else set())
        below = max((depth(target) for target in targets - {at}), default=(0, []), key=lambda d: d[0])
        under_way.remove(at)
        known[at] = f.frame + below[0], [f] + below[1]
        return known[at]

    return depth(next(at for at, f in found.items() if f.name == entry))


def main():
    sys.setrecursionlimit(10_000)
    user, keep = size_of("USER_STACK_SIZE"), size_of("STACK_SIZE")
    # A fault in the middle of a call needs the Keep's stack a second time.
    checks = [(name, "_start", user - USER_MARGIN) for name in USERS] + [("keep", "isr_common", keep // 2 - KEEP_MARGIN)]
    needs, failed = {}, False
    for name, entry, room in checks:
        needs[name], path = deepest(f"{PROGRAMS}/{name}", entry)
        if needs[name] > room or "-v" in sys.argv:
            failed |= needs[name] > room
            print(f"stack: {name} can need {needs[name]} bytes of stack, and may use {room}:")
            print("\n".join(f"    {f.frame:8} {f.name[:140]}" for f in path if f.frame >= 256))
    if failed:
        sys.exit(1)
    most = max(USERS, key=needs.get)
    print(f"stack: {most} can need the most, {needs[most] >> 10} of {user >> 10} KiB; the Keep {needs['keep']} of {keep} bytes")


if __name__ == "__main__":
    main()
