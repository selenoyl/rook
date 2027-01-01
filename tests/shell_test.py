#!/usr/bin/env python3
"""Shell test: type at Rook's console in QEMU and read the screen back.

Usage: shell_test.py KERNEL|ISO [--text] [--vga ADAPTER] [--save PNG]

Boots a kernel image directly, or an .iso the way a PC would, through the
BIOS and GRUB. --text is for VGA text mode, with a kernel. --vga picks
another of QEMU's display adapters, and --save saves the loading screen,
which needs Pillow. What a Rook is here, and how its screen is read, is in
machine.py.
"""
import argparse
import os
import sys
from functools import partial

from machine import NEXT, RELEASE, TRIAL_TIMEOUT, UPDATES, Bench, answers, last_line, only_a_prompt, run, shows

# The parts of the test. Each yields its steps: a name, and whether it worked.


def commands(bench):
    """The loading screen, and what the shell does without a disk."""
    m = bench.start(disk=False)
    lit = m.watch_loading(bench.args.save)
    yield f"the loading screen is right, {'cell for cell' if m.text else 'pixel for pixel'}", len(set(lit)) > 5
    yield "light runs out along its line, and gets there before the shell does", lit == sorted(lit) and lit[-1] == 1
    yield "then the shell has the screen, with the prompt at the top", m.wait_for(only_a_prompt)
    if m.iso:
        log = open(m.serial_log, errors="replace").read()
        yield "the screen is the one GRUB set up", "screen: graphics, from the boot loader" in log
    steps = [
        ("help lists the commands", "help\n", "bring the shell down"),
        ("Shift types capitals", "echo Hello Rook\n", "Hello Rook"),
        ("crypto checks out", "crypto\n", "match their vectors"),
        ("a Drawbridge handshake runs", "drawbridge\n", "agreed on a key"),
        ("a Great Seal verifies, and only for its image", "seal\n", "and for no other"),
        ("uptime counts", "uptime\n", "0h 00m"),
        ("Michael says who stands watch", "angels\n", "  shell       console     standing"),
        ("without a disk there are no files, and the shell says so", "files\n", "there is no disk"),
        ("without a network card there are no allies either", "castle tower\n", "there is no network card"),
        ("nor updates", "update\n", "there is no network card"),
        ("an unknown command is named", "siege\n", "no such command: siege"),
    ]
    for name, typed, want in steps:
        yield name, m.ask(typed, want)


def typing(bench):
    """Editing lines, and bringing the shell down."""
    m, up = bench.boot(disk=False)
    yield "the shell comes up without a disk", up
    m.type("echo ab")
    m.press("backspace")
    m.type("c\n")
    yield "Backspace erases", m.wait_for(lambda lines: "ac" in lines)
    m.type("echo one\necho two\n")
    m.press("up", "up", "down", "up")
    yield "the arrows recall lines", m.wait_for(lambda lines: last_line(lines) == "rook> echo one")
    m.press("ctrl-c")
    yield "Ctrl-C drops the line", m.wait_for(lambda lines: lines.count("one") == 1 and last_line(lines) == "rook>")
    room = m.cols - len("rook> ")
    m.type("x" * (room + 5))
    full = m.wait_for(lambda lines: last_line(lines) == "x" * 5)
    m.press(*["backspace"] * 8)
    yield "erasing crosses a wrapped line", full and m.wait_for(
        lambda lines: last_line(lines) == "rook> " + "x" * (room - 3))
    m.press("ctrl-l")

    for falls in (1, 2):
        m.type("crash\n")
        yield f"Michael brings the crashed shell back ({falls})", m.wait_for(answers(f"Falls so far: {falls}."))
    for _ in range(3):
        m.type("help\n")
        # The keyboard holds few keys while the shell is busy.
        m.wait_for(answers("bring the shell down"))
    m.type("echo still here\n")
    yield "and it still works, scrolled past the foot of the screen", m.wait_for(
        lambda lines: "still here" in lines and lines[-1] == "rook>")


def files(bench):
    """A blank disk becomes a Vault, and its files outlast a power cut."""
    with open(bench.disk, "wb") as f:
        f.truncate(4 << 20)
    m, up = bench.boot()
    yield "the shell comes up with a blank disk", up
    yield "a blank disk is called that", m.ask("disk\n", "the disk is blank")
    yield "format makes it a Vault", m.ask("format\n", "the disk is a Vault now")
    yield "but not twice", m.ask("format\n", "the disk is a Vault already")
    yield "a file is written from the lines typed", m.ask("write notes\nFeed the rook.\n\nRaise the bridge.\n.\n", "notes, 34 bytes")
    yield "or from the same line", m.ask("write a.draft one line\n", "a.draft, 9 bytes")
    m.type("clear\nwrite notes\nsomething else\n")
    m.wait_for(shows("something else"))
    m.press("ctrl-c")
    yield "Ctrl-C drops the text", m.wait_for(answers("^C"))
    yield "a file that isn't there is missed", m.ask("read castle\n", "castle: there is no such file")
    yield "files lists them by name", m.ask("files\n", "notes") and [
        line.split(maxsplit=1) for line in m.screen() if "bytes" in line] == [["a.draft", "9 bytes"], ["notes", "34 bytes"]]
    yield "remove deletes one", m.ask("rm a.draft\n", "a.draft is gone")
    m, up = bench.boot()
    yield "the shell comes up after a power cut", up
    yield "the files are as they were", m.ask("read notes\n", "Raise the bridge.") and [
        line for line in m.screen() if line][1:-1] == ["Feed the rook.", "Raise the bridge."]
    yield "and the deleted one stays gone", m.ask("disk\n", "You have 1 file in the Vault.")


def other_disks(bench):
    """Disks that another computer wrote: a Vault, and something else."""
    lines = [f"line {i}" for i in range(1, 101)]
    text = os.path.join(bench.work, "text")
    with open(text, "w") as f:
        f.write("\n".join(lines) + "\n\x1b[31m\x0cnot text")
    bench.make_vault(f"home/long={text}")
    m, up = bench.boot()
    yield "a Vault made on another computer opens", up and m.ask("read motd\n", "The Keep holds.")

    m.type("clear\nread long\n")
    more, seen = "-- any key for more, q to stop --", set()
    while m.wait_for(lambda lines: last_line(lines) in (more, "rook>") and not seen.issuperset(lines)):
        now = m.screen()
        seen.update(now)
        if last_line(now) != more:
            break
        m.press("spc")
    yield "a long file is shown a page at a time, and all of it", seen.issuperset(lines)
    yield "what isn't text in it does nothing to the screen", ".[31m.not text" in seen
    m.type("clear\nread long\n")
    m.wait_for(lambda lines: last_line(lines) == more)
    m.press("q")
    yield "and q stops it", m.wait_for(lambda lines: last_line(lines) == "rook>") and "line 100" not in m.screen()

    # As a PC's disk starts: code, a partition and a signature.
    foreign = bytearray(4 << 20)
    foreign[446:462] = bytes.fromhex("80010100078b3fc43f000000c1ff0f00")
    foreign[510:512] = b"\x55\xaa"
    with open(bench.disk, "wb") as f:
        f.write(foreign)
    m, up = bench.boot()
    yield "a disk with something else on it is called that", up and m.ask("disk\n", "something that isn't a Vault")
    yield "format refuses it", m.ask("format\n", "something that isn't a Vault")
    yield "nothing else touches it", m.ask("write notes x\n", "something that isn't a Vault") and m.ask(
        "rm notes\n", "something that isn't a Vault")
    m.stop()
    yield "and it is as it was, to the last byte", open(bench.disk, "rb").read() == foreign


def updates(bench):
    """Raphael prefers a newer shell on the disk, and never goes below one that worked."""
    newer = "releases/shell=" + os.path.join(UPDATES, "shell")
    magic, last = b"ROOKPKG1", os.path.getsize(os.path.join(UPDATES, "shell")) - 1
    bench.make_vault(newer)
    m, up = bench.boot()
    yield "a newer shell on the disk starts in place of the built-in one", up and m.ask("about\n", f"Rook {NEXT}")
    m, up = bench.boot()
    yield "and it does so again after a power cut", up and m.ask("about\n", f"Rook {NEXT}")
    m.stop()
    bench.change_disk(magic, last)
    m, refused = bench.boot(until=shows("This Rook is too old to start here."))
    yield "with one bit of it changed, nothing starts: the built-in one is too old now", refused and m.wait_for(
        shows(f"Rook {NEXT} has run on this machine"))

    bench.make_vault(newer)
    bench.change_disk(magic, last)
    m, up = bench.boot()
    yield "on a new machine the built-in one starts instead", up and m.ask("about\n", f"Rook {RELEASE}")


def silent_update(bench):
    """A newer shell that starts, and then does nothing."""
    bench.make_vault("releases/shell=" + os.path.join(UPDATES, "silent"))
    m, up = bench.boot(until=answers(f"Raphael went back to release {RELEASE}."), timeout=TRIAL_TIMEOUT)
    yield "a newer shell that never checks in makes way for the built-in one", up and m.ask("about\n", f"Rook {RELEASE}")
    m, up = bench.boot()
    yield "and isn't tried again", up


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1].removeprefix("Usage: "))
    parser.add_argument("image")
    parser.add_argument("--text", action="store_true")
    parser.add_argument("--vga", default="std")
    parser.add_argument("--save")
    args = parser.parse_args()
    if args.text and args.image.endswith(".iso"):
        parser.error("--text is for a kernel; an .iso picks its own mode")
    passed = run([commands, typing, files, other_disks, updates, silent_update], partial(Bench, args))
    if passed is None:
        sys.exit(1)
    print(f"all {passed} shell steps passed{' in text mode' if args.text else ''}")


if __name__ == "__main__":
    main()
