#!/usr/bin/env python3
"""Shell test: type at Rook's console in QEMU and read the screen back.

Usage: shell_test.py KERNEL|ISO [--text] [--vga ADAPTER] [--save PNG] [--only PART]...

Boots a kernel image directly, or an .iso the way a PC would, through the
BIOS and GRUB. --text is for VGA text mode, with a kernel. --vga picks
another of QEMU's display adapters, --save saves the loading screen, which
needs Pillow, and --only runs just one part. What a Rook is here, and how its screen is read, is in
machine.py.
"""
import argparse
import hashlib
import os
import re
import sys
import time
import zlib
from functools import partial

from machine import (BLOCK, DATA, FIRST_BLOCK, KNOWN_KEY, LOCK_TIMEOUT, NEXT, PASSWORD, RELEASE, TRIAL_TIMEOUT, UPDATES,
                     Bench, answers, last_line, only_a_prompt, parts_of, run, shows, wait_until)

# What the shell says when there is more than fits on the screen.
MORE = "-- any key for more, q to stop --"
# What the porter says when a password doesn't open the Vault.
WRONG, WRONG_AGAIN = "That is not the password.", "That is not the password. The spare key works here too."

# In the file of a Round Table, where its seats start, and how long each is: see seal/src/lib.rs.
TABLE_START, SEAT = 18, 64

# What a spare key looks like.
SPARE = r"([0-9A-HJKMNP-TV-Z]{5}-?){5}"


# The parts of the test. Each yields its steps: a name, and whether it worked.


def help_lists(m):
    """Have the shell list its commands. On a text screen that is more than a page."""
    m.type("help\n")
    m.wait_for(lambda lines: last_line(lines) in ("rook>", MORE) and shows("clear the screen")(lines))
    if last_line(m.screen()) == MORE:
        m.press("spc")
    return m.wait_for(answers("bring the shell down"))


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
    yield "help lists the commands", help_lists(m)
    steps = [
        ("Shift types capitals", "echo Hello Rook\n", "Hello Rook"),
        ("crypto checks out", "crypto\n", "match their vectors"),
        ("a Drawbridge handshake runs", "drawbridge\n", "agreed on a key"),
        ("uptime counts", "uptime\n", "0h 00m"),
        ("Michael says who stands watch", "angels\n", "  shell       console     standing"),
        ("without a disk there are no files, and the shell says so", "files\n", "there is no disk"),
        ("nor is there anything to lock", "lock\n", "there is no disk"),
        ("nor a Round Table, so nothing can be sealed", "seal\n", "there is no disk"),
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
        help_lists(m)
    m.type("echo still here\n")
    yield "and it still works, scrolled past the foot of the screen", m.wait_for(
        lambda lines: "still here" in lines and lines[-1] == "rook>")


def files(bench):
    """A blank disk becomes a Vault, and its files outlast a power cut. It takes as long
    to open as a real one."""
    bench.write_disk(bytes(4 << 20))
    m, up = bench.boot()
    yield "the shell comes up with a blank disk, and asks for no password", up
    yield "a blank disk is called that", m.ask("disk\n", "the disk is blank")
    m.type("clear\nformat\n")
    m.wait_for(shows("New password:"))
    m.type("barley\n")
    yield "format wants a password, and not too short a one", m.wait_for(shows("a password has 8 to 128 characters"))
    m.type("open barley\nopen sesame\n")
    yield "nor one that is mistyped", m.wait_for(shows("Those were not the same."))
    m.press("ctrl-c")
    yield "Ctrl-C drops it", m.wait_for(answers("^C")) and m.ask("disk\n", "the disk is blank")
    m.type("clear\nformat\n")
    m.wait_for(shows("New password:"))
    m.type(f"{PASSWORD}\n{PASSWORD}\n")
    handed_over = m.wait_for(shows("Press Enter when you have it."), LOCK_TIMEOUT)
    spare = next((line.strip() for line in m.screen() if re.fullmatch(SPARE, line.strip())), "")
    yield "with a good one the disk is a Vault, and there is a spare key to write down", handed_over and spare
    m.press("ret")
    yield "which is off the screen after that", m.wait_for(answers("the disk is a Vault now")) and not shows(spare)(m.screen())
    yield "and there is no formatting it twice", m.ask("format\n", "the disk is a Vault already")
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
    m.stop()
    disk = open(bench.disk, "rb").read()
    yield "without the password, nobody finds a name or a word of them on the disk", not any(
        word in disk for word in (b"notes", b"draft", b"Feed", b"Raise", b"one line"))
    bench.password = PASSWORD
    m, up = bench.boot()
    yield "after a power cut, the password brings the shell up", up
    yield "the files are as they were", m.ask("read notes\n", "Raise the bridge.") and [
        line for line in m.screen() if line][1:-1] == ["Feed the rook.", "Raise the bridge."]
    yield "and the deleted one stays gone", m.ask("disk\n", "You have 1 file in the Vault.")


def password(bench):
    """Only the password opens the Vault, and the spare key. Once it is locked, the
    machine has forgotten what was in it."""
    spare = bench.make_vault()
    m = bench.start()
    yield "Rook asks for the password, below the crest", m.wait_below_the_crest("Password")
    yield "and until it has that, it starts no shell and holds no key", "[raphael] shell:" not in m.log() and not m.holds(
        *parts_of(KNOWN_KEY))
    m.type("Open Barley")
    yield "what is typed shows as stars", m.wait_below_the_crest("Password", "*" * 11)
    m.press("tab")
    yield "or as it is, after Tab", m.wait_below_the_crest("Password", "Open Barley")
    m.press("tab", *["backspace"] * 6, "ret")
    yield "a wrong one is refused", m.wait_below_the_crest(WRONG)
    m.press("caps_lock")
    m.type(PASSWORD + "\n")
    yield "the right one brings the shell up, even with Caps Lock on", m.wait_for(only_a_prompt, LOCK_TIMEOUT)
    m.press("caps_lock")
    yield "and then there are the files, and a key for them", m.ask("read angels\n", "Gabriel speaks.") and m.holds(
        KNOWN_KEY)

    m.type("lock\n")
    yield "lock asks for the password again", m.wait_below_the_crest("Password")
    yield "and the machine holds no key, no password and nothing from a file any more", wait_until(
        lambda: not m.holds(*parts_of(KNOWN_KEY), b"Open Barley", b"Gabriel speaks."), 5)
    for wrong in (WRONG, WRONG):
        m.type("open barley\n")
        m.wait_below_the_crest(wrong)
    m.type("open barley\n")
    yield "after the third wrong one, the next has to wait", m.wait_for(
        lambda lines: lines and lines[-1].startswith("Next try in"), LOCK_TIMEOUT, m.below_the_crest)
    m.type("too soon")
    yield "and nothing counts that is typed meanwhile", m.wait_below_the_crest(WRONG_AGAIN)
    m.type(spare.lower().replace("-", " ") + "\n")
    yield "the spare key opens the Vault too", m.wait_for(only_a_prompt, LOCK_TIMEOUT)

    def change(command, *answers_to_it):
        m.type(f"clear\n{command}\n")
        m.wait_for(lambda lines: ":" in last_line(lines))
        m.type("".join(line + "\n" for line in answers_to_it))

    def lock_and_try(*words):
        """Lock the Vault and try these. Returns whether only the last one opened it."""
        m.type("clear\nlock\n")
        m.wait_below_the_crest("Password")
        for word in words[:-1]:
            m.type(word + "\n")
            if not m.wait_below_the_crest(WRONG):
                return False
        m.type(words[-1] + "\n")
        return m.wait_for(only_a_prompt, LOCK_TIMEOUT)

    other = "a bridge too far"
    change("password", "open barley", other, other)
    yield "the password can't be changed without it", m.wait_for(answers("that is not the password"), LOCK_TIMEOUT)
    change("password", PASSWORD, other, other)
    yield "but with it", m.wait_for(answers("the password is changed"), LOCK_TIMEOUT)
    yield "then the old one opens nothing any more, and the new one does", lock_and_try(PASSWORD, other)
    yield "and nothing remembers how it goes", wait_until(lambda: not m.holds(*parts_of(other.encode())), 5)
    change("spare", other)
    m.wait_for(shows("Press Enter when you have it."), LOCK_TIMEOUT)
    new = next((line.strip() for line in m.screen() if re.fullmatch(SPARE, line.strip())), "")
    m.press("ret")
    yield "there can be a new spare key too", new not in ("", spare) and m.wait_for(answers("opens nothing any more"))
    yield "and then the old one is no use", lock_and_try(spare, new)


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
    seen = set()
    while m.wait_for(lambda lines: last_line(lines) in (MORE, "rook>") and not seen.issuperset(lines)):
        now = m.screen()
        seen.update(now)
        if last_line(now) != MORE:
            break
        m.press("spc")
    yield "a long file is shown a page at a time, and all of it", seen.issuperset(lines)
    yield "what isn't text in it does nothing to the screen", ".[31m.not text" in seen
    m.type("clear\nread long\n")
    m.wait_for(lambda lines: last_line(lines) == MORE)
    m.press("q")
    yield "and q stops it", m.wait_for(lambda lines: last_line(lines) == "rook>") and "line 100" not in m.screen()

    # As a PC's disk starts: code, a partition and a signature.
    foreign = bytearray(4 << 20)
    foreign[446:462] = bytes.fromhex("80010100078b3fc43f000000c1ff0f00")
    foreign[510:512] = b"\x55\xaa"
    bench.write_disk(foreign)
    m, up = bench.boot()
    yield "a disk with something else on it is called that", up and m.ask("disk\n", "something that isn't a Vault")
    yield "format refuses it", m.ask("format\n", "something that isn't a Vault")
    yield "nothing else touches it", m.ask("write notes x\n", "something that isn't a Vault") and m.ask(
        "rm notes\n", "something that isn't a Vault")
    m.stop()
    yield "and it is as it was, to the last byte", open(bench.disk, "rb").read() == foreign

    # As Rook 0.11 left its disks. They weren't encrypted.
    old = b"ROOKVLT2".ljust(BLOCK, b"\x07").ljust(4 << 20, b"\0")
    bench.write_disk(old)
    m, up = bench.boot(until=answers("This one needs a blank disk."))
    yield "a Vault from before they were encrypted is called that, as soon as the shell is there", up and shows(
        "a Vault of an older Rook")(m.screen())
    yield "nothing touches that either", m.ask("format\n", "a Vault of an older Rook") and m.ask(
        "write notes x\n", "a Vault of an older Rook")
    m.stop()
    yield "so an older Rook could still read it", open(bench.disk, "rb").read() == old


def tampering(bench):
    """Someone had the disk, and changed something on it."""
    bench.make_vault()
    # The files are all in a row, in a block each: motd, readme and angels.
    bench.change_disk(FIRST_BLOCK + 1)
    m, up = bench.boot()
    altered = "what is on the disk is not what Rook wrote there"
    yield "a file that was changed can't be read", up and m.ask("read readme\n", altered)
    yield "the others can", m.ask("read motd\n", "The Keep holds.") and m.ask("read angels\n", "Gabriel speaks.")
    m.stop()

    bench.make_vault()
    with open(bench.disk, "r+b") as f:
        copies = [bytearray(f.read(BLOCK * FIRST_BLOCK // 2)) for _ in range(2)]
        # Files that look older than they are, in the newest copy of the directory.
        newest = max(range(2), key=lambda i: int.from_bytes(copies[i][8:16], "little"))
        copy = copies[newest]
        copy[BLOCK + 40] ^= 1
        copy[208:212] = bytes(4)
        copy[208:212] = zlib.crc32(copy).to_bytes(4, "little")
        f.seek(newest * len(copy))
        f.write(copy)
    m, up = bench.boot(until=answers(altered))
    yield "a directory that was changed opens with no password, and the shell says why", up
    yield "and there are no files then", m.ask("read motd\n", altered) and m.ask("write notes x\n", altered)

    bench.make_vault()
    m = bench.start(disk_speed=40)
    yield "while a disk takes long to answer, Rook says so", m.wait_below_the_crest("Waiting for the disk...")
    yield "and then it asks for the password", m.unlock() and m.wait_for(only_a_prompt, LOCK_TIMEOUT)


def updates(bench):
    """Raphael prefers a newer shell on the disk, and never goes below one that worked."""
    release, forged = os.path.join(UPDATES, "shell"), os.path.join(bench.work, "forged")
    bench.make_vault(f"releases/shell={release}")
    m, up = bench.boot()
    yield "a newer shell on the disk starts in place of the built-in one", up and m.ask("about\n", f"Rook {NEXT}")
    m, up = bench.boot()
    yield "and it does so again after a power cut", up and m.ask("about\n", f"Rook {NEXT}")
    m.stop()
    # After the three files that are on every disk.
    bench.change_disk(FIRST_BLOCK + 3 + os.path.getsize(release) // DATA)
    m, refused = bench.boot(until=shows("This Rook is too old to start here."))
    yield "with one bit of it changed, nothing starts: the built-in one is too old now", refused and m.wait_for(
        shows(f"Rook {NEXT} has run on this machine"))

    package = bytearray(open(release, "rb").read())
    package[-1] ^= 1
    with open(forged, "wb") as f:
        f.write(package)
    bench.make_vault(f"releases/shell={forged}")
    m, up = bench.boot()
    yield "one that isn't what the Round Table sealed isn't started", up and m.ask("about\n", f"Rook {RELEASE}")


def sealing(bench):
    """A Rook that has a seat at a Round Table approves its own release. How two of them
    get there is in the network test. This Table is the one to practice with, from
    seal/examples/great_seal.rs, where one seat is enough."""
    table, secret = os.path.join(UPDATES, "quick-table"), hashlib.sha3_256(b"practice seat 0").digest()
    seat = open(table, "rb").read()[TABLE_START:][:SEAT]
    for name, contents in ("secret", secret), ("seat", b"ROOKSEAT" + seat + b"tower".ljust(32, b"\0")):
        with open(os.path.join(bench.work, name), "wb") as f:
            f.write(contents)
    bench.make_vault(f"table/table={table}", f"table/seat={bench.work}/seat", f"seat/seat={bench.work}/secret")
    m, up = bench.boot()
    yield "a Rook says which Round Table it goes by", up and m.ask(
        "table\n", "3 seats, and one of them is this Rook's. Any of them can approve an update.")

    def asks_first(command, what):
        m.type(f"clear\n{command}\n")
        return m.wait_for(lambda lines: shows(what)(lines) and last_line(lines) == "Password:")

    what = f"This approves release {RELEASE} of the shell"
    yield "seal says what it is about to approve, and asks for the password", asks_first("seal", what)
    m.type("open barley\n")
    yield "which has to be the right one", m.wait_for(
        lambda lines: shows("that is not the password")(lines) and last_line(lines) == "Password:", LOCK_TIMEOUT)
    m.press("ctrl-c")
    yield "without it nothing is sealed", m.wait_for(answers("Nothing has changed."))
    again = asks_first("seal", what)
    m.type(PASSWORD + "\n")
    yield "with it the release is", again and m.wait_for(answers("the release is sealed"), LOCK_TIMEOUT)
    m.type("clear\nlock\n")
    yield "once it is locked, nothing remembers the secret of its seat", m.wait_below_the_crest("Password") and wait_until(
        lambda: not m.holds(*parts_of(secret)), 5)
    m.type(PASSWORD + "\n")
    open_again = m.wait_for(only_a_prompt, LOCK_TIMEOUT)
    yield "leave asks for the password too", open_again and asks_first("leave", "gives up its seat there for good")
    m.type(PASSWORD + "\n")
    yield "and then there is no Round Table any more, and no seat", m.wait_for(
        answers("this Rook has no Round Table any more"), LOCK_TIMEOUT) and m.ask(
        "table\n", "no Round Table yet") and m.ask("seal\n", "there is no Round Table here yet")


def silent_update(bench):
    """A newer shell that starts, and then does nothing."""
    bench.make_vault("releases/shell=" + os.path.join(UPDATES, "silent"))
    m, up = bench.boot(until=answers(f"Raphael went back to release {RELEASE}."), timeout=TRIAL_TIMEOUT)
    yield "a newer shell that never checks in makes way for the built-in one", up and m.ask("about\n", f"Rook {RELEASE}")
    removed = wait_until(lambda: "[raphael] shell: removed the release in the Vault" in m.log())
    m, up = bench.boot()
    yield "and isn't tried again", removed and up


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1].removeprefix("Usage: "))
    parser.add_argument("image")
    parser.add_argument("--text", action="store_true")
    parser.add_argument("--vga", default="std")
    parser.add_argument("--save")
    parser.add_argument("--only", action="append")
    args = parser.parse_args()
    if args.text and args.image.endswith(".iso"):
        parser.error("--text is for a kernel; an .iso picks its own mode")
    parts = [commands, files, password, sealing, updates, silent_update, typing, other_disks, tampering]
    passed = run([part for part in parts if part.__name__ in (args.only or [part.__name__])], partial(Bench, args))
    if passed is None:
        sys.exit(1)
    print(f"all {passed} shell steps passed{' in text mode' if args.text else ''}")


if __name__ == "__main__":
    main()
