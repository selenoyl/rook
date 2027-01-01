#!/usr/bin/env python3
"""Shell test: type at Rook's console in QEMU and read the screen back.

Usage: shell_test.py KERNEL|ISO [--text] [--vga ADAPTER] [--save PNG]

Boots a kernel image directly, or an .iso the way a PC would, through the
BIOS and GRUB. Keys go in through QEMU's emulated PS/2 keyboard, and the
screen is read back from its display, so this covers the whole path a
person uses. In graphics it recognizes the Keep's letters in the pixels; in
VGA text mode (--text, for a kernel) it reads the text buffer. --vga picks
another of QEMU's display adapters, and --save saves the loading screen,
which needs Pillow.

The disks are made with vault/examples/mkvault.rs, and hold updates from
`make updates`. `make` builds both first.
"""
import argparse
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

BOOT_TIMEOUT = 20
STEP_TIMEOUT = 15
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ASSETS = os.path.join(ROOT, "keep/assets")
MKVAULT = os.path.join(ROOT, "target/x86_64-unknown-linux-gnu/release/examples/mkvault")
UPDATES = os.path.join(ROOT, "build/updates")

# The release that the boot image holds, and the one `make updates` makes.
RELEASE = re.search(r'^version = "(.*)"', open(os.path.join(ROOT, "Cargo.toml")).read(), re.M)[1]
NEXT = "99.0.0"
# How long Raphael gives a new release to check in, and some time to boot.
TRIAL_TIMEOUT = 30

# The graphics screen: see keep/src/screen.rs and tools/screen_art.py.
FIELD, GOLD = (0x15, 0x17, 0x1B), (0xF2, 0xC2, 0x30)
WIDTH, HEIGHT = 1024, 768
COLS, ROWS, LEFT, TOP, CELL_W, CELL_H = 98, 37, 22, 14, 10, 20
# The text screen, and its colors.
TEXT_COLS, TEXT_ROWS = 80, 25
TEXT_GOLD_DEEP, TEXT_GOLD_DARK, TEXT_GOLD, TEXT_WHITE = 1, 2, 3, 15
# The loading screen: see keep/src/banner.rs. How much lower its art is than
# it was made, in pixels and in rows of text, and how the text one looks.
LOADING_DOWN, TEXT_LOADING_DOWN = 148, 5
CREST_ROWS, CREST_COLS = 11, 22
TEXT_NAME = "R  O  O  K"
TEXT_MOTTO = "Nisi Dominus custodierit civitatem, frustra vigilat qui custodit eam."
TEXT_LINE, TEXT_LINE_HALF = 0xC4, 28

KEY_NAMES = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", ",": "comma", "/": "slash"}


class Machine:
    def __init__(self, args, disk=None):
        self.text = args.text
        self.iso = args.image.endswith(".iso")
        self.cols = TEXT_COLS if self.text else COLS
        self.letters = letters()
        self.loading_screen = text_loading_screen() if self.text else loading_screen()
        self.rows = {}
        self.work = tempfile.mkdtemp(prefix="rook-shell-")
        self.dump = os.path.join(self.work, "screen.ppm")
        self.serial_log = os.path.join(self.work, "serial.log")
        monitor = os.path.join(self.work, "monitor.sock")
        words = "shell text" if self.text else "shell"
        boot = ["-boot", "d", "-cdrom", args.image] if self.iso else ["-kernel", args.image, "-append", words]
        drive = ["-drive", f"file={disk},format=raw,if=ide,index=0"] if disk else []
        self.qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-cpu", "max", "-m", "128M", "-display", "none", "-no-reboot",
             "-vga", args.vga, "-serial", f"file:{self.serial_log}", "-monitor", f"unix:{monitor},server,nowait",
             *boot, *drive])
        deadline = time.time() + 10
        while True:
            try:
                self.monitor = socket.socket(socket.AF_UNIX)
                self.monitor.connect(monitor)
                break
            except OSError:
                self.monitor.close()
                if time.time() > deadline:
                    self.stop()
                    raise
                time.sleep(0.05)
        self.monitor.settimeout(10)
        self._reply()

    def _reply(self):
        data = b""
        while not data.endswith(b"(qemu) "):
            chunk = self.monitor.recv(65536)
            if not chunk:
                raise OSError("QEMU closed its monitor")
            data += chunk
        return data.decode(errors="replace")

    def command(self, line):
        self.monitor.sendall(line.encode() + b"\n")
        return self._reply()

    def press(self, *keys):
        for key in keys:
            self.command(f"sendkey {key} 20")
            time.sleep(0.05)  # the shell looks at the keyboard every 10 ms

    def type(self, text):
        for c in text:
            self.press(f"shift-{c.lower()}" if c.isupper() else KEY_NAMES.get(c, c))

    def picture(self):
        """The screen as a Pillow image."""
        from PIL import Image
        self.command(f"screendump {self.dump}")
        return Image.open(self.dump).copy()

    def text_cells(self):
        """The text screen's cells, a character and a color byte each."""
        dump = self.command(f"xp /{TEXT_COLS * TEXT_ROWS}hx 0xb8000")
        return [int(h, 16) for h in re.findall(r"0x([0-9a-f]{4})\b", dump.split("\n", 1)[1])]

    def pixels(self):
        """The graphics screen as bytes, 3 for each pixel. Empty in any other mode."""
        self.command(f"screendump {self.dump}")
        with open(self.dump, "rb") as f:
            header = b"".join(f.readline() for _ in range(3)).split()
            # QEMU shows its Cirrus adapter one line short.
            graphics = header in ([b"P6", b"1024", lines, b"255"] for lines in (b"768", b"767"))
            return f.read() if graphics else b""

    def screen(self):
        """The lines of text on the screen. None in any other mode, or on the loading screen."""
        art, _, _ = self.loading_screen
        cells = self.text_cells() if self.text else self.pixels()
        if not cells or cells[:len(art)] == art:
            return []
        if not self.text:
            return [self.read_row(cells, row) for row in range(ROWS)]
        text = "".join(chr(c & 0xFF) if 0x20 <= c & 0xFF < 0x7F else "#" for c in cells)
        return [text[i:i + TEXT_COLS].rstrip() for i in range(0, len(text), TEXT_COLS)]

    def read_row(self, pixels, row):
        """The text in a row of cells, with "#" for anything but a letter."""
        line = WIDTH * 3
        top = (TOP + row * CELL_H) * line
        strip = pixels[top:top + CELL_H * line]
        # Most rows look just as they did last time.
        before, text = self.rows.get(row, (None, None))
        if strip != before:
            text = ""
            for col in range(COLS):
                left = (LEFT + col * CELL_W) * 3
                cell = b"".join(strip[at:at + CELL_W * 3] for at in range(left, CELL_H * line, line))
                # The cursor is a gold line under a cell, over whatever is there.
                under = cell[-2 * CELL_W * 3:]
                if under == bytes(GOLD) * (2 * CELL_W):
                    cell = cell[:-len(under)] + bytes(FIELD) * (2 * CELL_W)
                text += self.letter(strokes(cell))
            text = text.rstrip()
            self.rows[row] = strip, text
        return text

    def letter(self, shape):
        """The letter with these strokes, or "#". In some colors a pixel or two come out differently."""
        if shape not in self.letters:
            near = (c for known, c in self.letters.items() if sum(a != b for a, b in zip(known, shape)) <= 2)
            self.letters[shape] = next(near, "#")
        return self.letters[shape]

    def watch_loading(self, save=None):
        """Watch the loading screen until it has been gone for half a second. Returns how
        far its line was lit each time that the screen was right, to the last pixel."""
        before, lines, after = self.loading_screen
        size = len(next(iter(lines)))
        seen, picture, deadline = [], None, time.time() + BOOT_TIMEOUT
        while time.time() < deadline:
            if seen:
                # The machine waits while this looks, so that it misses nothing.
                self.command("cont")
                time.sleep(0.03)
                self.command("stop")
            screen = self.text_cells() if self.text else self.pixels()
            line, below = screen[len(before):][:size], screen[len(before) + size:]
            lit = lines.get(tuple(line) if self.text else line)
            # The end is cut off where QEMU shows a line less.
            if lit is None or screen[:len(before)] != before or not below or below != after[:len(below)]:
                continue
            seen.append(lit)
            deadline = time.time() + 0.5
            if save and not picture and lit > 0.6:
                picture = self.picture()
        self.command("cont")
        if picture:
            picture.save(save)
        return seen

    def wait_for(self, what, timeout=STEP_TIMEOUT):
        """Wait for `what(screen lines)` to be true; returns whether it was."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if what(self.screen()):
                return True
            time.sleep(0.1)
        return False

    def ask(self, typed, want):
        """Type a command on a clear screen; returns whether `want` came back."""
        self.type("clear\n")
        cleared = self.wait_for(only_a_prompt)
        self.type(typed)
        return cleared and self.wait_for(answers(want))

    def report(self):
        """What to look at when a step failed."""
        log = open(self.serial_log, errors="replace").readlines()
        return ["the screen:", *(f"| {line}" for line in self.screen()),
                "the end of the serial log:", *(f"| {line.rstrip()}" for line in log[-8:])]

    def stop(self):
        """Cut the power."""
        self.qemu.kill()
        self.qemu.wait()
        shutil.rmtree(self.work, ignore_errors=True)


def last_line(lines):
    return next((line for line in reversed(lines) if line), "")


def shows(text):
    return lambda lines: any(text in line for line in lines)


def answers(text):
    """`text` is on screen and the shell is ready for the next command."""
    return lambda lines: shows(text)(lines) and last_line(lines) == "rook>"


def only_a_prompt(lines):
    """The prompt is at the top, and nothing else is on screen."""
    return lines[:1] == ["rook>"] and not any(lines[1:])


def strokes(cell):
    """Which pixels of a cell are more letter than background, in any color."""
    if cell == bytes(FIELD) * (len(cell) // 3):
        return bytes(len(cell) // 3)
    strength = [abs(r - FIELD[0]) + abs(g - FIELD[1]) + abs(b - FIELD[2])
                for r, g, b in zip(cell[::3], cell[1::3], cell[2::3])]
    most = max(strength)
    return bytes(2 * s > most for s in strength)


def letters():
    """Every letter the Keep draws, by its strokes."""
    font = open(os.path.join(ASSETS, "font.bin"), "rb").read()
    size = CELL_W * CELL_H
    known = {}
    for i in range(95):
        mask = font[i * size:(i + 1) * size]
        most = max(max(mask), 1)
        known[bytes(2 * m > most for m in mask)] = chr(0x20 + i)
    assert len(known) == 95, "two letters look the same"
    return known


def blend(back, front, cover):
    return bytes((b * (255 - cover) + f * cover + 127) // 255 for b, f in zip(back, front))


def art():
    """The pieces of the Keep's art: where each goes, and its rows of pixels."""
    data = open(os.path.join(ASSETS, "hero.bin"), "rb").read()
    at = 0
    while at < len(data):
        x, y, width, height, *color, _, length = struct.unpack_from("<4H4BI", data, at)
        mask, packed = bytearray(), data[at + 16:at + 16 + length]
        i = 0
        while i < len(packed):
            run = packed[i + 1] if packed[i] in (0, 255) else 1
            mask += packed[i:i + 1] * run
            i += 2 if packed[i] in (0, 255) else 1
        assert len(mask) == width * height
        shades = [blend(FIELD, color, c) for c in range(256)]
        yield x, y, [b"".join(shades[c] for c in mask[row * width:(row + 1) * width]) for row in range(height)]
        at += 16 + length


def loading_screen():
    """The loading screen as it should be: what is above the line under the name, how
    those rows look with the line lit so far, from 0 to 1, and what is below them."""
    picture = bytearray(bytes(FIELD) * (WIDTH * HEIGHT))

    def paint(x, y, rows, first, last):
        for i, row in enumerate(rows):
            at = ((LOADING_DOWN + y + i) * WIDTH + x) * 3
            picture[at + first * 3:at + last * 3] = row[first * 3:last * 3]

    *pieces, light = art()
    for x, y, rows in pieces:
        paint(x, y, rows, 0, len(rows[0]) // 3)
    x, y, rows = light
    start, middle = (LOADING_DOWN + y) * WIDTH * 3, len(rows[0]) // 6
    end = start + len(rows) * WIDTH * 3
    lines = {bytes(picture[start:end]): 0}
    for reach in range(1, middle + 1):
        paint(x, y, rows, middle - reach + 1, middle + reach)
        lines[bytes(picture[start:end])] = reach / middle
    return bytes(picture[:start]), lines, bytes(picture[end:])


def text_loading_screen():
    """The same in text mode, as cells."""
    def centered(codes, color):
        left = (TEXT_COLS - len(codes)) // 2
        return blank[:left] + [c | color << 8 for c in codes] + blank[:TEXT_COLS - left - len(codes)]

    blank = [0x20] * TEXT_COLS
    data = open(os.path.join(ASSETS, "crest.bin"), "rb").read()
    # A cell whose colors swap has the gold behind it.
    crest = [code | TEXT_GOLD << (4 if swap else 0) + 8 for code, swap in zip(data[::2], data[1::2])]
    left = (TEXT_COLS - CREST_COLS) // 2
    before = blank * TEXT_LOADING_DOWN
    for row in range(CREST_ROWS):
        before += blank[:left] + crest[row * CREST_COLS:][:CREST_COLS] + blank[:TEXT_COLS - left - CREST_COLS]
    before += blank + centered(TEXT_NAME.encode(), TEXT_WHITE)
    lines = {}
    for reach in range(TEXT_LINE_HALF + 1):
        half = [TEXT_GOLD] * reach + [TEXT_GOLD_DEEP] * (TEXT_LINE_HALF - reach)
        line = [TEXT_LINE | color << 8 for color in half[::-1] + half]
        side = blank[:TEXT_COLS // 2 - TEXT_LINE_HALF]
        lines[tuple(side + line + side)] = reach / TEXT_LINE_HALF
    after = centered(TEXT_MOTTO.encode(), TEXT_GOLD_DARK)
    return before, lines, after + blank * (TEXT_ROWS - (len(before) + len(after)) // TEXT_COLS - 1)


class Bench:
    """Where a part of the test runs: one machine at a time, and its disk."""

    def __init__(self, args):
        self.args = args
        self.machine = None
        self.work = tempfile.mkdtemp(prefix="rook-disks-")
        self.disk = os.path.join(self.work, "disk.img")

    def start(self, disk=True):
        """Cut the power and start again."""
        if self.machine:
            self.machine.stop()
        self.machine = Machine(self.args, self.disk if disk else None)
        return self.machine

    def boot(self, disk=True, until=only_a_prompt, timeout=BOOT_TIMEOUT):
        """Start again. Returns the machine, and whether the shell came up, or `until` was true."""
        m = self.start(disk)
        return m, m.wait_for(until, timeout)

    def make_vault(self, *contents):
        """Start over with a new disk. `contents` are AREA/NAME=FILE."""
        subprocess.run([MKVAULT, self.disk, *contents], check=True, stdout=subprocess.DEVNULL)

    def change_disk(self, after, offset):
        """Change the byte of the disk that comes `offset` bytes after the start of `after`."""
        with open(self.disk, "r+b") as f:
            at = f.read().index(after) + offset
            f.seek(at)
            byte = f.read(1)[0]
            f.seek(at)
            f.write(bytes([byte ^ 1]))

    def clean_up(self):
        if self.machine:
            self.machine.stop()
        shutil.rmtree(self.work, ignore_errors=True)


# Each part of the test is a list of steps: a name, and whether it worked.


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
        ("an unknown command is named", "castle\n", "no such command: castle"),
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

    def run(part):
        """Run one part until a step fails; returns what to print."""
        bench, out = Bench(args), []
        try:
            for name, worked in part(bench):
                out.append(f"{'ok   ' if worked else 'FAIL '} {name}")
                if not worked:
                    return out + [f"      {line}" for line in bench.machine.report()], False
            return out, True
        finally:
            bench.clean_up()

    with ThreadPoolExecutor() as pool:
        results = list(pool.map(run, [commands, typing, files, other_disks, updates, silent_update]))
    for out, _ in results:
        print("\n".join(out))
    passed = sum(line.startswith("ok") for out, _ in results for line in out)
    if not all(good for _, good in results):
        sys.exit(1)
    print(f"all {passed} shell steps passed{' in text mode' if args.text else ''}")


if __name__ == "__main__":
    main()
