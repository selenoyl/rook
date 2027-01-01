"""A Rook in QEMU, for the tests: type at it, and read its screen.

Keys go in through QEMU's emulated PS/2 keyboard, and the screen is read back
from its display, so this covers the whole path a person uses. In graphics it
recognizes the Keep's letters in the pixels; in VGA text mode it reads the
text buffer.

The disks are made with vault/examples/mkvault.rs, and hold updates from
`make updates`. `make` builds both first. Most of them open at once, which is
fine for a test; one that Rook formats itself takes as long as a real one.
"""
import hashlib
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor

# A start takes seconds, but longer when many machines start at once, through the BIOS and GRUB.
BOOT_TIMEOUT = 60
STEP_TIMEOUT = 15
# How many parts of a test run at the same time. With more machines, the clocks in them fall behind.
MACHINES = 6
# A try at a password fills 64 MiB three times over, and this computer is busy.
LOCK_TIMEOUT = 90
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ASSETS = os.path.join(ROOT, "keep/assets")
MKVAULT = os.path.join(ROOT, "target/x86_64-unknown-linux-gnu/release/examples/mkvault")
UPDATES = os.path.join(ROOT, "build/updates")

# The release that the boot image holds, and the one `make updates` makes.
RELEASE = re.search(r'^version = "(.*)"', open(os.path.join(ROOT, "Cargo.toml")).read(), re.M)[1]
NEXT = "99.0.0"
# How long Raphael gives a new release to check in, and much more, as the
# machine's clock runs slow when this computer is busy.
TRIAL_TIMEOUT = 60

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

# What opens the disks that the tests make.
PASSWORD = "open sesame"
# The first row of text that is free below the art: see keep/src/banner.rs.
FREE_ROW, TEXT_FREE_ROW = 28, 20
# Where the files start on the disk, and how much of one goes into a block: see vault/src/directory.rs.
BLOCK, FIRST_BLOCK, DATA = 512, 162, 496
# The key to a whole `--quick` disk: see vault/examples/mkvault.rs.
KNOWN_KEY = hashlib.sha256(b"\0").digest()
MEMORY = 128 << 20

KEY_NAMES = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", ",": "comma", "/": "slash"}


class Machine:
    def __init__(self, args, disk=None, card=(), disk_speed=None):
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
        limit = f",throttling.iops-total={disk_speed}" if disk_speed else ""
        drive = ["-drive", f"file={disk},format=raw,if=ide,index=0{limit}"] if disk else []
        self.qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-cpu", "max", "-m", f"{MEMORY >> 20}M", "-display", "none", "-no-reboot",
             "-vga", args.vga, "-serial", f"file:{self.serial_log}", "-monitor", f"unix:{monitor},server,nowait",
             *boot, *drive, *card])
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
        return [] if not cells or cells[:len(art)] == art else self.read_rows(cells, 0)

    def below_the_crest(self):
        """The lines of text below the art of the loading screen. None if that isn't there, to the last pixel."""
        before, lines, after = self.loading_screen
        screen = self.text_cells() if self.text else self.pixels()
        lit = next(line for line, lit in lines.items() if lit == 1)
        art = before + (list(lit) if self.text else lit) + after
        end = TEXT_FREE_ROW * TEXT_COLS if self.text else (TOP + FREE_ROW * CELL_H) * WIDTH * 3
        if screen[:end] != art[:end]:
            return None
        return [line.strip() for line in self.read_rows(screen, TEXT_FREE_ROW if self.text else FREE_ROW) if line]

    def read_rows(self, cells, first):
        """The lines of text on the screen from this row on."""
        if not self.text:
            return [self.read_row(cells, row) for row in range(first, ROWS)]
        text = "".join(chr(c & 0xFF) if 0x20 <= c & 0xFF < 0x7F else "#" for c in cells[first * TEXT_COLS:])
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

    def holds(self, *secrets):
        """Which of these are anywhere in the machine's memory."""
        dump = os.path.join(self.work, "memory")
        # Without the quotes, QEMU takes the path's first slash for a division.
        self.command(f'pmemsave 0 {MEMORY} "{dump}"')
        with open(dump, "rb") as f:
            memory = f.read()
        os.remove(dump)
        assert len(memory) == MEMORY
        return [secret for secret in secrets if secret in memory]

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

    def wait_for(self, what, timeout=STEP_TIMEOUT, look=None):
        """Wait for `what(screen lines)` to be true; returns whether it was."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if what((look or self.screen)()):
                return True
            time.sleep(0.1)
        return False

    def wait_below_the_crest(self, *want, timeout=LOCK_TIMEOUT):
        """Wait until just these lines are below the crest; returns whether they were."""
        return self.wait_for(lambda lines: lines == list(want), timeout, self.below_the_crest)

    def unlock(self, password=PASSWORD):
        """Wait for Rook to ask for the password, and type it. Returns whether it asked."""
        asked = self.wait_below_the_crest("Password", timeout=BOOT_TIMEOUT)
        self.type(password + "\n")
        return asked

    def ask(self, typed, want, timeout=STEP_TIMEOUT):
        """Type a command on a clear screen; returns whether `want` came back."""
        self.type("clear\n")
        cleared = self.wait_for(only_a_prompt)
        self.type(typed)
        return cleared and self.wait_for(answers(want), timeout)

    def report(self):
        """What to look at when a step failed."""
        return ["the screen:", *(f"| {line}" for line in self.screen() or self.below_the_crest() or []),
                "the end of the serial log:", *(f"| {line}" for line in self.log().splitlines()[-8:])]

    def log(self):
        """All that the serial port said."""
        return open(self.serial_log, errors="replace").read()

    def stop(self):
        """Cut the power."""
        self.qemu.kill()
        self.qemu.wait()
        shutil.rmtree(self.work, ignore_errors=True)


def parts_of(key):
    """A key as a processor handles it, in 8 bytes at a time."""
    return [key[i:i + 8] for i in range(0, len(key), 8)]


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


def wait_until(so, seconds=30):
    """Wait until this is so; returns whether it was."""
    deadline = time.time() + seconds
    while not so():
        if time.time() > deadline:
            return False
        time.sleep(0.2)
    return True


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

    def __init__(self, args, card=()):
        self.args = args
        self.card = card
        self.machine = None
        self.work = tempfile.mkdtemp(prefix="rook-disks-")
        self.disk = os.path.join(self.work, "disk.img")
        # What opens the Vault on the disk, if there is one.
        self.password = None

    def start(self, disk=True, disk_speed=None):
        """Cut the power and start again. The disk can be slow, and do only so many blocks a second."""
        if self.machine:
            self.machine.stop()
        self.machine = Machine(self.args, self.disk if disk else None, self.card, disk_speed)
        return self.machine

    def boot(self, disk=True, until=only_a_prompt, timeout=BOOT_TIMEOUT):
        """Start again, and type the password if there is one. Returns the machine, and
        whether it asked for that, and the shell came up, or `until` was true."""
        m = self.start(disk)
        if not disk or self.password is None:
            return m, m.wait_for(until, timeout)
        return m, m.unlock(self.password) and m.wait_for(until, timeout + LOCK_TIMEOUT)

    def make_vault(self, *contents, quick=True):
        """Start over with a new disk. `contents` are AREA/NAME=FILE. Returns its spare key."""
        made = subprocess.run([MKVAULT, *["--quick"] * quick, self.disk, PASSWORD, *contents],
                              check=True, stdout=subprocess.PIPE, text=True)
        self.password = PASSWORD
        return made.stdout.split()[-1]

    def write_disk(self, contents):
        """Start over with a disk that holds this, and no Vault."""
        with open(self.disk, "wb") as f:
            f.write(contents)
        self.password = None

    def change_disk(self, block):
        """Change one bit in the middle of this block of the disk."""
        at = block * BLOCK + BLOCK // 2
        with open(self.disk, "r+b") as f:
            f.seek(at)
            byte = f.read(1)[0]
            f.seek(at)
            f.write(bytes([byte ^ 1]))

    def report(self):
        return self.machine.report() if self.machine else []

    def clean_up(self):
        if self.machine:
            self.machine.stop()
        shutil.rmtree(self.work, ignore_errors=True)


def play(part, stage):
    """Play one part of a test until a step fails. Returns what to say about it, and whether it went well."""
    here, out, began = stage(), [], time.time()
    try:
        for name, worked in part(here):
            out.append(f"{'ok   ' if worked else 'FAIL '} {name}")
            if not worked:
                return out + [f"      {line}" for line in here.report()], False
        return out + [f"      {part.__name__} took {time.time() - began:.0f} s"], True
    finally:
        here.clean_up()


def run(parts, stage):
    """Play the parts of a test side by side, each in a process and on a stage of its
    own. A part is a function that takes the stage, and yields a name for each step and
    whether it worked. Returns how many steps passed, or None if one failed."""
    with ProcessPoolExecutor(MACHINES) as pool:
        results = list(pool.map(play, parts, [stage] * len(parts)))
    for out, _ in results:
        print("\n".join(out))
    if all(good for _, good in results):
        return sum(line.startswith("ok") for out, _ in results for line in out)
    return None
