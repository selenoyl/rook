#!/usr/bin/env python3
"""Shell test: type at Rook's console in QEMU and read the screen back.

Usage: shell_test.py KERNEL|ISO [--text] [--vga ADAPTER] [--save PNG]

Boots a kernel image directly, or an .iso the way a PC would, through the
BIOS and GRUB. Keys go in through QEMU's emulated PS/2 keyboard, and the
screen is read back from its display, so this covers the whole path a
person uses. In graphics it recognizes the Keep's letters in the pixels; in
VGA text mode (--text, for a kernel) it reads the text buffer. --vga picks
another of QEMU's display adapters, and --save saves the start page, which
needs Pillow.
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

BOOT_TIMEOUT = 20
STEP_TIMEOUT = 15
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../keep/assets")

# The graphics screen: see keep/src/screen.rs and tools/screen_art.py.
FIELD, GOLD = (0x15, 0x17, 0x1B), (0xF2, 0xC2, 0x30)
WIDTH, HEIGHT = 1024, 768
COLS, ROWS, LEFT, TOP, CELL_W, CELL_H = 98, 37, 22, 14, 10, 20
# The text screen, and the crest on it: see keep/src/banner.rs.
TEXT_COLS, TEXT_ROWS = 80, 25
GOLD_COLOR, CREST_ROWS, CREST_COLS = 3, 11, 22

KEY_NAMES = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", ",": "comma", "/": "slash"}


class Machine:
    def __init__(self, image, work, text=False, vga="std"):
        self.text = text
        self.iso = image.endswith(".iso")
        self.cols = TEXT_COLS if text else COLS
        self.dump = os.path.join(work, "screen.ppm")
        self.letters = letters()
        self.serial_log = os.path.join(work, "serial.log")
        monitor = os.path.join(work, "monitor.sock")
        boot = ["-cdrom", image] if image.endswith(".iso") else ["-kernel", image, "-append", "shell text" if text else "shell"]
        self.qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-cpu", "max", "-m", "128M", "-display", "none", "-no-reboot",
             "-vga", vga, "-serial", f"file:{self.serial_log}", "-monitor", f"unix:{monitor},server,nowait", *boot])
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
        if self.text:
            text = "".join(chr(c & 0xFF) if 0x20 <= c & 0xFF < 0x7F else "#" for c in self.text_cells())
            return [text[i:i + TEXT_COLS].rstrip() for i in range(0, len(text), TEXT_COLS)]
        pixels = self.pixels()
        return [self.read_row(pixels, row) for row in range(ROWS)] if pixels else []

    def read_row(self, pixels, row):
        """The text in a row of cells, with "#" for anything but a letter."""
        text = ""
        for col in range(COLS):
            cell = b"".join(
                pixels[at:at + CELL_W * 3] for at in
                (((TOP + row * CELL_H + y) * WIDTH + LEFT + col * CELL_W) * 3 for y in range(CELL_H)))
            # The cursor is a gold line under a cell, over whatever is there.
            under = cell[-2 * CELL_W * 3:]
            if under == bytes(GOLD) * (2 * CELL_W):
                cell = cell[:-len(under)] + bytes(FIELD) * (2 * CELL_W)
            text += self.letters.get(strokes(cell), "#")
        return text.rstrip()

    def wait_for(self, what, timeout=STEP_TIMEOUT):
        """Wait for `what(screen lines)` to be true; returns whether it was."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if what(self.screen()):
                return True
            time.sleep(0.1)
        return False

    def stop(self):
        self.qemu.kill()
        self.qemu.wait()


def last_line(lines):
    return next((line for line in reversed(lines) if line), "")


def shows(text):
    return lambda lines: any(text in line for line in lines)


def answers(text):
    """`text` is on screen and the shell is ready for the next command."""
    return lambda lines: shows(text)(lines) and last_line(lines) == "rook>"


def only_a_prompt(m):
    """Nothing but the prompt below the start page's art."""
    top = 16 if m.text else 21
    return lambda lines: [line for line in lines[top:] if line] == ["rook>"]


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


def hero_as_made():
    """The start page's art: for each row of pixels it covers, where and what."""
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
        for row in range(height):
            yield x, y + row, b"".join(shades[c] for c in mask[row * width:(row + 1) * width])
        at += 16 + length


def art_is_right(m):
    if m.text:
        # The cells in crest.bin, as the Keep colors them.
        data = open(os.path.join(ASSETS, "crest.bin"), "rb").read()
        made = [code | GOLD_COLOR << (12 if swap else 8) for code, swap in zip(data[::2], data[1::2])]
        cells, left = m.text_cells(), (TEXT_COLS - CREST_COLS) // 2
        return all(cells[row * TEXT_COLS + left:][:CREST_COLS] == made[row * CREST_COLS:][:CREST_COLS]
                   for row in range(CREST_ROWS))
    pixels = m.pixels()
    return all(pixels[(y * WIDTH + x) * 3:][:len(line)] == line for x, y, line in hero_as_made())


def run_steps(m, save):
    """Each step: its name, and whether it worked."""
    yield "the shell comes up on the start page", m.wait_for(only_a_prompt(m), BOOT_TIMEOUT)
    if m.iso:
        log = open(m.serial_log, errors="replace").read()
        yield "the screen is the one GRUB set up", "screen: graphics, from the boot loader" in log
    yield "the start page's art is right, pixel for pixel", art_is_right(m)
    if save:
        save_screen(m, save)
    steps = [
        ("help lists the commands", "help\n", "bring the shell down"),
        ("Shift types capitals", "echo Hello Rook\n", "Hello Rook"),
        ("crypto checks out", "crypto\n", "match their vectors"),
        ("a Drawbridge handshake runs", "drawbridge\n", "agreed on a key"),
        ("a Great Seal verifies, and only for its image", "seal\n", "and for no other"),
        ("uptime counts", "uptime\n", "0h 00m"),
        ("an unknown command is named", "castle\n", "no such command: castle"),
    ]
    for name, typed, want in steps:
        m.type("clear\n")
        cleared = m.wait_for(lambda lines: [line for line in lines if line] == ["rook>"])
        m.type(typed)
        yield name, cleared and m.wait_for(answers(want))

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
    for i in range(3):
        m.type("help\n")
    m.type("echo still here\n")
    yield "and it still works, scrolled past the foot of the screen", m.wait_for(
        lambda lines: "still here" in lines and lines[-1] == "rook>")


def save_screen(m, path):
    from PIL import Image
    ppm = os.path.splitext(path)[0] + ".ppm"
    m.command(f"screendump {os.path.abspath(ppm)}")
    Image.open(ppm).save(path)
    os.remove(ppm)


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1].removeprefix("Usage: "))
    parser.add_argument("image")
    parser.add_argument("--text", action="store_true")
    parser.add_argument("--vga", default="std")
    parser.add_argument("--save")
    args = parser.parse_args()
    if args.text and args.image.endswith(".iso"):
        parser.error("--text is for a kernel; an .iso picks its own mode")
    work = tempfile.mkdtemp(prefix="rook-shell-")
    m = Machine(args.image, work, args.text, args.vga)
    done = 0
    try:
        for name, worked in run_steps(m, args.save):
            if not worked:
                print(f"FAIL  {name}\n      the screen:")
                print("\n".join(f"      | {line}" for line in m.screen()))
                print("      the end of the serial log:")
                print("".join(f"      | {line}" for line in open(m.serial_log, errors="replace").readlines()[-8:]))
                sys.exit(1)
            done += 1
            print(f"ok    {name}")
    finally:
        m.stop()
        shutil.rmtree(work, ignore_errors=True)
    print(f"{done} of {done} shell steps passed{' in text mode' if args.text else ''}")


if __name__ == "__main__":
    main()
