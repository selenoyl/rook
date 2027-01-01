#!/usr/bin/env python3
"""Shell test: type at Rook's console in QEMU and read the screen back.

Usage: shell_test.py KERNEL|ISO [SCREEN.png]

Boots a kernel image directly, or an .iso the way a PC would, through the
BIOS and GRUB. Keys go in through QEMU's emulated PS/2 keyboard, and the
text comes out of the VGA text buffer, so this covers the whole path a
person uses. With SCREEN.png it also saves the first screen (needs Pillow).
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BOOT_TIMEOUT = 40
STEP_TIMEOUT = 15
WIDTH, HEIGHT = 80, 25
GOLD = 3
CREST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../keep/assets/crest.bin")
CREST_ROW, CREST_COL, CREST_ROWS, CREST_COLS = 1, 9, 11, 22

KEY_NAMES = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", ",": "comma", "/": "slash"}


class Machine:
    def __init__(self, image, work):
        self.serial_log = os.path.join(work, "serial.log")
        monitor = os.path.join(work, "monitor.sock")
        boot = ["-cdrom", image] if image.endswith(".iso") else ["-kernel", image, "-append", "shell"]
        self.qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-cpu", "max", "-m", "128M", "-display", "none", "-no-reboot",
             "-serial", f"file:{self.serial_log}", "-monitor", f"unix:{monitor},server,nowait", *boot])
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

    def cells(self):
        """The screen's cells, a character and a color byte each."""
        dump = self.command(f"xp /{WIDTH * HEIGHT}hx 0xb8000")
        found = re.findall(r"0x([0-9a-f]{4})\b", dump.split("\n", 1)[1])
        return [int(h, 16) for h in found]

    def screen(self):
        text = "".join(chr(c & 0xFF) if 0x20 <= c & 0xFF < 0x7F else "#" for c in self.cells())
        return [text[i:i + WIDTH].rstrip() for i in range(0, len(text), WIDTH)]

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


def crest_on_screen(m):
    cells = m.cells()
    return [cells[row * WIDTH + CREST_COL:][:CREST_COLS] for row in range(CREST_ROW, CREST_ROW + CREST_ROWS)]


def crest_as_made():
    """The cells in crest.bin (see tools/crest_art.py), as the Keep colors them."""
    data = open(CREST, "rb").read()
    cells = [code | (GOLD << 12 if swap else GOLD << 8)
             for code, swap in zip(data[::2], data[1::2])][:CREST_COLS * CREST_ROWS]
    return [cells[i:i + CREST_COLS] for i in range(0, len(cells), CREST_COLS)]


def run_steps(m, screenshot):
    """Each step: its name, and whether it worked."""
    yield "the shell comes up under the crest", m.wait_for(answers("You are at the console."), BOOT_TIMEOUT)
    yield "the crest is on the screen, cell for cell", crest_on_screen(m) == crest_as_made()
    if screenshot:
        save_screen(m, screenshot)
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
    m.type("x" * 90)
    full = m.wait_for(lambda lines: last_line(lines) == "x" * 16)
    m.press(*["backspace"] * 20)
    yield "erasing crosses a wrapped line", full and m.wait_for(lambda lines: last_line(lines) == "rook> " + "x" * 70)
    m.press("ctrl-l")

    for falls in (1, 2):
        m.type("crash\n")
        yield f"Michael brings the crashed shell back ({falls})", m.wait_for(answers(f"It has fallen {falls} time(s)"))
    m.type("echo still here\n")
    yield "and it works again", m.wait_for(lambda lines: "still here" in lines)


def save_screen(m, path):
    from PIL import Image
    ppm = os.path.splitext(path)[0] + ".ppm"
    m.command(f"screendump {os.path.abspath(ppm)}")
    Image.open(ppm).save(path)
    os.remove(ppm)


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    work = tempfile.mkdtemp(prefix="rook-shell-")
    m = Machine(sys.argv[1], work)
    done = 0
    try:
        for name, worked in run_steps(m, sys.argv[2] if len(sys.argv) == 3 else None):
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
    print(f"{done} of {done} shell steps passed")


if __name__ == "__main__":
    main()
