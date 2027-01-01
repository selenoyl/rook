#!/usr/bin/env python3
"""Network test: Rooks on one network become allies, and update each other.

Usage: net_test.py OLDER NEWER [--text] [--seed NUMBER] [--only PART]...

Boots two kernel images in QEMU, types at both, and reads both screens back.
`make` builds them first: the NEWER one is the same Rook, as a release that
is yet to come. The network between them is in this program. It loses frames,
repeats them and mixes them up, the same way each time for the same seed, and
it remembers what was said, so that the test can tell when a Rook should have
kept quiet. --only runs just one part of the test.

There are bad allies too. Those are tidings/examples/ally.rs, which talks as
a Rook does, but offers whatever it is told to.
"""
import argparse
import heapq
import os
import random
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from functools import partial

from machine import (LOCK_TIMEOUT, NEXT, PASSWORD, RELEASE, ROOT, TRIAL_TIMEOUT, UPDATES, Bench, answers, last_line,
                     only_a_prompt, run, shows, wait_until)

ALLY = os.path.join(ROOT, "target/x86_64-unknown-linux-gnu/release/examples/ally")
# The network cards that a Rook can drive, by QEMU's names. The first is almost the one in Hyper-V.
TULIP, NE2000 = "tulip", "ne2k_isa"
# The shortest frame on Ethernet, without its checksum. Not every card fills up one that is shorter.
SHORTEST = 60
# What the network does to a frame, and how often.
LOST, REPEATED, LATE = 0.08, 0.05, 0.15
# The most a late one is late, in seconds.
LATEST = 0.05
# Rooks talk to each other on this UDP port: see tidings/src/wire.rs.
PORT = 7665

# What two Rooks show before they share a Round Table, for people to compare.
CODE = re.compile(r" +([0-9a-hjkmnp-tv-z]{4} ?){6}")

CASTLING_TIMEOUT = 60
UPDATE_TIMEOUT = 120
# For so many seconds after castling, one of the two may ask whether the last
# message arrived: see tidings/src/castling.rs.
AFTER_CASTLING = 10


class Network(threading.Thread):
    """Carries Ethernet frames between everyone who is plugged in."""

    def __init__(self, seed):
        super().__init__(daemon=True)
        # Or it waits long for its turn, while the other thread reads a screen.
        sys.setswitchinterval(0.001)
        self.random = random.Random(seed)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.ports = []
        self.said = []
        # Whether it does to frames what a bad network does.
        self.bad = True
        self.closed = False
        self.start()

    def plug_in(self):
        """A port of this computer for someone new."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.ports.append(s.getsockname()[1])
        return self.ports[-1]

    def run(self):
        under_way, count = [], 0
        while not self.closed:
            wait = max(0, under_way[0][0] - time.time()) if under_way else 0.1
            if select.select([self.socket], [], [], wait)[0]:
                frame, (_, sender) = self.socket.recvfrom(65536)
                self.said.append(frame)
                for port in self.ports:
                    if port == sender or self.chance(LOST):
                        continue
                    for _ in range(1 + self.chance(REPEATED)):
                        delay = self.random.uniform(0, LATEST) if self.chance(LATE) else 0
                        count += 1
                        heapq.heappush(under_way, (time.time() + delay, count, port, frame))
            while under_way and under_way[0][0] <= time.time():
                _, _, port, frame = heapq.heappop(under_way)
                self.socket.sendto(frame, ("127.0.0.1", port))

    def chance(self, of):
        return self.bad and self.random.random() < of

    def stays_quiet(self, seconds=1, after=()):
        """Whether nobody says a word, even if a stranger sends them all of these frames."""
        before = len(self.said)
        for frame in after:
            for port in self.ports:
                self.socket.sendto(frame, ("127.0.0.1", port))
            time.sleep(0.005)
        time.sleep(seconds)
        return len(self.said) == before

    def close(self):
        self.closed = True
        self.join()
        self.socket.close()


class Town:
    """A network, and everyone on it. It starts them, and in the end it stops them."""

    def __init__(self, args):
        self.args = args
        self.network = Network(args.seed)
        self.benches, self.allies = [], []
        self.work = tempfile.mkdtemp(prefix="rook-town-")

    def rook(self, image, kind):
        """A machine that starts with this image, and has an empty Vault and this kind of network card."""
        number, port = len(self.benches) + 1, self.network.plug_in()
        args = argparse.Namespace(image=image, text=self.args.text, vga="std")
        bench = Bench(args, [
            "-netdev", f"socket,id=net,udp=127.0.0.1:{self.network.port},localaddr=127.0.0.1:{port}",
            "-device", f"{kind},netdev=net,mac={card(number).hex(':')}"])
        self.benches.append(bench)
        bench.make_vault()
        return bench

    def ally(self, package, *how):
        """Someone who castles at once, goes by the Round Table that sealed the updates, and offers this package."""
        ports = str(self.network.plug_in()), str(self.network.port)
        ally = subprocess.Popen([ALLY, *ports, os.path.join(UPDATES, "table"), package, *how],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.allies.append(ally)
        return ally

    def report(self):
        return [line for bench in self.benches for line in bench.report()]

    def clean_up(self):
        for bench in self.benches:
            bench.clean_up()
        for ally in self.allies:
            ally.kill()
            ally.communicate()
        self.network.close()
        os.rmdir(self.work)


def card(number):
    """The hardware address of a machine's network card."""
    return bytes([0x52, 0x54, 0, 0x12, 0x34, number])


def checksum(data):
    total = sum(int.from_bytes(data[i:i + 2].ljust(2, b"\0"), "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total & 0xFFFF).to_bytes(2, "big")


def strange_frames(number):
    """What a stranger might try on the machine with this number."""
    everyone, its, mine = b"\xff" * 6, card(number), b"\x02" * 6
    address, my_address = bytes([169, 254, 0x35, number]), bytes([169, 254, 1, 2])

    def ipv4(protocol, payload):
        start = bytes([0x45, 0]) + (20 + len(payload)).to_bytes(2, "big") + bytes([0, 0, 0x40, 0, 64, protocol])
        end = my_address + address
        return start + checksum(start + end) + end + payload

    def udp(port, payload):
        header = port.to_bytes(2, "big") * 2 + (8 + len(payload)).to_bytes(2, "big")
        return header + checksum(my_address + address + b"\0\x11" + header[4:] + header + payload) + payload

    # Who has this address? And, are you there?
    yield everyone + mine + b"\x08\x06" + bytes([0, 1, 8, 0, 6, 4, 0, 1]) + mine + my_address + bytes(6) + address
    ping = b"\x08\0" + checksum(b"\x08\0\0\0\0\1\0\1") + b"\0\1\0\1"
    # A port nobody listens on, and every kind of thing that Rooks say.
    datagrams = [udp(53, b"?")] + [udp(PORT, bytes([1, kind]) + bytes(size)) for kind in range(1, 6)
                                   for size in (0, 24, 48, 1034)]
    for to in (its, everyone):
        for packet in [ipv4(1, ping), *(ipv4(17, datagram) for datagram in datagrams)]:
            yield to + mine + b"\x08\0" + packet


def code(machine):
    """Wait for a machine to ask about the code, and return it."""
    asks = lambda lines: last_line(lines).startswith("Does the other Rook show the same? (y/n)")
    if machine.wait_for(asks, CASTLING_TIMEOUT):
        return next((line.strip() for line in machine.screen() if re.fullmatch(r" +\d{3} \d{3}", line)), None)
    return None


def uptime(machine):
    """The seconds since a machine started, by its own clock. That runs slow when this computer is busy."""
    machine.ask("uptime\n", "h ")
    times = (re.search(r"(\d+)h (\d+)m (\d+)s", line) for line in machine.screen())
    hours, minutes, seconds = next(map(int, time.groups()) for time in times if time)
    return hours * 3600 + minutes * 60 + seconds


def stop_card(machine):
    """Stop a machine's network card from outside, as if something went wrong in it."""
    tulip = re.search(r"PCI device 1011:0019.*?I/O at 0x([0-9a-f]+)", machine.command("info pci"), re.S)
    if tulip:
        machine.command(f"o /w {int(tulip[1], 16) + 0x30:#x} 0")
    else:
        machine.command("o /b 0x300 0x21")


def castle(older, newer, answer):
    """Castle on both machines, and give them both this answer. Returns the code if it was the same."""
    older.type("clear\ncastle tower\n")
    newer.type("clear\ncastle cottage\n")
    codes = [code(older), code(newer)]
    older.type(answer)
    newer.type(answer)
    return codes[0] if codes[0] == codes[1] else None


def befriend(machine, name, ally):
    """Castle with someone who does so already. Returns whether it worked."""
    machine.type(f"clear\ncastle {name}\n")
    same = code(machine) == ally.stdout.readline().strip()
    machine.type("y")
    return same and machine.wait_for(answers(f"{name} is an ally now"))


def asks_for_password(lines):
    return last_line(lines) == "Password:"


def table_code(machine):
    """Wait for a machine to show the code of a Round Table, and return it."""
    shown = lambda lines: last_line(lines) in ("Password:", "rook>") and any(map(CODE.fullmatch, lines))
    if machine.wait_for(shown, CASTLING_TIMEOUT):
        return next(line.strip() for line in machine.screen() if CODE.fullmatch(line))
    return None


def found_a_table(older, newer):
    """Have both machines share a Round Table. Returns whether both showed the same code, and then had it."""
    older.type("clear\ntable tower\n")
    waits = older.wait_for(shows("Now type 'table' and this Rook's name on tower"))
    newer.type("clear\ntable cottage\n")
    codes = [table_code(older), table_code(newer)]
    for m in (older, newer):
        m.type(PASSWORD + "\n")
    return waits and codes[0] is not None and codes[0] == codes[1] and all(
        m.wait_for(answers("share a Round Table now"), LOCK_TIMEOUT) for m in (older, newer))


def with_password(machine, command, want):
    """Give a command that takes the password. Returns whether this came back."""
    machine.type(f"clear\n{command}\n")
    asked = machine.wait_for(asks_for_password, CASTLING_TIMEOUT)
    machine.type(PASSWORD + "\n")
    return asked and machine.wait_for(answers(want), LOCK_TIMEOUT)


# The parts of the test. Each yields its steps: a name, and whether it worked.


def castling(town):
    """Two Rooks meet, and nobody else learns that they are there."""
    (old, old_up), (new, new_up) = town.rook(town.args.older, TULIP).boot(), town.rook(
        town.args.newer, NE2000).boot()
    network, strange = town.network, [*strange_frames(1), *strange_frames(2)]
    yield "two Rooks start, and one is newer", old_up and new_up and old.ask("about\n", f"Rook {RELEASE}") and new.ask(
        "about\n", f"Rook {NEXT}")
    yield "neither says a word to the network, nor to strangers", not network.said and network.stays_quiet(after=strange)
    yield "there are no allies yet, and so no updates", old.ask("allies\n", "no allies yet") and old.ask(
        "update\n", "there are no allies to ask")
    old.type("clear\ncastle tower\n")
    waits = old.wait_for(shows("Ctrl-C stops"))
    time.sleep(1)
    old.press("ctrl-c")
    yield "one that castles alone calls out, until Ctrl-C ends it", waits and old.wait_for(
        answers("^C")) and network.said and network.stays_quiet()

    first = castle(old, new, "n")
    yield "two that castle find each other, and show the same code", first is not None
    yield "without a yes, nothing is kept", all(
        m.wait_for(answers("Nothing was kept.")) and m.ask("allies\n", "no allies yet") for m in (old, new))
    second = castle(old, new, "y")
    yield "the next code is another one", second not in (None, first)
    yield "after a yes on both they are allies", old.wait_for(answers("tower is an ally now")) and new.wait_for(
        answers("cottage is an ally now"))
    yield "and still say nothing to strangers", network.stays_quiet(after=strange)
    yield "one that was forgotten gets no answer any more", old.ask(
        "forget tower\n", "tower is no ally any more") and new.ask("table cottage\n", "the ally doesn't answer")
    yield "and is off the list", old.ask("allies\n", "no allies yet")


def updating(town):
    """The older one gets its update from the newer one, and keeps it."""
    place = town.rook(town.args.older, NE2000)
    (old, old_up), (new, new_up) = place.boot(), town.rook(town.args.newer, TULIP).boot()
    yield "two more become allies", old_up and new_up and castle(old, new, "y") and old.wait_for(
        answers("tower is an ally now")) and new.wait_for(answers("cottage is an ally now"))
    castled = [uptime(m) for m in (old, new)]
    yield "but without a Round Table, there is nobody to approve an update", old.ask(
        "update\n", "there is no Round Table here yet")
    yield "they show the same code for one to share, and with the password they have it", found_a_table(old, new)
    yield "each of them has a seat there", all(m.ask("table\n", "2 seats, and one of them is this Rook's.") and m.ask(
        f"table {ally}\n", f"This Rook and {ally} go by the same Round Table already.")
        for m, ally in ((old, "tower"), (new, "cottage")))
    yield "nothing is approved yet, so there is nothing to get", old.ask(
        "update\n", f"Nobody has a newer one than release {RELEASE}")
    yield "on both, somebody approves the release that is there", all(
        with_password(m, "seal", "the release is sealed") for m in (old, new))
    newest = f"Nobody has a newer one than release {NEXT}"
    yield "the newer one has nobody to update from", new.ask("update\n", newest) and any(
        line.split() == ["cottage", "has", RELEASE] for line in new.screen())
    stop_card(old)
    stop_card(new)
    old.type("clear\nupdate\n")
    yield "the older one gets the newer release from its ally, though both cards had stopped", old.wait_for(
        answers(f"The shell is now release {NEXT}."), UPDATE_TIMEOUT) and old.ask("about\n", f"Rook {NEXT}")
    yield "and there is nothing newer after that", old.ask("update\n", newest)
    for m, then in zip((old, new), castled):
        while uptime(m) <= then + AFTER_CASTLING:
            time.sleep(0.5)
    said = list(town.network.said)
    yield "each spoke under its own card's address, and in no frame that a card would have to fill up", {
        frame[6:12] for frame in said} == {card(1), card(2)} and min(map(len, said)) >= SHORTEST
    yield "all that they ever said, said again by a stranger, gets no answer", town.network.stays_quiet(after=said)
    old, up = place.boot()
    yield "the new release is still there after a power cut", up and old.ask("about\n", f"Rook {NEXT}")
    old.type("clear\ncrash\n")
    yield "and after a fall", old.wait_for(answers("Falls so far: 1.")) and old.ask("about\n", f"Rook {NEXT}")
    yield "and they still know each other", old.ask("allies\n", "  tower") and old.ask("update\n", newest) and new.ask(
        "update\n", newest)

    knew = new.holds(b"cottage")
    new.type("clear\nlock\n")
    locked = new.wait_below_the_crest("Password") and wait_until(lambda: "gabriel starts over" in new.log())
    yield "one that is locked says nothing, even to an ally", locked and old.ask("update\n", "the ally doesn't answer")
    yield "and doesn't remember who that was", knew and not new.holds(b"cottage")
    new.type(PASSWORD + "\n")
    yield "until it is open again", new.wait_for(only_a_prompt, LOCK_TIMEOUT) and wait_until(
        lambda: old.ask("update\n", newest)) and new.ask("allies\n", "  cottage")

    yield "one can leave the Round Table", with_password(old, "leave", "this Rook has no Round Table any more")
    old, up = place.boot()
    yield "and what it got there still works", up and old.ask("about\n", f"Rook {NEXT}")
    old.type("clear\ntable tower\n")
    new.type("clear\ntable cottage\n")
    codes = [table_code(old), table_code(new)]
    old.type(PASSWORD + "\n")
    yield "it can come back, without a seat, if both show the same code", codes[0] is not None and codes[0] == codes[
        1] and old.wait_for(answers("this Rook goes by the Round Table of tower now"), LOCK_TIMEOUT) and old.ask(
        "table\n", "2 seats, and none of them is this Rook's.")


def bad_allies(town):
    """One changes the release on its way, and one is gone halfway."""
    town.network.bad = False
    good, forged = os.path.join(UPDATES, "shell"), os.path.join(town.work, "forged")
    package = bytearray(open(good, "rb").read())
    package[-1] ^= 1
    with open(forged, "wb") as f:
        f.write(package)
    m, up = town.rook(town.args.older, TULIP).boot()
    allies = [("forger", [forged]), ("leaver", [good, "leaves"]), ("friend", [good])]
    yield "three others become allies", up and all(befriend(m, name, town.ally(*how)) for name, how in allies)
    os.remove(forged)
    yield "and this Rook goes by the Round Table they have", with_password(
        m, "table friend", "this Rook goes by the Round Table of friend now") and m.ask(
        "table\n", "3 seats, and none of them is this Rook's. It takes 2 to approve an update.")
    m.type("clear\nupdate\n")
    yield "one that changed the release is refused", m.wait_for(shows("What forger sent was refused: "), UPDATE_TIMEOUT)
    yield "one that is gone halfway is missed", m.wait_for(shows("leaver doesn't answer any more"), UPDATE_TIMEOUT)
    yield "and the third one has the release", m.wait_for(
        answers(f"The shell is now release {NEXT}."), UPDATE_TIMEOUT) and m.ask("about\n", f"Rook {NEXT}")


def silent_release(town):
    """A release that the Round Table sealed, and that doesn't work."""
    town.network.bad = False
    m, up = town.rook(town.args.older, NE2000).boot()
    yield "one more becomes an ally, and shares its Round Table", up and befriend(
        m, "friend", town.ally(os.path.join(UPDATES, "silent"))) and with_password(
        m, "table friend", "this Rook goes by the Round Table of friend now")
    m.type("clear\nupdate\n")
    yield "a release that never checks in makes way for the old one", m.wait_for(
        answers(f"Raphael went back to release {RELEASE}."), UPDATE_TIMEOUT + TRIAL_TIMEOUT)
    yield "which works as before", m.ask("about\n", f"Rook {RELEASE}") and m.ask("allies\n", "  friend")


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1].removeprefix("Usage: "))
    parser.add_argument("older")
    parser.add_argument("newer")
    parser.add_argument("--text", action="store_true")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--only", action="append")
    args = parser.parse_args()
    parts = [castling, updating, bad_allies, silent_release]
    passed = run([part for part in parts if part.__name__ in (args.only or [part.__name__])], partial(Town, args))
    if passed is None:
        sys.exit(1)
    print(f"all {passed} network steps passed")


if __name__ == "__main__":
    main()
