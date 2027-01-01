<sub>[Rook](../README.md) · [The Keep](keep.md) · [Security](security.md) · [Services](services.md) · [Building and booting](building.md)</sub>

# Services

Rook's services are ordinary programs in ring 3. The ones that look after the
system are named for angels.

| Service | Role | What it does |
| --- | --- | --- |
| **Michael** | the supervisor | watches other tasks and brings them back when they fall |
| **Raphael** | the healer | picks the release a program runs, and goes back if a new one doesn't work |
| **Gabriel** | the messenger | drives the network card and talks to other machines |
| **The Vault** | storage | drives the disk and keeps files on it, through power cuts too |
| **The shell** | the console | the keyboard and the screen, for a person |

## Michael: the supervisor

<sub>`user/src/bin/michael.rs`</sub>

Michael watches over the other angels. For each he holds a **Restart Writ**,
which lets him see how it is doing and have the Keep start it afresh when it
falls. That is how the shell comes back. An angel that keeps
falling rests a little longer each time, so that it can't take up the whole
machine.

He also keeps the angel list: who stands watch, in what role, and how often
each has fallen. `angels` in the shell asks him for it.

## The shell

<sub>`user/src/bin/shell/`</sub>

![The shell](images/shell.png)

The shell holds four Writs: one for the keyboard's ports, one for the screen,
and one each to ask Michael and the Vault. `help` lists its commands. Up and
Down recall earlier lines, Ctrl-C drops a line, and Ctrl-L clears the screen.

`files`, `read`, `write` and `remove` work on your files in the Vault. `write
notes` takes the lines you type until one that is only a dot. `disk` says what
the disk holds, and `format` makes a blank one a Vault. Without a disk, the
rest of the shell works as it does with one.

`crash` brings the shell down with a real fault. The Keep ends that one task,
Michael sees it fall, and a moment later you have a fresh prompt.

## Raphael: sealed updates

<sub>`remedy/`, `user/src/bin/raphael.rs`</sub>

Raphael picks the release a program runs: the one that came with the boot
image, or a newer one from the Vault. Today that program is the shell, and it
doesn't start until he has picked.

**An update has to be sealed.** On the build machine, seats of the **Round
Table** sign the program's name, its release, and the hash of its image, each
with Ed25519 **and** SLH-DSA (`seal/examples/great_seal.rs`). Two of the three
seats must sign. Raphael checks the signatures before he touches the image.
Then he gives it to the Keep, and compares the seal with the hash the Keep took
of the very bytes it would run.

**It has to prove itself.** A new release is on trial: it has ten seconds to
check in with the Keep, which the shell does once its prompt is up. If it
crashes, hangs, or turns out to be another release, the one before it comes
back and the shell says so.

**Nothing older starts again.** Once a release has worked, Raphael writes that
in the ledger. From then on an older one won't start on this machine, however
well it is sealed, so nobody can bring an old hole back with an old release. If
there is nothing else at hand, he says so on the screen and no shell starts.

A power cut does no harm here either. A test cuts the power after every write
there is, and checks that the machine still comes up with the right release.

What it doesn't do yet, plainly:

- Updates don't arrive over the network. They have to be put into the Vault on
  another computer.
- The ledger is a file on the disk. Whoever can write to the disk from outside
  Rook can turn it back, and so can a new disk. It takes special hardware to
  prevent that.
- An approval says when it expires, but Rook doesn't know what day it is.
- The other programs come with the boot image, and nothing checks that image.
- The Keep takes Raphael's word. Checking seals is his job, and he alone holds
  the Writ, but the Keep doesn't check them itself.
- The Table is a development one, whose secrets are public.

## The Vault: storage

<sub>`vault/`, `user/src/bin/vault.rs`, `user/src/ata.rs`</sub>

The Vault keeps files on the computer's first hard disk. It is a program like
any other: its disk driver reaches the controller through an I/O Writ, so a bug
in it can't reach anything else.

**A power cut does no harm.** A changed file goes to free blocks, never over the
old one. Once it is safely on the disk, the Vault writes its directory over the
*older* of two copies, and that is the moment the change happens. Each copy has
a checksum and a generation number, so one cut short counts as never written. A
test cuts the power at every moment of a busy run, and another does it to a
whole machine.

**The disk is untrusted.** All of the directory is checked before any of it is
used. A disk that holds something else is never written to, and can't be
formatted either. That takes a blank one.

**Each program reaches only its own part.** The Keep tells the Vault who is
asking, and the files are divided into areas:

| Area | Who may use it | What it is for |
| --- | --- | --- |
| `home` | the shell | your files |
| `releases` | Raphael; Gabriel may read | updates to keep and pass on |
| `ledger` | Raphael | which releases have worked, so that nothing older runs |
| `keys` | Gabriel | who this machine is, and whom it knows |

A Vault has room for 256 files, with names of up to 32 characters and no
folders. Nothing on the disk is encrypted yet.

## Gabriel: on a real wire

<sub>`user/src/bin/gabriel.rs`</sub>

Gabriel is the messenger angel — the task that carries traffic between Rook
machines over the network. He puts the pieces above onto an actual link:

- `user::ne2000` is a ring-3 **NE2000 network driver**, PIO and polled like
  the ATA driver, reaching the card only through an I/O Writ for its ports
  (QEMU's `ne2k_isa` at 0x300) and nothing else. It resets the card, reads
  its MAC from the card's PROM over remote DMA, transmits frames, and reads
  received frames from the card's ring, following the ring's wrap.
- The `gabriel` task has three roles. By default, over QEMU's user network,
  it climbs the stack a layer at a time and proves each on the wire: an
  **ARP** for the gateway (Ethernet), then a **DHCP** DISCOVER/OFFER
  round-trip (IPv4 + UDP) — so at every boot Rook sends *and* receives real
  datagrams, driven entirely from an unprivileged task.
- As `server` and `client`, two Keeps are wired to one Ethernet (QEMU's
  socket netdev — a real wire with another machine on the far end) and talk
  to each other: they run a full **Drawbridge handshake over UDP** and then
  exchange an application message through **Courier**. The client pins the
  server's identity and the server checks the client's; the key is the
  hybrid X25519 + ML-KEM-1024 exchange and each side proves itself with the
  hybrid Ed25519 + ML-DSA-87 signature. This is the whole point of the
  design made real: Rook's authenticated, post-quantum channel running
  between two machines over an ordinary network, not only over LoRa.

The handshake messages are larger than one Ethernet frame, so Gabriel
carries them as *parcels* — kind ‖ total ‖ offset ‖ fragment — reassembled
on the far side; Courier packets fit one datagram each. The two-node
exchange runs under `tests/net_test.py`, part of `make test`. A parcel that is
lost isn't sent again, so the handshake still relies on the link not dropping
any.
