<sub>[Rook](../README.md) · [The Keep](keep.md) · [Security](security.md) · [Services](services.md) · [Building and booting](building.md)</sub>

# Services

Rook's services are ordinary programs in ring 3. The ones that look after the
system are named for angels.

| Service | Role | What it does |
| --- | --- | --- |
| **Michael** | the supervisor | watches other tasks and brings them back when they fall |
| **Raphael** | the healer | applies updates, and only sealed ones |
| **Gabriel** | the messenger | drives the network card and talks to other machines |
| **The Vault** | storage | drives the disk and serves files over sealed sessions |
| **The shell** | the console | the keyboard and the screen, for a person |

## Michael: the supervisor

<sub>`user/src/bin/michael.rs`</sub>

In a full boot the Keep starts **Michael**, the supervisor, first. He opens a
Drawbridge session with the task he watches — authenticating it over an
endpoint and trading a sealed message — and checks on it through a Task
Writ. The ring-3 test program checks the system calls, that bad
arguments and ungranted Writs are refused, that the timer preempts a
ring-3 loop, that the cryptography is correct, that it can open a
Drawbridge session with Michael, and that it can read a file from the
Vault — all over the Keep's message passing.

He also heals. With a **Restart Writ** for a task, he can have the Keep reload
it and start it afresh when it falls. That is how the shell comes back.

## The shell

<sub>`user/src/bin/shell.rs`</sub>

![The shell](images/shell.png)

The shell holds two Writs, one for the keyboard's ports and one for the
screen, and nothing else. `help` lists its commands. Up and Down recall
earlier lines, Ctrl-C drops a line, and Ctrl-L clears the screen.

`crash` brings the shell down with a real fault. The Keep ends that one task,
Michael sees it fall, and a moment later you have a fresh prompt.

## Raphael: sealed updates

<sub>`user/src/bin/raphael.rs`</sub>

Raphael swaps a running program for a new version, if the **Round Table**
sealed it:

1. On the build machine, seats of the Round Table sign the hash of the new
   image, each with Ed25519 **and** SLH-DSA (`seal/examples/great_seal.rs`).
   Two of the three seats must sign.
2. At boot, before it stops allocating memory for good, the Keep loads the new
   image into an address space of its own and takes the hash of those bytes.
3. Raphael asks the Keep for that hash and for the seal, and checks that the
   Table sealed exactly that image and that it isn't older than what runs.
4. Only then does he use his **Update Writ**: the Keep switches the task to the
   new address space and starts it afresh, with the Writs it already had.

Raphael holds only the Table's public keys, so nothing on the machine could
make a seal. The boot tests show both sides: a sealed version takes over from a
running one, and an image the seal is not for never runs.

What it doesn't do yet, plainly:

- The update is built into the Keep's image. It doesn't arrive over the network.
- The version counter that stops a rollback isn't kept across a reboot.
- The Keep takes Raphael's word. Checking seals is his job, and he alone holds
  the Writ, but the Keep doesn't check them itself. Programs that start at boot
  aren't checked against a seal either.
- The Table is a development one, whose secrets are public.

## The Vault: storage

<sub>`vault/`</sub>

The Vault is Rook's first general OS service, and it shows the microkernel
model end to end: a **device driver and a filesystem running in ring 3**,
reaching the disk only through a capability.

- The `vault` crate is the filesystem: a superblock with a fixed
  directory, files in contiguous extents, bump allocation. It is
  read-write — deleting a file reclaims its blocks by sliding the files
  above the gap down into it, so the layout stays packed with no free list
  to reason about. It rides on a `BlockDevice` trait, so it is the same
  code on real hardware and over an in-memory device in its host tests,
  and it treats the disk as untrusted — a corrupt superblock or an
  out-of-range entry is refused, not followed.
- `user::ata` is a small PIO, polled, LBA28 ATA driver. It is a *user*
  program: it reaches the controller only through the Keep's I/O system
  calls, holding an I/O Writ for the primary bus's ports and nothing else.
- The `vault` task puts the two together — it mounts the disk and serves
  files to other tasks **over a Drawbridge session**: a client opens the
  hybrid handshake, then every request and reply is sealed, so storage is
  encrypted and authenticated end to end. The sealed requests are read,
  write and delete, so the store is read-write over the channel. At boot
  the Vault reports the disk's geometry and files, and `check` reads the
  shipped motd, then writes a file, reads it back and deletes it — all over
  the sealed channel.

So the only code that touches the disk hardware is a ring-3 task the Keep
could end like any other; a bug there cannot corrupt the Keep, and the
bytes it serves never cross an endpoint in the clear. The on-disk image is
built by `tools/mkvault.py` and attached to QEMU as an IDE drive.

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
