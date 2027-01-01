<sub>[Rook](../README.md) · [The Keep](keep.md) · [Security](security.md) · [Services](services.md) · [Building and booting](building.md)</sub>

# Services

Rook's services are ordinary programs in ring 3. The ones that look after the
system are named for angels.

| Service | Role | What it does |
| --- | --- | --- |
| **Michael** | the supervisor | watches other tasks and brings them back when they fall |
| **Raphael** | the healer | picks the release a program runs, gets newer ones from allies, and goes back if one doesn't work |
| **Gabriel** | the messenger | drives the network card, and speaks to this Rook's allies and to nobody else |
| **The Vault** | storage | drives the disk and keeps files on it, encrypted, and through power cuts too |
| **The porter** | the keyboard | sees what is typed, and opens the Vault to whoever knows its password |
| **The shell** | the console | commands on the screen, for a person |

## Michael: the supervisor

<sub>`user/src/bin/michael.rs`</sub>

Michael watches over the other angels. For each he holds a **Restart Writ**,
which lets him see how it is doing and have the Keep start it afresh when it
falls. That is how the shell comes back. An angel that keeps
falling rests a little longer each time, so that it can't take up the whole
machine. One that had secrets in its memory can also ask to start over, to be rid
of them. That is no fall.

He also keeps the angel list: who stands watch, in what role, and how often
each has fallen. `angels` in the shell asks him for it.

## The shell

<sub>`user/src/bin/shell/`</sub>

![The shell](images/shell.png)

The shell holds six Writs: one for the screen, and one each to ask the porter,
Michael, Raphael, Gabriel and the Vault. `help` lists its commands. Up and Down
recall earlier lines, Ctrl-C drops a line, and Ctrl-L clears the screen.

`files`, `read`, `write` and `remove` work on your files in the Vault. `write
notes` takes the lines you type until one that is only a dot. `disk` says what
the disk holds, and `format` makes a blank one a Vault, with a password. `lock`
locks it, `password` changes the password, and `spare` makes a new spare key. These
four are up to the porter, as they take a password, and the shell never sees one.
Without a disk, the rest of the shell works as it does with one.

`castle`, `allies` and `forget` are about the Rooks that this one trusts, and
`update` gets a newer release from one of them. Without a network card that
Rook can drive, they say so.

`crash` brings the shell down with a real fault. The Keep ends that one task,
Michael sees it fall, and a moment later you have a fresh prompt.

## The porter: the keyboard, and the password

<sub>`user/src/bin/porter.rs`, `user/src/ps2.rs`</sub>

![Rook asks for the password](images/password.png)

The porter is named for the one in John 10:3, who opens to the shepherd. He holds
the Writ for the keyboard, so no other program can listen in on it. When there is a
Vault, he asks for its password below the crest. Until he has it, no shell starts,
and no other program hears of a key that is pressed.

What you type shows as stars, or as it is after Tab. Caps Lock doesn't count, as
you couldn't see that it is on. The spare key works in place of the password. After
the third wrong try, whoever guesses has to wait, and longer each time.

While the Vault is open, he hands the keys on to the shell. [How the password
protects the disk, and from what it doesn't →](security.md#the-disk-and-its-password)

## Raphael: sealed updates

<sub>`remedy/`, `user/src/bin/raphael.rs`</sub>

Raphael picks the release a program runs: the newest of the one that came with
the boot image and the one in the Vault. Today that program is the shell, and
it doesn't start until he has picked. Type `update`, and he looks for a newer
one still.

![Castling, and then an update from the ally](images/update.png)

**It comes from an ally.** He asks each ally which release it has, and gets the
newest, part by part. If that ally leaves, or sends something that isn't right,
the next one gets its turn. He believes none of them in anything, so a release
may go through any number of hands.

**It has to be sealed.** On the build machine, seats of the **Round Table** sign
the program's name, its release, and the hash of its image, each with Ed25519
**and** SLH-DSA (`seal/examples/great_seal.rs`). Two of the three seats must
sign. Raphael checks the signatures before he touches the image. Then he gives
it to the Keep, and compares the seal with the hash the Keep took of the very
bytes it would run.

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

- Only the shell is updated this way. The Keep and the other programs come with
  the boot image, and nothing checks that image.
- The Table is a development one, whose secrets are public. So for now anyone can
  seal a release, and a bad ally could pass it on.
- The ledger is a file in the Vault. Nobody can change it without the password, but
  whoever has the disk can put back an older state of all of it, or a blank one. It
  takes special hardware to prevent that.
- An approval says when it expires, but Rook doesn't know what day it is.
- The Keep takes Raphael's word. Checking seals is his job, and he alone holds
  the Writ, but the Keep doesn't check them itself.
- Once it has begun, you can't stop an update. It takes a few seconds, and at
  worst, with allies who waste his time, he gives up after ten minutes.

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

**Nobody reads the disk without the password.** The files are encrypted, and so are
their names, and a change from outside is noticed. While the Vault is locked, it
tells every program just that. [More on that →](security.md#the-disk-and-its-password)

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
folders. Disks from Rook 0.11 and before weren't encrypted. This one says so, and
leaves them as they are, so the older Rook can still read them.

## Gabriel: allies, and nobody else

<sub>`tidings/`, `user/src/bin/gabriel.rs`, `user/src/tulip.rs`, `user/src/ne2000.rs`</sub>

Gabriel drives the network card, and he alone hears from outside the machine.
He speaks to this Rook's allies, and to nobody else.

**Making an ally.** Sit down at two Rooks on the same network. At each, type
`castle` and a name for the other. Both show a code of six digits. If the codes
are the same, nobody sits between the two, and once you say so on both, they
are allies. With a Vault to remember it, they still are after a restart.
`forget` ends it.

**Silence.** To everyone else on the network, a Rook isn't there. It doesn't
answer a ping, or a question for its address, or a packet that is almost right.
It asks nobody for an address either, but makes one up, of the kind that is
there for this (169.254.x.y). When it calls an ally, the call goes to everyone,
and only the ally can tell that it is for it. The one time it answers a stranger
is while you have it castle.

**A bad network will do.** What allies say travels through
[Courier](security.md#courier-reliable-delivery), which puts up with packets
that get lost, come twice, or overtake each other. The network in the tests does
one of these to every fourth packet, and an update still takes only seconds.

**Locked means silent.** What he knows of this machine and its allies is in the
Vault. Until that is open he has no keys, and when it is locked he starts over and
forgets them, so then he doesn't answer even an ally.

**Little to take over.** Gabriel is a program like any other. He can drive the
card, and reach his own part of the Vault and the releases that he passes on, and
nothing else. What he hands to Raphael is checked like anything from outside. If
he falls, Michael brings him back. Someone who took him over could listen to the
whole network, and spoil the small chip that holds the card's address. They could
not reach memory through the card: where in memory it works is
[up to the Keep](keep.md#writs-and-messages).

What he doesn't do yet, plainly:

- He can drive only two cards: the DEC 21140, which is the *legacy network
  adapter* in Hyper-V, and the NE2000. QEMU has both, but VirtualBox, VMware and
  today's computers have neither. Everything else works without one.
- Allies find each other only on the same local network, not across the
  internet.
- All they do for each other is pass on updates. There are no messages and no
  files yet.
- Someone who recorded a call that nobody answered can play it back. The reply
  tells them that a Rook is there, and they can keep a call from coming through.
  They can't take part in one.
