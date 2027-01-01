<div align="center">

<img src="assets/rook-crest.png" width="200" alt="The Rook crest: three gold rooks around one point">

# Rook

**An operating system written from scratch in Rust, security first.**

*Nisi Dominus custodierit civitatem, frustra vigilat qui custodit eam.*

[The Keep](docs/keep.md) · [Security](docs/security.md) · [Services](docs/services.md) · [Building and booting](docs/building.md) · [Design](https://claude.ai/artifact/Ddf9ZD5sMHLMDQuUsa73kh)

<br>

<img src="docs/images/loading.png" width="820" alt="Rook's loading screen: the crest, the name, and the motto, with a line of light between them">

</div>

<br>

Rook is a small operating system and network protocol built so that a mistake
in one part can't become a mistake in all of them. Its kernel, **the Keep**,
does as little as it can. Drivers, storage, networking and the shell are
ordinary programs, and each can touch only what the Keep gave it a **Writ**
for. Traffic between machines is protected by classical *and* post-quantum
cryptography, so an attacker has to break both.

> [!WARNING]
> Rook is experimental. Its cryptography is checked against the official test
> vectors but **has not been audited**. Don't trust it with anything real yet.

## Try it

```sh
make run     # boot it in a QEMU window, with the boot report
make pair    # two Rooks on one network, in a window each
make iso     # build build/rook.iso, for a virtual machine or a PC
```

The ISO shows the screen above while it starts, and then the shell. In Hyper-V,
use a **Generation 1** machine, and add a **Legacy Network Adapter** if it is to
meet another Rook. Type `help`, or `crash` to bring the shell down and watch the
system heal it. Give it a blank disk and it keeps your files, too. With
`make pair`, type `castle` at both machines to make them allies, and then `update`
at the cottage. [More on building and booting →](docs/building.md)

## What is inside

```mermaid
flowchart TB
    other(["Another Rook"])
    shell["<b>Shell</b><br>keyboard, screen"]
    michael["<b>Michael</b><br>heals what falls"]
    raphael["<b>Raphael</b><br>sealed updates"]
    vault["<b>The Vault</b><br>disk, files"]
    gabriel["<b>Gabriel</b><br>network card"]
    writs{{"system calls, each checked against a Writ"}}
    keep["<b>The Keep</b><br>scheduling · memory · interrupts · messages"]

    other <-. "Drawbridge over UDP" .-> gabriel
    shell & michael & raphael & vault & gabriel --- writs
    writs --- keep

    classDef program fill:#15171b,stroke:#b8922e,color:#f4efe3
    classDef core fill:#f2c230,stroke:#f2c230,color:#15171b
    classDef gate fill:#15171b,stroke:#f2c230,color:#f2c230
    class shell,michael,raphael,vault,gabriel,other program
    class keep core
    class writs gate
    linkStyle default stroke:#b8922e
```

| Part | What it does |
| --- | --- |
| **The Keep** | A microkernel of under 5,000 lines. Memory is never both writable and executable, every stack has a guard page, and nothing is allocated after boot. [→](docs/keep.md) |
| **Writs** | Unforgeable rights, kept by the Keep: to message a task, drive a device, write on the screen, or restart or update another task. Without the Writ, the answer is no. [→](docs/keep.md#writs-and-messages) |
| **Self-healing** | When a program crashes, the Keep ends only that program, and Michael can start it afresh. [→](docs/keep.md#healing-and-updating) |
| **Drawbridge** | Private sessions where both ends prove who they are: X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87. [→](docs/security.md#drawbridge-private-proven-sessions) |
| **The Great Seal** | Wherever an update came from, Raphael runs it only if enough of the Round Table's seats signed that exact image. If it doesn't work he goes back to the one before, and never below one that did. [→](docs/services.md#raphael-sealed-updates) |
| **The Vault** | Files on a disk, which outlast a power cut. The driver and the filesystem run in ring 3, and each program reaches only its own part. [→](docs/services.md#the-vault-storage) |
| **Allies** | Two people compare six digits, and from then on their Rooks know each other and pass updates on, even over a bad network. To everyone else on it, a Rook says nothing at all. [→](docs/services.md#gabriel-allies-and-nobody-else) |

There are no external crates: the kernel, the drivers and the cryptography are
all in this repository. `unsafe` is allowed in two places, and
[UNSAFE.md](UNSAFE.md) lists every use and why it is sound.

## What is next

1. **UEFI,** so that newer PCs and Hyper-V Generation 2 can boot it.
2. **More network cards.** So far Rook can drive Hyper-V's legacy adapter and an
   NE2000. VirtualBox, VMware and today's PCs have neither.

---

<div align="center">
<sub>Designed by Ryan Raikes</sub>
</div>
