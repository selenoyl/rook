<sub>[Rook](../README.md) · [The Keep](keep.md) · [Security](security.md) · [Services](services.md) · [Building and booting](building.md)</sub>

# Security

> [!WARNING]
> None of this has been audited. It matches the official test vectors, which
> shows it computes the right answers, not that it is safe. Don't trust it
> with anything real yet.

## Cryptography

<sub>`crypto/`</sub>

The first layer of Rook's security architecture: a `no_std`,
forbid-unsafe library written from the specifications, since Rook vendors
no crates.

- **SHA-256 and SHA-512** (FIPS 180-4), **SHA3-256/512 and SHAKE128/256**
  (FIPS 202), **HMAC** (RFC 2104) and **HKDF** (RFC 5869).
- **ChaCha20**, **Poly1305**, and the **ChaCha20-Poly1305 AEAD**
  (RFC 8439).
- **Argon2id** (RFC 9106), which makes keys from passwords, over **BLAKE2b**
  (RFC 7693).
- **X25519** Diffie-Hellman (RFC 7748) and **Ed25519** signatures
  (RFC 8032), over a shared 2^255-19 field.
- **ML-KEM-1024** (FIPS 203), the post-quantum key-encapsulation mechanism —
  the quantum-resistant half of Rook's hybrid key exchange.
- **ML-DSA-87** (FIPS 204), the lattice post-quantum signature (Dilithium) —
  the quantum-resistant half of a node's hybrid identity, beside Ed25519.
- **SLH-DSA-SHAKE-128f** (FIPS 205), the stateless hash-based post-quantum
  signature (SPHINCS+) — for the **Great Seal**, Rook's software-update
  signature, where its conservative hash-based security is worth the large
  signature.
- The symmetric pieces and the X25519 ladder are constant-time — no step
  branches on a key or a secret. Ed25519 signing is not yet (its
  double-and-add walks the scalar's bits), and the code says so. Argon2id isn't
  by design: after the first half of its first pass, where it reads in memory
  depends on the password.

Every primitive is checked against the official RFC/NIST **known-answer
vectors** two ways: as host unit tests (`make test` runs them), and by
`crypto::self_test()`, which runs in ring 3, in the self-check and when you type
`crypto`. ML-KEM-1024, ML-DSA-87 and SLH-DSA are pinned to the NIST ACVP
vectors — the full keys, signatures and ciphertext on the host (ML-KEM
encaps/decaps, and ML-DSA and SLH-DSA keygen/sign/verify), and compact
checks in ring 3 (ML-KEM keygen hashes plus a round-trip, and an ML-DSA and
an SLH-DSA signature verify). A single wrong constant or rotation fails a
vector, so this is a real correctness gate. It has not been through a security
audit, so — as the design doc itself budgets — nothing here protects
anything real until it has.

## The disk, and its password

<sub>`vault/`, `user/src/bin/vault.rs`, `user/src/bin/porter.rs`</sub>

Everything that Rook keeps on a disk is encrypted, down to the names of the files.
A password opens it.

- **Every guess is expensive.** Argon2id makes a key from the password, and fills
  64 MiB three times over to do so: the second of the two settings that RFC 9106
  recommends. Once, that takes a PC a fraction of a second. It makes guessing slow
  for everyone, even on computers built for it, but it can't save a bad password.
  Four or five words picked at random make a good one.
- **That key opens another one.** The master key is random, and the disk holds it
  twice: encrypted under the key from the password, and under one from a **spare
  key**. So changing the password doesn't mean writing every file anew. The spare
  key has 25 letters and digits, which is 125 random bits, and is shown once, for
  you to write down.
- **Changes are noticed.** Each block carries a tag from ChaCha20-Poly1305 that
  fits only there, and the directory has one for all of it. A file gets a new key
  each time it is written, and so does the directory, so no key ever encrypts two
  things in the same way.
- **Only the porter sees a password.** He minds the keyboard, and hands on to the
  shell what is meant for it. What he doesn't need any more he overwrites, and so
  does the Vault.
- **A locked Rook keeps no secrets.** When you type `lock`, the Vault, the shell and
  Gabriel start over with their memory as new: the keys, your files and the allies
  are gone from it. A test then searches all of the machine's memory, and finds no
  key, no password, and nothing from a file.

What it doesn't do, plainly:

- While the Vault is open, its key is in memory. Whoever can read that has it, and
  that includes the computer a virtual machine runs on. A checkpoint of a running
  virtual machine has a copy too, so lock Rook before you make one.
- Someone who gets at the disk can put back an older state of all of it, or a blank
  one. Nothing on the disk itself could show that. They can also see how much of it
  was ever used, and what changes between two looks.
- A new password is for this disk. A copy that someone made before still opens with
  the old one.
- Nothing checks the boot image yet. Someone who can change that could have it keep
  your password.
- A shell that was taken over could draw a screen that looks like the porter's, and
  ask for the password there. There is no key yet that only he would answer to.
- Rook doesn't lock by itself when you walk away.

## Drawbridge: private, proven sessions

<sub>`drawbridge/`</sub>

Drawbridge is how two Rooks prove who they are and agree on keys. Each has a
long-term **hybrid identity**, an Ed25519 key and an ML-DSA-87 key, both made
from one random secret that never leaves the machine.

**The first time**, the two run a handshake of three messages:

- **Two key exchanges in one.** Each side brings a fresh X25519 key, and they
  share an ML-KEM-1024 secret as well. The session's keys come from both, so an
  attacker has to break a classical *and* a post-quantum problem. These keys are
  never used twice, so what was recorded stays secret even if an identity is
  stolen later.
- **Two signatures each.** Each side signs everything public in the exchange
  with both halves of its identity, and both have to check. Identities and
  signatures travel encrypted, so someone who only listens learns neither.
- **Six digits to compare.** All this proves that the other end holds its keys,
  but not that it is the machine across the table. So both screens show a code
  that comes from the whole exchange, and two people compare. The machine that
  goes first commits to a random number, and reveals it only at the end. Whoever
  sits in the middle has to settle on everything they send before they can know
  a code, so all they have is one guess in a million, and four of those before
  somebody has to type `castle` again. Without the commitment they could try
  keys until the codes match, which takes a PC less than a minute.

**Every time after that**, they *resume*. Both saved keys from the last time, and
two messages of 48 bytes prove it and make new ones. That is small enough for a
single LoRa packet, though nothing here is tied to LoRa.

- **Silence for strangers.** Whoever calls without the saved key gets no reply at
  all, so they can't tell that anyone is there.
- **Every call replaces the saved key.** One that is stolen later doesn't open
  what was said before. Packets get lost and machines lose power, so each side
  keeps the old key until it is sure of the other. A test cuts the power at every
  moment of a call, and the two still know each other.

The keys of a session go to Courier, for a link that loses packets. Over a link
that doesn't, a session can carry messages itself. It numbers them, and refuses
any that are repeated or out of order.

The host tests change every part of every message, put someone in the middle, and
play old messages back. The self-check runs a whole handshake in ring 3, and so
does `drawbridge` in the shell. Like the cryptography beneath it, the protocol is
**not audited**.

Inside one machine Rook doesn't need any of this: the Keep itself carries a
message from one task to another and says who sent it, and no other task can see
it.

## Courier: reliable delivery

<sub>`courier/`</sub>

Courier makes reliable messages out of a network that isn't. It is modelled on
QUIC rather than TCP, and travels as UDP, so any ordinary network can carry it.

- It has several **streams**. Each is a run of messages that arrive complete and
  in order, and a loss on one doesn't hold up another.
- A message is sent again until the other end says it has it, and only what went
  missing is sent again.
- Each packet is sealed with ChaCha20-Poly1305, with its number as the nonce. So
  packets may come in any order, and everything but the number is encrypted.
- **Each packet counts once.** One that is played back gets no answer, and neither
  does one that somebody held back, unless it brings something new. In a test, a
  stranger repeats everything that two Rooks ever said to each other, and hears
  nothing.

Its tests run it over a link that loses, repeats and reorders packets, and feed it
nonsense, both from strangers and from the other end.
[Gabriel](services.md#gabriel-allies-and-nobody-else) uses it between two
machines. It has no flow or congestion control beyond a fixed number of messages
on their way at once, and a connection can't move from one kind of link to
another yet. Not audited.

## The Great Seal: who may change Rook

<sub>`seal/`</sub>

Rook accepts a software update only when enough members of the **Round
Table** have signed it — never on one key's say-so. The `seal` crate is
that rule, built on `crypto`:

- The **Round Table** is a small signed policy: a list of **seats** (each
  one Ed25519 key and one SLH-DSA key) and a threshold `k`. The **Great
  Seal** is `k` separate seats each signing the same update, with *both* of
  their keys — so the approval holds even if elliptic curves fall, and
  SLH-DSA's conservative hash-based security guards the most consequential
  signature Rook has. Requiring `k` separate signatures (not threshold
  cryptography) is what lets the Table use SLH-DSA and keep each seat on its
  own offline device.
- The threshold stays **below** the seat count, so a lost or offline backup
  seat can never lock everyone out.
- Two counters stop rollback. An update names a **monotonic image version**,
  and a node refuses anything below the version it has booted; the **Table
  itself is versioned**, so an old Table can't be replayed to re-admit a
  retired seat. **Changing the Table needs the current Table's approval.**
- Every approval binds the image hash, the image version, the Table version,
  and an install-by **expiry**, and an image approval can never be replayed
  as a Table one.

- An image approval also names the program it is for and the version of the
  Keep's calls that it needs, so a sealed shell can't be passed off as
  something else.

A seal travels in front of its image, in one package (`seal/src/package.rs`).
[Raphael](services.md#raphael-sealed-updates), the healer, checks it, keeps the
version counter, and lists what that doesn't protect against yet. The crate
holds no secrets itself. Its host tests cover a 2-of-3 Table sealing an image
and authorizing a new Table, and every rule that must refuse one: too few
seats, a repeated seat, a wrong signature, a tampered hash, an older version,
another program, the wrong Table, an expired approval, a malformed Table, and
bytes that were cut short, lengthened or changed. Signing is deterministic and,
like the crypto beneath it, **not audited**.

## The Signet: approval in your pocket

<sub>`signet/`</sub>

An optional pocket approval device: a login, an admin action or an update
can be made to need a press on a Knight. The service sends a one-time
challenge, the Knight shows the request, and a press approves it. `signet`
is the cryptographic core, built on `crypto` and `drawbridge`:

- **Everyday** approvals are a 32-byte MAC under a *short-code key* — a
  Drawbridge `SavedKey` the Knight and the service share from pairing — so
  an approval fits in one packet. The service's prompt carries a MAC too,
  so the Knight only ever shows a real request, not one an attacker forged.
- **High-value** actions take the full hybrid Ed25519 + ML-DSA-87 signature
  under the Knight's long-term identity (~4.7 KB), verifiable by anyone
  holding its public key. The service's policy, never the request, decides
  which form an action needs.
- Either form binds the exact request — the service, the action, the
  **matched number** the person compared on both screens, a fresh
  challenge, the direction, and an expiry — so changing any of them breaks
  it.

Host tests cover both paths and every refusal: expiry, a wrong key, a
tampered field, a prompt that is not an approval, and a signature from
another Knight. Enrollment, the number-matching interface, batch receipts
and key renewal are still to come. Not audited.

## What is still missing

Other systems have some defenses that Rook doesn't have yet. They come next.

- **Everything is always at the same place in memory,** the Keep and the programs
  alike. Someone who finds a hole has it easier when they know where things are.
- **Nothing protects from processor leaks,** such as Spectre and Meltdown. A program
  that was taken over could use them to learn what it has no right to read.
- **Nothing checks the boot image,** neither the Keep nor the programs in it.

## What is only for show

The secrets of the development Round Table are published in this repository
(`seal/examples/great_seal.rs`), so that everyone can build and seal a release.
They protect nothing. A Rook that is to protect something needs a Table of its
own, whose public keys go into `user/src/round_table.rs`. The disks that the
Makefile makes open with *open sesame*.

Everything else that is secret is made at random on the machine it belongs to.
