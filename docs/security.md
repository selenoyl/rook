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
  double-and-add walks the scalar's bits), and the code says so.

Every primitive is checked against the official RFC/NIST **known-answer
vectors** two ways: as host unit tests (`make test` runs them), and by
`crypto::self_test()`, which the `check` program runs **in ring 3 at every
boot**. ML-KEM-1024, ML-DSA-87 and SLH-DSA are pinned to the NIST ACVP
vectors — the full keys, signatures and ciphertext on the host (ML-KEM
encaps/decaps, and ML-DSA and SLH-DSA keygen/sign/verify), and compact
checks in ring 3 (ML-KEM keygen hashes plus a round-trip, and an ML-DSA and
an SLH-DSA signature verify). A single wrong constant or rotation fails a
vector,
so this is a real correctness gate. It has not been through a security
audit, so — as the design doc itself budgets — nothing here protects
anything real until it has.

## Drawbridge: private, proven sessions

<sub>`drawbridge/`</sub>

The protocol two Rook tasks (eventually two angels) use to talk securely.
Each holds a long-term **hybrid identity** — an Ed25519 key and an
ML-DSA-87 key; a three-message handshake gives them a shared, encrypted
session:

- A **hybrid, post-quantum key exchange**: each side contributes a fresh
  **ephemeral X25519** key, and the initiator also offers an ephemeral
  **ML-KEM-1024** encapsulation key that the responder encapsulates to. The
  session key is derived from *both* shared secrets, so recovering it means
  breaking a classical **and** a post-quantum problem. The ephemeral keys
  are per-session, so the session stays **forward-secret** even if an
  identity key is later stolen.
- Each side **signs the transcript** — every public value of the handshake
  — with **both** halves of its identity, Ed25519 and ML-DSA-87, for
  **mutual authentication** bound to this exact exchange. A verifier
  requires both signatures, so the identity holds even if elliptic curves
  fall. The identities and signatures travel encrypted, so an eavesdropper
  learns neither, and a valid tag also confirms the peer agreed the same
  key.
- The data channel numbers every message with a per-direction counter, so
  a **replayed or reordered** message is refused.

This is a SIGMA-style design hybridized with ML-KEM, the same shape the
post-quantum work in TLS and Noise is taking, built only from `crypto`
above. `drawbridge::self_test()` runs a full handshake and sealed exchange
**in ring 3 at every boot**, and the host tests additionally prove
tampering (of both the X25519 and the ML-KEM parts), replay, reorder, a
pinned-identity mismatch and a low-order point are all caught. The caller
supplies the random seed — in the running demo, Michael and `check` draw
theirs from the Keep's CSPRNG. Like the crypto beneath it, the protocol is
**not audited**.

And it already runs **between two separate tasks over real endpoints**: at
every boot, `check` (the initiator) and `michael` (the responder) run the
handshake through the Keep's message passing — each pinning the other's
identity — and trade a sealed message, with a small fragmentation layer
(`send_blob`/`recv_blob`) splitting each handshake message across the
register-sized IPC packets. The two use fixed demo identity keys, clearly
marked as such; real ones come from per-device entropy and Castling.

Both the key exchange and the identity are hybrid — classical *and*
post-quantum, so an attacker must break both.

Drawbridge is transport-agnostic — it is just byte messages. Today they
ride the Keep's in-process IPC; across machines they ride **Courier over
UDP on an ordinary Wi-Fi or Ethernet network**, the first edition's path.
Keeping the messages small also lets them survive a low-power mesh link
(the Pawn edition's LoRa radio), but nothing here is tied to LoRa.

The full handshake above is **first contact**. It is heavy — the two
~4.6 KB ML-DSA signatures dominate — so machines run it only once per
peer, then save a key and **resume**. A resumption is two tiny messages
(32 and 48 bytes — small enough even for a single LoRa packet): a fresh
X25519 exchange keyed by the saved key, with no signatures and no ML-KEM,
authenticated because only the real peer holds that key. Each resumption
ratchets the saved key forward. Two machines can also establish the first
saved key **in person** by **Castling** — a hybrid exchange over IR or a
link cable, authenticated by presence and a six-digit code the two people
compare, so no relay can sit between them. Both paths are in `drawbridge`
and covered by host tests; wiring resumption and Castling into the running
ring-3 demo comes next.

## Courier: reliable delivery

<sub>`courier/`</sub>

Across machines, Drawbridge's byte messages ride **Courier**, the doc's
reliable, multi-stream transport — carried inside Drawbridge over UDP, so
over an ordinary Wi-Fi or Ethernet network. It is modelled on QUIC, not a
modified TCP: a datagram link that loses, reorders and duplicates packets
becomes a set of independent **streams**, each an ordered, reliable run of
messages.

- A loss on one stream never stalls another — each stream delivers in
  order on its own, and out-of-order messages wait in a bounded buffer.
- Only the packets that actually went missing are resent: every message is
  acknowledged, and a retransmit timer resends just the unacknowledged.
- Every packet is sealed with ChaCha20-Poly1305 under a **monotonic packet
  number** as its nonce, so the headers are encrypted and checked on every
  packet and — unlike a Drawbridge session, which assumes ordered delivery
  — Courier needs no order underneath it; a reordered, duplicated or
  replayed packet is handled, not fatal. Its two directional keys come from
  a Drawbridge handshake: Courier is what runs *inside* the sealed channel.

It is driven by a pull API (`send`, `poll_transmit`, `on_packet`,
`poll_deliver`, `tick`), so its host tests prove reliable, in-order,
stream-independent delivery over a simulated lossy, reordering, duplicating
link, and feed it random and corrupted packets. Over a real (emulated)
network card it carries a message between two machines; see
[Gabriel](services.md#gabriel-on-a-real-wire). Flow and congestion control,
connection migration between links and byte-stream framing are still to come.
Not audited.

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

A seal travels with its update as bytes (`seal/src/bundle.rs`), and
[Raphael](services.md#raphael-sealed-updates), the healer, checks it. The
crate holds no secrets itself; its host tests cover a 2-of-3 Table sealing an image and authorizing a
new Table, and every rule that must refuse one — too few seats, a repeated
seat, a wrong signature, a tampered hash, an older version, the wrong
Table, an expired approval, a malformed Table, and bytes that were cut short,
lengthened or changed. Signing is deterministic
and, like the crypto beneath it, **not audited**.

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

## What is only for show

Some keys are fixed and published in this repository, so that the demos
behave the same for everyone. They protect nothing:

- the identities of Michael, `check` and the Vault (`user/src/lib.rs`), and of
  the two machines in the network demo (`user/src/bin/gabriel.rs`);
- the secrets of the development Round Table (`seal/examples/great_seal.rs`).
