//! Drawbridge: how two Rooks prove who they are and agree on keys.
//!
//! **First contact** is a handshake in three messages (see [`handshake`]).
//! Each side brings a fresh X25519 key and they share an ML-KEM-1024 secret,
//! so what is recorded today stays secret when an identity key is stolen
//! tomorrow, or a quantum computer is built. Each signs the exchange with
//! both halves of its long-term identity, Ed25519 and ML-DSA-87, and both
//! have to check. Identities and signatures travel encrypted.
//!
//! **Castling** is that same handshake between two machines whose people are
//! present. Both screens show six digits, and if they are the same, nobody
//! sits in the middle.
//!
//! **Resuming** (see [`resume`]) is for two machines that have met. Both saved
//! a key then, and two tiny messages are enough to prove that and agree on new
//! ones. A machine doesn't answer anyone who can't.
//!
//! Either way the two come away with a [`Session`]. It numbers every message,
//! so one that is repeated or out of order is refused. Over a link where that
//! happens all the time, its keys go to Courier instead.
//!
//! The caller supplies the randomness: this crate has no source of its own.
//! Like everything under `crypto`, it has not been audited, so it protects
//! nothing real yet.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod handshake;
pub mod resume;
mod session;

pub use handshake::{Done, Initiator, Responder};
pub use session::Session;

use crypto::{
    MLDSA_PK_LEN, MLDSA_SK_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN, Sha512, expand_sha512, extract_sha512,
    mldsa_keygen, mldsa_sign, mldsa_verify, shake256,
};

/// Public ephemeral sizes.
const X_PUB: usize = 32; // X25519 public key
const ED_PUB: usize = 32; // Ed25519 public key
const ED_SIG: usize = 64; // Ed25519 signature

/// A node's public identity on the wire: an Ed25519 key followed by an
/// ML-DSA-87 key. Pinning or trusting a peer means pinning these bytes.
pub const ID_LEN: usize = ED_PUB + MLDSA_PK_LEN; // 2624
/// A hybrid signature over the transcript: Ed25519 then ML-DSA-87.
pub const SIG_LEN: usize = ED_SIG + crypto::MLDSA_SIG_LEN; // 4691
/// The sealed handshake payload: identity ‖ signature.
const PAYLOAD: usize = ID_LEN + SIG_LEN; // 7315
/// That payload once sealed: plus the 16-byte AEAD tag.
const SEALED: usize = PAYLOAD + 16;

/// Bytes on the wire for the three handshake messages.
/// msg1 = e_i ‖ ML-KEM ek ‖ commitment
pub const MSG1_LEN: usize = X_PUB + MLKEM_EK_LEN + 32;
/// msg2 = e_r ‖ ML-KEM ciphertext ‖ seal(id_r ‖ sig_r)
pub const MSG2_LEN: usize = X_PUB + MLKEM_CT_LEN + SEALED;
/// msg3 = seal(opening ‖ id_i ‖ sig_i)
pub const MSG3_LEN: usize = 32 + SEALED;

/// Domain-separation label mixed into the transcript hash. v4 is the hybrid
/// X25519 + ML-KEM-1024 exchange with a hybrid Ed25519 + ML-DSA-87 identity,
/// and a code to compare that the initiator commits to.
const PROTO: &[u8] = b"rook-drawbridge-v4-hybrid";
/// Role labels prefixed to the signed transcript, so a responder's
/// signature can never be replayed as an initiator's, or the reverse.
const ROLE_RESPONDER: &[u8] = b"drawbridge responder";
const ROLE_INITIATOR: &[u8] = b"drawbridge initiator";
/// Each handshake key encrypts exactly one message, so a fixed nonce is
/// safe (the key is never reused).
const HS_NONCE: [u8; 12] = [0u8; 12];

/// Why a handshake step or a sealed message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A ciphertext's authentication tag did not check: tampering, the
    /// wrong key, or a replayed/reordered message.
    BadTag,
    /// An identity's signature over the transcript did not verify.
    BadSignature,
    /// The initiator's opening is not the one it committed to.
    BrokenCommitment,
    /// The peer authenticated, but as an identity the caller pinned
    /// against.
    IdentityRejected,
    /// The Diffie-Hellman gave the all-zero shared secret, which means the
    /// peer sent a low-order point. Refused (RFC 7748 §6.1).
    WeakKey,
    /// The message counter for this direction is exhausted; the session
    /// must be torn down rather than reuse a nonce.
    CounterExhausted,
}

/// A long-term hybrid identity: an Ed25519 key pair and an ML-DSA-87 key
/// pair. Both are derived from one 32-byte secret, so a caller still holds
/// a single secret, but the node signs and is verified with both schemes.
#[derive(Clone)]
pub struct Identity {
    pub(crate) ed_secret: [u8; 32],
    ed_public: [u8; ED_PUB],
    pub(crate) mldsa_secret: [u8; MLDSA_SK_LEN],
    mldsa_public: [u8; MLDSA_PK_LEN],
}

impl Identity {
    /// Build an identity from a 32-byte secret (the caller's to generate
    /// from real randomness and to keep secret). The Ed25519 key is that
    /// secret; the ML-DSA key is generated from a seed expanded from it, so
    /// both halves are bound to the one secret.
    pub fn from_secret(secret: &[u8; 32]) -> Identity {
        let ed_public = crypto::public_key(secret);
        let mldsa_seed = expand_seed(secret, LABEL_MLDSA_ID);
        let (mldsa_public, mldsa_secret) = mldsa_keygen(&mldsa_seed);
        Identity {
            ed_secret: *secret,
            ed_public,
            mldsa_secret,
            mldsa_public,
        }
    }

    /// The public identity others pin and verify against: the Ed25519 key
    /// followed by the ML-DSA-87 key, `ID_LEN` bytes.
    pub fn public(&self) -> [u8; ID_LEN] {
        let mut out = [0u8; ID_LEN];
        out[..ED_PUB].copy_from_slice(&self.ed_public);
        out[ED_PUB..].copy_from_slice(&self.mldsa_public);
        out
    }
}

/// Sign `msg` with both halves of `id`: Ed25519 then ML-DSA-87, packed into
/// one `SIG_LEN` buffer.
pub fn hybrid_sign(id: &Identity, msg: &[u8]) -> [u8; SIG_LEN] {
    let mut out = [0u8; SIG_LEN];
    out[..ED_SIG].copy_from_slice(&crypto::sign(&id.ed_secret, msg));
    out[ED_SIG..].copy_from_slice(&mldsa_sign(msg, &id.mldsa_secret));
    out
}

/// Verify a hybrid signature against a public identity. Both the Ed25519
/// and the ML-DSA-87 signature must check — breaking one scheme is not
/// enough to forge.
pub fn hybrid_verify(id: &[u8; ID_LEN], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    let mut ed_public = [0u8; ED_PUB];
    ed_public.copy_from_slice(&id[..ED_PUB]);
    let mut mldsa_public = [0u8; MLDSA_PK_LEN];
    mldsa_public.copy_from_slice(&id[ED_PUB..]);
    let mut ed_sig = [0u8; ED_SIG];
    ed_sig.copy_from_slice(&sig[..ED_SIG]);
    crypto::verify(&ed_public, msg, &ed_sig) && mldsa_verify(msg, &sig[ED_SIG..], &mldsa_public)
}

/// The keys the handshake derives from the shared secrets and the transcript:
/// two to encrypt the handshake's own messages, two for the session (one per
/// direction), and the root of what both sides save.
pub(crate) struct Keys {
    pub hs_r: [u8; 32],
    pub hs_i: [u8; 32],
    pub r2i: [u8; 32],
    pub i2r: [u8; 32],
    pub root: [u8; 32],
}

/// SHA-512 over the protocol label and every public value of the handshake.
/// Both sides sign it and mix it into the key schedule, so a tampered
/// handshake gives a different transcript and fails.
pub(crate) fn transcript(
    msg1: &[u8; MSG1_LEN],
    e_r: &[u8; 32],
    ct: &[u8; MLKEM_CT_LEN],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(PROTO);
    h.update(msg1);
    h.update(e_r);
    h.update(ct);
    h.finalize()
}

/// HKDF-SHA-512 the two shared secrets and the transcript into the session's
/// keys. The input keying material is the X25519 secret followed by the
/// ML-KEM secret, so breaking the session needs breaking *both* a classical
/// and a post-quantum problem; the transcript is the salt, so every key is
/// bound to the exact handshake.
pub(crate) fn derive(dh: &[u8; 32], pq: &[u8; 32], th: &[u8; 64]) -> Keys {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh);
    ikm[32..].copy_from_slice(pq);
    let prk = extract_sha512(th, &ikm);
    let key = |info: &[u8]| {
        let mut key = [0u8; 32];
        expand_sha512(&prk, info, &mut key);
        key
    };
    Keys {
        hs_r: key(b"drawbridge v4 handshake, responder"),
        hs_i: key(b"drawbridge v4 handshake, initiator"),
        r2i: key(b"drawbridge v4 session, from the responder"),
        i2r: key(b"drawbridge v4 session, from the initiator"),
        root: key(b"drawbridge v4 saved keys"),
    }
}

/// What the initiator commits to in msg1, without giving it away.
pub(crate) fn commit(opening: &[u8; 32]) -> [u8; 32] {
    const LABEL: &[u8; 24] = b"rook castling commitment";
    let mut input = [0u8; 24 + 32];
    input[..24].copy_from_slice(LABEL);
    input[24..].copy_from_slice(opening);
    let mut out = [0u8; 32];
    shake256(&input, &mut out);
    out
}

/// Six digits for two people to compare while their machines castle. If they
/// are the same on both screens, nobody sits between the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code(pub u32);

impl core::fmt::Display for Code {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

pub(crate) fn code(th: &[u8; 64], opening: &[u8; 32]) -> Code {
    let prk = extract_sha512(th, opening);
    let mut out = [0u8; 8];
    expand_sha512(&prk, b"rook castling code", &mut out);
    Code((u64::from_le_bytes(out) % 1_000_000) as u32)
}

/// A secret that two machines share from an earlier handshake.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SavedKey(pub [u8; 32]);

/// What a machine saves for another after first contact. Each makes its calls
/// with a key of its own. So two calls that cross on the way have nothing to
/// do with each other, and can't leave the two machines out of step.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SavedKeys {
    /// For the calls this machine makes.
    pub ours: SavedKey,
    /// For the calls the other one makes.
    pub theirs: SavedKey,
}

/// Derive both, bound to the two identities, so that a saved key can't be
/// mistaken for one that is shared with somebody else.
pub(crate) fn saved_keys(
    root: &[u8; 32],
    id_i: &[u8; ID_LEN],
    id_r: &[u8; ID_LEN],
    initiator: bool,
) -> SavedKeys {
    let prk = extract_sha512(root, id_i);
    let key = |caller: u8| {
        let mut info = [caller; ID_LEN + 1];
        info[..ID_LEN].copy_from_slice(id_r);
        let mut key = [0u8; 32];
        expand_sha512(&prk, &info, &mut key);
        SavedKey(key)
    };
    let (by_initiator, by_responder) = (key(1), key(2));
    let (ours, theirs) = if initiator {
        (by_initiator, by_responder)
    } else {
        (by_responder, by_initiator)
    };
    SavedKeys { ours, theirs }
}

/// Build `role || transcript` into a fixed buffer for signing or
/// verifying. The longest role label is 20 bytes, so 84 bytes is always
/// enough.
pub(crate) fn signed_message(role: &[u8], th: &[u8; 64]) -> ([u8; 96], usize) {
    let mut buf = [0u8; 96];
    buf[..role.len()].copy_from_slice(role);
    buf[role.len()..role.len() + 64].copy_from_slice(th);
    (buf, role.len() + 64)
}

/// True if every byte is zero (the rejected weak-key DH output).
pub(crate) fn is_zero(x: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in x {
        acc |= b;
    }
    acc == 0
}

/// Expand a 32-byte handshake seed into one ephemeral secret, domain-
/// separated by `label`, with SHAKE256. Each side derives the several
/// secrets it needs (X25519 and ML-KEM) from its single random seed.
pub(crate) fn expand_seed(seed: &[u8; 32], label: u8) -> [u8; 32] {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(seed);
    input[32] = label;
    let mut out = [0u8; 32];
    shake256(&input, &mut out);
    out
}

const LABEL_X25519: u8 = 1;
const LABEL_MLKEM_D: u8 = 2;
const LABEL_MLKEM_Z: u8 = 3;
const LABEL_MLKEM_M: u8 = 4;
/// Expands an identity's 32-byte secret into the seed for its ML-DSA key.
const LABEL_MLDSA_ID: u8 = 5;
const LABEL_OPENING: u8 = 6;

/// Run a handshake between two fixed identities, resume from what it saved,
/// exchange a message each way, and confirm that tampering is caught. Returns
/// true only if every step behaves. This is the check the `check` program
/// runs in ring 3.
pub fn self_test() -> bool {
    meet_and_resume().is_ok_and(|ok| ok)
}

fn meet_and_resume() -> Result<bool, Error> {
    // Real machines draw all of these at random.
    let id_i = Identity::from_secret(&[0x11; 32]);
    let id_r = Identity::from_secret(&[0x22; 32]);
    let initiator = Initiator::start(&[0x33; 32], Some(id_r.public()));
    let (responder, msg2) = Responder::respond(&id_r, &[0x44; 32], initiator.msg1())?;
    let (i, msg3) = initiator.finish(&id_i, &msg2)?;
    let r = responder.finish(&msg3)?;
    if i.peer != id_r.public() || r.peer != id_i.public() || i.code != r.code {
        return Ok(false);
    }

    let (caller, hello) = resume::Caller::start(&i.saved.ours, &[0x55; 32]);
    let answered = resume::answer(&r.saved.theirs, &[0x66; 32], &hello)?;
    let mut caller = caller.finish(&answered.reply)?;
    let mut callee = answered.resumed;
    if caller.next != callee.next {
        return Ok(false);
    }

    let mut there = *b"the drawbridge is down";
    let tag = caller.session.seal(&mut there)?;
    callee.session.open(&mut there, &tag)?;
    let mut back = *b"enter, friend";
    let tag = callee.session.seal(&mut back)?;
    caller.session.open(&mut back, &tag)?;
    if &there != b"the drawbridge is down" || &back != b"enter, friend" {
        return Ok(false);
    }

    // A single changed bit must be refused, not decrypted.
    let mut tampered = *b"tamper";
    let mut tag = caller.session.seal(&mut tampered)?;
    tag[0] ^= 1;
    Ok(callee.session.open(&mut tampered, &tag).is_err())
}

#[cfg(test)]
mod tests;
