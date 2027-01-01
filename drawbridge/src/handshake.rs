//! First contact: the handshake of two machines that share nothing yet.
//!
//! ```text
//!   Initiator                                           Responder
//!   msg1:  e_i ‖ ek ‖ commitment            ------------->
//!          <-------------   msg2:  e_r ‖ ct ‖ seal(id_r ‖ sig_r)
//!   msg3:  seal(opening ‖ id_i ‖ sig_i)     ------------->
//! ```
//!
//! `e_i` and `e_r` are fresh X25519 public keys, `ek` a fresh ML-KEM-1024
//! key, and `ct` the secret encapsulated to it. The session's keys come from
//! the X25519 secret **and** the ML-KEM secret, so an attacker has to break
//! both. `id` is a machine's public identity and `sig` its signature over the
//! transcript: every public value above. They travel sealed.
//!
//! **Castling.** This proves that the other end is who it says it is, but not
//! that it is the machine on the table across the room. Someone in the middle
//! could run one handshake with each. So both machines show six digits, and
//! the people who sit at them compare. The digits come from the transcript
//! and from the *opening*, 32 random bytes. The initiator commits to those in
//! msg1 and reveals them in msg3. Whoever sits in the middle has to settle on
//! everything they send before they can know either machine's digits, so all
//! they have is one guess in a million. Without the commitment, they could
//! try out keys until the digits match: a PC does that in under a minute.
//!
//! Each side draws all its secrets from one seed of 32 random bytes.

use crate::{
    Code, Error, HS_NONCE, ID_LEN, Identity, Keys, LABEL_MLKEM_D, LABEL_MLKEM_M, LABEL_MLKEM_Z,
    LABEL_OPENING, LABEL_X25519, MSG1_LEN, MSG2_LEN, MSG3_LEN, PAYLOAD, ROLE_INITIATOR,
    ROLE_RESPONDER, SIG_LEN, SavedKeys, Session, code, commit, derive, expand_seed, hybrid_sign,
    hybrid_verify, is_zero, saved_keys, signed_message, transcript,
};
use crypto::{
    MLKEM_CT_LEN, MLKEM_DK_LEN, MLKEM_EK_LEN, aead_open, aead_seal, mlkem_decaps, mlkem_encaps,
    mlkem_keygen, x25519, x25519_base,
};

const X_PUB: usize = 32;
const OPENING: usize = 32;

/// What a machine has once the handshake is complete.
pub struct Done {
    pub session: Session,
    /// The other machine's identity.
    pub peer: [u8; ID_LEN],
    /// What to save, to resume from later.
    pub saved: SavedKeys,
    /// What to show to the people, if they are castling.
    pub code: Code,
}

/// The initiator, between msg1 and msg2.
pub struct Initiator {
    msg1: [u8; MSG1_LEN],
    x_secret: [u8; 32],
    mlkem_dk: [u8; MLKEM_DK_LEN],
    opening: [u8; OPENING],
    expect: Option<[u8; ID_LEN]>,
}

impl Initiator {
    /// Begin a handshake. `seed` is 32 fresh random bytes; `expect`
    /// optionally pins the responder's identity.
    pub fn start(seed: &[u8; 32], expect: Option<[u8; ID_LEN]>) -> Initiator {
        let x_secret = expand_seed(seed, LABEL_X25519);
        let d = expand_seed(seed, LABEL_MLKEM_D);
        let z = expand_seed(seed, LABEL_MLKEM_Z);
        let (mlkem_ek, mlkem_dk) = mlkem_keygen(&d, &z);
        let opening = expand_seed(seed, LABEL_OPENING);

        let mut msg1 = [0u8; MSG1_LEN];
        msg1[..X_PUB].copy_from_slice(&x25519_base(&x_secret));
        msg1[X_PUB..X_PUB + MLKEM_EK_LEN].copy_from_slice(&mlkem_ek);
        msg1[X_PUB + MLKEM_EK_LEN..].copy_from_slice(&commit(&opening));
        Initiator {
            msg1,
            x_secret,
            mlkem_dk,
            opening,
            expect,
        }
    }

    /// The first message.
    pub fn msg1(&self) -> &[u8; MSG1_LEN] {
        &self.msg1
    }

    /// Take msg2: agree on the keys and verify the responder. Returns what
    /// this side has, and msg3 for the other.
    ///
    /// Anyone can send something that isn't the real msg2, so after an error
    /// this can go on waiting for the one that is.
    pub fn finish(
        &self,
        identity: &Identity,
        msg2: &[u8; MSG2_LEN],
    ) -> Result<(Done, [u8; MSG3_LEN]), Error> {
        let mut e_r = [0u8; 32];
        e_r.copy_from_slice(&msg2[..X_PUB]);
        let mut ct = [0u8; MLKEM_CT_LEN];
        ct.copy_from_slice(&msg2[X_PUB..X_PUB + MLKEM_CT_LEN]);

        let dh = x25519(&self.x_secret, &e_r);
        if is_zero(&dh) {
            return Err(Error::WeakKey);
        }
        let pq = mlkem_decaps(&self.mlkem_dk, &ct);
        let th = transcript(&self.msg1, &e_r, &ct);
        let keys = derive(&dh, &pq, &th);

        // Open the responder's identity and signature.
        let sealed = &msg2[X_PUB + MLKEM_CT_LEN..];
        let mut payload = [0u8; PAYLOAD];
        payload.copy_from_slice(&sealed[..PAYLOAD]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[PAYLOAD..]);
        if !aead_open(&keys.hs_r, &HS_NONCE, &th, &mut payload, &tag) {
            return Err(Error::BadTag);
        }
        let peer = verified(ROLE_RESPONDER, &th, &payload)?;
        if let Some(pinned) = self.expect
            && pinned != peer
        {
            return Err(Error::IdentityRejected);
        }

        // Build msg3: the opening, our identity and our signature, sealed.
        let mut msg3 = [0u8; MSG3_LEN];
        msg3[..OPENING].copy_from_slice(&self.opening);
        let signed = signed(ROLE_INITIATOR, &th, identity);
        msg3[OPENING..OPENING + PAYLOAD].copy_from_slice(&signed);
        let tag = aead_seal(&keys.hs_i, &HS_NONCE, &th, &mut msg3[..OPENING + PAYLOAD]);
        msg3[OPENING + PAYLOAD..].copy_from_slice(&tag);

        let done = Done {
            session: Session::new(keys.i2r, keys.r2i),
            peer,
            saved: saved_keys(&keys.root, &identity.public(), &peer, true),
            code: code(&th, &self.opening),
        };
        Ok((done, msg3))
    }
}

// What a cheat would do.
#[cfg(test)]
impl Initiator {
    /// Reveal something else than it committed to.
    pub(crate) fn change_opening(&mut self) {
        self.opening[0] ^= 1;
    }

    /// Commit to what the other one did, whose opening it will learn.
    pub(crate) fn copy_commitment(&mut self, other: &Initiator) {
        self.opening = other.opening;
        let commitment = X_PUB + MLKEM_EK_LEN..;
        self.msg1[commitment.clone()].copy_from_slice(&other.msg1[commitment]);
    }
}

/// The responder, between msg2 and msg3.
pub struct Responder {
    th: [u8; 64],
    commitment: [u8; 32],
    keys: Keys,
    own_id: [u8; ID_LEN],
}

impl Responder {
    /// Answer msg1. `seed` is 32 fresh random bytes. Returns the state and
    /// msg2.
    pub fn respond(
        identity: &Identity,
        seed: &[u8; 32],
        msg1: &[u8; MSG1_LEN],
    ) -> Result<(Responder, [u8; MSG2_LEN]), Error> {
        let mut e_i = [0u8; 32];
        e_i.copy_from_slice(&msg1[..X_PUB]);
        let mut ek = [0u8; MLKEM_EK_LEN];
        ek.copy_from_slice(&msg1[X_PUB..X_PUB + MLKEM_EK_LEN]);
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(&msg1[X_PUB + MLKEM_EK_LEN..]);

        let x_secret = expand_seed(seed, LABEL_X25519);
        let e_r = x25519_base(&x_secret);
        let dh = x25519(&x_secret, &e_i);
        if is_zero(&dh) {
            return Err(Error::WeakKey);
        }
        let m = expand_seed(seed, LABEL_MLKEM_M);
        let (ct, pq) = mlkem_encaps(&ek, &m);
        let th = transcript(msg1, &e_r, &ct);
        let keys = derive(&dh, &pq, &th);

        // Seal our identity and our signature over the transcript.
        let mut payload = signed(ROLE_RESPONDER, &th, identity);
        let tag = aead_seal(&keys.hs_r, &HS_NONCE, &th, &mut payload);

        let mut msg2 = [0u8; MSG2_LEN];
        msg2[..X_PUB].copy_from_slice(&e_r);
        msg2[X_PUB..X_PUB + MLKEM_CT_LEN].copy_from_slice(&ct);
        let sealed = &mut msg2[X_PUB + MLKEM_CT_LEN..];
        sealed[..PAYLOAD].copy_from_slice(&payload);
        sealed[PAYLOAD..].copy_from_slice(&tag);

        let state = Responder {
            th,
            commitment,
            keys,
            own_id: identity.public(),
        };
        Ok((state, msg2))
    }

    /// Take msg3 and verify the initiator. Whether that machine is welcome is
    /// for the caller to say: by its `peer` identity, or by the people
    /// comparing the code. As with `Initiator::finish`, an error may mean no
    /// more than that someone else sent it.
    pub fn finish(&self, msg3: &[u8; MSG3_LEN]) -> Result<Done, Error> {
        let mut payload = [0u8; OPENING + PAYLOAD];
        payload.copy_from_slice(&msg3[..OPENING + PAYLOAD]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&msg3[OPENING + PAYLOAD..]);
        if !aead_open(&self.keys.hs_i, &HS_NONCE, &self.th, &mut payload, &tag) {
            return Err(Error::BadTag);
        }
        let mut opening = [0u8; OPENING];
        opening.copy_from_slice(&payload[..OPENING]);
        if commit(&opening) != self.commitment {
            return Err(Error::BrokenCommitment);
        }
        let mut rest = [0u8; PAYLOAD];
        rest.copy_from_slice(&payload[OPENING..]);
        let peer = verified(ROLE_INITIATOR, &self.th, &rest)?;

        Ok(Done {
            session: Session::new(self.keys.r2i, self.keys.i2r),
            peer,
            saved: saved_keys(&self.keys.root, &peer, &self.own_id, false),
            code: code(&self.th, &opening),
        })
    }
}

/// A machine's identity, and its signature over the transcript in this role.
fn signed(role: &[u8], th: &[u8; 64], identity: &Identity) -> [u8; PAYLOAD] {
    let (msg, len) = signed_message(role, th);
    let mut payload = [0u8; PAYLOAD];
    payload[..ID_LEN].copy_from_slice(&identity.public());
    payload[ID_LEN..].copy_from_slice(&hybrid_sign(identity, &msg[..len]));
    payload
}

/// The identity in such a payload, if its signature is good.
fn verified(role: &[u8], th: &[u8; 64], payload: &[u8; PAYLOAD]) -> Result<[u8; ID_LEN], Error> {
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&payload[..ID_LEN]);
    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(&payload[ID_LEN..]);
    let (msg, len) = signed_message(role, th);
    if !hybrid_verify(&id, &msg[..len], &sig) {
        return Err(Error::BadSignature);
    }
    Ok(id)
}
