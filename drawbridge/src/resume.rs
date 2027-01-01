//! Resuming: the handshake of two machines that have met before.
//!
//! ```text
//!   Caller                                Callee
//!   hello:  e_c ‖ mac     ------------->
//!           <-------------     reply:  e_a ‖ confirm
//! ```
//!
//! Both hold a [`SavedKey`] from the last time. `e_c` and `e_a` are fresh
//! X25519 public keys, `mac` proves that the caller holds the saved key, and
//! `confirm` that the callee does too. There are no signatures and no ML-KEM,
//! so it is small enough for a single LoRa packet, in the spirit of Noise
//! IKpsk2. It stays safe from a quantum computer, as the saved key goes into
//! everything.
//!
//! **Silence for strangers.** Without the right `mac` there is no reply at
//! all, so nobody can find out that a Rook is listening.
//!
//! **Each call replaces the saved key**, so that one stolen later doesn't open
//! what was said before. Messages get lost, and the two must not end up with
//! different keys:
//!
//! - The callee keeps the old key until the first packet of the new session
//!   arrives. Only then does it know that the caller has the new one, and
//!   saves that in place of the old one.
//! - The caller saves the new key before it sends that packet, but keeps the
//!   old one as well, until it hears back in the new session. If it never
//!   does, it tries both the next time.

use crate::{Error, HS_NONCE, LABEL_X25519, SavedKey, Session, expand_seed, is_zero};
use crypto::{
    Sha512, aead_open, aead_seal, ct_eq, derive_key_sha512, expand_sha512, extract_sha512, x25519,
    x25519_base,
};

/// Mixed into everything, so that this can't be confused with any other
/// protocol or version.
const PROTO: &[u8] = b"rook-drawbridge-resume-v4";

/// The caller's X25519 key and a MAC.
pub const HELLO_LEN: usize = 32 + 16;
/// The callee's X25519 key and a tag.
pub const REPLY_LEN: usize = 32 + 16;

/// What both have at the end.
pub struct Resumed {
    pub session: Session,
    /// The key that takes the place of the saved one.
    pub next: SavedKey,
}

/// The MAC that makes a hello worth answering.
fn mac(saved: &SavedKey, e_c: &[u8; 32]) -> [u8; 16] {
    let key = derive_key_sha512(&saved.0, e_c, PROTO);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&key[..16]);
    mac
}

/// The transcript, and a function that derives keys from it, the fresh
/// secret and the saved key.
fn agree(
    saved: &SavedKey,
    dh: &[u8; 32],
    e_c: &[u8; 32],
    e_a: &[u8; 32],
) -> ([u8; 64], impl Fn(u8) -> [u8; 32]) {
    let mut h = Sha512::new();
    h.update(PROTO);
    h.update(e_c);
    h.update(e_a);
    let th = h.finalize();
    let prk = extract_sha512(&saved.0, dh);
    let key = move |which| {
        let mut info = [which; 65];
        info[..64].copy_from_slice(&th);
        let mut key = [0u8; 32];
        expand_sha512(&prk, &info, &mut key);
        key
    };
    (th, key)
}

const CONFIRM: u8 = 1;
const FROM_CALLER: u8 = 2;
const FROM_CALLEE: u8 = 3;
const NEXT: u8 = 4;

/// The caller, between hello and reply.
pub struct Caller {
    saved: SavedKey,
    secret: [u8; 32],
    e_c: [u8; 32],
}

impl Caller {
    /// Begin a call. `seed` is 32 fresh random bytes. Returns the state and
    /// the hello.
    pub fn start(saved: &SavedKey, seed: &[u8; 32]) -> (Caller, [u8; HELLO_LEN]) {
        let secret = expand_seed(seed, LABEL_X25519);
        let e_c = x25519_base(&secret);
        let mut hello = [0u8; HELLO_LEN];
        hello[..32].copy_from_slice(&e_c);
        hello[32..].copy_from_slice(&mac(saved, &e_c));
        let caller = Caller {
            saved: *saved,
            secret,
            e_c,
        };
        (caller, hello)
    }

    /// Take the reply. After an error this can go on waiting: someone else
    /// may have sent it.
    pub fn finish(&self, reply: &[u8; REPLY_LEN]) -> Result<Resumed, Error> {
        let mut e_a = [0u8; 32];
        e_a.copy_from_slice(&reply[..32]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&reply[32..]);
        let dh = x25519(&self.secret, &e_a);
        if is_zero(&dh) {
            return Err(Error::WeakKey);
        }
        let (th, key) = agree(&self.saved, &dh, &self.e_c, &e_a);
        if !aead_open(&key(CONFIRM), &HS_NONCE, &th, &mut [], &tag) {
            return Err(Error::BadTag);
        }
        Ok(Resumed {
            session: Session::new(key(FROM_CALLER), key(FROM_CALLEE)),
            next: SavedKey(key(NEXT)),
        })
    }
}

/// What the callee has after answering. It counts for nothing until a packet
/// arrives in the new session: the hello may be an old one that somebody
/// recorded.
pub struct Answered {
    pub reply: [u8; REPLY_LEN],
    pub resumed: Resumed,
}

/// Answer a hello that was made with this saved key. An error means that it
/// gets no answer. `seed` is 32 fresh random bytes.
pub fn answer(
    saved: &SavedKey,
    seed: &[u8; 32],
    hello: &[u8; HELLO_LEN],
) -> Result<Answered, Error> {
    let mut e_c = [0u8; 32];
    e_c.copy_from_slice(&hello[..32]);
    let mut sent = [0u8; 16];
    sent.copy_from_slice(&hello[32..]);
    if !ct_eq(&mac(saved, &e_c), &sent) {
        return Err(Error::BadTag);
    }
    let secret = expand_seed(seed, LABEL_X25519);
    let e_a = x25519_base(&secret);
    let dh = x25519(&secret, &e_c);
    if is_zero(&dh) {
        return Err(Error::WeakKey);
    }
    let (th, key) = agree(saved, &dh, &e_c, &e_a);
    let mut reply = [0u8; REPLY_LEN];
    reply[..32].copy_from_slice(&e_a);
    reply[32..].copy_from_slice(&aead_seal(&key(CONFIRM), &HS_NONCE, &th, &mut []));
    Ok(Answered {
        reply,
        resumed: Resumed {
            session: Session::new(key(FROM_CALLEE), key(FROM_CALLER)),
            next: SavedKey(key(NEXT)),
        },
    })
}
