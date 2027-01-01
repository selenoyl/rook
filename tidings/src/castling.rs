//! Castling: how two machines become allies.
//!
//! Two people sit at two Rooks on the same network, and each types `castle`.
//! Both machines call out. The one whose attempt has the lower number goes
//! first, and together they run Drawbridge's first handshake. Then both show
//! six digits. If the people see the same ones, nobody sits in the middle,
//! and each machine saves the other's keys.
//!
//! These messages are longer than a frame, so they travel in parts, and are
//! sent over and over until the other side is heard to have moved on.
//!
//! This is the one time a Rook answers a stranger, and only while a person
//! waits for it. Somebody else on the network can get in the way, but all it
//! gets them is a code that doesn't match, or a guess at one in a million.
//! They get [`TRIES`] of those before a person has to start over.

use crate::wire::{Address, Datagram};
use abi::TICKS_PER_SECOND;
use drawbridge::{
    Code, Done, ID_LEN, Identity, Initiator, MSG1_LEN, MSG2_LEN, MSG3_LEN, Responder, SavedKeys,
};
use vault::Name;

/// How long a person has to sit down at the other machine, and then again to
/// compare the codes.
pub(crate) const PATIENCE: u64 = 120 * TICKS_PER_SECOND;
/// How long the other machine has to go on with what it began.
const STEP: u64 = 10 * TICKS_PER_SECOND;
/// How often a message is sent again.
const RESEND: u64 = TICKS_PER_SECOND / 2;
/// How many machines one `castle` will try, one after the other.
pub const TRIES: u8 = 4;

/// What one machine calls its attempt: 8 random bytes.
pub type Attempt = [u8; 8];

/// The most bytes of a message in one parcel.
const PART: usize = 1024;

/// Which of Drawbridge's three messages a parcel is part of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Which {
    Hello = 1,
    Answer = 2,
    Proof = 3,
}

impl Which {
    pub(crate) fn from_byte(byte: u8) -> Option<Which> {
        [Which::Hello, Which::Answer, Which::Proof]
            .into_iter()
            .find(|&which| which as u8 == byte)
    }
}

/// Part of a message: part number `index`, counted from 0. The attempt is
/// that of the machine that goes first.
pub struct Parcel<'a> {
    pub which: Which,
    pub attempt: &'a Attempt,
    pub index: u8,
    pub part: &'a [u8],
}

/// Puts a message of `N` bytes together from its parts.
pub(crate) struct Pieces<const N: usize> {
    attempt: Attempt,
    /// A bit for each part that is here.
    here: u16,
    bytes: [u8; N],
}

impl<const N: usize> Pieces<N> {
    const ALL: u16 = match 1u16.checked_shl(N.div_ceil(PART) as u32) {
        Some(above) => above.saturating_sub(1),
        None => u16::MAX,
    };

    pub const fn none() -> Pieces<N> {
        Pieces {
            attempt: [0; 8],
            here: 0,
            bytes: [0; N],
        }
    }

    /// Add a part. Returns the message once it is complete.
    pub fn add(&mut self, parcel: &Parcel) -> Option<&[u8; N]> {
        if self.attempt != *parcel.attempt {
            self.attempt = *parcel.attempt;
            self.here = 0;
        }
        let place = self.bytes.chunks_mut(PART).nth(parcel.index.into())?;
        if place.len() != parcel.part.len() {
            return None;
        }
        place.copy_from_slice(parcel.part);
        self.here |= 1u16.checked_shl(parcel.index.into())?;
        if self.here != Self::ALL {
            return None;
        }
        // If it turns out to be wrong, all of it has to come again.
        self.here = 0;
        Some(&self.bytes)
    }
}

/// How far a machine has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Nobody is castling here, or not any more.
    Idle,
    /// It is looking for the other machine.
    Seeking,
    /// It found one, and they are proving who they are.
    Found,
    /// This code should be on both screens.
    Agreed(Code),
}

/// What a machine is doing, with what it needs for that and nothing else:
/// these are large.
// There is no heap to put the largest on.
#[allow(clippy::large_enum_variant)]
enum Stage {
    /// It calls out, and listens for another that does.
    Seeking {
        attempt: Attempt,
        initiator: Initiator,
        hellos: Pieces<MSG1_LEN>,
        answers: Pieces<MSG2_LEN>,
    },
    /// It answered one that called out.
    Answered {
        attempt: Attempt,
        to: Address,
        responder: Responder,
        answer: [u8; MSG2_LEN],
        proofs: Pieces<MSG3_LEN>,
    },
    /// One answered it.
    Proving {
        attempt: Attempt,
        to: Address,
        done: Done,
        proof: [u8; MSG3_LEN],
    },
    Agreed {
        peer: [u8; ID_LEN],
        saved: SavedKeys,
        code: Code,
    },
}

impl Stage {
    /// Call out, as a new attempt. Every attempt has an opening of its own,
    /// as the last one may be out.
    fn seeking(seeds: [[u8; 32]; 2]) -> Stage {
        let [name, seed] = seeds;
        let [a, b, c, d, e, f, g, h, ..] = name;
        Stage::Seeking {
            attempt: [a, b, c, d, e, f, g, h],
            initiator: Initiator::start(&seed, None),
            hellos: Pieces::none(),
            answers: Pieces::none(),
        }
    }

    fn agreed(done: &Done) -> Stage {
        Stage::Agreed {
            peer: done.peer,
            saved: done.saved,
            code: done.code,
        }
    }
}

/// What the machine that went second sends at the very end. The other one
/// may ask for it again, even after the people here are done.
pub(crate) struct Receipt {
    pub attempt: Attempt,
    pub tag: [u8; 16],
    /// By then the other machine has it, or has given up. Whoever asks after
    /// that is a stranger.
    pub until: u64,
}

/// One machine's side of it.
pub(crate) struct Castling {
    /// What the other machine will be called here.
    pub name: Name,
    /// What this machine's identity is made from.
    secret: [u8; 32],
    stage: Stage,
    tries: u8,
    /// When to send the last message again.
    due: u64,
    /// When to give up on this machine, and on all of it.
    step: u64,
    end: u64,
}

impl Castling {
    /// Look for a machine, and call it `name`. `seeds` are fresh and random.
    pub fn start(name: Name, secret: [u8; 32], seeds: [[u8; 32]; 2], now: u64) -> Castling {
        Castling {
            name,
            secret,
            stage: Stage::seeking(seeds),
            tries: TRIES,
            due: now,
            step: u64::MAX,
            end: now.saturating_add(PATIENCE),
        }
    }

    pub fn progress(&self) -> Progress {
        match &self.stage {
            Stage::Seeking { .. } => Progress::Seeking,
            Stage::Answered { .. } | Stage::Proving { .. } => Progress::Found,
            Stage::Agreed { code, .. } => Progress::Agreed(*code),
        }
    }

    /// The other machine, once there is a code.
    pub fn agreed(&self) -> Option<(&[u8; ID_LEN], SavedKeys)> {
        match &self.stage {
            Stage::Agreed { peer, saved, .. } => Some((peer, *saved)),
            _ => None,
        }
    }

    /// Move on with the time. Returns false once it is over.
    pub fn tick(&mut self, now: u64, seeds: [[u8; 32]; 2]) -> bool {
        if now >= self.step {
            // That machine is gone, so look for another one.
            self.stage = Stage::seeking(seeds);
            self.due = now;
            self.step = u64::MAX;
        }
        now < self.end && (self.tries > 0 || !matches!(self.stage, Stage::Seeking { .. }))
    }

    /// Send what is due, each part of it as a datagram of its own.
    pub fn send(&mut self, now: u64, mut send: impl FnMut(&Address, &Datagram)) {
        if now < self.due {
            return;
        }
        self.due = now.saturating_add(RESEND);
        let (which, attempt, to, message): (_, _, _, &[u8]) = match &self.stage {
            Stage::Seeking {
                attempt, initiator, ..
            } => (Which::Hello, attempt, &Address::EVERYONE, initiator.msg1()),
            Stage::Answered {
                attempt,
                to,
                answer,
                ..
            } => (Which::Answer, attempt, to, answer),
            Stage::Proving {
                attempt, to, proof, ..
            } => (Which::Proof, attempt, to, proof),
            Stage::Agreed { .. } => return,
        };
        for (index, part) in (0..).zip(message.chunks(PART)) {
            let parcel = Parcel {
                which,
                attempt,
                index,
                part,
            };
            send(to, &Datagram::Parcel(parcel));
        }
    }

    /// Take part of a message. If it completes the last one, there is a
    /// receipt to send. `seed` is fresh and random.
    pub fn on_parcel(
        &mut self,
        from: Address,
        parcel: &Parcel,
        seed: &[u8; 32],
        now: u64,
    ) -> Option<Receipt> {
        let (next, receipt) = match (&mut self.stage, parcel.which) {
            // Both call out, and the lower attempt goes first.
            (
                Stage::Seeking {
                    attempt, hellos, ..
                },
                Which::Hello,
            ) if *parcel.attempt < *attempt && self.tries > 0 => {
                let hello = hellos.add(parcel)?;
                let identity = Identity::from_secret(&self.secret);
                let (responder, answer) = Responder::respond(&identity, seed, hello).ok()?;
                self.tries = self.tries.saturating_sub(1);
                let answered = Stage::Answered {
                    attempt: *parcel.attempt,
                    to: from,
                    responder,
                    answer,
                    proofs: Pieces::none(),
                };
                (answered, None)
            }
            (
                Stage::Seeking {
                    attempt,
                    initiator,
                    answers,
                    ..
                },
                Which::Answer,
            ) if parcel.attempt == attempt => {
                let answer = answers.add(parcel)?;
                let identity = Identity::from_secret(&self.secret);
                let (done, proof) = initiator.finish(&identity, answer).ok()?;
                self.tries = self.tries.saturating_sub(1);
                let proving = Stage::Proving {
                    attempt: *attempt,
                    to: from,
                    done,
                    proof,
                };
                (proving, None)
            }
            (
                Stage::Answered {
                    attempt,
                    responder,
                    proofs,
                    ..
                },
                Which::Proof,
            ) if parcel.attempt == attempt => {
                let mut done = responder.finish(proofs.add(parcel)?).ok()?;
                let receipt = Receipt {
                    attempt: *attempt,
                    tag: done.session.seal(&mut []).ok()?,
                    until: now.saturating_add(STEP),
                };
                (Stage::agreed(&done), Some(receipt))
            }
            _ => return None,
        };
        self.go(next, now);
        receipt
    }

    /// The other side says that it has everything.
    pub fn on_receipt(&mut self, receipt: &Attempt, tag: &[u8; 16], now: u64) {
        if let Stage::Proving { attempt, done, .. } = &mut self.stage
            && receipt == attempt
            && done.session.open(&mut [], tag).is_ok()
        {
            let agreed = Stage::agreed(done);
            self.go(agreed, now);
        }
    }

    fn go(&mut self, stage: Stage, now: u64) {
        self.due = now;
        if let Stage::Agreed { .. } = stage {
            self.step = u64::MAX;
            self.end = now.saturating_add(PATIENCE);
        } else {
            self.step = now.saturating_add(STEP);
        }
        self.stage = stage;
    }
}
