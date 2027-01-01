//! The Great Seal: Rook's k-of-n approval for software updates.
//!
//! A machine accepts an update only when enough members of the **Round
//! Table** have signed it. The Table is a small signed policy — a list of
//! seats and a threshold `k` — and the Great Seal is `k` separate seat
//! signatures over the same update manifest. Each seat signs with *both* an
//! Ed25519 and an SLH-DSA key, so the approval survives even if elliptic
//! curves fall; SLH-DSA is the conservative, hash-based signature the
//! design doc reserves for exactly this.
//!
//! Requiring `k` separate signatures (not threshold cryptography) is what
//! lets the Table use SLH-DSA at all, and lets seats live on separate,
//! mostly-offline devices. The threshold stays below the seat count so a
//! lost or offline backup seat can never lock everyone out.
//!
//! Two counters stop rollback: an update names a monotonic image version,
//! and a node refuses anything below the version it has booted; and the
//! Table itself is versioned, so an old Table can't be replayed to re-admit
//! a retired seat. Changing the Table needs the *current* Table's approval.
//!
//! [`package`] is how a sealed image travels, and a [`Fingerprint`] is how
//! people compare a Table or an image on two screens.
//!
//! This builds only on `crypto`, holds no secrets itself, and — like the
//! crypto beneath it — has not been audited.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use crypto::{
    SLHDSA_SIG_LEN, SLHDSA_SK_LEN, public_key, sha3_256, shake256, sign as ed25519_sign,
    slhdsa_keygen, slhdsa_sign, slhdsa_verify, verify as ed25519_verify,
};

pub mod package;

const ED_PUB: usize = 32;
const ED_SIG: usize = 64;
const SLHDSA_PUB: usize = 32;
/// A seat's public half, as bytes.
pub const SEAT_LEN: usize = ED_PUB + SLHDSA_PUB;

/// The most seats a Round Table may hold. Two is the doc's starting Table;
/// it grows from there, and this bounds the fixed storage.
pub const MAX_SEATS: usize = 8;

/// The longest name of a program an approval can be for.
pub const PROGRAM_LEN: usize = 16;

/// Domain-separation label over an update manifest, with a version byte.
const APPROVAL_LABEL: &[u8] = b"rook-great-seal-v2";
/// Domain-separation label over a Round Table's canonical bytes.
const TABLE_LABEL: &[u8] = b"rook-round-table-v1";
/// How a Round Table starts, in a file or a message.
const TABLE_MAGIC: &[u8; 8] = b"ROOKTBL1";
/// version u64 ‖ threshold u8 ‖ seat count u8 ‖ the seats
const TABLE_BODY: usize = 8 + 1 + 1 + MAX_SEATS * SEAT_LEN;
/// The longest one, as bytes.
pub const MAX_TABLE: usize = TABLE_MAGIC.len() + TABLE_BODY;
/// Label expanding a seat secret into its three SLH-DSA seeds.
const SEAT_SLHDSA_LABEL: u8 = 1;

/// What an approval is over. It is part of what a seat signs, so an approval
/// of one thing can never be passed off as one of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An image of the program by this name, padded with zeros, which was
    /// built for this version of the Keep's interface.
    Image {
        program: [u8; PROGRAM_LEN],
        interface: u32,
    },
    /// A new Round Table.
    Table,
}

impl Kind {
    /// An image of `program`. None if the name is empty, too long, or not
    /// plain text.
    pub fn image(program: &str, interface: u32) -> Option<Kind> {
        let mut name = [0; PROGRAM_LEN];
        name.get_mut(..program.len())?
            .copy_from_slice(program.as_bytes());
        let plain = !program.is_empty() && program.bytes().all(|b| b.is_ascii_graphic());
        plain.then_some(Kind::Image {
            program: name,
            interface,
        })
    }

    fn bytes(self) -> [u8; KIND_LEN] {
        let mut bytes = [0; KIND_LEN];
        match self {
            Kind::Image { program, interface } => {
                bytes[0] = 1;
                bytes[1..1 + PROGRAM_LEN].copy_from_slice(&program);
                bytes[1 + PROGRAM_LEN..].copy_from_slice(&interface.to_le_bytes());
            }
            Kind::Table => bytes[0] = 2,
        }
        bytes
    }
}

const KIND_LEN: usize = 1 + PROGRAM_LEN + 4;

/// Why a Great Seal was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The manifest approves something else than asked.
    WrongKind,
    /// The approved payload hash is not the one presented.
    HashMismatch,
    /// The image or Table version is not newer than what we hold.
    Rollback,
    /// The manifest names a different Table than the one verifying it.
    WrongTable,
    /// The approval's install-by time has passed.
    Expired,
    /// Fewer than `threshold` distinct seats signed validly.
    NotEnoughSeats,
    /// A seat index points outside the Table.
    BadSeat,
    /// The proposed Table is not well-formed.
    MalformedTable,
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(match self {
            SealError::WrongKind => "its seal is for something else",
            SealError::HashMismatch => "its seal is for a different image",
            SealError::Rollback => "it is older than what already ran here",
            SealError::WrongTable => "another Round Table sealed it",
            SealError::Expired => "its seal has expired",
            SealError::NotEnoughSeats => "too few of this Rook's Round Table signed it",
            SealError::BadSeat => "a seat that isn't at this Rook's Round Table signed it",
            SealError::MalformedTable => "the Round Table is malformed",
        })
    }
}

/// One seat's public half: an Ed25519 key and an SLH-DSA key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seat {
    pub ed_public: [u8; ED_PUB],
    pub slhdsa_public: [u8; SLHDSA_PUB],
}

impl Seat {
    const ZERO: Seat = Seat {
        ed_public: [0; ED_PUB],
        slhdsa_public: [0; SLHDSA_PUB],
    };

    pub fn bytes(&self) -> [u8; SEAT_LEN] {
        let mut bytes = [0; SEAT_LEN];
        let (ed, slhdsa) = bytes.split_at_mut(ED_PUB);
        ed.copy_from_slice(&self.ed_public);
        slhdsa.copy_from_slice(&self.slhdsa_public);
        bytes
    }

    pub fn from_bytes(bytes: &[u8; SEAT_LEN]) -> Option<Seat> {
        let (ed, slhdsa) = bytes.split_first_chunk()?;
        Some(Seat {
            ed_public: *ed,
            slhdsa_public: slhdsa.try_into().ok()?,
        })
    }

    /// Whether the two have a key in common. Then one signature could count
    /// for both.
    fn is_like(&self, other: &Seat) -> bool {
        self.ed_public == other.ed_public || self.slhdsa_public == other.slhdsa_public
    }
}

/// A seat's secret keys, used only on the seat's own (offline) device to
/// sign. A node verifying updates never holds these.
pub struct SeatKeys {
    ed_secret: [u8; 32],
    slhdsa_secret: [u8; SLHDSA_SK_LEN],
    public: Seat,
}

impl SeatKeys {
    /// Derive a seat's keys from one 32-byte secret: the Ed25519 key is the
    /// secret, and the SLH-DSA key is generated from seeds expanded off it.
    pub fn from_secret(secret: &[u8; 32]) -> SeatKeys {
        let ed_public = public_key(secret);
        let mut seeds = [0u8; 48];
        let mut input = [0u8; 33];
        input[..32].copy_from_slice(secret);
        input[32] = SEAT_SLHDSA_LABEL;
        shake256(&input, &mut seeds);
        let mut sk_seed = [0u8; 16];
        let mut prf = [0u8; 16];
        let mut pk_seed = [0u8; 16];
        sk_seed.copy_from_slice(&seeds[..16]);
        prf.copy_from_slice(&seeds[16..32]);
        pk_seed.copy_from_slice(&seeds[32..]);
        let (slhdsa_public, slhdsa_secret) = slhdsa_keygen(&sk_seed, &prf, &pk_seed);
        SeatKeys {
            ed_secret: *secret,
            slhdsa_secret,
            public: Seat {
                ed_public,
                slhdsa_public,
            },
        }
    }

    /// The public seat to place in a Round Table.
    pub fn public(&self) -> Seat {
        self.public
    }

    /// Sign a manifest, producing this seat's approval.
    pub fn approve(&self, m: &Manifest) -> SeatApproval {
        let msg = manifest_message(m);
        SeatApproval {
            ed_sig: ed25519_sign(&self.ed_secret, &msg),
            slhdsa_sig: slhdsa_sign(&msg, &self.slhdsa_secret),
        }
    }
}

/// One seat's hybrid signature over a manifest (~17 KB, dominated by the
/// SLH-DSA signature).
#[derive(Clone)]
pub struct SeatApproval {
    pub ed_sig: [u8; ED_SIG],
    pub slhdsa_sig: [u8; SLHDSA_SIG_LEN],
}

/// A seat's approval tagged with which seat it is, as handed to the
/// verifier.
pub struct Approval<'a> {
    pub seat: usize,
    pub sig: &'a SeatApproval,
}

/// The Round Table: the policy that says who may approve and how many must.
#[derive(Clone, PartialEq, Eq)]
pub struct RoundTable {
    version: u64,
    threshold: u8,
    seats: [Seat; MAX_SEATS],
    count: usize,
}

impl RoundTable {
    /// Build a Table from its seats and threshold. Returns `None` unless it
    /// is well-formed: at least two seats, all of them different, and a
    /// threshold that is at least one but strictly below the seat count (the
    /// doc's rule, so a missing backup seat can never lock everyone out).
    pub fn new(version: u64, threshold: u8, seats: &[Seat]) -> Option<RoundTable> {
        let count = seats.len();
        if !(2..=MAX_SEATS).contains(&count) {
            return None;
        }
        if threshold == 0 || usize::from(threshold) >= count {
            return None;
        }
        let mut rest = seats;
        while let Some((seat, others)) = rest.split_first() {
            if others.iter().any(|other| seat.is_like(other)) {
                return None;
            }
            rest = others;
        }
        let mut stored = [Seat::ZERO; MAX_SEATS];
        stored[..count].copy_from_slice(seats);
        Some(RoundTable {
            version,
            threshold,
            seats: stored,
            count,
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    pub fn seats(&self) -> &[Seat] {
        &self.seats[..self.count]
    }

    /// The Table that two machines start out with: a seat for each, and one
    /// of them is enough to approve. It comes out the same on both.
    pub fn of_two(one: Seat, other: Seat) -> Option<RoundTable> {
        RoundTable::new(1, 1, &[one.min(other), one.max(other)])
    }

    /// Write it into `out`, after `start`. Returns how long that is, or None
    /// if it doesn't fit.
    fn write_after(&self, start: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut room = &mut *out;
        let mut put = |bytes: &[u8]| {
            let (now, later) = core::mem::take(&mut room).split_at_mut_checked(bytes.len())?;
            now.copy_from_slice(bytes);
            room = later;
            Some(())
        };
        put(start)?;
        put(&self.version.to_le_bytes())?;
        put(&[self.threshold, self.count as u8])?;
        for seat in self.seats() {
            put(&seat.bytes())?;
        }
        let left = room.len();
        Some(out.len() - left)
    }

    /// Write it into `out`, for a file or a message: magic "ROOKTBL1" ‖
    /// version u64 ‖ threshold u8 ‖ seat count u8 ‖ for each seat its Ed25519
    /// key [32] and its SLH-DSA key [32]. Returns its length, which is at most
    /// `MAX_TABLE`.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        self.write_after(TABLE_MAGIC, out)
    }

    /// Read what `write` wrote. None if it is anything else.
    pub fn read(bytes: &[u8]) -> Option<RoundTable> {
        let mut rest = bytes;
        if package::take(&mut rest)? != *TABLE_MAGIC {
            return None;
        }
        let version = u64::from_le_bytes(package::take(&mut rest)?);
        let [threshold, count] = package::take(&mut rest)?;
        let mut seats = [Seat::ZERO; MAX_SEATS];
        let seats = seats.get_mut(..count.into())?;
        for seat in seats.iter_mut() {
            *seat = Seat::from_bytes(&package::take(&mut rest)?)?;
        }
        rest.is_empty().then_some(())?;
        RoundTable::new(version, threshold, seats)
    }
}

/// A hash as people compare it, on two screens or with what they were told:
/// 24 letters and digits in groups of four, which is 120 of its bits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint(pub [u8; 32]);

impl core::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        /// Crockford's base 32: no i, l, o or u.
        const LETTERS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
        for (at, byte) in self.0.iter().take(24).enumerate() {
            if at > 0 && at % 4 == 0 {
                f.write_str(" ")?;
            }
            write!(f, "{}", char::from(LETTERS[usize::from(byte & 31)]))?;
        }
        Ok(())
    }
}

/// What a set of seats approves: a payload hash, bound to an image version,
/// the Table version that authorized it, and an install-by expiry.
#[derive(Clone, Copy)]
pub struct Manifest {
    pub kind: Kind,
    pub payload_hash: [u8; 32],
    pub version: u64,
    pub table_version: u64,
    pub expiry: u64,
}

/// The canonical bytes a seat signs for a manifest.
const MSG_LEN: usize = APPROVAL_LABEL.len() + KIND_LEN + 32 + 8 + 8 + 8;

fn manifest_message(m: &Manifest) -> [u8; MSG_LEN] {
    let mut buf = [0u8; MSG_LEN];
    let mut at = 0;
    buf[at..at + APPROVAL_LABEL.len()].copy_from_slice(APPROVAL_LABEL);
    at += APPROVAL_LABEL.len();
    buf[at..at + KIND_LEN].copy_from_slice(&m.kind.bytes());
    at += KIND_LEN;
    buf[at..at + 32].copy_from_slice(&m.payload_hash);
    at += 32;
    buf[at..at + 8].copy_from_slice(&m.version.to_le_bytes());
    at += 8;
    buf[at..at + 8].copy_from_slice(&m.table_version.to_le_bytes());
    at += 8;
    buf[at..at + 8].copy_from_slice(&m.expiry.to_le_bytes());
    buf
}

/// The SHA3-256 hash of an image, as used in a manifest.
pub fn image_hash(image: &[u8]) -> [u8; 32] {
    sha3_256(image)
}

/// The canonical hash of a Round Table, as a Table-change approval signs.
pub fn table_hash(t: &RoundTable) -> [u8; 32] {
    let mut buf = [0u8; TABLE_LABEL.len() + TABLE_BODY];
    let length = t.write_after(TABLE_LABEL, &mut buf).unwrap_or(buf.len());
    sha3_256(&buf[..length])
}

/// Verify one seat's hybrid signature over a manifest: both the Ed25519 and
/// the SLH-DSA signature must check.
pub fn verify_seat(seat: &Seat, m: &Manifest, approval: &SeatApproval) -> bool {
    let msg = manifest_message(m);
    ed25519_verify(&seat.ed_public, &msg, &approval.ed_sig)
        && slhdsa_verify(&msg, &approval.slhdsa_sig, &seat.slhdsa_public)
}

/// Counts the seats that signed a manifest, one approval at a time.
#[derive(Default)]
pub struct Tally {
    signed: [bool; MAX_SEATS],
}

impl Tally {
    /// Count an approval. One that doesn't verify, or whose seat was counted
    /// before, changes nothing. A seat outside the Table is an error.
    pub fn count(
        &mut self,
        table: &RoundTable,
        m: &Manifest,
        approval: &Approval,
    ) -> Result<(), SealError> {
        let seats = table.seats().iter().zip(&mut self.signed);
        let (seat, signed) = seats
            .into_iter()
            .nth(approval.seat)
            .ok_or(SealError::BadSeat)?;
        if !*signed {
            *signed = verify_seat(seat, m, approval.sig);
        }
        Ok(())
    }

    /// Whether enough distinct seats signed.
    pub fn enough(&self, table: &RoundTable) -> Result<(), SealError> {
        let signed = self.signed.iter().filter(|&&signed| signed).count();
        if signed >= usize::from(table.threshold) {
            Ok(())
        } else {
            Err(SealError::NotEnoughSeats)
        }
    }
}

impl Manifest {
    /// Check everything but the signatures and the payload's hash: that this
    /// is for `what`, not below version `floor`, under this `table`, and not
    /// yet expired at `now`.
    pub fn applies(
        &self,
        table: &RoundTable,
        what: Kind,
        now: u64,
        floor: u64,
    ) -> Result<(), SealError> {
        if self.kind != what {
            return Err(SealError::WrongKind);
        }
        if self.version < floor {
            return Err(SealError::Rollback);
        }
        if self.table_version != table.version {
            return Err(SealError::WrongTable);
        }
        if now > self.expiry {
            return Err(SealError::Expired);
        }
        Ok(())
    }
}

/// Count all of the approvals.
fn enough_seats(table: &RoundTable, m: &Manifest, approvals: &[Approval]) -> Result<(), SealError> {
    let mut tally = Tally::default();
    for approval in approvals {
        tally.count(table, m, approval)?;
    }
    tally.enough(table)
}

/// Verify a Great Seal over a software image. The manifest must approve
/// this exact image as `what`, be no older than `current_version` (the
/// version the node has booted), name the node's `table`, be unexpired at
/// `now`, and carry `threshold` distinct valid seat signatures.
pub fn verify_image(
    table: &RoundTable,
    m: &Manifest,
    what: Kind,
    image: &[u8; 32],
    approvals: &[Approval],
    now: u64,
    current_version: u64,
) -> Result<(), SealError> {
    m.applies(table, what, now, current_version)?;
    if &m.payload_hash != image {
        return Err(SealError::HashMismatch);
    }
    enough_seats(table, m, approvals)
}

/// Verify a Great Seal over a replacement Round Table. The new Table must
/// be well-formed, carry a strictly higher version than the current one,
/// and be approved by the *current* Table's threshold.
pub fn verify_table_change(
    current: &RoundTable,
    next: &RoundTable,
    m: &Manifest,
    approvals: &[Approval],
    now: u64,
) -> Result<(), SealError> {
    m.applies(current, Kind::Table, now, 0)?;
    if next.version <= current.version {
        return Err(SealError::Rollback);
    }
    if m.version != next.version {
        return Err(SealError::MalformedTable);
    }
    if m.payload_hash != table_hash(next) {
        return Err(SealError::HashMismatch);
    }
    enough_seats(current, m, approvals)
}

#[cfg(test)]
mod tests;
