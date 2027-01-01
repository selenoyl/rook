//! A Great Seal as bytes: what travels with an update, from the seats that
//! signed it to the machine that checks it.
//!
//! ```text
//! magic "ROOKSEAL" ‖ version u64 ‖ table version u64 ‖ expiry u64
//!   ‖ payload hash [32] ‖ approval count u8
//!   ‖ count × (seat u8 ‖ Ed25519 signature [64] ‖ SLH-DSA signature)
//! ```
//!
//! Integers are little-endian. A bundle is untrusted input: reading one
//! checks every length and nothing more, and it means nothing until
//! `verify_image` has accepted it.

use crate::{Approval, ED_SIG, Kind, MAX_SEATS, Manifest, SeatApproval};
use crypto::SLHDSA_SIG_LEN;

const MAGIC: &[u8; 8] = b"ROOKSEAL";
const HEADER_LEN: usize = 8 + 3 * 8 + 32 + 1;
const APPROVAL_LEN: usize = 1 + ED_SIG + SLHDSA_SIG_LEN;

/// How long a bundle with `approvals` approvals is.
pub const fn bundle_len(approvals: usize) -> usize {
    HEADER_LEN + approvals * APPROVAL_LEN
}

/// Write a seal over an image as bytes into `out`. Returns its length, or
/// None if `out` is too small, there are too many approvals, or the
/// manifest isn't for an image.
pub fn write_bundle(m: &Manifest, approvals: &[Approval], out: &mut [u8]) -> Option<usize> {
    if approvals.len() > MAX_SEATS || m.kind != Kind::Image {
        return None;
    }
    let len = bundle_len(approvals.len());
    let (header, rest) = out.get_mut(..len)?.split_at_mut(HEADER_LEN);
    header[..8].copy_from_slice(MAGIC);
    header[8..16].copy_from_slice(&m.version.to_le_bytes());
    header[16..24].copy_from_slice(&m.table_version.to_le_bytes());
    header[24..32].copy_from_slice(&m.expiry.to_le_bytes());
    header[32..64].copy_from_slice(&m.payload_hash);
    header[64] = u8::try_from(approvals.len()).ok()?;
    for (record, a) in rest.chunks_exact_mut(APPROVAL_LEN).zip(approvals) {
        record[0] = u8::try_from(a.seat).ok()?;
        record[1..1 + ED_SIG].copy_from_slice(&a.sig.ed_sig);
        record[1 + ED_SIG..].copy_from_slice(&a.sig.slhdsa_sig);
    }
    Some(len)
}

/// A bundle that has been read, but not verified.
pub struct Bundle<'a> {
    pub manifest: Manifest,
    records: &'a [u8],
}

impl<'a> Bundle<'a> {
    /// Read a bundle. None if it isn't one, or is longer or shorter than
    /// the number of approvals it claims.
    pub fn read(bytes: &'a [u8]) -> Option<Bundle<'a>> {
        let (header, records) = bytes.split_at_checked(HEADER_LEN)?;
        let header: &[u8; HEADER_LEN] = header.try_into().ok()?;
        let count = usize::from(header[64]);
        if &header[..8] != MAGIC || count > MAX_SEATS || bytes.len() != bundle_len(count) {
            return None;
        }
        let word = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&header[at..at + 8]);
            u64::from_le_bytes(b)
        };
        let mut payload_hash = [0u8; 32];
        payload_hash.copy_from_slice(&header[32..64]);
        Some(Bundle {
            manifest: Manifest {
                kind: Kind::Image,
                payload_hash,
                version: word(8),
                table_version: word(16),
                expiry: word(24),
            },
            records,
        })
    }

    /// Each approval: the seat it claims to be from, and its signatures.
    pub fn approvals(&self) -> impl Iterator<Item = (usize, SeatApproval)> + 'a {
        self.records.chunks_exact(APPROVAL_LEN).map(|record| {
            let mut sig = SeatApproval {
                ed_sig: [0; ED_SIG],
                slhdsa_sig: [0; SLHDSA_SIG_LEN],
            };
            sig.ed_sig.copy_from_slice(&record[1..1 + ED_SIG]);
            sig.slhdsa_sig.copy_from_slice(&record[1 + ED_SIG..]);
            (usize::from(record[0]), sig)
        })
    }
}
