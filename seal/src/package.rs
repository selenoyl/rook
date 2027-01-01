//! An update as bytes: the Great Seal, and after it the image it is for.
//!
//! ```text
//! magic "ROOKPKG1" ‖ program [16] ‖ interface u32 ‖ image length u32
//!   ‖ version u64 ‖ table version u64 ‖ expiry u64 ‖ image hash [32]
//!   ‖ approval count u8
//!   ‖ count × (seat u8 ‖ Ed25519 signature [64] ‖ SLH-DSA signature)
//!   ‖ image
//! ```
//!
//! Integers are little-endian. What comes before the image is its *seal*. A
//! package is untrusted input: reading one checks its shape and nothing more,
//! and it means nothing until the seal has been verified.

use crate::{Approval, ED_SIG, Kind, MAX_SEATS, Manifest, PROGRAM_LEN, SeatApproval};
use crypto::SLHDSA_SIG_LEN;

const MAGIC: &[u8; 8] = b"ROOKPKG1";
/// The seal without its approvals.
pub const HEADER_LEN: usize = 8 + PROGRAM_LEN + 2 * 4 + 3 * 8 + 32 + 1;
pub const APPROVAL_LEN: usize = 1 + ED_SIG + SLHDSA_SIG_LEN;
/// The longest seal.
pub const MAX_SEAL: usize = HEADER_LEN + MAX_SEATS * APPROVAL_LEN;

/// How a package starts.
#[derive(Clone, Copy)]
pub struct Header {
    pub manifest: Manifest,
    pub image_len: u32,
    pub approvals: usize,
}

impl Header {
    /// Read the header off the front of a package. None if that is not what
    /// it is.
    pub fn read(package: &[u8]) -> Option<Header> {
        let mut rest = package.get(..HEADER_LEN)?;
        if take(&mut rest)? != *MAGIC {
            return None;
        }
        let kind = Kind::Image {
            program: take(&mut rest)?,
            interface: u32::from_le_bytes(take(&mut rest)?),
        };
        let image_len = u32::from_le_bytes(take(&mut rest)?);
        let manifest = Manifest {
            kind,
            version: u64::from_le_bytes(take(&mut rest)?),
            table_version: u64::from_le_bytes(take(&mut rest)?),
            expiry: u64::from_le_bytes(take(&mut rest)?),
            payload_hash: take(&mut rest)?,
        };
        let [approvals] = take(&mut rest)?;
        let approvals = usize::from(approvals);
        (approvals <= MAX_SEATS).then_some(Header {
            manifest,
            image_len,
            approvals,
        })
    }

    /// Write the header into `out`. None if the manifest isn't for an image,
    /// or there are too many approvals.
    fn write(&self, out: &mut [u8]) -> Option<()> {
        let Kind::Image { program, interface } = self.manifest.kind else {
            return None;
        };
        let approvals = u8::try_from(self.approvals).ok()?;
        let fields: [&[u8]; 9] = [
            MAGIC,
            &program,
            &interface.to_le_bytes(),
            &self.image_len.to_le_bytes(),
            &self.manifest.version.to_le_bytes(),
            &self.manifest.table_version.to_le_bytes(),
            &self.manifest.expiry.to_le_bytes(),
            &self.manifest.payload_hash,
            &[approvals],
        ];
        let mut room = out.get_mut(..HEADER_LEN)?;
        for field in fields {
            let (now, later) = room.split_at_mut_checked(field.len())?;
            now.copy_from_slice(field);
            room = later;
        }
        (self.approvals <= MAX_SEATS).then_some(())
    }

    /// How long the seal is: where the image starts.
    pub const fn seal_len(&self) -> usize {
        HEADER_LEN + self.approvals * APPROVAL_LEN
    }

    /// How long the whole package is.
    pub const fn package_len(&self) -> u64 {
        self.seal_len() as u64 + self.image_len as u64
    }
}

/// Take `N` bytes off the front.
pub(crate) fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (field, after) = rest.split_first_chunk()?;
    *rest = after;
    Some(*field)
}

/// Write the seal of an image into `out`; the package is that and the image.
/// Returns the seal's length, or None if `out` is too small, there are too
/// many approvals, or the manifest isn't for an image.
pub fn write_seal(
    manifest: &Manifest,
    image_len: u32,
    approvals: &[Approval],
    out: &mut [u8],
) -> Option<usize> {
    let header = Header {
        manifest: *manifest,
        image_len,
        approvals: approvals.len(),
    };
    let out = out.get_mut(..header.seal_len())?;
    header.write(out)?;
    let (_, records) = out.split_at_mut_checked(HEADER_LEN)?;
    for (record, a) in records.chunks_exact_mut(APPROVAL_LEN).zip(approvals) {
        record[0] = u8::try_from(a.seat).ok()?;
        record[1..1 + ED_SIG].copy_from_slice(&a.sig.ed_sig);
        record[1 + ED_SIG..].copy_from_slice(&a.sig.slhdsa_sig);
    }
    Some(header.seal_len())
}

/// Approval `index` of a seal: the seat it claims to be from, and its
/// signatures. None past the last one.
pub fn approval(seal: &[u8], index: usize) -> Option<(usize, SeatApproval)> {
    let header = Header::read(seal)?;
    let records = seal.get(HEADER_LEN..header.seal_len())?;
    let record = records.chunks_exact(APPROVAL_LEN).nth(index)?;
    let mut sig = SeatApproval {
        ed_sig: [0; ED_SIG],
        slhdsa_sig: [0; SLHDSA_SIG_LEN],
    };
    sig.ed_sig.copy_from_slice(&record[1..1 + ED_SIG]);
    sig.slhdsa_sig.copy_from_slice(&record[1 + ED_SIG..]);
    Some((usize::from(record[0]), sig))
}
