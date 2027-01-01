//! Raphael, the healer: the angel that applies updates, and only those the
//! Round Table sealed.
//!
//! An update is an image and the Great Seal that came with it: signatures
//! from enough of the Table's seats, each with both an Ed25519 and an
//! SLH-DSA key. Raphael asks the Keep for the hash of the image it holds,
//! reads the seal, and checks that the Table sealed that hash. Only then
//! does he swap the ward into the new image.
//!
//! What this rests on: the Keep measured the same bytes it loaded, so the
//! code that was checked is the code that runs. Raphael holds only the
//! Table's public keys, so he can recognize a seal but never make one. The
//! Keep takes his word for it: he alone holds the Update Writ, and the Keep
//! itself does not check seals.
//!
//! Not here yet: an update that arrives over the network (this one is built
//! into the Keep's image), and a version counter that survives a reboot.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0  an Update Writ for the ward
//!   handle 1  ask the ward

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use seal::bundle::{Bundle, bundle_len};
use seal::{Approval, RoundTable, SealError, SeatApproval, verify_image};
use user::abi::raphael::REFUSED;
use user::round_table::round_table;

const UPDATE: u64 = 0;
const WARD: u64 = 1;
/// How long the new version has to answer.
const PATIENCE: u64 = 5 * user::TICKS_PER_SECOND;

/// The version of the ward now running; an update may not go below it.
const RUNNING_VERSION: u64 = 1;
/// How many approvals he reads: as many as the Table has seats.
const MAX_APPROVALS: usize = 3;

user::program!(main);

fn main(_: u64) -> ! {
    let _ = user::log("the healer: an update has arrived for the ward");
    match consider() {
        Ok(()) => user::exit(0),
        Err(why) => {
            user::logln!("REFUSED: {why}; the ward stays as it is");
            user::exit(REFUSED)
        }
    }
}

/// Check the update and apply it, or say why not.
fn consider() -> Result<(), &'static str> {
    let table = round_table().ok_or("the Round Table is malformed")?;
    let image = user::measure(UPDATE).map_err(|_| "the Keep would not measure the image")?;

    let mut bytes = [0u8; bundle_len(MAX_APPROVALS)];
    let len = user::read_seal(UPDATE, &mut bytes).map_err(|_| "the seal could not be read")?;
    let bundle = Bundle::read(&bytes[..len]).ok_or("the seal is malformed")?;

    verify(&table, &bundle, &image, false).map_err(|e| match e {
        SealError::HashMismatch => "the seal is for a different image",
        SealError::NotEnoughSeats => "too few of the Round Table signed it",
        SealError::Rollback => "it is older than what is running",
        SealError::Expired => "its seal has expired",
        _ => "its seal does not verify",
    })?;
    let _ = user::log("the Round Table sealed this very image (Ed25519 + SLH-DSA, 2 of 3 seats)");

    // A check that always said yes would look just like that. So make sure
    // the same seal with one bit changed is refused.
    if verify(&table, &bundle, &image, true).is_ok() {
        return Err("a forged seal passed too, so the check is worthless");
    }
    let _ = user::log("the same seal with one bit changed is refused");

    user::update(UPDATE, 0).map_err(|_| "the Keep would not apply it")?;
    let _ = user::log("update applied; the ward comes up anew");

    // The new version should answer where the old one was listening.
    for question in 1..=2 {
        let mut answer = [0u8; 1];
        match user::ask(WARD, &[question], &mut answer, PATIENCE) {
            Ok(1) if answer == [question] => {}
            _ => return Err("the new version doesn't answer"),
        }
    }
    Ok(())
}

/// Verify a seal over the image with hash `image`; if `forge`, with one bit
/// of each signature changed first.
fn verify(
    table: &RoundTable,
    bundle: &Bundle,
    image: &[u8; 32],
    forge: bool,
) -> Result<(), SealError> {
    let mut sigs: [Option<(usize, SeatApproval)>; MAX_APPROVALS] = [const { None }; _];
    let mut count = 0;
    for (slot, (seat, mut sig)) in sigs.iter_mut().zip(bundle.approvals()) {
        if forge {
            sig.slhdsa_sig[0] ^= 1;
        }
        *slot = Some((seat, sig));
        count += 1;
    }
    let Some((_, spare)) = &sigs[0] else {
        return Err(SealError::NotEnoughSeats);
    };
    let approvals: [Approval; MAX_APPROVALS] = core::array::from_fn(|i| match &sigs[i] {
        Some((seat, sig)) => Approval { seat: *seat, sig },
        None => Approval {
            seat: 0,
            sig: spare,
        },
    });
    verify_image(
        table,
        &bundle.manifest,
        image,
        &approvals[..count],
        user::now(),
        RUNNING_VERSION,
    )
}
