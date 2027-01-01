//! The development Round Table: seals an update on the build machine.
//!
//! Usage: great_seal IMAGE SEAL   seal IMAGE, writing the seal to SEAL
//!        great_seal --seats      print the Table's public keys as Rust
//!
//! The Table has three seats and needs two. Here seats 0 and 2 sign, as if
//! seat 1 were away. Their secrets are fixed and public, right below, so
//! that anyone can build Rook and the tests come out the same. THEY PROTECT
//! NOTHING. A real Table's seats are made on separate offline devices and
//! their secrets never leave them.
//!
//! What matters is where this runs: on the build machine. Rook itself holds
//! only the public keys, in user/src/round_table.rs.

use seal::bundle::{bundle_len, write_bundle};
use seal::{Approval, Kind, Manifest, SeatKeys, image_hash};
use std::process::ExitCode;

const SEATS: [[u8; 32]; 3] = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
const SIGNING: [usize; 2] = [0, 2];

/// The version of the Table, and of the update being sealed.
const TABLE_VERSION: u64 = 1;
const IMAGE_VERSION: u64 = 2;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--seats"] => {
            print_seats();
            Ok(())
        }
        [image, out] => seal_image(image, out),
        _ => Err("usage: great_seal IMAGE SEAL | great_seal --seats".to_string()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("great_seal: {e}");
            ExitCode::FAILURE
        }
    }
}

fn seal_image(image: &str, out: &str) -> Result<(), String> {
    let bytes = std::fs::read(image).map_err(|e| format!("{image}: {e}"))?;
    let manifest = Manifest {
        kind: Kind::Image,
        payload_hash: image_hash(&bytes),
        version: IMAGE_VERSION,
        table_version: TABLE_VERSION,
        expiry: u64::MAX,
    };
    let sigs = SIGNING.map(|seat| (seat, SeatKeys::from_secret(&SEATS[seat]).approve(&manifest)));
    let approvals = sigs
        .each_ref()
        .map(|(seat, sig)| Approval { seat: *seat, sig });
    let mut seal = vec![0u8; bundle_len(approvals.len())];
    write_bundle(&manifest, &approvals, &mut seal).ok_or("could not write the seal")?;
    std::fs::write(out, &seal).map_err(|e| format!("{out}: {e}"))?;
    println!("sealed {image}: {} of {} seats", SIGNING.len(), SEATS.len());
    Ok(())
}

fn print_seats() {
    for secret in &SEATS {
        let seat = SeatKeys::from_secret(secret).public();
        println!("    Seat {{");
        println!("        ed_public: {:#04x?},", seat.ed_public);
        println!("        slhdsa_public: {:#04x?},", seat.slhdsa_public);
        println!("    }},");
    }
}
