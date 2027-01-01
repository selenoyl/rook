//! The development Round Table: seals an update on the build machine.
//!
//!     great_seal PROGRAM RELEASE IMAGE PACKAGE
//!     great_seal --seats
//!
//! The first seals the program in the file IMAGE, as that release of PROGRAM
//! ("shell 0.10.1"), and writes the seal and the image to the file PACKAGE.
//! The second prints the Table's public keys as Rust.
//!
//! The Table has three seats and needs two. Here seats 0 and 2 sign, as if
//! seat 1 were away. Their secrets are fixed and public, right below, so
//! that anyone can build Rook and the tests come out the same. THEY PROTECT
//! NOTHING. A real Table's seats are made on separate offline devices and
//! their secrets never leave them.
//!
//! What matters is where this runs: on the build machine. Rook itself holds
//! only the public keys, in user/src/round_table.rs.

use abi::{INTERFACE, Release};
use seal::package::{MAX_SEAL, write_seal};
use seal::{Approval, Kind, Manifest, SeatKeys, image_hash};
use std::error::Error;

const SEATS: [[u8; 32]; 3] = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
const SIGNING: [usize; 2] = [0, 2];
const TABLE_VERSION: u64 = 1;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--seats"] => {
            print_seats();
            Ok(())
        }
        [program, release, image, package] => seal_image(program, release, image, package),
        _ => Err("usage: great_seal PROGRAM RELEASE IMAGE PACKAGE | great_seal --seats".into()),
    }
}

fn seal_image(program: &str, release: &str, from: &str, to: &str) -> Result<(), Box<dyn Error>> {
    let image = std::fs::read(from).map_err(|e| format!("{from}: {e}"))?;
    let Release(version) = Release::parse(release).ok_or("a release is like 0.10.1")?;
    let manifest = Manifest {
        kind: Kind::image(program, INTERFACE).ok_or("no program has a name like that")?,
        payload_hash: image_hash(&image),
        version,
        table_version: TABLE_VERSION,
        expiry: u64::MAX,
    };
    let sigs = SIGNING.map(|seat| (seat, SeatKeys::from_secret(&SEATS[seat]).approve(&manifest)));
    let approvals = sigs
        .each_ref()
        .map(|(seat, sig)| Approval { seat: *seat, sig });
    let mut package = vec![0; MAX_SEAL];
    let length = u32::try_from(image.len())?;
    let sealed = write_seal(&manifest, length, &approvals, &mut package);
    package.truncate(sealed.ok_or("the seal doesn't fit")?);
    package.extend(image);
    // The same program gets the same seal. If it is there already, whatever
    // is built from it needn't be built again.
    if std::fs::read(to).is_ok_and(|there| there == package) {
        return Ok(());
    }
    std::fs::write(to, &package).map_err(|e| format!("{to}: {e}"))?;
    println!(
        "{to}: {program} {release}, sealed by {} of {} seats",
        SIGNING.len(),
        SEATS.len()
    );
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
