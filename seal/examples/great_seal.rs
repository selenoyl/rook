//! A Round Table to practice with: it seals the updates that the tests use.
//!
//!     great_seal PROGRAM RELEASE IMAGE PACKAGE
//!     great_seal --table NEEDED FILE
//!
//! The first seals the program in the file IMAGE, as that release of PROGRAM
//! ("shell 0.10.1"), and writes the seal and the image to the file PACKAGE.
//! The second writes the Table as a file, as the Vault keeps it, where NEEDED
//! seats have to approve.
//!
//! The Table has three seats. Here seats 0 and 2 sign, as if seat 1 were away.
//! Their secrets are public, as anyone can make them from the names below, so
//! that the tests come out the same everywhere. THEY PROTECT NOTHING. No Rook
//! goes by this Table, unless a test puts it on its disk, or somebody castles
//! with the stand-in that the tests have for an ally, and agrees to his Table.

use abi::{INTERFACE, Release};
use seal::package::{MAX_SEAL, write_seal};
use seal::{Approval, Kind, MAX_TABLE, Manifest, RoundTable, SeatKeys, image_hash};
use std::error::Error;

const SEATS: [&str; 3] = ["practice seat 0", "practice seat 1", "practice seat 2"];
const SIGNING: [usize; 2] = [0, 2];
const TABLE_VERSION: u64 = 1;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--table", needed, file] => write_table(needed.parse()?, file),
        [program, release, image, package] => seal_image(program, release, image, package),
        _ => Err("usage: great_seal PROGRAM RELEASE IMAGE PACKAGE | --table NEEDED FILE".into()),
    }
}

fn keys(name: &str) -> SeatKeys {
    SeatKeys::from_secret(&crypto::sha3_256(name.as_bytes()))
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
    let sigs = SIGNING.map(|seat| (seat, keys(SEATS[seat]).approve(&manifest)));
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

fn write_table(needed: u8, to: &str) -> Result<(), Box<dyn Error>> {
    let seats = SEATS.map(|name| keys(name).public());
    let table = RoundTable::new(TABLE_VERSION, needed, &seats).ok_or("that can't be a Table")?;
    let mut bytes = [0; MAX_TABLE];
    let length = table.write(&mut bytes).ok_or("the Table doesn't fit")?;
    std::fs::write(to, &bytes[..length]).map_err(|e| format!("{to}: {e}"))?;
    Ok(())
}
