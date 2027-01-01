//! Tests for the Great Seal: a 2-of-3 Round Table approving images and a
//! Table change, and every rule that must refuse one.
//!
//! SLH-DSA signing is expensive, so the common 2-of-3 Table, its seats and
//! their approvals over one image manifest are built once in a shared
//! fixture; the tests that need a different manifest sign their own.

use super::*;
use std::sync::OnceLock;

const NOW: u64 = 1_000;
const SOON: u64 = 2_000; // a comfortable expiry
const IMG_VERSION: u64 = 5;
const INTERFACE: u32 = 1;

fn ward() -> Kind {
    Kind::image("ward", INTERFACE).unwrap()
}

struct Fixture {
    table: RoundTable,
    seats: [SeatKeys; 3],
    img: [u8; 32],
    manifest: Manifest,
    a0: SeatApproval,
    a1: SeatApproval,
    a2: SeatApproval,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let seats = [
            SeatKeys::from_secret(&[0x01; 32]),
            SeatKeys::from_secret(&[0x02; 32]),
            SeatKeys::from_secret(&[0x03; 32]),
        ];
        let publics = [seats[0].public(), seats[1].public(), seats[2].public()];
        let table = RoundTable::new(1, 2, &publics).expect("well-formed table");
        let img = image_hash(b"a trustworthy update");
        let manifest = Manifest {
            kind: ward(),
            payload_hash: img,
            version: IMG_VERSION,
            table_version: 1,
            expiry: SOON,
        };
        let a0 = seats[0].approve(&manifest);
        let a1 = seats[1].approve(&manifest);
        let a2 = seats[2].approve(&manifest);
        Fixture {
            table,
            seats,
            img,
            manifest,
            a0,
            a1,
            a2,
        }
    })
}

#[test]
fn two_of_three_seats_seal_an_image() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    assert_eq!(
        verify_image(&f.table, &f.manifest, ward(), &f.img, &approvals, NOW, 0),
        Ok(())
    );
}

#[test]
fn one_seat_is_not_enough() {
    let f = fixture();
    let approvals = [Approval {
        seat: 0,
        sig: &f.a0,
    }];
    assert_eq!(
        verify_image(&f.table, &f.manifest, ward(), &f.img, &approvals, NOW, 0),
        Err(SealError::NotEnoughSeats)
    );
}

#[test]
fn the_same_seat_twice_counts_once() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 0,
            sig: &f.a0,
        },
    ];
    assert_eq!(
        verify_image(&f.table, &f.manifest, ward(), &f.img, &approvals, NOW, 0),
        Err(SealError::NotEnoughSeats)
    );
}

#[test]
fn a_wrong_signature_does_not_count() {
    let f = fixture();
    // Seat 1's slot carries seat 2's signature — invalid for seat 1, so it
    // does not count, leaving only one good seat.
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a2,
        },
    ];
    assert_eq!(
        verify_image(&f.table, &f.manifest, ward(), &f.img, &approvals, NOW, 0),
        Err(SealError::NotEnoughSeats)
    );
}

#[test]
fn a_tampered_image_hash_is_refused() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    let other = image_hash(b"a swapped image");
    assert_eq!(
        verify_image(&f.table, &f.manifest, ward(), &other, &approvals, NOW, 0),
        Err(SealError::HashMismatch)
    );
}

#[test]
fn an_older_image_version_is_refused() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    // The node has already booted a newer version than this manifest names.
    assert_eq!(
        verify_image(
            &f.table,
            &f.manifest,
            ward(),
            &f.img,
            &approvals,
            NOW,
            IMG_VERSION + 1
        ),
        Err(SealError::Rollback)
    );
}

#[test]
fn an_expired_approval_is_refused() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    assert_eq!(
        verify_image(
            &f.table,
            &f.manifest,
            ward(),
            &f.img,
            &approvals,
            SOON + 1,
            0
        ),
        Err(SealError::Expired)
    );
}

#[test]
fn a_seat_index_outside_the_table_is_refused() {
    let f = fixture();
    let approvals = [Approval {
        seat: 9,
        sig: &f.a0,
    }];
    assert_eq!(
        verify_image(&f.table, &f.manifest, ward(), &f.img, &approvals, NOW, 0),
        Err(SealError::BadSeat)
    );
}

#[test]
fn a_manifest_for_another_table_is_refused() {
    let f = fixture();
    // A manifest naming Table version 2, but this node is on 1. The Table
    // mismatch is caught before any signature is checked, so the fixture's
    // approvals stand in (and this also guards that check ordering).
    let m = Manifest {
        table_version: 2,
        ..f.manifest
    };
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    assert_eq!(
        verify_image(&f.table, &m, ward(), &f.img, &approvals, NOW, 0),
        Err(SealError::WrongTable)
    );
}

#[test]
fn an_image_manifest_is_not_a_table_manifest() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    let next = f.table.clone();
    assert_eq!(
        verify_table_change(&f.table, &next, &f.manifest, &approvals, NOW),
        Err(SealError::WrongKind)
    );
}

#[test]
fn the_current_table_can_authorize_a_new_one() {
    let f = fixture();
    // The new Table adds a fourth seat and raises the threshold to 3.
    let fourth = SeatKeys::from_secret(&[0x04; 32]);
    let publics = [
        f.seats[0].public(),
        f.seats[1].public(),
        f.seats[2].public(),
        fourth.public(),
    ];
    let next = RoundTable::new(2, 3, &publics).expect("well-formed next table");
    let m = Manifest {
        kind: Kind::Table,
        payload_hash: table_hash(&next),
        version: next.version(),
        table_version: f.table.version(),
        expiry: SOON,
    };
    // Two seats of the current 2-of-3 Table approve the change.
    let a0 = f.seats[0].approve(&m);
    let a1 = f.seats[1].approve(&m);
    let approvals = [
        Approval { seat: 0, sig: &a0 },
        Approval { seat: 1, sig: &a1 },
    ];
    assert_eq!(
        verify_table_change(&f.table, &next, &m, &approvals, NOW),
        Ok(())
    );
}

#[test]
fn a_table_change_cannot_roll_the_version_back() {
    let f = fixture();
    // A "new" Table at the same version 1 is a replay.
    let next = RoundTable::new(1, 2, f.table.seats()).expect("table");
    let m = Manifest {
        kind: Kind::Table,
        payload_hash: table_hash(&next),
        version: 1,
        table_version: f.table.version(),
        expiry: SOON,
    };
    // The version check precedes signature verification, so placeholders.
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    assert_eq!(
        verify_table_change(&f.table, &next, &m, &approvals, NOW),
        Err(SealError::Rollback)
    );
}

#[test]
fn a_table_change_binds_the_new_table_hash() {
    let f = fixture();
    let next = RoundTable::new(2, 2, f.table.seats()).expect("table");
    // The manifest's payload hash is for a different (well-formed) table.
    let decoy = RoundTable::new(2, 1, &[f.seats[0].public(), f.seats[2].public()]).expect("decoy");
    let m = Manifest {
        kind: Kind::Table,
        payload_hash: table_hash(&decoy),
        version: 2,
        table_version: f.table.version(),
        expiry: SOON,
    };
    // The payload-hash check precedes signature verification, so placeholders.
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    assert_eq!(
        verify_table_change(&f.table, &next, &m, &approvals, NOW),
        Err(SealError::HashMismatch)
    );
}

#[test]
fn malformed_tables_are_refused() {
    let f = fixture();
    let s = f.table.seats();
    // Threshold equal to the seat count (no slack for a lost backup).
    assert!(RoundTable::new(1, 3, s).is_none());
    // Threshold of zero.
    assert!(RoundTable::new(1, 0, s).is_none());
    // Fewer than two seats.
    assert!(RoundTable::new(1, 1, &s[..1]).is_none());
    // A sound 2-of-3 is accepted.
    assert!(RoundTable::new(1, 2, s).is_some());
}

#[test]
fn a_seat_has_only_one_place_at_a_table() {
    let [a, b, _] = &fixture().seats;
    let (a, b) = (a.public(), b.public());
    // With one key in common, one signature might count twice.
    let half = Seat {
        ed_public: a.ed_public,
        ..b
    };
    let other_half = Seat {
        slhdsa_public: a.slhdsa_public,
        ..b
    };
    assert!(RoundTable::new(1, 1, &[a, b]).is_some());
    for seats in [[a, a], [a, half], [a, other_half], [half, b]] {
        assert!(RoundTable::new(1, 1, &seats).is_none());
        assert!(RoundTable::new(1, 1, &[seats[1], seats[0]]).is_none());
    }
    assert!(RoundTable::of_two(a, a).is_none());
}

#[test]
fn two_machines_make_the_same_table() {
    let [a, b, _] = &fixture().seats;
    let one = RoundTable::of_two(a.public(), b.public()).unwrap();
    let other = RoundTable::of_two(b.public(), a.public()).unwrap();
    assert!(one == other);
    assert_eq!(table_hash(&one), table_hash(&other));
    assert_eq!(
        (one.version(), one.threshold(), one.seats().len()),
        (1, 1, 2)
    );
}

#[test]
fn a_table_survives_the_trip_as_bytes() {
    let mut room = [0xee; MAX_TABLE];
    let f = fixture();
    let eight: Vec<_> = (0..MAX_SEATS as u8)
        .map(|n| SeatKeys::from_secret(&[0x40 + n; 32]).public())
        .collect();
    let full = RoundTable::new(u64::MAX, 7, &eight).unwrap();
    for table in [&f.table, &full] {
        let length = table.write(&mut room).unwrap();
        let bytes = &room[..length];
        assert!(RoundTable::read(bytes).unwrap() == *table);
        // Nothing shorter or longer is one, and every byte of it counts.
        for end in 0..length {
            assert!(RoundTable::read(&bytes[..end]).is_none());
            assert!(table.write(&mut vec![0; end]).is_none());
        }
        assert!(RoundTable::read(&[bytes, &[0]].concat()).is_none());
        for at in 0..length {
            let mut changed = bytes.to_vec();
            changed[at] ^= 1;
            let other = RoundTable::read(&changed);
            assert!(other.is_none_or(|t| table_hash(&t) != table_hash(table)));
        }
    }
    assert_eq!(full.write(&mut room), Some(MAX_TABLE));
}

#[test]
fn a_malformed_table_is_not_read() {
    let mut room = [0; MAX_TABLE];
    let length = fixture().table.write(&mut room).unwrap();
    let (threshold, count) = (16, 17);
    for (at, value) in [(threshold, 0), (threshold, 3), (count, 0), (count, 255)] {
        let mut changed = room[..length].to_vec();
        changed[at] = value;
        assert!(RoundTable::read(&changed).is_none());
    }
    // A seat that is there twice.
    let (first, second) = (18, 18 + SEAT_LEN);
    let mut changed = room[..length].to_vec();
    changed.copy_within(first..second, second);
    assert!(RoundTable::read(&changed).is_none());
}

#[test]
fn a_fingerprint_is_short_enough_to_compare() {
    let hash = core::array::from_fn(|i| i as u8 * 8 + 1);
    let shown = Fingerprint(hash).to_string();
    assert_eq!(shown, "19hs 19hs 19hs 19hs 19hs 19hs");
    // What it shows is the first 24 bytes, and five bits of each.
    let differs = |at: usize, bits: u8| {
        let mut other = hash;
        other[at] ^= bits;
        Fingerprint(other).to_string() != shown
    };
    for at in 0..24 {
        assert!((0..5).all(|bit| differs(at, 1 << bit)));
        assert!(!differs(at, 0b1110_0000));
    }
    assert!(!differs(24, 1));
}

#[test]
fn an_approval_is_for_one_program_and_one_interface() {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 1,
            sig: &f.a1,
        },
    ];
    let others = [
        Kind::image("shell", INTERFACE).unwrap(),
        Kind::image("ward", INTERFACE + 1).unwrap(),
        Kind::Table,
    ];
    for what in others {
        let asked = verify_image(&f.table, &f.manifest, what, &f.img, &approvals, NOW, 0);
        assert_eq!(asked, Err(SealError::WrongKind));
        // And relabeling the manifest breaks the signatures.
        let m = Manifest {
            kind: what,
            ..f.manifest
        };
        let relabeled = verify_image(&f.table, &m, what, &f.img, &approvals, NOW, 0);
        assert_eq!(relabeled, Err(SealError::NotEnoughSeats));
    }
}

#[test]
fn a_program_has_a_plain_name() {
    assert!(Kind::image("a-16-letter-name", 1).is_some());
    for bad in ["", "a-17-letter-name.", "two words", "caf\u{e9}", "nul\0"] {
        assert!(Kind::image(bad, 1).is_none(), "{bad:?}");
    }
}

fn sealed_bytes() -> Vec<u8> {
    let f = fixture();
    let approvals = [
        Approval {
            seat: 0,
            sig: &f.a0,
        },
        Approval {
            seat: 2,
            sig: &f.a2,
        },
    ];
    let mut bytes = vec![0u8; package::MAX_SEAL];
    let len = package::write_seal(&f.manifest, 20, &approvals, &mut bytes).unwrap();
    bytes.truncate(len);
    bytes
}

/// Read a seal and verify it over the fixture's image, as Raphael does.
fn check_bytes(bytes: &[u8]) -> Option<Result<(), SealError>> {
    let f = fixture();
    let header = package::Header::read(bytes)?;
    if bytes.len() < header.seal_len() {
        return None;
    }
    let sigs: Vec<_> = (0..header.approvals)
        .map(|i| package::approval(bytes, i).unwrap())
        .collect();
    let approvals: Vec<_> = sigs
        .iter()
        .map(|(seat, sig)| Approval { seat: *seat, sig })
        .collect();
    Some(verify_image(
        &f.table,
        &header.manifest,
        ward(),
        &f.img,
        &approvals,
        NOW,
        IMG_VERSION,
    ))
}

#[test]
fn a_seal_survives_the_trip_as_bytes() {
    let bytes = sealed_bytes();
    assert_eq!(check_bytes(&bytes), Some(Ok(())));
    let header = package::Header::read(&bytes).unwrap();
    assert_eq!(header.seal_len(), bytes.len());
    assert_eq!(header.package_len(), bytes.len() as u64 + 20);
    assert!(package::approval(&bytes, 2).is_none());
}

#[test]
fn a_seal_of_the_wrong_shape_is_not_read() {
    let good = sealed_bytes();
    for len in [0, 1, 8, 88, 89, good.len() - 1] {
        assert!(check_bytes(&good[..len]).is_none(), "{len} bytes");
    }
    for count in [3, 8, 9, 255] {
        let mut lies = good.clone();
        lies[88] = count;
        assert!(check_bytes(&lies).is_none(), "claims {count} approvals");
    }
    for at in 0..8 {
        let mut magic = good.clone();
        magic[at] ^= 1;
        assert!(check_bytes(&magic).is_none());
    }
    let f = fixture();
    let table = Manifest {
        kind: Kind::Table,
        ..f.manifest
    };
    let mut room = vec![0; package::MAX_SEAL];
    assert!(package::write_seal(&table, 20, &[], &mut room).is_none());
    assert!(package::write_seal(&f.manifest, 20, &[], &mut room[..88]).is_none());
}

#[test]
fn a_changed_seal_never_verifies() {
    let good = sealed_bytes();
    // One byte in each field: program, interface, version, table, expiry,
    // hash, seat, both signatures of the first approval, and the last byte
    // of the second. The image's length isn't signed: its hash is.
    for at in [8, 24, 32, 40, 48, 56, 89, 90, 154, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(
            matches!(check_bytes(&bad), Some(Err(_))),
            "byte {at} changed and the seal still verified"
        );
    }
}
