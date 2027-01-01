//! Tests with two Rooks or more, on a network that is as bad as it gets.

mod world;

use crate::book::Book;
use crate::castling::{Parcel, Pieces, TRIES, Which};
use crate::service::{Question, Trouble};
use crate::table::{self, Invitation, Reply};
use crate::trade::{self, Offer};
use crate::wire::{self, Address, Datagram, MAX_FRAME};
use crate::{Answer, Host, MAX_ALLIES, Progress};
use abi::{INTERFACE, Release, TICKS_PER_SECOND, badge};
use drawbridge::resume::Caller;
use drawbridge::{Code, SavedKey};
use seal::package::write_seal;
use seal::{Kind, Manifest, RoundTable, Seat, image_hash};
use std::sync::{Mutex, OnceLock};
use vault::client::Ask;
use vault::service::PART;
use vault::testing::{Asking, Disk, PASSWORD};
use vault::{Area, Error, Name};
use world::{BAD, GOOD, HOSTILE, Machine, Rng, Rook, Script, Wire, run};

const OLD: Release = Release(10_000);
const NEW: Release = Release(11_000);

fn named(name: &str) -> Name {
    Name::new(name.as_bytes()).unwrap()
}

/// A package, as far as Gabriel looks at it: nobody signed this one.
fn package(program: &str, interface: u32, release: Release, length: usize) -> Vec<u8> {
    let image = Rng::new(release.0).bytes(length);
    let manifest = Manifest {
        kind: Kind::image(program, interface).unwrap(),
        payload_hash: image_hash(&image),
        version: release.0,
        table_version: 1,
        expiry: u64::MAX,
    };
    let mut package = vec![0; 1000];
    let seal = write_seal(&manifest, length as u32, &[], &mut package).unwrap();
    package.truncate(seal);
    package.extend(image);
    package
}

fn shell_package(release: Release) -> Vec<u8> {
    package("shell", INTERFACE, release, 20_000)
}

/// A disk with this release of the shell, which its machine has sealed.
fn disk_with(release: Release) -> Disk {
    let disk = Disk::formatted();
    disk.plant(Area::Table, "shell", &shell_package(release));
    disk
}

fn machine(disk: Option<&Disk>) -> Machine {
    Machine {
        disk: disk.cloned(),
        stops: true,
    }
}

/// Castle with whoever does the same, and accept what comes of it.
fn castle(rook: &Rook, name: &str) -> Code {
    let code = castle_until_there_is_a_code(rook, name);
    // Here the two people look at both screens.
    rook.meet();
    rook.shell().accept().unwrap();
    code
}

fn castle_until_there_is_a_code(rook: &Rook, name: &str) -> Code {
    rook.shell().castle(named(name)).unwrap();
    loop {
        match rook.shell().castling().unwrap() {
            Progress::Agreed(code) => return code,
            Progress::Idle => panic!("it gave up"),
            _ => rook.pause(),
        }
    }
}

/// The disks of two machines that are allies, and have sealed a release each.
/// The first calls the other one "tower", and that one calls it "bishop".
fn allies() -> [Disk; 2] {
    static ALLIES: OnceLock<[Disk; 2]> = OnceLock::new();
    let disks = ALLIES.get_or_init(|| {
        let disks = [disk_with(OLD), disk_with(OLD)];
        let [a, b] = disks.each_ref().map(|disk| machine(Some(disk)));
        let one: Script = &|rook| {
            castle(rook, "tower");
        };
        let other: Script = &|rook| {
            castle(rook, "bishop");
        };
        run(GOOD, 1, vec![], &[(a, one), (b, other)]);
        disks
    });
    disks.each_ref().map(Disk::copy)
}

/// Ask the ally in the first place for what it offers of the shell.
fn offer(rook: &Rook) -> Result<Option<Offer>, Trouble> {
    rook.raphael().offer(0, named("shell"))
}

/// What that should be.
fn offered(release: Release) -> Result<Option<Offer>, Trouble> {
    let length = shell_package(release).len() as u64;
    Ok(Some(Offer { release, length }))
}

/// Have the ally send a whole package, as Raphael would.
fn fetch(rook: &Rook, offer: Offer) -> Vec<u8> {
    let mut package = vec![0; offer.length as usize];
    for (index, part) in package.chunks_mut(PART).enumerate() {
        let (offset, length) = ((index * PART) as u64, part.len());
        let got = rook
            .raphael()
            .part(0, named("shell"), offer.release, offset, part);
        assert_eq!(got, Ok(length));
    }
    package
}

const IDLE: Script = &|_| {};

#[test]
fn two_machines_castle_and_trade() {
    for (wire, seeds) in [(GOOD, 0..1), (BAD, 0..8)] {
        std::thread::scope(|scope| {
            for seed in seeds {
                scope.spawn(move || castle_and_trade(wire, seed));
            }
        });
    }
}

fn castle_and_trade(wire: Wire, seed: u64) {
    let codes = Mutex::new(vec![]);
    let disks = [disk_with(OLD), disk_with(NEW)];
    let old: Script = &|rook| {
        let code = castle(rook, "tower");
        codes.lock().unwrap().push(code);
        rook.meet();
        let offer = offer(rook).unwrap().unwrap();
        assert_eq!(Ok(Some(offer)), offered(NEW));
        assert_eq!(fetch(rook, offer), shell_package(NEW));
    };
    let new: Script = &|rook| {
        let code = castle(rook, "bishop");
        codes.lock().unwrap().push(code);
        rook.meet();
        // It may ask as well, at the same time.
        assert_eq!(offer(rook), offered(OLD));
    };
    let machines = [
        (machine(Some(&disks[0])), old),
        (machine(Some(&disks[1])), new),
    ];
    run(wire, seed, vec![], &machines);
    let codes = codes.into_inner().unwrap();
    assert_eq!(codes[0], codes[1]);
}

#[test]
fn allies_are_still_allies_after_a_restart() {
    let [one, other] = allies();
    for seed in 0..3 {
        let asks: Script = &|rook| {
            for _ in 0..3 {
                assert_eq!(offer(rook), offered(OLD));
                // Long enough for both to hang up.
                rook.pause_for(7000);
            }
        };
        let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), asks)];
        run(BAD, seed, vec![], &machines);
    }
}

#[test]
fn without_a_disk_they_are_allies_until_the_restart() {
    let blank = Disk::blank();
    let before = blank.blocks().clone();
    let script: Script = &|rook| {
        castle_until_there_is_a_code(rook, "tower");
        rook.meet();
        assert_eq!(rook.shell().accept(), Ok(false));
        rook.meet();
        // The ally answers, if only that it has nothing.
        assert_eq!(offer(rook), Ok(None));
    };
    run(
        GOOD,
        1,
        vec![],
        &[(machine(None), script), (machine(Some(&blank)), script)],
    );
    assert!(before == *blank.blocks(), "nobody asked to format it");
}

#[test]
fn a_disk_that_is_formatted_meanwhile_gets_the_book() {
    let blank = Disk::blank();
    let script: Script = &|rook| {
        castle_until_there_is_a_code(rook, "tower");
        rook.meet();
        assert_eq!(rook.shell().accept(), Ok(false));
        assert!(!rook.messenger.borrow_mut().book().unwrap().is_kept());
        rook.vault().format(PASSWORD).unwrap();
        rook.pause_for(2 * TICKS_PER_SECOND);
        rook.restart();
        assert_eq!(offer(rook), Ok(None));
    };
    let other: Script = &|rook| {
        castle(rook, "bishop");
    };
    let machines = [(machine(Some(&blank)), script), (machine(None), other)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn while_the_vault_is_locked_a_machine_is_silent_and_knows_no_keys() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        assert_eq!(offer(rook), offered(OLD));
        rook.meet();
        rook.meet();
        // The line was still open, and it calls again too.
        assert_eq!(offer(rook), Err(Trouble::NoAnswer));
        rook.meet();
        rook.meet();
        assert_eq!(offer(rook), offered(OLD));
        assert!(!rook.logged("forgot"));
    };
    let locks: Script = &|rook| {
        rook.meet();
        rook.vault().lock().unwrap();
        rook.pause_for(2 * TICKS_PER_SECOND);
        assert!(rook.logged("forgot everything"));
        assert!(!rook.logged("out of reach"), "nothing is wrong");
        let sent = frames(rook, 1);
        rook.meet();
        rook.meet();
        assert_eq!(rook.shell().ally(0), Err(Trouble::Book));
        assert_eq!(rook.shell().castle(named("bishop2")), Err(Trouble::Book));
        assert_eq!(frames(rook, 1), sent);
        rook.vault().unlock(PASSWORD).unwrap();
        // At once, and not only after a while.
        assert!(rook.shell().ally(0).unwrap().is_some());
        rook.meet();
    };
    let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), locks)];
    run(GOOD, 1, vec![], &machines);
}

/// How many frames this machine has sent.
fn frames(rook: &Rook, by: usize) -> usize {
    rook.recorded()
        .iter()
        .filter(|(from, _)| *from == by)
        .count()
}

/// How many frames of calls this machine has sent.
fn calls(rook: &Rook, by: usize) -> usize {
    let recorded = rook.recorded();
    let calls = recorded.iter().filter(|(from, frame)| {
        let datagram = wire::unwrap(&Address::of([0; 6]), frame);
        *from == by && matches!(datagram, Some((_, Datagram::Call(_))))
    });
    calls.count()
}

#[test]
fn a_line_stays_open_for_a_while() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        for (silence, redials) in [(0, 1), (2500, 0), (2500, 0), (3500, 1)] {
            rook.pause_for(silence);
            let (before, asked) = (calls(rook, 0), rook.card.now());
            assert_eq!(offer(rook), offered(OLD));
            assert_eq!(calls(rook, 0) - before, redials);
            // It knows when to call again, and doesn't find out the hard way.
            assert!(rook.card.now() - asked < 20);
        }
    };
    let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), IDLE)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn a_bad_network_does_not_end_a_call() {
    let bad = Wire { loses: 10, ..BAD };
    let disks = allies();
    std::thread::scope(|scope| {
        for seed in 0..8 {
            let [one, other] = disks.each_ref().map(Disk::copy);
            scope.spawn(move || {
                let asks: Script = &|rook| {
                    let offer = offer(rook).unwrap().unwrap();
                    let (before, asked) = (calls(rook, 0), rook.card.now());
                    for _ in 0..10 {
                        fetch(rook, offer);
                    }
                    assert_eq!(calls(rook, 0), before, "it had to call again");
                    let took = rook.card.now() - asked;
                    assert!(took < 1200, "{took} ticks for 200 KB");
                };
                let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), IDLE)];
                run(bad, seed, vec![], &machines);
            });
        }
    });
}

#[test]
fn every_call_replaces_the_keys() {
    let disks = allies();
    let book = |disk: &Disk| Book::read(&disk.file(Area::Keys, "allies").unwrap()).unwrap();
    let keys = || {
        let [one, other] = disks.each_ref().map(|disk| book(disk).allies[0].unwrap());
        // Neither holds on to an old one.
        assert!(one.next.is_none() && other.next.is_none());
        assert!(one.ours == other.theirs && one.theirs == other.ours);
        (one.ours, one.theirs)
    };
    let before = keys();
    let asks: Script = &|rook| assert_eq!(offer(rook), offered(OLD));
    let machines = [
        (machine(Some(&disks[0])), asks),
        (machine(Some(&disks[1])), IDLE),
    ];
    run(GOOD, 1, vec![], &machines);
    let after = keys();
    assert!(after.0 != before.0, "the one who called has a new key");
    assert!(after.1 == before.1, "the other one made no call");
}

#[test]
fn an_old_packet_from_somewhere_else_does_not_move_an_ally() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        assert_eq!(offer(rook), offered(OLD));
        rook.meet();
        rook.meet();
        let asked = rook.card.now();
        assert_eq!(offer(rook), offered(OLD));
        assert!(rook.card.now() - asked < 20, "it had to ask again");
    };
    let meddles: Script = &|rook| {
        rook.meet();
        for (by, frame) in rook.recorded() {
            // The two of them, as if they were here now.
            let from = Address::of([0x52, 0x54, 0, 0x12, 0x34, by as u8]);
            let to = Address::of([0x52, 0x54, 0, 0x12, 0x34, 1 - by as u8]);
            if let Some((_, datagram @ Datagram::Packet(_))) = wire::unwrap(&to, &frame) {
                assert!(from != rook.address());
                rook.card
                    .clone()
                    .send(&framed(&rook.address(), &to, &datagram));
            }
        }
        rook.pause_for(5);
        rook.meet();
    };
    let machines = [
        (machine(Some(&one)), asks),
        (machine(Some(&other)), IDLE),
        (machine(None), meddles),
    ];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn packets_that_somebody_held_back_do_not_keep_a_line_open() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        for _ in 0..10 {
            assert_eq!(offer(rook), offered(OLD));
        }
        rook.meet();
        let before = calls(rook, 0);
        rook.pause_for(3500);
        assert_eq!(offer(rook), offered(OLD));
        assert!(calls(rook, 0) > before, "the line was still open");
    };
    // It has even those packets that got lost.
    let holds_them_back: Script = &|rook| {
        rook.meet();
        rook.pause_for(2000);
        for (_, frame) in rook.recorded() {
            rook.card.clone().send(&frame);
        }
        rook.pause_for(100);
    };
    let machines = [
        (machine(Some(&one)), asks),
        (machine(Some(&other)), IDLE),
        (machine(None), holds_them_back),
    ];
    run(BAD, 1, vec![], &machines);
}

#[test]
fn an_ally_that_was_restarted_is_called_again() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        for _ in 0..3 {
            assert_eq!(offer(rook), offered(OLD));
            rook.meet();
            // The other one restarts, and knows nothing of this call.
            rook.meet();
        }
    };
    let restarts: Script = &|rook| {
        for _ in 0..3 {
            rook.meet();
            rook.restart();
            rook.meet();
        }
    };
    let machines = [
        (machine(Some(&one)), asks),
        (machine(Some(&other)), restarts),
    ];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn an_ally_that_moves_is_followed() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        assert_eq!(offer(rook), offered(OLD));
        // From one network to another, say.
        rook.messenger.borrow_mut().me = Address::of([0x52, 0x54, 0, 0, 0, 9]);
        let before = calls(rook, 0);
        assert_eq!(offer(rook), offered(OLD));
        assert_eq!(calls(rook, 0), before, "it had to call again");
    };
    let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), IDLE)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn an_ally_that_is_off_does_not_answer() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        let start = rook.card.now();
        assert_eq!(offer(rook), Err(Trouble::NoAnswer));
        assert!(
            rook.card.now() - start < 500,
            "it takes a while, but not long"
        );
        assert_eq!(
            rook.raphael().offer(1, named("shell")),
            Err(Trouble::NoAlly)
        );
    };
    run(GOOD, 1, vec![], &[(machine(Some(&one)), asks)]);

    // It goes off in the middle.
    let asks: Script = &|rook| {
        let offer = offer(rook).unwrap().unwrap();
        rook.meet();
        let start = rook.card.now();
        let (shell, mut room) = (named("shell"), [0; PART]);
        let got = rook.raphael().part(0, shell, offer.release, 0, &mut room);
        assert_eq!(got, Err(Trouble::NoAnswer));
        assert!(rook.card.now() - start < 1000);
    };
    let goes_off: Script = &|rook| {
        rook.meet();
        rook.switch_off();
    };
    let machines = [
        (machine(Some(&one)), asks),
        (machine(Some(&other)), goes_off),
    ];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn many_allies_can_ask_one_machine() {
    // More than it has lines for.
    const GUESTS: usize = 6;
    let hub: Script = &|rook| {
        for guest in 0..GUESTS {
            castle(rook, &format!("guest{guest}"));
            rook.meet();
        }
    };
    let guests: Vec<_> = (0..GUESTS)
        .map(|turn| {
            move |rook: &Rook| {
                for guest in 0..GUESTS {
                    if guest == turn {
                        castle(rook, "hub");
                    } else {
                        rook.meet();
                    }
                    rook.meet();
                }
                for _ in 0..3 {
                    assert_eq!(offer(rook), offered(NEW));
                }
            }
        })
        .collect();
    let mut machines = vec![(machine(Some(&disk_with(NEW))), hub)];
    for guest in &guests {
        machines.push((machine(None), guest));
    }
    run(GOOD, 1, vec![], &machines);
}

// What the network, the disks and the power do must not come between two
// allies.

/// Whether two machines with these disks can still call each other. It looks
/// at copies, so nothing changes.
fn still_allies(disks: &[Disk; 2]) {
    let [one, other] = disks.each_ref().map(Disk::copy);
    let asks: Script = &|rook| {
        for _ in 0..2 {
            assert_eq!(offer(rook), offered(OLD));
            rook.meet();
            rook.restart();
        }
    };
    let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), asks)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn a_power_cut_at_any_moment_leaves_them_allies() {
    std::thread::scope(|scope| {
        for who in [0, 1] {
            for stops in [true, false] {
                scope.spawn(move || cut_the_power(who, stops));
            }
        }
    });
}

fn cut_the_power(who: usize, stops: bool) {
    for cut in 0.. {
        let disks = allies();
        disks[who].cut_after(cut);
        let asks: Script = &|rook| {
            for _ in 0..2 {
                let _ = offer(rook);
                rook.pause_for(20);
                rook.restart();
            }
        };
        let machines = disks.each_ref().map(|disk| {
            let mut machine = machine(Some(disk));
            machine.stops = stops;
            (machine, asks)
        });
        run(GOOD, cut as u64, vec![], &machines);
        let was_cut = disks[who].is_cut();
        disks[who].cut_after(usize::MAX);
        still_allies(&disks);
        if !was_cut {
            assert!(cut > 20, "every call is written down");
            break;
        }
    }
}

#[test]
fn whatever_happens_they_stay_allies() {
    std::thread::scope(|scope| {
        for seed in 0..12 {
            scope.spawn(move || a_hard_life(seed));
        }
    });
}

/// Power cuts on both sides, on a network that loses and repeats frames, and
/// where somebody sends old ones again, from any time before.
fn a_hard_life(seed: u64) {
    let disks = allies();
    let mut recorded = vec![];
    for round in 0..20 {
        let seed = seed * 1000 + round;
        let mut rng = Rng::new(seed);
        for disk in &disks {
            disk.cut_after(match rng.below(3) {
                0 => usize::MAX,
                _ => 1 + rng.below(80),
            });
        }
        let asks = |mut rng: Rng| {
            let pauses: Vec<u64> = (0..3).map(|_| rng.next() % 400).collect();
            move |rook: &Rook| {
                for &pause in &pauses {
                    let _ = offer(rook);
                    rook.pause_for(pause);
                    if pause % 2 == 0 {
                        rook.restart();
                    }
                }
            }
        };
        let (one, other) = (asks(Rng::new(seed + 7)), asks(Rng::new(seed + 8)));
        let machines: [(Machine, Script); 2] = [
            (machine(Some(&disks[0])), &one),
            (machine(Some(&disks[1])), &other),
        ];
        recorded = run(HOSTILE, seed, recorded, &machines);
        for disk in &disks {
            disk.cut_after(usize::MAX);
        }
        still_allies(&disks);
    }
}

#[test]
fn when_the_disk_fails_nobody_gets_an_answer_until_it_works_again() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        rook.meet();
        assert_eq!(offer(rook), Err(Trouble::NoAnswer));
        rook.meet();
        rook.pause_for(1000);
        assert_eq!(offer(rook), offered(OLD));
    };
    let fails: Script = &|rook| {
        assert!(rook.shell().ally(0).unwrap().is_some());
        rook.card.disk().cut_after(0);
        rook.meet();
        rook.meet();
        assert!(rook.logged("out of reach"));
        rook.card.disk().cut_after(usize::MAX);
    };
    let mut keeps_on = machine(Some(&other));
    keeps_on.stops = false;
    let machines = [(machine(Some(&one)), asks), (keeps_on, fails)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn a_book_that_makes_no_sense_is_left_alone() {
    for book in [&b""[..], b"ROOKALY1", b"ROOKALY2", &[7; 300]] {
        let disk = Disk::formatted();
        disk.plant(Area::Keys, "allies", book);
        let script: Script = &|rook| {
            let castled = rook.shell().castle(named("tower"));
            assert_eq!(castled, Err(Trouble::Book));
            assert_eq!(rook.shell().ally(0), Err(Trouble::Book));
        };
        run(GOOD, 1, vec![], &[(machine(Some(&disk)), script)]);
        assert_eq!(disk.file(Area::Keys, "allies").as_deref(), Some(book));
    }
}

// Strangers.

/// What a stranger might try: everything but a key.
fn strange_frames(rook: &Rook, rng: &mut Rng) -> Vec<Vec<u8>> {
    let (me, them) = (rook.address(), Address::of([0x52, 0x54, 0, 0x12, 0x34, 0]));
    let everyone = Address::EVERYONE;
    let mut frames = vec![];
    let mut add = |datagram: &Datagram| {
        frames.push(framed(&me, &them, datagram));
        frames.push(framed(&me, &everyone, datagram));
    };
    let strange = SavedKey(rng.bytes(32).try_into().unwrap());
    add(&Datagram::Call(&Caller::start(&strange, &[1; 32]).1));
    add(&Datagram::Call(&rng.bytes(48).try_into().unwrap()));
    add(&Datagram::Reply(&rng.bytes(48).try_into().unwrap()));
    for length in [0, 8, 24, 40, 1000] {
        add(&Datagram::Packet(&rng.bytes(length)));
    }
    let attempt = [0; 8];
    for which in [Which::Hello, Which::Answer, Which::Proof] {
        for (index, length) in (0..9)
            .map(|index| (index, 1024))
            .chain([(1, 608), (8, 739)])
        {
            add(&Datagram::Parcel(Parcel {
                which,
                attempt: &attempt,
                index,
                part: &rng.bytes(length),
            }));
        }
    }
    add(&Datagram::Receipt {
        attempt: &attempt,
        tag: &[0; 16],
    });

    // A question for its address, and a ping.
    let (mac, ip) = ([0x52, 0x54, 0, 0x12, 0x34, 0], [169, 254, 0x35, 0]);
    let mut frame = [0; MAX_FRAME];
    let ask = [
        &[0, 1, 8, 0, 6, 4, 0, 1][..],
        &[2; 6],
        &[169, 254, 1, 2],
        &[0; 6],
        &ip,
    ];
    let (arp, kind) = (ask.concat(), 0x0806);
    let length = net::build_eth(&net::BROADCAST, &[2; 6], kind, &arp, &mut frame).unwrap();
    frames.push(frame[..length].to_vec());
    let mut packet = [0; 100];
    let ping = [8, 0, 0xf7, 0xff, 0, 0, 0, 0];
    let length = net::build_ipv4(&[169, 254, 1, 2], &ip, 1, &ping, &mut packet).unwrap();
    let kind = net::ETHERTYPE_IPV4;
    let length = net::build_eth(&mac, &[2; 6], kind, &packet[..length], &mut frame).unwrap();
    frames.push(frame[..length].to_vec());
    frames
}

#[test]
fn strangers_hear_nothing() {
    let [one, other] = allies();
    // A call between the two that somebody recorded, with all that was said.
    let asks: Script = &|rook| assert_eq!(offer(rook), offered(OLD));
    let machines = [(machine(Some(&one)), IDLE), (machine(Some(&other)), asks)];
    let recorded = run(GOOD, 1, vec![], &machines);

    let recorded = &recorded;
    let stranger: Script = &|rook| {
        let mut rng = Rng::new(5);
        let frames = strange_frames(rook, &mut rng);
        for frame in frames.iter().chain(recorded.iter().map(|(_, frame)| frame)) {
            rook.card.clone().send(frame);
            rook.pause_for(3);
        }
        // And what is almost right.
        for _ in 0..2000 {
            let (_, frame) = &recorded[rng.below(recorded.len())];
            let mut frame = frame.clone();
            let at = rng.below(frame.len());
            frame[at] ^= 1 << rng.below(8);
            rook.card.clone().send(&frame);
            rook.pause();
        }
        assert_eq!(rook.sent(0), 0);
        rook.meet();
    };
    // It was there all along, as its ally finds out.
    let asks: Script = &|rook| {
        rook.meet();
        assert_eq!(offer(rook), offered(OLD));
    };
    let machines = [
        (machine(Some(&one)), IDLE),
        (machine(None), stranger),
        (machine(Some(&other)), asks),
    ];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn a_recording_of_all_they_ever_said_gets_no_answer() {
    let castles: Script = &|rook| {
        castle(rook, "friend");
        rook.meet();
        assert_eq!(offer(rook), offered(OLD));
        rook.meet();
        rook.meet();
    };
    let listens: Script = &|rook| {
        rook.meet();
        rook.meet();
        rook.meet();
        // For this long one of them may still ask the other whether the last
        // message arrived.
        rook.pause_for(1000);
        let before = [rook.sent(0), rook.sent(1)];
        for (_, frame) in rook.recorded() {
            rook.card.clone().send(&frame);
            rook.pause_for(3);
        }
        assert_eq!([rook.sent(0), rook.sent(1)], before);
        rook.meet();
    };
    // On a bad network the recording has what never arrived, too.
    for (wire, seed) in [(GOOD, 1), (BAD, 2), (BAD, 3), (BAD, 4)] {
        let disks = [disk_with(OLD), disk_with(OLD)];
        let machines = [
            (machine(Some(&disks[0])), castles),
            (machine(Some(&disks[1])), castles),
            (machine(None), listens),
        ];
        run(wire, seed, vec![], &machines);
    }
}

#[test]
fn a_flood_does_not_stop_a_machine() {
    let [one, other] = allies();
    let asks: Script = &|rook| {
        for _ in 0..20 {
            assert_eq!(offer(rook), offered(OLD));
            rook.restart();
        }
    };
    let floods: Script = &|rook| {
        let mut rng = Rng::new(3);
        let frames = strange_frames(rook, &mut rng);
        while !rook.everyone_else_is_done() {
            for _ in 0..20 {
                rook.card.flood(&frames[rng.below(frames.len())]);
            }
            rook.pause();
        }
    };
    let machines = [
        (machine(Some(&one)), asks),
        (machine(Some(&other)), IDLE),
        (machine(None), floods),
    ];
    run(GOOD, 1, vec![], &machines);
}

// Castling.

#[test]
fn if_the_people_say_no_nothing_is_kept() {
    let script: Script = &|rook| {
        castle_until_there_is_a_code(rook, "tower");
        rook.meet();
        rook.shell().cancel().unwrap();
        assert_eq!(rook.shell().castling(), Ok(Progress::Idle));
        assert_eq!(rook.shell().accept(), Err(Trouble::NoCode));
        assert_eq!(rook.shell().ally(0), Ok(None));
    };
    let disk = Disk::formatted();
    let machines = [(machine(Some(&disk)), script), (machine(None), script)];
    run(GOOD, 1, vec![], &machines);
    assert_eq!(disk.file(Area::Keys, "allies"), None);
}

#[test]
fn castling_alone_ends_after_a_while() {
    let script: Script = &|rook| {
        let start = rook.card.now();
        rook.shell().castle(named("tower")).unwrap();
        assert_eq!(rook.shell().accept(), Err(Trouble::NoCode));
        while rook.shell().castling() != Ok(Progress::Idle) {
            assert_eq!(rook.shell().castling(), Ok(Progress::Seeking));
            rook.pause();
        }
        assert!((12_000..12_010).contains(&(rook.card.now() - start)));
        let sent = rook.sent(0);
        rook.pause_for(1000);
        assert_eq!(rook.sent(0), sent, "it is silent again");
    };
    run(GOOD, 1, vec![], &[(machine(None), script)]);
}

#[test]
fn a_machine_that_goes_away_makes_room_for_another() {
    for seed in 0..6 {
        // It goes away as soon as it has found the other.
        let goes: Script = &|rook| {
            rook.shell().castle(named("x")).unwrap();
            while rook.shell().castling() == Ok(Progress::Seeking) {
                rook.pause();
            }
            rook.switch_off();
        };
        let stays: Script = &|rook| {
            rook.shell().castle(named("tower")).unwrap();
            while rook.shell().castling() == Ok(Progress::Seeking) {
                rook.pause();
            }
            rook.pause_for(10);
            if let Ok(Progress::Agreed(_)) = rook.shell().castling() {
                // It has a code, but there is none on the other screen.
                rook.shell().cancel().unwrap();
                rook.shell().castle(named("tower")).unwrap();
            }
            rook.meet();
            while !matches!(rook.shell().castling(), Ok(Progress::Agreed(_))) {
                assert_ne!(rook.shell().castling(), Ok(Progress::Idle));
                rook.pause();
            }
            rook.meet();
            rook.shell().accept().unwrap();
        };
        let comes: Script = &|rook| {
            rook.meet();
            castle(rook, "bishop");
        };
        let machines = [
            (machine(None), goes),
            (machine(None), stays),
            (machine(None), comes),
        ];
        run(GOOD, seed, vec![], &machines);
    }
}

#[test]
fn nobody_gets_more_than_a_few_guesses_at_the_code() {
    let sits_there: Script = &|rook| rook.shell().castle(named("tower")).unwrap();
    // This one calls out again and again, until it likes the code.
    let guesses: Script = &|rook| {
        let (me, mut card) = (rook.address(), rook.card.clone());
        let mut answers = 0;
        for guess in 0..TRIES + 4 {
            let guessing = drawbridge::Initiator::start(&[guess; 32], None);
            let attempt = [0, 0, 0, 0, 0, 0, 0, guess];
            for (index, part) in (0..).zip(guessing.msg1().chunks(1024)) {
                let parcel = Datagram::Parcel(Parcel {
                    which: Which::Hello,
                    attempt: &attempt,
                    index,
                    part,
                });
                card.send(&framed(&me, &Address::EVERYONE, &parcel));
            }
            let mut answered = false;
            // So long that the other one looks for somebody else.
            for _ in 0..1100 {
                let mut frame = [0; MAX_FRAME];
                while let Some(length) = card.receive(&mut frame) {
                    if let Some((_, Datagram::Parcel(parcel))) = wire::unwrap(&me, &frame[..length])
                        && parcel.which == Which::Answer
                        && *parcel.attempt == attempt
                    {
                        answered = true;
                    }
                }
                card.wait();
            }
            answers += u8::from(answered);
        }
        assert_eq!(answers, TRIES);
    };
    let machines = [(machine(None), sits_there), (machine(None), guesses)];
    run(GOOD, 1, vec![], &machines);
}

/// What is before the payload: the headers of Ethernet, IPv4 and UDP.
const HEADERS: usize = 14 + 20 + 8;

/// Put these bytes into a frame with the addresses of this one.
fn framed_bytes(frame: &[u8], bytes: &[u8]) -> Vec<u8> {
    let eth = net::parse_eth(frame).unwrap();
    let ip = net::parse_ipv4(eth.payload).unwrap();
    let (mut a, mut b) = ([0; MAX_FRAME], [0; MAX_FRAME]);
    let port = wire::PORT;
    let length = net::build_udp(&ip.src, &ip.dst, port, port, bytes, &mut a).unwrap();
    let udp = net::PROTO_UDP;
    let length = net::build_ipv4(&ip.src, &ip.dst, udp, &a[..length], &mut b).unwrap();
    let kind = net::ETHERTYPE_IPV4;
    let length = net::build_eth(&eth.dst, &eth.src, kind, &b[..length], &mut a).unwrap();
    a[..length].to_vec()
}

fn framed(from: &Address, to: &Address, datagram: &Datagram) -> Vec<u8> {
    let mut frame = [0; MAX_FRAME];
    let length = wire::wrap(from, to, datagram, &mut frame).unwrap();
    frame[..length].to_vec()
}

// The book of allies.

#[test]
fn every_ally_has_a_name_of_its_own() {
    let hub: Script = &|rook| {
        castle(rook, "tower");
        rook.meet();
        assert_eq!(rook.shell().castle(named("tower")), Err(Trouble::NameTaken));
        // The same machine by another name is still only one ally.
        castle(rook, "knight");
        rook.meet();
        assert_eq!(rook.shell().ally(0), Ok(Some((0, named("knight")))));
        assert_eq!(rook.shell().ally(1), Ok(None));
        assert_eq!(offer(rook), offered(OLD));
        rook.meet();
        // Once it is forgotten, neither can call the other.
        assert_eq!(rook.shell().forget(named("tower")), Err(Trouble::NoAlly));
        assert_eq!(rook.shell().forget(named("knight")), Ok(()));
        assert_eq!(offer(rook), Err(Trouble::NoAlly));
        rook.meet();
        rook.meet();
        rook.restart();
        assert_eq!(rook.shell().ally(0), Ok(None));
    };
    let other: Script = &|rook| {
        castle(rook, "one");
        rook.meet();
        castle(rook, "two");
        rook.meet();
        assert_eq!(offer(rook), offered(OLD));
        rook.meet();
        rook.meet();
        // It still has the line, but nobody is on the other end.
        assert_eq!(offer(rook), Err(Trouble::NoAnswer));
    };
    let disks = [disk_with(OLD), disk_with(OLD)];
    let machines = [
        (machine(Some(&disks[0])), hub),
        (machine(Some(&disks[1])), other),
    ];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn there_is_an_end_to_how_many_allies_there_can_be() {
    let hub: Script = &|rook| {
        for guest in 0..MAX_ALLIES {
            castle(rook, &format!("guest{guest}"));
            rook.meet();
        }
        let listed = |rook: &Rook| {
            let mut from = 0;
            for guest in 0..MAX_ALLIES {
                let (place, name) = rook.shell().ally(from).unwrap().unwrap();
                assert_eq!(name, named(&format!("guest{guest}")));
                from = place + 1;
            }
            assert_eq!(rook.shell().ally(from), Ok(None));
        };
        listed(rook);
        rook.restart();
        listed(rook);
        assert_eq!(rook.shell().castle(named("more")), Err(Trouble::Full));
        rook.shell().forget(named("guest3")).unwrap();
        assert_eq!(rook.shell().castle(named("more")), Ok(()));
    };
    // The same machine each time, with nothing left from the last.
    let guest: Script = &|rook| {
        for _ in 0..MAX_ALLIES {
            castle(rook, "hub");
            rook.meet();
            rook.restart();
        }
    };
    let machines = [
        (machine(Some(&Disk::formatted())), hub),
        (machine(None), guest),
    ];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn each_program_may_ask_only_what_is_its_business() {
    let [one, _] = allies();
    let script: Script = &|rook| {
        let name = named("tower");
        for (who, castles, lists, asks) in [
            (badge::SHELL, true, true, false),
            (badge::RAPHAEL, false, true, true),
            (badge::CHANCELLOR, false, true, true),
            (badge::CHECK, false, false, false),
            (badge::GABRIEL, false, false, false),
            (0, false, false, false),
        ] {
            let gabriel = rook.program(who);
            let may = |result: Result<(), Trouble>| result != Err(Trouble::NotAllowed);
            assert!(may(gabriel.card()));
            assert_eq!(may(gabriel.ally(0).map(drop)), lists);
            assert_eq!(may(gabriel.offer(9, name).map(drop)), asks);
            assert_eq!(may(gabriel.table(9).map(drop)), asks);
            assert_eq!(may(gabriel.castle(name)), castles);
            assert_eq!(may(gabriel.castling().map(drop)), castles);
            assert_eq!(may(gabriel.accept().map(drop)), castles);
            assert_eq!(may(gabriel.cancel()), castles);
            assert_eq!(may(gabriel.forget(named("nobody"))), castles);
        }
    };
    run(GOOD, 1, vec![], &[(machine(Some(&one)), script)]);
}

// What allies have for each other.

#[test]
fn the_newest_release_that_fits_is_offered() {
    let [one, other] = allies();
    other.plant(Area::Table, "shell", &shell_package(NEW));
    let (shell, newer) = (named("shell"), Release(12_000));
    let asks: Script = &|rook| {
        // The one that it sealed itself.
        assert_eq!(offer(rook), offered(NEW));
        rook.meet();
        rook.meet();
        // By now it got a newer one from somebody else.
        let found = offer(rook).unwrap().unwrap();
        assert_eq!(found.release, newer);
        assert!(fetch(rook, found) == package("shell", INTERFACE, newer, 50_000));
        // The same one may be written again, and is found again.
        let (mut part, half) = ([0; PART], PART as u64);
        let raphael = rook.raphael();
        rook.meet();
        rook.meet();
        assert_eq!(raphael.part(0, shell, newer, half, &mut part), Ok(0));
        assert_eq!(raphael.part(0, shell, newer, half, &mut part), Ok(PART));
        // The older one is still there, if somebody insists.
        let old = offered(NEW).unwrap().unwrap();
        assert!(fetch(rook, old) == shell_package(NEW));
        // Of a package that is replaced halfway, there is no more.
        assert_eq!(raphael.part(0, shell, newer, half, &mut part), Ok(PART));
        rook.meet();
        rook.meet();
        assert_eq!(raphael.part(0, shell, newer, half, &mut part), Ok(0));
        // This one is for another Keep, so what there is for ours is offered.
        assert_eq!(offer(rook), offered(NEW));
        for nothing in ["gabriel", "a-name-that-is-much-too-long"] {
            assert_eq!(raphael.offer(0, named(nothing)), Ok(None));
        }
        assert_eq!(raphael.part(0, shell, OLD, 0, &mut part), Ok(0));
        let end = offered(NEW).unwrap().unwrap().length;
        assert_eq!(raphael.part(0, shell, NEW, end, &mut part), Ok(0));
        assert_eq!(raphael.part(0, shell, NEW, end - 10, &mut part), Ok(10));
    };
    let has: Script = &|rook| {
        rook.meet();
        let plant = |bytes: &[u8]| {
            rook.card.disk().plant(Area::Releases, "shell", bytes);
            rook.restart();
        };
        let newest = package("shell", INTERFACE, newer, 50_000);
        plant(&newest);
        rook.meet();
        rook.meet();
        let vault = rook.messenger.borrow().files.0.instead(badge::RAPHAEL);
        vault
            .save(Area::Releases, &named("shell"), &newest)
            .unwrap();
        rook.meet();
        rook.meet();
        plant(&package("shell", INTERFACE + 1, Release(13_000), 50_000));
        rook.meet();
    };
    let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), has)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn what_is_no_package_is_not_offered() {
    let good = shell_package(NEW);
    for nothing in [
        vec![],
        vec![0; 20],
        vec![0xff; 5000],
        package("check", INTERFACE, NEW, 9),
        // Cut short, or too long.
        good[..30].to_vec(),
        good[..good.len() - 1].to_vec(),
        [&good[..], &[0]].concat(),
    ] {
        let [one, other] = allies();
        for area in [Area::Releases, Area::Table] {
            other.plant(area, "shell", &nothing);
        }
        let asks: Script = &|rook| assert_eq!(offer(rook), Ok(None));
        let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), IDLE)];
        run(GOOD, 1, vec![], &machines);
    }
}

/// A seat. Nobody signs anything here, so it needs no secret.
fn seat(number: u8) -> Seat {
    Seat {
        ed_public: [number; 32],
        slhdsa_public: [number + 100; 32],
    }
}

#[test]
fn allies_tell_each_other_their_round_table() {
    let [one, other] = allies();
    let (seat, table) = (seat(1), RoundTable::of_two(seat(1), seat(2)).unwrap());
    let theirs = |rook: &Rook| rook.chancellor().table(0).unwrap();
    let asks: Script = &|rook| {
        assert!(theirs(rook).is_none());
        rook.meet();
        rook.meet();
        assert!(theirs(rook).is_none(), "the seat is for somebody else");
        rook.meet();
        rook.meet();
        assert!(theirs(rook) == Some(Reply::Seat(seat)));
        rook.meet();
        rook.meet();
        assert!(theirs(rook) == Some(Reply::Table(table.clone())));
        rook.meet();
        rook.meet();
        assert!(theirs(rook) == Some(Reply::Seat(seat)));
    };
    let has: Script = &|rook| {
        let vault = rook.messenger.borrow().files.0.instead(badge::CHANCELLOR);
        let invite = |with| {
            let with = named(with);
            Invitation::save(&vault, Some(&Invitation { seat, with })).unwrap();
        };
        rook.meet();
        // Its name for the other one is "bishop".
        invite("tower");
        rook.meet();
        rook.meet();
        invite("bishop");
        rook.meet();
        rook.meet();
        table::save(&vault, Some(&table)).unwrap();
        rook.meet();
        rook.meet();
        table::save(&vault, None).unwrap();
        rook.meet();
    };
    let machines = [(machine(Some(&one)), asks), (machine(Some(&other)), has)];
    run(GOOD, 1, vec![], &machines);
}

#[test]
fn the_table_in_the_vault_is_what_was_written_or_an_error() {
    let disk = Disk::formatted();
    let chancellor = Asking::on(Some(&disk), badge::CHANCELLOR);
    let raphael = chancellor.0.instead(badge::RAPHAEL);
    let seats: Vec<Seat> = (1..=8).map(seat).collect();
    assert!(table::load(&raphael) == Ok(None));
    assert_eq!(table::save(&chancellor, None), Ok(()), "there was none");
    for table in [
        RoundTable::of_two(seats[0], seats[1]).unwrap(),
        RoundTable::new(u64::MAX, 7, &seats).unwrap(),
    ] {
        assert_eq!(table::save(&raphael, Some(&table)), Err(Error::NotAllowed));
        table::save(&chancellor, Some(&table)).unwrap();
        assert!(table::load(&raphael) == Ok(Some(table)));
    }
    table::save(&chancellor, None).unwrap();
    assert!(table::load(&raphael) == Ok(None));

    let invitation = Invitation {
        seat: seats[3],
        with: named("a-name-that-has-32-letters-in-it"),
    };
    assert!(Invitation::load(&chancellor) == Ok(None));
    Invitation::save(&chancellor, Some(&invitation)).unwrap();
    assert!(Invitation::load(&chancellor) == Ok(Some(invitation)));
    Invitation::save(&chancellor, None).unwrap();
    assert!(Invitation::load(&chancellor) == Ok(None));

    for nonsense in [&b""[..], b"ROOKTBL1", b"ROOKSEAT", &[7; 104], &[7; 5000]] {
        for file in ["table", "seat"] {
            disk.plant(Area::Table, file, nonsense);
        }
        let raphael = Asking::on(Some(&disk), badge::RAPHAEL);
        assert!(table::load(&raphael) == Err(Error::Damaged));
        assert!(Invitation::load(&raphael) == Err(Error::Damaged));
    }
}

#[test]
fn a_message_is_made_of_all_its_parts_and_no_others() {
    let mut pieces = Pieces::<2500>::none();
    let mut add = |attempt: u8, index, part: &[u8]| {
        let parcel = Parcel {
            which: Which::Hello,
            attempt: &[attempt; 8],
            index,
            part,
        };
        pieces.add(&parcel).map(|whole| whole.to_vec())
    };
    let whole = [vec![1; 1024], vec![2; 1024], vec![3; 452]].concat();
    for _ in 0..2 {
        assert_eq!(add(1, 2, &[3; 452]), None);
        assert_eq!(add(1, 0, &[1; 1024]), None);
        assert_eq!(add(1, 0, &[1; 1024]), None, "the same part again");
        assert_eq!(add(1, 1, &[2; 1024]), Some(whole.clone()));
    }
    // One of another attempt, and what is no part of anything.
    add(1, 0, &[1; 1024]);
    add(1, 1, &[2; 1024]);
    assert_eq!(add(2, 2, &[3; 452]), None);
    assert_eq!(add(1, 2, &[3; 452]), None);
    for (index, length) in [(0, 1023), (1, 0), (2, 1024), (3, 0), (200, 1024)] {
        assert_eq!(add(1, index, &vec![9; length]), None);
    }
}

#[test]
fn an_answer_is_as_long_as_it_says() {
    let mut room = [0; 6];
    let mut add = |messages: &[&[u8]]| {
        let mut answer = Answer::new(&mut room);
        let ends: Vec<_> = messages.iter().map(|m| answer.add(m)).collect();
        (ends, answer.used)
    };
    assert_eq!(add(&[&[0, 0]]), (vec![Some(true)], 0));
    assert_eq!(add(&[&[3, 0, 7, 8, 9]]), (vec![Some(true)], 3));
    assert_eq!(
        add(&[&[3, 0, 7], &[8, 9]]),
        (vec![Some(false), Some(true)], 3)
    );
    assert_eq!(add(&[&[6, 0], &[1; 6]]), (vec![Some(false), Some(true)], 6));
    // More than it said, more than there is room for, and not even a length.
    assert_eq!(
        add(&[&[3, 0, 7], &[8, 9, 10]]),
        (vec![Some(false), None], 1)
    );
    assert_eq!(add(&[&[7, 0], &[1; 7]]), (vec![Some(false), None], 0));
    assert_eq!(add(&[&[3]]), (vec![None], 0));
}

#[test]
fn a_frame_is_for_whoever_it_says() {
    let machine = |number| Address::of([0x52, 0x54, 0, 0x12, 0x34, number]);
    let (one, other, third) = (machine(1), machine(2), machine(3));
    let packet = Datagram::Packet(b"a packet");
    let read = |me: &Address, frame: &[u8]| match wire::unwrap(me, frame)? {
        (from, Datagram::Packet(packet)) => Some((from, packet.to_vec())),
        _ => None,
    };
    let sent = Some((one, b"a packet".to_vec()));
    let to_other = framed(&one, &other, &packet);
    assert_eq!(read(&other, &to_other), sent);
    assert_eq!(read(&third, &to_other), None);
    let to_all = framed(&one, &Address::EVERYONE, &packet);
    assert_eq!(read(&other, &to_all), sent);
    assert_eq!(read(&third, &to_all), sent);
    assert_eq!(read(&one, &to_all), None, "its own");

    // The same, field by field, and then with one of them wrong.
    let mac = |number| [0x52, 0x54, 0, 0x12, 0x34, number];
    let ip = |number| [169, 254, 0x35, number];
    let make = |dst, src, kind, to, protocol, port| {
        let (mut a, mut b) = ([0; MAX_FRAME], [0; MAX_FRAME]);
        let payload = b"\x13a packet";
        let length = net::build_udp(&ip(1), &to, wire::PORT, port, payload, &mut a).unwrap();
        let length = net::build_ipv4(&ip(1), &to, protocol, &a[..length], &mut b).unwrap();
        let length = net::build_eth(&dst, &src, kind, &b[..length], &mut a).unwrap();
        a[..length].to_vec()
    };
    let (ours, udp, port) = (net::ETHERTYPE_IPV4, net::PROTO_UDP, wire::PORT);
    let good = make(mac(2), mac(1), ours, ip(2), udp, port);
    assert_eq!(good, to_other);
    let group = [0x01, 0, 0x5e, 0, 0, 1];
    for (what, frame) in [
        ("a group", make(group, mac(1), ours, ip(2), udp, port)),
        ("a third", make(mac(3), mac(1), ours, ip(2), udp, port)),
        ("from a group", make(mac(2), group, ours, ip(2), udp, port)),
        ("from itself", make(mac(2), mac(2), ours, ip(2), udp, port)),
        ("IPv6", make(mac(2), mac(1), 0x86dd, ip(2), udp, port)),
        (
            "another address",
            make(mac(2), mac(1), ours, ip(3), udp, port),
        ),
        ("TCP", make(mac(2), mac(1), ours, ip(2), 6, port)),
        (
            "another port",
            make(mac(2), mac(1), ours, ip(2), udp, port + 1),
        ),
    ] {
        assert_eq!(read(&other, &frame), None, "{what}");
    }
}

// Whatever comes in must not stop him.

#[test]
fn nonsense_from_the_network_does_no_harm() {
    std::thread::scope(|scope| {
        for seed in 0..4 {
            scope.spawn(move || {
                let disks = [Disk::formatted(), Disk::formatted()];
                // What these two say comes again with a change, while they
                // castle and while they talk.
                let meddles: Script = &|rook| {
                    let mut rng = Rng::new(seed);
                    while !rook.everyone_else_is_done() {
                        for _ in 0..8 {
                            if let Some(frame) = rook.any_frame(&mut rng) {
                                let mut said = frame[HEADERS..].to_vec();
                                for _ in 0..rng.below(4) {
                                    let at = rng.below(said.len());
                                    said[at] = rng.next() as u8;
                                }
                                if rng.chance(30) {
                                    said.resize(rng.below(1400), 0x55);
                                }
                                rook.card.flood(&framed_bytes(&frame, &said));
                            }
                        }
                        rook.pause();
                    }
                };
                let people = |rook: &Rook, name| {
                    while rook.shell().ally(0) == Ok(None) {
                        rook.shell().castle(named(name)).unwrap();
                        while !matches!(
                            rook.shell().castling(),
                            Ok(Progress::Agreed(_) | Progress::Idle)
                        ) {
                            rook.pause();
                        }
                        rook.pause_for(200);
                        let _ = rook.shell().accept();
                    }
                    for _ in 0..5 {
                        let _ = offer(rook);
                    }
                };
                let one: Script = &|rook| people(rook, "tower");
                let other: Script = &|rook| people(rook, "bishop");
                let machines = [
                    (machine(Some(&disks[0])), one),
                    (machine(Some(&disks[1])), other),
                    (machine(None), meddles),
                ];
                run(GOOD, seed, vec![], &machines);
            });
        }
    });
}

#[test]
fn nonsense_from_other_programs_does_no_harm() {
    let [one, _] = allies();
    let script: Script = &|rook| {
        let mut rng = Rng::new(3);
        for _ in 0..20_000 {
            let length = rng.below(70);
            let mut question = rng.bytes(length);
            if let Some(kind) = question.first_mut() {
                *kind %= 9;
                // Nobody is there to answer, so that only takes time.
                if *kind == 7 {
                    continue;
                }
            }
            for who in 0..5 {
                let mut room = [0; 100];
                let length = rook.program(who).0.ask(&question, &mut room).unwrap();
                assert!(length > 0);
                let sense = Question::read(&question).is_some_and(|q| q.is_for(who));
                assert!(sense || room[0] != 0);
            }
        }
    };
    run(GOOD, 1, vec![], &[(machine(Some(&one)), script)]);
}

#[test]
fn nonsense_from_an_ally_is_no_question() {
    let mut rng = Rng::new(4);
    for _ in 0..200_000 {
        let length = rng.below(60);
        let mut question = rng.bytes(length);
        for (byte, right) in question.iter_mut().zip([1, 1 + rng.below(4) as u8]) {
            *byte = right;
        }
        if let Some(read) = trade::Question::read(&question) {
            let mut again = [0; trade::MAX_QUESTION];
            let length = read.write(&mut again).unwrap();
            assert_eq!(again[..length], question);
        }
        let _ = Offer::read(&question);
        // That takes one of two magic words.
        assert!(Reply::read(&question).is_none());
    }
}
