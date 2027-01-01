use crate::{Allies, Barred, Event, Healer, Keep, Outcome, Program, Refusal, TRIAL, ledger};
use abi::{HASH_LEN, INTERFACE, RELEASE, Release, arg, badge, status};
use seal::package::{MAX_SEAL, write_seal};
use seal::{Approval, Kind, Manifest, RoundTable, SeatKeys, image_hash};
use std::cell::RefCell;
use std::fmt::Arguments;
use std::rc::Rc;
use std::sync::OnceLock;
use tidings::trade::Offer;
use tidings::{Trouble, table};
use vault::client::Client;
use vault::testing::{Asking, Disk, PASSWORD};
use vault::{Area, Name};

const SHELL: Program = Program {
    name: "shell",
    writ: 7,
};
const NEWER: Release = Release(RELEASE.0 + 1);
const NEWEST: Release = Release(RELEASE.0 + 2);
const OLDER: Release = Release(RELEASE.0 - 1);

fn counter(disk: &Disk) -> Option<Release> {
    ledger::read(&disk.file(Area::Ledger, "shell")?)
}

/// How a pretend program behaves, which is what its image says:
/// "release 9001 after 5", "silent" or "crash". The loader takes nothing else.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Acts {
    ChecksIn { release: u64, after: u64 },
    Silent,
    Crashes,
}

fn acts(image: &[u8]) -> Option<Acts> {
    let text = std::str::from_utf8(image).ok()?;
    let words: Vec<_> = text.split(' ').collect();
    match words[..] {
        ["release", release, "after", after] => Some(Acts::ChecksIn {
            release: release.parse().ok()?,
            after: after.parse().ok()?,
        }),
        ["silent"] => Some(Acts::Silent),
        ["crash"] => Some(Acts::Crashes),
        _ => None,
    }
}

/// An image that works, and checks in as `release`.
fn working(release: Release) -> Vec<u8> {
    format!("release {} after 5", release.0).into_bytes()
}

/// A pretend Keep, looking after one program.
#[derive(Clone)]
struct Machine {
    now: u64,
    /// The image on the side it runs on, and on the other.
    side: Vec<u8>,
    other: Vec<u8>,
    /// What runs, and since when.
    running: Option<(Acts, u64)>,
    /// Every image that started, with its news.
    started: Vec<(Vec<u8>, u64)>,
    log: Vec<String>,
    /// When someone types the Vault's password, and through whom.
    opens: Option<(u64, Client<Asking>)>,
}

#[derive(Clone)]
struct Pretend(Rc<RefCell<Machine>>);

impl Pretend {
    fn new(built_in: &[u8]) -> Pretend {
        Pretend(Rc::new(RefCell::new(Machine {
            now: 100,
            side: built_in.to_vec(),
            other: Vec::new(),
            running: None,
            started: Vec::new(),
            log: Vec::new(),
            opens: None,
        })))
    }

    /// Another machine that is just like this one is now.
    fn copy(&self) -> Pretend {
        Pretend(Rc::new(RefCell::new(self.0.borrow().clone())))
    }
}

impl Keep for Pretend {
    fn watch(&self, writ: u64) -> u64 {
        assert_eq!(writ, SHELL.writ);
        let m = self.0.borrow();
        let Some((acts, since)) = m.running else {
            return status::encode(status::HELD, 0);
        };
        match acts {
            Acts::ChecksIn { release, after } if m.now >= since + after => {
                status::encode(status::ALIVE, release)
            }
            Acts::Crashes if m.now >= since + 3 => status::encode(status::FAULTED, 0),
            _ => status::encode(status::ALIVE, 0),
        }
    }

    fn start(&self, writ: u64) -> bool {
        assert_eq!(writ, SHELL.writ);
        let mut m = self.0.borrow_mut();
        assert!(m.running.is_none(), "started while it was running");
        let Some(acts) = acts(&m.side) else {
            return false;
        };
        m.running = Some((acts, m.now));
        let image = m.side.clone();
        m.started.push((image, 0));
        true
    }

    fn stage(&self, writ: u64, offset: u64, part: &[u8]) -> bool {
        assert_eq!(writ, SHELL.writ);
        assert!(part.len() as u64 <= abi::MAX_PART);
        let mut m = self.0.borrow_mut();
        if offset == 0 {
            m.other.clear();
        }
        if offset != m.other.len() as u64 {
            return false;
        }
        m.other.extend(part);
        m.other.len() as u64 <= abi::MAX_IMAGE
    }

    fn measure(&self, writ: u64) -> Option<[u8; HASH_LEN]> {
        assert_eq!(writ, SHELL.writ);
        Some(image_hash(&self.0.borrow().other))
    }

    fn swap(&self, writ: u64, news: u64) -> bool {
        assert_eq!(writ, SHELL.writ);
        let mut guard = self.0.borrow_mut();
        let m = &mut *guard;
        let Some(acts) = acts(&m.other) else {
            return false;
        };
        std::mem::swap(&mut m.side, &mut m.other);
        m.running = Some((acts, m.now));
        m.started.push((m.side.clone(), news));
        true
    }

    fn now(&self) -> u64 {
        self.0.borrow().now
    }

    fn wait(&self) {
        let mut m = self.0.borrow_mut();
        m.now += 1;
        let now = m.now;
        if let Some((_, porter)) = m.opens.take_if(|(when, _)| now >= *when) {
            porter.unlock(PASSWORD).unwrap();
        }
    }

    fn log(&self, line: Arguments) {
        self.0.borrow_mut().log.push(line.to_string());
    }
}

/// The seats of the Round Table.
fn seats() -> &'static [SeatKeys; 3] {
    static SEATS: OnceLock<[SeatKeys; 3]> = OnceLock::new();
    SEATS.get_or_init(|| [1, 2, 3].map(|n| SeatKeys::from_secret(&[n; 32])))
}

/// A machine with this disk goes by a Round Table where it takes this many of
/// the three.
fn seat_around(disk: &Disk, needed: u8) {
    let seats = seats().each_ref().map(SeatKeys::public);
    let table = RoundTable::new(1, needed, &seats).unwrap();
    let chancellor = Asking::on(Some(disk), badge::CHANCELLOR);
    table::save(&chancellor, Some(&table)).unwrap();
}

/// A disk with a Round Table where it takes two.
fn disk_with_table() -> Disk {
    let disk = Disk::formatted();
    seat_around(&disk, 2);
    disk
}

fn sealed_by(signing: &[usize], what: Kind, release: Release, image: &[u8]) -> Vec<u8> {
    let manifest = Manifest {
        kind: what,
        payload_hash: image_hash(image),
        version: release.0,
        table_version: 1,
        expiry: u64::MAX,
    };
    let seats = seats();
    let signatures: Vec<_> = signing
        .iter()
        .map(|&seat| (seat, seats[seat % 3].approve(&manifest)))
        .collect();
    let approvals: Vec<_> = signatures
        .iter()
        .map(|(seat, sig)| Approval { seat: *seat, sig })
        .collect();
    let mut package = vec![0; MAX_SEAL];
    let length = write_seal(&manifest, image.len() as u32, &approvals, &mut package).unwrap();
    package.truncate(length);
    package.extend(image);
    package
}

fn shell() -> Kind {
    Kind::image("shell", INTERFACE).unwrap()
}

/// A package as the Round Table makes them.
fn sealed(release: Release, image: &[u8]) -> Vec<u8> {
    sealed_by(&[0, 2], shell(), release, image)
}

/// What one boot came to.
struct Boot {
    raised: Result<(), Barred>,
    machine: Pretend,
    took: u64,
}

impl Boot {
    /// The image that runs in the end, if any does.
    fn runs(&self) -> Option<Vec<u8>> {
        let m = self.machine.0.borrow();
        m.running.map(|_| m.side.clone())
    }

    fn started(&self) -> Vec<(Vec<u8>, u64)> {
        self.machine.0.borrow().started.clone()
    }

    fn logged(&self, text: &str) -> bool {
        self.machine.0.borrow().log.iter().any(|l| l.contains(text))
    }
}

fn boot_with(disk: Option<&Disk>, built_in: &[u8]) -> Boot {
    boot_of(Pretend::new(built_in), disk)
}

fn boot_of(machine: Pretend, disk: Option<&Disk>) -> Boot {
    let raised = healer(disk, &machine).raise(SHELL);
    let took = machine.now() - 100;
    Boot {
        raised,
        machine,
        took,
    }
}

fn healer(disk: Option<&Disk>, machine: &Pretend) -> Healer<Asking, Pretend> {
    Healer {
        files: Asking::on(disk, badge::RAPHAEL),
        keep: machine.clone(),
    }
}

fn boot(disk: &Disk) -> Boot {
    boot_with(Some(disk), &working(RELEASE))
}

#[test]
fn without_a_newer_one_the_built_in_release_runs() {
    let disk = Disk::formatted();
    let first = boot(&disk);
    assert_eq!(first.raised, Ok(()));
    assert_eq!(first.started(), [(working(RELEASE), 0)]);
    assert_eq!(counter(&disk), Some(RELEASE));
    // Having worked before, it isn't on trial the next time.
    let before = disk.blocks().clone();
    let second = boot(&disk);
    assert_eq!(second.started(), [(working(RELEASE), 0)]);
    assert_eq!(second.took, 0);
    assert!(before == *disk.blocks(), "nothing to write down");
}

#[test]
fn a_newer_release_in_the_vault_runs_from_then_on() {
    let disk = Disk::formatted();
    disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
    let first = boot(&disk);
    assert_eq!(first.started(), [(working(NEWER), 0)]);
    assert_eq!(counter(&disk), Some(NEWER));
    let second = boot(&disk);
    assert_eq!(second.started(), [(working(NEWER), 0)]);
    assert_eq!(second.took, 0);
}

#[test]
fn while_the_vault_is_locked_nothing_starts() {
    let disk = Disk::formatted();
    disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
    let machine = Pretend::new(&working(RELEASE));
    let files = Asking::locked(Some(&disk), badge::RAPHAEL);
    machine.0.borrow_mut().opens = Some((9000, files.0.instead(badge::PORTER)));
    let healer = Healer {
        files,
        keep: machine.clone(),
    };
    assert_eq!(healer.raise(SHELL), Ok(()));
    // The one that came with the boot image was at hand all that time.
    let started = machine.0.borrow().started.clone();
    assert_eq!(started, [(working(NEWER), 0)]);
    assert!(machine.now() >= 9000);
    assert_eq!(counter(&disk), Some(NEWER));
}

#[test]
fn an_image_of_any_length_arrives_whole() {
    for length in [50, 7_000, 7_680, 20_000, 300_000, abi::MAX_IMAGE as usize] {
        // "after 0005" is as good as "after 5".
        let mut image = working(NEWER);
        let zeros = vec![b'0'; length - image.len()];
        let at = image.len() - 1;
        image.splice(at..at, zeros);
        let disk = Disk::formatted();
        disk.plant(Area::Releases, "shell", &sealed(NEWER, &image));
        assert!(boot(&disk).runs() == Some(image), "{length} bytes");
    }
}

#[test]
fn a_release_that_fails_its_trial_is_gone_and_the_old_one_is_back() {
    for (image, patience) in [
        (b"silent".to_vec(), TRIAL),
        (b"crash".to_vec(), 3),
        // It isn't the release it was sealed as.
        (working(NEWEST), 5),
        (b"won't load".to_vec(), 0),
    ] {
        let disk = Disk::formatted();
        disk.plant(Area::Releases, "shell", &sealed(NEWER, &image));
        let first = boot(&disk);
        assert_eq!(first.raised, Ok(()));
        assert_eq!(first.runs(), Some(working(RELEASE)));
        assert_eq!(counter(&disk), Some(RELEASE));
        assert!(first.took >= patience && first.took <= patience + 6);
        // If it ran at all, the one that came back knows why.
        let news = if patience == 0 { 0 } else { arg::BACK };
        assert_eq!(first.started().last(), Some(&(working(RELEASE), news)));
        // It isn't tried again.
        assert_eq!(disk.file(Area::Releases, "shell"), None);
        assert_eq!(boot(&disk).started().len(), 1);
    }
}

#[test]
fn a_boot_image_that_fails_makes_way_for_the_vault() {
    let disk = Disk::formatted();
    disk.plant(Area::Releases, "shell", &sealed(OLDER, &working(OLDER)));
    let boot = boot_with(Some(&disk), b"crash");
    assert_eq!(
        boot.started(),
        [(b"crash".to_vec(), 0), (working(OLDER), arg::BACK)]
    );
    assert_eq!(counter(&disk), Some(OLDER));
    assert!(disk.file(Area::Releases, "shell").is_some());
}

#[test]
fn a_newer_boot_image_takes_over_from_the_vault() {
    let disk = Disk::formatted();
    disk.plant(Area::Releases, "shell", &sealed(OLDER, &working(OLDER)));
    disk.plant(Area::Ledger, "shell", &ledger::entry(OLDER));
    let boot = boot(&disk);
    assert_eq!(boot.started(), [(working(RELEASE), 0)]);
    assert_eq!(counter(&disk), Some(RELEASE));
    // What is in the Vault may never run again.
    assert_eq!(disk.file(Area::Releases, "shell"), None);
}

#[test]
fn nothing_older_than_the_counter_starts() {
    let disk = Disk::formatted();
    disk.plant(Area::Ledger, "shell", &ledger::entry(NEWEST));
    let alone = boot(&disk);
    assert_eq!(alone.raised, Err(Barred { oldest: NEWEST }));
    assert_eq!(alone.started(), []);

    // Not from the Vault either.
    disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
    let sealed_but_old = boot(&disk);
    assert_eq!(sealed_but_old.raised, Err(Barred { oldest: NEWEST }));
    assert_eq!(sealed_but_old.started(), []);
    assert!(sealed_but_old.logged("REFUSED"));
    assert_eq!(counter(&disk), Some(NEWEST));

    disk.plant(Area::Releases, "shell", &sealed(NEWEST, &working(NEWEST)));
    assert_eq!(boot(&disk).started(), [(working(NEWEST), 0)]);
}

#[test]
fn with_nothing_to_go_back_to_a_release_stays() {
    let disk = Disk::formatted();
    disk.plant(Area::Ledger, "shell", &ledger::entry(NEWER));
    disk.plant(Area::Releases, "shell", &sealed(NEWEST, b"silent"));
    let boot = boot(&disk);
    assert_eq!(boot.raised, Ok(()));
    assert_eq!(boot.started(), [(b"silent".to_vec(), 0)]);
    assert_eq!(counter(&disk), Some(NEWER));
    assert!(disk.file(Area::Releases, "shell").is_some());
}

/// What no machine runs, whoever says that it is good.
fn no_good() -> Vec<(&'static str, Vec<u8>)> {
    let image = working(NEWER);
    let good = sealed(NEWER, &image);
    let other_program = Kind::image("gabriel", INTERFACE).unwrap();
    let other_interface = Kind::image("shell", INTERFACE + 1).unwrap();
    let mut other_image = good.clone();
    *other_image.last_mut().unwrap() ^= 1;
    let too_large = vec![b'x'; abi::MAX_IMAGE as usize + 1];
    vec![
        (
            "another program",
            sealed_by(&[0, 1], other_program, NEWER, &image),
        ),
        (
            "another interface",
            sealed_by(&[0, 1], other_interface, NEWER, &image),
        ),
        ("another image", other_image),
        ("cut short", good[..good.len() - 1].to_vec()),
        ("only a seal", good[..good.len() - image.len()].to_vec()),
        ("half a seal", good[..9_000].to_vec()),
        ("not even a header", good[..50].to_vec()),
        ("something after it", [&good[..], b"!"].concat()),
        ("too large", sealed(NEWER, &too_large)),
        ("empty", vec![]),
        ("something else", vec![0x5a; 100_000]),
    ]
}

#[test]
fn what_makes_no_sense_in_the_vault_does_not_run() {
    for (what, package) in no_good() {
        let disk = Disk::formatted();
        disk.plant(Area::Releases, "shell", &package);
        let boot = boot(&disk);
        assert!(boot.logged("REFUSED"), "{what}");
        assert_eq!(boot.started(), [(working(RELEASE), 0)], "{what}");
        assert_eq!(counter(&disk), Some(RELEASE), "{what}");
    }
}

#[test]
fn without_a_vault_the_built_in_release_runs_at_once() {
    let blank = Disk::blank();
    let foreign = Disk::blank();
    foreign.blocks()[0][0] = 0xfa;
    for disk in [None, Some(&blank), Some(&foreign)] {
        let before = disk.map(|d| d.blocks().clone());
        let boot = boot_with(disk, &working(RELEASE));
        assert_eq!(boot.started(), [(working(RELEASE), 0)]);
        assert_eq!(boot.took, 0);
        assert!(before == disk.map(|d| d.blocks().clone()));
    }
}

#[test]
fn a_ledger_that_makes_no_sense_bars_nothing() {
    for entry in [
        &b""[..],
        b"ROOKLDG1",
        b"ROOKLDG2\0\0\0\0\0\0\0\0",
        &[0xff; 17],
    ] {
        let disk = Disk::formatted();
        disk.plant(Area::Ledger, "shell", entry);
        disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
        let boot = boot(&disk);
        assert!(boot.logged("makes no sense"));
        assert_eq!(boot.started(), [(working(NEWER), 0)]);
        assert_eq!(counter(&disk), Some(NEWER));
    }
}

#[test]
fn raphael_leaves_be_what_is_up_when_he_comes_back() {
    let disk = Disk::formatted();
    let first = boot(&disk);
    disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
    assert_eq!(healer(Some(&disk), &first.machine).raise(SHELL), Ok(()));
    assert_eq!(first.started().len(), 1);
}

/// Cut the power after every write there is, then start again. Whatever
/// happened, the machine runs the newest release that works, and the counter
/// never goes back.
#[test]
fn a_power_cut_at_any_moment_leaves_a_machine_that_starts() {
    std::thread::scope(|scope| {
        for (stored, image, best) in [
            (NEWER, working(NEWER), NEWER),
            (NEWER, b"silent".to_vec(), RELEASE),
            (OLDER, working(OLDER), RELEASE),
        ] {
            let package = sealed_by(&[0], shell(), stored, &image);
            for counter in [None, Some(OLDER), Some(RELEASE)] {
                let package = package.clone();
                scope.spawn(move || cut_the_power(&package, counter, best));
            }
        }
    });
}

fn cut_the_power(package: &[u8], known: Option<Release>, best: Release) {
    let origin = Disk::formatted();
    origin.plant(Area::Releases, "shell", package);
    if let Some(counter) = known {
        origin.plant(Area::Ledger, "shell", &ledger::entry(counter));
    }
    for cut in 0.. {
        let disk = origin.copy();
        disk.cut_after(cut);
        let _ = boot(&disk);
        let was_cut = disk.is_cut();
        disk.cut_after(usize::MAX);
        let between = counter(&disk);
        assert!(between >= known, "the counter went back");

        let after = boot(&disk);
        assert_eq!(after.raised, Ok(()));
        assert_eq!(after.runs(), Some(working(best)));
        assert_eq!(counter(&disk), Some(best));
        assert!(Some(best) >= between, "it runs one that is too old");
        if !was_cut {
            assert!(cut > 0);
            break;
        }
    }
}

/// Something an ally may do with a part of a package: the ally's clock, the
/// offset, and the room. None is no answer.
type Sends = Box<dyn Fn(&Pretend, u64, &mut [u8]) -> Option<usize>>;

/// An ally, as Gabriel sees it.
struct Friend {
    name: &'static str,
    /// What it says it has. None is no answer.
    offer: Option<Option<Offer>>,
    sends: Sends,
}

/// The allies of a pretend machine, whose clock they share.
struct Friends {
    machine: Pretend,
    friends: Vec<Option<Friend>>,
}

/// How long it takes until Gabriel gives up on an ally.
const DIAL: u64 = 300;

impl Friends {
    fn wait(&self, ticks: u64) {
        self.machine.0.borrow_mut().now += ticks;
    }

    fn friend(&self, place: u8) -> &Friend {
        self.friends[usize::from(place)].as_ref().unwrap()
    }
}

impl Allies for Friends {
    fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, Trouble> {
        let mut after = (0..).zip(&self.friends).skip(from.into());
        Ok(after.find_map(|(place, friend)| {
            let name = friend.as_ref()?.name.as_bytes();
            Some((place, Name::new(name).unwrap()))
        }))
    }

    fn offer(&self, place: u8, program: Name) -> Result<Option<Offer>, Trouble> {
        assert_eq!(program.as_str(), "shell");
        let offer = self.friend(place).offer;
        self.wait(if offer.is_some() { 1 } else { DIAL });
        offer.ok_or(Trouble::NoAnswer)
    }

    fn part(
        &self,
        place: u8,
        program: Name,
        release: Release,
        offset: u64,
        room: &mut [u8],
    ) -> Result<usize, Trouble> {
        let friend = self.friend(place);
        assert_eq!(program.as_str(), "shell");
        assert_eq!(release, friend.offer.unwrap().unwrap().release);
        self.wait(1);
        let sent = (friend.sends)(&self.machine, offset, room);
        if sent.is_none() {
            self.wait(DIAL);
        }
        sent.ok_or(Trouble::NoAnswer)
    }
}

/// What an honest ally does.
fn part_of(package: &[u8], offset: u64, room: &mut [u8]) -> Option<usize> {
    let rest = package.get(offset as usize..).unwrap_or_default();
    let length = rest.len().min(room.len());
    room[..length].copy_from_slice(&rest[..length]);
    Some(length)
}

/// An ally that says it has this release, and sends this.
fn friend(name: &'static str, release: Release, package: Vec<u8>) -> Option<Friend> {
    let offer = Offer {
        release,
        length: package.len() as u64,
    };
    Some(Friend {
        name,
        offer: Some(Some(offer)),
        sends: Box::new(move |_, offset, room| part_of(&package, offset, room)),
    })
}

/// An ally that has a good package of this image.
fn honest(name: &'static str, release: Release, image: &[u8]) -> Option<Friend> {
    friend(name, release, sealed(release, image))
}

/// What came of asking for an update.
struct Update {
    outcome: Result<Outcome, Trouble>,
    /// What a person got to see, but for the progress.
    told: Vec<String>,
    took: u64,
}

impl Update {
    fn told(&self, text: &str) -> bool {
        self.told.iter().any(|line| line.contains(text))
    }
}

fn update(disk: Option<&Disk>, machine: &Pretend, friends: Vec<Option<Friend>>) -> Update {
    let allies = Friends {
        machine: machine.clone(),
        friends,
    };
    let (mut told, mut last, mut whole) = (Vec::new(), 0, false);
    let began = machine.now();
    let outcome = healer(disk, machine).update(SHELL, &allies, &mut |event| match event {
        Event::Arriving { done, length, .. } => {
            // With each ally it starts at nothing, and goes up to all.
            assert!(done == 0 || (last < done && done <= length));
            (last, whole) = (done, done == length);
        }
        event => told.push(format!("{event:?}")),
    });
    let took = machine.now() - began;
    assert!(whole || !matches!(outcome, Ok(Outcome::Updated(_) | Outcome::WentBack)));
    Update {
        outcome,
        told,
        took,
    }
}

#[test]
fn a_newer_release_comes_from_an_ally_and_stays() {
    for length in [0, 7_000, 20_000, 400_000] {
        let mut image = working(NEWER);
        image.splice(image.len() - 1.., vec![b'0'; length]);
        image.push(b'5');
        let disk = disk_with_table();
        let first = boot(&disk);
        let friends = vec![honest("tower", NEWER, &image)];
        let update = update(Some(&disk), &first.machine, friends);
        assert_eq!(update.outcome, Ok(Outcome::Updated(NEWER)));
        assert_eq!(
            first.started(),
            [(working(RELEASE), 0), (image.clone(), arg::UPDATED)]
        );
        assert_eq!(counter(&disk), Some(NEWER));
        let package = disk.file(Area::Releases, "shell");
        assert!(package == Some(sealed(NEWER, &image)), "as it was sent");
        // And it starts right away the next time, whether or not the machine
        // still goes by the same Round Table.
        for _ in 0..2 {
            let second = boot(&disk);
            assert_eq!(second.started(), [(image.clone(), 0)]);
            assert_eq!(second.took, 0);
            let chancellor = Asking::on(Some(&disk), badge::CHANCELLOR);
            table::save(&chancellor, None).unwrap();
        }
    }
}

#[test]
fn without_allies_or_a_newer_release_nothing_changes() {
    let disk = disk_with_table();
    let first = boot(&disk);
    let before = disk.blocks().clone();
    let silent = |name| {
        Some(Friend {
            name,
            offer: None,
            sends: Box::new(|_, _, _| unreachable!()),
        })
    };
    let nothing = Some(Friend {
        name: "bishop",
        offer: Some(None),
        sends: Box::new(|_, _, _| unreachable!()),
    });
    let same = honest("knight", RELEASE, &working(RELEASE));
    let older = honest("pawn", OLDER, &working(OLDER));
    for (friends, outcome) in [
        (vec![], Outcome::Alone),
        (vec![None, None], Outcome::Alone),
        (vec![silent("tower")], Outcome::UpToDate(RELEASE)),
        (
            vec![None, nothing, None, same, older],
            Outcome::UpToDate(RELEASE),
        ),
    ] {
        let count = friends.iter().flatten().count();
        let update = update(Some(&disk), &first.machine, friends);
        assert_eq!(update.outcome, Ok(outcome));
        assert_eq!(update.told.len(), count, "{:?}", update.told);
    }
    assert_eq!(first.started().len(), 1);
    assert!(before == *disk.blocks());
}

#[test]
fn the_newest_goes_first_and_then_the_next_best() {
    let changed = {
        let mut package = sealed(Release(NEWEST.0 + 9), &working(NEWEST));
        *package.last_mut().unwrap() ^= 1;
        friend("liar", Release(NEWEST.0 + 9), package)
    };
    let halfway = {
        let package = sealed(NEWEST, &working(NEWEST));
        let length = package.len() as u64;
        Some(Friend {
            name: "moody",
            offer: Some(Some(Offer {
                release: NEWEST,
                length,
            })),
            sends: Box::new(move |_, offset, room| {
                (offset < length / 2).then(|| part_of(&package, offset, room))?
            }),
        })
    };
    let friends = vec![
        honest("slow", NEWER, &working(NEWER)),
        halfway,
        honest("tower", NEWEST, &working(NEWEST)),
        changed,
    ];
    let disk = disk_with_table();
    let first = boot(&disk);
    let update = update(Some(&disk), &first.machine, friends);
    assert_eq!(update.outcome, Ok(Outcome::Updated(NEWEST)));
    assert_eq!(first.started().len(), 2);
    let liar = update.told.iter().position(|e| e.contains("Refused"));
    let moody = update.told.iter().position(|e| e.contains("Lost"));
    assert!(liar.unwrap() < moody.unwrap(), "{:?}", update.told);
    assert!(first.logged("REFUSED the release liar sent"));
    assert!(first.logged("from tower"));
}

#[test]
fn a_release_from_an_ally_that_does_not_work_leaves_no_trace() {
    for (image, patience) in [
        (b"silent".to_vec(), TRIAL),
        (b"crash".to_vec(), 3),
        // It isn't the release it was sealed as.
        (working(NEWEST), 5),
    ] {
        let disk = disk_with_table();
        disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
        let first = boot(&disk);
        let before = Release(NEWEST.0 + 1);
        let friends = vec![honest("tower", before, &image)];
        let update = update(Some(&disk), &first.machine, friends);
        assert_eq!(update.outcome, Ok(Outcome::WentBack));
        assert!(update.took >= patience);
        let started = [
            (working(NEWER), 0),
            (image.clone(), arg::UPDATED),
            (working(NEWER), arg::BACK),
        ];
        assert_eq!(first.started(), started);
        assert_eq!(counter(&disk), Some(NEWER));
        assert_eq!(boot(&disk).started(), [(working(NEWER), 0)]);
    }
}

#[test]
fn an_image_the_keep_will_not_take_changes_nothing() {
    let disk = disk_with_table();
    let first = boot(&disk);
    let friends = vec![
        honest("liar", NEWEST, b"won't load"),
        honest("tower", NEWER, &working(NEWER)),
    ];
    let update = update(Some(&disk), &first.machine, friends);
    assert_eq!(update.outcome, Ok(Outcome::Updated(NEWER)));
    assert!(update.told("Keep"));
    assert_eq!(first.started().len(), 2);
}

#[test]
fn whatever_an_ally_sends_only_what_is_sealed_runs() {
    let image = working(NEWER);
    let good = sealed(NEWER, &image);
    let mut sent = no_good();
    sent.extend([
        ("nobody", sealed_by(&[], shell(), NEWER, &image)),
        ("one seat", sealed_by(&[1], shell(), NEWER, &image)),
        ("one seat twice", sealed_by(&[1, 1], shell(), NEWER, &image)),
        ("a strange seat", sealed_by(&[1, 3], shell(), NEWER, &image)),
        // A release that is as good as it says, but not newer.
        ("an old one", sealed(OLDER, &working(OLDER))),
    ]);
    let disk = disk_with_table();
    let first = boot(&disk);
    for (what, package) in sent {
        let friends = vec![friend("liar", NEWEST, package)];
        let update = update(Some(&disk), &first.machine, friends);
        assert_eq!(update.outcome, Ok(Outcome::NoneArrived), "{what}");
        assert!(update.told("Refused"), "{what}");
    }
    // It says it is longer or shorter than it is, or sends it in crumbs.
    for (length, crumbs) in [(good.len() + 1, false), (100, false), (good.len(), true)] {
        let package = good.clone();
        let liar = Friend {
            name: "liar",
            offer: Some(Some(Offer {
                release: NEWER,
                length: length as u64,
            })),
            sends: Box::new(move |_, offset, room| {
                let most = if crumbs { 512 } else { room.len() };
                part_of(&package, offset, &mut room[..most])
            }),
        };
        let update = update(Some(&disk), &first.machine, vec![Some(liar)]);
        assert_eq!(update.outcome, Ok(Outcome::NoneArrived));
        assert!(update.told("Refused") && update.told(&format!("{:?}", Refusal::Length)));
    }
    assert_eq!(first.started().len(), 1);
    assert_eq!(counter(&disk), Some(RELEASE));
    assert_eq!(disk.file(Area::Releases, "shell"), None);
}

#[test]
fn no_changed_byte_gets_past_the_seal() {
    let image = working(NEWER);
    let good = sealed(NEWER, &image);
    // Everywhere in the header and the image, and here and there in between.
    let header = seal::package::HEADER_LEN;
    let places = (0..header)
        .chain((header..good.len()).step_by(997))
        .chain(good.len() - image.len()..good.len());
    let disk = disk_with_table();
    let first = boot(&disk);
    for at in places {
        let mut changed = good.clone();
        changed[at] ^= 0x10;
        let friends = vec![friend("liar", NEWER, changed)];
        let update = update(Some(&disk), &first.machine, friends);
        assert_eq!(update.outcome, Ok(Outcome::NoneArrived), "byte {at}");
        assert!(update.told("Refused"), "byte {at}");
    }
    assert_eq!(first.started().len(), 1);
}

#[test]
fn without_a_round_table_nothing_from_an_ally_will_do() {
    let (formatted, blank) = (Disk::formatted(), Disk::blank());
    let broken = Disk::formatted();
    broken.plant(Area::Table, "table", b"something else");
    for (disk, why) in [
        (Some(&formatted), None),
        (Some(&broken), Some(vault::Error::Damaged)),
        (Some(&blank), Some(vault::Error::Blank)),
        (None, Some(vault::Error::NoDisk)),
    ] {
        let first = boot_with(disk, &working(RELEASE));
        let friends = vec![honest("tower", NEWER, &working(NEWER))];
        let update = update(disk, &first.machine, friends);
        assert_eq!(update.outcome, Ok(Outcome::NoTable(why)));
        assert_eq!(first.started().len(), 1);
    }

    // And neither will what another Round Table sealed.
    let disk = Disk::formatted();
    let strangers = [4, 5].map(|n| SeatKeys::from_secret(&[n; 32]).public());
    let table = RoundTable::new(1, 1, &strangers).unwrap();
    let chancellor = Asking::on(Some(&disk), badge::CHANCELLOR);
    table::save(&chancellor, Some(&table)).unwrap();
    let first = boot(&disk);
    let package = sealed_by(&[0, 1], shell(), NEWER, &working(NEWER));
    let friends = vec![friend("tower", NEWER, package)];
    let update = update(Some(&disk), &first.machine, friends);
    assert_eq!(update.outcome, Ok(Outcome::NoneArrived));
    assert!(update.told("NotEnoughSeats"));
}

#[test]
fn an_ally_may_be_gone_for_a_while_but_not_forever() {
    // Gone between these times, or taking this long for each part.
    for (gone, pace, works) in [
        (0..1_000, 0, true),
        (0..50_000, 0, false),
        (0..0, 500, true),
        (0..0, 2_900, false),
    ] {
        let disk = disk_with_table();
        let first = boot(&disk);
        let mut image = working(NEWER);
        image.splice(image.len() - 1.., vec![b'0'; 150_000]);
        image.push(b'5');
        let package = sealed(NEWER, &image);
        let offer = Offer {
            release: NEWER,
            length: package.len() as u64,
        };
        let began = first.machine.now();
        let tower = Friend {
            name: "tower",
            offer: Some(Some(offer)),
            sends: Box::new(move |machine, offset, room| {
                machine.0.borrow_mut().now += pace;
                let away = offset > 50_000 && gone.contains(&(machine.now() - began));
                (!away).then(|| part_of(&package, offset, room))?
            }),
        };
        let update = update(Some(&disk), &first.machine, vec![Some(tower)]);
        let outcome = if works {
            Outcome::Updated(NEWER)
        } else {
            Outcome::NoneArrived
        };
        assert_eq!(update.outcome, Ok(outcome));
        assert_eq!(update.told("Lost"), !works);
        // One that says nothing is given up sooner than one that is slow.
        let most = if pace == 0 { 30 } else { 220 };
        assert!(update.took < most * abi::TICKS_PER_SECOND);
    }
}

#[test]
fn allies_that_waste_time_do_not_take_all_of_it() {
    let disk = disk_with_table();
    let first = boot(&disk);
    let slow = || {
        let package = sealed(NEWEST, &[b'x'; 400_000]);
        Some(Friend {
            name: "slow",
            offer: Some(Some(Offer {
                release: NEWEST,
                length: package.len() as u64,
            })),
            sends: Box::new(move |machine, offset, room| {
                machine.0.borrow_mut().now += 1_900;
                part_of(&package, offset, room)
            }),
        })
    };
    let friends = vec![slow(), honest("tower", NEWER, &working(NEWER)), slow()];
    let one = update(Some(&disk), &first.machine, friends);
    assert_eq!(one.outcome, Ok(Outcome::Updated(NEWER)));
    let all = update(
        Some(&disk),
        &first.machine,
        (0..16).map(|_| slow()).collect(),
    );
    assert_eq!(all.outcome, Ok(Outcome::NoneArrived));
    assert!(all.took < 11 * 60 * abi::TICKS_PER_SECOND);
}

#[test]
fn without_room_in_the_vault_an_update_lasts_until_the_restart() {
    let disk = disk_with_table();
    disk.plant(Area::Home, "big", &vec![1; 900_000]);
    let first = boot(&disk);
    let friends = || {
        let mut image = working(NEWER);
        image.splice(image.len() - 1.., vec![b'0'; 200_000]);
        image.push(b'5');
        vec![honest("tower", NEWER, &image)]
    };
    let one = update(Some(&disk), &first.machine, friends());
    assert_eq!(one.outcome, Ok(Outcome::Updated(NEWER)));
    assert!(one.told("Fleeting"));
    // The counter says nothing of it, as then nothing could start.
    assert_eq!(boot(&disk).started(), [(working(RELEASE), 0)]);
    // Until then, it is what runs.
    let two = update(Some(&disk), &first.machine, friends());
    assert_eq!(two.outcome, Ok(Outcome::UpToDate(NEWER)));
}

#[test]
fn if_gabriel_has_no_card_he_says_so() {
    struct NoCard;
    impl Allies for NoCard {
        fn ally(&self, _: u8) -> Result<Option<(u8, Name)>, Trouble> {
            Err(Trouble::NoCard)
        }
        fn offer(&self, _: u8, _: Name) -> Result<Option<Offer>, Trouble> {
            unreachable!()
        }
        fn part(&self, _: u8, _: Name, _: Release, _: u64, _: &mut [u8]) -> Result<usize, Trouble> {
            unreachable!()
        }
    }
    let first = boot_with(None, &working(RELEASE));
    let outcome = healer(None, &first.machine).update(SHELL, &NoCard, &mut |_| unreachable!());
    assert_eq!(outcome, Err(Trouble::NoCard));
}

#[test]
fn an_ally_cannot_bring_back_what_the_ledger_bars() {
    // The Vault wasn't there when the machine started, so an old one runs.
    let first = boot_with(None, &working(OLDER));
    first.machine.0.borrow_mut().now += 10;
    let disk = disk_with_table();
    disk.plant(Area::Ledger, "shell", &ledger::entry(NEWEST));
    let old = update(
        Some(&disk),
        &first.machine,
        vec![honest("tower", NEWER, &working(NEWER))],
    );
    assert_eq!(old.outcome, Ok(Outcome::UpToDate(OLDER)));
    assert_eq!(first.started().len(), 1);
    // The one it knows to work is welcome.
    let same = update(
        Some(&disk),
        &first.machine,
        vec![honest("tower", NEWEST, &working(NEWEST))],
    );
    assert_eq!(same.outcome, Ok(Outcome::Updated(NEWEST)));
    assert_eq!(counter(&disk), Some(NEWEST));
}

/// Cut the power after every write of an update. The machine starts again
/// with the old release or the new one, whichever the disk has, and another
/// try gets it there.
#[test]
fn a_power_cut_during_an_update_leaves_a_machine_that_starts() {
    std::thread::scope(|scope| {
        for (stored, image, best) in [
            (None, working(NEWEST), NEWEST),
            (Some(NEWER), working(NEWEST), NEWEST),
            (Some(NEWER), b"silent".to_vec(), NEWER),
        ] {
            scope.spawn(move || cut_the_power_of_an_update(stored, &image, best));
        }
    });
}

fn cut_the_power_of_an_update(stored: Option<Release>, image: &[u8], best: Release) {
    let origin = Disk::formatted();
    // One is enough, as to check an approval takes longer than all the rest.
    seat_around(&origin, 1);
    if let Some(release) = stored {
        let package = sealed_by(&[0], shell(), release, &working(release));
        origin.plant(Area::Releases, "shell", &package);
    }
    let package = sealed_by(&[0], shell(), NEWEST, image);
    let friends = || vec![friend("tower", NEWEST, package.clone())];
    let first = boot(&origin);
    let known = counter(&origin);
    for cut in 0.. {
        let disk = origin.copy();
        disk.cut_after(cut);
        update(Some(&disk), &first.machine.copy(), friends());
        let was_cut = disk.is_cut();
        disk.cut_after(usize::MAX);
        let between = counter(&disk);
        assert!(between >= known, "the counter went back");

        let after = boot(&disk);
        assert_eq!(after.raised, Ok(()));
        let runs = after.runs().unwrap();
        let old = working(stored.unwrap_or(RELEASE));
        assert!(runs == working(best) || runs == old);
        assert!(was_cut || runs == working(best));
        update(Some(&disk), &after.machine, friends());
        assert_eq!(after.runs(), Some(working(best)));
        assert_eq!(boot(&disk).runs(), Some(working(best)));
        assert_eq!(counter(&disk), Some(best));
        if !was_cut {
            assert!(cut > 0);
            break;
        }
    }
}
