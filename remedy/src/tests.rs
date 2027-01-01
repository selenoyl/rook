use crate::{Barred, Healer, Keep, Program, TRIAL, ledger};
use abi::{HASH_LEN, INTERFACE, RELEASE, Release, arg, badge, status};
use seal::package::{MAX_SEAL, write_seal};
use seal::{Approval, Kind, Manifest, RoundTable, SeatKeys, image_hash};
use std::cell::RefCell;
use std::fmt::Arguments;
use std::rc::Rc;
use std::sync::OnceLock;
use vault::client::{Ask, Client};
use vault::service::{MAX_MESSAGE, Service};
use vault::{Area, BLOCK, BlockDevice, Name, Vault};

const SHELL: Program = Program {
    name: "shell",
    writ: 7,
};
const NEWER: Release = Release(RELEASE.0 + 1);
const NEWEST: Release = Release(RELEASE.0 + 2);
const OLDER: Release = Release(RELEASE.0 - 1);

type Block = [u8; BLOCK];

/// A disk that outlasts the machine it is in.
#[derive(Clone)]
struct Disk {
    blocks: Rc<RefCell<Vec<Block>>>,
    /// How many more writes and flushes work before the power is cut.
    power: Rc<RefCell<usize>>,
}

impl Disk {
    fn blank() -> Disk {
        Disk {
            blocks: Rc::new(RefCell::new(vec![[0; BLOCK]; 2048])),
            power: Rc::new(RefCell::new(usize::MAX)),
        }
    }

    fn formatted() -> Disk {
        let disk = Disk::blank();
        Vault::format(&mut disk.clone()).unwrap();
        disk
    }

    fn copy(&self) -> Disk {
        Disk {
            blocks: Rc::new(RefCell::new(self.blocks.borrow().clone())),
            power: Rc::new(RefCell::new(usize::MAX)),
        }
    }

    fn step(&self) -> Result<(), vault::Error> {
        let mut power = self.power.borrow_mut();
        *power = power.checked_sub(1).ok_or(vault::Error::Device)?;
        Ok(())
    }

    /// Put a file there from outside.
    fn plant(&self, area: Area, name: &str, bytes: &[u8]) {
        let mut disk = self.clone();
        let mut vault = Vault::open(&mut disk).unwrap();
        let name = Name::new(name.as_bytes()).unwrap();
        vault.begin(0, area, &name, bytes.len() as u64).unwrap();
        vault.put(&mut disk, 0, 0, bytes).unwrap();
        vault.commit(&mut disk, 0).unwrap();
    }

    fn file(&self, area: Area, name: &str) -> Option<Vec<u8>> {
        let mut disk = self.clone();
        let vault = Vault::open(&mut disk).unwrap();
        let name = Name::new(name.as_bytes()).unwrap();
        let file = vault.find(area, &name).ok()?;
        let mut bytes = vec![0; file.length as usize];
        vault.read(&mut disk, &file, 0, &mut bytes).unwrap();
        Some(bytes)
    }

    fn counter(&self) -> Option<Release> {
        ledger::read(&self.file(Area::Ledger, "shell")?)
    }
}

impl BlockDevice for Disk {
    fn blocks(&self) -> u64 {
        self.blocks.borrow().len() as u64
    }

    fn read_block(&mut self, at: u64, buf: &mut Block) -> Result<(), vault::Error> {
        *buf = self.blocks.borrow()[at as usize];
        Ok(())
    }

    fn write_block(&mut self, at: u64, buf: &Block) -> Result<(), vault::Error> {
        self.step()?;
        self.blocks.borrow_mut()[at as usize] = *buf;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), vault::Error> {
        self.step()
    }
}

/// The Vault's own service, asked as Raphael asks it.
struct Asking(RefCell<Service<Disk>>);

impl Ask for Asking {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut answer = [0; MAX_MESSAGE];
        let length = self
            .0
            .borrow_mut()
            .answer(badge::RAPHAEL, question, &mut answer);
        room.get_mut(..length)?.copy_from_slice(&answer[..length]);
        Some(length)
    }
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
}

#[derive(Clone)]
struct Pretend(Rc<RefCell<Machine>>);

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
        self.0.borrow_mut().now += 1;
    }

    fn log(&self, line: Arguments) {
        self.0.borrow_mut().log.push(line.to_string());
    }
}

struct Table {
    seats: [SeatKeys; 3],
    table: RoundTable,
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        let seats = [1, 2, 3].map(|n| SeatKeys::from_secret(&[n; 32]));
        let table = RoundTable::new(1, 2, &seats.each_ref().map(SeatKeys::public)).unwrap();
        Table { seats, table }
    })
}

fn sealed_by(signing: &[usize], what: Kind, release: Release, image: &[u8]) -> Vec<u8> {
    let manifest = Manifest {
        kind: what,
        payload_hash: image_hash(image),
        version: release.0,
        table_version: 1,
        expiry: u64::MAX,
    };
    let seats = &table().seats;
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
    let machine = Pretend(Rc::new(RefCell::new(Machine {
        now: 100,
        side: built_in.to_vec(),
        other: Vec::new(),
        running: None,
        started: Vec::new(),
        log: Vec::new(),
    })));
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
        files: Client(Asking(RefCell::new(Service::new(disk.cloned())))),
        keep: machine.clone(),
        table: table().table.clone(),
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
    assert_eq!(disk.counter(), Some(RELEASE));
    // Having worked before, it isn't on trial the next time.
    let before = disk.blocks.borrow().clone();
    let second = boot(&disk);
    assert_eq!(second.started(), [(working(RELEASE), 0)]);
    assert_eq!(second.took, 0);
    assert!(before == *disk.blocks.borrow(), "nothing to write down");
}

#[test]
fn a_newer_release_in_the_vault_runs_from_then_on() {
    let disk = Disk::formatted();
    disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
    let first = boot(&disk);
    assert_eq!(first.started(), [(working(NEWER), 0)]);
    assert_eq!(disk.counter(), Some(NEWER));
    let second = boot(&disk);
    assert_eq!(second.started(), [(working(NEWER), 0)]);
    assert_eq!(second.took, 0);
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
        assert_eq!(disk.counter(), Some(RELEASE));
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
    assert_eq!(disk.counter(), Some(OLDER));
    assert!(disk.file(Area::Releases, "shell").is_some());
}

#[test]
fn a_newer_boot_image_takes_over_from_the_vault() {
    let disk = Disk::formatted();
    disk.plant(Area::Releases, "shell", &sealed(OLDER, &working(OLDER)));
    disk.plant(Area::Ledger, "shell", &ledger::entry(OLDER));
    let boot = boot(&disk);
    assert_eq!(boot.started(), [(working(RELEASE), 0)]);
    assert_eq!(disk.counter(), Some(RELEASE));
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

    // Not even if the Round Table sealed it.
    disk.plant(Area::Releases, "shell", &sealed(NEWER, &working(NEWER)));
    let sealed_but_old = boot(&disk);
    assert_eq!(sealed_but_old.raised, Err(Barred { oldest: NEWEST }));
    assert_eq!(sealed_but_old.started(), []);
    assert!(sealed_but_old.logged("REFUSED"));
    assert_eq!(disk.counter(), Some(NEWEST));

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
    assert_eq!(disk.counter(), Some(NEWER));
    assert!(disk.file(Area::Releases, "shell").is_some());
}

#[test]
fn what_the_round_table_did_not_seal_never_runs() {
    let image = working(NEWER);
    let good = sealed(NEWER, &image);
    let other_program = Kind::image("gabriel", INTERFACE).unwrap();
    let other_interface = Kind::image("shell", INTERFACE + 1).unwrap();
    let mut other_image = good.clone();
    *other_image.last_mut().unwrap() ^= 1;
    let too_large = vec![b'x'; abi::MAX_IMAGE as usize + 1];
    let refused = [
        ("nobody", sealed_by(&[], shell(), NEWER, &image)),
        ("one seat", sealed_by(&[1], shell(), NEWER, &image)),
        ("one seat twice", sealed_by(&[1, 1], shell(), NEWER, &image)),
        ("a strange seat", sealed_by(&[1, 3], shell(), NEWER, &image)),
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
    ];
    for (what, package) in refused {
        let disk = Disk::formatted();
        disk.plant(Area::Releases, "shell", &package);
        let boot = boot(&disk);
        assert!(boot.logged("REFUSED"), "{what}");
        assert_eq!(boot.started(), [(working(RELEASE), 0)], "{what}");
        assert_eq!(disk.counter(), Some(RELEASE), "{what}");
    }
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
    for at in places {
        let mut changed = good.clone();
        changed[at] ^= 0x10;
        let disk = Disk::formatted();
        disk.plant(Area::Releases, "shell", &changed);
        let boot = boot(&disk);
        assert!(boot.logged("REFUSED"), "byte {at}");
        assert_eq!(boot.started(), [(working(RELEASE), 0)], "byte {at}");
    }
}

#[test]
fn without_a_vault_the_built_in_release_runs_at_once() {
    let blank = Disk::blank();
    let foreign = Disk::blank();
    foreign.blocks.borrow_mut()[0][0] = 0xfa;
    for disk in [None, Some(&blank), Some(&foreign)] {
        let before = disk.map(|d| d.blocks.borrow().clone());
        let boot = boot_with(disk, &working(RELEASE));
        assert_eq!(boot.started(), [(working(RELEASE), 0)]);
        assert_eq!(boot.took, 0);
        assert!(before == disk.map(|d| d.blocks.borrow().clone()));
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
        assert_eq!(disk.counter(), Some(NEWER));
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
            let package = sealed(stored, &image);
            for counter in [None, Some(OLDER), Some(RELEASE)] {
                let package = package.clone();
                scope.spawn(move || cut_the_power(&package, counter, best));
            }
        }
    });
}

fn cut_the_power(package: &[u8], counter: Option<Release>, best: Release) {
    let origin = Disk::formatted();
    origin.plant(Area::Releases, "shell", package);
    if let Some(counter) = counter {
        origin.plant(Area::Ledger, "shell", &ledger::entry(counter));
    }
    for cut in 0.. {
        let disk = origin.copy();
        *disk.power.borrow_mut() = cut;
        let _ = boot(&disk);
        let was_cut = *disk.power.borrow() == 0;
        *disk.power.borrow_mut() = usize::MAX;
        let between = disk.counter();
        assert!(between >= counter, "the counter went back");

        let after = boot(&disk);
        assert_eq!(after.raised, Ok(()));
        assert_eq!(after.runs(), Some(working(best)));
        assert_eq!(disk.counter(), Some(best));
        assert!(Some(best) >= between, "it runs one that is too old");
        if !was_cut {
            assert!(cut > 0);
            break;
        }
    }
}
