//! Tests with a few machines that are allies, and a person at each.

use crate::request::{Request, Summary};
use crate::service::{MAX_ANSWER, MAX_QUESTION};
use crate::{Allies, Chancellor, Client, Host, PROGRAM, Shared, Trouble};
use abi::{INTERFACE, RELEASE, badge};
use seal::package::{Header, approval};
use seal::{Approval, Kind, RoundTable, Seat, SeatKeys, image_hash, verify_image};
use std::cell::{Cell, RefCell};
use std::fmt::Arguments;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tidings::table::{self, Reply};
use vault::client::Ask;
use vault::testing::{Asking, Disk};
use vault::{Area, Name};

fn named(name: &str) -> Name {
    Name::new(name.as_bytes()).unwrap()
}

/// An ally of a machine: what it is called there, what it calls that machine
/// in turn, and its Vault, as its Gabriel sees it.
struct Ally {
    name: &'static str,
    calls_us: &'static str,
    vault: vault::client::Client<Asking>,
    /// What its Gabriel says instead of the truth, if he was taken over.
    lies: Option<Reply>,
}

struct Around(Vec<Ally>);

impl Allies for Around {
    fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, tidings::Trouble> {
        let mut allies = (0..).zip(&self.0).skip(from.into());
        Ok(allies.next().map(|(place, ally)| (place, named(ally.name))))
    }

    fn table(&self, place: u8) -> Result<Option<Reply>, tidings::Trouble> {
        let ally = &self.0[usize::from(place)];
        let truth = table::tell(&ally.vault, &named(ally.calls_us));
        Ok(ally.lies.clone().or(truth))
    }
}

/// The person at a machine, and the rest of what is around its chancellor.
struct Person {
    /// Each seat that is made here comes from another one.
    random: Cell<u8>,
    image: Vec<u8>,
    agrees: Cell<bool>,
    /// What they were shown.
    saw: RefCell<Vec<Request>>,
    /// What happens before they have made up their mind.
    meanwhile: RefCell<Option<Box<dyn Fn()>>>,
}

impl Host for Person {
    fn random(&self) -> Option<[u8; 32]> {
        self.random.set(self.random.get() + 1);
        Some([self.random.get(); 32])
    }

    fn image(&self, offset: u64, room: &mut [u8]) -> usize {
        let rest = self.image.get(offset as usize..).unwrap_or_default();
        let length = rest.len().min(room.len());
        room[..length].copy_from_slice(&rest[..length]);
        length
    }

    fn approves(&self, request: &Request) -> bool {
        self.saw.borrow_mut().push(*request);
        if let Some(meanwhile) = self.meanwhile.take() {
            meanwhile();
        }
        self.agrees.get()
    }

    fn log(&self, _: Arguments) {}
}

struct Machine(Chancellor<Asking, Around, Person>);

/// The shell's way to the chancellor.
struct Here<'a>(&'a Machine, u64);

impl Ask for Here<'_> {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut answer = [0; MAX_ANSWER];
        let length = self.0.0.serve(self.1, question, &mut answer);
        room.get_mut(..length)?.copy_from_slice(&answer[..length]);
        Some(length)
    }
}

impl Machine {
    /// A machine with this disk. `seed` is where its secrets come from.
    fn new(disk: &Disk, seed: u8) -> Machine {
        Machine(Chancellor {
            files: Asking::on(Some(disk), badge::CHANCELLOR),
            allies: Around(vec![]),
            host: Person {
                random: Cell::new(seed),
                image: (0..50_000u32).map(|i| (i % 251) as u8).collect(),
                agrees: Cell::new(true),
                saw: RefCell::default(),
                meanwhile: RefCell::default(),
            },
        })
    }

    fn shell(&self) -> Client<Here<'_>> {
        Client(Here(self, badge::SHELL))
    }

    /// Make the two allies, by these names.
    fn castle(&mut self, name: &'static str, other: &mut Machine, calls_us: &'static str) {
        let vault = |of: &Machine| of.0.files.0.instead(badge::GABRIEL);
        let (ours, theirs) = (vault(self), vault(other));
        let ally = |name, calls_us, vault| Ally {
            name,
            calls_us,
            vault,
            lies: None,
        };
        self.0.allies.0.push(ally(name, calls_us, theirs));
        other.0.allies.0.push(ally(calls_us, name, ours));
    }

    fn share(&self, with: &str) -> Result<Shared, Trouble> {
        self.shell().share(named(with))
    }

    /// The Table that this machine goes by.
    fn table(&self) -> RoundTable {
        let raphael = self.0.files.0.instead(badge::RAPHAEL);
        table::load(&raphael).unwrap().unwrap()
    }

    fn seated(&self) -> bool {
        self.shell().look().unwrap().unwrap().seated
    }

    /// The last thing that a person saw here.
    fn saw(&self) -> Request {
        *self.0.host.saw.borrow().last().unwrap()
    }

    /// The last code that a person saw here.
    fn saw_code(&self) -> [u8; 32] {
        match self.saw() {
            Request::Table { code, .. } => code,
            other => panic!("{other:?}"),
        }
    }

    /// The code that a person sees here for an ally who is to go by the same
    /// Table.
    fn code_for(&self, with: &str) -> [u8; 32] {
        match self.share(with) {
            Ok(Shared::TheirTurn { code }) => code,
            other => panic!("{other:?}"),
        }
    }

    fn times_asked(&self) -> usize {
        self.0.host.saw.borrow().len()
    }
}

/// Two machines that are allies, and call each other tower and bishop.
fn allies(disks: &[Disk; 2]) -> (Machine, Machine) {
    let mut bishop = Machine::new(&disks[0], 10);
    let mut tower = Machine::new(&disks[1], 20);
    bishop.castle("tower", &mut tower, "bishop");
    (bishop, tower)
}

fn new_disks() -> [Disk; 2] {
    [Disk::formatted(), Disk::formatted()]
}

const SEATED: Result<Shared, Trouble> = Ok(Shared::Done { seated: true });
const UNSEATED: Result<Shared, Trouble> = Ok(Shared::Done { seated: false });

/// Two machines that have founded a Table.
fn founders(disks: &[Disk; 2]) -> (Machine, Machine) {
    let (bishop, tower) = allies(disks);
    assert_eq!(bishop.share("tower"), Ok(Shared::NotYet));
    assert_eq!(tower.share("bishop"), SEATED);
    assert_eq!(bishop.share("tower"), SEATED);
    (bishop, tower)
}

/// The secret of the seat that the nth random number makes.
fn seat_of(number: u8) -> Seat {
    SeatKeys::from_secret(&[number; 32]).public()
}

#[test]
fn two_allies_found_a_table() {
    let disks = new_disks();
    let (bishop, tower) = allies(&disks);
    assert_eq!(bishop.shell().look(), Ok(None));
    // However often somebody asks, the seat stays the same.
    for _ in 0..3 {
        assert_eq!(bishop.share("tower"), Ok(Shared::NotYet));
    }
    assert_eq!(bishop.times_asked(), 0);
    assert_eq!(tower.share("bishop"), SEATED);
    // Whoever missed the code there can see it again.
    let code = tower.code_for("bishop");
    assert_eq!(bishop.share("tower"), SEATED);

    let table = RoundTable::of_two(seat_of(11), seat_of(21)).unwrap();
    let summary = Summary {
        seats: 2,
        needed: 1,
        seated: true,
    };
    // Both people saw the same, and that is what counts from now on.
    for (machine, with) in [(&bishop, "tower"), (&tower, "bishop")] {
        let with = named(with);
        let request = Request::Table {
            with,
            summary,
            code,
        };
        assert_eq!(machine.saw(), request);
        assert_eq!(machine.times_asked(), 1);
        assert_eq!(machine.shell().look(), Ok(Some(summary)));
        assert!(machine.table() == table);
    }
    // There is nothing more to do.
    assert_eq!(bishop.share("tower"), Ok(Shared::Already));
    assert_eq!(tower.share("bishop"), Ok(Shared::Already));
}

#[test]
fn it_makes_no_difference_who_is_first() {
    // While one person still compares, the other one goes through with it.
    let disks = new_disks();
    let (bishop, tower) = allies(&disks);
    assert_eq!(tower.share("bishop"), Ok(Shared::NotYet));
    let tower = Rc::new(tower);
    let over_there = tower.clone();
    let meanwhile = move || assert_eq!(over_there.share("bishop"), SEATED);
    *bishop.0.host.meanwhile.borrow_mut() = Some(Box::new(meanwhile));
    assert_eq!(bishop.share("tower"), SEATED);
    assert_eq!(bishop.saw_code(), tower.saw_code());
    assert!(bishop.table() == tower.table());
}

#[test]
fn a_third_one_goes_by_a_table_that_is_there() {
    let (disks, third) = (new_disks(), Disk::formatted());
    let (_, mut tower) = founders(&disks);
    let mut knight = Machine::new(&third, 30);
    knight.castle("tower", &mut tower, "knight");
    // The one that has it can't push it on the other.
    assert_eq!(tower.share("knight"), Ok(Shared::NotYet));
    knight.0.host.agrees.set(false);
    assert_eq!(knight.share("tower"), Ok(Shared::Declined));
    knight.0.host.agrees.set(true);
    // Now that it was asked for, there is a code over there as well.
    let code = tower.code_for("knight");
    assert_eq!(knight.share("tower"), UNSEATED);
    assert_eq!(knight.saw_code(), code);
    assert_ne!(tower.saw_code(), code, "that was for two with a seat");
    assert!(knight.table() == tower.table());
    assert!(!knight.seated() && tower.seated());
    assert_eq!(knight.share("tower"), Ok(Shared::Already));
    // Nothing is left of the seat that it might have had.
    assert_eq!(knight.shell().seal(), Err(Trouble::NoSeat));
    assert_eq!(third.file(Area::Seat, "seat"), None);
    assert_eq!(third.file(Area::Table, "seat"), None);

    // It can bring in another one in turn.
    let fourth = Disk::formatted();
    let mut pawn = Machine::new(&fourth, 40);
    pawn.castle("knight", &mut knight, "pawn");
    assert_eq!(pawn.share("knight"), UNSEATED);
    assert!(pawn.table() == tower.table());
}

#[test]
fn allies_at_different_tables_stay_there() {
    let (one, other) = (new_disks(), new_disks());
    let (mut bishop, _) = founders(&one);
    let mut knight = Machine::new(&other[0], 40);
    let mut rook = Machine::new(&other[1], 50);
    knight.castle("rook", &mut rook, "knight");
    assert_eq!(knight.share("rook"), Ok(Shared::NotYet));
    assert_eq!(rook.share("knight"), SEATED);
    assert_eq!(knight.share("rook"), SEATED);

    bishop.castle("knight", &mut knight, "bishop");
    let before = bishop.table();
    assert_eq!(bishop.share("knight"), Err(Trouble::AnotherTable));
    assert!(bishop.table() == before);
    // But one can leave, and join the other.
    assert_eq!(bishop.shell().leave(), Ok(true));
    assert_eq!(bishop.share("knight"), UNSEATED);
    assert!(bishop.table() == knight.table());
}

#[test]
fn without_a_yes_nothing_happens() {
    let disks = new_disks();
    let (bishop, tower) = allies(&disks);
    assert_eq!(bishop.share("tower"), Ok(Shared::NotYet));
    tower.0.host.agrees.set(false);
    assert_eq!(tower.share("bishop"), Ok(Shared::Declined));
    assert_eq!(tower.shell().look(), Ok(None));
    assert_eq!(disks[1].file(Area::Table, "table"), None);
    // The next time it goes on from there.
    tower.0.host.agrees.set(true);
    assert_eq!(tower.share("bishop"), SEATED);
    assert_eq!(bishop.share("tower"), SEATED);

    let before = tower.table();
    tower.0.host.agrees.set(false);
    assert_eq!(tower.shell().seal(), Ok(false));
    assert_eq!(disks[1].file(Area::Table, PROGRAM), None);
    assert_eq!(tower.shell().leave(), Ok(false));
    assert!(tower.table() == before);
}

/// Gabriel says this instead of the truth, at the first machine, the second,
/// or both. Returns the codes that the two people see.
fn with_lies(at_bishop: Option<Reply>, at_tower: Option<Reply>) -> [[u8; 32]; 2] {
    let disks = new_disks();
    let (mut bishop, mut tower) = allies(&disks);
    let _ = bishop.share("tower");
    bishop.0.allies.0[0].lies = at_bishop;
    tower.0.allies.0[0].lies = at_tower;
    // Nobody says yes before both have seen something.
    for machine in [&bishop, &tower] {
        machine.0.host.agrees.set(false);
    }
    assert_eq!(tower.share("bishop"), Ok(Shared::Declined));
    assert_eq!(bishop.share("tower"), Ok(Shared::Declined));
    [bishop.saw_code(), tower.saw_code()]
}

#[test]
fn whoever_gets_in_between_shows() {
    let [one, other] = with_lies(None, None);
    assert_eq!(one, other);
    // Somebody took over a Gabriel or two, and wants a seat.
    let seat = |number| Some(Reply::Seat(seat_of(number)));
    let table = |one, other| {
        let table = RoundTable::of_two(seat_of(one), seat_of(other));
        Some(Reply::Table(table.unwrap()))
    };
    for (at_bishop, at_tower) in [
        // In place of one of them, and the other one may hear of it or not.
        (None, seat(99)),
        (seat(99), None),
        (table(99, 21), seat(99)),
        // In place of both, or between them.
        (seat(99), seat(99)),
        (seat(98), seat(99)),
        (table(98, 99), table(98, 99)),
        (table(99, 21), table(11, 99)),
        // Without the other one's seat.
        (table(11, 99), None),
        (table(11, 99), table(11, 99)),
    ] {
        let [one, other] = with_lies(at_bishop.clone(), at_tower.clone());
        assert_ne!(one, other);
    }

    // And nobody gets to have the very seat that is ours.
    let disks = new_disks();
    let (bishop, mut tower) = allies(&disks);
    assert_eq!(bishop.share("tower"), Ok(Shared::NotYet));
    tower.0.allies.0[0].lies = seat(21);
    assert_eq!(tower.share("bishop"), Err(Trouble::BadTable));
    assert_eq!(tower.times_asked(), 0);
}

#[test]
fn a_seat_is_for_one_ally() {
    let (disks, third) = (new_disks(), Disk::formatted());
    let (mut bishop, tower) = allies(&disks);
    let mut knight = Machine::new(&third, 30);
    bishop.castle("knight", &mut knight, "bishop");
    assert_eq!(bishop.share("tower"), Ok(Shared::NotYet));
    // That one isn't meant.
    assert_eq!(knight.share("bishop"), Ok(Shared::NotYet));
    // Now it is, and the other one isn't any more.
    assert_eq!(bishop.share("knight"), SEATED);
    assert_eq!(knight.share("bishop"), SEATED);
    let of_both = RoundTable::of_two(seat_of(12), seat_of(31)).unwrap();
    assert!(bishop.table() == of_both);
    // It can still go by what those two have.
    assert_eq!(tower.share("bishop"), UNSEATED);
}

/// Whether this package would do on a machine that goes by this Table.
fn holds(package: &[u8], table: &RoundTable, image: &[u8]) -> bool {
    let header = Header::read(package).unwrap();
    let (seal, rest) = package.split_at(header.seal_len());
    let (seat, sig) = approval(seal, 0).unwrap();
    let m = &header.manifest;
    assert_eq!((header.approvals, m.version), (1, RELEASE.0));
    let what = Kind::image(PROGRAM, INTERFACE).unwrap();
    let approvals = [Approval { seat, sig: &sig }];
    rest == image && verify_image(table, m, what, &image_hash(rest), &approvals, 0, 0).is_ok()
}

#[test]
fn either_one_can_seal_its_release() {
    let disks = new_disks();
    let (bishop, tower) = founders(&disks);
    let table = bishop.table();
    for (machine, disk) in [(&bishop, &disks[0]), (&tower, &disks[1])] {
        assert_eq!(disk.file(Area::Table, PROGRAM), None);
        assert_eq!(machine.shell().seal(), Ok(true));
        let image = &machine.0.host.image;
        let shown = Request::Seal {
            program: named(PROGRAM),
            release: RELEASE,
            hash: image_hash(image),
        };
        assert_eq!(machine.saw(), shown);
        let package = disk.file(Area::Table, PROGRAM).unwrap();
        assert!(holds(&package, &table, image));
    }
}

#[test]
fn an_image_of_any_length_is_sealed_whole() {
    let disks = new_disks();
    let (mut bishop, _) = founders(&disks);
    let table = bishop.table();
    // Around where the seal and the parts end.
    for length in [1, 7000, 9000, 14_570, 14_571, 14_572, 100_000] {
        bishop.0.host.image = (0..length).map(|i: u32| (i % 253) as u8).collect();
        assert_eq!(bishop.shell().seal(), Ok(true));
        let package = disks[0].file(Area::Table, PROGRAM).unwrap();
        assert!(holds(&package, &table, &bishop.0.host.image), "{length}");
    }
    bishop.0.host.image.clear();
    assert_eq!(bishop.shell().seal(), Err(Trouble::NoImage));
}

#[test]
fn a_table_that_needs_more_seats_gets_no_seal_from_one() {
    let disks = new_disks();
    founders(&disks);
    let seats = [seat_of(11), seat_of(21), seat_of(31)];
    let mut bytes = [0; seal::MAX_TABLE];
    let table = RoundTable::new(2, 2, &seats).unwrap();
    let length = table.write(&mut bytes).unwrap();
    disks[0].plant(Area::Table, "table", &bytes[..length]);
    let bishop = Machine::new(&disks[0], 10);
    assert!(bishop.seated());
    assert_eq!(bishop.shell().seal(), Err(Trouble::MoreSeats));
    assert_eq!(bishop.times_asked(), 0);
}

#[test]
fn whoever_leaves_takes_everything_along() {
    let disks = new_disks();
    let (bishop, tower) = founders(&disks);
    assert_eq!(bishop.shell().seal(), Ok(true));
    assert_eq!(bishop.shell().leave(), Ok(true));
    assert_eq!(bishop.saw(), Request::Leave { seated: true });
    assert_eq!(bishop.shell().look(), Ok(None));
    for (area, file) in [
        (Area::Table, "table"),
        (Area::Table, "seat"),
        (Area::Table, PROGRAM),
        (Area::Seat, "seat"),
    ] {
        assert_eq!(disks[0].file(area, file), None);
    }
    for nothing in [bishop.shell().seal(), bishop.shell().leave()] {
        assert_eq!(nothing, Err(Trouble::NoTable));
    }
    // The ally has a Table still, where that seat is gone for good: whoever
    // had it can only go by it now.
    assert_eq!(tower.share("bishop"), Ok(Shared::NotYet));
    assert_eq!(bishop.share("tower"), UNSEATED);
    assert_eq!(bishop.shell().leave(), Ok(true));
    assert_eq!(bishop.saw(), Request::Leave { seated: false });
}

#[test]
fn the_secret_stays_where_only_he_can_read_it() {
    let disks = new_disks();
    let (bishop, _) = founders(&disks);
    assert_eq!(bishop.shell().seal(), Ok(true));
    let secret = [11; 32];
    assert_eq!(disks[0].file(Area::Seat, "seat").unwrap(), secret);
    for file in ["table", "seat", PROGRAM] {
        let bytes = disks[0].file(Area::Table, file).unwrap();
        assert!(!bytes.windows(16).any(|part| *part == secret[..16]));
    }
    for other in [badge::SHELL, badge::RAPHAEL, badge::GABRIEL, badge::CHECK] {
        let vault = bishop.0.files.0.instead(other);
        let found = vault.find(Area::Seat, &named("seat"));
        assert_eq!(found, Err(vault::Error::NotAllowed));
    }
}

/// Go through all of it, with a power cut after this many writes. Returns
/// whether it came to that.
fn cut_the_power(cut: usize) -> bool {
    let disks = new_disks();
    let (bishop, tower) = allies(&disks);
    assert_eq!(tower.share("bishop"), Ok(Shared::NotYet));
    disks[0].cut_after(cut);
    let day = || -> Result<(), Trouble> {
        bishop.share("tower")?;
        tower.share("bishop")?;
        bishop.shell().seal()?;
        bishop.shell().leave()?;
        // It gets another seat.
        bishop.share("tower").map(drop)
    };
    let (done, was_cut) = (day(), disks[0].is_cut());
    assert!(done.is_ok() || was_cut, "{done:?}");
    disks[0].cut_after(usize::MAX);

    // Whatever is there now, it holds together: a seat that others hear of is
    // one that can seal, and the two can have a Table.
    let mut bishop = Machine::new(&disks[0], 60);
    let mut tower = Machine::new(&disks[1], 70);
    bishop.castle("tower", &mut tower, "bishop");
    for _ in 0..2 {
        bishop.share("tower").unwrap();
        tower.share("bishop").unwrap();
    }
    assert_eq!(bishop.share("tower"), Ok(Shared::Already));
    assert!(bishop.table() == tower.table());
    if bishop.seated() {
        assert_eq!(bishop.shell().seal(), Ok(true));
        let package = disks[0].file(Area::Table, PROGRAM).unwrap();
        assert!(holds(&package, &bishop.table(), &bishop.0.host.image));
    }
    was_cut
}

#[test]
fn a_power_cut_at_any_moment_does_no_harm() {
    // That is a lot to sign, so several go at the same time.
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| while cut_the_power(next.fetch_add(1, Relaxed)) {});
        }
    });
    assert!(next.into_inner() > 20, "there is a lot to write");
}

#[test]
fn files_that_make_no_sense_can_be_left_behind() {
    for file in ["table", "seat"] {
        let disks = new_disks();
        founders(&disks);
        disks[0].plant(Area::Table, file, b"something else");
        let bishop = Machine::new(&disks[0], 60);
        let damaged = Err(Trouble::Vault(vault::Error::Damaged));
        assert_eq!(bishop.shell().look(), damaged);
        assert_eq!(bishop.shell().seal().err(), damaged.err());
        assert_eq!(bishop.shell().leave(), Ok(true));
        assert_eq!(bishop.shell().look(), Ok(None));
    }
    // Without a Table there is no need for it.
    let disks = new_disks();
    disks[0].plant(Area::Table, "seat", b"something else");
    founders(&disks);
}

#[test]
fn without_what_it_takes_he_says_why() {
    let disk = Disk::formatted();
    let alone = Machine::new(&disk, 10);
    let nobody = Err(Trouble::Ally(tidings::Trouble::NoAlly));
    assert_eq!(alone.share("tower"), nobody);
    assert_eq!(alone.shell().seal(), Err(Trouble::NoTable));
    assert_eq!(alone.shell().leave(), Err(Trouble::NoTable));

    let (no_disk, blank) = (None, Some(Disk::blank()));
    for (disk, why) in [
        (no_disk, vault::Error::NoDisk),
        (blank, vault::Error::Blank),
    ] {
        let mut machine = Machine::new(&Disk::formatted(), 10);
        machine.0.files = Asking::on(disk.as_ref(), badge::CHANCELLOR);
        assert_eq!(machine.shell().look(), Err(Trouble::Vault(why)));
        assert_eq!(machine.shell().seal(), Err(Trouble::Vault(why)));
    }
    let mut locked = Machine::new(&disk, 10);
    locked.0.files = Asking::locked(Some(&disk), badge::CHANCELLOR);
    let why = Err(Trouble::Vault(vault::Error::Locked));
    assert_eq!(locked.shell().look(), why);
}

#[test]
fn only_the_shell_may_ask() {
    let disks = new_disks();
    let (bishop, _) = founders(&disks);
    for who in [
        badge::RAPHAEL,
        badge::GABRIEL,
        badge::CHECK,
        badge::PORTER,
        0,
    ] {
        let stranger = Client(Here(&bishop, who));
        assert_eq!(stranger.look(), Err(Trouble::NotAllowed));
        assert_eq!(stranger.seal(), Err(Trouble::NotAllowed));
        assert_eq!(stranger.leave(), Err(Trouble::NotAllowed));
    }
    assert_eq!(bishop.times_asked(), 1);
}

/// Small random numbers, the same ones in every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16) as usize % n
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.below(256) as u8).collect()
    }
}

#[test]
fn nonsense_is_answered_with_an_error() {
    let disk = Disk::formatted();
    let machine = Machine::new(&disk, 10);
    let mut dice = Dice(1);
    for _ in 0..20_000 {
        let length = dice.below(MAX_QUESTION + 5);
        let mut question = dice.bytes(length);
        if let Some(kind) = question.first_mut() {
            *kind %= 6;
        }
        let mut answer = [0; MAX_ANSWER];
        let length = Here(&machine, badge::SHELL)
            .ask(&question, &mut answer)
            .unwrap();
        // Only these make sense: what is there, which is nothing.
        let sense = question == [0];
        assert_eq!(answer[..length] == [0], sense, "{question:?}");
    }
}

#[test]
fn a_request_reads_back_as_it_was_written() {
    let summary = Summary {
        seats: 8,
        needed: 3,
        seated: false,
    };
    let with = named("a-name-that-has-32-letters-in-it");
    let code = [7; 32];
    for request in [
        Request::Table {
            with,
            summary,
            code,
        },
        Request::Seal {
            program: with,
            release: RELEASE,
            hash: [9; 32],
        },
        Request::Leave { seated: true },
        Request::Leave { seated: false },
    ] {
        let mut room = [0; Request::MAX + 1];
        let length = request.write(&mut room).unwrap();
        assert!(length <= Request::MAX);
        assert_eq!(Request::read(&room[..length]), Some(request));
        for other in (0..length).chain([length + 1]) {
            assert_eq!(Request::read(&room[..other]), None);
        }
        assert_eq!(request.write(&mut room[..length - 1]), None);
    }
    let mut dice = Dice(2);
    for _ in 0..50_000 {
        let length = dice.below(Request::MAX + 2);
        let mut bytes = dice.bytes(length);
        if let Some(kind) = bytes.first_mut() {
            *kind %= 5;
        }
        if let Some(request) = Request::read(&bytes) {
            let mut room = [0; Request::MAX];
            let length = request.write(&mut room).unwrap();
            assert_eq!(room[..length], bytes);
        }
    }
}
