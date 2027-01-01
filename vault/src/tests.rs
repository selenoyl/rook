use crate::client::{Ask, Client};
use crate::directory::MAX_UPLOADS;
use crate::directory::for_tests::{COPY, ENTRY_LEN, FIRST, crc, vouch};
use crate::service::{MAX_MESSAGE, PART, Question, Service};
use crate::testing::{PASSWORD, format, open, random, smith};
use crate::{
    Area, BLOCK, BlockDevice, DATA, Error, Locksmith, MAX_FILES, MAX_NAME, MAX_PASSWORD,
    MIN_BLOCKS, MIN_PASSWORD, Name, SpareKey, Vault,
};
use abi::badge;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

type Block = [u8; BLOCK];

/// What the disk was told to do, in order.
#[derive(Clone)]
enum Event {
    Write(u64, Box<Block>),
    Flush,
}

/// A disk in memory that remembers every write.
#[derive(Clone, Default)]
struct Ram {
    blocks: Vec<Block>,
    events: Vec<Event>,
    /// Fail every write and flush once this many events have happened. What
    /// was written since the last flush is then lost.
    breaks_after: Option<usize>,
    /// What the blocks written since the last flush held before.
    unsettled: Vec<(u64, Block)>,
    /// Fail to read these.
    unreadable: Vec<u64>,
}

impl Ram {
    fn blank(blocks: usize) -> Ram {
        Ram {
            blocks: vec![[0; BLOCK]; blocks],
            ..Ram::default()
        }
    }

    fn event(&mut self, event: Event) -> Result<(), Error> {
        if self.breaks_after.is_some_and(|n| self.events.len() >= n) {
            while let Some((at, before)) = self.unsettled.pop() {
                self.blocks[at as usize] = before;
            }
            return Err(Error::Device);
        }
        self.events.push(event);
        Ok(())
    }
}

impl BlockDevice for Ram {
    fn blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_block(&mut self, at: u64, buf: &mut Block) -> Result<(), Error> {
        if self.unreadable.contains(&at) {
            return Err(Error::Device);
        }
        *buf = *self.blocks.get(at as usize).ok_or(Error::Device)?;
        Ok(())
    }

    fn write_block(&mut self, at: u64, buf: &Block) -> Result<(), Error> {
        self.event(Event::Write(at, Box::new(*buf)))?;
        let block = self.blocks.get_mut(at as usize).ok_or(Error::Device)?;
        self.unsettled.push((at, *block));
        *block = *buf;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.event(Event::Flush)?;
        self.unsettled.clear();
        Ok(())
    }
}

/// A small generator of numbers, so that every run is the same.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

fn name(text: &str) -> Name {
    Name::new(text.as_bytes()).unwrap()
}

/// Put a whole file, in parts of `part` bytes.
fn put(
    vault: &mut Vault,
    disk: &mut Ram,
    slot: usize,
    file: (Area, &str),
    bytes: &[u8],
) -> Result<(), Error> {
    vault.begin(slot, file.0, &name(file.1), bytes.len() as u64)?;
    for (i, part) in bytes.chunks(PART).enumerate() {
        vault.put(disk, slot, (i * PART) as u64, part)?;
    }
    vault.commit(disk, slot)
}

fn get(vault: &Vault, disk: &mut Ram, file: (Area, &str)) -> Result<Vec<u8>, Error> {
    let file = vault.find(file.0, &name(file.1))?;
    let mut bytes = vec![0; file.length as usize + 10];
    let length = vault.read(disk, &file, 0, &mut bytes)?;
    bytes.truncate(length);
    Ok(bytes)
}

/// Everything in the Vault.
type Contents = BTreeMap<(u8, String), Vec<u8>>;

fn try_contents(vault: &Vault, disk: &mut Ram) -> Result<Contents, Error> {
    vault
        .files()
        .map(|file| {
            let bytes = get(vault, disk, (file.area, file.name.as_str()))?;
            Ok(((file.area as u8, file.name.to_string()), bytes))
        })
        .collect()
}

fn contents(vault: &Vault, disk: &mut Ram) -> Contents {
    try_contents(vault, disk).unwrap()
}

#[test]
fn the_checksum_is_the_usual_crc32() {
    assert_eq!(crc(b"123456789"), 0xCBF4_3926);
}

#[test]
fn files_of_any_size_come_back_whole_after_opening_again() {
    let mut disk = Ram::blank(2048);
    let (mut vault, _) = format(&mut disk).unwrap();
    let mut dice = Dice(1);
    let sizes = [0, 1, 495, 496, 497, PART - 1, PART, PART + 1, 300_000];
    let files: Vec<_> = sizes.iter().map(|&n| (n, dice.bytes(n))).collect();
    for (size, bytes) in &files {
        put(
            &mut vault,
            &mut disk,
            0,
            (Area::Home, &format!("f{size}")),
            bytes,
        )
        .unwrap();
    }
    let mut vault = open(&mut disk).unwrap();
    for (size, bytes) in &files {
        let got = get(&vault, &mut disk, (Area::Home, &format!("f{size}"))).unwrap();
        assert!(got == *bytes, "the file of {size} bytes");
    }
    // Any part of the largest one.
    let file = vault.find(Area::Home, &name("f300000")).unwrap();
    for _ in 0..200 {
        let (offset, length) = (dice.below(301_000), dice.below(3000));
        let mut out = vec![0; length];
        let read = vault
            .read(&mut disk, &file, offset as u64, &mut out)
            .unwrap();
        let want = &files[8].1[offset.min(300_000)..(offset + length).min(300_000)];
        assert!(out[..read] == *want);
    }
    // Replace one, remove one.
    put(&mut vault, &mut disk, 0, (Area::Home, "f496"), b"shorter").unwrap();
    vault.remove(&mut disk, Area::Home, &name("f497")).unwrap();
    let vault = open(&mut disk).unwrap();
    assert_eq!(
        get(&vault, &mut disk, (Area::Home, "f496")).unwrap(),
        b"shorter"
    );
    assert_eq!(
        get(&vault, &mut disk, (Area::Home, "f497")),
        Err(Error::NotFound)
    );
    assert_eq!(vault.files().count(), sizes.len() - 1);
}

#[test]
fn areas_keep_the_same_name_apart() {
    let mut disk = Ram::blank(512);
    let (mut vault, _) = format(&mut disk).unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "x"), b"mine").unwrap();
    put(&mut vault, &mut disk, 0, (Area::Ledger, "x"), b"his").unwrap();
    assert_eq!(get(&vault, &mut disk, (Area::Home, "x")).unwrap(), b"mine");
    assert_eq!(get(&vault, &mut disk, (Area::Ledger, "x")).unwrap(), b"his");
}

#[test]
fn the_disk_can_be_filled_and_emptied() {
    let mut disk = Ram::blank(MIN_BLOCKS as usize);
    let (mut vault, _) = format(&mut disk).unwrap();
    let capacity = vault.capacity();
    assert_eq!(capacity, MIN_BLOCKS - FIRST as u64);
    assert_eq!(vault.free_blocks(), capacity);
    let all = vec![7; capacity as usize * DATA];
    put(&mut vault, &mut disk, 0, (Area::Home, "all"), &all).unwrap();
    assert_eq!(vault.free_blocks(), 0);
    let one_more = put(&mut vault, &mut disk, 0, (Area::Home, "more"), b"x");
    assert_eq!(one_more, Err(Error::NoSpace));
    // An empty file needs no room but an entry.
    put(&mut vault, &mut disk, 0, (Area::Home, "empty"), b"").unwrap();
    vault.remove(&mut disk, Area::Home, &name("all")).unwrap();
    assert_eq!(vault.free_blocks(), capacity);
    assert_eq!(
        vault.begin(0, Area::Home, &name("huge"), u64::MAX),
        Err(Error::NoSpace)
    );
}

#[test]
fn the_directory_can_be_filled() {
    let mut disk = Ram::blank(512);
    let (mut vault, _) = format(&mut disk).unwrap();
    for i in 0..MAX_FILES {
        put(&mut vault, &mut disk, 0, (Area::Home, &format!("{i}")), b"").unwrap();
    }
    let full = put(&mut vault, &mut disk, 0, (Area::Home, "one-more"), b"");
    assert_eq!(full, Err(Error::DirectoryFull));
    // Replacing one still works, even so.
    put(&mut vault, &mut disk, 0, (Area::Home, "17"), b"new").unwrap();
    let vault = open(&mut disk).unwrap();
    assert_eq!(vault.files().count(), MAX_FILES);
    assert_eq!(get(&vault, &mut disk, (Area::Home, "17")).unwrap(), b"new");
}

#[test]
fn a_file_can_use_scattered_room_but_not_dust() {
    let mut disk = Ram::blank(MIN_BLOCKS as usize);
    let (mut vault, _) = format(&mut disk).unwrap();
    let capacity = vault.capacity() as usize;
    for i in 0..capacity {
        put(
            &mut vault,
            &mut disk,
            0,
            (Area::Home, &format!("{i}")),
            b"x",
        )
        .unwrap();
    }
    // Eight free blocks, none next to another.
    for i in (0..16).step_by(2) {
        vault
            .remove(&mut disk, Area::Home, &name(&format!("{i}")))
            .unwrap();
    }
    let bytes = Dice(2).bytes(8 * DATA);
    put(&mut vault, &mut disk, 0, (Area::Home, "scattered"), &bytes).unwrap();
    let mut vault = open(&mut disk).unwrap();
    assert!(get(&vault, &mut disk, (Area::Home, "scattered")).unwrap() == bytes);
    // Nine, and a file of nine blocks: there is room, but in too many pieces.
    for i in (20..38).step_by(2) {
        vault
            .remove(&mut disk, Area::Home, &name(&format!("{i}")))
            .unwrap();
    }
    assert_eq!(vault.free_blocks(), 9);
    assert_eq!(
        vault.begin(0, Area::Home, &name("dust"), 9 * DATA as u64),
        Err(Error::NoSpace)
    );
}

#[test]
fn an_upload_must_be_complete_and_in_order() {
    let mut disk = Ram::blank(512);
    let (mut vault, _) = format(&mut disk).unwrap();
    let file = (Area::Home, "f");
    put(&mut vault, &mut disk, 0, file, b"old").unwrap();
    assert_eq!(vault.commit(&mut disk, 0), Err(Error::BadUpload));
    assert_eq!(vault.put(&mut disk, 0, 0, b"x"), Err(Error::BadUpload));

    let block = [1; DATA];
    vault.begin(0, Area::Home, &name("f"), 1000).unwrap();
    assert_eq!(
        vault.put(&mut disk, 0, 0, &block[..100]),
        Err(Error::BadUpload)
    );
    assert_eq!(vault.put(&mut disk, 0, 496, &block), Err(Error::BadUpload));
    assert_eq!(
        vault.put(&mut disk, 0, 0, &[1; 1001]),
        Err(Error::BadUpload)
    );
    vault.put(&mut disk, 0, 0, &block).unwrap();
    assert_eq!(vault.put(&mut disk, 0, 0, &block), Err(Error::BadUpload));
    assert_eq!(vault.put(&mut disk, 1, 0, &block), Err(Error::BadUpload));
    // Short of the end, it doesn't become the file.
    assert_eq!(vault.commit(&mut disk, 0), Err(Error::BadUpload));
    assert_eq!(get(&vault, &mut disk, file).unwrap(), b"old");
}

#[test]
fn uploads_dont_disturb_each_other() {
    let mut disk = Ram::blank(512);
    let (mut vault, _) = format(&mut disk).unwrap();
    let files: Vec<_> = (0..MAX_UPLOADS)
        .map(|i| vec![i as u8 + 1; 4 * DATA])
        .collect();
    for (slot, _) in files.iter().enumerate() {
        vault
            .begin(slot, Area::Home, &name(&format!("{slot}")), 4 * DATA as u64)
            .unwrap();
    }
    let taken = 4 * MAX_UPLOADS as u64;
    assert_eq!(vault.free_blocks(), vault.capacity() - taken);
    for part in 0..4 {
        for (slot, bytes) in files.iter().enumerate() {
            let offset = part * DATA;
            vault
                .put(&mut disk, slot, offset as u64, &bytes[offset..][..DATA])
                .unwrap();
        }
    }
    for slot in 0..files.len() {
        vault.commit(&mut disk, slot).unwrap();
    }
    for (slot, bytes) in files.iter().enumerate() {
        assert!(get(&vault, &mut disk, (Area::Home, &format!("{slot}"))).unwrap() == *bytes);
    }
}

/// Cut the power at every moment of a busy run, with the writes the disk
/// hadn't yet been told to finish landing or not as chance has it. Every time
/// the Vault must open, with everything as it was before or after the change
/// that was under way.
#[test]
fn a_power_cut_at_any_moment_loses_nothing_that_was_done() {
    let blank = Ram::blank(400);
    let mut disk = blank.clone();
    let mut dice = Dice(3);
    let (mut vault, _) = format(&mut disk).unwrap();
    // What the Vault held after each step, and when that step was done.
    let mut steps = vec![(disk.events.len(), Contents::new())];
    for step in 0..60 {
        if step % 7 == 6 {
            vault = open(&mut disk).unwrap();
        }
        let file = format!("f{}", dice.below(9));
        let gone = step % 5 == 4 && vault.remove(&mut disk, Area::Home, &name(&file)).is_ok();
        if !gone {
            let size = dice.below(6000);
            let bytes = dice.bytes(size);
            put(&mut vault, &mut disk, 0, (Area::Home, &file), &bytes).unwrap();
        }
        steps.push((disk.events.len(), contents(&vault, &mut disk)));
    }

    let events = core::mem::take(&mut disk.events);
    let mut settled = blank;
    let mut waiting: Vec<(u64, Box<Block>)> = Vec::new();
    for (now, event) in events.iter().enumerate() {
        match event {
            Event::Write(at, bytes) => waiting.push((*at, bytes.clone())),
            Event::Flush => {
                for (at, bytes) in waiting.drain(..) {
                    settled.blocks[at as usize] = *bytes;
                }
            }
        }
        // Formatting comes before the first step.
        let done = steps.iter().rposition(|&(when, _)| when <= now + 1);
        // More often where the order of the last few writes matters most.
        let tries = if waiting.len() < 4 { 4 } else { 1 };
        for _ in 0..tries {
            let mut after = settled.clone();
            for (at, bytes) in &waiting {
                if dice.below(2) == 0 {
                    after.blocks[*at as usize] = **bytes;
                }
            }
            match (open(&mut after), done) {
                (Ok(vault), Some(done)) => {
                    let found = contents(&vault, &mut after);
                    let was = found == steps[done].1;
                    let is_next = steps.get(done + 1).is_some_and(|(_, next)| found == *next);
                    assert!(was || is_next, "after event {now}, step {done}");
                }
                (Ok(vault), None) => assert_eq!(vault.files().count(), 0),
                // Cut short while formatting, the disk counts as blank.
                (Err(e), None) => assert_eq!(e, Error::Blank),
                (Err(e), Some(_)) => panic!("after event {now}: {e}"),
            }
        }
    }
}

#[test]
fn a_bad_block_in_one_copy_of_the_directory_is_survived() {
    let mut disk = Ram::blank(512);
    let (mut vault, _) = format(&mut disk).unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "a"), b"1").unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "b"), b"2").unwrap();
    for copy in 0..2 {
        disk.unreadable = vec![(copy * COPY + 1) as u64];
        let vault = open(&mut disk).unwrap();
        assert_eq!(get(&vault, &mut disk, (Area::Home, "a")).unwrap(), b"1");
    }
    disk.unreadable = vec![1, COPY as u64 + 1];
    assert_eq!(open(&mut disk).err(), Some(Error::Device));
}

/// A disk that holds something else must not be written to, whatever anyone
/// asks.
#[test]
fn a_disk_that_holds_something_else_is_left_alone() {
    for at in [0, 1, 63, FIRST - 1, 4096 - FIRST, 4095] {
        let mut disk = Ram::blank(4096);
        disk.blocks[at][510] = 0x55;
        assert_eq!(open(&mut disk).err(), Some(Error::Foreign));
        assert_eq!(format(&mut disk).err(), Some(Error::Foreign));
        let before = disk.blocks.clone();
        let mut service = service(Some(disk));
        let mut room = [0; MAX_MESSAGE];
        let mut dice = Dice(4);
        for _ in 0..500 {
            let mut question = [0; MAX_MESSAGE];
            let length = random_question(&mut dice).write(&mut question).unwrap();
            let who = 1 + dice.below(5) as u64;
            service.answer(who, &question[..length], &mut room);
            let refused = [Error::Foreign, Error::NotAllowed, Error::BadQuestion];
            assert!(refused.iter().any(|&why| room[0] == why as u8) || length == 1);
        }
        let disk = service.into_disk().unwrap();
        assert!(before == disk.blocks && disk.events.is_empty());
    }
}

#[test]
fn what_the_disk_holds_is_told_apart() {
    assert_eq!(open(&mut Ram::blank(255)).err(), Some(Error::TooSmall));
    assert_eq!(format(&mut Ram::blank(255)).err(), Some(Error::TooSmall));
    assert_eq!(open(&mut Ram::blank(256)).err(), Some(Error::Blank));
    let mut disk = Ram::blank(256);
    format(&mut disk).unwrap();
    disk.blocks[5][0] = 1;
    disk.blocks[COPY + 5][0] = 1;
    assert_eq!(open(&mut disk).err(), Some(Error::Damaged));
    // A Vault copied to a smaller disk has lost its end.
    let mut disk = Ram::blank(300);
    format(&mut disk).unwrap();
    disk.blocks.truncate(299);
    assert_eq!(open(&mut disk).err(), Some(Error::Damaged));
}

/// Directories that make no sense, though whoever wrote them had the key:
/// nothing they say may lead outside the disk or into another file, or make
/// the Vault panic.
#[test]
fn a_directory_that_lies_is_refused() {
    let mut disk = Ram::blank(512);
    let (mut vault, _) = format(&mut disk).unwrap();
    for i in 0..6 {
        put(
            &mut vault,
            &mut disk,
            0,
            (Area::Home, &format!("f{i}")),
            &[i; 1450],
        )
        .unwrap();
    }
    // Open it after a change to the entries.
    let open_with = |change: &dyn Fn(&mut [u8])| {
        let mut disk = disk.clone();
        let mut vault = open(&mut disk).unwrap();
        change(vault.entries_mut());
        vault.store_anyway(&mut disk);
        open(&mut disk).and_then(|vault| try_contents(&vault, &mut disk))
    };
    assert_eq!(open_with(&|_| ()).unwrap().len(), 6);

    let refused = |i: usize, at: usize, bytes: &[u8]| {
        let change = |all: &mut [u8]| {
            all[i * ENTRY_LEN + at..][..bytes.len()].copy_from_slice(bytes);
        };
        open_with(&change).err() == Some(Error::Altered)
    };
    let word = |n: u32| n.to_le_bytes();
    assert!(refused(0, 0, b"/"), "a bad name");
    assert!(refused(0, 9, b"x"), "a name with a gap");
    assert!(refused(0, 32, &[9]), "no such area");
    assert!(refused(0, 33, &[1]), "a byte that must be zero");
    assert!(refused(0, 40, &word(1489)), "longer than its blocks");
    assert!(refused(0, 40, &word(992)), "shorter than its blocks");
    assert!(
        refused(0, 88, &word(FIRST as u32 - 1)),
        "blocks in the directory"
    );
    assert!(refused(0, 88, &word(510)), "blocks past the end");
    assert!(refused(0, 88, &word(u32::MAX)), "blocks that wrap");
    assert!(refused(0, 96, &word(400)), "a start without a count");
    assert!(refused(0, 0, b"f1"), "the same name twice");
    let other = open_with(&|all| {
        let (first, second) = all.split_at_mut(ENTRY_LEN);
        first[88..][..8].copy_from_slice(&second[88..][..8]);
    });
    assert_eq!(other, Err(Error::Altered), "another file's blocks");

    // And anything else.
    let mut dice = Dice(5);
    for _ in 0..2000 {
        let changes: Vec<_> = (0..=dice.below(3))
            .map(|_| {
                let bytes = match dice.below(3) {
                    0 => vec![dice.next() as u8],
                    1 => vec![0xff; 4],
                    _ => vec![1 << dice.below(8)],
                };
                (dice.below(7 * ENTRY_LEN - bytes.len()), bytes)
            })
            .collect();
        let opened = open_with(&|all| {
            for (at, bytes) in &changes {
                all[*at..][..bytes.len()].copy_from_slice(bytes);
            }
        });
        // With another key, or other blocks, a file is not what it was.
        if let Err(why) = opened {
            assert_eq!(why, Error::Altered);
        }
    }
}

fn random_area(dice: &mut Dice) -> Area {
    Area::ALL[dice.below(Area::ALL.len())]
}

fn random_question(dice: &mut Dice) -> Question<'static> {
    static PARTS: [u8; PART] = [0xab; PART];
    const PASSWORDS: [&[u8]; 4] = [PASSWORD, b"", b"short", b"another password"];
    let area = random_area(dice);
    let password = PASSWORDS[dice.below(4)];
    let name = name(["a", "b", "longer.name", "x"][dice.below(4)]);
    let length = [0, 1, 496, 1000, 5000, 70_000][dice.below(6)];
    match dice.below(14) {
        0 => Question::Info,
        1 => Question::List {
            area,
            from: dice.below(300) as u16,
        },
        2 => Question::Find { area, name },
        3 => Question::Read {
            area,
            name,
            stamp: dice.below(50) as u64,
            offset: dice.below(6000) as u64,
            length: dice.next() as u16,
        },
        4 => Question::Begin { area, name, length },
        5 => Question::Put {
            offset: (dice.below(3) * PART) as u64,
            part: &PARTS[..length.min(PART as u64) as usize],
        },
        6 => Question::Commit,
        7 => Question::Remove { area, name },
        8 => Question::Format { password },
        9 => Question::Unlock { password },
        10 => Question::Lock,
        11 => Question::SetPassword {
            old: password,
            new: PASSWORDS[dice.below(4)],
        },
        12 => Question::NewSpare { password },
        _ => Question::Recognize { password },
    }
}

#[test]
fn questions_read_back_as_they_were_written() {
    let mut dice = Dice(6);
    for _ in 0..5000 {
        let question = random_question(&mut dice);
        let mut bytes = [0; MAX_MESSAGE];
        let length = question.write(&mut bytes).unwrap();
        assert!(Question::read(&bytes[..length]) == Some(question));
        // Anything more or less is not a question, except that a part of a
        // file may be of any length.
        if !matches!(question, Question::Put { .. }) {
            assert!(Question::read(&bytes[..length + 1]).is_none());
            assert!(Question::read(&bytes[..length - 1]).is_none());
        }
        assert_eq!(question.write(&mut bytes[..length - 1]), None);
    }
}

#[test]
fn nonsense_is_answered_with_an_error_and_never_a_panic() {
    let mut disk = Ram::blank(400);
    format(&mut disk).unwrap();
    let mut service = service(Some(disk));
    let mut room = [0; MAX_MESSAGE];
    let mut dice = Dice(7);
    let mut password = PASSWORD.to_vec();
    for round in 0..40_000 {
        let question = match round % 2 {
            0 => {
                let length = dice.below(40);
                dice.bytes(length)
            }
            _ => {
                let mut bytes = [0; MAX_MESSAGE];
                let length = random_question(&mut dice).write(&mut bytes).unwrap();
                let at = dice.below(length);
                bytes[at] ^= 1 << dice.below(8);
                bytes[..length].to_vec()
            }
        };
        let length = service.answer(dice.below(8) as u64, &question, &mut room);
        assert!(room[0] == 0 || (length == 1 && Error::from_byte(room[0]).is_some()));
        // Even that can be a password.
        if let (0, Some(Question::SetPassword { new, .. })) = (room[0], Question::read(&question)) {
            password = new.to_vec();
        }
    }
    // It still holds together.
    assert_eq!(opens(&service.into_disk().unwrap(), &password), Ok(()));
}

/// The service on a disk, which it hasn't opened yet.
fn service(disk: Option<Ram>) -> Service<'static, Ram> {
    let memory = vec![[0; _]; 32].leak();
    Service::new(disk, Locksmith { random, memory })
}

/// The service, shared by the clients of a test. Each has its own badge.
type Shared = Rc<RefCell<Service<'static, Ram>>>;

struct As(u64, Shared);

impl Ask for As {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut whole = [0; MAX_MESSAGE];
        let length = self.1.borrow_mut().answer(self.0, question, &mut whole);
        room.get_mut(..length)?.copy_from_slice(&whole[..length]);
        Some(length)
    }
}

const BADGES: [u64; 6] = [
    badge::SHELL,
    badge::RAPHAEL,
    badge::GABRIEL,
    badge::CHECK,
    badge::CHANCELLOR,
    badge::PORTER,
];

fn clients(disk: Ram) -> (Shared, [Client<As>; 6]) {
    let service = Rc::new(RefCell::new(service(Some(disk))));
    let clients = BADGES.map(|badge| Client(As(badge, service.clone())));
    (service, clients)
}

/// The clients of a new Vault that is open.
fn clients_of_new(blocks: usize) -> (Shared, [Client<As>; 6]) {
    let (service, clients) = clients(Ram::blank(blocks));
    clients[5].format(PASSWORD).unwrap();
    (service, clients)
}

#[test]
fn a_program_reaches_only_its_own_areas() {
    let (_, everyone) = clients(Ram::blank(512));
    let [shell, others @ .., porter] = &everyone;
    let f = name("f");
    assert_eq!(shell.info(), Err(Error::Blank));
    // Only the porter sees passwords, and has a say in what opens the Vault.
    for other in others.iter().chain([shell]) {
        let refused = Some(Error::NotAllowed);
        assert!(other.format(PASSWORD).err() == refused);
        assert!(other.unlock(PASSWORD).err() == refused);
        assert!(other.lock().err() == refused);
        assert!(other.set_password(PASSWORD, PASSWORD).err() == refused);
        assert!(other.new_spare(PASSWORD).err() == refused);
        assert!(other.recognize(PASSWORD).err() == refused);
    }
    porter.format(PASSWORD).unwrap();
    let again = porter.format(PASSWORD).err();
    assert_eq!(again, Some(Error::Foreign), "a Vault isn't blank");

    // Who may read and who may write, area by area.
    let rights: [(Area, [&str; 6]); Area::ALL.len()] = [
        (Area::Home, ["rw", "", "", "rw", "", ""]),
        (Area::Releases, ["", "rw", "r", "", "", ""]),
        (Area::Ledger, ["", "rw", "", "", "", ""]),
        (Area::Keys, ["", "", "rw", "", "", ""]),
        (Area::Table, ["", "r", "r", "", "rw", ""]),
        (Area::Seat, ["", "", "", "", "rw", ""]),
    ];
    for (area, rights) in rights {
        // Whoever may put a file there does.
        for (client, rights) in everyone.iter().zip(rights) {
            let want = match rights.contains('w') {
                true => Ok(()),
                false => Err(Error::NotAllowed),
            };
            assert_eq!(client.save(area, &f, b"text"), want);
        }
        for (client, rights) in everyone.iter().zip(rights) {
            let may = rights.contains('r');
            let mut room = [0; 10];
            let refused = Err(Error::NotAllowed);
            let want: Result<&[u8], Error> = if may { Ok(b"text") } else { refused };
            assert_eq!(client.load(area, &f, &mut room), want);
            assert_eq!(client.list(area, |_| ()).is_ok(), may);
            assert_eq!(client.find(area, &f).is_ok(), may);
            if !rights.contains('w') {
                assert_eq!(client.remove(area, &f), Err(Error::NotAllowed));
            }
        }
    }
    // A badge nobody has.
    let stranger = Client(As(99, shell.0.1.clone()));
    assert_eq!(stranger.find(Area::Home, &f), Err(Error::NotAllowed));
    assert_eq!(stranger.put(0, b"x"), Err(Error::NotAllowed));
    assert_eq!(stranger.commit(), Err(Error::NotAllowed));
}

#[test]
fn a_reader_hears_when_the_file_is_replaced() {
    let (_, [shell, _, _, check, ..]) = clients_of_new(512);
    let f = name("f");
    shell.save(Area::Home, &f, &[1; 1000]).unwrap();
    let found = check.find(Area::Home, &f).unwrap();
    let mut room = [0; 600];
    assert_eq!(check.read(&found, 0, &mut room), Ok(600));
    shell.save(Area::Home, &f, &[2; 1000]).unwrap();
    assert_eq!(check.read(&found, 600, &mut room), Err(Error::Changed));
    // Even by the very same bytes, or after it was gone for a while.
    let found = check.find(Area::Home, &f).unwrap();
    shell.remove(Area::Home, &f).unwrap();
    assert_eq!(check.read(&found, 0, &mut room), Err(Error::NotFound));
    shell.save(Area::Home, &f, &[2; 1000]).unwrap();
    assert_eq!(check.read(&found, 0, &mut room), Err(Error::Changed));
    let mut small = [0; 999];
    assert_eq!(shell.load(Area::Home, &f, &mut small), Err(Error::TooLong));
}

/// Two clients do as they please, and each step is checked against a plain
/// map that does the same.
#[test]
fn it_does_what_a_plain_map_would() {
    let (service, [shell, _, _, check, ..]) = clients_of_new(700);
    let mut map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut dice = Dice(8);
    for _ in 0..1500 {
        let client = if dice.below(2) == 0 { &shell } else { &check };
        let file = format!("file{}", dice.below(12));
        match dice.below(4) {
            0 => {
                let want = map.remove(&file).map(|_| ()).ok_or(Error::NotFound);
                assert_eq!(client.remove(Area::Home, &name(&file)), want);
            }
            1 | 2 => {
                let size = dice.below(30_000);
                let bytes = dice.bytes(size);
                match client.save(Area::Home, &name(&file), &bytes) {
                    Ok(()) => drop(map.insert(file, bytes)),
                    Err(e) => assert_eq!(e, Error::NoSpace),
                }
            }
            _ => {
                let mut room = vec![0; 30_000];
                let got = client.load(Area::Home, &name(&file), &mut room);
                let want = map.get(&file).map(Vec::as_slice).ok_or(Error::NotFound);
                assert!(got.as_deref() == want.as_deref().map_err(|e| e));
            }
        }
    }
    let mut listed = BTreeMap::new();
    let mut add = |file: &crate::service::Listed| {
        listed.insert(file.name.to_string(), file.length as usize);
    };
    shell.list(Area::Home, &mut add).unwrap();
    let want: BTreeMap<_, _> = map.iter().map(|(k, v)| (k.clone(), v.len())).collect();
    assert_eq!(listed, want);
    let used: usize = map.values().map(|v| v.len().div_ceil(DATA)).sum();
    let info = shell.info().unwrap();
    assert_eq!(info.capacity - info.free, (used * DATA) as u64);
    assert_eq!(info.files, map.len() as u64);
    drop(service);
}

#[test]
fn a_long_list_comes_in_parts() {
    let (_, [shell, ..]) = clients_of_new(512);
    let long = |i: usize| format!("{i:0>MAX_NAME$}");
    for i in 0..MAX_FILES {
        shell.save(Area::Home, &name(&long(i)), b"").unwrap();
    }
    let mut seen = Vec::new();
    shell
        .list(Area::Home, |file| seen.push(file.name.to_string()))
        .unwrap();
    assert!(seen.iter().enumerate().all(|(i, name)| *name == long(i)));
    assert_eq!(seen.len(), MAX_FILES);
}

/// The disk stops working at each moment in turn. Whatever was done stays,
/// what was not may be missing but never wrong, and after the disk recovers
/// the Vault goes on.
#[test]
fn a_disk_that_fails_in_the_middle_does_no_harm() {
    let mut fresh = Ram::blank(512);
    format(&mut fresh).unwrap();
    fresh.events.clear();
    for breaks_after in (0..200).chain((200..620).step_by(5)) {
        let mut disk = fresh.clone();
        disk.breaks_after = Some(breaks_after);
        let (service, [shell, .., porter]) = clients(disk);
        porter.unlock(PASSWORD).unwrap();
        let mut done = Vec::new();
        for i in 1..8 {
            match shell.save(Area::Home, &name(&format!("f{i}")), &[i; 700]) {
                Ok(()) => done.push(i),
                Err(e) => assert_eq!(e, Error::Device),
            }
        }
        service.borrow_mut().disk_mut().unwrap().breaks_after = None;
        shell.save(Area::Home, &name("f8"), &[8; 700]).unwrap();
        done.push(8);

        let mut disk = service.borrow_mut().disk_mut().unwrap().clone();
        let vault = open(&mut disk).unwrap();
        let found = contents(&vault, &mut disk);
        for i in done {
            assert!(found.contains_key(&(Area::Home as u8, format!("f{i}"))));
        }
        for ((_, file), bytes) in found {
            let i: u8 = file[1..].parse().unwrap();
            assert!(bytes == [i; 700], "{file}, broken after {breaks_after}");
        }
    }
}

#[test]
fn a_disk_that_could_not_be_read_gets_another_try() {
    let mut disk = Ram::blank(512);
    format(&mut disk).unwrap();
    disk.unreadable = (0..512).collect();
    let (service, [shell, .., porter]) = clients(disk);
    assert_eq!(shell.info(), Err(Error::Device));
    assert_eq!(porter.unlock(PASSWORD), Err(Error::BadQuestion));
    service.borrow_mut().disk_mut().unwrap().unreadable.clear();
    assert_eq!(shell.info(), Err(Error::Locked));
    porter.unlock(PASSWORD).unwrap();
    assert_eq!(shell.info().unwrap().files, 0);

    // The same with an open one: it fails to write, and then to read.
    let f = name("f");
    let fail = |writes: bool, reads: bool| {
        let mut service = service.borrow_mut();
        let disk = service.disk_mut().unwrap();
        disk.breaks_after = writes.then_some(0);
        disk.unreadable = if reads {
            (0..512).collect()
        } else {
            Vec::new()
        };
    };
    fail(true, true);
    assert_eq!(shell.save(Area::Home, &f, b""), Err(Error::Device));
    fail(false, false);
    assert_eq!(shell.save(Area::Home, &f, b""), Err(Error::Device));
    assert_eq!(shell.info().unwrap().files, 0, "it needs no password again");
    shell.save(Area::Home, &f, b"").unwrap();
}

/// Whether this opens the Vault on a copy of the disk.
fn opens(disk: &Ram, password: &[u8]) -> Result<(), Error> {
    let mut disk = disk.clone();
    smith(|smith| Vault::open(&mut disk, password, smith)).map(drop)
}

#[test]
fn only_the_password_and_the_spare_key_open_it() {
    let mut disk = Ram::blank(512);
    let (_, spare) = format(&mut disk).unwrap();
    let wrong = Err(Error::WrongPassword);
    assert_eq!(opens(&disk, PASSWORD), Ok(()));
    for other in [&b""[..], b"open sesam", b"open sesame ", b"Open sesame"] {
        assert_eq!(opens(&disk, other), wrong);
    }

    // However someone types it.
    let shown = spare.to_string();
    assert_eq!(shown.len(), 29);
    assert!(shown.split('-').all(|group| group.len() == 5));
    let plain = shown.replace('-', "");
    for typed in [
        shown.clone(),
        shown.to_lowercase(),
        shown.replace('-', " "),
        plain.clone(),
        format!(" {plain} "),
        plain.replace('0', "o").replace('1', "l"),
        plain.replace('0', "O").replace('1', "I"),
    ] {
        assert_eq!(opens(&disk, typed.as_bytes()), Ok(()), "{typed}");
    }
    let mut other = plain.clone().into_bytes();
    other[24] = if other[24] == b'7' { b'8' } else { b'7' };
    assert_eq!(opens(&disk, &other), wrong);
    assert_eq!(opens(&disk, &plain.as_bytes()[..24]), wrong);
    assert_eq!(opens(&disk, format!("{plain}0").as_bytes()), wrong);
    assert_eq!(opens(&disk, format!("{}U", &plain[..24]).as_bytes()), wrong);
}

/// It has 25 letters, each of which a spare key could have too.
#[test]
fn a_password_may_look_like_a_spare_key() {
    let password = b"correcthorsebatterystaple";
    assert!(SpareKey::read(password).is_some());
    let mut disk = Ram::blank(512);
    let (_, spare) = smith(|smith| Vault::format(&mut disk, password, smith)).unwrap();
    assert_eq!(opens(&disk, password), Ok(()));
    assert_eq!(opens(&disk, spare.as_bytes()), Ok(()));
    // Close to it doesn't count, as it would for a spare key.
    let wrong = Err(Error::WrongPassword);
    assert_eq!(opens(&disk, b"CORRECTHORSEBATTERYSTAPLE"), wrong);
}

#[test]
fn a_password_has_a_sensible_length() {
    let of = |length: usize| vec![b'x'; length];
    for (length, good) in [
        (0, false),
        (MIN_PASSWORD - 1, false),
        (MIN_PASSWORD, true),
        (MAX_PASSWORD, true),
        (MAX_PASSWORD + 1, false),
    ] {
        let mut disk = Ram::blank(512);
        let result = smith(|smith| Vault::format(&mut disk, &of(length), smith));
        assert_eq!(result.is_ok(), good, "{length}");
        if good {
            assert_eq!(opens(&disk, &of(length)), Ok(()));
        } else {
            assert_eq!(result.err(), Some(Error::BadPassword));
            assert!(disk.events.is_empty());
        }
        let (_, [.., porter]) = clients_of_new(512);
        let result = porter.set_password(PASSWORD, &of(length));
        assert_eq!(result.is_ok(), good, "{length}");
    }
}

/// With one copy of the directory gone, the other one must be all there is
/// to go by.
fn each_half(disk: &Ram) -> [Ram; 2] {
    [0, COPY].map(|at| {
        let mut half = disk.clone();
        half.blocks[at..at + COPY].fill([0; BLOCK]);
        half
    })
}

#[test]
fn an_old_password_opens_nothing_any_more() {
    let (service, [shell, .., porter]) = clients_of_new(512);
    let disk = || service.borrow_mut().disk_mut().unwrap().clone();
    shell.save(Area::Home, &name("f"), b"text").unwrap();
    let wrong = Err(Error::WrongPassword);
    assert_eq!(porter.set_password(b"wrong one", b"a new password"), wrong);
    assert_eq!(opens(&disk(), PASSWORD), Ok(()));

    porter.set_password(PASSWORD, b"a new password").unwrap();
    assert_eq!(porter.recognize(PASSWORD), wrong);
    assert_eq!(porter.recognize(b"a new password"), Ok(()));
    for half in each_half(&disk()) {
        assert_eq!(opens(&half, PASSWORD), wrong);
        assert_eq!(opens(&half, b"a new password"), Ok(()));
    }

    // And the same with the spare key, which does for the password too.
    assert!(porter.new_spare(PASSWORD).err() == Some(Error::WrongPassword));
    let first = porter.new_spare(b"a new password").unwrap();
    let second = porter.new_spare(first.as_bytes()).unwrap();
    assert_eq!(porter.recognize(first.as_bytes()), wrong);
    assert_eq!(porter.recognize(second.as_bytes()), Ok(()));
    for half in each_half(&disk()) {
        assert_eq!(opens(&half, first.as_bytes()), wrong);
        assert_eq!(opens(&half, second.as_bytes()), Ok(()));
        assert_eq!(opens(&half, b"a new password"), Ok(()));
    }
    porter.set_password(second.as_bytes(), PASSWORD).unwrap();
    assert_eq!(opens(&disk(), PASSWORD), Ok(()));

    // The file didn't notice any of it.
    let mut room = [0; 10];
    assert_eq!(
        shell.load(Area::Home, &name("f"), &mut room),
        Ok(&b"text"[..])
    );
}

/// The power goes while the password changes. Then one of the two opens the
/// Vault, and once the new one has, the old one doesn't open any part of it.
#[test]
fn a_password_change_that_is_cut_short_leaves_one_that_works() {
    let mut before = Ram::blank(512);
    let (mut vault, _) = format(&mut before).unwrap();
    put(&mut vault, &mut before, 0, (Area::Home, "f"), b"text").unwrap();
    before.events.clear();
    let mut disk = before.clone();
    let mut vault = open(&mut disk).unwrap();
    let new = b"a new password";
    smith(|smith| vault.set_password(&mut disk, new, smith)).unwrap();

    let wrong = Some(Error::WrongPassword);
    let mut changed = 0;
    for cut in 0..=disk.events.len() {
        let mut after = before.clone();
        for event in &disk.events[..cut] {
            if let Event::Write(at, bytes) = event {
                after.blocks[*at as usize] = **bytes;
            }
        }
        match smith(|smith| Vault::open(&mut after, new, smith)) {
            Ok(vault) => {
                changed += 1;
                assert_eq!(get(&vault, &mut after, (Area::Home, "f")).unwrap(), b"text");
                for half in each_half(&after) {
                    assert_eq!(opens(&half, PASSWORD).err(), wrong, "after {cut}");
                }
            }
            Err(why) => {
                assert_eq!(Some(why), wrong);
                let vault = open(&mut after).unwrap();
                assert_eq!(get(&vault, &mut after, (Area::Home, "f")).unwrap(), b"text");
            }
        }
    }
    assert!(changed > COPY, "{changed} of {}", disk.events.len());
}

/// Nothing of what is in a file, or what it is called, can be read on the
/// disk. And nothing that is written is ever written again, not even the
/// same file.
#[test]
fn the_disk_shows_nothing() {
    let (service, [shell, .., porter]) = clients_of_new(512);
    let words = b"The Keep holds. ";
    let text = words.repeat(200);
    for _ in 0..3 {
        for file in ["secret-plans", "more-secret-plans"] {
            shell.save(Area::Home, &name(file), &text).unwrap();
        }
    }
    porter.set_password(PASSWORD, b"a new password").unwrap();
    let mut service = service.borrow_mut();
    let disk = service.disk_mut().unwrap();

    let image = disk.blocks.as_flattened();
    let has = |what: &[u8]| image.windows(what.len()).any(|part| part == what);
    assert!(has(b"ROOKVLT3"));
    for what in [&words[..6], b"secret", b"plans", &PASSWORD[..6], b"a new "] {
        assert!(!has(what));
    }

    let mut seen = BTreeMap::new();
    for event in &disk.events {
        if let Event::Write(_, block) = event {
            assert_eq!(seen.insert(block.clone(), ()), None);
        }
    }
    // As many ones as zeros, as there would be in noise.
    let blocks = seen.keys().filter(|block| !block.starts_with(b"ROOKVLT3"));
    let ones: Vec<u32> = blocks
        .map(|block| block.iter().map(|byte| byte.count_ones()).sum())
        .collect();
    assert!(ones.len() > 800);
    assert!(ones.iter().all(|ones| (1800..2300).contains(ones)));
}

/// Someone changes one bit of the disk, and even corrects the checksum. Then
/// the Vault doesn't open, or the file can't be read, or nothing is wrong
/// because nothing uses that bit: but what is read is what was written.
#[test]
fn any_change_to_the_disk_is_noticed() {
    let mut disk = Ram::blank(300);
    let (mut vault, _) = format(&mut disk).unwrap();
    let bytes = Dice(9).bytes(5000);
    put(&mut vault, &mut disk, 0, (Area::Home, "f"), &bytes).unwrap();
    let was = contents(&vault, &mut disk);
    // The newest copy comes first, and there is no other.
    let copy = vault.current_copy() * COPY;
    disk.blocks.copy_within(copy..copy + COPY, 0);
    disk.blocks[COPY..2 * COPY].fill([0; BLOCK]);
    let mut same = disk.clone();
    assert_eq!(contents(&open(&mut same).unwrap(), &mut same), was);

    let mut dice = Dice(10);
    let mut seen = BTreeMap::new();
    // Every bit of the header that means something, and some of the rest.
    let header = 212 * 8;
    let rest = (0..2000).map(|_| match dice.below(2) {
        0 => header + dice.below(COPY * BLOCK * 8 - header),
        _ => 2 * COPY * BLOCK * 8 + dice.below(11 * BLOCK * 8),
    });
    for bit in (0..header).chain(rest.collect::<Vec<_>>()) {
        let mut disk = disk.clone();
        disk.blocks.as_flattened_mut()[bit / 8] ^= 1 << (bit % 8);
        if bit >= 20 * 8 && bit < COPY * BLOCK * 8 {
            // Cut short, for all anyone can tell.
            assert_eq!(opens(&disk, PASSWORD), Err(Error::Damaged), "bit {bit}");
        }
        if bit >= 64 && bit < COPY * BLOCK * 8 {
            vouch(&mut disk.blocks);
        }
        let found = open(&mut disk).and_then(|vault| try_contents(&vault, &mut disk));
        let (what, spared) = match &found {
            Ok(contents) => {
                assert!(*contents == was, "bit {bit}");
                ("none", true)
            }
            Err(Error::WrongPassword) => ("password", false),
            Err(Error::Altered) => ("altered", false),
            Err(Error::Damaged) => ("damaged", false),
            Err(Error::Foreign | Error::Blank | Error::Outdated) => ("foreign", false),
            Err(why) => panic!("bit {bit}: {why}"),
        };
        *seen.entry(what).or_insert(0) += 1;
        // The checksum, and the zeros after it, were put right again above.
        assert!(!spared || (208..BLOCK).contains(&(bit / 8)), "bit {bit}");
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
}

/// A Vault that was made for a slower machine, or to keep this one busy.
#[test]
fn a_lock_that_would_take_forever_is_refused() {
    let mut disk = Ram::blank(512);
    format(&mut disk).unwrap();
    disk.blocks[COPY..2 * COPY].fill([0; BLOCK]);
    for (at, value) in [(20, 33), (20, u32::MAX), (24, 17), (24, u32::MAX), (28, 17)] {
        let mut disk = disk.clone();
        disk.blocks[0][at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
        let mut service = match at {
            // There is no telling before someone tries.
            20 => {
                vouch(&mut disk.blocks);
                service(Some(disk))
            }
            _ => service(Some(disk)),
        };
        let mut room = [0; MAX_MESSAGE];
        let mut question = [0; 100];
        let unlock = Question::Unlock { password: PASSWORD };
        let length = unlock.write(&mut question).unwrap();
        service.answer(badge::PORTER, &question[..length], &mut room);
        assert_ne!(room[0], 0, "{at}: {value}");
        assert!(service.vault().is_err());
    }
}

#[test]
fn a_locked_vault_tells_nobody_anything() {
    let (service, [shell, raphael, gabriel, check, chancellor, porter]) = clients_of_new(512);
    let f = name("f");
    shell.save(Area::Home, &f, b"text").unwrap();
    gabriel.save(Area::Keys, &f, b"text").unwrap();
    raphael.begin(Area::Releases, &f, 4).unwrap();
    porter.lock().unwrap();
    let events = service.borrow_mut().disk_mut().unwrap().events.len();

    let locked = Err(Error::Locked);
    for client in [&shell, &raphael, &gabriel, &check, &chancellor, &porter] {
        assert_eq!(client.info(), locked.map(|()| unreachable!()));
    }
    assert_eq!(shell.list(Area::Home, |_| ()), locked);
    assert_eq!(shell.find(Area::Home, &f).err(), Some(Error::Locked));
    assert_eq!(shell.save(Area::Home, &f, b"new"), locked);
    assert_eq!(shell.remove(Area::Home, &f), locked);
    assert_eq!(gabriel.find(Area::Keys, &f).err(), Some(Error::Locked));
    assert_eq!(raphael.put(0, b"text"), locked);
    assert_eq!(raphael.commit(), locked);
    assert_eq!(porter.set_password(PASSWORD, b"a new password"), locked);
    assert!(porter.new_spare(PASSWORD).err() == Some(Error::Locked));
    assert_eq!(porter.recognize(PASSWORD), locked);
    assert!(porter.format(PASSWORD).err() == Some(Error::Foreign));
    assert_eq!(porter.lock(), Ok(()), "locked is locked");
    assert_eq!(porter.unlock(b"something else"), Err(Error::WrongPassword));
    assert_eq!(shell.info().err(), Some(Error::Locked));
    let now = service.borrow_mut().disk_mut().unwrap().events.len();
    assert_eq!(now, events, "the disk was left alone");

    porter.unlock(PASSWORD).unwrap();
    assert_eq!(porter.unlock(PASSWORD), Err(Error::BadQuestion));
    assert_eq!(shell.info().unwrap().files, 2);
    let mut room = [0; 10];
    assert_eq!(shell.load(Area::Home, &f, &mut room), Ok(&b"text"[..]));
    assert_eq!(raphael.commit(), Err(Error::BadUpload), "it was dropped");
}

#[test]
fn a_disk_that_was_tampered_with_while_locked_is_not_used() {
    let (service, [shell, .., porter]) = clients_of_new(512);
    shell.save(Area::Home, &name("f"), b"text").unwrap();
    porter.lock().unwrap();
    {
        let mut service = service.borrow_mut();
        let blocks = &mut service.disk_mut().unwrap().blocks;
        // Both copies, as only the newer one counts.
        for at in [0, COPY] {
            blocks[at + 3][7] ^= 1;
            vouch(&mut blocks[at..at + COPY]);
        }
    }
    assert_eq!(porter.unlock(b"not this one"), Err(Error::WrongPassword));
    assert_eq!(porter.unlock(PASSWORD), Err(Error::Altered));
    assert_eq!(shell.info(), Err(Error::Altered));
    assert_eq!(porter.unlock(PASSWORD), Err(Error::BadQuestion));
}

/// A Vault from before they were encrypted: two headers with another magic,
/// 65 blocks apart.
#[test]
fn an_old_vault_is_recognized_and_left_alone() {
    let mut disk = Ram::blank(8192);
    disk.blocks[0][..8].copy_from_slice(b"ROOKVLT2");
    disk.blocks[65][..8].copy_from_slice(b"ROOKVLT2");
    assert_eq!(Vault::look(&mut disk), Error::Outdated);
    assert_eq!(opens(&disk, PASSWORD), Err(Error::Outdated));
    assert_eq!(format(&mut disk).err(), Some(Error::Foreign));
    assert!(disk.events.is_empty());
}

/// Without random numbers there is no new key, and so nothing is written. But
/// what is there can still be read.
#[test]
fn without_random_numbers_nothing_is_written() {
    fn none() -> Option<[u8; 32]> {
        None
    }
    let memory = &mut [[0; _]; 32];
    let mut smith = Locksmith {
        random: none,
        memory,
    };
    let mut disk = Ram::blank(512);
    let result = Vault::format(&mut disk, PASSWORD, &mut smith);
    assert_eq!(result.err(), Some(Error::NoRandom));
    assert!(disk.events.is_empty());

    let (mut vault, _) = format(&mut disk).unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "f"), b"text").unwrap();
    let events = disk.events.len();
    let mut vault = Vault::open(&mut disk, PASSWORD, &mut smith).unwrap();
    let saved = put(&mut vault, &mut disk, 0, (Area::Home, "f"), b"new");
    assert_eq!(saved, Err(Error::NoRandom));
    let removed = vault.remove(&mut disk, Area::Home, &name("f"));
    assert_eq!(removed, Err(Error::NoRandom));
    let changed = vault.set_password(&mut disk, b"a new password", &mut smith);
    assert_eq!(changed, Err(Error::NoRandom));
    assert_eq!(disk.events.len(), events);
    assert_eq!(
        get(&vault, &mut disk, (Area::Home, "f")).unwrap(),
        b"text",
        "it goes by what the disk holds"
    );
}

/// A part that the disk didn't take can't be sent again, as other bytes would
/// then be encrypted in the same way.
#[test]
fn an_upload_ends_when_the_disk_fails() {
    let (service, [shell, ..]) = clients_of_new(512);
    let f = name("f");
    shell.begin(Area::Home, &f, 2 * PART as u64).unwrap();
    shell.put(0, &[1; PART]).unwrap();
    let broken = |breaks_after| {
        service.borrow_mut().disk_mut().unwrap().breaks_after = breaks_after;
    };
    broken(Some(0));
    assert_eq!(shell.put(PART as u64, &[2; PART]), Err(Error::Device));
    broken(None);
    let gone = Err(Error::BadUpload);
    assert_eq!(shell.put(PART as u64, &[2; PART]), gone);
    assert_eq!(shell.commit(), gone);
    assert_eq!(
        shell.info().unwrap().free,
        shell.info().unwrap().capacity,
        "its blocks are free again"
    );
}

#[test]
fn names_are_plain() {
    for good in ["a", "motd", "notes-2.txt", "~", &"x".repeat(MAX_NAME)] {
        assert_eq!(Name::new(good.as_bytes()).unwrap().as_str(), good);
    }
    for bad in [
        "",
        " ",
        "a b",
        "a/b",
        "tab\t",
        "é",
        "\0",
        &"x".repeat(MAX_NAME + 1),
    ] {
        assert_eq!(Name::new(bad.as_bytes()), Err(Error::BadName));
    }
}
