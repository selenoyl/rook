use crate::client::{Ask, Client};
use crate::directory::for_tests::{COPY, ENTRY_LEN, FIRST, crc, vouch};
use crate::service::{MAX_MESSAGE, PART, Question, Service};
use crate::{Area, BLOCK, BlockDevice, Error, MAX_FILES, MAX_NAME, MIN_BLOCKS, Name, Vault};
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

    fn of(blocks: Vec<Block>) -> Ram {
        Ram {
            blocks,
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

fn contents(vault: &Vault, disk: &mut Ram) -> Contents {
    vault
        .files()
        .map(|file| {
            let bytes = get(vault, disk, (file.area, file.name.as_str())).unwrap();
            ((file.area as u8, file.name.to_string()), bytes)
        })
        .collect()
}

#[test]
fn the_checksum_is_the_usual_crc32() {
    assert_eq!(crc(b"123456789"), 0xCBF4_3926);
}

#[test]
fn files_of_any_size_come_back_whole_after_opening_again() {
    let mut disk = Ram::blank(2048);
    let mut vault = Vault::format(&mut disk).unwrap();
    let mut dice = Dice(1);
    let sizes = [0, 1, 511, 512, 513, PART - 1, PART, PART + 1, 300_000];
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
    let mut vault = Vault::open(&mut disk).unwrap();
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
    put(&mut vault, &mut disk, 0, (Area::Home, "f512"), b"shorter").unwrap();
    vault.remove(&mut disk, Area::Home, &name("f513")).unwrap();
    let vault = Vault::open(&mut disk).unwrap();
    assert_eq!(
        get(&vault, &mut disk, (Area::Home, "f512")).unwrap(),
        b"shorter"
    );
    assert_eq!(
        get(&vault, &mut disk, (Area::Home, "f513")),
        Err(Error::NotFound)
    );
    assert_eq!(vault.files().count(), sizes.len() - 1);
}

#[test]
fn areas_keep_the_same_name_apart() {
    let mut disk = Ram::blank(512);
    let mut vault = Vault::format(&mut disk).unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "x"), b"mine").unwrap();
    put(&mut vault, &mut disk, 0, (Area::Ledger, "x"), b"his").unwrap();
    assert_eq!(get(&vault, &mut disk, (Area::Home, "x")).unwrap(), b"mine");
    assert_eq!(get(&vault, &mut disk, (Area::Ledger, "x")).unwrap(), b"his");
}

#[test]
fn the_disk_can_be_filled_and_emptied() {
    let mut disk = Ram::blank(MIN_BLOCKS as usize);
    let mut vault = Vault::format(&mut disk).unwrap();
    let capacity = vault.capacity();
    assert_eq!(capacity, MIN_BLOCKS - FIRST as u64);
    assert_eq!(vault.free_blocks(), capacity);
    let all = vec![7; capacity as usize * BLOCK];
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
    let mut vault = Vault::format(&mut disk).unwrap();
    for i in 0..MAX_FILES {
        put(&mut vault, &mut disk, 0, (Area::Home, &format!("{i}")), b"").unwrap();
    }
    let full = put(&mut vault, &mut disk, 0, (Area::Home, "one-more"), b"");
    assert_eq!(full, Err(Error::DirectoryFull));
    // Replacing one still works, even so.
    put(&mut vault, &mut disk, 0, (Area::Home, "17"), b"new").unwrap();
    let vault = Vault::open(&mut disk).unwrap();
    assert_eq!(vault.files().count(), MAX_FILES);
    assert_eq!(get(&vault, &mut disk, (Area::Home, "17")).unwrap(), b"new");
}

#[test]
fn a_file_can_use_scattered_room_but_not_dust() {
    let mut disk = Ram::blank(MIN_BLOCKS as usize);
    let mut vault = Vault::format(&mut disk).unwrap();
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
    let bytes = Dice(2).bytes(8 * BLOCK);
    put(&mut vault, &mut disk, 0, (Area::Home, "scattered"), &bytes).unwrap();
    let mut vault = Vault::open(&mut disk).unwrap();
    assert!(get(&vault, &mut disk, (Area::Home, "scattered")).unwrap() == bytes);
    // Nine, and a file of nine blocks: there is room, but in too many pieces.
    for i in (20..38).step_by(2) {
        vault
            .remove(&mut disk, Area::Home, &name(&format!("{i}")))
            .unwrap();
    }
    assert_eq!(vault.free_blocks(), 9);
    assert_eq!(
        vault.begin(0, Area::Home, &name("dust"), 9 * BLOCK as u64),
        Err(Error::NoSpace)
    );
}

#[test]
fn an_upload_must_be_complete_and_in_order() {
    let mut disk = Ram::blank(512);
    let mut vault = Vault::format(&mut disk).unwrap();
    let file = (Area::Home, "f");
    put(&mut vault, &mut disk, 0, file, b"old").unwrap();
    assert_eq!(vault.commit(&mut disk, 0), Err(Error::BadUpload));
    assert_eq!(vault.put(&mut disk, 0, 0, b"x"), Err(Error::BadUpload));

    let block = [1; BLOCK];
    vault.begin(0, Area::Home, &name("f"), 1000).unwrap();
    assert_eq!(
        vault.put(&mut disk, 0, 0, &block[..100]),
        Err(Error::BadUpload)
    );
    assert_eq!(vault.put(&mut disk, 0, 512, &block), Err(Error::BadUpload));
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
    let mut vault = Vault::format(&mut disk).unwrap();
    let files: Vec<_> = (0..4).map(|i| vec![i as u8 + 1; 4 * BLOCK]).collect();
    for (slot, _) in files.iter().enumerate() {
        vault
            .begin(
                slot,
                Area::Home,
                &name(&format!("{slot}")),
                4 * BLOCK as u64,
            )
            .unwrap();
    }
    assert_eq!(vault.free_blocks(), vault.capacity() - 16);
    for part in 0..4 {
        for (slot, bytes) in files.iter().enumerate() {
            let offset = part * BLOCK;
            vault
                .put(&mut disk, slot, offset as u64, &bytes[offset..][..BLOCK])
                .unwrap();
        }
    }
    for slot in 0..4 {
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
    let mut vault = Vault::format(&mut disk).unwrap();
    // What the Vault held after each step, and when that step was done.
    let mut steps = vec![(disk.events.len(), Contents::new())];
    for step in 0..60 {
        if step % 7 == 6 {
            vault = Vault::open(&mut disk).unwrap();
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
        for _ in 0..3 {
            let mut after = settled.clone();
            for (at, bytes) in &waiting {
                if dice.below(2) == 0 {
                    after.blocks[*at as usize] = **bytes;
                }
            }
            match (Vault::open(&mut after), done) {
                (Ok(vault), Some(done)) => {
                    let found = contents(&vault, &mut after);
                    let was = found == steps[done].1;
                    let is_next = steps.get(done + 1).is_some_and(|(_, next)| found == *next);
                    assert!(was || is_next, "after event {now}, step {done}");
                }
                (Ok(vault), None) => assert_eq!(vault.files().count(), 0),
                // Cut short while formatting, the disk is still blank.
                (Err(e), None) => assert_eq!(e, Error::Blank),
                (Err(e), Some(_)) => panic!("after event {now}: {e}"),
            }
        }
    }
}

#[test]
fn a_bad_block_in_one_copy_of_the_directory_is_survived() {
    let mut disk = Ram::blank(512);
    let mut vault = Vault::format(&mut disk).unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "a"), b"1").unwrap();
    put(&mut vault, &mut disk, 0, (Area::Home, "b"), b"2").unwrap();
    for copy in 0..2 {
        disk.unreadable = vec![(copy * COPY + 1) as u64];
        let vault = Vault::open(&mut disk).unwrap();
        assert_eq!(get(&vault, &mut disk, (Area::Home, "a")).unwrap(), b"1");
    }
    disk.unreadable = vec![1, COPY as u64 + 1];
    assert_eq!(Vault::open(&mut disk).err(), Some(Error::Device));
}

/// A disk that holds something else must not be written to, whatever anyone
/// asks.
#[test]
fn a_disk_that_holds_something_else_is_left_alone() {
    for at in [0, 1, 63, 129, 4096 - 130, 4095] {
        let mut disk = Ram::blank(4096);
        disk.blocks[at][510] = 0x55;
        assert_eq!(Vault::open(&mut disk).err(), Some(Error::Foreign));
        assert_eq!(Vault::format(&mut disk).err(), Some(Error::Foreign));
        let before = disk.blocks.clone();
        let mut service = Service::new(Some(disk.clone()));
        let mut room = [0; MAX_MESSAGE];
        let mut dice = Dice(4);
        for _ in 0..500 {
            let mut question = [0; MAX_MESSAGE];
            let length = random_question(&mut dice).write(&mut question).unwrap();
            let who = 1 + dice.below(4) as u64;
            service.answer(who, &question[..length], &mut room);
            let refused = [Error::Foreign as u8, Error::NotAllowed as u8];
            assert!(refused.contains(&room[0]));
        }
        assert!(before == disk.blocks && disk.events.is_empty());
    }
}

#[test]
fn what_the_disk_holds_is_told_apart() {
    assert_eq!(
        Vault::open(&mut Ram::blank(255)).err(),
        Some(Error::TooSmall)
    );
    assert_eq!(
        Vault::format(&mut Ram::blank(255)).err(),
        Some(Error::TooSmall)
    );
    assert_eq!(Vault::open(&mut Ram::blank(256)).err(), Some(Error::Blank));
    let mut disk = Ram::blank(256);
    Vault::format(&mut disk).unwrap();
    disk.blocks[5][0] = 1;
    disk.blocks[COPY + 5][0] = 1;
    assert_eq!(Vault::open(&mut disk).err(), Some(Error::Damaged));
    // A Vault copied to a smaller disk has lost its end.
    let mut disk = Ram::blank(300);
    Vault::format(&mut disk).unwrap();
    disk.blocks.truncate(299);
    assert_eq!(Vault::open(&mut disk).err(), Some(Error::Damaged));
}

/// Directories that are wrong but carry a good checksum: nothing they say may
/// lead outside the disk or into another file, or make the Vault panic.
#[test]
fn a_directory_that_lies_is_refused() {
    let mut disk = Ram::blank(512);
    let mut vault = Vault::format(&mut disk).unwrap();
    for i in 0..6 {
        put(
            &mut vault,
            &mut disk,
            0,
            (Area::Home, &format!("f{i}")),
            &[i; 1500],
        )
        .unwrap();
    }
    // Put the newest copy first, with the one before it second.
    let mut image = disk.blocks.clone();
    if Vault::open(&mut disk).unwrap().current_copy() == 1 {
        let (first, rest) = image.split_at_mut(COPY);
        first.swap_with_slice(&mut rest[..COPY]);
    }
    let open = |mut blocks: Vec<Block>| {
        vouch(&mut blocks, 512);
        let mut disk = Ram::of(blocks);
        Vault::open(&mut disk).map(|vault| contents(&vault, &mut disk))
    };
    assert_eq!(open(image.clone()).unwrap().len(), 6);
    let older = {
        let mut blocks = image.clone();
        blocks[0] = [0; BLOCK];
        let mut disk = Ram::of(blocks);
        contents(&Vault::open(&mut disk).unwrap(), &mut disk)
    };
    assert_eq!(older.len(), 5);

    let entry = |blocks: &mut Vec<Block>, i: usize, at: usize, bytes: &[u8]| {
        let all = blocks[1..COPY].as_flattened_mut();
        all[i * ENTRY_LEN + at..][..bytes.len()].copy_from_slice(bytes);
    };
    let refused = |change: &dyn Fn(&mut Vec<Block>)| {
        let mut blocks = image.clone();
        change(&mut blocks);
        open(blocks).unwrap() == older
    };
    let word = |n: u32| n.to_le_bytes();
    assert!(refused(&|b| entry(b, 0, 0, b"/")), "a bad name");
    assert!(refused(&|b| entry(b, 0, 9, b"x")), "a name with a gap");
    assert!(refused(&|b| entry(b, 0, 32, &[9])), "no such area");
    assert!(
        refused(&|b| entry(b, 0, 33, &[1])),
        "a byte that must be zero"
    );
    assert!(
        refused(&|b| entry(b, 0, 40, &word(1537))),
        "longer than its blocks"
    );
    assert!(
        refused(&|b| entry(b, 0, 40, &word(1024))),
        "shorter than its blocks"
    );
    assert!(
        refused(&|b| entry(b, 0, 56, &word(129))),
        "blocks in the directory"
    );
    assert!(
        refused(&|b| entry(b, 0, 56, &word(510))),
        "blocks past the end"
    );
    assert!(
        refused(&|b| entry(b, 0, 56, &word(u32::MAX))),
        "blocks that wrap"
    );
    assert!(
        refused(&|b| entry(b, 0, 64, &word(400))),
        "a start without a count"
    );
    assert!(
        refused(&|b| {
            let other = b[1..COPY].as_flattened()[ENTRY_LEN + 56..][..8].to_vec();
            entry(b, 0, 56, &other);
        }),
        "another file's blocks"
    );
    assert!(refused(&|b| entry(b, 0, 0, b"f1")), "the same name twice");

    // And anything else.
    let mut dice = Dice(5);
    for _ in 0..4000 {
        let mut blocks = image.clone();
        for _ in 0..=dice.below(3) {
            let (i, at) = (dice.below(7), dice.below(ENTRY_LEN));
            let bytes = match dice.below(3) {
                0 => vec![dice.next() as u8],
                1 => vec![0xff; 4],
                _ => vec![1 << dice.below(8)],
            };
            entry(&mut blocks, i, at.min(ENTRY_LEN - bytes.len()), &bytes);
        }
        let _ = open(blocks);
    }
}

fn random_area(dice: &mut Dice) -> Area {
    Area::ALL[dice.below(4)]
}

fn random_question(dice: &mut Dice) -> Question<'static> {
    static PARTS: [u8; PART] = [0xab; PART];
    let area = random_area(dice);
    let name = name(["a", "b", "longer.name", "x"][dice.below(4)]);
    let length = [0, 1, 512, 1000, 5000, 70_000][dice.below(6)];
    match dice.below(9) {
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
        _ => Question::Format,
    }
}

#[test]
fn questions_read_back_as_they_were_written() {
    let mut dice = Dice(6);
    for _ in 0..5000 {
        let question = random_question(&mut dice);
        let mut bytes = [0; MAX_MESSAGE];
        let length = question.write(&mut bytes).unwrap();
        assert_eq!(Question::read(&bytes[..length]), Some(question));
        // Anything more or less is not a question, except that a part of a
        // file may be of any length.
        if !matches!(question, Question::Put { .. }) {
            assert_eq!(Question::read(&bytes[..length + 1]), None);
            assert_eq!(Question::read(&bytes[..length - 1]), None);
        }
        assert_eq!(question.write(&mut bytes[..length - 1]), None);
    }
}

#[test]
fn nonsense_is_answered_with_an_error_and_never_a_panic() {
    let mut disk = Ram::blank(400);
    Vault::format(&mut disk).unwrap();
    let mut service = Service::new(Some(disk));
    let mut room = [0; MAX_MESSAGE];
    let mut dice = Dice(7);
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
        let length = service.answer(dice.below(6) as u64, &question, &mut room);
        assert!(room[0] == 0 || (length == 1 && Error::from_byte(room[0]).is_some()));
    }
    // It still holds together.
    let mut disk = service.into_disk().unwrap();
    Vault::open(&mut disk).unwrap();
}

/// The service, shared by the clients of a test. Each has its own badge.
type Shared = Rc<RefCell<Service<Ram>>>;

struct As(u64, Shared);

impl Ask for As {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut whole = [0; MAX_MESSAGE];
        let length = self.1.borrow_mut().answer(self.0, question, &mut whole);
        room.get_mut(..length)?.copy_from_slice(&whole[..length]);
        Some(length)
    }
}

fn clients(disk: Ram) -> (Shared, [Client<As>; 4]) {
    let service = Rc::new(RefCell::new(Service::new(Some(disk))));
    let badges = [badge::SHELL, badge::RAPHAEL, badge::GABRIEL, badge::CHECK];
    let clients = badges.map(|badge| Client(As(badge, service.clone())));
    (service, clients)
}

#[test]
fn a_program_reaches_only_its_own_areas() {
    let (_, [shell, raphael, gabriel, check]) = clients(Ram::blank(512));
    let f = name("f");
    assert_eq!(raphael.info(), Err(Error::Blank));
    for other in [&raphael, &gabriel, &check] {
        assert_eq!(other.format(), Err(Error::NotAllowed));
    }
    shell.format().unwrap();
    assert_eq!(shell.format(), Err(Error::Foreign), "a Vault isn't blank");

    // Who may read and who may write, area by area.
    let rights: [(Area, [&str; 4]); 4] = [
        (Area::Home, ["rw", "", "", "rw"]),
        (Area::Releases, ["", "rw", "r", ""]),
        (Area::Ledger, ["", "rw", "", ""]),
        (Area::Keys, ["", "", "rw", ""]),
    ];
    let everyone = [&shell, &raphael, &gabriel, &check];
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
    let (_, [shell, _, _, check]) = clients(Ram::blank(512));
    shell.format().unwrap();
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
    let (service, [shell, _, _, check]) = clients(Ram::blank(700));
    shell.format().unwrap();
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
    let used: usize = map.values().map(|v| v.len().div_ceil(BLOCK)).sum();
    let info = shell.info().unwrap();
    assert_eq!(info.capacity - info.free, (used * BLOCK) as u64);
    assert_eq!(info.files, map.len() as u64);
    drop(service);
}

#[test]
fn a_long_list_comes_in_parts() {
    let (_, [shell, ..]) = clients(Ram::blank(512));
    shell.format().unwrap();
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
    Vault::format(&mut fresh).unwrap();
    fresh.events.clear();
    for breaks_after in 0..60 {
        let mut disk = fresh.clone();
        disk.breaks_after = Some(breaks_after);
        let (service, [shell, ..]) = clients(disk);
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
        let vault = Vault::open(&mut disk).unwrap();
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
    Vault::format(&mut disk).unwrap();
    disk.unreadable = (0..512).collect();
    let (service, [shell, ..]) = clients(disk);
    assert_eq!(shell.info(), Err(Error::Device));
    service.borrow_mut().disk_mut().unwrap().unreadable.clear();
    assert_eq!(shell.info().unwrap().files, 0);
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
