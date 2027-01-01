//! The directory: where every file is, and how that changes.

use crate::lock::{KEY, Lock, Locksmith, NONCE, Random, Secret, SpareKey, TAG, draw};
use crate::names::{Area, Name};
use crate::{BLOCK, BlockDevice, Error, MAGIC};
use crypto::{aead_open, aead_seal, derive_key_sha512, wipe};
use gatehouse::{Reader, Writer};

/// The most files a Vault holds.
pub const MAX_FILES: usize = 256;
/// The smallest disk that can hold a Vault: 128 KiB.
pub const MIN_BLOCKS: u64 = 256;
/// Bytes of a file in each of its blocks. The rest of the block is a tag,
/// which shows whether they are still what was written.
pub const DATA: usize = BLOCK - TAG;
/// The most runs of blocks one file may be in.
const MAX_EXTENTS: usize = 8;
/// Files that may be arriving at once.
pub(crate) const MAX_UPLOADS: usize = 4;

/// Bytes in an entry, and how many blocks all of them take up.
const ENTRY: usize = 160;
const ENTRY_BLOCKS: usize = MAX_FILES * ENTRY / BLOCK;
const _: () = assert!(ENTRY_BLOCKS * BLOCK == MAX_FILES * ENTRY);
/// Bytes of a file in a block, as offsets into the file count them.
const BYTES: u64 = DATA as u64;
/// Blocks in one copy of the directory: a header, then the entries.
pub(crate) const COPY_BLOCKS: u64 = 1 + ENTRY_BLOCKS as u64;
/// Files start after the two copies.
const FIRST_BLOCK: u32 = 2 * COPY_BLOCKS as u32;

/// How a Vault began before they were encrypted.
const OLD_MAGIC: &[u8; 8] = b"ROOKVLT2";
/// The first block of a disk that is being formatted. If the power goes now,
/// there is still nothing on it that anyone would miss.
const UNFINISHED: [u8; BLOCK] = {
    let mut block = [0; BLOCK];
    let (start, _) = block.split_at_mut(MAGIC.len());
    start.copy_from_slice(MAGIC);
    block
};

/// A run of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extent {
    start: u32,
    count: u32,
}

impl Extent {
    const NONE: Extent = Extent { start: 0, count: 0 };
}

/// An entry as the disk holds it. One that is all zeros is free.
type Entry = [u8; ENTRY];
const FREE: Entry = [0; ENTRY];

/// A file, as the directory describes it. It can't be printed, because of its
/// key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub area: Area,
    pub name: Name,
    /// In bytes.
    pub length: u64,
    /// Different each time the file is written, so that someone who reads it
    /// in parts can tell if it was replaced in between.
    pub stamp: u64,
    /// Made for this file, and a new one each time it is written.
    key: [u8; KEY],
    extents: [Extent; MAX_EXTENTS],
}

/// How many blocks `length` bytes take up.
fn blocks_for(length: u64) -> u64 {
    length.div_ceil(BYTES)
}

impl File {
    /// name [32] ‖ area u8 ‖ 7 zeros ‖ length u64 ‖ stamp u64 ‖ key [32]
    ///   ‖ 8 × (start u32 ‖ count u32) ‖ 8 zeros
    fn to_entry(self) -> Entry {
        let mut entry = FREE;
        let mut out = Writer::new(&mut entry);
        let _ = out.put(self.name.padded());
        let _ = out.put(&[self.area as u8, 0, 0, 0, 0, 0, 0, 0]);
        let _ = out.put(&self.length.to_le_bytes());
        let _ = out.put(&self.stamp.to_le_bytes());
        let _ = out.put(&self.key);
        for extent in self.extents {
            let _ = out.put(&extent.start.to_le_bytes());
            let _ = out.put(&extent.count.to_le_bytes());
        }
        entry
    }

    /// Read an entry that isn't free, on a disk of `blocks` blocks. None if
    /// it makes no sense.
    fn from_entry(entry: &Entry, blocks: u32) -> Option<File> {
        let mut from = Reader(entry);
        let name = Name::from_padded(from.array()?)?;
        let area = Area::from_byte(from.u8()?)?;
        let zeros = from.array::<7>()?;
        let length = from.u64()?;
        let stamp = from.u64()?;
        let key = *from.array()?;
        let mut extents = [Extent::NONE; MAX_EXTENTS];
        let mut held: u64 = 0;
        let mut last = false;
        for extent in &mut extents {
            let (start, count) = (from.u32()?, from.u32()?);
            if count == 0 {
                // Past the last one there is nothing.
                last = true;
                if start != 0 {
                    return None;
                }
                continue;
            }
            if last || start < FIRST_BLOCK || start.checked_add(count)? > blocks {
                return None;
            }
            *extent = Extent { start, count };
            held = held.checked_add(u64::from(count))?;
        }
        let good = held == blocks_for(length) && *zeros == [0; 7] && from.rest() == [0; 8];
        good.then_some(File {
            area,
            name,
            length,
            stamp,
            key,
            extents,
        })
    }

    /// The block on the disk that holds the file's `index`th one.
    fn block(&self, index: u64) -> Option<u64> {
        let mut left = index;
        for extent in &self.extents {
            match left.checked_sub(u64::from(extent.count)) {
                Some(rest) => left = rest,
                None => return u64::from(extent.start).checked_add(left),
            }
        }
        None
    }
}

/// The nonce for a file's `index`th block. The file's key is for nothing
/// else, and no block is written a second time under it.
fn nonce(index: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    if let Some(last) = nonce.last_chunk_mut() {
        *last = index.to_le_bytes();
    }
    nonce
}

/// A file that is arriving. Nothing else knows of it until it is complete.
struct Upload {
    file: File,
    /// Bytes that have arrived.
    done: u64,
}

impl Upload {
    /// Write the next part of the file.
    fn add(&mut self, disk: &mut impl BlockDevice, part: &[u8]) -> Result<(), Error> {
        for bytes in part.chunks(DATA) {
            let index = self.done / BYTES;
            let place = self.file.block(index).ok_or(Error::BadUpload)?;
            let mut block = [0; BLOCK];
            for (slot, &byte) in block.iter_mut().zip(bytes) {
                *slot = byte;
            }
            if let Some((data, tag)) = block.split_last_chunk_mut() {
                *tag = aead_seal(&self.file.key, &nonce(index), &[], data);
            }
            disk.write_block(place, &block)?;
            self.done = self.done.saturating_add(bytes.len() as u64);
        }
        Ok(())
    }
}

/// Every run of blocks in use, in order.
struct Used {
    extents: [Extent; (MAX_FILES + MAX_UPLOADS) * MAX_EXTENTS],
    count: usize,
}

impl Used {
    fn of(files: impl Iterator<Item = File>) -> Used {
        let mut used = Used {
            extents: [Extent::NONE; _],
            count: 0,
        };
        for file in files {
            for extent in file.extents {
                used.push(extent);
            }
        }
        used.sort();
        used
    }

    fn push(&mut self, extent: Extent) {
        if extent.count > 0
            && let Some(slot) = self.extents.get_mut(self.count)
        {
            *slot = extent;
            self.count = self.count.saturating_add(1);
        }
    }

    fn as_slice(&self) -> &[Extent] {
        self.extents.get(..self.count).unwrap_or_default()
    }

    fn sort(&mut self) {
        if let Some(used) = self.extents.get_mut(..self.count) {
            used.sort_unstable_by_key(|e| e.start);
        }
    }

    /// Whether no block is in two runs.
    fn disjoint(&self) -> bool {
        self.as_slice()
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a.start.saturating_add(a.count) <= b.start))
    }

    /// The runs of free blocks between them, on a disk of `blocks` blocks.
    fn gaps(&self, blocks: u32) -> impl Iterator<Item = Extent> + '_ {
        let end = Extent {
            start: blocks,
            count: 0,
        };
        let mut from = FIRST_BLOCK;
        self.as_slice()
            .iter()
            .copied()
            .chain([end])
            .filter_map(move |used| {
                let start = from;
                from = used.start.saturating_add(used.count);
                let count = used.start.saturating_sub(start);
                (count > 0).then_some(Extent { start, count })
            })
    }
}

/// An open Vault. It doesn't keep the disk: each call that needs it takes
/// it. If the disk fails in the middle of a change, the Vault sees what it
/// holds now. If it can't even be read, the Vault is no longer
/// [settled](Vault::is_settled), and its files must be left alone until it is.
pub struct Vault {
    blocks: u32,
    /// The generation of the copy that counts, and which copy that is. The
    /// other one is written next.
    generation: u64,
    current: usize,
    entries: [Entry; MAX_FILES],
    uploads: [Option<Upload>; MAX_UPLOADS],
    lock: Lock,
    /// The master key.
    master: Secret,
    random: Random,
    /// Whether these entries are the ones on the disk.
    settled: bool,
}

impl Vault {
    /// What is on this disk: a Vault that is [`Locked`](Error::Locked), or
    /// why there is none.
    pub fn look(disk: &mut impl BlockDevice) -> Error {
        newest(disk).err().unwrap_or(Error::Locked)
    }

    /// Open the Vault on `disk` with its password or its spare key, and check
    /// all of its directory.
    pub fn open(
        disk: &mut impl BlockDevice,
        password: &[u8],
        smith: &mut Locksmith,
    ) -> Result<Vault, Error> {
        let newest = newest(disk)?;
        let master = newest.header.lock.open(password, smith)?;
        let mut vault = Vault::new(
            newest.header.blocks,
            newest.header.lock,
            master,
            smith.random,
        );
        vault.load(disk, &newest)?;
        // If the other copy can't be had, this one will do.
        if !newest.alike {
            let _ = vault.save(disk, 1);
        }
        Ok(vault)
    }

    /// Put an empty Vault on a blank disk. Any other is refused, and left as
    /// it is. Returns the spare key too, which can't be had again.
    pub fn format(
        disk: &mut impl BlockDevice,
        password: &[u8],
        smith: &mut Locksmith,
    ) -> Result<(Vault, SpareKey), Error> {
        if disk.blocks() < MIN_BLOCKS {
            return Err(Error::TooSmall);
        }
        if !is_blank(disk)? {
            return Err(Error::Foreign);
        }
        let master = Secret(draw(smith.random)?);
        let (lock, spare) = Lock::new(&master, password, smith)?;
        let blocks = u32::try_from(disk.blocks()).unwrap_or(u32::MAX);
        let mut vault = Vault::new(blocks, lock, master, smith.random);
        disk.write_block(0, &UNFINISHED)?;
        disk.flush()?;
        vault.save(disk, 2)?;
        Ok((vault, spare))
    }

    fn new(blocks: u32, lock: Lock, master: Secret, random: Random) -> Vault {
        Vault {
            blocks,
            generation: 0,
            current: 1,
            entries: [FREE; MAX_FILES],
            uploads: [const { None }; MAX_UPLOADS],
            lock,
            master,
            random,
            settled: false,
        }
    }

    /// Whether this opens the Vault too: nothing if it does, or else
    /// [`WrongPassword`](Error::WrongPassword).
    pub fn recognizes(&self, password: &[u8], smith: &mut Locksmith) -> Result<(), Error> {
        self.lock.open(password, smith).map(|_| ())
    }

    /// Change the password. The old one doesn't open this disk any more,
    /// though it still opens any copy of it that was made before.
    pub fn set_password(
        &mut self,
        disk: &mut impl BlockDevice,
        password: &[u8],
        smith: &mut Locksmith,
    ) -> Result<(), Error> {
        self.lock = self.lock.with_password(&self.master, password, smith)?;
        self.save(disk, 2)
    }

    /// Make a new spare key. The old one doesn't open this disk any more.
    pub fn new_spare(
        &mut self,
        disk: &mut impl BlockDevice,
        smith: &mut Locksmith,
    ) -> Result<SpareKey, Error> {
        let (lock, spare) = self.lock.with_spare(&self.master, smith)?;
        self.lock = lock;
        self.save(disk, 2)?;
        Ok(spare)
    }

    /// How many blocks the disk has for files.
    pub fn capacity(&self) -> u64 {
        u64::from(self.blocks.saturating_sub(FIRST_BLOCK))
    }

    /// Blocks no file uses, not even one that is still arriving.
    pub fn free_blocks(&self) -> u64 {
        let used = Used::of(self.files().chain(self.arriving()));
        used.gaps(self.blocks).map(|gap| u64::from(gap.count)).sum()
    }

    /// The directory, entry by entry: a file, or None where one is free.
    pub(crate) fn entries(&self) -> impl Iterator<Item = Option<File>> + '_ {
        self.entries
            .iter()
            .map(|entry| File::from_entry(entry, self.blocks))
    }

    /// Every file, in the directory's order.
    pub fn files(&self) -> impl Iterator<Item = File> + '_ {
        self.entries().flatten()
    }

    fn arriving(&self) -> impl Iterator<Item = File> + '_ {
        self.uploads.iter().flatten().map(|upload| upload.file)
    }

    fn position(&self, area: Area, name: &Name) -> Option<usize> {
        self.entries()
            .position(|file| file.is_some_and(|f| f.area == area && f.name == *name))
    }

    pub fn find(&self, area: Area, name: &Name) -> Result<File, Error> {
        self.files()
            .find(|f| f.area == area && f.name == *name)
            .ok_or(Error::NotFound)
    }

    /// Read `file` from byte `offset` on, as far as it or `out` goes.
    /// Returns how many bytes that was. `file` must come from `find`, with no
    /// change to the Vault since.
    pub fn read(
        &self,
        disk: &mut impl BlockDevice,
        file: &File,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let left = file.length.saturating_sub(offset);
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(out.len());
        let mut at = offset;
        let mut room = out.get_mut(..want).unwrap_or_default();
        while !room.is_empty() {
            let mut block = [0; BLOCK];
            let index = at / BYTES;
            let place = file.block(index).ok_or(Error::Damaged)?;
            disk.read_block(place, &mut block)?;
            let (data, tag) = block.split_last_chunk_mut().ok_or(Error::Damaged)?;
            if !aead_open(&file.key, &nonce(index), &[], data, tag) {
                return Err(Error::Altered);
            }
            let bytes = data.get((at % BYTES) as usize..).unwrap_or_default();
            let (now, later) = room.split_at_mut(bytes.len().min(room.len()));
            for (slot, &byte) in now.iter_mut().zip(bytes) {
                *slot = byte;
            }
            at = at.saturating_add(now.len() as u64);
            room = later;
        }
        Ok(want)
    }

    /// Start the upload `slot`, below `MAX_UPLOADS`: a file of `length`
    /// bytes, which will take the place of the one by that name. An upload
    /// already under way there is dropped.
    pub fn begin(
        &mut self,
        slot: usize,
        area: Area,
        name: &Name,
        length: u64,
    ) -> Result<(), Error> {
        *self.uploads.get_mut(slot).ok_or(Error::BadUpload)? = None;
        self.entry_for(area, name)?;
        let file = File {
            area,
            name: *name,
            length,
            stamp: 0,
            key: draw(self.random)?,
            extents: self.allocate(blocks_for(length))?,
        };
        if let Some(upload) = self.uploads.get_mut(slot) {
            *upload = Some(Upload { file, done: 0 });
        }
        Ok(())
    }

    /// Add the next part to the upload `slot`. Each part follows the last
    /// one and, but for the last of all, is a multiple of [`DATA`]. If the
    /// disk fails, the upload is dropped: otherwise that part could come
    /// again with other bytes in it, and be encrypted in the same way.
    pub fn put(
        &mut self,
        disk: &mut impl BlockDevice,
        slot: usize,
        offset: u64,
        part: &[u8],
    ) -> Result<(), Error> {
        let slot = self.uploads.get_mut(slot).ok_or(Error::BadUpload)?;
        let upload = slot.as_mut().ok_or(Error::BadUpload)?;
        let left = upload.file.length.saturating_sub(upload.done);
        let length = part.len() as u64;
        let fits = length == left || (length < left && part.len().is_multiple_of(DATA));
        if offset != upload.done || !fits {
            return Err(Error::BadUpload);
        }
        let added = upload.add(disk, part);
        if added.is_err() {
            *slot = None;
        }
        added
    }

    /// The upload `slot` is complete: from now on it is the file by that
    /// name. The old one is gone only once the new one is safely there.
    pub fn commit(&mut self, disk: &mut impl BlockDevice, slot: usize) -> Result<(), Error> {
        let upload = self.uploads.get_mut(slot).and_then(Option::take);
        let Upload { mut file, done } = upload.ok_or(Error::BadUpload)?;
        if done != file.length {
            return Err(Error::BadUpload);
        }
        let index = self.entry_for(file.area, &file.name)?;
        file.stamp = self.generation.saturating_add(1);
        self.change(disk, index, file.to_entry())
    }

    pub fn remove(
        &mut self,
        disk: &mut impl BlockDevice,
        area: Area,
        name: &Name,
    ) -> Result<(), Error> {
        let index = self.position(area, name).ok_or(Error::NotFound)?;
        self.change(disk, index, FREE)
    }

    /// The entry a file by this name has or would get.
    fn entry_for(&self, area: Area, name: &Name) -> Result<usize, Error> {
        self.position(area, name)
            .or_else(|| self.entries.iter().position(|&entry| entry == FREE))
            .ok_or(Error::DirectoryFull)
    }

    /// Find `need` free blocks, in as few runs as will do.
    fn allocate(&self, need: u64) -> Result<[Extent; MAX_EXTENTS], Error> {
        let mut used = Used::of(self.files().chain(self.arriving()));
        let mut extents = [Extent::NONE; MAX_EXTENTS];
        let mut left = u32::try_from(need).map_err(|_| Error::NoSpace)?;
        for extent in &mut extents {
            if left == 0 {
                break;
            }
            // The smallest gap that holds the rest, or else the largest.
            let snug = used
                .gaps(self.blocks)
                .filter(|gap| gap.count >= left)
                .min_by_key(|gap| gap.count);
            let gap = snug
                .or_else(|| used.gaps(self.blocks).max_by_key(|gap| gap.count))
                .ok_or(Error::NoSpace)?;
            *extent = Extent {
                start: gap.start,
                count: gap.count.min(left),
            };
            left = left.saturating_sub(extent.count);
            used.push(*extent);
            used.sort();
        }
        if left > 0 {
            return Err(Error::NoSpace);
        }
        Ok(extents)
    }

    /// Change one entry, for good.
    fn change(
        &mut self,
        disk: &mut impl BlockDevice,
        index: usize,
        entry: Entry,
    ) -> Result<(), Error> {
        if let Some(slot) = self.entries.get_mut(index) {
            *slot = entry;
        }
        self.save(disk, 1)
    }

    /// Write this many copies of the directory: both, if nothing may be left
    /// of what the older one says. If that fails, see what the disk holds.
    fn save(&mut self, disk: &mut impl BlockDevice, copies: usize) -> Result<(), Error> {
        for _ in 0..copies {
            self.settled = false;
            if let Err(why) = self.store(disk) {
                let _ = self.settle(disk);
                return Err(why);
            }
        }
        Ok(())
    }

    /// Write the directory over the older copy, which from then on is the
    /// one that counts.
    fn store(&mut self, disk: &mut impl BlockDevice) -> Result<(), Error> {
        let next = self.current ^ 1;
        let mut header = Header {
            generation: self.generation.saturating_add(1),
            blocks: self.blocks,
            lock: self.lock,
            salt: draw(self.random)?,
            tag: [0; TAG],
        };
        let mut entries = self.entries;
        header.tag = aead_seal(
            &header.key(&self.master).0,
            &NONCE,
            covered(&header.to_block(0)),
            entries.as_flattened_mut(),
        );
        let mut checksum = Checksum::of(&header.to_block(0));
        let header_at = COPY_BLOCKS.saturating_mul(next as u64);
        let mut at = header_at;
        for block in entries.as_flattened().as_chunks().0 {
            at = at.saturating_add(1);
            disk.write_block(at, block)?;
            checksum.add(block);
        }
        // The header comes last, as it says that the entries are there, and
        // so are the files they speak of.
        disk.flush()?;
        disk.write_block(header_at, &header.to_block(checksum.value()))?;
        disk.flush()?;
        self.current = next;
        self.generation = header.generation;
        self.settled = true;
        Ok(())
    }

    /// Whether the Vault knows what the disk holds.
    pub fn is_settled(&self) -> bool {
        self.settled
    }

    /// Read the directory again. Whatever was arriving is dropped.
    pub fn settle(&mut self, disk: &mut impl BlockDevice) -> Result<(), Error> {
        let newest = newest(disk)?;
        self.load(disk, &newest)
    }

    /// Read the directory from the copy that counts.
    fn load(&mut self, disk: &mut impl BlockDevice, newest: &Newest) -> Result<(), Error> {
        let Newest { copy, header, .. } = newest;
        self.settled = false;
        self.uploads = [const { None }; MAX_UPLOADS];
        let mut at = COPY_BLOCKS.saturating_mul(*copy as u64);
        for block in self.entries.as_flattened_mut().as_chunks_mut().0 {
            at = at.saturating_add(1);
            disk.read_block(at, block)?;
        }
        let authentic = aead_open(
            &header.key(&self.master).0,
            &NONCE,
            covered(&header.to_block(0)),
            self.entries.as_flattened_mut(),
            &header.tag,
        );
        self.blocks = header.blocks;
        if !authentic || !self.sound() {
            return Err(Error::Altered);
        }
        self.generation = header.generation;
        self.current = *copy;
        self.lock = header.lock;
        self.settled = true;
        Ok(())
    }

    /// Whether every entry makes sense, no two files have the same name, and
    /// no block is in two files.
    fn sound(&self) -> bool {
        let taken = self.entries.iter().filter(|&&entry| entry != FREE).count();
        let one_each = |file: File| {
            let same = |f: &File| f.area == file.area && f.name == file.name;
            self.files().filter(same).count() == 1
        };
        self.files().count() == taken
            && self.files().all(one_each)
            && Used::of(self.files()).disjoint()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        wipe(self.entries.as_flattened_mut());
        for upload in self.uploads.iter_mut().flatten() {
            wipe(&mut upload.file.key);
        }
    }
}

/// The header of a copy of the directory.
struct Header {
    /// The whole copy with the highest one counts.
    generation: u64,
    /// The size of the disk.
    blocks: u32,
    lock: Lock,
    /// The entries are encrypted under a key made from this and the master
    /// key. It is a new one each time.
    salt: [u8; KEY],
    tag: [u8; TAG],
}

/// How much of a header there is before the tag, which covers that too.
const COVERED: usize = MAGIC.len() + 8 + 4 + Lock::LEN + KEY;

fn covered(header: &[u8; BLOCK]) -> &[u8] {
    header.get(..COVERED).unwrap_or_default()
}

impl Header {
    /// magic [8] ‖ generation u64 ‖ blocks u32 ‖ lock ‖ salt [32] ‖ tag [16]
    ///   ‖ checksum u32 ‖ zeros
    fn to_block(&self, checksum: u32) -> [u8; BLOCK] {
        let mut block = [0; BLOCK];
        let mut out = Writer::new(&mut block);
        let _ = out.put(MAGIC);
        let _ = out.put(&self.generation.to_le_bytes());
        let _ = out.put(&self.blocks.to_le_bytes());
        let _ = self.lock.write(&mut out);
        let _ = out.put(&self.salt);
        let _ = out.put(&self.tag);
        let _ = out.put(&checksum.to_le_bytes());
        block
    }

    /// Read a header. The checksum is for whoever has the entries too.
    fn from_block(block: &[u8; BLOCK]) -> Result<Header, Error> {
        if *block == UNFINISHED {
            return Err(Error::Blank);
        }
        let mut from = Reader(block);
        match from.array() {
            Some(MAGIC) => {}
            Some(OLD_MAGIC) => return Err(Error::Outdated),
            _ => return Err(Error::Foreign),
        }
        let mut read = || {
            Some(Header {
                generation: from.u64()?,
                blocks: from.u32()?,
                lock: Lock::read(&mut from)?,
                salt: *from.array()?,
                tag: *from.array()?,
            })
        };
        read().ok_or(Error::Damaged)
    }

    /// The key for the entries that come with this header.
    fn key(&self, master: &Secret) -> Secret {
        let what = b"Rook Vault directory";
        Secret(derive_key_sha512(&self.salt, &master.0, what))
    }
}

/// The copy of the directory that counts.
struct Newest {
    copy: usize,
    header: Header,
    /// Whether the other one is whole too, and has the same lock. If not,
    /// perhaps an old password still opens it.
    alike: bool,
}

/// Find the newest copy that is whole. If there is none, the error says what
/// there is instead.
fn newest(disk: &mut impl BlockDevice) -> Result<Newest, Error> {
    if disk.blocks() < MIN_BLOCKS {
        return Err(Error::TooSmall);
    }
    let (copy, header, other) = match (read_copy(disk, 0), read_copy(disk, 1)) {
        (Ok(a), Ok(b)) if b.generation > a.generation => (1, b, Some(a)),
        (Ok(a), b) => (0, a, b.ok()),
        (_, Ok(b)) => (1, b, None),
        (Err(Error::Foreign), Err(Error::Foreign)) => {
            return Err(match is_blank(disk)? {
                true => Error::Blank,
                false => Error::Foreign,
            });
        }
        (Err(Error::Foreign), Err(e)) | (Err(e), _) => return Err(e),
    };
    let alike = other.is_some_and(|other| other.lock == header.lock);
    Ok(Newest {
        copy,
        header,
        alike,
    })
}

/// Read one copy of the directory, and return its header if all of it is
/// whole. `Foreign` if there is none, `Damaged` if there is but it was cut
/// short. That nobody changed it shows only once there is a key.
fn read_copy(disk: &mut impl BlockDevice, copy: usize) -> Result<Header, Error> {
    let mut at = COPY_BLOCKS.saturating_mul(copy as u64);
    let mut found = [0; BLOCK];
    disk.read_block(at, &mut found)?;
    let header = Header::from_block(&found)?;
    let mut checksum = Checksum::of(&header.to_block(0));
    for _ in 0..ENTRY_BLOCKS {
        let mut block = [0; BLOCK];
        at = at.saturating_add(1);
        disk.read_block(at, &mut block)?;
        checksum.add(&block);
    }
    let whole = found == header.to_block(checksum.value());
    let size = u64::from(header.blocks);
    let fits = size >= MIN_BLOCKS && size <= disk.blocks();
    (whole && fits).then_some(header).ok_or(Error::Damaged)
}

/// Whether the disk looks as if nothing was ever written to it: all zeros
/// where the directory would go, at the end, where other systems keep
/// things too, and at places spread over the rest.
fn is_blank(disk: &mut impl BlockDevice) -> Result<bool, Error> {
    const ENDS: u64 = FIRST_BLOCK as u64;
    const SPREAD: u64 = 256;
    let blocks = disk.blocks();
    let start = 0..ENDS.min(blocks);
    let end = blocks.saturating_sub(ENDS)..blocks;
    let spread = (0..SPREAD).map(|i| (blocks / SPREAD).saturating_mul(i));
    for at in start.chain(end).chain(spread) {
        let mut block = [0; BLOCK];
        disk.read_block(at, &mut block)?;
        if at == 0 && block == UNFINISHED {
            return Ok(true);
        }
        if block != [0; BLOCK] {
            return Ok(false);
        }
    }
    Ok(true)
}

/// CRC-32, as in Ethernet and zip files. It finds writes that were cut
/// short, even while the Vault is locked. It is no defense against someone
/// who means to fool it: that is what the tags are for.
struct Checksum(u32);

impl Checksum {
    fn of(bytes: &[u8]) -> Checksum {
        let mut checksum = Checksum(u32::MAX);
        checksum.add(bytes);
        checksum
    }

    fn add(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            let [low, ..] = self.0.to_le_bytes();
            let step = CRC_TABLE.get(usize::from(low ^ byte)).copied();
            self.0 = (self.0 >> 8) ^ step.unwrap_or_default();
        }
    }

    fn value(&self) -> u32 {
        !self.0
    }
}

// Worked out by the compiler, which would notice an index out of range.
#[allow(clippy::indexing_slicing)]
static CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 * (crc & 1));
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[cfg(test)]
pub(crate) mod for_tests {
    use super::*;

    impl Vault {
        pub fn current_copy(&self) -> usize {
            self.current
        }

        /// The directory as it is encrypted on the disk.
        pub fn entries_mut(&mut self) -> &mut [u8] {
            self.entries.as_flattened_mut()
        }

        /// Write it out, whatever it says.
        pub fn store_anyway(&mut self, disk: &mut impl BlockDevice) {
            self.store(disk).unwrap();
        }
    }

    pub fn crc(bytes: &[u8]) -> u32 {
        Checksum::of(bytes).value()
    }

    /// Make the checksum in the header of the first copy right again, if that
    /// still is one.
    pub fn vouch(image: &mut [[u8; BLOCK]]) {
        let Ok(header) = Header::from_block(&image[0]) else {
            return;
        };
        let mut checksum = Checksum::of(&header.to_block(0));
        checksum.add(image[1..COPY_BLOCKS as usize].as_flattened());
        image[0] = header.to_block(checksum.value());
    }

    pub const COPY: usize = COPY_BLOCKS as usize;
    pub const FIRST: usize = FIRST_BLOCK as usize;
    pub const ENTRY_LEN: usize = ENTRY;
}
