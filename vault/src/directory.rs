//! The directory: where every file is, and how that changes.

use crate::bytes::{Reader, Writer};
use crate::names::{Area, Name};
use crate::{BLOCK, BlockDevice, Error};

/// The most files a Vault holds.
pub const MAX_FILES: usize = 256;
/// The smallest disk that can hold a Vault: 128 KiB.
pub const MIN_BLOCKS: u64 = 256;
/// The most runs of blocks one file may be in.
const MAX_EXTENTS: usize = 8;
/// Files that may be arriving at once.
pub(crate) const MAX_UPLOADS: usize = 4;

/// Bytes in an entry, and how many entries there are to a block.
const ENTRY: usize = 128;
const PER_BLOCK: usize = BLOCK / ENTRY;
const ENTRY_BLOCKS: usize = MAX_FILES / PER_BLOCK;
/// Bytes in a block, as offsets into a file count them.
const BYTES: u64 = BLOCK as u64;
/// Blocks in one copy of the directory: a header, then the entries.
const COPY_BLOCKS: u64 = 1 + ENTRY_BLOCKS as u64;
/// Files start after the two copies.
const FIRST_BLOCK: u32 = 2 * COPY_BLOCKS as u32;

const MAGIC: &[u8; 8] = b"ROOKVLT2";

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

/// A file, as the directory describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub area: Area,
    pub name: Name,
    /// In bytes.
    pub length: u64,
    /// Different each time the file is written, so that someone who reads it
    /// in parts can tell if it was replaced in between.
    pub stamp: u64,
    extents: [Extent; MAX_EXTENTS],
}

/// How many blocks `length` bytes take up.
fn blocks_for(length: u64) -> u64 {
    length.div_ceil(BYTES)
}

impl File {
    /// name [32] ‖ area u8 ‖ 7 zeros ‖ length u64 ‖ stamp u64
    ///   ‖ 8 × (start u32 ‖ count u32) ‖ 8 zeros
    fn to_entry(self) -> Entry {
        let mut entry = FREE;
        let mut out = Writer::new(&mut entry);
        let _ = out.put(self.name.padded());
        let _ = out.put(&[self.area as u8, 0, 0, 0, 0, 0, 0, 0]);
        let _ = out.put(&self.length.to_le_bytes());
        let _ = out.put(&self.stamp.to_le_bytes());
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

/// A file that is arriving. Nothing else knows of it until it is complete.
struct Upload {
    file: File,
    /// Bytes that have arrived.
    done: u64,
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
/// it. If one fails with [`Error::Device`] while changing a file, what is on
/// the disk isn't known any more, and the Vault must be opened again.
pub struct Vault {
    blocks: u32,
    /// The generation of the copy that counts, and which copy that is. The
    /// other one is written next.
    generation: u64,
    current: usize,
    entries: [Entry; MAX_FILES],
    /// For each copy, a bit for every block of entries that isn't yet as it
    /// is in memory.
    stale: [u64; 2],
    uploads: [Option<Upload>; MAX_UPLOADS],
}

impl Vault {
    /// Open the Vault on `disk`, and check all of its directory. If there is
    /// none, the error says what there is instead.
    pub fn open(disk: &mut impl BlockDevice) -> Result<Vault, Error> {
        if disk.blocks() < MIN_BLOCKS {
            return Err(Error::TooSmall);
        }
        match (read_copy(disk, 0), read_copy(disk, 1)) {
            (Ok(a), Ok(b)) if b.generation > a.generation => Ok(b),
            (Ok(a), _) => Ok(a),
            (_, Ok(b)) => Ok(b),
            (Err(Error::Foreign), Err(Error::Foreign)) => Err(match is_blank(disk)? {
                true => Error::Blank,
                false => Error::Foreign,
            }),
            (Err(Error::Foreign), Err(e)) | (Err(e), _) => Err(e),
        }
    }

    /// Put an empty Vault on a blank disk. Any other is refused, and left as
    /// it is.
    pub fn format(disk: &mut impl BlockDevice) -> Result<Vault, Error> {
        if disk.blocks() < MIN_BLOCKS {
            return Err(Error::TooSmall);
        }
        if !is_blank(disk)? {
            return Err(Error::Foreign);
        }
        let mut vault = Vault {
            blocks: u32::try_from(disk.blocks()).unwrap_or(u32::MAX),
            generation: 0,
            current: 1,
            entries: [FREE; MAX_FILES],
            stale: [u64::MAX; 2],
            uploads: [const { None }; MAX_UPLOADS],
        };
        // Once for each copy.
        vault.store(disk)?;
        vault.store(disk)?;
        Ok(vault)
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
            let place = file.block(at / BYTES).ok_or(Error::Damaged)?;
            disk.read_block(place, &mut block)?;
            let bytes = block.get((at % BYTES) as usize..);
            let bytes = bytes.unwrap_or_default();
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
            extents: self.allocate(blocks_for(length))?,
        };
        if let Some(upload) = self.uploads.get_mut(slot) {
            *upload = Some(Upload { file, done: 0 });
        }
        Ok(())
    }

    /// Add the next part to the upload `slot`. Each part follows the last
    /// one and, but for the last of all, is a whole number of blocks.
    pub fn put(
        &mut self,
        disk: &mut impl BlockDevice,
        slot: usize,
        offset: u64,
        part: &[u8],
    ) -> Result<(), Error> {
        let upload = self.uploads.get_mut(slot).and_then(Option::as_mut);
        let upload = upload.ok_or(Error::BadUpload)?;
        let left = upload.file.length.saturating_sub(upload.done);
        let length = part.len() as u64;
        let fits = length == left || (length < left && part.len().is_multiple_of(BLOCK));
        if offset != upload.done || !fits {
            return Err(Error::BadUpload);
        }
        for bytes in part.chunks(BLOCK) {
            let mut block = [0; BLOCK];
            for (slot, &byte) in block.iter_mut().zip(bytes) {
                *slot = byte;
            }
            let index = upload.done / BYTES;
            let place = upload.file.block(index).ok_or(Error::BadUpload)?;
            disk.write_block(place, &block)?;
            upload.done = upload.done.saturating_add(bytes.len() as u64);
        }
        Ok(())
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
        for stale in &mut self.stale {
            *stale |= bit(index / PER_BLOCK);
        }
        self.store(disk)
    }

    /// Write the directory over the older copy, which from then on is the
    /// one that counts.
    fn store(&mut self, disk: &mut impl BlockDevice) -> Result<(), Error> {
        let next = self.current ^ 1;
        let stale = self.stale.get_mut(next).ok_or(Error::Damaged)?;
        let header_at = COPY_BLOCKS.saturating_mul(next as u64);
        let mut at = header_at;
        for (i, entries) in self.entries.as_chunks::<PER_BLOCK>().0.iter().enumerate() {
            at = at.saturating_add(1);
            if *stale & bit(i) != 0
                && let Some(block) = entries.as_flattened().first_chunk()
            {
                disk.write_block(at, block)?;
            }
        }
        // The header comes last, as it says that the entries are there, and
        // so are the files they speak of.
        disk.flush()?;
        let generation = self.generation.saturating_add(1);
        let header = header(generation, self.blocks, &self.entries);
        disk.write_block(header_at, &header)?;
        disk.flush()?;
        *stale = 0;
        self.current = next;
        self.generation = generation;
        Ok(())
    }
}

/// The bit for block `index` of the entries.
fn bit(index: usize) -> u64 {
    u32::try_from(index)
        .ok()
        .and_then(|index| 1u64.checked_shl(index))
        .unwrap_or(0)
}

/// The header of a copy of the directory:
/// magic [8] ‖ generation u64 ‖ blocks u32 ‖ checksum u32 ‖ zeros
fn header(generation: u64, blocks: u32, entries: &[Entry; MAX_FILES]) -> [u8; BLOCK] {
    let with = |checksum: u32| {
        let mut header = [0; BLOCK];
        let mut out = Writer::new(&mut header);
        let _ = out.put(MAGIC);
        let _ = out.put(&generation.to_le_bytes());
        let _ = out.put(&blocks.to_le_bytes());
        let _ = out.put(&checksum.to_le_bytes());
        header
    };
    with(crc32([with(0).as_slice(), entries.as_flattened()]))
}

/// Read one copy of the directory and check all of it. `Foreign` if there is
/// none, `Damaged` if there is but it is not whole.
fn read_copy(disk: &mut impl BlockDevice, copy: usize) -> Result<Vault, Error> {
    let mut at = COPY_BLOCKS.saturating_mul(copy as u64);
    let mut found = [0; BLOCK];
    disk.read_block(at, &mut found)?;
    let mut from = Reader(&found);
    if from.array() != Some(MAGIC) {
        return Err(Error::Foreign);
    }
    let (Some(generation), Some(blocks)) = (from.u64(), from.u32()) else {
        return Err(Error::Damaged);
    };
    let mut entries = [FREE; MAX_FILES];
    for entries in entries.as_chunks_mut::<PER_BLOCK>().0 {
        at = at.saturating_add(1);
        if let Some(block) = entries.as_flattened_mut().first_chunk_mut() {
            disk.read_block(at, block)?;
        }
    }
    let vault = Vault {
        blocks,
        generation,
        current: copy,
        entries,
        // Nothing is known of the other copy.
        stale: if copy == 0 {
            [0, u64::MAX]
        } else {
            [u64::MAX, 0]
        },
        uploads: [const { None }; MAX_UPLOADS],
    };
    let whole = found == header(generation, blocks, &vault.entries);
    let fits = u64::from(blocks) >= MIN_BLOCKS && u64::from(blocks) <= disk.blocks();
    if whole && fits && vault.sound() {
        Ok(vault)
    } else {
        Err(Error::Damaged)
    }
}

impl Vault {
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
        if block != [0; BLOCK] {
            return Ok(false);
        }
    }
    Ok(true)
}

/// CRC-32, as in Ethernet and zip files. It finds writes that were cut
/// short. It is no defense against someone who means to fool it.
fn crc32<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u32 {
    let mut crc = u32::MAX;
    for &byte in parts.into_iter().flatten() {
        let [low, ..] = crc.to_le_bytes();
        let step = CRC_TABLE.get(usize::from(low ^ byte)).copied();
        crc = (crc >> 8) ^ step.unwrap_or_default();
    }
    !crc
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
    }

    pub fn crc(bytes: &[u8]) -> u32 {
        crc32([bytes])
    }

    /// Write a header that vouches for the entries in the copy at the start
    /// of `image`, whatever they say.
    pub fn vouch(image: &mut [[u8; BLOCK]], blocks: u32) {
        let mut entries = [FREE; MAX_FILES];
        let found = image[1..COPY_BLOCKS as usize].as_flattened();
        entries.as_flattened_mut().copy_from_slice(found);
        image[0] = header(1 << 40, blocks, &entries);
    }

    pub const COPY: usize = COPY_BLOCKS as usize;
    pub const FIRST: usize = FIRST_BLOCK as usize;
    pub const ENTRY_LEN: usize = ENTRY;
}
