//! Parses the boot loader's memory map, command line and graphics mode.
//!
//! This is input from outside the Keep, so it follows the Gatehouse
//! rules: every field is read with bounds checks into a typed structure
//! before anything uses it, malformed data is dropped rather than
//! trusted, and nothing here can panic.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

pub const MAX_REGIONS: usize = 32;
const MAX_CMDLINE: usize = 128;
/// Multiboot memory map entry: size (u32), base (u64), length (u64),
/// type (u32). `size` counts the bytes after itself.
const ENTRY_MIN: u32 = 20;
const TYPE_AVAILABLE: u32 = 1;

#[derive(Clone, Copy)]
pub struct Region {
    pub start: u64,
    pub len: u64,
    pub usable: bool,
}

/// A graphics mode: where its pixels are in physical memory, and how.
#[derive(Clone, Copy)]
pub struct Framebuffer {
    pub address: u64,
    /// Bytes from one row of pixels to the next.
    pub pitch: usize,
    pub width: usize,
    pub height: usize,
    /// 2, 3 or 4.
    pub pixel_bytes: usize,
    /// Red, green and blue in a pixel: each one's lowest bit, and how many
    /// bits it has, 8 at most.
    pub colors: [(u32, u32); 3],
}

impl Framebuffer {
    /// The biggest screen the Keep maps, in bytes.
    const MAX_BYTES: u64 = 128 << 20;

    pub fn bytes(&self) -> u64 {
        (self.pitch as u64).saturating_mul(self.height as u64)
    }

    /// Read the loader's description: address (u64), pitch, width, height
    /// (u32 each), bits per pixel, type (u8 each), then position and size
    /// of red, green and blue (u8 each). None unless the mode is one the
    /// Keep can draw in.
    ///
    /// The Multiboot specification puts the colors right after the type, at
    /// 22. GRUB leaves two bytes of padding and puts them at 24.
    fn parse(bytes: &[u8]) -> Option<Framebuffer> {
        const DIRECT_COLOR: u8 = 1;
        let byte = |at: usize| bytes.get(at).copied();
        let size = |at: usize| read_u32(bytes, at).and_then(|n| usize::try_from(n).ok());
        let mode = Framebuffer {
            address: read_u64(bytes, 0)?,
            pitch: size(8)?,
            width: size(12)?,
            height: size(16)?,
            pixel_bytes: match byte(20)? {
                16 => 2,
                24 => 3,
                32 => 4,
                _ => return None,
            },
            colors: [24, 22].into_iter().find_map(|at| colors(bytes, at))?,
        };
        let line = mode.width.checked_mul(mode.pixel_bytes)?;
        let fits = mode.width > 0
            && mode.height > 0
            && mode.pitch >= line
            && mode.pitch.is_multiple_of(4)
            && mode.bytes() <= Self::MAX_BYTES;
        let placed = mode.address != 0
            && mode.address.is_multiple_of(4096)
            && mode.address.checked_add(Self::MAX_BYTES)? < 1 << 52;
        (byte(21)? == DIRECT_COLOR && fits && placed).then_some(mode)
    }
}

/// Where red, green and blue are in a pixel, from their positions and sizes
/// at `at`. None unless each has 5 to 8 bits of its own.
fn colors(bytes: &[u8], at: usize) -> Option<[(u32, u32); 3]> {
    let fields: [u8; 6] = bytes.get(at..)?.first_chunk().copied()?;
    let [r, r_size, g, g_size, b, b_size] = fields.map(u32::from);
    let colors = [(r, r_size), (g, g_size), (b, b_size)];
    let mut used = 0u32;
    for (low, size) in colors {
        if low > 24 || !(5..=8).contains(&size) {
            return None;
        }
        let bits = (0xFFu32 >> 8u32.checked_sub(size)?) << low;
        if used & bits != 0 {
            return None;
        }
        used |= bits;
    }
    Some(colors)
}

pub struct BootInfo {
    regions: [Region; MAX_REGIONS],
    count: usize,
    dropped: usize,
    cmdline: [u8; MAX_CMDLINE],
    cmdline_len: usize,
    framebuffer: Option<Framebuffer>,
    framebuffer_given: bool,
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    bytes.get(at..end)?.try_into().ok().map(u32::from_le_bytes)
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    bytes.get(at..end)?.try_into().ok().map(u64::from_le_bytes)
}

impl BootInfo {
    pub fn parse(mmap: &[u8], cmdline: &[u8], framebuffer: &[u8]) -> BootInfo {
        let mut info = BootInfo {
            regions: [Region {
                start: 0,
                len: 0,
                usable: false,
            }; MAX_REGIONS],
            count: 0,
            dropped: 0,
            cmdline: [0; MAX_CMDLINE],
            cmdline_len: 0,
            framebuffer: Framebuffer::parse(framebuffer),
            framebuffer_given: !framebuffer.is_empty(),
        };
        info.parse_mmap(mmap);
        for (slot, &byte) in info.cmdline.iter_mut().zip(cmdline) {
            // Keep printable ASCII only; anything else becomes '?'.
            *slot = if (0x20..0x7F).contains(&byte) {
                byte
            } else {
                b'?'
            };
        }
        info.cmdline_len = cmdline.len().min(MAX_CMDLINE);
        info
    }

    fn parse_mmap(&mut self, mmap: &[u8]) {
        let mut at = 0usize;
        while let Some(size) = read_u32(mmap, at) {
            let entry = at.checked_add(4);
            let (Some(entry), true) = (entry, size >= ENTRY_MIN) else {
                return; // malformed: stop reading
            };
            let (Some(start), Some(len), Some(kind)) = (
                read_u64(mmap, entry),
                entry.checked_add(8).and_then(|a| read_u64(mmap, a)),
                entry.checked_add(16).and_then(|a| read_u32(mmap, a)),
            ) else {
                return; // truncated entry
            };
            if start.checked_add(len).is_some() && len > 0 {
                match self.regions.get_mut(self.count) {
                    Some(slot) => {
                        *slot = Region {
                            start,
                            len,
                            usable: kind == TYPE_AVAILABLE,
                        };
                        self.count = self.count.saturating_add(1);
                    }
                    None => self.dropped = self.dropped.saturating_add(1),
                }
            }
            let Some(next) = entry.checked_add(size as usize) else {
                return;
            };
            at = next;
        }
    }

    /// Whether the loader described a screen at all.
    pub fn framebuffer_given(&self) -> bool {
        self.framebuffer_given
    }

    /// The graphics mode the loader turned on, unless its memory would be on
    /// top of RAM, where the Keep must never draw.
    pub fn framebuffer(&self) -> Option<Framebuffer> {
        self.framebuffer.filter(|f| {
            let end = f.address.saturating_add(f.bytes());
            !self
                .regions()
                .iter()
                .any(|r| r.usable && f.address < r.start.saturating_add(r.len) && r.start < end)
        })
    }

    pub fn regions(&self) -> &[Region] {
        self.regions.get(..self.count).unwrap_or(&[])
    }

    /// Regions past MAX_REGIONS that were left out.
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    pub fn usable_bytes(&self) -> u64 {
        self.regions()
            .iter()
            .filter(|r| r.usable)
            .fold(0u64, |sum, r| sum.saturating_add(r.len))
    }

    pub fn cmdline(&self) -> &str {
        let bytes = self.cmdline.get(..self.cmdline_len).unwrap_or(&[]);
        core::str::from_utf8(bytes).unwrap_or("")
    }

    /// Whether the command line contains `word` as a whole word.
    pub fn has_word(&self, word: &str) -> bool {
        self.cmdline().split(' ').any(|w| w == word)
    }

    /// The value of `key=value` on the command line, if present.
    pub fn value(&self, key: &str) -> Option<&str> {
        self.cmdline().split(' ').find_map(|w| {
            let (k, v) = w.split_once('=')?;
            (k == key).then_some(v)
        })
    }

    /// The end of the highest usable region.
    pub fn top_of_ram(&self) -> u64 {
        self.regions()
            .iter()
            .filter(|r| r.usable)
            .map(|r| r.start.saturating_add(r.len))
            .max()
            .unwrap_or(0)
    }
}
