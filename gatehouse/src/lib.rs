//! The Gatehouse: how bytes become the fields of a message, and back.
//!
//! Whatever comes from a disk, another machine or another program is read
//! with a [`Reader`]. It checks every length, so a message that is cut short,
//! or too long, or that lies about its own size reads as no message at all.
//! Integers are little-endian.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

/// Takes fields off the front of some bytes.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (field, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(field)
    }

    pub fn slice(&mut self, length: usize) -> Option<&'a [u8]> {
        let (field, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(field)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.array().copied().map(u8::from_le_bytes)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.array().copied().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.array().copied().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.array().copied().map(u64::from_le_bytes)
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    /// None unless every byte was taken.
    pub fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Puts fields one after the other into some room.
pub struct Writer<'a> {
    room: &'a mut [u8],
    used: usize,
}

impl<'a> Writer<'a> {
    pub fn new(room: &'a mut [u8]) -> Writer<'a> {
        Writer { room, used: 0 }
    }

    /// Add a field. None, and nothing added, if there is no room for it.
    pub fn put(&mut self, field: &[u8]) -> Option<()> {
        let end = self.used.checked_add(field.len())?;
        self.room.get_mut(self.used..end)?.copy_from_slice(field);
        self.used = end;
        Some(())
    }

    /// Have `fill` put something into the room that is left. It returns how
    /// many bytes that was.
    pub fn fill<E>(&mut self, fill: impl FnOnce(&mut [u8]) -> Result<usize, E>) -> Result<(), E> {
        let room = self.room.get_mut(self.used..).unwrap_or_default();
        let length = fill(room)?.min(room.len());
        self.used = self.used.saturating_add(length);
        Ok(())
    }

    /// How many bytes were put in.
    pub fn used(&self) -> usize {
        self.used
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_written_reads_back() {
        let mut room = [0; 24];
        let mut out = Writer::new(&mut room);
        out.put(&[7]).unwrap();
        out.put(&0x1234u16.to_le_bytes()).unwrap();
        out.put(&0x89ab_cdefu32.to_le_bytes()).unwrap();
        out.put(&u64::MAX.to_le_bytes()).unwrap();
        out.put(b"rook").unwrap();
        out.fill(|room| {
            room[..3].copy_from_slice(b"end");
            Ok::<_, ()>(3)
        })
        .unwrap();
        let used = out.used();
        assert_eq!(used, 22);

        let mut from = Reader(&room[..used]);
        assert_eq!(from.u8(), Some(7));
        assert_eq!(from.u16(), Some(0x1234));
        assert_eq!(from.u32(), Some(0x89ab_cdef));
        assert_eq!(from.u64(), Some(u64::MAX));
        assert_eq!(from.slice(4), Some(&b"rook"[..]));
        assert_eq!(from.end(), None);
        assert_eq!(from.rest(), b"end");
        assert_eq!(from.end(), Some(()));
    }

    #[test]
    fn a_field_that_is_cut_short_is_no_field_and_takes_nothing() {
        let mut from = Reader(&[1, 2, 3]);
        assert_eq!(from.u32(), None);
        assert_eq!(from.slice(4), None);
        assert_eq!(from.array::<4>(), None);
        assert_eq!(from.rest(), [1, 2, 3]);
    }

    #[test]
    fn a_field_without_room_is_not_written_at_all() {
        let mut room = [0; 3];
        let mut out = Writer::new(&mut room);
        out.put(&[1]).unwrap();
        assert_eq!(out.put(&[2, 3, 4]), None);
        // Nor can whoever fills it claim more than there was.
        out.fill(|_| Ok::<_, ()>(99)).unwrap();
        assert_eq!(out.used(), 3);
        assert_eq!(room, [1, 0, 0]);
    }
}
