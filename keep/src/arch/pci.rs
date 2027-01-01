//! The devices on the first PCI bus.

use super::port::{inl, outl};

/// The register with a device's rights on the bus.
const COMMAND: u32 = 0x04;
/// It answers at its I/O ports.
pub const PORTS: u32 = 1 << 0;
/// It reads and writes memory by itself.
pub const MEMORY: u32 = 1 << 2;

/// The slot of the first device with one of these IDs: the vendor's in the
/// low half, the device's in the high.
pub fn find(ids: &[u32]) -> Option<u32> {
    (0..32).find(|&slot| ids.contains(&read(slot, 0)))
}

fn select(slot: u32, register: u32) {
    // SAFETY: 0xCF8 picks the configuration register that 0xCFC then leads
    // to, and does nothing else.
    unsafe { outl(0xCF8, 1 << 31 | slot << 11 | register) }
}

/// Read a configuration register of the device in `slot`. All ones if there
/// is none.
pub fn read(slot: u32, register: u32) -> u32 {
    select(slot, register);
    // SAFETY: reading the ID, address and command registers, all that is
    // done here, has no side effects.
    unsafe { inl(0xCFC) }
}

/// Give the device in `slot` these rights, and no others.
///
/// # Safety
/// With `MEMORY`, the device reads and writes wherever it was told to. The
/// caller must have told it, and that memory must be the device's alone.
pub unsafe fn allow(slot: u32, rights: u32) {
    select(slot, COMMAND);
    // SAFETY: the caller vouches for what the device does with its rights.
    // The high half of the register is a status that zeros leave alone.
    unsafe { outl(0xCFC, rights) }
}
