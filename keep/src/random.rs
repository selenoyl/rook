//! The Keep's randomness: a ChaCha20 fast-key-erasure CSPRNG, fed from the
//! CPU's hardware random generator.
//!
//! For every request, [`fill`] first mixes fresh words from RDSEED (or
//! RDRAND) into the key. Then it runs ChaCha20 over zeros to make keystream:
//! its first 32 bytes become the new key, erasing the old, so output can
//! never be run backwards to recover earlier bytes; the rest answers the
//! request.
//!
//! The fresh words are for virtual machines. One can be copied, or set back
//! to how it was an hour ago, and the key with it. Without them it would then
//! draw the same numbers twice, and encrypt two things under the same key.
//!
//! If the CPU has no hardware source, nobody gets any random bytes. Keys made
//! from a clock could be guessed, and would look just like good ones.
//!
//! The generator is behind the interrupt-safe cell, so a syscall and an
//! interrupt can't draw from it at the same time.

#![forbid(unsafe_code)]

use crate::arch::cpu;
use crate::arch::sync::Exclusive;
use abi::MAX_RANDOM;

const KEY: usize = 32;
const NONCE: [u8; 12] = [0u8; 12];

struct Rng {
    key: [u8; KEY],
}

static RNG: Exclusive<Rng> = Exclusive::new(Rng { key: [0; KEY] });

/// Mix fresh words from the hardware into the key. Returns the source's name
/// (`"RDSEED"` or `"RDRAND"`), or None if the CPU has neither.
pub fn feed() -> Option<&'static str> {
    let mut words = [0u64; KEY / 8];
    let source = cpu::hardware_random(&mut words)?;
    RNG.with(|r| {
        for (byte, fresh) in r
            .key
            .iter_mut()
            .zip(words.map(u64::to_le_bytes).as_flattened())
        {
            *byte ^= fresh;
        }
    })?;
    Some(source)
}

/// Fill `out` (at most `MAX_RANDOM` bytes) with random bytes. Returns false,
/// and no bytes, if the CPU has no source of them.
pub fn fill(out: &mut [u8]) -> bool {
    if feed().is_none() {
        return false;
    }
    let n = out.len().min(MAX_RANDOM as usize);
    RNG.with(|r| {
        let mut block = [0u8; KEY + MAX_RANDOM as usize];
        let span = &mut block[..KEY + n];
        crypto::chacha20_xor(&r.key, 0, &NONCE, span);
        r.key.copy_from_slice(&block[..KEY]);
        out[..n].copy_from_slice(&block[KEY..KEY + n]);
        crypto::wipe(&mut block);
    })
    .is_some()
}
