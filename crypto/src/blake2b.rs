//! BLAKE2b (RFC 7693), the hash that Argon2 is made from. Without a key, and
//! with 1 to 64 bytes of output.

/// The same as SHA-512's.
const START: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Which word of the message goes where, round by round. The last two of the
/// twelve rounds use the first two rows again.
const ORDER: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const BLOCK: usize = 128;

/// The hash of a message that comes in parts.
pub struct Blake2b {
    state: [u64; 8],
    /// What came last. It waits here until there is more, as the last block
    /// of all is treated differently.
    block: [u8; BLOCK],
    held: usize,
    /// Bytes that went into the state.
    count: u128,
}

impl Blake2b {
    /// For a hash of `length` bytes, 1 to 64.
    pub fn new(length: usize) -> Blake2b {
        let mut state = START;
        // The parameters: the length of the output, no key, and one of
        // everything that could make this a tree of hashes.
        state[0] ^= 0x0101_0000 ^ length as u64;
        Blake2b {
            state,
            block: [0; BLOCK],
            held: 0,
            count: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.held == BLOCK {
                self.take_in(BLOCK, false);
                self.held = 0;
            }
            let (now, later) = data.split_at(data.len().min(BLOCK - self.held));
            self.block[self.held..self.held + now.len()].copy_from_slice(now);
            self.held += now.len();
            data = later;
        }
    }

    /// The hash. What comes after its length isn't part of it.
    pub fn finalize(mut self) -> [u8; 64] {
        self.block[self.held..].fill(0);
        self.take_in(self.held, true);
        let mut all = [0; 64];
        for (bytes, word) in all.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            *bytes = word.to_le_bytes();
        }
        all
    }

    /// Work the block into the state. `length` bytes of it are the message's.
    fn take_in(&mut self, length: usize, last: bool) {
        self.count += length as u128;
        let mut words = [0; 16];
        for (word, bytes) in words.iter_mut().zip(self.block.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }

        let mut v = [0; 16];
        v[..8].copy_from_slice(&self.state);
        v[8..].copy_from_slice(&START);
        v[12] ^= self.count as u64;
        v[13] ^= (self.count >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for round in 0..12 {
            let m = ORDER[round % 10].map(|i| words[i]);
            mix(&mut v, [0, 4, 8, 12], m[0], m[1]);
            mix(&mut v, [1, 5, 9, 13], m[2], m[3]);
            mix(&mut v, [2, 6, 10, 14], m[4], m[5]);
            mix(&mut v, [3, 7, 11, 15], m[6], m[7]);
            mix(&mut v, [0, 5, 10, 15], m[8], m[9]);
            mix(&mut v, [1, 6, 11, 12], m[10], m[11]);
            mix(&mut v, [2, 7, 8, 13], m[12], m[13]);
            mix(&mut v, [3, 4, 9, 14], m[14], m[15]);
        }
        for (i, word) in self.state.iter_mut().enumerate() {
            *word ^= v[i] ^ v[i + 8];
        }
    }
}

fn mix(v: &mut [u64; 16], [a, b, c, d]: [usize; 4], x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;

    fn hash(message: &[u8], length: usize) -> Vec<u8> {
        let mut hash = Blake2b::new(length);
        hash.update(message);
        hash.finalize()[..length].to_vec()
    }

    /// RFC 7693, Appendix A.
    #[test]
    fn it_hashes_abc_as_the_rfc_does() {
        let want = concat!(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        );
        assert_eq!(hash(b"abc", 64), hex(want));
    }

    /// The hash of many hashes, around the edges of a block. Python's hashlib
    /// says what it should be.
    #[test]
    fn every_length_agrees_with_another_implementation() {
        let message: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        let mut all = Blake2b::new(32);
        for length in [1, 20, 32, 33, 48, 64] {
            for end in [0, 1, 3, 127, 128, 129, 255, 256, 257, 1024] {
                all.update(&hash(&message[..end], length));
            }
        }
        let want = "9e8fc56643ca818ad2c824e7bcc98a507b72635d567159a86f564e996698c992";
        assert_eq!(all.finalize()[..32], hex(want));
    }

    #[test]
    fn it_makes_no_difference_how_the_message_is_cut() {
        let message = [0xa5; 700];
        for cut in [1, 7, 127, 128, 129, 256, 700] {
            let mut parts = Blake2b::new(64);
            for part in message.chunks(cut) {
                parts.update(part);
            }
            assert_eq!(parts.finalize()[..], hash(&message, 64), "in {cut}s");
        }
    }
}
