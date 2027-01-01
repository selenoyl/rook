//! Argon2id (RFC 9106), which makes a key from a password.
//!
//! People choose passwords that a fast computer can guess. So every guess
//! should be dear, for whoever makes it: Argon2 fills a large piece of memory,
//! again and again, and the key depends on all of it. Someone who wants to
//! make many guesses at once needs that much memory for each.
//!
//! In the first half of the first pass, which blocks it reads doesn't depend
//! on the password. After that it does, which is what makes shortcuts
//! expensive. Someone who can watch which memory is used could learn
//! something from it then, as with every Argon2id.

use crate::blake2b::Blake2b;
use crate::wipe;

/// A piece of the memory that it fills: 1 KiB.
pub type Argon2Block = [u64; WORDS];
const WORDS: usize = 128;

/// What a guess costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Cost {
    /// How much memory, in KiB.
    pub memory: u32,
    /// How often it is filled.
    pub passes: u32,
    /// How many pieces the memory is divided into, which could be filled at
    /// the same time. Here they are filled one after the other.
    pub lanes: u32,
}

const VERSION: u32 = 0x13;
/// Argon2id, rather than Argon2d or Argon2i.
const KIND: u32 = 2;
/// A lane is filled in four slices. What is in the others may be used by
/// every lane.
const SLICES: usize = 4;

/// Make a key from `password` and `salt`, as long as `out`. `secret` and
/// `context` go into it too. `memory` must have a block for every KiB that
/// `cost` names, and holds only zeros afterwards, as what was in it could
/// save a guesser work. Returns false, and no key, if it has fewer or the
/// cost isn't one that Argon2 allows.
pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    context: &[u8],
    cost: Argon2Cost,
    memory: &mut [Argon2Block],
    out: &mut [u8],
) -> bool {
    let Argon2Cost {
        memory: size,
        passes,
        lanes,
    } = cost;
    let allowed = passes >= 1
        && (1..1 << 24).contains(&lanes)
        && size >= 8 * lanes
        && out.len() >= 4
        && salt.len() >= 8;
    if !allowed {
        return false;
    }
    // As many whole slices as fit.
    let slice = size as usize / (SLICES * lanes as usize);
    let blocks = slice * SLICES * lanes as usize;
    let Some(memory) = memory.get_mut(..blocks) else {
        return false;
    };

    let mut first = Blake2b::new(64);
    for number in [lanes, out.len() as u32, size, passes, VERSION, KIND] {
        first.update(&number.to_le_bytes());
    }
    for input in [password, salt, secret, context] {
        first.update(&(input.len() as u32).to_le_bytes());
        first.update(input);
    }
    let mut first = first.finalize();

    let mut filling = Filling {
        memory,
        slice,
        lane_length: slice * SLICES,
        lanes: lanes as usize,
        passes: passes as usize,
    };
    let mut bytes = [0; 8 * WORDS];
    for lane in 0..filling.lanes {
        for column in 0..2 {
            let place = [(column as u32).to_le_bytes(), (lane as u32).to_le_bytes()];
            stretch(&[&first, place.as_flattened()], &mut bytes);
            let block = &mut filling.memory[lane * filling.lane_length + column];
            for (word, bytes) in block.iter_mut().zip(bytes.as_chunks::<8>().0) {
                *word = u64::from_le_bytes(*bytes);
            }
        }
    }
    for pass in 0..filling.passes {
        for slice in 0..SLICES {
            for lane in 0..filling.lanes {
                filling.fill(pass, slice, lane);
            }
        }
    }

    // The key comes from the last block of every lane.
    let mut last = [0; WORDS];
    for lane in filling.memory.chunks_exact(filling.lane_length) {
        for (word, more) in last.iter_mut().zip(lane[lane.len() - 1]) {
            *word ^= more;
        }
    }
    for (bytes, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(last) {
        *bytes = word.to_le_bytes();
    }
    stretch(&[&bytes], out);

    wipe(filling.memory.as_flattened_mut());
    wipe(&mut last);
    wipe(&mut bytes);
    wipe(&mut first);
    true
}

/// A hash as long as `out`, made from BLAKE2b (RFC 9106 §3.3).
fn stretch(parts: &[&[u8]], out: &mut [u8]) {
    let mut hash = Blake2b::new(out.len().min(64));
    hash.update(&(out.len() as u32).to_le_bytes());
    for part in parts {
        hash.update(part);
    }
    let mut block = hash.finalize();
    // Each block is the hash of the one before. Half of it goes out, and all
    // of the last one.
    let mut rest = out;
    while rest.len() > 64 {
        let (now, later) = rest.split_at_mut(32);
        now.copy_from_slice(&block[..32]);
        rest = later;
        let mut hash = Blake2b::new(rest.len().min(64));
        hash.update(&block);
        block = hash.finalize();
    }
    rest.copy_from_slice(&block[..rest.len()]);
}

/// The memory, while it is being filled.
struct Filling<'a> {
    /// The lanes, one after the other.
    memory: &'a mut [Argon2Block],
    /// Blocks in a slice of a lane, and in all of it.
    slice: usize,
    lane_length: usize,
    lanes: usize,
    passes: usize,
}

impl Filling<'_> {
    /// Fill one slice of one lane. Each block is made from the one before it
    /// and another one.
    fn fill(&mut self, pass: usize, slice: usize, lane: usize) {
        // Argon2id starts out like Argon2i.
        let blind = pass == 0 && slice < SLICES / 2;
        let mut choices = Choices {
            input: [0; WORDS],
            output: [0; WORDS],
        };
        let place = [
            pass,
            lane,
            slice,
            self.memory.len(),
            self.passes,
            KIND as usize,
        ];
        for (word, value) in choices.input.iter_mut().zip(place) {
            *word = value as u64;
        }

        // The first two blocks of each lane are there already.
        let skip = if pass == 0 && slice == 0 { 2 } else { 0 };
        for index in 0..self.slice {
            if blind && index % WORDS == 0 {
                choices.next();
            }
            if index < skip {
                continue;
            }
            let column = slice * self.slice + index;
            let before = match column {
                0 => self.lane_length - 1,
                _ => column - 1,
            };
            let before = self.memory[lane * self.lane_length + before];
            let choice = if blind {
                choices.output[index % WORDS]
            } else {
                before[0]
            };

            // Any lane will do, except where the others have nothing yet.
            let other = match (pass, slice) {
                (0, 0) => lane,
                _ => (choice >> 32) as usize % self.lanes,
            };
            let other_column = self.choose(pass, slice, index, other == lane, choice as u32);
            let other = self.memory[other * self.lane_length + other_column];
            let block = &mut self.memory[lane * self.lane_length + column];
            let made = compress(&before, &other);
            if pass == 0 {
                *block = made;
            } else {
                for (word, more) in block.iter_mut().zip(made) {
                    *word ^= more;
                }
            }
        }
    }

    /// Which column of the other lane to use: newer ones more often than
    /// older ones, and none that is being written (RFC 9106 §3.4.1.2 and
    /// §3.4.2).
    fn choose(
        &self,
        pass: usize,
        slice: usize,
        index: usize,
        same_lane: bool,
        choice: u32,
    ) -> usize {
        // The slices that are finished, and how many blocks those are.
        let finished = match pass {
            0 => slice * self.slice,
            _ => self.lane_length - self.slice,
        };
        let count = match (same_lane, index) {
            (true, _) => finished + index - 1,
            (false, 0) => finished - 1,
            (false, _) => finished,
        } as u64;
        let choice = u64::from(choice);
        let back = (count * ((choice * choice) >> 32)) >> 32;
        let start = match pass {
            0 => 0,
            _ => (slice + 1) * self.slice,
        };
        (start + (count - 1 - back) as usize) % self.lane_length
    }
}

/// Which blocks to use where that must not depend on the password.
struct Choices {
    input: Argon2Block,
    output: Argon2Block,
}

impl Choices {
    /// The choices for the next 128 blocks.
    fn next(&mut self) {
        self.input[6] += 1;
        let zero = [0; WORDS];
        self.output = compress(&zero, &compress(&zero, &self.input));
    }
}

/// Make a block from two others (RFC 9106 §3.5).
fn compress(x: &Argon2Block, y: &Argon2Block) -> Argon2Block {
    let mut start = *x;
    for (word, more) in start.iter_mut().zip(y) {
        *word ^= more;
    }
    let mut block = start;
    // First each row of 16 words, and then each column, which is two wide.
    for row in block.as_chunks_mut::<16>().0 {
        permute(row);
    }
    for column in 0..8 {
        let at = |i: usize| 16 * (i / 2) + 2 * column + i % 2;
        let mut words = core::array::from_fn(|i| block[at(i)]);
        permute(&mut words);
        for (i, word) in words.into_iter().enumerate() {
            block[at(i)] = word;
        }
    }
    for (word, more) in block.iter_mut().zip(start) {
        *word ^= more;
    }
    block
}

/// A round of BLAKE2b with no message, and with multiplications, as they are
/// what special hardware is worst at (RFC 9106 §3.6).
fn permute(v: &mut [u64; 16]) {
    mix(v, [0, 4, 8, 12]);
    mix(v, [1, 5, 9, 13]);
    mix(v, [2, 6, 10, 14]);
    mix(v, [3, 7, 11, 15]);
    mix(v, [0, 5, 10, 15]);
    mix(v, [1, 6, 11, 12]);
    mix(v, [2, 7, 8, 13]);
    mix(v, [3, 4, 9, 14]);
}

fn mix(v: &mut [u64; 16], [a, b, c, d]: [usize; 4]) {
    let add = |x: u64, y: u64| {
        let product = u64::from(x as u32) * u64::from(y as u32);
        x.wrapping_add(y).wrapping_add(product.wrapping_mul(2))
    };
    v[a] = add(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = add(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = add(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = add(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;

    fn key(
        password: &str,
        salt: &str,
        [passes, memory, lanes]: [u32; 3],
        length: usize,
    ) -> Vec<u8> {
        let cost = Argon2Cost {
            memory,
            passes,
            lanes,
        };
        let mut room = vec![[7; WORDS]; memory as usize];
        let mut out = vec![0; length];
        let (password, salt) = (password.as_bytes(), salt.as_bytes());
        assert!(argon2id(
            password,
            salt,
            &[],
            &[],
            cost,
            &mut room,
            &mut out
        ));
        // Blocks that don't divide into the lanes weren't used.
        let used = memory - memory % (4 * lanes);
        let clean = room[..used as usize]
            .iter()
            .flatten()
            .all(|&word| word == 0);
        assert!(clean, "the memory was left as it was");
        out
    }

    /// From the tests of the reference implementation (phc-winner-argon2,
    /// src/test.c).
    #[test]
    fn keys_are_those_of_the_reference_implementation() {
        let vectors = [
            (
                "password",
                "somesalt",
                [2, 1 << 16, 1],
                "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7",
            ),
            (
                "password",
                "somesalt",
                [2, 1 << 8, 1],
                "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe",
            ),
            (
                "password",
                "somesalt",
                [2, 1 << 8, 2],
                "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037",
            ),
            (
                "password",
                "somesalt",
                [1, 1 << 16, 1],
                "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98",
            ),
            (
                "password",
                "somesalt",
                [4, 1 << 16, 1],
                "9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c",
            ),
            (
                "differentpassword",
                "somesalt",
                [2, 1 << 16, 1],
                "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde",
            ),
            (
                "password",
                "diffsalt",
                [2, 1 << 16, 1],
                "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c",
            ),
        ];
        for (password, salt, cost, want) in vectors {
            assert_eq!(
                key(password, salt, cost, 32),
                hex(want),
                "{password}, {cost:?}"
            );
        }
    }

    /// Lanes, sizes that don't divide into them, and keys of other lengths,
    /// which those tests don't have. The reference implementation made these
    /// too, through argon2-cffi.
    #[test]
    fn so_are_those_of_other_shapes() {
        let key = |cost, length| {
            key(
                "correct horse battery staple",
                "sixteen  letters",
                cost,
                length,
            )
        };
        let shapes = [
            ([1, 8, 1], "8b0adcb1"),
            ([1, 32, 4], "2f6dc978ebbceb65e1869396db55ed32"),
            (
                [2, 47, 3],
                "fd3ee319e81ddafe66d1195b5a9f3ec98d1e713a8dcaf700",
            ),
            (
                [3, 1000, 5],
                concat!(
                    "e96e3efe2347f9e488c44d830a4c96243db7b6c25da42b8239d3de064df59a06",
                    "e511aa20cb6f6294f16151b7e1a13c43a6accd1218af4e9f1aba975c97d94c84",
                ),
            ),
            (
                [2, 513, 1],
                concat!(
                    "fd2a2636fbacdaae9d6af10fe0be3b124ca8c314f4d752f023024d00dcb58526",
                    "0dd7d640eb0ea289343e35f409b036184b7403a362728c06d777c6d15e019707",
                    "02",
                ),
            ),
            (
                [1, 4096, 16],
                concat!(
                    "bc0f69535992e66619a6e33d2451c7f9e97b14faa1b19cd57e24fd8ee48a71ee",
                    "875047bf3742bc4abaeae17db3b7ed3dc24039454e8bc426d2cf1a98001d8998",
                    "37a5253bc87451776a9c0e0bf9e6a06d311f4926c11199841a47f0417c565487",
                    "93c17d74",
                ),
            ),
            (
                [1, 2049, 2],
                "9cb4d3ba4c82b1976d715f472956aa7a50f85de4d6dd33060f3ac245252cffd17d",
            ),
        ];
        for (cost, want) in shapes {
            assert_eq!(key(cost, want.len() / 2), hex(want), "{cost:?}");
        }
        // One so long that its hash will do.
        let mut hash = Blake2b::new(32);
        hash.update(&key([5, 64, 8], 1024));
        let want = "5785a3f0f9ccce9496ec04e8c551368311869ae7b8baeeb032211c6a6c7fd0e7";
        assert_eq!(hash.finalize()[..32], hex(want));
    }

    #[test]
    fn a_cost_that_makes_no_sense_is_refused() {
        let good = Argon2Cost {
            memory: 32,
            passes: 1,
            lanes: 4,
        };
        let tried = |cost, blocks: usize, length: usize, salt: &[u8]| {
            let mut room = vec![[0; WORDS]; blocks];
            argon2id(b"", salt, &[], &[], cost, &mut room, &mut vec![0; length])
        };
        assert!(tried(good, 32, 32, &[0; 16]));
        assert!(!tried(good, 31, 32, &[0; 16]), "too little memory");
        assert!(!tried(good, 32, 3, &[0; 16]), "too short a key");
        assert!(!tried(good, 32, 32, &[0; 7]), "too short a salt");
        for cost in [
            Argon2Cost { passes: 0, ..good },
            Argon2Cost { lanes: 0, ..good },
            Argon2Cost { lanes: 5, ..good },
            Argon2Cost {
                lanes: u32::MAX,
                ..good
            },
            Argon2Cost { memory: 31, ..good },
            Argon2Cost {
                memory: u32::MAX,
                ..good
            },
        ] {
            assert!(!tried(cost, 32, 32, &[0; 16]), "{cost:?}");
        }
    }
}
