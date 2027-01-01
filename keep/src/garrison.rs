//! The garrison: what each user task runs, and the memory it runs in.
//!
//! A task has frames of its own, set aside at boot. Starting it builds its
//! address space in them from its image, from scratch, so it always begins
//! with its memory as new, and nothing is allocated after boot.
//!
//! A task that may be updated has two sides, each with its own frames and
//! room for an image. It runs on one of them. A new image is staged on the
//! other, measured there, and then run from there. The side the task left
//! keeps its image, so it can go back, but nothing that was in its memory.

#![forbid(unsafe_code)]

use crate::arch::paging::{self, AddressSpace};
use crate::arch::sync::Exclusive;
use crate::frames::{FRAME, Frames, Pool};
use crate::sched::{self, MAX_TASKS, Writ};
use crate::user::{self, LoadError, Program};
use abi::{Error, HASH_LEN, MAX_IMAGE, arg};
use crypto::{Sha3_256, sha3_256};

/// The frames of one side: 1.5 MiB, for a stack, the page tables, and an
/// image with its data. A recruit can ask for more.
const SIDE_FRAMES: u64 = 384;
/// Room for the images of this many sides.
const STORES: usize = 4;

/// Room for an image that arrives in parts.
struct Store {
    bytes: [u8; MAX_IMAGE as usize],
    length: usize,
    /// Takes in every part as it arrives.
    hash: Sha3_256,
}

impl Store {
    const EMPTY: Store = Store {
        bytes: [0; MAX_IMAGE as usize],
        length: 0,
        hash: Sha3_256::new(),
    };

    fn image(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }

    /// Add a part of `length` bytes, which `fill` writes. The parts come in
    /// order, and the one at offset 0 starts over.
    fn add(
        &mut self,
        offset: u64,
        length: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), Error> {
        if offset == 0 {
            self.length = 0;
            self.hash = Sha3_256::new();
        }
        if offset != self.length as u64 {
            return Err(Error::BadArgument);
        }
        let end = self.length.saturating_add(length);
        let part = self.bytes.get_mut(self.length..end);
        let part = part.ok_or(Error::TooLong)?;
        fill(part);
        self.hash.update(part);
        self.length = end;
        Ok(())
    }
}

static STORE: [Exclusive<Store>; STORES] = [const { Exclusive::new(Store::EMPTY) }; STORES];

/// One place for a task to run.
struct Side {
    frames: Pool,
    /// The image it runs, if that came with the boot image. Otherwise it is
    /// the one in the store.
    built_in: Option<&'static [u8]>,
    store: Option<&'static Exclusive<Store>>,
}

impl Side {
    /// Run `f` on this side's image.
    fn with_image<R>(&mut self, f: impl FnOnce(&[u8], &mut Pool) -> R) -> Option<R> {
        match (self.built_in, self.store) {
            (Some(image), _) => Some(f(image, &mut self.frames)),
            (None, Some(store)) => store.with(|store| f(store.image(), &mut self.frames)),
            (None, None) => None,
        }
    }

    /// Load the image into the frames. Nothing may be running in them.
    fn load(&mut self, kernel: &AddressSpace) -> Result<Program, LoadError> {
        self.with_image(|image, frames| {
            frames.refill();
            user::load(image, kernel, frames)
        })
        .unwrap_or(Err(LoadError::NotElf))
    }
}

/// What the Keep knows of a task's post.
struct Post {
    role: u64,
    /// Where it runs, or will once it starts.
    side: Side,
    /// The other side, if it may be updated.
    other: Option<Side>,
}

struct Garrison {
    /// The Keep's own address space, whose higher half every task shares.
    kernel: Option<AddressSpace>,
    posts: [Option<Post>; MAX_TASKS],
    stores_taken: usize,
}

static GARRISON: Exclusive<Garrison> = Exclusive::new(Garrison {
    kernel: None,
    posts: [const { None }; MAX_TASKS],
    stores_taken: 0,
});

impl Garrison {
    /// A store nobody has yet.
    fn new_store(&mut self) -> Option<&'static Exclusive<Store>> {
        let store = STORE.get(self.stores_taken)?;
        self.stores_taken += 1;
        Some(store)
    }
}

/// Record the Keep's own address space. Call once, at boot, after the Keep's
/// tables load.
pub fn set_kernel_space(space: AddressSpace) {
    GARRISON.with(|g| g.kernel = Some(space));
}

/// A program to give a post.
#[derive(Default)]
pub struct Recruit<'a> {
    pub name: &'static str,
    pub image: &'static [u8],
    pub role: u64,
    pub writs: &'a [Writ],
    /// Whether it may be updated, and so gets two sides.
    pub updatable: bool,
    /// How much more memory it has in its image than others do, in bytes.
    pub memory: u64,
}

/// Give a program a task, its Writs, and the frames to run in. It doesn't
/// start yet. Returns its slot, or None if something has run out.
pub fn enlist(recruit: &Recruit, frames: &mut Frames) -> Option<usize> {
    // The memory, and a page table for each 2 MiB of it.
    let more = recruit.memory.div_ceil(FRAME) + recruit.memory.div_ceil(512 * FRAME);
    let mut side = |built_in, store| {
        Some(Side {
            frames: frames.set_aside(SIDE_FRAMES + more)?,
            built_in,
            store,
        })
    };
    GARRISON
        .with(|g| {
            let image = Some(recruit.image);
            let (here, other) = if recruit.updatable {
                let (here, there) = (g.new_store()?, g.new_store()?);
                (side(image, Some(here))?, Some(side(None, Some(there))?))
            } else {
                (side(image, None)?, None)
            };
            let slot = sched::post(recruit.name, recruit.writs)?;
            *g.posts.get_mut(slot)? = Some(Post {
                role: recruit.role,
                side: here,
                other,
            });
            Some(slot)
        })
        .flatten()
}

/// Run `f` on the post of the task in `slot`, with the Keep's address space.
fn at_post<R>(slot: usize, f: impl FnOnce(&mut Post, &AddressSpace) -> Option<R>) -> Option<R> {
    GARRISON
        .with(|g| {
            let post = g.posts.get_mut(slot)?.as_mut()?;
            f(post, g.kernel.as_ref()?)
        })
        .flatten()
}

/// Start the task in `slot` and tell it that it has fallen `falls` times.
/// Returns false if it is running already, or its image won't load.
pub fn start(slot: usize, falls: u64) -> bool {
    at_post(slot, |post, kernel| {
        if sched::is_alive(slot) {
            return None;
        }
        let program = loaded(slot, post.side.load(kernel))?;
        sched::begin(slot, &program, arg::new(post.role, 0, falls)).then_some(())
    })
    .is_some()
}

/// Have the task in `slot` run the image on its other side, whatever it is
/// doing, with `news` of that. Returns false, and leaves the task alone, if
/// that image won't load or the task is the one running.
pub fn swap(slot: usize, news: u64) -> bool {
    at_post(slot, |post, kernel| {
        let other = post.other.as_mut()?;
        let program = loaded(slot, other.load(kernel))?;
        sched::begin(slot, &program, arg::new(post.role, news, 0)).then(|| {
            core::mem::swap(&mut post.side, other);
            other.frames.refill();
            paging::wipe(&mut other.frames);
        })
    })
    .is_some()
}

/// A program that was loaded, or a line in the log to say why it wasn't.
fn loaded(slot: usize, program: Result<Program, LoadError>) -> Option<Program> {
    program
        .inspect_err(|e| kprintln!("[keep] user: can't load the image for task {slot}: {e}"))
        .ok()
}

/// Put part of an image on the other side of the task in `slot`: `length`
/// bytes at `offset`, which `fill` writes.
pub fn stage(
    slot: usize,
    offset: u64,
    length: usize,
    fill: impl FnOnce(&mut [u8]),
) -> Result<(), Error> {
    at_post(slot, |post, _| {
        let other = post.other.as_mut()?;
        let added = other.store?.with(|store| store.add(offset, length, fill))?;
        if added.is_ok() {
            // That is the image now, whatever this side ran before.
            other.built_in = None;
        }
        Some(added)
    })
    .unwrap_or(Err(Error::BadArgument))
}

/// The hash of the image on the other side of the task in `slot`.
pub fn measure(slot: usize) -> Option<[u8; HASH_LEN]> {
    at_post(slot, |post, _| {
        let other = post.other.as_mut()?;
        match (other.built_in, other.store) {
            (Some(image), _) => Some(sha3_256(image)),
            (None, store) => store?.with(|store| store.hash.clone().finalize()),
        }
    })
}
