//! A disk in memory, for the tests of the crates that keep files in the Vault.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crate::client::{Ask, Client};
use crate::directory::COPY_BLOCKS;
use crate::service::{MAX_MESSAGE, Service};
use crate::{Area, BLOCK, BlockDevice, Error, Locksmith, Name, SpareKey, Vault};
use abi::badge;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard};

type Block = [u8; BLOCK];

/// What opens the Vaults in the tests.
pub const PASSWORD: &[u8] = b"open sesame";

/// Numbers that look random but are the same in every run.
pub fn random() -> Option<[u8; 32]> {
    thread_local!(static COUNT: Cell<u64> = const { Cell::new(0) });
    COUNT.set(COUNT.get() + 1);
    Some(crypto::sha256(&COUNT.get().to_le_bytes()))
}

/// Lend someone what it takes to make keys: so little memory that a try at
/// the password is over at once.
pub fn smith<T>(make: impl FnOnce(&mut Locksmith) -> T) -> T {
    let memory = &mut [[0; _]; 32];
    make(&mut Locksmith { random, memory })
}

pub fn open(disk: &mut impl BlockDevice) -> Result<Vault, Error> {
    smith(|smith| Vault::open(disk, PASSWORD, smith))
}

pub fn format(disk: &mut impl BlockDevice) -> Result<(Vault, SpareKey), Error> {
    smith(|smith| Vault::format(disk, PASSWORD, smith))
}

/// A disk that outlasts the machine it is in. A clone is the same disk.
#[derive(Clone)]
pub struct Disk(Arc<Mutex<Inner>>);

struct Inner {
    blocks: Vec<Block>,
    /// How many more writes and flushes work before the power is cut.
    power: usize,
}

impl Disk {
    /// A disk of 1 MiB with nothing on it.
    pub fn blank() -> Disk {
        Disk::holding(vec![[0; BLOCK]; 2048])
    }

    fn holding(blocks: Vec<Block>) -> Disk {
        let power = usize::MAX;
        Disk(Arc::new(Mutex::new(Inner { blocks, power })))
    }

    /// A disk with an empty Vault on it.
    pub fn formatted() -> Disk {
        let disk = Disk::blank();
        format(&mut disk.clone()).unwrap();
        disk
    }

    /// Another disk with the same on it, and all of its power.
    pub fn copy(&self) -> Disk {
        Disk::holding(self.blocks().clone())
    }

    pub fn blocks(&self) -> impl std::ops::DerefMut<Target = Vec<Block>> + '_ {
        struct Blocks<'a>(MutexGuard<'a, Inner>);
        impl std::ops::Deref for Blocks<'_> {
            type Target = Vec<Block>;
            fn deref(&self) -> &Vec<Block> {
                &self.0.blocks
            }
        }
        impl std::ops::DerefMut for Blocks<'_> {
            fn deref_mut(&mut self) -> &mut Vec<Block> {
                &mut self.0.blocks
            }
        }
        Blocks(self.inner())
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap()
    }

    /// Cut the power after this many more writes and flushes. Of the many
    /// that write a copy of the directory, only the first and the last count:
    /// the Vault's own tests show that in between it is always the same.
    pub fn cut_after(&self, writes: usize) {
        self.inner().power = writes;
    }

    /// An error if there is no power left.
    fn use_power(&self, writes: usize) -> Result<(), Error> {
        let mut inner = self.inner();
        if inner.power == 0 {
            return Err(Error::Device);
        }
        inner.power -= writes;
        Ok(())
    }

    /// Whether the power has been cut.
    pub fn is_cut(&self) -> bool {
        self.inner().power == 0
    }

    /// Put a file there from outside.
    pub fn plant(&self, area: Area, name: &str, bytes: &[u8]) {
        let mut disk = self.clone();
        let mut vault = open(&mut disk).unwrap();
        let name = Name::new(name.as_bytes()).unwrap();
        vault.begin(0, area, &name, bytes.len() as u64).unwrap();
        vault.put(&mut disk, 0, 0, bytes).unwrap();
        vault.commit(&mut disk, 0).unwrap();
    }

    /// Look at a file from outside.
    pub fn file(&self, area: Area, name: &str) -> Option<Vec<u8>> {
        let mut disk = self.clone();
        let vault = open(&mut disk).unwrap();
        let name = Name::new(name.as_bytes()).unwrap();
        let file = vault.find(area, &name).ok()?;
        let mut bytes = vec![0; file.length as usize];
        vault.read(&mut disk, &file, 0, &mut bytes).unwrap();
        Some(bytes)
    }
}

impl BlockDevice for Disk {
    fn blocks(&self) -> u64 {
        self.inner().blocks.len() as u64
    }

    fn read_block(&mut self, at: u64, buf: &mut Block) -> Result<(), Error> {
        *buf = self.inner().blocks[at as usize];
        Ok(())
    }

    fn write_block(&mut self, at: u64, buf: &Block) -> Result<(), Error> {
        let (copy, place) = (at / COPY_BLOCKS, at % COPY_BLOCKS);
        let in_between = copy < 2 && place > 0 && place < COPY_BLOCKS - 1;
        self.use_power(usize::from(!in_between))?;
        self.inner().blocks[at as usize] = *buf;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.use_power(1)
    }
}

/// The Vault's own service, asked as the program with this badge asks it.
#[derive(Clone)]
pub struct Asking {
    service: Rc<RefCell<Service<'static, Disk>>>,
    who: u64,
}

impl Asking {
    /// Start the service on a disk, if there is one, and unlock it.
    pub fn on(disk: Option<&Disk>, who: u64) -> Client<Asking> {
        let asking = Asking::locked(disk, who);
        let _ = asking.0.instead(badge::PORTER).unlock(PASSWORD);
        asking
    }

    /// Start the service, and leave the Vault locked.
    pub fn locked(disk: Option<&Disk>, who: u64) -> Client<Asking> {
        // It lives for as long as the test does.
        let memory = vec![[0; _]; 32].leak();
        let service = Service::new(disk.cloned(), Locksmith { random, memory });
        let service = Rc::new(RefCell::new(service));
        Client(Asking { service, who })
    }

    /// Ask the same service as another program.
    pub fn instead(&self, who: u64) -> Client<Asking> {
        let service = self.service.clone();
        Client(Asking { service, who })
    }
}

impl Ask for Asking {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut answer = [0; MAX_MESSAGE];
        let mut service = self.service.borrow_mut();
        let length = service.answer(self.who, question, &mut answer);
        room.get_mut(..length)?.copy_from_slice(&answer[..length]);
        Some(length)
    }
}
