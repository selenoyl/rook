//! A disk in memory, for the tests of the crates that keep files in the Vault.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use crate::client::{Ask, Client};
use crate::service::{MAX_MESSAGE, Service};
use crate::{Area, BLOCK, BlockDevice, Error, Name, Vault};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard};

type Block = [u8; BLOCK];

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
        Vault::format(&mut disk.clone()).unwrap();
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

    /// Cut the power after this many more writes and flushes.
    pub fn cut_after(&self, writes: usize) {
        self.inner().power = writes;
    }

    /// Whether the power has been cut.
    pub fn is_cut(&self) -> bool {
        self.inner().power == 0
    }

    /// Put a file there from outside.
    pub fn plant(&self, area: Area, name: &str, bytes: &[u8]) {
        let mut disk = self.clone();
        let mut vault = Vault::open(&mut disk).unwrap();
        let name = Name::new(name.as_bytes()).unwrap();
        vault.begin(0, area, &name, bytes.len() as u64).unwrap();
        vault.put(&mut disk, 0, 0, bytes).unwrap();
        vault.commit(&mut disk, 0).unwrap();
    }

    /// Look at a file from outside.
    pub fn file(&self, area: Area, name: &str) -> Option<Vec<u8>> {
        let mut disk = self.clone();
        let vault = Vault::open(&mut disk).unwrap();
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
        self.flush()?;
        self.inner().blocks[at as usize] = *buf;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let mut inner = self.inner();
        inner.power = inner.power.checked_sub(1).ok_or(Error::Device)?;
        Ok(())
    }
}

/// The Vault's own service, asked as the program with this badge asks it.
pub struct Asking {
    service: Rc<RefCell<Service<Disk>>>,
    who: u64,
}

impl Asking {
    /// Start the service on a disk, if there is one.
    pub fn on(disk: Option<&Disk>, who: u64) -> Client<Asking> {
        let service = Rc::new(RefCell::new(Service::new(disk.cloned())));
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
