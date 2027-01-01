//! The Vault: Rook's storage, a ring-3 program that owns the disk.
//!
//! It drives the disk through an I/O Writ and holds no other hardware. What
//! the files look like on the disk, what may be asked and who may ask it are
//! all in the `vault` crate, where they can be tested without a machine.
//!
//! The Keep seeds its capability table at boot:
//!   handle 0  the ATA bus (an I/O Writ)
//!   handle 1  listen for questions

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use user::FOREVER;
use user::ata::Ata;
use vault::BLOCK;
use vault::service::{MAX_MESSAGE, Service};

const DISK: u64 = 0;
const ASKED: u64 = 1;

user::program!(main);

fn main(_: u64) -> ! {
    let mut service = Service::new(Ata::open(DISK));
    match service.vault() {
        Ok(vault) => {
            let kib = |blocks: u64| blocks * BLOCK as u64 / 1024;
            user::logln!(
                "{} files, {} KiB free of {}",
                vault.files().count(),
                kib(vault.free_blocks()),
                kib(vault.capacity())
            );
        }
        Err(why) => user::logln!("not open: {why}"),
    }

    let mut question = [0; MAX_MESSAGE];
    let mut answer = [0; MAX_MESSAGE];
    loop {
        let Ok((who, length)) = user::listen(ASKED, &mut question, FOREVER) else {
            let _ = user::sleep(user::TICKS_PER_SECOND);
            continue;
        };
        let length = service.answer(who, &question[..length], &mut answer);
        // If whoever asked has given up, the answer goes nowhere.
        let _ = user::answer(&answer[..length]);
    }
}
