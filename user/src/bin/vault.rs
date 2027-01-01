//! The Vault: Rook's storage, a ring-3 program that owns the disk.
//!
//! It drives the disk through an I/O Writ and holds no other hardware. What
//! the files look like on the disk, how they are encrypted, what may be asked
//! and who may ask it are all in the `vault` crate, where they can be tested
//! without a machine.
//!
//! When the porter locks it, it starts over with its memory as new. So there
//! is no key left in it, wherever it may have been copied to.
//!
//! The Keep seeds its capability table at boot:
//!   handle 0  the ATA bus (an I/O Writ)
//!   handle 1  listen for questions

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use crypto::{Argon2Block, wipe};
use user::ata::Ata;
use user::sys::Room;
use user::{FOREVER, abi};
use vault::service::{MAX_MESSAGE, Service};
use vault::{DATA, Error, Locksmith};

const DISK: u64 = 0;
const ASKED: u64 = 1;

/// What a try at the password fills: 64 MiB, a block for each KiB. The Keep
/// sets that much aside for this program (`VAULT_MEMORY` in
/// keep/src/muster.rs).
static MEMORY: Room<[Argon2Block; 64 * 1024]> = Room::new([[0; 128]; 64 * 1024]);

user::program!(main);

fn main(_: u64) -> ! {
    let memory: &mut [Argon2Block] = match MEMORY.take() {
        Some(memory) => memory,
        None => &mut [],
    };
    let mut service = Service::new(Ata::open(DISK), Locksmith { random, memory });
    tell(&service);

    let mut question = [0; MAX_MESSAGE];
    let mut answer = [0; MAX_MESSAGE];
    loop {
        let Ok((who, length)) = user::listen(ASKED, &mut question, FOREVER) else {
            let _ = user::sleep(user::TICKS_PER_SECOND);
            continue;
        };
        let question = &mut question[..length];
        if who != abi::badge::PORTER {
            let length = service.answer(who, question, &mut answer);
            // If whoever asked has given up, the answer goes nowhere.
            let _ = user::answer(&answer[..length]);
            continue;
        }

        // What he asks for has to do with the password.
        let was = service.vault().err();
        let length = user::without_a_trace(|| service.answer(who, question, &mut answer));
        let _ = user::answer(&answer[..length]);
        wipe(question);
        wipe(&mut answer[..length]);
        let is = service.vault().err();
        if is != was {
            tell(&service);
            if is == Some(Error::Locked) {
                user::exit(abi::exit::AGAIN);
            }
        }
    }
}

/// Say in the log how the Vault is.
fn tell(service: &Service<Ata>) {
    match service.vault() {
        Ok(vault) => {
            let kib = |blocks: u64| blocks * DATA as u64 / 1024;
            user::logln!(
                "open: {} files, {} KiB free of {}",
                vault.files().count(),
                kib(vault.free_blocks()),
                kib(vault.capacity())
            );
        }
        Err(Error::Locked) => user::logln!("locked"),
        Err(why) => user::logln!("not open: {why}"),
    }
}

fn random() -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    user::random(&mut bytes).ok().map(|()| bytes)
}
