//! The Vault: Rook's storage service, a ring-3 task that owns the disk.
//!
//! It holds an I/O Writ for the ATA bus and nothing else of the hardware,
//! drives the disk through it, and reads the Vault filesystem off it. Then
//! it serves files to whoever holds a Writ to ask it. This is Rook's model:
//! a device driver and a filesystem as an ordinary user task.
//!
//! The Keep seeds its capability table at boot:
//!   handle 0  the ATA bus (an I/O Writ)
//!   handle 1  listen for requests

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use user::FOREVER;
use user::ata::Ata;
use vault::{NAME_LEN, Vault};

const DISK: u64 = 0;
const ASKED: u64 = 1;

/// A question is an op byte, a name padded with zeros, and for a write the
/// file. An answer is a byte, 0 if it went well, and for a read the file.
const HEADER: usize = 1 + NAME_LEN;
const MAX_FILE: usize = 4096;
const OP_READ: u8 = 0;
const OP_WRITE: u8 = 1;
const OP_DELETE: u8 = 2;

user::program!(main);

fn main(_: u64) -> ! {
    serve(mount())
}

/// Bring up the disk and mount the filesystem, logging what's there.
fn mount() -> Option<Vault<Ata>> {
    let mut ata = match Ata::open(DISK) {
        Some(ata) => ata,
        None => {
            let _ = user::log("no disk on the ATA bus");
            return None;
        }
    };
    disk_self_test(&mut ata);
    match Vault::open(ata) {
        Ok(mut fs) => {
            user::logln!(
                "disk {} blocks, filesystem has {} file(s), {} blocks free",
                fs.blocks(),
                fs.file_count(),
                fs.free_blocks()
            );
            fs.for_each(|e| {
                user::logln!("  {} ({} bytes)", Name(e.name()), e.len);
            });
            report_motd(&mut fs);
            Some(fs)
        }
        Err(_) => {
            let _ = user::log("disk found, but it holds no Vault filesystem");
            None
        }
    }
}

/// Prove the ATA write path works: write a known pattern to a scratch
/// block past the filesystem and read it back. The block is fixed, so this
/// is the same every boot and never disturbs the filesystem's blocks.
fn disk_self_test(ata: &mut Ata) {
    use vault::BlockDevice;
    let scratch = ata.blocks().saturating_sub(1);
    if scratch == 0 {
        return;
    }
    let mut pattern = [0u8; vault::BLOCK];
    for (i, b) in pattern.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xa5;
    }
    let mut back = [0u8; vault::BLOCK];
    let ok = ata.write_block(scratch, &pattern).is_ok()
        && ata.read_block(scratch, &mut back).is_ok()
        && back == pattern;
    let _ = user::log(if ok {
        "disk: write and read-back verified"
    } else {
        "disk: write/read-back FAILED"
    });
}

/// Answer requests for files, for good.
fn serve(mut fs: Option<Vault<Ata>>) -> ! {
    let mut room = [0u8; HEADER + MAX_FILE];
    loop {
        let Ok((_, len)) = user::listen(ASKED, &mut room, FOREVER) else {
            let _ = user::sleep(user::TICKS_PER_SECOND);
            continue;
        };
        let mut answer = [0u8; 1 + MAX_FILE];
        answer[0] = 1;
        let mut answer_len = 1;
        if let (Some(fs), true) = (fs.as_mut(), len >= HEADER) {
            let name = &room[1..HEADER];
            let end = name.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
            let name = &name[..end];
            let done = match room[0] {
                OP_READ => fs.read(name, &mut answer[1..]).ok(),
                OP_WRITE => fs.write(name, &room[HEADER..len]).ok().map(|()| 0),
                OP_DELETE => fs.delete(name).ok().map(|()| 0),
                _ => None,
            };
            if let Some(read) = done.filter(|&read| read <= MAX_FILE) {
                answer[0] = 0;
                answer_len += read;
            }
        }
        let _ = user::answer(&answer[..answer_len]);
    }
}

/// Read the "motd" file and log it, to show a real read off the disk.
fn report_motd(fs: &mut Vault<Ata>) {
    let mut buf = [0u8; 256];
    match fs.read(b"motd", &mut buf) {
        Ok(len) => {
            let len = core::cmp::min(len, buf.len());
            match core::str::from_utf8(&buf[..len]) {
                Ok(text) => {
                    user::logln!("motd: {}", text.trim_end());
                }
                Err(_) => {
                    let _ = user::log("motd: (not text)");
                }
            }
        }
        Err(_) => {
            let _ = user::log("motd: not found");
        }
    }
}

/// A file name for logging: printable bytes, a dot for the rest.
struct Name<'a>(&'a [u8]);

impl core::fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        for &b in self.0 {
            let c = if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            };
            write!(f, "{c}")?;
        }
        Ok(())
    }
}
