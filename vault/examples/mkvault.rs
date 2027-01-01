//! Make a disk image with a Vault on it, for a virtual machine:
//!
//!     mkvault [--quick] IMAGE PASSWORD [AREA/NAME=FILE]...
//!
//! It holds a few files to look at, and then whatever files are given, each
//! put into an area under a name. This is the same code that Rook runs, so
//! the image is what Rook itself would have written.
//!
//! A `--quick` one is for tests only. It opens at once, as it takes little
//! memory to try a password, and its keys are the same each time, so a test
//! can look for them where they shouldn't be.

use std::error::Error;
use std::io::Read;
use std::sync::atomic::{AtomicU8, Ordering};
use vault::{Area, BLOCK, BlockDevice, Locksmith, Name, Vault};

/// 4 MiB.
const BLOCKS: usize = 8192;

/// The memory it takes to try a password, in KiB: as much as in Rook.
const MEMORY: usize = 64 * 1024;
const QUICK: usize = 32;

/// What each image ships with.
const FILES: [(&str, &str); 3] = [
    ("motd", "The Keep holds. Rook stands watch.\n"),
    (
        "readme",
        "Rook is a security-first OS, built from scratch.\n",
    ),
    ("angels", "Michael guards. Gabriel speaks. Raphael mends.\n"),
];

/// The image, while it is being made.
struct Image(Vec<[u8; BLOCK]>);

impl BlockDevice for Image {
    fn blocks(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_block(&mut self, at: u64, buf: &mut [u8; BLOCK]) -> Result<(), vault::Error> {
        *buf = *self.0.get(at as usize).ok_or(vault::Error::Device)?;
        Ok(())
    }

    fn write_block(&mut self, at: u64, buf: &[u8; BLOCK]) -> Result<(), vault::Error> {
        *self.0.get_mut(at as usize).ok_or(vault::Error::Device)? = *buf;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), vault::Error> {
        Ok(())
    }
}

fn save(
    vault: &mut Vault,
    image: &mut Image,
    area: Area,
    name: &str,
    bytes: &[u8],
) -> Result<(), vault::Error> {
    vault.begin(0, area, &Name::new(name.as_bytes())?, bytes.len() as u64)?;
    vault.put(image, 0, 0, bytes)?;
    vault.commit(image, 0)
}

/// Random numbers from the computer that makes the image.
fn random() -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    let mut source = std::fs::File::open("/dev/urandom").ok()?;
    source.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// Not random at all. What comes first is the key to all others: the hash of
/// a zero.
fn known() -> Option<[u8; 32]> {
    static DRAWN: AtomicU8 = AtomicU8::new(0);
    Some(crypto::sha256(&[DRAWN.fetch_add(1, Ordering::Relaxed)]))
}

fn main() -> Result<(), Box<dyn Error>> {
    const USAGE: &str = "usage: mkvault [--quick] IMAGE PASSWORD [AREA/NAME=FILE]...";
    let mut args = std::env::args().skip(1).peekable();
    let quick = args.next_if(|arg| arg == "--quick").is_some();
    let (out, password) = args.next().zip(args.next()).ok_or(USAGE)?;
    let mut image = Image(vec![[0; BLOCK]; BLOCKS]);
    let (random, memory): (vault::Random, _) = match quick {
        true => (known, QUICK),
        false => (random, MEMORY),
    };
    let mut smith = Locksmith {
        random,
        memory: &mut vec![[0; _]; memory],
    };
    let (mut vault, spare) = Vault::format(&mut image, password.as_bytes(), &mut smith)?;
    for (name, text) in FILES {
        save(&mut vault, &mut image, Area::Home, name, text.as_bytes())?;
    }
    for arg in args {
        let (place, file) = arg.split_once('=').ok_or("a file is AREA/NAME=FILE")?;
        let (area, name) = place.split_once('/').ok_or("a file is AREA/NAME=FILE")?;
        let area = Area::ALL.into_iter().find(|a| a.name() == area);
        let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
        let area = area.ok_or("no such area")?;
        save(&mut vault, &mut image, area, name, &bytes).map_err(|e| format!("{place}: {e}"))?;
    }
    std::fs::write(&out, image.0.as_flattened())?;
    println!(
        "{out}: a Vault with {} files. Its spare key is {spare}",
        vault.files().count()
    );
    Ok(())
}
