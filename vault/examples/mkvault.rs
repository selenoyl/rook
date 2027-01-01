//! Make a disk image with a Vault on it, for a virtual machine:
//!
//!     mkvault IMAGE [AREA/NAME=FILE]...
//!
//! It holds a few files to look at, and then whatever files are given, each
//! put into an area under a name. This is the same code that Rook runs, so
//! the image is what Rook itself would have written.

use std::error::Error;
use vault::{Area, BLOCK, BlockDevice, Name, Vault};

/// 4 MiB.
const BLOCKS: usize = 8192;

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

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let out = args
        .next()
        .ok_or("usage: mkvault IMAGE [AREA/NAME=FILE]...")?;
    let mut image = Image(vec![[0; BLOCK]; BLOCKS]);
    let mut vault = Vault::format(&mut image)?;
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
    println!("{out}: a Vault with {} files", vault.files().count());
    Ok(())
}
