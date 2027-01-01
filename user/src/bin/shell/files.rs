//! The commands for files in the Vault.

use crate::line::{History, read_key, read_line};
use crate::{SCREEN, failed, verdict};
use core::fmt::{self, Write};
use user::abi::console::{DARK_GRAY, GOLD_DARK, LIGHT_GRAY, WHITE};
use user::files::{Area, Error, Files, MAX_FILES, MAX_NAME, Name, PART, through};
use user::ps2::{Key, Keyboard};

/// The handle to ask the Vault.
const VAULT: Files = through(3);

/// The most text `write` takes.
const MAX_TEXT: usize = 32 * 1024;

/// A file's size, as a person would say it.
struct Size(u64);

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        const KIB: u64 = 1 << 10;
        const MIB: u64 = 1 << 20;
        match self.0 {
            1 => write!(f, "1 byte"),
            n if n < 10 * KIB => write!(f, "{n} bytes"),
            n if n < 10 * MIB => write!(f, "{} KiB", n / KIB),
            n => write!(f, "{} MiB", n / MIB),
        }
    }
}

/// Say what went wrong.
fn trouble(what: &str, why: Error) {
    match what {
        "" => failed(format_args!("{why}")),
        what => failed(format_args!("{what}: {why}")),
    }
    if why == Error::Blank {
        SCREEN.colored(DARK_GRAY, "'format' makes it a Vault.\n");
    }
}

/// The name in `text`, or None after saying what is wrong with it.
pub fn name_in(text: &str) -> Option<Name> {
    Name::new(text.as_bytes())
        .inspect_err(|&why| trouble("", why))
        .ok()
}

/// List the files, by name.
pub fn list(keyboard: &mut Keyboard) {
    let mut files = [None; MAX_FILES];
    let mut count = 0;
    let listed = VAULT.list(Area::Home, |file| {
        if let Some(slot) = files.get_mut(count) {
            *slot = Some((file.name, file.length));
            count += 1;
        }
    });
    if let Err(why) = listed {
        return trouble("", why);
    }
    let files = &mut files[..count];
    files.sort_unstable();
    let mut page = Pager::new(keyboard);
    for (name, length) in files.iter().flatten() {
        page.color(GOLD_DARK);
        let _ = write!(page, "  {name:<MAX_NAME$}  ");
        page.color(LIGHT_GRAY);
        let _ = writeln!(page, "{}", Size(*length));
    }
    if count == 0 {
        SCREEN.colored(DARK_GRAY, "no files yet; 'write NAME' makes one\n");
    }
}

/// Show a file.
pub fn read(keyboard: &mut Keyboard, name: &str) {
    let Some(name) = name_in(name) else { return };
    let result = VAULT.find(Area::Home, &name).and_then(|file| {
        let mut page = Pager::new(keyboard);
        page.color(LIGHT_GRAY);
        let mut offset = 0;
        let mut last = b'\n';
        loop {
            let mut part = [0; PART];
            let length = VAULT.read(&file, offset, &mut part)?;
            if length == 0 || !page.show(&part[..length]) {
                break;
            }
            last = part[length - 1];
            offset += length as u64;
        }
        if last != b'\n' {
            page.show(b"\n");
        }
        Ok(())
    });
    if let Err(why) = result {
        trouble(name.as_str(), why);
    }
}

/// Write a file: the text after its name, or if there is none, lines typed
/// until one that is only a dot.
pub fn write(keyboard: &mut Keyboard, rest: &str) {
    let (name, text) = rest.split_once(' ').unwrap_or((rest, ""));
    let Some(name) = name_in(name) else { return };
    // Before anyone types a page of text for nothing.
    if let Err(why) = VAULT.info() {
        return trouble("", why);
    }
    let mut all = [0; MAX_TEXT];
    let mut len = 0;
    let mut add = |line: &str| {
        let with_end = all[len..].get_mut(..line.len() + 1)?;
        with_end[..line.len()].copy_from_slice(line.as_bytes());
        with_end[line.len()] = b'\n';
        len += with_end.len();
        Some(())
    };
    if !text.is_empty() {
        add(text);
    } else {
        SCREEN.colored(
            DARK_GRAY,
            "Type the text. A line with only a dot ends it, Ctrl-C drops it.\n",
        );
        loop {
            SCREEN.color(WHITE);
            match read_line(keyboard, &History::new()) {
                Some(line) if line.text() == "." => break,
                Some(line) => {
                    if add(line.text()).is_none() {
                        return trouble("", Error::TooLong);
                    }
                }
                None => return,
            }
        }
    }
    match VAULT.save(Area::Home, &name, &all[..len]) {
        Ok(()) => verdict(true, format_args!("{name}, {}", Size(len as u64))),
        Err(why) => trouble(name.as_str(), why),
    }
}

pub fn remove(name: &str) {
    let Some(name) = name_in(name) else { return };
    match VAULT.remove(Area::Home, &name) {
        Ok(()) => verdict(true, format_args!("{name} is gone")),
        Err(why) => trouble(name.as_str(), why),
    }
}

/// Say what the disk holds. What the angels keep there isn't counted.
pub fn disk() {
    let mut count = 0;
    let listed = VAULT.list(Area::Home, |_| count += 1);
    match listed.and_then(|()| VAULT.info()) {
        Ok(info) => {
            say!(
                "You have {count} {} in the Vault. {} of {} are free.",
                if count == 1 { "file" } else { "files" },
                Size(info.free),
                Size(info.capacity)
            );
        }
        Err(why) => trouble("", why),
    }
}

/// Make a blank disk a Vault. The Vault refuses any other.
pub fn format() {
    match VAULT.format() {
        Ok(()) => verdict(true, format_args!("the disk is a Vault now")),
        Err(Error::Foreign) if VAULT.info().is_ok() => {
            failed(format_args!("the disk is a Vault already"));
        }
        Err(why) => trouble("", why),
    }
}

/// Shows text a screenful at a time.
struct Pager<'a> {
    keyboard: &'a mut Keyboard,
    cols: usize,
    /// Lines to a page, those left on this one, and where in the line it is.
    lines: usize,
    left: usize,
    col: usize,
    stopped: bool,
    /// What the screen hasn't been sent yet.
    waiting: [u8; 128],
    count: usize,
}

impl<'a> Pager<'a> {
    fn new(keyboard: &'a mut Keyboard) -> Pager<'a> {
        let (cols, rows) = SCREEN.size();
        let lines = rows.saturating_sub(1).max(1);
        Pager {
            keyboard,
            cols,
            lines,
            left: lines,
            col: 0,
            stopped: false,
            waiting: [0; 128],
            count: 0,
        }
    }

    fn color(&mut self, color: u8) {
        self.send();
        SCREEN.color(color);
    }

    /// Show text, with a dot for what isn't any. False once the person has
    /// seen enough.
    fn show(&mut self, text: &[u8]) -> bool {
        for &byte in text {
            match byte {
                b'\n' => self.put(b'\n'),
                b'\t' => (0..4).for_each(|_| self.put(b' ')),
                b' '..=b'~' => self.put(byte),
                _ => self.put(b'.'),
            }
        }
        self.send();
        !self.stopped
    }

    fn put(&mut self, byte: u8) {
        if self.left == 0 {
            self.pause();
        }
        if self.stopped {
            return;
        }
        if self.count == self.waiting.len() {
            self.send();
        }
        self.waiting[self.count] = byte;
        self.count += 1;
        self.col += 1;
        if byte == b'\n' || self.col >= self.cols {
            self.col = 0;
            self.left -= 1;
        }
    }

    /// The page is full: wait for a key.
    fn pause(&mut self) {
        const MORE: &str = "-- any key for more, q to stop --";
        self.send();
        SCREEN.colored(DARK_GRAY, MORE);
        let key = read_key(self.keyboard);
        SCREEN.erase(MORE.len());
        SCREEN.color(LIGHT_GRAY);
        self.stopped = matches!(key, Key::Char(b'q' | b'Q') | Key::Ctrl(b'c'));
        self.left = self.lines;
    }

    fn send(&mut self) {
        let _ = SCREEN.bytes(&self.waiting[..self.count]);
        self.count = 0;
    }
}

impl fmt::Write for Pager<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.show(text.as_bytes());
        Ok(())
    }
}
