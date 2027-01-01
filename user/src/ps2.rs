//! A small PS/2 keyboard reader, in ring 3.
//!
//! Like the ATA and NE2000 drivers, it reaches the hardware only through an
//! I/O Writ — here the PS/2 controller's status port (0x64) and data port
//! (0x60) — and it only ever reads. It decodes scancode set 1, what the
//! controller sends by default, on a US layout. It polls; there is no
//! keyboard interrupt wired up.

const DATA: u16 = 0x60;
const STATUS: u16 = 0x64;
/// Status bit 0: a byte is waiting in the controller's output buffer.
const OUTPUT_FULL: u8 = 0x01;
/// Status bit 5: that byte came from the mouse, not the keyboard.
const FROM_MOUSE: u8 = 0x20;

/// Scancodes with a job of their own. A release is the code plus 0x80.
const RELEASE: u8 = 0x80;
const CTRL: u8 = 0x1d;
const LEFT_SHIFT: u8 = 0x2a;
const RIGHT_SHIFT: u8 = 0x36;
const CAPS_LOCK: u8 = 0x3a;
/// Says that the next code is an extended key: an arrow, say.
const EXTENDED: u8 = 0xe0;

/// Something a person typed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A printable ASCII character.
    Char(u8),
    /// A letter with Ctrl held, in lower case.
    Ctrl(u8),
    Enter,
    Backspace,
    Tab,
    Up,
    Down,
}

/// A PS/2 keyboard: its I/O Writ handle, and the keys that change others.
pub struct Keyboard {
    io: u64,
    shift: bool,
    ctrl: bool,
    caps: bool,
    /// Whether Caps Lock counts. Who types a password can't see that it is on.
    pub heeds_caps: bool,
    extended: bool,
}

impl Keyboard {
    /// A keyboard reached through the I/O Writ at `io` (covering 0x60 and
    /// 0x64).
    pub fn new(io: u64) -> Keyboard {
        Keyboard {
            io,
            shift: false,
            ctrl: false,
            caps: false,
            heeds_caps: true,
            extended: false,
        }
    }

    /// The next key typed, or `None` once nothing more is waiting.
    pub fn poll(&mut self) -> Option<Key> {
        loop {
            let status = crate::io_in(self.io, STATUS).ok()?;
            if status & OUTPUT_FULL == 0 {
                return None;
            }
            // Reading the byte makes room for the next, so take the mouse's
            // too, or its bytes would block the keyboard's.
            let code = crate::io_in(self.io, DATA).ok()?;
            if status & FROM_MOUSE == 0
                && let Some(key) = self.decode(code)
            {
                return Some(key);
            }
        }
    }

    /// Take one scancode; returns the key it completes, if any.
    fn decode(&mut self, code: u8) -> Option<Key> {
        if code == EXTENDED {
            self.extended = true;
            return None;
        }
        let pressed = code & RELEASE == 0;
        let key = code & !RELEASE;
        if core::mem::take(&mut self.extended) {
            // Some keyboards wrap the arrows in made-up Shift codes, which
            // land here and are ignored.
            return match key {
                CTRL => {
                    self.ctrl = pressed;
                    None
                }
                0x48 if pressed => Some(Key::Up),
                0x50 if pressed => Some(Key::Down),
                0x1c if pressed => Some(Key::Enter), // on the number pad
                0x35 if pressed => Some(Key::Char(b'/')),
                _ => None,
            };
        }
        match key {
            LEFT_SHIFT | RIGHT_SHIFT => self.shift = pressed,
            CTRL => self.ctrl = pressed,
            CAPS_LOCK if pressed => self.caps = !self.caps,
            _ if pressed => return self.typed(key),
            _ => {}
        }
        None
    }

    fn typed(&self, code: u8) -> Option<Key> {
        let at = usize::from(code);
        let caps = self.caps && self.heeds_caps;
        let lower = LOWER.get(at).copied()?;
        match lower {
            0 => None,
            b'\n' => Some(Key::Enter),
            0x08 => Some(Key::Backspace),
            b'\t' => Some(Key::Tab),
            c if c.is_ascii_lowercase() && self.ctrl => Some(Key::Ctrl(c)),
            c if c.is_ascii_lowercase() && caps != self.shift => {
                Some(Key::Char(c.to_ascii_uppercase()))
            }
            c if c.is_ascii_lowercase() => Some(Key::Char(c)),
            _ if self.shift => UPPER.get(at).copied().map(Key::Char),
            c => Some(Key::Char(c)),
        }
    }
}

/// What each scancode types, plain and with Shift. 0 is a key that types
/// nothing (a modifier, or Esc).
#[rustfmt::skip]
const LOWER: [u8; 58] = [
    0, 0, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8',
    b'9', b'0', b'-', b'=', 0x08, b'\t', b'q', b'w', b'e', b'r',
    b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', b'\n', 0,
    b'a', b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';',
    b'\'', b'`', 0, b'\\', b'z', b'x', b'c', b'v', b'b', b'n',
    b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];
#[rustfmt::skip]
const UPPER: [u8; 58] = [
    0, 0, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*',
    b'(', b')', b'_', b'+', 0x08, b'\t', b'Q', b'W', b'E', b'R',
    b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', b'\n', 0,
    b'A', b'S', b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':',
    b'"', b'~', 0, b'|', b'Z', b'X', b'C', b'V', b'B', b'N',
    b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];
