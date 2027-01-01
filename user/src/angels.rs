//! The angel list: what Michael answers to whoever asks him who stands
//! watch.
//!
//! An answer is one record per angel, each of `RECORD` bytes: the name and
//! the role, padded with zeros, then the state and how often it has fallen.

/// The angels Michael watches over, each with the role it declares. The
/// Keep gives him a Writ for each, in this order; an angel that wasn't
/// started has none. `check` is only there for the test that heals it.
pub const ROSTER: [(&str, &str); 7] = [
    ("vault", "storage"),
    ("raphael", "updates"),
    ("gabriel", "network"),
    ("porter", "keyboard"),
    ("chancellor", "seals"),
    ("shell", "console"),
    ("check", "self-check"),
];

const TEXT: usize = 12;
pub const RECORD: usize = 2 * TEXT + 2;
/// The longest answer.
pub const MAX_LIST: usize = ROSTER.len() * RECORD;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Standing,
    /// Did what it was started for, and ended well.
    Done,
    /// Down, and resting before Michael starts it again.
    Fallen,
    /// Not started: Raphael hasn't picked a version for it, or found none
    /// that may run.
    Held,
}

const STATES: [State; 4] = [State::Standing, State::Done, State::Fallen, State::Held];

/// One angel, as Michael sees it.
#[derive(Clone, Copy)]
pub struct Angel {
    name: [u8; TEXT],
    role: [u8; TEXT],
    pub state: State,
    /// How often it has fallen; 255 means that or more.
    pub falls: u8,
}

impl Angel {
    pub fn new(name: &str, role: &str, state: State, falls: u64) -> Angel {
        Angel {
            name: padded(name),
            role: padded(role),
            state,
            falls: u8::try_from(falls).unwrap_or(u8::MAX),
        }
    }

    pub fn name(&self) -> &str {
        text(&self.name)
    }

    pub fn role(&self) -> &str {
        text(&self.role)
    }

    /// Write this angel's record. `out` must have `RECORD` bytes.
    pub fn write(&self, out: &mut [u8]) {
        out[..TEXT].copy_from_slice(&self.name);
        out[TEXT..2 * TEXT].copy_from_slice(&self.role);
        out[2 * TEXT] = self.state as u8;
        out[2 * TEXT + 1] = self.falls;
    }

    fn read(record: &[u8; RECORD]) -> Option<Angel> {
        let part = |at: usize| core::array::from_fn(|i| record[at + i]);
        Some(Angel {
            name: part(0),
            role: part(TEXT),
            state: *STATES.get(usize::from(record[2 * TEXT]))?,
            falls: record[2 * TEXT + 1],
        })
    }
}

fn padded(text: &str) -> [u8; TEXT] {
    let mut out = [0; TEXT];
    for (slot, byte) in out.iter_mut().zip(text.bytes()) {
        *slot = byte;
    }
    out
}

fn text(field: &[u8; TEXT]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(TEXT);
    core::str::from_utf8(&field[..end]).unwrap_or("?")
}

/// Ask Michael, through the Ask Writ at `handle`, for the angel list. The
/// answer goes into `room`; read it with `angels`.
pub fn ask_for_list(handle: u64, room: &mut [u8; MAX_LIST]) -> Result<&[u8], crate::Refused> {
    let len = crate::ask(handle, &[], room, 2 * crate::TICKS_PER_SECOND)?;
    Ok(&room[..len])
}

/// Read the angels out of Michael's answer.
pub fn angels(list: &[u8]) -> impl Iterator<Item = Angel> + '_ {
    list.as_chunks::<RECORD>().0.iter().filter_map(Angel::read)
}
