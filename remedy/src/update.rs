//! Getting a newer release from an ally.
//!
//! An ally is asked which release it has, and then for that release, part by
//! part. It is believed in nothing: what it sends has to have the seal of the
//! Round Table that this machine goes by. An ally that lies, or stops halfway,
//! costs some time, and then the next one gets its turn.
//!
//! The package goes to the Vault as it arrives, but has no name there until
//! the release has worked. So the one that worked before is there to go back
//! to, and a power cut at any moment leaves one of the two.

use crate::{Healer, Keep, Package, Program, Refusal, Word};
use abi::{Release, TICKS_PER_SECOND, arg, status};
use core::cmp::Reverse;
use seal::RoundTable;
use tidings::trade::Offer;
use tidings::{MAX_ALLIES, Trouble, table};
use vault::client::Ask;
use vault::{Area, Name};

/// How long an update may take, and how much of that is for one ally.
const LIMIT: u64 = 10 * 60 * TICKS_PER_SECOND;
const LIMIT_EACH: u64 = 3 * 60 * TICKS_PER_SECOND;
/// How long an ally may be gone before it is given up.
const PATIENCE: u64 = 15 * TICKS_PER_SECOND;

/// The allies, whom Raphael reaches through Gabriel.
pub trait Allies {
    /// The first ally whose place is `from` or after it, and that place.
    fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, Trouble>;
    /// The release of a program that the ally in this place has.
    fn offer(&self, place: u8, program: Name) -> Result<Option<Offer>, Trouble>;
    /// Part of that release's package. Returns how many bytes of `room` that
    /// was.
    fn part(
        &self,
        place: u8,
        program: Name,
        release: Release,
        offset: u64,
        room: &mut [u8],
    ) -> Result<usize, Trouble>;
}

impl<A: Ask> Allies for tidings::Client<A> {
    fn ally(&self, from: u8) -> Result<Option<(u8, Name)>, Trouble> {
        self.ally(from)
    }

    fn offer(&self, place: u8, program: Name) -> Result<Option<Offer>, Trouble> {
        self.offer(place, program)
    }

    fn part(
        &self,
        place: u8,
        program: Name,
        release: Release,
        offset: u64,
        room: &mut [u8],
    ) -> Result<usize, Trouble> {
        self.part(place, program, release, offset, room)
    }
}

/// What happens on the way to an update, for a person to follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// Which release this ally has, if any.
    Heard(&'a Name, Result<Option<Release>, Trouble>),
    /// This ally is sending a release, and `done` of `length` bytes are here.
    Arriving {
        from: &'a Name,
        release: Release,
        done: u64,
        length: u64,
    },
    /// This ally stopped sending.
    Lost(&'a Name),
    /// What this ally sent may not run.
    Refused(&'a Name, Refusal),
    /// It will be gone after a restart, as the Vault can't keep it.
    Fleeting(vault::Error),
    /// All of it is here, so now it is tried. From here on the screen is the
    /// program's.
    Trying(Release),
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// This release runs now.
    Updated(Release),
    /// A newer one didn't work, and the one from before is back.
    WentBack,
    /// There are newer ones, but none could be had.
    NoneArrived,
    /// No ally has anything newer than this, which runs now.
    UpToDate(Release),
    /// There is no ally to ask.
    Alone,
    /// This machine goes by no Round Table, so nothing an ally has can be
    /// good. With the reason, if it isn't that there never was one.
    NoTable(Option<vault::Error>),
}

/// Why a release didn't arrive.
enum Failure {
    Lost,
    Refused(Refusal),
}

impl<E: Into<Refusal>> From<E> for Failure {
    fn from(why: E) -> Failure {
        Failure::Refused(why.into())
    }
}

/// A release that is on the program's other side now.
struct Arrived {
    release: Release,
    /// Whether the Vault has all of it too.
    kept: Result<(), vault::Error>,
}

/// What is looked for.
struct Wanted<'a> {
    program: Program,
    file: Name,
    /// The oldest release that will do.
    floor: Release,
    /// Who has to have sealed it.
    table: &'a RoundTable,
    /// When to give up.
    end: u64,
}

/// Where a release can be had.
#[derive(Clone, Copy)]
struct Source {
    place: u8,
    ally: Name,
    offer: Offer,
}

impl<A: Ask, K: Keep> Healer<A, K> {
    /// Look for a newer release of a program that is running, get it from an
    /// ally, and try it.
    pub fn update(
        &self,
        program: Program,
        allies: &impl Allies,
        tell: &mut impl FnMut(Event),
    ) -> Result<Outcome, Trouble> {
        if allies.ally(0)?.is_none() {
            return Ok(Outcome::Alone);
        }
        let table = match table::load(&self.files) {
            Ok(Some(table)) => table,
            Ok(None) => return Ok(Outcome::NoTable(None)),
            Err(why) => return Ok(Outcome::NoTable(Some(why))),
        };
        let Program { name, writ } = program;
        let end = self.keep.now().saturating_add(LIMIT);
        let seen = self.keep.watch(writ);
        let running = match status::kind(seen) {
            status::ALIVE => Release(status::detail(seen)),
            _ => Release::default(),
        };
        // Without a Vault there is no counter.
        let counter = self.counter(program).unwrap_or_default();
        let floor = counter.max(Release(running.0.saturating_add(1)));

        let file = program.file().map_err(|_| Trouble::BadQuestion)?;
        let wanted = Wanted {
            program,
            file,
            floor,
            table: &table,
            end,
        };
        let mut sources = [None; MAX_ALLIES];
        let mut from = 0;
        for source in &mut sources {
            let Some((place, ally)) = allies.ally(from)? else {
                break;
            };
            from = place.saturating_add(1);
            let offer = allies.offer(place, file);
            tell(Event::Heard(&ally, offer.map(|offer| Some(offer?.release))));
            *source = offer
                .ok()
                .flatten()
                .filter(|offer| offer.release >= floor)
                .map(|offer| Source { place, ally, offer });
        }
        if sources.iter().all(Option::is_none) {
            return Ok(Outcome::UpToDate(running));
        }

        sources.sort_unstable_by_key(|source| {
            Reverse(source.map(|source| (source.offer.release, Reverse(source.place))))
        });
        for source in sources.iter().flatten() {
            if self.keep.now() >= end {
                break;
            }
            let ally = &source.ally;
            let Arrived { release, kept } = match self.fetch(&wanted, allies, source, tell) {
                Ok(arrived) => arrived,
                Err(Failure::Lost) => {
                    tell(Event::Lost(ally));
                    continue;
                }
                Err(Failure::Refused(why)) => {
                    self.refuse(name, ally, why, tell);
                    continue;
                }
            };
            if let Err(why) = kept {
                tell(Event::Fleeting(why));
            }
            self.keep
                .log(format_args!("{name}: {release}, from {ally}"));
            tell(Event::Trying(release));
            if !self.keep.swap(writ, arg::UPDATED) {
                self.refuse(name, ally, Refusal::Keep, tell);
                continue;
            }
            if !self.checks_in(writ, release) {
                self.keep
                    .log(format_args!("{name}: {release} didn't check in"));
                self.keep.swap(writ, arg::BACK);
                return Ok(Outcome::WentBack);
            }
            // First it gets its name in the Vault, and then the counter goes
            // up. The other way around, a power cut in between would leave a
            // machine on which nothing may start.
            match kept.and_then(|()| self.files.commit()) {
                Ok(()) => self.advance(program, release),
                Err(why) => self.keep.log(format_args!(
                    "{name}: {release} works, but only until the restart: {why}"
                )),
            }
            return Ok(Outcome::Updated(release));
        }
        Ok(Outcome::NoneArrived)
    }

    fn refuse(&self, name: &str, ally: &Name, why: Refusal, tell: &mut impl FnMut(Event)) {
        self.keep.log(format_args!(
            "{name}: REFUSED the release {ally} sent: {why}"
        ));
        tell(Event::Refused(ally, why));
    }

    /// Get a release from an ally, checked as it arrives.
    fn fetch(
        &self,
        wanted: &Wanted,
        allies: &impl Allies,
        source: &Source,
        tell: &mut impl FnMut(Event),
    ) -> Result<Arrived, Failure> {
        let Wanted { file, table, .. } = *wanted;
        let Source { place, ally, offer } = source;
        if offer.length == 0 {
            return Err(Refusal::Foreign.into());
        }
        let mut heard = self.keep.now();
        let end = wanted.end.min(heard.saturating_add(LIMIT_EACH));
        let mut kept = self.files.begin(Area::Releases, &file, offer.length);
        let mut package = Package::new(wanted.program, wanted.floor, offer.length);
        let arriving = |done| Event::Arriving {
            from: ally,
            release: offer.release,
            done,
            length: offer.length,
        };
        tell(arriving(0));
        loop {
            let (offset, room) = package.wants();
            let got = allies.part(*place, file, offer.release, offset, room);
            let now = self.keep.now();
            if now >= end {
                return Err(Failure::Lost);
            }
            let Ok(got) = got else {
                // Perhaps it is only gone for a moment.
                if now.saturating_sub(heard) >= PATIENCE {
                    return Err(Failure::Lost);
                }
                self.keep.wait();
                continue;
            };
            heard = now;
            if got == 0 || got != room.len() {
                return Err(Refusal::Length.into());
            }
            tell(arriving(offset.saturating_add(got as u64)));
            kept = kept.and_then(|()| self.files.put(offset, room));
            if let Some(release) = package.take(got, Word::Table(table), &self.keep)? {
                return Ok(Arrived { release, kept });
            }
        }
    }
}
