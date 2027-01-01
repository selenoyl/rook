//! Tidings: what one Rook says to another, and to whom it says nothing.
//!
//! This is what Gabriel goes by.
//!
//! **Silence.** A Rook says nothing to strangers: not to a ping, not to a
//! question for its address, not to a packet that isn't quite right. Nothing
//! on the network can tell that it is there, until it calls an ally or its
//! person has it castle.
//!
//! **Allies.** Two machines become allies by [`castling`]: two people compare
//! six digits. From then on each has a key for its calls to the other.
//!
//! **Calls.** To say something to an ally, a machine calls it. The call goes
//! to everyone on the network, but only the ally can tell that it is for it,
//! and answers. They then talk through Courier, which puts up with a network
//! that loses packets, repeats them and mixes them up. Every call replaces
//! the key it was made with, and a power cut at any moment leaves the two
//! with one in common (see `drawbridge::resume`, and `on_packet` here).
//!
//! **Trade.** All that allies ask each other so far is which releases they
//! have, and for those releases (see [`trade`]).
//!
//! **The Vault** holds the keys, so without its password nobody gets them.
//! When it is locked again, they are forgotten here too (see
//! [`Host::forget`]), and the machine is silent until someone opens it.
//!
//! Someone who recorded a call that nobody answered can send it again until
//! the next one that is answered. They then get a reply, which tells them
//! that the Rook it was for is here, and can keep a call from coming
//! through. They can't take part in one.
//!
//! Everything here can be tested without a machine: the network card is a
//! trait, and so is the way to the Vault. Like the cryptography beneath it,
//! it has not been audited.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// It reads what strangers send it, and must not panic.
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod book;
pub mod castling;
pub mod service;
pub mod table;
pub mod trade;
pub mod wire;

pub use book::MAX_ALLIES;
pub use castling::Progress;
pub use service::{Client, Trouble};

use abi::TICKS_PER_SECOND;
use book::{Ally, Book};
use castling::{Castling, Receipt, Which};
use core::fmt::Arguments;
use courier::{Courier, MAX_MSG, MAX_PACKET};
use drawbridge::SavedKey;
use drawbridge::resume::{self, Caller, HELLO_LEN, REPLY_LEN};
use gatehouse::Writer;
use service::{Question, write_progress};
use trade::Shelf;
use vault::client::Ask;
use wire::{Address, Datagram, MAX_FRAME};

/// What Gabriel needs around him.
pub trait Host {
    /// Put a frame on the wire.
    fn send(&mut self, frame: &[u8]);
    /// Take the next frame that came in. Returns its length.
    fn receive(&mut self, room: &mut [u8; MAX_FRAME]) -> Option<usize>;
    /// Ticks since the Keep started.
    fn now(&self) -> u64;
    /// Let a moment pass.
    fn wait(&mut self);
    /// Fresh random bytes.
    fn random(&mut self) -> [u8; 32];
    /// Write a line to the log.
    fn log(&self, line: Arguments);
    /// The Vault was locked, so the keys that came from it must not stay in
    /// memory. A real program ends here, and starts over with its memory as
    /// new: then not even a copy is left that the compiler made.
    fn forget(&mut self);
}

/// How long an ally has to reply to a call, and how often it is repeated.
const DIAL: u64 = 3 * TICKS_PER_SECOND;
const REDIAL: u64 = TICKS_PER_SECOND / 4;
/// How long an ally may be silent while we wait for its answer, and how long
/// that may take in all.
const SILENCE: u64 = 3 * TICKS_PER_SECOND;
const ANSWER: u64 = 20 * TICKS_PER_SECOND;
/// How long a call stays open with nothing said. The one who was called waits
/// longer, so that the caller never talks to someone who has hung up.
const CALLER_IDLE: u64 = 30 * TICKS_PER_SECOND;
const CALLED_IDLE: u64 = 60 * TICKS_PER_SECOND;
/// How long an ally has to say nothing before someone else can have its line.
const PAUSE: u64 = TICKS_PER_SECOND;
/// How long to leave the Vault alone after it failed.
const BOOK_RETRY: u64 = 10 * TICKS_PER_SECOND;
/// How often to see whether the Vault was locked, or made.
const BOOK_LOOK: u64 = TICKS_PER_SECOND;

/// How many allies can have us on the line at once.
const LINES: usize = 4;
/// How many frames to take in one turn, so that a flood of them doesn't keep
/// Gabriel from everything else.
const FRAMES: usize = 32;
/// The messages an answer may take, and so how long it can be: its length
/// comes first, as a u16.
const ANSWER_MESSAGES: usize = 8;
const MAX_ANSWER: usize = ANSWER_MESSAGES * MAX_MSG - 2;
/// Allies talk on one stream. The others are for what is to come.
const STREAM: u8 = 0;

/// A call that an ally made, and we replied to. It isn't worth anything until
/// something arrives that only the ally can have said: the call could be an
/// old one that a stranger recorded.
struct Knock {
    hello: [u8; HELLO_LEN],
    reply: [u8; REPLY_LEN],
    send: [u8; 32],
    receive: [u8; 32],
    next: SavedKey,
}

/// An open line to an ally.
struct Line {
    place: usize,
    to: Address,
    courier: Courier,
    /// When we last heard from it.
    heard: u64,
    /// Whether we have: until then it may have either key.
    settled: bool,
}

/// A call we make. The ally has one of two keys, if the last one ended before
/// that was clear, so it goes out with both.
struct Dialing {
    place: usize,
    tries: [Option<(SavedKey, Caller, [u8; HELLO_LEN])>; 2],
}

/// Gabriel's judgment, and the means to act on it.
pub struct Messenger<A, H> {
    files: vault::client::Client<A>,
    host: H,
    me: Address,
    /// None while the Vault is locked, or if it failed. Then it is read again
    /// after a while.
    book: Option<Book>,
    book_retry: u64,
    /// When to look after the Vault next.
    book_look: u64,
    castling: Option<Castling>,
    receipt: Option<Receipt>,
    dialing: Option<Dialing>,
    /// The line we called, and those that called us.
    ours: Option<Line>,
    theirs: [Option<Line>; LINES],
    /// By the ally's place in the book.
    knocks: [Option<Knock>; MAX_ALLIES],
    shelf: Shelf,
}

impl<A: Ask, H: Host> Messenger<A, H> {
    /// A messenger for the machine whose network card has this address.
    pub fn new(files: vault::client::Client<A>, host: H, card: net::Mac) -> Messenger<A, H> {
        Messenger {
            files,
            host,
            me: Address::of(card),
            book: None,
            book_retry: 0,
            book_look: 0,
            castling: None,
            receipt: None,
            dialing: None,
            ours: None,
            theirs: [const { None }; LINES],
            knocks: [const { None }; MAX_ALLIES],
            shelf: Shelf::default(),
        }
    }

    /// Answer another program on this machine, whose badge is `who`. Returns
    /// the answer's length. It can take a while, if an ally has to be asked.
    pub fn serve(&mut self, who: u64, question: &[u8], room: &mut [u8]) -> usize {
        let mut out = Writer::new(room);
        if out.put(&[0]).is_none() {
            return 0;
        }
        let done = match Question::read(question) {
            Some(question) if question.is_for(who) => self.answer(question, &mut out),
            Some(_) => Err(Trouble::NotAllowed),
            None => Err(Trouble::BadQuestion),
        };
        let length = out.used();
        match done {
            Ok(()) => length,
            Err(trouble) => write_trouble(trouble, room),
        }
    }

    fn answer(&mut self, question: Question, out: &mut Writer) -> Result<(), Trouble> {
        let fits = |done: Option<()>| done.ok_or(Trouble::BadQuestion);
        match question {
            Question::Card => Ok(()),
            Question::Castle { name } => self.castle(name),
            Question::Castling => {
                let progress = self.castling.as_ref().map(Castling::progress);
                fits(write_progress(progress.unwrap_or(Progress::Idle), out))
            }
            Question::Accept => {
                let kept = self.accept()?;
                fits(out.put(&[kept.into()]))
            }
            Question::Cancel => {
                self.castling = None;
                Ok(())
            }
            Question::Ally { from } => {
                let places = (0..=u8::MAX).zip(&self.book()?.allies);
                let mut after = places.skip(from.into());
                if let Some((place, ally)) = after.find_map(|(at, ally)| Some((at, (*ally)?))) {
                    fits(out.put(&[place]))?;
                    fits(out.put(ally.name.padded()))?;
                }
                Ok(())
            }
            Question::Forget { name } => self.forget(&name),
            Question::Ask { place, question } => {
                out.fill(|room| self.ask(place.into(), question, room))
            }
        }
    }

    /// One turn of the wire: take what came in, and send what is due.
    pub fn turn(&mut self) {
        self.look_after_the_book();
        let mut frame = [0; MAX_FRAME];
        for _ in 0..FRAMES {
            let Some(length) = self.host.receive(&mut frame) else {
                break;
            };
            let frame = frame.get(..length).unwrap_or_default();
            if let Some((from, datagram)) = wire::unwrap(&self.me, frame) {
                self.on_datagram(from, &datagram);
            }
        }
        self.answer_allies();

        let now = self.host.now();
        if let Some(castling) = &mut self.castling {
            let seeds = [self.host.random(), self.host.random()];
            if castling.tick(now, seeds) {
                castling.send(now, |to, datagram| {
                    send(&mut self.host, &self.me, to, datagram);
                });
            } else {
                self.castling = None;
            }
        }
        for line in self.theirs.iter_mut().chain([&mut self.ours]).flatten() {
            let mut packet = [0; MAX_PACKET];
            while let Some(length) = line.courier.poll_transmit(now, &mut packet) {
                let packet = Datagram::Packet(packet.get(..length).unwrap_or_default());
                send(&mut self.host, &self.me, &line.to, &packet);
            }
        }
        let idle = |line: &Line| now.saturating_sub(line.heard);
        self.ours.take_if(|line| idle(line) >= CALLER_IDLE);
        for line in &mut self.theirs {
            line.take_if(|line| idle(line) >= CALLED_IDLE);
        }
    }

    fn on_datagram(&mut self, from: Address, datagram: &Datagram) {
        match datagram {
            Datagram::Call(hello) => self.on_call(from, hello),
            Datagram::Reply(reply) => self.on_reply(from, reply),
            Datagram::Packet(packet) => self.on_packet(from, packet),
            Datagram::Parcel(parcel) => {
                let now = self.host.now();
                let seed = self.host.random();
                if let Some(castling) = &mut self.castling
                    && let Some(receipt) = castling.on_parcel(from, parcel, &seed, now)
                {
                    self.receipt = Some(receipt);
                } else if parcel.index != 0 {
                    // The receipt goes out again once for a whole message.
                    return;
                }
                if let Some(Receipt {
                    attempt,
                    tag,
                    until,
                }) = &self.receipt
                    && parcel.which == Which::Proof
                    && parcel.attempt == attempt
                    && now < *until
                {
                    let receipt = Datagram::Receipt { attempt, tag };
                    send(&mut self.host, &self.me, &from, &receipt);
                }
            }
            Datagram::Receipt { attempt, tag } => {
                let now = self.host.now();
                if let Some(castling) = &mut self.castling {
                    castling.on_receipt(attempt, tag, now);
                }
            }
        }
    }

    /// Somebody calls. If it is an ally, reply. Nobody else can tell that
    /// there is anyone here.
    fn on_call(&mut self, from: Address, hello: &[u8; HELLO_LEN]) {
        let seed = self.host.random();
        let Ok(book) = self.book() else {
            return;
        };
        let allies = book.allies;
        for (ally, knock) in allies.iter().zip(&mut self.knocks) {
            let Some(ally) = ally else {
                continue;
            };
            if knock.as_ref().is_none_or(|knock| knock.hello != *hello) {
                let Ok(answered) = resume::answer(&ally.theirs, &seed, hello) else {
                    continue;
                };
                // There is only one knock for each ally, the newest. So once
                // the ally has our reply and forgets what it tried before,
                // none of that can count here any more either.
                let (send, receive) = answered.resumed.session.courier_keys();
                *knock = Some(Knock {
                    hello: *hello,
                    reply: answered.reply,
                    send,
                    receive,
                    next: answered.resumed.next,
                });
            }
            if let Some(knock) = knock {
                let reply = Datagram::Reply(&knock.reply);
                send(&mut self.host, &self.me, &from, &reply);
            }
            return;
        }
    }

    /// Somebody replies to our call. If it is the ally, we have a line.
    fn on_reply(&mut self, from: Address, reply: &[u8; REPLY_LEN]) {
        let Some(Dialing { place, tries }) = &self.dialing else {
            return;
        };
        let place = *place;
        let answered = tries
            .iter()
            .flatten()
            .find_map(|(key, caller, _)| Some((*key, caller.finish(reply).ok()?)));
        let Some((key, resumed)) = answered else {
            return;
        };
        self.dialing = None;
        // As soon as the ally hears from us it has the new key, and until we
        // hear from it, we can't know. So both are written down before the
        // first word.
        let both = |ally: &mut Ally| {
            ally.ours = key;
            ally.next = Some(resumed.next);
        };
        if self.change(place, both).is_err() {
            return;
        }
        let (send, receive) = resumed.session.courier_keys();
        self.ours = Some(Line {
            place,
            to: from,
            courier: Courier::new(send, receive),
            heard: self.host.now(),
            settled: false,
        });
    }

    fn on_packet(&mut self, from: Address, packet: &[u8]) {
        let now = self.host.now();
        let lines = self.theirs.iter_mut().chain([&mut self.ours]);
        let heard = lines
            .flatten()
            .find_map(|line| Some((line.courier.on_packet(packet).ok()?, line)));
        if let Some((newest, line)) = heard {
            if newest {
                // It is there, and wherever that is, it can be reached.
                line.heard = now;
                line.to = from;
            }
            if !line.settled {
                // The ally has the new key, so the old one is worth nothing.
                line.settled = true;
                let place = line.place;
                let _ = self.change(place, |ally| {
                    if let Some(next) = ally.next.take() {
                        ally.ours = next;
                    }
                });
            }
            return;
        }

        // Or it is the first word of an ally that we replied to.
        let first = |knock: &Knock| courier::opens(&knock.receive, packet);
        let Some(place) = self
            .knocks
            .iter()
            .position(|knock| knock.as_ref().is_some_and(first))
        else {
            return;
        };
        // It gets the line it had, or a free one, or one on which nothing was
        // said for a while. If there is none, it will try again.
        let line = (0..)
            .zip(&self.theirs)
            .filter_map(|(index, line)| match line {
                Some(line) if line.place == place => Some((0, 0, index)),
                None => Some((1, 0, index)),
                Some(line) if now.saturating_sub(line.heard) >= PAUSE => {
                    Some((2, line.heard, index))
                }
                Some(_) => None,
            })
            .min();
        let Some((_, _, index)) = line else {
            return;
        };
        let Some(knock) = self.knocks.get_mut(place).and_then(Option::take) else {
            return;
        };
        // It has the new key, so that takes the place of the old one here
        // too. Only once that is written down does the ally hear from us.
        if self.change(place, |ally| ally.theirs = knock.next).is_err() {
            return;
        }
        let mut courier = Courier::new(knock.send, knock.receive);
        if courier.on_packet(packet).is_ok()
            && let Some(slot) = self.theirs.get_mut::<usize>(index)
        {
            *slot = Some(Line {
                place,
                to: from,
                courier,
                heard: now,
                settled: true,
            });
        }
    }

    /// Answer what allies have asked, one question from each.
    fn answer_allies(&mut self) {
        let Some(book) = &self.book else {
            return;
        };
        for slot in &mut self.theirs {
            let Some(line) = slot else {
                continue;
            };
            let Some(Some(ally)) = book.allies.get(line.place) else {
                continue;
            };
            // It may ask on before we know that it has the last answer. Until
            // we do, there may not be room for another.
            if line.courier.room() < ANSWER_MESSAGES {
                continue;
            }
            let Some(question) = line.courier.receive() else {
                continue;
            };
            let mut room = [0; 2 + MAX_ANSWER];
            let (length, answer) = room.split_at_mut(2);
            let used = self
                .shelf
                .answer(&ally.name, question.bytes(), &self.files, answer);
            length.copy_from_slice(&u16::try_from(used).unwrap_or(0).to_le_bytes());
            let whole = room.get(..used.saturating_add(2)).unwrap_or_default();
            for part in whole.chunks(MAX_MSG) {
                if line.courier.send(STREAM, part).is_err() {
                    // There was room, so the line has run out of numbers.
                    *slot = None;
                    break;
                }
            }
        }
    }

    /// Put a question to an ally, and wait for the answer. Returns its
    /// length.
    fn ask(&mut self, place: usize, question: &[u8], room: &mut [u8]) -> Result<usize, Trouble> {
        if question.len() > MAX_MSG {
            return Err(Trouble::BadQuestion);
        }
        if self.ours.as_ref().is_some_and(|line| line.place == place) {
            match self.ask_on_the_line(question, room) {
                // It may have been restarted, and know nothing of this call.
                Err(Trouble::NoAnswer) => {}
                done => return done,
            }
        }
        self.dial(place)?;
        self.ask_on_the_line(question, room)
    }

    fn dial(&mut self, place: usize) -> Result<(), Trouble> {
        self.ours = None;
        let ally = self.book()?.allies.get(place).copied().flatten();
        let ally = ally.ok_or(Trouble::NoAlly)?;
        let tries = [Some(ally.ours), ally.next].map(|key| {
            let key = key?;
            let (caller, hello) = Caller::start(&key, &self.host.random());
            Some((key, caller, hello))
        });
        self.dialing = Some(Dialing { place, tries });

        let start = self.host.now();
        let mut due = start;
        loop {
            let now = self.host.now();
            if now >= due {
                due = now.saturating_add(REDIAL);
                let tries = self.dialing.iter().flat_map(|dialing| &dialing.tries);
                for (_, _, hello) in tries.flatten() {
                    let call = Datagram::Call(hello);
                    send(&mut self.host, &self.me, &Address::EVERYONE, &call);
                }
            }
            self.turn();
            if self.ours.is_some() {
                return Ok(());
            }
            if self.dialing.is_none() {
                return Err(Trouble::Book);
            }
            if now.saturating_sub(start) >= DIAL {
                self.dialing = None;
                return Err(Trouble::NoAnswer);
            }
            self.host.wait();
        }
    }

    /// Put a question to the ally on the line we have. If no answer comes,
    /// the line is gone.
    fn ask_on_the_line(&mut self, question: &[u8], room: &mut [u8]) -> Result<usize, Trouble> {
        let asked = self.host.now();
        let line = self.ours.as_mut().ok_or(Trouble::NoAnswer)?;
        let sent = line.courier.send(STREAM, question);
        let mut answer = Answer::new(room);
        while sent.is_ok() {
            self.turn();
            let Some(line) = &mut self.ours else {
                break;
            };
            while let Some(message) = line.courier.receive() {
                match answer.add(message.bytes()) {
                    Some(true) => return Ok(answer.used),
                    Some(false) => {}
                    None => {
                        self.ours = None;
                        return Err(Trouble::NoAnswer);
                    }
                }
            }
            let now = self.host.now();
            if now.saturating_sub(asked.max(line.heard)) >= SILENCE
                || now.saturating_sub(asked) >= ANSWER
            {
                break;
            }
            self.host.wait();
        }
        self.ours = None;
        Err(Trouble::NoAnswer)
    }

    /// Look for a machine that is castling too.
    fn castle(&mut self, name: vault::Name) -> Result<(), Trouble> {
        let book = self.book()?;
        if book.allies.iter().flatten().any(|ally| ally.name == name) {
            return Err(Trouble::NameTaken);
        }
        if book.allies.iter().all(Option::is_some) {
            return Err(Trouble::Full);
        }
        let secret = book.secret;
        let seeds = [self.host.random(), self.host.random()];
        let now = self.host.now();
        self.castling = Some(Castling::start(name, secret, seeds, now));
        Ok(())
    }

    /// The code is the same on both screens, so the other machine is an ally
    /// now. Returns whether the Vault has it.
    fn accept(&mut self) -> Result<bool, Trouble> {
        let castling = self.castling.as_ref().ok_or(Trouble::NoCode)?;
        let (peer, saved) = castling.agreed().ok_or(Trouble::NoCode)?;
        let ally = Ally::new(castling.name, peer, saved);
        self.castling = None;

        // If it was an ally before, by whatever name, this takes the place of
        // that.
        let allies = &self.book()?.allies;
        let same = |a: &Option<Ally>| a.is_some_and(|a| a.identity == ally.identity);
        let place = allies.iter().position(same);
        let place = place.or_else(|| allies.iter().position(Option::is_none));
        let place = place.ok_or(Trouble::Full)?;
        self.put(place, Some(ally))?;
        self.host
            .log(format_args!("castled: {} is an ally now", ally.name));
        Ok(self.book()?.is_kept())
    }

    fn forget(&mut self, name: &vault::Name) -> Result<(), Trouble> {
        let allies = &self.book()?.allies;
        let place = allies
            .iter()
            .position(|a| a.is_some_and(|a| a.name == *name));
        self.put(place.ok_or(Trouble::NoAlly)?, None)?;
        self.host.log(format_args!("{name} is no ally any more"));
        Ok(())
    }

    /// Have `ally`, or nobody, in this place, and end every call with the one
    /// who was there.
    fn put(&mut self, place: usize, ally: Option<Ally>) -> Result<(), Trouble> {
        self.ours.take_if(|line| line.place == place);
        for line in &mut self.theirs {
            line.take_if(|line| line.place == place);
        }
        if let Some(knock) = self.knocks.get_mut(place) {
            *knock = None;
        }
        if let Some(there) = self.book()?.allies.get_mut(place) {
            *there = ally;
        }
        self.save()
    }

    /// Change what the book says about an ally.
    fn change(&mut self, place: usize, change: impl FnOnce(&mut Ally)) -> Result<(), Trouble> {
        let ally = self.book()?.allies.get_mut(place);
        change(ally.and_then(Option::as_mut).ok_or(Trouble::NoAlly)?);
        self.save()
    }

    /// The book of allies, from the Vault if it isn't open yet.
    fn book(&mut self) -> Result<&mut Book, Trouble> {
        if self.book.is_none() && self.host.now() >= self.book_retry {
            let secret = self.host.random();
            match Book::open(&self.files, secret) {
                Ok(book) => self.book = Some(book),
                Err(why) => self.lose_the_book(why),
            }
        }
        self.book.as_mut().ok_or(Trouble::Book)
    }

    /// See how the Vault is doing, now and then. If someone has locked it, the
    /// keys must go here too. If someone has just made one, it gets the book.
    fn look_after_the_book(&mut self) {
        let now = self.host.now();
        let Some(book) = self.book.as_mut().filter(|_| now >= self.book_look) else {
            return;
        };
        self.book_look = now.saturating_add(BOOK_LOOK);
        if let Err(why) = book.look_after(&self.files) {
            self.lose_the_book(why);
        }
    }

    fn save(&mut self) -> Result<(), Trouble> {
        let saved = match &mut self.book {
            Some(book) => book.save(&self.files),
            None => return Err(Trouble::Book),
        };
        saved.map_err(|why| {
            self.lose_the_book(why);
            Trouble::Book
        })
    }

    /// The Vault failed, so nobody knows which keys it holds now, and those
    /// are the ones that will count after a restart. Everyone hangs up, and
    /// the book is read again after a while. The same goes for a Vault that
    /// is locked, but there is nothing wrong with that, and it can be open
    /// again at any moment.
    fn lose_the_book(&mut self, why: vault::Error) {
        let had_it = self.book.take().is_some();
        if why != vault::Error::Locked {
            self.host
                .log(format_args!("the book of allies is out of reach: {why}"));
            self.book_retry = self.host.now().saturating_add(BOOK_RETRY);
        } else if had_it {
            self.host.forget();
        }
        self.castling = None;
        self.receipt = None;
        self.dialing = None;
        self.ours = None;
        self.theirs = [const { None }; LINES];
        self.knocks = [const { None }; MAX_ALLIES];
    }
}

/// Put an ally's answer together from its messages.
struct Answer<'a> {
    room: &'a mut [u8],
    /// How long it will be, once that is known.
    length: Option<usize>,
    used: usize,
}

impl<'a> Answer<'a> {
    fn new(room: &'a mut [u8]) -> Answer<'a> {
        Answer {
            room,
            length: None,
            used: 0,
        }
    }

    /// Add a message. Returns whether the answer is complete, or None if it
    /// makes no sense or is too long.
    fn add(&mut self, mut message: &[u8]) -> Option<bool> {
        let length = match self.length {
            Some(length) => length,
            None => {
                let (length, rest) = message.split_first_chunk()?;
                message = rest;
                *self.length.insert(u16::from_le_bytes(*length).into())
            }
        };
        let end = self.used.checked_add(message.len())?;
        if end > length {
            return None;
        }
        self.room.get_mut(self.used..end)?.copy_from_slice(message);
        self.used = end;
        Some(end == length)
    }
}

/// What to answer, whatever the question, on a machine where a messenger can't
/// work. Returns the answer's length.
pub fn write_trouble(trouble: Trouble, room: &mut [u8]) -> usize {
    let mut out = Writer::new(room);
    let _ = out.put(&[trouble as u8]);
    out.used()
}

fn send(host: &mut impl Host, from: &Address, to: &Address, datagram: &Datagram) {
    let mut frame = [0; MAX_FRAME];
    if let Some(length) = wire::wrap(from, to, datagram, &mut frame) {
        host.send(frame.get(..length).unwrap_or_default());
    }
}

#[cfg(test)]
mod tests;
