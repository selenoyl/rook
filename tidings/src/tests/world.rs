//! A pretend network, and the Rooks on it.
//!
//! Each Rook has a thread of its own, but they go through time together, tick
//! by tick, and what the network does to their frames is drawn from a seed.
//! So whatever happens in a test happens again the next time.

use crate::wire::{Address, MAX_FRAME};
use crate::{Client, Host, Messenger};
use abi::{MAX_MESSAGE, badge};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Arguments;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use std::sync::{Condvar, Mutex, MutexGuard};
use vault::client::Ask;
use vault::testing::{Asking, Disk};

/// More than a program has on the real machine: here the Vault is on the same
/// stack, and so are three copies of the messenger, each of 150 KiB. What the
/// real one needs is for tools/stack.py to say.
const STACK: usize = 1024 * 1024;
/// Long before this, every test should be over.
const TOO_LONG: u64 = 500_000;

/// Small random numbers, the same ones for the same seed.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// True this many times in a hundred.
    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

/// What the network does to frames. The numbers are percent.
#[derive(Clone, Copy)]
pub struct Wire {
    pub loses: usize,
    pub repeats: usize,
    /// The most ticks a frame takes. With more than one, they overtake each
    /// other.
    pub delay: usize,
    /// In how many ticks somebody sends a frame again that they recorded.
    pub replays: usize,
}

pub const GOOD: Wire = Wire {
    loses: 0,
    repeats: 0,
    delay: 1,
    replays: 0,
};
pub const BAD: Wire = Wire {
    loses: 25,
    repeats: 10,
    delay: 6,
    replays: 0,
};
pub const HOSTILE: Wire = Wire {
    replays: 30,
    loses: 10,
    ..BAD
};

/// A machine, before it is switched on.
#[derive(Clone)]
pub struct Machine {
    pub disk: Option<Disk>,
    /// The package that came with its boot image.
    pub package: Vec<u8>,
    /// Whether it stops dead when the disk's power is cut. If not, the disk
    /// has failed, and it goes on without.
    pub stops: bool,
}

/// What a person does at a machine.
pub type Script<'a> = &'a (dyn Fn(&Rook) + Sync);

pub struct World {
    state: Mutex<State>,
    turned: Condvar,
}

struct State {
    now: u64,
    wire: Wire,
    rng: Rng,
    stations: Vec<Station>,
    /// Frames on their way: when they arrive, and where.
    underway: Vec<(u64, usize, Vec<u8>)>,
    /// Every frame that was ever sent, and by whom.
    recorded: Vec<(usize, Vec<u8>)>,
    /// How many times each of them has come to a meeting, as of this tick.
    met: Vec<usize>,
}

#[derive(Default)]
struct Station {
    /// What it sends, and whether that is recorded.
    outbox: Vec<(Vec<u8>, bool)>,
    inbox: VecDeque<Vec<u8>>,
    /// It is done with this tick.
    ready: bool,
    off: bool,
    /// How many times it has come to a meeting; `DONE` if its script is over.
    met: usize,
}

const DONE: usize = usize::MAX;

/// Switch these machines on, and have a person at each follow a script. It
/// goes on until all of them are done. Returns every frame that was sent, and
/// by whom; `recorded` are some from earlier, which the network may replay.
pub fn run(
    wire: Wire,
    seed: u64,
    recorded: Vec<(usize, Vec<u8>)>,
    machines: &[(Machine, Script)],
) -> Vec<(usize, Vec<u8>)> {
    let world = World {
        state: Mutex::new(State {
            now: 1000,
            wire,
            rng: Rng::new(seed),
            stations: machines.iter().map(|_| Station::default()).collect(),
            underway: vec![],
            recorded,
            met: vec![0; machines.len()],
        }),
        turned: Condvar::new(),
    };
    std::thread::scope(|scope| {
        for (index, (machine, script)) in machines.iter().enumerate() {
            let world = &world;
            let body = move || {
                let lived = catch_unwind(AssertUnwindSafe(|| {
                    let rook = Rook::switch_on(world, index, machine, seed);
                    script(&rook);
                    // The others may not be done with it.
                    rook.meet_for(DONE);
                }));
                world.leave(index);
                if let Err(why) = lived
                    && !why.is::<PowerCut>()
                {
                    resume_unwind(why);
                }
            };
            let builder = std::thread::Builder::new().stack_size(STACK);
            builder.spawn_scoped(scope, body).unwrap();
        }
    });
    world.state.into_inner().unwrap().recorded
}

impl World {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Wait for the next tick, which comes once everyone waits for it.
    fn wait(&self, index: usize) {
        let mut state = self.state();
        let tick = state.now;
        assert!(tick < TOO_LONG, "this will never end");
        state.stations[index].ready = true;
        self.turn_if_ready(&mut state);
        while state.now == tick {
            state = self.turned.wait(state).unwrap();
        }
    }

    fn leave(&self, index: usize) {
        let mut state = self.state();
        let station = &mut state.stations[index];
        (station.off, station.met) = (true, DONE);
        self.turn_if_ready(&mut state);
    }

    fn turn_if_ready(&self, state: &mut State) {
        if state.stations.iter().all(|s| s.ready || s.off) {
            state.turn();
            self.turned.notify_all();
        }
    }
}

impl State {
    fn turn(&mut self) {
        self.now += 1;
        let (count, wire) = (self.stations.len(), self.wire);
        let on_it = |rng: &mut Rng, now| now + rng.below(wire.delay) as u64;
        for from in 0..count {
            for (frame, record) in std::mem::take(&mut self.stations[from].outbox) {
                for to in (0..count).filter(|&to| to != from) {
                    let times = 1 + usize::from(self.rng.chance(wire.repeats));
                    for _ in 0..times {
                        if !self.rng.chance(wire.loses) {
                            let arrives = on_it(&mut self.rng, self.now);
                            self.underway.push((arrives, to, frame.clone()));
                        }
                    }
                }
                if record {
                    self.recorded.push((from, frame));
                }
            }
        }
        if self.rng.chance(wire.replays) && !self.recorded.is_empty() {
            let (_, frame) = &self.recorded[self.rng.below(self.recorded.len())];
            let to = self.rng.below(count);
            self.underway.push((self.now, to, frame.clone()));
        }
        for (_, to, frame) in self.underway.extract_if(.., |(when, ..)| *when <= self.now) {
            self.stations[to].inbox.push_back(frame);
        }
        for station in &mut self.stations {
            station.ready = false;
        }
        self.met = self.stations.iter().map(|s| s.met).collect();
    }
}

/// What a machine whose power was cut unwinds with.
struct PowerCut;

/// A machine's way to its network card, and the rest of what Gabriel needs.
#[derive(Clone)]
pub struct Card<'a> {
    world: &'a World,
    index: usize,
    machine: &'a Machine,
    rng: Rc<RefCell<Rng>>,
    log: Rc<RefCell<Vec<String>>>,
}

impl<'a> Card<'a> {
    fn messenger(&self, mac: [u8; 6]) -> Messenger<Asking, Card<'a>> {
        let files = Asking::on(self.machine.disk.as_ref(), badge::GABRIEL);
        Messenger::new(files, self.clone(), mac)
    }

    /// Send a frame that isn't recorded, as there are many more like it.
    pub fn flood(&self, frame: &[u8]) {
        let mut state = self.world.state();
        let outbox = &mut state.stations[self.index].outbox;
        outbox.push((frame.to_vec(), false));
    }

    pub fn disk(&self) -> &Disk {
        self.machine.disk.as_ref().unwrap()
    }

    fn check_the_power(&self) {
        let cut = self.machine.disk.as_ref().is_some_and(Disk::is_cut);
        if cut && self.machine.stops {
            resume_unwind(Box::new(PowerCut));
        }
    }
}

impl Host for Card<'_> {
    fn send(&mut self, frame: &[u8]) {
        self.check_the_power();
        let mut state = self.world.state();
        let outbox = &mut state.stations[self.index].outbox;
        outbox.push((frame.to_vec(), true));
    }

    fn receive(&mut self, room: &mut [u8; MAX_FRAME]) -> Option<usize> {
        self.check_the_power();
        let mut state = self.world.state();
        let frame = state.stations[self.index].inbox.pop_front()?;
        room[..frame.len()].copy_from_slice(&frame);
        Some(frame.len())
    }

    fn now(&self) -> u64 {
        self.world.state().now
    }

    fn wait(&mut self) {
        self.check_the_power();
        self.world.wait(self.index);
    }

    fn random(&mut self) -> [u8; 32] {
        self.rng.borrow_mut().bytes(32).try_into().unwrap()
    }

    fn built_in(&self, offset: u64, room: &mut [u8]) -> usize {
        let package = &self.machine.package;
        let from = package.get(offset as usize..).unwrap_or_default();
        let length = from.len().min(room.len());
        room[..length].copy_from_slice(&from[..length]);
        length
    }

    fn log(&self, line: Arguments) {
        self.log.borrow_mut().push(line.to_string());
    }

    /// Here the messenger goes on, to show that it knows nothing any more.
    fn forget(&mut self) {
        self.log(format_args!("forgot everything"));
    }
}

/// A machine that is on.
pub struct Rook<'a> {
    pub messenger: RefCell<Messenger<Asking, Card<'a>>>,
    pub card: Card<'a>,
    mac: [u8; 6],
}

impl<'a> Rook<'a> {
    fn switch_on(world: &'a World, index: usize, machine: &'a Machine, seed: u64) -> Rook<'a> {
        let card = Card {
            world,
            index,
            machine,
            rng: Rc::new(RefCell::new(Rng::new(seed * 100 + index as u64 + 50))),
            log: Rc::default(),
        };
        let mac = [0x52, 0x54, 0, 0x12, 0x34, index as u8];
        Rook {
            messenger: RefCell::new(card.messenger(mac)),
            card,
            mac,
        }
    }

    /// Switch the machine off and on again.
    pub fn restart(&self) {
        *self.messenger.borrow_mut() = self.card.messenger(self.mac);
    }

    pub fn address(&self) -> Address {
        Address::of(self.mac)
    }

    /// Gabriel, as the shell sees him.
    pub fn shell(&self) -> Client<Program<'_, 'a>> {
        self.program(badge::SHELL)
    }

    /// The Vault, as the porter sees it.
    pub fn vault(&self) -> vault::client::Client<Asking> {
        self.messenger.borrow().files.0.instead(badge::PORTER)
    }

    /// Gabriel, as Raphael sees him.
    pub fn raphael(&self) -> Client<Program<'_, 'a>> {
        self.program(badge::RAPHAEL)
    }

    pub fn program(&self, who: u64) -> Client<Program<'_, 'a>> {
        Client(Program { rook: self, who })
    }

    /// Let a tick pass, in which nobody asks Gabriel anything.
    pub fn pause(&self) {
        self.messenger.borrow_mut().turn();
        self.card.clone().wait();
    }

    pub fn pause_for(&self, ticks: u64) {
        for _ in 0..ticks {
            self.pause();
        }
    }

    /// Wait until the people at all the machines have come this far, or are
    /// done.
    pub fn meet(&self) {
        let met = self.card.world.state().stations[self.card.index].met;
        self.meet_for(met + 1);
    }

    fn meet_for(&self, time: usize) {
        self.card.world.state().stations[self.card.index].met = time;
        while !self.card.world.state().met.iter().all(|&met| met >= time) {
            self.pause();
        }
    }

    pub fn everyone_else_is_done(&self) -> bool {
        let state = self.card.world.state();
        let mut others = (0..)
            .zip(&state.met)
            .filter(|(at, _)| *at != self.card.index);
        others.all(|(_, &met)| met == DONE)
    }

    /// The machine is gone, whatever it was doing.
    pub fn switch_off(&self) -> ! {
        resume_unwind(Box::new(PowerCut))
    }

    pub fn logged(&self, text: &str) -> bool {
        self.card
            .log
            .borrow()
            .iter()
            .any(|line| line.contains(text))
    }

    /// A frame that one of the others has sent, if they have.
    pub fn any_frame(&self, rng: &mut Rng) -> Option<Vec<u8>> {
        let state = self.card.world.state();
        let others = state
            .recorded
            .iter()
            .filter(|(by, _)| *by != self.card.index);
        let frames: Vec<_> = others.rev().take(40).collect();
        (!frames.is_empty()).then(|| frames[rng.below(frames.len())].1.clone())
    }

    /// Every frame so far, and who sent it.
    pub fn recorded(&self) -> Vec<(usize, Vec<u8>)> {
        self.card.world.state().recorded.clone()
    }

    /// How many frames this machine, or another one, has sent so far.
    pub fn sent(&self, by: usize) -> usize {
        let state = self.card.world.state();
        state
            .recorded
            .iter()
            .filter(|(from, _)| *from == by)
            .count()
    }
}

/// A program on the same machine.
pub struct Program<'r, 'a> {
    rook: &'r Rook<'a>,
    who: u64,
}

impl Ask for Program<'_, '_> {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut answer = [0; MAX_MESSAGE as usize];
        let mut messenger = self.rook.messenger.borrow_mut();
        let length = messenger.serve(self.who, question, &mut answer);
        room.get_mut(..length)?.copy_from_slice(&answer[..length]);
        Some(length)
    }
}
