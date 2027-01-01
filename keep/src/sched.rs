//! The scheduler: which task runs next.
//!
//! Round robin over a fixed table of tasks. The Keep allocates nothing
//! after boot, so the table and every task's kernel stack are set aside
//! up front. The timer interrupts the running task every tick and the
//! next ready task gets the CPU, so a task that never yields still can't
//! keep the others from running.
//!
//! A task is either the Keep's own (ring 0, sharing the Keep's address
//! space) or a user program (ring 3, in an address space of its own that
//! shares the Keep's higher half). On every switch the scheduler points
//! the CPU at the next task's address space and kernel stack, so a user
//! task traps back onto its own kernel stack.
//!
//! Slot 0 is the idle task: the boot thread, which becomes it once boot
//! is done. It runs only when no other task is ready, and never sleeps
//! or exits.
//!
//! A user task gets its slot at boot and keeps it. What it runs there may
//! change: `garrison` loads that, and starts it here.
//!
//! Messages live here too, since they are mostly waiting. A task asks at an
//! endpoint and waits for the answer; another listens there. An endpoint is
//! only a number: who waits for whom is written in the tasks' own states
//! and nowhere else, so a task that ends or starts afresh leaves nothing
//! stale behind.

#![forbid(unsafe_code)]

use crate::arch::layout::{TASK_SLOTS, stack_top};
use crate::arch::paging::AddressSpace;
use crate::arch::sync::Exclusive;
use crate::arch::task::{self, Context};
use crate::arch::{cpu, gdt, paging};
use crate::user::Program;
use abi::{Error, status};

pub const MAX_TASKS: usize = TASK_SLOTS;
const IDLE: usize = 0;
/// Writs a task may hold at once.
pub const CAPS_PER_TASK: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Has a slot, but hasn't started.
    Held,
    Ready,
    Running,
    /// Waiting for its deadline and nothing else.
    Sleeping,
    /// Has a question for whoever listens at this endpoint.
    Asking(usize),
    /// The task in this slot heard its question and owes it an answer.
    AwaitingAnswer(usize),
    /// Waiting for a question at this endpoint.
    Listening(usize),
    Exited,
}

/// How a task ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Called exit with this code.
    Exited(u64),
    /// Was ended by the Keep after a fault.
    Faulted,
}

/// A Writ: an unforgeable right the Keep placed in a task's capability
/// table. A task names one by its index there and can't make one up.
#[derive(Clone, Copy)]
pub enum Writ {
    /// The right to ask at an endpoint. The listener is told `badge`, which
    /// the asker can't change, so it knows who is asking.
    Ask { endpoint: usize, badge: u64 },
    /// The right to listen at an endpoint, and answer what it hears.
    Listen { endpoint: usize },
    /// The right to watch task `slot`, and to start it while it isn't
    /// running: the supervisor's authority to heal a fallen angel.
    Restart { slot: usize },
    /// The same, and to decide which image the task runs: Raphael's. He holds
    /// it for the programs he updates, and it is up to him, not the Keep, to
    /// use it only for what the Round Table sealed.
    Update { slot: usize },
    /// The right to read a file that came with the boot image.
    File(&'static [u8]),
    /// The right to drive a device: I/O ports `[base, base + count)`. The
    /// Keep's microkernel keeps drivers in ring 3, so a driver task holds
    /// one of these for exactly its device's registers and nothing else.
    Io { base: u16, count: u16 },
    /// The right to write on the screen's text console.
    Console,
    /// The right to drive the network card in `arch::tulip`, short of telling
    /// it where in memory to work.
    Card,
}

/// Bytes in a task's own memory: a message, or room for one. Checked when
/// the task names them, and again when they are copied.
#[derive(Clone, Copy)]
pub struct Span {
    pub address: u64,
    pub length: u64,
}

impl Span {
    const NONE: Span = Span {
        address: 0,
        length: 0,
    };
}

struct Task {
    name: &'static str,
    state: State,
    /// The top-level page table to load for this task (its CR3).
    space_root: u64,
    /// The saved registers, while the task is ready, sleeping or blocked.
    context: Option<Context>,
    /// The Writs this task holds.
    caps: [Option<Writ>; CAPS_PER_TASK],
    /// The wait it is in, while it is waiting.
    wait: Wait,
    /// How it ended, once it has.
    outcome: Option<Outcome>,
    /// The release it checked in as, or 0 if it hasn't.
    checked_in: u64,
    /// Timer ticks that found this task running.
    ticks: u64,
}

impl Task {
    const fn new(name: &'static str, state: State, space_root: u64) -> Task {
        Task {
            name,
            state,
            space_root,
            context: None,
            caps: [None; CAPS_PER_TASK],
            wait: Wait::NONE,
            outcome: None,
            checked_in: 0,
            ticks: 0,
        }
    }

    /// End its wait: the call it is waiting in returns `result`.
    fn wake(&mut self, result: u64) {
        if let Some(context) = self.context.as_ref() {
            context.set_result(result);
        }
        self.state = State::Ready;
    }
}

/// What a waiting task is waiting with.
#[derive(Clone, Copy)]
struct Wait {
    /// The tick at which it gives up, or for a sleeper wakes.
    deadline: u64,
    /// Its place in line: of the tasks waiting for the same thing, the one
    /// with the lowest number came first.
    turn: u64,
    /// An asker's question and badge.
    question: Span,
    badge: u64,
    /// Where an asker wants its answer, or a listener the question.
    room: Span,
}

impl Wait {
    const NONE: Wait = Wait {
        deadline: 0,
        turn: 0,
        question: Span::NONE,
        badge: 0,
        room: Span::NONE,
    };
}

struct Scheduler {
    tasks: [Option<Task>; MAX_TASKS],
    current: usize,
    /// The address space now loaded, so a switch to the same one is free.
    current_root: u64,
    /// Ticks since the timer started.
    now: u64,
    /// How many waits there have been, for `Wait::turn`.
    waits: u64,
}

static SCHEDULER: Exclusive<Scheduler> = Exclusive::new(Scheduler::new());

impl Scheduler {
    const fn new() -> Scheduler {
        let mut tasks = [const { None }; MAX_TASKS];
        tasks[IDLE] = Some(Task::new("idle", State::Running, 0));
        Scheduler {
            tasks,
            current: IDLE,
            current_root: 0,
            now: 0,
            waits: 0,
        }
    }

    fn task(&mut self, slot: usize) -> Option<&mut Task> {
        self.tasks.get_mut(slot).and_then(Option::as_mut)
    }

    /// A Writ the task in `slot` holds at `handle`, if any.
    fn cap(&self, slot: usize, handle: u64) -> Option<Writ> {
        let handle = usize::try_from(handle).ok()?;
        let task = self.tasks.get(slot)?.as_ref()?;
        task.caps.get(handle).copied().flatten()
    }

    /// Of the tasks in `state`, the one that has waited longest.
    fn first_in_line(&self, state: State) -> Option<usize> {
        self.tasks
            .iter()
            .enumerate()
            .filter_map(|(slot, task)| match task {
                Some(task) if task.state == state => Some((task.wait.turn, slot)),
                _ => None,
            })
            .min()
            .map(|(_, slot)| slot)
    }

    /// The running task, whose registers are `current`, waits in `state`
    /// until something wakes it or its `patience` runs out. The caller
    /// fills in the rest of `wait`, then picks the next task to run.
    fn begin_wait(&mut self, state: State, patience: u64, wait: Wait, current: Context) {
        self.waits = self.waits.wrapping_add(1);
        let (turn, deadline) = (self.waits, self.now.saturating_add(patience));
        if let Some(task) = self.task(self.current) {
            task.state = state;
            task.context = Some(current);
            task.wait = Wait {
                deadline,
                turn,
                ..wait
            };
        }
    }

    /// End every wait whose time is up.
    fn end_overdue_waits(&mut self) {
        let now = self.now;
        for task in self.tasks.iter_mut().flatten() {
            let result = match task.state {
                State::Held | State::Ready | State::Running | State::Exited => continue,
                _ if task.wait.deadline > now => continue,
                State::Sleeping => 0,
                State::Asking(_) | State::AwaitingAnswer(_) | State::Listening(_) => {
                    Error::TimedOut.to_raw()
                }
            };
            task.wake(result);
        }
    }

    /// Wake whoever waits for an answer from `slot`, which won't come: that
    /// task ended, starts afresh, or went on to the next question.
    fn leave_unanswered(&mut self, slot: usize) {
        for task in self.tasks.iter_mut().flatten() {
            if task.state == State::AwaitingAnswer(slot) {
                task.wake(Error::Gone.to_raw());
            }
        }
    }

    /// The running task was interrupted, yielded or ended. Save its
    /// registers, unless it ended, and run the next task.
    fn reschedule(&mut self, interrupted: Context, tick: bool) -> Context {
        if tick {
            self.now = self.now.wrapping_add(1);
            if let Some(task) = self.task(self.current) {
                task.ticks = task.ticks.wrapping_add(1);
            }
            self.end_overdue_waits();
        }
        if let Some(task) = self.task(self.current)
            && task.state == State::Running
        {
            task.state = State::Ready;
            task.context = Some(interrupted);
        }
        self.run_next()
    }

    /// Pick the next ready task and point the CPU at its address space and
    /// kernel stack. Returns its registers, to resume.
    fn run_next(&mut self) -> Context {
        let next = self.next_after(self.current);
        self.current = next;
        self.apply_space(next);
        let resume = self.task(next).and_then(|task| {
            task.state = State::Running;
            task.context.take()
        });
        match resume {
            Some(context) => context,
            // Every task that isn't running has saved registers.
            None => crate::fail_closed(),
        }
    }

    /// Point the CPU at task `slot`'s address space (if it changed) and,
    /// for a real task, its kernel stack, so a ring-3 trap lands there.
    fn apply_space(&mut self, slot: usize) {
        let Some(root) = self.task(slot).map(|t| t.space_root) else {
            return;
        };
        if root != 0 && root != self.current_root {
            paging::activate(root);
            self.current_root = root;
        }
        if slot != IDLE {
            gdt::set_kernel_stack(stack_top(slot));
        }
    }

    /// The first ready task after `slot`, in slot order, or the idle task
    /// if none is ready.
    fn next_after(&self, slot: usize) -> usize {
        (1..=MAX_TASKS)
            .map(|step| (slot + step) % MAX_TASKS)
            .filter(|&i| i != IDLE)
            .find(|&i| matches!(self.tasks.get(i), Some(Some(task)) if task.state == State::Ready))
            .unwrap_or(IDLE)
    }

    /// Copy a message from one task's memory to room in another's.
    fn carry(&mut self, from: usize, what: Span, to: usize, room: Span) -> Result<u64, Error> {
        if what.length > room.length {
            return Err(Error::TooLong);
        }
        let root = |task: Option<&mut Task>| task.map(|t| t.space_root);
        let (Some(from), Some(to)) = (root(self.task(from)), root(self.task(to))) else {
            return Err(Error::Gone);
        };
        let (from, to) = (AddressSpace::from_root(from), AddressSpace::from_root(to));
        if paging::copy_between(&from, what.address, &to, room.address, what.length) {
            Ok(what.length)
        } else {
            Err(Error::BadAddress)
        }
    }

    /// If someone asks at `endpoint` and someone listens there, hand the
    /// question over. A question the listener has no room for goes back to
    /// its asker, and the next in line has its turn.
    fn meet(&mut self, endpoint: usize) {
        while let Some(listener) = self.first_in_line(State::Listening(endpoint))
            && let Some(asker) = self.first_in_line(State::Asking(endpoint))
        {
            let room = self.task(listener).map_or(Span::NONE, |t| t.wait.room);
            let wait = self.task(asker).map_or(Wait::NONE, |t| t.wait);
            let carried = self.carry(asker, wait.question, listener, room);
            if let Some(task) = self.task(asker) {
                match carried {
                    Ok(_) => task.state = State::AwaitingAnswer(listener),
                    Err(e) => task.wake(e.to_raw()),
                }
            }
            if let Ok(length) = carried
                && let Some(task) = self.task(listener)
            {
                task.wake(length);
                if let Some(context) = task.context.as_ref() {
                    context.set_badge(wait.badge);
                }
            }
        }
    }

    /// Ask at the endpoint that an Ask Writ at `handle` names, and wait for
    /// the answer.
    fn ask(
        &mut self,
        handle: u64,
        question: Span,
        room: Span,
        patience: u64,
        current: Context,
    ) -> Context {
        let Some(Writ::Ask { endpoint, badge }) = self.cap(self.current, handle) else {
            current.set_result(Error::BadCapability.to_raw());
            return current;
        };
        let wait = Wait {
            question,
            badge,
            room,
            ..Wait::NONE
        };
        self.begin_wait(State::Asking(endpoint), patience, wait, current);
        self.meet(endpoint);
        self.end_overdue_waits();
        self.run_next()
    }

    /// Listen at the endpoint that a Listen Writ at `handle` names, for the
    /// question that has waited longest or the next to come.
    fn listen(&mut self, handle: u64, room: Span, patience: u64, current: Context) -> Context {
        let Some(Writ::Listen { endpoint }) = self.cap(self.current, handle) else {
            current.set_result(Error::BadCapability.to_raw());
            return current;
        };
        self.leave_unanswered(self.current);
        let wait = Wait { room, ..Wait::NONE };
        self.begin_wait(State::Listening(endpoint), patience, wait, current);
        self.meet(endpoint);
        self.end_overdue_waits();
        self.run_next()
    }

    /// Answer the question the running task heard last. Returns the result
    /// of its call.
    fn answer(&mut self, message: Span) -> u64 {
        let cur = self.current;
        let Some(asker) = self.first_in_line(State::AwaitingAnswer(cur)) else {
            return Error::Gone.to_raw();
        };
        let room = self.task(asker).map_or(Span::NONE, |t| t.wait.room);
        match self.carry(cur, message, asker, room) {
            Ok(length) => {
                if let Some(task) = self.task(asker) {
                    task.wake(length);
                }
                0
            }
            // The asker still waits, for an answer that fits.
            Err(e) => e.to_raw(),
        }
    }

    /// The task that a Restart or Update Writ of the running one, at
    /// `handle`, names.
    fn watched(&self, handle: u64) -> Option<usize> {
        match self.cap(self.current, handle)? {
            Writ::Restart { slot } | Writ::Update { slot } => Some(slot),
            _ => None,
        }
    }

    /// The status of the task in `slot`, as WATCH returns it.
    fn status(&self, slot: usize) -> u64 {
        let task = self.tasks.get(slot).and_then(Option::as_ref);
        let (kind, detail) = match task.map(|task| (task.state, task.outcome)) {
            None | Some((State::Held, _)) => (status::HELD, 0),
            Some((_, Some(Outcome::Exited(code)))) => (status::EXITED, code),
            Some((_, Some(Outcome::Faulted))) => (status::FAULTED, 0),
            Some((_, None)) => (status::ALIVE, task.map_or(0, |task| task.checked_in)),
        };
        status::encode(kind, detail)
    }
}

/// Record the Keep's own address space, which the idle task and every
/// kernel task run in. Call once, at boot, after the Keep's tables load.
pub fn set_kernel_space(root: u64) {
    SCHEDULER.with(|s| {
        s.current_root = root;
        if let Some(idle) = s.task(IDLE) {
            idle.space_root = root;
        }
    });
}

/// Start a kernel task running `entry(arg)` in the Keep's address space.
/// Returns its slot, or None if every slot is taken.
pub fn spawn(name: &'static str, entry: extern "C" fn(u64) -> !, arg: u64) -> Option<usize> {
    SCHEDULER
        .with(|s| {
            let root = s.task(IDLE)?.space_root;
            let slot = s.tasks.iter().position(Option::is_none)?;
            let context = Context::new_kernel(slot, entry, arg)?;
            let task = Task::new(name, State::Ready, root);
            *s.tasks.get_mut(slot)? = Some(Task {
                context: Some(context),
                ..task
            });
            Some(slot)
        })
        .flatten()
}

/// Give a user task a slot, and the Writs in `caps`. It doesn't start yet.
/// Returns the slot, or None if every slot is taken.
pub fn post(name: &'static str, caps: &[Writ]) -> Option<usize> {
    SCHEDULER
        .with(|s| {
            let slot = s.tasks.iter().position(Option::is_none)?;
            if !task::claim(slot) {
                return None;
            }
            let mut task = Task::new(name, State::Held, 0);
            for (cell, writ) in task.caps.iter_mut().zip(caps) {
                *cell = Some(*writ);
            }
            *s.tasks.get_mut(slot)? = Some(task);
            Some(slot)
        })
        .flatten()
}

/// Start the user task in `slot` from the beginning, in a program just loaded
/// for it, whatever it was doing. It keeps its name and its Writs. Returns
/// false if that is the running task, or there is none there.
pub fn begin(slot: usize, program: &Program, arg: u64) -> bool {
    SCHEDULER
        .with(|s| {
            if slot == s.current {
                return None;
            }
            let (name, caps) = s.task(slot).map(|task| (task.name, task.caps))?;
            let context = Context::new_user(slot, program.entry, program.stack_top, arg)?;
            s.leave_unanswered(slot);
            *s.task(slot)? = Task {
                context: Some(context),
                caps,
                ..Task::new(name, State::Ready, program.space.root())
            };
            Some(())
        })
        .flatten()
        .is_some()
}

/// Place a Writ in task `slot`'s capability table at `handle`. The Keep
/// does this at boot; a task can't grant itself a Writ.
pub fn grant(slot: usize, handle: usize, writ: Writ) {
    SCHEDULER.with(|s| {
        if let Some(task) = s.task(slot)
            && let Some(cell) = task.caps.get_mut(handle)
        {
            *cell = Some(writ);
        }
    });
}

/// The timer interrupted the running task. Returns the task to resume.
pub fn tick(interrupted: Context) -> Context {
    reschedule(interrupted, true)
}

/// The running task gave up the CPU. Returns the task to resume.
pub fn switch(interrupted: Context) -> Context {
    reschedule(interrupted, false)
}

/// Ask at an endpoint. Returns the task to resume.
pub fn ask(handle: u64, question: Span, room: Span, patience: u64, current: Context) -> Context {
    match SCHEDULER.with(|s| s.ask(handle, question, room, patience, current)) {
        Some(next) => next,
        None => crate::fail_closed(),
    }
}

/// Listen at an endpoint. Returns the task to resume.
pub fn listen(handle: u64, room: Span, patience: u64, current: Context) -> Context {
    match SCHEDULER.with(|s| s.listen(handle, room, patience, current)) {
        Some(next) => next,
        None => crate::fail_closed(),
    }
}

/// Answer the question the running task heard last. Returns the result of
/// its call.
pub fn answer(message: Span) -> u64 {
    match SCHEDULER.with(|s| s.answer(message)) {
        Some(result) => result,
        None => crate::fail_closed(),
    }
}

/// The task that a Restart or Update Writ of the running one, at `handle`,
/// names.
pub fn watched(handle: u64) -> Option<usize> {
    SCHEDULER.with(|s| s.watched(handle)).flatten()
}

/// The status of the task in `slot`, as WATCH returns it.
pub fn status(slot: usize) -> u64 {
    match SCHEDULER.with(|s| s.status(slot)) {
        Some(status) => status,
        None => crate::fail_closed(),
    }
}

/// The running task says it is up, as `release`.
pub fn check_in(release: u64) {
    SCHEDULER.with(|s| {
        if let Some(task) = s.task(s.current) {
            task.checked_in = release;
        }
    });
}

/// Whether the running task holds an I/O Writ at `handle` whose port range
/// covers `port`: the check behind every device-I/O system call.
pub fn io_allows(handle: u64, port: u16) -> bool {
    SCHEDULER
        .with(|s| {
            let cur = s.current;
            matches!(
                s.cap(cur, handle),
                Some(Writ::Io { base, count })
                    if port >= base && u32::from(port) < u32::from(base) + u32::from(count)
            )
        })
        .unwrap_or(false)
}

/// The task that an Update Writ of the running one, at `handle`, names.
pub fn updated(handle: u64) -> Option<usize> {
    SCHEDULER
        .with(|s| match s.cap(s.current, handle) {
            Some(Writ::Update { slot }) => Some(slot),
            _ => None,
        })
        .flatten()
}

/// The file that a File Writ of the running task, at `handle`, names.
pub fn file(handle: u64) -> Option<&'static [u8]> {
    SCHEDULER
        .with(|s| match s.cap(s.current, handle) {
            Some(Writ::File(file)) => Some(file),
            _ => None,
        })
        .flatten()
}

/// Whether the running task holds a Console Writ at `handle`.
pub fn console_allows(handle: u64) -> bool {
    SCHEDULER
        .with(|s| matches!(s.cap(s.current, handle), Some(Writ::Console)))
        .unwrap_or(false)
}

/// Whether the running task holds a Card Writ at `handle`.
pub fn card_allows(handle: u64) -> bool {
    SCHEDULER
        .with(|s| matches!(s.cap(s.current, handle), Some(Writ::Card)))
        .unwrap_or(false)
}

/// End the running user task, which faulted, and run the next task. The
/// caller has already logged the fault.
pub fn kill_current(interrupted: Context) -> Context {
    finish(Outcome::Faulted);
    reschedule(interrupted, false)
}

/// A user task called sleep: wait at least `ticks` ticks, then run the
/// next task. The task resumes where it left off.
pub fn sleep_current(ticks: u64, interrupted: Context) -> Context {
    let next = SCHEDULER.with(|s| {
        s.begin_wait(State::Sleeping, ticks, Wait::NONE, interrupted);
        s.end_overdue_waits();
        s.run_next()
    });
    match next {
        Some(next) => next,
        None => crate::fail_closed(),
    }
}

/// A user task called exit: end it with `code`, then run the next task.
pub fn exit_current(code: u64, interrupted: Context) -> Context {
    finish(Outcome::Exited(code));
    reschedule(interrupted, false)
}

/// Mark the running task ended with `outcome`, unless it is the idle task.
fn finish(outcome: Outcome) {
    SCHEDULER.with(|s| {
        let current = s.current;
        if current != IDLE
            && let Some(task) = s.task(current)
        {
            task.state = State::Exited;
            task.outcome = Some(outcome);
            s.leave_unanswered(current);
        }
    });
}

fn reschedule(interrupted: Context, tick: bool) -> Context {
    match SCHEDULER.with(|s| s.reschedule(interrupted, tick)) {
        Some(next) => next,
        // Only a trap inside the scheduler itself can get here.
        None => crate::fail_closed(),
    }
}

/// Become the idle task: boot is over, and from here on the boot thread
/// only waits for interrupts while the scheduler runs everything else.
pub fn become_idle() -> ! {
    loop {
        cpu::wait_for_interrupt();
    }
}

/// Timer ticks since the timer started.
pub fn now() -> u64 {
    SCHEDULER.with(|s| s.now).unwrap_or(0)
}

/// How a task ended, or None if it hasn't.
pub fn outcome(slot: usize) -> Option<Outcome> {
    SCHEDULER
        .with(|s| s.task(slot).and_then(|t| t.outcome))
        .flatten()
}

/// Whether the task in `slot` is alive: started, and not ended.
pub fn is_alive(slot: usize) -> bool {
    status::kind(status(slot)) == status::ALIVE
}

/// The running task's slot and name, unless it is the idle task (which is
/// the boot thread until boot is done). None also when called from inside
/// the scheduler, as a trap there would be.
pub fn running_task() -> Option<(usize, &'static str)> {
    SCHEDULER
        .with(|s| {
            let current = s.current;
            let name = s.task(current)?.name;
            (current != IDLE).then_some((current, name))
        })
        .flatten()
}
