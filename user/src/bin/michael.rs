//! Michael, the supervisor: he watches the other angels, starts one again
//! when it falls, and tells whoever asks who stands watch.
//!
//! An angel that ends well is done, and he leaves it be. One that faults,
//! panics or gives up is started afresh, with its memory as new, and told
//! how often it has fallen. If it keeps falling he lets it rest longer each
//! time, so that it can't take up the whole machine. One that hasn't started
//! yet is Raphael's to start. And one that had secrets in its memory can ask
//! to start over, to be rid of them: that is no fall.
//!
//! The Keep seeds his capability table at boot:
//!   handle 0   listen: whoever asks gets the angel list
//!   handle 1…  a Restart Writ for each angel on the roster, in order, if
//!              the Keep started it

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use user::abi::{exit, status};
use user::angels::{Angel, MAX_LIST, RECORD, ROSTER, State};
use user::{Error, TICKS_PER_SECOND};

const ASKED: u64 = 0;
const FIRST_ANGEL: u64 = 1;

/// How often he looks at everyone.
const ROUND: u64 = TICKS_PER_SECOND / 4;
/// An angel that stood this long is well again: the next time it falls, it
/// counts as a first time.
const WELL: u64 = 30 * TICKS_PER_SECOND;
/// The longest he lets an angel rest.
const LONGEST_REST: u64 = 30 * TICKS_PER_SECOND;

user::program!(main);

fn main(_: u64) -> ! {
    let _ = user::log("supervisor, standing watch");
    let mut posts: [Post; ROSTER.len()] = core::array::from_fn(Post::new);
    loop {
        for post in &mut posts {
            post.look();
        }
        answer_until(&posts, user::now().saturating_add(ROUND));
    }
}

/// An angel's post, and what he knows of who holds it.
struct Post {
    writ: u64,
    name: &'static str,
    role: &'static str,
    /// What he saw last, or None if the Keep never started it.
    state: Option<State>,
    falls: u64,
    /// When he last started it.
    started: u64,
    /// How long it rests after its next fall, if it falls soon.
    rest: u64,
    /// When its rest is over, while it has fallen.
    rested: u64,
}

impl Post {
    fn new(index: usize) -> Post {
        let (name, role) = ROSTER[index];
        Post {
            writ: FIRST_ANGEL + index as u64,
            name,
            role,
            state: None,
            falls: 0,
            started: 0,
            rest: 0,
            rested: 0,
        }
    }

    /// See how the angel is doing, and start it again if it has fallen and
    /// rested.
    fn look(&mut self) {
        let Ok(seen) = user::watch(self.writ) else {
            return;
        };
        let now = user::now();
        match (status::kind(seen), status::detail(seen)) {
            (status::ALIVE, _) => self.state = Some(State::Standing),
            (status::HELD, _) => self.state = Some(State::Held),
            (status::EXITED, exit::DONE) => {
                if self.state != Some(State::Done) {
                    user::logln!("{} is done, and ended well", self.name);
                }
                self.state = Some(State::Done);
            }
            (status::EXITED, exit::AGAIN) => {
                user::logln!("{} starts over, with its memory as new", self.name);
                // It didn't fall, so it isn't told how often it has.
                if user::restart(self.writ, 0).is_ok() {
                    self.started = now;
                }
            }
            _ => self.raise(now),
        }
    }

    /// Start a fallen angel again, once its rest is over.
    fn raise(&mut self, now: u64) {
        if self.state != Some(State::Fallen) {
            self.state = Some(State::Fallen);
            self.falls = self.falls.saturating_add(1);
            if now.saturating_sub(self.started) >= WELL {
                self.rest = 0;
            }
            self.rested = now.saturating_add(self.rest);
            self.rest = (2 * self.rest).clamp(TICKS_PER_SECOND, LONGEST_REST);
        }
        if now < self.rested {
            return;
        }
        user::logln!(
            "{} has fallen; starting it again (fall {})",
            self.name,
            self.falls
        );
        if user::restart(self.writ, self.falls).is_ok() {
            self.state = Some(State::Standing);
            self.started = now;
        } else {
            user::logln!("the Keep would not start {}", self.name);
            self.rested = now.saturating_add(self.rest);
        }
    }
}

/// Answer whoever asks for the angel list, until `time`.
fn answer_until(posts: &[Post], time: u64) {
    loop {
        let left = time.saturating_sub(user::now());
        if left == 0 {
            return;
        }
        // There is only one thing to ask him, so the question is empty.
        match user::listen(ASKED, &mut [], left) {
            Ok(_) => {
                let mut list = [0; MAX_LIST];
                let mut len = 0;
                for post in posts {
                    if let Some(state) = post.state {
                        let angel = Angel::new(post.name, post.role, state, post.falls);
                        angel.write(&mut list[len..len + RECORD]);
                        len += RECORD;
                    }
                }
                let _ = user::answer(&list[..len]);
            }
            Err(Some(Error::TimedOut)) => return,
            // He can't listen, so he only looks.
            Err(_) => {
                let _ = user::sleep(left);
            }
        }
    }
}
