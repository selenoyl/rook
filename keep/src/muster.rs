//! The muster: who takes a post at boot, and what each of them may do.
//!
//! What a boot is for is on the command line: the shell, the self-check with
//! its services, or one of the tests. The Keep gives out every Writ here,
//! before anything runs, and none after.

#![forbid(unsafe_code)]

use crate::arch::tulip;
use crate::bootinfo::BootInfo;
use crate::frames::Frames;
use crate::garrison::{self, Recruit};
use crate::sched::{self, Writ};
use crate::{fail_closed, programs};

/// Where each service listens: the angels, and the other side of the
/// self-check's messages. The shell asks them all, the chancellor asks the
/// porter, Gabriel and the Vault, Raphael asks Gabriel and the Vault, and
/// Gabriel and the porter ask the Vault. So nobody ever waits for someone who
/// waits for them.
const MICHAEL_EP: usize = 0;
const VAULT_EP: usize = 1;
const PEER_EP: usize = 2;
const RAPHAEL_EP: usize = 3;
const GABRIEL_EP: usize = 4;
const PORTER_EP: usize = 5;
const CHANCELLOR_EP: usize = 6;

/// Michael's handles: where he listens, and then a Restart Writ for each
/// angel on his roster (`ROSTER` in user/src/angels.rs).
const MICHAEL_LISTENS: Writ = Writ::Listen {
    endpoint: MICHAEL_EP,
};
const VAULT_POST: usize = 1;
const RAPHAEL_POST: usize = 2;
const GABRIEL_POST: usize = 3;
const PORTER_POST: usize = 4;
const CHANCELLOR_POST: usize = 5;
const SHELL_POST: usize = 6;
const CHECK_POST: usize = 7;

/// The primary ATA bus, for the Vault.
const DISK_PORTS: Writ = Writ::Io {
    base: 0x1F0,
    count: 8,
};
/// The NE2000 network card, for Gabriel, if there is no other.
const NETWORK_PORTS: Writ = Writ::Io {
    base: 0x300,
    count: 0x20,
};
/// The PS/2 keyboard controller (0x60 data, 0x64 status), for the porter.
const KEYBOARD_PORTS: Writ = Writ::Io {
    base: 0x60,
    count: 5,
};
/// What the Vault fills to make a key from a password (`MEMORY` in
/// user/src/bin/vault.rs).
const VAULT_MEMORY: u64 = 64 * 1024 * 1024;

/// To ask the Vault as the porter does, who may open and lock it. The
/// self-check gets this too, for the disk that the tests made.
const AS_PORTER: Writ = Writ::Ask {
    endpoint: VAULT_EP,
    badge: abi::badge::PORTER,
};

/// What the Keep waits for, once everyone is at their post.
pub enum Watch {
    /// Nothing: it only keeps the peace.
    Peace,
    /// The shell has the screen.
    Shell,
    /// The self-check.
    Checks(usize),
    /// A task that crashes, which must not trouble Michael.
    Crash { check: usize, michael: usize },
    /// An angel that falls once, and ends well after Michael raises it.
    Healing(usize),
}

/// Give everyone this boot needs a post.
pub fn muster(boot: &BootInfo, frames: &mut Frames) -> Watch {
    let mut hall = Hall { frames };

    // Michael comes first.
    let michael = hall.stand("michael", programs::MICHAEL, 0, &[MICHAEL_LISTENS]);
    let watch_over = |post, slot| sched::grant(michael, post, Writ::Restart { slot });

    match boot.value("test") {
        Some("supervise") => {
            let angel = hall.stand("check", programs::CHECK, abi::check::FALL_ONCE, &[]);
            watch_over(CHECK_POST, angel);
            return Watch::Healing(angel);
        }
        Some("crash") => {
            let check = hall.stand("check", programs::CHECK, abi::check::CRASH, &[]);
            return Watch::Crash { check, michael };
        }
        Some("card") => {
            let card = hall.network_card();
            let check = hall.stand("check", programs::CHECK, abi::check::CARD, &[card]);
            return Watch::Checks(check);
        }
        Some("taskstack") => {
            // A kernel task that overflows its stack: a ring-0 fault, so the
            // Keep stops rather than ending just the task.
            kprintln!("[keep] test: overflowing a kernel task's stack");
            if sched::spawn("overflow", crate::overflow, 0).is_none() {
                fail_closed();
            }
            return Watch::Peace;
        }
        _ => {}
    }

    // What a person meets: the porter, who sees what they type and asks for
    // the password, and the shell, with the Vault for its files, Gabriel for
    // the network, the chancellor for the Round Table, and Raphael to pick the
    // version it runs. Michael is there if one falls.
    if boot.has_word("shell") {
        let ask = |endpoint| Writ::Ask {
            endpoint,
            badge: abi::badge::SHELL,
        };
        let writs = [
            ask(PORTER_EP),
            Writ::Console,
            ask(MICHAEL_EP),
            ask(VAULT_EP),
            ask(RAPHAEL_EP),
            ask(GABRIEL_EP),
            ask(CHANCELLOR_EP),
        ];
        let shell = hall.hold("shell", programs::SHELL, 0, &writs);
        watch_over(SHELL_POST, shell);
        watch_over(VAULT_POST, hall.vault());
        watch_over(GABRIEL_POST, hall.gabriel());
        let writs = [
            KEYBOARD_PORTS,
            Writ::Console,
            Writ::Listen {
                endpoint: PORTER_EP,
            },
            AS_PORTER,
        ];
        let porter = hall.stand("porter", programs::PORTER, 0, &writs);
        watch_over(PORTER_POST, porter);
        let ask = |endpoint| Writ::Ask {
            endpoint,
            badge: abi::badge::CHANCELLOR,
        };
        let writs = [
            ask(VAULT_EP),
            Writ::Listen {
                endpoint: CHANCELLOR_EP,
            },
            ask(PORTER_EP),
            ask(GABRIEL_EP),
            Writ::File(programs::SHELL),
        ];
        let chancellor = hall.stand("chancellor", programs::CHANCELLOR, 0, &writs);
        watch_over(CHANCELLOR_POST, chancellor);
        let ask = |endpoint| Writ::Ask {
            endpoint,
            badge: abi::badge::RAPHAEL,
        };
        let writs = [
            ask(VAULT_EP),
            Writ::Console,
            Writ::Update { slot: shell },
            Writ::Listen {
                endpoint: RAPHAEL_EP,
            },
            ask(GABRIEL_EP),
        ];
        let raphael = hall.stand("raphael", programs::RAPHAEL, 0, &writs);
        watch_over(RAPHAEL_POST, raphael);
        return Watch::Shell;
    }

    // The self-check, and the services it checks. On a plain PC or virtual
    // machine (`console`) it assumes neither a disk nor a network card.
    if boot.has_word("console") {
        return Watch::Checks(hall.check(abi::check::CONSOLE));
    }
    let check = hall.check(abi::check::CALLS);
    watch_over(VAULT_POST, hall.vault());
    watch_over(GABRIEL_POST, hall.gabriel());
    Watch::Checks(check)
}

/// Where they gather: whoever takes a post gets the frames they run in here.
struct Hall<'a> {
    frames: &'a mut Frames,
}

impl Hall<'_> {
    /// Give `recruit` a post, or stop if that can't be done. Returns their
    /// slot.
    fn enlist(&mut self, recruit: Recruit) -> usize {
        match garrison::enlist(&recruit, self.frames) {
            Some(slot) => slot,
            None => {
                let name = recruit.name;
                kprintln!("[keep] user: no slot or no memory for {name}; stopping");
                fail_closed();
            }
        }
    }

    /// Give a program a post, and start it.
    fn stand(
        &mut self,
        name: &'static str,
        image: &'static [u8],
        role: u64,
        writs: &[Writ],
    ) -> usize {
        self.start(Recruit {
            name,
            image,
            role,
            writs,
            ..Recruit::default()
        })
    }

    fn start(&mut self, recruit: Recruit) -> usize {
        let name = recruit.name;
        let slot = self.enlist(recruit);
        if !garrison::start(slot, 0) {
            kprintln!("[keep] user: can't start {name}; stopping");
            fail_closed();
        }
        kprintln!("[keep] user: task {slot} ({name}) ready in ring 3");
        slot
    }

    /// Give a program a post with two sides, for whoever gets an Update Writ
    /// for it to start.
    fn hold(
        &mut self,
        name: &'static str,
        image: &'static [u8],
        role: u64,
        writs: &[Writ],
    ) -> usize {
        let slot = self.enlist(Recruit {
            name,
            image,
            role,
            writs,
            updatable: true,
            ..Recruit::default()
        });
        kprintln!("[keep] user: task {slot} ({name}) held until its version is picked");
        slot
    }

    /// The self-check, and two more copies of it: the peer, which it trades
    /// messages with and then updates, and one that the peer leaves waiting.
    fn check(&mut self, role: u64) -> usize {
        let image = programs::CHECK;
        let listen = Writ::Listen { endpoint: PEER_EP };
        let peer = self.hold("peer", image, abi::check::PEER, &[listen]);
        let ask = |endpoint| Writ::Ask {
            endpoint,
            badge: abi::badge::CHECK,
        };
        let left = self.hold("left", image, abi::check::LEFT_WAITING, &[ask(PEER_EP)]);
        let writs = [
            ask(MICHAEL_EP),
            ask(VAULT_EP),
            ask(PEER_EP),
            Writ::Update { slot: peer },
            Writ::Restart { slot: left },
            Writ::File(programs::WARD),
            ask(GABRIEL_EP),
            AS_PORTER,
        ];
        self.stand("check", image, role, &writs)
    }

    fn vault(&mut self) -> usize {
        let listen = Writ::Listen { endpoint: VAULT_EP };
        self.start(Recruit {
            name: "vault",
            image: programs::VAULT,
            writs: &[DISK_PORTS, listen],
            memory: VAULT_MEMORY,
            ..Recruit::default()
        })
    }

    fn gabriel(&mut self) -> usize {
        let writs = [
            self.network_card(),
            Writ::Listen {
                endpoint: GABRIEL_EP,
            },
            Writ::Ask {
                endpoint: VAULT_EP,
                badge: abi::badge::GABRIEL,
            },
        ];
        self.stand("gabriel", programs::GABRIEL, 0, &writs)
    }

    /// The Writ for the network card. One that moves frames to and from
    /// memory by itself gets memory for that here.
    fn network_card(&mut self) -> Writ {
        let memory = tulip::is_here().then(|| self.frames.set_aside(tulip::PAGES));
        if memory.flatten().is_some_and(tulip::take) {
            Writ::Card
        } else {
            NETWORK_PORTS
        }
    }
}
