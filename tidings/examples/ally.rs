//! An ally for the tests: a Gabriel that runs on Linux, and offers whatever
//! package he is given, good or bad.
//!
//! Usage: ally MINE THEIRS PACKAGE [leaves]
//!
//! His network is like QEMU's `-netdev socket,udp=…`: each datagram between
//! the ports MINE and THEIRS of this machine holds an Ethernet frame. He
//! castles with the first who does the same, prints the code, and says yes
//! to it. Then he answers his ally until he is stopped. With `leaves` he is
//! gone once somebody asks for the second half of the package.

use abi::badge;
use std::cell::RefCell;
use std::error::Error;
use std::fmt::Arguments;
use std::fs::File;
use std::io::Read;
use std::net::UdpSocket;
use std::time::{Duration, Instant};
use tidings::wire::MAX_FRAME;
use tidings::{Client, Host, Messenger, Progress};
use vault::Name;
use vault::client::Ask;
use vault::testing::{Asking, Disk};

/// What he has instead of a machine.
struct Linux {
    socket: UdpSocket,
    random: File,
    began: Instant,
    package: Vec<u8>,
    leaves: bool,
}

impl Host for Linux {
    fn send(&mut self, frame: &[u8]) {
        // It may get lost, like any other.
        let _ = self.socket.send(frame);
    }

    fn receive(&mut self, room: &mut [u8; MAX_FRAME]) -> Option<usize> {
        self.socket.recv(room).ok()
    }

    fn now(&self) -> u64 {
        self.began.elapsed().as_secs() * abi::TICKS_PER_SECOND
            + u64::from(self.began.elapsed().subsec_millis()) * abi::TICKS_PER_SECOND / 1000
    }

    fn wait(&mut self) {
        std::thread::sleep(Duration::from_millis(5));
    }

    fn random(&mut self) -> [u8; 32] {
        let mut bytes = [0; 32];
        if let Err(why) = self.random.read_exact(&mut bytes) {
            eprintln!("no random bytes: {why}");
            std::process::exit(1);
        }
        bytes
    }

    fn built_in(&self, offset: u64, room: &mut [u8]) -> usize {
        let offset = offset as usize;
        if self.leaves && offset > self.package.len() / 2 {
            std::process::exit(0);
        }
        let rest = self.package.get(offset..).unwrap_or_default();
        let length = rest.len().min(room.len());
        room[..length].copy_from_slice(&rest[..length]);
        length
    }

    fn log(&self, line: Arguments) {
        eprintln!("{line}");
    }

    /// Nobody here ever locks his Vault.
    fn forget(&mut self) {}
}

/// He is asked as the shell would ask him.
struct Here<'a>(&'a RefCell<Messenger<Asking, Linux>>);

impl Ask for Here<'_> {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut messenger = self.0.borrow_mut();
        Some(messenger.serve(badge::SHELL, question, room))
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mine, theirs, package, leaves) = match &args[..] {
        [mine, theirs, package] => (mine, theirs, package, false),
        [mine, theirs, package, leaves] if leaves == "leaves" => (mine, theirs, package, true),
        _ => return Err("usage: ally MINE THEIRS PACKAGE [leaves]".into()),
    };
    let mine: u16 = mine.parse()?;
    let socket = UdpSocket::bind(("127.0.0.1", mine))?;
    socket.connect(("127.0.0.1", theirs.parse()?))?;
    socket.set_nonblocking(true)?;
    let linux = Linux {
        socket,
        random: File::open("/dev/urandom")?,
        began: Instant::now(),
        package: std::fs::read(package)?,
        leaves,
    };
    let files = Asking::on(Some(&Disk::formatted()), badge::GABRIEL);
    let [high, low] = mine.to_be_bytes();
    let card = [0x52, 0x54, 0, 0, high, low];
    let gabriel = RefCell::new(Messenger::new(files, linux, card));

    let ally = Client(Here(&gabriel));
    let name = Name::new(b"rook").map_err(|_| "a good name")?;
    ally.castle(name).map_err(|why| why.to_string())?;
    let mut castling = true;
    loop {
        gabriel.borrow_mut().turn();
        if castling {
            match ally.castling().map_err(|why| why.to_string())? {
                Progress::Agreed(code) => {
                    println!("{code}");
                    ally.accept().map_err(|why| why.to_string())?;
                    castling = false;
                }
                Progress::Idle => return Err("there was nobody to castle with".into()),
                Progress::Seeking | Progress::Found => {}
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
