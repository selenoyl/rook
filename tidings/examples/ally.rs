//! An ally for the tests: a Gabriel that runs on Linux, and offers whatever
//! package he is given, good or bad.
//!
//! Usage: ally MINE THEIRS TABLE PACKAGE [leaves]
//!
//! His network is like QEMU's `-netdev socket,udp=…`: each datagram between
//! the ports MINE and THEIRS of this machine holds an Ethernet frame. He
//! castles with the first who does the same, prints the code, and says yes
//! to it. Then he answers his ally until he is stopped. He goes by the Round
//! Table in the file TABLE. With `leaves` he is gone once somebody asks for
//! the second half of the package.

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
use vault::client::Ask;
use vault::service::Question;
use vault::testing::{Asking, Disk};
use vault::{Area, Name};

/// What he has instead of a machine.
struct Linux {
    socket: UdpSocket,
    random: File,
    began: Instant,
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

    fn log(&self, line: Arguments) {
        eprintln!("{line}");
    }

    /// Nobody here ever locks his Vault.
    fn forget(&mut self) {}
}

/// His way to the Vault, and how much he may read of a file there before he is
/// gone.
struct Until(Asking, u64);

impl Ask for Until {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        if let Some(Question::Read { offset, .. }) = Question::read(question)
            && offset > self.1
        {
            std::process::exit(0);
        }
        self.0.ask(question, room)
    }
}

/// He is asked as the shell would ask him.
struct Here<'a>(&'a RefCell<Messenger<Until, Linux>>);

impl Ask for Here<'_> {
    fn ask(&self, question: &[u8], room: &mut [u8]) -> Option<usize> {
        let mut messenger = self.0.borrow_mut();
        Some(messenger.serve(badge::SHELL, question, room))
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (args, leaves) = match &args[..] {
        [args @ .., last] if last == "leaves" => (args, true),
        args => (args, false),
    };
    let [mine, theirs, table, package] = args else {
        return Err("usage: ally MINE THEIRS TABLE PACKAGE [leaves]".into());
    };
    let mine: u16 = mine.parse()?;
    let socket = UdpSocket::bind(("127.0.0.1", mine))?;
    socket.connect(("127.0.0.1", theirs.parse()?))?;
    socket.set_nonblocking(true)?;
    let linux = Linux {
        socket,
        random: File::open("/dev/urandom")?,
        began: Instant::now(),
    };
    let (table, package) = (std::fs::read(table)?, std::fs::read(package)?);
    let disk = Disk::formatted();
    disk.plant(Area::Table, "table", &table);
    disk.plant(Area::Releases, "shell", &package);
    let until = match leaves {
        true => package.len() as u64 / 2,
        false => u64::MAX,
    };
    let files = Asking::on(Some(&disk), badge::GABRIEL).0;
    let files = vault::client::Client(Until(files, until));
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
