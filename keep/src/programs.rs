//! The user programs the Keep ships, embedded as ELF images.
//!
//! `keep/build.rs` copies each built program into `OUT_DIR`; these are
//! those bytes. The loader in `crate::user` parses and maps them.

#![forbid(unsafe_code)]

/// Michael, the supervisor: the first task the Keep starts.
pub const MICHAEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/michael.elf"));

/// check: the user-mode test program, run at every boot.
pub const CHECK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/check.elf"));

/// ward: what the self-check swaps its peer for.
pub const WARD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ward.elf"));

/// vault: the storage service that owns the disk.
pub const VAULT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vault.elf"));

/// gabriel: the messenger, who drives the network card.
pub const GABRIEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/gabriel.elf"));

/// porter: the one who sees what is typed, and asks for the password.
pub const PORTER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/porter.elf"));

/// raphael: the healer, who picks the version each updatable program runs.
pub const RAPHAEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/raphael.elf"));

/// shell: the interactive console, as the Round Table sealed it. Gabriel
/// offers it to allies.
pub const SHELL_PACKAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/shell.package"));

/// The image in that package, which the Keep runs.
pub const SHELL: &[u8] = SHELL_PACKAGE.split_at(SHELL_SEAL).1;
const SHELL_SEAL: usize = include!(concat!(env!("OUT_DIR"), "/shell.seal"));
