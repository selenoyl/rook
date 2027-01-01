//! Links the Keep with its linker script, and embeds the user programs.
//!
//! The user programs (an ELF each) must be built before the Keep, which
//! includes them with `include_bytes!`. The Makefile builds them first
//! and points `ROOK_USER_DIR` at them; this script copies each into
//! `OUT_DIR` so the Keep's source can include it by a fixed name.
//!
//! The shell comes in a package, sealed like an update, so that Gabriel can
//! offer it to other machines. This script finds where the image starts.

use std::path::{Path, PathBuf};

/// The user programs the Keep embeds.
const PROGRAMS: [&str; 7] = [
    "michael", "check", "vault", "gabriel", "porter", "raphael", "ward",
];

fn main() {
    let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") else {
        panic!("CARGO_MANIFEST_DIR is not set");
    };
    println!("cargo:rustc-link-arg=-T{manifest}/linker.ld");
    println!("cargo:rerun-if-changed=linker.ld");

    let Ok(out) = std::env::var("OUT_DIR").map(PathBuf::from) else {
        panic!("OUT_DIR is not set");
    };
    let user_dir = user_dir(&manifest);
    println!("cargo:rerun-if-env-changed=ROOK_USER_DIR");
    for name in PROGRAMS {
        write(
            &out.join(format!("{name}.elf")),
            &read(&user_dir.join(name)),
        );
    }

    let image = read(&user_dir.join("shell"));
    let package = read(&user_dir.join("shell.package"));
    let Some(seal) = package.strip_suffix(&image[..]) else {
        panic!("the shell's package holds another shell; run `make`");
    };
    write(&out.join("shell.package"), &package);
    write(&out.join("shell.seal"), seal.len().to_string().as_bytes());
}

fn read(path: &Path) -> Vec<u8> {
    println!("cargo:rerun-if-changed={}", path.display());
    std::fs::read(path).unwrap_or_else(|e| {
        panic!("{path:?}: {e}; build the user programs first (run `make`)");
    })
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap_or_else(|e| panic!("{path:?}: {e}"));
}

/// Where the built user programs are: `ROOK_USER_DIR` if set, else the
/// workspace's default release directory for the bare-metal target.
fn user_dir(manifest: &str) -> PathBuf {
    if let Ok(dir) = std::env::var("ROOK_USER_DIR") {
        return PathBuf::from(dir);
    }
    let Some(workspace) = Path::new(manifest).parent() else {
        panic!("CARGO_MANIFEST_DIR has no parent");
    };
    workspace.join("target/x86_64-unknown-none/release")
}
