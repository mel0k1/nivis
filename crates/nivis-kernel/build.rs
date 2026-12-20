//! Build step: compiles the first user program into an ELF the kernel
//! embeds and later loads into ring 3.
//!
//! The user image must NOT inherit the kernel's link settings - the
//! workspace `.cargo/config.toml` pins the higher-half kernel script for
//! the freestanding target, and a user binary needs the opposite: a flat
//! ET_EXEC at 0x400000 with a Linux-style layout. So this script invokes
//! rustc directly, with its own linker script, and drops the result into
//! `OUT_DIR` for `include_bytes!` to pick up.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("cargo always sets OUT_DIR"));
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let user_dir = manifest
        .parent()
        .expect("nivis-kernel lives under crates/")
        .join("nivis-user");
    let source = user_dir.join("src/main.rs");
    let script = user_dir.join("linker.ld");
    let elf = out_dir.join("nivis-user.elf");

    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", script.display());
    println!("cargo:rerun-if-env-changed=RUSTC");

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let status = Command::new(&rustc)
        .args([
            "--edition=2024",
            "--crate-name=nivis_user",
            "--crate-type=bin",
            "--target=x86_64-unknown-none",
            "-Copt-level=z",
            "-Cpanic=abort",
            "-Clink-arg=-Tlinker.ld",
            "-Clink-arg=--no-pie",
            "-Clink-arg=--gc-sections",
        ])
        .current_dir(&user_dir)
        .arg("-o")
        .arg(&elf)
        .arg(&source)
        .status()
        .expect("rustc must run to build the user program");
    if !status.success() {
        panic!("nivis-user build failed with {status}");
    }
}
