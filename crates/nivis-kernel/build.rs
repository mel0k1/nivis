//! Build step: two jobs.
//!
//! 1. Compiles the user programs the kernel embeds - the ring-3
//!    fixture (nivis-user) and the net ray process (nivis-netd) - into
//!    ELFs under `OUT_DIR` for `include_bytes!` to pick up. The user
//!    images must NOT inherit the kernel's link settings - the
//!    workspace `.cargo/config.toml` pins the higher-half kernel
//!    script for the freestanding target, and a user binary needs the
//!    opposite: a flat ET_EXEC at 0x400000 with a Linux-style layout.
//!    So this script invokes rustc directly, with its own linker
//!    script. netd carries its position-agnostic core by path-including
//!    the nivis-core sources it needs (see its main.rs) - one rustc
//!    invocation, no cargo artifact layout to negotiate.
//!
//! 2. Turns `NIVIS_NET` into the cfg the kernel routes on. The flag
//!    is the phase 7 thesis made mechanical: `in` crystallizes the
//!    net ray into the kernel, `off` ships it as the netd process.
//!    The default is `off` - the flake policy table's network row.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let net = env::var("NIVIS_NET").unwrap_or_else(|_| "off".to_string());
    match net.as_str() {
        "in" => {}
        "off" => println!("cargo:rustc-cfg=net_offframe"),
        other => panic!("NIVIS_NET must be `in` or `off`, got `{other}`"),
    }
    println!("cargo:rerun-if-env-changed=NIVIS_NET");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("cargo always sets OUT_DIR"));
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let crates = manifest.parent().expect("nivis-kernel lives under crates/");

    build_user(crates, &out_dir);
    build_netd(crates, &out_dir);
    build_fetch(crates, &out_dir);
}

/// The ring-3 fixture: a static Linux-ABI ELF the ktest loads.
fn build_user(crates: &Path, out_dir: &Path) {
    let user_dir = crates.join("nivis-user");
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

/// The fetch applet: the system face the shell raises on demand, the
/// fastfetch-style panel where the boot banner used to be.
fn build_fetch(crates: &Path, out_dir: &Path) {
    let fetch_dir = crates.join("nivis-fetch");
    let source = fetch_dir.join("src/main.rs");
    let script = fetch_dir.join("linker.ld");
    let elf = out_dir.join("fetch.elf");

    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", script.display());

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let status = Command::new(&rustc)
        .args([
            "--edition=2024",
            "--crate-name=nivis_fetch",
            "--crate-type=bin",
            "--target=x86_64-unknown-none",
            "-Copt-level=z",
            "-Cpanic=abort",
            "-Clink-arg=-Tlinker.ld",
            "-Clink-arg=--no-pie",
            "-Clink-arg=--gc-sections",
        ])
        .current_dir(&fetch_dir)
        .arg("-o")
        .arg(&elf)
        .arg(&source)
        .status()
        .expect("rustc must run to build the fetch applet");
    if !status.success() {
        panic!("nivis-fetch build failed with {status}");
    }
}

/// The net ray process: the same stack the kernel hosts, compiled
/// from the same core sources into a ring-3 image of its own.
fn build_netd(crates: &Path, out_dir: &Path) {
    let netd_dir = crates.join("nivis-netd");
    let source = netd_dir.join("src/main.rs");
    let script = netd_dir.join("linker.ld");
    let elf = out_dir.join("netd.elf");

    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", script.display());

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let status = Command::new(&rustc)
        .args([
            "--edition=2024",
            "--crate-name=nivis_netd",
            "--crate-type=bin",
            "--target=x86_64-unknown-none",
            "-Copt-level=z",
            "-Cpanic=abort",
            "-Clink-arg=-Tlinker.ld",
            "-Clink-arg=--no-pie",
            "-Clink-arg=--gc-sections",
        ])
        .current_dir(&netd_dir)
        .arg("-o")
        .arg(&elf)
        .arg(&source)
        .status()
        .expect("rustc must run to build the net ray process");
    if !status.success() {
        panic!("nivis-netd build failed with {status}");
    }
}
