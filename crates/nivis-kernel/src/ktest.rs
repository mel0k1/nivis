//! In-kernel test runner: the ktest scaffold of roadmap phase 1.
//!
//! Booted through `boot/limine-ktest.conf`, whose kernel_cmdline contains
//! "ktest". The runner executes every registered check, reports green or
//! red over the serial journal and exits QEMU through the `isa-debug-exit`
//! device, so CI gets a deterministic status: 33 green, 35 red.

use nivis_core::flake::{Placement, Ray};
use nivis_core::frame::{Serial, halt, qemu_exit};

use crate::banner::BootInfo;

/// One registered check: a name plus a predicate over the boot information.
type Check = (&'static str, fn(&BootInfo) -> bool);

const CHECKS: [Check; 6] = [
    ("bootloader-info", check_bootloader),
    ("serial-loopback", check_serial_loopback),
    ("memory-map", check_memory_map),
    ("framebuffer-present", check_framebuffer_present),
    ("framebuffer-bounds", check_framebuffer_bounds),
    ("flake-policy", check_flake_policy),
];

fn check_bootloader(info: &BootInfo) -> bool {
    !info.bootloader_name.is_empty() && !info.bootloader_version.is_empty()
}

fn check_serial_loopback(_info: &BootInfo) -> bool {
    Serial::com1().loopback_test()
}

fn check_memory_map(info: &BootInfo) -> bool {
    info.usable_mib > 0
}

fn check_framebuffer_present(info: &BootInfo) -> bool {
    info.screen.is_some()
}

fn check_framebuffer_bounds(info: &BootInfo) -> bool {
    match &info.screen {
        Some(screen) => {
            screen.width() > 0 && screen.height() > 0 && screen.pitch() >= screen.width() * 4
        }
        None => false,
    }
}

fn check_flake_policy(_info: &BootInfo) -> bool {
    Ray::Network.default_placement() == Placement::OffFrame
        && Ray::Memory.default_placement() == Placement::InFrame
        && Ray::LinuxAbi.default_placement() == Placement::InFrame
}

/// Runs every check and ends the machine with a deterministic status.
pub fn run(info: &BootInfo) -> ! {
    let mut passed = 0;
    for (name, check) in CHECKS {
        if check(info) {
            passed += 1;
            klog!("[ktest] PASS: {}", name);
        } else {
            klog!("[ktest] FAIL: {}", name);
        }
    }
    klog!("ktest: {}/{} PASS", passed, CHECKS.len());

    let code = if passed == CHECKS.len() { 0x10 } else { 0x11 };
    qemu_exit(code);
    // The isa-debug-exit device is missing, so QEMU kept running: stop here.
    halt()
}
