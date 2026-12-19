//! In-kernel test runner: the ktest scaffold of roadmap phase 1, grown by
//! the phase 2 allocator checks.
//!
//! Booted through `boot/limine-ktest.conf`, whose kernel_cmdline contains
//! "ktest". The runner executes every registered check, reports green or
//! red over the serial journal and exits QEMU through the `isa-debug-exit`
//! device, so CI gets a deterministic status: 33 green, 35 red.
//!
//! Allocator checks run against the live physical allocator and must
//! leave it as they found it: every check that allocates hands the
//! frames back, so the last check can compare against the boot baseline.

use nivis_core::flake::{Placement, Ray};
use nivis_core::frame::{Serial, halt, qemu_exit};
use nivis_core::mm::PmmError;

use crate::banner::BootInfo;
use crate::pmem;

/// One registered check: a name plus a predicate over the boot information.
type Check = (&'static str, fn(&BootInfo) -> bool);

const CHECKS: [Check; 12] = [
    ("bootloader-info", check_bootloader),
    ("serial-loopback", check_serial_loopback),
    ("memory-map", check_memory_map),
    ("framebuffer-present", check_framebuffer_present),
    ("framebuffer-bounds", check_framebuffer_bounds),
    ("flake-policy", check_flake_policy),
    ("pmm-regions", check_pmm_regions),
    ("pmm-alloc-exact-once", check_pmm_exact_once),
    ("pmm-free-reuse", check_pmm_free_reuse),
    ("pmm-reserved-excluded", check_pmm_reserved_excluded),
    ("pmm-double-free", check_pmm_double_free),
    ("pmm-no-leak", check_pmm_no_leak),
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

fn check_pmm_regions(info: &BootInfo) -> bool {
    let mut ok = true;
    pmem::with_pmm(|_bitmap, regions, reservations| {
        if regions.is_empty() || reservations.is_empty() {
            ok = false;
            return;
        }
        // Sanitize guarantees sorted, aligned, non-overlapping regions;
        // the check verifies the guarantees hold on the real memory map.
        let mut previous_end = None;
        let mut total_frames = 0;
        for region in regions.iter() {
            if region.base().page_offset() != 0 || region.end().page_offset() != 0 {
                ok = false;
            }
            if let Some(end) = previous_end
                && region.base().as_u64() < end
            {
                ok = false;
            }
            previous_end = Some(region.end().as_u64());
            total_frames += region.frame_count();
        }
        if total_frames == 0 {
            ok = false;
        }
        // The banner figure comes from the same memory map: the two
        // counts must agree within a mebibyte of rounding.
        let usable_mib = total_frames * 4096 / (1024 * 1024);
        if usable_mib.abs_diff(info.usable_mib) > 1 {
            ok = false;
        }
    })
    .is_some()
        && ok
}

fn check_pmm_exact_once(_info: &BootInfo) -> bool {
    const FRAMES: usize = 512;
    let mut handed_out = [0u64; FRAMES];
    let count = pmem::with_pmm(|bitmap, regions, _| {
        for slot in handed_out.iter_mut() {
            match bitmap.alloc_frame() {
                Ok(frame) => *slot = frame,
                Err(_) => return 0,
            }
        }
        // Sorting collapses neighbours: a repeat frame shows up as an
        // equal pair, so no frame was handed out twice.
        handed_out.sort_unstable();
        for pair in handed_out.windows(2) {
            if pair[0] == pair[1] {
                return 0;
            }
        }
        for frame in handed_out.iter() {
            if !regions.contains_frame(*frame) {
                return 0;
            }
        }
        FRAMES
    })
    .unwrap_or(0);

    if count != FRAMES {
        return false;
    }
    // Hand everything back: later checks expect a clean allocator.
    pmem::with_pmm(|bitmap, _, _| {
        for frame in handed_out.iter() {
            if bitmap.free_frame(*frame).is_err() {
                return false;
            }
        }
        true
    })
    .unwrap_or(false)
}

fn check_pmm_free_reuse(_info: &BootInfo) -> bool {
    let mut ok = false;
    pmem::with_pmm(|bitmap, _, _| {
        ok = (|| {
            let first = bitmap.alloc_frame().ok()?;
            bitmap.free_frame(first).ok()?;
            // First-fit hands the lowest free frame: the same one again.
            if bitmap.alloc_frame().ok()? != first {
                return None;
            }
            let run = bitmap.alloc_contiguous(16).ok()?;
            for frame in run..run + 16 {
                bitmap.free_frame(frame).ok()?;
            }
            if bitmap.alloc_contiguous(16).ok()? != run {
                return None;
            }
            // Leave nothing behind.
            bitmap.free_frame(first).ok()?;
            for offset in 0..16 {
                bitmap.free_frame(run + offset).ok()?;
            }
            Some(())
        })()
        .is_some();
    });
    ok
}

fn check_pmm_reserved_excluded(_info: &BootInfo) -> bool {
    let mut ok = true;
    pmem::with_pmm(|bitmap, regions, reservations| {
        if reservations.is_empty() {
            ok = false;
            return;
        }
        let mut handed_out = [0u64; 256];
        for slot in handed_out.iter_mut() {
            match bitmap.alloc_frame() {
                Ok(frame) => {
                    *slot = frame;
                    if reservations.contains_frame(frame) {
                        // A reserved frame escaped into circulation.
                        ok = false;
                    }
                    if !regions.contains_frame(frame) {
                        // A hole frame escaped into circulation.
                        ok = false;
                    }
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        for frame in handed_out.iter() {
            let _ = bitmap.free_frame(*frame);
        }
    });
    ok
}

fn check_pmm_double_free(_info: &BootInfo) -> bool {
    pmem::with_pmm(|bitmap, _, _| {
        let frame = match bitmap.alloc_frame() {
            Ok(frame) => frame,
            Err(_) => return false,
        };
        if bitmap.free_frame(frame).is_err() {
            return false;
        }
        let free_count = bitmap.free_count();
        // The second free is rejected and leaves the count untouched.
        if bitmap.free_frame(frame) != Err(PmmError::DoubleFree) {
            return false;
        }
        if bitmap.free_count() != free_count {
            return false;
        }
        // Frames the bitmap never managed are rejected too.
        bitmap.free_frame(u64::MAX) == Err(PmmError::NotManaged)
    })
    .unwrap_or(false)
}

fn check_pmm_no_leak(_info: &BootInfo) -> bool {
    let Some(baseline) = pmem::baseline_free() else {
        return false;
    };
    // Every check before this one handed its frames back, so the count
    // must match the moment right after boot.
    pmem::with_pmm(|bitmap, _, _| bitmap.free_count() == baseline).unwrap_or(false)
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
