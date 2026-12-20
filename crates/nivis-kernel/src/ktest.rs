//! In-kernel test runner: the ktest scaffold of roadmap phase 1, grown by
//! the phase 2 checks - physical allocators, the heap and paging.
//!
//! Booted through `boot/limine-ktest.conf`, whose kernel_cmdline contains
//! "ktest". The runner executes every registered check, reports green or
//! red over the serial journal and exits QEMU through the `isa-debug-exit`
//! device, so CI gets a deterministic status: 33 green, 35 red.
//!
//! Allocator checks run against the live physical allocator and must
//! leave it as they found it: every check that allocates hands the
//! frames back, so the last check can compare against the boot baseline.
//! Heap checks run through the global allocator and must leave the heap
//! with zero live bytes; paging checks use the scratch page mapped at
//! boot and allocate nothing at all.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::flake::{Placement, Ray};
use nivis_core::frame::{Serial, VirtAddr, halt, phys_slice_mut, qemu_exit, virt_slice_mut};
use nivis_core::mm::{FaultCode, Flags, PagingError, PmmError, WalkStop, addr_of_frame};

use crate::banner::BootInfo;
use crate::{pmem, vmem};

/// One registered check: a name plus a predicate over the boot information.
type Check = (&'static str, fn(&BootInfo) -> bool);

const CHECKS: [Check; 19] = [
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
    ("heap-box-vec", check_heap_box_vec),
    ("heap-storm", check_heap_storm),
    ("heap-no-leak", check_heap_no_leak),
    ("paging-map-translate", check_paging_map_translate),
    ("paging-double-map", check_paging_double_map),
    ("paging-fault-decode", check_paging_fault_decode),
    ("paging-walk-diagnosis", check_paging_walk_diagnosis),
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

fn check_heap_box_vec(_info: &BootInfo) -> bool {
    // Box, Vec and String through the global allocator, contents intact.
    let mut boxed = Box::new([0u8; 64]);
    for (index, byte) in boxed.iter_mut().enumerate() {
        *byte = (index * 7) as u8;
    }
    let box_ok = boxed
        .iter()
        .enumerate()
        .all(|(index, byte)| *byte == (index * 7) as u8);

    const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut vector = Vec::new();
    for index in 0..1000u64 {
        vector.push(index.wrapping_mul(GOLDEN));
    }
    let vec_ok = vector
        .iter()
        .enumerate()
        .all(|(index, value)| *value == (index as u64).wrapping_mul(GOLDEN));

    let mut text = String::new();
    text.push_str("nivis heap");
    let string_ok = text == "nivis heap" && text.len() == 10;

    box_ok && vec_ok && string_ok
}

fn check_heap_storm(_info: &BootInfo) -> bool {
    // A few hundred live blocks of varying size, freed in mixed order:
    // contents must survive, and so must the allocator's bookkeeping.
    const BLOCKS: usize = 512;
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(BLOCKS);
    for index in 0..BLOCKS {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let size = ((seed >> 33) as usize % 512) + 1;
        let mut block = vec![0u8; size];
        for (position, byte) in block.iter_mut().enumerate() {
            *byte = (index ^ position) as u8;
        }
        blocks.push(block);
    }

    // Free every second block first, then verify the survivors.
    let mut survivors = Vec::new();
    for (index, block) in blocks.into_iter().enumerate() {
        if index % 2 == 0 {
            survivors.push(block);
        }
    }
    survivors.iter().enumerate().all(|(key, block)| {
        block
            .iter()
            .enumerate()
            .all(|(position, byte)| *byte == ((key * 2) ^ position) as u8)
    })
}

fn check_heap_no_leak(_info: &BootInfo) -> bool {
    // Everything the earlier checks allocated is back: zero payload bytes,
    // zero live blocks, the whole region in the free list again.
    match (
        vmem::heap_used(),
        vmem::heap_allocated(),
        vmem::heap_free_bytes(),
        vmem::heap_capacity(),
    ) {
        (Some(used), Some(allocated), Some(free), Some(capacity)) => {
            used == 0 && allocated == 0 && free == capacity
        }
        _ => false,
    }
}

fn check_paging_map_translate(info: &BootInfo) -> bool {
    // Write through the HHDM into the scratch frame, read back through
    // the mapping: the same bytes must come out the other side, and the
    // walk must name the scratch frame as the translation.
    let (Some(frame), Some(virt)) = (vmem::scratch_frame(), vmem::scratch_virt()) else {
        return false;
    };

    let via_hhdm = match phys_slice_mut::<u64>(addr_of_frame(frame), 64, info.hhdm_offset) {
        Ok(words) => words,
        Err(_) => return false,
    };
    for (index, word) in via_hhdm.iter_mut().enumerate() {
        *word = 0x5e1f_0000_0000 + index as u64;
    }

    let translate_ok = vmem::with_mapper(|mapper| {
        mapper
            .translate(virt)
            .is_ok_and(|phys| phys == addr_of_frame(frame))
    })
    .unwrap_or(false);

    let via_map = match virt_slice_mut::<u64>(virt, 64) {
        Ok(words) => words,
        Err(_) => return false,
    };
    let bytes_ok = via_map
        .iter()
        .enumerate()
        .all(|(index, word)| *word == 0x5e1f_0000_0000 + index as u64);

    translate_ok && bytes_ok
}

fn check_paging_double_map(_info: &BootInfo) -> bool {
    // Mapping over a live translation is refused, not silently aliased.
    let (Some(frame), Some(virt)) = (vmem::scratch_frame(), vmem::scratch_virt()) else {
        return false;
    };
    vmem::with_mapper(|mapper| {
        mapper.map_frame(virt, frame, Flags::WRITABLE) == Err(PagingError::AlreadyMapped)
    })
    .unwrap_or(false)
}

fn check_paging_fault_decode(_info: &BootInfo) -> bool {
    // The error code the CPU pushes decodes into the documented fields.
    let not_present_read = FaultCode::new(0b0_0000);
    let write_user_violation = FaultCode::new(0b0_0111);
    !not_present_read.protection_violation()
        && write_user_violation.protection_violation()
        && write_user_violation.write_access()
        && write_user_violation.user_mode()
        && !write_user_violation.instruction_fetch()
        && FaultCode::new(1 << 4).instruction_fetch()
        && FaultCode::new(1 << 3).reserved_bit_violation()
        && not_present_read.raw() == 0
}

fn check_paging_walk_diagnosis(_info: &BootInfo) -> bool {
    // The walk reports exactly where it stops: half a gibibyte above the
    // heap the PD is missing, a slot below the heap's own nothing is
    // mapped at all.
    let Some(base) = vmem::heap_base() else {
        return false;
    };
    let slot = (base.as_u64() >> 39) & 0x1ff;
    let slot_below = VirtAddr::new(((slot - 1) << 39) | 0xffff_8000_0000_0000);
    vmem::with_mapper(|mapper| {
        mapper.translate(VirtAddr::new(base.as_u64() + 512 * 1024 * 1024)) == Err(WalkStop::Pd)
    })
    .unwrap_or(false)
        && vmem::with_mapper(|mapper| mapper.translate(slot_below) == Err(WalkStop::Pml4))
            .unwrap_or(false)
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
