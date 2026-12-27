//! In-kernel test runner: the ktest scaffold of roadmap phase 1, grown
//! by the phase 2 checks - physical allocators, the heap and paging -
//! by the phase 3 checks: kernel threads and the preemptive tick - and
//! by phase 4, part 1: a real Linux-ABI ELF loaded into ring 3 - and
//! by phase 5, part 2: the ext2 disk behind the VFS mount table - and
//! by phase 5, part 3: the dynamic pair, a PIE busybox and the musl
//! ld.so it names, run straight off the disk - and by phase 5, part 4:
//! procfs read through the real shell and signals delivered by default
//! action, `kill` included - and by phase 6: the virtio pair, a DHCP
//! lease, a ping and the busybox wget the network criterion asks for,
//! then phase 7 adds the IPC ray's channels with rights and the net
//! ray serving the same checks from ring 3 in the off-frame position,
//! and phase 8 adds namespaces, chroot jails and the memory wall, the
//! busybox container the isolation criterion asks for - and phase 10,
//! part 1, the fetch panel: the sysinfo ABI call, the boot facts file
//! under /proc, and the applet that replaced the boot banner.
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
//! boot and allocate nothing at all. Scheduler checks spawn real kernel
//! threads and join them; the tick keeps preempting everyone throughout,
//! and the user check's process is preempted in ring 3 the same way.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use nivis_core::flake::{Placement, Ray};
use nivis_core::frame::{
    Serial, VirtAddr, ata_read_sectors, halt, phys_slice_mut, qemu_exit, virt_slice_mut,
    virtio_blk_read, virtio_blk_sectors,
};
use nivis_core::mm::{FaultCode, Flags, PagingError, PmmError, WalkStop, addr_of_frame};

use crate::banner::BootInfo;
use crate::vfs::{self, FileType};
use crate::{epoll, ext2, ipc, klog, net, ns, pmem, proc, ramfs, sched, user, vdso, vmem};

/// The first user program, built by the kernel crate's build step and
/// embedded here: a static Linux-ABI ELF the loader maps into ring 3.
static USER_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nivis-user.elf"));

/// One registered check: a name plus a predicate over the boot information.
type Check = (&'static str, fn(&BootInfo) -> bool);

const CHECKS: [Check; 93] = [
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
    ("sched-spawn-join", check_sched_spawn_join),
    ("sched-preempt-counters", check_sched_preempt_counters),
    ("sched-pingpong", check_sched_pingpong),
    ("sched-sleep-wake", check_sched_sleep_wake),
    ("sched-stack-integrity", check_sched_stack_integrity),
    ("user-elf-run", check_user_elf_run),
    ("exec-nonelf", check_exec_nonelf),
    ("ramfs-populate", check_ramfs_populate),
    ("ramfs-read", check_ramfs_read),
    ("vfs-resolve", check_vfs_resolve),
    ("vfs-readdir-trait", check_vfs_readdir),
    ("vfs-mount-shadow", check_vfs_mount_shadow),
    ("vfs-cross-mount-busybox", check_vfs_cross_mount),
    ("busybox-echo", check_busybox_echo),
    ("busybox-ls", check_busybox_ls),
    ("busybox-file-io", check_busybox_file_io),
    ("ata-identify", check_ata_identify),
    ("ext2-mount", check_ext2_mount),
    ("ext2-readdir", check_ext2_readdir),
    ("ext2-read-file", check_ext2_read_file),
    ("busybox-ext2-root", check_busybox_ext2),
    ("elf-dynamic-parse", check_elf_dynamic_parse),
    ("elf-interp-load", check_elf_interp_load),
    ("ext2-libc-symlink", check_ext2_libc_symlink),
    ("busybox-dyn-greeting", check_busybox_dyn_greeting),
    ("busybox-dyn-exit-code", check_busybox_dyn_exit_code),
    ("busybox-pipe", check_busybox_pipe),
    ("busybox-head-epipe", check_busybox_head_epipe),
    ("readlink-ext2", check_readlink_ext2),
    ("busybox-sleep", check_busybox_sleep),
    ("procfs-ls-root", check_procfs_ls_root),
    ("procfs-self-cmdline", check_procfs_cmdline),
    ("procfs-status-file", check_procfs_status),
    ("signal-kill-term", check_signal_kill_term),
    ("signal-kill-nine", check_signal_kill_nine),
    ("signal-segv-fault", check_signal_segv_fault),
    ("virtio-blk-read", check_virtio_blk_read),
    ("ext2-virtio-mount", check_ext2_virtio_mount),
    ("ext2-virtio-read-file", check_ext2_virtio_read_file),
    ("net-dhcp-lease", check_net_dhcp_lease),
    ("net-arp-resolve", check_net_arp_resolve),
    ("net-icmp-echo", check_net_icmp_echo),
    ("net-busybox-wget", check_net_busybox_wget),
    ("ipc-roundtrip", check_ipc_roundtrip),
    ("ipc-rights", check_ipc_rights),
    ("net-ray-position", check_net_ray_position),
    ("ns-pid-identity", check_ns_pid),
    ("ns-uts-hostname", check_ns_uts),
    ("ns-mount-overlay", check_ns_mount),
    ("chroot-jail", check_chroot_jail),
    ("busybox-container", check_busybox_container),
    ("mem-limit-kill", check_mem_limit),
    ("sysinfo-call", check_sysinfo),
    ("user-pipe", check_user_pipe),
    ("statx-call", check_statx),
    ("epoll-instance", check_epoll_instance),
    ("epoll-trio", check_epoll_trio),
    ("vdso-image", check_vdso_image),
    ("vdso-clock", check_vdso_clock),
    ("rename-fixture", check_rename_calls),
    ("dash-script", check_dash_script),
    ("coreutils-env", check_coreutils_env),
    ("coreutils-cp", check_coreutils_cp),
    ("coreutils-mv", check_coreutils_mv),
    ("coreutils-ls", check_coreutils_ls),
    ("procfs-bootinfo", check_procfs_bootinfo),
    ("nvme-identify", check_nvme_identify),
    ("nvme-read", check_nvme_read),
    ("ext2-nvme-mount", check_ext2_nvme_mount),
    ("ahci-identify", check_ahci_identify),
    ("ahci-read", check_ahci_read),
    ("ext2-ahci-mount", check_ext2_ahci_mount),
    ("fetch-panel", check_fetch_panel),
    ("sched-no-leak", check_sched_no_leak),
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
    // Everything the earlier checks allocated is back: the heap sits
    // exactly at its boot baseline - the one permanent resident, the
    // scheduler task table, was reserved before the baseline was taken.
    heap_at_baseline()
}

/// True when the heap counters match the state captured at boot.
fn heap_at_baseline() -> bool {
    let (Some(used), Some(allocated), Some(free), Some(capacity)) = (
        vmem::heap_used(),
        vmem::heap_allocated(),
        vmem::heap_free_bytes(),
        vmem::heap_capacity(),
    ) else {
        return false;
    };
    let (Some(base_used), Some(base_allocated), Some(base_free), Some(base_capacity)) = (
        heap_baseline_used(),
        heap_baseline_allocated(),
        heap_baseline_free(),
        heap_baseline_capacity(),
    ) else {
        return false;
    };
    used as u64 == base_used
        && allocated as u64 == base_allocated
        && free as u64 == base_free
        && capacity as u64 == base_capacity
}

/// Heap counters right after boot, before any check ran. The scheduler
/// task table is part of that baseline: it is permanent kernel
/// infrastructure, reserved up front so later spawns never reallocate.
static HEAP_BASE_USED: AtomicU64 = AtomicU64::new(u64::MAX);
static HEAP_BASE_ALLOCATED: AtomicU64 = AtomicU64::new(u64::MAX);
static HEAP_BASE_FREE: AtomicU64 = AtomicU64::new(u64::MAX);
static HEAP_BASE_CAPACITY: AtomicU64 = AtomicU64::new(u64::MAX);

fn heap_baseline_used() -> Option<u64> {
    let value = HEAP_BASE_USED.load(Ordering::Relaxed);
    (value != u64::MAX).then_some(value)
}

fn heap_baseline_allocated() -> Option<u64> {
    let value = HEAP_BASE_ALLOCATED.load(Ordering::Relaxed);
    (value != u64::MAX).then_some(value)
}

fn heap_baseline_free() -> Option<u64> {
    let value = HEAP_BASE_FREE.load(Ordering::Relaxed);
    (value != u64::MAX).then_some(value)
}

fn heap_baseline_capacity() -> Option<u64> {
    let value = HEAP_BASE_CAPACITY.load(Ordering::Relaxed);
    (value != u64::MAX).then_some(value)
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

// ---- phase 3: threads and the preemptive scheduler ----

/// Spawned workers report success here, one slot per worker.
static WORKER_OK: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

extern "C" fn verify_worker(slot: u64) {
    // Heap work on a private stack: the pattern must survive every
    // preemption the tick interleaves into it.
    let mut buffer = Vec::with_capacity(128);
    for index in 0..128u64 {
        buffer.push((slot << 32) | index);
    }
    let ok = buffer
        .iter()
        .enumerate()
        .all(|(index, word)| *word == (slot << 32) | index as u64);
    WORKER_OK[slot as usize].store(ok as u64, Ordering::Relaxed);
}

fn check_sched_spawn_join(_info: &BootInfo) -> bool {
    let mut ids = Vec::new();
    for slot in 0..3u64 {
        match sched::spawn("ktest-worker", verify_worker, slot) {
            Ok(id) => ids.push(id),
            Err(_) => return false,
        }
    }
    ids.into_iter().all(|id| sched::join(id).is_ok())
        && WORKER_OK.iter().all(|ok| ok.load(Ordering::Relaxed) == 1)
}

/// Busy counters: two threads that never yield, so only the timer can
/// give them turns.
static BUSY_COUNTS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static BUSY_UNTIL: AtomicU64 = AtomicU64::new(0);

extern "C" fn busy_counter(slot: u64) {
    let deadline = BUSY_UNTIL.load(Ordering::Relaxed);
    while sched::ticks() < deadline {
        BUSY_COUNTS[slot as usize].fetch_add(1, Ordering::Relaxed);
    }
    sched::yield_now();
}

fn check_sched_preempt_counters(_info: &BootInfo) -> bool {
    // Twenty ticks: two hundred milliseconds of forced interleaving.
    BUSY_COUNTS[0].store(0, Ordering::Relaxed);
    BUSY_COUNTS[1].store(0, Ordering::Relaxed);
    BUSY_UNTIL.store(sched::ticks() + 20, Ordering::Relaxed);
    let Ok(first) = sched::spawn("ktest-busy-0", busy_counter, 0) else {
        return false;
    };
    let Ok(second) = sched::spawn("ktest-busy-1", busy_counter, 1) else {
        return false;
    };
    sched::join(first).is_ok()
        && sched::join(second).is_ok()
        && BUSY_COUNTS[0].load(Ordering::Relaxed) > 0
        && BUSY_COUNTS[1].load(Ordering::Relaxed) > 0
}

/// Strict turn-taking: a player acts only when the turn flag names it,
/// then hands the turn on. Full round counts on both sides prove the
/// handshake held through every preemption.
static PING_TURN: AtomicU64 = AtomicU64::new(0);
static PING_ROUNDS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// Fifty rounds, two quanta each: about a second of alternating.
const PING_TARGET: u64 = 50;

extern "C" fn pingpong_player(slot: u64) {
    for round in 0..PING_TARGET {
        while PING_TURN.load(Ordering::Relaxed) != slot {
            core::hint::spin_loop();
        }
        PING_ROUNDS[slot as usize].store(round + 1, Ordering::Relaxed);
        PING_TURN.store(1 - slot, Ordering::Relaxed);
    }
}

fn check_sched_pingpong(_info: &BootInfo) -> bool {
    PING_TURN.store(0, Ordering::Relaxed);
    let Ok(first) = sched::spawn("ktest-ping", pingpong_player, 0) else {
        return false;
    };
    let Ok(second) = sched::spawn("ktest-pong", pingpong_player, 1) else {
        return false;
    };
    sched::join(first).is_ok()
        && sched::join(second).is_ok()
        && PING_ROUNDS
            .iter()
            .all(|rounds| rounds.load(Ordering::Relaxed) == PING_TARGET)
}

/// A sleeper that must wake on the tick deadline, not before.
static SLEPT_ENOUGH: AtomicBool = AtomicBool::new(false);
static SLEEP_T0: AtomicU64 = AtomicU64::new(0);
static SLEEP_T1: AtomicU64 = AtomicU64::new(0);
const SLEEP_SPAN: u64 = 5;

extern "C" fn sleeper(_arg: u64) {
    SLEEP_T0.store(sched::ticks(), Ordering::Relaxed);
    sched::sleep_ticks(SLEEP_SPAN);
    SLEEP_T1.store(sched::ticks(), Ordering::Relaxed);
    SLEPT_ENOUGH.store(true, Ordering::Relaxed);
}

fn check_sched_sleep_wake(_info: &BootInfo) -> bool {
    SLEPT_ENOUGH.store(false, Ordering::Relaxed);
    let Ok(id) = sched::spawn("ktest-sleeper", sleeper, 0) else {
        return false;
    };
    sched::join(id).is_ok()
        && SLEPT_ENOUGH.load(Ordering::Relaxed)
        && SLEEP_T1.load(Ordering::Relaxed) - SLEEP_T0.load(Ordering::Relaxed) >= SLEEP_SPAN
}

/// Stack-resident state across three forced yields: the pattern must
/// come back intact after every switch away and back.
static STACK_OK: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
const STACK_PATTERN_LEN: usize = 512;

extern "C" fn stack_keeper(slot: u64) {
    let mut guard = [0u8; STACK_PATTERN_LEN];
    for (index, byte) in guard.iter_mut().enumerate() {
        *byte = (slot as usize ^ index) as u8;
    }
    for _ in 0..3 {
        sched::yield_now();
    }
    let ok = guard
        .iter()
        .enumerate()
        .all(|(index, byte)| *byte == (slot as usize ^ index) as u8);
    STACK_OK[slot as usize].store(ok as u64, Ordering::Relaxed);
}

fn check_sched_stack_integrity(_info: &BootInfo) -> bool {
    for ok in &STACK_OK {
        ok.store(0, Ordering::Relaxed);
    }
    let mut ids = Vec::new();
    for slot in 0..3u64 {
        match sched::spawn("ktest-stacker", stack_keeper, slot) {
            Ok(id) => ids.push(id),
            Err(_) => return false,
        }
    }
    ids.into_iter().all(|id| sched::join(id).is_ok())
        && STACK_OK.iter().all(|ok| ok.load(Ordering::Relaxed) == 1)
}

/// Loads the embedded user program, raises it in ring 3 and joins it.
///
/// Green means: the ELF parsed and mapped, the task entered user mode,
/// survived the tick preempting it there, answered its exit through the
/// real `syscall` instruction with code 0 - and the kernel reaped its
/// address space afterwards, which the closing no-leak check proves.
fn check_user_elf_run(_info: &BootInfo) -> bool {
    let Ok(image) = user::load_elf("hello", USER_ELF) else {
        klog!("[ktest] user elf refused by the loader");
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(id, image.brk, user::mmap_region_top(), vec!["hello".into()]);
    let Ok(id) = sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "hello",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    ) else {
        klog!("[ktest] user task refused by the scheduler");
        return false;
    };
    matches!(sched::join(id), Ok(0))
}

/// `execve` of bytes that are not an executable must answer ENOEXEC,
/// never fault the kernel. Two shapes live here, the ones the loader
/// once panicked on: a file too short to carry the ELF type word, and
/// an honest-looking header whose `e_phoff` runs past the buffer, even
/// by way of an integer wrap. Both go through the real `run_elf` path,
/// so the refusal rides the same error the shell's exec reports.
fn check_exec_nonelf(_info: &BootInfo) -> bool {
    const TINY: &[u8] = b"#!sh\n";
    let Ok(node) = vfs::resolve_or_create("/tmp/not-an-elf") else {
        return false;
    };
    if node.write_at(0, TINY) != Ok(TINY.len()) {
        return false;
    }
    if run_elf("/tmp/not-an-elf", &["not-an-elf"]).is_ok() {
        return false;
    }
    let mut lying = vec![0u8; 64];
    lying[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    lying[4] = 2;
    lying[5] = 1;
    lying[16..18].copy_from_slice(&2u16.to_le_bytes());
    lying[18..20].copy_from_slice(&62u16.to_le_bytes());
    lying[54..56].copy_from_slice(&56u16.to_le_bytes());
    lying[56..58].copy_from_slice(&4u16.to_le_bytes());
    lying[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    let Ok(node) = vfs::resolve_or_create("/tmp/lying-phoff") else {
        return false;
    };
    if node.write_at(0, &lying) != Ok(lying.len()) {
        return false;
    }
    let refused = run_elf("/tmp/lying-phoff", &["lying-phoff"]).is_err();
    // The probes must not register as leaks: the files go home, the
    // way every allocating check hands its bytes back.
    let tidied = vfs::unlink("/tmp/not-an-elf").is_ok() && vfs::unlink("/tmp/lying-phoff").is_ok();
    refused && tidied
}

// ---- phase 4, part 2: ramfs and the first real programs ----

/// The motd the ISO carries; the read check compares against it.
const MOTD: &str = "nivis ramfs: phase 4 part 2\n";
/// Raises `argv` from the ELF at `path` through the VFS and joins it.
///
/// The registry entry is created before the task joins the rotation -
/// the tick could schedule the child at once, and its first syscall
/// would look up a fd table that must already exist. The ELF bytes
/// come from whichever backend owns `path`: the ramfs for the boot
/// busybox, the ext2 mount for the disk-fed check.
fn run_elf(path: &'static str, argv: &[&str]) -> Result<i32, ()> {
    let bytes = vfs::read_file(path).ok_or(())?;
    let name = path.rsplit('/').next().unwrap_or(path);
    let image = user::load_elf_argv(name, &bytes, argv).map_err(|_| ())?;
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        argv.iter().map(|arg| (*arg).into()).collect(),
    );
    sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name,
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    )
    .map_err(|_| ())?;
    sched::join(id).map_err(|_| ())
}

/// Raises `sh -c <script>` from the ramfs busybox and joins it.
fn run_busybox(script: &str) -> Result<i32, ()> {
    run_elf("/bin/busybox", &["sh", "-c", script])
}

/// The ramfs carries the boot files: busybox is big enough to be the
/// real binary, the motd is the small file the read check uses. Both
/// come off the VFS dispatch now - the mount table sends every path
/// to the ramfs mounted at the root.
fn check_ramfs_populate(_info: &BootInfo) -> bool {
    let busybox = vfs::read_file("/bin/busybox").unwrap_or_default();
    let motd = vfs::read_file("/etc/motd").unwrap_or_default();
    busybox.len() > 1_000_000 && motd == MOTD.as_bytes()
}

/// The direct VFS path the syscalls wrap: dispatch, kind, read.
fn check_ramfs_read(_info: &BootInfo) -> bool {
    let Ok(node) = vfs::resolve("/etc/motd") else {
        return false;
    };
    let mut buf = [0u8; 64];
    let Ok(got) = node.read_at(0, &mut buf) else {
        return false;
    };
    &buf[..got] == MOTD.as_bytes()
}

// ---- phase 5, part 1: the VFS ray and the mount table ----

/// Names packed into a `linux_dirent64` record buffer, in order: the
/// readdir check reads them back through the record chain.
fn dirent_names(buf: &[u8]) -> Vec<&str> {
    let mut names = Vec::new();
    let mut at = 0;
    while at + 19 <= buf.len() {
        let header = &buf[at..at + 19];
        let reclen = u16::from_le_bytes(header[16..18].try_into().expect("record header")) as usize;
        if reclen < 20 || at + reclen > buf.len() {
            break;
        }
        let body = &buf[at + 19..at + reclen];
        let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
        names.push(core::str::from_utf8(&body[..end]).unwrap_or(""));
        at += reclen;
    }
    names
}

/// VFS dispatch over the root mount: kinds, sizes, inode identity and
/// the symlink hop all come back through the trait handles, with no
/// ramfs ids or globals in sight. `/bin/sh` resolves to the very node
/// its target names.
fn check_vfs_resolve(_info: &BootInfo) -> bool {
    let Ok(busybox) = vfs::resolve_follow("", "/bin/busybox") else {
        return false;
    };
    let Ok(etc) = vfs::resolve("/etc") else {
        return false;
    };
    let Ok(shell) = vfs::resolve_follow("", "/bin/sh") else {
        return false;
    };
    busybox.kind() == FileType::File
        && busybox.size() > 1_000_000
        && etc.kind() == FileType::Dir
        && shell.kind() == FileType::File
        && shell.ino() == busybox.ino()
}

/// Directory walking over the trait: one readdir scoop on `/bin`
/// carries the busybox record and the `sh` link record, layout intact.
fn check_vfs_readdir(_info: &BootInfo) -> bool {
    let Ok(dir) = vfs::resolve("/bin") else {
        return false;
    };
    if dir.kind() != FileType::Dir {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok((written, _cursor)) = dir.readdir(0, &mut buf) else {
        return false;
    };
    let names = dirent_names(&buf[..written]);
    names.contains(&"busybox") && names.contains(&"sh")
}

/// The mount table: a second ramfs mounts at `/mnt`, a marker written
/// into the mount shows through VFS paths while the root's own `/mnt`
/// stays blind to it, and the unmount hands the covered tree back.
fn check_vfs_mount_shadow(_info: &BootInfo) -> bool {
    if vfs::mount("/mnt", ramfs::RamFs::new()).is_err() {
        return false;
    }
    let marker = b"vfs-mount-shadow";
    let mut ok = match vfs::resolve_or_create("/mnt/marker.txt") {
        Ok(node) => {
            node.write_at(0, marker).is_ok_and(|n| n == marker.len())
                && vfs::read_file("/mnt/marker.txt") == Some(marker.to_vec())
                // The mount shadows the root: the marker is invisible
                // from the root fs's own /mnt directory.
                && vfs::mounted("").is_some_and(|root| root.lookup("mnt/marker.txt").is_err())
                && vfs::unlink("/mnt/marker.txt").is_ok()
        }
        Err(_) => false,
    };
    if vfs::unmount("/mnt").is_err() {
        return false;
    }
    // After the unmount the root's own, marker-less /mnt shows again.
    ok &= vfs::resolve("/mnt/marker.txt").is_err();
    ok
}

/// busybox rides the mount: `echo > /mnt/probe.txt` creates the file
/// through the mounted backend (O_CREAT open, write), `cat` reads it
/// back across the mount boundary, `ls` walks its directory through
/// getdents64. Cleanup hands the heap back for the no-leak check.
fn check_vfs_cross_mount(_info: &BootInfo) -> bool {
    if vfs::mount("/mnt", ramfs::RamFs::new()).is_err() {
        return false;
    }
    let script = "echo nivis-vfs-marker > /mnt/probe.txt; cat /mnt/probe.txt";
    let io = matches!(run_busybox(script), Ok(0)) && klog::console_contains("nivis-vfs-marker");
    let listing = matches!(run_busybox("ls /mnt"), Ok(0)) && klog::console_contains("probe.txt");
    // Unmount unconditionally - a leftover mount would skew the heap
    // baseline the closing no-leak check compares against.
    let cleaned = vfs::unlink("/mnt/probe.txt").is_ok();
    let unmounted = vfs::unmount("/mnt").is_ok();
    io && listing && cleaned && unmounted
}

/// `echo` end to end: musl startup, the `sh -c` parse, NOFORK echo, the
/// write/writev path and a clean exit - the marker proves the bytes.
fn check_busybox_echo(_info: &BootInfo) -> bool {
    matches!(run_busybox("echo nivis-echo-marker"), Ok(0))
        && klog::console_contains("nivis-echo-marker")
}

/// `ls` reads the directory through getdents64 - and busybox runs it as
/// a NOEXEC applet, so this check rides the fork/wait4 pair as well.
fn check_busybox_ls(_info: &BootInfo) -> bool {
    matches!(run_busybox("ls /bin"), Ok(0)) && klog::console_contains("busybox")
}

/// A shell pipeline over the file syscalls: `echo > file` opens with
/// O_CREAT|O_TRUNC and dup2's the fd, `cat` opens for reading and pulls
/// `read` to EOF. The probe file goes away afterwards so the heap
/// baseline check still sees the boot state.
fn check_busybox_file_io(_info: &BootInfo) -> bool {
    let script = "echo nivis-fileio-marker > /tmp/probe.txt; cat /tmp/probe.txt";
    let ok = matches!(run_busybox(script), Ok(0)) && klog::console_contains("nivis-fileio-marker");
    vfs::unlink("/tmp/probe.txt").is_ok() && ok
}

// ---- phase 5, part 2: the ext2 disk behind the mount table ----

/// The motd `mkext2.sh` writes into the ext2 image; the read check
/// compares against it, the busybox cat check prints it.
const EXT2_MOTD: &str = "nivis ext2: phase 5 part 2\n";

/// The primary IDE drive answered the identify sequence at boot and
/// reports a sane sector count for the fixture image.
fn check_ata_identify(_info: &BootInfo) -> bool {
    nivis_core::frame::ata_drive().is_some_and(|drive| drive.sectors > 0)
}

/// The ext2 superblock parses, the mount lands at `/mnt`, and the
/// backend refuses to pretend it is writable.
fn check_ext2_mount(_info: &BootInfo) -> bool {
    let fs = match ext2::Ext2Fs::mount() {
        Ok(fs) => fs,
        Err(err) => {
            klog!("[ktest] ext2 superblock refused: {err:?}");
            return false;
        }
    };
    if fs.block_size() < 512 || fs.total_blocks() == 0 || fs.total_inodes() == 0 {
        klog!("[ktest] ext2 geometry looks wrong");
        return false;
    }
    let mounted = vfs::mount("/mnt", fs).is_ok();
    let etc = vfs::resolve("/mnt/etc").map(|node| node.kind());
    let absent_err = vfs::resolve("/mnt/absent-from-image").is_err();
    let ro_err = vfs::resolve_or_create("/mnt/probe-readonly").is_err();
    mounted && etc.is_ok_and(|kind| kind == FileType::Dir) && absent_err && ro_err
}

/// Directory walking over the ext2 backend: the root lists its real
/// children, `.` and `..` riding along the way a Linux readdir does.
fn check_ext2_readdir(_info: &BootInfo) -> bool {
    let Ok(dir) = vfs::resolve("/mnt") else {
        return false;
    };
    if dir.kind() != FileType::Dir {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok((written, cursor)) = dir.readdir(0, &mut buf) else {
        return false;
    };
    let names = dirent_names(&buf[..written]);
    names.contains(&".")
        && names.contains(&"..")
        && names.contains(&"bin")
        && names.contains(&"lost+found")
        && cursor == names.len() as u64
}

/// File reads over the ext2 block tree: the motd byte-exact through
/// the VFS, and the megabyte-scale busybox binary identical to its
/// ramfs twin - every direct, singly- and doubly-indirect block lands
/// where the tree says it should.
fn check_ext2_read_file(_info: &BootInfo) -> bool {
    let Ok(node) = vfs::resolve("/mnt/etc/motd") else {
        return false;
    };
    node.kind() == FileType::File
        && node.size() == EXT2_MOTD.len() as u64
        && vfs::read_file("/mnt/etc/motd").as_deref() == Some(EXT2_MOTD.as_bytes())
        && vfs::read_file("/mnt/bin/busybox") == vfs::read_file("/bin/busybox")
}

/// busybox lives on the mounted ext2: `cat` reads a file across the
/// mount boundary, `ls` walks the ext2 root through getdents64, and
/// the binary itself is exec'd *from the disk* - the ELF loader feeds
/// on ext2 bytes. Unmount afterwards: the closing no-leak check wants
/// the boot state back.
fn check_busybox_ext2(_info: &BootInfo) -> bool {
    let cat =
        matches!(run_busybox("cat /mnt/etc/motd"), Ok(0)) && klog::console_contains("nivis ext2");
    let listing = matches!(run_busybox("ls /mnt"), Ok(0)) && klog::console_contains("lost+found");
    let exec = matches!(
        run_elf(
            "/mnt/bin/busybox",
            &["busybox", "echo", "nivis-ext2-marker"]
        ),
        Ok(0)
    ) && klog::console_contains("nivis-ext2-marker");
    let unmounted = vfs::unmount("/mnt").is_ok();
    cat && listing && exec && unmounted
}

// ---- phase 11, part 1: pipes, sleeps, symlink targets ----

/// `pipe2` and the shell: the marker rides a real pipeline - echo
/// writes one end, cat reads the other, both through descriptors the
/// shell wired itself.
fn check_busybox_pipe(_info: &BootInfo) -> bool {
    matches!(run_busybox("echo nivis-pipe-marker | cat"), Ok(0))
        && klog::console_contains("nivis-pipe-marker")
}

/// The broken-pipe edge through a real producer: `yes` floods the pipe
/// until `head` leaves the pipeline, and the SIGPIPE default action
/// must stop the flood - not an EPIPE retry storm, not a hang.
fn check_busybox_head_epipe(_info: &BootInfo) -> bool {
    matches!(run_busybox("yes nivis-epipe-marker | head -2"), Ok(0))
        && klog::console_contains("nivis-epipe-marker")
}

/// `readlink` from ring 3 over the ext2 fixture's libc symlink: the
/// target must come back byte-exact, a regular file must refuse with
/// EINVAL. The busybox build carries no readlink applet, so the
/// fixture is the raw-syscall user binary - the shape that proves the
/// kernel, not a library.
fn check_readlink_ext2(_info: &BootInfo) -> bool {
    let Ok(fs) = ext2::Ext2Fs::mount() else {
        klog!("[ktest] readlink ext2 mount refused");
        return false;
    };
    if vfs::mount("/mnt-readlink", fs).is_err() {
        return false;
    }
    let Ok(image) = user::load_elf_argv("nivis-user", USER_ELF, &["nivis-user", "readlink"]) else {
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        vec!["nivis-user".into(), "readlink".into()],
    );
    let Ok(id) = sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "nivis-user",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    ) else {
        return false;
    };
    let joined = matches!(sched::join(id), Ok(0)) && klog::console_contains("readlink-ok");
    vfs::unmount("/mnt-readlink").is_ok() && joined
}

// ---- phase 11, part 3: dash, coreutils and rename ----

/// `rename` from ring 3 with the ext2 fixture mounted: a created file
/// moves within the root carrying its bytes, a missing source refuses
/// ENOENT, a nonzero flag word refuses EINVAL, a move across the mount
/// boundary refuses EXDEV, and the heap leaves the run clean.
fn check_rename_calls(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        klog!("[ktest] rename ext2 mount refused");
        return false;
    }
    let ok = run_user_mode("rename") && klog::console_contains("rename-ok");
    unmount_ext2_dyn() && ok
}

/// dash, the real dynamic shell: variables, a redirect, `read` and the
/// exit word - one script, every gate answered through the loader.
fn check_dash_script(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let script = "v=hi; echo $v > /tmp/dash-out; read r < /tmp/dash-out; echo dash-got-$r-$?";
    let run = run_elf(DYN_DASH_PATH, &["dash", "-c", script]);
    let ok = matches!(run, Ok(0)) && klog::console_contains("dash-got-hi-0");
    let _ = vfs::unlink("/tmp/dash-out");
    unmount_ext2_dyn() && ok
}

/// GNU coreutils off the disk: `cp` carries the ext2 motd into the
/// ramfs, `mv` moves it by rename within one filesystem, `ls` sees the
/// new name, and the bytes arrive identical.
/// The smallest GNU coreutils binary: `env` exits 0 through the same
/// dynamic path the bigger applets ride - one NEEDED, GNU toolchain
/// shape, musl loader.
fn check_coreutils_env(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let run = run_elf("/mnt/bin/env", &["env"]);
    unmount_ext2_dyn() && matches!(run, Ok(0))
}

/// GNU `cp` off the disk: the ext2 motd carries into the ramfs
/// byte-exact - the crypto/attr/acl libraries cp's DT_NEEDED names
/// load off the same disk.
fn check_coreutils_cp(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let run = run_elf("/mnt/bin/cp", &["cp", "/mnt/etc/motd", "/tmp/mv-src"]);
    let copied = matches!(run, Ok(0))
        && vfs::read_file("/tmp/mv-src") == Some(EXT2_MOTD.as_bytes().to_vec());
    let _ = vfs::unlink("/tmp/mv-src");
    unmount_ext2_dyn() && copied
}

/// GNU `mv` off the disk: rename within one filesystem - the same
/// renameat2 the ABI table names, exercised by the real binary.
fn check_coreutils_mv(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let cp = run_elf("/mnt/bin/cp", &["cp", "/mnt/etc/motd", "/tmp/mv-src"]);
    let mv = run_elf("/mnt/bin/mv", &["mv", "/tmp/mv-src", "/tmp/mv-dst"]);
    let moved = matches!(cp, Ok(0))
        && matches!(mv, Ok(0))
        && vfs::read_file("/tmp/mv-dst") == Some(EXT2_MOTD.as_bytes().to_vec())
        && vfs::resolve("/tmp/mv-src").is_err();
    let _ = vfs::unlink("/tmp/mv-dst");
    unmount_ext2_dyn() && moved
}

/// GNU `ls` off the disk: the ramfs /tmp listing names the file this
/// check leaves behind.
fn check_coreutils_ls(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let _ = vfs::resolve_or_create("/tmp/ls-sees");
    let run = run_elf("/mnt/bin/ls", &["ls", "/tmp"]);
    let seen = matches!(run, Ok(0)) && klog::console_contains("ls-sees");
    let _ = vfs::unlink("/tmp/ls-sees");
    unmount_ext2_dyn() && seen
}

/// busybox `sleep` through `nanosleep`: the tick clock must agree a
/// whole second passed - the delta wraps the entire run, so 95 ticks
/// leaves the spawn itself slack.
fn check_busybox_sleep(_info: &BootInfo) -> bool {
    let before = sched::ticks();
    let out = run_busybox("sleep 1");
    let elapsed = sched::ticks() - before;
    matches!(out, Ok(0)) && elapsed >= 95
}

// ---- phase 5, part 3: dynamic linking off the disk ----

/// The disk's dynamic binary, staged by `mkext2.sh`: the Alpine PIE
/// busybox whose PT_INTERP names the musl loader under /lib.
const DYN_BUSYBOX_PATH: &str = "/mnt/bin/busybox-dyn";
const DYN_DASH_PATH: &str = "/mnt/bin/dash";
/// The greeting the dynamic run must print for the transcript to prove.
const DYN_GREETING: &str = "hi from dynamic nivis";

/// Mounts the ext2 fixture twice: at `/mnt` for the binary, and at
/// `/lib` - the absolute interpreter path the Alpine binary spells.
/// The `/lib` mount serves the disk's root, so `mkext2.sh` stages the
/// loader pair at the root as well; a real root carries them under
/// `/lib`, and the mount stands in for that directory. Both mounts
/// come off the same disk; independent readers of a read-only fs. A
/// half-mount is rolled back, so a failing check never leaves `/mnt`
/// behind for the next one to trip over.
fn mount_ext2_dyn() -> bool {
    let Ok(disk) = ext2::Ext2Fs::mount() else {
        return false;
    };
    if vfs::mount("/mnt", disk).is_err() {
        return false;
    }
    let Ok(disk) = ext2::Ext2Fs::mount() else {
        let _ = vfs::unmount("/mnt");
        return false;
    };
    if vfs::mount("/lib", disk).is_err() {
        let _ = vfs::unmount("/mnt");
        return false;
    }
    true
}

/// Unmounts both, unconditionally - the closing no-leak check compares
/// baselines a leftover mount would skew.
fn unmount_ext2_dyn() -> bool {
    vfs::unmount("/mnt").is_ok() && vfs::unmount("/lib").is_ok()
}

/// The disk's dynamic binary parses at the ELF level: ET_DYN, a
/// PT_INTERP naming the mounted /lib loader, and a DT_NEEDED entry for
/// the musl libc - walked through the string table the way ld.so does
/// before anything is mapped. Self-contained on purpose: the previous
/// check unmounts /mnt, so this one mounts the pair itself.
fn check_elf_dynamic_parse(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let parsed = (|| {
        let bytes = vfs::read_file(DYN_BUSYBOX_PATH)?;
        Some(
            user::elf_type(&bytes) == Some(user::ELF_ET_DYN)
                && user::interp_path(&bytes).as_deref() == Some("/lib/ld-musl-x86_64.so.1")
                && user::dynamic_needed(&bytes)
                    .iter()
                    .any(|name| name == "libc.musl-x86_64.so.1"),
        )
    })()
    .unwrap_or(false);
    unmount_ext2_dyn() && parsed
}

/// A kernel-side full load of the dynamic pair: the loader maps the PIE
/// busybox at the image floor, reads the interpreter through the VFS
/// and maps it at the top of the mmap region - the entry moves to
/// ld.so, AT_BASE names its load address, the region top moves below
/// it. Every frame is released again before the check returns.
fn check_elf_interp_load(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let loaded = (|| -> Option<bool> {
        let bytes = vfs::read_file(DYN_BUSYBOX_PATH)?;
        let image = user::load_elf("busybox-dyn", &bytes).ok()?;
        let ok = image.interp_base > image.brk
            && image.interp_base < user::mmap_region_top()
            && image.mmap_top == image.interp_base;
        user::release_space(image.space);
        Some(ok)
    })()
    .unwrap_or(false);
    unmount_ext2_dyn() && loaded
}

/// The libc symlink: the image carries musl's own layout - the loader
/// file plus `libc.musl-x86_64.so.1` pointing at it - and the ext2
/// backend resolves the hop. Same inode, same bytes: the identity musl
/// uses to recognize its own loader and never map libc twice.
fn check_ext2_libc_symlink(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let link = vfs::resolve("/mnt/lib/libc.musl-x86_64.so.1").map(|node| node.kind());
    let loader = vfs::read_file("/mnt/lib/ld-musl-x86_64.so.1");
    let libc = vfs::read_file("/mnt/lib/libc.musl-x86_64.so.1");
    let same_target = match (
        vfs::resolve_follow("", "/mnt/lib/ld-musl-x86_64.so.1"),
        vfs::resolve_follow("", "/mnt/lib/libc.musl-x86_64.so.1"),
    ) {
        (Ok(direct), Ok(via_link)) => {
            direct.kind() == FileType::File && direct.ino() == via_link.ino()
        }
        _ => false,
    };
    let ok = link.is_ok_and(|kind| kind == FileType::Symlink)
        && libc == loader
        && loader.as_ref().is_some_and(|bytes| bytes.len() > 500_000)
        && same_target;
    unmount_ext2_dyn() && ok
}

/// The criterion of the phase: a dynamically linked musl program runs
/// to completion in ring 3 - ld.so relocates itself and libc, the
/// applet prints its greeting through the real write syscall, and the
/// transcript proves the bytes.
fn check_busybox_dyn_greeting(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let run = run_elf(DYN_BUSYBOX_PATH, &["busybox", "echo", DYN_GREETING]);
    let ok = matches!(run, Ok(0)) && klog::console_contains(DYN_GREETING);
    unmount_ext2_dyn() && ok
}

/// The exit code crosses the dynamic boundary too: `false` exits 1 -
/// libc startup, applet dispatch and the wait4 report all had to work
/// for a nonzero status to arrive honest.
fn check_busybox_dyn_exit_code(_info: &BootInfo) -> bool {
    if !mount_ext2_dyn() {
        return false;
    }
    let run = run_elf(DYN_BUSYBOX_PATH, &["busybox", "false"]);
    unmount_ext2_dyn() && matches!(run, Ok(1))
}

// ---- phase 5, part 4: procfs and signals ----

/// The criterion's first half: `ls` walks the procfs root through the
/// real getdents64, and `self` - the one entry no live pid list can
/// miss - lands in the transcript.
fn check_procfs_ls_root(_info: &BootInfo) -> bool {
    matches!(run_busybox("ls /proc"), Ok(0)) && klog::console_contains("self")
}

/// `/proc/self/cmdline`: the shell's own argv, NUL-separated, printed
/// raw. The reader is the fork-exec'd `cat`, so the bytes are its exec
/// argv - `cat` NUL `/proc/self/cmdline` - and the path argument is
/// readable in the output byte for byte.
fn check_procfs_cmdline(_info: &BootInfo) -> bool {
    matches!(run_busybox("cat /proc/self/cmdline"), Ok(0))
        && klog::console_contains("/proc/self/cmdline")
}

/// `/proc/self/status`: the Linux columns, straight out of the
/// registry and scheduler. `cat` prints them; the transcript proves
/// the shape a real `ps` would grep.
fn check_procfs_status(_info: &BootInfo) -> bool {
    matches!(run_busybox("cat /proc/self/status"), Ok(0))
        && klog::console_contains("Name:")
        && klog::console_contains("State:")
        && klog::console_contains("Pid:")
        && klog::console_contains("PPid:")
}

/// kill by default action: `yes` writes to a ramfs file until the
/// SIGTERM lands, `wait` collects the death, and the shell maps the
/// signal to 128+15 - the encoding every script checks for.
fn check_signal_kill_term(_info: &BootInfo) -> bool {
    let ok = matches!(
        run_busybox(
            "yes >/tmp/yes.out & p=$!; while [ ! -s /tmp/yes.out ]; do :; done; kill $p; wait $p; echo died=$?"
        ),
        Ok(0)
    ) && klog::console_contains("died=143");
    // The scratch file is test garbage: hand its node and buffer back
    // before the closing no-leak check compares.
    let _ = vfs::unlink("/tmp/yes.out");
    ok
}

/// Same death, SIGKILL: pierces every mask, reports 128+9.
fn check_signal_kill_nine(_info: &BootInfo) -> bool {
    // The kill waits for the victim to be past its exec and visibly
    // writing: a SIGKILL that lands while the child is parked inside
    // its exec would abandon the load mid-way - the interrupted
    // continuation's locals leak, and the closing heap check would
    // find them. Once the file is non-empty the victim is in its
    // write loop, ring 3, between syscalls - a clean death. The
    // scratch file goes home with the check, the closing no-leak
    // check watching.
    let ok = matches!(
        run_busybox(
            "yes >/tmp/yes9.out & p=$!; while [ ! -s /tmp/yes9.out ]; do :; done; kill -9 $p; wait $p; echo died=$?"
        ),
        Ok(0)
    ) && klog::console_contains("died=137");
    let _ = vfs::unlink("/tmp/yes9.out");
    ok
}

/// The fault path: the static test binary with `segv` as argv[1]
/// stores to the never-mapped zero page. The kernel answers SIGSEGV -
/// no panic - and the wait word carries signal 11, the synchronous
/// default action piercing every mask.
fn check_signal_segv_fault(_info: &BootInfo) -> bool {
    let Ok(image) = user::load_elf_argv("hello", USER_ELF, &["hello", "segv"]) else {
        klog!("[ktest] user elf refused by the loader");
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        vec!["hello".into(), "segv".into()],
    );
    if sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "hello",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    )
    .is_err()
    {
        klog!("[ktest] user task refused by the scheduler");
        return false;
    }
    // The boot task is the parent: wait4 sees the death the fault
    // path reported - signal 11, not a code, not a panic.
    matches!(sched::wait4(id as i64), Ok((_, _, 11)))
}

// ---- phase 6: virtio drivers and TCP/IP ----

/// The served motd the host HTTP server hands the wget check; the
/// fetched copy must come back byte-exact through the VFS.
const WGET_BODY: &str = "nivis net: phase 6 wget\n";
/// Where the wget check stages its fetch; unlinked afterwards so the
/// closing heap check finds every byte home.
const WGET_PATH: &str = "/tmp/fetched";

/// The virtio disk reads like the IDE twin: the same image through a
/// DMA card and a PIO drive must agree byte for byte.
fn check_virtio_blk_read(_info: &BootInfo) -> bool {
    let Some(sectors) = virtio_blk_sectors() else {
        klog!("[ktest] virtio-blk not probed");
        return false;
    };
    if sectors < 64 {
        klog!(
            "[ktest] virtio-blk capacity looks wrong: {} sectors",
            sectors
        );
        return false;
    }
    // A burst from the middle of the image, past the metadata the
    // mount checks already read: two devices, one truth.
    let (lba, count) = (16u64, 8usize);
    let mut via_virtio = vec![0u8; count * 512];
    let mut via_ata = vec![0u8; count * 512];
    if let Err(err) = virtio_blk_read(lba, count, &mut via_virtio) {
        klog!("[ktest] virtio-blk read refused: {err:?}");
        return false;
    }
    if ata_read_sectors(lba, count, &mut via_ata).is_err() {
        klog!("[ktest] ata twin read refused");
        return false;
    }
    via_virtio == via_ata
}

/// ext2 mounts from the virtio disk: the same parser over a DMA
/// backend, geometry sane, the root's /etc a real directory.
fn check_ext2_virtio_mount(_info: &BootInfo) -> bool {
    let fs = match ext2::Ext2Fs::mount_backend(ext2::Backend::VirtioBlk) {
        Ok(fs) => fs,
        Err(err) => {
            klog!("[ktest] ext2 on virtio refused: {err:?}");
            return false;
        }
    };
    let sane = fs.block_size() >= 512 && fs.total_blocks() > 0 && fs.total_inodes() > 0;
    let mounted = vfs::mount("/mnt2", fs).is_ok();
    let etc = vfs::resolve("/mnt2/etc")
        .map(|node| node.kind())
        .is_ok_and(|kind| kind == FileType::Dir);
    let unmounted = vfs::unmount("/mnt2").is_ok();
    sane && mounted && etc && unmounted
}

/// File reads over the virtio-backed ext2: the motd byte-exact and
/// the whole busybox binary identical to its ramfs twin - the file
/// inode path, block pointers and all, over DMA.
fn check_ext2_virtio_read_file(_info: &BootInfo) -> bool {
    let Ok(fs) = ext2::Ext2Fs::mount_backend(ext2::Backend::VirtioBlk) else {
        return false;
    };
    if vfs::mount("/mnt2", fs).is_err() {
        return false;
    }
    let motd = vfs::read_file("/mnt2/etc/motd").as_deref() == Some(EXT2_MOTD.as_bytes());
    let binary = vfs::read_file("/mnt2/bin/busybox") == vfs::read_file("/bin/busybox");
    let unmounted = vfs::unmount("/mnt2").is_ok();
    motd && binary && unmounted
}

/// The kernel's own DHCP exchange against slirp: discover, offer,
/// request, ack, and a lease in the class slirp hands out.
fn check_net_dhcp_lease(_info: &BootInfo) -> bool {
    if nivis_core::frame::virtio_net_mac().is_none() {
        klog!("[ktest] virtio-net not probed");
        return false;
    }
    let deadline = sched::ticks() + (15 * sched::TICK_HZ);
    match net::dhcp_run(deadline) {
        Ok(lease) => {
            klog!("[ktest] lease: {}", lease.ip_str());
            lease.ip.0[0] == 10 && lease.ip.0[1] == 0 && lease.ip.0[2] == 2
        }
        Err(err) => {
            klog!("[ktest] dhcp refused: {err:?}");
            false
        }
    }
}

/// ARP put the gateway in the cache: the lease implies routing, the
/// gateway's MAC answers a request.
fn check_net_arp_resolve(_info: &BootInfo) -> bool {
    let deadline = sched::ticks() + (5 * sched::TICK_HZ);
    let gateway = net::Ipv4([10, 0, 2, 2]);
    match net::arp_resolve(gateway, deadline) {
        Ok(mac) => mac.0 != [0xFF; 6] && mac.0 != [0u8; 6],
        Err(err) => {
            klog!("[ktest] arp refused: {err:?}");
            false
        }
    }
}

/// ICMP echo to the gateway comes back: request, reply, checksums.
fn check_net_icmp_echo(_info: &BootInfo) -> bool {
    let deadline = sched::ticks() + (5 * sched::TICK_HZ);
    match net::ping(net::Ipv4([10, 0, 2, 2]), deadline) {
        Ok(()) => true,
        Err(err) => {
            klog!("[ktest] ping refused: {err:?}");
            false
        }
    }
}

/// The criterion of the phase, userland half: busybox wget fetches a
/// file from the host HTTP server over the real socket ABI - socket,
/// connect, write, read, close - and the bytes land byte-exact.
fn check_net_busybox_wget(_info: &BootInfo) -> bool {
    let run = run_elf(
        "/bin/busybox",
        &[
            "busybox",
            "wget",
            "-q",
            "-O",
            WGET_PATH,
            "http://10.0.2.2:8360/motd",
        ],
    );
    let fetched = match run {
        Ok(0) => vfs::read_file(WGET_PATH),
        Ok(code) => {
            klog!("[ktest] wget exited {}", code);
            None
        }
        Err(()) => {
            klog!("[ktest] wget never ran");
            None
        }
    };
    let cleaned = vfs::unlink(WGET_PATH).is_ok();
    fetched.as_deref() == Some(WGET_BODY.as_bytes()) && cleaned
}

// ---- phase 7: the ipc ray ----

/// The ipc roundtrip's worker: blocks on the request channel,
/// answers through the answer channel. The arg is the request
/// channel id; the answer id rides the static below.
extern "C" fn ipc_worker(arg: u64) {
    let request = arg;
    let answer = IPC_ANSWER.load(Ordering::Relaxed);
    let deadline = sched::ticks() + (5 * sched::TICK_HZ);
    if let Some(message) = ipc::kernel_recv(request, deadline)
        && message == b"ping".to_vec()
    {
        let sent = ipc::kernel_send(answer, b"pong".to_vec());
        IPC_PONG.store(sent, Ordering::Relaxed);
    }
    sched::yield_now();
}

static IPC_ANSWER: AtomicU64 = AtomicU64::new(0);
static IPC_PONG: AtomicBool = AtomicBool::new(false);

/// A channel round-trip across a real task boundary: the frame drops
/// a message into one channel, a task blocked on it takes it and
/// answers through the second channel - the FIFO, the blocking recv
/// and the ownership table all working together, every byte handed
/// back before the check ends.
fn check_ipc_roundtrip(_info: &BootInfo) -> bool {
    let answer = ipc::create(sched::current_id());
    let request = ipc::create(sched::current_id());
    IPC_ANSWER.store(answer, Ordering::Relaxed);
    IPC_PONG.store(false, Ordering::Relaxed);
    let Ok(worker) = sched::spawn("ipc-worker", ipc_worker, request) else {
        ipc::release(request);
        ipc::release(answer);
        return false;
    };
    let sent = ipc::kernel_send(request, b"ping".to_vec());
    let joined = sched::join(worker).is_ok();
    let reply =
        ipc::kernel_recv(answer, sched::ticks() + (5 * sched::TICK_HZ)) == Some(b"pong".to_vec());
    ipc::release(request);
    ipc::release(answer);
    sent && joined && reply && IPC_PONG.load(Ordering::Relaxed)
}

/// The foreign task's verdict on the rights check, filed for the
/// ktest to read.
static IPC_FOREIGN_REFUSED: AtomicBool = AtomicBool::new(false);

extern "C" fn ipc_foreign(arg: u64) {
    let channel = arg;
    let refused = ipc::ensure_access(channel, sched::current_id()).is_err();
    IPC_FOREIGN_REFUSED.store(refused, Ordering::Relaxed);
    sched::yield_now();
}

/// The rights the frame checks before any channel operation: the
/// owner passes, a foreign task - the worker above, a different task
/// id by construction - is refused the exact predicate the syscalls
/// enforce as EACCES.
fn check_ipc_rights(_info: &BootInfo) -> bool {
    let channel = ipc::create(sched::current_id());
    let Ok(worker) = sched::spawn("ipc-foreign", ipc_foreign, channel) else {
        ipc::release(channel);
        return false;
    };
    let joined = sched::join(worker).is_ok();
    let owner_ok = ipc::ensure_access(channel, sched::current_id()).is_ok();
    ipc::release(channel);
    joined && owner_ok && IPC_FOREIGN_REFUSED.load(Ordering::Relaxed)
}

/// The phase's thesis as a check: the position the build flag chose,
/// the facade's routing and the netd binary on the ramfs all agree.
/// The net checks above are the functional half - in the off-frame
/// position every one of them rode the IPC channels.
fn check_net_ray_position(_info: &BootInfo) -> bool {
    let expected = if cfg!(net_offframe) {
        Placement::OffFrame
    } else {
        Placement::InFrame
    };
    let netd_rides_ramfs = vfs::read_file("/bin/netd").is_some();
    expected == net::placement()
        && netd_rides_ramfs
        && Ray::Network.default_placement() == Placement::OffFrame
        && Ray::Memory.default_placement() == Placement::InFrame
}

// ---- phase 8: containers and isolation ----

/// The jail the chroot checks run against: a private ramfs mounted at
/// `/jail`, carrying its own busybox, its own applet link farm and an
/// empty `/tmp` for the container's mount to land on. Absolute link
/// targets on purpose - the chroot rule must keep them inside. Every
/// byte goes home at unmount, the closing heap check watching.
fn prepare_jail() -> bool {
    let fs = ramfs::RamFs::new();
    fs.create_symlink("/bin/sh", "/bin/busybox");
    fs.create_symlink("/bin/touch", "/bin/busybox");
    fs.create_symlink("/bin/hostname", "/bin/busybox");
    fs.create_symlink("/bin/ls", "/bin/busybox");
    if vfs::mount("/jail", fs).is_err() {
        return false;
    }
    let Some(bytes) = vfs::read_file("/bin/busybox") else {
        return false;
    };
    let Ok(node) = vfs::resolve_or_create("/jail/bin/busybox") else {
        return false;
    };
    if node.write_at(0, &bytes).is_err() {
        return false;
    }
    vfs::mkdir("/jail/tmp").is_ok()
}

/// Runs the embedded fixture with `argv[1]` as its mode, waits it out
/// and answers whether it exited clean. The parent is the boot task,
/// the wait4 shape every user check here uses.
fn run_user_mode(mode: &'static str) -> bool {
    let Ok(image) = user::load_elf_argv("hello", USER_ELF, &["hello", mode]) else {
        klog!("[ktest] user elf refused by the loader");
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        vec!["hello".into(), mode.into()],
    );
    if sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "hello",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    )
    .is_err()
    {
        klog!("[ktest] user task refused by the scheduler");
        return false;
    }
    matches!(sched::wait4(id as i64), Ok((_, 0, 0)))
}

/// A fresh pid namespace numbers its first member from 1 with a
/// parent the namespace cannot see, and its second member from 2:
/// `getpid`/`getppid` speak the local numbering, the wall holding.
fn check_ns_pid(_info: &BootInfo) -> bool {
    run_user_mode("ns-pid")
        && klog::console_contains("nspid=1 ppid=0")
        && klog::console_contains("grand nspid=2 ppid=1")
}

/// The uts wall: renamed inside, read back through `uname` - and the
/// boot's own hostname untouched by any of it.
fn check_ns_uts(_info: &BootInfo) -> bool {
    run_user_mode("ns-uts")
        && klog::console_contains("host=cell")
        && ns::root().uts.hostname() == "nivis"
}

/// The mount wall: a tmpfs over `/tmp` inside the namespace, one file
/// made on it - the file the root namespace's dispatch cannot see
/// once the namespace and its overlay are gone.
fn check_ns_mount(_info: &BootInfo) -> bool {
    run_user_mode("ns-mount")
        && klog::console_contains("tmp=inside")
        && vfs::resolve("/tmp/inside").is_err()
}

/// The chroot jail: `/etc/motd` gone from view, the jail's own `sh`
/// link resolving - and the absolute target kept inside by the chroot
/// rule, while the boot's real motd still reads from the outside.
fn check_chroot_jail(_info: &BootInfo) -> bool {
    let jail_ready = prepare_jail();
    let inside_ok = jail_ready && run_user_mode("jail");
    let markers = inside_ok
        && klog::console_contains("jail-no-motd")
        && klog::console_contains("jail-bin-ok");
    let outside_untouched = vfs::read_file("/etc/motd").is_some();
    let _ = vfs::unmount("/jail");
    jail_ready && markers && outside_untouched
}

/// The criterion, whole: a busybox shell inside a container built
/// from all three NEW* flags at once. The child chroots, mounts its
/// own tmpfs over `/tmp`, renames its uts namespace, and `exec`s the
/// shell - which prints `pid=1`, the namespace's hostname, and the
/// file its private tmpfs holds. The root namespace sees none of it:
/// no `/tmp/in` in the base table, no hostname drift.
fn check_busybox_container(_info: &BootInfo) -> bool {
    let jail_ready = prepare_jail();
    let ran = jail_ready && run_user_mode("container");
    let markers = ran
        && klog::console_contains("pid=1\ncell\nin\n")
        && klog::console_contains("container parent: exit=0");
    let walls_held = vfs::resolve("/tmp/in").is_err() && ns::root().uts.hostname() == "nivis";
    let _ = vfs::unmount("/jail");
    jail_ready && markers && walls_held
}

/// The memory wall: a one-megabyte `RLIMIT_AS`, then a break that
/// keeps growing. The kernel answers the violation with SIGKILL -
/// the wait word carries signal 9, the criterion's word.
fn check_mem_limit(_info: &BootInfo) -> bool {
    let Ok(image) = user::load_elf_argv("hello", USER_ELF, &["hello", "limit"]) else {
        klog!("[ktest] user elf refused by the loader");
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        vec!["hello".into(), "limit".into()],
    );
    if sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "hello",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    )
    .is_err()
    {
        klog!("[ktest] user task refused by the scheduler");
        return false;
    }
    matches!(sched::wait4(id as i64), Ok((_, _, 9)))
}

// ---- phase 10, part 2: NVMe, the disk real machines boot from ----

/// The controller answered identify and reports a sane namespace size.
fn check_nvme_identify(_info: &BootInfo) -> bool {
    nivis_core::frame::nvme_sectors().is_some_and(|sectors| sectors > 0)
}

/// Sector reads through the PRP path: the ext2 superblock's sector
/// carries the magic at +56 (byte 1080 of the filesystem).
fn check_nvme_read(_info: &BootInfo) -> bool {
    let mut sector = [0u8; 512];
    let read = nivis_core::frame::nvme_read_sectors(2, 1, &mut sector);
    read.is_ok() && u16::from_le_bytes([sector[56], sector[57]]) == 0xEF53
}

/// The ext2 backend mounts from the NVMe disk: the fixture's motd
/// byte-exact through the VFS. Unmounted afterwards, the way the ATA
/// check leaves its mount.
fn check_ext2_nvme_mount(_info: &BootInfo) -> bool {
    let Ok(fs) = ext2::Ext2Fs::mount_backend(ext2::Backend::Nvme) else {
        klog!("[ktest] ext2-nvme superblock refused");
        return false;
    };
    if vfs::mount("/mnt-nvme", fs).is_err() {
        return false;
    }
    let motd =
        vfs::read_file("/mnt-nvme/etc/motd").is_some_and(|bytes| bytes == EXT2_MOTD.as_bytes());
    let listing =
        vfs::resolve("/mnt-nvme/lost+found").is_ok_and(|node| node.kind() == FileType::Dir);
    vfs::unmount("/mnt-nvme").is_ok() && motd && listing
}

// ---- phase 10, part 3: AHCI, the SATA controller real machines boot from ----

/// The HBA answered IDENTIFY through its PRDT: a sane sector count
/// means the DMA data landed in the staging page.
fn check_ahci_identify(_info: &BootInfo) -> bool {
    nivis_core::frame::ahci_sectors().is_some_and(|sectors| sectors > 0)
}

/// Sector reads through the PRDT path: the ext2 superblock's sector
/// carries the magic at +56 (byte 1080 of the filesystem).
fn check_ahci_read(_info: &BootInfo) -> bool {
    let mut sector = [0u8; 512];
    let read = nivis_core::frame::ahci_read_sectors(2, 1, &mut sector);
    read.is_ok() && u16::from_le_bytes([sector[56], sector[57]]) == 0xEF53
}

/// The ext2 backend mounts from the AHCI disk: the fixture's motd
/// byte-exact through the VFS. Unmounted afterwards, the way the NVMe
/// check leaves its mount.
fn check_ext2_ahci_mount(_info: &BootInfo) -> bool {
    let Ok(fs) = ext2::Ext2Fs::mount_backend(ext2::Backend::Ahci) else {
        klog!("[ktest] ext2-ahci superblock refused");
        return false;
    };
    if vfs::mount("/mnt-ahci", fs).is_err() {
        return false;
    }
    let motd =
        vfs::read_file("/mnt-ahci/etc/motd").is_some_and(|bytes| bytes == EXT2_MOTD.as_bytes());
    let listing =
        vfs::resolve("/mnt-ahci/lost+found").is_ok_and(|node| node.kind() == FileType::Dir);
    vfs::unmount("/mnt-ahci").is_ok() && motd && listing
}

// ---- phase 10, part 1: the fetch panel ----

/// The `sysinfo` ABI call, driven by the real ring-3 fixture: the
/// struct shape decoded user-side, the sanity gates (nonzero memory,
/// a live process count, the byte unit) user-side too - the marker
/// line only prints when every field read back sane.
fn check_sysinfo(_info: &BootInfo) -> bool {
    let Ok(image) = user::load_elf_argv("nivis-user", USER_ELF, &["nivis-user", "sysinfo"]) else {
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        vec!["nivis-user".into(), "sysinfo".into()],
    );
    let Ok(id) = sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "nivis-user",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    ) else {
        return false;
    };
    matches!(sched::join(id), Ok(0))
        && klog::console_contains("sysinfo-ok")
        && klog::console_contains("uptime=")
}

/// The ring-3 pipe fixture: `pipe2`, `dup3` with CLOEXEC, a fork both
/// ways, `nanosleep` and an absolute `clock_nanosleep` measured against
/// the tick clock - the applet prints its markers only when every gate
/// passed inside.
fn check_user_pipe(_info: &BootInfo) -> bool {
    let Ok(image) = user::load_elf_argv("nivis-user", USER_ELF, &["nivis-user", "pipe"]) else {
        return false;
    };
    let id = sched::reserve_task_id();
    proc::create(
        id,
        image.brk,
        image.mmap_top,
        vec!["nivis-user".into(), "pipe".into()],
    );
    let Ok(id) = sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "nivis-user",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    ) else {
        return false;
    };
    matches!(sched::join(id), Ok(0))
        && klog::console_contains("pipe-ok")
        && klog::console_contains("pipe-child-ok")
}

/// The ring-3 statx fixture: a file made, the BASIC_STATS report read
/// field by field, the missing path and the bad flag word refused.
/// The applet prints its marker only when every gate passed inside.
fn check_statx(_info: &BootInfo) -> bool {
    run_user_mode("statx") && klog::console_contains("statx-ok")
}

/// The epoll instance machine, straight against the kernel object: an
/// add reports through the wait with its cookie, a duplicate is
/// EEXIST, a remove empties the answer, a second remove is ENOENT -
/// all with a stand-in readiness word, no descriptors in the way.
fn check_epoll_instance(_info: &BootInfo) -> bool {
    let instance = epoll::Instance::new();
    let mut out = [0u8; 4 * nivis_abi::syscall::epoll_::EVENT_SIZE];
    let added = instance
        .add(3, nivis_abi::syscall::epoll_::EPOLLIN, 0x42)
        .is_ok()
        && instance
            .add(3, nivis_abi::syscall::epoll_::EPOLLIN, 0)
            .is_err();
    let waited = instance.wait(&mut out, 4, |fd| {
        if fd == 3 {
            nivis_abi::syscall::epoll_::EPOLLIN
        } else {
            0
        }
    }) == 1
        && u64::from_le_bytes(out[8..16].try_into().unwrap()) == 0x42;
    let removed = instance.remove(3).is_ok() && instance.remove(3).is_err();
    added && waited && removed
}

/// The ring-3 epoll fixture: the trio over the console stdin - add,
/// wait with the cookie round-tripped through the 16-byte image, the
/// malformed controls refused, the tear-down leaving an empty wait.
fn check_epoll_trio(_info: &BootInfo) -> bool {
    run_user_mode("epoll") && klog::console_contains("epoll-ok")
}

/// The vDSO image, straight against the kernel state: the pages
/// mapped at a nonzero base, the tick pair already live - the timer
/// has fired plenty of times by the time this check runs.
fn check_vdso_image(_info: &BootInfo) -> bool {
    let live = vdso::tick_pair().map(|(sec, nsec)| sec > 0 || nsec > 0);
    vdso::base() != 0 && live.unwrap_or(false)
}

/// The ring-3 vDSO fixture: the vector parsed, the tiny ELF trusted
/// by its own e_entry, the blob's answer inside a tick of the
/// syscall's clock and never backwards.
fn check_vdso_clock(_info: &BootInfo) -> bool {
    run_user_mode("vdso") && klog::console_contains("vdso-ok")
}

/// `/proc/bootinfo` carries the boot facts: the firmware the boot
/// protocol named, the framebuffer, a `storage:` line per probed
/// block device.
fn check_procfs_bootinfo(info: &BootInfo) -> bool {
    let Some(bytes) = vfs::read_file("/proc/bootinfo") else {
        return false;
    };
    let text = String::from_utf8(bytes).unwrap_or_default();
    text.contains("firmware: ")
        && text.contains(info.firmware)
        && text.contains("framebuffer: ")
        && text.contains("storage: ")
}

/// The fetch applet from the ramfs: the fastfetch-style panel with the
/// bee, driven through the `fetch` name and the `banner` alias - the
/// panel shows the OS string, the mascot art and the kernel-rendered
/// storage lines.
fn check_fetch_panel(_info: &BootInfo) -> bool {
    // busybox cat over the same file: the syscall path's view of
    // /proc/bootinfo, the control next to the applet's own read.
    let cat =
        matches!(run_busybox("cat /proc/bootinfo"), Ok(0)) && klog::console_contains("firmware: ");
    let fetch = cat
        && matches!(run_elf("/bin/fetch", &["fetch"]), Ok(0))
        && klog::console_contains("Nivis ")
        && klog::console_contains("storage: ");
    let alias =
        matches!(run_elf("/bin/banner", &["banner"]), Ok(0)) && klog::console_contains("Uptime: ");
    // The bee: a braille fragment mid-art - the wing row's glyphs,
    // printed through the color codes untouched. The fourth glyph is
    // U+2852 (dots 1,3,7): the escape arithmetic cost one run to
    // learn - U+28D2 is a different bee.
    fetch && alias && klog::console_contains("\u{28bc}\u{28ff}\u{28ff}\u{2852}")
}

fn check_sched_no_leak(_info: &BootInfo) -> bool {
    // Quiesce first: a yield lands the sweep, and any remains whose
    // release raced the last join land here. The comparison below is
    // then against a settled machine, not a mid-teardown one.
    sched::yield_now();
    // Every spawned thread joined and every stack swept: the heap is
    // back at its boot baseline and the frame allocator untouched.
    // A failure journals the actuals - the delta is the diagnosis.
    let heap_ok = heap_at_baseline();
    let frames_ok = matches!(
        (
            pmem::baseline_free(),
            pmem::with_pmm(|bitmap, _, _| bitmap.free_count())
        ),
        (Some(baseline), Some(free)) if free == baseline
    );
    if !heap_ok && let (Some(used), Some(allocated)) = (vmem::heap_used(), vmem::heap_allocated()) {
        klog!(
            "[ktest] heap drift: used {used}/{:?}, allocated {allocated}/{:?}",
            HEAP_BASE_USED.load(Ordering::Relaxed) as usize,
            HEAP_BASE_ALLOCATED.load(Ordering::Relaxed) as usize
        );
        // The live-block histogram: which size class carries the stray
        // block. Classes are block sizes 16/32/48/64/96/128/256/512/
        // 1024/4096/other; the last number is the free-list length.
        if let Some((classes, free)) = vmem::heap_live_diagnosis() {
            klog!(
                "[ktest] heap live blocks: 16:{} 32:{} 48:{} 64:{} 96:{} 128:{} 256:{} 512:{} 1024:{} 4096:{} other:{} free:{}",
                classes[0],
                classes[1],
                classes[2],
                classes[3],
                classes[4],
                classes[5],
                classes[6],
                classes[7],
                classes[8],
                classes[9],
                classes[10],
                free
            );
        }
    }
    if !frames_ok {
        let free = pmem::with_pmm(|bitmap, _, _| bitmap.free_count());
        klog!(
            "[ktest] frame drift: free {free:?}, baseline {:?}",
            pmem::baseline_free()
        );
    }
    heap_ok && frames_ok
}

/// Runs every check and ends the machine with a deterministic status.
pub fn run(info: &BootInfo) -> ! {
    // Capture the heap baseline once the permanent residents (the
    // scheduler task table) are in place and before any check runs.
    if let (Some(used), Some(allocated), Some(free), Some(capacity)) = (
        vmem::heap_used(),
        vmem::heap_allocated(),
        vmem::heap_free_bytes(),
        vmem::heap_capacity(),
    ) {
        HEAP_BASE_USED.store(used as u64, Ordering::Relaxed);
        HEAP_BASE_ALLOCATED.store(allocated as u64, Ordering::Relaxed);
        HEAP_BASE_FREE.store(free as u64, Ordering::Relaxed);
        HEAP_BASE_CAPACITY.store(capacity as u64, Ordering::Relaxed);
    }

    let mut passed = 0;
    for (name, check) in CHECKS {
        if check(info) {
            passed += 1;
            klog!(
                "[ktest] PASS: {} (heap {})",
                name,
                vmem::heap_used().unwrap_or(0)
            );
        } else {
            klog!(
                "[ktest] FAIL: {} (heap {})",
                name,
                vmem::heap_used().unwrap_or(0)
            );
        }
    }
    klog!("ktest: {}/{} PASS", passed, CHECKS.len());

    let code = if passed == CHECKS.len() { 0x10 } else { 0x11 };
    qemu_exit(code);
    // The isa-debug-exit device is missing, so QEMU kept running: stop here.
    halt()
}
