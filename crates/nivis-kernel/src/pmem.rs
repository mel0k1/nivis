//! The physical memory manager: memory map in, frame allocator out.
//!
//! Boot order, straight from roadmap phase 2:
//!
//! 1. the Limine memory map is filtered down to usable ranges and
//!    sanitized into [`RegionList`];
//! 2. a [`BumpPfa`] serves the first frames - only one customer exists
//!    at that point: the bitmap allocator itself, which needs a
//!    contiguous stretch for its storage;
//! 3. the [`BitmapPfa`] takes over, gets the permanent reservations
//!    (its own storage, the kernel image, the framebuffer) and stays
//!    for the kernel's whole life.
//!
//! Everything below the frame boundary is safe: hardware access goes
//! through `nivis_core::frame::phys_slice_mut`, shared state through the
//! frame spinlock.

use core::sync::atomic::{AtomicU64, Ordering};

use limine::memmap;

use nivis_core::frame::phys_slice_mut;
use nivis_core::frame::sync::SpinLock;
use nivis_core::mm::{BitmapPfa, BumpPfa, FRAME_SIZE, RegionList, addr_of_frame};

/// Bitmap words the static reservation covers: 8192 words of 64 bits
/// each manage a span of 2 GiB of physical memory. Machines with more
/// RAM panic here until the cap grows.
const WORD_CAP: usize = 8192;

/// A physical range permanently owned by the kernel or the boot protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRange {
    /// First byte of the range, not frame-aligned in general.
    pub base: u64,
    /// Size in bytes.
    pub len: u64,
}

impl PhysRange {
    /// True when the frame number overlaps this range.
    pub fn contains_frame(self, frame: u64) -> bool {
        let first = self.base / FRAME_SIZE;
        let last = (self.base + self.len - 1) / FRAME_SIZE;
        frame >= first && frame <= last
    }
}

/// Fixed table of reserved ranges the ktest checks scan through.
#[derive(Debug, Clone, Copy)]
pub struct Reservations {
    ranges: [Option<PhysRange>; MAX_RESERVATIONS],
    count: usize,
}

const MAX_RESERVATIONS: usize = 8;

impl Reservations {
    const fn new() -> Self {
        Self {
            ranges: [None; MAX_RESERVATIONS],
            count: 0,
        }
    }

    fn push(&mut self, range: PhysRange) {
        if self.count < MAX_RESERVATIONS {
            self.ranges[self.count] = Some(range);
            self.count += 1;
        }
    }

    /// The reserved ranges, in the order they were claimed.
    pub fn ranges(&self) -> impl Iterator<Item = PhysRange> + '_ {
        self.ranges[..self.count].iter().map(|slot| slot.unwrap())
    }

    /// True when no range is reserved.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// True when the frame number overlaps any reserved range.
    pub fn contains_frame(&self, frame: u64) -> bool {
        self.ranges().any(|range| range.contains_frame(frame))
    }
}

/// Usable regions, shared with the ktest checks.
static REGIONS: SpinLock<Option<RegionList>> = SpinLock::new(None);

/// The allocator itself, once the bitmap phase has started.
static PMM: SpinLock<Option<BitmapPfa<'static>>> = SpinLock::new(None);

/// Ranges no allocation may ever return.
static RESERVATIONS: SpinLock<Reservations> = SpinLock::new(Reservations::new());

/// Free-frame count right after boot; `u64::MAX` means "not set yet".
static BASELINE_FREE: AtomicU64 = AtomicU64::new(u64::MAX);

/// Names for the memory map entry types, for the boot journal.
fn memmap_type_name(type_: u64) -> &'static str {
    match type_ {
        memmap::MEMMAP_USABLE => "usable",
        memmap::MEMMAP_RESERVED => "reserved",
        memmap::MEMMAP_ACPI_RECLAIMABLE => "acpi-reclaimable",
        memmap::MEMMAP_ACPI_NVS => "acpi-nvs",
        memmap::MEMMAP_BAD_MEMORY => "bad-memory",
        memmap::MEMMAP_BOOTLOADER_RECLAIMABLE => "bootloader-reclaimable",
        memmap::MEMMAP_EXECUTABLE_AND_MODULES => "executable-and-modules",
        memmap::MEMMAP_FRAMEBUFFER => "framebuffer",
        memmap::MEMMAP_MAPPED_RESERVED => "mapped-reserved",
        _ => "unknown",
    }
}

/// Boots the physical allocator from the boot protocol's memory map.
///
/// `kernel_range` is the physical range the loaded kernel image
/// occupies, computed in `main.rs` from the boot protocol response and
/// the linker symbols. Panics on memory the allocator cannot set up:
/// without a working physical allocator the kernel has no way forward,
/// and the panic handler makes that visible instead of a silent hang.
pub fn init(entries: &[&memmap::Entry], hhdm_offset: u64, kernel_range: Option<PhysRange>) {
    for entry in entries {
        klog!(
            "memmap: {:24} {:#x}-{:#x} ({} KiB)",
            memmap_type_name(entry.type_),
            entry.base,
            entry.base + entry.length,
            entry.length / 1024
        );
    }

    let mut usable = [(0u64, 0u64); 32];
    let mut usable_count = 0;
    for entry in entries {
        if entry.type_ == memmap::MEMMAP_USABLE && usable_count < usable.len() {
            usable[usable_count] = (entry.base, entry.length);
            usable_count += 1;
        }
    }
    let regions = match RegionList::sanitize(&usable[..usable_count]) {
        Ok(regions) => regions,
        Err(err) => panic!("memory map unusable: {err:?}"),
    };
    klog!(
        "pmm: {} usable region(s), {} frames in total",
        regions.len(),
        regions.frame_count()
    );

    // Phase one: the bump allocator, alive only until the bitmap is up.
    let mut bump = BumpPfa::new(regions);
    let plan = match bump.bitmap_plan() {
        Some(plan) => plan,
        None => panic!("memory map has no usable regions"),
    };
    if plan.word_count as usize > WORD_CAP {
        panic!(
            "physical span of {} frames exceeds the {} the bitmap supports",
            plan.span_frames,
            WORD_CAP * 64
        );
    }
    let storage_frames = match bump.alloc_contiguous(plan.frame_count()) {
        Ok(frames) => frames,
        Err(err) => panic!("no room for bitmap storage: {err:?}"),
    };
    let words = match phys_slice_mut::<AtomicU64>(
        addr_of_frame(storage_frames),
        plan.word_count as usize,
        hhdm_offset,
    ) {
        Ok(words) => words,
        Err(err) => panic!("bitmap storage unreachable through hhdm: {err:?}"),
    };
    klog!(
        "pmm: bump phase done, bitmap wants {} words ({} KiB) at frame {}",
        plan.word_count,
        plan.byte_count() / 1024,
        storage_frames
    );

    // Phase two: the bitmap takes over for good.
    let mut bitmap = match BitmapPfa::new(plan.base_frame, plan.span_frames, words, regions) {
        Ok(bitmap) => bitmap,
        Err(err) => panic!("bitmap init failed: {err:?}"),
    };

    // Permanent reservations, in the order they claim frames.
    let mut reservations = Reservations::new();
    claim(
        &mut bitmap,
        &mut reservations,
        addr_of_frame(storage_frames).as_u64(),
        plan.byte_count(),
        "bitmap storage",
    );
    if let Some(range) = kernel_range {
        claim(
            &mut bitmap,
            &mut reservations,
            range.base,
            range.len,
            "kernel image",
        );
    }
    for entry in entries {
        if entry.type_ == memmap::MEMMAP_FRAMEBUFFER {
            claim(
                &mut bitmap,
                &mut reservations,
                entry.base,
                entry.length,
                "framebuffer",
            );
        }
    }

    BASELINE_FREE.store(bitmap.free_count(), Ordering::Relaxed);
    klog!(
        "pmm: bitmap ready: {} frame span, {} free, {} reserved or hole",
        bitmap.span_frames(),
        bitmap.free_count(),
        bitmap.used_count()
    );

    *REGIONS.lock() = Some(regions);
    *PMM.lock() = Some(bitmap);
    *RESERVATIONS.lock() = reservations;
}

/// Reserves a range, records it and journals the outcome.
///
/// Ranges outside the managed span (the framebuffer on the PC machine,
/// for one) claim zero frames: the boot protocol already typed their
/// memory as non-usable. The reservation is recorded all the same, so
/// the ktest checks see the full picture.
fn claim(
    bitmap: &mut BitmapPfa<'static>,
    table: &mut Reservations,
    base: u64,
    len: u64,
    what: &str,
) {
    let range = PhysRange { base, len };
    let claimed = bitmap.reserve_range(base, len);
    let total_frames = if len == 0 {
        0
    } else {
        (base + len - 1) / FRAME_SIZE - base / FRAME_SIZE + 1
    };
    table.push(range);
    klog!(
        "pmm: reserved {} at {:#x}+{:#x}: {} of {} frame(s) inside the span",
        what,
        base,
        len,
        claimed,
        total_frames
    );
}

/// Runs `f` with the allocator, the region list and the reservation
/// table. `None` when the allocator never made it through boot.
pub fn with_pmm<R>(
    f: impl FnOnce(&mut BitmapPfa<'static>, &RegionList, Reservations) -> R,
) -> Option<R> {
    let regions = REGIONS.lock();
    let regions = regions.as_ref()?;
    let mut pmm = PMM.lock();
    let pmm = pmm.as_mut()?;
    let reservations = RESERVATIONS.lock();
    Some(f(pmm, regions, *reservations))
}

/// Free-frame count right after boot, before any ktest check ran.
pub fn baseline_free() -> Option<u64> {
    let value = BASELINE_FREE.load(Ordering::Relaxed);
    (value != u64::MAX).then_some(value)
}

/// The memory facts the `sysinfo` ABI serves: (total, free) frames.
/// Total counts every usable frame the memory map offered, free is the
/// live allocator's count - the pair the fetch panel and a libc's
/// sysinfo report as totalram/freeram.
pub fn memory_facts() -> (u64, u64) {
    with_pmm(|bitmap, regions, _| (regions.frame_count(), bitmap.free_count())).unwrap_or((0, 0))
}

/// Re-captures the free-frame baseline.
///
/// Permanent claims made after `init` - the heap's frames, its page
/// tables, the scratch page - are part of boot setup, not leaks. The
/// vmem boot calls this once its own reservations are in, so the
/// pmm-no-leak check compares against the settled state.
pub fn refresh_baseline() {
    if let Some(free) = with_pmm(|bitmap, _, _| bitmap.free_count()) {
        BASELINE_FREE.store(free, Ordering::Relaxed);
    }
}

/// Allocates a physically contiguous frame run for the DMA regions the
/// virtio driver needs: rings and bounce buffers the devices write
/// directly. Permanent kernel state, claimed at boot before any
/// baseline - a `None` means the map is too fragmented to carry it.
pub fn alloc_contiguous(count: u64) -> Option<u64> {
    with_pmm(|bitmap, _, _| bitmap.alloc_contiguous(count)).and_then(|result| result.ok())
}
