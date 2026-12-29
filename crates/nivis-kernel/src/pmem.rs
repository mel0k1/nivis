use core::sync::atomic::{AtomicU64, Ordering};

use limine::memmap;

use nivis_core::frame::phys_slice_mut;
use nivis_core::frame::sync::SpinLock;
use nivis_core::mm::{BitmapPfa, BumpPfa, FRAME_SIZE, RegionList, addr_of_frame};

const WORD_CAP: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRange {
    pub base: u64,
    pub len: u64,
}

impl PhysRange {
    pub fn contains_frame(self, frame: u64) -> bool {
        let first = self.base / FRAME_SIZE;
        let last = (self.base + self.len - 1) / FRAME_SIZE;
        frame >= first && frame <= last
    }
}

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

    pub fn ranges(&self) -> impl Iterator<Item = PhysRange> + '_ {
        self.ranges[..self.count].iter().map(|slot| slot.unwrap())
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn contains_frame(&self, frame: u64) -> bool {
        self.ranges().any(|range| range.contains_frame(frame))
    }
}

static REGIONS: SpinLock<Option<RegionList>> = SpinLock::new(None);

static PMM: SpinLock<Option<BitmapPfa<'static>>> = SpinLock::new(None);

static RESERVATIONS: SpinLock<Reservations> = SpinLock::new(Reservations::new());

static BASELINE_FREE: AtomicU64 = AtomicU64::new(u64::MAX);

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

    let mut bitmap = match BitmapPfa::new(plan.base_frame, plan.span_frames, words, regions) {
        Ok(bitmap) => bitmap,
        Err(err) => panic!("bitmap init failed: {err:?}"),
    };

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

pub fn baseline_free() -> Option<u64> {
    let value = BASELINE_FREE.load(Ordering::Relaxed);
    (value != u64::MAX).then_some(value)
}

pub fn memory_facts() -> (u64, u64) {
    with_pmm(|bitmap, regions, _| (regions.frame_count(), bitmap.free_count())).unwrap_or((0, 0))
}

pub fn refresh_baseline() {
    if let Some(free) = with_pmm(|bitmap, _, _| bitmap.free_count()) {
        BASELINE_FREE.store(free, Ordering::Relaxed);
    }
}

pub fn alloc_contiguous(count: u64) -> Option<u64> {
    with_pmm(|bitmap, _, _| bitmap.alloc_contiguous(count)).and_then(|result| result.ok())
}
