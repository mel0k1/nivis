//! Virtual memory boot: kernel page tables, then the heap.
//!
//! Boot order, straight from roadmap phase 2:
//!
//! 1. EFER.NXE goes on, so no-execute mappings are honored;
//! 2. a fresh PML4 clones the upper half of the boot protocol's tables -
//!    kernel, HHDM and framebuffer mappings survive the CR3 switch
//!    untouched, the lower half starts empty;
//! 3. the heap region is mapped page by page into a free PML4 slot, with
//!    a scratch page beside it for the paging checks;
//! 4. CR3 switches to the kernel's own tables;
//! 5. the mapped region becomes a [`FreeListHeap`] behind the global
//!    allocator, and the first `Box` proves it alive.
//!
//! Everything here stays safe Rust: table access goes through the frame
//! (`phys_slice_mut`, `virt_slice_mut`), frame allocation through the
//! physical allocator, and the only `unsafe` left is the two boundary
//! borrows plus the `GlobalAlloc` implementation contract.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_core::frame::sync::SpinLock;
use nivis_core::frame::{
    VirtAddr, cr3_read, cr3_write, enable_nxe, phys_slice_mut, virt_slice_mut,
};
use nivis_core::mm::heap::FreeListHeap;
use nivis_core::mm::paging::{Flags, Mapper, PagingBackend, PagingError};
use nivis_core::mm::{FRAME_SIZE, PmmError, addr_of_frame};

use crate::pmem;

/// Heap size: 64 MiB is generous for boot, small against a gigabyte.
const HEAP_PAGES: u64 = 16 * 1024;

/// Canonical upper half: PML4 slots 256..511 live under this base.
const UPPER_HALF_BASE: u64 = 0xffff_8000_0000_0000;

/// The PML4 slot the boot protocol maps the kernel in.
const KERNEL_SLOT: usize = 511;

/// Heap placement: the highest slot below the kernel's that the boot
/// protocol left empty. With 1 GiB of RAM that is slot 510; the scan
/// finds it, nothing here assumes it.
const SLOT_SEARCH_START: usize = 256;

/// The heap, once `init` has run; `None` until then, so early
/// allocations fail loudly instead of scribbling over unmapped memory.
static KERNEL_HEAP: SpinLock<Option<FreeListHeap>> = SpinLock::new(None);

static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);
static PML4_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);
static HEAP_BASE: AtomicU64 = AtomicU64::new(0);
static SCRATCH_VIRT: AtomicU64 = AtomicU64::new(0);
static SCRATCH_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);

/// Serves the mapper from the kernel's own state: frames from the
/// physical allocator, tables through the frame's checked HHDM window.
///
/// Address-space generic: the mapper it feeds may walk any root, so the
/// user ray reuses it for process tables as well.
pub(crate) struct KernelBackend;

impl PagingBackend for KernelBackend {
    fn alloc_frame(&mut self) -> Result<u64, PmmError> {
        pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame()).unwrap_or(Err(PmmError::OutOfFrames))
    }

    fn table(&mut self, frame: u64) -> Result<&mut [u64; 512], PagingError> {
        let hhdm = HHDM_OFFSET.load(Ordering::Relaxed);
        let slice = phys_slice_mut::<u64>(addr_of_frame(frame), 512, hhdm)
            .map_err(|_| PagingError::InvalidArgument)?;
        slice.try_into().map_err(|_| PagingError::InvalidArgument)
    }
}

/// A fresh backend over the same primitives as boot.
pub(crate) fn checked_backend() -> KernelBackend {
    KernelBackend
}

/// The HHDM offset, for rays that build on the checked window.
pub(crate) fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Relaxed)
}

/// Boots the memory-management layer: own tables, then the heap.
///
/// Panics on anything the kernel cannot recover from: without working
/// tables or a heap there is no way forward, and the panic handler makes
/// the reason visible instead of hanging the machine silently.
pub fn init(hhdm_offset: u64) {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Relaxed);

    // Bit 63 in an entry reads as a reserved-bit violation until NXE is
    // on, so the flag flips before the first no-execute mapping.
    enable_nxe();

    let limine_pml4 = cr3_read() / FRAME_SIZE;

    // The kernel's own tables: a zeroed PML4, upper half cloned from the
    // boot tables so the switch keeps kernel, HHDM and framebuffer alive.
    let mut backend = KernelBackend;
    let mut mapper = match Mapper::new(&mut backend) {
        Ok(mapper) => mapper,
        Err(err) => panic!("vmem: no frame for the root page table: {err:?}"),
    };
    {
        let boot_tables = match phys_slice_mut::<u64>(addr_of_frame(limine_pml4), 512, hhdm_offset)
        {
            Ok(tables) => tables,
            Err(err) => panic!("vmem: boot tables unreachable through hhdm: {err:?}"),
        };
        let boot_tables: &mut [u64; 512] = boot_tables
            .try_into()
            .expect("boot table slice is one frame");
        let root = mapper.root_entries().expect("own root table is readable");
        root[256..512].copy_from_slice(&boot_tables[256..512]);
    }

    // Heap slot: the highest free PML4 entry below the kernel's. Scanning
    // instead of hardcoding keeps the boot honest about what Limine maps.
    let slot = {
        let root = mapper.root_entries().expect("own root table is readable");
        (SLOT_SEARCH_START..KERNEL_SLOT)
            .rev()
            .find(|&index| root[index] == 0)
            .unwrap_or_else(|| panic!("vmem: no free PML4 slot below the kernel's for the heap"))
    };
    let heap_base = ((slot as u64) << 39) | UPPER_HALF_BASE;
    HEAP_BASE.store(heap_base, Ordering::Relaxed);

    // Map the heap pages: each page gets its own frame, the walk creates
    // the intermediate tables on demand. No page may be marked executable.
    let heap_flags = Flags::WRITABLE.union(Flags::NO_EXECUTE);
    for page in 0..HEAP_PAGES {
        let frame = match pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame()) {
            Some(Ok(frame)) => frame,
            _ => panic!("vmem: out of frames mapping the {} MiB heap", heap_mib()),
        };
        let virt = VirtAddr::new(heap_base + page * FRAME_SIZE);
        if let Err(err) = mapper.map_frame(virt, frame, heap_flags) {
            panic!("vmem: heap map failed at page {page}: {err:?}");
        }
    }

    // One scratch page beside the heap for the paging ktest checks: mapped
    // at boot, so the checks never allocate a frame of their own.
    let scratch_frame = match pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame()) {
        Some(Ok(frame)) => frame,
        _ => panic!("vmem: no frame for the paging scratch page"),
    };
    let scratch_virt = VirtAddr::new(heap_base + HEAP_PAGES * FRAME_SIZE);
    if let Err(err) = mapper.map_frame(scratch_virt, scratch_frame, heap_flags) {
        panic!("vmem: scratch page map failed: {err:?}");
    }
    SCRATCH_VIRT.store(scratch_virt.as_u64(), Ordering::Relaxed);
    SCRATCH_FRAME.store(scratch_frame, Ordering::Relaxed);

    // The switch: from here the kernel walks its own tables.
    cr3_write(addr_of_frame(mapper.pml4_frame()).as_u64());
    PML4_FRAME.store(mapper.pml4_frame(), Ordering::Relaxed);
    klog!(
        "vmem: own tables at frame {}, {} MiB heap at {:#x} (PML4 slot {}), cr3 now {:#x}",
        mapper.pml4_frame(),
        heap_mib(),
        heap_base,
        slot,
        cr3_read()
    );

    // The heap over the freshly mapped region. The checked frame borrow is
    // the one unsafe step; the allocator itself is safe code over a slice.
    let memory =
        match virt_slice_mut::<u8>(VirtAddr::new(heap_base), (HEAP_PAGES * FRAME_SIZE) as usize) {
            Ok(memory) => memory,
            Err(err) => panic!("vmem: heap region not addressable: {err:?}"),
        };
    let heap = match FreeListHeap::new(memory) {
        Ok(heap) => heap,
        Err(err) => panic!("vmem: heap region unusable: {err:?}"),
    };
    *KERNEL_HEAP.lock() = Some(heap);

    // The permanent claims above are boot, not leaks: the no-leak checks
    // compare against this baseline.
    pmem::refresh_baseline();

    // First allocation of the kernel's life, through #[global_allocator].
    let probe = alloc::boxed::Box::new(0x5e1fu64);
    klog!("vmem: heap alive, first box holds {:#x}", *probe);
}

/// Frames the heap region covers, in MiB, for the journal lines.
fn heap_mib() -> u64 {
    HEAP_PAGES * FRAME_SIZE / (1024 * 1024)
}

/// Frame number of the kernel's own PML4, once `init` has run.
///
/// Every kernel thread runs under these tables; user address spaces
/// clone their upper half from here, and the scheduler compares against
/// this root to decide whether a CR3 switch is due.
pub fn kernel_pml4() -> Option<u64> {
    let frame = PML4_FRAME.load(Ordering::Relaxed);
    (frame != u64::MAX).then_some(frame)
}

/// Runs `f` with a mapper over the kernel's own tables. `None` until
/// `init` has switched CR3.
pub fn with_mapper<R>(f: impl FnOnce(&mut Mapper<'_>) -> R) -> Option<R> {
    let pml4 = PML4_FRAME.load(Ordering::Relaxed);
    if pml4 == u64::MAX {
        return None;
    }
    let mut backend = KernelBackend;
    let mut mapper = Mapper::at_root(&mut backend, pml4);
    Some(f(&mut mapper))
}

/// The virtual address the kernel heap lives at.
pub fn heap_base() -> Option<VirtAddr> {
    let base = HEAP_BASE.load(Ordering::Relaxed);
    (base != 0).then_some(VirtAddr::new(base))
}

/// The scratch page beside the heap, mapped at boot for the checks.
pub fn scratch_virt() -> Option<VirtAddr> {
    let virt = SCRATCH_VIRT.load(Ordering::Relaxed);
    (virt != 0).then_some(VirtAddr::new(virt))
}

/// The physical frame behind the scratch page.
pub fn scratch_frame() -> Option<u64> {
    let frame = SCRATCH_FRAME.load(Ordering::Relaxed);
    (frame != u64::MAX).then_some(frame)
}

/// Payload bytes currently handed out; zero means nothing leaks.
pub fn heap_used() -> Option<usize> {
    KERNEL_HEAP.lock().as_ref().map(FreeListHeap::used_bytes)
}

/// The heap's live-block histogram and free-list length, for the
/// no-leak check's failure report.
pub fn heap_live_diagnosis() -> Option<([usize; 11], usize)> {
    KERNEL_HEAP
        .lock()
        .as_ref()
        .map(|heap| heap.live_diagnosis())
}

/// Bytes inside live blocks, headers and padding included.
pub fn heap_allocated() -> Option<usize> {
    KERNEL_HEAP
        .lock()
        .as_ref()
        .map(FreeListHeap::allocated_bytes)
}

/// Bytes back in the free list.
pub fn heap_free_bytes() -> Option<usize> {
    KERNEL_HEAP.lock().as_ref().map(FreeListHeap::free_bytes)
}

/// Size of the whole heap region.
pub fn heap_capacity() -> Option<usize> {
    KERNEL_HEAP.lock().as_ref().map(FreeListHeap::capacity)
}

/// The kernel global allocator: one [`FreeListHeap`] behind the frame
/// spinlock, over the region `init` mapped.
struct KernelAlloc;

#[global_allocator]
static GLOBAL_ALLOCATOR: KernelAlloc = KernelAlloc;

unsafe impl GlobalAlloc for KernelAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // GlobalAlloc contract: null means "not now". The heap hands out
        // pointers into its own mapped region only, and zero-size
        // layouts are normalized inside FreeListHeap.
        let mut heap = KERNEL_HEAP.lock();
        match heap.as_mut() {
            Some(heap) => match heap.alloc(layout) {
                Ok(ptr) => ptr,
                Err(_) => ptr::null_mut(),
            },
            None => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // GlobalAlloc leaves bad pointers as undefined behaviour; the heap
        // still validates them, and a kernel that frees foreign memory
        // deserves a loud stop rather than silent corruption.
        let mut heap = KERNEL_HEAP.lock();
        match heap.as_mut() {
            Some(heap) => {
                if let Err(err) = heap.free(ptr) {
                    panic!("heap: bad free at {ptr:p}: {err}");
                }
            }
            None => panic!("heap: dealloc before vmem::init"),
        }
    }
}
