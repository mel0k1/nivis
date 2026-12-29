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

const HEAP_PAGES: u64 = 16 * 1024;

const UPPER_HALF_BASE: u64 = 0xffff_8000_0000_0000;

const KERNEL_SLOT: usize = 511;

const SLOT_SEARCH_START: usize = 256;

static KERNEL_HEAP: SpinLock<Option<FreeListHeap>> = SpinLock::new(None);

static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);
static PML4_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);
static HEAP_BASE: AtomicU64 = AtomicU64::new(0);
static SCRATCH_VIRT: AtomicU64 = AtomicU64::new(0);
static SCRATCH_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);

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

pub(crate) fn checked_backend() -> KernelBackend {
    KernelBackend
}

pub(crate) fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Relaxed)
}

pub fn init(hhdm_offset: u64) {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Relaxed);

    enable_nxe();

    let limine_pml4 = cr3_read() / FRAME_SIZE;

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

    let slot = {
        let root = mapper.root_entries().expect("own root table is readable");
        (SLOT_SEARCH_START..KERNEL_SLOT)
            .rev()
            .find(|&index| root[index] == 0)
            .unwrap_or_else(|| panic!("vmem: no free PML4 slot below the kernel's for the heap"))
    };
    let heap_base = ((slot as u64) << 39) | UPPER_HALF_BASE;
    HEAP_BASE.store(heap_base, Ordering::Relaxed);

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

    pmem::refresh_baseline();

    let probe = alloc::boxed::Box::new(0x5e1fu64);
    klog!("vmem: heap alive, first box holds {:#x}", *probe);
}

fn heap_mib() -> u64 {
    HEAP_PAGES * FRAME_SIZE / (1024 * 1024)
}

pub fn kernel_pml4() -> Option<u64> {
    let frame = PML4_FRAME.load(Ordering::Relaxed);
    (frame != u64::MAX).then_some(frame)
}

pub fn with_mapper<R>(f: impl FnOnce(&mut Mapper<'_>) -> R) -> Option<R> {
    let pml4 = PML4_FRAME.load(Ordering::Relaxed);
    if pml4 == u64::MAX {
        return None;
    }
    let mut backend = KernelBackend;
    let mut mapper = Mapper::at_root(&mut backend, pml4);
    Some(f(&mut mapper))
}

pub fn heap_base() -> Option<VirtAddr> {
    let base = HEAP_BASE.load(Ordering::Relaxed);
    (base != 0).then_some(VirtAddr::new(base))
}

pub fn scratch_virt() -> Option<VirtAddr> {
    let virt = SCRATCH_VIRT.load(Ordering::Relaxed);
    (virt != 0).then_some(VirtAddr::new(virt))
}

pub fn scratch_frame() -> Option<u64> {
    let frame = SCRATCH_FRAME.load(Ordering::Relaxed);
    (frame != u64::MAX).then_some(frame)
}

pub fn heap_used() -> Option<usize> {
    KERNEL_HEAP.lock().as_ref().map(FreeListHeap::used_bytes)
}

pub fn heap_live_diagnosis() -> Option<([usize; 11], usize)> {
    KERNEL_HEAP
        .lock()
        .as_ref()
        .map(|heap| heap.live_diagnosis())
}

pub fn heap_allocated() -> Option<usize> {
    KERNEL_HEAP
        .lock()
        .as_ref()
        .map(FreeListHeap::allocated_bytes)
}

pub fn heap_free_bytes() -> Option<usize> {
    KERNEL_HEAP.lock().as_ref().map(FreeListHeap::free_bytes)
}

pub fn heap_capacity() -> Option<usize> {
    KERNEL_HEAP.lock().as_ref().map(FreeListHeap::capacity)
}

struct KernelAlloc;

#[global_allocator]
static GLOBAL_ALLOCATOR: KernelAlloc = KernelAlloc;

unsafe impl GlobalAlloc for KernelAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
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
