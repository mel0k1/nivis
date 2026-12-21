//! The memory ray: physical frames, page tables and the kernel heap.
//!
//! Crystallized in-frame by the flake policy (`Ray::Memory`), so the code
//! lives here and runs inside the kernel address space. Everything in
//! this module is pure logic - no hardware access, no `unsafe`. Table
//! walks and heap blocks work over checked slices, so the whole ray is
//! testable on the host, where firmware structures are replaced by
//! made-up regions.
//!
//! Boot order, as the roadmap phase 2 lays it out:
//!
//! 1. [`RegionList::sanitize`] folds the firmware memory map into clean
//!    usable regions;
//! 2. [`BumpPfa`] serves the first frames, including the storage the
//!    bitmap will need;
//! 3. [`BitmapPfa`] takes over and stays for the kernel's whole life;
//! 4. the kernel clones its page tables ([`paging`]) and maps a heap
//!    region, served by [`FreeListHeap`] behind `GlobalAlloc`.

pub mod bitmap;
pub mod bump;
pub mod heap;
pub mod paging;
pub mod region;
pub mod slab;

use crate::frame::PhysAddr;
pub use bitmap::BitmapPfa;
pub use bump::{BitmapPlan, BumpPfa};
pub use heap::{FreeListHeap, HeapError};
pub use paging::{FaultCode, Flags, Indices, Mapper, PagingBackend, PagingError, WalkStop};
pub use region::{Region, RegionList};

/// Size of one frame: the smallest unit the allocators hand out.
pub const FRAME_SIZE: u64 = 4096;

/// Converts a physical address to its frame number.
pub const fn frame_of(addr: PhysAddr) -> u64 {
    addr.as_u64() / FRAME_SIZE
}

/// Converts a frame number back to the frame's base address.
pub const fn addr_of_frame(frame: u64) -> PhysAddr {
    PhysAddr::new(frame * FRAME_SIZE)
}

/// Everything that can go wrong in the memory ray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmmError {
    /// No free frame left.
    OutOfFrames,
    /// No free run of the requested length.
    OutOfFramesContiguous,
    /// The frame was already free: handed out once, returned twice.
    DoubleFree,
    /// The frame is outside every managed region.
    NotManaged,
    /// The firmware reported more regions than the fixed lists hold.
    TooManyRegions,
    /// A region failed the alignment or ordering checks.
    InvalidRegion,
    /// The bitmap storage does not cover the span.
    BitmapTooSmall,
    /// A zero length or otherwise unusable argument.
    InvalidArgument,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;

    const MIB: u64 = 1024 * 1024;

    /// The full boot lifecycle: bump serves the bitmap storage, then the
    /// bitmap takes over, gets its reservations and starts allocating.
    #[test]
    fn bump_then_bitmap_lifecycle() {
        let regions = RegionList::sanitize(&[(0x0, 8 * MIB), (16 * MIB, 8 * MIB)]).unwrap();

        // Phase one: the bump allocator.
        let mut bump = BumpPfa::new(regions);
        let early = bump.alloc_frame().unwrap();
        assert_eq!(early, 0);

        // The bitmap computes what it needs and takes the storage from
        // the bump allocator.
        let plan = bump.bitmap_plan().unwrap();
        let words = BitmapPfa::words_needed(plan.span_frames) as usize;
        let storage = Box::leak(
            (0..words)
                .map(|_| AtomicU64::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let storage_frames = bump.alloc_contiguous(plan.frame_count()).unwrap();
        let storage_bytes = plan.byte_count() as usize;

        // Phase two: the bitmap takes over, holes pre-reserved.
        let mut bitmap =
            BitmapPfa::new(plan.base_frame, plan.span_frames, storage, regions).unwrap();
        let claimed =
            bitmap.reserve_range(addr_of_frame(storage_frames).as_u64(), storage_bytes as u64);
        assert_eq!(claimed, plan.frame_count());

        // Everything the bump allocator handed out before the switch is
        // lost to the bitmap: it hands the frame out again.
        assert_eq!(bitmap.alloc_frame().unwrap(), 0);
        // The bitmap storage itself is never handed out: reserve_range
        // marked those frames used before the first allocation.
        let next = bitmap.alloc_frame().unwrap();
        assert_ne!(next, storage_frames);

        // Free and re-alloc: no leaks, each frame exactly once.
        bitmap.free_frame(0).unwrap();
        bitmap.free_frame(next).unwrap();
        assert_eq!(
            bitmap.free_count(),
            regions.frame_count() - plan.frame_count()
        );
    }

    #[test]
    fn frame_number_conversions_round_trip() {
        let addr = PhysAddr::new(0x123_4000);
        let frame = frame_of(addr);
        assert_eq!(frame, 0x1234);
        assert_eq!(addr_of_frame(frame), addr);
    }
}
