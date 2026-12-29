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

pub const FRAME_SIZE: u64 = 4096;

pub const fn frame_of(addr: PhysAddr) -> u64 {
    addr.as_u64() / FRAME_SIZE
}

pub const fn addr_of_frame(frame: u64) -> PhysAddr {
    PhysAddr::new(frame * FRAME_SIZE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmmError {
    OutOfFrames,
    OutOfFramesContiguous,
    DoubleFree,
    NotManaged,
    TooManyRegions,
    InvalidRegion,
    BitmapTooSmall,
    InvalidArgument,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn bump_then_bitmap_lifecycle() {
        let regions = RegionList::sanitize(&[(0x0, 8 * MIB), (16 * MIB, 8 * MIB)]).unwrap();

        let mut bump = BumpPfa::new(regions);
        let early = bump.alloc_frame().unwrap();
        assert_eq!(early, 0);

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

        let mut bitmap =
            BitmapPfa::new(plan.base_frame, plan.span_frames, storage, regions).unwrap();
        let claimed =
            bitmap.reserve_range(addr_of_frame(storage_frames).as_u64(), storage_bytes as u64);
        assert_eq!(claimed, plan.frame_count());

        assert_eq!(bitmap.alloc_frame().unwrap(), 0);
        let next = bitmap.alloc_frame().unwrap();
        assert_ne!(next, storage_frames);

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
