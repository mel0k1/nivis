//! Bump allocator: the first physical allocator of the boot.
//!
//! Hands frames out sequentially from the usable regions and never takes
//! them back. That is enough to satisfy the one consumer that runs before
//! the bitmap exists - the bitmap allocator itself, which needs a stretch
//! of contiguous frames for its storage. Once the bitmap is up, the bump
//! allocator retires.

use super::{PmmError, RegionList};

/// Where the bitmap allocator will live and how big it will be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapPlan {
    /// Frame number of the lowest frame the bitmap will manage.
    pub base_frame: u64,
    /// Span the bitmap covers, holes between regions included.
    pub span_frames: u64,
    /// 64-bit words the bitmap needs for the span.
    pub word_count: u64,
}

impl BitmapPlan {
    /// Bytes of storage the bitmap needs.
    pub const fn byte_count(&self) -> u64 {
        self.word_count * 8
    }

    /// Whole frames to reserve for the bitmap storage.
    pub const fn frame_count(&self) -> u64 {
        self.byte_count().div_ceil(super::FRAME_SIZE)
    }
}

/// Sequential frame hand-out over the usable regions.
#[derive(Debug, Clone, Copy)]
pub struct BumpPfa {
    regions: RegionList,
    /// Index of the region the cursor is inside.
    region_index: usize,
    /// Frame number of the next frame to hand out.
    cursor: u64,
}

impl BumpPfa {
    /// Starts the cursor at the first usable frame.
    pub fn new(regions: RegionList) -> Self {
        let cursor = regions.first_frame().unwrap_or(0);
        Self {
            regions,
            region_index: 0,
            cursor,
        }
    }

    /// The regions the allocator works over.
    pub fn regions(&self) -> &RegionList {
        &self.regions
    }

    /// Next frame number without allocating (also `None` when exhausted).
    ///
    /// Scans from the region the cursor is parked in; exhausted regions
    /// ahead of the cursor are skipped on the fly.
    pub fn peek(&self) -> Option<u64> {
        for (index, region) in self.regions.iter().enumerate() {
            if index < self.region_index {
                continue;
            }
            let start = if index == self.region_index {
                self.cursor
            } else {
                region.first_frame()
            };
            if start >= region.first_frame() && start <= region.last_frame() {
                return Some(start);
            }
        }
        None
    }

    /// Hands out the next free frame.
    ///
    /// Never fails softly: an exhausted bump allocator reports
    /// [`PmmError::OutOfFrames`] instead of handing out a frame twice.
    pub fn alloc_frame(&mut self) -> Result<u64, PmmError> {
        let frame = self.peek().ok_or(PmmError::OutOfFrames)?;
        self.cursor = frame + 1;
        Ok(frame)
    }

    /// Hands out `count` contiguous frames from a single region.
    ///
    /// Bump allocation never frees, so a run either fits between the
    /// cursor and the end of the current region, or the cursor jumps to
    /// the start of the next region and tries again there.
    pub fn alloc_contiguous(&mut self, count: u64) -> Result<u64, PmmError> {
        if count == 0 {
            return Err(PmmError::InvalidArgument);
        }
        loop {
            if self.region_index >= self.regions.len() {
                return Err(PmmError::OutOfFramesContiguous);
            }
            let region = self.regions.iter().nth(self.region_index).unwrap();
            if self.cursor + count <= region.last_frame() + 1 {
                let frame = self.cursor;
                self.cursor += count;
                return Ok(frame);
            }
            self.region_index += 1;
            if let Some(next) = self.regions.iter().nth(self.region_index) {
                self.cursor = next.first_frame();
            }
        }
    }

    /// Computes the layout the bitmap allocator will need.
    pub fn bitmap_plan(&self) -> Option<BitmapPlan> {
        let base_frame = self.regions.first_frame()?;
        let span_frames = self.regions.end_frame()? - base_frame;
        Some(BitmapPlan {
            base_frame,
            span_frames,
            word_count: span_frames.div_ceil(64),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn regions() -> RegionList {
        RegionList::sanitize(&[(0x0, 16 * MIB), (32 * MIB, 16 * MIB)]).unwrap()
    }

    #[test]
    fn bump_hands_out_sequential_frames() {
        let mut bump = BumpPfa::new(regions());
        assert_eq!(bump.alloc_frame().unwrap(), 0);
        assert_eq!(bump.alloc_frame().unwrap(), 1);
        assert_eq!(bump.alloc_frame().unwrap(), 2);
    }

    #[test]
    fn bump_skips_the_hole_between_regions() {
        // 4 MiB / 4 KiB = 1024 frames in the first region.
        let regions = RegionList::sanitize(&[(0x0, 4 * MIB), (8 * MIB, 4 * MIB)]).unwrap();
        let mut bump = BumpPfa::new(regions);
        let mut last = 0;
        for _ in 0..1024 {
            last = bump.alloc_frame().unwrap();
        }
        assert_eq!(last, 1023);
        // Next frame belongs to the second region, past the hole.
        assert_eq!(
            bump.alloc_frame().unwrap(),
            (8 * MIB) / super::super::FRAME_SIZE
        );
    }

    #[test]
    fn bump_exhausts_and_reports_out_of_frames() {
        let regions = RegionList::sanitize(&[(0x0, 0x3000)]).unwrap();
        let mut bump = BumpPfa::new(regions);
        assert!(bump.alloc_frame().is_ok());
        assert!(bump.alloc_frame().is_ok());
        assert!(bump.alloc_frame().is_ok());
        assert_eq!(bump.alloc_frame().unwrap_err(), PmmError::OutOfFrames);
    }

    #[test]
    fn bump_contiguous_run_stays_inside_one_region() {
        let mut bump = BumpPfa::new(regions());
        let start = bump.alloc_contiguous(64).unwrap();
        assert_eq!(start, 0);
        for i in 0..64 {
            assert!(bump.regions().contains_frame(start + i));
        }
    }

    #[test]
    fn bump_contiguous_run_jumps_to_next_region() {
        // A run larger than the first region lands in the second one.
        let regions = RegionList::sanitize(&[(0x0, 4 * MIB), (8 * MIB, 16 * MIB)]).unwrap();
        let mut bump = BumpPfa::new(regions);
        let start = bump.alloc_contiguous(4096).unwrap();
        assert_eq!(start, (8 * MIB) / super::super::FRAME_SIZE);
    }

    #[test]
    fn bump_rejects_zero_length_runs() {
        let mut bump = BumpPfa::new(regions());
        assert_eq!(
            bump.alloc_contiguous(0).unwrap_err(),
            PmmError::InvalidArgument
        );
    }

    #[test]
    fn bump_contiguous_reports_when_nothing_fits() {
        let regions = RegionList::sanitize(&[(0x0, 0x10_0000)]).unwrap();
        let mut bump = BumpPfa::new(regions);
        // 256 frames = 1 MiB: fits. The next 257-frame run cannot.
        assert!(bump.alloc_contiguous(256).is_ok());
        assert_eq!(
            bump.alloc_contiguous(257).unwrap_err(),
            PmmError::OutOfFramesContiguous
        );
    }

    #[test]
    fn bitmap_plan_covers_full_span() {
        let bump = BumpPfa::new(regions());
        let plan = bump.bitmap_plan().unwrap();
        assert_eq!(plan.base_frame, 0);
        assert_eq!(plan.span_frames, (48 * MIB) / super::super::FRAME_SIZE);
        assert_eq!(plan.word_count, plan.span_frames.div_ceil(64));
        assert_eq!(plan.frame_count(), plan.byte_count().div_ceil(4096));
    }
}
