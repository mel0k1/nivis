use core::sync::atomic::{AtomicU64, Ordering};

use super::{PmmError, RegionList, FRAME_SIZE};

#[derive(Debug)]
pub struct BitmapPfa<'a> {
    base_frame: u64,
    span_frames: u64,
    words: &'a [AtomicU64],
    regions: RegionList,
    free_count: u64,
}

impl<'a> BitmapPfa<'a> {
    pub const fn words_needed(span_frames: u64) -> u64 {
        span_frames.div_ceil(64)
    }

    pub fn new(
        base_frame: u64,
        span_frames: u64,
        words: &'a [AtomicU64],
        regions: RegionList,
    ) -> Result<Self, PmmError> {
        if (words.len() as u64) < Self::words_needed(span_frames) {
            return Err(PmmError::BitmapTooSmall);
        }
        let span_end = base_frame + span_frames;
        for region in regions.iter() {
            if region.first_frame() < base_frame || region.last_frame() >= span_end {
                return Err(PmmError::InvalidRegion);
            }
        }
        for word in words {
            word.store(u64::MAX, Ordering::Relaxed);
        }
        let mut free_count = 0;
        for region in regions.iter() {
            for frame in region.first_frame()..=region.last_frame() {
                Self::mark(words, base_frame, frame, true);
                free_count += 1;
            }
        }
        Ok(Self {
            base_frame,
            span_frames,
            words,
            regions,
            free_count,
        })
    }

    pub const fn base_frame(&self) -> u64 {
        self.base_frame
    }

    pub const fn span_frames(&self) -> u64 {
        self.span_frames
    }

    pub const fn free_count(&self) -> u64 {
        self.free_count
    }

    pub const fn used_count(&self) -> u64 {
        self.span_frames - self.free_count
    }

    pub const fn regions(&self) -> &RegionList {
        &self.regions
    }

    pub fn alloc_frame(&mut self) -> Result<u64, PmmError> {
        let words = Self::words_needed(self.span_frames) as usize;
        for word_index in 0..words {
            let word = self.words[word_index].load(Ordering::Relaxed);
            if word == u64::MAX {
                continue;
            }
            let bit = word.trailing_ones() as u64;
            let frame = self.base_frame + word_index as u64 * 64 + bit;
            if frame >= self.base_frame + self.span_frames {
                return Err(PmmError::OutOfFrames);
            }
            self.words[word_index].fetch_or(1 << bit, Ordering::Relaxed);
            self.free_count -= 1;
            return Ok(frame);
        }
        Err(PmmError::OutOfFrames)
    }

    pub fn alloc_contiguous(&mut self, count: u64) -> Result<u64, PmmError> {
        if count == 0 {
            return Err(PmmError::InvalidArgument);
        }
        let span_end = self.base_frame + self.span_frames;
        let mut run_start = None;
        let mut run_len = 0;
        let mut frame = self.base_frame;
        while frame < span_end {
            if self.bit(frame).unwrap_or(true) {
                run_start = None;
                run_len = 0;
                let offset = frame - self.base_frame;
                let word = self.words[(offset / 64) as usize].load(Ordering::Relaxed);
                let tail_mask = u64::MAX << (offset % 64);
                if word & tail_mask == tail_mask {
                    let next = (offset / 64 + 1) * 64 + self.base_frame;
                    if next >= span_end {
                        break;
                    }
                    frame = next;
                } else {
                    frame += 1;
                }
            } else {
                if run_start.is_none() {
                    run_start = Some(frame);
                }
                run_len += 1;
                if run_len == count {
                    let start = run_start.unwrap();
                    for f in start..start + count {
                        self.set_bit(f, true);
                    }
                    self.free_count -= count;
                    return Ok(start);
                }
                frame += 1;
            }
        }
        Err(PmmError::OutOfFramesContiguous)
    }

    pub fn free_frame(&mut self, frame: u64) -> Result<(), PmmError> {
        if frame < self.base_frame || frame >= self.base_frame + self.span_frames {
            return Err(PmmError::NotManaged);
        }
        if !self.regions.contains_frame(frame) {
            return Err(PmmError::NotManaged);
        }
        if self.set_bit(frame, false).is_none() {
            return Err(PmmError::DoubleFree);
        }
        self.free_count += 1;
        Ok(())
    }

    pub fn reserve_range(&mut self, base: u64, length: u64) -> u64 {
        if length == 0 {
            return 0;
        }
        let span_end = self.base_frame + self.span_frames;
        let first = (base / FRAME_SIZE).max(self.base_frame);
        let end = base
            .saturating_add(length)
            .div_ceil(FRAME_SIZE)
            .min(span_end);
        let mut claimed = 0;
        for frame in first..end {
            if self.set_bit(frame, true).is_some() {
                claimed += 1;
            }
        }
        self.free_count -= claimed;
        claimed
    }

    pub fn is_used(&self, frame: u64) -> Option<bool> {
        self.bit(frame)
    }

    fn bit(&self, frame: u64) -> Option<bool> {
        let offset = frame.checked_sub(self.base_frame)?;
        if offset >= self.span_frames {
            return None;
        }
        let word = self.words[(offset / 64) as usize].load(Ordering::Relaxed);
        Some(word & (1 << (offset % 64)) != 0)
    }

    fn set_bit(&self, frame: u64, used: bool) -> Option<()> {
        let offset = frame.checked_sub(self.base_frame)?;
        if offset >= self.span_frames {
            return None;
        }
        let mask = 1u64 << (offset % 64);
        let word = &self.words[(offset / 64) as usize];
        let changed = if used {
            (word.fetch_or(mask, Ordering::Relaxed) & mask) == 0
        } else {
            (word.fetch_and(!mask, Ordering::Relaxed) & mask) != 0
        };
        changed.then_some(())
    }

    fn mark(words: &'a [AtomicU64], base_frame: u64, frame: u64, free: bool) {
        let offset = frame - base_frame;
        let mask = 1u64 << (offset % 64);
        let word = &words[(offset / 64) as usize];
        if free {
            word.fetch_and(!mask, Ordering::Relaxed);
        } else {
            word.fetch_or(mask, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicU64;

    use super::*;

    const SPAN: u64 = 256;

    struct Harness {
        bitmap: BitmapPfa<'static>,
    }

    impl Harness {
        fn with_regions(regions: RegionList) -> Self {
            let base_frame = regions.first_frame().unwrap();
            let span = regions.end_frame().unwrap() - base_frame;
            let words = BitmapPfa::words_needed(span) as usize;
            let storage = Box::leak(
                (0..words)
                    .map(|_| AtomicU64::new(0))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            let bitmap =
                BitmapPfa::new(base_frame, span, storage, regions).expect("bitmap sized right");
            Self { bitmap }
        }

        fn plain() -> Self {
            Self::with_regions(RegionList::sanitize(&[(0x0, SPAN * FRAME_SIZE)]).unwrap())
        }
    }

    #[test]
    fn fresh_bitmap_is_all_free() {
        let harness = Harness::plain();
        assert_eq!(harness.bitmap.free_count(), SPAN);
        assert_eq!(harness.bitmap.used_count(), 0);
    }

    #[test]
    fn alloc_hands_lowest_frame_first() {
        let mut harness = Harness::plain();
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), 0);
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), 1);
        harness.bitmap.free_frame(0).unwrap();
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), 0);
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), 2);
    }

    #[test]
    fn alloc_exhausts_then_reports() {
        let mut harness = Harness::plain();
        for _ in 0..SPAN {
            assert!(harness.bitmap.alloc_frame().is_ok());
        }
        assert_eq!(
            harness.bitmap.alloc_frame().unwrap_err(),
            PmmError::OutOfFrames
        );
        assert_eq!(harness.bitmap.free_count(), 0);
    }

    #[test]
    fn frame_is_handed_out_exactly_once() {
        let mut harness = Harness::plain();
        let mut seen = [false; 256];
        for _ in 0..SPAN {
            let frame = harness.bitmap.alloc_frame().unwrap() as usize;
            assert!(!seen[frame], "frame {frame} handed out twice");
            seen[frame] = true;
        }
        assert!(harness.bitmap.alloc_frame().is_err());
    }

    #[test]
    fn free_then_alloc_returns_the_same_frame() {
        let mut harness = Harness::plain();
        let frame = harness.bitmap.alloc_frame().unwrap();
        harness.bitmap.free_frame(frame).unwrap();
        assert_eq!(harness.bitmap.free_count(), SPAN);
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), frame);
    }

    #[test]
    fn double_free_is_rejected() {
        let mut harness = Harness::plain();
        let frame = harness.bitmap.alloc_frame().unwrap();
        assert!(harness.bitmap.free_frame(frame).is_ok());
        let free_before = harness.bitmap.free_count();
        assert_eq!(
            harness.bitmap.free_frame(frame).unwrap_err(),
            PmmError::DoubleFree
        );
        assert_eq!(harness.bitmap.free_count(), free_before);
    }

    #[test]
    fn foreign_frames_are_not_managed() {
        let mut harness = Harness::plain();
        assert_eq!(
            harness.bitmap.free_frame(SPAN + 10).unwrap_err(),
            PmmError::NotManaged
        );
        assert_eq!(
            harness.bitmap.free_frame(u64::MAX).unwrap_err(),
            PmmError::NotManaged
        );
    }

    #[test]
    fn contiguous_run_is_contiguous() {
        let mut harness = Harness::plain();
        let start = harness.bitmap.alloc_contiguous(16).unwrap();
        for offset in 0..16 {
            assert_eq!(harness.bitmap.is_used(start + offset), Some(true));
        }
        assert_eq!(harness.bitmap.free_count(), SPAN - 16);
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), start + 16);
    }

    #[test]
    fn contiguous_free_and_realloc_reuses_the_run() {
        let mut harness = Harness::plain();
        let start = harness.bitmap.alloc_contiguous(8).unwrap();
        for offset in 0..8 {
            harness.bitmap.free_frame(start + offset).unwrap();
        }
        assert_eq!(harness.bitmap.alloc_contiguous(8).unwrap(), start);
    }

    #[test]
    fn contiguous_needs_a_full_free_run() {
        let regions = RegionList::sanitize(&[(0x0, 3 * FRAME_SIZE)]).unwrap();
        let mut harness = Harness::with_regions(regions);
        let a = harness.bitmap.alloc_frame().unwrap();
        let b = harness.bitmap.alloc_frame().unwrap();
        let c = harness.bitmap.alloc_frame().unwrap();
        harness.bitmap.free_frame(b).unwrap();
        assert_eq!(
            harness.bitmap.alloc_contiguous(2).unwrap_err(),
            PmmError::OutOfFramesContiguous
        );
        harness.bitmap.free_frame(a).unwrap();
        harness.bitmap.free_frame(c).unwrap();
        assert_eq!(harness.bitmap.alloc_contiguous(2).unwrap(), 0);
    }

    #[test]
    fn zero_length_run_is_invalid() {
        let mut harness = Harness::plain();
        assert_eq!(
            harness.bitmap.alloc_contiguous(0).unwrap_err(),
            PmmError::InvalidArgument
        );
    }

    #[test]
    fn holes_between_regions_stay_reserved() {
        let regions =
            RegionList::sanitize(&[(0x0, 4 * FRAME_SIZE), (8 * FRAME_SIZE, 4 * FRAME_SIZE)])
                .unwrap();
        let mut harness = Harness::with_regions(regions);
        assert_eq!(harness.bitmap.span_frames(), 12);
        assert_eq!(harness.bitmap.free_count(), 8);
        assert_eq!(harness.bitmap.is_used(4), Some(true));
        assert_eq!(harness.bitmap.is_used(7), Some(true));
        assert_eq!(harness.bitmap.is_used(8), Some(false));
        assert_eq!(
            harness.bitmap.free_frame(5).unwrap_err(),
            PmmError::NotManaged
        );
    }

    #[test]
    fn reserve_range_claims_touched_frames() {
        let mut harness = Harness::plain();
        let claimed = harness
            .bitmap
            .reserve_range(2 * FRAME_SIZE + 100, 2 * FRAME_SIZE + 50);
        assert_eq!(claimed, 3);
        assert_eq!(harness.bitmap.free_count(), SPAN - 3);
        let again = harness.bitmap.reserve_range(2 * FRAME_SIZE, FRAME_SIZE);
        assert_eq!(again, 0);
        assert_eq!(harness.bitmap.free_count(), SPAN - 3);
    }

    #[test]
    fn reserve_outside_span_claims_nothing() {
        let mut harness = Harness::plain();
        assert_eq!(
            harness.bitmap.reserve_range(SPAN * FRAME_SIZE, FRAME_SIZE),
            0
        );
        assert_eq!(harness.bitmap.reserve_range(0, 0), 0);
        assert_eq!(harness.bitmap.free_count(), SPAN);
    }

    #[test]
    fn undersized_storage_is_rejected() {
        let regions = RegionList::sanitize(&[(0x0, SPAN * FRAME_SIZE)]).unwrap();
        let words: Vec<AtomicU64> = (0..2).map(|_| AtomicU64::new(0)).collect();
        assert_eq!(
            BitmapPfa::new(0, SPAN, &words, regions).unwrap_err(),
            PmmError::BitmapTooSmall
        );
    }

    #[test]
    fn alloc_skips_full_words_fast() {
        let mut harness = Harness::plain();
        for _ in 0..100 {
            assert!(harness.bitmap.alloc_frame().is_ok());
        }
        assert_eq!(harness.bitmap.free_count(), SPAN - 100);
        assert_eq!(harness.bitmap.alloc_frame().unwrap(), 100);
    }
}
