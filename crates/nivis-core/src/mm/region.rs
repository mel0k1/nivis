//! Physical memory regions as the memory map presents them.
//!
//! The boot protocol hands over raw (base, length) pairs of varying
//! alignment. [`RegionList::sanitize`] turns them into a sorted, merged
//! list of page-aligned regions, so every allocator downstream works with
//! whole 4 KiB frames only.

use core::fmt;

use super::{PmmError, FRAME_SIZE};
use crate::frame::PhysAddr;

/// Capacity of the region list. The x86-64 PC firmware reports a handful
/// of usable ranges; 16 covers every machine we boot on.
pub const MAX_REGIONS: usize = 16;

/// One page-aligned stretch of physical memory, end exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    base: PhysAddr,
    end: PhysAddr,
}

impl Region {
    /// Wraps an already page-aligned range, end exclusive.
    ///
    /// Returns `None` when the range is empty, misaligned or inverted.
    pub const fn try_new(base: PhysAddr, end: PhysAddr) -> Option<Self> {
        if !base.is_aligned_to(FRAME_SIZE)
            || !end.is_aligned_to(FRAME_SIZE)
            || end.as_u64() <= base.as_u64()
        {
            return None;
        }
        Some(Self { base, end })
    }

    /// First address of the region.
    pub const fn base(self) -> PhysAddr {
        self.base
    }

    /// Address one past the last byte of the region.
    pub const fn end(self) -> PhysAddr {
        self.end
    }

    /// Size in bytes.
    pub const fn len(self) -> u64 {
        self.end.as_u64() - self.base.as_u64()
    }

    /// True when the region holds no bytes; sanitized lists never keep
    /// such regions, the check exists for direct construction.
    pub const fn is_empty(self) -> bool {
        self.end.as_u64() == self.base.as_u64()
    }

    /// Number of whole frames the region holds.
    pub const fn frame_count(self) -> u64 {
        self.len() / FRAME_SIZE
    }

    /// Frame number of the first frame in the region.
    pub const fn first_frame(self) -> u64 {
        self.base.as_u64() / FRAME_SIZE
    }

    /// Frame number of the last frame in the region, inclusive.
    pub const fn last_frame(self) -> u64 {
        (self.end.as_u64() - 1) / FRAME_SIZE
    }

    /// True when the frame number falls inside this region.
    pub const fn contains_frame(self, frame: u64) -> bool {
        frame >= self.first_frame() && frame <= self.last_frame()
    }

    /// True when the physical address falls inside this region.
    pub const fn contains_phys(self, addr: PhysAddr) -> bool {
        addr.as_u64() >= self.base.as_u64() && addr.as_u64() < self.end.as_u64()
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}-{:#x}", self.base, self.end)
    }
}

/// Fixed-capacity collection of usable regions, sorted by base.
///
/// The kernel runs without a heap while the allocator boots, so the list
/// is a plain array; the firmware never reports anywhere near the cap.
#[derive(Debug, Clone, Copy)]
pub struct RegionList {
    regions: [Option<Region>; MAX_REGIONS],
    count: usize,
}

impl RegionList {
    pub const fn new() -> Self {
        Self {
            regions: [None; MAX_REGIONS],
            count: 0,
        }
    }

    /// Normalizes raw (base, length) pairs into a clean region list.
    ///
    /// Bases round up and ends round down to frame boundaries, empty
    /// ranges drop out, and the rest is sorted by base with adjacent or
    /// overlapping ranges merged. Fails when more raw or disjoint ranges
    /// arrive than the fixed arrays hold.
    pub fn sanitize(input: &[(u64, u64)]) -> Result<Self, PmmError> {
        // Normalized, still unsorted: (base, end) aligned to frames.
        let mut pairs: [(u64, u64); MAX_REGIONS * 2] = [(0, 0); MAX_REGIONS * 2];
        let mut count = 0;
        for &(base, length) in input {
            // The end rounds down from the raw base: a range never grows
            // past what the firmware declared, only shrinks.
            let aligned_base = base.div_ceil(FRAME_SIZE) * FRAME_SIZE;
            let end = base.saturating_add(length) / FRAME_SIZE * FRAME_SIZE;
            if end <= aligned_base {
                continue;
            }
            if count >= pairs.len() {
                return Err(PmmError::TooManyRegions);
            }
            pairs[count] = (aligned_base, end);
            count += 1;
        }
        pairs[..count].sort_unstable();

        // Merge pass: absorb overlapping and adjacent neighbours.
        let mut merged: [(u64, u64); MAX_REGIONS] = [(0, 0); MAX_REGIONS];
        let mut merged_count = 0;
        for &(base, end) in &pairs[..count] {
            if merged_count > 0 && base <= merged[merged_count - 1].1 {
                let last = &mut merged[merged_count - 1];
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            if merged_count >= MAX_REGIONS {
                return Err(PmmError::TooManyRegions);
            }
            merged[merged_count] = (base, end);
            merged_count += 1;
        }

        let mut list = Self::new();
        for &(base, end) in &merged[..merged_count] {
            let region = Region::try_new(PhysAddr::new(base), PhysAddr::new(end))
                .ok_or(PmmError::InvalidRegion)?;
            list.regions[list.count] = Some(region);
            list.count += 1;
        }
        Ok(list)
    }

    /// The regions, sorted by base.
    pub fn iter(&self) -> impl Iterator<Item = Region> + '_ {
        self.regions[..self.count].iter().map(|slot| slot.unwrap())
    }

    /// How many regions are stored.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when no region is stored.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Total frames across all regions.
    pub fn frame_count(&self) -> u64 {
        self.iter().map(Region::frame_count).sum()
    }

    /// Frame number of the first frame in the first region.
    pub fn first_frame(&self) -> Option<u64> {
        self.iter().next().map(Region::first_frame)
    }

    /// Frame number one past the last frame of the last region.
    pub fn end_frame(&self) -> Option<u64> {
        self.iter().last().map(|r| r.last_frame() + 1)
    }

    /// True when the frame number falls inside any region.
    pub fn contains_frame(&self, frame: u64) -> bool {
        self.iter().any(|r| r.contains_frame(frame))
    }

    /// True when the physical address falls inside any region.
    pub fn contains_phys(&self, addr: PhysAddr) -> bool {
        self.iter().any(|r| r.contains_phys(addr))
    }
}

impl Default for RegionList {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RegionList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for region in self.iter() {
            writeln!(f, "{region}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn sanitize_aligns_and_drops_tiny_ranges() {
        let list = RegionList::sanitize(&[(0x1007, 0x8ff8)]).unwrap();
        // base rounds up to 0x2000, end rounds down from 0x9fff to 0x9000.
        assert_eq!(list.len(), 1);
        let region = list.iter().next().unwrap();
        assert_eq!(region.base(), PhysAddr::new(0x2000));
        assert_eq!(region.end(), PhysAddr::new(0x9000));
        assert_eq!(region.frame_count(), 7);
    }

    #[test]
    fn sanitize_merges_adjacent_and_overlapping() {
        let list = RegionList::sanitize(&[
            (0x0000, 0x30_0000),
            (0x10_0000, 0x20_0000), // overlapping
            (0x30_0000, 0x10_0000), // adjacent
        ])
        .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list.frame_count(), 0x40_0000 / FRAME_SIZE);
    }

    #[test]
    fn sanitize_sorts_by_base() {
        let list = RegionList::sanitize(&[(2 * GIB, GIB), (0x0, 0x9_f000)]).unwrap();
        let bases: Vec<u64> = list.iter().map(|r| r.base().as_u64()).collect();
        assert_eq!(bases, vec![0x0, 2 * GIB]);
    }

    #[test]
    fn sanitize_reports_too_many_regions() {
        // 17 disjoint, non-adjacent ranges cannot fit into the fixed list.
        let input: Vec<(u64, u64)> = (0..17).map(|i| (i * 0x20_0000, 0x10_0000)).collect();
        assert_eq!(
            RegionList::sanitize(&input).unwrap_err(),
            PmmError::TooManyRegions
        );
    }

    #[test]
    fn region_frame_queries() {
        let region = Region::try_new(PhysAddr::new(0x10_0000), PhysAddr::new(0x13_0000)).unwrap();
        assert_eq!(region.first_frame(), 0x100);
        assert_eq!(region.last_frame(), 0x12f);
        assert!(region.contains_frame(0x100));
        assert!(region.contains_frame(0x12f));
        assert!(!region.contains_frame(0x130));
        assert!(!region.contains_frame(0xff));
    }

    #[test]
    fn region_rejects_misaligned_or_empty() {
        assert!(Region::try_new(PhysAddr::new(0x1001), PhysAddr::new(0x2000)).is_none());
        assert!(Region::try_new(PhysAddr::new(0x2000), PhysAddr::new(0x2000)).is_none());
        assert!(Region::try_new(PhysAddr::new(0x3000), PhysAddr::new(0x2000)).is_none());
    }

    #[test]
    fn span_covers_all_regions() {
        let list = RegionList::sanitize(&[(0x0, 0x11_0000), (2 * GIB, GIB)]).unwrap();
        assert_eq!(list.first_frame(), Some(0));
        assert_eq!(list.end_frame(), Some((2 * GIB + GIB) / FRAME_SIZE));
        assert!(list.contains_frame(0x100));
        assert!(list.contains_frame((2 * GIB + 0x2000) / FRAME_SIZE));
        // The hole between the regions is not managed.
        assert!(!list.contains_frame(GIB / FRAME_SIZE));
    }
}
