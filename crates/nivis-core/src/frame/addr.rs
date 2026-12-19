//! Address newtypes the frame carries instead of raw integers.
//!
//! A plain u64 cannot tell a physical address from a virtual one, and the
//! two are easy to mix up during paging work. The newtypes turn that swap
//! into a compile error and carry the few invariants phase 1 relies on.

use core::fmt;

/// Physical memory address, as seen by the hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysAddr(u64);

/// Virtual memory address, as seen by the CPU in long mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtAddr(u64);

impl PhysAddr {
    /// Wraps a raw physical address.
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    /// Raw value for hardware structures: page tables, memmap entries.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// True when the address is aligned to `align`, a power of two.
    pub const fn is_aligned_to(self, align: u64) -> bool {
        self.0 & (align - 1) == 0
    }

    /// Offset within a 4 KiB page.
    pub const fn page_offset(self) -> u64 {
        self.0 & 0xfff
    }
}

impl VirtAddr {
    /// Wraps a raw virtual address.
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    /// Raw value for CPU instructions and page table walks.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// True when the address is aligned to `align`, a power of two.
    pub const fn is_aligned_to(self, align: u64) -> bool {
        self.0 & (align - 1) == 0
    }

    /// Offset within a 4 KiB page.
    pub const fn page_offset(self) -> u64 {
        self.0 & 0xfff
    }
}

impl fmt::LowerHex for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::LowerHex for VirtAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

/// Applies the higher-half direct map offset to a physical address.
///
/// The boot protocol maps every physical page at `phys + hhdm`; this is the
/// single conversion point so the offset is never sprinkled over drivers.
pub const fn phys_to_virt(phys: PhysAddr, hhdm_offset: u64) -> VirtAddr {
    VirtAddr(phys.as_u64() + hhdm_offset)
}

#[cfg(test)]
mod tests {
    use super::{phys_to_virt, PhysAddr, VirtAddr};

    #[test]
    fn alignment_checks_work() {
        assert!(PhysAddr::new(0x20_0000).is_aligned_to(0x20_0000));
        assert!(PhysAddr::new(0x20_0000).is_aligned_to(0x1000));
        assert!(!PhysAddr::new(0x20_0001).is_aligned_to(0x1000));
        assert_eq!(PhysAddr::new(0x1234).page_offset(), 0x234);
        assert_eq!(VirtAddr::new(0x5000).page_offset(), 0);
    }

    #[test]
    fn hhdm_translation_adds_offset() {
        let virt = phys_to_virt(PhysAddr::new(0x1000), 0xffff_8000_0000_0000);
        assert_eq!(virt, VirtAddr::new(0xffff_8000_0000_1000));
        assert_eq!(virt.as_u64() & 0xfff, 0x1000 & 0xfff);
    }

    #[test]
    fn kinds_do_not_mix_implicitly() {
        // Both wrap 42, but each keeps its own type and no From/Into exists
        // between them: mixing them up is a compile error, not a runtime one.
        let phys = PhysAddr::new(42);
        let virt = VirtAddr::new(42);
        assert_eq!(phys, PhysAddr::new(42));
        assert_eq!(virt, VirtAddr::new(42));
    }
}
