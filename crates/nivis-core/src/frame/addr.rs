use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysAddr(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtAddr(u64);

impl PhysAddr {
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn is_aligned_to(self, align: u64) -> bool {
        self.0 & (align - 1) == 0
    }

    pub const fn page_offset(self) -> u64 {
        self.0 & 0xfff
    }
}

impl VirtAddr {
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn is_aligned_to(self, align: u64) -> bool {
        self.0 & (align - 1) == 0
    }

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
        let phys = PhysAddr::new(42);
        let virt = VirtAddr::new(42);
        assert_eq!(phys, PhysAddr::new(42));
        assert_eq!(virt, VirtAddr::new(42));
    }
}
