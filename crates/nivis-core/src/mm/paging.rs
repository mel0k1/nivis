use super::{addr_of_frame, PmmError, FRAME_SIZE};
use crate::frame::{PhysAddr, VirtAddr};

pub const TABLE_ENTRIES: usize = 512;

const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

const HUGE_1G: u64 = 1024 * 1024 * 1024;

const HUGE_2M: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags(u64);

impl Flags {
    pub const PRESENT: Flags = Flags(1 << 0);
    pub const WRITABLE: Flags = Flags(1 << 1);
    pub const USER: Flags = Flags(1 << 2);
    pub const WRITE_THROUGH: Flags = Flags(1 << 3);
    pub const NO_CACHE: Flags = Flags(1 << 4);
    pub const ACCESSED: Flags = Flags(1 << 5);
    pub const DIRTY: Flags = Flags(1 << 6);
    pub const HUGE: Flags = Flags(1 << 7);
    pub const GLOBAL: Flags = Flags(1 << 8);
    pub const NO_EXECUTE: Flags = Flags(1 << 63);

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn from_bits(bits: u64) -> Flags {
        Flags(bits)
    }

    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Indices {
    pub pml4: usize,
    pub pdpt: usize,
    pub pd: usize,
    pub pt: usize,
}

impl Indices {
    pub const fn from_virt(virt: VirtAddr) -> Self {
        let a = virt.as_u64();
        Self {
            pml4: ((a >> 39) & 0x1ff) as usize,
            pdpt: ((a >> 30) & 0x1ff) as usize,
            pd: ((a >> 21) & 0x1ff) as usize,
            pt: ((a >> 12) & 0x1ff) as usize,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultCode(u32);

impl FaultCode {
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn protection_violation(self) -> bool {
        self.0 & 1 != 0
    }

    pub const fn write_access(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    pub const fn user_mode(self) -> bool {
        self.0 & (1 << 2) != 0
    }

    pub const fn reserved_bit_violation(self) -> bool {
        self.0 & (1 << 3) != 0
    }

    pub const fn instruction_fetch(self) -> bool {
        self.0 & (1 << 4) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkStop {
    Pml4,
    Pdpt,
    Pd,
    Pt,
}

impl WalkStop {
    pub const fn level(self) -> &'static str {
        match self {
            Self::Pml4 => "PML4",
            Self::Pdpt => "PDPT",
            Self::Pd => "PD",
            Self::Pt => "PT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    OutOfFrames(PmmError),
    AlreadyMapped,
    HugePage,
    NotMapped,
    InvalidArgument,
}

pub trait PagingBackend {
    fn alloc_frame(&mut self) -> Result<u64, PmmError>;

    fn table(&mut self, frame: u64) -> Result<&mut [u64; TABLE_ENTRIES], PagingError>;
}

const fn entry_frame(entry: u64) -> u64 {
    (entry & ADDR_MASK) / FRAME_SIZE
}

const fn huge_page_phys(entry: u64, virt: VirtAddr, size: u64) -> PhysAddr {
    PhysAddr::new((entry & !(size - 1) & ADDR_MASK) + (virt.as_u64() & (size - 1)))
}

pub struct Mapper<'a> {
    pml4_frame: u64,
    backend: &'a mut dyn PagingBackend,
}

impl<'a> Mapper<'a> {
    pub fn new(backend: &'a mut dyn PagingBackend) -> Result<Self, PagingError> {
        let pml4_frame = backend.alloc_frame().map_err(PagingError::OutOfFrames)?;
        backend.table(pml4_frame)?.fill(0);
        Ok(Self {
            pml4_frame,
            backend,
        })
    }

    pub fn at_root(backend: &'a mut dyn PagingBackend, pml4_frame: u64) -> Self {
        Self {
            pml4_frame,
            backend,
        }
    }

    pub const fn pml4_frame(&self) -> u64 {
        self.pml4_frame
    }

    pub fn root_entries(&mut self) -> Result<&mut [u64; TABLE_ENTRIES], PagingError> {
        self.backend.table(self.pml4_frame)
    }

    pub fn map_frame(
        &mut self,
        virt: VirtAddr,
        frame: u64,
        flags: Flags,
    ) -> Result<(), PagingError> {
        if !virt.as_u64().is_multiple_of(FRAME_SIZE) || frame.checked_mul(FRAME_SIZE).is_none() {
            return Err(PagingError::InvalidArgument);
        }
        if flags.contains(Flags::HUGE) {
            return Err(PagingError::InvalidArgument);
        }
        let index = Indices::from_virt(virt);
        let user = flags.contains(Flags::USER);
        let table_frame = self.walk_or_create(index, user)?;
        let table = self.backend.table(table_frame)?;
        let entry = &mut table[index.pt];
        if Flags::from_bits(*entry).contains(Flags::PRESENT) {
            return Err(PagingError::AlreadyMapped);
        }
        *entry = addr_of_frame(frame).as_u64() | Flags::PRESENT.union(flags).bits();
        Ok(())
    }

    pub fn merge_flags(&mut self, virt: VirtAddr, flags: Flags) -> Result<(), PagingError> {
        if !virt.as_u64().is_multiple_of(FRAME_SIZE) {
            return Err(PagingError::InvalidArgument);
        }
        let index = Indices::from_virt(virt);
        let user = flags.contains(Flags::USER);
        let table_frame = self.walk_or_create(index, user)?;
        let table = self.backend.table(table_frame)?;
        let entry = &mut table[index.pt];
        if !Flags::from_bits(*entry).contains(Flags::PRESENT) {
            return Err(PagingError::InvalidArgument);
        }
        *entry |= flags.bits();
        Ok(())
    }

    pub fn translate(&mut self, virt: VirtAddr) -> Result<PhysAddr, WalkStop> {
        let index = Indices::from_virt(virt);
        let mut frame = self.pml4_frame;

        let entry = self.entry_at(frame, index.pml4).ok_or(WalkStop::Pml4)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pml4);
        }
        frame = entry_frame(entry);

        let entry = self.entry_at(frame, index.pdpt).ok_or(WalkStop::Pdpt)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pdpt);
        }
        if Flags::from_bits(entry).contains(Flags::HUGE) {
            return Ok(huge_page_phys(entry, virt, HUGE_1G));
        }
        frame = entry_frame(entry);

        let entry = self.entry_at(frame, index.pd).ok_or(WalkStop::Pd)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pd);
        }
        if Flags::from_bits(entry).contains(Flags::HUGE) {
            return Ok(huge_page_phys(entry, virt, HUGE_2M));
        }
        frame = entry_frame(entry);

        let entry = self.entry_at(frame, index.pt).ok_or(WalkStop::Pt)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pt);
        }
        Ok(PhysAddr::new(
            (entry & ADDR_MASK) + (virt.as_u64() % FRAME_SIZE),
        ))
    }

    pub fn unmap_frame(&mut self, virt: VirtAddr) -> Result<(), PagingError> {
        if !virt.as_u64().is_multiple_of(FRAME_SIZE) {
            return Err(PagingError::InvalidArgument);
        }
        let index = Indices::from_virt(virt);
        let mut frame = self.pml4_frame;
        for slot in [index.pml4, index.pdpt, index.pd] {
            let entry = self.entry_at(frame, slot).ok_or(PagingError::NotMapped)?;
            if !Flags::from_bits(entry).contains(Flags::PRESENT) {
                return Err(PagingError::NotMapped);
            }
            if Flags::from_bits(entry).contains(Flags::HUGE) {
                return Err(PagingError::HugePage);
            }
            frame = entry_frame(entry);
        }
        let entry = self
            .entry_at(frame, index.pt)
            .ok_or(PagingError::NotMapped)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(PagingError::NotMapped);
        }
        let table = self.backend.table(frame)?;
        table[index.pt] = 0;
        Ok(())
    }

    fn entry_at(&mut self, frame: u64, index: usize) -> Option<u64> {
        let table = self.backend.table(frame).ok()?;
        Some(table[index])
    }

    fn walk_or_create(&mut self, index: Indices, user: bool) -> Result<u64, PagingError> {
        let mut frame = self.pml4_frame;
        for slot in [index.pml4, index.pdpt, index.pd] {
            let entry = {
                let table = self.backend.table(frame)?;
                table[slot]
            };
            if Flags::from_bits(entry).contains(Flags::HUGE) {
                return Err(PagingError::HugePage);
            }
            if Flags::from_bits(entry).contains(Flags::PRESENT) {
                frame = entry_frame(entry);
                continue;
            }
            let fresh = self
                .backend
                .alloc_frame()
                .map_err(PagingError::OutOfFrames)?;
            self.backend.table(fresh)?.fill(0);
            let mut table_flags = Flags::PRESENT.union(Flags::WRITABLE);
            if user {
                table_flags = table_flags.union(Flags::USER);
            }
            {
                let table = self.backend.table(frame)?;
                table[slot] = addr_of_frame(fresh).as_u64() | table_flags.bits();
            }
            frame = fresh;
        }
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct FakeBackend {
        tables: BTreeMap<u64, Box<[u64; TABLE_ENTRIES]>>,
        next_frame: u64,
        frame_budget: Option<u64>,
    }

    impl FakeBackend {
        fn new() -> Self {
            Self {
                tables: BTreeMap::new(),
                next_frame: 0,
                frame_budget: None,
            }
        }

        fn with_budget(frames: u64) -> Self {
            Self {
                tables: BTreeMap::new(),
                next_frame: 0,
                frame_budget: Some(frames),
            }
        }

        fn frame_count(&self) -> usize {
            self.tables.len()
        }
    }

    impl PagingBackend for FakeBackend {
        fn alloc_frame(&mut self) -> Result<u64, PmmError> {
            match self.frame_budget {
                Some(0) => Err(PmmError::OutOfFrames),
                Some(left) => {
                    self.frame_budget = Some(left - 1);
                    self.next_frame += 1;
                    Ok(self.next_frame)
                }
                None => {
                    self.next_frame += 1;
                    Ok(self.next_frame)
                }
            }
        }

        fn table(&mut self, frame: u64) -> Result<&mut [u64; TABLE_ENTRIES], PagingError> {
            let table = self
                .tables
                .entry(frame)
                .or_insert_with(|| Box::new([0u64; TABLE_ENTRIES]));
            Ok(table.as_mut())
        }
    }

    const SLOT_510: u64 = 0xffff_ff00_0000_0000;

    #[test]
    fn indices_split_known_addresses() {
        let full = Indices::from_virt(VirtAddr::new(0xffff_ffff_ffff_f000));
        assert_eq!(
            full,
            Indices {
                pml4: 511,
                pdpt: 511,
                pd: 511,
                pt: 511
            }
        );

        let heap = Indices::from_virt(VirtAddr::new(SLOT_510 + 0x1000));
        assert_eq!(
            heap,
            Indices {
                pml4: 510,
                pdpt: 0,
                pd: 0,
                pt: 1
            }
        );

        let low = Indices::from_virt(VirtAddr::new(0x1000));
        assert_eq!(
            low,
            Indices {
                pml4: 0,
                pdpt: 0,
                pd: 0,
                pt: 1
            }
        );
    }

    #[test]
    fn map_translate_round_trip_keeps_flags() {
        let mut backend = FakeBackend::new();
        let virt = VirtAddr::new(SLOT_510 + 0x1000);
        {
            let mut mapper = Mapper::new(&mut backend).unwrap();
            mapper
                .map_frame(virt, 0x123, Flags::WRITABLE.union(Flags::NO_EXECUTE))
                .unwrap();

            assert_eq!(
                mapper.translate(virt).unwrap(),
                PhysAddr::new(0x123 * FRAME_SIZE)
            );
        }

        let entry = backend
            .tables
            .values()
            .flat_map(|t| t.iter())
            .copied()
            .find(|e| e & Flags::PRESENT.bits() != 0 && (e & ADDR_MASK) == 0x123 * FRAME_SIZE)
            .unwrap();
        let flags = Flags::from_bits(entry);
        assert!(flags.contains(Flags::PRESENT));
        assert!(flags.contains(Flags::WRITABLE));
        assert!(flags.contains(Flags::NO_EXECUTE));
    }

    #[test]
    fn double_map_is_refused() {
        let mut backend = FakeBackend::new();
        let mut mapper = Mapper::new(&mut backend).unwrap();
        let virt = VirtAddr::new(SLOT_510);

        mapper.map_frame(virt, 7, Flags::WRITABLE).unwrap();
        assert_eq!(
            mapper.map_frame(virt, 8, Flags::WRITABLE).unwrap_err(),
            PagingError::AlreadyMapped
        );
        assert_eq!(
            mapper.translate(virt).unwrap(),
            PhysAddr::new(7 * FRAME_SIZE)
        );
    }

    #[test]
    fn first_mapping_creates_the_full_chain() {
        let mut backend = FakeBackend::new();
        let root_frame;
        {
            let mut mapper = Mapper::new(&mut backend).unwrap();
            root_frame = mapper.pml4_frame();
            mapper
                .map_frame(VirtAddr::new(SLOT_510), 1, Flags::WRITABLE)
                .unwrap();
        }
        assert_eq!(backend.frame_count(), 4);

        {
            let mut mapper = Mapper::at_root(&mut backend, root_frame);
            mapper
                .map_frame(
                    VirtAddr::new(SLOT_510 + 1024 * 1024 * 1024),
                    2,
                    Flags::WRITABLE,
                )
                .unwrap();
        }
        assert_eq!(backend.frame_count(), 6);
    }

    #[test]
    fn out_of_frames_propagates_from_the_walk() {
        let mut backend = FakeBackend::with_budget(2);
        let mut mapper = Mapper::new(&mut backend).unwrap();
        assert_eq!(
            mapper
                .map_frame(VirtAddr::new(SLOT_510), 1, Flags::WRITABLE)
                .unwrap_err(),
            PagingError::OutOfFrames(PmmError::OutOfFrames)
        );
    }

    #[test]
    fn translate_reports_where_the_walk_stops() {
        let mut backend = FakeBackend::new();
        let mut mapper = Mapper::new(&mut backend).unwrap();
        mapper
            .map_frame(VirtAddr::new(SLOT_510), 1, Flags::WRITABLE)
            .unwrap();

        assert_eq!(
            mapper.translate(VirtAddr::new(SLOT_510 - 1)).unwrap_err(),
            WalkStop::Pml4
        );
        assert_eq!(
            mapper
                .translate(VirtAddr::new(SLOT_510 + 512 * 1024 * 1024))
                .unwrap_err(),
            WalkStop::Pd
        );
        assert_eq!(
            mapper
                .translate(VirtAddr::new(SLOT_510 + 0x1000))
                .unwrap_err(),
            WalkStop::Pt
        );
        assert!(mapper.translate(VirtAddr::new(SLOT_510)).is_ok());
    }

    #[test]
    fn huge_entries_translate_without_descending() {
        let mut backend = FakeBackend::new();

        let pdpt_frame = backend.alloc_frame().unwrap();
        backend.table(pdpt_frame).unwrap()[7] = (0x4000_0000u64)
            | Flags::PRESENT
                .union(Flags::HUGE)
                .union(Flags::WRITABLE)
                .bits();

        let mut mapper = Mapper::new(&mut backend).unwrap();
        mapper.root_entries().unwrap()[510] =
            (pdpt_frame * FRAME_SIZE) | Flags::PRESENT.union(Flags::WRITABLE).bits();

        let virt = VirtAddr::new(SLOT_510 + 7 * HUGE_1G + 0x123_4567);
        assert_eq!(
            mapper.translate(virt).unwrap(),
            PhysAddr::new(0x4000_0000 + 0x123_4567)
        );
    }

    #[test]
    fn fault_code_decodes_the_documented_bits() {
        let not_present_read = FaultCode::new(0b0_0000);
        assert!(!not_present_read.protection_violation());
        assert!(!not_present_read.write_access());
        assert!(!not_present_read.user_mode());

        let write_user_protection = FaultCode::new(0b0_0111);
        assert!(write_user_protection.protection_violation());
        assert!(write_user_protection.write_access());
        assert!(write_user_protection.user_mode());
        assert!(!write_user_protection.instruction_fetch());

        assert!(FaultCode::new(1 << 4).instruction_fetch());
        assert!(FaultCode::new(1 << 3).reserved_bit_violation());
        assert_eq!(FaultCode::new(0x9f).raw(), 0x9f);
    }

    #[test]
    fn walk_stop_names_the_level() {
        assert_eq!(WalkStop::Pml4.level(), "PML4");
        assert_eq!(WalkStop::Pt.level(), "PT");
    }
}
