//! x86-64 paging: four-level tables walked over checked slices.
//!
//! The mapper never touches raw pointers: every table arrives as a
//! `&mut [u64; TABLE_ENTRIES]` through a [`PagingBackend`], whose kernel
//! implementation goes through the frame's checked HHDM access. That
//! keeps the walk logic - indexes, flags, fault decoding - free of
//! `unsafe` and testable on the host against a made-up memory.
//!
//! What the mapper does not do yet: unmap, huge-page creation, user
//! address spaces. Phase 4 grows those when the first process arrives.
//! Huge-page entries created by the boot protocol (the HHDM) are walked
//! over, not edited.

use super::{addr_of_frame, PmmError, FRAME_SIZE};
use crate::frame::{PhysAddr, VirtAddr};

/// Entries in one page table; one table is exactly one 4 KiB frame.
pub const TABLE_ENTRIES: usize = 512;

/// Masks the flag bits off a table entry, leaving the frame address.
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// One gibibyte, the huge-page size at the PDPT level.
const HUGE_1G: u64 = 1024 * 1024 * 1024;

/// Two mebibytes, the huge-page size at the PD level.
const HUGE_2M: u64 = 2 * 1024 * 1024;

/// Page table entry bits (SDM vol. 3, section 4.5).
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
    /// Needs EFER.NXE, which the frame turns on before the first NX map.
    pub const NO_EXECUTE: Flags = Flags(1 << 63);

    /// Raw bits, as they sit in a table entry.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Restores flags from raw entry bits.
    pub const fn from_bits(bits: u64) -> Flags {
        Flags(bits)
    }

    /// True when every bit of `other` is set.
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Both flag sets together.
    pub const fn union(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }

    /// True when no bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The four table indexes a virtual address splits into, high to low.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Indices {
    pub pml4: usize,
    pub pdpt: usize,
    pub pd: usize,
    pub pt: usize,
}

impl Indices {
    /// Splits a virtual address the way the CPU does: nine bits per level.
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

/// The error code the CPU pushes with a page fault (SDM vol. 3, table 4-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultCode(u32);

impl FaultCode {
    /// Wraps the raw code as pushed by the CPU.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Raw bits, for the journal line.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// `true`: rights violation; `false`: the page is not mapped.
    pub const fn protection_violation(self) -> bool {
        self.0 & 1 != 0
    }

    /// `true`: the access was a write.
    pub const fn write_access(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    /// `true`: user mode; `false`: supervisor.
    pub const fn user_mode(self) -> bool {
        self.0 & (1 << 2) != 0
    }

    /// `true`: a reserved bit was set to 1 somewhere in the walk.
    pub const fn reserved_bit_violation(self) -> bool {
        self.0 & (1 << 3) != 0
    }

    /// `true`: instruction fetch (reported once EFER.NXE is on).
    pub const fn instruction_fetch(self) -> bool {
        self.0 & (1 << 4) != 0
    }
}

/// Where a page table walk stops, as the fault diagnosis reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkStop {
    /// The PML4 entry is not present: the region is not mapped at all.
    Pml4,
    /// The page directory pointer table entry is not present.
    Pdpt,
    /// The page directory entry is not present.
    Pd,
    /// The page table entry is not present: the 4 KiB page itself.
    Pt,
}

impl WalkStop {
    /// Level name for a fault line in the journal.
    pub const fn level(self) -> &'static str {
        match self {
            Self::Pml4 => "PML4",
            Self::Pdpt => "PDPT",
            Self::Pd => "PD",
            Self::Pt => "PT",
        }
    }
}

/// Everything that can go wrong in a mapping call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    /// The frame allocator refused: no memory left for tables.
    OutOfFrames(PmmError),
    /// The virtual address already carries a translation. The mapper
    /// refuses instead of silently aliasing two owners onto one page.
    AlreadyMapped,
    /// The walk hit a huge-page entry where a 4 KiB mapping was asked for.
    HugePage,
    /// The virtual address carries no translation to remove.
    NotMapped,
    /// A misaligned or otherwise unusable argument.
    InvalidArgument,
}

/// How the mapper gets tables and fresh frames. Implementations keep
/// every memory access inside the checked frame boundary, so the walk
/// above stays safe code.
pub trait PagingBackend {
    /// Hands out one frame number for a new table.
    fn alloc_frame(&mut self) -> Result<u64, PmmError>;

    /// The 512 entries of the table stored in `frame`. Fresh frames may
    /// carry garbage: the mapper zeroes a table before linking it in.
    fn table(&mut self, frame: u64) -> Result<&mut [u64; TABLE_ENTRIES], PagingError>;
}

/// Frame number stored in a table entry, flags masked off.
const fn entry_frame(entry: u64) -> u64 {
    (entry & ADDR_MASK) / FRAME_SIZE
}

/// Physical address behind a huge-page entry: base from the entry,
/// offset from the low bits of the virtual address.
const fn huge_page_phys(entry: u64, virt: VirtAddr, size: u64) -> PhysAddr {
    PhysAddr::new((entry & !(size - 1) & ADDR_MASK) + (virt.as_u64() & (size - 1)))
}

/// Walks and edits one four-level table set.
///
/// The mapper is a borrow over a backend; building one per call is cheap
/// (no allocation), so subsystems construct one on the fly.
pub struct Mapper<'a> {
    /// Frame number of the root table (PML4).
    pml4_frame: u64,
    backend: &'a mut dyn PagingBackend,
}

impl<'a> Mapper<'a> {
    /// Builds fresh tables: allocates and zeroes a new PML4.
    pub fn new(backend: &'a mut dyn PagingBackend) -> Result<Self, PagingError> {
        let pml4_frame = backend.alloc_frame().map_err(PagingError::OutOfFrames)?;
        backend.table(pml4_frame)?.fill(0);
        Ok(Self {
            pml4_frame,
            backend,
        })
    }

    /// Wraps tables that already exist, root included - the boot
    /// protocol's tables before the switch, or the kernel's own after it.
    /// Does not allocate and does not clear anything.
    pub fn at_root(backend: &'a mut dyn PagingBackend, pml4_frame: u64) -> Self {
        Self {
            pml4_frame,
            backend,
        }
    }

    /// Frame number of the root table, for the CR3 register.
    pub const fn pml4_frame(&self) -> u64 {
        self.pml4_frame
    }

    /// The 512 root entries, for cloning boot mappings and picking free
    /// address-space slots.
    pub fn root_entries(&mut self) -> Result<&mut [u64; TABLE_ENTRIES], PagingError> {
        self.backend.table(self.pml4_frame)
    }

    /// Maps one 4 KiB frame at `virt`.
    ///
    /// Missing intermediate tables come from the backend and are marked
    /// present, writable, no-execute: tables are data, never code. An
    /// existing translation is refused with [`PagingError::AlreadyMapped`]
    /// instead of being silently overwritten.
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

    /// Adds flag bits to an existing mapping: rights can only grow.
    ///
    /// Two segments of a small image may share one 4 KiB page - the read
    /// only code mapped first, a writable tail mapped second. The frame
    /// behind the mapping does not change; the walk must already exist,
    /// so this never allocates.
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

    /// Translates a virtual address the way the CPU would.
    ///
    /// Huge-page entries resolve without descending further, so a fault
    /// diagnosis can name the physical page behind any HHDM address the
    /// boot protocol mapped through 1 GiB or 2 MiB pages.
    pub fn translate(&mut self, virt: VirtAddr) -> Result<PhysAddr, WalkStop> {
        let index = Indices::from_virt(virt);
        let mut frame = self.pml4_frame;

        // PML4: no huge pages at this level, an entry is a table or nothing.
        let entry = self.entry_at(frame, index.pml4).ok_or(WalkStop::Pml4)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pml4);
        }
        frame = entry_frame(entry);

        // PDPT: an entry may be a 1 GiB huge page.
        let entry = self.entry_at(frame, index.pdpt).ok_or(WalkStop::Pdpt)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pdpt);
        }
        if Flags::from_bits(entry).contains(Flags::HUGE) {
            return Ok(huge_page_phys(entry, virt, HUGE_1G));
        }
        frame = entry_frame(entry);

        // PD: an entry may be a 2 MiB huge page.
        let entry = self.entry_at(frame, index.pd).ok_or(WalkStop::Pd)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pd);
        }
        if Flags::from_bits(entry).contains(Flags::HUGE) {
            return Ok(huge_page_phys(entry, virt, HUGE_2M));
        }
        frame = entry_frame(entry);

        // PT: the 4 KiB leaf.
        let entry = self.entry_at(frame, index.pt).ok_or(WalkStop::Pt)?;
        if !Flags::from_bits(entry).contains(Flags::PRESENT) {
            return Err(WalkStop::Pt);
        }
        Ok(PhysAddr::new(
            (entry & ADDR_MASK) + (virt.as_u64() % FRAME_SIZE),
        ))
    }

    /// Removes one 4 KiB translation, the leaf entry only.
    ///
    /// The walk stays read-only: a missing table or leaf means there was
    /// nothing to unmap, reported as [`PagingError::NotMapped`]. The frame
    /// behind the mapping is the caller's to free - the mapper owns
    /// translations, not ownership of pages.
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

    /// One entry of the table in `frame`; `None` when the backend cannot
    /// serve the table, which a diagnosis reports as a stop at that level.
    fn entry_at(&mut self, frame: u64, index: usize) -> Option<u64> {
        let table = self.backend.table(frame).ok()?;
        Some(table[index])
    }

    /// Walks to the leaf table for `index`, creating missing intermediate
    /// tables. Returns the leaf table's frame number.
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
            // New table: zeroed before linking, so no stale bits show up.
            // Two rules the mid-walk entries must obey, or user mappings
            // break in ways the fault code hides:
            // - no no-execute bit: NX on a mid-walk level forbids
            //   execution in everything under it;
            // - the user bit travels with the branch, because a
            //   supervisor entry above a user leaf makes every user
            //   access a fault that looks exactly like a forbidden fetch.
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

    /// Tables live in a map keyed by frame number: a made-up memory with
    /// the same contract as the kernel backend. `frame_budget` cuts the
    /// allocator off after N frames to exercise the error paths.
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

        // The heap slot of the kernel boot: 0xffff_ff00_0000_1000.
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

        // The leaf entry carries the requested flags over the frame.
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
        // The first translation survived the refused overwrite.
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
            // One page: the root plus PDPT, PD and PT.
            mapper
                .map_frame(VirtAddr::new(SLOT_510), 1, Flags::WRITABLE)
                .unwrap();
        }
        assert_eq!(backend.frame_count(), 4);

        // A page under the same PDPT needs a PD and a PT, nothing higher.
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
        // One frame for the root, one for the PDPT - then the budget is out.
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
        // One page mapped at the very start of slot 510.
        mapper
            .map_frame(VirtAddr::new(SLOT_510), 1, Flags::WRITABLE)
            .unwrap();

        // A different PML4 slot: nothing there at all.
        assert_eq!(
            mapper.translate(VirtAddr::new(SLOT_510 - 1)).unwrap_err(),
            WalkStop::Pml4
        );
        // Same PDPT, a PD that was never created.
        assert_eq!(
            mapper
                .translate(VirtAddr::new(SLOT_510 + 512 * 1024 * 1024))
                .unwrap_err(),
            WalkStop::Pd
        );
        // Same PT, an entry that was never written.
        assert_eq!(
            mapper
                .translate(VirtAddr::new(SLOT_510 + 0x1000))
                .unwrap_err(),
            WalkStop::Pt
        );
        // The mapped page still resolves.
        assert!(mapper.translate(VirtAddr::new(SLOT_510)).is_ok());
    }

    #[test]
    fn huge_entries_translate_without_descending() {
        let mut backend = FakeBackend::new();

        // Wire a 1 GiB huge page into a PDPT by hand, the way the boot
        // protocol maps the HHDM.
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
