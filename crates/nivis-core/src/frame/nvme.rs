//! The NVMe driver: a PCI MMIO controller behind the HHDM, an admin
//! queue pair and one I/O queue pair, PRP-single reads and writes.
//! Roadmap phase 10, part 2 - the disk real machines boot from, the
//! slot every UEFI box carries and no virtio device pretends to be.
//!
//! The shape mirrors the frame's other block drivers: one probed
//! device in a static slot, polled I/O with interrupts off, a burst
//! cap so the spin stays bounded. The protocol minimum the fixture
//! needs: reset, admin queues, enable, identify controller and
//! namespace, create the I/O pair, read and write through PRP1 - the
//! data frame is page-aligned, so no PRP list is ever built.
//!
//! The BAR rides its own mapping: the HHDM covers RAM, not the PCI
//! hole, so [`probe_bar`] hands out the physical base and the boot
//! maps two pages through the kernel mapper, uncached, then passes
//! the virtual base to [`init`].
//!
//! # Safety contract
//!
//! The DMA frames come from `pmem::alloc_contiguous` at boot, the same
//! contract the virtio driver carries: kernel-reserved pages the
//! device may write, HHDM-mapped. Every MMIO access is volatile; the
//! device slot is behind an IRQ-off spinlock, the virtio shape.

use core::sync::atomic::{AtomicBool, Ordering};

use super::port::{inl, outl};
use super::sync::SpinLock;

// ---- PCI config access: the same CF8/CFC ports virtio speaks ----

const PCI_ADDR: u16 = 0xCF8;
const PCI_DATA: u16 = 0xCFC;

fn pci_read(bus: u8, slot: u8, offset: u8) -> u32 {
    let addr =
        0x8000_0000 | ((bus as u32) << 16) | ((slot as u32) << 11) | ((offset as u32) & 0xFC);
    outl(PCI_ADDR, addr);
    inl(PCI_DATA)
}

fn pci_write(bus: u8, slot: u8, offset: u8, value: u32) {
    let addr =
        0x8000_0000 | ((bus as u32) << 16) | ((slot as u32) << 11) | ((offset as u32) & 0xFC);
    outl(PCI_ADDR, addr);
    outl(PCI_DATA, value)
}

/// The DMA frames the driver needs, in order: the admin submission
/// queue's page, the admin completion queue's page, the I/O pair's two
/// pages, the PRP staging page. Every queue base sits on its own page:
/// the spec pins ASQ/ACQ to the memory-page boundary, and QEMU rejects
/// the enable with CSTS.FAILED otherwise, which the first bring-up run
/// paid for.
pub const DMA_FRAMES: u64 = 5;

/// The poll ceiling: one identify or one burst must land long before
/// this many spins; a dead controller costs a bounded hang, not forever.
const SPIN_LIMIT: u64 = 50_000_000;

/// Max sectors per call - the staging page is one 4 KiB PRP frame.
const BURST_SECTORS: usize = 8;

/// Queue sizes: the admin pair 8 entries each, the I/O pair 16 - both
/// pairs share one 4 KiB frame with room to spare.
const ADMIN_QSIZE: u16 = 8;
const IO_QSIZE: u16 = 16;

/// Doorbell register base, per the spec; the stride comes from CAP.
const DB_BASE: u64 = 0x1000;

// ---- controller registers, all offsets into BAR0 ----

const REG_CAP: u64 = 0x00;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1C;
const REG_AQA: u64 = 0x24;
const REG_ASQ: u64 = 0x28;
const REG_ACQ: u64 = 0x30;

/// Admin opcodes.
const OP_ADMIN_CREATE_SQ: u8 = 0x01;
const OP_ADMIN_CREATE_CQ: u8 = 0x05;
const OP_ADMIN_IDENTIFY: u8 = 0x06;
/// I/O opcodes.
const OP_IO_READ: u8 = 0x02;
const OP_IO_WRITE: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NvmeError {
    NoDevice,
    /// The controller's ready bit never settled.
    NotReady,
    /// The command completed with a non-zero status.
    CommandFailed,
    /// A BAR or queue shape the driver cannot drive.
    BadRegisters,
    InvalidArgument,
}

/// The controller as the boot found it: identity, cursors, DMA bases.
struct Controller {
    /// BAR0's mapped virtual base - MMIO goes through it directly.
    bar: u64,
    /// The HHDM offset the DMA frames ride through.
    hhdm: u64,
    /// Doorbell stride from CAP.DSTRD, as the power of two CAP encodes.
    dstrd: u64,
    /// Namespace size in 512-byte sectors, from Identify Namespace.
    sectors: u64,
    /// Model string, from Identify Controller.
    model: [u8; 40],
    /// Serial string.
    serial: [u8; 20],
    /// The admin submission tail: our write cursor.
    admin_sq_tail: u16,
    /// The admin completion head and this cycle's phase tag.
    admin_cq_head: u16,
    admin_cq_phase: u16,
    /// The I/O submission tail.
    io_sq_tail: u16,
    /// The I/O completion head: our read cursor.
    io_cq_head: u16,
    /// The phase the completion entries carry this cycle.
    io_cq_phase: u16,
    /// The command id counter, shared by both queues.
    cid: u16,
    /// Frame-relative DMA addresses.
    admin_sq: u64,
    admin_cq: u64,
    io_sq: u64,
    io_cq: u64,
    data_page: u64,
}

static CTRL: SpinLock<Option<Controller>> = SpinLock::new(None);
static PROBED: AtomicBool = AtomicBool::new(false);

/// The controller's text, spaces trimmed.
fn trim(buf: &[u8]) -> &str {
    let end = buf
        .iter()
        .rposition(|&b| b != b' ' && b != 0)
        .map_or(0, |at| at + 1);
    core::str::from_utf8(&buf[..end]).unwrap_or("?")
}

// `bar` in every MMIO helper is the MAPPED virtual base the caller
// built - no HHDM addition, the PCI hole is not RAM.

fn mmio_read32(bar: u64, offset: u64) -> u32 {
    unsafe { core::ptr::read_volatile((bar + offset) as *const u32) }
}

fn mmio_write32(bar: u64, offset: u64, value: u32) {
    unsafe { core::ptr::write_volatile((bar + offset) as *mut u32, value) }
}

fn mmio_read64(bar: u64, offset: u64) -> u64 {
    unsafe { core::ptr::read_volatile((bar + offset) as *const u64) }
}

/// Doorbell: a 16-bit tail/head index at the register the stride picks.
fn doorbell(bar: u64, dstrd: u64, qid: u16, sq: bool, value: u16) {
    let which = (2 * qid as u64) + if sq { 0 } else { 1 };
    let offset = DB_BASE + which * (4 << dstrd);
    unsafe { core::ptr::write_volatile((bar + offset) as *mut u16, value) }
}

/// DMA memory access: the frame's bytes through the HHDM.
fn dma_slice(base: u64, hhdm: u64, offset: u64, len: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((base + offset + hhdm) as *mut u8, len) }
}

fn dma_read_u32(base: u64, hhdm: u64, offset: u64) -> u32 {
    unsafe { core::ptr::read_volatile((base + offset + hhdm) as *const u32) }
}

fn dma_write_u32(base: u64, hhdm: u64, offset: u64, value: u32) {
    unsafe { core::ptr::write_volatile((base + offset + hhdm) as *mut u32, value) }
}

fn dma_write_u64(base: u64, hhdm: u64, offset: u64, value: u64) {
    unsafe { core::ptr::write_volatile((base + offset + hhdm) as *mut u64, value) }
}

fn dma_read_u64(base: u64, hhdm: u64, offset: u64) -> u64 {
    unsafe { core::ptr::read_volatile((base + offset + hhdm) as *const u64) }
}

struct PciHit {
    slot: u8,
}

/// Bus 0's mass-storage slot: class 01, subclass 08, prog-if 02 - NVMe
/// whatever the vendor spells. QEMU's controller answers 8086:5845.
fn scan_pci() -> Option<PciHit> {
    for slot in 0..32u8 {
        let dword = pci_read(0, slot, 0x08);
        let class = (dword >> 24) as u8;
        let subclass = (dword >> 16) as u8;
        let prog_if = (dword >> 8) as u8;
        if class != 0x01 || subclass != 0x08 || prog_if != 0x02 {
            continue;
        }
        if pci_read(0, slot, 0x00) as u16 == 0xFFFF {
            continue;
        }
        return Some(PciHit { slot });
    }
    None
}

/// Finds the controller and returns BAR0's page-aligned PHYSICAL base,
/// memory space and bus mastering already opened. The caller maps the
/// page - the HHDM covers RAM, not the PCI hole - and hands the
/// virtual base to [`init`]. One-shot: the second call answers `None`.
pub fn probe_bar() -> Option<u64> {
    if PROBED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let hit = scan_pci()?;
    let bar0 = pci_read(0, hit.slot, 0x10);
    if bar0 & 1 != 0 {
        return None; // an I/O BAR is not NVMe
    }
    let bar = if bar0 & 0x6 == 0x4 {
        let hi = pci_read(0, hit.slot, 0x14) as u64;
        ((hi << 32) | (bar0 & 0xFFFF_FFF0) as u64) & !0xFFF
    } else {
        (bar0 & 0xFFFF_FFF0) as u64
    };
    if bar == 0 {
        return None;
    }
    // Memory space and bus mastering: NVMe's DMA needs both.
    pci_write(0, hit.slot, 0x04, pci_read(0, hit.slot, 0x04) | 0x7);
    Some(bar)
}

/// Boots the controller over the mapped BAR: registers, admin queues,
/// identify, I/O queue pair. `frames` are the `DMA_FRAMES` contiguous
/// pages the boot reserved; `hhdm` maps them; `bar` is the kernel
/// virtual address the caller mapped BAR0's first pages at.
///
/// # Safety
///
/// The frames must be kernel-reserved, page-aligned physical pages the
/// device may DMA into, `hhdm`-mapped; `bar` must be the mapped MMIO.
pub unsafe fn init(frames: &[u64], hhdm: u64, bar: u64) -> Result<&'static str, NvmeError> {
    if frames.len() < DMA_FRAMES as usize {
        return Err(NvmeError::InvalidArgument);
    }

    let cap = mmio_read64(bar, REG_CAP);
    let dstrd = (cap >> 32) & 0xF;
    // MQES is the 0-based maximum queue size; +1 could wrap a u16 when
    // the controller advertises 0xFFFF, so the arithmetic rides u64.
    let mqes = (cap & 0xFFFF) + 1;
    if mqes < u64::from(ADMIN_QSIZE) || mqes < u64::from(IO_QSIZE) {
        return Err(NvmeError::BadRegisters);
    }

    // Reset: EN off, wait for the controller to agree.
    mmio_write32(bar, REG_CC, 0);
    let mut spin = 0u64;
    while mmio_read32(bar, REG_CSTS) & 1 != 0 {
        spin += 1;
        if spin > SPIN_LIMIT {
            return Err(NvmeError::NotReady);
        }
        core::hint::spin_loop();
    }

    // The DMA frames: one page per queue, the staging page last - the
    // page alignment the spec and QEMU both demand of every base.
    let admin_sq = frames[0];
    let admin_cq = frames[1];
    let io_sq = frames[2];
    let io_cq = frames[3];
    let data_page = frames[4];

    // Queue zeros: the device reads them before we ever doorbell.
    for &frame in frames[..DMA_FRAMES as usize].iter() {
        dma_slice(frame, hhdm, 0, 4096).fill(0);
    }

    // Admin queues: 8 entries each - SQ 512 bytes, CQ 128 bytes.
    mmio_write32(
        bar,
        REG_AQA,
        (ADMIN_QSIZE as u32 - 1) | ((ADMIN_QSIZE as u32 - 1) << 16),
    );
    mmio_write32(bar, REG_ASQ, admin_sq as u32);
    mmio_write32(bar, REG_ASQ + 4, (admin_sq >> 32) as u32);
    mmio_write32(bar, REG_ACQ, admin_cq as u32);
    mmio_write32(bar, REG_ACQ + 4, (admin_cq >> 32) as u32);

    // Enable: the I/O entry sizes ride the CC before the enable lands
    // - IOSQES 6 (64 bytes), IOCQES 4 (16 bytes) - CSS 0, the NVMe
    // command set, MPS 0 (4 KiB pages).
    mmio_write32(bar, REG_CC, (6 << 16) | (4 << 20) | 1);
    spin = 0;
    while mmio_read32(bar, REG_CSTS) & 1 == 0 {
        spin += 1;
        if spin > SPIN_LIMIT {
            return Err(NvmeError::NotReady);
        }
        core::hint::spin_loop();
    }

    let mut ctrl = Controller {
        bar,
        hhdm,
        dstrd,
        sectors: 0,
        model: [b' '; 40],
        serial: [b' '; 20],
        admin_sq_tail: 0,
        admin_cq_head: 0,
        admin_cq_phase: 1,
        io_sq_tail: 0,
        io_cq_head: 0,
        io_cq_phase: 1,
        cid: 0,
        admin_sq,
        admin_cq,
        io_sq,
        io_cq,
        data_page,
    };

    // Identify controller: the model number (MN) and serial (SN) into
    // the staging page, at the offsets the structure pins.
    ctrl.admin_submit(OP_ADMIN_IDENTIFY, 0, 1, 0, data_page)?;
    ctrl.model
        .copy_from_slice(dma_slice(data_page, hhdm, 24, 40));
    ctrl.serial
        .copy_from_slice(dma_slice(data_page, hhdm, 4, 20));

    // Identify namespace 1: NSZE leads the structure at byte 0 -
    // sectors of 512 bytes.
    ctrl.admin_submit(OP_ADMIN_IDENTIFY, 1, 0, 0, data_page)?;
    ctrl.sectors = dma_read_u64(data_page, hhdm, 0);
    if ctrl.sectors == 0 {
        return Err(NvmeError::BadRegisters);
    }

    // The I/O pair: completion queue first, the submission queue names
    // it. CDW10 for both: the queue id in the LOW half, the 0-based
    // size in the high half - the trace run paid for the inversion,
    // the controller read cqid 15, qsize 1. CDW11 for a CQ: PC = 1,
    // IEN = 1, vector 0; for an SQ: PC = 1, the CQID in the high half.
    ctrl.admin_submit(
        OP_ADMIN_CREATE_CQ,
        0,
        ((IO_QSIZE as u32 - 1) << 16) | 1,
        0x3,
        io_cq,
    )?;
    ctrl.admin_submit(
        OP_ADMIN_CREATE_SQ,
        0,
        ((IO_QSIZE as u32 - 1) << 16) | 1,
        1 | (1 << 16),
        io_sq,
    )?;

    let name = alloc::format!("{} ({})", trim(&ctrl.model), trim(&ctrl.serial));
    *CTRL.lock() = Some(ctrl);
    Ok(alloc::boxed::Box::leak(name.into_boxed_str()))
}

impl Controller {
    /// Writes one 64-byte admin command, doorbells the admin SQ, polls
    /// the admin CQ for the matching completion.
    fn admin_submit(
        &mut self,
        opcode: u8,
        nsid: u32,
        cdw10: u32,
        cdw11: u32,
        prp1: u64,
    ) -> Result<(), NvmeError> {
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1);
        let at = self.admin_sq_tail as u64 * 64;
        let sq = dma_slice(self.admin_sq, self.hhdm, at, 64);
        sq.fill(0);
        // Every field a volatile store: non-volatile slice writes can
        // sink below the volatile doorbell, and the controller fetches
        // a half-written command - the first bring-up served identify
        // with cns 0 exactly that way.
        for word in 0..8u64 {
            dma_write_u64(self.admin_sq, self.hhdm, at + word * 8, 0);
        }
        // dword0: opcode in the low byte, the cid in the high half.
        dma_write_u32(
            self.admin_sq,
            self.hhdm,
            at,
            (opcode as u32) | ((cid as u32) << 16),
        );
        dma_write_u32(self.admin_sq, self.hhdm, at + 4, nsid);
        // The spec's entry: bytes 8-23 are the reserved dword2 and the
        // metadata pointer, PRP1 spans bytes 24-31 (CDW6-7), CDW10/11
        // sit at 40-47 - the first bring-up wrote them two dwords
        // early, and identify answered INVALID_NAMESPACE with cns 0.
        dma_write_u64(self.admin_sq, self.hhdm, at + 24, prp1);
        dma_write_u32(self.admin_sq, self.hhdm, at + 40, cdw10);
        dma_write_u32(self.admin_sq, self.hhdm, at + 44, cdw11);
        self.admin_sq_tail = (self.admin_sq_tail + 1) % ADMIN_QSIZE;
        doorbell(self.bar, self.dstrd, 0, true, self.admin_sq_tail);
        self.wait_admin_completion(cid)
    }

    /// Polls the admin completion queue for `cid`, honoring the phase
    /// tag, then rings the completion doorbell. The 16-byte entry shape:
    /// two result dwords, the source-queue head and id, then the command
    /// id with the status word - the phase rides its bit 0, and the
    /// first cycle's entries carry 1.
    fn wait_admin_completion(&mut self, cid: u16) -> Result<(), NvmeError> {
        let mut spin = 0u64;
        loop {
            let at = self.admin_cq_head as u64 * 16;
            let tail_dw = dma_read_u32(self.admin_cq, self.hhdm, at + 12);
            let cid_echo = tail_dw as u16;
            let status_word = (tail_dw >> 16) as u16;
            if status_word & 1 == self.admin_cq_phase && cid_echo == cid {
                self.admin_cq_head_advance(ADMIN_QSIZE);
                doorbell(self.bar, self.dstrd, 0, false, self.admin_cq_head);
                // The status field minus the phase bit: any non-zero
                // shape is a failure.
                if status_word >> 1 != 0 {
                    return Err(NvmeError::CommandFailed);
                }
                return Ok(());
            }
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(NvmeError::NotReady);
            }
            core::hint::spin_loop();
        }
    }

    fn admin_cq_head_advance(&mut self, qsize: u16) {
        self.admin_cq_head = (self.admin_cq_head + 1) % qsize;
        if self.admin_cq_head == 0 {
            self.admin_cq_phase ^= 1;
        }
    }

    /// Reads `count` 512-byte sectors at `lba` into `buf` through the
    /// I/O queue: one PRP page per call, the burst cap keeps the
    /// IRQ-off spin bounded.
    fn io_read(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), NvmeError> {
        self.check_transfer(lba, count, buf.len())?;
        self.io_submit(OP_IO_READ, lba, count)?;
        let hhdm = self.hhdm;
        let stage = dma_slice(self.data_page, hhdm, 0, 4096);
        buf[..count * 512].copy_from_slice(&stage[..count * 512]);
        Ok(())
    }

    /// Writes `count` 512-byte sectors from `buf` at `lba`, the read's
    /// mirror: the staging page fills first, then the command flies.
    fn io_write(&mut self, lba: u64, count: usize, buf: &[u8]) -> Result<(), NvmeError> {
        self.check_transfer(lba, count, buf.len())?;
        let hhdm = self.hhdm;
        let stage = dma_slice(self.data_page, hhdm, 0, 4096);
        stage[..count * 512].copy_from_slice(buf);
        self.io_submit(OP_IO_WRITE, lba, count)
    }

    fn check_transfer(&self, lba: u64, count: usize, len: usize) -> Result<(), NvmeError> {
        if count == 0 || count > BURST_SECTORS || len != count * 512 {
            return Err(NvmeError::InvalidArgument);
        }
        if lba
            .checked_add(count as u64)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(NvmeError::InvalidArgument);
        }
        Ok(())
    }

    /// One I/O command against namespace 1: PRP1 = the staging page,
    /// LBA split over CDW10/11, the count in CDW12.
    fn io_submit(&mut self, opcode: u8, lba: u64, count: usize) -> Result<(), NvmeError> {
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1);
        let at = self.io_sq_tail as u64 * 64;
        // Volatile stores, the admin path's lesson.
        for word in 0..8u64 {
            dma_write_u64(self.io_sq, self.hhdm, at + word * 8, 0);
        }
        dma_write_u32(
            self.io_sq,
            self.hhdm,
            at,
            (opcode as u32) | ((cid as u32) << 16),
        );
        dma_write_u32(self.io_sq, self.hhdm, at + 4, 1); // NSID = 1
        dma_write_u64(self.io_sq, self.hhdm, at + 24, self.data_page);
        dma_write_u64(self.io_sq, self.hhdm, at + 40, lba); // SLBA = CDW10-11
        dma_write_u32(self.io_sq, self.hhdm, at + 48, count as u32 - 1);
        self.io_sq_tail = (self.io_sq_tail + 1) % IO_QSIZE;
        doorbell(self.bar, self.dstrd, 1, true, self.io_sq_tail);
        self.wait_io_completion(cid)
    }

    /// Polls the I/O completion queue for `cid`, the admin poll's
    /// sibling.
    fn wait_io_completion(&mut self, cid: u16) -> Result<(), NvmeError> {
        let mut spin = 0u64;
        loop {
            let at = self.io_cq_head as u64 * 16;
            let tail_dw = dma_read_u32(self.io_cq, self.hhdm, at + 12);
            let cid_echo = tail_dw as u16;
            let status_word = (tail_dw >> 16) as u16;
            if status_word & 1 == self.io_cq_phase && cid_echo == cid {
                self.io_cq_head = (self.io_cq_head + 1) % IO_QSIZE;
                if self.io_cq_head == 0 {
                    self.io_cq_phase ^= 1;
                }
                doorbell(self.bar, self.dstrd, 1, false, self.io_cq_head);
                if status_word >> 1 != 0 {
                    return Err(NvmeError::CommandFailed);
                }
                return Ok(());
            }
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(NvmeError::NotReady);
            }
            core::hint::spin_loop();
        }
    }
}

/// The namespace size in 512-byte sectors, `None` when none probed.
pub fn sectors() -> Option<u64> {
    CTRL.lock().as_ref().map(|dev| dev.sectors)
}

/// The controller's model text, for the boot journal and bootinfo.
pub fn model() -> Option<alloc::string::String> {
    CTRL.lock()
        .as_ref()
        .map(|dev| alloc::string::String::from(trim(&dev.model)))
}

/// Reads `count` sectors starting at `lba` into `buf`; the buffer must
/// hold exactly `count * 512` bytes, and bursts stay within
/// [`BURST_SECTORS`] - callers loop.
pub fn read_sectors(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), NvmeError> {
    let mut dev = CTRL.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(NvmeError::NoDevice);
    };
    dev.io_read(lba, count, buf)
}

/// Writes `count` sectors from `buf` at `lba`, the read's mirror.
pub fn write_sectors(lba: u64, count: usize, buf: &[u8]) -> Result<(), NvmeError> {
    let mut dev = CTRL.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(NvmeError::NoDevice);
    };
    dev.io_write(lba, count, buf)
}
