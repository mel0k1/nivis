use core::sync::atomic::{AtomicBool, Ordering};

use super::port::{inl, outl};
use super::sync::SpinLock;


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

pub const DMA_FRAMES: u64 = 5;

const SPIN_LIMIT: u64 = 50_000_000;

const BURST_SECTORS: usize = 8;

const ADMIN_QSIZE: u16 = 8;
const IO_QSIZE: u16 = 16;

const DB_BASE: u64 = 0x1000;


const REG_CAP: u64 = 0x00;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1C;
const REG_AQA: u64 = 0x24;
const REG_ASQ: u64 = 0x28;
const REG_ACQ: u64 = 0x30;

const OP_ADMIN_CREATE_SQ: u8 = 0x01;
const OP_ADMIN_CREATE_CQ: u8 = 0x05;
const OP_ADMIN_IDENTIFY: u8 = 0x06;
const OP_IO_READ: u8 = 0x02;
const OP_IO_WRITE: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NvmeError {
    NoDevice,
    NotReady,
    CommandFailed,
    BadRegisters,
    InvalidArgument,
}

struct Controller {
    bar: u64,
    hhdm: u64,
    dstrd: u64,
    sectors: u64,
    model: [u8; 40],
    serial: [u8; 20],
    admin_sq_tail: u16,
    admin_cq_head: u16,
    admin_cq_phase: u16,
    io_sq_tail: u16,
    io_cq_head: u16,
    io_cq_phase: u16,
    cid: u16,
    admin_sq: u64,
    admin_cq: u64,
    io_sq: u64,
    io_cq: u64,
    data_page: u64,
}

static CTRL: SpinLock<Option<Controller>> = SpinLock::new(None);
static PROBED: AtomicBool = AtomicBool::new(false);

fn trim(buf: &[u8]) -> &str {
    let end = buf
        .iter()
        .rposition(|&b| b != b' ' && b != 0)
        .map_or(0, |at| at + 1);
    core::str::from_utf8(&buf[..end]).unwrap_or("?")
}


fn mmio_read32(bar: u64, offset: u64) -> u32 {
    unsafe { core::ptr::read_volatile((bar + offset) as *const u32) }
}

fn mmio_write32(bar: u64, offset: u64, value: u32) {
    unsafe { core::ptr::write_volatile((bar + offset) as *mut u32, value) }
}

fn mmio_read64(bar: u64, offset: u64) -> u64 {
    unsafe { core::ptr::read_volatile((bar + offset) as *const u64) }
}

fn doorbell(bar: u64, dstrd: u64, qid: u16, sq: bool, value: u16) {
    let which = (2 * qid as u64) + if sq { 0 } else { 1 };
    let offset = DB_BASE + which * (4 << dstrd);
    unsafe { core::ptr::write_volatile((bar + offset) as *mut u16, value) }
}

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

pub fn probe_bar() -> Option<u64> {
    if PROBED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let hit = scan_pci()?;
    let bar0 = pci_read(0, hit.slot, 0x10);
    if bar0 & 1 != 0 {
        return None;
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
    pci_write(0, hit.slot, 0x04, pci_read(0, hit.slot, 0x04) | 0x7);
    Some(bar)
}

pub unsafe fn init(frames: &[u64], hhdm: u64, bar: u64) -> Result<&'static str, NvmeError> {
    if frames.len() < DMA_FRAMES as usize {
        return Err(NvmeError::InvalidArgument);
    }

    let cap = mmio_read64(bar, REG_CAP);
    let dstrd = (cap >> 32) & 0xF;
    let mqes = (cap & 0xFFFF) + 1;
    if mqes < u64::from(ADMIN_QSIZE) || mqes < u64::from(IO_QSIZE) {
        return Err(NvmeError::BadRegisters);
    }

    mmio_write32(bar, REG_CC, 0);
    let mut spin = 0u64;
    while mmio_read32(bar, REG_CSTS) & 1 != 0 {
        spin += 1;
        if spin > SPIN_LIMIT {
            return Err(NvmeError::NotReady);
        }
        core::hint::spin_loop();
    }

    let admin_sq = frames[0];
    let admin_cq = frames[1];
    let io_sq = frames[2];
    let io_cq = frames[3];
    let data_page = frames[4];

    for &frame in frames[..DMA_FRAMES as usize].iter() {
        dma_slice(frame, hhdm, 0, 4096).fill(0);
    }

    mmio_write32(
        bar,
        REG_AQA,
        (ADMIN_QSIZE as u32 - 1) | ((ADMIN_QSIZE as u32 - 1) << 16),
    );
    mmio_write32(bar, REG_ASQ, admin_sq as u32);
    mmio_write32(bar, REG_ASQ + 4, (admin_sq >> 32) as u32);
    mmio_write32(bar, REG_ACQ, admin_cq as u32);
    mmio_write32(bar, REG_ACQ + 4, (admin_cq >> 32) as u32);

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

    ctrl.admin_submit(OP_ADMIN_IDENTIFY, 0, 1, 0, data_page)?;
    ctrl.model
        .copy_from_slice(dma_slice(data_page, hhdm, 24, 40));
    ctrl.serial
        .copy_from_slice(dma_slice(data_page, hhdm, 4, 20));

    ctrl.admin_submit(OP_ADMIN_IDENTIFY, 1, 0, 0, data_page)?;
    ctrl.sectors = dma_read_u64(data_page, hhdm, 0);
    if ctrl.sectors == 0 {
        return Err(NvmeError::BadRegisters);
    }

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
        for word in 0..8u64 {
            dma_write_u64(self.admin_sq, self.hhdm, at + word * 8, 0);
        }
        dma_write_u32(
            self.admin_sq,
            self.hhdm,
            at,
            (opcode as u32) | ((cid as u32) << 16),
        );
        dma_write_u32(self.admin_sq, self.hhdm, at + 4, nsid);
        dma_write_u64(self.admin_sq, self.hhdm, at + 24, prp1);
        dma_write_u32(self.admin_sq, self.hhdm, at + 40, cdw10);
        dma_write_u32(self.admin_sq, self.hhdm, at + 44, cdw11);
        self.admin_sq_tail = (self.admin_sq_tail + 1) % ADMIN_QSIZE;
        doorbell(self.bar, self.dstrd, 0, true, self.admin_sq_tail);
        self.wait_admin_completion(cid)
    }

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

    fn io_read(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), NvmeError> {
        self.check_transfer(lba, count, buf.len())?;
        self.io_submit(OP_IO_READ, lba, count)?;
        let hhdm = self.hhdm;
        let stage = dma_slice(self.data_page, hhdm, 0, 4096);
        buf[..count * 512].copy_from_slice(&stage[..count * 512]);
        Ok(())
    }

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

    fn io_submit(&mut self, opcode: u8, lba: u64, count: usize) -> Result<(), NvmeError> {
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1);
        let at = self.io_sq_tail as u64 * 64;
        for word in 0..8u64 {
            dma_write_u64(self.io_sq, self.hhdm, at + word * 8, 0);
        }
        dma_write_u32(
            self.io_sq,
            self.hhdm,
            at,
            (opcode as u32) | ((cid as u32) << 16),
        );
        dma_write_u32(self.io_sq, self.hhdm, at + 4, 1);
        dma_write_u64(self.io_sq, self.hhdm, at + 24, self.data_page);
        dma_write_u64(self.io_sq, self.hhdm, at + 40, lba);
        dma_write_u32(self.io_sq, self.hhdm, at + 48, count as u32 - 1);
        self.io_sq_tail = (self.io_sq_tail + 1) % IO_QSIZE;
        doorbell(self.bar, self.dstrd, 1, true, self.io_sq_tail);
        self.wait_io_completion(cid)
    }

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

pub fn sectors() -> Option<u64> {
    CTRL.lock().as_ref().map(|dev| dev.sectors)
}

pub fn model() -> Option<alloc::string::String> {
    CTRL.lock()
        .as_ref()
        .map(|dev| alloc::string::String::from(trim(&dev.model)))
}

pub fn read_sectors(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), NvmeError> {
    let mut dev = CTRL.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(NvmeError::NoDevice);
    };
    dev.io_read(lba, count, buf)
}

pub fn write_sectors(lba: u64, count: usize, buf: &[u8]) -> Result<(), NvmeError> {
    let mut dev = CTRL.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(NvmeError::NoDevice);
    };
    dev.io_write(lba, count, buf)
}
