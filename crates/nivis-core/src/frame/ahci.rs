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

pub const DMA_FRAMES: u64 = 2 * PORTS_MAX;

const PORTS_MAX: u64 = 32;

const SPIN_LIMIT: u64 = 50_000_000;

const BURST_SECTORS: usize = 8;

const REG_GHC: u64 = 0x04;
const REG_PI: u64 = 0x0C;
const PORT_STRIDE: u64 = 0x80;
const PORT_BASE: u64 = 0x100;

const REG_PX_CLB: u64 = 0x00;
const REG_PX_FB: u64 = 0x08;
const REG_PX_IS: u64 = 0x10;
const REG_PX_IE: u64 = 0x14;
const REG_PX_CMD: u64 = 0x18;
const REG_PX_SSTS: u64 = 0x28;
const REG_PX_CI: u64 = 0x38;
const FIS_H2D: u8 = 0x27;
const OP_IDENTIFY: u8 = 0xEC;
const OP_READ_DMA_EXT: u8 = 0x25;
const OP_WRITE_DMA_EXT: u8 = 0x35;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AhciError {
    NoDevice,
    NotReady,
    CommandFailed,
    BadRegisters,
    InvalidArgument,
}

struct Hba {
    bar: u64,
    hhdm: u64,
    port_page: [Option<u64>; 32],
    drive: Option<DrivePort>,
}

struct DrivePort {
    index: u8,
    sectors: u64,
    model: [u8; 40],
}

static HBA: SpinLock<Option<Hba>> = SpinLock::new(None);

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

fn dma_slice(base: u64, hhdm: u64, offset: u64, len: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((base + offset + hhdm) as *mut u8, len) }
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
        if class != 0x01 || subclass != 0x06 || prog_if != 0x01 {
            continue;
        }
        if pci_read(0, slot, 0x00) as u16 == 0xFFFF {
            continue;
        }
        return Some(PciHit { slot });
    }
    None
}

fn size_bar(slot: u8, offset: u8) -> Option<(u64, u64)> {
    let raw = pci_read(0, slot, offset);
    if raw & 1 != 0 {
        return None;
    }
    let (base, mask) = if raw & 0x6 == 0x4 {
        let raw_hi = pci_read(0, slot, offset + 4);
        pci_write(0, slot, offset, 0xFFFF_FFFF);
        pci_write(0, slot, offset + 4, 0xFFFF_FFFF);
        let mask = ((pci_read(0, slot, offset + 4) as u64) << 32)
            | ((pci_read(0, slot, offset) as u64) & 0xFFFF_FFF0);
        pci_write(0, slot, offset, raw);
        pci_write(0, slot, offset + 4, raw_hi);
        let base = ((raw_hi as u64) << 32) | ((raw & 0xFFFF_FFF0) as u64);
        (base, mask)
    } else {
        pci_write(0, slot, offset, 0xFFFF_FFFF);
        let mask = (pci_read(0, slot, offset) & 0xFFFF_FFF0) as u64;
        pci_write(0, slot, offset, raw);
        ((raw & 0xFFFF_FFF0) as u64, mask)
    };
    let bytes = if raw & 0x6 == 0x4 {
        (!mask).wrapping_add(1)
    } else {
        (!mask & 0xFFFF_FFFF).wrapping_add(1)
    };
    if base == 0 || !(0x100..=64 * 1024 * 1024).contains(&bytes) {
        return None;
    }
    Some((base, bytes))
}

pub fn probe_bar() -> Option<(u64, u64)> {
    if PROBED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let hit = scan_pci()?;
    let mut best: Option<(u64, u64)> = None;
    let mut index = 0u8;
    while index < 6 {
        let offset = 0x10 + index * 4;
        let is64 = pci_read(0, hit.slot, offset) & 0x6 == 0x4;
        if let Some((base, bytes)) = size_bar(hit.slot, offset) {
            if best.is_none_or(|(_, best_bytes)| bytes > best_bytes) {
                best = Some((base, bytes));
            }
        }
        index += if is64 { 2 } else { 1 };
    }
    let (bar, bytes) = best?;
    if bar & 0xFFF != 0 {
        return None;
    }
    pci_write(0, hit.slot, 0x04, pci_read(0, hit.slot, 0x04) | 0x7);
    Some((bar, bytes))
}

pub unsafe fn init(frames: &[u64], hhdm: u64, bar: u64) -> Result<&'static str, AhciError> {
    if frames.len() < DMA_FRAMES as usize {
        return Err(AhciError::InvalidArgument);
    }

    mmio_write32(bar, REG_GHC, 0x8000_0001);
    let mut spin = 0u64;
    while mmio_read32(bar, REG_GHC) & 1 != 0 {
        spin += 1;
        if spin > SPIN_LIMIT / 50 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_write32(bar, REG_GHC, 0x8000_0000);

    let pi = mmio_read32(bar, REG_PI);
    if pi == 0 {
        return Err(AhciError::BadRegisters);
    }

    let mut hba = Hba {
        bar,
        hhdm,
        port_page: [None; 32],
        drive: None,
    };

    for index in 0..PORTS_MAX as u32 {
        if pi & (1 << index) == 0 {
            continue;
        }
        let port = PORT_BASE + index as u64 * PORT_STRIDE;
        let ssts = mmio_read32(bar, port + REG_PX_SSTS);
        if ssts & 0xF != 3 {
            continue;
        }
        let frame = frames[(index as u64 * 2) as usize];
        let data = frames[(index as u64 * 2 + 1) as usize];
        hba.setup_port(port, frame, data)?;
        hba.port_page[index as usize] = Some(frame);
    }

    let Some(drive) = hba.drive.as_ref() else {
        return Err(AhciError::NoDevice);
    };
    let name = alloc::format!("{} ({})", trim(&drive.model), drive.index + 1);
    *HBA.lock() = Some(hba);
    Ok(alloc::boxed::Box::leak(name.into_boxed_str()))
}

impl Hba {
    fn setup_port(&mut self, port: u64, frame: u64, data: u64) -> Result<(), AhciError> {
        mmio_write32(self.bar, port + REG_PX_CMD, 0);
        mmio_write32(self.bar, port + REG_PX_IE, 0);
        let mut spin = 0u64;
        while mmio_read32(self.bar, port + REG_PX_CMD) & 0xC001 != 0 {
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(AhciError::NotReady);
            }
            core::hint::spin_loop();
        }
        let list = frame;
        let fis = frame + 1024;
        mmio_write32(self.bar, port + REG_PX_CLB, list as u32);
        mmio_write32(self.bar, port + REG_PX_CLB + 4, (list >> 32) as u32);
        mmio_write32(self.bar, port + REG_PX_FB, fis as u32);
        mmio_write32(self.bar, port + REG_PX_FB + 4, (fis >> 32) as u32);
        dma_slice(frame, self.hhdm, 0, 2048).fill(0);
        mmio_write32(self.bar, port + REG_PX_CMD, 1 << 4);
        mmio_write32(self.bar, port + REG_PX_CMD, (1 << 4) | 1);

        let sectors = self.identify(port, frame, data, false)?;
        let mut model = [b' '; 40];
        let page = dma_slice(data, self.hhdm, 0, 512);
        for (slot, word) in page[54..94].as_chunks::<2>().0.iter().enumerate() {
            let word = u16::from_le_bytes(*word);
            if word == 0 {
                break;
            }
            let bytes = word.to_be_bytes();
            model[slot * 2] = bytes[0];
            model[slot * 2 + 1] = bytes[1];
        }
        self.drive = Some(DrivePort {
            index: ((port - PORT_BASE) / PORT_STRIDE) as u8,
            sectors,
            model,
        });
        Ok(())
    }

    fn identify(
        &mut self,
        port: u64,
        frame: u64,
        data: u64,
        write: bool,
    ) -> Result<u64, AhciError> {
        let table = frame + 1280;
        let fis = dma_slice(table, self.hhdm, 0, 64);
        fis.fill(0);
        fis[0] = FIS_H2D;
        fis[1] = 0x80;
        fis[2] = OP_IDENTIFY;
        fis[7] = 0x40;
        let prdt = dma_slice(table, self.hhdm, 128, 16);
        prdt.fill(0);
        prdt[0..4].copy_from_slice(&(data as u32).to_le_bytes());
        prdt[12..16].copy_from_slice(&511u32.to_le_bytes());
        self.command_header(frame, table, write);
        mmio_write32(
            self.bar,
            port + REG_PX_IS,
            mmio_read32(self.bar, port + REG_PX_IS),
        );
        mmio_write32(self.bar, port + REG_PX_CI, 1);
        self.wait_completion(port)?;
        let page = dma_slice(data, self.hhdm, 0, 512);
        let sectors48 = u64::from_le_bytes([
            page[200], page[201], page[202], page[203], page[204], page[205], page[206], page[207],
        ]);
        if sectors48 > 0 {
            return Ok(sectors48);
        }
        let lba28 = u32::from_le_bytes([page[114], page[115], page[116], page[117]]);
        if lba28 > 0 {
            Ok(u64::from(lba28))
        } else {
            Err(AhciError::BadRegisters)
        }
    }

    fn command_header(&self, frame: u64, table: u64, write: bool) {
        let header = dma_slice(frame, self.hhdm, 0, 32);
        header.fill(0);
        let mut opts = 5u32 | (1u32 << 16);
        if write {
            opts |= 1 << 9;
        }
        header[0..4].copy_from_slice(&opts.to_le_bytes());
        header[8..12].copy_from_slice(&(table as u32).to_le_bytes());
        header[12..16].copy_from_slice(&((table >> 32) as u32).to_le_bytes());
    }

    fn wait_completion(&mut self, port: u64) -> Result<(), AhciError> {
        let mut spin = 0u64;
        let mut is;
        loop {
            is = mmio_read32(self.bar, port + REG_PX_IS);
            if is & 1 != 0 {
                break;
            }
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(AhciError::NotReady);
            }
            core::hint::spin_loop();
        }
        mmio_write32(self.bar, port + REG_PX_IS, is);
        let tfd = mmio_read32(self.bar, port + REG_PX_CMD) >> 16;
        if tfd & 1 != 0 {
            return Err(AhciError::CommandFailed);
        }
        Ok(())
    }

    fn submit(
        &mut self,
        port: u64,
        frame: u64,
        data: u64,
        write: bool,
        lba: u64,
        count: usize,
    ) -> Result<(), AhciError> {
        let table = frame + 1280;
        let fis = dma_slice(table, self.hhdm, 0, 64);
        fis.fill(0);
        fis[0] = FIS_H2D;
        fis[1] = 0x80;
        fis[2] = if write {
            OP_WRITE_DMA_EXT
        } else {
            OP_READ_DMA_EXT
        };
        fis[4] = lba as u8;
        fis[5] = (lba >> 8) as u8;
        fis[6] = (lba >> 16) as u8;
        fis[7] = 0x40;
        fis[8] = (lba >> 24) as u8;
        fis[9] = (lba >> 32) as u8;
        fis[10] = (lba >> 40) as u8;
        fis[12] = count as u8;
        let prdt = dma_slice(table, self.hhdm, 128, 16);
        prdt.fill(0);
        prdt[0..4].copy_from_slice(&(data as u32).to_le_bytes());
        prdt[12..16].copy_from_slice(&(((count * 512 - 1) as u32) & 0x3F_FFFF).to_le_bytes());
        self.command_header(frame, table, write);
        mmio_write32(
            self.bar,
            port + REG_PX_IS,
            mmio_read32(self.bar, port + REG_PX_IS),
        );
        mmio_write32(self.bar, port + REG_PX_CI, 1);
        self.wait_completion(port)
    }

    fn drive(&self) -> Result<(u64, u64, u64), AhciError> {
        let index = self
            .drive
            .as_ref()
            .map(|drive| drive.index as u64)
            .ok_or(AhciError::NoDevice)?;
        let frame = self.port_page[index as usize].ok_or(AhciError::NoDevice)?;
        Ok((PORT_BASE + index * PORT_STRIDE, frame, frame + 0x1000))
    }

    fn check_transfer(&self, lba: u64, count: usize, len: usize) -> Result<(), AhciError> {
        if count == 0 || count > BURST_SECTORS || len != count * 512 {
            return Err(AhciError::InvalidArgument);
        }
        let sectors = self
            .drive
            .as_ref()
            .map(|drive| drive.sectors)
            .ok_or(AhciError::NoDevice)?;
        if lba
            .checked_add(count as u64)
            .is_none_or(|end| end > sectors)
        {
            return Err(AhciError::InvalidArgument);
        }
        Ok(())
    }

    fn io_read(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AhciError> {
        self.check_transfer(lba, count, buf.len())?;
        let (port, frame, data) = self.drive()?;
        self.submit(port, frame, data, false, lba, count)?;
        let stage = dma_slice(data, self.hhdm, 0, 4096);
        buf[..count * 512].copy_from_slice(&stage[..count * 512]);
        Ok(())
    }

    fn io_write(&mut self, lba: u64, count: usize, buf: &[u8]) -> Result<(), AhciError> {
        self.check_transfer(lba, count, buf.len())?;
        let (port, frame, data) = self.drive()?;
        let stage = dma_slice(data, self.hhdm, 0, 4096);
        stage[..count * 512].copy_from_slice(buf);
        self.submit(port, frame, data, true, lba, count)
    }
}

pub fn sectors() -> Option<u64> {
    let hba = HBA.lock();
    hba.as_ref()?.drive.as_ref().map(|drive| drive.sectors)
}

pub fn model() -> Option<alloc::string::String> {
    let hba = HBA.lock();
    hba.as_ref()?
        .drive
        .as_ref()
        .map(|drive| alloc::string::String::from(trim(&drive.model)))
}

pub fn read_sectors(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AhciError> {
    let mut hba = HBA.lock_irq();
    let Some(hba) = hba.as_mut() else {
        return Err(AhciError::NoDevice);
    };
    hba.io_read(lba, count, buf)
}

pub fn write_sectors(lba: u64, count: usize, buf: &[u8]) -> Result<(), AhciError> {
    let mut hba = HBA.lock_irq();
    let Some(hba) = hba.as_mut() else {
        return Err(AhciError::NoDevice);
    };
    hba.io_write(lba, count, buf)
}
