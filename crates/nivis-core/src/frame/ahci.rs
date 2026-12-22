//! The AHCI driver: an SATA HBA behind the HHDM, one implemented port,
//! command-list DMA through the standard FIS shapes. Roadmap phase 10,
//! part 3 - the SATA controller every desktop board carries, the last
//! of the three storage backends the roadmap ordered.
//!
//! The shape mirrors the NVMe driver: PCI probe split from bring-up so
//! the boot can map the BAR, one device in a static slot, polled I/O
//! with interrupts off, a burst cap so the spin stays bounded. The
//! protocol minimum: enable the HBA, stop the port engine, install the
//! command list and FIS receive areas, identify the device, run READ
//! DMA EXT / WRITE DMA EXT through a one-entry PRDT.
//!
//! # Safety contract
//!
//! The DMA frames come from `pmem::alloc_contiguous` at boot, the same
//! contract the virtio and NVMe drivers carry: kernel-reserved pages
//! the device may write, HHDM-mapped. Every MMIO access is volatile;
//! the device slot is behind an IRQ-off spinlock.

use core::sync::atomic::{AtomicBool, Ordering};

use super::port::{inl, outl};
use super::sync::SpinLock;

// ---- PCI config access: the same CF8/CFC ports the others speak ----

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

/// The DMA frames the driver needs, in order: the engine tables page
/// (command list at +0, FIS receive area at +1024, the command table
/// at +2048) and the DMA staging page.
pub const DMA_FRAMES: u64 = 2;

/// The poll ceiling: one identify or one burst must land long before
/// this many spins.
const SPIN_LIMIT: u64 = 50_000_000;

/// Max sectors per call - the staging page carries 4 KiB.
const BURST_SECTORS: usize = 8;

// ---- HBA registers, offsets into BAR5 ----

const REG_GHC: u64 = 0x04;
const GHC_AE: u32 = 1 << 31;
const REG_PI: u64 = 0x0C;

// ---- port registers, offsets from BAR5 + 0x100 + 0x80 * port ----

const P_REG_CLB: u64 = 0x00;
const P_REG_FB: u64 = 0x08;
const P_REG_CMD: u64 = 0x18;
const CMD_START: u32 = 1;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const P_REG_SIG: u64 = 0x24;
const P_REG_CI: u64 = 0x2C;
const P_REG_SERR: u64 = 0x34;

// ---- ATA commands over the command FIS ----

const FIS_H2D: u8 = 0x27;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_IDENTIFY_DEVICE: u8 = 0xEC;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AhciError {
    NoDevice,
    /// The port engine never settled into the requested state.
    EngineStuck,
    /// The command did not clear its issue bit.
    CommandStuck,
    /// The completed command carried an error in its task file.
    CommandFailed,
    /// A BAR or port shape the driver cannot drive.
    BadRegisters,
    InvalidArgument,
}

/// The port as the boot found it: identity, the DMA bases, the engine
/// state.
struct Port {
    /// BAR5's mapped virtual base - MMIO goes through it directly.
    bar: u64,
    /// The HHDM offset the DMA frames ride through.
    hhdm: u64,
    /// The port's index within the HBA.
    index: u64,
    /// Capacity in 512-byte sectors, from IDENTIFY DEVICE words 100-103.
    sectors: u64,
    /// Device model, IDENTIFY DEVICE words 27-46.
    model: [u8; 40],
    /// The engine tables page: command list at +0, FIS area at +1024,
    /// the command table at +2048.
    tables: u64,
    /// The DMA staging page.
    data_page: u64,
}

static PORT: SpinLock<Option<Port>> = SpinLock::new(None);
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

/// DMA memory access: the frame's bytes through the HHDM.
fn dma_slice(base: u64, hhdm: u64, offset: u64, len: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((base + offset + hhdm) as *mut u8, len) }
}

fn dma_write_u32(base: u64, hhdm: u64, offset: u64, value: u32) {
    unsafe { core::ptr::write_volatile((base + offset + hhdm) as *mut u32, value) }
}

fn dma_read_u64(base: u64, hhdm: u64, offset: u64) -> u64 {
    unsafe { core::ptr::read_volatile((base + offset + hhdm) as *const u64) }
}

struct PciHit {
    slot: u8,
}

/// Bus 0's SATA slot: class 01, subclass 06, prog-if 01 - AHCI whatever
/// the vendor spells. QEMU's ich9-ahci answers 8086:2922.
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

/// Finds the HBA and returns BAR5's page-aligned PHYSICAL base, memory
/// space and bus mastering already opened. The caller maps the page -
/// the HHDM covers RAM, not the PCI hole - and hands the virtual base
/// to [`init`]. One-shot: the second call answers `None`.
pub fn probe_bar() -> Option<u64> {
    if PROBED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let hit = scan_pci()?;
    let bar5 = pci_read(0, hit.slot, 0x24);
    if bar5 & 1 != 0 {
        return None; // an I/O BAR is not an AHCI HBA
    }
    let bar = (bar5 & 0xFFFF_FFF0) as u64;
    if bar == 0 {
        return None;
    }
    // Memory space and bus mastering: the HBA's DMA needs both.
    pci_write(0, hit.slot, 0x04, pci_read(0, hit.slot, 0x04) | 0x7);
    Some(bar)
}

impl Port {
    /// The port's register block address within the mapped BAR.
    fn regs(&self, offset: u64) -> u64 {
        self.bar + 0x100 + 0x80 * self.index + offset
    }

    /// Stops the port engine: START off, wait CR cleared; FRE off, wait
    /// FR cleared. Returns the engine to the configuration-safe state.
    fn engine_stop(&mut self) -> Result<(), AhciError> {
        let cmd = self.regs(P_REG_CMD);
        let mut spin = 0u64;
        mmio_write32(cmd, 0, mmio_read32(cmd, 0) & !CMD_START);
        while mmio_read32(cmd, 0) & CMD_CR != 0 {
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(AhciError::EngineStuck);
            }
            core::hint::spin_loop();
        }
        mmio_write32(cmd, 0, mmio_read32(cmd, 0) & !CMD_FRE);
        spin = 0;
        while mmio_read32(cmd, 0) & CMD_FR != 0 {
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(AhciError::EngineStuck);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    /// Installs the DMA bases while the engine is stopped, then starts
    /// the FIS receive and the command engine.
    fn engine_start(&mut self) -> Result<(), AhciError> {
        let base = self.regs(0);
        mmio_write32(base, P_REG_CLB, self.tables as u32);
        mmio_write32(base, P_REG_CLB + 4, (self.tables >> 32) as u32);
        mmio_write32(base, P_REG_FB, (self.tables + 1024) as u32);
        mmio_write32(base, P_REG_FB + 4, ((self.tables + 1024) >> 32) as u32);
        // The error register accumulates until cleared; a stale bit
        // would shadow every later status.
        mmio_write32(base, P_REG_SERR, 0xFFFF_FFFF);
        let cmd = self.regs(P_REG_CMD);
        mmio_write32(cmd, 0, mmio_read32(cmd, 0) | CMD_FRE);
        let mut spin = 0u64;
        while mmio_read32(cmd, 0) & CMD_FR == 0 {
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(AhciError::EngineStuck);
            }
            core::hint::spin_loop();
        }
        mmio_write32(cmd, 0, mmio_read32(cmd, 0) | CMD_START);
        Ok(())
    }

    /// Runs one command: fills the list entry, the command FIS and the
    /// one-entry PRDT, issues slot 0, polls the issue bit clear.
    fn run_command(
        &mut self,
        write: bool,
        command: u8,
        lba: u64,
        count: u16,
    ) -> Result<(), AhciError> {
        let hhdm = self.hhdm;
        // The command list entry: FIS length 5 DWs, the write bit, one
        // PRDT entry; the table base in DW1-2.
        let fis_flags: u32 = 5 | if write { 1 << 6 } else { 0 } | (1 << 16);
        dma_write_u32(self.tables, hhdm, 0, fis_flags);
        dma_write_u32(self.tables, hhdm, 4, (self.tables + 2048) as u32);
        dma_write_u32(self.tables, hhdm, 8, ((self.tables + 2048) >> 32) as u32);

        // The host-to-device command FIS, one dword at a time. The
        // shape: type+C, command, features low, LBA 23:0, device with
        // the LBA flag, LBA 47:24, features high, the sector count in
        // both halves, control zero.
        let table = 2048;
        let lba_b0 = (lba & 0xFF) as u32;
        let lba_b1 = ((lba >> 8) & 0xFF) as u32;
        let lba_b2 = ((lba >> 16) & 0xFF) as u32;
        let lba_b3 = ((lba >> 24) & 0xFF) as u32;
        let lba_b4 = ((lba >> 32) & 0xFF) as u32;
        // Byte 0 carries the FIS type with the C bit set high, byte 1
        // is the command itself - the first bring-up put the flag in
        // byte 1 and the controller saw command 0x80.
        dma_write_u32(
            self.tables,
            hhdm,
            table,
            ((FIS_H2D as u32) | 0x80) | ((command as u32) << 8) | (lba_b0 << 24),
        );
        dma_write_u32(
            self.tables,
            hhdm,
            table + 4,
            lba_b1 | (lba_b2 << 8) | (0x40 << 16) | (lba_b3 << 24),
        );
        dma_write_u32(
            self.tables,
            hhdm,
            table + 8,
            lba_b4 | ((count as u32) << 16),
        );

        // The one-entry PRDT at table + 0x80: the staging page, the
        // full transfer, the interrupt flag set.
        let bytes = count as u64 * 512;
        dma_write_u32(self.tables, hhdm, table + 0x80, self.data_page as u32);
        dma_write_u32(
            self.tables,
            hhdm,
            table + 0x84,
            (bytes - 1) as u32 | (1 << 31),
        );

        // Issue slot 0 through a stopped engine - started here, stopped
        // after, the fixture's pace never justifies keeping it running.
        let cmd = self.regs(P_REG_CMD);
        mmio_write32(cmd, 0, mmio_read32(cmd, 0) | CMD_START);
        let ci = self.regs(P_REG_CI);
        mmio_write32(ci, 0, 1);

        let mut spin = 0u64;
        while mmio_read32(ci, 0) & 1 != 0 {
            spin += 1;
            if spin > SPIN_LIMIT {
                mmio_write32(cmd, 0, mmio_read32(cmd, 0) & !CMD_START);
                return Err(AhciError::CommandStuck);
            }
            core::hint::spin_loop();
        }
        mmio_write32(cmd, 0, mmio_read32(cmd, 0) & !CMD_START);
        spin = 0;
        while mmio_read32(cmd, 0) & CMD_CR != 0 {
            spin += 1;
            if spin > SPIN_LIMIT {
                return Err(AhciError::EngineStuck);
            }
            core::hint::spin_loop();
        }
        // The task file's status and error halves: any error or busy
        // shape at completion is a failed command.
        let tfd = mmio_read32(self.regs(0x20), 0);
        if (tfd & 0xFF) != 0 || ((tfd >> 8) & 0x1) != 0 {
            return Err(AhciError::CommandFailed);
        }
        Ok(())
    }

    /// Reads `count` 512-byte sectors at `lba` into the staging page
    /// and copies them out.
    fn io_read(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AhciError> {
        self.check_transfer(lba, count, buf.len())?;
        self.run_command(false, ATA_READ_DMA_EXT, lba, count as u16)?;
        let hhdm = self.hhdm;
        let stage = dma_slice(self.data_page, hhdm, 0, 4096);
        buf[..count * 512].copy_from_slice(&stage[..count * 512]);
        Ok(())
    }

    /// Writes `count` 512-byte sectors from `buf` at `lba`, the read's
    /// mirror: the staging page fills first.
    fn io_write(&mut self, lba: u64, count: usize, buf: &[u8]) -> Result<(), AhciError> {
        self.check_transfer(lba, count, buf.len())?;
        let hhdm = self.hhdm;
        let stage = dma_slice(self.data_page, hhdm, 0, 4096);
        stage[..count * 512].copy_from_slice(buf);
        self.run_command(true, ATA_WRITE_DMA_EXT, lba, count as u16)
    }

    fn check_transfer(&self, lba: u64, count: usize, len: usize) -> Result<(), AhciError> {
        if count == 0 || count > BURST_SECTORS || len != count * 512 {
            return Err(AhciError::InvalidArgument);
        }
        if lba
            .checked_add(count as u64)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(AhciError::InvalidArgument);
        }
        Ok(())
    }
}

/// Boots the HBA over the mapped BAR: enable, the first implemented
/// port, engine setup, IDENTIFY DEVICE. `frames` are the `DMA_FRAMES`
/// contiguous pages the boot reserved; `hhdm` maps them; `bar` is the
/// kernel virtual address the caller mapped BAR5's page at.
///
/// # Safety
///
/// The frames must be kernel-reserved, page-aligned physical pages the
/// device may DMA into, `hhdm`-mapped; `bar` must be the mapped MMIO.
pub unsafe fn init(frames: &[u64], hhdm: u64, bar: u64) -> Result<&'static str, AhciError> {
    if frames.len() < DMA_FRAMES as usize {
        return Err(AhciError::InvalidArgument);
    }

    // The HBA enable bit gates everything else; SeaBIOS may have set it
    // already, the write is idempotent.
    let ghc = mmio_read32(bar, REG_GHC);
    mmio_write32(bar, REG_GHC, ghc | GHC_AE);

    // The first implemented port: the PI bitmap's lowest set bit.
    let pi = mmio_read32(bar, REG_PI);
    if pi == 0 {
        return Err(AhciError::NoDevice);
    }
    let index = pi.trailing_zeros() as u64;

    // The tables page: the command list at +0, the FIS receive area at
    // +1024 (256-aligned), the command table at +2048 (128-aligned).
    let tables = frames[0];
    let data_page = frames[1];
    dma_slice(tables, hhdm, 0, 4096).fill(0);
    dma_slice(data_page, hhdm, 0, 4096).fill(0);

    let mut port = Port {
        bar,
        hhdm,
        index,
        sectors: 0,
        model: [b' '; 40],
        tables,
        data_page,
    };

    port.engine_stop()?;
    port.engine_start()?;

    // The signature: an ATA drive answers 00000101 in the low word.
    let sig = mmio_read32(port.regs(P_REG_SIG), 0);
    if sig & 0xFFFF != 0x0101 {
        return Err(AhciError::BadRegisters);
    }

    // IDENTIFY DEVICE: 512 bytes into the staging page; words 100-103
    // carry the 48-bit sector count.
    port.run_command(false, ATA_IDENTIFY_DEVICE, 0, 1)?;
    port.sectors = dma_read_u64(data_page, hhdm, 200);
    if port.sectors == 0 {
        return Err(AhciError::BadRegisters);
    }
    port.model
        .copy_from_slice(dma_slice(data_page, hhdm, 54, 40));

    let name = alloc::format!("SATA port {} '{}'", index, trim(&port.model));
    *PORT.lock() = Some(port);
    Ok(alloc::boxed::Box::leak(name.into_boxed_str()))
}

/// The capacity in 512-byte sectors, `None` when none probed.
pub fn sectors() -> Option<u64> {
    PORT.lock().as_ref().map(|dev| dev.sectors)
}

/// The port's index within the HBA, for the boot journal.
pub fn port_index() -> Option<u64> {
    PORT.lock().as_ref().map(|dev| dev.index)
}

/// The device's model text, for the boot journal and bootinfo.
pub fn model() -> Option<alloc::string::String> {
    PORT.lock()
        .as_ref()
        .map(|dev| alloc::string::String::from(trim(&dev.model)))
}

/// Reads `count` sectors starting at `lba` into `buf`; the buffer must
/// hold exactly `count * 512` bytes, and bursts stay within
/// [`BURST_SECTORS`] - callers loop.
pub fn read_sectors(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AhciError> {
    let mut dev = PORT.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(AhciError::NoDevice);
    };
    dev.io_read(lba, count, buf)
}

/// Writes `count` sectors from `buf` at `lba`, the read's mirror.
pub fn write_sectors(lba: u64, count: usize, buf: &[u8]) -> Result<(), AhciError> {
    let mut dev = PORT.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(AhciError::NoDevice);
    };
    dev.io_write(lba, count, buf)
}
