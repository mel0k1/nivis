//! The AHCI driver: a PCI MMIO HBA behind the HHDM, one command slot
//! on every implemented port, IDENTIFY and READ DMA EXT through PRDT.
//! Roadmap phase 10, part 3 - the SATA controller real machines boot
//! from, the shape between the IDE legacy ports and the NVMe queues.
//!
//! The shape mirrors the frame's other block drivers: one probed HBA
//! in a static slot, polled I/O with interrupts off, a burst cap so
//! the spin stays bounded. The protocol minimum the fixture needs:
//! HBA reset, per-port command list and receive-FIS areas, one command
//! table, identify through a register FIS, reads through a DMA setup
//! FIS - the data frame is page-aligned, so one PRDT entry per call.
//!
//! The BAR rides its own mapping: the HHDM covers RAM, not the PCI
//! hole, so [`probe_bar`] hands out the physical base and the boot
//! maps the HBA's pages through the kernel mapper, uncached, then
//! passes the virtual base to [`init`].
//!
//! # Safety contract
//!
//! The DMA frames come from `pmem::alloc_contiguous` at boot, the same
//! contract the virtio and NVMe drivers carry: kernel-reserved pages
//! the device may write, HHDM-mapped. Every MMIO access is volatile;
//! the controller slot is behind an IRQ-off spinlock, the frame shape.

use core::sync::atomic::{AtomicBool, Ordering};

use super::port::{inl, outl};
use super::sync::SpinLock;

// ---- PCI config access: the same CF8/CFC ports the other drivers speak ----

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

/// The DMA frames the driver needs: two pages per port - the port's
/// own page (command list, receive FIS, one command table) plus the
/// data page its PRDT points at. [`PORTS_MAX`] pages of each, handed
/// over contiguous at boot.
pub const DMA_FRAMES: u64 = 2 * PORTS_MAX;

/// Ports an HBA may carry; the spec caps the PI bitmap at 32.
const PORTS_MAX: u64 = 32;

/// The poll ceiling: one identify or one burst must land long before
/// this many spins; a dead controller costs a bounded hang, not forever.
const SPIN_LIMIT: u64 = 50_000_000;

/// Max sectors per call - the staging page is one 4 KiB PRDT frame.
const BURST_SECTORS: usize = 8;

/// HBA register offsets into the ABAR.
const REG_GHC: u64 = 0x04;
const REG_PI: u64 = 0x0C;
const PORT_STRIDE: u64 = 0x80;
const PORT_BASE: u64 = 0x100;

/// Port register offsets into a port's block.
const REG_PX_CLB: u64 = 0x00;
const REG_PX_FB: u64 = 0x08;
const REG_PX_IS: u64 = 0x10;
const REG_PX_IE: u64 = 0x14;
const REG_PX_CMD: u64 = 0x18;
const REG_PX_SSTS: u64 = 0x28;
const REG_PX_CI: u64 = 0x38;
/// Host-to-device FIS type, the command entry every port speaks.
const FIS_H2D: u8 = 0x27;
/// ATA opcodes.
const OP_IDENTIFY: u8 = 0xEC;
const OP_READ_DMA_EXT: u8 = 0x25;
const OP_WRITE_DMA_EXT: u8 = 0x35;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AhciError {
    NoDevice,
    /// The controller's or the port's ready bits never settled.
    NotReady,
    /// A command ended with an error bit in the task file.
    CommandFailed,
    /// A BAR, port shape or device the driver cannot drive.
    BadRegisters,
    InvalidArgument,
}

/// The HBA as the boot found it: the mapped BAR, the implemented-port
/// bitmap and the one port that answered IDENTIFY with a disk.
struct Hba {
    /// The ABAR's mapped virtual base - MMIO goes through it directly.
    bar: u64,
    /// The HHDM offset the DMA frames ride through.
    hhdm: u64,
    /// Byte address of each implemented port's DMA page, `None` where
    /// no device sits: slot 0 is the command list, 1024 the receive
    /// FIS area, 1280 the command table, the next page the data.
    port_page: [Option<u64>; 32],
    /// The port that carries the disk: index, size and identity.
    drive: Option<DrivePort>,
}

/// One drive-bearing port: identity and geometry from IDENTIFY.
struct DrivePort {
    index: u8,
    /// Capacity in 512-byte sectors, from the LBA48 words.
    sectors: u64,
    /// Model string, from words 27..46.
    model: [u8; 40],
}

static HBA: SpinLock<Option<Hba>> = SpinLock::new(None);

static PROBED: AtomicBool = AtomicBool::new(false);

/// The model's text, spaces trimmed.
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

struct PciHit {
    slot: u8,
}

/// Bus 0's SATA slot: class 01, subclass 06, prog-if 01 - AHCI v1
/// whatever the vendor spells. QEMU's ich9-ahci answers 8086:2922.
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

/// Sizes one memory BAR the standard way: write all ones, read back,
/// the bits that stuck spell the window, the original value restored.
/// A 64-bit BAR spans the `offset + 4` upper half. Returns `(base,
/// bytes)`.
fn size_bar(slot: u8, offset: u8) -> Option<(u64, u64)> {
    let raw = pci_read(0, slot, offset);
    if raw & 1 != 0 {
        return None; // an I/O BAR is not the ABAR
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
        // A 32-bit BAR spells its window inside one dword: the u64
        // complement would flip the upper half into the count.
        (!mask & 0xFFFF_FFFF).wrapping_add(1)
    };
    if base == 0 || !(0x100..=64 * 1024 * 1024).contains(&bytes) {
        return None;
    }
    Some((base, bytes))
}

/// Finds the HBA and returns the ABAR's page-aligned PHYSICAL base
/// with the window's byte size, memory space and bus mastering
/// already opened. The caller maps the pages - the HHDM covers RAM,
/// not the PCI hole - and hands the virtual base to [`init`].
/// One-shot: the second call answers `None`.
pub fn probe_bar() -> Option<(u64, u64)> {
    if PROBED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let hit = scan_pci()?;
    // The ABAR is the largest memory BAR the device carries: ich9's
    // data BARs ride lower offsets, the AHCI window always wins.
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
    // Memory space, bus mastering and parity: AHCI's DMA needs all.
    pci_write(0, hit.slot, 0x04, pci_read(0, hit.slot, 0x04) | 0x7);
    Some((bar, bytes))
}

/// Boots the HBA over the mapped ABAR: reset, per-port setup on every
/// port with a device attached, IDENTIFY on each. `frames` are the
/// `DMA_FRAMES` contiguous pages the boot reserved; `hhdm` maps them;
/// `bar` is the kernel virtual address the caller mapped the ABAR at.
///
/// # Safety
///
/// The frames must be kernel-reserved, page-aligned physical pages the
/// device may DMA into, `hhdm`-mapped; `bar` must be the mapped MMIO.
pub unsafe fn init(frames: &[u64], hhdm: u64, bar: u64) -> Result<&'static str, AhciError> {
    if frames.len() < DMA_FRAMES as usize {
        return Err(AhciError::InvalidArgument);
    }

    // Reset the controller: AE stays on through the reset, the spec
    // forbids dropping it here. GHC.HR self-clears on real silicon;
    // QEMU's HBA keeps the written bit set, so the spin is bounded and
    // the write below carries the reset away either way.
    mmio_write32(bar, REG_GHC, 0x8000_0001);
    let mut spin = 0u64;
    while mmio_read32(bar, REG_GHC) & 1 != 0 {
        spin += 1;
        if spin > SPIN_LIMIT / 50 {
            break;
        }
        core::hint::spin_loop();
    }
    // AHCI enable on, interrupts off: every port runs polled.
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
        // A device answers only where the PHY is up: DET 3 in SSTS.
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
    /// Wires one implemented port: DMA areas in, engine stopped while
    /// they are set, then FRE and ST on - and IDENTIFY to learn what
    /// hangs off it.
    fn setup_port(&mut self, port: u64, frame: u64, data: u64) -> Result<(), AhciError> {
        // The engine stops first: CR and FR must both fall before the
        // DMA areas move under a live controller.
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
        // One page hosts everything the port needs, offsets the
        // alignment rules pin: the command list at 0 (1 KiB aligned),
        // the receive FIS at 1024 (256), the command table at 1280
        // (128) - the next page carries the PRDT buffer alone.
        let list = frame;
        let fis = frame + 1024;
        mmio_write32(self.bar, port + REG_PX_CLB, list as u32);
        mmio_write32(self.bar, port + REG_PX_CLB + 4, (list >> 32) as u32);
        mmio_write32(self.bar, port + REG_PX_FB, fis as u32);
        mmio_write32(self.bar, port + REG_PX_FB + 4, (fis >> 32) as u32);
        dma_slice(frame, self.hhdm, 0, 2048).fill(0);
        // FRE, then ST: the engine walks the list from here on.
        mmio_write32(self.bar, port + REG_PX_CMD, 1 << 4);
        mmio_write32(self.bar, port + REG_PX_CMD, (1 << 4) | 1);

        let sectors = self.identify(port, frame, data, false)?;
        // The model field is ATA word-packed: byte-swapped per word,
        // space-padded, sometimes NUL-terminated - the same decode the
        // legacy ATA driver runs on its own identify page.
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

    /// Sends IDENTIFY DEVICE through command slot 0 and reads the
    /// geometry out of the staged page: LBA48 words first, the LBA28
    /// pair as the fallback older disks answer with.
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
        // The PRDT entry is sixteen bytes, not eight: DBA and DBAU
        // share the address qword, the byte count rides the LAST dword
        // (bits 21:0, zero-based) - the shape Linux's struct ahci_sg
        // spells. The count in the wrong dword left the sglist one
        // byte long: QEMU moved a single byte into a DBAU-corrupted
        // address and the page stayed zeros.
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

    /// Fills command slot 0's header: one FIS dword-count 5, one PRDT
    /// entry, the table's physical base. `write` raises the spec's W
    /// flag (bit 9) so the HBA knows the data direction.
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

    /// Waits for the command's device-to-host FIS: PxIS.DHRS (bit 0,
    /// the head of the FIS-received nibble: DHRS, PSDES, DSS, SDBS),
    /// the pending bits written away (write-one-to-clear), then the
    /// task file's error bit decides the verdict.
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

    /// Loads command slot 0 with a DMA setup FIS and fires it: the LBA
    /// split over the 48-bit fields, the sector count in the twelfth
    /// byte, the staging page as the single PRDT entry. The caller
    /// fills the stage before a write and drains it after a read.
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
        // The same sixteen-byte PRDT shape as identify: DBA, zero
        // DBAU and reserved dword, the zero-based byte count last.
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

    /// The drive's port block base and its two DMA pages: the port
    /// page with the command structures, the page the PRDT points at.
    fn drive(&self) -> Result<(u64, u64, u64), AhciError> {
        let index = self
            .drive
            .as_ref()
            .map(|drive| drive.index as u64)
            .ok_or(AhciError::NoDevice)?;
        let frame = self.port_page[index as usize].ok_or(AhciError::NoDevice)?;
        // The data page is the NEXT PAGE, not the next byte: a +1 here
        // aimed the PRDT one byte past the port's own frame, so every
        // transfer overwrote the command header it ran from - and the
        // HBA's post-transfer PRDBC store surfaced inside each read as
        // a phantom byte at offset 4.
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

    /// Reads `count` 512-byte sectors at `lba` into `buf` through the
    /// drive's port: one PRDT page per call, the burst cap keeps the
    /// IRQ-off spin bounded.
    fn io_read(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AhciError> {
        self.check_transfer(lba, count, buf.len())?;
        let (port, frame, data) = self.drive()?;
        self.submit(port, frame, data, false, lba, count)?;
        let stage = dma_slice(data, self.hhdm, 0, 4096);
        buf[..count * 512].copy_from_slice(&stage[..count * 512]);
        Ok(())
    }

    /// Writes `count` 512-byte sectors from `buf` at `lba`, the read's
    /// mirror: the staging page fills first, then the command flies.
    fn io_write(&mut self, lba: u64, count: usize, buf: &[u8]) -> Result<(), AhciError> {
        self.check_transfer(lba, count, buf.len())?;
        let (port, frame, data) = self.drive()?;
        let stage = dma_slice(data, self.hhdm, 0, 4096);
        stage[..count * 512].copy_from_slice(buf);
        self.submit(port, frame, data, true, lba, count)
    }
}

/// The drive's capacity in 512-byte sectors, `None` when none probed.
pub fn sectors() -> Option<u64> {
    let hba = HBA.lock();
    hba.as_ref()?.drive.as_ref().map(|drive| drive.sectors)
}

/// The drive's model text, for the boot journal and bootinfo.
pub fn model() -> Option<alloc::string::String> {
    let hba = HBA.lock();
    hba.as_ref()?
        .drive
        .as_ref()
        .map(|drive| alloc::string::String::from(trim(&drive.model)))
}

/// Reads `count` sectors starting at `lba` into `buf`; the buffer must
/// hold exactly `count * 512` bytes, and bursts stay within
/// [`BURST_SECTORS`] - callers loop.
pub fn read_sectors(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AhciError> {
    let mut hba = HBA.lock_irq();
    let Some(hba) = hba.as_mut() else {
        return Err(AhciError::NoDevice);
    };
    hba.io_read(lba, count, buf)
}

/// Writes `count` sectors from `buf` at `lba`, the read's mirror.
pub fn write_sectors(lba: u64, count: usize, buf: &[u8]) -> Result<(), AhciError> {
    let mut hba = HBA.lock_irq();
    let Some(hba) = hba.as_mut() else {
        return Err(AhciError::NoDevice);
    };
    hba.io_write(lba, count, buf)
}
