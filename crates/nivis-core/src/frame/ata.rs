//! The ATA ray seed: a polled PIO driver for the primary IDE channel.
//!
//! Roadmap phase 5, part 2 gave the kernel its first real block device.
//! QEMU's `-M pc` machine wires `-hda` to the PIIX3 IDE controller, so
//! no PCI enumeration is needed: the legacy ports at `0x1F0` answer
//! straight away. The driver speaks LBA48 (`READ SECTORS EXT`) and
//! polls the status register instead of taking interrupts - the ext2
//! backend is the only caller, its reads are short bursts, and a polled
//! wait in QEMU is microseconds. The device lock is taken with
//! interrupts off for the whole command: an IDE command sequence is a
//! fixed port choreography, and a tick landing in the middle of it must
//! not interleave another command's bytes.
//!
//! [`probe`] runs once at boot, before the ktest heap baseline, so a
//! drive found there is permanent kernel state and not a leak. Every
//! other call goes through the checked safe boundary: the frame owns
//! the port asm, callers hand over byte buffers and get errors back.

use super::port::{inb, outb};
use super::sync::SpinLock;

// Legacy primary-channel registers: the same box PC hardware has had
// since the 90s, and QEMU's default IDE bar.
const DATA: u16 = 0x1F0;
const SEC_COUNT: u16 = 0x1F2;
const LBA_LO: u16 = 0x1F3;
const LBA_MID: u16 = 0x1F4;
const LBA_HI: u16 = 0x1F5;
const DRIVE: u16 = 0x1F6;
const COMMAND: u16 = 0x1F7;
const CONTROL: u16 = 0x3F6;

const CMD_IDENTIFY: u8 = 0xEC;
const CMD_READ_EXT: u8 = 0x24;

const ST_BSY: u8 = 0x80;
const ST_DRQ: u8 = 0x08;
const ST_DF: u8 = 0x20;
const ST_ERR: u8 = 0x01;

/// One sector of the block device; the ext2 backend multiplies.
const SECTOR: usize = 512;
/// Longest burst per call: metadata reads are 1-2 sectors, file reads
/// loop in chunks. A bound keeps caller buffers and IRQ-off time small.
const MAX_BURST: usize = 16;
/// Status-register polls before a wait is declared stuck. QEMU answers
/// in a handful of polls; the ceiling exists for real hardware.
const TIMEOUT: u32 = 20_000_000;

/// The identity model field spans 20 words; the decoded name fits it.
const MODEL_MAX: usize = 40;

/// What the probe learned about the drive. Fixed-size by frame rule:
/// the frame never touches the heap, so the model rides in a byte
/// array decoded to `&str` on demand.
#[derive(Debug, Clone, Copy)]
pub struct DriveInfo {
    /// Addressable sectors (512 bytes each) reported by the device.
    pub sectors: u64,
    model_bytes: [u8; MODEL_MAX],
    model_len: usize,
}

impl DriveInfo {
    /// The device model string, byte-deswizzled and trimmed.
    pub fn model(&self) -> &str {
        core::str::from_utf8(&self.model_bytes[..self.model_len]).unwrap_or("")
    }
}

/// Why a device call failed. The kernel maps these onto VFS errors; no
/// raw status bytes cross the frame boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtaError {
    /// No drive answered the identify sequence.
    NoDrive,
    /// The device never left a wait state the sequence required.
    Timeout,
    /// The device reported an error or fault for the command.
    DeviceError,
    /// The call's arguments failed the frame's range checks.
    InvalidArgument,
}

/// The probed primary master; `None` until [`probe`] ran and succeeded.
static DEVICE: SpinLock<Option<DriveInfo>> = SpinLock::new(None);

/// Probes the primary master once at boot. A second call is a no-op:
/// the result is kernel-lifetime state, not something to re-fetch.
pub fn probe() -> bool {
    let mut device = DEVICE.lock();
    if device.is_some() {
        return true;
    }
    match identify() {
        Some(info) => {
            *device = Some(info);
            true
        }
        None => false,
    }
}

/// A copy of the probed drive info, `None` when no disk was found.
/// The ktest check and the boot log read through this.
pub fn drive() -> Option<DriveInfo> {
    DEVICE.lock().as_ref().cloned()
}

/// Reads `count` sectors starting at `lba` into `buf`. The buffer must
/// hold exactly `count * 512` bytes; bursts beyond [`MAX_BURST`] are
/// refused so IRQ-off time stays bounded - callers loop.
pub fn read_sectors(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AtaError> {
    if count == 0 || count > MAX_BURST || buf.len() != count * SECTOR {
        return Err(AtaError::InvalidArgument);
    }
    let info = drive().ok_or(AtaError::NoDrive)?;
    if lba
        .checked_add(count as u64)
        .is_none_or(|end| end > info.sectors)
    {
        return Err(AtaError::InvalidArgument);
    }
    // The whole burst runs with interrupts off: an IDE command is a
    // fixed port choreography, and the only ext2 caller keeps bursts
    // short so the tick is never held off for long.
    let device = DEVICE.lock_irq();
    let Some(_) = device.as_ref() else {
        return Err(AtaError::NoDrive);
    };
    for step in 0..count {
        read_one(lba + step as u64, 1, &mut buf[step * SECTOR..])?;
    }
    Ok(())
}

/// One LBA48 read command: the full port choreography, interrupts off.
///
/// Multi-sector bursts loop through here one sector at a time because
/// DRQ re-arms per sector and the per-sector wait is where an error
/// surfaces; the frame prefers many short commands over one long one.
fn read_one(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AtaError> {
    if wait_not_bsy().is_none() {
        return Err(AtaError::Timeout);
    }
    // LBA48 addressing: the high halves of the sector count and the
    // LBA go out first, then the low halves, all to the same ports.
    outb(DRIVE, 0x40); // master, LBA48
    io_wait();
    outb(SEC_COUNT, (count >> 8) as u8);
    outb(LBA_LO, (lba >> 24) as u8);
    outb(LBA_MID, (lba >> 32) as u8);
    outb(LBA_HI, (lba >> 40) as u8);
    outb(SEC_COUNT, count as u8);
    outb(LBA_LO, lba as u8);
    outb(LBA_MID, (lba >> 8) as u8);
    outb(LBA_HI, (lba >> 16) as u8);
    outb(COMMAND, CMD_READ_EXT);

    let mut status = wait_drq().ok_or(AtaError::Timeout)?;
    if status & (ST_ERR | ST_DF) != 0 {
        return Err(AtaError::DeviceError);
    }
    unsafe { insw(DATA, SECTOR / 2, buf.as_mut_ptr() as *mut u16) };
    // Reading the status register acks the sector and clears the
    // interrupt request the controller raised.
    status = inb(COMMAND);
    if status & ST_BSY != 0 && wait_not_bsy().is_none() {
        return Err(AtaError::Timeout);
    }
    if status & (ST_ERR | ST_DF) != 0 {
        return Err(AtaError::DeviceError);
    }
    Ok(())
}

/// IDENTIFY DEVICE: the probe sequence. Rejects everything that is not
/// a plain 512-byte-sector hard disk - ATAPI and SATA bridges identify
/// with signature words where the abort code would be, and the ext2
/// backend only knows how to read a flat LBA disk.
fn identify() -> Option<DriveInfo> {
    outb(DRIVE, 0xA0); // master
    io_wait();
    if inb(COMMAND) == 0xFF {
        // Floating bus: nothing attached.
        return None;
    }
    wait_not_bsy()?;
    outb(COMMAND, CMD_IDENTIFY);
    if inb(COMMAND) == 0 {
        return None;
    }
    let status = wait_drq()?;
    if status & ST_ERR != 0 {
        // Not a hard disk: an ATAPI or SATA device answers the IDE
        // identify with an abort whose LBA mid/high registers carry
        // its signature instead of zeros. Either way: no ext2 disk.
        return None;
    }
    let mut words = [0u16; 256];
    unsafe { insw(DATA, words.len(), words.as_mut_ptr()) };
    decode_identity(&words)
}

/// Turns the 256 identity words into [`DriveInfo`]. Split out from the
/// port sequence so the host tests can pin the parsing.
fn decode_identity(words: &[u16]) -> Option<DriveInfo> {
    // Word 106 bit 12: logical sectors larger than 512 bytes. The
    // driver's sector math assumes 512; a bigger geometry is a refusal,
    // not a silent corruption.
    if words[106] & 0x1000 != 0 {
        return None;
    }
    // LBA48 sectors (words 100..104), falling back to the LBA28 figure
    // for ancient devices that report zero.
    let lba48 = u64::from(words[103]) << 48
        | u64::from(words[102]) << 32
        | u64::from(words[101]) << 16
        | u64::from(words[100]);
    let lba28 = u64::from(words[61]) << 16 | u64::from(words[60]);
    let sectors = if lba48 != 0 { lba48 } else { lba28 };
    if sectors == 0 {
        return None;
    }
    let mut model_bytes = [0u8; MODEL_MAX];
    let model_len = decode_model(&words[27..47], &mut model_bytes);
    Some(DriveInfo {
        sectors,
        model_bytes,
        model_len,
    })
}

/// The model string: ATA packs it byte-swapped per word, padded with
/// spaces on the right. Copies into the fixed-size buffer, trimmed -
/// the frame keeps heap-free.
fn decode_model(words: &[u16], out: &mut [u8; MODEL_MAX]) -> usize {
    let mut len = 0;
    for word in words {
        // Zero words end the field: some writers pad with NULs after
        // the space padding instead of filling the whole slot.
        if *word == 0 {
            break;
        }
        for byte in word.to_be_bytes() {
            if len < out.len() {
                out[len] = byte;
                len += 1;
            }
        }
    }
    // Trim trailing spaces: the field is space-padded to its end.
    while len > 0 && out[len - 1] == b' ' {
        len -= 1;
    }
    len
}

/// Spins until BSY clears; the status read is the wait itself.
/// `None` means the ceiling ran out.
fn wait_not_bsy() -> Option<u8> {
    let mut left = TIMEOUT;
    loop {
        let status = inb(COMMAND);
        if status & ST_BSY == 0 {
            return Some(status);
        }
        left -= 1;
        if left == 0 {
            return None;
        }
    }
}

/// Waits for a data transfer or an error report: BSY clear with DRQ or
/// ERR set. The caller reads the final status and acts on it.
fn wait_drq() -> Option<u8> {
    let mut left = TIMEOUT;
    loop {
        let status = inb(COMMAND);
        if status & ST_BSY == 0 {
            if status & ST_ERR != 0 {
                return Some(status);
            }
            if status & ST_DRQ != 0 {
                return Some(status);
            }
        }
        left -= 1;
        if left == 0 {
            return None;
        }
    }
}

/// Four alt-status reads: the spec's 400ns pause between register
/// writes, for emulated hardware as much as for silicon.
fn io_wait() {
    for _ in 0..4 {
        let _ = inb(CONTROL);
    }
}

/// 16-bit port reads into a word buffer: the sector transfer itself.
///
/// `cld` pins the direction flag forward - a caller's `std` would turn
/// the `rep insw` into a backwards walk. Flags are clobbered by it, so
/// no `preserves_flags` here; memory is assumed clobbered by default.
#[cfg(target_arch = "x86_64")]
unsafe fn insw(port: u16, words: usize, dst: *mut u16) {
    // SAFETY: the caller guarantees `dst` holds `words` writable u16s;
    // the port transfer is the frame's own checked boundary.
    unsafe {
        core::arch::asm!(
            "cld",
            "rep insw",
            in("dx") port,
            in("cx") words,
            inout("rdi") dst => _,
            lateout("cx") _,
            options(nostack)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model words arrive byte-swapped: each word's high byte is
    /// the first character of the pair, and the field is space-padded.
    #[test]
    fn model_unswaps_words_and_trims() {
        // "QEMU QEMU HARDISK" as ATA would pack it: each word's bytes
        // reversed, spaces to the end.
        let text = b"QEMU QEMU HARDISK    ";
        let mut words = [0u16; 20];
        for (index, pair) in text.as_chunks::<2>().0.iter().enumerate() {
            words[index] = u16::from_be_bytes(*pair);
        }
        let mut out = [0u8; MODEL_MAX];
        let len = decode_model(&words, &mut out);
        assert_eq!(&out[..len], b"QEMU QEMU HARDISK");
        let info = DriveInfo {
            sectors: 1,
            model_bytes: out,
            model_len: len,
        };
        assert_eq!(info.model(), "QEMU QEMU HARDISK");
    }

    /// Identity parsing: LBA48 figures win when present, LBA28 backs
    /// them up for pre-2002 drives, and odd geometries are refusals.
    #[test]
    fn identity_decodes_sectors_and_refuses_big_sectors() {
        let mut words = [0u16; 256];
        words[60] = 0x4000; // LBA28 low: 16384 sectors
        let info = decode_identity(&words).expect("decodes");
        assert_eq!(info.sectors, 16384);

        words[100] = 0x0002;
        words[101] = 0x0002;
        let info = decode_identity(&words).expect("decodes");
        assert_eq!(info.sectors, 131074); // LBA48 wins over LBA28

        words[106] = 0x1000; // logical sector > 512: unsupported
        assert!(decode_identity(&words).is_none());

        let zero = [0u16; 256];
        assert!(decode_identity(&zero).is_none());
    }
}
