use super::port::{inb, outb};
use super::sync::SpinLock;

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

const SECTOR: usize = 512;
const MAX_BURST: usize = 16;
const TIMEOUT: u32 = 20_000_000;

const MODEL_MAX: usize = 40;

#[derive(Debug, Clone, Copy)]
pub struct DriveInfo {
    pub sectors: u64,
    model_bytes: [u8; MODEL_MAX],
    model_len: usize,
}

impl DriveInfo {
    pub fn model(&self) -> &str {
        core::str::from_utf8(&self.model_bytes[..self.model_len]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtaError {
    NoDrive,
    Timeout,
    DeviceError,
    InvalidArgument,
}

static DEVICE: SpinLock<Option<DriveInfo>> = SpinLock::new(None);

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

pub fn drive() -> Option<DriveInfo> {
    DEVICE.lock().as_ref().cloned()
}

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
    let device = DEVICE.lock_irq();
    let Some(_) = device.as_ref() else {
        return Err(AtaError::NoDrive);
    };
    for step in 0..count {
        read_one(lba + step as u64, 1, &mut buf[step * SECTOR..])?;
    }
    Ok(())
}

fn read_one(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), AtaError> {
    if wait_not_bsy().is_none() {
        return Err(AtaError::Timeout);
    }
    outb(DRIVE, 0x40);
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
    status = inb(COMMAND);
    if status & ST_BSY != 0 && wait_not_bsy().is_none() {
        return Err(AtaError::Timeout);
    }
    if status & (ST_ERR | ST_DF) != 0 {
        return Err(AtaError::DeviceError);
    }
    Ok(())
}

fn identify() -> Option<DriveInfo> {
    outb(DRIVE, 0xA0);
    io_wait();
    if inb(COMMAND) == 0xFF {
        return None;
    }
    wait_not_bsy()?;
    outb(COMMAND, CMD_IDENTIFY);
    if inb(COMMAND) == 0 {
        return None;
    }
    let status = wait_drq()?;
    if status & ST_ERR != 0 {
        return None;
    }
    let mut words = [0u16; 256];
    unsafe { insw(DATA, words.len(), words.as_mut_ptr()) };
    decode_identity(&words)
}

fn decode_identity(words: &[u16]) -> Option<DriveInfo> {
    if words[106] & 0x1000 != 0 {
        return None;
    }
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

fn decode_model(words: &[u16], out: &mut [u8; MODEL_MAX]) -> usize {
    let mut len = 0;
    for word in words {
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
    while len > 0 && out[len - 1] == b' ' {
        len -= 1;
    }
    len
}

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

fn io_wait() {
    for _ in 0..4 {
        let _ = inb(CONTROL);
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn insw(port: u16, words: usize, dst: *mut u16) {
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

    #[test]
    fn model_unswaps_words_and_trims() {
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

    #[test]
    fn identity_decodes_sectors_and_refuses_big_sectors() {
        let mut words = [0u16; 256];
        words[60] = 0x4000;
        let info = decode_identity(&words).expect("decodes");
        assert_eq!(info.sectors, 16384);

        words[100] = 0x0002;
        words[101] = 0x0002;
        let info = decode_identity(&words).expect("decodes");
        assert_eq!(info.sectors, 131074);

        words[106] = 0x1000;
        assert!(decode_identity(&words).is_none());

        let zero = [0u16; 256];
        assert!(decode_identity(&zero).is_none());
    }
}
