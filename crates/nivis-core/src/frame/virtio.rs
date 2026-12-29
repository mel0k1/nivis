use core::ptr::{read_volatile, write_bytes, write_volatile};

use super::port::{inb, inl, inw, outb, outl, outw};
use super::sync::SpinLock;


const GUEST_FEATURES: u16 = 0x04;
const QUEUE_PFN: u16 = 0x08;
const QUEUE_NUM: u16 = 0x0C;
const QUEUE_NUM_MAX: u16 = 0x0C;
const QUEUE_SEL: u16 = 0x0E;
const QUEUE_NOTIFY: u16 = 0x10;
const STATUS: u16 = 0x12;
const NET_MAC: u16 = 0x14;
const BLK_CAPACITY: u16 = 0x14;

const ST_ACK: u8 = 1;
const ST_DRIVER: u8 = 2;
const ST_DRIVER_OK: u8 = 4;
const ST_FAILED: u8 = 0x80;

const NET_F_MAC: u32 = 1 << 5;


const PCI_ADDR: u16 = 0xCF8;
const PCI_DATA: u16 = 0xCFC;

const VENDOR_VIRTIO: u16 = 0x1AF4;
const DEVICE_BLK: u16 = 0x1001;
const DEVICE_NET: u16 = 0x1000;


const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;

const NET_BUFFERS: usize = 16;
const RING_NUM: usize = 1024;
const QUEUE_PAGES: usize = 8;
const NET_SLOT: usize = 2048;
const BLK_BURST: usize = 16;
const NET_HDR: usize = 10;
const TIMEOUT_ITERS: u32 = 100_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioError {
    NoDevice,
    InvalidArgument,
    Timeout,
    DeviceError,
}

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct Avail {
    flags: u16,
    idx: u16,
    ring: [u16; RING_NUM],
}

#[repr(C)]
struct UsedElem {
    elem: u32,
    len: u32,
}

#[repr(C)]
struct Used {
    flags: u16,
    idx: u16,
    ring: [UsedElem; RING_NUM],
}

pub const DMA_FRAMES: usize = 3 * QUEUE_PAGES + 8 + 8 + 2 + 1;

pub struct DmaFrames {
    pub frames: [u64; DMA_FRAMES],
    pub hhdm: u64,
}

struct Queue {
    desc: *mut Desc,
    avail: *mut Avail,
    used: *mut Used,
    num: usize,
    offered: u32,
    last_used: u16,
}

impl Queue {
    unsafe fn over(phys: u64, hhdm: u64) -> Self {
        unsafe {
            let base = (phys + hhdm) as *mut u8;
            write_bytes(base, 0, QUEUE_PAGES * 4096);
            let desc = base as *mut Desc;
            let avail = base.add(RING_NUM * core::mem::size_of::<Desc>()) as *mut Avail;
            let used_at = (RING_NUM * core::mem::size_of::<Desc>() + core::mem::size_of::<Avail>())
                .next_multiple_of(4096);
            let used = base.add(used_at) as *mut Used;
            Self {
                desc,
                avail,
                used,
                num: RING_NUM,
                offered: 0,
                last_used: 0,
            }
        }
    }

    unsafe fn offer(&mut self, head: u16, bar: u16, queue_id: u16) {
        unsafe {
            let slot = self.offered as usize % self.num;
            write_volatile(&mut (*self.avail).ring[slot], head);
            let idx = read_volatile(&(*self.avail).idx).wrapping_add(1);
            write_volatile(&mut (*self.avail).idx, idx);
            self.offered += 1;
            outw(bar + QUEUE_NOTIFY, queue_id);
        }
    }

    unsafe fn reap(&mut self) -> Option<(u16, u32)> {
        unsafe {
            let idx = read_volatile(&(*self.used).idx);
            if idx == self.last_used {
                return None;
            }
            let slot = self.last_used as usize % self.num;
            let entry = read_volatile(&(*self.used).ring[slot]);
            let result = (entry.elem as u16, entry.len);
            self.last_used = self.last_used.wrapping_add(1);
            Some(result)
        }
    }

    unsafe fn spin_completion(&mut self) -> Result<u32, VirtioError> {
        let mut left = TIMEOUT_ITERS;
        loop {
            if let Some((_, len)) = unsafe { self.reap() } {
                return Ok(len);
            }
            left -= 1;
            if left == 0 {
                return Err(VirtioError::Timeout);
            }
        }
    }
}

struct BlkDev {
    bar: u16,
    sectors: u64,
    queue: Queue,
    data_phys: u64,
    meta_phys: u64,
    data: *mut u8,
    meta: *mut u8,
}

impl BlkDev {
    unsafe fn read_sectors(
        &mut self,
        lba: u64,
        count: usize,
        buf: &mut [u8],
    ) -> Result<(), VirtioError> {
        unsafe {
            write_volatile(self.meta.cast::<u32>(), 0);
            write_volatile(self.meta.add(4).cast::<u32>(), 0);
            write_volatile(self.meta.add(8).cast::<u64>(), lba);
            let descs = self.queue.desc;
            write_volatile(&mut (*descs.add(0)).addr, self.meta_phys);
            write_volatile(&mut (*descs.add(0)).len, 16);
            write_volatile(&mut (*descs.add(0)).flags, DESC_NEXT);
            write_volatile(&mut (*descs.add(0)).next, 1);
            write_volatile(&mut (*descs.add(1)).addr, self.data_phys);
            write_volatile(&mut (*descs.add(1)).len, (count * 512) as u32);
            write_volatile(&mut (*descs.add(1)).flags, DESC_NEXT | DESC_WRITE);
            write_volatile(&mut (*descs.add(1)).next, 2);
            write_volatile(&mut (*descs.add(2)).addr, self.meta_phys + 512);
            write_volatile(&mut (*descs.add(2)).len, 1);
            write_volatile(&mut (*descs.add(2)).flags, DESC_WRITE);
            write_volatile(&mut (*descs.add(2)).next, 0);
            self.queue.offer(0, self.bar, 0);
            self.queue.spin_completion()?;
            let status = read_volatile(self.meta.add(512));
            if status != 0 {
                return Err(VirtioError::DeviceError);
            }
            buf.copy_from_slice(core::slice::from_raw_parts(self.data, count * 512));
        }
        Ok(())
    }
}

struct NetDev {
    bar: u16,
    mac: [u8; 6],
    rx: Queue,
    tx: Queue,
    rx_phys: u64,
    tx_phys: u64,
    rx_bounce: *mut u8,
    tx_bounce: *mut u8,
}

impl NetDev {
    unsafe fn prime_rx(&mut self) {
        unsafe {
            for slot in 0..NET_BUFFERS {
                let desc = &mut *self.rx.desc.add(slot);
                write_volatile(&mut desc.addr, self.rx_phys + (slot * NET_SLOT) as u64);
                write_volatile(&mut desc.len, NET_SLOT as u32);
                write_volatile(&mut desc.flags, DESC_WRITE);
                write_volatile(&mut desc.next, 0);
                self.rx.offer(slot as u16, self.bar, 0);
            }
        }
    }

    unsafe fn send(&mut self, frame: &[u8]) -> Result<(), VirtioError> {
        if frame.len() < 14 || frame.len() > NET_SLOT - NET_HDR {
            return Err(VirtioError::InvalidArgument);
        }
        unsafe {
            let slot = self.tx.offered as usize % NET_BUFFERS;
            let at = self.tx_bounce.add(slot * NET_SLOT);
            write_volatile(at.add(0), 0u8);
            write_volatile(at.add(1), 0u8);
            write_volatile(at.add(2).cast::<u16>(), NET_HDR as u16);
            write_volatile(at.add(4).cast::<u16>(), 0u16);
            write_volatile(at.add(6).cast::<u16>(), 0u16);
            write_volatile(at.add(8).cast::<u16>(), 0u16);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), at.add(NET_HDR), frame.len());
            let desc = &mut *self.tx.desc.add(slot);
            write_volatile(&mut desc.addr, self.tx_phys + (slot * NET_SLOT) as u64);
            write_volatile(&mut desc.len, (NET_HDR + frame.len()) as u32);
            write_volatile(&mut desc.flags, 0);
            write_volatile(&mut desc.next, 0);
            self.tx.offer(slot as u16, self.bar, 1);
            self.tx.spin_completion()?;
        }
        Ok(())
    }

    unsafe fn recv(&mut self, buf: &mut [u8]) -> Option<usize> {
        unsafe {
            let (desc_index, len) = self.rx.reap()?;
            let slot = desc_index as usize % NET_BUFFERS;
            if (len as usize) < NET_HDR || (len as usize) > NET_SLOT {
                self.refill(slot);
                return None;
            }
            let frame_len = (len as usize) - NET_HDR;
            let at = self.rx_bounce.add(slot * NET_SLOT + NET_HDR);
            let take = frame_len.min(buf.len());
            core::ptr::copy_nonoverlapping(at, buf.as_mut_ptr(), take);
            self.refill(slot);
            Some(take)
        }
    }

    unsafe fn refill(&mut self, slot: usize) {
        unsafe { self.rx.offer(slot as u16, self.bar, 0) }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Probe {
    pub blk: Option<(u16, u64)>,
    pub net: Option<(u16, [u8; 6])>,
}

unsafe impl Send for Queue {}
unsafe impl Send for BlkDev {}
unsafe impl Send for NetDev {}

static KLOG_HOOK: SpinLock<Option<fn(&core::fmt::Arguments<'_>)>> = SpinLock::new(None);

pub fn set_klog(hook: fn(&core::fmt::Arguments<'_>)) {
    *KLOG_HOOK.lock() = Some(hook);
}

fn klog_hook(args: &core::fmt::Arguments<'_>) {
    if let Some(hook) = KLOG_HOOK.lock().as_ref() {
        hook(args);
    }
}

static BLK: SpinLock<Option<BlkDev>> = SpinLock::new(None);
static NET: SpinLock<Option<NetDev>> = SpinLock::new(None);

pub fn init(dma: &DmaFrames) -> Probe {
    let mut probed = Probe {
        blk: None,
        net: None,
    };
    if BLK.lock().is_some() || NET.lock().is_some() {
        return probed;
    }
    let hits = scan_pci();

    let blk_ring = dma.frames[0];
    let rx_ring = dma.frames[QUEUE_PAGES];
    let tx_ring = dma.frames[QUEUE_PAGES * 2];
    let rx_bounce = dma.frames[QUEUE_PAGES * 3];
    let tx_bounce = dma.frames[QUEUE_PAGES * 3 + 8];
    let blk_data = dma.frames[QUEUE_PAGES * 3 + 16];
    let blk_meta = dma.frames[QUEUE_PAGES * 3 + 18];

    if let Some(hit) = hits[0] {
        match unsafe { bring_up_blk(hit.bar, blk_ring, blk_data, blk_meta, dma.hhdm) } {
            Ok(dev) => {
                probed.blk = Some((hit.bar, dev.sectors));
                *BLK.lock() = Some(dev);
            }
            Err(err) => klog_hook(&format_args!("virtio-blk: bring-up refused: {err:?}")),
        }
    }
    if let Some(hit) = hits[1] {
        match unsafe { bring_up_net(hit.bar, rx_ring, tx_ring, rx_bounce, tx_bounce, dma.hhdm) } {
            Ok(dev) => {
                probed.net = Some((hit.bar, dev.mac));
                *NET.lock() = Some(dev);
            }
            Err(err) => klog_hook(&format_args!("virtio-net: bring-up refused: {err:?}")),
        }
    }
    probed
}

unsafe fn bring_up_blk(
    bar: u16,
    ring_phys: u64,
    data_phys: u64,
    meta_phys: u64,
    hhdm: u64,
) -> Result<BlkDev, VirtioError> {
    unsafe {
        outb(bar + STATUS, 0);
        outb(bar + STATUS, ST_ACK | ST_DRIVER);
        outl(bar + GUEST_FEATURES, 0);
        let queue = Queue::over(ring_phys, hhdm);
        outw(bar + QUEUE_SEL, 0);
        let max = inw(bar + QUEUE_NUM_MAX);
        if max == 0 {
            return Err(VirtioError::NoDevice);
        }
        outw(bar + QUEUE_NUM, max);
        outl(bar + QUEUE_PFN, (ring_phys / 4096) as u32);
        outb(bar + STATUS, ST_ACK | ST_DRIVER | ST_DRIVER_OK);
        if inb(bar + STATUS) & ST_FAILED != 0 {
            return Err(VirtioError::DeviceError);
        }
        let lo = inl(bar + BLK_CAPACITY) as u64;
        let hi = inl(bar + BLK_CAPACITY + 4) as u64;
        let sectors = lo | hi << 32;
        if sectors == 0 {
            return Err(VirtioError::DeviceError);
        }
        Ok(BlkDev {
            bar,
            sectors,
            queue,
            data_phys,
            meta_phys,
            data: (data_phys + hhdm) as *mut u8,
            meta: (meta_phys + hhdm) as *mut u8,
        })
    }
}

unsafe fn bring_up_net(
    bar: u16,
    rx_ring: u64,
    tx_ring: u64,
    rx_phys: u64,
    tx_phys: u64,
    hhdm: u64,
) -> Result<NetDev, VirtioError> {
    unsafe {
        outb(bar + STATUS, 0);
        outb(bar + STATUS, ST_ACK | ST_DRIVER);
        outl(bar + GUEST_FEATURES, NET_F_MAC);
        let rx = Queue::over(rx_ring, hhdm);
        outw(bar + QUEUE_SEL, 0);
        let rx_max = inw(bar + QUEUE_NUM_MAX);
        if rx_max == 0 {
            return Err(VirtioError::NoDevice);
        }
        outw(bar + QUEUE_NUM, rx_max);
        outl(bar + QUEUE_PFN, (rx_ring / 4096) as u32);
        let tx = Queue::over(tx_ring, hhdm);
        outw(bar + QUEUE_SEL, 1);
        let tx_max = inw(bar + QUEUE_NUM_MAX);
        if tx_max == 0 {
            return Err(VirtioError::NoDevice);
        }
        outw(bar + QUEUE_NUM, tx_max);
        outl(bar + QUEUE_PFN, (tx_ring / 4096) as u32);
        outb(bar + STATUS, ST_ACK | ST_DRIVER | ST_DRIVER_OK);
        if inb(bar + STATUS) & ST_FAILED != 0 {
            return Err(VirtioError::DeviceError);
        }
        let mut mac = [0u8; 6];
        for (index, byte) in mac.iter_mut().enumerate() {
            *byte = inb(bar + NET_MAC + index as u16);
        }
        let mut dev = NetDev {
            bar,
            mac,
            rx,
            tx,
            rx_phys,
            tx_phys,
            rx_bounce: (rx_phys + hhdm) as *mut u8,
            tx_bounce: (tx_phys + hhdm) as *mut u8,
        };
        dev.prime_rx();
        Ok(dev)
    }
}

fn pci_read(bus: u8, slot: u8, offset: u8) -> u32 {
    let addr = 0x8000_0000 | ((bus as u32) << 16) | ((slot as u32) << 11) | (offset as u32 & 0xFC);
    outl(PCI_ADDR, addr);
    inl(PCI_DATA)
}

fn pci_write(bus: u8, slot: u8, offset: u8, value: u32) {
    let addr = 0x8000_0000 | ((bus as u32) << 16) | ((slot as u32) << 11) | (offset as u32 & 0xFC);
    outl(PCI_ADDR, addr);
    outl(PCI_DATA, value);
}

#[derive(Clone, Copy)]
struct PciHit {
    bar: u16,
}

fn scan_pci() -> [Option<PciHit>; 2] {
    let mut found = [None, None];
    for slot in 0..32u8 {
        let dword = pci_read(0, slot, 0x00);
        let vendor = dword as u16;
        if vendor != VENDOR_VIRTIO {
            continue;
        }
        let device = (dword >> 16) as u16;
        if (device != DEVICE_BLK && device != DEVICE_NET) || pci_read(0, slot, 0x08) & 0xFF != 0 {
            continue;
        }
        let bar = pci_read(0, slot, 0x10);
        if bar & 1 == 0 {
            continue;
        }
        let io = bar & 0xFFFF_FFFC;
        if io == 0 || io > 0xFFFF {
            continue;
        }
        let hit = PciHit { bar: io as u16 };
        let target = if device == DEVICE_BLK { 0 } else { 1 };
        if found[target].is_none() {
            found[target] = Some(hit);
        }
        pci_write(0, slot, 0x04, pci_read(0, slot, 0x04) | 0x7);
    }
    found
}

pub fn blk_sectors() -> Option<u64> {
    BLK.lock().as_ref().map(|dev| dev.sectors)
}

pub fn blk_read(lba: u64, count: usize, buf: &mut [u8]) -> Result<(), VirtioError> {
    if count == 0 || count > BLK_BURST || buf.len() != count * 512 {
        return Err(VirtioError::InvalidArgument);
    }
    let mut dev = BLK.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(VirtioError::NoDevice);
    };
    if lba
        .checked_add(count as u64)
        .is_none_or(|end| end > dev.sectors)
    {
        return Err(VirtioError::InvalidArgument);
    }
    unsafe { dev.read_sectors(lba, count, buf) }
}

pub fn net_mac() -> Option<[u8; 6]> {
    NET.lock().as_ref().map(|dev| dev.mac)
}

pub fn net_send(frame: &[u8]) -> Result<(), VirtioError> {
    let mut dev = NET.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(VirtioError::NoDevice);
    };
    unsafe { dev.send(frame) }
}

pub fn net_recv(buf: &mut [u8]) -> Option<usize> {
    let mut dev = NET.lock();
    unsafe { dev.as_mut()?.recv(buf) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_net_header_is_ten_bytes() {
        assert_eq!(NET_HDR, 10);
    }

    #[test]
    fn dma_layout_matches_the_documented_order() {
        assert_eq!(DMA_FRAMES, 43);
        assert_eq!(NET_BUFFERS * NET_SLOT, 8 * 4096);
        assert_eq!(BLK_BURST * 512, 2 * 4096);
        let avail_at = RING_NUM * core::mem::size_of::<Desc>();
        let used_at = (avail_at + core::mem::size_of::<Avail>()).next_multiple_of(4096);
        let used_end = used_at + 8 + RING_NUM * core::mem::size_of::<UsedElem>();
        assert!(used_end <= QUEUE_PAGES * 4096);
    }
}
