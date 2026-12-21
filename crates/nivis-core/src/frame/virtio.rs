//! The virtio ray seed: legacy virtio-blk and virtio-net over PCI.
//!
//! Roadmap phase 6 gave the kernel real PCI devices: QEMU's
//! `virtio-blk-pci` and `virtio-net-pci`, driven in their legacy
//! (transitional, non-`VERSION_1`) shape - BAR0 as a span of I/O ports,
//! ring pages handed over as 4-KiB physical frame numbers, the whole
//! protocol the original 2008 spec described. Legacy is a deliberate
//! scope cut: no feature negotiation beyond `ACK | DRIVER | DRIVER_OK`,
//! no MSI-X, no shared-memory windows, and for net the 10-byte header
//! the legacy layout fixes (the modern one grows `num_buffers` to 12 -
//! a two-byte shift that silently corrupts every frame, so it is a
//! refusal here, not a guess).
//!
//! Everything the device touches by DMA lives in frames the kernel
//! hands over at [`init`]: ring pages and bounce buffers, physically
//! contiguous, zeroed once and kept forever. A heap `Vec` is virtually
//! contiguous but physically scattered - descriptors pointing into it
//! would DMA across arbitrary memory, so no heap byte ever reaches a
//! ring. Rings arrive zeroed: a garbage `avail.idx` sends the device
//! through wild descriptors, which is a general-protection fault, not
//! an I/O error.
//!
//! Two quirks of QEMU's legacy interface the driver bakes in, both
//! learned the hard way: the first status write must be zero (the
//! reset the spec asks for - without it the device keeps the firmware's
//! ring size and cursor, and every ring layout the driver computes is
//! wrong), and the device lays its rings out for its own default queue
//! size of 1024 regardless of a smaller QueueNum the driver writes -
//! so the driver mirrors that size instead of arguing.
//!
//! Completion is a spin-wait with interrupts off, the ATA frame
//! driver's shape: the used-ring cursor is single-owner state, and a
//! preempting tick between `notify` and the completion read would
//! desynchronize every later pop. QEMU answers a burst in
//! microseconds, so the IRQ-off window stays short.

use core::ptr::{read_volatile, write_bytes, write_volatile};

use super::port::{inb, inl, inw, outb, outl, outw};
use super::sync::SpinLock;

// ---- legacy virtio register offsets from the BAR0 I/O base ----

const GUEST_FEATURES: u16 = 0x04;
const QUEUE_PFN: u16 = 0x08;
const QUEUE_NUM: u16 = 0x0C;
const QUEUE_NUM_MAX: u16 = 0x0C;
const QUEUE_SEL: u16 = 0x0E;
const QUEUE_NOTIFY: u16 = 0x10;
const STATUS: u16 = 0x12;
/// The net device's config region: the six MAC bytes live first.
const NET_MAC: u16 = 0x14;
/// The blk device's config region: capacity in 512-byte sectors.
const BLK_CAPACITY: u16 = 0x14;

const ST_ACK: u8 = 1;
const ST_DRIVER: u8 = 2;
const ST_DRIVER_OK: u8 = 4;
const ST_FAILED: u8 = 0x80;

/// `VIRTIO_NET_F_MAC`: the config region's MAC bytes are honored.
const NET_F_MAC: u32 = 1 << 5;

// ---- PCI config access through the CF8/CFC ports ----

const PCI_ADDR: u16 = 0xCF8;
const PCI_DATA: u16 = 0xCFC;

const VENDOR_VIRTIO: u16 = 0x1AF4;
const DEVICE_BLK: u16 = 0x1001;
const DEVICE_NET: u16 = 0x1000;

// ---- descriptor and ring constants ----

/// Descriptor flag: the buffer is next in a chain.
const DESC_NEXT: u16 = 1;
/// Descriptor flag: the device writes this buffer (driver-read data).
const DESC_WRITE: u16 = 2;

/// Descriptor slots the driver actively uses: 16 RX buffers, one blk
/// chain, 16 TX slots. The RING LAYOUT below is sized for the device's
/// own default queue size - QEMU ignores a smaller legacy QueueNum and
/// lays its rings out for that, so the driver must mirror it.
const NET_BUFFERS: usize = 16;
/// The ring layout size: what QEMU's legacy virtio-pci keeps as its
/// queue size regardless of the driver's QueueNum write (its default,
/// 1024). Every offset below derives from it.
const RING_NUM: usize = 1024;
/// Ring pages per queue: desc table (16 KiB) + avail (2 KiB) + used
/// (8 KiB, page-aligned) rounds up to 8 pages of 4 KiB.
const QUEUE_PAGES: usize = 8;
/// Bytes per RX/TX bounce slot: an Ethernet frame behind the 10-byte
/// legacy header.
const NET_SLOT: usize = 2048;
/// Longest sector burst per blk request: the ext2 backend's bound.
const BLK_BURST: usize = 16;
/// The legacy virtio-net header: no `num_buffers`, that is modern-only.
const NET_HDR: usize = 10;
/// Status polls before a wait is declared stuck, the ATA frame
/// driver's ceiling scaled for DMA completion waits.
const TIMEOUT_ITERS: u32 = 100_000_000;

/// What a virtio call failed with. The kernel maps these onto VFS and
/// socket errors; no register bytes cross the frame boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioError {
    /// No device probed at boot.
    NoDevice,
    /// The arguments failed a range or shape check.
    InvalidArgument,
    /// The device never completed within the spin ceiling.
    Timeout,
    /// The device answered with an error status.
    DeviceError,
}

/// A descriptor-table entry, on-disk layout.
#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

/// The available ring: driver-owned, descriptors offered to the device.
/// Sized for the layout size the device uses, not the slot count.
#[repr(C)]
struct Avail {
    flags: u16,
    idx: u16,
    ring: [u16; RING_NUM],
}

/// One used-ring entry: the head descriptor and the byte count.
#[repr(C)]
struct UsedElem {
    elem: u32,
    len: u32,
}

/// The used ring: device-owned, completed descriptors land here.
#[repr(C)]
struct Used {
    flags: u16,
    idx: u16,
    ring: [UsedElem; RING_NUM],
}

/// Frames the kernel must hand over: 8 pages per ring (three rings),
/// net RX bounce (8), net TX bounce (8), blk data bounce (2) plus the
/// blk meta page. The count is part of the contract with `main`.
pub const DMA_FRAMES: usize = 3 * QUEUE_PAGES + 8 + 8 + 2 + 1;

/// The DMA layout the boot hands over: physical frame numbers of
/// kernel-reserved memory the devices may touch.
pub struct DmaFrames {
    /// One physical frame number per [`DMA_FRAMES`] page, in this
    /// order: the blk ring (8 pages), the net RX ring (8), the net TX
    /// ring (8), the RX bounce (8), the TX bounce (8), the blk data
    /// bounce (2), the blk meta page (1).
    pub frames: [u64; DMA_FRAMES],
    /// The higher-half direct-map offset, to reach the pages the
    /// driver borrows from the kernel's reservations.
    pub hhdm: u64,
}

/// One prepared virtqueue: zeroed ring pages plus the driver's cursors.
struct Queue {
    desc: *mut Desc,
    avail: *mut Avail,
    used: *mut Used,
    num: usize,
    /// Driver-side count of offered heads; `avail.idx` tracks it.
    offered: u32,
    /// Last used-ring index reaped.
    last_used: u16,
}

impl Queue {
    /// Builds a queue over [`QUEUE_PAGES`] physically contiguous pages
    /// at `phys` (a byte address), all ring memory zeroed first: the
    /// device trusts `avail.idx` to be a valid cursor, and garbage
    /// there is a wild-DMA fault, not an error. The layout mirrors the
    /// legacy spec at the device's own queue size: descriptors first,
    /// the available ring behind them, the used ring on the next page
    /// boundary.
    ///
    /// # Safety contract
    ///
    /// `phys` must be the first of [`QUEUE_PAGES`] kernel-reserved
    /// frames and `hhdm` must map them; nothing else touches these.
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

    /// Offers one descriptor head to the device and rings the doorbell.
    ///
    /// # Safety contract
    ///
    /// The queue's own pages, and every descriptor the head chain
    /// names, must be kernel-owned for the device's whole access.
    unsafe fn offer(&mut self, head: u16, bar: u16, queue_id: u16) {
        unsafe {
            let slot = self.offered as usize % self.num;
            write_volatile(&mut (*self.avail).ring[slot], head);
            // The index must publish after the ring slot; a volatile write
            // orders it against the device's read of this cursor.
            let idx = read_volatile(&(*self.avail).idx).wrapping_add(1);
            write_volatile(&mut (*self.avail).idx, idx);
            self.offered += 1;
            outw(bar + QUEUE_NOTIFY, queue_id);
        }
    }

    /// One completed head, if the device delivered one: `(head, len)`.
    /// Reaps at most one entry per call - the caller spins or drains.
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

    /// Spins until the device completes the outstanding head, with
    /// interrupts off (the caller's lock holds them down). Returns
    /// the byte count the device reported.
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

/// The probed block device: one request queue plus its bounce pages.
struct BlkDev {
    bar: u16,
    /// Capacity in 512-byte sectors, from the device config.
    sectors: u64,
    queue: Queue,
    /// Physical addresses the descriptors carry.
    data_phys: u64,
    meta_phys: u64,
    /// The 8-KiB data bounce and the meta page, through the HHDM.
    data: *mut u8,
    meta: *mut u8,
}

impl BlkDev {
    /// One read burst: header, data, status ride the bounce buffers as
    /// a three-descriptor chain; the whole command spins to completion
    /// with interrupts off.
    unsafe fn read_sectors(
        &mut self,
        lba: u64,
        count: usize,
        buf: &mut [u8],
    ) -> Result<(), VirtioError> {
        unsafe {
            // virtio-blk request header: type 0 = IN (device reads to us).
            write_volatile(self.meta.cast::<u32>(), 0);
            write_volatile(self.meta.add(4).cast::<u32>(), 0);
            write_volatile(self.meta.add(8).cast::<u64>(), lba);
            // The chain: header (device reads), data (device writes), the
            // one-byte status the device writes last.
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

/// The network card: RX and TX queues plus their bounce slots.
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
    /// Posts every RX bounce slot once: the device owns the buffers
    /// from here on, `recv` refills what it reaps.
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

    /// Hands one outbound frame to the device: the 10-byte legacy
    /// header and the frame share one bounce slot, one descriptor.
    /// Spins to completion with interrupts off - single TX in flight
    /// keeps the slot arithmetic trivial.
    unsafe fn send(&mut self, frame: &[u8]) -> Result<(), VirtioError> {
        if frame.len() < 14 || frame.len() > NET_SLOT - NET_HDR {
            return Err(VirtioError::InvalidArgument);
        }
        unsafe {
            let slot = self.tx.offered as usize % NET_BUFFERS;
            let at = self.tx_bounce.add(slot * NET_SLOT);
            // Header: no flags, no GSO, length field covers the header
            // itself - the shape every legacy stack writes.
            write_volatile(at.add(0), 0u8); // flags
            write_volatile(at.add(1), 0u8); // gso_type = NONE
            write_volatile(at.add(2).cast::<u16>(), NET_HDR as u16);
            write_volatile(at.add(4).cast::<u16>(), 0u16); // gso_size
            write_volatile(at.add(6).cast::<u16>(), 0u16); // csum_start
            write_volatile(at.add(8).cast::<u16>(), 0u16); // csum_offset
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

    /// Pops one inbound frame into `buf`, refilling the slot it came
    /// from. `None` when nothing arrived. Called from poll loops, so
    /// no spin and no IRQ-off: the used ring read is the only shared
    /// state and it is cursor-shaped.
    unsafe fn recv(&mut self, buf: &mut [u8]) -> Option<usize> {
        unsafe {
            let (desc_index, len) = self.rx.reap()?;
            let slot = desc_index as usize % NET_BUFFERS;
            if (len as usize) < NET_HDR || (len as usize) > NET_SLOT {
                // A frame the driver cannot have sent a buffer for: refill
                // and drop, the poll loop treats None the same.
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

    /// Re-posts one RX bounce slot: the descriptor stays as primed,
    /// only the available ring gets the head back.
    unsafe fn refill(&mut self, slot: usize) {
        unsafe { self.rx.offer(slot as u16, self.bar, 0) }
    }
}

/// What the probe found, for the boot journal and the ktest checks.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    /// The block device: its BAR and sector capacity.
    pub blk: Option<(u16, u64)>,
    /// The network card: its BAR and MAC.
    pub net: Option<(u16, [u8; 6])>,
}

// The queues and devices live behind kernel spinlocks; the raw
// pointers they carry are the DMA pages `init` reserved, which nothing
// else owns. The locks are the sync story, `Send` just states it.
unsafe impl Send for Queue {}
unsafe impl Send for BlkDev {}
unsafe impl Send for NetDev {}

/// The frame cannot reach the kernel's klog macro; probe diagnostics
/// go through a callback `main` installs before probing.
static KLOG_HOOK: SpinLock<Option<fn(&core::fmt::Arguments<'_>)>> = SpinLock::new(None);

/// Installs the boot-log callback: virtio bring-up refusals ride the
/// same serial journal every other boot line does.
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

/// Probes both devices once at boot. The kernel hands over
/// [`DMA_FRAMES`] pages it reserved before any baseline; a second call
/// is a no-op. Each device comes up independently - a machine with
/// only one gets only one.
pub fn init(dma: &DmaFrames) -> Probe {
    let mut probed = Probe {
        blk: None,
        net: None,
    };
    if BLK.lock().is_some() || NET.lock().is_some() {
        return probed;
    }
    let hits = scan_pci();

    // Frame layout, the contract DmaFrames documents: three 8-page
    // ring regions, then the bounces and the blk scratch.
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

/// Brings the block device up: status walk, queue, capacity read.
///
/// # Safety contract
///
/// `ring`/`data`/`meta` must be kernel-reserved physical frames the
/// device may DMA into, and `hhdm` must map them.
unsafe fn bring_up_blk(
    bar: u16,
    ring_phys: u64,
    data_phys: u64,
    meta_phys: u64,
    hhdm: u64,
) -> Result<BlkDev, VirtioError> {
    unsafe {
        // The legacy spec's first status write is zero: it resets every
        // queue the firmware left behind (its ring size, its cursor) -
        // skip it and the device keeps SeaBIOS's layout, which is not
        // ours.
        outb(bar + STATUS, 0);
        outb(bar + STATUS, ST_ACK | ST_DRIVER);
        outl(bar + GUEST_FEATURES, 0);
        let queue = Queue::over(ring_phys, hhdm);
        outw(bar + QUEUE_SEL, 0);
        let max = inw(bar + QUEUE_NUM_MAX);
        if max == 0 {
            return Err(VirtioError::NoDevice);
        }
        // The device keeps its own default queue size for the layout no
        // matter what a legacy driver writes into QueueNum (QEMU does) -
        // mirror it: write it back for the spec's sake, size for theirs.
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

/// Brings the network card up: status walk, both queues, MAC read,
/// RX buffers posted. Queue 0 is RX, queue 1 is TX - the legacy order.
///
/// # Safety contract
///
/// Same as [`bring_up_blk`] for the four regions it names.
unsafe fn bring_up_net(
    bar: u16,
    rx_ring: u64,
    tx_ring: u64,
    rx_phys: u64,
    tx_phys: u64,
    hhdm: u64,
) -> Result<NetDev, VirtioError> {
    unsafe {
        // Same reset-first discipline as the block device: the firmware's
        // queue state must not survive into this driver.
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

/// One PCI config dword through the CF8/CFC choreography.
fn pci_read(bus: u8, slot: u8, offset: u8) -> u32 {
    let addr = 0x8000_0000 | ((bus as u32) << 16) | ((slot as u32) << 11) | (offset as u32 & 0xFC);
    outl(PCI_ADDR, addr);
    inl(PCI_DATA)
}

/// One PCI config write, same choreography.
fn pci_write(bus: u8, slot: u8, offset: u8, value: u32) {
    let addr = 0x8000_0000 | ((bus as u32) << 16) | ((slot as u32) << 11) | (offset as u32 & 0xFC);
    outl(PCI_ADDR, addr);
    outl(PCI_DATA, value);
}

/// What one PCI walk found: the BAR0 I/O base of a legacy virtio device.
#[derive(Clone, Copy)]
struct PciHit {
    bar: u16,
}

/// Scans bus 0 for legacy virtio devices (revision 0, the non-Virtio-1
/// device ids). QEMU's `-M pc` wires them to bus 0 slots; the scan
/// covers every slot so a different order still finds them.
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
            continue; // an MMU-mapped BAR: the legacy shape needs ports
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
        // Legacy DMA does not need bus mastering, but the command word
        // must at least open I/O and memory space.
        pci_write(0, slot, 0x04, pci_read(0, slot, 0x04) | 0x7);
    }
    found
}

/// The block device's sector capacity, `None` when none probed.
pub fn blk_sectors() -> Option<u64> {
    BLK.lock().as_ref().map(|dev| dev.sectors)
}

/// Reads `count` sectors starting at `lba` into `buf`. The buffer must
/// hold exactly `count * 512` bytes; bursts beyond [`BLK_BURST`] are
/// refused so the IRQ-off spin stays bounded - callers loop.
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

/// The card's MAC, `None` when none probed.
pub fn net_mac() -> Option<[u8; 6]> {
    NET.lock().as_ref().map(|dev| dev.mac)
}

/// Sends one Ethernet frame through the card. Blocks (spins, IRQs
/// off) until the device reports the buffer consumed.
pub fn net_send(frame: &[u8]) -> Result<(), VirtioError> {
    let mut dev = NET.lock_irq();
    let Some(dev) = dev.as_mut() else {
        return Err(VirtioError::NoDevice);
    };
    unsafe { dev.send(frame) }
}

/// Pops one inbound frame into `buf`, `None` when the wire was quiet.
/// Called from poll loops - never spins, never holds interrupts off.
pub fn net_recv(buf: &mut [u8]) -> Option<usize> {
    let mut dev = NET.lock();
    unsafe { dev.as_mut()?.recv(buf) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 10-byte legacy header: `hdr_len` is 10 because there is no
    /// `num_buffers` word - the modern shape would make it 12 and
    /// every frame would ride two bytes off.
    #[test]
    fn legacy_net_header_is_ten_bytes() {
        assert_eq!(NET_HDR, 10);
    }

    /// The DMA contract: three ring regions of 8 pages, both net
    /// bounce regions, the blk data bounce and its meta page, in that
    /// order.
    #[test]
    fn dma_layout_matches_the_documented_order() {
        assert_eq!(DMA_FRAMES, 43);
        // RX bounce spans 8 frames of NET_SLOT slots: 16 slots need
        // 32 KiB, exactly what 8 frames give.
        assert_eq!(NET_BUFFERS * NET_SLOT, 8 * 4096);
        // The blk burst fills its two data frames exactly.
        assert_eq!(BLK_BURST * 512, 2 * 4096);
        // One ring region: the desc table, the avail ring behind it,
        // the used ring page-aligned after that - inside 8 pages.
        let avail_at = RING_NUM * core::mem::size_of::<Desc>();
        let used_at = (avail_at + core::mem::size_of::<Avail>()).next_multiple_of(4096);
        let used_end = used_at + 8 + RING_NUM * core::mem::size_of::<UsedElem>();
        assert!(used_end <= QUEUE_PAGES * 4096);
    }
}
