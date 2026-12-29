mod addr;
mod ahci;
mod ata;
mod cpu;
mod fbcon;
mod font8x8;
pub mod gdt;
pub mod idt;
mod nvme;
mod phys;
pub mod pic;
pub mod pit;
mod port;
mod serial;
pub mod sync;
pub mod syscall;
pub mod virtio;

pub use addr::{phys_to_virt, PhysAddr, VirtAddr};
pub use ahci::{
    init as ahci_init, model as ahci_model, probe_bar as ahci_probe_bar,
    read_sectors as ahci_read_sectors, sectors as ahci_sectors,
    write_sectors as ahci_write_sectors, AhciError, DMA_FRAMES as AHCI_DMA_FRAMES,
};
pub use ata::{
    drive as ata_drive, probe as ata_probe, read_sectors as ata_read_sectors, AtaError, DriveInfo,
};
pub use cpu::{
    cr3_read, cr3_write, disable_interrupts, disable_local_apic, enable_interrupts, enable_nxe,
    enable_sse, halt, halt_until_interrupt, invlpg, qemu_exit, read_msr, write_msr,
};
pub use fbcon::{ChannelMask, Screen};
pub use nvme::{
    init as nvme_init, model as nvme_model, probe_bar as nvme_probe_bar,
    read_sectors as nvme_read_sectors, sectors as nvme_sectors,
    write_sectors as nvme_write_sectors, NvmeError, DMA_FRAMES as NVME_DMA_FRAMES,
};
pub use phys::{phys_slice, phys_slice_mut, virt_slice_mut};
pub use serial::Serial;
pub use virtio::{
    blk_read as virtio_blk_read, blk_sectors as virtio_blk_sectors, init as virtio_init,
    net_mac as virtio_net_mac, net_recv as virtio_net_recv, net_send as virtio_net_send,
    set_klog as virtio_set_klog, DmaFrames as VirtioDma, VirtioError,
};

pub type FrameResult<T> = Result<T, FrameError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    NotImplemented,
    InvalidArgument,
}

#[cfg(test)]
mod tests {
    use super::{FrameError, FrameResult};

    fn stub_call() -> FrameResult<u32> {
        Err(FrameError::NotImplemented)
    }

    #[test]
    fn frame_calls_report_not_implemented() {
        assert_eq!(stub_call().unwrap_err(), FrameError::NotImplemented);
    }
}
