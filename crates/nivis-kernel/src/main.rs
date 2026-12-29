#![no_std]
#![no_main]
#![allow(unexpected_cfgs)]

extern crate alloc;

macro_rules! klog {
    ($($arg:tt)*) => {
        $crate::klog::print(core::format_args!($($arg)*))
    };
}

mod banner;
mod epoll;
mod ext2;
mod fault;
mod ipc;
mod klog;
mod ktest;
mod net;
mod ns;
mod panic;
mod pipes;
mod pmem;
mod proc;
mod procfs;
mod ramfs;
mod sched;
mod sig;
mod syscalls;
mod user;
mod vdso;
mod vfs;
mod vmem;

use alloc::format;
use alloc::string::ToString;
use alloc::sync::Arc;

use banner::BootInfo;
use limine::{
    BaseRevision, RequestsEndMarker, RequestsStartMarker,
    request::{
        BootloaderInfoRequest, ExecutableAddressRequest, ExecutableCmdlineRequest,
        FirmwareTypeRequest, FramebufferRequest, HhdmRequest, MemmapRequest, ModulesRequest,
        StackSizeRequest,
    },
};
use nivis_core::{
    VERSION,
    frame::{
        AHCI_DMA_FRAMES, ChannelMask, NVME_DMA_FRAMES, Screen, Serial, ahci_init, ahci_probe_bar,
        ahci_sectors, ata_drive, ata_probe, enable_sse, gdt, nvme_init, nvme_probe_bar,
        nvme_sectors, syscall, virtio,
    },
};

unsafe extern "C" {
    static __kernel_virt_end: u8;
}

static NETD_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/netd.elf"));

static FETCH_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fetch.elf"));

#[used]
#[unsafe(link_section = ".limine_requests_start")]
static REQUESTS_START: RequestsStartMarker = RequestsStartMarker::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION: BaseRevision = BaseRevision::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOTLOADER_INFO: BootloaderInfoRequest = BootloaderInfoRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FIRMWARE_TYPE: FirmwareTypeRequest = FirmwareTypeRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static EXEC_CMDLINE: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER: FramebufferRequest = FramebufferRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMMAP: MemmapRequest = MemmapRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MODULES: ModulesRequest = ModulesRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static HHDM: HhdmRequest = HhdmRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static EXEC_ADDR: ExecutableAddressRequest = ExecutableAddressRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static STACK_SIZE: StackSizeRequest = StackSizeRequest::new(65536);

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static REQUESTS_END: RequestsEndMarker = RequestsEndMarker::new();

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    Serial::com1().init();

    klog!("nivis {} booting", VERSION);

    if !BASE_REVISION.is_supported() {
        klog!(
            "limine did not honor base revision 6, acting at rev {:?}",
            BASE_REVISION.actual_revision()
        );
    }

    let info = collect_boot_info();

    let kernel_range = EXEC_ADDR.response().map(|resp| {
        let image_size = (&raw const __kernel_virt_end as u64) - resp.virtual_base;
        pmem::PhysRange {
            base: resp.physical_base,
            len: image_size,
        }
    });
    pmem::init(
        MEMMAP.response().map(|resp| resp.entries()).unwrap_or(&[]),
        info.hhdm_offset,
        kernel_range,
    );

    enable_sse();

    gdt::install();

    fault::install();
    vmem::init(info.hhdm_offset);
    user::init(info.hhdm_offset);

    klog::console_init();
    banner::record(&info);
    ns::init();
    proc::warm_up();
    ipc::warm_up();
    ns::warm_up(|| ramfs::RamFs::new());
    user::warm_up();
    vdso::warm_up();

    if ata_probe() {
        let drive = ata_drive().expect("probed");
        klog!(
            "ata: primary master '{}' - {} sectors",
            drive.model(),
            drive.sectors
        );
    } else {
        klog!("ata: no primary drive, ext2 unavailable");
    }

    nivis_core::frame::virtio_set_klog(|args| klog::print(*args));
    let dma_base = pmem::alloc_contiguous(virtio::DMA_FRAMES as u64);
    let probe = dma_base
        .map(|base| {
            let mut frames = [0u64; virtio::DMA_FRAMES];
            for (index, slot) in frames.iter_mut().enumerate() {
                *slot = (base + index as u64) * nivis_core::mm::FRAME_SIZE;
            }
            virtio::init(&virtio::DmaFrames {
                frames,
                hhdm: info.hhdm_offset,
            })
        })
        .unwrap_or(virtio::Probe {
            blk: None,
            net: None,
        });
    if let Some((bar, sectors)) = probe.blk {
        klog!("virtio-blk: disk at {:#x}, {} sectors", bar, sectors);
    }
    if let Some((bar, mac)) = probe.net {
        klog!(
            "virtio-net: card at {:#x}, mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bar,
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
        net::init(Some(mac));
    } else {
        net::init(None);
    }

    const NVME_MMIO_BASE: u64 = 0xffffff0800000000;
    let nvme_base = pmem::alloc_contiguous(NVME_DMA_FRAMES);
    let bar_phys = nvme_probe_bar();
    if let (Some(base), Some(bar_phys)) = (nvme_base, bar_phys) {
        let mapped = vmem::with_mapper(|mapper| {
            for page in 0..2u64 {
                let virt = NVME_MMIO_BASE + page * nivis_core::mm::FRAME_SIZE;
                let rights = nivis_core::mm::Flags::WRITABLE.union(nivis_core::mm::Flags::NO_CACHE);
                mapper
                    .map_frame(
                        nivis_core::frame::VirtAddr::new(virt),
                        bar_phys / nivis_core::mm::FRAME_SIZE + page,
                        rights,
                    )
                    .map_err(|_| ())?;
            }
            Ok::<(), ()>(())
        });
        let mut nvme_frames = [0u64; NVME_DMA_FRAMES as usize];
        for (index, slot) in nvme_frames.iter_mut().enumerate() {
            *slot = (base + index as u64) * nivis_core::mm::FRAME_SIZE;
        }
        let outcome = mapped
            .ok_or(nivis_core::frame::NvmeError::BadRegisters)
            .and_then(|_| {
                unsafe { nvme_init(&nvme_frames, info.hhdm_offset, NVME_MMIO_BASE) }
            });
        match outcome {
            Ok(name) => klog!(
                "nvme: controller {} - {} sectors",
                name,
                nvme_sectors().unwrap_or(0)
            ),
            Err(err) => klog!("nvme: bring-up refused: {err:?}"),
        }
    }

    const AHCI_MMIO_BASE: u64 = 0xffffff1000000000;
    let ahci_base = pmem::alloc_contiguous(AHCI_DMA_FRAMES);
    let ahci_bar = ahci_probe_bar();
    if let (Some(base), Some((bar_phys, bar_bytes))) = (ahci_base, ahci_bar) {
        let mapped = vmem::with_mapper(|mapper| {
            for page in 0..bar_bytes.div_ceil(nivis_core::mm::FRAME_SIZE) {
                let virt = AHCI_MMIO_BASE + page * nivis_core::mm::FRAME_SIZE;
                let rights = nivis_core::mm::Flags::WRITABLE.union(nivis_core::mm::Flags::NO_CACHE);
                mapper
                    .map_frame(
                        nivis_core::frame::VirtAddr::new(virt),
                        bar_phys / nivis_core::mm::FRAME_SIZE + page,
                        rights,
                    )
                    .map_err(|_| ())?;
            }
            Ok::<(), ()>(())
        });
        let mut ahci_frames = [0u64; AHCI_DMA_FRAMES as usize];
        for (index, slot) in ahci_frames.iter_mut().enumerate() {
            *slot = (base + index as u64) * nivis_core::mm::FRAME_SIZE;
        }
        let outcome = mapped
            .ok_or(nivis_core::frame::AhciError::BadRegisters)
            .and_then(|_| {
                unsafe { ahci_init(&ahci_frames, info.hhdm_offset, AHCI_MMIO_BASE) }
            });
        match outcome {
            Ok(name) => klog!(
                "ahci: hba {} - {} sectors",
                name,
                ahci_sectors().unwrap_or(0)
            ),
            Err(err) => klog!("ahci: bring-up refused: {err:?}"),
        }
    }

    pmem::refresh_baseline();

    let root = ramfs::RamFs::new();
    vfs::init(root.clone());
    match vfs::mount("/proc", Arc::new(procfs::ProcFs)) {
        Ok(()) => klog!("procfs: mounted at /proc"),
        Err(err) => klog!("procfs: mount refused: {err:?}"),
    }
    vfs::warm_up(|| ramfs::RamFs::new());
    root.make_boot_dirs();
    let modules = MODULES.response().map(|resp| resp.modules()).unwrap_or(&[]);
    klog!("ramfs: {} boot file(s) from the bootloader", modules.len());
    for module in modules {
        root.import(module.path(), module.data());
    }
    root.import("/bin/netd", NETD_ELF);
    populate_link_farm(&root);

    root.import("/bin/fetch", FETCH_ELF);
    root.create_symlink("/bin/banner", "/bin/fetch");

    if info.bootloader_name.is_empty() {
        klog!("boot: boot-info response missing");
    } else {
        klog!(
            "boot: limine {} on {}, long mode",
            info.bootloader_version,
            info.firmware
        );
    }

    sched::init();
    syscall::install();
    sched::start_timer();

    spawn_netd();

    pmem::refresh_baseline();

    if info.cmdline.contains("ktest") {
        ktest::run(&info);
    }

    spawn_shell();
    klog!("boot complete, shell running");
    sched::run_idle()
}

#[cfg(not(net_offframe))]
fn spawn_netd() {
    klog!("net ray: in-frame, the stack crystallized into the kernel");
}

#[cfg(net_offframe)]
fn spawn_netd() {
    use nivis_core::flake::{Placement, Ray};
    use nivis_core::frame::virtio_net_mac;

    let placement = net::placement();
    if placement == Placement::InFrame {
        klog!("net ray: in-frame, the stack crystallized into the kernel");
        return;
    }
    if Ray::Network.default_placement() != Placement::OffFrame {
        panic!("net ray: the build flag contradicts the flake policy");
    }
    let Some(mac) = virtio_net_mac() else {
        klog!("netd: no card probed, the net ray idles without a lease");
        return;
    };
    let id = sched::reserve_task_id();
    let (calls, replies, pkt_in, pkt_out) = ipc::init_net_channels(id);
    let mac_arg = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    let argv = alloc::vec![
        alloc::string::ToString::to_string("netd"),
        calls.to_string(),
        replies.to_string(),
        pkt_in.to_string(),
        pkt_out.to_string(),
        mac_arg,
    ];
    let image = match user::load_elf_argv("netd", NETD_ELF, &argv) {
        Ok(image) => image,
        Err(err) => {
            klog!("netd: loader refused the image: {err:?}");
            return;
        }
    };
    proc::create(id, image.brk, image.mmap_top, argv);
    let _ = sched::spawn_user_reserved(
        id,
        sched::UserTask {
            name: "netd",
            address_space: image.space,
            saved_rsp: image.saved_rsp,
            kernel_stack: image.kernel_stack,
        },
        0,
    );
    klog!(
        "net ray: off-frame, netd pid {} on channels {calls}/{replies}/{pkt_in}/{pkt_out}",
        id
    );
}

fn populate_link_farm(root: &Arc<ramfs::RamFs>) {
    const APPLETS: [&str; 16] = [
        "ls", "cat", "mkdir", "rm", "cp", "mv", "uname", "sleep", "head", "tail", "wc", "clear",
        "id", "hostname", "kill", "yes",
    ];
    for dir in ["/bin", "/usr/bin", "/sbin", "/usr/sbin"] {
        for applet in APPLETS {
            root.create_symlink(&format!("{dir}/{applet}"), "/bin/busybox");
        }
    }
    root.create_symlink("/bin/sh", "/bin/busybox");
}

fn spawn_shell() {
    let Some(bytes) = vfs::read_file("/bin/busybox") else {
        klog!("shell: /bin/busybox missing from the ramfs, idle boot");
        return;
    };
    match user::load_elf_argv("sh", &bytes, &["sh"]) {
        Ok(image) => {
            let id = sched::reserve_task_id();
            proc::create(id, image.brk, image.mmap_top, alloc::vec!["sh".to_string()]);
            let task = sched::UserTask {
                name: "sh",
                address_space: image.space,
                saved_rsp: image.saved_rsp,
                kernel_stack: image.kernel_stack,
            };
            let _ = sched::spawn_user_reserved(id, task, 0);
        }
        Err(err) => klog!("shell: /bin/busybox refused by the loader: {err:?}"),
    }
}

fn collect_boot_info() -> BootInfo {
    let (bootloader_name, bootloader_version) = BOOTLOADER_INFO
        .response()
        .map(|resp| (resp.name(), resp.version()))
        .unwrap_or(("", ""));

    let firmware = FIRMWARE_TYPE
        .response()
        .map(|resp| match resp.firmware_type {
            limine::firmware::FIRMWARE_TYPE_EFI64 => "UEFI x64",
            limine::firmware::FIRMWARE_TYPE_EFI32 => "UEFI ia32",
            limine::firmware::FIRMWARE_TYPE_X86BIOS => "BIOS",
            limine::firmware::FIRMWARE_TYPE_SBI => "SBI",
            _ => "unknown",
        })
        .unwrap_or("unknown");

    let cmdline = EXEC_CMDLINE
        .response()
        .map(|resp| resp.cmdline())
        .unwrap_or("");

    let usable_mib = MEMMAP
        .response()
        .map(|resp| {
            resp.entries()
                .iter()
                .filter(|entry| entry.type_ == limine::memmap::MEMMAP_USABLE)
                .map(|entry| entry.length)
                .sum::<u64>()
                / (1024 * 1024)
        })
        .unwrap_or(0);

    let hhdm_offset = HHDM.response().map(|resp| resp.offset).unwrap_or(0);

    let first_fb = FRAMEBUFFER
        .response()
        .and_then(|resp| resp.framebuffers().first().copied());

    let (fb_w, fb_h, fb_bpp) = first_fb
        .map(|fb| (fb.width as u32, fb.height as u32, fb.bpp))
        .unwrap_or((0, 0, 0));

    let screen = first_fb.and_then(|fb| unsafe {
        Screen::try_new(
            fb.address() as *mut u8,
            fb.width as u32,
            fb.height as u32,
            fb.pitch as u32,
            ChannelMask::new(fb.red_mask_size, fb.red_mask_shift),
            ChannelMask::new(fb.green_mask_size, fb.green_mask_shift),
            ChannelMask::new(fb.blue_mask_size, fb.blue_mask_shift),
        )
    });

    BootInfo {
        bootloader_name,
        bootloader_version,
        firmware,
        cmdline,
        usable_mib,
        hhdm_offset,
        screen,
        fb_w,
        fb_h,
        fb_bpp,
    }
}
