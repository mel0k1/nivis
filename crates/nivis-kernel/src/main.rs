//! Nivis kernel entry point.
//!
//! Roadmap phase 5, part 2: the boot also probes the primary IDE
//! drive, the block device the ext2 backend (mounted by the ktest)
//! reads through.
//!
//! Boot through Limine, bring up the frame
//! console, take physical memory, then virtual memory - own page tables
//! and a kernel heap - then raise threads and the preemptive tick, own
//! the descriptor tables, arm the syscall instruction, and journal the
//! boot facts. The boot protocol hands us long mode, a stack, the
//! higher-half mapping and boot information; everything below is Rust.

#![no_std]
#![no_main]
// The position flag is cargo-emitted by the build step, not known to
// rustc's built-in cfg list.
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

// End of the kernel image in the virtual address space; the linker
// script places it just past `.bss`.
unsafe extern "C" {
    static __kernel_virt_end: u8;
}

/// The net ray process, built by the build step and embedded here:
/// when the flag puts the ray off-frame, this image becomes netd.
static NETD_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/netd.elf"));

/// The fetch applet, built by the build step and embedded here: the
/// system face, raised on demand from the shell where the boot banner
/// used to be.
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

/// Limine enters here in long mode: paging on, fresh stack, interrupts off.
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

    // Physical allocator up before anything wants a frame. The kernel
    // image range comes from the boot protocol plus the linker symbol.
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

    // Real binaries reach for the vector units on their first memcpy:
    // SSE goes on before any ring-3 code exists.
    enable_sse();

    gdt::install();

    // Faults get a diagnosis before the memory layer goes live: if the
    // tables or the heap break boot, the journal explains why.
    fault::install();
    vmem::init(info.hhdm_offset);
    user::init(info.hhdm_offset);

    // Permanent allocations happen now that the heap exists, before
    // any test baseline to be skewed by them: the console transcript's
    // buffer and the process registry's node.
    klog::console_init();
    // The boot facts the procfs file and the shell's fetch serve: no
    // banner draws any more, and the facts are permanent boot setup -
    // recorded before the first baseline, allocated on the heap the
    // vmem boot just raised.
    banner::record(&info);
    // The root namespace first: every registry entry clones it.
    ns::init();
    proc::warm_up();
    // The IPC channel table: one permanent node before any ktest
    // baseline, the way the process registry does.
    ipc::warm_up();
    // The namespace tables and the frame ledger: their map nodes grow
    // once here, before any ktest heap baseline.
    ns::warm_up(|| ramfs::RamFs::new());
    user::warm_up();
    // The vDSO pages: two frames the kernel owns for life, mapped
    // user-readable into the root tables before the first address
    // space exists - the inheritance is the whole design.
    vdso::warm_up();

    // The block device: the ext2 backend (phase 5, part 2) reads the
    // primary IDE drive. Probed before any ktest baseline - the result
    // is permanent kernel state, not a leak.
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

    // The virtio pair (phase 6): a real disk and a network card, both
    // DMA-driven. Their rings and bounce buffers are frames claimed
    // here, permanently, before any baseline the ktest compares.
    nivis_core::frame::virtio_set_klog(|args| klog::print(*args));
    let dma_base = pmem::alloc_contiguous(virtio::DMA_FRAMES as u64);
    let probe = dma_base
        .map(|base| {
            let mut frames = [0u64; virtio::DMA_FRAMES];
            for (index, slot) in frames.iter_mut().enumerate() {
                // The allocator hands out frame numbers; the devices see
                // byte addresses, so every DMA page translates here.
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
        // The net ray records the card: every outbound frame's source.
        net::init(Some(mac));
    } else {
        net::init(None);
    }

    // The NVMe controller (phase 10, part 2): the PCI MMIO disk real
    // machines carry. Its DMA frames join the virtio pair as permanent
    // boot setup - probed before any baseline the no-leak checks
    // compare, the way the virtio pair is. The BAR rides its own
    // mapping: the HHDM covers RAM, not the PCI hole, so two pages of
    // slot 510 past the heap host the registers, uncached.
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
                // Safety: the frames are kernel-reserved pages, HHDM-mapped
                // - the DMA contract the virtio boot carries too. The BAR
                // pages are mapped above, uncached.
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

    // AHCI rides the same boot contract as NVMe: a PCI MMIO BAR mapped
    // past the heap window (uncached), DMA frames reserved before the
    // baseline freezes. The HBA needs far more frames than the NVMe
    // controller - two pages per implemented port, port page and data
    // page - so the allocator hands out the whole block contiguous.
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
                // Safety: the frames are kernel-reserved pages, HHDM-mapped,
                // the DMA contract above; the ABAR pages are mapped
                // uncached before the call.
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

    // The virtio DMA regions are permanent boot setup, the way the
    // heap's frames and page tables are: the baseline the no-leak
    // checks compare captures them.
    pmem::refresh_baseline();

    // The VFS: a fresh ramfs mounts at the root, then the boot files
    // Limine loaded as modules import under their ISO paths - the ISO
    // doubles as the system disk. The mount table warm-up grows its
    // `BTreeMap` node before any test baseline, the way the process
    // registry does: mount cycles later hand every byte back.
    let root = ramfs::RamFs::new();
    vfs::init(root.clone());
    // procfs joins the mount table before the warm-up grows it: the
    // node is permanent kernel infrastructure, the way the root is.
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
    // The net ray process rides the ramfs in both positions: in-frame
    // it sleeps unused, off-frame the spawner below loads it.
    root.import("/bin/netd", NETD_ELF);
    populate_link_farm(&root);

    // The fetch applet rides the ramfs: the system face the shell
    // raises on demand - plus the `banner` alias the old name keeps.
    root.import("/bin/fetch", FETCH_ELF);
    root.create_symlink("/bin/banner", "/bin/fetch");

    // One provenance line in the journal, where the art banner used to
    // be: which firmware booted the image, at a glance in the ktest log.
    if info.bootloader_name.is_empty() {
        klog!("boot: boot-info response missing");
    } else {
        klog!(
            "boot: limine {} on {}, long mode",
            info.bootloader_version,
            info.firmware
        );
    }

    // Threads and the tick: the boot thread joins the table first, then
    // the timer starts rotating it. Everything from here on runs
    // preemptible - the ktest checks included.
    sched::init();
    syscall::install();
    sched::start_timer();

    // The net ray takes its position from the build flag. Off-frame,
    // netd joins the rotation now: four channels with rights, the
    // embedded image, the card's MAC in argv - and the ktest's net
    // checks route through the IPC channels from here on.
    spawn_netd();

    // The netd process is a permanent boot resident: its address
    // space, kernel stack and registry entry belong to the baseline
    // the no-leak checks compare, the way the boot shell's do.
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
        // The policy table and the flag disagree - boot stops here
        // loudly rather than route calls into a contradiction.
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

/// The applet link farm: busybox finds its tools through PATH lookups,
/// and every PATH directory gets a symlink per applet, all pointing at
/// the one binary. `execve` follows the link, the applet dispatch sees
/// `argv[0]` and runs.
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

/// Raises the ramfs shell as the first user process, or journals why
/// the boot has no shell: without `/bin/busybox` there is no fallback,
/// and the boot journal carries the facts for whoever watches.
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

/// Collects everything the kernel needs from the boot protocol.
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
                // Lengths only: the old base+length sum counted the
                // start of every range as memory it owns.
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

    // Boundary: the boot protocol hands over the framebuffer descriptor with
    // the memory already mapped; the frame owns the raw memory from here on.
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
