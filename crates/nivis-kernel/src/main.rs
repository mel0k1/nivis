//! Nivis kernel entry point.
//!
//! Roadmap phase 4, part 1: boot through Limine, bring up the frame
//! console, take physical memory, then virtual memory - own page tables
//! and a kernel heap - then raise threads and the preemptive tick, own
//! the descriptor tables, arm the syscall instruction, and print the
//! banner. The boot protocol hands us long mode, a stack, the
//! higher-half mapping and boot information; everything below is Rust.

#![no_std]
#![no_main]

extern crate alloc;

macro_rules! klog {
    ($($arg:tt)*) => {
        $crate::klog::print(core::format_args!($($arg)*))
    };
}

mod banner;
mod fault;
mod klog;
mod ktest;
mod panic;
mod pmem;
mod sched;
mod user;
mod vmem;

use banner::BootInfo;
use limine::{
    BaseRevision, RequestsEndMarker, RequestsStartMarker,
    request::{
        BootloaderInfoRequest, ExecutableAddressRequest, ExecutableCmdlineRequest,
        FirmwareTypeRequest, FramebufferRequest, HhdmRequest, MemmapRequest, StackSizeRequest,
    },
};
use nivis_core::{
    VERSION,
    frame::{ChannelMask, Screen, Serial, gdt, syscall},
};

// End of the kernel image in the virtual address space; the linker
// script places it just past `.bss`.
unsafe extern "C" {
    static __kernel_virt_end: u8;
}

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

    gdt::install();

    // Faults get a diagnosis before the memory layer goes live: if the
    // tables or the heap break boot, the journal explains why.
    fault::install();
    vmem::init(info.hhdm_offset);
    user::init(info.hhdm_offset);

    banner::print_serial(&info);
    banner::draw_screen(&info);

    // Threads and the tick: the boot thread joins the table first, then
    // the timer starts rotating it. Everything from here on runs
    // preemptible - the ktest checks included.
    sched::init();
    syscall::install();
    sched::start_timer();

    if info.cmdline.contains("ktest") {
        ktest::run(&info);
    }

    klog!("boot complete, idle scheduler running");
    sched::run_idle()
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
