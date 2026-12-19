//! Nivis kernel entry point.
//!
//! Roadmap phase 1: boot through Limine, bring up the frame console and
//! print the banner. The boot protocol hands us long mode, a stack, the
//! higher-half mapping and boot information; everything below is Rust.

#![no_std]
#![no_main]

macro_rules! klog {
    ($($arg:tt)*) => {
        $crate::klog::print(core::format_args!($($arg)*))
    };
}

mod banner;
mod klog;
mod ktest;
mod panic;

use banner::BootInfo;
use limine::{
    BaseRevision, RequestsEndMarker, RequestsStartMarker,
    request::{
        BootloaderInfoRequest, ExecutableCmdlineRequest, FirmwareTypeRequest, FramebufferRequest,
        HhdmRequest, MemmapRequest, StackSizeRequest,
    },
};
use nivis_core::{
    VERSION,
    frame::{ChannelMask, Screen, Serial, halt},
};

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
    banner::print_serial(&info);
    banner::draw_screen(&info);

    if info.cmdline.contains("ktest") {
        ktest::run(&info);
    }

    klog!("boot complete, halting");
    halt()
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
                .map(|entry| entry.base + entry.length)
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
