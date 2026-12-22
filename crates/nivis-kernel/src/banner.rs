//! The boot facts the kernel carries: what the firmware and the boot
//! protocol handed over. There is no boot banner any more - the face
//! of the system is the `fetch` applet, raised on demand from the
//! shell - so this module only keeps the facts: the ktest checks read
//! `BootInfo`, procfs renders `/proc/bootinfo` from the recorded
//! snapshot, and the boot journal prints one provenance line.

use alloc::string::String;
use nivis_core::frame::Screen;
use nivis_core::frame::sync::SpinLock;

/// Everything the boot protocol handed us, gathered once at the entry point.
pub struct BootInfo {
    pub bootloader_name: &'static str,
    pub bootloader_version: &'static str,
    pub firmware: &'static str,
    pub cmdline: &'static str,
    /// Usable memory in MiB, summed from the memory map.
    pub usable_mib: u64,
    /// Higher-half direct map offset for physical to virtual translation.
    pub hhdm_offset: u64,
    /// Screen to draw on: `None` when no usable framebuffer was found.
    pub screen: Option<Screen>,
    pub fb_w: u32,
    pub fb_h: u32,
    pub fb_bpp: u16,
}

/// The boot facts ring 3 reads through `/proc/bootinfo`: firmware,
/// bootloader, framebuffer, usable memory. Strings are owned because
/// the recorded snapshot must outlive the boot frame that filled it.
pub struct BootFacts {
    pub firmware: String,
    pub bootloader_name: String,
    pub bootloader_version: String,
    pub usable_mib: u64,
    /// (width, height, bits per pixel) when a usable framebuffer came
    /// through, `None` when none did.
    pub fb: Option<(u32, u32, u16)>,
}

static BOOT_FACTS: SpinLock<Option<BootFacts>> = SpinLock::new(None);

/// Records the boot facts once, right after the boot protocol round.
pub fn record(info: &BootInfo) {
    let fb = info
        .screen
        .is_some()
        .then_some((info.fb_w, info.fb_h, info.fb_bpp));
    *BOOT_FACTS.lock() = Some(BootFacts {
        firmware: String::from(info.firmware),
        bootloader_name: String::from(info.bootloader_name),
        bootloader_version: String::from(info.bootloader_version),
        usable_mib: info.usable_mib,
        fb,
    });
}

/// Runs `f` with the recorded facts, `None` when boot never recorded
/// them - the same absent-firmware honesty the banner used to print.
pub fn facts<R>(f: impl FnOnce(Option<&BootFacts>) -> R) -> Option<R> {
    let guard = BOOT_FACTS.lock();
    guard.as_ref().map(|facts| f(Some(facts)))
}
