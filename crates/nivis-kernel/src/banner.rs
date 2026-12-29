use alloc::string::String;
use nivis_core::frame::Screen;
use nivis_core::frame::sync::SpinLock;

pub struct BootInfo {
    pub bootloader_name: &'static str,
    pub bootloader_version: &'static str,
    pub firmware: &'static str,
    pub cmdline: &'static str,
    pub usable_mib: u64,
    pub hhdm_offset: u64,
    pub screen: Option<Screen>,
    pub fb_w: u32,
    pub fb_h: u32,
    pub fb_bpp: u16,
}

pub struct BootFacts {
    pub firmware: String,
    pub bootloader_name: String,
    pub bootloader_version: String,
    pub usable_mib: u64,
    pub fb: Option<(u32, u32, u16)>,
}

static BOOT_FACTS: SpinLock<Option<BootFacts>> = SpinLock::new(None);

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

pub fn facts<R>(f: impl FnOnce(Option<&BootFacts>) -> R) -> Option<R> {
    let guard = BOOT_FACTS.lock();
    guard.as_ref().map(|facts| f(Some(facts)))
}
