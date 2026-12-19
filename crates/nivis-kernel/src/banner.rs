//! The phase-1 banner: text over the serial journal, picture on the screen.

use core::fmt::Write;

use nivis_core::VERSION;
use nivis_core::frame::{Screen, Serial};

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

const BG: u32 = 0x0d1117;
const FLAKE: u32 = 0x8fc7ff;
const CORE: u32 = 0xeaf4ff;
const TEXT: u32 = 0xe6edf3;

const SCREEN_LINES: [&str; 3] = ["nivis", "framekernel x hybrid", "linux ABI target"];

/// Serial journal banner, coloured for a terminal.
pub fn print_serial(info: &BootInfo) {
    let mut console = Serial::com1();
    let _ = write!(
        console,
        "\n\x1b[1;36m  ❄  NIVIS \x1b[0;36mv{}\x1b[0m\x1b[1;36m  ❄\x1b[0m  (x86_64)\n",
        VERSION
    );
    let _ = writeln!(console, "      framekernel x hybrid, linux ABI target");

    if info.bootloader_name.is_empty() {
        let _ = writeln!(console, "      boot: boot-info response missing");
    } else {
        let _ = writeln!(
            console,
            "      boot: limine {} on {}, long mode",
            info.bootloader_version, info.firmware
        );
    }

    if info.screen.is_some() {
        let _ = writeln!(
            console,
            "      fb: {}x{}x{}",
            info.fb_w, info.fb_h, info.fb_bpp
        );
    } else {
        let _ = writeln!(console, "      fb: none");
    }
    let _ = writeln!(console, "      mem: {} MiB usable", info.usable_mib);
    let _ = writeln!(console, "      hhdm: +{:#x}", info.hhdm_offset);
    let _ = writeln!(console);
}

/// Picture on the framebuffer: dark background, flake above, name below.
pub fn draw_screen(info: &BootInfo) {
    let Some(screen) = &info.screen else {
        klog!("no usable framebuffer, screen banner skipped");
        return;
    };

    screen.fill(BG);
    let width = screen.width() as i64;
    let height = screen.height() as i64;
    let radius = width.min(height) / 6;
    screen.draw_flake(width / 2, height * 3 / 10, radius, FLAKE, CORE);

    let scale = 2u32;
    let line_height = 10 * scale as i64;
    let mut y = height / 2 + line_height * 2;
    for line in SCREEN_LINES {
        let text_width = line.chars().count() as i64 * 9 * scale as i64;
        screen.draw_text((width - text_width) / 2, y, line, TEXT, scale);
        y += line_height;
    }

    klog!(
        "screen banner on {}x{}x{}",
        info.fb_w,
        info.fb_h,
        info.fb_bpp
    );
}
