//! x86 port I/O for frame-internal drivers. Not exposed outside the frame.

#[cfg(target_arch = "x86_64")]
use core::arch::asm;

/// Writes one byte to an I/O port.
#[cfg(target_arch = "x86_64")]
pub(crate) fn outb(port: u16, value: u8) {
    // Port I/O is a pure hardware side effect and does not alias any
    // Rust-visible memory, hence `nomem` is sound here.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Reads one byte from an I/O port.
#[cfg(target_arch = "x86_64")]
pub(crate) fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}
