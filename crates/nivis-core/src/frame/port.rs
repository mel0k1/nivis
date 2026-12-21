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

/// Writes one 16-bit word to an I/O port.
#[cfg(target_arch = "x86_64")]
pub(crate) fn outw(port: u16, value: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Reads one 16-bit word from an I/O port.
#[cfg(target_arch = "x86_64")]
pub(crate) fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!(
            "in ax, dx",
            out("ax") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Writes one 32-bit word to an I/O port: the PCI config and virtio
/// register choreography both talk in 32-bit chunks.
#[cfg(target_arch = "x86_64")]
pub(crate) fn outl(port: u16, value: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Reads one 32-bit word from an I/O port.
#[cfg(target_arch = "x86_64")]
pub(crate) fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!(
            "in eax, dx",
            out("eax") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}
