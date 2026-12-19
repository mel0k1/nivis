//! CPU control primitives owned by the frame.

#[cfg(target_arch = "x86_64")]
use super::port::outb;

/// Halts this CPU forever.
///
/// Boot runs with interrupts off, so `hlt` sleeps until something the
/// kernel never enables wakes it.
#[cfg(target_arch = "x86_64")]
pub fn halt() -> ! {
    loop {
        // `hlt` is a hardware sleep and touches no Rust-visible memory.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) }
    }
}

/// Non-x86 builds only reach this through host tests; spin instead.
#[cfg(not(target_arch = "x86_64"))]
pub fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Ends the QEMU run through the `isa-debug-exit` device.
///
/// The QEMU process exit status becomes `(code << 1) | 1`: ktest uses 0x10
/// for a green run (status 33) and 0x11 for a red one (status 35). Without
/// the device present the call does nothing and the kernel keeps running,
/// so the caller halts right after.
#[cfg(target_arch = "x86_64")]
pub fn qemu_exit(code: u8) {
    outb(0xf4, code);
}

#[cfg(not(target_arch = "x86_64"))]
pub fn qemu_exit(_code: u8) {}
