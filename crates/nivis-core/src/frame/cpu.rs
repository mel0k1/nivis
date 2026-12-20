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

/// Reads the CR3 register: the physical base of the current PML4 table.
///
/// Low 12 bits are masked off: they carry address-space tags (PCID) when
/// the CPU has that feature on, and never belong to the frame address.
#[cfg(target_arch = "x86_64")]
pub fn cr3_read() -> u64 {
    let raw: u64;
    // A `mov` from a control register touches no Rust-visible memory.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) raw, options(nomem, nostack, preserves_flags))
    }
    raw & 0x000f_ffff_ffff_f000
}

/// Non-x86 builds only reach this through host tests; there is no CR3.
#[cfg(not(target_arch = "x86_64"))]
pub fn cr3_read() -> u64 {
    0
}

/// Loads a new PML4: every later virtual address walks this table.
///
/// # Safety contract
///
/// `pml4_phys` must be a 4 KiB-aligned frame whose table keeps every
/// mapping the running code relies on (higher-half kernel, HHDM). The
/// switch drops all non-global TLB entries, so stale translations do not
/// survive it.
#[cfg(target_arch = "x86_64")]
pub fn cr3_write(pml4_phys: u64) {
    assert!(
        pml4_phys != 0 && pml4_phys & 0xfff == 0,
        "cr3 needs an aligned frame address, got {pml4_phys:#x}"
    );
    // No `nomem`: pending page-table writes must reach memory before the
    // walk can ever see them, so the switch doubles as a write barrier.
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags)) }
}

/// Non-x86 builds only reach this through host tests; there is no CR3.
#[cfg(not(target_arch = "x86_64"))]
pub fn cr3_write(_pml4_phys: u64) {}

/// Drops the cached translation for one virtual page.
#[cfg(target_arch = "x86_64")]
pub fn invlpg(virt: u64) {
    assert!(
        virt & 0xfff == 0,
        "invlpg needs a page-aligned address, got {virt:#x}"
    );
    // No `nomem`: the preceding page-table write must not sink past this.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags)) }
}

/// Non-x86 builds only reach this through host tests; there is no MMU.
#[cfg(not(target_arch = "x86_64"))]
pub fn invlpg(_virt: u64) {}

/// Turns on EFER.NXE so the no-execute bit is honored in page tables.
///
/// An entry with bit 63 set while NXE is off faults as a reserved-bit
/// violation instead of "data only", so the flag goes on before the
/// first NX mapping of boot.
#[cfg(target_arch = "x86_64")]
pub fn enable_nxe() {
    const MSR_EFER: u32 = 0xc000_0080;
    const NXE: u64 = 1 << 11;
    let value = read_msr(MSR_EFER);
    if value & NXE == 0 {
        write_msr(MSR_EFER, value | NXE);
    }
}

/// Non-x86 builds only reach this through host tests; no MSRs there.
#[cfg(not(target_arch = "x86_64"))]
pub fn enable_nxe() {}

#[cfg(target_arch = "x86_64")]
fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | low as u64
}

#[cfg(target_arch = "x86_64")]
fn write_msr(msr: u32, value: u64) {
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") (value & 0xffff_ffff) as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack),
        );
    }
}
