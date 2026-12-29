#[cfg(target_arch = "x86_64")]
use super::port::outb;

#[cfg(target_arch = "x86_64")]
pub fn halt() -> ! {
    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) }
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "x86_64")]
pub fn qemu_exit(code: u8) {
    outb(0xf4, code);
}

#[cfg(not(target_arch = "x86_64"))]
pub fn qemu_exit(_code: u8) {}

#[cfg(target_arch = "x86_64")]
pub fn cr3_read() -> u64 {
    let raw: u64;
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) raw, options(nomem, nostack, preserves_flags))
    }
    raw & 0x000f_ffff_ffff_f000
}

#[cfg(not(target_arch = "x86_64"))]
pub fn cr3_read() -> u64 {
    0
}

#[cfg(target_arch = "x86_64")]
pub fn cr3_write(pml4_phys: u64) {
    assert!(
        pml4_phys != 0 && pml4_phys & 0xfff == 0,
        "cr3 needs an aligned frame address, got {pml4_phys:#x}"
    );
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags)) }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn cr3_write(_pml4_phys: u64) {}

#[cfg(target_arch = "x86_64")]
pub fn invlpg(virt: u64) {
    assert!(
        virt & 0xfff == 0,
        "invlpg needs a page-aligned address, got {virt:#x}"
    );
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags)) }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn invlpg(_virt: u64) {}

#[cfg(target_arch = "x86_64")]
pub(crate) fn read_rflags() -> u64 {
    let raw: u64;
    unsafe { core::arch::asm!("pushfq; pop {}", out(reg) raw, options(nomem, nostack)) }
    raw
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn read_rflags() -> u64 {
    0x202
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn disable_interrupts() {
    unsafe { core::arch::asm!("cli", options(nomem, nostack, preserves_flags)) }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn disable_interrupts() {}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn enable_interrupts() {
    unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)) }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn enable_interrupts() {}

#[cfg(target_arch = "x86_64")]
pub fn halt_until_interrupt() {
    unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn halt_until_interrupt() {
    core::hint::spin_loop()
}

#[cfg(target_arch = "x86_64")]
pub fn disable_local_apic() {
    const MSR_APIC_BASE: u32 = 0x1b;
    const APIC_ENABLE: u64 = 1 << 11;
    let base = read_msr(MSR_APIC_BASE);
    if base & APIC_ENABLE != 0 {
        write_msr(MSR_APIC_BASE, base & !APIC_ENABLE);
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn disable_local_apic() {}

#[cfg(target_arch = "x86_64")]
pub fn enable_sse() {
    const CR0_EMULATE: u64 = 1 << 2;
    const CR0_MONITOR_COPROC: u64 = 1 << 1;
    const CR4_OS_FXSR: u64 = 1 << 9;
    const CR4_OS_XMM_EXCEPTION: u64 = 1 << 10;

    let mut cr0: u64;
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        cr0 &= !CR0_EMULATE;
        cr0 |= CR0_MONITOR_COPROC;
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack));
    }
    let mut cr4: u64;
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        cr4 |= CR4_OS_FXSR | CR4_OS_XMM_EXCEPTION;
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn enable_sse() {}

#[cfg(target_arch = "x86_64")]
pub fn enable_nxe() {
    const MSR_EFER: u32 = 0xc000_0080;
    const NXE: u64 = 1 << 11;
    let value = read_msr(MSR_EFER);
    if value & NXE == 0 {
        write_msr(MSR_EFER, value | NXE);
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn enable_nxe() {}

#[cfg(target_arch = "x86_64")]
pub fn read_msr(msr: u32) -> u64 {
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
pub fn write_msr(msr: u32, value: u64) {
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
