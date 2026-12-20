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

/// Reads RFLAGS. Only the caller knows which bits matter; the frame uses
/// the interrupt flag, and `sync` saves it around `cli`.
#[cfg(target_arch = "x86_64")]
pub(crate) fn read_rflags() -> u64 {
    let raw: u64;
    // `pushfq` writes the register stack slot only; no Rust memory moves.
    unsafe { core::arch::asm!("pushfq; pop {}", out(reg) raw, options(nomem, nostack)) }
    raw
}

/// Non-x86 builds only reach this through host tests; report flags as if
/// interrupts were on, which is the only state the host ever sees.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn read_rflags() -> u64 {
    0x202
}

/// Clears the interrupt flag. Pair it with [`read_rflags`] and restore
/// with [`enable_interrupts`] - `sync::SpinLock::lock_irq` does exactly
/// that around its test-and-set, and the panic handler uses it to stop
/// the machine without a tick sneaking in behind the journal.
///
/// `cli` and `sti` are privileged: they exist for the freestanding
/// kernel target only. On a hosted x86_64 build the calls turn into
/// no-ops, so host tests of lock_irq keep working in userspace.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn disable_interrupts() {
    // No memory is moved; the flag flip is the whole effect.
    unsafe { core::arch::asm!("cli", options(nomem, nostack, preserves_flags)) }
}

/// Hosted builds run in userspace, where the flag is untouchable; the
/// no-op keeps the call sites honest without faking kernel state.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn disable_interrupts() {}

/// Sets the interrupt flag: ticks start arriving after the next
/// interrupt-enabling instruction boundary.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn enable_interrupts() {
    unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)) }
}

/// Non-kernel builds only reach this through host tests.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn enable_interrupts() {}

/// Sleeps until the next interrupt arrives.
///
/// The idle loop of phase 3 calls this with interrupts enabled, so the
/// timer tick wakes the CPU a hundred times a second instead of burning
/// it. With interrupts off `hlt` would sleep forever.
#[cfg(target_arch = "x86_64")]
pub fn halt_until_interrupt() {
    // `hlt` is a hardware sleep and touches no Rust-visible memory.
    unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) }
}

/// Non-x86 builds only reach this through host tests; yield instead.
#[cfg(not(target_arch = "x86_64"))]
pub fn halt_until_interrupt() {
    core::hint::spin_loop()
}

/// Turns the local APIC off so the legacy PIC's lines reach the core.
///
/// The APIC resets enabled on some machines, with every LVT entry
/// masked, and the 8259's INTR arrives through exactly the LINT0 pin.
/// The controller counts its ticks, the chip latches the request, and
/// the core never sees a thing. One CPU and a PIT need none of that:
/// with the APIC disabled, LINT0 is the plain INTR pin again. The APIC
/// comes back with SMP in phase 9, together with its own timer.
#[cfg(target_arch = "x86_64")]
pub fn disable_local_apic() {
    const MSR_APIC_BASE: u32 = 0x1b;
    const APIC_ENABLE: u64 = 1 << 11;
    let base = read_msr(MSR_APIC_BASE);
    if base & APIC_ENABLE != 0 {
        // No `nomem`: the MSR write is the whole effect.
        write_msr(MSR_APIC_BASE, base & !APIC_ENABLE);
    }
}

/// Non-x86 builds only reach this through host tests; no MSRs there.
#[cfg(not(target_arch = "x86_64"))]
pub fn disable_local_apic() {}

/// Enables the SSE instruction set for ring 3.
///
/// Limine hands over long mode with CR0.EM still set and CR4.OSFXSR
/// clear, so the first `movups` a real binary executes - musl memcpys
/// through xmm registers on every startup - would trap as #UD. Clear
/// the emulate flag, arm the save-on-task-switch bits, and the vector
/// units are honest machine features again.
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

/// Non-x86 builds only reach this through host tests.
#[cfg(not(target_arch = "x86_64"))]
pub fn enable_sse() {}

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
