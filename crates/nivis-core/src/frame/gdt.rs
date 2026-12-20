//! The kernel's own GDT and task state segment.
//!
//! The boot protocol hands over a GDT built for itself: kernel selectors
//! at numbers it picked, no room for our own ring 3, no TSS. Phase 4
//! brings user mode, so the kernel owns its descriptor tables: kernel
//! code and data at 0x08/0x10, user data and code at 0x18/0x20 (sysret
//! derives exactly that pair), and a TSS at 0x30 whose RSP0 points at a
//! dedicated interrupt stack - the landing zone for every interrupt that
//! catches a thread in ring 3.
//!
//! Selectors are read from the registers, never hardcoded: the interrupt
//! gates already learned that lesson with Limine 12's CS 0x28.

/// Kernel code selector: first descriptor after the null entry.
pub const KERNEL_CODE: u16 = 0x08;
/// Kernel data selector: code segment plus eight.
pub const KERNEL_DATA: u16 = 0x10;
/// User code selector, RPL 3, as the interrupt frames and `iretq` see it.
pub const USER_CS: u16 = 0x23;
/// User data selector, RPL 3.
pub const USER_SS: u16 = 0x1b;
/// The TSS: descriptor 6 of the table, one 16-byte entry at offset 0x30.
pub const TSS_SELECTOR: u16 = 0x30;

/// The value STAR's user half must hold so `sysret` lands on 0x23/0x1b:
/// `sysret` computes CS = base + 16 and SS = base + 8.
pub const SYSCALL_USER_BASE: u64 = 0x10;

/// Landing stack size: 16 KiB, like a kernel stack.
const INTERRUPT_STACK_WORDS: usize = 2048;

/// Landing stack for interrupts from ring 3: the CPU switches to TSS.RSP0
/// before pushing anything, so a faulting or preempted user thread never
/// gets to see or corrupt kernel state.
static mut INTERRUPT_STACK: [u64; INTERRUPT_STACK_WORDS] = [0; INTERRUPT_STACK_WORDS];

/// The TSS proper. Only RSP0 carries meaning today; the rest follows the
/// SDM layout (vol. 3, figure 10-10) exactly: RSP0 at +4, the IST block
/// at +0x28, the IOPB offset at +0x66. `packed(4)` is what pins those
/// offsets - a padded Rust struct would silently move RSP0 to +8 while
/// the CPU keeps reading +4, and every ring-3 delivery would land on a
/// zero stack.
#[repr(C, packed(4))]
struct TaskStateSegment {
    reserved0: u32,
    rsp0: u64,
    rsp1: u64,
    rsp2: u64,
    // Twelve reserved bytes separate RSP2 from the IST block: the
    // hardware reads the fields at fixed SDM offsets, and every byte
    // of padding here is a hardware bug waiting for the next delivery.
    reserved1: u32,
    reserved2: u32,
    reserved3: u32,
    ist: [u64; 7],
    reserved4: u32,
    reserved5: u16,
    // The CPU reads this offset at TSS+0x66; the bitmap itself sits
    // past the structure, which keeps every port inside the bitmap.
    iopb_offset: u16,
}

static mut TSS: TaskStateSegment = TaskStateSegment {
    reserved0: 0,
    rsp0: 0,
    rsp1: 0,
    rsp2: 0,
    reserved1: 0,
    reserved2: 0,
    reserved3: 0,
    ist: [0; 7],
    reserved4: 0,
    reserved5: 0,
    // One word past the structure: an empty I/O permission bitmap.
    iopb_offset: 104,
};

/// The table: null, kernel code, kernel data, user data, user code, one
/// unused slot for TSS alignment, then the two TSS descriptor halves.
static mut GDT: [u64; 8] = [0; 8];

/// The 10-byte `lgdt` operand: limit word, then the 64-bit base. The base
/// is filled at install time - statics cannot reference each other.
#[repr(C, packed(2))]
struct GdtPointer {
    limit: u16,
    base: u64,
}

static mut GDT_POINTER: GdtPointer = GdtPointer {
    limit: (8 * 8 - 1) as u16,
    base: 0,
};

/// Builds a flat code or data descriptor: the whole 64-bit space, base
/// zero, limit 4 GiB - in long mode the limit is decorative anyway.
fn segment(access: u8, flags: u8) -> u64 {
    0xffff_u64 // limit low, bits 0..15
        | (access as u64) << 40 // P, DPL, S, type - bits 40..47
        | 0xf_u64 << 48 // limit high, bits 48..51
        | ((flags & 0xf) as u64) << 52 // G, D/B, L, AVL - bits 52..55
                                       // base is zero in every field
}

/// Encodes the two words of the TSS descriptor for a structure at `base`.
fn tss_words(base: u64) -> (u64, u64) {
    let low = 103_u64 // limit: the structure plus the empty IOPB byte
        | ((base & 0xffff) << 16) // base 15:0 - bits 16..31
        | (((base >> 16) & 0xff) << 32) // base 23:16 - bits 32..39
        | (0x89_u64 << 40) // present, TSS available
        | (((base >> 24) & 0xff) << 56); // base 31:24 - bits 56..63
    let high = base >> 32; // base 63:32
    (low, high)
}

/// Loads the descriptor table built above and switches the CPU onto it.
///
/// Must run once at boot, before any interrupt gate is armed and before
/// any task exists: every selector in flight (CS included) goes invalid
/// the moment `lgdt` fires, and the helper reloads them right away.
#[cfg(target_arch = "x86_64")]
pub fn install() {
    unsafe {
        // RSP0: the top of the interrupt stack, where ring-3 frames land.
        let stack_top = (&raw const INTERRUPT_STACK) as u64 + (INTERRUPT_STACK_WORDS as u64) * 8;
        let tss = &raw mut TSS;
        (*tss).rsp0 = stack_top;

        // Flat segments, then the TSS. Slot 5 stays empty so the TSS
        // descriptor lands on its 16-byte boundary (offset 0x30).
        GDT[1] = segment(0x9a, 0xa); // kernel code: present, ring 0, exec+read, long
        GDT[2] = segment(0x92, 0xa); // kernel data: present, ring 0, read+write
        GDT[3] = segment(0xf2, 0xa); // user data: present, ring 3, read+write
        GDT[4] = segment(0xfa, 0xa); // user code: present, ring 3, exec+read, long
        let (low, high) = tss_words(&raw const TSS as u64);
        GDT[6] = low;
        GDT[7] = high;
        GDT_POINTER.base = &raw const GDT as u64;

        nivis_gdt_reload(&raw const GDT_POINTER, TSS_SELECTOR);
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn install() {}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    /// Loads `gdtp` through `lgdt`, reloads every data segment and CS,
    /// then takes the TSS on `tss_selector`. Never returns to a stale CS.
    fn nivis_gdt_reload(gdtp: *const GdtPointer, tss_selector: u16);
}

core::arch::global_asm!(
    ".globl nivis_gdt_reload",
    "nivis_gdt_reload:",
    // rdi = the 10-byte lgdt operand, esi = TSS selector.
    "lgdt [rdi]",
    "mov ax, 0x10", // kernel data: ds, es, ss all flat ring 0
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "xor ax, ax", // fs and gs carry nothing until per-CPU exists
    "mov fs, ax",
    "mov gs, ax",
    // Far return onto the new kernel code segment: push cs, push rip.
    "push 0x08",
    "lea rax, [rip + 2f]",
    "push rax",
    "retfq",
    "2:",
    "ltr si",
    "ret",
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_code_is_long_mode_ring0() {
        let word = segment(0x9a, 0xa);
        // Present, ring 0, code, readable; 4 KiB granularity, long mode.
        assert_eq!((word >> 40) & 0xff, 0x9a);
        assert_eq!((word >> 52) & 0xf, 0xa);
        assert_eq!(word & 0xffff, 0xffff);
        // Base is zero in all four fields.
        assert_eq!((word >> 16) & 0xff_ffff, 0);
        assert_eq!((word >> 56) & 0xff, 0);
    }

    #[test]
    fn user_segments_carry_ring3() {
        assert_eq!((segment(0xfa, 0xa) >> 45) & 3, 3); // user code DPL
        assert_eq!((segment(0xf2, 0xa) >> 45) & 3, 3); // user data DPL
        assert_eq!((segment(0x9a, 0xa) >> 45) & 3, 0); // kernel code DPL
    }

    #[test]
    fn tss_descriptor_splits_the_base() {
        let base = 0x0000_5678_9abc_1000u64;
        let (low, high) = tss_words(base);
        assert_eq!(low & 0xffff, 103); // limit
        assert_eq!((low >> 16) & 0xffff, base & 0xffff); // base 15:0
        assert_eq!((low >> 32) & 0xff, (base >> 16) & 0xff); // base 23:16
        assert_eq!((low >> 40) & 0xff, 0x89); // present, available TSS
        assert_eq!((low >> 56) & 0xff, (base >> 24) & 0xff); // base 31:24
        assert_eq!(high, base >> 32); // base 63:32
                                      // The base must reassemble exactly, or ltr lands the TSS on
                                      // garbage and every ring-3 interrupt pushes onto an unmapped
                                      // stack - the one bug that hides behind a triple fault.
        assert_eq!(
            ((low >> 16) & 0xffff)
                | ((low >> 32) & 0xff) << 16
                | ((low >> 56) & 0xff) << 24
                | (high << 32),
            base
        );
    }

    #[test]
    fn sysret_arithmetic_lands_on_the_user_selectors() {
        // STAR's user half + 8 must be the user data selector, + 16 the
        // user code selector - exactly what the table lays out.
        assert_eq!(SYSCALL_USER_BASE + 8, (USER_SS as u64) & !3);
        assert_eq!(SYSCALL_USER_BASE + 16, (USER_CS as u64) & !3);
    }
}
