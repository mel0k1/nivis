pub const KERNEL_CODE: u16 = 0x08;
pub const KERNEL_DATA: u16 = 0x10;
pub const USER_CS: u16 = 0x23;
pub const USER_SS: u16 = 0x1b;
pub const TSS_SELECTOR: u16 = 0x30;

pub const SYSCALL_USER_BASE: u64 = 0x10;

const INTERRUPT_STACK_WORDS: usize = 2048;

static mut INTERRUPT_STACK: [u64; INTERRUPT_STACK_WORDS] = [0; INTERRUPT_STACK_WORDS];

#[repr(C, packed(4))]
struct TaskStateSegment {
    reserved0: u32,
    rsp0: u64,
    rsp1: u64,
    rsp2: u64,
    reserved1: u32,
    reserved2: u32,
    reserved3: u32,
    ist: [u64; 7],
    reserved4: u32,
    reserved5: u16,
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
    iopb_offset: 104,
};

static mut GDT: [u64; 8] = [0; 8];

#[repr(C, packed(2))]
struct GdtPointer {
    limit: u16,
    base: u64,
}

static mut GDT_POINTER: GdtPointer = GdtPointer {
    limit: (8 * 8 - 1) as u16,
    base: 0,
};

fn segment(access: u8, flags: u8) -> u64 {
    0xffff_u64
        | (access as u64) << 40
        | 0xf_u64 << 48
        | ((flags & 0xf) as u64) << 52
}

fn tss_words(base: u64) -> (u64, u64) {
    let low = 103_u64
        | ((base & 0xffff) << 16)
        | (((base >> 16) & 0xff) << 32)
        | (0x89_u64 << 40)
        | (((base >> 24) & 0xff) << 56);
    let high = base >> 32;
    (low, high)
}

#[cfg(target_arch = "x86_64")]
pub fn install() {
    unsafe {
        let stack_top = (&raw const INTERRUPT_STACK) as u64 + (INTERRUPT_STACK_WORDS as u64) * 8;
        let tss = &raw mut TSS;
        (*tss).rsp0 = stack_top;

        GDT[1] = segment(0x9a, 0xa);
        GDT[2] = segment(0x92, 0xa);
        GDT[3] = segment(0xf2, 0xa);
        GDT[4] = segment(0xfa, 0xa);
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
    fn nivis_gdt_reload(gdtp: *const GdtPointer, tss_selector: u16);
}

core::arch::global_asm!(
    ".globl nivis_gdt_reload",
    "nivis_gdt_reload:",
    "lgdt [rdi]",
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "xor ax, ax",
    "mov fs, ax",
    "mov gs, ax",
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
        assert_eq!((word >> 40) & 0xff, 0x9a);
        assert_eq!((word >> 52) & 0xf, 0xa);
        assert_eq!(word & 0xffff, 0xffff);
        assert_eq!((word >> 16) & 0xff_ffff, 0);
        assert_eq!((word >> 56) & 0xff, 0);
    }

    #[test]
    fn user_segments_carry_ring3() {
        assert_eq!((segment(0xfa, 0xa) >> 45) & 3, 3);
        assert_eq!((segment(0xf2, 0xa) >> 45) & 3, 3);
        assert_eq!((segment(0x9a, 0xa) >> 45) & 3, 0);
    }

    #[test]
    fn tss_descriptor_splits_the_base() {
        let base = 0x0000_5678_9abc_1000u64;
        let (low, high) = tss_words(base);
        assert_eq!(low & 0xffff, 103);
        assert_eq!((low >> 16) & 0xffff, base & 0xffff);
        assert_eq!((low >> 32) & 0xff, (base >> 16) & 0xff);
        assert_eq!((low >> 40) & 0xff, 0x89);
        assert_eq!((low >> 56) & 0xff, (base >> 24) & 0xff);
        assert_eq!(high, base >> 32);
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
        assert_eq!(SYSCALL_USER_BASE + 8, (USER_SS as u64) & !3);
        assert_eq!(SYSCALL_USER_BASE + 16, (USER_CS as u64) & !3);
    }
}
