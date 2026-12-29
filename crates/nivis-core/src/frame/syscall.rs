use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::{read_msr, write_msr};
use super::gdt::{KERNEL_CODE, SYSCALL_USER_BASE};

const MSR_EFER: u32 = 0xc000_0080;
const SCE: u64 = 1;
const MSR_STAR: u32 = 0xc000_0081;
const MSR_LSTAR: u32 = 0xc000_0082;
const MSR_FMASK: u32 = 0xc000_0084;

const FMASK: u64 = 0x7300;

static KERNEL_RSP: AtomicU64 = AtomicU64::new(0);
static USER_RSP_SCRATCH: AtomicU64 = AtomicU64::new(0);

pub fn set_kernel_rsp(rsp: usize) {
    KERNEL_RSP.store(rsp as u64, Ordering::Relaxed);
}

#[cfg(target_arch = "x86_64")]
pub fn install() {
    unsafe extern "C" {
        fn nivis_syscall_entry();
    }
    write_msr(MSR_EFER, read_msr(MSR_EFER) | SCE);
    write_msr(
        MSR_STAR,
        (SYSCALL_USER_BASE << 48) | ((KERNEL_CODE as u64) << 32),
    );
    write_msr(
        MSR_LSTAR,
        nivis_syscall_entry as unsafe extern "C" fn() as usize as u64,
    );
    write_msr(MSR_FMASK, FMASK);
}

#[cfg(not(target_arch = "x86_64"))]
pub fn install() {}

unsafe extern "C" {
    fn nivis_syscall_dispatch(frame: *const super::idt::TrapFrame);
}

core::arch::global_asm!(
    ".globl nivis_syscall_entry",
    "nivis_syscall_entry:",
    "cld",
    "mov [rip + {scratch}], rsp",
    "mov rsp, [rip + {ksp}]",
    "push qword ptr {user_ss}",
    "push qword ptr [rip + {scratch}]",
    "push r11",
    "push qword ptr {user_cs}",
    "push rcx",
    "push qword ptr 0",
    "push qword ptr 0",
    "push r15",
    "push r14",
    "push r13",
    "push r12",
    "push r11",
    "push r10",
    "push r9",
    "push r8",
    "push rbp",
    "push rdi",
    "push rsi",
    "push rdx",
    "push rcx",
    "push rbx",
    "push rax",
    "mov rdi, rsp",
    "and rsp, -16",
    "sub rsp, 8",
    "push rdi",
    "call {dispatch}",
    "pop rsp",
    "pop rax",
    "pop rbx",
    "pop rcx",
    "pop rdx",
    "pop rsi",
    "pop rdi",
    "pop rbp",
    "pop r8",
    "pop r9",
    "pop r10",
    "pop r11",
    "pop r12",
    "pop r13",
    "pop r14",
    "pop r15",
    "add rsp, 16",
    "iretq",
    ksp = sym KERNEL_RSP,
    scratch = sym USER_RSP_SCRATCH,
    user_ss = const super::gdt::USER_SS,
    user_cs = const super::gdt::USER_CS,
    dispatch = sym nivis_syscall_dispatch,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmask_clears_only_the_privilege_and_trap_bits() {
        assert_eq!(FMASK, 0x7300);
        assert_eq!(FMASK & 0x200, 0x200);
        assert_eq!(FMASK & 0x100, 0x100);
        assert_eq!(FMASK & 0x3000, 0x3000);
        assert_eq!(FMASK & 0x4000, 0x4000);
        assert_eq!(FMASK & !(0x7300), 0);
    }
}
