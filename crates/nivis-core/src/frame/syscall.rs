//! The `syscall` instruction: how user code knocks on the kernel's door.
//!
//! `syscall` swaps CS/SS for the kernel selectors, stashes RIP in RCX and
//! RFLAGS in R11, and lands at LSTAR - nothing else is saved and the
//! stack stays the user's. The entry stub below therefore builds the same
//! [`TrapFrame`] the interrupt stubs build, but by hand: user registers
//! pushed descending, a zero vector slot, then the iret frame the return
//! path will pop - RIP from RCX, RFLAGS from R11, the user stack pointer
//! captured before the switch, and the user selectors from the GDT this
//! crate installed.
//!
//! Everything runs on the current task's kernel stack, delivered through
//! [`set_kernel_rsp`] by the scheduler at every switch. The handler runs
//! with interrupts off - `syscall` clears IF through FMASK - so it must
//! not allocate or take plain locks, exactly like an interrupt handler.
//!
//! The Rust dispatcher behind the stub is kernel policy and lives outside
//! the frame; the stub calls it by symbol and trusts the contract: return
//! normally to go back to the user through `iretq`, or never return (a
//! park, an exit) and let the scheduler resume someone else.

use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::{read_msr, write_msr};
use super::gdt::{KERNEL_CODE, SYSCALL_USER_BASE};

/// MSR of the EFER register, home of the SCE bit.
const MSR_EFER: u32 = 0xc000_0080;
/// EFER bit that arms the `syscall` instruction.
const SCE: u64 = 1;
/// MSR of STAR: kernel selectors on entry, the user pair for `sysret`.
const MSR_STAR: u32 = 0xc000_0081;
/// MSR of LSTAR: where `syscall` lands.
const MSR_LSTAR: u32 = 0xc000_0082;
/// MSR of FMASK: RFLAGS bits cleared on every `syscall` entry.
const MSR_FMASK: u32 = 0xc000_0084;

/// Cleared on entry: TF (no user-installed traps inside the kernel),
/// IF (handlers run interrupt-off and re-enable explicitly), IOPL and
/// NT (a user frame must not be able to smuggle privilege through them).
const FMASK: u64 = 0x7300;

/// The kernel stack top of the task that currently owns the CPU.
///
/// The scheduler rewrites it on every context switch; the stub only ever
/// reads it, so a syscall from the same task twice in a row still lands
/// on a clean stack. The user stack pointer travels through a scratch
/// slot next to it for the length of the stub.
static KERNEL_RSP: AtomicU64 = AtomicU64::new(0);
static USER_RSP_SCRATCH: AtomicU64 = AtomicU64::new(0);

/// Points the syscall path at `rsp`, the current task's kernel stack top.
///
/// Called by the scheduler when the CPU changes hands; the value must be
/// a mapped, idle kernel stack - idle because nothing of that task's
/// kernel state lives below the top between its entries.
pub fn set_kernel_rsp(rsp: usize) {
    KERNEL_RSP.store(rsp as u64, Ordering::Relaxed);
}

/// Arms the `syscall` instruction against the descriptor table `gdt`
/// installed: SCE on, STAR set for the kernel and user selector pairs,
/// LSTAR on the entry stub, FMASK on the flags a user must not carry in.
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

// The Rust dispatcher the stub hands the frame to. Kernel policy - the
// syscall table lives outside the frame - so this resolves by symbol at
// link time against the kernel's `#[no_mangle]` function.
unsafe extern "C" {
    fn nivis_syscall_dispatch(frame: *const super::idt::TrapFrame);
}

core::arch::global_asm!(
    ".globl nivis_syscall_entry",
    "nivis_syscall_entry:",
    // SYSCALL left the CPU on the user's stack with only RCX and R11
    // saved. Direction flag down - Rust string ops assume it cleared -
    // then swap to the kernel stack, stashing the user pointer first.
    "cld",
    "mov [rip + {scratch}], rsp",
    "mov rsp, [rip + {ksp}]",
    // The frame, in ascending stack order: the iret words first (they sit
    // highest), then the vector and error slots, then the registers
    // descending so rax lands at the lowest address, where the struct
    // reads it.
    "push qword ptr {user_ss}", // ss: the stub never sees the real one, syscall
                            // already switched it; iretq takes the constant
    "push qword ptr [rip + {scratch}]", // rsp: the user stack, stashed above
    "push r11",                     // rflags: the user's own, IF included
    "push qword ptr {user_cs}",         // cs: user code, RPL 3
    "push rcx",                     // rip: SYSCALL stashed the return address
    "push qword ptr 0",                 // error code slot, unused
    "push qword ptr 0",                 // vector slot: not routed through the IDT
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
    // Realigned call into the dispatcher, frame pointer safe in rdi
    // across the call, restored before the register pops.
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
        // IF, TF, IOPL and NT go down on entry; the arithmetic flags and
        // everything else survive so the handler sees honest state.
        assert_eq!(FMASK, 0x7300);
        assert_eq!(FMASK & 0x200, 0x200); // IF
        assert_eq!(FMASK & 0x100, 0x100); // TF
        assert_eq!(FMASK & 0x3000, 0x3000); // IOPL
        assert_eq!(FMASK & 0x4000, 0x4000); // NT
        assert_eq!(FMASK & !(0x7300), 0);
    }
}
