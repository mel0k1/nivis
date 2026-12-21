//! The first nivis user program: a static Linux-ABI ELF that talks to the
//! kernel through the `syscall` instruction from ring 3.
//!
//! It prints one line through `write(1, ...)`, stays in user mode long
//! enough for the timer tick to preempt it a few times - the park from
//! ring 3 moves the frame off the shared interrupt stack, and the program
//! must come back with every register intact - then exits with code 0.
//! The syscall numbers below are the Linux x86-64 ABI constants, the same
//! values `nivis-abi` pins down kernel-side.
//!
//! The entry is naked assembly on purpose: the System-V initial stack the
//! loader builds opens on `argc`, and only a prologue-free `_start` can
//! read it before the compiler moves `rsp`. The Rust main receives
//! `argc` and the `argv[1]` pointer as plain arguments. The `segv` mode
//! is the ktest's signal fixture: started with `segv` as argv[1], it
//! stores to the never-mapped zero page, and the page fault the kernel
//! takes must answer `SIGSEGV`, not a panic.

#![no_std]
#![no_main]
#![allow(named_asm_labels)]

use core::arch::asm;
use core::arch::global_asm;
use core::panic::PanicInfo;

// Linux x86-64 syscall numbers (nivis-abi::syscall::number, kernel side).
const SYS_WRITE: u64 = 1;
const SYS_EXIT: u64 = 60;

// The naked entry: read the initial stack before anything can move rsp,
// then hand the facts to Rust. `rsp` opens on argc; the argv pointers
// follow, so argv[1] sits at [rsp + 16].
global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, [rsp]",
    "mov rsi, [rsp + 16]",
    "call nivis_user_main",
    "ud2",
);

/// A three-argument syscall: the Linux x86-64 register convention, with
/// the kernel replying in rax. RCX and R11 come back clobbered - the
/// `syscall` instruction parked RIP and RFLAGS there.
fn syscall3(number: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

/// Compares a NUL-terminated user string with `"segv"` without touching
/// the heap: a byte loop the optimizer cannot fold away.
fn arg_is_segv(ptr: u64) -> bool {
    if ptr == 0 {
        return false;
    }
    const WORD: &[u8; 5] = b"segv\0";
    for (index, &expected) in WORD.iter().enumerate() {
        let byte: u8;
        unsafe {
            asm!(
                "mov {byte}, [{ptr} + {offset}]",
                byte = out(reg_byte) byte,
                ptr = in(reg) ptr,
                offset = in(reg) index as u64,
                options(nostack)
            );
        }
        if byte != expected {
            return false;
        }
    }
    true
}

/// The Rust half of the entry: the greeting, the optional segv fixture,
/// the preemptible spin, and the exit.
#[unsafe(no_mangle)]
extern "C" fn nivis_user_main(argc: u64, second: u64) -> ! {
    let msg = b"nivis: hello from ring 3, via the syscall instruction\n";
    let _ = syscall3(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64);

    // The signal check's mode: argv[1] == "segv" means a deliberate
    // fault. One volatile store to the never-mapped zero page, and the
    // page-fault handler should kill this task with SIGSEGV - the
    // parent's wait4 reads signal 11 while the kernel itself carries
    // on to the next check.
    if argc > 1 && arg_is_segv(second) {
        unsafe {
            let zero = 0u64 as *mut u64;
            core::ptr::write_volatile(zero, 0xdead_beef);
        }
    }

    // Long enough in ring 3 that the 100 Hz tick preempts user mode at
    // least once: black-boxed so the optimizer cannot turn the wait into
    // arithmetic.
    let mut spin: u64 = 0;
    while spin < 50_000_000 {
        core::hint::spin_loop();
        spin = core::hint::black_box(spin + 1);
    }

    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// The user-side panic path: one last line down the console, then a
/// distinctive exit code the ktest check would catch.
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    let msg = b"nivis-user: panic\n";
    let _ = syscall3(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64);
    syscall3(SYS_EXIT, 126, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}
