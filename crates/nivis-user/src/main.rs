//! The first nivis user program: a static Linux-ABI ELF that talks to the
//! kernel through the `syscall` instruction from ring 3.
//!
//! It prints one line through `write(1, ...)`, stays in user mode long
//! enough for the timer tick to preempt it a few times - the park from
//! ring 3 moves the frame off the shared interrupt stack, and the program
//! must come back with every register intact - then exits with code 0.
//! The syscall numbers below are the Linux x86-64 ABI constants, the same
//! values `nivis-abi` pins down kernel-side.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

// Linux x86-64 syscall numbers (nivis-abi::syscall::number, kernel side).
const SYS_WRITE: u64 = 1;
const SYS_EXIT: u64 = 60;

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

/// Where the kernel's ELF loader jumps: ring 3, own address space,
/// interrupts on, stack at the top of the mapped user stack.
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let msg = b"nivis: hello from ring 3, via the syscall instruction\n";
    let _ = syscall3(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64);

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
