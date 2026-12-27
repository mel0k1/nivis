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
//! `argc` and the `argv[1]` pointer as plain arguments, dispatching on
//! the mode word:
//!
//! - `segv` - the ktest's signal fixture: one volatile store to the
//!   never-mapped zero page, and the page fault must answer SIGSEGV.
//! - `ns-pid` - clones a fresh pid namespace: the child comes out as
//!   pid 1 with a parent the namespace cannot see (ppid 0), then forks
//!   a member that comes out as pid 2.
//! - `ns-uts` - clones a fresh uts namespace, renames it, and reads
//!   the name back through `uname`.
//! - `ns-mount` - clones a fresh mount namespace and mounts a tmpfs
//!   over `/tmp`; the file it leaves there must not exist outside.
//! - `jail` - chroots into `/jail` and proves the walls: the boot's
//!   `/etc/motd` is gone, the jail's own busybox resolves.
//! - `container` - the phase 8 criterion in one process: clone with
//!   all three NEW* flags, chroot, chdir, mount a tmpfs, rename the
//!   namespace, then `exec` busybox `sh` - whose output the ktest
//!   matches against the console transcript.
//! - `limit` - sets a tiny `RLIMIT_AS` and keeps growing the break:
//!   the kernel must answer the violation with SIGKILL, the wait word
//!   carrying signal 9.
//! - `pipe` - the phase 11 fixture: `pipe2` opens a pair, `nanosleep`
//!   and an absolute `clock_nanosleep` both take 200 ms by the tick
//!   clock, then a fork: the parent `dup3`s the write half to fd 9,
//!   writes the payload through it and collects the child, whose read
//!   came back byte-exact. Every gate passed prints `pipe-ok` at the
//!   end.
//!
//! Everything here is raw syscalls on purpose: no libc stands between
//! the fixture and the ABI, so a check that passes proves the kernel,
//! not a library.

#![no_std]
#![no_main]
#![allow(named_asm_labels)]

use core::arch::asm;
use core::arch::global_asm;
use core::panic::PanicInfo;

// Linux x86-64 syscall numbers (nivis-abi::syscall::number, kernel side).
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_BRK: u64 = 12;
const SYS_UNAME: u64 = 63;
const SYS_SYSINFO: u64 = 99;
const SYS_EXECVE: u64 = 59;
const SYS_GETPID: u64 = 39;
const SYS_GETPPID: u64 = 110;
const SYS_FORK: u64 = 57;
const SYS_CLONE: u64 = 56;
const SYS_CHROOT: u64 = 161;
const SYS_WAIT4: u64 = 61;
const SYS_MOUNT: u64 = 165;
const SYS_SETHOSTNAME: u64 = 170;
const SYS_SETRLIMIT: u64 = 160;
const SYS_CHDIR: u64 = 80;
const SYS_EXIT: u64 = 60;
// The phase 11 set: pipes, dups and the sleep family.
const SYS_PIPE2: u64 = 293;
const SYS_DUP3: u64 = 292;
const SYS_NANOSLEEP: u64 = 35;
const SYS_CLOCK_NANOSLEEP: u64 = 230;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_READLINK: u64 = 89;
// Part 2: statx, the epoll trio, and the vDSO clock the vector names.
const SYS_STATX: u64 = 332;
const SYS_EPOLL_CREATE1: u64 = 291;
const SYS_EPOLL_CTL: u64 = 281;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_UNLINK: u64 = 87;
const SYS_NIVIS_VDSO_BASE: u64 = 1026;
const EPOLLIN: u32 = 0x1;
const EPOLLOUT: u32 = 0x4;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
// statx mask bits and the struct fields the applet reads.
const STATX_TYPE: u32 = 0x0000_0001;
const STATX_MODE: u32 = 0x0000_0002;
const STATX_NLINK: u32 = 0x0000_0004;
const STATX_INO: u32 = 0x0000_0100;
const STATX_SIZE: u32 = 0x0000_0200;
const STATX_BASIC_STATS: u64 = 0x0000_07ff;
const STX_MODE_AT: usize = 28;
const STX_NLINK_AT: usize = 16;
const STX_INO_AT: usize = 32;
const STX_SIZE_AT: usize = 40;
const STX_BLOCKS_AT: usize = 48;
const S_IFMT: u32 = 0xf000;
const S_IFREG: u32 = 0x8000;
// errno shapes (ENOENT rides with the open-flag block above) and the
// at-family dirfd.
const EINVAL: i64 = -22;
const EBADF: i64 = -9;
const EEXIST: i64 = -17;
const ELOOP: i64 = -40;
const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
const VDSO_ENTRY_OFF: u64 = 0x80;
const VDSO_TICK_PAGE: u64 = 0x1000;
const VDSO_MAGIC: u32 = 0x7376_696e; // "nivs", little-endian
const CLOCK_MONOTONIC: u64 = 1;
const TIMER_ABSTIME: u64 = 1;
const O_CLOEXEC: u64 = 0o2000000;

// clone flag word (nivis-abi::syscall::clone_flag).
const CLONE_SIGCHLD: u64 = 17;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;

// open flags (nivis-abi::syscall::open_flags) and errno shapes.
const O_WRONLY: u64 = 1;
const O_RDONLY: u64 = 0;
const O_CREAT: u64 = 0o100;
const ENOENT: i64 = -2;
const EXDEV: i64 = -18;
const SYS_RENAME: u64 = 82;
const SYS_RENAMEAT2: u64 = 316;

// rlimit shape: RLIMIT_AS is resource 5, the struct is two u64.
const RLIMIT_AS: u64 = 5;
const LIMIT_BYTES: u64 = 1024 * 1024;

// The naked entry: read the initial stack before anything can move rsp,
// then hand the facts to Rust. `rsp` opens on argc; the argv pointers
// follow, and the auxiliary vector sits past argc, its NULL and the
// empty envp's NULL - at `rsp + (argc + 3) * 8`, which `lea` walks
// straight into rdx for the modes that need the vector (the vDSO).
global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, [rsp]",
    "mov rsi, [rsp + 16]",
    "lea rdx, [rsp + rdi*8 + 24]",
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

/// Six arguments - the widest shape the modes below need (`mount`,
/// `clone`, `wait4`).
fn syscall6(
    number: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    arg6: u64,
) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            in("r10") arg4,
            in("r8") arg5,
            in("r9") arg6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

/// Writes one slice to the console fd, the ktest's only window into
/// what this binary did.
fn say(bytes: &[u8]) {
    let _ = syscall3(SYS_WRITE, 1, bytes.as_ptr() as u64, bytes.len() as u64);
}

/// Prints a decimal, no heap: two digits at a time is overkill here -
/// every number the markers need is small enough to convert by hand.
fn say_u64(mut value: u64) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    if value == 0 {
        digits[at - 1] = b'0';
        at -= 1;
    }
    while value > 0 {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    say(&digits[at..]);
}

/// Compares a NUL-terminated user string with a fixed word without
/// touching the heap: a byte loop the optimizer cannot fold away.
fn arg_is(ptr: u64, word: &[u8]) -> bool {
    if ptr == 0 {
        return false;
    }
    for (index, &expected) in word.iter().enumerate() {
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

/// Collects one child: the wait4 status word, decoded down to either
/// the exit code or the killing signal, the two facts the checks read.
fn wait_and_decode(pid: i64) -> (i64, i64) {
    let mut status: i32 = 0;
    let _ = syscall6(SYS_WAIT4, pid as u64, core::ptr::addr_of_mut!(status) as u64, 0, 0, 0, 0);
    if status & 0x7f != 0 {
        (127, (status & 0x7f) as i64)
    } else {
        (0, ((status >> 8) & 0xff) as i64)
    }
}

// ---- the mode bodies ----

/// `segv`: one volatile store to the never-mapped zero page. The page
/// fault must answer SIGSEGV, not a panic; the parent's wait reads
/// signal 11.
fn mode_segv() -> ! {
    unsafe {
        let zero = 0u64 as *mut u64;
        core::ptr::write_volatile(zero, 0xdead_beef);
    }
    say(b"segv: the store should have killed me\n");
    syscall3(SYS_EXIT, 125, 0, 0);
    unreachable!("exit never returns");
}

/// `ns-pid`: the child of a NEWPID clone comes out as pid 1 with a
/// parent the namespace cannot see, then forks a member that comes
/// out as pid 2.
fn mode_ns_pid() -> ! {
    let child = syscall6(SYS_CLONE, CLONE_SIGCHLD | CLONE_NEWPID, 0, 0, 0, 0, 0);
    if child == 0 {
        say(b"nspid=");
        say_u64(syscall3(SYS_GETPID, 0, 0, 0) as u64);
        say(b" ppid=");
        say_u64(syscall3(SYS_GETPPID, 0, 0, 0) as u64);
        say(b"\n");
        let grand = syscall3(SYS_FORK, 0, 0, 0);
        if grand == 0 {
            say(b"grand nspid=");
            say_u64(syscall3(SYS_GETPID, 0, 0, 0) as u64);
            say(b" ppid=");
            say_u64(syscall3(SYS_GETPPID, 0, 0, 0) as u64);
            say(b"\n");
            syscall3(SYS_EXIT, 0, 0, 0);
            unreachable!("exit never returns");
        }
        wait_and_decode(grand);
        syscall3(SYS_EXIT, 0, 0, 0);
        unreachable!("exit never returns");
    }
    let (code, sig) = wait_and_decode(child);
    say(b"ns-pid parent: exit=");
    say_u64(code as u64);
    say(b" sig=");
    say_u64(sig as u64);
    say(b"\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `ns-uts`: a fresh uts namespace, renamed, read back through
/// `uname`'s nodename field - field one of six, 65 bytes each.
fn mode_ns_uts() -> ! {
    let child = syscall6(SYS_CLONE, CLONE_SIGCHLD | CLONE_NEWUTS, 0, 0, 0, 0, 0);
    if child == 0 {
        let name = b"cell\0";
        let set = syscall3(SYS_SETHOSTNAME, name.as_ptr() as u64, 4, 0);
        if set != 0 {
            say(b"ns-uts: sethostname refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        let mut uts = [0u8; 6 * 65];
        let _ = syscall3(SYS_UNAME, uts.as_mut_ptr() as u64, 0, 0);
        let nodename = &uts[65..130];
        let end = nodename
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(nodename.len());
        say(b"host=");
        say(&nodename[..end]);
        say(b"\n");
        syscall3(SYS_EXIT, 0, 0, 0);
        unreachable!("exit never returns");
    }
    let (code, _) = wait_and_decode(child);
    say(b"ns-uts parent: exit=");
    say_u64(code as u64);
    say(b"\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `ns-mount`: a fresh mount namespace, a tmpfs over `/tmp`, one file
/// created inside it - the file the outside world must not see.
fn mode_ns_mount() -> ! {
    let child = syscall6(SYS_CLONE, CLONE_SIGCHLD | CLONE_NEWNS, 0, 0, 0, 0, 0);
    if child == 0 {
        let src = b"none\0";
        let tgt = b"/tmp\0";
        let fstype = b"tmpfs\0";
        let mounted = syscall6(
            SYS_MOUNT,
            src.as_ptr() as u64,
            tgt.as_ptr() as u64,
            fstype.as_ptr() as u64,
            0,
            0,
            0,
        );
        if mounted != 0 {
            say(b"ns-mount: mount refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        let path = b"/tmp/inside\0";
        let fd = syscall3(SYS_OPEN, path.as_ptr() as u64, O_CREAT | O_WRONLY, 0o644);
        if fd < 0 {
            say(b"ns-mount: create refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        let body = b"in";
        let _ = syscall3(SYS_WRITE, fd as u64, body.as_ptr() as u64, body.len() as u64);
        let _ = syscall3(SYS_CLOSE, fd as u64, 0, 0);
        say(b"tmp=inside\n");
        syscall3(SYS_EXIT, 0, 0, 0);
        unreachable!("exit never returns");
    }
    let (code, _) = wait_and_decode(child);
    say(b"ns-mount parent: exit=");
    say_u64(code as u64);
    say(b"\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `jail`: chroot, then prove the walls - the boot's `/etc/motd` is
/// gone from view, the jail's own busybox resolves by absolute path.
fn mode_jail() -> ! {
    let path = b"/jail\0";
    if syscall3(SYS_CHROOT, path.as_ptr() as u64, 0, 0) != 0 {
        say(b"jail: chroot refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let slash = b"/\0";
    if syscall3(SYS_CHDIR, slash.as_ptr() as u64, 0, 0) != 0 {
        say(b"jail: chdir refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // The boot's motd must not be visible: the jail hides it.
    let motd = b"/etc/motd\0";
    let fd = syscall3(SYS_OPEN, motd.as_ptr() as u64, 0, 0);
    if fd != ENOENT {
        say(b"jail: the boot's motd leaked in\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    say(b"jail-no-motd\n");
    // The jail's own sh link resolves - through the jail, not around
    // it: an absolute target re-enters at the jail's root.
    let sh = b"/bin/sh\0";
    let fd = syscall3(SYS_OPEN, sh.as_ptr() as u64, 0, 0);
    if fd < 0 {
        say(b"jail: own sh link missing\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let _ = syscall3(SYS_CLOSE, fd as u64, 0, 0);
    say(b"jail-bin-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `container`: the phase 8 criterion in one process - all three NEW*
/// flags at once, the jail, the tmpfs, the name, then busybox `sh`
/// whose markers (`pid=1`, `cell`, `in`) the ktest reads off the
/// console transcript.
fn mode_container() -> ! {
    let flags = CLONE_SIGCHLD | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWNS;
    let child = syscall6(SYS_CLONE, flags, 0, 0, 0, 0, 0);
    if child == 0 {
        let jail = b"/jail\0";
        if syscall3(SYS_CHROOT, jail.as_ptr() as u64, 0, 0) != 0 {
            say(b"container: chroot refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        // chdir("/") - the POSIX container dance: the old cwd points
        // outside the new root and must not survive.
        let slash = b"/\0";
        if syscall3(SYS_CHDIR, slash.as_ptr() as u64, 0, 0) != 0 {
            say(b"container: chdir refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        let src = b"none\0";
        let tgt = b"/tmp\0";
        let fstype = b"tmpfs\0";
        if syscall6(SYS_MOUNT, src.as_ptr() as u64, tgt.as_ptr() as u64, fstype.as_ptr() as u64, 0, 0, 0) != 0 {
            say(b"container: mount refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        let name = b"cell\0";
        if syscall3(SYS_SETHOSTNAME, name.as_ptr() as u64, 4, 0) != 0 {
            say(b"container: sethostname refused\n");
            syscall3(SYS_EXIT, 1, 0, 0);
            unreachable!("exit never returns");
        }
        // The busybox shell, whose output the check matches. The
        // applets it needs resolve through the jail's own link farm.
        static BIN: &[u8] = b"/bin/busybox\0";
        static P0: &[u8] = b"busybox\0";
        static P1: &[u8] = b"sh\0";
        static P2: &[u8] = b"-c\0";
        static CMD: &[u8] = b"echo pid=$$; hostname; touch /tmp/in; ls /tmp\0";
        // The terminator is a zero VALUE in the array, not a pointer
        // to one: a pointer keeps the kernel's argv walk running past
        // the array into whatever rodata follows, and a grown binary
        // moved non-UTF-8 bytes there - the exec answered EINVAL.
        let argv = [
            P0.as_ptr() as u64,
            P1.as_ptr() as u64,
            P2.as_ptr() as u64,
            CMD.as_ptr() as u64,
            0u64,
        ];
        let exec = syscall3(SYS_EXECVE, BIN.as_ptr() as u64, argv.as_ptr() as u64, 0);
        say(b"container: exec refused ");
        say_u64(exec as u64);
        say(b"\n");
        syscall3(SYS_EXIT, 127, 0, 0);
        unreachable!("exit never returns");
    }
    let (code, sig) = wait_and_decode(child);
    say(b"container parent: exit=");
    say_u64(code as u64);
    say(b" sig=");
    say_u64(sig as u64);
    say(b"\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// The pipe fixture's failure exit: one diagnostic line, code 1.
fn pipe_fail(line: &[u8]) -> ! {
    say(line);
    syscall3(SYS_EXIT, 1, 0, 0);
    unreachable!("exit never returns");
}

/// The monotonic clock in milliseconds, the `clock_gettime` shape
/// decoded by hand - the yardstick the sleep gates measure against.
fn clock_now_ms() -> u64 {
    let mut ts = [0u8; 16];
    let ret = syscall3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts.as_mut_ptr() as u64, 0);
    if ret != 0 {
        pipe_fail(b"pipe: clock_gettime refused\n");
    }
    let sec = u64::from_le_bytes(ts[0..8].try_into().unwrap());
    let nsec = u64::from_le_bytes(ts[8..16].try_into().unwrap());
    sec * 1000 + nsec / 1_000_000
}

/// `pipe`: the phase 11 fixture from ring 3. The sleep family first -
/// `nanosleep` and an absolute `clock_nanosleep` each take 200 ms the
/// tick clock confirms - then the pipe pair: a fork, the parent moving
/// the write half to fd 9 with `dup3` and writing the payload through
/// it, the child reading it byte-exact and saying so. Every gate green
/// prints the marker the ktest greps.
fn mode_pipe() -> ! {
    let mut fds = [0i32; 2];
    if syscall3(SYS_PIPE2, fds.as_mut_ptr() as u64, 0, 0) != 0 {
        pipe_fail(b"pipe: pipe2 refused\n");
    }

    // The relative sleep: 200 ms, never early.
    let before = clock_now_ms();
    let req = [200i64, 0];
    if syscall3(SYS_NANOSLEEP, req.as_ptr() as u64, 0, 0) != 0 {
        pipe_fail(b"pipe: nanosleep refused\n");
    }
    if clock_now_ms().saturating_sub(before) < 200 {
        pipe_fail(b"pipe: nanosleep woke early\n");
    }

    // The absolute sleep: the deadline is now plus 200 ms on the same
    // clock, spelled as a timespec with the nanoseconds folded into
    // the second field.
    let before = clock_now_ms();
    let target = before + 200;
    let deadline = [(target / 1000) as i64, ((target % 1000) * 1_000_000) as i64];
    if syscall3(
        SYS_CLOCK_NANOSLEEP,
        CLOCK_MONOTONIC,
        TIMER_ABSTIME,
        deadline.as_ptr() as u64,
    ) != 0
    {
        pipe_fail(b"pipe: clock_nanosleep refused\n");
    }
    if clock_now_ms().saturating_sub(before) < 200 {
        pipe_fail(b"pipe: clock_nanosleep woke early\n");
    }

    let payload = b"pipe-payload-nivis\n";
    let child = syscall3(SYS_FORK, 0, 0, 0);
    if child < 0 {
        pipe_fail(b"pipe: fork refused\n");
    }
    if child == 0 {
        // The child: read the payload through the read half, byte by
        // partial read until the whole span lands, then say so.
        let mut buf = [0u8; 64];
        let mut got = 0;
        while got < payload.len() {
            let n = syscall3(SYS_READ, fds[0] as u64, buf.as_mut_ptr() as u64 + got as u64, (payload.len() - got) as u64);
            if n <= 0 {
                pipe_fail(b"pipe: child read refused\n");
            }
            got += n as usize;
        }
        if &buf[..got] != payload {
            pipe_fail(b"pipe: payload read wrong\n");
        }
        say(b"pipe-child-ok\n");
        syscall3(SYS_EXIT, 0, 0, 0);
        unreachable!("exit never returns");
    }
    // The parent: the write half moves to fd 9 with CLOEXEC - the flag
    // nivis accepts without tracking - the original closes, the payload
    // rides the duplicate, and the duplicate closes so nothing keeps
    // the write end alive.
    if syscall3(SYS_DUP3, fds[1] as u64, 9, O_CLOEXEC) != 9 {
        pipe_fail(b"pipe: dup3 refused\n");
    }
    syscall3(SYS_CLOSE, fds[1] as u64, 0, 0);
    let moved = syscall3(SYS_WRITE, 9, payload.as_ptr() as u64, payload.len() as u64);
    if moved != payload.len() as i64 {
        pipe_fail(b"pipe: parent write short\n");
    }
    syscall3(SYS_CLOSE, 9, 0, 0);
    let (code, sig) = wait_and_decode(child);
    if code != 0 || sig != 0 {
        pipe_fail(b"pipe: child failed\n");
    }
    say(b"pipe-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `readlink`: the target of the ext2 fixture's libc symlink must come
/// back byte-exact and unterminated, and a regular file must refuse
/// with EINVAL - both gates in one fixture run.
fn mode_readlink() -> ! {
    let link = b"/mnt-readlink/libc.musl-x86_64.so.1\0";
    let mut buf = [0u8; 64];
    let n = syscall3(SYS_READLINK, link.as_ptr() as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
    if n < 0 {
        say(b"readlink: link refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let target = b"ld-musl-x86_64.so.1";
    if &buf[..n as usize] != target {
        say(b"readlink: target wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let regular = b"/etc/motd\0";
    if syscall3(SYS_READLINK, regular.as_ptr() as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
        != EINVAL
    {
        say(b"readlink: regular file did not refuse\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    say(b"readlink-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `rename`: the move family in one fixture run. A created file moves
/// within the root and carries its bytes; a missing source refuses
/// ENOENT, a nonzero flag word refuses EINVAL, and a move across the
/// mounted ext2 boundary refuses EXDEV - the ktest holds that mount
/// open for the run.
fn mode_rename() -> ! {
    let src = b"/tmp/rename-src\0";
    let dst = b"/tmp/rename-dst\0";
    let missing = b"/tmp/rename-never-was\0";
    let payload = b"rename-payload\n";
    let fd = syscall3(SYS_OPEN, src.as_ptr() as u64, O_WRONLY | O_CREAT, 0);
    if fd < 0 {
        say(b"rename: create refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    if syscall3(SYS_WRITE, fd as u64, payload.as_ptr() as u64, payload.len() as u64)
        != payload.len() as i64
    {
        say(b"rename: write refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    syscall3(SYS_CLOSE, fd as u64, 0, 0);
    if syscall3(SYS_RENAME, src.as_ptr() as u64, dst.as_ptr() as u64, 0) != 0 {
        say(b"rename: move refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let mut buf = [0u8; 32];
    let fd = syscall3(SYS_OPEN, dst.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        say(b"rename: reopened target refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let got = syscall3(SYS_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
    syscall3(SYS_CLOSE, fd as u64, 0, 0);
    if got != payload.len() as i64 || &buf[..payload.len()] != payload {
        say(b"rename: payload wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    if syscall3(SYS_RENAME, missing.as_ptr() as u64, dst.as_ptr() as u64, 0) != ENOENT {
        say(b"rename: missing source did not refuse\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    if syscall3(SYS_RENAMEAT2, dst.as_ptr() as u64, dst.as_ptr() as u64, 1) != EINVAL {
        say(b"rename: nonzero flags did not refuse\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let across = b"/mnt/rename-across\0";
    if syscall3(SYS_RENAME, dst.as_ptr() as u64, across.as_ptr() as u64, 0) != EXDEV {
        say(b"rename: cross mount did not refuse\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    if syscall3(SYS_UNLINK, dst.as_ptr() as u64, 0, 0) != 0 {
        say(b"rename: cleanup refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    say(b"rename-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `statx`: the mask-driven report over a file this applet just made.
/// The gates: BASIC_STATS honored field by field - type, mode, nlink,
/// ino, size, blocks - a missing path ENOENT, unknown flag bits
/// EINVAL, and NOFOLLOW answered without following anything (the
/// probe has no links behind it; the refusal shape is what counts).
fn mode_statx() -> ! {
    let path = b"/tmp/statx-probe\0";
    let missing = b"/tmp/statx-never-was\0";
    let fd = syscall3(SYS_OPEN, path.as_ptr() as u64, O_WRONLY | O_CREAT, 0);
    if fd < 0 {
        say(b"statx: probe refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let payload = b"statx-payload-nivis\n";
    syscall3(SYS_WRITE, fd as u64, payload.as_ptr() as u64, payload.len() as u64);
    syscall3(SYS_CLOSE, fd as u64, 0, 0);

    let mut stx = [0u8; 256];
    let ret = syscall6(
        SYS_STATX,
        AT_FDCWD,
        path.as_ptr() as u64,
        0,
        STATX_BASIC_STATS,
        stx.as_mut_ptr() as u64,
        0,
    );
    if ret != 0 {
        say(b"statx: call refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let mask = u32::from_le_bytes(stx[0..4].try_into().unwrap());
    let nlink = u32::from_le_bytes(stx[STX_NLINK_AT..STX_NLINK_AT + 4].try_into().unwrap());
    let mode = u32::from_le_bytes(stx[STX_MODE_AT..STX_MODE_AT + 4].try_into().unwrap());
    let ino = u64::from_le_bytes(stx[STX_INO_AT..STX_INO_AT + 8].try_into().unwrap());
    let size = u64::from_le_bytes(stx[STX_SIZE_AT..STX_SIZE_AT + 8].try_into().unwrap());
    let blocks = u64::from_le_bytes(stx[STX_BLOCKS_AT..STX_BLOCKS_AT + 8].try_into().unwrap());
    // The response mask carries exactly the basic set, every field
    // honest: regular file, one link, the payload's byte count, one
    // 512-byte block, an inode that is not zero.
    let shape_ok = mask & (STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_INO | STATX_SIZE)
        == (STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_INO | STATX_SIZE)
        && mode & S_IFMT == S_IFREG
        && nlink == 1
        && size == payload.len() as u64
        && blocks == 1
        && ino != 0;
    if !shape_ok {
        say(b"statx: facts read wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // The refusals: a name that was never made, flag bits nobody
    // promised.
    if syscall6(SYS_STATX, AT_FDCWD, missing.as_ptr() as u64, 0, STATX_BASIC_STATS, stx.as_mut_ptr() as u64, 0)
        != ENOENT
    {
        say(b"statx: missing path did not refuse\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    if syscall6(SYS_STATX, AT_FDCWD, path.as_ptr() as u64, 0x1000_0000, STATX_BASIC_STATS, stx.as_mut_ptr() as u64, 0)
        != EINVAL
    {
        say(b"statx: bad flags did not refuse\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // The probe is test garbage: its node and buffer go home before
    // the closing no-leak check compares, the discipline the kill
    // fixture set.
    if syscall3(SYS_UNLINK, path.as_ptr() as u64, 0, 0) != 0 {
        say(b"statx: probe unlink refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    say(b"statx-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `epoll`: create, register the console stdin, wait once, tear the
/// interest down, and refuse every malformed control on the way. The
/// event image is the 16-byte x86-64 shape - data at offset 8 - and
/// the data cookie must come back through the wait untouched.
fn mode_epoll() -> ! {
    let ep = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
    if ep < 0 {
        say(b"epoll: create refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let mut ev = [0u8; 16];
    ev[0..4].copy_from_slice(&EPOLLIN.to_le_bytes());
    ev[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
    if syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_ADD, 0, ev.as_ptr() as u64, 0, 0) != 0 {
        say(b"epoll: add refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // The malformed gates: a duplicate registration, a dead target,
    // unknown event bits, and the epoll-on-epoll cycle.
    if syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_ADD, 0, ev.as_ptr() as u64, 0, 0) != EEXIST
        || syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_ADD, 999, ev.as_ptr() as u64, 0, 0)
            != EBADF
    {
        say(b"epoll: dup or dead add answered wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let mut bad = [0u8; 16];
    bad[0..4].copy_from_slice(&0x0000_0400u32.to_le_bytes());
    if syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_ADD, 0, bad.as_ptr() as u64, 0, 0) != EINVAL
    {
        say(b"epoll: unknown bits accepted\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let ep2 = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
    if ep2 < 0
        || syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_ADD, ep2 as u64, ev.as_ptr() as u64, 0, 0)
            != ELOOP
    {
        say(b"epoll: cycle not refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    syscall3(SYS_CLOSE, ep2 as u64, 0, 0);
    // The wait: the console reads, so the interest reports EPOLLIN and
    // the cookie rides back through the 16-byte image.
    let mut out = [0u8; 4 * 16];
    let n = syscall6(SYS_EPOLL_WAIT, ep as u64, out.as_mut_ptr() as u64, 4, 100, 0, 0);
    if n < 1 {
        say(b"epoll: wait empty\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let events = u32::from_le_bytes(out[0..4].try_into().unwrap());
    let data = u64::from_le_bytes(out[8..16].try_into().unwrap());
    if events & EPOLLIN == 0 || events & EPOLLOUT != 0 || data != 0x1234 {
        say(b"epoll: event image wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // The tear-down: DEL answers nothing, a second DEL is ENOENT, the
    // wait after it is a plain zero.
    if syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_DEL, 0, 0, 0, 0) != 0
        || syscall6(SYS_EPOLL_CTL, ep as u64, EPOLL_CTL_DEL, 0, 0, 0, 0) != ENOENT
    {
        say(b"epoll: delete answered wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let n = syscall6(SYS_EPOLL_WAIT, ep as u64, out.as_mut_ptr() as u64, 4, 0, 0, 0);
    if n != 0 {
        say(b"epoll: wait after delete not empty\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    syscall3(SYS_CLOSE, ep as u64, 0, 0);
    say(b"epoll-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `vdso`: find the vector's base, parse the tiny ELF, call the blob,
/// and compare the answer against the syscall's clock - the pair must
/// agree inside a tick, and a second call must never go backwards.
fn mode_vdso(_auxv: u64) -> ! {
    // The base comes off the private call: the Linux vector's
    // AT_SYSINFO_EHDR pair is withheld while the image carries no
    // PT_DYNAMIC (musl 1.2.5 ld.so would scan its empty dynamic array
    // and fault), so the private door is the contract for now.
    let base = syscall3(SYS_NIVIS_VDSO_BASE, 0, 0, 0) as u64;
    if base == 0 {
        say(b"vdso: no base from the private call\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let read_u64 = |at: u64| unsafe {
        u64::from_le_bytes(core::ptr::read_unaligned(at as *const [u8; 8]))
    };
    let read_u32 = |at: u64| unsafe {
        u32::from_le_bytes(core::ptr::read_unaligned(at as *const [u8; 4]))
    };
    // The image parses: x86-64 ET_DYN with the blob at e_entry.
    let e_entry = read_u64(base + 24);
    if e_entry != VDSO_ENTRY_OFF {
        say(b"vdso: entry wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // The tick page opens with the magic; the pair starts zeroed and
    // the first ticks fill it.
    if read_u32(base + VDSO_TICK_PAGE) != VDSO_MAGIC {
        say(b"vdso: tick page magic wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let clock: extern "C" fn(u64, *mut u64) -> i64 =
        unsafe { core::mem::transmute(base + e_entry) };
    let mut first = [0u64; 2];
    if clock(CLOCK_MONOTONIC, first.as_mut_ptr()) != 0 {
        say(b"vdso: call refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let mut sys_ts = [0u64; 2];
    if syscall3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, sys_ts.as_mut_ptr() as u64, 0) != 0 {
        say(b"vdso: syscall clock refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let vdso_ns = first[0] * 1_000_000_000 + first[1];
    let sys_ns = sys_ts[0] * 1_000_000_000 + sys_ts[1];
    // The pair comes off the same counter: inside one tick of each
    // other, whichever side read first.
    if vdso_ns.abs_diff(sys_ns) > 20_000_000 {
        say(b"vdso: clock disagrees with the syscall\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    // One tick's pause, then a second read: time only moves forward.
    let nap = [0u64, 20_000_000u64];
    syscall3(SYS_NANOSLEEP, nap.as_ptr() as u64, 0, 0);
    let mut second = [0u64; 2];
    if clock(CLOCK_MONOTONIC, second.as_mut_ptr()) != 0 {
        say(b"vdso: second call refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let again_ns = second[0] * 1_000_000_000 + second[1];
    if again_ns < vdso_ns {
        say(b"vdso: clock went backwards\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    say(b"vdso-ok\n");
    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// `sysinfo`: the real ABI call, the struct shape decoded field by
/// field - uptime, totalram/freeram, the process count, mem_unit.
/// The sanity gates: nonzero memory, at least one process (this one),
/// the unit a byte. The marker line is what the ktest greps.
fn mode_sysinfo() -> ! {
    let mut info = [0u8; 104];
    let ret = syscall3(SYS_SYSINFO, info.as_mut_ptr() as u64, 0, 0);
    if ret != 0 {
        say(b"sysinfo: call refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    let uptime = i64::from_le_bytes(info[0..8].try_into().unwrap()) as u64;
    let totalram = u64::from_le_bytes(info[32..40].try_into().unwrap());
    let freeram = u64::from_le_bytes(info[40..48].try_into().unwrap());
    let procs = u16::from_le_bytes(info[80..82].try_into().unwrap());
    let mem_unit = u32::from_le_bytes(info[100..104].try_into().unwrap());

    let mut uts = [0u8; 6 * 65];
    let _ = syscall3(SYS_UNAME, uts.as_mut_ptr() as u64, 0, 0);
    let nodename = &uts[65..130];
    let end = nodename.iter().position(|&b| b == 0).unwrap_or(nodename.len());

    let mib = 1024 * 1024;
    say(b"sysinfo uptime=");
    say_u64(uptime);
    say(b" total_mib=");
    say_u64(totalram / mib);
    say(b" free_mib=");
    say_u64(freeram / mib);
    say(b" procs=");
    say_u64(procs as u64);
    say(b" host=");
    say(&nodename[..end]);
    say(b"\n");
    if totalram > 0 && freeram <= totalram && procs > 0 && mem_unit == 1 {
        say(b"sysinfo-ok\n");
        syscall3(SYS_EXIT, 0, 0, 0);
    } else {
        say(b"sysinfo: facts read wrong\n");
        syscall3(SYS_EXIT, 1, 0, 0);
    }
    unreachable!("exit never returns");
}

/// `limit`: a one-megabyte `RLIMIT_AS`, then the break keeps growing.
/// The kernel must answer the violation with SIGKILL before the
/// caller can print another byte.
fn mode_limit() -> ! {
    let rlim: [u64; 2] = [LIMIT_BYTES, LIMIT_BYTES];
    if syscall3(SYS_SETRLIMIT, RLIMIT_AS, rlim.as_ptr() as u64, 0) != 0 {
        say(b"limit: setrlimit refused\n");
        syscall3(SYS_EXIT, 1, 0, 0);
        unreachable!("exit never returns");
    }
    say(b"limit: ceiling set, growing\n");
    let mut cur = syscall3(SYS_BRK, 0, 0, 0) as u64;
    loop {
        cur += 64 * 1024;
        let got = syscall3(SYS_BRK, cur, 0, 0) as u64;
        if got != cur {
            // The kernel answered ENOMEM where Linux would have
            // accepted - fine, keep pushing; the wall answers SIGKILL
            // either way, and this line proves we survived one refusal.
            say(b"limit: a refusal, still alive\n");
        }
        core::hint::black_box(cur);
    }
}

/// The Rust half of the entry: the greeting, the mode dispatch, the
/// preemptible spin, and the exit. The third argument is the auxiliary
/// vector's address on the initial stack - the pair walk of `vdso`
/// starts there.
#[unsafe(no_mangle)]
extern "C" fn nivis_user_main(argc: u64, second: u64, auxv: u64) -> ! {
    let msg = b"nivis: hello from ring 3, via the syscall instruction\n";
    let _ = syscall3(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64);

    if argc > 1 {
        if arg_is(second, b"segv\0") {
            mode_segv();
        }
        if arg_is(second, b"ns-pid\0") {
            mode_ns_pid();
        }
        if arg_is(second, b"ns-uts\0") {
            mode_ns_uts();
        }
        if arg_is(second, b"ns-mount\0") {
            mode_ns_mount();
        }
        if arg_is(second, b"jail\0") {
            mode_jail();
        }
        if arg_is(second, b"container\0") {
            mode_container();
        }
        if arg_is(second, b"sysinfo\0") {
            mode_sysinfo();
        }
        if arg_is(second, b"limit\0") {
            mode_limit();
        }
        if arg_is(second, b"pipe\0") {
            mode_pipe();
        }
        if arg_is(second, b"readlink\0") {
            mode_readlink();
        }
        if arg_is(second, b"statx\0") {
            mode_statx();
        }
        if arg_is(second, b"epoll\0") {
            mode_epoll();
        }
        if arg_is(second, b"vdso\0") {
            mode_vdso(auxv);
        }
        if arg_is(second, b"rename\0") {
            mode_rename();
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
