//! Linux x86-64 system call numbers, a growing subset.
//!
//! The full x86-64 table has hundreds of entries. Nivis implements calls in
//! the order set by the roadmap, so this list starts with what the first
//! static binaries need and grows with each phase.

/// System call numbers for the x86-64 ABI, matching Linux.
pub mod number {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const OPEN: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const LSEEK: u64 = 8;
    pub const MMAP: u64 = 9;
    pub const MPROTECT: u64 = 10;
    pub const MUNMAP: u64 = 11;
    pub const BRK: u64 = 12;
    pub const RT_SIGACTION: u64 = 13;
    pub const RT_SIGPROCMASK: u64 = 14;
    pub const IOCTL: u64 = 16;
    /// `pread64`: the at-offset read ld.so uses to pick program
    /// headers off a library fd without moving its cursor.
    pub const PREAD64: u64 = 17;
    /// `readv`: the scatter read musl stdio and ld.so both send.
    pub const READV: u64 = 19;
    pub const WRITEV: u64 = 20;
    pub const GETUID: u64 = 24;
    pub const DUP2: u64 = 33;
    pub const FORK: u64 = 57;
    pub const UNAME: u64 = 63;
    pub const FCNTL: u64 = 72;
    pub const GETCWD: u64 = 79;
    pub const CHDIR: u64 = 80;
    /// Who am I: the thread id the kernel handed out at spawn.
    pub const GETPID: u64 = 39;
    pub const GETGID: u64 = 104;
    pub const GETEUID: u64 = 107;
    pub const GETEGID: u64 = 108;
    pub const GETPPID: u64 = 110;
    pub const STAT: u64 = 4;
    /// `fstat`: the same inode report, by descriptor. ld.so stats every
    /// library fd before it maps - this call is part of the dynamic
    /// startup path, not a luxury.
    pub const FSTAT: u64 = 5;
    pub const LSTAT: u64 = 6;
    pub const EXECVE: u64 = 59;
    pub const WAIT4: u64 = 61;
    pub const SETGID: u64 = 106;
    pub const SETUID: u64 = 105;
    /// `kill(pid, sig)`: the only signal entry point real shells send.
    pub const KILL: u64 = 62;
    pub const ARCH_PRCTL: u64 = 158;
    /// `tgkill`: musl's `raise()` and pthread kills send it; nivis
    /// processes are single-task, so it lands on the process itself.
    pub const TGKILL: u64 = 234;
    pub const GETDENTS64: u64 = 217;
    pub const SET_TID_ADDRESS: u64 = 218;
    /// musl routes `open` through `openat`, so the relative form is the
    /// one real binaries actually send.
    pub const OPENAT: u64 = 257;
    pub const EXIT: u64 = 60;
    pub const EXIT_GROUP: u64 = 231;
}

/// `arch_prctl` request codes, Linux encoding.
pub mod arch {
    pub const ARCH_SET_GS: u64 = 0x1001;
    pub const ARCH_SET_FS: u64 = 0x1002;
    pub const ARCH_GET_FS: u64 = 0x1003;
    pub const ARCH_GET_GS: u64 = 0x1004;
}

/// `rt_sigprocmask` request codes, Linux encoding. The set argument
/// carries one signal bit per bit, bit `(sig - 1)`.
pub mod sig_how {
    /// Add the set's bits to the blocked mask.
    pub const SIG_BLOCK: u64 = 0;
    /// Remove the set's bits from the blocked mask.
    pub const SIG_UNBLOCK: u64 = 1;
    /// Replace the blocked mask with the set.
    pub const SIG_SETMASK: u64 = 2;
}

/// Signal numbers of the Linux ABI, the ones the default-action table
/// and the wait4 status encoding talk in.
pub mod sig_number {
    pub const SIGKILL: u8 = 9;
    pub const SIGSEGV: u8 = 11;
    pub const SIGTERM: u8 = 15;
    /// Highest signal number the kernel delivers; above it, `kill` is
    /// an `EINVAL`.
    pub const NSIG: u8 = 31;
}

/// File-descriptor flag bits of the `open` family, Linux encoding.
pub mod open_flags {
    pub const O_ACCMODE: u64 = 0o3;
    pub const O_RDONLY: u64 = 0;
    pub const O_WRONLY: u64 = 1;
    pub const O_RDWR: u64 = 2;
    pub const O_CREAT: u64 = 0o100;
    pub const O_TRUNC: u64 = 0o1000;
    pub const O_APPEND: u64 = 0o2000;
    pub const O_DIRECTORY: u64 = 0o200000;
}

/// Descriptor-control commands of `fcntl`, Linux encoding.
pub mod fcntl_cmd {
    /// Duplicate, lowest free descriptor at or above the argument.
    pub const F_DUPFD: u64 = 0;
    pub const F_GETFD: u64 = 1;
    pub const F_SETFD: u64 = 2;
    pub const F_GETFL: u64 = 3;
    pub const F_SETFL: u64 = 4;
    /// Duplicate with close-on-exec; nivis tracks no exec, so it is a
    /// plain duplicate here.
    pub const F_DUPFD_CLOEXEC: u64 = 1030;
}

/// Memory-protection bits of `mmap`/`mprotect`, Linux encoding.
pub mod prot_flags {
    pub const PROT_READ: u64 = 1;
    pub const PROT_WRITE: u64 = 2;
    pub const PROT_EXEC: u64 = 4;
    pub const MAP_SHARED: u64 = 0x01;
    pub const MAP_FIXED: u64 = 0x10;
    pub const MAP_ANONYMOUS: u64 = 0x20;
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers_match_linux_x86_64() {
        assert_eq!(super::number::READ, 0);
        assert_eq!(super::number::WRITE, 1);
        assert_eq!(super::number::MMAP, 9);
        assert_eq!(super::number::FSTAT, 5);
        assert_eq!(super::number::MPROTECT, 10);
        assert_eq!(super::number::GETDENTS64, 217);
        assert_eq!(super::number::OPENAT, 257);
        assert_eq!(super::number::ARCH_PRCTL, 158);
        assert_eq!(super::number::EXECVE, 59);
        assert_eq!(super::arch::ARCH_SET_FS, 0x1002);
        assert_eq!(super::number::EXIT, 60);
        assert_eq!(super::number::EXIT_GROUP, 231);
        assert_eq!(super::number::KILL, 62);
        assert_eq!(super::number::TGKILL, 234);
        assert_eq!(super::sig_how::SIG_BLOCK, 0);
        assert_eq!(super::sig_how::SIG_UNBLOCK, 1);
        assert_eq!(super::sig_how::SIG_SETMASK, 2);
        assert_eq!(super::sig_number::SIGKILL, 9);
        assert_eq!(super::sig_number::SIGSEGV, 11);
        assert_eq!(super::sig_number::SIGTERM, 15);
    }

    #[test]
    fn flag_encodings_match_linux() {
        assert_eq!(super::open_flags::O_CREAT, 64);
        assert_eq!(super::open_flags::O_TRUNC, 512);
        assert_eq!(super::open_flags::O_APPEND, 1024);
        assert_eq!(super::open_flags::O_DIRECTORY, 65_536);
        assert_eq!(super::prot_flags::MAP_ANONYMOUS, 0x20);
        assert_eq!(super::prot_flags::MAP_FIXED, 0x10);
    }
}
