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
    /// `pipe`: the x86-64 table keeps the ancient one-argument shape.
    /// musl sends `pipe2` with empty flags through 293; both ride.
    pub const PIPE: u64 = 22;
    /// `nanosleep`: busybox `sleep` parks with it, musl `sleep(3)`
    /// underneath.
    pub const NANOSLEEP: u64 = 35;
    pub const DUP2: u64 = 33;
    pub const FORK: u64 = 57;
    pub const UNAME: u64 = 63;
    /// Memory and uptime facts: the `struct sysinfo` shape, 104 bytes
    /// on x86-64. The panel binaries (fetch) and a libc's sysinfo read
    /// it.
    pub const SYSINFO: u64 = 99;
    pub const FCNTL: u64 = 72;
    pub const GETCWD: u64 = 79;
    pub const CHDIR: u64 = 80;
    /// Who am I: the thread id the kernel handed out at spawn.
    pub const GETPID: u64 = 39;
    /// x86-64 gives the identity calls their own numbers, not the
    /// 32-bit 24.
    pub const GETUID: u64 = 102;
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
    /// `poll`: musl's stdio and busybox's wget both wait on fds with
    /// it; nivis answers "ready" for every fd it knows.
    pub const POLL: u64 = 7;
    /// `socket`: AF_INET stream and datagram endpoints.
    pub const SOCKET: u64 = 41;
    /// `connect`: the TCP client's front door.
    pub const CONNECT: u64 = 42;
    /// `recvfrom`: musl's `recv` sends it (flags, no source wanted).
    pub const RECVFROM: u64 = 45;
    /// `sendto`: musl's `send` sends it.
    pub const SENDTO: u64 = 44;
    /// `bind`: the datagram half needs it; the stream half passes.
    pub const BIND: u64 = 49;
    /// `setsockopt`: musl asks for timeouts; nivis accepts and
    /// ignores - blocking reads are the only shape it has.
    pub const SETSOCKOPT: u64 = 54;
    /// `getsockopt`: musl reads `SO_ERROR` after a refused connect.
    pub const GETSOCKOPT: u64 = 55;
    /// `clock_gettime`: musl's timeout math and busybox's progress
    /// both read the clock.
    pub const CLOCK_GETTIME: u64 = 228;
    /// `clock_nanosleep`: the clock-picked park musl's `sleep(3)` and
    /// timeout math send; CLOCK_REALTIME and CLOCK_MONOTONIC ride the
    /// same tick clock here.
    pub const CLOCK_NANOSLEEP: u64 = 230;
    /// `readlink`: the target of a symlink, the shape `ls -l` and
    /// ld.so's `/lib` walk both read.
    pub const READLINK: u64 = 89;
    /// `readlinkat`: the at-form; only `AT_FDCWD` is honored, the
    /// same stance `openat` takes.
    pub const READLINKAT: u64 = 267;
    /// `unlink`: the delete the VFS speaks by path - busybox `rm`
    /// spells it, and a fixture that makes a file owes the kernel a
    /// way to hand its node back.
    pub const UNLINK: u64 = 87;
    /// `rename`: the move the VFS speaks by path - coreutils `mv`
    /// spells it within one filesystem.
    pub const RENAME: u64 = 82;
    /// `renameat`: the at-form; only `AT_FDCWD` is honored, the same
    /// stance `openat` takes.
    pub const RENAMEAT: u64 = 264;
    /// `renameat2`: the flagged form; any flag word beyond the empty
    /// one is refused - no caller needs NOREPLACE yet.
    pub const RENAMEAT2: u64 = 316;
    /// `gettimeofday`: the older time call some applets still make.
    pub const GETTIMEOFDAY: u64 = 96;
    /// `setitimer`: busybox wget arms a request timeout with it; a
    /// no-op timer satisfies the caller, reads still arrive.
    pub const SETITIMER: u64 = 38;
    /// `gettid`: the caller's own task id, the process id here.
    pub const GETTID: u64 = 186;
    /// `sendfile`: busybox' file copies (cat among them) stream
    /// regular files through it. Socket sources land in the
    /// destination file; everything else reads via `read`.
    pub const SENDFILE: u64 = 40;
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
    /// Private nivis calls, past the Linux table. Linux x86-64 stops
    /// in the 400s; the 1024+ block belongs to the flake: the IPC
    /// surface off-frame rays speak, calls no Linux binary sends.
    pub const NIVIS_IPC_SEND: u64 = 1024;
    /// The owner's receive on a channel; blocks by yielding.
    pub const NIVIS_IPC_RECV: u64 = 1025;
    /// `nivis_vdso_base`: where the clock pages live in this task's
    /// address space, zero if none. The Linux vector's
    /// `AT_SYSINFO_EHDR` is deliberately withheld for now - musl 1.2.5
    /// ld.so registers a vector image without `PT_DYNAMIC` as a DSO and
    /// faults scanning its empty dynamic array - so ring 3 finds the
    /// pages through this door instead.
    pub const NIVIS_VDSO_BASE: u64 = 1026;
    /// `clone`: the namespace-forming fork, a Linux number spoken
    /// with a Linux flag word - the container's front door.
    pub const CLONE: u64 = 56;
    /// `chroot`: the process's own filesystem root. (x86-64 puts
    /// wait4 on 61; chroot rides 161.)
    pub const CHROOT: u64 = 161;
    /// `getrlimit`/`setrlimit`: the per-process ceilings.
    pub const GETRLIMIT: u64 = 97;
    pub const SETRLIMIT: u64 = 160;
    /// `mount`/`umount2`: namespace-local mounts, tmpfs and procfs.
    pub const MOUNT: u64 = 165;
    pub const UMOUNT2: u64 = 166;
    /// `sethostname`: the uts namespace's one mutable fact.
    pub const SETHOSTNAME: u64 = 170;
    /// `prlimit64`: the call musl's `setrlimit` actually sends, with
    /// the pid argument - the same ceilings by another door.
    pub const PRLIMIT64: u64 = 302;
    /// `statx`: the mask-driven extended stat newer coreutils and
    /// `stat(1)` spell against a modern libc.
    pub const STATX: u64 = 332;
    /// The epoll trio: one instance object, an interest list, a wait.
    pub const EPOLL_CREATE1: u64 = 291;
    pub const EPOLL_CTL: u64 = 281;
    pub const EPOLL_WAIT: u64 = 232;
    /// `dup3`: `dup2` with a flag word, the pipe-era shell's way to
    /// move descriptors around.
    pub const DUP3: u64 = 292;
    /// `pipe2`: `pipe` with a flag word - what musl's `pipe()` sends.
    pub const PIPE2: u64 = 293;
    /// The timestamps trio busybox `touch` walks when the first call
    /// refuses: `utimensat`, `futimesat`, `utimes`. The ramfs keeps no
    /// timestamps, so all three accept and drop their argument - the
    /// file's mtime reads as zero, the honest shape for a ramfs.
    pub const UTIMENSAT: u64 = 280;
    pub const FUTIMESAT: u64 = 261;
    pub const UTIMES: u64 = 235;
}

/// The `clone` flag word, the bits nivis honors. Everything else in
/// the word - thread sharing, vfork - refuses: this kernel's `clone`
/// is a fork that can also leave its namespaces behind.
pub mod clone_flag {
    /// Termination signal to the parent; fork's SIGCHLD shape.
    pub const SIGCHLD: u64 = 17;
    /// A fresh mount namespace for the child.
    pub const NEWNS: u64 = 0x0002_0000;
    /// A fresh uts namespace for the child.
    pub const NEWUTS: u64 = 0x0400_0000;
    /// A fresh pid namespace for the child: it comes out as pid 1.
    pub const NEWPID: u64 = 0x2000_0000;
}

/// The `setrlimit`/`prlimit64` resource numbers nivis knows.
pub mod rlimit_resource {
    /// Address space: the ceiling the memory wall enforces with
    /// SIGKILL, the container's memory limit.
    pub const AS: u64 = 5;
    /// The unlimited marker the rlimit struct carries.
    pub const INFINITY: u64 = u64::MAX;
}

/// Address families and socket kinds of `socket`, Linux encoding.
pub mod socket_ {
    /// AF_INET: the only family nivis routes.
    pub const AF_INET: u64 = 2;
    /// SOCK_STREAM: a TCP connection.
    pub const SOCK_STREAM: u64 = 1;
    /// SOCK_DGRAM: a UDP endpoint.
    pub const SOCK_DGRAM: u64 = 2;
}

/// `setsockopt`/`getsockopt` levels and names, Linux encoding.
pub mod sockopt {
    pub const SOL_SOCKET: u64 = 1;
    pub const SO_ERROR: u64 = 4;
    pub const SO_RCVTIMEO: u64 = 20;
    pub const SO_SNDTIMEO: u64 = 21;
}

/// `poll` event bits, Linux encoding.
pub mod poll_ {
    pub const POLLIN: u16 = 0x1;
    pub const POLLOUT: u16 = 0x4;
    pub const POLLERR: u16 = 0x8;
    pub const POLLNVAL: u16 = 0x20;
}

/// `sockaddr_in` as the ABI spells it: family, port (network order),
/// address, padding. The kernel parses this shape off user memory.
pub mod sockaddr_in {
    pub const LEN: usize = 16;
    pub const FAMILY_AT: usize = 0;
    pub const PORT_AT: usize = 2;
    pub const ADDR_AT: usize = 4;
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
    /// SIGPIPE: the signal a write onto a readerless pipe sends its
    /// own process before EPIPE comes back.
    pub const SIGPIPE: u8 = 13;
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
    /// Non-blocking I/O; nivis has one blocking shape, so `pipe2`
    /// accepts the bit and drops it - the stance `setsockopt` set.
    pub const O_NONBLOCK: u64 = 0o4000;
    pub const O_DIRECTORY: u64 = 0o200000;
    /// Close-on-exec; nivis tracks no exec, so it rides the same way
    /// `F_DUPFD_CLOEXEC` does - accepted, nothing to fire it.
    pub const O_CLOEXEC: u64 = 0o2000000;
}

/// `clock_nanosleep` flags and clock ids, Linux encoding.
pub mod clock {
    /// The wall clock nivis serves off the tick counter, no RTC.
    pub const CLOCK_REALTIME: u64 = 0;
    /// The monotonic tick clock, the same counter under another id.
    pub const CLOCK_MONOTONIC: u64 = 1;
    /// Absolute deadline instead of a relative span.
    pub const TIMER_ABSTIME: u64 = 1;
}

/// `statx` request masks, attributes and the struct's byte layout.
/// The masks are honest bitflag words, not bare integers: a caller
/// that asks with `BASIC_STATS` means exactly the basic set.
pub mod statx {
    use bitflags::bitflags;

    bitflags! {
        /// The `stx_mask` request word; the response `stx_mask` names
        /// the fields actually filled.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct StatxMask: u32 {
            const TYPE = 0x0000_0001;
            const MODE = 0x0000_0002;
            const NLINK = 0x0000_0004;
            const UID = 0x0000_0008;
            const GID = 0x0000_0010;
            const ATIME = 0x0000_0020;
            const MTIME = 0x0000_0040;
            const CTIME = 0x0000_0080;
            const INO = 0x0000_0100;
            const SIZE = 0x0000_0200;
            const BLOCKS = 0x0000_0400;
            const BTIME = 0x0000_0800;
            /// `TYPE..BLOCKS`: the set every `stat(2)` conversion needs.
            const BASIC_STATS = Self::TYPE.bits()
                | Self::MODE.bits()
                | Self::NLINK.bits()
                | Self::UID.bits()
                | Self::GID.bits()
                | Self::ATIME.bits()
                | Self::MTIME.bits()
                | Self::CTIME.bits()
                | Self::INO.bits()
                | Self::SIZE.bits()
                | Self::BLOCKS.bits();
            /// Everything nivis can ever fill.
            const SUPPORTED = Self::BASIC_STATS.bits() | Self::BTIME.bits();
        }
    }

    bitflags! {
        /// The `stx_attributes` word; nivis tracks none of these, so
        /// the kernel reports the mask as empty.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct StatxAttr: u32 {
            const COMPRESSED = 0x0000_0004;
            const IMMUTABLE = 0x0000_0010;
            const APPEND = 0x0000_0040;
            const MOUNT_ROOT = 0x0000_0200;
            const AUTOMOUNT = 0x0000_1000;
        }
    }

    /// The flag word of the call itself (the at-family bits).
    pub mod flags {
        pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        pub const AT_NO_AUTOMOUNT: u64 = 0x800;
        /// Stat the open descriptor itself; nivis has no directory
        /// descriptors to aim at, so the bit answers EBADF.
        pub const AT_EMPTY_PATH: u64 = 0x1000;
        /// The bits the kernel accepts; anything else is EINVAL.
        pub const VALID: u64 = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH;
    }

    /// Total image size on x86-64: the named fields end at 132, the
    /// trailing spare zero-fills to 256 like Linux's.
    pub const SIZE: usize = 256;

    /// Byte offsets of `struct statx`, the x86-64 layout.
    pub mod fields {
        pub const MASK: usize = 0;
        pub const BLKSIZE: usize = 4;
        pub const ATTRIBUTES: usize = 8;
        pub const ATTRIBUTES_MASK: usize = 56;
        pub const NLINK: usize = 16;
        pub const UID: usize = 20;
        pub const GID: usize = 24;
        pub const MODE: usize = 28;
        pub const INO: usize = 32;
        pub const SIZE: usize = 40;
        pub const BLOCKS: usize = 48;
        /// Each timestamp is `{ sec i64, nsec u32, reserved i32 }`,
        /// 12 bytes: atime, btime, ctime, mtime in this order.
        pub const ATIME: usize = 64;
        pub const BTIME: usize = 76;
        pub const CTIME: usize = 88;
        pub const MTIME: usize = 100;
        pub const RDEV_MAJOR: usize = 112;
        pub const RDEV_MINOR: usize = 116;
        pub const DEV_MAJOR: usize = 120;
        pub const DEV_MINOR: usize = 124;
        pub const MNT_ID: usize = 128;
    }
}

/// The epoll event bits and control operations, Linux encoding.
pub mod epoll_ {
    pub const EPOLLIN: u32 = 0x0000_0001;
    pub const EPOLLPRI: u32 = 0x0000_0002;
    pub const EPOLLOUT: u32 = 0x0000_0004;
    pub const EPOLLERR: u32 = 0x0000_0008;
    pub const EPOLLHUP: u32 = 0x0000_0010;
    pub const EPOLLRDHUP: u32 = 0x0000_2000;
    /// Edge-triggered: every wait is a level scan here, so the bit is
    /// accepted and rides - the stance `O_NONBLOCK` set.
    pub const EPOLLET: u32 = 1 << 31;
    /// One-shot: accepted and dropped, no rearm state to keep.
    pub const EPOLLONESHOT: u32 = 1 << 30;
    /// Every bit `epoll_ctl` accepts; anything beyond answers EINVAL,
    /// the same gate Linux applies before storing an interest.
    pub const KNOWN: u32 =
        EPOLLIN | EPOLLPRI | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLET | EPOLLONESHOT;
    /// The `epoll_event` image, the x86-64 shape: `{ events u32,
    /// pad u32, data u64 }` - `EPOLL_PACKED` is empty on this arch, so
    /// the data word rides at 8 and the struct is 16 bytes. A 12-byte
    /// packed guess would put every applet's data word in the pad.
    pub const EVENT_SIZE: usize = 16;
    /// Offset of the `data` word inside the image.
    pub const EVENT_DATA_AT: usize = 8;

    /// `epoll_ctl` operations.
    pub mod ctl {
        pub const ADD: u64 = 1;
        pub const DEL: u64 = 2;
        pub const MOD: u64 = 3;
    }

    /// `epoll_create1` flags: close-on-exec, accepted untracked like
    /// every CLOEXEC bit here.
    pub mod create_flags {
        pub const EPOLL_CLOEXEC: u64 = 0o2000000;
    }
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
        assert_eq!(super::number::NIVIS_IPC_SEND, 1024);
        assert_eq!(super::number::NIVIS_IPC_RECV, 1025);
        assert_eq!(super::number::NIVIS_VDSO_BASE, 1026);
        assert_eq!(super::number::KILL, 62);
        assert_eq!(super::number::TGKILL, 234);
        assert_eq!(super::sig_how::SIG_BLOCK, 0);
        assert_eq!(super::sig_how::SIG_UNBLOCK, 1);
        assert_eq!(super::sig_how::SIG_SETMASK, 2);
        assert_eq!(super::sig_number::SIGKILL, 9);
        assert_eq!(super::sig_number::SIGSEGV, 11);
        assert_eq!(super::sig_number::SIGTERM, 15);
        assert_eq!(super::number::PIPE, 22);
        assert_eq!(super::number::NANOSLEEP, 35);
        assert_eq!(super::number::READLINK, 89);
        assert_eq!(super::number::CLOCK_NANOSLEEP, 230);
        assert_eq!(super::number::READLINKAT, 267);
        assert_eq!(super::number::DUP3, 292);
        assert_eq!(super::number::PIPE2, 293);
        assert_eq!(super::number::STATX, 332);
        assert_eq!(super::number::UNLINK, 87);
        assert_eq!(super::number::RENAME, 82);
        assert_eq!(super::number::RENAMEAT, 264);
        assert_eq!(super::number::RENAMEAT2, 316);
        assert_eq!(super::number::EPOLL_CREATE1, 291);
        assert_eq!(super::number::EPOLL_CTL, 281);
        assert_eq!(super::number::EPOLL_WAIT, 232);
    }

    #[test]
    fn flag_encodings_match_linux() {
        assert_eq!(super::open_flags::O_CREAT, 64);
        assert_eq!(super::open_flags::O_TRUNC, 512);
        assert_eq!(super::open_flags::O_APPEND, 1024);
        assert_eq!(super::open_flags::O_DIRECTORY, 65_536);
        assert_eq!(super::prot_flags::MAP_ANONYMOUS, 0x20);
        assert_eq!(super::prot_flags::MAP_FIXED, 0x10);
        assert_eq!(super::open_flags::O_NONBLOCK, 2048);
        assert_eq!(super::open_flags::O_CLOEXEC, 524_288);
        assert_eq!(super::clock::CLOCK_MONOTONIC, 1);
        assert_eq!(super::clock::TIMER_ABSTIME, 1);
    }

    #[test]
    fn statx_masks_match_linux() {
        use super::statx::StatxMask;
        // The exact values linux/statx.h pins down.
        assert_eq!(StatxMask::TYPE.bits(), 0x0000_0001);
        assert_eq!(StatxMask::MODE.bits(), 0x0000_0002);
        assert_eq!(StatxMask::NLINK.bits(), 0x0000_0004);
        assert_eq!(StatxMask::UID.bits(), 0x0000_0008);
        assert_eq!(StatxMask::GID.bits(), 0x0000_0010);
        assert_eq!(StatxMask::ATIME.bits(), 0x0000_0020);
        assert_eq!(StatxMask::MTIME.bits(), 0x0000_0040);
        assert_eq!(StatxMask::CTIME.bits(), 0x0000_0080);
        assert_eq!(StatxMask::INO.bits(), 0x0000_0100);
        assert_eq!(StatxMask::SIZE.bits(), 0x0000_0200);
        assert_eq!(StatxMask::BLOCKS.bits(), 0x0000_0400);
        assert_eq!(StatxMask::BTIME.bits(), 0x0000_0800);
        // BASIC_STATS is exactly the eleven basic bits, nothing more.
        assert_eq!(StatxMask::BASIC_STATS.bits(), 0x0000_07ff);
        // Composing keeps bitflag semantics: a request of basic stats
        // plus birth time covers every supported field.
        let full = StatxMask::BASIC_STATS | StatxMask::BTIME;
        assert_eq!(full, StatxMask::SUPPORTED);
        assert_eq!(super::statx::flags::AT_SYMLINK_NOFOLLOW, 0x100);
        assert_eq!(super::statx::flags::AT_EMPTY_PATH, 0x1000);
        assert_eq!(super::statx::SIZE, 256);
        assert_eq!(super::statx::fields::MTIME, 100);
        assert_eq!(super::statx::fields::MNT_ID, 128);
    }

    #[test]
    fn epoll_bits_match_linux() {
        assert_eq!(super::epoll_::EPOLLIN, 0x1);
        assert_eq!(super::epoll_::EPOLLOUT, 0x4);
        assert_eq!(super::epoll_::EPOLLERR, 0x8);
        assert_eq!(super::epoll_::EPOLLHUP, 0x10);
        assert_eq!(super::epoll_::EPOLLRDHUP, 0x2000);
        assert_eq!(super::epoll_::EPOLLET, 0x8000_0000);
        assert_eq!(super::epoll_::EPOLLONESHOT, 0x4000_0000);
        assert_eq!(super::epoll_::ctl::ADD, 1);
        assert_eq!(super::epoll_::ctl::DEL, 2);
        assert_eq!(super::epoll_::ctl::MOD, 3);
        assert_eq!(super::epoll_::create_flags::EPOLL_CLOEXEC, 0o2000000);
        assert_eq!(super::epoll_::EVENT_SIZE, 16);
        assert_eq!(super::epoll_::EVENT_DATA_AT, 8);
        assert_eq!(super::epoll_::KNOWN, 0xc000_201f);
    }
}
