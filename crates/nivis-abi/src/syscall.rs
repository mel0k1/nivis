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
    pub const PREAD64: u64 = 17;
    pub const READV: u64 = 19;
    pub const WRITEV: u64 = 20;
    pub const PIPE: u64 = 22;
    pub const NANOSLEEP: u64 = 35;
    pub const DUP2: u64 = 33;
    pub const FORK: u64 = 57;
    pub const UNAME: u64 = 63;
    pub const SYSINFO: u64 = 99;
    pub const FCNTL: u64 = 72;
    pub const GETCWD: u64 = 79;
    pub const CHDIR: u64 = 80;
    pub const GETPID: u64 = 39;
    pub const GETUID: u64 = 102;
    pub const GETGID: u64 = 104;
    pub const GETEUID: u64 = 107;
    pub const GETEGID: u64 = 108;
    pub const GETPPID: u64 = 110;
    pub const STAT: u64 = 4;
    pub const FSTAT: u64 = 5;
    pub const LSTAT: u64 = 6;
    pub const EXECVE: u64 = 59;
    pub const WAIT4: u64 = 61;
    pub const SETGID: u64 = 106;
    pub const SETUID: u64 = 105;
    pub const KILL: u64 = 62;
    pub const POLL: u64 = 7;
    pub const SOCKET: u64 = 41;
    pub const CONNECT: u64 = 42;
    pub const RECVFROM: u64 = 45;
    pub const SENDTO: u64 = 44;
    pub const BIND: u64 = 49;
    pub const SETSOCKOPT: u64 = 54;
    pub const GETSOCKOPT: u64 = 55;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const CLOCK_NANOSLEEP: u64 = 230;
    pub const READLINK: u64 = 89;
    pub const READLINKAT: u64 = 267;
    pub const UNLINK: u64 = 87;
    pub const RENAME: u64 = 82;
    pub const RENAMEAT: u64 = 264;
    pub const RENAMEAT2: u64 = 316;
    pub const GETTIMEOFDAY: u64 = 96;
    pub const SETITIMER: u64 = 38;
    pub const GETTID: u64 = 186;
    pub const SENDFILE: u64 = 40;
    pub const ARCH_PRCTL: u64 = 158;
    pub const TGKILL: u64 = 234;
    pub const GETDENTS64: u64 = 217;
    pub const SET_TID_ADDRESS: u64 = 218;
    pub const OPENAT: u64 = 257;
    pub const EXIT: u64 = 60;
    pub const EXIT_GROUP: u64 = 231;
    pub const NIVIS_IPC_SEND: u64 = 1024;
    pub const NIVIS_IPC_RECV: u64 = 1025;
    pub const NIVIS_VDSO_BASE: u64 = 1026;
    pub const CLONE: u64 = 56;
    pub const CHROOT: u64 = 161;
    pub const GETRLIMIT: u64 = 97;
    pub const SETRLIMIT: u64 = 160;
    pub const MOUNT: u64 = 165;
    pub const UMOUNT2: u64 = 166;
    pub const SETHOSTNAME: u64 = 170;
    pub const PRLIMIT64: u64 = 302;
    pub const STATX: u64 = 332;
    pub const EPOLL_CREATE1: u64 = 291;
    pub const EPOLL_CTL: u64 = 281;
    pub const EPOLL_WAIT: u64 = 232;
    pub const DUP3: u64 = 292;
    pub const PIPE2: u64 = 293;
    pub const UTIMENSAT: u64 = 280;
    pub const FUTIMESAT: u64 = 261;
    pub const UTIMES: u64 = 235;
}

pub mod clone_flag {
    pub const SIGCHLD: u64 = 17;
    pub const NEWNS: u64 = 0x0002_0000;
    pub const NEWUTS: u64 = 0x0400_0000;
    pub const NEWPID: u64 = 0x2000_0000;
}

pub mod rlimit_resource {
    pub const AS: u64 = 5;
    pub const INFINITY: u64 = u64::MAX;
}

pub mod socket_ {
    pub const AF_INET: u64 = 2;
    pub const SOCK_STREAM: u64 = 1;
    pub const SOCK_DGRAM: u64 = 2;
}

pub mod sockopt {
    pub const SOL_SOCKET: u64 = 1;
    pub const SO_ERROR: u64 = 4;
    pub const SO_RCVTIMEO: u64 = 20;
    pub const SO_SNDTIMEO: u64 = 21;
}

pub mod poll_ {
    pub const POLLIN: u16 = 0x1;
    pub const POLLOUT: u16 = 0x4;
    pub const POLLERR: u16 = 0x8;
    pub const POLLNVAL: u16 = 0x20;
}

pub mod sockaddr_in {
    pub const LEN: usize = 16;
    pub const FAMILY_AT: usize = 0;
    pub const PORT_AT: usize = 2;
    pub const ADDR_AT: usize = 4;
}

pub mod arch {
    pub const ARCH_SET_GS: u64 = 0x1001;
    pub const ARCH_SET_FS: u64 = 0x1002;
    pub const ARCH_GET_FS: u64 = 0x1003;
    pub const ARCH_GET_GS: u64 = 0x1004;
}

pub mod sig_how {
    pub const SIG_BLOCK: u64 = 0;
    pub const SIG_UNBLOCK: u64 = 1;
    pub const SIG_SETMASK: u64 = 2;
}

pub mod sig_number {
    pub const SIGKILL: u8 = 9;
    pub const SIGPIPE: u8 = 13;
    pub const SIGSEGV: u8 = 11;
    pub const SIGTERM: u8 = 15;
    pub const NSIG: u8 = 31;
}

pub mod open_flags {
    pub const O_ACCMODE: u64 = 0o3;
    pub const O_RDONLY: u64 = 0;
    pub const O_WRONLY: u64 = 1;
    pub const O_RDWR: u64 = 2;
    pub const O_CREAT: u64 = 0o100;
    pub const O_TRUNC: u64 = 0o1000;
    pub const O_APPEND: u64 = 0o2000;
    pub const O_NONBLOCK: u64 = 0o4000;
    pub const O_DIRECTORY: u64 = 0o200000;
    pub const O_CLOEXEC: u64 = 0o2000000;
}

pub mod clock {
    pub const CLOCK_REALTIME: u64 = 0;
    pub const CLOCK_MONOTONIC: u64 = 1;
    pub const TIMER_ABSTIME: u64 = 1;
}

pub mod statx {
    use bitflags::bitflags;

    bitflags! {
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
            const SUPPORTED = Self::BASIC_STATS.bits() | Self::BTIME.bits();
        }
    }

    bitflags! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct StatxAttr: u32 {
            const COMPRESSED = 0x0000_0004;
            const IMMUTABLE = 0x0000_0010;
            const APPEND = 0x0000_0040;
            const MOUNT_ROOT = 0x0000_0200;
            const AUTOMOUNT = 0x0000_1000;
        }
    }

    pub mod flags {
        pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        pub const AT_NO_AUTOMOUNT: u64 = 0x800;
        pub const AT_EMPTY_PATH: u64 = 0x1000;
        pub const VALID: u64 = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH;
    }

    pub const SIZE: usize = 256;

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

pub mod epoll_ {
    pub const EPOLLIN: u32 = 0x0000_0001;
    pub const EPOLLPRI: u32 = 0x0000_0002;
    pub const EPOLLOUT: u32 = 0x0000_0004;
    pub const EPOLLERR: u32 = 0x0000_0008;
    pub const EPOLLHUP: u32 = 0x0000_0010;
    pub const EPOLLRDHUP: u32 = 0x0000_2000;
    pub const EPOLLET: u32 = 1 << 31;
    pub const EPOLLONESHOT: u32 = 1 << 30;
    pub const KNOWN: u32 =
        EPOLLIN | EPOLLPRI | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLET | EPOLLONESHOT;
    pub const EVENT_SIZE: usize = 16;
    pub const EVENT_DATA_AT: usize = 8;

    pub mod ctl {
        pub const ADD: u64 = 1;
        pub const DEL: u64 = 2;
        pub const MOD: u64 = 3;
    }

    pub mod create_flags {
        pub const EPOLL_CLOEXEC: u64 = 0o2000000;
    }
}

pub mod fcntl_cmd {
    pub const F_DUPFD: u64 = 0;
    pub const F_GETFD: u64 = 1;
    pub const F_SETFD: u64 = 2;
    pub const F_GETFL: u64 = 3;
    pub const F_SETFL: u64 = 4;
    pub const F_DUPFD_CLOEXEC: u64 = 1030;
}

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
        assert_eq!(StatxMask::BASIC_STATS.bits(), 0x0000_07ff);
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
