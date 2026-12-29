use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::net;
use crate::ns;
use crate::ramfs;
use nivis_abi::error::AbiError;
use nivis_abi::syscall::sig_number::SIGKILL;
use nivis_abi::syscall::sig_number::SIGPIPE;
use nivis_abi::syscall::statx::StatxMask;
use nivis_abi::syscall::{
    arch, clock, clone_flag, epoll_, fcntl_cmd, number, open_flags, poll_, prot_flags,
    rlimit_resource, sockaddr_in, socket_, sockopt, statx,
};
use nivis_core::frame::Serial;
use nivis_core::frame::VirtAddr;
use nivis_core::frame::idt::TrapFrame;
use nivis_core::frame::{disable_interrupts, enable_interrupts};
use nivis_core::mm::paging::{Flags, Mapper};
use nivis_core::mm::{FRAME_SIZE, addr_of_frame};

use crate::epoll;
use crate::ipc;
use crate::klog;
use crate::pipes::{self, PipeError, PipeFlow};
use crate::pmem;
use crate::proc::{self, Fd};
use crate::sched;
use crate::sig;
use crate::user;
use crate::vfs::{self, FileType, VfsError};
use crate::vmem::checked_backend;

const PATH_CAP: usize = 512;
const TRANSFER_CAP: usize = 1024;
const DIRENT_BUF: usize = 2048;
const IOV_MAX: usize = 16;
const MMAP_FLOOR: u64 = 16 * 1024 * 1024;
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

fn neg(err: AbiError) -> i64 {
    -(err.errno() as i64)
}

fn neg_vfs(err: VfsError) -> i64 {
    let err = match err {
        VfsError::NotFound => AbiError::NoSuchEntry,
        VfsError::NotDirectory => AbiError::NotADirectory,
        VfsError::AlreadyExists => AbiError::FileExists,
        VfsError::NotEmpty => AbiError::NotEmpty,
        VfsError::IsDirectory => AbiError::IsADirectory,
        VfsError::CrossDevice => AbiError::CrossDevice,
        VfsError::BadPath => AbiError::InvalidArgument,
        VfsError::Io => AbiError::Io,
        VfsError::ReadOnly => AbiError::ReadOnly,
    };
    neg(err)
}

#[unsafe(no_mangle)]
extern "C" fn nivis_syscall_dispatch(frame: *mut TrapFrame) {
    let frame = unsafe { &mut *frame };
    unsafe { core::arch::asm!("sti", options(nostack)) };

    let result: i64 = match frame.rax {
        number::READ => sys_read(frame),
        number::WRITE => sys_write(frame),
        number::OPEN => sys_open(frame),
        number::OPENAT => sys_openat(frame),
        number::CLOSE => sys_close(frame),
        number::LSEEK => sys_lseek(frame),
        number::MMAP => sys_mmap(frame),
        number::MPROTECT => sys_mprotect(frame),
        number::MUNMAP => sys_munmap(frame),
        number::BRK => sys_brk(frame),
        number::RT_SIGACTION => 0,
        number::RT_SIGPROCMASK => sys_rt_sigprocmask(frame),
        number::KILL => sys_kill(frame),
        number::TGKILL => tgkill(frame),
        number::IOCTL => neg(AbiError::NotATty),
        number::PREAD64 => sys_pread64(frame),
        number::READV => sys_readv(frame),
        number::WRITEV => sys_writev(frame),
        number::GETUID | number::GETEUID | number::GETGID | number::GETEGID => 0,
        number::DUP2 => sys_dup2(frame),
        number::DUP3 => sys_dup3(frame),
        number::PIPE => sys_pipe(frame),
        number::PIPE2 => sys_pipe2(frame),
        number::NANOSLEEP => sys_nanosleep(frame),
        number::CLOCK_NANOSLEEP => sys_clock_nanosleep(frame),
        number::READLINK => sys_readlink(frame),
        number::READLINKAT => sys_readlinkat(frame),
        number::UNLINK => sys_unlink(frame),
        number::RENAME => sys_rename(frame),
        number::RENAMEAT => sys_renameat(frame),
        number::RENAMEAT2 => sys_renameat2(frame),
        number::STAT | number::LSTAT => sys_stat(frame),
        number::FSTAT => sys_fstat(frame),
        number::STATX => sys_statx(frame),
        number::EXECVE => sys_execve(frame),
        number::SETUID | number::SETGID => 0,
        number::ARCH_PRCTL => sys_arch_prctl(frame),
        number::FORK => sys_fork(frame),
        number::CLONE => sys_clone(frame),
        number::CHROOT => sys_chroot(frame),
        number::UNAME => sys_uname(frame),
        number::SYSINFO => sys_sysinfo(frame),
        number::FCNTL => sys_fcntl(frame),
        number::GETCWD => sys_getcwd(frame),
        number::CHDIR => sys_chdir(frame),
        number::GETPID => pid_for_display(sched::current_id()),
        number::GETPPID => match proc::ns_of(sched::current_id()) {
            Some(ns) => ns::local_parent(sched::current_parent(), &ns) as i64,
            None => sched::current_parent() as i64,
        },
        number::GETDENTS64 => sys_getdents64(frame),
        number::WAIT4 => sys_wait4(frame),
        number::SET_TID_ADDRESS => sched::current_id() as i64,
        number::POLL => sys_poll(frame),
        number::EPOLL_CREATE1 => sys_epoll_create1(frame),
        number::EPOLL_CTL => sys_epoll_ctl(frame),
        number::EPOLL_WAIT => sys_epoll_wait(frame),
        number::SOCKET => sys_socket(frame),
        number::CONNECT => sys_connect(frame),
        number::SENDTO => sys_sendto(frame),
        number::RECVFROM => sys_recvfrom(frame),
        number::BIND => sys_bind(frame),
        number::SETSOCKOPT => 0,
        number::GETSOCKOPT => sys_getsockopt(frame),
        number::CLOCK_GETTIME => sys_clock_gettime(frame),
        number::GETTIMEOFDAY => sys_gettimeofday(frame),
        number::SETITIMER => 0,
        number::GETTID => sched::current_id() as i64,
        number::GETRLIMIT => sys_getrlimit(frame),
        number::SETRLIMIT => sys_setrlimit(frame),
        number::MOUNT => sys_mount(frame),
        number::UMOUNT2 => sys_umount2(frame),
        number::SETHOSTNAME => sys_sethostname(frame),
        number::PRLIMIT64 => sys_prlimit64(frame),
        number::UTIMENSAT | number::FUTIMESAT => timestamps_target(frame.rsi),
        number::UTIMES => timestamps_target(frame.rdi),
        number::NIVIS_IPC_SEND => ipc::sys_ipc_send(frame),
        number::NIVIS_IPC_RECV => ipc::sys_ipc_recv(frame),
        number::NIVIS_VDSO_BASE => crate::vdso::base() as i64,
        number::SENDFILE => sys_sendfile(frame),
        number::EXIT | number::EXIT_GROUP => {
            proc::with(sched::current_id(), |p| {
                for slot in p.fds.iter_mut().flatten() {
                    if let Fd::Socket { stream, slot: id } = slot {
                        if *stream {
                            net::tcp_close(*id);
                        } else {
                            net::udp_close(*id);
                        }
                    }
                }
            });
            sched::exit_from_syscall(core::ptr::from_ref(frame) as usize, frame.rdi as i32);
        }
        _ => neg(AbiError::NotImplemented),
    };
    frame.rax = result as u64;
}

fn sys_kill(frame: &TrapFrame) -> i64 {
    let (pid, sig) = (frame.rdi as i64, frame.rsi as i64);
    if pid <= 0 || !(0..=255).contains(&sig) {
        return neg(AbiError::InvalidArgument);
    }
    let target = match proc::ns_of(sched::current_id()).and_then(|ns| ns.pid.global_of(pid as u64))
    {
        Some(target) => target,
        None if proc::ns_of(sched::current_id()).is_none() => pid as u64,
        None => return neg(AbiError::NoSuchProcess),
    };
    kill_result(frame, sig::send(target, sig as u8, sched::current_id()))
}

fn kill_result(frame: &TrapFrame, result: Result<sig::Send, AbiError>) -> i64 {
    match result {
        Ok(sig::Send::Done) => 0,
        Ok(sig::Send::Die(sig)) => {
            sched::exit_from_signal(core::ptr::from_ref(frame) as usize, sig)
        }
        Err(err) => neg(err),
    }
}

fn tgkill(frame: &TrapFrame) -> i64 {
    let (tgid, tid, sig) = (frame.rdi as i64, frame.rsi as i64, frame.rdx as i64);
    if tgid <= 0 || tid <= 0 || !(0..=255).contains(&sig) {
        return neg(AbiError::InvalidArgument);
    }
    let caller_ns = proc::ns_of(sched::current_id());
    let target = match caller_ns
        .as_ref()
        .and_then(|ns| ns.pid.global_of(tid as u64))
    {
        Some(target) => target,
        None if caller_ns.is_none() => tid as u64,
        None => return neg(AbiError::NoSuchProcess),
    };
    if proc::snapshot(target).is_none() {
        return neg(AbiError::NoSuchProcess);
    }
    kill_result(frame, sig::send(target, sig as u8, sched::current_id()))
}

fn sys_rt_sigprocmask(frame: &TrapFrame) -> i64 {
    let (how, set_ptr, oldset_ptr, size) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    if size != 8 {
        return neg(AbiError::InvalidArgument);
    }
    let mut new_mask = 0u64;
    if set_ptr != 0 {
        let mut stage = [0u8; 8];
        if user::copy_from_user(set_ptr, &mut stage) != 8 {
            return neg(AbiError::InvalidArgument);
        }
        new_mask = u64::from_le_bytes(stage);
    }
    let old = match sig::apply_mask(how, new_mask) {
        Ok(old) => old,
        Err(err) => return neg(err),
    };
    if oldset_ptr != 0 {
        let bytes = old.to_le_bytes();
        if user::copy_to_user(oldset_ptr, &bytes) != bytes.len() {
            return neg(AbiError::InvalidArgument);
        }
    }
    if let Some(sig) = sig::unmasked_death() {
        sched::exit_from_signal(core::ptr::from_ref(frame) as usize, sig);
    }
    0
}

fn fd_of(fd: u64) -> Option<Fd> {
    proc::with(sched::current_id(), |p| {
        p.fds
            .get(fd as usize)
            .and_then(|entry| entry.as_ref())
            .cloned()
    })
    .flatten()
}

fn user_path(ptr: u64) -> Result<String, AbiError> {
    if ptr == 0 {
        return Err(AbiError::InvalidArgument);
    }
    let mut stage = [0u8; PATH_CAP + 1];
    let copied = user::copy_from_user(ptr, &mut stage);
    let len = stage[..copied]
        .iter()
        .position(|&b| b == 0)
        .ok_or(AbiError::InvalidArgument)?;
    core::str::from_utf8(&stage[..len])
        .map(|s| s.to_string())
        .map_err(|_| AbiError::InvalidArgument)
}

fn sys_read(frame: &TrapFrame) -> i64 {
    let (fd, buf, count) = (frame.rdi, frame.rsi, frame.rdx);
    if count == 0 {
        return 0;
    }
    let len = core::cmp::min(count as usize, TRANSFER_CAP);
    match fd_of(fd) {
        Some(Fd::Console { readable: true, .. }) => read_console(len, buf),
        Some(Fd::Socket { stream, slot }) => {
            let mut stage = vec![0u8; len];
            let outcome = if stream {
                net::tcp_recv(slot, &mut stage)
            } else {
                net::udp_recvfrom(slot, &mut stage).map(|(got, _)| got)
            };
            let got = match outcome {
                Ok(got) => got,
                Err(net::NetError::Refused) => return 0,
                Err(_) => return neg(AbiError::TimedOut),
            };
            let moved = user::copy_to_user(buf, &stage[..got]);
            if moved != got {
                return neg(AbiError::InvalidArgument);
            }
            got as i64
        }
        Some(Fd::PipeReader(reader)) => {
            let mut stage = vec![0u8; len];
            match reader.read(&mut stage) {
                PipeFlow::Bytes(got) => {
                    let moved = user::copy_to_user(buf, &stage[..got]);
                    if moved != got {
                        return neg(AbiError::InvalidArgument);
                    }
                    got as i64
                }
                PipeFlow::Eof => 0,
            }
        }
        Some(Fd::File { node, offset, .. }) => {
            if node.kind() == FileType::Dir {
                return neg(AbiError::IsADirectory);
            }
            let mut stage = vec![0u8; len];
            let got = match node.read_at(offset, &mut stage) {
                Ok(got) => got,
                Err(err) => return neg_vfs(err),
            };
            let moved = user::copy_to_user(buf, &stage[..got]);
            if moved != got {
                return neg(AbiError::InvalidArgument);
            }
            advance_cursor(fd, got as u64);
            got as i64
        }
        _ => neg(AbiError::BadFileDescriptor),
    }
}

fn read_console(len: usize, buf: u64) -> i64 {
    let serial = Serial::com1();
    let mut stage = vec![0u8; len];
    let mut got = 0;
    loop {
        while got < len
            && let Some(byte) = serial.try_read_byte()
        {
            let byte = if byte == b'\r' { b'\n' } else { byte };
            serial.write_byte(byte);
            klog::console_record(&[byte]);
            stage[got] = byte;
            got += 1;
        }
        if got > 0 {
            let moved = user::copy_to_user(buf, &stage[..got]);
            if moved != got {
                return neg(AbiError::InvalidArgument);
            }
            return got as i64;
        }
        sched::sleep_ticks(1);
    }
}

fn advance_cursor(fd: u64, delta: u64) {
    proc::with(sched::current_id(), |p| {
        if let Some(Some(Fd::File { offset, .. })) = p.fds.get_mut(fd as usize) {
            *offset += delta;
        }
    });
}

fn sys_write(frame: &TrapFrame) -> i64 {
    let (fd, buf, count) = (frame.rdi, frame.rsi, frame.rdx);
    if count == 0 {
        return 0;
    }
    let len = core::cmp::min(count as usize, TRANSFER_CAP);
    let mut stage = [0u8; TRANSFER_CAP];
    let copied = user::copy_from_user(buf, &mut stage[..len]);
    if copied == 0 {
        return neg(AbiError::InvalidArgument);
    }
    write_fd(frame, fd, &stage[..copied])
}

fn write_fd(frame: &TrapFrame, fd: u64, bytes: &[u8]) -> i64 {
    match fd_of(fd) {
        Some(Fd::Console { writable: true, .. }) => {
            Serial::com1().write_bytes(bytes);
            klog::console_record(bytes);
            bytes.len() as i64
        }
        Some(Fd::Socket { stream, slot }) => {
            let deadline = sched::ticks() + (10 * sched::TICK_HZ);
            let sent = if stream {
                net::tcp_send(slot, bytes, deadline)
            } else {
                net::udp_sendto(slot, bytes, None)
            };
            match sent {
                Ok(sent) => sent as i64,
                Err(net::NetError::Refused) => neg(AbiError::ConnectionRefused),
                Err(net::NetError::TimedOut) => neg(AbiError::TimedOut),
                Err(net::NetError::NoLease) => neg(AbiError::NotConnected),
                Err(_) => neg(AbiError::InvalidArgument),
            }
        }
        Some(Fd::PipeWriter(writer)) => {
            let outcome = writer.write(bytes);
            drop(writer);
            match outcome {
                Ok(moved) => moved as i64,
                Err(PipeError::NoReaders) => pipe_broken(frame),
            }
        }
        Some(Fd::File {
            node,
            writable: true,
            append,
            ..
        }) => {
            if node.kind() == FileType::Dir {
                return neg(AbiError::IsADirectory);
            }
            let mut at = 0u64;
            proc::with(sched::current_id(), |p| {
                if let Some(Some(Fd::File { offset, .. })) = p.fds.get_mut(fd as usize) {
                    if append {
                        *offset = node.size();
                    }
                    at = *offset;
                }
            });
            let moved = match node.write_at(at, bytes) {
                Ok(moved) => moved,
                Err(_) => return neg(AbiError::InvalidArgument),
            };
            advance_cursor(fd, moved as u64);
            moved as i64
        }
        _ => neg(AbiError::BadFileDescriptor),
    }
}

fn pipe_broken(frame: &TrapFrame) -> i64 {
    let current = sched::current_id();
    match sig::send(current, SIGPIPE, current) {
        Ok(sig::Send::Die(_)) => {
            sched::exit_from_signal(core::ptr::from_ref(frame) as usize, SIGPIPE)
        }
        _ => neg(AbiError::BrokenPipe),
    }
}

fn sys_pread64(frame: &TrapFrame) -> i64 {
    let (fd, buf, count, offset) = (frame.rdi, frame.rsi, frame.rdx as usize, frame.r10);
    let mut stage = vec![0u8; count.min(TRANSFER_CAP)];
    let Some(Fd::File { node, .. }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    let got = match node.read_at(offset, &mut stage) {
        Ok(got) => got,
        Err(err) => return neg_vfs(err),
    };
    let moved = user::copy_to_user(buf, &stage[..got]);
    if moved != got {
        return neg(AbiError::InvalidArgument);
    }
    got as i64
}

fn sys_readv(frame: &TrapFrame) -> i64 {
    let (fd, iov, iovcnt) = (frame.rdi, frame.rsi, frame.rdx as usize);
    if iovcnt == 0 || iovcnt > IOV_MAX {
        return neg(AbiError::InvalidArgument);
    }
    let mut table = [0u8; IOV_MAX * 16];
    let copied = user::copy_from_user(iov, &mut table[..iovcnt * 16]);
    if copied != iovcnt * 16 {
        return neg(AbiError::InvalidArgument);
    }
    let spans: Vec<(u64, usize)> = table[..iovcnt * 16]
        .as_chunks::<16>()
        .0
        .iter()
        .map(|pair| {
            (
                u64::from_le_bytes(pair[0..8].try_into().expect("chunk is 16 bytes")),
                u64::from_le_bytes(pair[8..16].try_into().expect("chunk is 16 bytes")) as usize,
            )
        })
        .collect();
    let total: usize = spans.iter().map(|(_, len)| len).sum();
    if total == 0 {
        return 0;
    }
    let Some(Fd::File { node, offset, .. }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    if node.kind() == FileType::Dir {
        return neg(AbiError::IsADirectory);
    }
    let mut stage = vec![0u8; total.min(TRANSFER_CAP)];
    let got = match node.read_at(offset, &mut stage) {
        Ok(got) => got,
        Err(err) => return neg_vfs(err),
    };
    let mut left = &stage[..got];
    let mut moved_total = 0usize;
    for (base, len) in spans {
        let take = left.len().min(len);
        if take == 0 {
            break;
        }
        if user::copy_to_user(base, &left[..take]) != take {
            return neg(AbiError::InvalidArgument);
        }
        left = &left[take..];
        moved_total += take;
    }
    if moved_total > 0 {
        advance_cursor(fd, got as u64);
    }
    moved_total as i64
}

fn sys_writev(frame: &TrapFrame) -> i64 {
    let (fd, iov, iovcnt) = (frame.rdi, frame.rsi, frame.rdx as usize);
    if iovcnt == 0 || iovcnt > IOV_MAX {
        return neg(AbiError::InvalidArgument);
    }
    let mut table = [0u8; IOV_MAX * 16];
    let copied = user::copy_from_user(iov, &mut table[..iovcnt * 16]);
    if copied != iovcnt * 16 {
        return neg(AbiError::InvalidArgument);
    }
    let mut moved_total = 0i64;
    let mut stage = [0u8; TRANSFER_CAP];
    for pair in table[..iovcnt * 16].as_chunks::<16>().0 {
        let base = u64::from_le_bytes(pair[0..8].try_into().expect("chunk is 16 bytes"));
        let len = u64::from_le_bytes(pair[8..16].try_into().expect("chunk is 16 bytes")) as usize;
        if len == 0 {
            continue;
        }
        let slice = core::cmp::min(len, TRANSFER_CAP);
        let got = user::copy_from_user(base, &mut stage[..slice]);
        if got == 0 {
            return neg(AbiError::InvalidArgument);
        }
        let moved = write_fd(frame, fd, &stage[..got]);
        if moved < 0 {
            return if moved_total > 0 { moved_total } else { moved };
        }
        moved_total += moved;
    }
    moved_total
}

fn sys_open(frame: &TrapFrame) -> i64 {
    open_common(frame.rdi, frame.rsi)
}

fn sys_openat(frame: &TrapFrame) -> i64 {
    open_common(frame.rsi, frame.rdx)
}

fn open_common(path_ptr: u64, flags: u64) -> i64 {
    let Ok(path) = user_path(path_ptr) else {
        return neg(AbiError::InvalidArgument);
    };
    let accmode = flags & open_flags::O_ACCMODE;
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);

    let node = if flags & open_flags::O_CREAT != 0 {
        match vfs::resolve_or_create(&full) {
            Ok(node) => node,
            Err(err) => return neg_vfs(err),
        }
    } else {
        match vfs::resolve(&full) {
            Ok(node) => node,
            Err(err) => return neg_vfs(err),
        }
    };

    if accmode != open_flags::O_RDONLY && node.kind() == FileType::Dir {
        return neg(AbiError::IsADirectory);
    }
    if flags & open_flags::O_DIRECTORY != 0 && node.kind() != FileType::Dir {
        return neg(AbiError::NotADirectory);
    }
    if flags & open_flags::O_TRUNC != 0 && node.kind() == FileType::File {
        let _ = node.truncate();
    }

    let fd = proc::with(sched::current_id(), |p| proc::next_fd(p)).flatten();
    let Some(fd) = fd else {
        return neg(AbiError::NotPermitted);
    };
    let opened = Fd::File {
        node,
        offset: 0,
        writable: accmode != open_flags::O_RDONLY,
        append: flags & open_flags::O_APPEND != 0,
    };
    insert_fd(fd, opened);
    fd as i64
}

fn insert_fd(fd: usize, opened: Fd) {
    proc::with(sched::current_id(), |p| {
        if fd >= p.fds.len() {
            p.fds.resize(fd + 1, None);
        }
        p.fds[fd] = Some(opened);
    });
}

fn sys_close(frame: &TrapFrame) -> i64 {
    let fd = frame.rdi as usize;
    if let Some(Fd::Socket { stream, slot }) = fd_of(fd as u64) {
        if stream {
            net::tcp_close(slot);
        } else {
            net::udp_close(slot);
        }
    }
    let closed = proc::with(sched::current_id(), |p| {
        if fd < p.fds.len() && p.fds[fd].is_some() {
            p.fds[fd] = None;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if closed {
        0
    } else {
        neg(AbiError::BadFileDescriptor)
    }
}

fn sys_lseek(frame: &TrapFrame) -> i64 {
    let (fd, offset, whence) = (frame.rdi, frame.rsi as i64, frame.rdx);
    match fd_of(fd) {
        Some(Fd::File { node, .. }) => {
            let base = match whence {
                SEEK_SET => 0,
                SEEK_CUR => cursor_of(fd),
                SEEK_END => node.size() as i64,
                _ => return neg(AbiError::InvalidArgument),
            };
            let target = base + offset;
            if target < 0 {
                return neg(AbiError::InvalidArgument);
            }
            set_cursor(fd, target as u64);
            target
        }
        Some(Fd::Console { .. }) => neg(AbiError::IllegalSeek),
        _ => neg(AbiError::BadFileDescriptor),
    }
}

fn cursor_of(fd: u64) -> i64 {
    proc::with(sched::current_id(), |p| {
        matches!(p.fds.get(fd as usize), Some(Some(Fd::File { .. }))).then(|| {
            match p.fds[fd as usize] {
                Some(Fd::File { offset, .. }) => offset as i64,
                _ => 0,
            }
        })
    })
    .flatten()
    .unwrap_or(0)
}

fn set_cursor(fd: u64, value: u64) {
    proc::with(sched::current_id(), |p| {
        if let Some(Some(Fd::File { offset, .. })) = p.fds.get_mut(fd as usize) {
            *offset = value;
        }
    });
}

fn sys_dup2(frame: &TrapFrame) -> i64 {
    let (old, new) = (frame.rdi as usize, frame.rsi as usize);
    if new >= proc::MAX_FDS {
        return neg(AbiError::InvalidArgument);
    }
    let Some(existing) = fd_of(old as u64) else {
        return neg(AbiError::BadFileDescriptor);
    };
    insert_fd(new, existing);
    new as i64
}

fn sys_dup3(frame: &TrapFrame) -> i64 {
    let (old, new, flags) = (frame.rdi as usize, frame.rsi as usize, frame.rdx);
    if new >= proc::MAX_FDS || flags & !open_flags::O_CLOEXEC != 0 || old == new {
        return neg(AbiError::InvalidArgument);
    }
    let Some(existing) = fd_of(old as u64) else {
        return neg(AbiError::BadFileDescriptor);
    };
    insert_fd(new, existing);
    new as i64
}

fn sys_pipe(frame: &TrapFrame) -> i64 {
    pipe_common(frame.rdi)
}

fn sys_pipe2(frame: &TrapFrame) -> i64 {
    let flags = frame.rsi;
    if flags & !(open_flags::O_CLOEXEC | open_flags::O_NONBLOCK) != 0 {
        return neg(AbiError::InvalidArgument);
    }
    pipe_common(frame.rdi)
}

fn pipe_common(out: u64) -> i64 {
    let (reader, writer) = pipes::make();
    let Some(rfd) = alloc_fd_slot() else {
        return neg(AbiError::OutOfMemory);
    };
    insert_fd(rfd, Fd::PipeReader(reader));
    let Some(wfd) = alloc_fd_slot() else {
        proc::with(sched::current_id(), |p| p.fds[rfd] = None);
        return neg(AbiError::OutOfMemory);
    };
    insert_fd(wfd, Fd::PipeWriter(writer));
    let mut pair = [0u8; 8];
    pair[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    pair[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
    let moved = user::copy_to_user(out, &pair);
    if moved != pair.len() {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn parse_timespec(ptr: u64) -> Result<(u64, u64), AbiError> {
    let mut raw = [0u8; 16];
    if user::copy_from_user(ptr, &mut raw) != 16 {
        return Err(AbiError::InvalidArgument);
    }
    let sec = i64::from_le_bytes(raw[0..8].try_into().expect("timespec shape"));
    let nsec = i64::from_le_bytes(raw[8..16].try_into().expect("timespec shape"));
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(AbiError::InvalidArgument);
    }
    Ok((sec as u64, nsec as u64))
}

fn timespec_to_ticks(sec: u64, nsec: u64) -> u64 {
    let frac = ((nsec as u128 * sched::TICK_HZ as u128).div_ceil(1_000_000_000)) as u64;
    sec.saturating_mul(sched::TICK_HZ).saturating_add(frac)
}

fn sys_nanosleep(frame: &TrapFrame) -> i64 {
    let (sec, nsec) = match parse_timespec(frame.rdi) {
        Ok(pair) => pair,
        Err(err) => return neg(err),
    };
    sched::sleep_ticks(timespec_to_ticks(sec, nsec));
    0
}

fn sys_clock_nanosleep(frame: &TrapFrame) -> i64 {
    let (which, flags) = (frame.rdi, frame.rsi);
    if which != clock::CLOCK_REALTIME && which != clock::CLOCK_MONOTONIC {
        return neg(AbiError::InvalidArgument);
    }
    if flags & !clock::TIMER_ABSTIME != 0 {
        return neg(AbiError::InvalidArgument);
    }
    let (sec, nsec) = match parse_timespec(frame.rdx) {
        Ok(pair) => pair,
        Err(err) => return neg(err),
    };
    let span = if flags & clock::TIMER_ABSTIME != 0 {
        timespec_to_ticks(sec, nsec).saturating_sub(sched::ticks())
    } else {
        timespec_to_ticks(sec, nsec)
    };
    sched::sleep_ticks(span);
    0
}

fn sys_readlink(frame: &TrapFrame) -> i64 {
    readlink_common(frame.rdi, frame.rsi, frame.rdx)
}

fn sys_readlinkat(frame: &TrapFrame) -> i64 {
    readlink_common(frame.rsi, frame.rdx, frame.r10)
}

fn readlink_common(path_ptr: u64, buf: u64, size: u64) -> i64 {
    let Ok(path) = user_path(path_ptr) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    let node = match vfs::resolve(&full) {
        Ok(node) => node,
        Err(err) => return neg_vfs(err),
    };
    let Some(target) = node.link_target() else {
        return neg(AbiError::InvalidArgument);
    };
    let take = (target.len() as u64).min(size) as usize;
    let moved = user::copy_to_user(buf, &target.as_bytes()[..take]);
    if moved != take {
        return neg(AbiError::InvalidArgument);
    }
    take as i64
}

fn sys_unlink(frame: &TrapFrame) -> i64 {
    let Ok(path) = user_path(frame.rdi) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    if let Ok(node) = vfs::resolve(&full)
        && node.kind() == FileType::Dir
    {
        return neg(AbiError::IsADirectory);
    }
    match vfs::unlink(&full) {
        Ok(()) => 0,
        Err(err) => neg_vfs(err),
    }
}

fn sys_rename(frame: &TrapFrame) -> i64 {
    rename_common(frame.rdi, frame.rsi, 0)
}

fn sys_renameat(frame: &TrapFrame) -> i64 {
    rename_common(frame.rsi, frame.r10, 0)
}

fn sys_renameat2(frame: &TrapFrame) -> i64 {
    rename_common(frame.rsi, frame.r10, frame.r8)
}

fn rename_common(old_ptr: u64, new_ptr: u64, flags: u64) -> i64 {
    if flags != 0 {
        return neg(AbiError::InvalidArgument);
    }
    let (Ok(old), Ok(new)) = (user_path(old_ptr), user_path(new_ptr)) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let old_full = vfs::join_root(&root, &cwd, &old);
    let new_full = vfs::join_root(&root, &cwd, &new);
    match vfs::rename(&old_full, &new_full) {
        Ok(()) => 0,
        Err(err) => neg_vfs(err),
    }
}

fn sys_fork(frame: &TrapFrame) -> i64 {
    fork_like(frame, 0)
}

fn fork_like(frame: &TrapFrame, flags: u64) -> i64 {
    let parent_id = sched::current_id();
    let parent_space = sched::current_space();
    let name = sched::current_name();
    disable_interrupts();
    let _int = IntGuard;
    let Ok(child_space) = user::clone_space(parent_space) else {
        return neg(AbiError::OutOfMemory);
    };
    let Some(mut child) = proc::snapshot(parent_id) else {
        user::release_space(child_space);
        return neg(AbiError::BadFileDescriptor);
    };
    child.pending = 0;
    child.ns = ns::fork_namespaces(&child.ns, flags);

    let id = sched::reserve_task_id();
    proc::create_cloned(id, child);
    if let Some(child_ns) = proc::ns_of(id)
        && !child_ns.pid.is_root()
    {
        child_ns.pid.register(id);
    }

    let stack = vec![0u64; sched::KERNEL_STACK_WORDS];
    let top = stack.as_ptr() as usize + sched::KERNEL_STACK_WORDS * core::mem::size_of::<u64>();
    let frame_addr = top - core::mem::size_of::<TrapFrame>();
    unsafe {
        core::ptr::write(frame_addr as *mut TrapFrame, *frame);
        (*(frame_addr as *mut TrapFrame)).rax = 0;
    }

    let fs_base = sched::current_fs_base();
    if sched::spawn_forked_reserved(id, name, child_space, frame_addr, stack, parent_id, fs_base)
        .is_err()
    {
        proc::release(id);
        user::release_space(child_space);
        return neg(AbiError::TryAgain);
    }
    id as i64
}

fn sys_mmap(frame: &TrapFrame) -> i64 {
    let (addr, len, prot, flags, fd, off) = (
        frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
    );
    if len == 0 {
        return neg(AbiError::InvalidArgument);
    }
    let anonymous = flags & prot_flags::MAP_ANONYMOUS != 0 || fd == u64::MAX;
    let mut file_bytes = Vec::new();
    if !anonymous {
        if off % FRAME_SIZE != 0 {
            return neg(AbiError::InvalidArgument);
        }
        let node = match fd_of(fd) {
            Some(Fd::File { node, .. }) => node,
            _ => return neg(AbiError::BadFileDescriptor),
        };
        let take = node.size().saturating_sub(off).min(len) as usize;
        file_bytes = vec![0u8; take];
        match node.read_at(off, &mut file_bytes) {
            Ok(got) => file_bytes.truncate(got),
            Err(_) => return neg_vfs(VfsError::Io),
        }
    }
    let span = len.next_multiple_of(FRAME_SIZE);
    let stack_base = user::mmap_region_top();
    let fixed = flags & prot_flags::MAP_FIXED != 0;

    let layout = proc::with(sched::current_id(), |p| (p.brk_floor, p.brk, p.mmap_top));
    let Some((brk_floor, brk, mmap_top)) = layout else {
        return neg(AbiError::BadFileDescriptor);
    };

    let start = if fixed {
        let ok = addr % FRAME_SIZE == 0
            && addr >= brk_floor
            && addr.checked_add(span).is_some_and(|end| end <= stack_base);
        if !ok {
            return neg(AbiError::InvalidArgument);
        }
        addr
    } else {
        let cur = (mmap_top - span) & !(FRAME_SIZE - 1);
        if cur < MMAP_FLOOR || cur < brk {
            return neg(AbiError::OutOfMemory);
        }
        cur
    };

    let mut rights = Flags::USER;
    if prot & prot_flags::PROT_WRITE != 0 {
        rights = rights.union(Flags::WRITABLE);
    }
    if prot & prot_flags::PROT_EXEC == 0 {
        rights = rights.union(Flags::NO_EXECUTE);
    }

    let pages = if fixed { 0 } else { span / FRAME_SIZE };
    if !charge_or_die(frame, pages) {
        return neg(AbiError::OutOfMemory);
    }
    let hhdm = crate::vmem::hhdm_offset();
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, sched::current_space());
    let mut mapped: Vec<u64> = Vec::new();
    for page in (start..start + span).step_by(FRAME_SIZE as usize) {
        if fixed
            && let Ok(old) = mapper.translate(VirtAddr::new(page))
            && mapper.unmap_frame(VirtAddr::new(page)).is_ok()
        {
            user::free_frame(sched::current_space(), old.as_u64() / FRAME_SIZE);
        }
        let Ok(new) = user::alloc_frame(sched::current_space()) else {
            rollback(&mut mapper, &mut mapped);
            return neg(AbiError::OutOfMemory);
        };
        match mapper.map_frame(VirtAddr::new(page), new, rights) {
            Ok(()) => {
                if let Ok(bytes) = nivis_core::frame::phys_slice_mut::<u8>(
                    addr_of_frame(new),
                    FRAME_SIZE as usize,
                    hhdm,
                ) {
                    bytes.fill(0);
                    let from = (page - start) as usize;
                    if from < file_bytes.len() {
                        let to = (from + FRAME_SIZE as usize).min(file_bytes.len());
                        bytes[..to - from].copy_from_slice(&file_bytes[from..to]);
                    }
                }
                mapped.push(page);
            }
            Err(_) => {
                user::free_frame(sched::current_space(), new);
                rollback(&mut mapper, &mut mapped);
                return neg(AbiError::OutOfMemory);
            }
        }
    }
    if !fixed {
        proc::with(sched::current_id(), |p| p.mmap_top = start);
    }
    start as i64
}

fn sys_mprotect(frame: &TrapFrame) -> i64 {
    let (addr, len, prot) = (frame.rdi, frame.rsi, frame.rdx);
    if addr % FRAME_SIZE != 0 || addr < FRAME_SIZE {
        return neg(AbiError::InvalidArgument);
    }
    if len == 0 {
        return 0;
    }
    let span = len.next_multiple_of(FRAME_SIZE);
    if addr
        .checked_add(span)
        .is_none_or(|end| end > user::mmap_region_top())
    {
        return neg(AbiError::InvalidArgument);
    }
    let mut rights = Flags::USER;
    if prot & prot_flags::PROT_WRITE != 0 {
        rights = rights.union(Flags::WRITABLE);
    }
    if prot & prot_flags::PROT_EXEC == 0 {
        rights = rights.union(Flags::NO_EXECUTE);
    }
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, sched::current_space());
    let mut pages: Vec<(u64, u64)> = Vec::new();
    for page in (addr..addr + span).step_by(FRAME_SIZE as usize) {
        match mapper.translate(VirtAddr::new(page)) {
            Ok(phys) => pages.push((page, phys.as_u64())),
            Err(_) => return neg(AbiError::OutOfMemory),
        }
    }
    for (page, phys) in pages {
        if mapper.unmap_frame(VirtAddr::new(page)).is_err()
            || mapper
                .map_frame(VirtAddr::new(page), phys / FRAME_SIZE, rights)
                .is_err()
        {
            return neg(AbiError::OutOfMemory);
        }
    }
    0
}

fn rollback(mapper: &mut Mapper<'_>, mapped: &mut Vec<u64>) {
    let space = sched::current_space();
    for page in mapped.drain(..) {
        if let Ok(phys) = mapper.translate(VirtAddr::new(page))
            && mapper.unmap_frame(VirtAddr::new(page)).is_ok()
        {
            user::free_frame(space, phys.as_u64() / FRAME_SIZE);
        }
    }
}

fn sys_wait4(frame: &TrapFrame) -> i64 {
    let (pid, status_ptr) = (frame.rdi as i64, frame.rsi);
    match sched::wait4(pid) {
        Ok((id, code, sig)) => {
            if status_ptr != 0 {
                let word = if sig != 0 {
                    sig as u32
                } else {
                    (code as u32) << 8
                };
                let bytes = word.to_le_bytes();
                if user::copy_to_user(status_ptr, &bytes) != bytes.len() {
                    return neg(AbiError::InvalidArgument);
                }
            }
            id as i64
        }
        Err(_) => neg(AbiError::NoChildProcess),
    }
}

fn sys_munmap(frame: &TrapFrame) -> i64 {
    let (addr, len) = (frame.rdi, frame.rsi);
    if addr % FRAME_SIZE != 0 || len == 0 {
        return neg(AbiError::InvalidArgument);
    }
    let span = len.next_multiple_of(FRAME_SIZE);
    let layout = proc::with(sched::current_id(), |p| p.brk_floor);
    let Some(brk_floor) = layout else {
        return neg(AbiError::BadFileDescriptor);
    };
    if addr < brk_floor
        || addr
            .checked_add(span)
            .is_none_or(|end| end > user::mmap_region_top())
    {
        return neg(AbiError::InvalidArgument);
    }
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, sched::current_space());
    for page in (addr..addr + span).step_by(FRAME_SIZE as usize) {
        if let Ok(phys) = mapper.translate(VirtAddr::new(page))
            && mapper.unmap_frame(VirtAddr::new(page)).is_ok()
        {
            user::free_frame(sched::current_space(), phys.as_u64() / FRAME_SIZE);
        }
    }
    0
}

fn sys_brk(frame: &TrapFrame) -> i64 {
    let want = frame.rdi;
    if want != 0 {
        let (cur, growing) = proc::with(sched::current_id(), |p| {
            (
                p.brk,
                want > p.brk && want > p.brk_floor && want < p.mmap_top,
            )
        })
        .unwrap_or((0, false));
        if growing {
            let pages =
                (want.next_multiple_of(FRAME_SIZE) - cur.next_multiple_of(FRAME_SIZE)) / FRAME_SIZE;
            if !charge_or_die(frame, pages) {
                return neg(AbiError::OutOfMemory);
            }
        }
    }
    proc::with(sched::current_id(), |p| {
        if want == 0 {
            return p.brk as i64;
        }
        if want <= p.brk_floor || want >= p.mmap_top {
            return p.brk as i64;
        }
        let cur = p.brk;
        let (grow_from, grow_to) = if want > cur {
            (
                cur.next_multiple_of(FRAME_SIZE),
                want.next_multiple_of(FRAME_SIZE),
            )
        } else {
            (
                want.next_multiple_of(FRAME_SIZE),
                cur.next_multiple_of(FRAME_SIZE),
            )
        };
        let mut backend = checked_backend();
        let mut mapper = Mapper::at_root(&mut backend, sched::current_space());
        let mut ok = true;
        if want > cur {
            let hhdm = crate::vmem::hhdm_offset();
            for page in (grow_from..grow_to).step_by(FRAME_SIZE as usize) {
                if let Ok(existing) = mapper.translate(VirtAddr::new(page))
                    && mapper
                        .merge_flags(
                            VirtAddr::new(page),
                            Flags::USER.union(Flags::WRITABLE).union(Flags::NO_EXECUTE),
                        )
                        .is_ok()
                {
                    if let Ok(bytes) = nivis_core::frame::phys_slice_mut::<u8>(
                        addr_of_frame(existing.as_u64() / FRAME_SIZE),
                        FRAME_SIZE as usize,
                        hhdm,
                    ) {
                        bytes.fill(0);
                    }
                    continue;
                }
                let Some(new) = user::alloc_frame(sched::current_space()).ok() else {
                    ok = false;
                    break;
                };
                let mapped = mapper.map_frame(
                    VirtAddr::new(page),
                    new,
                    Flags::USER.union(Flags::WRITABLE).union(Flags::NO_EXECUTE),
                );
                if mapped.is_err() {
                    user::free_frame(sched::current_space(), new);
                    ok = false;
                    break;
                }
                if let Ok(bytes) = nivis_core::frame::phys_slice_mut::<u8>(
                    addr_of_frame(new),
                    FRAME_SIZE as usize,
                    hhdm,
                ) {
                    bytes.fill(0);
                }
            }
        } else {
            for page in (grow_from..grow_to).step_by(FRAME_SIZE as usize) {
                if let Ok(phys) = mapper.translate(VirtAddr::new(page))
                    && mapper.unmap_frame(VirtAddr::new(page)).is_ok()
                {
                    user::free_frame(sched::current_space(), phys.as_u64() / FRAME_SIZE);
                }
            }
        }
        if ok {
            p.brk = want;
        }
        p.brk as i64
    })
    .unwrap_or(-1)
}

fn sys_uname(frame: &TrapFrame) -> i64 {
    let mut fields: [u8; 6 * 65] = [0; 6 * 65];
    let nodename = match proc::ns_of(sched::current_id()) {
        Some(ns) => ns.uts.hostname().to_string(),
        None => alloc::string::String::from("nivis"),
    };
    let names: [&str; 6] = [
        "Linux",
        &nodename,
        nivis_core::VERSION,
        concat!("nivis ", env!("CARGO_PKG_VERSION")),
        "x86_64",
        "(none)",
    ];
    for (slot, name) in fields.chunks_mut(65).zip(names) {
        let bytes = name.as_bytes();
        let take = core::cmp::min(bytes.len(), 64);
        slot[..take].copy_from_slice(&bytes[..take]);
    }
    let moved = user::copy_to_user(frame.rdi, &fields);
    if moved != fields.len() {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn sys_sysinfo(frame: &TrapFrame) -> i64 {
    const STRUCT_LEN: usize = 104;
    let (total_frames, free_frames) = pmem::memory_facts();
    let mut fields = [0u8; STRUCT_LEN];
    fields[0..8].copy_from_slice(&(sched::ticks() / sched::TICK_HZ).to_le_bytes());
    fields[32..40].copy_from_slice(&total_frames.saturating_mul(FRAME_SIZE).to_le_bytes());
    fields[40..48].copy_from_slice(&free_frames.saturating_mul(FRAME_SIZE).to_le_bytes());
    fields[80..82].copy_from_slice(&(proc::ids_in_current_ns().len() as u16).to_le_bytes());
    fields[100..104].copy_from_slice(&1u32.to_le_bytes());
    let moved = user::copy_to_user(frame.rdi, &fields);
    if moved != STRUCT_LEN {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn sys_getcwd(frame: &TrapFrame) -> i64 {
    let (buf, size) = (frame.rdi, frame.rdx as usize);
    let cwd = proc::with(sched::current_id(), |p| p.cwd.clone()).unwrap_or_default();
    let mut text = Vec::new();
    text.push(b'/');
    text.extend_from_slice(cwd.as_bytes());
    if size < text.len() {
        return neg(AbiError::InvalidArgument);
    }
    let moved = user::copy_to_user(buf, &text);
    if moved != text.len() {
        return neg(AbiError::InvalidArgument);
    }
    text.len() as i64
}

fn sys_chdir(frame: &TrapFrame) -> i64 {
    let Ok(path) = user_path(frame.rdi) else {
        return neg(AbiError::InvalidArgument);
    };
    let cwd = proc::with(sched::current_id(), |p| p.cwd.clone()).unwrap_or_default();
    let inner = vfs::join(&cwd, &path);
    let root = proc::with(sched::current_id(), |p| p.root.clone()).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    match vfs::resolve(&full) {
        Ok(node) if node.kind() == FileType::Dir => {
            proc::with(sched::current_id(), |p| p.cwd = inner);
            0
        }
        Ok(_) => neg(AbiError::NotADirectory),
        Err(err) => neg_vfs(err),
    }
}


fn sys_clone(frame: &TrapFrame) -> i64 {
    let flags = frame.rdi;
    if flags & !(clone_flag::SIGCHLD | clone_flag::NEWNS | clone_flag::NEWUTS | clone_flag::NEWPID)
        != 0
    {
        return neg(AbiError::InvalidArgument);
    }
    fork_like(frame, flags)
}

fn sys_chroot(frame: &TrapFrame) -> i64 {
    let Ok(path) = user_path(frame.rdi) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    match vfs::resolve_follow(&root, &full) {
        Ok(node) if node.kind() == FileType::Dir => {
            proc::with(sched::current_id(), |p| p.root = full);
            0
        }
        Ok(_) => neg(AbiError::NotADirectory),
        Err(err) => neg_vfs(err),
    }
}

fn sys_sethostname(frame: &TrapFrame) -> i64 {
    let (ptr, len) = (frame.rdi, frame.rsi as usize);
    if ptr == 0 || len == 0 || len > 64 {
        return neg(AbiError::InvalidArgument);
    }
    let mut stage = vec![0u8; len];
    if user::copy_from_user(ptr, &mut stage) != len {
        return neg(AbiError::InvalidArgument);
    }
    let Ok(name) = core::str::from_utf8(&stage) else {
        return neg(AbiError::InvalidArgument);
    };
    let Some(ns) = proc::ns_of(sched::current_id()) else {
        return neg(AbiError::InvalidArgument);
    };
    match ns.uts.set_hostname(name) {
        Ok(()) => 0,
        Err(()) => neg(AbiError::InvalidArgument),
    }
}

fn sys_mount(frame: &TrapFrame) -> i64 {
    let Ok(target) = user_path(frame.rsi) else {
        return neg(AbiError::InvalidArgument);
    };
    let Ok(fstype) = user_path(frame.rdx) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &target);
    match vfs::resolve_follow(&root, &full) {
        Ok(node) if node.kind() == FileType::Dir => {}
        Ok(_) => return neg(AbiError::NotADirectory),
        Err(err) => return neg_vfs(err),
    }
    let fs: Arc<dyn vfs::FileSystem> = match fstype.as_str() {
        "tmpfs" | "ramfs" => ramfs::RamFs::new(),
        "proc" => Arc::new(crate::procfs::ProcFs),
        _ => return neg(AbiError::NotImplemented),
    };
    let Some(ns) = proc::ns_of(sched::current_id()) else {
        return neg(AbiError::InvalidArgument);
    };
    let result = if ns.root {
        vfs::mount(&full, fs)
    } else {
        ns.mnt.mount(&full, fs)
    };
    match result {
        Ok(()) => 0,
        Err(err) => neg_vfs(err),
    }
}

fn sys_umount2(frame: &TrapFrame) -> i64 {
    let Ok(target) = user_path(frame.rdi) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &target);
    let Some(ns) = proc::ns_of(sched::current_id()) else {
        return neg(AbiError::InvalidArgument);
    };
    let result = if ns.root {
        vfs::unmount(&full)
    } else {
        ns.mnt.unmount(&full)
    };
    match result {
        Ok(()) => 0,
        Err(err) => neg_vfs(err),
    }
}

fn rlimit_from_user(ptr: u64) -> Result<(u64, u64), AbiError> {
    let mut stage = [0u8; 16];
    if user::copy_from_user(ptr, &mut stage) != 16 {
        return Err(AbiError::InvalidArgument);
    }
    let cur = u64::from_le_bytes(stage[0..8].try_into().expect("sized"));
    let max = u64::from_le_bytes(stage[8..16].try_into().expect("sized"));
    Ok((cur, max))
}

fn rlimit_to_user(ptr: u64, cur: u64, max: u64) -> Result<(), AbiError> {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&cur.to_le_bytes());
    bytes[8..16].copy_from_slice(&max.to_le_bytes());
    if user::copy_to_user(ptr, &bytes) != 16 {
        return Err(AbiError::InvalidArgument);
    }
    Ok(())
}

fn sys_setrlimit(frame: &TrapFrame) -> i64 {
    let (res, ptr) = (frame.rdi, frame.rsi);
    let (cur, max) = match rlimit_from_user(ptr) {
        Ok(v) => v,
        Err(err) => return neg(err),
    };
    if cur > max {
        return neg(AbiError::InvalidArgument);
    }
    if res == rlimit_resource::AS {
        proc::with(sched::current_id(), |p| p.limit_as_bytes = cur);
    }
    0
}

fn sys_getrlimit(frame: &TrapFrame) -> i64 {
    let (res, ptr) = (frame.rdi, frame.rsi);
    let cur = limit_of(res);
    match rlimit_to_user(ptr, cur, cur) {
        Ok(()) => 0,
        Err(err) => neg(err),
    }
}

fn sys_prlimit64(frame: &TrapFrame) -> i64 {
    let (pid, res, new_ptr, old_ptr) = (frame.rdi as i64, frame.rsi, frame.rdx, frame.r10);
    if pid != 0 {
        return neg(AbiError::NoSuchProcess);
    }
    if new_ptr != 0 {
        let (cur, max) = match rlimit_from_user(new_ptr) {
            Ok(v) => v,
            Err(err) => return neg(err),
        };
        if cur > max {
            return neg(AbiError::InvalidArgument);
        }
        if res == rlimit_resource::AS {
            proc::with(sched::current_id(), |p| p.limit_as_bytes = cur);
        }
    }
    if old_ptr != 0 {
        let cur = limit_of(res);
        if let Err(err) = rlimit_to_user(old_ptr, cur, cur) {
            return neg(err);
        }
    }
    0
}

fn limit_of(res: u64) -> u64 {
    if res == rlimit_resource::AS {
        proc::with(sched::current_id(), |p| p.limit_as_bytes).unwrap_or(u64::MAX)
    } else {
        rlimit_resource::INFINITY
    }
}

fn timestamps_target(path_ptr: u64) -> i64 {
    let Ok(path) = user_path(path_ptr) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    match vfs::resolve_follow(&root, &full) {
        Ok(_) => 0,
        Err(err) => neg_vfs(err),
    }
}

fn charge_or_die(frame: &TrapFrame, pages: u64) -> bool {
    if pages == 0 {
        return true;
    }
    let limit = proc::with(sched::current_id(), |p| p.limit_as_bytes).unwrap_or(u64::MAX);
    if limit == u64::MAX {
        return true;
    }
    let used = (user::frames_of(sched::current_space()) + pages) * FRAME_SIZE;
    if used <= limit {
        return true;
    }
    crate::klog::print(core::format_args!(
        "mem: task {} grew past its RLIMIT_AS ({} > {}), SIGKILL",
        sched::current_id(),
        used,
        limit
    ));
    kill_result(
        frame,
        sig::send(sched::current_id(), SIGKILL, sched::current_id()),
    );
    false
}

struct IntGuard;

impl Drop for IntGuard {
    fn drop(&mut self) {
        enable_interrupts();
    }
}

fn pid_for_display(global: u64) -> i64 {
    match proc::ns_of(global) {
        Some(ns) => ns.pid.local_of(global) as i64,
        None => global as i64,
    }
}

fn sys_getdents64(frame: &TrapFrame) -> i64 {
    let (fd, buf, count) = (frame.rdi, frame.rsi, frame.rdx);
    let len = core::cmp::min(count as usize, DIRENT_BUF);
    let Some(Fd::File { node, offset, .. }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    if node.kind() != FileType::Dir {
        return neg(AbiError::NotADirectory);
    }
    let mut stage = vec![0u8; len];
    let (written, next) = match node.readdir(offset, &mut stage) {
        Ok(result) => result,
        Err(err) => return neg_vfs(err),
    };
    if written > 0 {
        let moved = user::copy_to_user(buf, &stage[..written]);
        if moved != written {
            return neg(AbiError::InvalidArgument);
        }
        set_cursor(fd, next);
    }
    written as i64
}

fn sys_fcntl(frame: &TrapFrame) -> i64 {
    let (fd, cmd, arg) = (frame.rdi, frame.rsi, frame.rdx as usize);
    match cmd {
        fcntl_cmd::F_DUPFD | fcntl_cmd::F_DUPFD_CLOEXEC => {
            let Some(existing) = fd_of(fd) else {
                return neg(AbiError::BadFileDescriptor);
            };
            let slot = proc::with(sched::current_id(), |p| {
                (arg..proc::MAX_FDS)
                    .find(|&slot| p.fds.get(slot).is_none_or(|entry| entry.is_none()))
            })
            .flatten();
            let Some(slot) = slot else {
                return neg(AbiError::NotPermitted);
            };
            insert_fd(slot, existing);
            slot as i64
        }
        fcntl_cmd::F_GETFD | fcntl_cmd::F_SETFD | fcntl_cmd::F_GETFL | fcntl_cmd::F_SETFL => {
            match fd_of(fd) {
                Some(_) => 0,
                None => neg(AbiError::BadFileDescriptor),
            }
        }
        _ => neg(AbiError::InvalidArgument),
    }
}

fn sys_arch_prctl(frame: &TrapFrame) -> i64 {
    let (code, addr) = (frame.rdi, frame.rsi);
    match code {
        arch::ARCH_SET_FS => {
            sched::set_current_fs_base(addr);
            0
        }
        arch::ARCH_SET_GS => {
            nivis_core::frame::write_msr(GS_BASE_MSR, addr);
            0
        }
        arch::ARCH_GET_FS | arch::ARCH_GET_GS => {
            let value = if code == arch::ARCH_GET_FS {
                nivis_core::frame::read_msr(FS_BASE_MSR)
            } else {
                nivis_core::frame::read_msr(GS_BASE_MSR)
            };
            let bytes = value.to_le_bytes();
            if user::copy_to_user(addr, &bytes) != bytes.len() {
                return neg(AbiError::InvalidArgument);
            }
            0
        }
        _ => neg(AbiError::InvalidArgument),
    }
}

const FS_BASE_MSR: u32 = 0xc000_0100;
const GS_BASE_MSR: u32 = 0xc000_0101;

fn sys_stat(frame: &TrapFrame) -> i64 {
    let (path_ptr, buf, follow) = (frame.rdi, frame.rsi, frame.rax == number::STAT);
    let Ok(path) = user_path(path_ptr) else {
        return neg(AbiError::InvalidArgument);
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    let node = if follow {
        vfs::resolve_follow(&root, &full)
    } else {
        vfs::resolve(&full)
    };
    let node = match node {
        Ok(node) => node,
        Err(err) => return neg_vfs(err),
    };
    let st = fill_stat(node.as_ref());
    let moved = user::copy_to_user(buf, &st);
    if moved != st.len() {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn fill_stat(node: &dyn vfs::VfsNode) -> [u8; 144] {
    let mut st = [0u8; 144];
    st[8..16].copy_from_slice(&node.ino().to_le_bytes());
    st[16..24].copy_from_slice(&1u64.to_le_bytes());
    let mode = match node.kind() {
        FileType::Dir => 0o040755u32,
        FileType::Symlink => 0o120777u32,
        FileType::File => 0o100755u32,
    };
    st[24..28].copy_from_slice(&mode.to_le_bytes());
    st[48..56].copy_from_slice(&node.size().to_le_bytes());
    st[56..64].copy_from_slice(&4096u64.to_le_bytes());
    st
}

fn sys_fstat(frame: &TrapFrame) -> i64 {
    let buf = frame.rsi;
    let st = match fd_of(frame.rdi) {
        Some(Fd::File { node, .. }) => fill_stat(node.as_ref()),
        Some(Fd::PipeReader(_)) | Some(Fd::PipeWriter(_)) => {
            let mut st = [0u8; 144];
            st[24..28].copy_from_slice(&0o010600u32.to_le_bytes());
            st[56..64].copy_from_slice(&4096u64.to_le_bytes());
            st
        }
        Some(Fd::Console { .. }) | Some(Fd::Socket { .. }) | Some(Fd::Epoll(_)) => {
            let mut st = [0u8; 144];
            st[24..28].copy_from_slice(&0o020666u32.to_le_bytes());
            st
        }
        None => return neg(AbiError::BadFileDescriptor),
    };
    let moved = user::copy_to_user(buf, &st);
    if moved != st.len() {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn sys_statx(frame: &TrapFrame) -> i64 {
    let (path_ptr, flags, mask, buf) = (frame.rsi, frame.rdx, frame.r10, frame.r8);
    if flags & !statx::flags::VALID != 0 {
        return neg(AbiError::InvalidArgument);
    }
    let Ok(path) = user_path(path_ptr) else {
        return neg(AbiError::InvalidArgument);
    };
    if path.is_empty() {
        return neg(if flags & statx::flags::AT_EMPTY_PATH != 0 {
            AbiError::BadFileDescriptor
        } else {
            AbiError::NoSuchEntry
        });
    }
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    let full = vfs::join_root(&root, &cwd, &path);
    let node = if flags & statx::flags::AT_SYMLINK_NOFOLLOW != 0 {
        vfs::resolve(&full)
    } else {
        vfs::resolve_follow(&root, &full)
    };
    let node = match node {
        Ok(node) => node,
        Err(err) => return neg_vfs(err),
    };
    let want = StatxMask::from_bits_truncate(mask as u32) & StatxMask::SUPPORTED;
    let image = fill_statx(node.as_ref(), want);
    let moved = user::copy_to_user(buf, &image);
    if moved != image.len() {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn fill_statx(node: &dyn vfs::VfsNode, want: StatxMask) -> [u8; statx::SIZE] {
    let mut st = [0u8; statx::SIZE];
    st[statx::fields::MASK..statx::fields::MASK + 4].copy_from_slice(&want.bits().to_le_bytes());
    st[statx::fields::BLKSIZE..statx::fields::BLKSIZE + 4].copy_from_slice(&4096u32.to_le_bytes());
    st[statx::fields::NLINK..statx::fields::NLINK + 4].copy_from_slice(&1u32.to_le_bytes());
    let mode = match node.kind() {
        FileType::Dir => 0o040755u32,
        FileType::Symlink => 0o120777u32,
        FileType::File => 0o100755u32,
    };
    st[statx::fields::MODE..statx::fields::MODE + 4].copy_from_slice(&mode.to_le_bytes());
    st[statx::fields::INO..statx::fields::INO + 8].copy_from_slice(&node.ino().to_le_bytes());
    let size = node.size();
    st[statx::fields::SIZE..statx::fields::SIZE + 8].copy_from_slice(&size.to_le_bytes());
    let blocks = size.div_ceil(512);
    st[statx::fields::BLOCKS..statx::fields::BLOCKS + 8].copy_from_slice(&blocks.to_le_bytes());
    st
}

fn sys_execve(frame: &TrapFrame) -> i64 {
    let Ok(path) = user_path(frame.rdi) else {
        return neg(AbiError::InvalidArgument);
    };
    let argv = match user_argv(frame.rsi) {
        Ok(argv) => argv,
        Err(err) => return neg(err),
    };
    let (cwd, root) =
        proc::with(sched::current_id(), |p| (p.cwd.clone(), p.root.clone())).unwrap_or_default();
    disable_interrupts();
    let _int = IntGuard;
    let full = vfs::join_root(&root, &cwd, &path);
    let node = match vfs::resolve_follow(&root, &full) {
        Ok(node) if node.kind() != FileType::Dir => node,
        Ok(_) => return neg(AbiError::NotADirectory),
        Err(err) => return neg_vfs(err),
    };
    let Some(bytes) = vfs::node_bytes(node.as_ref()) else {
        return neg(AbiError::NoSuchEntry);
    };

    let image = match user::load_elf_exec(&format!("/{full}"), &bytes, &argv) {
        Ok(image) => image,
        Err(_) => return neg(AbiError::ExecFormat),
    };
    proc::with(sched::current_id(), |p| {
        p.brk = image.brk;
        p.brk_floor = image.brk;
        p.mmap_top = image.mmap_top;
        p.argv = argv.clone();
    });
    let old = sched::exec_replace(image.space, image.saved_rsp);
    user::release_space(old);

    let saved_rsp = image.saved_rsp;
    drop(bytes);
    drop(argv);
    drop(node);
    drop(full);
    drop(cwd);
    drop(root);
    drop(path);
    unsafe { sched::resume_now(saved_rsp) }
}

fn user_argv(ptr: u64) -> Result<Vec<String>, AbiError> {
    if ptr == 0 {
        return Ok(Vec::new());
    }
    let mut raw = [0u8; ARGV_CAP * 8];
    let copied = user::copy_from_user(ptr, &mut raw);
    let mut args: Vec<String> = Vec::new();
    for slot in raw[..copied].as_chunks::<8>().0 {
        let entry = u64::from_le_bytes(*slot);
        if entry == 0 {
            break;
        }
        let mut text = [0u8; 256];
        let got = user::copy_from_user(entry, &mut text);
        let len = text[..got].iter().position(|&b| b == 0).unwrap_or(got);
        args.push(
            core::str::from_utf8(&text[..len])
                .map_err(|_| AbiError::InvalidArgument)?
                .to_string(),
        );
        if args.len() == ARGV_CAP {
            break;
        }
    }
    Ok(args)
}

const ARGV_CAP: usize = 32;


fn parse_sockaddr(ptr: u64, len: u64) -> Result<(net::Ipv4, u16), AbiError> {
    if len < sockaddr_in::LEN as u64 {
        return Err(AbiError::InvalidArgument);
    }
    let mut raw = [0u8; sockaddr_in::LEN];
    let got = user::copy_from_user(ptr, &mut raw);
    if got != sockaddr_in::LEN {
        return Err(AbiError::InvalidArgument);
    }
    let family = u16::from_le_bytes([raw[sockaddr_in::FAMILY_AT], raw[sockaddr_in::FAMILY_AT + 1]]);
    if family as u64 != socket_::AF_INET {
        return Err(AbiError::FamilyNotSupported);
    }
    let port = u16::from_be_bytes([raw[sockaddr_in::PORT_AT], raw[sockaddr_in::PORT_AT + 1]]);
    let address = net::Ipv4([
        raw[sockaddr_in::ADDR_AT],
        raw[sockaddr_in::ADDR_AT + 1],
        raw[sockaddr_in::ADDR_AT + 2],
        raw[sockaddr_in::ADDR_AT + 3],
    ]);
    Ok((address, port))
}

fn alloc_fd_slot() -> Option<usize> {
    proc::with(sched::current_id(), |p| {
        (3..proc::MAX_FDS).find(|&slot| p.fds.get(slot).is_none_or(|entry| entry.is_none()))
    })
    .flatten()
}

fn sys_socket(frame: &TrapFrame) -> i64 {
    let (domain, kind, _protocol) = (frame.rdi, frame.rsi, frame.rdx);
    if domain != socket_::AF_INET {
        return neg(AbiError::FamilyNotSupported);
    }
    let shape = kind & 0xFF;
    let opened = match shape {
        socket_::SOCK_STREAM => net::tcp_socket(),
        socket_::SOCK_DGRAM => net::udp_socket(),
        _ => return neg(AbiError::ProtocolNotSupported),
    };
    match opened {
        Ok(slot) => {
            let Some(fd) = alloc_fd_slot() else {
                if shape == socket_::SOCK_STREAM {
                    net::tcp_abandon(slot);
                } else {
                    net::udp_close(slot);
                }
                return neg(AbiError::OutOfMemory);
            };
            insert_fd(
                fd,
                Fd::Socket {
                    stream: shape == socket_::SOCK_STREAM,
                    slot,
                },
            );
            fd as i64
        }
        Err(net::NetError::OutOfSockets) => neg(AbiError::OutOfMemory),
        Err(net::NetError::NoCard) => neg(AbiError::FamilyNotSupported),
        Err(_) => neg(AbiError::InvalidArgument),
    }
}

fn sys_connect(frame: &TrapFrame) -> i64 {
    let (fd, addr, len) = (frame.rdi, frame.rsi, frame.rdx);
    let (address, port) = match parse_sockaddr(addr, len) {
        Ok(pair) => pair,
        Err(err) => return neg(err),
    };
    let Some(Fd::Socket { stream, slot }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    let deadline = sched::ticks() + (3 * sched::TICK_HZ);
    let result = if stream {
        net::tcp_connect(slot, address, port, deadline)
    } else {
        net::udp_connect(slot, address, port).map(|_| slot)
    };
    match result {
        Ok(_) => 0,
        Err(net::NetError::TimedOut) => neg(AbiError::TimedOut),
        Err(net::NetError::Refused) => neg(AbiError::ConnectionRefused),
        Err(net::NetError::NoLease) => neg(AbiError::NotConnected),
        Err(_) => neg(AbiError::InvalidArgument),
    }
}

fn sys_sendto(frame: &TrapFrame) -> i64 {
    let (fd, buf, count, _flags, dest, destlen) = (
        frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
    );
    let len = count.min(TRANSFER_CAP as u64) as usize;
    if len == 0 {
        return 0;
    }
    let mut stage = [0u8; TRANSFER_CAP];
    let copied = user::copy_from_user(buf, &mut stage[..len]);
    if copied == 0 {
        return neg(AbiError::InvalidArgument);
    }
    let Some(Fd::Socket { stream, slot }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    let override_dest = if dest != 0 {
        match parse_sockaddr(dest, destlen) {
            Ok(pair) => Some(pair),
            Err(err) => return neg(err),
        }
    } else {
        None
    };
    let deadline = sched::ticks() + (10 * sched::TICK_HZ);
    let sent = if stream {
        net::tcp_send(slot, &stage[..copied], deadline)
    } else {
        net::udp_sendto(slot, &stage[..copied], override_dest)
    };
    match sent {
        Ok(sent) => sent as i64,
        Err(net::NetError::Refused) => neg(AbiError::ConnectionRefused),
        Err(net::NetError::TimedOut) => neg(AbiError::TimedOut),
        Err(net::NetError::NoLease) => neg(AbiError::NotConnected),
        Err(_) => neg(AbiError::InvalidArgument),
    }
}

fn sys_recvfrom(frame: &TrapFrame) -> i64 {
    let (fd, buf, count, _flags, src, srclen) = (
        frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
    );
    let len = count.min(TRANSFER_CAP as u64) as usize;
    if len == 0 {
        return 0;
    }
    let Some(Fd::Socket { stream, slot }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    let mut stage = vec![0u8; len];
    let outcome = if stream {
        net::tcp_recv(slot, &mut stage).map(|got| (got, None))
    } else {
        net::udp_recvfrom(slot, &mut stage)
    };
    let (got, from) = match outcome {
        Ok(pair) => pair,
        Err(net::NetError::Refused) => return 0,
        Err(_) => return neg(AbiError::TimedOut),
    };
    if src != 0
        && let Some(address) = from
    {
        let mut out = [0u8; sockaddr_in::LEN];
        out[0..2].copy_from_slice(&(socket_::AF_INET as u16).to_le_bytes());
        out[4..8].copy_from_slice(&address.0);
        let _ = user::copy_to_user(src, &out);
        let _ = srclen;
    }
    let moved = user::copy_to_user(buf, &stage[..got]);
    if moved != got {
        return neg(AbiError::InvalidArgument);
    }
    got as i64
}

fn sys_bind(frame: &TrapFrame) -> i64 {
    let (fd, addr, len) = (frame.rdi, frame.rsi, frame.rdx);
    let (_address, port) = match parse_sockaddr(addr, len) {
        Ok(pair) => pair,
        Err(err) => return neg(err),
    };
    let Some(Fd::Socket { stream, slot }) = fd_of(fd) else {
        return neg(AbiError::BadFileDescriptor);
    };
    if stream {
        return 0;
    }
    match net::udp_bind(slot, port) {
        Ok(()) => 0,
        Err(_) => neg(AbiError::InvalidArgument),
    }
}

fn sys_getsockopt(frame: &TrapFrame) -> i64 {
    let (_fd, level, optname, optval, optlen) =
        (frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8);
    if level != sockopt::SOL_SOCKET {
        return neg(AbiError::NoProtocolOption);
    }
    let bytes: &[u8] = match optname {
        sockopt::SO_ERROR => &[0, 0, 0, 0],
        sockopt::SO_RCVTIMEO | sockopt::SO_SNDTIMEO => &[0u8; 16],
        _ => return neg(AbiError::NoProtocolOption),
    };
    let want = user::copy_from_user(optlen, &mut [0u8; 8][..]).min(bytes.len());
    let moved = user::copy_to_user(optval, &bytes[..want]);
    if moved != want {
        return neg(AbiError::InvalidArgument);
    }
    0
}

fn readiness_bits(fd: u64) -> u16 {
    match fd_of(fd) {
        Some(Fd::Console { readable, writable }) => {
            let mut bits = 0u16;
            if readable {
                bits |= poll_::POLLIN;
            }
            if writable {
                bits |= poll_::POLLOUT;
            }
            bits
        }
        Some(Fd::Socket { .. }) => poll_::POLLIN | poll_::POLLOUT,
        Some(Fd::File { .. }) => poll_::POLLIN,
        Some(Fd::Epoll(_)) => poll_::POLLIN,
        Some(Fd::PipeReader(reader)) => {
            if reader.readable() {
                poll_::POLLIN
            } else {
                0
            }
        }
        Some(Fd::PipeWriter(writer)) => {
            if writer.writable() {
                poll_::POLLOUT
            } else {
                0
            }
        }
        None => 0,
    }
}

fn sys_poll(frame: &TrapFrame) -> i64 {
    let (fds, nfds, _timeout) = (frame.rdi, frame.rsi as usize, frame.rdx);
    let count = nfds.min(64);
    let mut ready = 0i64;
    for index in 0..count {
        let entry = fds + (index * 8) as u64;
        let mut raw = [0u8; 8];
        if user::copy_from_user(entry, &mut raw) != 8 {
            return neg(AbiError::InvalidArgument);
        }
        let fd = i32::from_le_bytes(raw[0..4].try_into().expect("pollfd shape"));
        let events = u16::from_le_bytes(raw[4..6].try_into().expect("pollfd shape"));
        if fd >= 0 {
            let revents = match fd_of(fd as u64) {
                Some(_) => readiness_bits(fd as u64) & (events | poll_::POLLERR),
                None => poll_::POLLNVAL,
            };
            if revents != 0 {
                ready += 1;
            }
            raw[6..8].copy_from_slice(&revents.to_le_bytes());
            let _ = user::copy_to_user(entry, &raw);
        }
    }
    ready
}

fn sys_epoll_create1(frame: &TrapFrame) -> i64 {
    if frame.rdi & !epoll_::create_flags::EPOLL_CLOEXEC != 0 {
        return neg(AbiError::InvalidArgument);
    }
    let Some(slot) = alloc_fd_slot() else {
        return neg(AbiError::OutOfMemory);
    };
    insert_fd(slot, Fd::Epoll(Arc::new(epoll::Instance::new())));
    slot as i64
}

fn sys_epoll_ctl(frame: &TrapFrame) -> i64 {
    let (epfd, op, fd, event_ptr) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    if op > epoll_::ctl::MOD {
        return neg(AbiError::InvalidArgument);
    }
    let instance = match fd_of(epfd) {
        Some(Fd::Epoll(instance)) => instance,
        Some(_) => return neg(AbiError::InvalidArgument),
        None => return neg(AbiError::BadFileDescriptor),
    };
    let (events, data) = if op == epoll_::ctl::DEL {
        (0, 0)
    } else {
        let mut image = [0u8; epoll_::EVENT_SIZE];
        if user::copy_from_user(event_ptr, &mut image) != epoll_::EVENT_SIZE {
            return neg(AbiError::InvalidArgument);
        }
        (
            u32::from_le_bytes(image[0..4].try_into().expect("epoll_event shape")),
            u64::from_le_bytes(image[8..16].try_into().expect("epoll_event shape")),
        )
    };
    let outcome = match op {
        epoll_::ctl::ADD => match fd_of(fd) {
            None => Err(AbiError::BadFileDescriptor),
            Some(Fd::Epoll(_)) => Err(AbiError::TooManySymlinks),
            Some(_) => instance.add(fd, events, data),
        },
        epoll_::ctl::MOD => instance.modify(fd, events, data),
        _ => instance.remove(fd),
    };
    match outcome {
        Ok(()) => 0,
        Err(err) => neg(err),
    }
}

fn sys_epoll_wait(frame: &TrapFrame) -> i64 {
    let (epfd, out, maxevents, _timeout) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    if maxevents == 0 {
        return neg(AbiError::InvalidArgument);
    }
    let instance = match fd_of(epfd) {
        Some(Fd::Epoll(instance)) => instance,
        Some(_) => return neg(AbiError::InvalidArgument),
        None => return neg(AbiError::BadFileDescriptor),
    };
    let max = (maxevents as usize).min(64);
    let mut stage = vec![0u8; max * epoll_::EVENT_SIZE];
    let count = instance.wait(&mut stage, max, |fd| readiness_bits(fd) as u32);
    if count > 0 {
        let span = count * epoll_::EVENT_SIZE;
        let moved = user::copy_to_user(out, &stage[..span]);
        if moved != span {
            return neg(AbiError::InvalidArgument);
        }
    }
    count as i64
}


fn sys_clock_gettime(frame: &TrapFrame) -> i64 {
    let (clock, out) = (frame.rdi, frame.rsi);
    if !(0..=7).contains(&clock) {
        return neg(AbiError::InvalidArgument);
    }
    let ticks = sched::ticks();
    let seconds = ticks / sched::TICK_HZ;
    let nanos = (ticks % sched::TICK_HZ) * (1_000_000_000 / sched::TICK_HZ);
    let _ = user::copy_to_user(out, &seconds.to_le_bytes());
    let _ = user::copy_to_user(out + 8, &nanos.to_le_bytes());
    0
}

fn sys_gettimeofday(frame: &TrapFrame) -> i64 {
    let out = frame.rdi;
    if out == 0 {
        return 0;
    }
    let ticks = sched::ticks();
    let _ = user::copy_to_user(out, &(ticks / sched::TICK_HZ).to_le_bytes());
    let _ = user::copy_to_user(out + 8, &((ticks % sched::TICK_HZ) * 10_000).to_le_bytes());
    0
}

fn sys_sendfile(frame: &TrapFrame) -> i64 {
    let (out_fd, in_fd, offset, count) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    let len = count.min(TRANSFER_CAP as u64) as usize;
    if len == 0 {
        return 0;
    }
    let mut stage = vec![0u8; len];
    let got = match fd_of(in_fd) {
        Some(Fd::Socket { stream, slot }) => {
            let outcome = if stream {
                net::tcp_recv(slot, &mut stage)
            } else {
                net::udp_recvfrom(slot, &mut stage).map(|(got, _)| got)
            };
            match outcome {
                Ok(got) => got,
                Err(net::NetError::Refused) => return 0,
                Err(_) => return neg(AbiError::TimedOut),
            }
        }
        Some(Fd::File {
            node, offset: at, ..
        }) => {
            match node.read_at(at, &mut stage) {
                Ok(got) => got,
                Err(_) => return neg(AbiError::Io),
            }
        }
        _ => return neg(AbiError::BadFileDescriptor),
    };
    if got == 0 {
        return 0;
    }
    let _ = offset;
    let Some(Fd::File {
        node, offset: at, ..
    }) = fd_of(out_fd)
    else {
        return neg(AbiError::BadFileDescriptor);
    };
    let moved = match node.write_at(at, &stage[..got]) {
        Ok(moved) => moved,
        Err(_) => return neg(AbiError::Io),
    };
    advance_cursor(out_fd, moved as u64);
    moved as i64
}
