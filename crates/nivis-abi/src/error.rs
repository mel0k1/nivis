//! Error values surfaced to user space.
//!
//! Numeric values match Linux errno, because user-space error handling
//! compares raw numbers, not crate enums.

/// Errors that cross the syscall boundary; values match Linux errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum AbiError {
    /// Operation not permitted (EPERM).
    NotPermitted = 1,
    /// No such file or directory (ENOENT).
    NoSuchEntry = 2,
    /// No such process (ESRCH).
    NoSuchProcess = 3,
    /// Resource temporarily unavailable (EAGAIN).
    TryAgain = 11,
    /// No child processes (ECHILD).
    NoChildProcess = 10,
    /// Out of memory (ENOMEM).
    OutOfMemory = 12,
    /// File exists (EEXIST).
    FileExists = 17,
    /// Invalid cross-device link (EXDEV).
    CrossDevice = 18,
    /// Not a directory (ENOTDIR).
    NotADirectory = 20,
    /// Is a directory (EISDIR).
    IsADirectory = 21,
    /// Invalid argument (EINVAL).
    InvalidArgument = 22,
    /// Directory not empty (ENOTEMPTY).
    NotEmpty = 39,
    /// Too many levels of symbolic links (ELOOP): the errno Linux
    /// answers `epoll_ctl` with when the target file is itself an
    /// epoll instance - a cycle in the waiting.
    TooManySymlinks = 40,
    /// Input/output error (EIO).
    Io = 5,
    /// Read-only filesystem (EROFS).
    ReadOnly = 30,
    /// Protocol not available (ENOPROTOOPT).
    NoProtocolOption = 92,
    /// Protocol not supported (EPROTONOSUPPORT).
    ProtocolNotSupported = 93,
    /// Address family not supported (EAFNOSUPPORT).
    FamilyNotSupported = 97,
    /// Transport endpoint not connected (ENOTCONN).
    NotConnected = 107,
    /// Connection timed out (ETIMEDOUT).
    TimedOut = 110,
    /// Connection refused (ECONNREFUSED).
    ConnectionRefused = 111,
    /// Inappropriate ioctl for device (ENOTTY).
    NotATty = 25,
    /// Illegal seek (ESPIPE).
    IllegalSeek = 29,
    /// Exec format error (ENOEXEC).
    ExecFormat = 8,
    /// Bad file descriptor (EBADF).
    BadFileDescriptor = 9,
    /// Function not implemented (ENOSYS).
    NotImplemented = 38,
    /// Permission denied (EACCES): the IPC channel is not this
    /// task's to use.
    AccessDenied = 13,
    /// Broken pipe (EPIPE): a write onto a pipe whose readers are all
    /// gone; the writer eats a SIGPIPE on the way too.
    BrokenPipe = 32,
}

impl AbiError {
    /// Raw errno value used in the syscall return path.
    pub fn errno(self) -> u64 {
        self as u64
    }
}

#[cfg(test)]
mod tests {
    use super::AbiError;

    #[test]
    fn errno_values_match_linux() {
        assert_eq!(AbiError::NotPermitted.errno(), 1);
        assert_eq!(AbiError::NoSuchEntry.errno(), 2);
        assert_eq!(AbiError::NoChildProcess.errno(), 10);
        assert_eq!(AbiError::OutOfMemory.errno(), 12);
        assert_eq!(AbiError::NotADirectory.errno(), 20);
        assert_eq!(AbiError::InvalidArgument.errno(), 22);
        assert_eq!(AbiError::NotATty.errno(), 25);
        assert_eq!(AbiError::Io.errno(), 5);
        assert_eq!(AbiError::ReadOnly.errno(), 30);
        assert_eq!(AbiError::NotEmpty.errno(), 39);
        assert_eq!(AbiError::TooManySymlinks.errno(), 40);
        assert_eq!(AbiError::NotImplemented.errno(), 38);
        assert_eq!(AbiError::BrokenPipe.errno(), 32);
    }
}
