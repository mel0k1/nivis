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
    /// Bad file descriptor (EBADF).
    BadFileDescriptor = 9,
    /// Invalid argument (EINVAL).
    InvalidArgument = 22,
    /// Function not implemented (ENOSYS).
    NotImplemented = 38,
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
        assert_eq!(AbiError::InvalidArgument.errno(), 22);
        assert_eq!(AbiError::NotImplemented.errno(), 38);
    }
}
