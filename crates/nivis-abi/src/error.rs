#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum AbiError {
    NotPermitted = 1,
    NoSuchEntry = 2,
    NoSuchProcess = 3,
    TryAgain = 11,
    NoChildProcess = 10,
    OutOfMemory = 12,
    FileExists = 17,
    CrossDevice = 18,
    NotADirectory = 20,
    IsADirectory = 21,
    InvalidArgument = 22,
    NotEmpty = 39,
    TooManySymlinks = 40,
    Io = 5,
    ReadOnly = 30,
    NoProtocolOption = 92,
    ProtocolNotSupported = 93,
    FamilyNotSupported = 97,
    NotConnected = 107,
    TimedOut = 110,
    ConnectionRefused = 111,
    NotATty = 25,
    IllegalSeek = 29,
    ExecFormat = 8,
    BadFileDescriptor = 9,
    NotImplemented = 38,
    AccessDenied = 13,
    BrokenPipe = 32,
}

impl AbiError {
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
