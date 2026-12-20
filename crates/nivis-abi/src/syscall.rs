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
    pub const MMAP: u64 = 9;
    pub const BRK: u64 = 12;
    /// Who am I: the thread id the kernel handed out at spawn.
    pub const GETPID: u64 = 39;
    pub const EXIT: u64 = 60;
    pub const EXIT_GROUP: u64 = 231;
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers_match_linux_x86_64() {
        assert_eq!(super::number::READ, 0);
        assert_eq!(super::number::WRITE, 1);
        assert_eq!(super::number::MMAP, 9);
        assert_eq!(super::number::EXIT, 60);
        assert_eq!(super::number::EXIT_GROUP, 231);
    }
}
