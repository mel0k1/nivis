//! Linux ABI definitions for Nivis.
//!
//! Everything in this crate is the public contract of the binary interface:
//! system call numbers and error values follow the Linux x86-64 ABI, so
//! unmodified Linux binaries can run against what the kernel eventually
//! exposes. Definitions grow as the roadmap moves forward, starting with
//! the calls the first static binaries need.
//!
//! Real builds are `no_std`. Tests run on the host, so the test profile
//! links `std` back in.

#![cfg_attr(not(test), no_std)]

pub mod error;
pub mod syscall;

/// Name of the ABI this build targets.
pub const TARGET_ABI: &str = "linux-x86_64";

#[cfg(test)]
mod tests {
    #[test]
    fn abi_is_linux_x86_64() {
        assert_eq!(super::TARGET_ABI, "linux-x86_64");
    }
}
