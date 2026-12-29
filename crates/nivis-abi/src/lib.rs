#![cfg_attr(not(test), no_std)]

pub mod error;
pub mod syscall;

pub const TARGET_ABI: &str = "linux-x86_64";

#[cfg(test)]
mod tests {
    #[test]
    fn abi_is_linux_x86_64() {
        assert_eq!(super::TARGET_ABI, "linux-x86_64");
    }
}
