//! The frame: the trusted foundation of the kernel.
//!
//! Rules of the frame (see `docs/ARCHITECTURE.md`):
//!
//! 1. `unsafe` Rust is allowed only inside this module tree.
//! 2. Every unsafe operation must be wrapped in a sound, safe API that
//!    performs explicit checks at the boundary: address ranges, capabilities,
//!    resource ownership.
//! 3. The frame stays small: new features grow into rays, not here.
//!
//! Today the frame holds only its contract. Hardware-facing code (boot,
//! serial output, physical memory) arrives with roadmap phase 1.

/// Result type for calls that cross the frame boundary.
pub type FrameResult<T> = Result<T, FrameError>;

/// Errors raised at the frame boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The feature is declared but has no implementation yet.
    NotImplemented,
    /// Arguments failed a capability or range check.
    InvalidArgument,
}

#[cfg(test)]
mod tests {
    use super::{FrameError, FrameResult};

    fn stub_call() -> FrameResult<u32> {
        Err(FrameError::NotImplemented)
    }

    #[test]
    fn frame_calls_report_not_implemented() {
        assert_eq!(stub_call().unwrap_err(), FrameError::NotImplemented);
    }
}
