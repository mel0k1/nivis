//! Nivis kernel core.
//!
//! Two ideas hold the kernel together (see `docs/ARCHITECTURE.md`):
//! - the frame: a small trusted core, the only place where `unsafe` lives;
//! - rays: kernel subsystems that grow either in-frame (crystallized) or
//!   off-frame (as user-space processes), decided per ray at build time.
//!
//! Real builds are `no_std`. Tests run on the host, so the test profile
//! links `std` back in.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

// The mm ray serves the heap's own allocator and the slab ray over it;
// both link `alloc` for its shape (Vec, GlobalAlloc contract).
extern crate alloc;

pub mod flake;
pub mod frame;
pub mod mm;
pub mod netray;

/// Version of the kernel workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_is_set() {
        assert!(!VERSION.is_empty());
    }
}
