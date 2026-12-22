//! The net ray: the one network stack that serves both positions.
//!
//! Roadmap phase 7. Phase 6 grew the stack inside the kernel: statics
//! for the lease and the socket tables, direct calls into the frame's
//! virtio driver and the scheduler. This module is that stack, lifted
//! out of any single address space: the state lives in a [`NetStack`]
//! value, and everything the stack cannot do by itself - time, giving
//! the CPU up, wire I/O, the journal - goes through the [`NetHost`]
//! trait. The host is the only difference between the positions:
//!
//! - in-frame: the kernel owns a `NetStack` in a spinlock and its host
//!   calls `sched` and the virtio driver directly;
//! - off-frame: the `netd` process owns a plain `NetStack` on its own
//!   heap and its host drives the same driver through IPC messages.
//!
//! The call interface is [`NetCall`] and [`NetReply`] with one
//! dispatcher, [`perform`], used by both transports byte for byte:
//! the direct transport calls it, the message transport serializes it
//! (see [`wire`]) and the `netd` loop calls it on the other side. No
//! `unsafe` anywhere in this module - the frame boundary rule holds
//! for both positions.

pub mod api;
pub mod host;
pub mod stack;
pub mod wire;

pub use api::{perform, NetCall, NetReply};
pub use host::NetHost;
pub use stack::{Ipv4, Lease, Mac, NetError, NetStack};

/// The tick rate both hosts speak in. The kernel host mirrors the
/// scheduler's PIT setup; the `netd` host converts its monotonic
/// clock to the same unit, so deadline math in the stack below needs
/// no position knowledge.
pub const TICK_HZ: u64 = 100;

/// Seconds to ticks: every wait loop in the stack speaks tick
/// deadlines. The tick is [`TICK_HZ`] per second; round up so nothing
/// expires early.
pub fn ticks_from_ms(ms: u64) -> u64 {
    (ms * TICK_HZ).div_ceil(1000)
}
