//! The host boundary: what a net stack asks of whatever runs it.
//!
//! The stack owns the protocols; the host owns the machine. In the
//! in-frame position the host is a handful of direct calls into the
//! frame's scheduler and virtio driver. In the off-frame position the
//! same methods turn into syscalls that carry frames and clock reads
//! across the frame boundary as messages. Nothing else about the
//! stack changes - this trait is the whole seam.

/// Everything the net stack needs from its position.
#[allow(clippy::result_unit_err)] // the only failure mode is "no card"
pub trait NetHost {
    /// The current tick, in [`crate::netray::TICK_HZ`] per second.
    /// Every deadline the stack computes is in this unit.
    fn ticks(&self) -> u64;

    /// Gives the CPU up so the tick can rotate whoever else is
    /// waiting. In-frame this is the scheduler's yield; off-frame it
    /// is a no-op, because the waits below already park the caller.
    fn yield_now(&mut self);

    /// Hands one Ethernet frame to the wire. `Err` means the card is
    /// gone or refused the frame - the stack maps it to `NoCard`.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ()>;

    /// Pops one inbound frame into `buf`, `None` when the wire was
    /// quiet. Never blocks forever: the stack polls between yields,
    /// and a quiet wire must return promptly.
    fn recv_frame(&mut self, buf: &mut [u8]) -> Option<usize>;

    /// The journal. In-frame this is the kernel log; off-frame it is
    /// the process's stdout, which lands on the same serial line.
    fn log(&mut self, args: core::fmt::Arguments<'_>);
}
