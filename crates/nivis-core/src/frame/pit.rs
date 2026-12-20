//! The i8254 programmable interval timer, channel 0: the kernel tick.
//!
//! The PIT is the clock the phase-3 scheduler preempts on: channel 0
//! counts down from a divisor at 1.19 MHz and pulls IRQ0 every time it
//! wraps. `divisor_for` turns a requested tick rate into the divisor the
//! chip understands and rejects rates it cannot produce; the APIC timer,
//! calibrated against this one, takes over when SMP arrives in phase 9.

use super::port::outb;

/// Channel 0 data port: the divisor, low byte first.
const CHANNEL0: u16 = 0x40;
/// Command register.
const COMMAND: u16 = 0x43;

/// The input clock all three channels count down from, in Hz.
pub const BASE_HZ: u64 = 1_193_182;

/// Channel 0, access low-then-high byte, rate generator (mode 2).
///
/// Mode 2 counts in a loop and pulses the output line once per wrap,
/// which is exactly one IRQ0 per tick.
const START_CHANNEL0: u8 = 0x34;

/// The divisor channel 0 needs to tick at `hz`.
///
/// The chip divides 1.19 MHz by a 16-bit number, so the rate must sit
/// between one tick per second-ish and one tick per counter wrap. The
/// divisor is truncated toward zero: the real rate lands within one
/// part-per-ten-thousand of the request, plenty for a scheduler quantum.
pub fn divisor_for(hz: u64) -> Result<u16, super::FrameError> {
    if hz == 0 || hz > BASE_HZ {
        return Err(super::FrameError::InvalidArgument);
    }
    let divisor = BASE_HZ / hz;
    if !(2..=u16::MAX as u64).contains(&divisor) {
        return Err(super::FrameError::InvalidArgument);
    }
    Ok(divisor as u16)
}

/// Starts channel 0 ticking at `hz`: IRQ0 arrives `hz` times a second
/// once the PIC line is unmasked and the CPU lets interrupts through.
pub fn start_channel0(hz: u64) -> Result<(), super::FrameError> {
    let divisor = divisor_for(hz)?;
    outb(COMMAND, START_CHANNEL0);
    outb(CHANNEL0, (divisor & 0xff) as u8);
    outb(CHANNEL0, (divisor >> 8) as u8);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::FrameError;
    use super::*;

    #[test]
    fn divisor_fits_the_request_rate() {
        assert_eq!(divisor_for(100).unwrap(), 11931);
        assert_eq!(divisor_for(1000).unwrap(), 1193);
        // The chip's own clock passes through at a divisor of 2.
        assert_eq!(divisor_for(BASE_HZ / 2).unwrap(), 2);
    }

    #[test]
    fn rates_outside_the_chip_range_are_refused() {
        assert_eq!(divisor_for(0), Err(FrameError::InvalidArgument));
        assert_eq!(divisor_for(BASE_HZ + 1), Err(FrameError::InvalidArgument));
        // A divisor of 1 would mean a tick every counter step.
        assert_eq!(divisor_for(BASE_HZ), Err(FrameError::InvalidArgument));
    }
}
