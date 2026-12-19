//! Boot journal over the serial console: dim `[nivis]` prefix, one line
//! per call.

use core::fmt::Write;

use nivis_core::frame::Serial;

/// Writes one journal line.
///
/// Phase 1 has no locking: boot is single-core with interrupts off, so a
/// plain writer is fine until the scheduler arrives in phase 3.
pub fn print(args: core::fmt::Arguments<'_>) {
    let mut console = Serial::com1();
    let _ = write!(console, "\x1b[2m[nivis]\x1b[0m ");
    let _ = writeln!(console, "{}", args);
}
