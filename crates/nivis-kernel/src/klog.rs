//! Boot journal over the serial console: dim `[nivis]` prefix, one line
//! per call. Doubles as the console's black box: user output that goes
//! through the kernel's console file descriptors is recorded here, so
//! the ktest runner can assert on what a ring-3 program actually printed.

use alloc::vec::Vec;

use core::fmt::Write;

use nivis_core::frame::Serial;
use nivis_core::frame::sync::SpinLock;

/// The console transcript: everything user programs wrote to the console
/// file descriptors, oldest first. The ktest checks match their markers
/// against it instead of parsing the serial stream out of band.
static CONSOLE_LOG: SpinLock<Vec<u8>> = SpinLock::new(Vec::new());

/// Transcript ceiling: output beyond the last 64 KiB scrolls away, the
/// same way a terminal does.
const CONSOLE_LOG_CAP: usize = 64 * 1024;

/// Writes one journal line.
///
/// Phase 1 has no locking: boot is single-core with interrupts off, so a
/// plain writer is fine until the scheduler arrives in phase 3.
pub fn print(args: core::fmt::Arguments<'_>) {
    let mut console = Serial::com1();
    let _ = write!(console, "\x1b[2m[nivis]\x1b[0m ");
    let _ = writeln!(console, "{}", args);
}

/// Pre-sizes the transcript to its ceiling.
///
/// Called before the ktest heap baseline: the buffer allocates once at
/// boot and never reallocates, so the no-leak check sees the same heap
/// before and after every user program runs.
pub fn console_init() {
    CONSOLE_LOG.lock().reserve(CONSOLE_LOG_CAP);
}

/// Appends user console output to the transcript.
pub fn console_record(bytes: &[u8]) {
    let mut log = CONSOLE_LOG.lock();
    if log.len() + bytes.len() > CONSOLE_LOG_CAP {
        let drop = log.len() + bytes.len() - CONSOLE_LOG_CAP;
        let keep_from = drop.min(log.len());
        log.drain(..keep_from);
    }
    log.extend_from_slice(bytes);
}

/// True when the transcript contains `needle`..
pub fn console_contains(needle: &str) -> bool {
    let log = CONSOLE_LOG.lock();
    memmem(log.as_slice(), needle.as_bytes())
}

/// Naive substring search: the transcript is small and the needles are
/// short, so a straightforward scan is plenty.
fn memmem(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
