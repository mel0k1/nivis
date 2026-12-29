use alloc::vec::Vec;

use core::fmt::Write;

use nivis_core::frame::Serial;
use nivis_core::frame::sync::SpinLock;

static CONSOLE_LOG: SpinLock<Vec<u8>> = SpinLock::new(Vec::new());

const CONSOLE_LOG_CAP: usize = 64 * 1024;

pub fn print(args: core::fmt::Arguments<'_>) {
    let mut console = Serial::com1();
    let _ = write!(console, "\x1b[2m[nivis]\x1b[0m ");
    let _ = writeln!(console, "{}", args);
}

pub fn console_init() {
    CONSOLE_LOG.lock().reserve(CONSOLE_LOG_CAP);
}

pub fn console_record(bytes: &[u8]) {
    let mut log = CONSOLE_LOG.lock();
    if log.len() + bytes.len() > CONSOLE_LOG_CAP {
        let drop = log.len() + bytes.len() - CONSOLE_LOG_CAP;
        let keep_from = drop.min(log.len());
        log.drain(..keep_from);
    }
    log.extend_from_slice(bytes);
}

pub fn console_contains(needle: &str) -> bool {
    let log = CONSOLE_LOG.lock();
    memmem(log.as_slice(), needle.as_bytes())
}

fn memmem(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
