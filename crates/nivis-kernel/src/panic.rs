//! Kernel panic: journal over serial, then stop the machine.

use core::fmt::Write;
use core::panic::PanicInfo;

use nivis_core::frame::{Serial, halt};

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut console = Serial::com1();
    // The panic may fire before boot reached the console setup.
    console.init();
    let _ = write!(console, "\n\x1b[1;41m PANIC \x1b[0m ");
    if let Some(location) = info.location() {
        let _ = write!(
            console,
            "{}:{}:{} ",
            location.file(),
            location.line(),
            location.column()
        );
    }
    let _ = write!(console, ": {}", info.message());
    let _ = writeln!(console);
    halt()
}
