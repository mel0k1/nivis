//! 16550 UART driver for the boot console.
//!
//! Phase 1 boots single-core with interrupts disabled, so the driver keeps
//! no mutable state and takes no locks: every call only touches hardware
//! registers. Locking arrives with the scheduler in roadmap phase 3.

use core::fmt;

use super::port::{inb, outb};

/// Register offsets of a 16550 relative to the port base.
mod reg {
    pub const DATA: u16 = 0; // RBR / THR (DLL while DLAB is set)
    pub const IER: u16 = 1; // interrupt enable (DLH while DLAB is set)
    pub const FCR: u16 = 2;
    pub const LCR: u16 = 3;
    pub const MCR: u16 = 4;
    pub const LSR: u16 = 5;
}

/// First serial port (COM1), the one QEMU wires to stdio under `-nographic`.
pub const COM1: u16 = 0x3f8;

/// A 16550 UART behind some I/O port.
#[derive(Debug, Clone, Copy)]
pub struct Serial {
    port: u16,
}

impl Serial {
    /// Driver for a UART at `port`.
    pub const fn new(port: u16) -> Self {
        Self { port }
    }

    /// Console serial port.
    pub const fn com1() -> Self {
        Self::new(COM1)
    }

    /// 115200 8N1 with a cleared FIFO. Safe to run again at any point.
    pub fn init(&self) {
        let p = self.port;
        outb(p + reg::IER, 0x00); // no UART interrupts yet
        outb(p + reg::LCR, 0x80); // DLAB on: divisor bytes follow
        outb(p + reg::DATA, 0x01); // divisor low: 1 means 115200 baud
        outb(p + reg::IER, 0x00); // divisor high
        outb(p + reg::LCR, 0x03); // 8 data bits, no parity, 1 stop bit
        outb(p + reg::FCR, 0xc7); // FIFO on, clear both, 14-byte threshold
        outb(p + reg::MCR, 0x0b); // DTR, RTS, OUT2
    }

    fn wait_transmit_empty(&self) {
        while inb(self.port + reg::LSR) & 0x20 == 0 {
            core::hint::spin_loop();
        }
    }

    /// Blocks until the byte is on the wire.
    pub fn write_byte(&self, byte: u8) {
        self.wait_transmit_empty();
        outb(self.port + reg::DATA, byte);
    }

    /// Blocking write of a whole string.
    pub fn write_str(&self, s: &str) {
        for byte in s.bytes() {
            self.write_byte(byte);
        }
    }

    /// Blocking write of raw bytes.
    ///
    /// User programs send byte strings, not `&str`: what they wrote is
    /// what lands on the wire, checked bytes or not.
    pub fn write_bytes(&self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_byte(byte);
        }
    }

    /// Takes one received byte off the wire, if the FIFO holds any.
    ///
    /// Non-blocking by design: the console reader polls this between
    /// scheduler sleeps instead of spinning the CPU away from other
    /// threads.
    pub fn try_read_byte(&self) -> Option<u8> {
        if inb(self.port + reg::LSR) & 0x01 != 0 {
            Some(inb(self.port + reg::DATA))
        } else {
            None
        }
    }

    /// Hardware self-test: the MCR loop bit routes TX back into RX.
    ///
    /// Writes one known byte, waits for it in the receive buffer and checks
    /// the value. The FIFO stays off so the byte cannot hide in it, and the
    /// registers the test touched are restored afterwards.
    pub fn loopback_test(&self) -> bool {
        let p = self.port;
        let lcr = inb(p + reg::LCR);
        let fcr = inb(p + reg::FCR);
        let mcr = inb(p + reg::MCR);

        outb(p + reg::FCR, 0x00); // FIFO off: byte-by-byte exchange
        outb(p + reg::MCR, mcr | 0x10); // loopback on

        outb(p + reg::DATA, 0x5a);
        let mut received: Option<u8> = None;
        for _ in 0..100_000 {
            if inb(p + reg::LSR) & 0x01 != 0 {
                received = Some(inb(p + reg::DATA));
                break;
            }
        }

        outb(p + reg::MCR, mcr);
        outb(p + reg::FCR, fcr);
        outb(p + reg::LCR, lcr);

        received == Some(0x5a)
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Serial::write_str(self, s);
        Ok(())
    }
}
