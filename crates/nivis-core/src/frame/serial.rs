use core::fmt;

use super::port::{inb, outb};

mod reg {
    pub const DATA: u16 = 0;
    pub const IER: u16 = 1;
    pub const FCR: u16 = 2;
    pub const LCR: u16 = 3;
    pub const MCR: u16 = 4;
    pub const LSR: u16 = 5;
}

pub const COM1: u16 = 0x3f8;

#[derive(Debug, Clone, Copy)]
pub struct Serial {
    port: u16,
}

impl Serial {
    pub const fn new(port: u16) -> Self {
        Self { port }
    }

    pub const fn com1() -> Self {
        Self::new(COM1)
    }

    pub fn init(&self) {
        let p = self.port;
        outb(p + reg::IER, 0x00);
        outb(p + reg::LCR, 0x80);
        outb(p + reg::DATA, 0x01);
        outb(p + reg::IER, 0x00);
        outb(p + reg::LCR, 0x03);
        outb(p + reg::FCR, 0xc7);
        outb(p + reg::MCR, 0x0b);
    }

    fn wait_transmit_empty(&self) {
        while inb(self.port + reg::LSR) & 0x20 == 0 {
            core::hint::spin_loop();
        }
    }

    pub fn write_byte(&self, byte: u8) {
        self.wait_transmit_empty();
        outb(self.port + reg::DATA, byte);
    }

    pub fn write_str(&self, s: &str) {
        for byte in s.bytes() {
            self.write_byte(byte);
        }
    }

    pub fn write_bytes(&self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_byte(byte);
        }
    }

    pub fn try_read_byte(&self) -> Option<u8> {
        if inb(self.port + reg::LSR) & 0x01 != 0 {
            Some(inb(self.port + reg::DATA))
        } else {
            None
        }
    }

    pub fn loopback_test(&self) -> bool {
        let p = self.port;
        let lcr = inb(p + reg::LCR);
        let fcr = inb(p + reg::FCR);
        let mcr = inb(p + reg::MCR);

        outb(p + reg::FCR, 0x00);
        outb(p + reg::MCR, mcr | 0x10);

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
