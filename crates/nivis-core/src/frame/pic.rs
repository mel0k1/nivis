//! The 8259 programmable interrupt controller pair.
//!
//! The PC machine still delivers its classic interrupt lines through two
//! cascaded 8259s. Left unremapped they collide with the CPU exceptions:
//! IRQ0 would fire vector 8, the double fault. `remap` moves the lines to
//! a free range - vector 32 and up - so every IRQ arrives through the
//! frame's stubs with a [`TrapFrame`], exactly like an exception.
//!
//! Phase 3 wires one line: IRQ0, the PIT tick the scheduler preempts on.
//! The rest stay masked until a driver claims them; the APIC replaces
//! this pair when SMP arrives in phase 9.

use super::port::{inb, outb};

/// Master command port: init words, EOI, masks.
const MASTER_CMD: u16 = 0x20;
/// Master data port: interrupt masks and init words 2..4.
const MASTER_DATA: u16 = 0x21;
/// Slave command port.
const SLAVE_CMD: u16 = 0xa0;
/// Slave data port.
const SLAVE_DATA: u16 = 0xa1;

/// A write here takes roughly one PIC clock cycle to settle. Real chips
/// want the pause between init words; QEMU tolerates the shortcut, the
/// pause costs nothing.
const SPIN_PORT: u16 = 0x80;

/// End-of-interrupt command (OCW2, non-specific EOI).
const EOI: u8 = 0x20;

/// Line 0 on the master: the PIT tick the scheduler preempts on.
pub const IRQ_TIMER: u8 = 0;

/// First vector of the remapped range: must match `idt::IRQ_VECTOR_BASE`.
const VECTOR_BASE: u8 = 32;

fn io_wait() {
    outb(SPIN_PORT, 0);
}

/// Masks every line on both controllers: `remap` and drivers after it
/// unmask exactly what they own.
fn mask_all() {
    outb(MASTER_DATA, 0xff);
    outb(SLAVE_DATA, 0xff);
}

/// Reprograms both controllers so IRQ `n` arrives at `VECTOR_BASE + n`.
///
/// Four init words per chip: start cascade mode, base vector, cascade
/// wiring, 8086 mode. All lines stay masked afterwards - the caller
/// unmasks them one by one as handlers appear.
pub fn remap() {
    mask_all();

    // ICW1: start init, cascade mode, ICW4 follows.
    outb(MASTER_CMD, 0x11);
    io_wait();
    outb(SLAVE_CMD, 0x11);
    io_wait();
    // ICW2: base vectors, eight apart per chip.
    outb(MASTER_DATA, VECTOR_BASE);
    io_wait();
    outb(SLAVE_DATA, VECTOR_BASE + 8);
    io_wait();
    // ICW3: the slave hangs off master line 2; the slave is identity 2.
    outb(MASTER_DATA, 0x04);
    io_wait();
    outb(SLAVE_DATA, 0x02);
    io_wait();
    // ICW4: 8086 mode, no automatic EOI.
    outb(MASTER_DATA, 0x01);
    io_wait();
    outb(SLAVE_DATA, 0x01);
    io_wait();

    mask_all();
}

/// Masks one IRQ line: no more interrupts from that device.
pub fn mask(irq: u8) {
    let (data, bit) = ports_of(irq);
    outb(data, inb(data) | bit);
}

/// Unmasks one IRQ line: interrupts from that device start arriving.
///
/// Nothing is delivered until the CPU itself has interrupts enabled and
/// the vector has a handler.
pub fn unmask(irq: u8) {
    let (data, bit) = ports_of(irq);
    outb(data, inb(data) & !bit);
}

/// Tells the controller the handler for `irq` finished: without an EOI
/// the chip would never raise the same line again.
///
/// Lines from the slave (8..15) acknowledge on both chips, since the
/// slave itself hangs off master line 2.
pub fn end_of_interrupt(irq: u8) {
    if irq >= 8 {
        outb(SLAVE_CMD, EOI);
    }
    outb(MASTER_CMD, EOI);
}

/// Maps an IRQ number onto its data port and mask bit.
fn ports_of(irq: u8) -> (u16, u8) {
    match irq {
        0..=7 => (MASTER_DATA, 1 << irq),
        8..=15 => (SLAVE_DATA, 1 << (irq - 8)),
        _ => panic!("pic: irq {irq} does not exist on the 8259 pair"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irq_ports_split_at_the_cascade_line() {
        assert_eq!(ports_of(0), (MASTER_DATA, 0x01));
        assert_eq!(ports_of(2), (MASTER_DATA, 0x04));
        assert_eq!(ports_of(7), (MASTER_DATA, 0x80));
        assert_eq!(ports_of(8), (SLAVE_DATA, 0x01));
        assert_eq!(ports_of(15), (SLAVE_DATA, 0x80));
    }

    #[test]
    #[should_panic(expected = "does not exist")]
    fn irq_beyond_the_pair_is_rejected() {
        ports_of(16);
    }
}
