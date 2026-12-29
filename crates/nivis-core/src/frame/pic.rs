use super::port::{inb, outb};

const MASTER_CMD: u16 = 0x20;
const MASTER_DATA: u16 = 0x21;
const SLAVE_CMD: u16 = 0xa0;
const SLAVE_DATA: u16 = 0xa1;

const SPIN_PORT: u16 = 0x80;

const EOI: u8 = 0x20;

pub const IRQ_TIMER: u8 = 0;

const VECTOR_BASE: u8 = 32;

fn io_wait() {
    outb(SPIN_PORT, 0);
}

fn mask_all() {
    outb(MASTER_DATA, 0xff);
    outb(SLAVE_DATA, 0xff);
}

pub fn remap() {
    mask_all();

    outb(MASTER_CMD, 0x11);
    io_wait();
    outb(SLAVE_CMD, 0x11);
    io_wait();
    outb(MASTER_DATA, VECTOR_BASE);
    io_wait();
    outb(SLAVE_DATA, VECTOR_BASE + 8);
    io_wait();
    outb(MASTER_DATA, 0x04);
    io_wait();
    outb(SLAVE_DATA, 0x02);
    io_wait();
    outb(MASTER_DATA, 0x01);
    io_wait();
    outb(SLAVE_DATA, 0x01);
    io_wait();

    mask_all();
}

pub fn mask(irq: u8) {
    let (data, bit) = ports_of(irq);
    outb(data, inb(data) | bit);
}

pub fn unmask(irq: u8) {
    let (data, bit) = ports_of(irq);
    outb(data, inb(data) & !bit);
}

pub fn end_of_interrupt(irq: u8) {
    if irq >= 8 {
        outb(SLAVE_CMD, EOI);
    }
    outb(MASTER_CMD, EOI);
}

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
