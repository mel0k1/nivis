use super::port::outb;

const CHANNEL0: u16 = 0x40;
const COMMAND: u16 = 0x43;

pub const BASE_HZ: u64 = 1_193_182;

const START_CHANNEL0: u8 = 0x34;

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
        assert_eq!(divisor_for(BASE_HZ / 2).unwrap(), 2);
    }

    #[test]
    fn rates_outside_the_chip_range_are_refused() {
        assert_eq!(divisor_for(0), Err(FrameError::InvalidArgument));
        assert_eq!(divisor_for(BASE_HZ + 1), Err(FrameError::InvalidArgument));
        assert_eq!(divisor_for(BASE_HZ), Err(FrameError::InvalidArgument));
    }
}
