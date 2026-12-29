#[allow(clippy::result_unit_err)]
pub trait NetHost {
    fn ticks(&self) -> u64;

    fn yield_now(&mut self);

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ()>;

    fn recv_frame(&mut self, buf: &mut [u8]) -> Option<usize>;

    fn log(&mut self, args: core::fmt::Arguments<'_>);
}
