pub mod api;
pub mod host;
pub mod stack;
pub mod wire;

pub use api::{perform, NetCall, NetReply};
pub use host::NetHost;
pub use stack::{Ipv4, Lease, Mac, NetError, NetStack};

pub const TICK_HZ: u64 = 100;

pub fn ticks_from_ms(ms: u64) -> u64 {
    (ms * TICK_HZ).div_ceil(1000)
}
