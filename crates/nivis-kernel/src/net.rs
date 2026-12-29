use nivis_core::flake::Placement;
use nivis_core::netray;
use nivis_core::netray::{NetCall, NetReply};

pub use nivis_core::netray::{Ipv4, Lease, Mac, NetError};

pub fn placement() -> Placement {
    if cfg!(net_offframe) {
        Placement::OffFrame
    } else {
        Placement::InFrame
    }
}

#[cfg(not(net_offframe))]
mod direct {
    use core::fmt::Arguments;

    use super::Mac;
    use nivis_core::frame::sync::SpinLock;
    use nivis_core::netray;
    use nivis_core::netray::{NetCall, NetError, NetHost, NetReply, NetStack};

    static STACK: SpinLock<Option<NetStack>> = SpinLock::new(None);

    pub struct KernelHost;

    impl NetHost for KernelHost {
        fn ticks(&self) -> u64 {
            crate::sched::ticks()
        }

        fn yield_now(&mut self) {
            crate::sched::yield_now();
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), ()> {
            nivis_core::frame::virtio_net_send(frame).map_err(|_| ())
        }

        fn recv_frame(&mut self, buf: &mut [u8]) -> Option<usize> {
            nivis_core::frame::virtio_net_recv(buf)
        }

        fn log(&mut self, args: Arguments<'_>) {
            crate::klog::print(args);
        }
    }

    pub fn init(mac: Option<[u8; 6]>) {
        *STACK.lock() = Some(NetStack::new(mac.map(Mac)));
    }

    pub fn transport_call(call: NetCall) -> NetReply {
        let mut guard = STACK.lock();
        let Some(stack) = guard.as_mut() else {
            return NetReply::Err(NetError::NoCard);
        };
        netray::perform(stack, &mut KernelHost, call)
    }
}

#[cfg(net_offframe)]
mod direct {
    pub fn init(_mac: Option<[u8; 6]>) {}
}

pub use direct::init;

#[cfg(net_offframe)]
use crate::ipc::net_call as transport_call;
#[cfg(not(net_offframe))]
use direct::transport_call;

fn deadline_ms(deadline: u64) -> u64 {
    let tick_hz = netray::TICK_HZ;
    let left = deadline.saturating_sub(crate::sched::ticks());
    (left * 1000).div_ceil(tick_hz)
}


pub fn dhcp_run(deadline: u64) -> Result<Lease, NetError> {
    match transport_call(NetCall::Dhcp {
        timeout_ms: deadline_ms(deadline),
    }) {
        NetReply::Lease(lease) => Ok(lease),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn arp_resolve(ip: Ipv4, deadline: u64) -> Result<Mac, NetError> {
    match transport_call(NetCall::ArpResolve {
        ip,
        timeout_ms: deadline_ms(deadline),
    }) {
        NetReply::Mac(mac) => Ok(mac),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn ping(dst: Ipv4, deadline: u64) -> Result<(), NetError> {
    match transport_call(NetCall::Ping {
        ip: dst,
        timeout_ms: deadline_ms(deadline),
    }) {
        NetReply::Pong => Ok(()),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}


pub fn tcp_socket() -> Result<usize, NetError> {
    match transport_call(NetCall::TcpSocket) {
        NetReply::Slot(slot) => Ok(slot),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn tcp_abandon(slot: usize) {
    transport_call(NetCall::TcpAbandon { slot });
}

pub fn tcp_connect(
    slot: usize,
    dst: Ipv4,
    dst_port: u16,
    deadline: u64,
) -> Result<usize, NetError> {
    match transport_call(NetCall::TcpConnect {
        slot,
        ip: dst,
        port: dst_port,
        timeout_ms: deadline_ms(deadline),
    }) {
        NetReply::Slot(connected) => Ok(connected),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn tcp_send(slot: usize, data: &[u8], deadline: u64) -> Result<usize, NetError> {
    match transport_call(NetCall::TcpSend {
        slot,
        data: data.to_vec(),
        timeout_ms: deadline_ms(deadline),
    }) {
        NetReply::Sent(sent) => Ok(sent),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn tcp_recv(slot: usize, buf: &mut [u8]) -> Result<usize, NetError> {
    match transport_call(NetCall::TcpRecv {
        slot,
        cap: buf.len(),
    }) {
        NetReply::Recv { data, .. } => {
            buf[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn tcp_close(slot: usize) {
    transport_call(NetCall::TcpClose { slot });
}

pub fn udp_socket() -> Result<usize, NetError> {
    match transport_call(NetCall::UdpSocket) {
        NetReply::Slot(slot) => Ok(slot),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn udp_bind(slot: usize, port: u16) -> Result<(), NetError> {
    match transport_call(NetCall::UdpBind { slot, port }) {
        NetReply::Done => Ok(()),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn udp_connect(slot: usize, remote: Ipv4, port: u16) -> Result<(), NetError> {
    match transport_call(NetCall::UdpConnect {
        slot,
        ip: remote,
        port,
    }) {
        NetReply::Done => Ok(()),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn udp_sendto(slot: usize, data: &[u8], dest: Option<(Ipv4, u16)>) -> Result<usize, NetError> {
    match transport_call(NetCall::UdpSendto {
        slot,
        data: data.to_vec(),
        dest,
    }) {
        NetReply::Sent(sent) => Ok(sent),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn udp_recvfrom(slot: usize, buf: &mut [u8]) -> Result<(usize, Option<Ipv4>), NetError> {
    match transport_call(NetCall::UdpRecvfrom {
        slot,
        cap: buf.len(),
    }) {
        NetReply::Recv { data, src } => {
            buf[..data.len()].copy_from_slice(&data);
            Ok((data.len(), src))
        }
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

pub fn udp_close(slot: usize) {
    transport_call(NetCall::UdpClose { slot });
}
