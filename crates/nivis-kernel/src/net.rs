//! The net ray's shell in the kernel: one interface, transports behind it.
//!
//! Roadmap phase 7. The stack itself moved to `nivis-core::netray` -
//! one [`NetStack`], no statics, wire and time behind the [`NetHost`]
//! trait. This shell is what stays position-specific, and it carries
//! the phase's thesis in its structure:
//!
//! - the call surface is one set of [`NetCall`] values handed to one
//!   dispatcher, [`perform`];
//! - the transport is the `NIVIS_NET` build flag: `off` ships the ray
//!   as the netd process and every call crosses the frame boundary as
//!   a message on the IPC channels; `in` crystallizes the stack right
//!   here, with a host over `sched` and the virtio pair;
//! - the facade below keeps the phase 6 signatures, so the ABI layer
//!   and the ktest route through it unchanged - they cannot tell what
//!   position is serving them.

use nivis_core::flake::Placement;
use nivis_core::netray;
use nivis_core::netray::{NetCall, NetReply};

pub use nivis_core::netray::{Ipv4, Lease, Mac, NetError};

/// The net ray's position, as this build spells it - the flag's
/// mechanical form, the number the ktest checks against the policy.
pub fn placement() -> Placement {
    if cfg!(net_offframe) {
        Placement::OffFrame
    } else {
        Placement::InFrame
    }
}

/// The direct transport, in-frame only: the stack in the kernel
/// address space, the host a handful of direct calls.
#[cfg(not(net_offframe))]
mod direct {
    use core::fmt::Arguments;

    use super::Mac;
    use nivis_core::frame::sync::SpinLock;
    use nivis_core::netray;
    use nivis_core::netray::{NetCall, NetError, NetHost, NetReply, NetStack};

    /// The stack the in-frame position serves. `Some` from `init` on;
    /// claimed before the boot baseline, permanent after.
    static STACK: SpinLock<Option<NetStack>> = SpinLock::new(None);

    /// The kernel's host: what the stack asks of the in-frame position.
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

    /// Records the probed card's MAC and cuts the stack - the socket
    /// slab regions inside it are permanent kernel state, claimed
    /// before any baseline.
    pub fn init(mac: Option<[u8; 6]>) {
        *STACK.lock() = Some(NetStack::new(mac.map(Mac)));
    }

    /// Runs one call through the direct transport.
    pub fn transport_call(call: NetCall) -> NetReply {
        let mut guard = STACK.lock();
        let Some(stack) = guard.as_mut() else {
            return NetReply::Err(NetError::NoCard);
        };
        netray::perform(stack, &mut KernelHost, call)
    }
}

/// Off-frame, the kernel hosts no stack - netd does, on its own heap.
/// The init call stays for the boot sequence's symmetry.
#[cfg(net_offframe)]
mod direct {
    pub fn init(_mac: Option<[u8; 6]>) {}
}

pub use direct::init;

#[cfg(net_offframe)]
use crate::ipc::net_call as transport_call;
#[cfg(not(net_offframe))]
use direct::transport_call;

/// The tick deadline the callers speak in, as the milliseconds the
/// call interface carries. Round up: a deadline at the next tick is
/// still a real wait.
fn deadline_ms(deadline: u64) -> u64 {
    let tick_hz = netray::TICK_HZ;
    let left = deadline.saturating_sub(crate::sched::ticks());
    (left * 1000).div_ceil(tick_hz)
}

// ---- the checks' half: DHCP, ARP, ping ----

/// The DHCP exchange against the wire: discover, offer, request,
/// ack. `deadline` is a tick deadline, the ktest's unit.
pub fn dhcp_run(deadline: u64) -> Result<Lease, NetError> {
    match transport_call(NetCall::Dhcp {
        timeout_ms: deadline_ms(deadline),
    }) {
        NetReply::Lease(lease) => Ok(lease),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

/// Resolves an address through ARP, bounded by the tick deadline.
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

/// ICMP echo to an address, bounded by the tick deadline.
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

// ---- the ABI's half: sockets ----

/// Reserves a TCP socket slot: no connection yet, just the slot and
/// its port.
pub fn tcp_socket() -> Result<usize, NetError> {
    match transport_call(NetCall::TcpSocket) {
        NetReply::Slot(slot) => Ok(slot),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

/// Frees a reserved-but-never-connected slot, buffers and all.
pub fn tcp_abandon(slot: usize) {
    transport_call(NetCall::TcpAbandon { slot });
}

/// Opens a connection from a reserved slot: SYN, wait for SYN-ACK,
/// ACK back, bounded by the tick deadline.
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

/// Sends bytes on an established connection, bounded by the tick
/// deadline.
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

/// Reads bytes a connection delivered, blocking until some arrive or
/// the peer closed. Zero means the peer's FIN already drained.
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

/// Closes a connection: FIN out, wait for the peer's own FIN and the
/// ack of ours, then free the slot and every buffer it held.
pub fn tcp_close(slot: usize) {
    transport_call(NetCall::TcpClose { slot });
}

/// Opens a UDP socket slot. The port binds lazily at first send.
pub fn udp_socket() -> Result<usize, NetError> {
    match transport_call(NetCall::UdpSocket) {
        NetReply::Slot(slot) => Ok(slot),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

/// Binds a UDP socket to a port.
pub fn udp_bind(slot: usize, port: u16) -> Result<(), NetError> {
    match transport_call(NetCall::UdpBind { slot, port }) {
        NetReply::Done => Ok(()),
        NetReply::Err(err) => Err(err),
        _ => Err(NetError::InvalidArgument),
    }
}

/// Aims a UDP socket at a default remote.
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

/// Sends one datagram: `dest` overrides the socket's default remote.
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

/// Receives one datagram: source address (if the caller wants it)
/// and the bytes, blocking until one arrives.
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

/// Frees a UDP socket slot and its queue.
pub fn udp_close(slot: usize) {
    transport_call(NetCall::UdpClose { slot });
}
