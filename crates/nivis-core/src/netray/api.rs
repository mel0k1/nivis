//! The net ray's call interface: one set of messages, two transports.
//!
//! Every operation the ray serves - the socket half of the ABI, the
//! kernel's own DHCP, ARP and ping checks - is a [`NetCall`] answered
//! by a [`NetReply`]. [`perform`] is the one dispatcher both
//! transports run:
//!
//! - the direct transport builds the call and passes it to
//!   `perform` against the kernel's `NetStack`;
//! - the message transport serializes the very same value (see
//!   [`crate::netray::wire`]), carries it over an IPC channel to the
//!   `netd` process, and `netd`'s loop deserializes it and calls this
//!   same `perform` against its own `NetStack`.
//!
//! The stack code cannot tell the transports apart - that is the
//! phase 7 thesis, and `perform` is the seam it lives in.

use alloc::vec;
use alloc::vec::Vec;

use crate::netray::host::NetHost;
use crate::netray::stack::{Ipv4, Lease, Mac, NetError, NetStack};
use crate::netray::ticks_from_ms;

/// One call to the net ray. Field shapes stay wire-friendly: `usize`
/// fields ride the wire as u64, deadlines ride as milliseconds -
/// the caller's clock stays its own.
#[derive(Debug, Clone)]
pub enum NetCall {
    /// Run the DHCP exchange, bounded by the timeout.
    Dhcp { timeout_ms: u64 },
    /// Resolve an address through ARP, bounded by the timeout.
    ArpResolve { ip: Ipv4, timeout_ms: u64 },
    /// ICMP echo to an address, bounded by the timeout.
    Ping { ip: Ipv4, timeout_ms: u64 },
    /// Reserve a TCP socket slot.
    TcpSocket,
    /// Free a reserved-but-never-connected TCP slot.
    TcpAbandon { slot: usize },
    /// Connect a reserved slot, bounded by the timeout.
    TcpConnect {
        slot: usize,
        ip: Ipv4,
        port: u16,
        timeout_ms: u64,
    },
    /// Send bytes on an established connection, bounded by the
    /// timeout.
    TcpSend {
        slot: usize,
        data: Vec<u8>,
        timeout_ms: u64,
    },
    /// Read whatever the connection delivered, up to `cap` bytes.
    TcpRecv { slot: usize, cap: usize },
    /// Close a connection: FIN out, buffers home.
    TcpClose { slot: usize },
    /// Reserve a UDP socket slot.
    UdpSocket,
    /// Bind a UDP slot to a port.
    UdpBind { slot: usize, port: u16 },
    /// Aim a UDP slot at a default remote.
    UdpConnect { slot: usize, ip: Ipv4, port: u16 },
    /// Send one datagram, optional destination override.
    UdpSendto {
        slot: usize,
        data: Vec<u8>,
        dest: Option<(Ipv4, u16)>,
    },
    /// Read one datagram, up to `cap` bytes, source reported.
    UdpRecvfrom { slot: usize, cap: usize },
    /// Free a UDP slot and its queue.
    UdpClose { slot: usize },
}

/// One answer from the net ray. Every call maps to exactly one
/// variant; `Err` carries the stack-level error the ABI layer maps
/// onto errno.
#[derive(Debug, Clone)]
pub enum NetReply {
    /// The lease the DHCP exchange settled.
    Lease(Lease),
    /// The MAC ARP resolved.
    Mac(Mac),
    /// The echo came back.
    Pong,
    /// The reserved slot id.
    Slot(usize),
    /// The bytes a send pushed out.
    Sent(usize),
    /// The bytes a read pulled in, and the datagram source when the
    /// caller asked for it.
    Recv { data: Vec<u8>, src: Option<Ipv4> },
    /// The operation completed with nothing to report.
    Done,
    /// The operation failed at the stack level.
    Err(NetError),
}

/// Longest read one call may carry across a transport; the ABI layer
/// never asks for more than its own transfer cap, the ceiling is
/// just a sanity clamp on hostile or confused callers.
const RECV_CAP: usize = 64 * 1024;

/// Runs one call against the stack - the ray's whole interface in
/// one function, whichever position hosts it.
pub fn perform<H: NetHost>(stack: &mut NetStack, host: &mut H, call: NetCall) -> NetReply {
    match call {
        NetCall::Dhcp { timeout_ms } => {
            let deadline = host.ticks() + ticks_from_ms(timeout_ms);
            match stack.dhcp_run(host, deadline) {
                Ok(lease) => NetReply::Lease(lease),
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::ArpResolve { ip, timeout_ms } => {
            let deadline = host.ticks() + ticks_from_ms(timeout_ms);
            match stack.arp_resolve(host, ip, deadline) {
                Ok(mac) => NetReply::Mac(mac),
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::Ping { ip, timeout_ms } => {
            let deadline = host.ticks() + ticks_from_ms(timeout_ms);
            match stack.ping(host, ip, deadline) {
                Ok(()) => NetReply::Pong,
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::TcpSocket => match stack.tcp_socket() {
            Ok(slot) => NetReply::Slot(slot),
            Err(err) => NetReply::Err(err),
        },
        NetCall::TcpAbandon { slot } => {
            stack.tcp_abandon(slot);
            NetReply::Done
        }
        NetCall::TcpConnect {
            slot,
            ip,
            port,
            timeout_ms,
        } => {
            let deadline = host.ticks() + ticks_from_ms(timeout_ms);
            match stack.tcp_connect(host, slot, ip, port, deadline) {
                Ok(connected) => NetReply::Slot(connected),
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::TcpSend {
            slot,
            data,
            timeout_ms,
        } => {
            let deadline = host.ticks() + ticks_from_ms(timeout_ms);
            match stack.tcp_send(host, slot, &data, deadline) {
                Ok(sent) => NetReply::Sent(sent),
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::TcpRecv { slot, cap } => {
            let mut buf = vec![0u8; cap.min(RECV_CAP)];
            match stack.tcp_recv(host, slot, &mut buf) {
                Ok(got) => NetReply::Recv {
                    data: buf[..got].to_vec(),
                    src: None,
                },
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::TcpClose { slot } => {
            stack.tcp_close(host, slot);
            NetReply::Done
        }
        NetCall::UdpSocket => match stack.udp_socket() {
            Ok(slot) => NetReply::Slot(slot),
            Err(err) => NetReply::Err(err),
        },
        NetCall::UdpBind { slot, port } => match stack.udp_bind(slot, port) {
            Ok(()) => NetReply::Done,
            Err(err) => NetReply::Err(err),
        },
        NetCall::UdpConnect { slot, ip, port } => match stack.udp_connect(slot, ip, port) {
            Ok(()) => NetReply::Done,
            Err(err) => NetReply::Err(err),
        },
        NetCall::UdpSendto { slot, data, dest } => {
            match stack.udp_sendto(host, slot, &data, dest) {
                Ok(sent) => NetReply::Sent(sent),
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::UdpRecvfrom { slot, cap } => {
            let mut buf = vec![0u8; cap.min(RECV_CAP)];
            match stack.udp_recvfrom(host, slot, &mut buf) {
                Ok((got, src)) => NetReply::Recv {
                    data: buf[..got].to_vec(),
                    src,
                },
                Err(err) => NetReply::Err(err),
            }
        }
        NetCall::UdpClose { slot } => {
            stack.udp_close(slot);
            NetReply::Done
        }
    }
}
