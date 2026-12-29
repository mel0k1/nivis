use alloc::vec;
use alloc::vec::Vec;

use crate::netray::host::NetHost;
use crate::netray::stack::{Ipv4, Lease, Mac, NetError, NetStack};
use crate::netray::ticks_from_ms;

#[derive(Debug, Clone)]
pub enum NetCall {
    Dhcp { timeout_ms: u64 },
    ArpResolve { ip: Ipv4, timeout_ms: u64 },
    Ping { ip: Ipv4, timeout_ms: u64 },
    TcpSocket,
    TcpAbandon { slot: usize },
    TcpConnect {
        slot: usize,
        ip: Ipv4,
        port: u16,
        timeout_ms: u64,
    },
    TcpSend {
        slot: usize,
        data: Vec<u8>,
        timeout_ms: u64,
    },
    TcpRecv { slot: usize, cap: usize },
    TcpClose { slot: usize },
    UdpSocket,
    UdpBind { slot: usize, port: u16 },
    UdpConnect { slot: usize, ip: Ipv4, port: u16 },
    UdpSendto {
        slot: usize,
        data: Vec<u8>,
        dest: Option<(Ipv4, u16)>,
    },
    UdpRecvfrom { slot: usize, cap: usize },
    UdpClose { slot: usize },
}

#[derive(Debug, Clone)]
pub enum NetReply {
    Lease(Lease),
    Mac(Mac),
    Pong,
    Slot(usize),
    Sent(usize),
    Recv { data: Vec<u8>, src: Option<Ipv4> },
    Done,
    Err(NetError),
}

const RECV_CAP: usize = 64 * 1024;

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
