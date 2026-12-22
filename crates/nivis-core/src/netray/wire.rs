//! The wire codec: `NetCall` and `NetReply` as message bytes.
//!
//! The message transport carries the ray's calls across the frame
//! boundary as byte strings. The encoding is nivis's own, compact and
//! total: every value is length-checked on the way in, a truncated
//! or malformed message decodes to `None` - a hostile peer cannot
//! make the decoder read past the buffer, panic or hang. Layout:
//!
//! - unsigned integers, little-endian, fixed width (`u8`/`u16`/
//!   `u32`/`u64`);
//! - a byte string: u32 length, then the bytes;
//! - `Option<T>`: a 0/1 flag, then the value when present;
//! - an enum: a one-byte tag, then the payload's fields in
//!   declaration order.
//!
//! The frame trusts nobody on the far side of a channel, so decode
//! never allocates unbounded: byte strings longer than the message
//! that carries them are refused before any `Vec` grows.

use alloc::vec::Vec;

use crate::netray::api::{NetCall, NetReply};
use crate::netray::stack::{Ipv4, Lease, Mac, NetError};

/// A byte string longer than this never decodes - the ceiling is the
/// largest legal message: one full-size read (64 KiB) plus headers.
const MAX_BLOB: usize = 64 * 1024 + 256;

// ---- low-level cursor ----

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn u8(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let slice = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(slice)
    }

    fn u16(&mut self) -> Option<u16> {
        let raw = self.bytes(2)?;
        Some(u16::from_le_bytes([raw[0], raw[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let raw = self.bytes(4)?;
        Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let raw = self.bytes(8)?;
        Some(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn blob(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > MAX_BLOB || len > self.data.len() - self.at {
            return None;
        }
        Some(self.bytes(len)?.to_vec())
    }

    fn ip(&mut self) -> Option<Ipv4> {
        let raw = self.bytes(4)?;
        Some(Ipv4([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn option_ip(&mut self) -> Option<Option<Ipv4>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.ip()?)),
            _ => None,
        }
    }
}

// ---- writers ----

fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_usize(out: &mut Vec<u8>, v: usize) {
    put_u64(out, v as u64);
}

fn put_blob(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}

fn put_ip(out: &mut Vec<u8>, ip: Ipv4) {
    out.extend_from_slice(&ip.0);
}

fn put_option_ip(out: &mut Vec<u8>, ip: Option<Ipv4>) {
    match ip {
        None => put_u8(out, 0),
        Some(inner) => {
            put_u8(out, 1);
            put_ip(out, inner);
        }
    }
}

// ---- call tags ----

mod call_tag {
    pub const DHCP: u8 = 1;
    pub const ARP_RESOLVE: u8 = 2;
    pub const PING: u8 = 3;
    pub const TCP_SOCKET: u8 = 4;
    pub const TCP_ABANDON: u8 = 5;
    pub const TCP_CONNECT: u8 = 6;
    pub const TCP_SEND: u8 = 7;
    pub const TCP_RECV: u8 = 8;
    pub const TCP_CLOSE: u8 = 9;
    pub const UDP_SOCKET: u8 = 10;
    pub const UDP_BIND: u8 = 11;
    pub const UDP_CONNECT: u8 = 12;
    pub const UDP_SENDTO: u8 = 13;
    pub const UDP_RECVFROM: u8 = 14;
    pub const UDP_CLOSE: u8 = 15;
}

mod reply_tag {
    pub const LEASE: u8 = 1;
    pub const MAC: u8 = 2;
    pub const PONG: u8 = 3;
    pub const SLOT: u8 = 4;
    pub const SENT: u8 = 5;
    pub const RECV: u8 = 6;
    pub const DONE: u8 = 7;
    pub const ERR: u8 = 8;
}

mod error_tag {
    pub const NO_CARD: u8 = 1;
    pub const NO_LEASE: u8 = 2;
    pub const OUT_OF_SOCKETS: u8 = 3;
    pub const TIMED_OUT: u8 = 4;
    pub const REFUSED: u8 = 5;
    pub const INVALID_ARGUMENT: u8 = 6;
}

fn put_lease(out: &mut Vec<u8>, lease: &Lease) {
    put_ip(out, lease.ip);
    put_ip(out, lease.subnet);
    put_ip(out, lease.gateway);
    put_ip(out, lease.dns);
}

fn decode_lease(r: &mut Reader<'_>) -> Option<Lease> {
    Some(Lease {
        ip: r.ip()?,
        subnet: r.ip()?,
        gateway: r.ip()?,
        dns: r.ip()?,
    })
}

fn put_error(out: &mut Vec<u8>, err: NetError) {
    let tag = match err {
        NetError::NoCard => error_tag::NO_CARD,
        NetError::NoLease => error_tag::NO_LEASE,
        NetError::OutOfSockets => error_tag::OUT_OF_SOCKETS,
        NetError::TimedOut => error_tag::TIMED_OUT,
        NetError::Refused => error_tag::REFUSED,
        NetError::InvalidArgument => error_tag::INVALID_ARGUMENT,
    };
    put_u8(out, tag);
}

fn decode_error(r: &mut Reader<'_>) -> Option<NetError> {
    Some(match r.u8()? {
        error_tag::NO_CARD => NetError::NoCard,
        error_tag::NO_LEASE => NetError::NoLease,
        error_tag::OUT_OF_SOCKETS => NetError::OutOfSockets,
        error_tag::TIMED_OUT => NetError::TimedOut,
        error_tag::REFUSED => NetError::Refused,
        error_tag::INVALID_ARGUMENT => NetError::InvalidArgument,
        _ => return None,
    })
}

/// Encodes one call plus its correlation tag. The tag rides the same
/// message so a transport can match replies to callers without
/// understanding the payload.
pub fn encode_call(call: &NetCall, tag: u32, out: &mut Vec<u8>) {
    put_u32(out, tag);
    match call {
        NetCall::Dhcp { timeout_ms } => {
            put_u8(out, call_tag::DHCP);
            put_u64(out, *timeout_ms);
        }
        NetCall::ArpResolve { ip, timeout_ms } => {
            put_u8(out, call_tag::ARP_RESOLVE);
            put_ip(out, *ip);
            put_u64(out, *timeout_ms);
        }
        NetCall::Ping { ip, timeout_ms } => {
            put_u8(out, call_tag::PING);
            put_ip(out, *ip);
            put_u64(out, *timeout_ms);
        }
        NetCall::TcpSocket => {
            put_u8(out, call_tag::TCP_SOCKET);
        }
        NetCall::TcpAbandon { slot } => {
            put_u8(out, call_tag::TCP_ABANDON);
            put_usize(out, *slot);
        }
        NetCall::TcpConnect {
            slot,
            ip,
            port,
            timeout_ms,
        } => {
            put_u8(out, call_tag::TCP_CONNECT);
            put_usize(out, *slot);
            put_ip(out, *ip);
            put_u16(out, *port);
            put_u64(out, *timeout_ms);
        }
        NetCall::TcpSend {
            slot,
            data,
            timeout_ms,
        } => {
            put_u8(out, call_tag::TCP_SEND);
            put_usize(out, *slot);
            put_blob(out, data);
            put_u64(out, *timeout_ms);
        }
        NetCall::TcpRecv { slot, cap } => {
            put_u8(out, call_tag::TCP_RECV);
            put_usize(out, *slot);
            put_usize(out, *cap);
        }
        NetCall::TcpClose { slot } => {
            put_u8(out, call_tag::TCP_CLOSE);
            put_usize(out, *slot);
        }
        NetCall::UdpSocket => {
            put_u8(out, call_tag::UDP_SOCKET);
        }
        NetCall::UdpBind { slot, port } => {
            put_u8(out, call_tag::UDP_BIND);
            put_usize(out, *slot);
            put_u16(out, *port);
        }
        NetCall::UdpConnect { slot, ip, port } => {
            put_u8(out, call_tag::UDP_CONNECT);
            put_usize(out, *slot);
            put_ip(out, *ip);
            put_u16(out, *port);
        }
        NetCall::UdpSendto { slot, data, dest } => {
            put_u8(out, call_tag::UDP_SENDTO);
            put_usize(out, *slot);
            put_blob(out, data);
            match dest {
                None => put_u8(out, 0),
                Some((ip, port)) => {
                    put_u8(out, 1);
                    put_ip(out, *ip);
                    put_u16(out, *port);
                }
            }
        }
        NetCall::UdpRecvfrom { slot, cap } => {
            put_u8(out, call_tag::UDP_RECVFROM);
            put_usize(out, *slot);
            put_usize(out, *cap);
        }
        NetCall::UdpClose { slot } => {
            put_u8(out, call_tag::UDP_CLOSE);
            put_usize(out, *slot);
        }
    }
}

/// Decodes one call with its tag. `None` on anything malformed - a
/// truncated message, an unknown tag, a blob past its bounds.
pub fn decode_call(bytes: &[u8]) -> Option<(u32, NetCall)> {
    let mut r = Reader::new(bytes);
    let tag = r.u32()?;
    let call = match r.u8()? {
        call_tag::DHCP => NetCall::Dhcp {
            timeout_ms: r.u64()?,
        },
        call_tag::ARP_RESOLVE => NetCall::ArpResolve {
            ip: r.ip()?,
            timeout_ms: r.u64()?,
        },
        call_tag::PING => NetCall::Ping {
            ip: r.ip()?,
            timeout_ms: r.u64()?,
        },
        call_tag::TCP_SOCKET => NetCall::TcpSocket,
        call_tag::TCP_ABANDON => NetCall::TcpAbandon {
            slot: r.u64()? as usize,
        },
        call_tag::TCP_CONNECT => NetCall::TcpConnect {
            slot: r.u64()? as usize,
            ip: r.ip()?,
            port: r.u16()?,
            timeout_ms: r.u64()?,
        },
        call_tag::TCP_SEND => NetCall::TcpSend {
            slot: r.u64()? as usize,
            data: r.blob()?,
            timeout_ms: r.u64()?,
        },
        call_tag::TCP_RECV => NetCall::TcpRecv {
            slot: r.u64()? as usize,
            cap: r.u64()? as usize,
        },
        call_tag::TCP_CLOSE => NetCall::TcpClose {
            slot: r.u64()? as usize,
        },
        call_tag::UDP_SOCKET => NetCall::UdpSocket,
        call_tag::UDP_BIND => NetCall::UdpBind {
            slot: r.u64()? as usize,
            port: r.u16()?,
        },
        call_tag::UDP_CONNECT => NetCall::UdpConnect {
            slot: r.u64()? as usize,
            ip: r.ip()?,
            port: r.u16()?,
        },
        call_tag::UDP_SENDTO => {
            let slot = r.u64()? as usize;
            let data = r.blob()?;
            let dest = match r.u8()? {
                0 => None,
                1 => Some((r.ip()?, r.u16()?)),
                _ => return None,
            };
            NetCall::UdpSendto { slot, data, dest }
        }
        call_tag::UDP_RECVFROM => NetCall::UdpRecvfrom {
            slot: r.u64()? as usize,
            cap: r.u64()? as usize,
        },
        call_tag::UDP_CLOSE => NetCall::UdpClose {
            slot: r.u64()? as usize,
        },
        _ => return None,
    };
    Some((tag, call))
}

/// Encodes one reply plus the tag of the call it answers.
pub fn encode_reply(reply: &NetReply, tag: u32, out: &mut Vec<u8>) {
    put_u32(out, tag);
    match reply {
        NetReply::Lease(lease) => {
            put_u8(out, reply_tag::LEASE);
            put_lease(out, lease);
        }
        NetReply::Mac(mac) => {
            put_u8(out, reply_tag::MAC);
            out.extend_from_slice(&mac.0);
        }
        NetReply::Pong => {
            put_u8(out, reply_tag::PONG);
        }
        NetReply::Slot(slot) => {
            put_u8(out, reply_tag::SLOT);
            put_usize(out, *slot);
        }
        NetReply::Sent(sent) => {
            put_u8(out, reply_tag::SENT);
            put_usize(out, *sent);
        }
        NetReply::Recv { data, src } => {
            put_u8(out, reply_tag::RECV);
            put_blob(out, data);
            put_option_ip(out, *src);
        }
        NetReply::Done => {
            put_u8(out, reply_tag::DONE);
        }
        NetReply::Err(err) => {
            put_u8(out, reply_tag::ERR);
            put_error(out, *err);
        }
    }
}

/// Decodes one reply with its tag. `None` on anything malformed.
pub fn decode_reply(bytes: &[u8]) -> Option<(u32, NetReply)> {
    let mut r = Reader::new(bytes);
    let tag = r.u32()?;
    let reply = match r.u8()? {
        reply_tag::LEASE => NetReply::Lease(decode_lease(&mut r)?),
        reply_tag::MAC => {
            let raw = r.bytes(6)?;
            NetReply::Mac(Mac([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]]))
        }
        reply_tag::PONG => NetReply::Pong,
        reply_tag::SLOT => NetReply::Slot(r.u64()? as usize),
        reply_tag::SENT => NetReply::Sent(r.u64()? as usize),
        reply_tag::RECV => NetReply::Recv {
            data: r.blob()?,
            src: r.option_ip()?,
        },
        reply_tag::DONE => NetReply::Done,
        reply_tag::ERR => NetReply::Err(decode_error(&mut r)?),
        _ => return None,
    };
    Some((tag, reply))
}

// ---- host tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netray::api::NetCall;
    use crate::netray::stack::{Ipv4, Lease, Mac, NetError};

    /// Every call round-trips through the codec unchanged: the
    /// message transport carries the same values the direct
    /// transport passes in Rust.
    #[test]
    fn calls_round_trip() {
        let calls = vec![
            NetCall::Dhcp { timeout_ms: 15_000 },
            NetCall::ArpResolve {
                ip: Ipv4([10, 0, 2, 2]),
                timeout_ms: 5_000,
            },
            NetCall::Ping {
                ip: Ipv4([10, 0, 2, 2]),
                timeout_ms: 5_000,
            },
            NetCall::TcpSocket,
            NetCall::TcpAbandon { slot: 3 },
            NetCall::TcpConnect {
                slot: 1,
                ip: Ipv4([10, 0, 2, 2]),
                port: 8360,
                timeout_ms: 3_000,
            },
            NetCall::TcpSend {
                slot: 1,
                data: vec![1, 2, 3, 250, 251, 252],
                timeout_ms: 10_000,
            },
            NetCall::TcpRecv { slot: 1, cap: 1024 },
            NetCall::TcpClose { slot: 1 },
            NetCall::UdpSocket,
            NetCall::UdpBind { slot: 2, port: 68 },
            NetCall::UdpConnect {
                slot: 2,
                ip: Ipv4([255, 255, 255, 255]),
                port: 67,
            },
            NetCall::UdpSendto {
                slot: 2,
                data: b"hello wire".to_vec(),
                dest: Some((Ipv4([10, 0, 2, 2]), 67)),
            },
            NetCall::UdpRecvfrom { slot: 2, cap: 2048 },
            NetCall::UdpClose { slot: 2 },
        ];
        for call in &calls {
            let mut bytes = Vec::new();
            encode_call(call, 0xA5A5_5A5A, &mut bytes);
            let (tag, decoded) = decode_call(&bytes).expect("decode");
            assert_eq!(tag, 0xA5A5_5A5A);
            // Variant and fields: compare through the debug shape,
            // the enum derives it.
            assert_eq!(format!("{:?}", decoded), format!("{:?}", call));
        }
    }

    /// Every reply round-trips too, lease and error variants included.
    #[test]
    fn replies_round_trip() {
        let replies = vec![
            NetReply::Lease(Lease {
                ip: Ipv4([10, 0, 2, 15]),
                subnet: Ipv4([255, 255, 255, 0]),
                gateway: Ipv4([10, 0, 2, 2]),
                dns: Ipv4([10, 0, 2, 3]),
            }),
            NetReply::Mac(Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])),
            NetReply::Pong,
            NetReply::Slot(3),
            NetReply::Sent(1400),
            NetReply::Recv {
                data: b"nivis net: phase 6 wget\n".to_vec(),
                src: Some(Ipv4([10, 0, 2, 2])),
            },
            NetReply::Recv {
                data: Vec::new(),
                src: None,
            },
            NetReply::Done,
            NetReply::Err(NetError::TimedOut),
            NetReply::Err(NetError::NoCard),
        ];
        for reply in &replies {
            let mut bytes = Vec::new();
            encode_reply(reply, 7, &mut bytes);
            let (tag, decoded) = decode_reply(&bytes).expect("decode");
            assert_eq!(tag, 7);
            assert_eq!(format!("{:?}", decoded), format!("{:?}", reply));
        }
    }

    /// Malformed input never panics, hangs or over-reads: truncation
    /// at every cut point decodes to `None`, and an oversized blob
    /// claim is refused before any allocation grows.
    #[test]
    fn malformed_decodes_to_none() {
        let mut bytes = Vec::new();
        encode_call(
            &NetCall::TcpSend {
                slot: 1,
                data: vec![9; 32],
                timeout_ms: 1_000,
            },
            1,
            &mut bytes,
        );
        // Truncate at every length: none of the prefixes may decode.
        for end in 0..bytes.len() {
            assert!(
                decode_call(&bytes[..end]).is_none(),
                "prefix of len {end} decoded"
            );
        }
        // A blob claiming more than the message carries is refused.
        let mut lying = Vec::new();
        put_u32(&mut lying, 1);
        put_u8(&mut lying, call_tag::TCP_SEND);
        put_u64(&mut lying, 1);
        put_u32(&mut lying, u32::MAX); // impossible length
        assert!(decode_call(&lying).is_none());
        // Unknown tags are refused, not guessed.
        let mut unknown = Vec::new();
        put_u32(&mut unknown, 1);
        put_u8(&mut unknown, 0xEE);
        assert!(decode_call(&unknown).is_none());
        // Trailing garbage after a complete call: the decoder reads
        // only its fields; the transport is free to reject it.
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(decode_call(&padded).is_some());
    }
}
