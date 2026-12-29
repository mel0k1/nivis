use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::mm::slab::SlabCache;
use crate::netray::host::NetHost;
use crate::netray::ticks_from_ms;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac(pub [u8; 6]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ipv4(pub [u8; 4]);

#[derive(Debug, Clone, Copy)]
pub struct Lease {
    pub ip: Ipv4,
    pub subnet: Ipv4,
    pub gateway: Ipv4,
    pub dns: Ipv4,
}

impl Lease {
    pub fn ip_str(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.ip.0[0], self.ip.0[1], self.ip.0[2], self.ip.0[3]
        )
    }
}

const BROADCAST: Mac = Mac([0xFF; 6]);

const ET_ARP: u16 = 0x0806;
const ET_IPV4: u16 = 0x0800;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const TCP_MSS: usize = 1400;

#[derive(Clone, Copy)]
struct ArpTable {
    entries: [Option<(Ipv4, Mac)>; 8],
}

impl ArpTable {
    const EMPTY: Self = Self { entries: [None; 8] };

    fn lookup(&self, ip: Ipv4) -> Option<Mac> {
        self.entries
            .iter()
            .flatten()
            .find(|e| e.0 == ip)
            .map(|e| e.1)
    }

    fn learn(&mut self, ip: Ipv4, mac: Mac) {
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_some_and(|e| e.0 == ip))
        {
            *slot = Some((ip, mac));
            return;
        }
        if let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((ip, mac));
            return;
        }
        self.entries[0] = Some((ip, mac));
        self.entries.rotate_left(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Closed,
    SynSent,
    Established,
    FinSent,
}

struct TcpSock {
    state: TcpState,
    local_port: u16,
    remote: (Ipv4, u16),
    snd_next: u32,
    rcv_next: u32,
    rx: Vec<u8>,
    eof: bool,
    unacked: Option<(u32, Vec<u8>)>,
    fin_seq: u32,
}

struct UdpSock {
    local_port: u16,
    remote: Option<(Ipv4, u16)>,
    rx: Vec<(Ipv4, Vec<u8>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    NoCard,
    NoLease,
    OutOfSockets,
    TimedOut,
    Refused,
    InvalidArgument,
}

pub struct NetStack {
    mac: Option<Mac>,
    lease: Option<Lease>,
    arp: ArpTable,
    ping_reply: Option<(u16, u16)>,
    dhcp_waiter: Option<Vec<(Ipv4, Vec<u8>)>>,
    next_port: u16,
    tcp: SlabCache<TcpSock, 4>,
    udp: SlabCache<UdpSock, 4>,
}

impl NetStack {
    pub fn new(mac: Option<Mac>) -> Self {
        Self {
            mac,
            lease: None,
            arp: ArpTable::EMPTY,
            ping_reply: None,
            dhcp_waiter: None,
            next_port: 49152,
            tcp: SlabCache::new().expect("the tcp socket cache must build"),
            udp: SlabCache::new().expect("the udp socket cache must build"),
        }
    }

    pub fn lease(&self) -> Option<Lease> {
        self.lease
    }

    fn our_ip(&self) -> Option<Ipv4> {
        self.lease.as_ref().map(|lease| lease.ip)
    }

    fn our_mac(&self) -> Option<Mac> {
        self.mac
    }

    fn alloc_port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = self.next_port.wrapping_add(1);
        port
    }


    pub fn poll(&mut self, host: &mut impl NetHost) {
        let mut frame = [0u8; 2048];
        loop {
            let Some(len) = host.recv_frame(&mut frame) else {
                return;
            };
            if len < 14 {
                continue;
            }
            self.dispatch(host, &frame[..len]);
        }
    }

    fn dispatch(&mut self, host: &mut impl NetHost, frame: &[u8]) {
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ET_ARP if frame.len() >= 14 + 28 => self.handle_arp(host, &frame[14..]),
            ET_IPV4 if frame.len() >= 14 + 20 => self.handle_ipv4(host, &frame[14..]),
            _ => {}
        }
    }


    fn handle_arp(&mut self, host: &mut impl NetHost, pkt: &[u8]) {
        if u16::from_be_bytes([pkt[0], pkt[1]]) != 1
            || u16::from_be_bytes([pkt[2], pkt[3]]) != ET_IPV4
        {
            return;
        }
        let operation = u16::from_be_bytes([pkt[6], pkt[7]]);
        let sender_mac = Mac([pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13]]);
        let sender_ip = Ipv4([pkt[14], pkt[15], pkt[16], pkt[17]]);
        let target_ip = Ipv4([pkt[24], pkt[25], pkt[26], pkt[27]]);
        self.arp.learn(sender_ip, sender_mac);
        if operation == 1 && Some(target_ip) == self.our_ip() {
            let _ = self.arp_reply(host, sender_mac, sender_ip);
        }
    }

    fn arp_reply(&mut self, host: &mut impl NetHost, to: Mac, to_ip: Ipv4) -> Result<(), NetError> {
        let mac = self.our_mac().ok_or(NetError::NoCard)?;
        let ip = self.our_ip().ok_or(NetError::NoLease)?;
        let mut pkt = [0u8; 28];
        pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
        pkt[2..4].copy_from_slice(&ET_IPV4.to_be_bytes());
        pkt[4] = 6;
        pkt[5] = 4;
        pkt[6..8].copy_from_slice(&2u16.to_be_bytes());
        pkt[8..14].copy_from_slice(&mac.0);
        pkt[14..18].copy_from_slice(&ip.0);
        pkt[18..24].copy_from_slice(&to.0);
        pkt[24..28].copy_from_slice(&to_ip.0);
        self.send_eth(host, ET_ARP, &pkt, to)
    }

    fn arp_request(&mut self, host: &mut impl NetHost, ip: Ipv4) -> Result<(), NetError> {
        let mac = self.our_mac().ok_or(NetError::NoCard)?;
        let ours = self.our_ip().ok_or(NetError::NoLease)?;
        let mut pkt = [0u8; 28];
        pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
        pkt[2..4].copy_from_slice(&ET_IPV4.to_be_bytes());
        pkt[4] = 6;
        pkt[5] = 4;
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
        pkt[8..14].copy_from_slice(&mac.0);
        pkt[14..18].copy_from_slice(&ours.0);
        pkt[24..28].copy_from_slice(&ip.0);
        self.send_eth(host, ET_ARP, &pkt, BROADCAST)
    }

    pub fn arp_resolve(
        &mut self,
        host: &mut impl NetHost,
        ip: Ipv4,
        deadline: u64,
    ) -> Result<Mac, NetError> {
        loop {
            if let Some(mac) = self.arp.lookup(ip) {
                return Ok(mac);
            }
            if host.ticks() >= deadline {
                return Err(NetError::TimedOut);
            }
            let _ = self.arp_request(host, ip);
            for _ in 0..4 {
                host.yield_now();
                self.poll(host);
                if let Some(mac) = self.arp.lookup(ip) {
                    return Ok(mac);
                }
            }
        }
    }


    fn send_eth(
        &mut self,
        host: &mut impl NetHost,
        ethertype: u16,
        payload: &[u8],
        dst: Mac,
    ) -> Result<(), NetError> {
        let src = self.our_mac().ok_or(NetError::NoCard)?;
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.extend_from_slice(&dst.0);
        frame.extend_from_slice(&src.0);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        host.send_frame(&frame).map_err(|_| NetError::NoCard)
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let words = data.len() / 2;
        for index in 0..words {
            let at = index * 2;
            sum += u16::from_be_bytes([data[at], data[at + 1]]) as u32;
        }
        if data.len() % 2 == 1 {
            sum += (data[data.len() - 1] as u32) << 8;
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn send_ipv4(
        &mut self,
        host: &mut impl NetHost,
        protocol: u8,
        dst: Ipv4,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let (src, mac) = match self.lease {
            Some(lease) => {
                let mac = if dst.0 == [255, 255, 255, 255] {
                    BROADCAST
                } else {
                    let deadline = host.ticks() + ticks_from_ms(2000);
                    self.arp_resolve(host, lease.gateway, deadline)?
                };
                (lease.ip, mac)
            }
            None if dst.0 == [255, 255, 255, 255] => (Ipv4([0, 0, 0, 0]), BROADCAST),
            None => return Err(NetError::NoLease),
        };
        let mut header = [0u8; 20];
        header[0] = 0x45;
        header[1] = 0;
        let total = (20 + payload.len()) as u16;
        header[2..4].copy_from_slice(&total.to_be_bytes());
        header[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        header[8] = 64;
        header[9] = protocol;
        header[12..16].copy_from_slice(&src.0);
        header[16..20].copy_from_slice(&dst.0);
        let sum = Self::checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut packet = Vec::with_capacity(total as usize);
        packet.extend_from_slice(&header);
        packet.extend_from_slice(payload);
        self.send_eth(host, ET_IPV4, &packet, mac)
    }

    fn handle_ipv4(&mut self, host: &mut impl NetHost, packet: &[u8]) {
        if packet[0] >> 4 != 4 {
            return;
        }
        let ihl = usize::from(packet[0] & 0xF) * 4;
        if packet.len() < ihl {
            return;
        }
        let protocol = packet[9];
        let src = Ipv4([packet[12], packet[13], packet[14], packet[15]]);
        let dst = Ipv4([packet[16], packet[17], packet[18], packet[19]]);
        let ours = self.our_ip();
        let is_broadcast = dst.0 == [255, 255, 255, 255];
        if !is_broadcast && Some(dst) != ours {
            return;
        }
        let mut header = [0u8; 20];
        header.copy_from_slice(&packet[..20]);
        header[10..12].fill(0);
        if Self::checksum(&header) != u16::from_be_bytes([packet[10], packet[11]]) {
            return;
        }
        let body = &packet[ihl..];
        match protocol {
            PROTO_ICMP if body.len() >= 8 => self.handle_icmp(host, src, body),
            PROTO_UDP if body.len() >= 8 => self.handle_udp(host, src, body),
            PROTO_TCP if body.len() >= 20 => self.handle_tcp(host, src, body),
            _ => {}
        }
    }


    fn handle_icmp(&mut self, host: &mut impl NetHost, src: Ipv4, body: &[u8]) {
        let kind = body[0];
        if kind == 8 && body.len() >= 8 {
            let mut reply = Vec::with_capacity(body.len());
            reply.push(0);
            reply.push(0);
            reply.extend_from_slice(&body[2..]);
            let sum = Self::checksum(&reply);
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            let _ = self.send_ipv4(host, PROTO_ICMP, src, &reply);
            return;
        }
        if kind == 0 && body.len() >= 8 {
            let id = u16::from_be_bytes([body[4], body[5]]);
            let seq = u16::from_be_bytes([body[6], body[7]]);
            self.ping_reply = Some((id, seq));
        }
    }

    pub fn ping(
        &mut self,
        host: &mut impl NetHost,
        dst: Ipv4,
        deadline: u64,
    ) -> Result<(), NetError> {
        let id: u16 = 0x4E49;
        let seq = 1u16;
        let mut body = [0u8; 8 + 16];
        body[0] = 8;
        body[1] = 0;
        body[4..6].copy_from_slice(&id.to_be_bytes());
        body[6..8].copy_from_slice(&seq.to_be_bytes());
        for (index, byte) in body[8..].iter_mut().enumerate() {
            *byte = index as u8;
        }
        let sum = Self::checksum(&body);
        body[2..4].copy_from_slice(&sum.to_be_bytes());
        self.send_ipv4(host, PROTO_ICMP, dst, &body)?;
        loop {
            host.yield_now();
            self.poll(host);
            if self.ping_reply.take() == Some((id, seq)) {
                return Ok(());
            }
            if host.ticks() >= deadline {
                return Err(NetError::TimedOut);
            }
            if host.ticks() % 3 == 0 {
                let sum = Self::checksum(&body);
                body[2..4].copy_from_slice(&sum.to_be_bytes());
                let _ = self.send_ipv4(host, PROTO_ICMP, dst, &body);
            }
        }
    }


    fn send_udp(
        &mut self,
        host: &mut impl NetHost,
        src: Ipv4,
        dst: Ipv4,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let mut header = [0u8; 8];
        header[0..2].copy_from_slice(&sport.to_be_bytes());
        header[2..4].copy_from_slice(&dport.to_be_bytes());
        header[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        let mut pseudo = Vec::with_capacity(12 + 8 + payload.len());
        pseudo.extend_from_slice(&src.0);
        pseudo.extend_from_slice(&dst.0);
        pseudo.push(0);
        pseudo.push(PROTO_UDP);
        pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&header);
        pseudo.extend_from_slice(payload);
        let sum = Self::checksum(&pseudo);
        header[6..8].copy_from_slice(&sum.to_be_bytes());
        let mut datagram = Vec::with_capacity(8 + payload.len());
        datagram.extend_from_slice(&header);
        datagram.extend_from_slice(payload);
        self.send_ipv4(host, PROTO_UDP, dst, &datagram)
    }

    fn handle_udp(&mut self, _host: &mut impl NetHost, src: Ipv4, datagram: &[u8]) {
        if datagram.len() < 8 {
            return;
        }
        let dport = u16::from_be_bytes([datagram[2], datagram[3]]);
        let payload = &datagram[8..];
        if dport == 68 {
            if let Some(waiter) = self.dhcp_waiter.as_mut() {
                waiter.push((src, Vec::from(payload)));
            }
            return;
        }
        if let Some(slot) = self
            .udp
            .find_taken(&|sock: &UdpSock| sock.local_port == dport)
        {
            self.udp.with(slot, |sock| {
                sock.rx.push((src, Vec::from(payload)));
            });
        }
    }

    fn dhcp_options(pkt: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
        let mut at = 240usize;
        core::iter::from_fn(move || {
            while at < pkt.len() {
                let code = pkt[at];
                if code == 0xFF {
                    return None;
                }
                if code == 0x00 {
                    at += 1;
                    continue;
                }
                let len = usize::from(*pkt.get(at + 1)?);
                let bytes = pkt.get(at + 2..at + 2 + len)?;
                at += 2 + len;
                return Some((code, bytes));
            }
            None
        })
    }

    fn dhcp_packet(
        mac: Mac,
        xid: u32,
        message_type: u8,
        server: Option<Ipv4>,
        requested: Option<Ipv4>,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1;
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&xid.to_be_bytes());
        pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
        pkt[28..34].copy_from_slice(&mac.0);
        pkt[236..240].copy_from_slice(&0x63825363u32.to_be_bytes());
        let mut options = Vec::new();
        options.push(53u8);
        options.push(1);
        options.push(message_type);
        if let Some(server) = server {
            options.push(54);
            options.push(4);
            options.extend_from_slice(&server.0);
        }
        if let Some(requested) = requested {
            options.push(50);
            options.push(4);
            options.extend_from_slice(&requested.0);
        }
        options.push(55);
        options.push(4);
        options.extend_from_slice(&[1, 3, 6, 51]);
        options.push(0xFF);
        pkt.extend_from_slice(&options);
        while pkt.len() < 300 {
            pkt.push(0);
        }
        pkt
    }

    pub fn dhcp_run(&mut self, host: &mut impl NetHost, deadline: u64) -> Result<Lease, NetError> {
        let mac = self.our_mac().ok_or(NetError::NoCard)?;
        let xid = 0x4E495649;
        self.dhcp_waiter = Some(Vec::new());
        let result = self.dhcp_exchange(host, mac, xid, deadline);
        self.dhcp_waiter = None;
        result
    }

    fn dhcp_exchange(
        &mut self,
        host: &mut impl NetHost,
        mac: Mac,
        xid: u32,
        deadline: u64,
    ) -> Result<Lease, NetError> {
        let offer = self.dhcp_round(host, mac, xid, 1, None, None, deadline, "discover")?;
        let requested = offer.yiaddr;
        let ack = self.dhcp_round(
            host,
            mac,
            xid,
            3,
            Some(offer.server),
            Some(requested),
            deadline,
            "request",
        )?;
        let mut lease = Lease {
            ip: ack.yiaddr,
            subnet: Ipv4([255, 255, 255, 0]),
            gateway: Ipv4([10, 0, 2, 2]),
            dns: Ipv4([10, 0, 2, 3]),
        };
        for (code, bytes) in Self::dhcp_options(&ack.raw) {
            match code {
                1 if bytes.len() == 4 => {
                    lease.subnet = Ipv4([bytes[0], bytes[1], bytes[2], bytes[3]])
                }
                3 if bytes.len() == 4 => {
                    lease.gateway = Ipv4([bytes[0], bytes[1], bytes[2], bytes[3]])
                }
                6 if bytes.len() == 4 => lease.dns = Ipv4([bytes[0], bytes[1], bytes[2], bytes[3]]),
                _ => {}
            }
        }
        self.lease = Some(lease);
        host.log(format_args!(
            "net: dhcp lease {} gw {}.{}.{}.{}",
            lease.ip_str(),
            lease.gateway.0[0],
            lease.gateway.0[1],
            lease.gateway.0[2],
            lease.gateway.0[3]
        ));
        Ok(lease)
    }

    #[allow(clippy::too_many_arguments)]
    fn dhcp_round(
        &mut self,
        host: &mut impl NetHost,
        mac: Mac,
        xid: u32,
        message_type: u8,
        server: Option<Ipv4>,
        requested: Option<Ipv4>,
        deadline: u64,
        what: &str,
    ) -> Result<DhcpReply, NetError> {
        let pkt = Self::dhcp_packet(mac, xid, message_type, server, requested);
        loop {
            self.send_udp(
                host,
                Ipv4([0, 0, 0, 0]),
                Ipv4([255, 255, 255, 255]),
                68,
                67,
                &pkt,
            )?;
            let wait_deadline = host.ticks() + ticks_from_ms(1500);
            while host.ticks() < wait_deadline && host.ticks() < deadline {
                host.yield_now();
                self.poll(host);
                let Some(waiter) = self.dhcp_waiter.as_mut() else {
                    return Err(NetError::TimedOut);
                };
                while let Some((_src, raw)) = waiter.pop() {
                    if raw.len() < 240
                        || u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) != xid
                    {
                        continue;
                    }
                    let yiaddr = Ipv4([raw[16], raw[17], raw[18], raw[19]]);
                    if yiaddr == Ipv4([0, 0, 0, 0]) {
                        continue;
                    }
                    let mut server_id = None;
                    for (code, bytes) in Self::dhcp_options(&raw) {
                        if code == 54 && bytes.len() == 4 {
                            server_id = Some(Ipv4([bytes[0], bytes[1], bytes[2], bytes[3]]));
                        }
                    }
                    let Some(server_id) = server_id else {
                        continue;
                    };
                    host.log(format_args!(
                        "net: dhcp {} answered, offered {}.{}.{}.{}",
                        what, yiaddr.0[0], yiaddr.0[1], yiaddr.0[2], yiaddr.0[3]
                    ));
                    return Ok(DhcpReply {
                        yiaddr,
                        server: server_id,
                        raw,
                    });
                }
            }
            if host.ticks() >= deadline {
                return Err(NetError::TimedOut);
            }
        }
    }


    #[allow(clippy::too_many_arguments)]
    fn send_tcp(
        &mut self,
        host: &mut impl NetHost,
        src: Ipv4,
        dst: Ipv4,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let mut header = [0u8; 20];
        header[0..2].copy_from_slice(&sport.to_be_bytes());
        header[2..4].copy_from_slice(&dport.to_be_bytes());
        header[4..8].copy_from_slice(&seq.to_be_bytes());
        header[8..12].copy_from_slice(&ack.to_be_bytes());
        header[12] = 5 << 4;
        header[13] = flags;
        header[14..16].copy_from_slice(&0x4000u16.to_be_bytes());
        let mut pseudo = Vec::with_capacity(12 + 20 + payload.len());
        pseudo.extend_from_slice(&src.0);
        pseudo.extend_from_slice(&dst.0);
        pseudo.push(0);
        pseudo.push(PROTO_TCP);
        pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&header);
        pseudo.extend_from_slice(payload);
        let sum = Self::checksum(&pseudo);
        header[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut segment = Vec::with_capacity(20 + payload.len());
        segment.extend_from_slice(&header);
        segment.extend_from_slice(payload);
        self.send_ipv4(host, PROTO_TCP, dst, &segment)
    }

    fn parse_tcp(seg: &[u8]) -> TcpSeg<'_> {
        let data_offset = usize::from(seg[12] >> 4) * 4;
        TcpSeg {
            sport: u16::from_be_bytes([seg[0], seg[1]]),
            dport: u16::from_be_bytes([seg[2], seg[3]]),
            seq: u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]),
            ack: u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]),
            flags: seg[13],
            payload: &seg[data_offset.min(seg.len())..],
        }
    }

    pub fn tcp_socket(&mut self) -> Result<usize, NetError> {
        let port = self.alloc_port();
        self.tcp
            .alloc(|| TcpSock {
                state: TcpState::Closed,
                local_port: port,
                remote: (Ipv4([0, 0, 0, 0]), 0),
                snd_next: 0,
                rcv_next: 0,
                rx: Vec::new(),
                eof: false,
                unacked: None,
                fin_seq: 0,
            })
            .ok_or(NetError::OutOfSockets)
    }

    pub fn tcp_abandon(&mut self, slot: usize) {
        let _ = self.tcp.free(slot);
    }

    pub fn tcp_connect(
        &mut self,
        host: &mut impl NetHost,
        slot: usize,
        dst: Ipv4,
        dst_port: u16,
        deadline: u64,
    ) -> Result<usize, NetError> {
        let lease = self.lease.ok_or(NetError::NoLease)?;
        let (local_port, isn) = {
            let mut setup = Ok((0u16, 0u32));
            self.tcp.with(slot, |sock| {
                if sock.state != TcpState::Closed {
                    setup = Err(NetError::InvalidArgument);
                    return;
                }
                let isn = (host.ticks() as u32).wrapping_mul(1103515245) | 1;
                sock.state = TcpState::SynSent;
                sock.remote = (dst, dst_port);
                sock.snd_next = isn.wrapping_add(1);
                setup = Ok((sock.local_port, isn));
            });
            setup?
        };
        let _ = self.send_tcp(
            host,
            lease.ip,
            dst,
            local_port,
            dst_port,
            isn,
            0,
            FLAG_SYN,
            &[],
        );
        loop {
            host.yield_now();
            self.poll(host);
            let mut verdict: Option<Result<usize, NetError>> = None;
            let mut expired = false;
            self.tcp.with(slot, |sock| match sock.state {
                TcpState::Established => verdict = Some(Ok(slot)),
                TcpState::SynSent => {
                    if host.ticks() >= deadline {
                        expired = true;
                    }
                }
                TcpState::Closed | TcpState::FinSent => {
                    verdict = Some(Err(NetError::InvalidArgument));
                }
            });
            if expired {
                let _ = self.tcp.free(slot);
            }
            if let Some(v) = verdict {
                return v;
            }
            if expired {
                return Err(NetError::TimedOut);
            }
        }
    }

    pub fn tcp_send(
        &mut self,
        host: &mut impl NetHost,
        slot: usize,
        data: &[u8],
        deadline: u64,
    ) -> Result<usize, NetError> {
        let mut sent = 0usize;
        while sent < data.len() {
            let chunk_end = (sent + TCP_MSS).min(data.len());
            let chunk = &data[sent..chunk_end];
            let (dst_ip, dst_port, local_port, sock_seq, sock_ack) = {
                let mut snapshot = None;
                self.tcp.with(slot, |sock| {
                    if sock.state != TcpState::Established {
                        return;
                    }
                    let seq = sock.snd_next;
                    sock.snd_next = seq.wrapping_add(chunk.len() as u32);
                    let copy = Vec::from(chunk);
                    sock.unacked = Some((seq, copy));
                    snapshot = Some((
                        sock.remote.0,
                        sock.remote.1,
                        sock.local_port,
                        seq,
                        sock.rcv_next,
                    ));
                });
                let Some((dst_ip, dst_port, local_port, seq, rcv)) = snapshot else {
                    return Err(NetError::Refused);
                };
                (dst_ip, dst_port, local_port, seq, rcv)
            };
            let lease = self.lease.ok_or(NetError::NoLease)?;
            self.send_tcp(
                host,
                lease.ip,
                dst_ip,
                local_port,
                dst_port,
                sock_seq,
                sock_ack,
                FLAG_ACK | FLAG_PSH,
                chunk,
            )?;
            loop {
                host.yield_now();
                self.poll(host);
                let mut hit_deadline = false;
                self.tcp.with(slot, |sock| {
                    if sock.unacked.is_some() && host.ticks() >= deadline {
                        hit_deadline = true;
                    }
                });
                if hit_deadline {
                    return Err(NetError::TimedOut);
                }
                if self.tcp.with(slot, |sock| sock.unacked.is_none()) == Some(true) {
                    break;
                }
            }
            sent = chunk_end;
        }
        Ok(sent)
    }

    pub fn tcp_recv(
        &mut self,
        host: &mut impl NetHost,
        slot: usize,
        buf: &mut [u8],
    ) -> Result<usize, NetError> {
        loop {
            host.yield_now();
            self.poll(host);
            let mut outcome = Err(NetError::Refused);
            self.tcp.with(slot, |sock| {
                if !sock.rx.is_empty() {
                    let take = sock.rx.len().min(buf.len());
                    let drained: Vec<u8> = sock.rx.drain(..take).collect();
                    buf[..take].copy_from_slice(&drained);
                    outcome = Ok(take);
                } else if sock.eof {
                    outcome = Ok(0);
                }
            });
            if let Ok(got) = outcome {
                return Ok(got);
            }
        }
    }

    pub fn tcp_close(&mut self, host: &mut impl NetHost, slot: usize) {
        let deadline = host.ticks() + ticks_from_ms(2000);
        let (src, remote, sock_seq, sock_ack, local_port) = {
            let Some(lease) = self.lease else {
                let _ = self.tcp.free(slot);
                return;
            };
            let mut snapshot = None;
            self.tcp.with(slot, |sock| {
                let seq = sock.snd_next;
                sock.fin_seq = seq;
                sock.snd_next = seq.wrapping_add(1);
                sock.state = TcpState::FinSent;
                snapshot = Some((lease.ip, sock.remote, seq, sock.rcv_next, sock.local_port));
            });
            let Some(snapshot) = snapshot else {
                let _ = self.tcp.free(slot);
                return;
            };
            snapshot
        };
        let _ = self.send_tcp(
            host,
            src,
            remote.0,
            local_port,
            remote.1,
            sock_seq,
            sock_ack,
            FLAG_FIN | FLAG_ACK,
            &[],
        );
        loop {
            host.yield_now();
            self.poll(host);
            if !self.tcp.taken(slot) {
                return;
            }
            if host.ticks() >= deadline {
                let _ = self.tcp.free(slot);
                return;
            }
        }
    }

    fn handle_tcp(&mut self, host: &mut impl NetHost, src: Ipv4, seg: &[u8]) {
        let parsed = Self::parse_tcp(seg);
        let slot = self.tcp.find_taken(&|sock: &TcpSock| {
            sock.local_port == parsed.dport && sock.remote == (src, parsed.sport)
        });
        let Some(slot) = slot else {
            return;
        };
        let Some(lease) = self.lease else {
            return;
        };
        if parsed.flags & FLAG_RST != 0 {
            let _ = self.tcp.free(slot);
            return;
        }
        let mut action: Option<(u32, u32, u8)> = None;
        let mut free_slot = false;
        self.tcp.with(slot, |sock| match sock.state {
            TcpState::Closed => {}
            TcpState::SynSent => {
                if parsed.flags & (FLAG_SYN | FLAG_ACK) == FLAG_SYN | FLAG_ACK {
                    sock.rcv_next = parsed.seq.wrapping_add(1);
                    sock.state = TcpState::Established;
                    action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                }
            }
            TcpState::Established => {
                if parsed.flags & FLAG_ACK != 0 {
                    let retire = match sock.unacked {
                        Some((start, _)) => {
                            parsed.ack.wrapping_sub(start) <= 0x7FFF_FFFF && parsed.ack != start
                        }
                        None => false,
                    };
                    if retire {
                        sock.unacked = None;
                    }
                }
                if !parsed.payload.is_empty() {
                    if parsed.flags & FLAG_PSH == 0 {
                        action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                    } else {
                        let head = sock.rcv_next.wrapping_sub(parsed.seq) as usize;
                        if head < parsed.payload.len() {
                            let overlap = head.min(sock.rx.len());
                            sock.rx[..overlap].copy_from_slice(&parsed.payload[..overlap]);
                            let fresh = &parsed.payload[head..];
                            sock.rx.extend_from_slice(fresh);
                            sock.rcv_next = sock.rcv_next.wrapping_add(fresh.len() as u32);
                        }
                        action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                    }
                }
                if parsed.flags & FLAG_FIN != 0
                    && parsed.payload.is_empty()
                    && parsed.seq == sock.rcv_next
                {
                    sock.eof = true;
                    sock.rcv_next = sock.rcv_next.wrapping_add(1);
                    action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                }
            }
            TcpState::FinSent => {
                let our_fin_acked = parsed.flags & FLAG_ACK != 0
                    && parsed.ack.wrapping_sub(sock.fin_seq) <= 0x7FFF_FFFF
                    && parsed.ack.wrapping_sub(sock.fin_seq.wrapping_add(1)) <= 0x7FFF_FFFF;
                if parsed.flags & FLAG_FIN != 0 {
                    sock.eof = true;
                    sock.rcv_next = sock.rcv_next.wrapping_add(1);
                    action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                }
                if our_fin_acked && sock.eof {
                    action = None;
                    free_slot = true;
                }
            }
        });
        if let Some((seq, ack, flags)) = action {
            let _ = self.send_tcp(
                host,
                lease.ip,
                src,
                parsed.dport,
                parsed.sport,
                seq,
                ack,
                flags,
                &[],
            );
        }
        if free_slot {
            let _ = self.tcp.free(slot);
        }
    }


    pub fn udp_socket(&mut self) -> Result<usize, NetError> {
        self.udp
            .alloc(|| UdpSock {
                local_port: 0,
                remote: None,
                rx: Vec::new(),
            })
            .ok_or(NetError::OutOfSockets)
    }

    pub fn udp_bind(&mut self, slot: usize, port: u16) -> Result<(), NetError> {
        let mut outcome = Err(NetError::InvalidArgument);
        self.udp.with(slot, |sock| {
            sock.local_port = port;
            outcome = Ok(());
        });
        outcome
    }

    pub fn udp_connect(&mut self, slot: usize, remote: Ipv4, port: u16) -> Result<(), NetError> {
        let mut outcome = Err(NetError::InvalidArgument);
        self.udp.with(slot, |sock| {
            sock.remote = Some((remote, port));
            outcome = Ok(());
        });
        outcome
    }

    pub fn udp_sendto(
        &mut self,
        host: &mut impl NetHost,
        slot: usize,
        data: &[u8],
        dest: Option<(Ipv4, u16)>,
    ) -> Result<usize, NetError> {
        let lease = self.lease.ok_or(NetError::NoLease)?;
        let current = self.udp.with(slot, |sock| sock.local_port);
        let ephemeral = if current == Some(0) {
            Some(self.alloc_port())
        } else {
            None
        };
        let (src_port, remote) = {
            let mut snapshot = None;
            self.udp.with(slot, |sock| {
                if sock.local_port == 0 {
                    sock.local_port = ephemeral.unwrap_or(0);
                }
                if let Some(dest) = dest {
                    sock.remote = Some(dest);
                }
                snapshot = Some((sock.local_port, sock.remote));
            });
            snapshot.ok_or(NetError::InvalidArgument)?
        };
        let (dst_ip, dst_port) = remote.ok_or(NetError::InvalidArgument)?;
        self.send_udp(host, lease.ip, dst_ip, src_port, dst_port, data)?;
        Ok(data.len())
    }

    pub fn udp_recvfrom(
        &mut self,
        host: &mut impl NetHost,
        slot: usize,
        buf: &mut [u8],
    ) -> Result<(usize, Option<Ipv4>), NetError> {
        loop {
            host.yield_now();
            self.poll(host);
            let mut outcome = Err(NetError::Refused);
            self.udp.with(slot, |sock| {
                if let Some((src, data)) = sock.rx.pop() {
                    let take = data.len().min(buf.len());
                    buf[..take].copy_from_slice(&data[..take]);
                    outcome = Ok((take, Some(src)));
                }
            });
            if let Ok(pair) = outcome {
                return Ok(pair);
            }
        }
    }

    pub fn udp_close(&mut self, slot: usize) {
        let _ = self.udp.free(slot);
    }
}

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_PSH: u8 = 0x08;
const FLAG_ACK: u8 = 0x10;

struct TcpSeg<'a> {
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &'a [u8],
}

struct DhcpReply {
    yiaddr: Ipv4,
    server: Ipv4,
    raw: Vec<u8>,
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_the_reference_shape() {
        let data = [0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7];
        assert_eq!(NetStack::checksum(&data), 0x220D);
        let odd = [0x01, 0x02, 0x03];
        assert_eq!(NetStack::checksum(&odd), 0xFBFD);
        assert_eq!(NetStack::checksum(&[0u8; 8]), 0xFFFF);
    }

    #[test]
    fn tcp_segments_parse_wire_order() {
        let mut seg = [0u8; 24];
        seg[0..2].copy_from_slice(&443u16.to_be_bytes());
        seg[2..4].copy_from_slice(&51000u16.to_be_bytes());
        seg[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        seg[8..12].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        seg[12] = 5 << 4;
        seg[13] = FLAG_SYN | FLAG_ACK;
        seg[20..24].copy_from_slice(&[9, 9, 9, 9]);
        let parsed = NetStack::parse_tcp(&seg);
        assert_eq!(parsed.sport, 443);
        assert_eq!(parsed.dport, 51000);
        assert_eq!(parsed.seq, 0xDEAD_BEEF);
        assert_eq!(parsed.ack, 0x1234_5678);
        assert_eq!(parsed.flags, FLAG_SYN | FLAG_ACK);
        assert_eq!(parsed.payload, &[9, 9, 9, 9]);
    }

    #[test]
    fn arp_table_learns_and_rotates() {
        let mut table = ArpTable::EMPTY;
        let a = Ipv4([10, 0, 2, 2]);
        let b = Ipv4([10, 0, 2, 3]);
        table.learn(a, Mac([1, 2, 3, 4, 5, 6]));
        table.learn(b, Mac([7, 8, 9, 10, 11, 12]));
        assert_eq!(table.lookup(a), Some(Mac([1, 2, 3, 4, 5, 6])));
        table.learn(a, Mac([13, 14, 15, 16, 17, 18]));
        assert_eq!(table.lookup(a), Some(Mac([13, 14, 15, 16, 17, 18])));
        let distinct = table
            .entries
            .iter()
            .flatten()
            .map(|e| e.0)
            .collect::<Vec<_>>();
        assert_eq!(distinct.len(), 2);
        for octet in 4..12u8 {
            table.learn(Ipv4([10, 0, 2, octet]), Mac([octet; 6]));
        }
        assert!(table.lookup(b).is_none());
    }

    #[test]
    fn dhcp_options_walk_pads_and_terminator() {
        let mut pkt = vec![0u8; 236];
        pkt.extend_from_slice(&0x63825363u32.to_be_bytes());
        pkt.push(53);
        pkt.push(1);
        pkt.push(5);
        pkt.push(0x00);
        pkt.push(54);
        pkt.push(4);
        pkt.extend_from_slice(&[10, 0, 2, 2]);
        pkt.push(0xFF);
        let codes: Vec<u8> = NetStack::dhcp_options(&pkt).map(|(code, _)| code).collect();
        assert_eq!(codes, vec![53, 54]);
        let server = NetStack::dhcp_options(&pkt)
            .find(|(code, _)| *code == 54)
            .expect("server");
        assert_eq!(server.1, &[10, 0, 2, 2]);
    }
}
