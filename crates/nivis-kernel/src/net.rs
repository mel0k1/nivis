//! The net ray: Ethernet, ARP, IPv4, ICMP, UDP, DHCP and a minimal
//! TCP client, over the virtio-net card the frame probes.
//!
//! Roadmap phase 6. The stack is hand-rolled on purpose, the same call
//! the boot made for paging: QEMU's slirp network is the only peer the
//! ktest faces, and a client-side subset - ARP, echo, a DHCP exchange,
//! one TCP connection at a time per socket - covers the ABI a real
//! binary exercises. A general-purpose stack with reassembly and
//! congestion control is not what this phase buys.
//!
//! Everything runs on poll: there are no net interrupts, sockets block
//! in loops that call [`poll`] and yield, so the tick keeps preempting
//! everyone throughout. Buffers the sockets own are heap `Vec`s that
//! close hands back - the closing no-leak check compares baselines.
//!
//! Checksums are computed in software: the card came up with no
//! offload features negotiated, so every header carries real ones.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, Ordering};

use crate::sched;
use nivis_core::frame::virtio_net_send;
use nivis_core::mm::slab::SlabCache;

/// The virtio card's MAC, copied at boot probe; `None` until then.
static OUR_MAC: SpinLock<Option<Mac>> = SpinLock::new(None);

/// Our IPv4 address and the gateway, set by the DHCP exchange.
static LEASE: SpinLock<Option<Lease>> = SpinLock::new(None);

/// An Ethernet address; the wire's unit of "who".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac(pub [u8; 6]);

/// An IPv4 address in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ipv4(pub [u8; 4]);

/// What the DHCP exchange settled: our address and the servers.
#[derive(Debug, Clone, Copy)]
pub struct Lease {
    pub ip: Ipv4,
    pub subnet: Ipv4,
    pub gateway: Ipv4,
    pub dns: Ipv4,
}

impl Lease {
    /// The dotted form the boot journal and the ktest check print.
    pub fn ip_str(&self) -> alloc::string::String {
        format!(
            "{}.{}.{}.{}",
            self.ip.0[0], self.ip.0[1], self.ip.0[2], self.ip.0[3]
        )
    }
}

/// Broadcast Ethernet address: DHCP and ARP requests go here.
const BROADCAST: Mac = Mac([0xFF; 6]);

/// Ethernet types this stack dispatches on.
const ET_ARP: u16 = 0x0806;
const ET_IPV4: u16 = 0x0800;

/// IPv4 protocols.
const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Longest payload one TCP segment carries; slirp's MTU is 1500 and
/// the 40-byte ceiling of IP + TCP headers leaves this much.
const TCP_MSS: usize = 1400;

// ---- spinlocks, the frame's own ----
use nivis_core::frame::sync::SpinLock;

// ---- ARP ----

/// The ARP cache: a fixed table, no heap - lookups happen on the hot
/// poll path and the boot baseline must not move.
static ARP_TABLE: SpinLock<ArpTable> = SpinLock::new(ArpTable::EMPTY);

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
        // Refresh an existing slot in place; otherwise take the first
        // free one, then the oldest by simple rotation.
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

// ---- sockets ----

/// TCP connection states, the client-side subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    /// Reserved but not aimed anywhere yet: the `socket` half of the
    /// ABI owns the slot before `connect` runs.
    Closed,
    SynSent,
    Established,
    /// Our FIN went out; the peer's ack and its own FIN may still come.
    FinSent,
}

/// One TCP socket: a single connection, one unacked send, a receive
/// buffer. `Vec`s live until close/reset hands them back.
struct TcpSock {
    state: TcpState,
    local_port: u16,
    remote: (Ipv4, u16),
    /// Our next sequence number to send.
    snd_next: u32,
    /// The peer's next sequence number (what we ack).
    rcv_next: u32,
    /// Bytes the peer sent that arrived in order, not yet read.
    rx: Vec<u8>,
    /// The peer said FIN: reads answer 0 once the buffer drains.
    eof: bool,
    /// Data awaiting the peer's ACK (no retransmit - slirp is a
    /// reliable peer; the copy exists so a lost ack cannot strand a
    /// half-write the caller believes landed).
    unacked: Option<(u32, Vec<u8>)>,
    /// Our FIN's sequence number, once FinSent.
    fin_seq: u32,
}

/// One UDP socket: a bound port, a default remote, a receive queue
/// of datagrams.
struct UdpSock {
    local_port: u16,
    remote: Option<(Ipv4, u16)>,
    rx: Vec<(Ipv4, Vec<u8>)>,
}

/// The socket registries: slab caches over one region each, claimed
/// at boot before any baseline the no-leak checks compare. Slot ids
/// are what the ABI's descriptors carry behind
/// [`crate::proc::Fd::Socket`]; O(1) alloc/free replaces the hand-rolled
/// pool the task table had been since phase 3.
static TCP_SOCKETS: SpinLock<Option<SlabCache<TcpSock, 4>>> = SpinLock::new(None);
static UDP_SOCKETS: SpinLock<Option<SlabCache<UdpSock, 4>>> = SpinLock::new(None);
/// Ephemeral port source; wraps well before the range ends.
static NEXT_PORT: AtomicU16 = AtomicU16::new(49152);

fn alloc_port() -> u16 {
    NEXT_PORT.fetch_add(1, Ordering::Relaxed)
}

/// Why a net call failed. The syscall layer maps these onto errnos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    NoCard,
    NoLease,
    OutOfSockets,
    /// The peer never answered within the deadline.
    TimedOut,
    /// The peer refused the connection or reset an established one.
    Refused,
    InvalidArgument,
}

/// Seconds to ticks: every wait loop below speaks tick deadlines.
fn ticks_from_ms(ms: u64) -> u64 {
    // The tick is 100 Hz; round up so nothing expires early.
    (ms * sched::TICK_HZ).div_ceil(1000)
}

// ---- boot ----

/// Records the probed card's MAC and cuts the socket slab regions:
/// both are permanent kernel state, claimed before any baseline.
pub fn init(mac: Option<[u8; 6]>) {
    *OUR_MAC.lock() = mac.map(Mac);
    *TCP_SOCKETS.lock() = SlabCache::new();
    *UDP_SOCKETS.lock() = SlabCache::new();
}

// ---- the poll engine ----

/// Drains every inbound frame the card buffered, dispatching each by
/// Ethernet type. Idempotent: callers poll freely, an empty ring is a
/// quiet wire.
pub fn poll() {
    let mut frame = [0u8; 2048];
    loop {
        let Some(len) = nivis_core::frame::virtio_net_recv(&mut frame) else {
            return;
        };
        if len < 14 {
            continue;
        }
        dispatch(&frame[..len]);
    }
}

/// Dispatches one Ethernet frame by its type word.
fn dispatch(frame: &[u8]) {
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    match ethertype {
        ET_ARP if frame.len() >= 14 + 28 => handle_arp(&frame[14..]),
        ET_IPV4 if frame.len() >= 14 + 20 => handle_ipv4(&frame[14..]),
        _ => {}
    }
}

// ---- ARP ----

fn our_ip() -> Option<Ipv4> {
    LEASE.lock().as_ref().map(|lease| lease.ip)
}

fn our_mac() -> Option<Mac> {
    *OUR_MAC.lock()
}

/// Parses an inbound ARP packet: learns the sender, answers requests
/// for our own address.
fn handle_arp(pkt: &[u8]) {
    // Hardware 1 / protocol 0x0800, hw addr 6, proto addr 4.
    if u16::from_be_bytes([pkt[0], pkt[1]]) != 1 || u16::from_be_bytes([pkt[2], pkt[3]]) != ET_IPV4
    {
        return;
    }
    let operation = u16::from_be_bytes([pkt[6], pkt[7]]);
    let sender_mac = Mac([pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13]]);
    let sender_ip = Ipv4([pkt[14], pkt[15], pkt[16], pkt[17]]);
    let target_ip = Ipv4([pkt[24], pkt[25], pkt[26], pkt[27]]);
    ARP_TABLE.lock().learn(sender_ip, sender_mac);
    if operation == 1 && Some(target_ip) == our_ip() {
        let _ = arp_reply(sender_mac, sender_ip);
    }
}

/// Builds and sends an ARP reply.
fn arp_reply(to: Mac, to_ip: Ipv4) -> Result<(), NetError> {
    let mac = our_mac().ok_or(NetError::NoCard)?;
    let ip = our_ip().ok_or(NetError::NoLease)?;
    let mut pkt = [0u8; 28];
    pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&ET_IPV4.to_be_bytes());
    pkt[4] = 6;
    pkt[5] = 4;
    pkt[6..8].copy_from_slice(&2u16.to_be_bytes()); // reply
    pkt[8..14].copy_from_slice(&mac.0);
    pkt[14..18].copy_from_slice(&ip.0);
    pkt[18..24].copy_from_slice(&to.0);
    pkt[24..28].copy_from_slice(&to_ip.0);
    send_eth(ET_ARP, &pkt, to)
}

/// Broadcasts an ARP request for `ip`.
fn arp_request(ip: Ipv4) -> Result<(), NetError> {
    let mac = our_mac().ok_or(NetError::NoCard)?;
    let ours = our_ip().ok_or(NetError::NoLease)?;
    let mut pkt = [0u8; 28];
    pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&ET_IPV4.to_be_bytes());
    pkt[4] = 6;
    pkt[5] = 4;
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes()); // request
    pkt[8..14].copy_from_slice(&mac.0);
    pkt[14..18].copy_from_slice(&ours.0);
    // Target MAC is unknown: zeros, the wire convention.
    pkt[24..28].copy_from_slice(&ip.0);
    send_eth(ET_ARP, &pkt, BROADCAST)
}

/// Resolves an address, requesting and polling until the cache has it
/// or the deadline passes. Returns the last known MAC.
pub fn arp_resolve(ip: Ipv4, deadline: u64) -> Result<Mac, NetError> {
    loop {
        if let Some(mac) = ARP_TABLE.lock().lookup(ip) {
            return Ok(mac);
        }
        if sched::ticks() >= deadline {
            return Err(NetError::TimedOut);
        }
        let _ = arp_request(ip);
        for _ in 0..4 {
            sched::yield_now();
            poll();
            if let Some(mac) = ARP_TABLE.lock().lookup(ip) {
                return Ok(mac);
            }
        }
    }
}

// ---- Ethernet + IPv4 ----

/// Wraps a payload in an Ethernet header and hands it to the card.
fn send_eth(ethertype: u16, payload: &[u8], dst: Mac) -> Result<(), NetError> {
    let src = our_mac().ok_or(NetError::NoCard)?;
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&dst.0);
    frame.extend_from_slice(&src.0);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    virtio_net_send(&frame).map_err(|_| NetError::NoCard)
}

/// The ones'-complement checksum over 16-bit words, the one helper
/// every protocol header below shares.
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

/// Sends one IPv4 datagram: header with a real checksum, then payload.
/// ARP resolves the next hop - the gateway for anything not on our
/// subnet, the wire broadcast for the broadcast address itself.
fn send_ipv4(protocol: u8, dst: Ipv4, payload: &[u8]) -> Result<(), NetError> {
    // DHCP bootstraps before any lease exists: its datagrams leave
    // with the unspecified source address and the broadcast MAC, the
    // shape the protocol prescribes. Everything else rides the lease
    // and resolves the gateway through ARP.
    let (src, mac) = match LEASE.lock().as_ref().copied() {
        Some(lease) => {
            let mac = if dst.0 == [255, 255, 255, 255] {
                BROADCAST
            } else {
                let deadline = sched::ticks() + ticks_from_ms(2000);
                arp_resolve(lease.gateway, deadline)?
            };
            (lease.ip, mac)
        }
        None if dst.0 == [255, 255, 255, 255] => (Ipv4([0, 0, 0, 0]), BROADCAST),
        None => return Err(NetError::NoLease),
    };
    let mut header = [0u8; 20];
    header[0] = 0x45; // version 4, IHL 5
    header[1] = 0;
    let total = (20 + payload.len()) as u16;
    header[2..4].copy_from_slice(&total.to_be_bytes());
    header[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    header[8] = 64; // TTL
    header[9] = protocol;
    header[12..16].copy_from_slice(&src.0);
    header[16..20].copy_from_slice(&dst.0);
    let sum = checksum(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Vec::with_capacity(total as usize);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(payload);
    send_eth(ET_IPV4, &packet, mac)
}

/// Parses an inbound IPv4 datagram and dispatches by protocol. Only
/// datagrams addressed to us (or broadcast) pass; everything else is
/// not this host's mail.
fn handle_ipv4(packet: &[u8]) {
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
    let ours = our_ip();
    let is_broadcast = dst.0 == [255, 255, 255, 255];
    if !is_broadcast && Some(dst) != ours {
        return;
    }
    // The header checksum must verify: a corrupt datagram is dropped,
    // the same quiet discard IP does.
    let mut header = [0u8; 20];
    header.copy_from_slice(&packet[..20]);
    header[10..12].fill(0);
    if checksum(&header) != u16::from_be_bytes([packet[10], packet[11]]) {
        return;
    }
    let body = &packet[ihl..];
    match protocol {
        PROTO_ICMP if body.len() >= 8 => handle_icmp(src, body),
        PROTO_UDP if body.len() >= 8 => handle_udp(src, body),
        PROTO_TCP if body.len() >= 20 => handle_tcp(src, body),
        _ => {}
    }
}

// ---- ICMP ----

/// Echo replies the ping waiter expects, filed by the poll dispatch.
/// A one-slot scratch: one ping at a time, the shape the kernel's own
/// checks need.
static PING_REPLY: SpinLock<Option<(u16, u16)>> = SpinLock::new(None);

fn handle_icmp(src: Ipv4, body: &[u8]) {
    let kind = body[0];
    if kind == 8 && body.len() >= 8 {
        // Echo request: mirror the rest of the packet back, type 0.
        let mut reply = Vec::with_capacity(body.len());
        reply.push(0);
        reply.push(0);
        reply.extend_from_slice(&body[2..]);
        let sum = checksum(&reply);
        reply[2..4].copy_from_slice(&sum.to_be_bytes());
        let _ = send_ipv4(PROTO_ICMP, src, &reply);
        return;
    }
    if kind == 0 && body.len() >= 8 {
        let id = u16::from_be_bytes([body[4], body[5]]);
        let seq = u16::from_be_bytes([body[6], body[7]]);
        *PING_REPLY.lock() = Some((id, seq));
    }
}

/// Sends an echo request and waits for its reply, polling in between.
pub fn ping(dst: Ipv4, deadline: u64) -> Result<(), NetError> {
    let id: u16 = 0x4E49; // "NI"
    let seq = 1u16;
    let mut body = [0u8; 8 + 16];
    body[0] = 8; // echo request
    body[1] = 0;
    body[4..6].copy_from_slice(&id.to_be_bytes());
    body[6..8].copy_from_slice(&seq.to_be_bytes());
    for (index, byte) in body[8..].iter_mut().enumerate() {
        *byte = index as u8;
    }
    let sum = checksum(&body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    send_ipv4(PROTO_ICMP, dst, &body)?;
    loop {
        sched::yield_now();
        poll();
        if PING_REPLY.lock().take() == Some((id, seq)) {
            return Ok(());
        }
        if sched::ticks() >= deadline {
            return Err(NetError::TimedOut);
        }
        // Re-send every few ticks: a dropped request must not stall
        // the exchange past its deadline.
        if sched::ticks() % 3 == 0 {
            let sum = checksum(&body);
            body[2..4].copy_from_slice(&sum.to_be_bytes());
            let _ = send_ipv4(PROTO_ICMP, dst, &body);
        }
    }
}

// ---- UDP + DHCP ----

/// Sends one UDP datagram: header with ports and length, checksum
/// over the pseudo-header shape IPv4 prescribes.
fn send_udp(src: Ipv4, dst: Ipv4, sport: u16, dport: u16, payload: &[u8]) -> Result<(), NetError> {
    let mut header = [0u8; 8];
    header[0..2].copy_from_slice(&sport.to_be_bytes());
    header[2..4].copy_from_slice(&dport.to_be_bytes());
    header[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    // Checksum over pseudo-header + UDP header + payload, with the
    // checksum field zero while summing.
    let mut pseudo = Vec::with_capacity(12 + 8 + payload.len());
    pseudo.extend_from_slice(&src.0);
    pseudo.extend_from_slice(&dst.0);
    pseudo.push(0);
    pseudo.push(PROTO_UDP);
    pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&header);
    pseudo.extend_from_slice(payload);
    let sum = checksum(&pseudo);
    header[6..8].copy_from_slice(&sum.to_be_bytes());
    let mut datagram = Vec::with_capacity(8 + payload.len());
    datagram.extend_from_slice(&header);
    datagram.extend_from_slice(payload);
    send_ipv4(PROTO_UDP, dst, &datagram)
}

/// The DHCP waiter's scratch: the exchange loop owns the slot, the
/// poll dispatch feeds it. `None` when no exchange runs.
/// Datagrams the exchange loop is waiting on: source and the raw
/// packet, filed by the poll dispatch.
type DhcpQueue = Vec<(Ipv4, Vec<u8>)>;

static DHCP_WAITER: SpinLock<Option<DhcpQueue>> = SpinLock::new(None);

/// Delivers one inbound UDP datagram: DHCP answers go to the kernel's
/// own waiter, everything else lands in a matching socket's queue.
fn handle_udp(src: Ipv4, datagram: &[u8]) {
    let dport = u16::from_be_bytes([datagram[2], datagram[3]]);
    if datagram.len() < 8 {
        return;
    }
    let payload = &datagram[8..];
    if dport == 68 {
        let mut waiter_guard = DHCP_WAITER.lock();
        if let Some(waiter) = waiter_guard.as_mut() {
            waiter.push((src, Vec::from(payload)));
        }
        return;
    }
    let mut cache = UDP_SOCKETS.lock();
    let Some(cache) = cache.as_mut() else {
        return;
    };
    if let Some(slot) = cache.find_taken(&|sock: &UdpSock| sock.local_port == dport) {
        cache.with(slot, |sock| {
            sock.rx.push((src, Vec::from(payload)));
        });
    }
}

/// A DHCP option: code, length, bytes.
struct DhcpOption<'a> {
    code: u8,
    bytes: &'a [u8],
}

/// Walks the option field of a DHCP packet, past the magic cookie.
fn dhcp_options(pkt: &[u8]) -> impl Iterator<Item = DhcpOption<'_>> {
    // The BOOTP fixed part is 240 bytes; options start after the
    // 4-byte magic cookie 0x63825363.
    let mut at = 240usize;
    core::iter::from_fn(move || {
        while at < pkt.len() {
            let code = pkt[at];
            if code == 0xFF {
                return None;
            }
            if code == 0x00 {
                at += 1; // pad
                continue;
            }
            let len = usize::from(pkt[at + 1]);
            let bytes = pkt.get(at + 2..at + 2 + len)?;
            at += 2 + len;
            return Some(DhcpOption { code, bytes });
        }
        None
    })
}

/// Builds the fixed 240-byte BOOTP part + options for one message.
fn dhcp_packet(
    mac: Mac,
    xid: u32,
    message_type: u8,
    server: Option<Ipv4>,
    requested: Option<Ipv4>,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // boot request
    pkt[1] = 1; // ethernet hardware type
    pkt[2] = 6; // hardware address length
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
    pkt[28..34].copy_from_slice(&mac.0); // chaddr
    pkt[236..240].copy_from_slice(&0x63825363u32.to_be_bytes()); // magic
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
    // The parameter list: subnet, router, dns, lease time, server id.
    options.push(55);
    options.push(4);
    options.extend_from_slice(&[1, 3, 6, 51]);
    options.push(0xFF);
    pkt.extend_from_slice(&options);
    // Minimum BOOTP packet size the spec asks senders to pad to.
    while pkt.len() < 300 {
        pkt.push(0);
    }
    pkt
}

/// The DHCP exchange: discover, offer, request, ack. Broadcast frames
/// only, so no ARP is needed before an address exists.
pub fn dhcp_run(deadline: u64) -> Result<Lease, NetError> {
    let mac = our_mac().ok_or(NetError::NoCard)?;
    let xid = 0x4E495649; // "NIVI"
    *DHCP_WAITER.lock() = Some(Vec::new());
    let result = dhcp_exchange(mac, xid, deadline);
    *DHCP_WAITER.lock() = None;
    result
}

fn dhcp_exchange(mac: Mac, xid: u32, deadline: u64) -> Result<Lease, NetError> {
    let offer = dhcp_round(mac, xid, 1, None, None, deadline, "discover")?;
    let requested = offer.yiaddr;
    let ack = dhcp_round(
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
    for option in dhcp_options(&ack.raw) {
        match option.code {
            1 => {
                lease.subnet = Ipv4([
                    option.bytes[0],
                    option.bytes[1],
                    option.bytes[2],
                    option.bytes[3],
                ])
            }
            3 => {
                lease.gateway = Ipv4([
                    option.bytes[0],
                    option.bytes[1],
                    option.bytes[2],
                    option.bytes[3],
                ])
            }
            6 => {
                lease.dns = Ipv4([
                    option.bytes[0],
                    option.bytes[1],
                    option.bytes[2],
                    option.bytes[3],
                ])
            }
            _ => {}
        }
    }
    *LEASE.lock() = Some(lease);
    klog!(
        "net: dhcp lease {} gw {}.{}.{}.{}",
        lease.ip_str(),
        lease.gateway.0[0],
        lease.gateway.0[1],
        lease.gateway.0[2],
        lease.gateway.0[3]
    );
    Ok(lease)
}

/// One round: send, then poll until a matching offer/ack arrives.
struct DhcpReply {
    yiaddr: Ipv4,
    server: Ipv4,
    raw: Vec<u8>,
}

fn dhcp_round(
    mac: Mac,
    xid: u32,
    message_type: u8,
    server: Option<Ipv4>,
    requested: Option<Ipv4>,
    deadline: u64,
    what: &str,
) -> Result<DhcpReply, NetError> {
    let pkt = dhcp_packet(mac, xid, message_type, server, requested);
    loop {
        send_udp(Ipv4([0, 0, 0, 0]), Ipv4([255, 255, 255, 255]), 68, 67, &pkt)?;
        let wait_deadline = sched::ticks() + ticks_from_ms(1500);
        while sched::ticks() < wait_deadline && sched::ticks() < deadline {
            sched::yield_now();
            poll();
            let mut waiter_guard = DHCP_WAITER.lock();
            let Some(waiter) = waiter_guard.as_mut() else {
                return Err(NetError::TimedOut);
            };
            while let Some((_src, raw)) = waiter.pop() {
                if raw.len() < 240 || u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) != xid {
                    continue;
                }
                let yiaddr = Ipv4([raw[16], raw[17], raw[18], raw[19]]);
                if yiaddr == Ipv4([0, 0, 0, 0]) {
                    continue;
                }
                let mut server_id = None;
                for option in dhcp_options(&raw) {
                    if option.code == 54 && option.bytes.len() == 4 {
                        server_id = Some(Ipv4([
                            option.bytes[0],
                            option.bytes[1],
                            option.bytes[2],
                            option.bytes[3],
                        ]));
                    }
                }
                let Some(server_id) = server_id else {
                    continue;
                };
                klog!(
                    "net: dhcp {} answered, offered {}.{}.{}.{}",
                    what,
                    yiaddr.0[0],
                    yiaddr.0[1],
                    yiaddr.0[2],
                    yiaddr.0[3]
                );
                return Ok(DhcpReply {
                    yiaddr,
                    server: server_id,
                    raw,
                });
            }
        }
        if sched::ticks() >= deadline {
            return Err(NetError::TimedOut);
        }
    }
}

// ---- TCP ----

/// TCP header flags this client sends and watches.
const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_PSH: u8 = 0x08;
const FLAG_ACK: u8 = 0x10;

/// Builds and sends one TCP segment: header, checksum over the
/// pseudo-header shape, IPv4 payload.
#[allow(clippy::too_many_arguments)]
fn send_tcp(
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
    header[12] = 5 << 4; // data offset 5 words, no options
    header[13] = flags;
    header[14..16].copy_from_slice(&0x4000u16.to_be_bytes()); // window
    // Checksum with the field zero, over pseudo + header + payload.
    let mut pseudo = Vec::with_capacity(12 + 20 + payload.len());
    pseudo.extend_from_slice(&src.0);
    pseudo.extend_from_slice(&dst.0);
    pseudo.push(0);
    pseudo.push(PROTO_TCP);
    pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&header);
    pseudo.extend_from_slice(payload);
    let sum = checksum(&pseudo);
    header[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut segment = Vec::with_capacity(20 + payload.len());
    segment.extend_from_slice(&header);
    segment.extend_from_slice(payload);
    send_ipv4(PROTO_TCP, dst, &segment)
}

/// A parsed inbound TCP segment: everything `handle_tcp` decides by.
struct TcpSeg<'a> {
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &'a [u8],
}

/// Parses a TCP segment's header; the caller checked the length.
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

/// Reserves a TCP socket slot: no connection yet, just the slot and
/// its port, the `socket` half of the ABI. `tcp_connect` aims it.
pub fn tcp_socket() -> Result<usize, NetError> {
    let mut cache = TCP_SOCKETS.lock();
    let Some(cache) = cache.as_mut() else {
        return Err(NetError::NoCard);
    };
    cache
        .alloc(|| TcpSock {
            state: TcpState::Closed,
            local_port: alloc_port(),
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

/// Frees a reserved-but-never-connected slot, buffers and all.
pub fn tcp_abandon(slot: usize) {
    let mut cache = TCP_SOCKETS.lock();
    if let Some(cache) = cache.as_mut() {
        let _ = cache.free(slot);
    }
}

/// Opens a connection from a reserved slot: SYN, wait for SYN-ACK,
/// ACK back. On success the socket id rides the return; the caller
/// keeps it in its fd.
pub fn tcp_connect(
    slot: usize,
    dst: Ipv4,
    dst_port: u16,
    deadline: u64,
) -> Result<usize, NetError> {
    let lease = LEASE.lock().as_ref().copied().ok_or(NetError::NoLease)?;
    let (local_port, isn) = {
        let mut cache = TCP_SOCKETS.lock();
        let Some(cache) = cache.as_mut() else {
            return Err(NetError::NoCard);
        };
        let mut setup = Ok((0u16, 0u32));
        cache.with(slot, |sock| {
            if sock.state != TcpState::Closed {
                setup = Err(NetError::InvalidArgument);
                return;
            }
            let isn = (sched::ticks() as u32).wrapping_mul(1103515245) | 1;
            sock.state = TcpState::SynSent;
            sock.remote = (dst, dst_port);
            sock.snd_next = isn.wrapping_add(1); // SYN consumes one sequence
            setup = Ok((sock.local_port, isn));
        });
        setup?
    };
    let _ = send_tcp(lease.ip, dst, local_port, dst_port, isn, 0, FLAG_SYN, &[]);
    loop {
        sched::yield_now();
        poll();
        let mut verdict: Option<Result<usize, NetError>> = None;
        let mut expired = false;
        {
            let mut cache = TCP_SOCKETS.lock();
            let Some(cache) = cache.as_mut() else {
                return Err(NetError::Refused);
            };
            cache.with(slot, |sock| match sock.state {
                TcpState::Established => verdict = Some(Ok(slot)),
                TcpState::SynSent => {
                    if sched::ticks() >= deadline {
                        expired = true;
                    }
                }
                // Closed and FinSent cannot happen before Established.
                TcpState::Closed | TcpState::FinSent => {
                    verdict = Some(Err(NetError::InvalidArgument));
                }
            });
            if expired {
                let _ = cache.free(slot);
            }
        }
        if let Some(v) = verdict {
            return v;
        }
        if expired {
            return Err(NetError::TimedOut);
        }
    }
}

/// Sends bytes on an established connection, chunked to the MSS. Each
/// chunk waits for the peer's ACK before the next goes out - one
/// outstanding send keeps the accounting trivial and slirp answers
/// immediately.
pub fn tcp_send(slot: usize, data: &[u8], deadline: u64) -> Result<usize, NetError> {
    let mut sent = 0usize;
    while sent < data.len() {
        let chunk_end = (sent + TCP_MSS).min(data.len());
        let chunk = &data[sent..chunk_end];
        let (src, dst_ip, dst_port, local_port, sock_seq, sock_ack) = {
            let mut cache = TCP_SOCKETS.lock();
            let Some(cache) = cache.as_mut() else {
                return Err(NetError::Refused);
            };
            let mut snapshot = None;
            cache.with(slot, |sock| {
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
            let lease = LEASE.lock().as_ref().copied().ok_or(NetError::NoLease)?;
            (lease.ip, dst_ip, dst_port, local_port, seq, rcv)
        };
        send_tcp(
            src,
            dst_ip,
            local_port,
            dst_port,
            sock_seq,
            sock_ack,
            FLAG_ACK | FLAG_PSH,
            chunk,
        )?;
        // Wait for the ack that covers the chunk.
        loop {
            sched::yield_now();
            poll();
            let mut cache = TCP_SOCKETS.lock();
            let Some(cache) = cache.as_mut() else {
                return Err(NetError::Refused);
            };
            let mut hit_deadline = false;
            cache.with(slot, |sock| {
                if sock.unacked.is_some() && sched::ticks() >= deadline {
                    hit_deadline = true;
                }
            });
            if hit_deadline {
                return Err(NetError::TimedOut);
            }
            if cache.with(slot, |sock| sock.unacked.is_none()) == Some(true) {
                break;
            }
        }
        sent = chunk_end;
    }
    Ok(sent)
}

/// Reads bytes a connection delivered, blocking until some arrive or
/// the peer closed. Zero means the peer's FIN already drained.
pub fn tcp_recv(slot: usize, buf: &mut [u8]) -> Result<usize, NetError> {
    loop {
        sched::yield_now();
        poll();
        let mut cache = TCP_SOCKETS.lock();
        let Some(cache) = cache.as_mut() else {
            return Err(NetError::Refused);
        };
        let mut outcome = Err(NetError::Refused);
        cache.with(slot, |sock| {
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

/// Closes a connection: FIN out, wait for the peer's own FIN and the
/// ack of ours, then free the slot and every buffer it held. A peer
/// that never answers is force-freed at the deadline - the memory
/// must come back either way.
pub fn tcp_close(slot: usize) {
    let deadline = sched::ticks() + ticks_from_ms(2000);
    let (src, remote, sock_seq, sock_ack, local_port) = {
        let mut cache = TCP_SOCKETS.lock();
        let Some(cache) = cache.as_mut() else {
            return;
        };
        let mut snapshot = None;
        cache.with(slot, |sock| {
            let Some(lease) = LEASE.lock().as_ref().copied() else {
                return;
            };
            let seq = sock.snd_next;
            sock.fin_seq = seq;
            sock.snd_next = seq.wrapping_add(1);
            sock.state = TcpState::FinSent;
            snapshot = Some((lease.ip, sock.remote, seq, sock.rcv_next, sock.local_port));
        });
        let Some(snapshot) = snapshot else {
            let _ = cache.free(slot);
            return;
        };
        snapshot
    };
    let _ = send_tcp(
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
        sched::yield_now();
        poll();
        let mut cache = TCP_SOCKETS.lock();
        let Some(cache) = cache.as_mut() else {
            return;
        };
        if !cache.taken(slot) {
            return; // the dispatch freed it: our FIN acked, its FIN too
        }
        if sched::ticks() >= deadline {
            let _ = cache.free(slot); // force-free: buffers and all
            return;
        }
    }
}

/// Answers one inbound TCP segment for the socket it belongs to.
/// Segments for unknown sockets are dropped quietly - there is no
/// listener to reset.
fn handle_tcp(src: Ipv4, seg: &[u8]) {
    let parsed = parse_tcp(seg);
    let mut cache = TCP_SOCKETS.lock();
    let Some(cache) = cache.as_mut() else {
        return;
    };
    let slot = cache.find_taken(&|sock: &TcpSock| {
        sock.local_port == parsed.dport && sock.remote == (src, parsed.sport)
    });
    let Some(slot) = slot else {
        return;
    };
    let lease = LEASE.lock().as_ref().copied();
    let Some(lease) = lease else {
        return;
    };
    if parsed.flags & FLAG_RST != 0 {
        let _ = cache.free(slot); // the peer refused: buffers freed
        return;
    }
    let mut action: Option<(u32, u32, u8)> = None; // seq, ack, flags
    let mut free_slot = false;
    cache.with(slot, |sock| match sock.state {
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
                // One send in flight: an ack past its start retires it.
                if let Some((start, _)) = sock.unacked
                    && parsed.ack.wrapping_sub(start) <= 0x7FFF_FFFF
                    && parsed.ack != start
                {
                    sock.unacked = None;
                }
            }
            if !parsed.payload.is_empty() {
                // Only PSH-carrying segments carry data on this wire:
                // pure ACK/FIN segments report a payload length from
                // the bounce-buffer tail, not the wire - appending it
                // would feed the caller zeros.
                if parsed.flags & FLAG_PSH == 0 {
                    action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                } else {
                    // The peer's retransmit may OVERLAP data we already
                    // consumed: its buffer starts before our rcv_next.
                    // The peer's bytes are the authority on this window -
                    // overwrite whatever tail the buffer holds, append
                    // the fresh part.
                    let head = sock.rcv_next.wrapping_sub(parsed.seq) as usize;
                    if head < parsed.payload.len() {
                        let overlap = head.min(sock.rx.len());
                        sock.rx[..overlap].copy_from_slice(&parsed.payload[..overlap]);
                        let fresh = &parsed.payload[head..];
                        sock.rx.extend_from_slice(fresh);
                        sock.rcv_next = sock.rcv_next.wrapping_add(fresh.len() as u32);
                    }
                    // Fully stale (head >= len): drop silently - an ack
                    // here only feeds the peer's retransmit loop.
                    action = Some((sock.snd_next, sock.rcv_next, FLAG_ACK));
                }
            }
            // The FIN only counts once every byte before it is in -
            // an out-of-order FIN is ignored, the peer's retransmits
            // will bring the rest.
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
            // Our FIN acked and the peer's FIN seen: the connection is
            // whole, the slot and its buffers go home.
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
        let _ = send_tcp(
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
        let _ = cache.free(slot);
    }
}

// ---- UDP sockets ----

/// Opens a UDP socket slot. The port binds lazily: an unbound socket
/// takes its ephemeral port at first send, the way Linux does.
pub fn udp_socket() -> Result<usize, NetError> {
    let mut cache = UDP_SOCKETS.lock();
    let Some(cache) = cache.as_mut() else {
        return Err(NetError::NoCard);
    };
    cache
        .alloc(|| UdpSock {
            local_port: 0,
            remote: None,
            rx: Vec::new(),
        })
        .ok_or(NetError::OutOfSockets)
}

/// Binds a UDP socket to a port.
pub fn udp_bind(slot: usize, port: u16) -> Result<(), NetError> {
    let mut cache = UDP_SOCKETS.lock();
    let Some(cache) = cache.as_mut() else {
        return Err(NetError::InvalidArgument);
    };
    let mut outcome = Err(NetError::InvalidArgument);
    cache.with(slot, |sock| {
        sock.local_port = port;
        outcome = Ok(());
    });
    outcome
}

/// Aims a UDP socket at a default remote, the `connect` of datagrams:
/// later sends without an explicit destination go here.
pub fn udp_connect(slot: usize, remote: Ipv4, port: u16) -> Result<(), NetError> {
    let mut cache = UDP_SOCKETS.lock();
    let Some(cache) = cache.as_mut() else {
        return Err(NetError::InvalidArgument);
    };
    let mut outcome = Err(NetError::InvalidArgument);
    cache.with(slot, |sock| {
        sock.remote = Some((remote, port));
        outcome = Ok(());
    });
    outcome
}

/// Sends one datagram: `dest` overrides the socket's default remote.
pub fn udp_sendto(slot: usize, data: &[u8], dest: Option<(Ipv4, u16)>) -> Result<usize, NetError> {
    let lease = LEASE.lock().as_ref().copied().ok_or(NetError::NoLease)?;
    let (src_port, remote) = {
        let mut cache = UDP_SOCKETS.lock();
        let Some(cache) = cache.as_mut() else {
            return Err(NetError::InvalidArgument);
        };
        let mut snapshot = None;
        cache.with(slot, |sock| {
            if sock.local_port == 0 {
                sock.local_port = alloc_port();
            }
            if let Some(dest) = dest {
                sock.remote = Some(dest);
            }
            snapshot = Some((sock.local_port, sock.remote));
        });
        snapshot.ok_or(NetError::InvalidArgument)?
    };
    let (dst_ip, dst_port) = remote.ok_or(NetError::InvalidArgument)?;
    send_udp(lease.ip, dst_ip, src_port, dst_port, data)?;
    Ok(data.len())
}

/// Receives one datagram: source address (if the caller wants it) and
/// the bytes, blocking until one arrives.
pub fn udp_recvfrom(slot: usize, buf: &mut [u8]) -> Result<(usize, Option<Ipv4>), NetError> {
    loop {
        sched::yield_now();
        poll();
        let mut cache = UDP_SOCKETS.lock();
        let Some(cache) = cache.as_mut() else {
            return Err(NetError::Refused);
        };
        let mut outcome = Err(NetError::Refused);
        cache.with(slot, |sock| {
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

/// Frees a UDP socket slot and its queue.
pub fn udp_close(slot: usize) {
    let mut cache = UDP_SOCKETS.lock();
    if let Some(cache) = cache.as_mut() {
        let _ = cache.free(slot);
    }
}

// ---- host tests ----

#[cfg(test)]
mod tests {
    use super::*;

    /// The ones'-complement checksum: odd tails ride as a high byte,
    /// carries fold back, the result flips.
    #[test]
    fn checksum_matches_the_reference_shape() {
        // RFC 1071's worked example: 0001 f203 f4f5 f6f7 sums to ddf2.
        let data = [0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7];
        assert_eq!(checksum(&data), 0xDDF2);
        // An odd length pads the last byte high.
        let odd = [0x01, 0x02, 0x03];
        assert_eq!(checksum(&odd), 0xFAFD);
        assert_eq!(checksum(&[0u8; 8]), 0xFFFF);
    }

    /// The TCP parser reads the wire order fields the state machine
    /// decides by, and the data offset skips options.
    #[test]
    fn tcp_segments_parse_wire_order() {
        let mut seg = [0u8; 24];
        seg[0..2].copy_from_slice(&443u16.to_be_bytes());
        seg[2..4].copy_from_slice(&51000u16.to_be_bytes());
        seg[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        seg[8..12].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        seg[12] = 5 << 4;
        seg[13] = FLAG_SYN | FLAG_ACK;
        seg[20..24].copy_from_slice(&[9, 9, 9, 9]); // past the header
        let parsed = parse_tcp(&seg);
        assert_eq!(parsed.sport, 443);
        assert_eq!(parsed.dport, 51000);
        assert_eq!(parsed.seq, 0xDEAD_BEEF);
        assert_eq!(parsed.ack, 0x1234_5678);
        assert_eq!(parsed.flags, FLAG_SYN | FLAG_ACK);
        assert_eq!(parsed.payload, &[9, 9, 9, 9]);
    }

    /// The ARP table learns, refreshes and never grows past its slots.
    #[test]
    fn arp_table_learns_and_rotates() {
        let mut table = ArpTable::EMPTY;
        let a = Ipv4([10, 0, 2, 2]);
        let b = Ipv4([10, 0, 2, 3]);
        table.learn(a, Mac([1, 2, 3, 4, 5, 6]));
        table.learn(b, Mac([7, 8, 9, 10, 11, 12]));
        assert_eq!(table.lookup(a), Some(Mac([1, 2, 3, 4, 5, 6])));
        // A re-learn refreshes in place, no duplicate.
        table.learn(a, Mac([13, 14, 15, 16, 17, 18]));
        assert_eq!(table.lookup(a), Some(Mac([13, 14, 15, 16, 17, 18])));
        let distinct = table
            .entries
            .iter()
            .flatten()
            .map(|e| e.0)
            .collect::<Vec<_>>();
        assert_eq!(distinct.len(), 2);
        // Overflow rotates: the oldest entry gives way, no panic.
        for octet in 4..12u8 {
            table.learn(Ipv4([10, 0, 2, octet]), Mac([octet; 6]));
        }
        assert!(table.lookup(b).is_none());
    }

    /// DHCP options walk: pad bytes skip, the terminator stops, and a
    /// truncated length never reads past the packet.
    #[test]
    fn dhcp_options_walk_pads_and_terminator() {
        let mut pkt = vec![0u8; 240];
        pkt.extend_from_slice(&0x63825363u32.to_be_bytes());
        pkt.push(53);
        pkt.push(1);
        pkt.push(5);
        pkt.push(0x00); // pad
        pkt.push(54);
        pkt.push(4);
        pkt.extend_from_slice(&[10, 0, 2, 2]);
        pkt.push(0xFF);
        let codes: Vec<u8> = dhcp_options(&pkt).map(|o| o.code).collect();
        assert_eq!(codes, vec![53, 54]);
        let server = dhcp_options(&pkt).find(|o| o.code == 54).expect("server");
        assert_eq!(server.bytes, &[10, 0, 2, 2]);
    }
}
