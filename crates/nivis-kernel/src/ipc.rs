use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(net_offframe)]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_abi::error::AbiError;
use nivis_core::frame::idt::TrapFrame;
use nivis_core::frame::sync::SpinLock;
use nivis_core::frame::{virtio_net_recv, virtio_net_send};
#[cfg(net_offframe)]
use nivis_core::netray::api::{NetCall, NetReply};
#[cfg(net_offframe)]
use nivis_core::netray::stack::NetError;
#[cfg(net_offframe)]
use nivis_core::netray::wire;

use crate::sched;
use crate::user;

struct MsgQueue {
    owner: u64,
    queue: VecDeque<Vec<u8>>,
}

static QUEUES: SpinLock<BTreeMap<u64, MsgQueue>> = SpinLock::new(BTreeMap::new());

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub const MSG_CAP: usize = 64 * 1024;

pub const FRAME_CAP: usize = 2048;

pub fn warm_up() {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    QUEUES.lock().insert(
        id,
        MsgQueue {
            owner: 0,
            queue: VecDeque::new(),
        },
    );
    QUEUES.lock().remove(&id);
    #[cfg(net_offframe)]
    UNCLAIMED.lock().reserve(32);
}

pub fn create(owner: u64) -> u64 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    QUEUES.lock().insert(
        id,
        MsgQueue {
            owner,
            queue: VecDeque::new(),
        },
    );
    id
}

pub fn release(id: u64) {
    QUEUES.lock().remove(&id);
}

pub fn ensure_access(id: u64, task: u64) -> Result<(), ()> {
    QUEUES
        .lock()
        .get(&id)
        .filter(|queue| queue.owner == task)
        .map(|_| ())
        .ok_or(())
}

pub fn kernel_send(id: u64, bytes: Vec<u8>) -> bool {
    let mut queues = QUEUES.lock();
    let Some(queue) = queues.get_mut(&id) else {
        return false;
    };
    queue.queue.push_back(bytes);
    true
}

pub fn kernel_pop(id: u64) -> Option<Vec<u8>> {
    QUEUES.lock().get_mut(&id)?.queue.pop_front()
}

pub fn kernel_recv(id: u64, deadline: u64) -> Option<Vec<u8>> {
    loop {
        if let Some(message) = kernel_pop(id) {
            return Some(message);
        }
        if sched::ticks() >= deadline {
            return None;
        }
        sched::yield_now();
    }
}


#[cfg(net_offframe)]
static NET_CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(net_offframe)]
static NET_REPLIES: AtomicU64 = AtomicU64::new(0);
static NET_PKT_IN: AtomicU64 = AtomicU64::new(0);
static NET_PKT_OUT: AtomicU64 = AtomicU64::new(0);

#[cfg(net_offframe)]
static NEXT_TAG: AtomicU32 = AtomicU32::new(1);

#[cfg(net_offframe)]
static UNCLAIMED: SpinLock<VecDeque<Vec<u8>>> = SpinLock::new(VecDeque::new());

#[cfg(net_offframe)]
pub fn init_net_channels(netd_task: u64) -> (u64, u64, u64, u64) {
    let calls = create(netd_task);
    let replies = create(netd_task);
    let pkt_in = create(netd_task);
    let pkt_out = create(netd_task);
    NET_CALLS.store(calls, Ordering::Relaxed);
    NET_REPLIES.store(replies, Ordering::Relaxed);
    NET_PKT_IN.store(pkt_in, Ordering::Relaxed);
    NET_PKT_OUT.store(pkt_out, Ordering::Relaxed);
    for channel in [calls, replies] {
        kernel_send(channel, Vec::new());
        kernel_pop(channel);
        if let Some(queue) = QUEUES.lock().get_mut(&channel) {
            queue.queue.reserve(8);
        }
    }
    (calls, replies, pkt_in, pkt_out)
}

#[cfg(net_offframe)]
pub fn net_call(call: NetCall) -> NetReply {
    let calls = NET_CALLS.load(Ordering::Relaxed);
    let replies = NET_REPLIES.load(Ordering::Relaxed);
    if calls == 0 || replies == 0 {
        return NetReply::Err(NetError::NoCard);
    }
    let tag = NEXT_TAG.fetch_add(1, Ordering::Relaxed);
    let mut message = Vec::new();
    wire::encode_call(&call, tag, &mut message);
    if !kernel_send(calls, message) {
        return NetReply::Err(NetError::NoCard);
    }
    let deadline = sched::ticks() + 30 * sched::TICK_HZ;
    loop {
        if let Some(reply) = claim_reply(replies, tag) {
            return reply;
        }
        if sched::ticks() >= deadline {
            return NetReply::Err(NetError::TimedOut);
        }
        sched::yield_now();
    }
}

#[cfg(net_offframe)]
fn claim_reply(replies: u64, tag: u32) -> Option<NetReply> {
    let mut unclaimed = UNCLAIMED.lock();
    while let Some(raw) = kernel_pop(replies) {
        unclaimed.push_back(raw);
    }
    let mut hit = None;
    for (index, raw) in unclaimed.iter().enumerate() {
        if let Some((found, _)) = wire::decode_reply(raw)
            && found == tag
        {
            hit = Some(index);
            break;
        }
    }
    let raw = unclaimed.remove(hit?)?;
    wire::decode_reply(&raw).map(|(_, reply)| reply)
}


fn neg(err: AbiError) -> i64 {
    -(err.errno() as i64)
}

pub fn sys_ipc_send(frame: &TrapFrame) -> i64 {
    let (id, ptr, len) = (frame.rdi, frame.rsi, frame.rdx);
    let packet = id == NET_PKT_OUT.load(Ordering::Relaxed);
    let cap = if packet { FRAME_CAP } else { MSG_CAP };
    let len = len.min(cap as u64) as usize;
    if len == 0 {
        return neg(AbiError::InvalidArgument);
    }
    if ensure_access(id, sched::current_id()).is_err() {
        return neg(AbiError::AccessDenied);
    }
    let mut stage = vec![0u8; len];
    let copied = user::copy_from_user(ptr, &mut stage[..len]);
    if copied != len {
        return neg(AbiError::InvalidArgument);
    }
    if id == NET_PKT_OUT.load(Ordering::Relaxed) {
        return match virtio_net_send(&stage) {
            Ok(()) => 0,
            Err(_) => neg(AbiError::Io),
        };
    }
    if kernel_send(id, stage) {
        0
    } else {
        neg(AbiError::NoSuchEntry)
    }
}

pub fn sys_ipc_recv(frame: &TrapFrame) -> i64 {
    let (id, ptr, cap, timeout_ms) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    if ensure_access(id, sched::current_id()).is_err() {
        return neg(AbiError::AccessDenied);
    }
    let cap = cap.min(MSG_CAP as u64) as usize;
    let deadline = if timeout_ms == 0 {
        u64::MAX
    } else {
        sched::ticks().saturating_add(timeout_ms.saturating_mul(sched::TICK_HZ) / 1000)
    };
    if id == NET_PKT_IN.load(Ordering::Relaxed) {
        if cap == 0 || cap > FRAME_CAP {
            return neg(AbiError::InvalidArgument);
        }
        let mut stage = [0u8; FRAME_CAP];
        let buf = &mut stage[..cap];
        loop {
            if let Some(got) = virtio_net_recv(buf) {
                let moved = user::copy_to_user(ptr, &buf[..got]);
                if moved != got {
                    return neg(AbiError::InvalidArgument);
                }
                return got as i64;
            }
            if sched::ticks() >= deadline {
                return neg(AbiError::TimedOut);
            }
            sched::yield_now();
        }
    }
    loop {
        let Some(message) = kernel_pop(id) else {
            if sched::ticks() >= deadline {
                return neg(AbiError::TimedOut);
            }
            sched::yield_now();
            continue;
        };
        let take = message.len().min(cap);
        let moved = user::copy_to_user(ptr, &message[..take]);
        if moved != take {
            return neg(AbiError::InvalidArgument);
        }
        return take as i64;
    }
}
