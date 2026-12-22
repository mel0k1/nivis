//! The IPC ray: message channels with rights between the frame and
//! off-frame rays.
//!
//! Roadmap phase 7, the message transport's foundation. A channel is
//! a FIFO of byte strings owned by exactly one task: the owner's
//! `send` and `recv` are syscalls, everyone else's are refused. The
//! frame itself is above the ceremony - its own code drops messages
//! into channels on behalf of the callers whose syscall it is
//! serving, and pops replies for the waiters it parked.
//!
//! The first real set of channels belongs to the net ray: the
//! kernel serializes `NetCall`s into the calls channel, the `netd`
//! process answers through the replies channel, and the packet pair
//! moves wire frames. The packet pair is a rights-guarded pipe, not
//! a queue: a send drops the frame straight onto the card, a recv
//! pumps the card while the caller parks - no double buffering on
//! the wire path. Blocking is the poll shape the kernel already
//! speaks - a receiver yields until a message lands, or the timeout
//! it asked for passes - so the tick keeps preempting everyone
//! throughout.
//!
//! Locking: the queue table is a plain spinlock, task context only -
//! the syscall dispatcher runs preemptible, so waiters always make
//! progress. Nothing here is touched from interrupt handlers.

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

/// One channel: owner and the messages waiting on it.
struct MsgQueue {
    owner: u64,
    queue: VecDeque<Vec<u8>>,
}

/// Channels by id. The map warms at boot - see `warm_up` - so
/// create/release cycles hand every byte back to the heap.
static QUEUES: SpinLock<BTreeMap<u64, MsgQueue>> = SpinLock::new(BTreeMap::new());

/// Channel ids are global and monotonic; 0 means "no such channel".
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Longest message one channel carries; a full-size read plus its
/// headers fits, a hostile length claim does not.
pub const MSG_CAP: usize = 64 * 1024;

/// Longest frame the packet channels carry: the stack's poll buffer
/// size. Wire bytes ride fixed stack buffers, never the heap - the
/// poll loops would otherwise churn an allocation per frame.
pub const FRAME_CAP: usize = 2048;

/// Pre-sizes the channel table the way the process registry does:
/// one permanent node before any ktest heap baseline, create/release
/// cycles after it return every byte.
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
    // The unclaimed pool's backing buffer grows with how many replies
    // pile up before their waiters claim them; give it its working
    // headroom here so no run-time growth ever counts as drift. The
    // pool only exists in the off-frame build.
    #[cfg(net_offframe)]
    UNCLAIMED.lock().reserve(32);
}

/// Creates a channel owned by `owner`; returns its global id.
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

/// Closes a channel and frees its messages. Open messages die with
/// it - the owner decides when nothing more can arrive.
pub fn release(id: u64) {
    QUEUES.lock().remove(&id);
}

/// The right the frame checks before any channel operation: only the
/// owning task may send or receive. `Ok` for the owner, refused
/// otherwise - the syscalls map the refusal to EACCES.
pub fn ensure_access(id: u64, task: u64) -> Result<(), ()> {
    QUEUES
        .lock()
        .get(&id)
        .filter(|queue| queue.owner == task)
        .map(|_| ())
        .ok_or(())
}

/// Trusted side: the frame drops bytes into a channel, no rights
/// ceremony - the message is kernel-built, not user memory.
pub fn kernel_send(id: u64, bytes: Vec<u8>) -> bool {
    let mut queues = QUEUES.lock();
    let Some(queue) = queues.get_mut(&id) else {
        return false;
    };
    queue.queue.push_back(bytes);
    true
}

/// Trusted side: pops one message, `None` when quiet.
pub fn kernel_pop(id: u64) -> Option<Vec<u8>> {
    QUEUES.lock().get_mut(&id)?.queue.pop_front()
}

/// Trusted side, blocking: yields until a message lands or the tick
/// deadline passes.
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

// ---- the net ray's channels ----
// The message transport only exists in the off-frame position; the
// in-frame build serves every call directly and leaves this machinery
// compiled out.

/// The net ray's four channels, registered at spawn: calls and
/// replies carry the serialized call surface, the packet pair moves
/// wire frames. All four are owned by the netd task.
#[cfg(net_offframe)]
static NET_CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(net_offframe)]
static NET_REPLIES: AtomicU64 = AtomicU64::new(0);
static NET_PKT_IN: AtomicU64 = AtomicU64::new(0);
static NET_PKT_OUT: AtomicU64 = AtomicU64::new(0);

/// Call tags, unique per waiter, matched against replies.
#[cfg(net_offframe)]
static NEXT_TAG: AtomicU32 = AtomicU32::new(1);

/// Replies that landed for other waiters, waiting their turn - FIFO
/// order preserved, each waiter picks its own tag.
#[cfg(net_offframe)]
static UNCLAIMED: SpinLock<VecDeque<Vec<u8>>> = SpinLock::new(VecDeque::new());

/// Creates the net ray's channel set, owned by the netd task;
/// returns (calls, replies, pkt_in, pkt_out) for its argv. The
/// control queues warm here - still boot time, before any ktest
/// heap baseline - so their backing buffers never count as drift.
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

/// The message transport of the net ray: serialize the call, drop it
/// in the calls channel, wait for the reply tagged ours. The caller
/// yields while waiting - the tick rotates whoever else is ready,
/// netd included, and netd is the one that moves the call forward.
#[cfg(net_offframe)]
pub fn net_call(call: NetCall) -> NetReply {
    let calls = NET_CALLS.load(Ordering::Relaxed);
    let replies = NET_REPLIES.load(Ordering::Relaxed);
    if calls == 0 || replies == 0 {
        // No netd: the position has no server. NoCard is the shape
        // the ABI layer already maps to a sane errno.
        return NetReply::Err(NetError::NoCard);
    }
    let tag = NEXT_TAG.fetch_add(1, Ordering::Relaxed);
    let mut message = Vec::new();
    wire::encode_call(&call, tag, &mut message);
    if !kernel_send(calls, message) {
        return NetReply::Err(NetError::NoCard);
    }
    // Thirty seconds: every call inside carries its own, shorter
    // deadline - this ceiling only guards against a dead netd.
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

/// Drains the replies channel into the unclaimed pool, then takes
/// the reply tagged `tag` if it is there.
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

// ---- the syscall surface ----

fn neg(err: AbiError) -> i64 {
    -(err.errno() as i64)
}

/// `nivis_ipc_send(chan, buf, len)`: the owner's send. The message
/// is copied out of user memory up front - a hostile pointer costs
/// an errno, never a panic.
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
        // The packet pipe: the frame drops straight onto the card.
        // No heap on the wire path - a frame fits the fixed stage
        // buffer, the card's own DMA buffers carry it from there.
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

/// `nivis_ipc_recv(chan, buf, cap, timeout_ms)`: the owner's
/// receive. Blocks by yielding until a message lands, or the timeout
/// (0 = forever) runs out and the caller gets ETIMEDOUT. On the
/// packet channel the wait itself pumps the card - the caller's park
/// is the driver's poll loop.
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
        // The packet pipe: pump the card into the caller's buffer
        // until a frame lands or the timeout answers. Fixed stage
        // buffer - the wire path never touches the heap.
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
