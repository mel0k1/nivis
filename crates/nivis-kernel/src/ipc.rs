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
//! The first real pair of channels belongs to the net ray: the
//! kernel serializes `NetCall`s into one side, the `netd` process
//! answers through the other. Blocking is the poll shape the kernel
//! already speaks - a receiver yields until a message lands - so the
//! tick keeps preempting everyone throughout.
//!
//! Locking: the queue table is a plain spinlock, task context only -
//! the syscall dispatcher runs preemptible, so waiters always make
//! progress. Nothing here is touched from interrupt handlers.

use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_abi::error::AbiError;
use nivis_core::frame::idt::TrapFrame;
use nivis_core::frame::sync::SpinLock;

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

// ---- the syscall surface ----

fn neg(err: AbiError) -> i64 {
    -(err.errno() as i64)
}

/// `nivis_ipc_send(chan, buf, len)`: the owner's send. The message
/// is copied out of user memory up front - a hostile pointer costs
/// an errno, never a panic.
pub fn sys_ipc_send(frame: &TrapFrame) -> i64 {
    let (id, ptr, len) = (frame.rdi, frame.rsi, frame.rdx);
    let len = len.min(MSG_CAP as u64) as usize;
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
    if kernel_send(id, stage) {
        0
    } else {
        neg(AbiError::NoSuchEntry)
    }
}

/// `nivis_ipc_recv(chan, buf, cap)`: the owner's receive. Blocks by
/// yielding until a message lands; returns the bytes received.
pub fn sys_ipc_recv(frame: &TrapFrame) -> i64 {
    let (id, ptr, cap) = (frame.rdi, frame.rsi, frame.rdx);
    if ensure_access(id, sched::current_id()).is_err() {
        return neg(AbiError::AccessDenied);
    }
    let cap = cap.min(MSG_CAP as u64) as usize;
    loop {
        let Some(message) = kernel_pop(id) else {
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
