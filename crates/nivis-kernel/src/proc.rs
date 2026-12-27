//! The process registry: everything a ring-3 task owns beyond its page
//! tables - file descriptors, working directory, heap breaks, the
//! signal state and the argv `/proc` serves from.
//!
//! Roadmap phase 4, part 2. The scheduler's `Task` stays a bare thread:
//! identity, stacks, parked frame. This registry holds the per-process
//! state the syscall layer serves `open`, `read`, `fork` and friends
//! from, keyed by the same task ids the scheduler hands out.
//!
//! Locking: a plain spinlock, task context only - the syscall dispatcher
//! runs preemptible (interrupts on), so waiters always make progress.
//! Nothing here is touched from interrupt handlers.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

use crate::vfs::VfsNode;

/// Where a descriptor points: the console, a VFS node handle, or a
/// kernel net socket.
#[derive(Clone)]
pub enum Fd {
    /// The serial console, split read-only (fd 0) and write-only (1, 2).
    Console { readable: bool, writable: bool },
    /// A kernel socket: `stream` picks TCP against the net ray's TCP
    /// table, datagram picks UDP. The slot id is the registry index.
    Socket { stream: bool, slot: usize },
    /// An opened file or directory behind the VFS ray, with its cursor.
    /// The handle keeps its backend alive even if the mount moves.
    File {
        node: Arc<dyn VfsNode>,
        offset: u64,
        writable: bool,
        append: bool,
    },
    /// The read half of an anonymous pipe; EOF when every writer fell.
    PipeReader(crate::pipes::PipeReader),
    /// The write half of an anonymous pipe; the last drop is the EOF
    /// event the readers wait for.
    PipeWriter(crate::pipes::PipeWriter),
    /// An epoll instance: the shared handle behind `dup`, freed when
    /// the last descriptor holding it closes.
    Epoll(Arc<crate::epoll::Instance>),
}

/// One process's kernel-visible state.
///
/// `Clone` exists for `fork`: the child inherits every field but the
/// pending signals, which the syscall layer clears after cloning - a
/// signal aimed at the parent must not murder the child, the POSIX
/// rule. Cloning the whole entry replaces the field-by-field tuple
/// snapshot the first `fork` hand-rolled.
#[derive(Clone)]
pub struct Proc {
    /// Descriptors by slot; `None` is a closed slot. 0-2 are the console.
    pub fds: Vec<Option<Fd>>,
    /// Current working directory, absolute without the leading slash
    /// (the root is the empty string) - the form ramfs resolves from.
    pub cwd: String,
    /// The program break: the first byte past the heap's mapped pages.
    pub brk: u64,
    /// The break's floor: the initial value the loader handed over.
    /// `brk` never moves below this, the image lives there.
    pub brk_floor: u64,
    /// Top of the mmap region: anonymous mappings grow down from just
    /// below the stack, so the highest mmap address never meets `brk`.
    pub mmap_top: u64,
    /// Blocked signals, one bit per signal number: bit `sig - 1`.
    /// `SIGKILL` and `SIGSTOP` never set - the sig ray strips them,
    /// the way Linux silently ignores attempts to block them.
    pub blocked: u64,
    /// Signals that arrived while blocked and wait for an unblock.
    /// Not inherited by `fork` children; cleared when the process dies.
    pub pending: u64,
    /// The argv `execve` installed - the raw material `/proc` serves
    /// through `cmdline` and `status`. Empty until the first `execve`
    /// for tasks spawned without one.
    pub argv: Vec<String>,
    /// The namespace triplet: pid numbering, hostname, mount overlay.
    /// Inherited by `fork`; `clone` with the `NEW*` flags swaps the
    /// flagged dimensions for fresh ones (`ns::fork_namespaces`).
    pub ns: Arc<crate::ns::Namespaces>,
    /// The chroot jail: canonical prefix every resolved path wears.
    /// Empty for processes at the boot's root. `..` cannot climb out -
    /// the canonicalizer lands at the jail root, not the real one.
    pub root: String,
    /// The address-space ceiling in bytes, `RLIMIT_AS`. `u64::MAX`
    /// means unbounded; growth past the limit answers with SIGKILL.
    pub limit_as_bytes: u64,
}

/// Per-process state by scheduler task id.
static PROCS: SpinLock<BTreeMap<u64, Proc>> = SpinLock::new(BTreeMap::new());

/// Ceiling on open descriptors per process; musl asks for a limit of
/// 1024 but opens nowhere near that. Keeping the table small keeps the
/// `fork` clone cheap.
pub const MAX_FDS: usize = 64;

/// Creates the process entry for a freshly spawned task: three console
/// descriptors, cwd at the root, heap break and mmap region top from
/// the loader - the top sits lower than the stack when the image
/// carries an ELF interpreter. `argv` feeds `/proc` - pass what the
/// spawner handed the loader.
pub fn create(id: u64, brk: u64, mmap_top: u64, argv: Vec<String>) {
    let mut procs = PROCS.lock();
    procs.insert(
        id,
        Proc {
            fds: vec_of_console(),
            cwd: String::new(),
            brk,
            brk_floor: brk,
            mmap_top,
            blocked: 0,
            pending: 0,
            argv,
            ns: crate::ns::root(),
            root: String::new(),
            limit_as_bytes: u64::MAX,
        },
    );
}

/// Inserts a fully-formed entry - the `fork` child's cloned state -
/// under an id the scheduler reserved up front.
pub fn create_cloned(id: u64, proc: Proc) {
    let mut procs = PROCS.lock();
    procs.insert(id, proc);
}

/// Removes the entry of a dead process, taking it out of its pid
/// namespace's numbering on the way - the `/proc` listing and every
/// local-pid lookup stop seeing it the moment it dies.
pub fn release(id: u64) {
    let mut procs = PROCS.lock();
    if let Some(entry) = procs.remove(&id) {
        entry.ns.pid.unregister(id);
    }
}

/// The entry cloned out of the table, `fork`'s starting point and the
/// procfs renderer's read-only window. `None` when no such process -
/// also the registry's definition of "is a process at all": kernel
/// threads own no entry and stay out of `kill`'s reach.
pub fn snapshot(id: u64) -> Option<Proc> {
    PROCS.lock().get(&id).cloned()
}

/// The task's namespace triplet, cloned out of its entry.
pub fn ns_of(id: u64) -> Option<Arc<crate::ns::Namespaces>> {
    with(id, |p| p.ns.clone())
}

/// Every live process as the calling task's pid namespace spells it:
/// `(global, local)` pairs, local ascending - the `/proc` root's raw
/// material. Kernel threads see an empty listing, as before.
pub fn ids_in_current_ns() -> Vec<(u64, u64)> {
    let Some(ns) = ns_of(crate::sched::current_id()) else {
        return Vec::new();
    };
    if ns.pid.is_root() {
        ids().into_iter().map(|global| (global, global)).collect()
    } else {
        ns.pid.members()
    }
}

/// Every process id, ascending - the procfs root's directory listing.
pub fn ids() -> Vec<u64> {
    PROCS.lock().keys().copied().collect()
}

/// Pre-allocates the registry's one permanent node.
///
/// A BTreeMap keeps its node once grown, empty or not. Warming it at
/// boot - before any ktest heap baseline - makes it permanent kernel
/// infrastructure, the same way the scheduler's task table reserve is.
pub fn warm_up() {
    create(u64::MAX, 0, 0, Vec::new());
    release(u64::MAX);
}

/// Runs `f` with mutable access to the process's state.
pub fn with<R>(id: u64, f: impl FnOnce(&mut Proc) -> R) -> Option<R> {
    let mut procs = PROCS.lock();
    procs.get_mut(&id).map(f)
}

/// The console triplet: stdin readable, stdout and stderr writable.
fn vec_of_console() -> Vec<Option<Fd>> {
    vec![
        Some(Fd::Console {
            readable: true,
            writable: false,
        }),
        Some(Fd::Console {
            readable: false,
            writable: true,
        }),
        Some(Fd::Console {
            readable: false,
            writable: true,
        }),
    ]
}

/// Lowest free descriptor slot, from 0: POSIX hands out the minimum,
/// and shells lean on it - ash closes fd 0 before a redirect and
/// expects the next open to land exactly there.
pub fn next_fd(proc: &Proc) -> Option<usize> {
    (0..MAX_FDS).find(|&slot| proc.fds.get(slot).is_none_or(|entry| entry.is_none()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_triplet_and_fd_scan() {
        let mut proc = Proc {
            fds: vec_of_console(),
            cwd: String::new(),
            brk: 0,
            brk_floor: 0,
            mmap_top: 0,
            blocked: 0,
            pending: 0,
            argv: Vec::new(),
            ns: crate::ns::root(),
            root: String::new(),
            limit_as_bytes: u64::MAX,
        };
        assert_eq!(next_fd(&proc), Some(3));
        proc.fds.push(None);
        proc.fds.push(None);
        proc.fds.push(Some(Fd::Console {
            readable: true,
            writable: false,
        }));
        assert_eq!(next_fd(&proc), Some(3));
        proc.fds[3] = Some(Fd::Console {
            readable: true,
            writable: false,
        });
        proc.fds[4] = Some(Fd::Console {
            readable: true,
            writable: false,
        });
        proc.fds[5] = None;
        assert_eq!(next_fd(&proc), Some(5));
    }
}
