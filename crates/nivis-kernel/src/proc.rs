use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

use crate::vfs::VfsNode;

#[derive(Clone)]
pub enum Fd {
    Console { readable: bool, writable: bool },
    Socket { stream: bool, slot: usize },
    File {
        node: Arc<dyn VfsNode>,
        offset: u64,
        writable: bool,
        append: bool,
    },
    PipeReader(crate::pipes::PipeReader),
    PipeWriter(crate::pipes::PipeWriter),
    Epoll(Arc<crate::epoll::Instance>),
}

#[derive(Clone)]
pub struct Proc {
    pub fds: Vec<Option<Fd>>,
    pub cwd: String,
    pub brk: u64,
    pub brk_floor: u64,
    pub mmap_top: u64,
    pub blocked: u64,
    pub pending: u64,
    pub argv: Vec<String>,
    pub ns: Arc<crate::ns::Namespaces>,
    pub root: String,
    pub limit_as_bytes: u64,
}

static PROCS: SpinLock<BTreeMap<u64, Proc>> = SpinLock::new(BTreeMap::new());

pub const MAX_FDS: usize = 64;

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

pub fn create_cloned(id: u64, proc: Proc) {
    let mut procs = PROCS.lock();
    procs.insert(id, proc);
}

pub fn release(id: u64) {
    let mut procs = PROCS.lock();
    if let Some(entry) = procs.remove(&id) {
        entry.ns.pid.unregister(id);
    }
}

pub fn snapshot(id: u64) -> Option<Proc> {
    PROCS.lock().get(&id).cloned()
}

pub fn ns_of(id: u64) -> Option<Arc<crate::ns::Namespaces>> {
    with(id, |p| p.ns.clone())
}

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

pub fn ids() -> Vec<u64> {
    PROCS.lock().keys().copied().collect()
}

pub fn warm_up() {
    create(u64::MAX, 0, 0, Vec::new());
    release(u64::MAX);
}

pub fn with<R>(id: u64, f: impl FnOnce(&mut Proc) -> R) -> Option<R> {
    let mut procs = PROCS.lock();
    procs.get_mut(&id).map(f)
}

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
