use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_core::frame::sync::SpinLock;

use crate::vfs::FileSystem;

const HOSTNAME_CAP: usize = 64;

pub struct PidNs {
    pub id: u64,
    next: AtomicU64,
    by_global: SpinLock<BTreeMap<u64, u64>>,
    by_local: SpinLock<BTreeMap<u64, u64>>,
}

impl PidNs {
    fn new(id: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            next: AtomicU64::new(1),
            by_global: SpinLock::new(BTreeMap::new()),
            by_local: SpinLock::new(BTreeMap::new()),
        })
    }

    pub fn is_root(&self) -> bool {
        self.id == 0
    }

    pub fn register(&self, global: u64) -> u64 {
        let local = self.next.fetch_add(1, Ordering::Relaxed);
        self.by_global.lock().insert(global, local);
        self.by_local.lock().insert(local, global);
        local
    }

    pub fn unregister(&self, global: u64) {
        if let Some(local) = self.by_global.lock().remove(&global) {
            self.by_local.lock().remove(&local);
        }
    }

    pub fn local_of(&self, global: u64) -> u64 {
        if self.is_root() {
            return global;
        }
        self.by_global
            .lock()
            .get(&global)
            .copied()
            .unwrap_or(global)
    }

    pub fn global_of(&self, local: u64) -> Option<u64> {
        if self.is_root() {
            return proc_id_exists(local).then_some(local);
        }
        self.by_local.lock().get(&local).copied()
    }

    pub fn members(&self) -> Vec<(u64, u64)> {
        self.by_local
            .lock()
            .iter()
            .map(|(&local, &global)| (global, local))
            .collect()
    }
}

fn proc_id_exists(global: u64) -> bool {
    crate::proc::snapshot(global).is_some()
}

pub struct UtsNs {
    hostname: SpinLock<String>,
}

impl UtsNs {
    fn new(default: &str) -> Arc<Self> {
        Arc::new(Self {
            hostname: SpinLock::new(String::from(default)),
        })
    }

    pub fn hostname(&self) -> String {
        self.hostname.lock().clone()
    }

    pub fn set_hostname(&self, name: &str) -> Result<(), ()> {
        if name.is_empty() || name.len() > HOSTNAME_CAP {
            return Err(());
        }
        *self.hostname.lock() = String::from(name);
        Ok(())
    }
}

pub struct MntNs {
    table: SpinLock<BTreeMap<String, Arc<dyn FileSystem>>>,
}

impl MntNs {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            table: SpinLock::new(BTreeMap::new()),
        })
    }

    pub fn mount(&self, path: &str, fs: Arc<dyn FileSystem>) -> Result<(), crate::vfs::VfsError> {
        let key = crate::vfs::canonical_path(path);
        if key.is_empty() {
            return Err(crate::vfs::VfsError::BadPath);
        }
        let mut table = self.table.lock();
        if table.contains_key(&key) {
            return Err(crate::vfs::VfsError::AlreadyExists);
        }
        table.insert(key, fs);
        Ok(())
    }

    pub fn unmount(&self, path: &str) -> Result<(), crate::vfs::VfsError> {
        let key = crate::vfs::canonical_path(path);
        if key.is_empty() {
            return Err(crate::vfs::VfsError::BadPath);
        }
        self.table
            .lock()
            .remove(&key)
            .map(|_| ())
            .ok_or(crate::vfs::VfsError::NotFound)
    }

    pub fn covering(&self, path: &str) -> Option<(String, Arc<dyn FileSystem>)> {
        let table = self.table.lock();
        table
            .iter()
            .filter(|(mount, _)| crate::vfs::covers_path(mount, path))
            .max_by_key(|(mount, _)| mount.len())
            .map(|(mount, fs)| (mount.clone(), fs.clone()))
    }
}

#[derive(Clone)]
pub struct Namespaces {
    pub pid: Arc<PidNs>,
    pub uts: Arc<UtsNs>,
    pub mnt: Arc<MntNs>,
    pub root: bool,
}

static ROOT: SpinLock<Option<Arc<Namespaces>>> = SpinLock::new(None);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub fn init() {
    *ROOT.lock() = Some(Arc::new(Namespaces {
        pid: PidNs::new(0),
        uts: UtsNs::new("nivis"),
        mnt: MntNs::new(),
        root: true,
    }));
}

pub fn root() -> Arc<Namespaces> {
    ROOT.lock()
        .as_ref()
        .expect("namespaces initialized")
        .clone()
}

pub fn fork_namespaces(parent: &Namespaces, flags: u64) -> Arc<Namespaces> {
    use nivis_abi::syscall::clone_flag;
    let any_new = flags & (clone_flag::NEWNS | clone_flag::NEWUTS | clone_flag::NEWPID) != 0;
    if !any_new {
        return Arc::new(parent.clone());
    }
    Arc::new(Namespaces {
        pid: if flags & clone_flag::NEWPID != 0 {
            PidNs::new(NEXT_ID.fetch_add(1, Ordering::Relaxed))
        } else {
            parent.pid.clone()
        },
        uts: if flags & clone_flag::NEWUTS != 0 {
            UtsNs::new(&parent.uts.hostname())
        } else {
            parent.uts.clone()
        },
        mnt: if flags & clone_flag::NEWNS != 0 {
            MntNs::new()
        } else {
            parent.mnt.clone()
        },
        root: false,
    })
}

pub fn current() -> Option<Arc<Namespaces>> {
    crate::proc::ns_of(crate::sched::current_id())
}

pub fn current_mount_overlay() -> Option<Arc<MntNs>> {
    let ns = current()?;
    if ns.root {
        return None;
    }
    Some(ns.mnt.clone())
}

pub fn local_parent(parent_global: u64, ns: &Namespaces) -> u64 {
    if ns.pid.is_root() {
        return parent_global;
    }
    if ns.pid.by_global.lock().contains_key(&parent_global) {
        ns.pid.local_of(parent_global)
    } else {
        0
    }
}

pub fn warm_up(new_fs: fn() -> Arc<dyn FileSystem>) {
    let throwaway = Namespaces {
        pid: PidNs::new(NEXT_ID.fetch_add(1, Ordering::Relaxed)),
        uts: UtsNs::new("warmup"),
        mnt: MntNs::new(),
        root: false,
    };
    let member = throwaway.pid.register(u64::MAX);
    throwaway.pid.unregister(u64::MAX);
    let _ = member;
    let _ = throwaway.uts.set_hostname("warmup-hostname");
    let _ = throwaway.mnt.mount("warm", new_fs());
    let _ = throwaway.mnt.unmount("warm");
    let _ = throwaway.mnt.covering("warm/sub");
    let container = fork_namespaces(
        &throwaway,
        nivis_abi::syscall::clone_flag::SIGCHLD
            | nivis_abi::syscall::clone_flag::NEWNS
            | nivis_abi::syscall::clone_flag::NEWUTS
            | nivis_abi::syscall::clone_flag::NEWPID,
    );
    let _ = container.pid.register(u64::MAX - 1);
    container.pid.unregister(u64::MAX - 1);
    let _ = container.uts.set_hostname("warmup-cell");
    let _ = container.mnt.mount("warm/tmp", new_fs());
    let _ = container.mnt.unmount("warm/tmp");
    let plain = fork_namespaces(&throwaway, 0);
    drop(plain);
    drop(container);
}
