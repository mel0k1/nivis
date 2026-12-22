//! The namespaces ray: pid, uts and mount spaces - the container's
//! walls.
//!
//! Roadmap phase 8. A Linux container is a fork whose child left some
//! global registries behind: its own pid numbering, its own hostname,
//! its own mount table. Nivis draws the same three walls, lighter:
//!
//! - [`PidNs`] - a pid namespace numbers its members from 1 and
//!   translates every pid a member sees: `getpid`, `getppid`, `kill`
//!   and `/proc` all speak the local numbering, and a pid from outside
//!   the wall does not resolve at all. The root namespace is the
//!   identity: no table, no translation, the phase 4 behavior.
//! - [`UtsNs`] - one hostname per namespace, what `uname` reports and
//!   `sethostname` rewrites.
//! - [`MntNs`] - a mount overlay: mounts made inside the namespace
//!   layer on top of the shared base table and vanish with the
//!   namespace, while the base stays exactly as the boot left it.
//!
//! A process carries the triplet in its registry entry (`Proc::ns`);
//! `fork` inherits it, `clone` with the `NEW*` flags swaps the flagged
//! dimensions for fresh ones. Locking: leaf spinlocks in task context
//! only, the registry rule - the mount overlay is taken inside the
//! VFS dispatch (never the other way round), so no cycle exists.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_core::frame::sync::SpinLock;

use crate::vfs::FileSystem;

/// The longest hostname a namespace carries, the utsname field width.
const HOSTNAME_CAP: usize = 64;

/// A pid namespace: its own counter and the two-way translation
/// between global task ids and namespace-local pids.
///
/// Members register on creation and unregister on death, so the maps
/// hold exactly the live processes. The root namespace (id 0) never
/// registers anyone - local is global there, and every lookup is the
/// identity.
pub struct PidNs {
    /// The namespace's serial; 0 marks the root.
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

    /// The root namespace: identity translation, no members listed.
    pub fn is_root(&self) -> bool {
        self.id == 0
    }

    /// Admits a process to the namespace and returns its local pid.
    /// The first member comes out as 1, the pid-ns initializer rule.
    pub fn register(&self, global: u64) -> u64 {
        let local = self.next.fetch_add(1, Ordering::Relaxed);
        self.by_global.lock().insert(global, local);
        self.by_local.lock().insert(local, global);
        local
    }

    /// Removes a dead process from the numbering.
    pub fn unregister(&self, global: u64) {
        if let Some(local) = self.by_global.lock().remove(&global) {
            self.by_local.lock().remove(&local);
        }
    }

    /// The pid a member sees for itself or a namespace-mate; the
    /// identity in the root namespace.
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

    /// The global task id a local pid names, `None` when the pid does
    /// not resolve inside this namespace - the wall holding.
    pub fn global_of(&self, local: u64) -> Option<u64> {
        if self.is_root() {
            return proc_id_exists(local).then_some(local);
        }
        self.by_local.lock().get(&local).copied()
    }

    /// The live members as `(global, local)`, local ascending - the
    /// `/proc` listing of a namespace.
    pub fn members(&self) -> Vec<(u64, u64)> {
        self.by_local
            .lock()
            .iter()
            .map(|(&local, &global)| (global, local))
            .collect()
    }
}

/// True when the global id names a live process at all - the root
/// namespace's membership test, straight off the registry.
fn proc_id_exists(global: u64) -> bool {
    crate::proc::snapshot(global).is_some()
}

/// A uts namespace: one hostname, `uname`'s nodename field.
pub struct UtsNs {
    hostname: SpinLock<String>,
}

impl UtsNs {
    fn new(default: &str) -> Arc<Self> {
        Arc::new(Self {
            hostname: SpinLock::new(String::from(default)),
        })
    }

    /// The hostname as `uname` serves it.
    pub fn hostname(&self) -> String {
        self.hostname.lock().clone()
    }

    /// Replaces the hostname; anything past [`HOSTNAME_CAP`] is a
    /// refusal the syscall layer reports as `EINVAL`.
    pub fn set_hostname(&self, name: &str) -> Result<(), ()> {
        if name.is_empty() || name.len() > HOSTNAME_CAP {
            return Err(());
        }
        *self.hostname.lock() = String::from(name);
        Ok(())
    }
}

/// A mount namespace: the overlay this namespace's `mount` calls land
/// on. The shared base table stays untouched - a mount made inside
/// the wall dies with the wall.
pub struct MntNs {
    table: SpinLock<BTreeMap<String, Arc<dyn FileSystem>>>,
}

impl MntNs {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            table: SpinLock::new(BTreeMap::new()),
        })
    }

    /// Mounts `fs` at `path`; overmounting an existing overlay point
    /// is refused, the base table's rule.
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

    /// Removes the overlay mount at `path`.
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

    /// The deepest overlay mount covering `path`, if any. The VFS
    /// dispatch consults this after the base table.
    pub fn covering(&self, path: &str) -> Option<(String, Arc<dyn FileSystem>)> {
        let table = self.table.lock();
        table
            .iter()
            .filter(|(mount, _)| crate::vfs::covers_path(mount, path))
            .max_by_key(|(mount, _)| mount.len())
            .map(|(mount, fs)| (mount.clone(), fs.clone()))
    }
}

/// One process's namespace triplet. `root` marks the triplet the boot
/// itself runs under: its mounts land on the shared base table, its
/// pids need no translation. Any `clone` with a `NEW*` flag hands the
/// child a non-root triplet, the flagged dimensions fresh.
#[derive(Clone)]
pub struct Namespaces {
    /// The pid wall: numbering and translation.
    pub pid: Arc<PidNs>,
    /// The hostname space.
    pub uts: Arc<UtsNs>,
    /// The mount overlay, empty until the namespace mounts something.
    pub mnt: Arc<MntNs>,
    /// True only for the boot's own triplet.
    pub root: bool,
}

/// The boot's namespace, built once at init.
static ROOT: SpinLock<Option<Arc<Namespaces>>> = SpinLock::new(None);

/// The serial the next non-root namespace takes.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Builds the root namespace: hostname `nivis`, identity pids.
pub fn init() {
    *ROOT.lock() = Some(Arc::new(Namespaces {
        pid: PidNs::new(0),
        uts: UtsNs::new("nivis"),
        mnt: MntNs::new(),
        root: true,
    }));
}

/// The boot's namespace triplet.
pub fn root() -> Arc<Namespaces> {
    ROOT.lock()
        .as_ref()
        .expect("namespaces initialized")
        .clone()
}

/// Builds the child's triplet from the parent's and the `clone` flag
/// word: each `NEW*` bit swaps that dimension for a fresh one, the
/// rest ride along. The result is never the root triplet - a clone
/// that asked for any namespace has left the boot's registries.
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
            // The child starts with the hostname it would have seen -
            // a fresh wall, not a rewritten one.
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

/// The calling task's namespace, `None` for kernel threads - they own
/// no registry entry and run under the boot's registries by absence.
pub fn current() -> Option<Arc<Namespaces>> {
    crate::proc::ns_of(crate::sched::current_id())
}

/// The mount overlay the calling task sees, `None` for the root
/// namespace and for kernel threads - the VFS dispatch reads exactly
/// the base table in both cases.
pub fn current_mount_overlay() -> Option<Arc<MntNs>> {
    let ns = current()?;
    if ns.root {
        return None;
    }
    Some(ns.mnt.clone())
}

/// The pid a caller sees for a parent: 0 when the parent lives
/// outside the caller's pid namespace - Linux's answer too, and the
/// shape `ps`'s PPid column expects at the wall.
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

/// Grows every allocation the namespace machinery makes once, before
/// any ktest heap baseline: the pid maps, an overlay table, a
/// hostname rewrite - all against a throwaway namespace the caller
/// supplies the throwaway filesystem for.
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
    // The container shape: a fresh trio from the clone flags, its
    // member numbering, an overlay mount and a hostname rewrite -
    // every block the first real container allocates, grown here
    // before any ktest baseline.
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
