//! The procfs ray: `/proc` as a filesystem backend, generated on
//! demand.
//!
//! Roadmap phase 5, part 4. Nothing here is stored: every lookup
//! renders the process state the registry and scheduler hold right
//! now, so a read always describes the process that owns it. The
//! backend plugs into the VFS mount table the way ext2 did - the
//! syscall layer never learns `/proc` exists; `open`, `read`,
//! `getdents64` and `stat` work on it through the same `VfsNode`
//! handles.
//!
//! # Layout
//!
//! The minimum the phase asks for and a real shell touches:
//!
//! - `/proc` - the root, one `<pid>` directory per live process plus
//!   `self`
//! - `/proc/self` - the calling process's directory. Linux mounts a
//!   symlink whose target changes per reader; nivis resolves the
//!   caller right in `lookup`, which runs in the caller's task
//!   context, so every process sees its own records through `self` -
//!   the observable behavior without a link that would lie once its
//!   reading process died
//! - `/proc/<pid>/cmdline` - the argv `execve` installed, NUL-
//!   separated, no trailing newline
//! - `/proc/<pid>/status` - `Name`, `State`, `Pid`, `PPid`,
//!   `Threads: 1`: the columns `ps`, `top` and every wait-loop grep
//!   reach for first
//!
//! Writes refuse with `EROFS` the way ext2 does. Locking stays in the
//! registry's pattern: the renderer clones the state out under each
//! lock, then formats outside it; lookups run in preemptible task
//! context. A pid that exits between listing and open answers
//! `NotFound`, the same race Linux surfaces.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::proc;
use crate::sched;
use crate::sig;
use crate::vfs::{DT_DIR, DT_REG, FileSystem, FileType, VfsError, VfsNode, write_dirent};

/// Node numbers `/proc` reports through `stat`: the root plus the
/// per-process files carved from the pid. Stability across calls is
/// what `ls` cares about, uniqueness is what it checks.
const ROOT_INO: u64 = 1;
/// The boot facts file's node number: fixed, outside the pid carving.
const BOOT_INO: u64 = 2;

/// A rendered file: content frozen at open time, the way `/proc` reads
/// behave - a long `cat` on a dying process still sees a consistent
/// snapshot.
struct ProcFile {
    content: Vec<u8>,
    ino: u64,
}

/// A directory whose entry list was rendered at open time: the procfs
/// root (`self` plus the live pids) or one pid's pair of files.
struct DirNode {
    names: Vec<String>,
    types: Vec<u8>,
    ino: u64,
}

impl DirNode {
    /// The procfs root, rendered now: the boot facts file, `self`,
    /// then pids ascending.
    fn root() -> Self {
        let mut names = vec![String::from("bootinfo"), String::from("self")];
        let mut types = vec![DT_REG, DT_DIR];
        // The caller's pid namespace spells the listing: local pids of
        // its members only, the wall holding for `ls /proc`.
        names.extend(
            proc::ids_in_current_ns()
                .iter()
                .map(|(_, local)| format!("{local}")),
        );
        types.resize(names.len(), DT_DIR);
        Self {
            names,
            types,
            ino: ROOT_INO,
        }
    }

    /// One process's directory: the two files it serves.
    fn pid(pid: u64) -> Self {
        Self {
            names: vec![String::from("cmdline"), String::from("status")],
            types: vec![DT_REG, DT_REG],
            ino: file_ino(pid, 2),
        }
    }
}

/// The procfs backend: one instance, mounted at `/proc` at boot.
pub struct ProcFs;

impl FileSystem for ProcFs {
    fn lookup(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
        if path.is_empty() {
            return Ok(Arc::new(DirNode::root()));
        }
        // The boot facts file: no pid in the path, rendered from the
        // snapshot the boot recorded. Namespace-independent on purpose
        // - the firmware is one fact no wall can rename.
        if path == "bootinfo" {
            return Ok(Arc::new(ProcFile {
                ino: BOOT_INO,
                content: bootinfo_bytes(),
            }));
        }
        let (head, rest) = match path.split_once('/') {
            Some((head, rest)) => (head, rest),
            None => (path, ""),
        };
        // The pid in the path is the CALLER's namespace's: translated
        // to the global id the registry serves. A local pid across the
        // wall does not resolve - NotFound, not the process.
        let ns = proc::ns_of(sched::current_id());
        let (global, local) = match head {
            // `self` runs in the caller's context, so the caller's id
            // is the right target - see the module header.
            "self" => {
                let global = sched::current_id();
                let local = ns.as_ref().map_or(global, |n| n.pid.local_of(global));
                (global, local)
            }
            head => {
                let local = head.parse::<u64>().map_err(|_| VfsError::NotFound)?;
                let global = ns
                    .as_ref()
                    .and_then(|n| n.pid.global_of(local))
                    .ok_or(VfsError::NotFound)?;
                (global, local)
            }
        };
        let Some(entry) = proc::snapshot(global) else {
            return Err(VfsError::NotFound);
        };
        // The node numbers and the status `Pid:` column speak the
        // caller's local pid, so `ps` inside a namespace reads its own.
        match rest {
            "" => Ok(Arc::new(DirNode::pid(local))),
            "cmdline" => Ok(Arc::new(ProcFile {
                ino: file_ino(local, 0),
                content: sig::cmdline_bytes(&entry.argv),
            })),
            "status" => Ok(Arc::new(ProcFile {
                ino: file_ino(local, 1),
                content: status_bytes(local, &entry.argv),
            })),
            _ => Err(VfsError::NotFound),
        }
    }

    fn create(&self, _path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn mkdir(&self, _path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn unlink(&self, _path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn rename(&self, _old: &str, _new: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
}

/// The per-pid file node number: two files per pid, carved from the
/// pid so `stat` pairs stay stable while the tree regenerates.
fn file_ino(pid: u64, slot: u64) -> u64 {
    pid * 16 + slot + 3
}

/// `/proc/<pid>/status`, the columns `ps` reaches for first. The
/// numbers come straight from the scheduler: state letter, parent,
/// the one thread every nivis process carries.
fn status_bytes(pid: u64, argv: &[String]) -> Vec<u8> {
    let (state, parent) = match sched::describe(pid) {
        Some(info) => (info.state, info.parent),
        // The registry entry existed at lookup time; the task table
        // should always agree. A missing task reads as a zombie - the
        // state a dying process wears while its entry lingers.
        None => ("Z (zombie)", 0),
    };
    let mut text = String::new();
    text.push_str("Name:\t");
    text.push_str(sig::status_name(argv));
    text.push('\n');
    text.push_str("State:\t");
    text.push_str(state);
    text.push('\n');
    text.push_str(&format!("Pid:\t{pid}\n"));
    text.push_str(&format!("PPid:\t{parent}\n"));
    text.push_str("Threads:\t1\n");
    text.into_bytes()
}

/// `/proc/bootinfo`, the boot facts a ring-3 panel reads: firmware,
/// bootloader, usable memory, framebuffer, and one `storage:` line per
/// block device the drivers probed. Rendered live at every read, the
/// procfs way - a driver that probes later shows up on the next read.
/// The fetch applet prints these lines as its info column, so the
/// panel grows new drivers without growing itself.
fn bootinfo_bytes() -> Vec<u8> {
    let mut text = String::new();
    let _ = crate::banner::facts(|facts| {
        let Some(facts) = facts else {
            text.push_str("firmware: unknown\n");
            return;
        };
        text.push_str("firmware: ");
        text.push_str(&facts.firmware);
        text.push('\n');
        if facts.bootloader_name.is_empty() {
            text.push_str("bootloader: unknown\n");
        } else {
            text.push_str("bootloader: ");
            text.push_str(&facts.bootloader_name);
            text.push(' ');
            text.push_str(&facts.bootloader_version);
            text.push('\n');
        }
        text.push_str(&format!("mem usable: {} MiB\n", facts.usable_mib));
        match facts.fb {
            Some((w, h, bpp)) => text.push_str(&format!("framebuffer: {w}x{h}x{bpp}\n")),
            None => text.push_str("framebuffer: none\n"),
        }
    });

    if let Some(drive) = nivis_core::frame::ata_drive() {
        text.push_str(&format!(
            "storage: ata '{}' {} sectors\n",
            drive.model(),
            drive.sectors
        ));
    }
    if let Some(sectors) = nivis_core::frame::virtio_blk_sectors() {
        text.push_str(&format!("storage: virtio-blk {sectors} sectors\n"));
    }
    if let Some(sectors) = nivis_core::frame::nvme_sectors() {
        let model = nivis_core::frame::nvme_model().unwrap_or_default();
        text.push_str(&format!("storage: nvme '{model}' {sectors} sectors\n"));
    }
    if let Some(sectors) = nivis_core::frame::ahci_sectors() {
        let model = nivis_core::frame::ahci_model().unwrap_or_default();
        text.push_str(&format!("storage: ahci '{model}' {sectors} sectors\n"));
    }
    text.into_bytes()
}

impl VfsNode for ProcFile {
    fn kind(&self) -> FileType {
        FileType::File
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn size(&self) -> u64 {
        self.content.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let start = offset.min(self.content.len() as u64) as usize;
        let take = buf.len().min(self.content.len() - start);
        buf[..take].copy_from_slice(&self.content[start..start + take]);
        Ok(take)
    }
    fn write_at(&self, _offset: u64, _bytes: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn truncate(&self) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn readdir(&self, _index: u64, _out: &mut [u8]) -> Result<(usize, u64), VfsError> {
        Err(VfsError::NotDirectory)
    }
    fn link_target(&self) -> Option<String> {
        None
    }
}

impl VfsNode for DirNode {
    fn kind(&self) -> FileType {
        FileType::Dir
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn size(&self) -> u64 {
        0
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::NotDirectory)
    }
    fn write_at(&self, _offset: u64, _bytes: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::NotDirectory)
    }
    fn truncate(&self) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn readdir(&self, index: u64, out: &mut [u8]) -> Result<(usize, u64), VfsError> {
        let mut written = 0;
        let mut cursor = index;
        for (position, name) in self.names.iter().enumerate().skip(index as usize) {
            let Some(step) = write_dirent(
                &mut out[written..],
                self.ino + position as u64,
                position as u64 + 1,
                self.types[position],
                name,
            ) else {
                break; // buffer full: a short read, the caller re-issues
            };
            written += step;
            cursor = position as u64 + 1;
        }
        Ok((written, cursor))
    }
    fn link_target(&self) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_columns_match_the_linux_shape() {
        let argv: Vec<String> = ["/bin/busybox".into()].to_vec();
        let text = String::from_utf8(status_bytes(7, &argv)).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "Name:\tbusybox");
        assert!(lines[1].starts_with("State:\t"));
        assert_eq!(lines[2], "Pid:\t7");
        assert!(lines[3].starts_with("PPid:\t"));
        assert_eq!(lines[4], "Threads:\t1");
    }

    #[test]
    fn file_inos_pair_per_pid_and_never_collide() {
        assert_eq!(file_ino(1, 0), 19);
        assert_eq!(file_ino(1, 1), 20);
        assert_eq!(file_ino(2, 0), 35);
        assert_ne!(file_ino(1, 1), file_ino(2, 0));
    }
}
