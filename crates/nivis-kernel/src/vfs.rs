//! The VFS ray: one language for every filesystem the kernel will ever
//! carry.
//!
//! Roadmap phase 5, part 1. Until now the syscall layer spoke ramfs
//! directly - node ids, a global tree, no seam to hang a second
//! filesystem on. This module draws that seam: two traits describe
//! what a filesystem is ([`FileSystem`], a tree that resolves paths)
//! and what an opened file is ([`VfsNode`], bytes and directories
//! behind a handle), and a mount table sends every path to the
//! filesystem that covers it. The ramfs is the first backend, mounted
//! at the root; ext2 in part 2 plugs in as a second one without the
//! syscall layer ever learning about it.
//!
//! Paths cross this module in one canonical form: absolute, split into
//! components, no leading slash - the root is the empty string. The
//! mount table keys are the same form, so dispatch is a longest-prefix
//! match at component boundaries: a mount at `tmp` serves `tmp/probe`
//! and `tmp` itself, never `tmpx`. The syscall layer joins `cwd` and
//! the user path with [`join`] first; kernel-internal callers pass
//! whatever they have and the canonicalization is idempotent.
//!
//! Like the ramfs, everything here is safe Rust in task context: the
//! mount table is a plain spinlock taken by preemptible syscall
//! handlers, and nothing is touched from interrupt handlers.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

/// Everything a path operation can answer with. The syscall layer maps
/// these onto Linux errno; nothing here leaks a backend's private
/// error vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsError {
    /// No node under that path.
    NotFound,
    /// A directory operation hit a file, or a file operation hit a dir.
    NotDirectory,
    /// The path already exists and the caller wanted exclusivity.
    AlreadyExists,
    /// A directory with children was asked to go away.
    NotEmpty,
    /// The path named a directory where only a file qualifies.
    IsDirectory,
    /// Path syntax no backend accepts (`..`, empty components).
    BadPath,
    /// The backend cannot serve the bytes: device trouble or an
    /// on-disk shape it does not understand.
    Io,
    /// The backend refuses changes - ext2 rides read-only for now.
    ReadOnly,
    /// The two paths of a move live under different mounts - POSIX
    /// spells it EXDEV.
    CrossDevice,
}

/// What a resolved node is - the three shapes every backend can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Byte content, read and written through the node handle.
    File,
    /// A child list, walked through [`VfsNode::readdir`].
    Dir,
    /// A stored path string, exposed by [`VfsNode::link_target`].
    Symlink,
}

/// An opened filesystem object: the handle every read, write and
/// directory walk rides on.
///
/// Handles are backend-owned (`Arc` around a backend-private struct),
/// so a descriptor holds its identity even if the mount table changes
/// underneath it - an open file survives its mount being replaced, the
/// way a Unix file descriptor does. Methods report [`VfsError`], not
/// backend errors.
pub trait VfsNode: Send + Sync {
    /// Which of the three shapes this node is.
    fn kind(&self) -> FileType;
    /// The backend's node number, surfaced as `st_ino` by `stat`.
    fn ino(&self) -> u64;
    /// File byte count; directories and symlinks report 0.
    fn size(&self) -> u64;
    /// Reads up to `buf.len()` bytes of a file from `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError>;
    /// Writes `bytes` at `offset`, growing the file as needed.
    fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<usize, VfsError>;
    /// Empties a file, the `O_TRUNC` half of `open`.
    fn truncate(&self) -> Result<(), VfsError>;
    /// Walks a directory's children into `linux_dirent64` records.
    /// `index` is the cursor of entries already consumed; the return
    /// is `(bytes_written, next_cursor)`.
    fn readdir(&self, index: u64, out: &mut [u8]) -> Result<(usize, u64), VfsError>;
    /// The path a symlink points at, `None` for anything else.
    fn link_target(&self) -> Option<String>;
}

/// A filesystem: a tree that resolves, creates and removes paths.
///
/// The mount table stores one of these per mount point. `path`
/// arguments are backend-relative - whatever the mount dispatch has
/// after stripping the mount prefix - so a backend never sees another
/// backend's mount points.
pub trait FileSystem: Send + Sync {
    /// Resolves `path` from this backend's root; symlinks are not
    /// followed (`lstat` needs the link itself).
    fn lookup(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError>;
    /// Opens the file at `path`, creating it when missing, with
    /// intermediate directories on the way - the `O_CREAT` shape the
    /// syscall layer forwards.
    fn create(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError>;
    /// Creates a directory at `path`, intermediate levels included.
    fn mkdir(&self, path: &str) -> Result<(), VfsError>;
    /// Deletes a file or an empty directory.
    fn unlink(&self, path: &str) -> Result<(), VfsError>;
    /// Moves `old` to `new` inside this backend, POSIX rename rules:
    /// a file target is replaced, a directory target must be empty,
    /// and nothing moves into its own subtree.
    fn rename(&self, old: &str, new: &str) -> Result<(), VfsError>;
}

/// The mount table: backend by mount point, root included.
///
/// Keys are canonical mount paths (`""` for the root, `tmp` for a
/// mount at `/tmp`). A `BTreeMap` keeps its internal node once grown,
/// so the boot warm-up grows it before any test baseline - after
/// that, mount and unmount cycles hand every byte back.
static MOUNTS: SpinLock<BTreeMap<String, Arc<dyn FileSystem>>> = SpinLock::new(BTreeMap::new());

/// Mounts the root filesystem, the one every path falls back to.
pub fn init(root: Arc<dyn FileSystem>) {
    let mut mounts = MOUNTS.lock();
    mounts.insert(String::new(), root);
}

/// Mounts `fs` at `path` (absolute; `/mnt`, `/tmp`). Overmounting an
/// existing mount point is refused: nothing in this kernel needs it
/// yet, and the refusal keeps `unmount` semantics unambiguous.
pub fn mount(path: &str, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
    let key = join("", path);
    let mut mounts = MOUNTS.lock();
    if key.is_empty() || mounts.contains_key(&key) {
        // The root is mounted once at boot; a second claim on it has no
        // meaning this kernel could honor.
        return Err(VfsError::AlreadyExists);
    }
    mounts.insert(key, fs);
    Ok(())
}

/// Removes the mount at `path`; the filesystem it covered shows
/// through again. The root never unmounts.
pub fn unmount(path: &str) -> Result<(), VfsError> {
    let key = join("", path);
    let mut mounts = MOUNTS.lock();
    if key.is_empty() {
        return Err(VfsError::BadPath);
    }
    mounts.remove(&key).map(|_| ()).ok_or(VfsError::NotFound)
}

/// The filesystem mounted exactly at `path`, mount dispatch aside.
/// Test introspection and diagnostics; resolution goes through
/// [`dispatch`].
pub fn mounted(path: &str) -> Option<Arc<dyn FileSystem>> {
    let key = join("", path);
    MOUNTS.lock().get(&key).cloned()
}

/// Finds the deepest mount covering `path` and strips its prefix.
///
/// Component-boundary matching keeps `tmp` from claiming `tmpx`; the
/// longest key wins, and the root (`""`) covers everything that no
/// deeper mount claims. The caller's mount namespace layers on top:
/// an overlay mount reaching deeper than the base's best takes the
/// path, so a container's `mount` lives and dies inside its wall.
/// `None` means no root is mounted - the window between kernel entry
/// and `init`, unreachable to userland.
fn dispatch(path: &str) -> Option<(Arc<dyn FileSystem>, String)> {
    let mounts = MOUNTS.lock();
    let mut best: Option<(&str, &Arc<dyn FileSystem>)> = None;
    for (mount, fs) in mounts.iter() {
        if covers(mount, path) && best.is_none_or(|(m, _)| mount.len() > m.len()) {
            best = Some((mount.as_str(), fs));
        }
    }
    let over = crate::ns::current_mount_overlay().and_then(|mnt| mnt.covering(path));
    let (mount, fs) = match (best, over) {
        (Some((bm, _bf)), Some((om, of))) if om.len() > bm.len() => (om, of),
        (Some((bm, bf)), _) => (bm.to_string(), bf.clone()),
        (None, Some((om, of))) => (om, of),
        (None, None) => return None,
    };
    Some((fs, relative_to(&mount, path)))
}

/// True when `mount` covers `path`: either it is the root, or the path
/// equals the mount or continues it at a `/` boundary.
fn covers(mount: &str, path: &str) -> bool {
    mount.is_empty()
        || path == mount
        || (path.len() > mount.len()
            && path.starts_with(mount)
            && path.as_bytes()[mount.len()] == b'/')
}

/// The part of `path` the mount does not claim: everything after the
/// mount prefix, or the empty string for the mount's own root.
fn relative_to(mount: &str, path: &str) -> String {
    if mount.is_empty() {
        return path.to_string();
    }
    if path.len() == mount.len() {
        return String::new();
    }
    path[mount.len() + 1..].to_string()
}

/// Joins a relative path onto the cwd, then canonicalizes the result.
/// Absolute `path`s ignore the cwd. `..` components refuse the join
/// and land at the root, the ramfs rule since phase 4.
pub fn join(cwd: &str, path: &str) -> String {
    let joined = if path.starts_with('/') {
        path.to_string()
    } else if cwd.is_empty() {
        format!("/{path}")
    } else {
        format!("{cwd}/{path}")
    };
    canonical(&joined)
}

/// [`join`] under a chroot jail: the resolved path always wears the
/// root prefix, so no user path - absolute, relative, or a `..` walk -
/// lands outside it. `..` lands at the jail's root, not the real one.
/// Empty `root` (no jail) is the plain [`join`].
pub fn join_root(root: &str, cwd: &str, path: &str) -> String {
    let inner = join(cwd, path);
    if root.is_empty() {
        inner
    } else {
        join(root, &inner)
    }
}

/// Canonical form exposed for the mount namespace's overlay keys -
/// the same shape the base table's keys carry.
pub fn canonical_path(path: &str) -> String {
    canonical(&join("", path))
}

/// Component-boundary cover test, exposed for the mount overlay's
/// longest-prefix match.
pub fn covers_path(mount: &str, path: &str) -> bool {
    covers(mount, path)
}

/// Directory entry types for `linux_dirent64` (`DT_*`): the on-disk
/// ext2 values map through [`dirent_type`].
pub const DT_UNKNOWN: u8 = 0;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;

/// Maps an ext2 `file_type` nibble (from the `filetype` feature) onto
/// the `DT_*` value the ABI record carries. Unknown shapes answer
/// `DT_UNKNOWN`, which is legal for a readdir caller - `ls` stats the
/// name when the type is unknown.
pub(crate) fn dirent_type(ext2_type: u8) -> u8 {
    match ext2_type {
        1 => DT_REG,
        2 => DT_DIR,
        7 => DT_LNK,
        _ => DT_UNKNOWN,
    }
}

/// Canonical form: slash-split components without `.` or `..`, the
/// root as the empty string. Idempotent.
fn canonical(path: &str) -> String {
    let mut cleaned = String::new();
    for component in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if component == ".." {
            return String::new();
        }
        if !cleaned.is_empty() {
            cleaned.push('/');
        }
        cleaned.push_str(component);
    }
    cleaned
}

/// Resolves `path` through the mount table; symlinks are not followed.
/// The path is canonicalized first: callers pass whatever form they
/// have - `/mnt/marker.txt` from a test, `mnt/marker.txt` from the
/// syscall layer after `join` - and the mount match sees one shape.
pub fn resolve(path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.lookup(&rel)
}

/// [`resolve`], with symlinks followed under the caller's chroot root
/// ("" for the boot's root). Each hop re-enters the mount table, so an
/// absolute link target crosses mounts the same way the path it came
/// from did - and an absolute target re-enters from the ROOT THE
/// CALLER LIVES UNDER: inside a jail, `/` in a link target is the
/// jail, the POSIX chroot rule the `/bin/* -> /bin/busybox` link farm
/// leans on from inside a container. A relative target resolves
/// against the directory holding the link - the POSIX rule - so the
/// libc symlink sitting next to its loader finds it without a leading
/// slash. Two hops at most: the boot link farm is flat, longer chains
/// are a bug, not a shape. (`..` in a target lands at the root - the
/// jail's root when there is one - the same refusal the
/// canonicalizer makes everywhere.)
pub fn resolve_follow(root: &str, path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
    // The entry path arrives as the caller resolved it - already
    // wearing the jail when there is one. Only the HOPS re-root:
    // an absolute target re-enters at the caller's root, the
    // chroot rule.
    let mut current = join("", path);
    let mut node = resolve(&current)?;
    for _ in 0..2 {
        let Some(target) = node.link_target() else {
            break;
        };
        current = if target.starts_with('/') {
            join_root(root, "", &target)
        } else {
            join(parent_of(&current), &target)
        };
        node = resolve(&current)?;
    }
    Ok(node)
}

/// The directory part of a canonical path, the symlink hop's base:
/// everything before the last `/`, or the empty string when the path
/// has none - a link sitting in the root.
fn parent_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

/// [`resolve`], creating the file when missing - the `O_CREAT` half
/// of `open`, forwarded to whichever backend owns the path.
pub fn resolve_or_create(path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.create(&rel)
}

/// Deletes a file or empty directory through the mount that owns it.
pub fn unlink(path: &str) -> Result<(), VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.unlink(&rel)
}

/// Moves `old` to `new` through the mount that owns both. Two
/// different mounts refuse with EXDEV - there is no copy fallback
/// behind the kernel's back.
pub fn rename(old: &str, new: &str) -> Result<(), VfsError> {
    let old_full = join("", old);
    let new_full = join("", new);
    let (old_fs, old_rel) = dispatch(&old_full).ok_or(VfsError::NotFound)?;
    let (new_fs, new_rel) = dispatch(&new_full).ok_or(VfsError::NotFound)?;
    if !Arc::ptr_eq(&old_fs, &new_fs) {
        return Err(VfsError::CrossDevice);
    }
    old_fs.rename(&old_rel, &new_rel)
}

/// Creates a directory through the mount that owns its parent chain -
/// the mount syscall's target check and the kernel's own jail setups.
pub fn mkdir(path: &str) -> Result<(), VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.mkdir(&rel)
}

/// Whole-file read by path, for kernel-side loads: boot binaries and
/// the ktest's busybox. Symlinks are followed.
pub fn read_file(path: &str) -> Option<Vec<u8>> {
    let node = resolve_follow("", path).ok()?;
    node_bytes(node.as_ref())
}

/// The full byte content of a file node.
pub fn node_bytes(node: &dyn VfsNode) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; node.size() as usize];
    let got = node.read_at(0, &mut buf).ok()?;
    buf.truncate(got);
    Some(buf)
}

/// Writes one `linux_dirent64` record, `None` when `out` cannot hold it.
/// Shared by every backend: the record layout is an ABI fact, not a
/// per-filesystem choice.
pub(crate) fn write_dirent(
    out: &mut [u8],
    ino: u64,
    off: u64,
    d_type: u8,
    name: &str,
) -> Option<usize> {
    let fixed = 19; // 8 ino + 8 off + 2 reclen + 1 type
    let reclen = (fixed + name.len() + 1 + 7) & !7;
    if reclen > out.len() {
        return None;
    }
    out[..reclen].fill(0);
    out[0..8].copy_from_slice(&ino.to_le_bytes());
    out[8..16].copy_from_slice(&off.to_le_bytes());
    out[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
    out[18] = d_type;
    out[fixed..fixed + name.len()].copy_from_slice(name.as_bytes());
    Some(reclen)
}

/// Grows the mount table's `BTreeMap` once at boot, before any ktest
/// heap baseline: the map keeps its internal node after that, so
/// later mount and unmount cycles return every byte they take. The
/// caller supplies the throwaway filesystem - the VFS stays ignorant
/// of which backends exist.
pub fn warm_up(new_fs: fn() -> Arc<dyn FileSystem>) {
    if mount("/mnt", new_fs()).is_ok() {
        let _ = unmount("/mnt");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_dispatch_respects_component_boundaries() {
        // No root mounted yet: the static table is private to the
        // kernel image, host tests never reach a real boot. The pure
        // helpers carry the contract instead.
        assert!(covers("", ""));
        assert!(covers("", "bin/busybox"));
        assert!(covers("tmp", "tmp"));
        assert!(covers("tmp", "tmp/probe.txt"));
        assert!(!covers("tmp", "tmpx"));
        assert!(!covers("tmp", "tmpfile"));

        assert_eq!(relative_to("", "bin/busybox"), "bin/busybox");
        assert_eq!(relative_to("tmp", "tmp"), "");
        assert_eq!(relative_to("tmp", "tmp/probe.txt"), "probe.txt");
        assert_eq!(relative_to("usr", "usr/local/bin"), "local/bin");
    }

    #[test]
    fn canonical_form_is_flat_and_idempotent() {
        assert_eq!(canonical("/bin/busybox"), "bin/busybox");
        assert_eq!(canonical("bin//busybox/"), "bin/busybox");
        assert_eq!(canonical("/etc/./motd"), "etc/motd");
        assert_eq!(canonical("/"), "");
        assert_eq!(canonical("/a/../etc"), ""); // `..` refuses: root
        assert_eq!(canonical(canonical("/bin/busybox").as_str()), "bin/busybox");
    }

    #[test]
    fn join_carries_the_cwd() {
        assert_eq!(join("etc", "motd"), "etc/motd");
        assert_eq!(join("", "bin/busybox"), "bin/busybox");
        assert_eq!(join("etc", "/bin"), "bin"); // absolute wins
        assert_eq!(join("etc", ".."), ""); // refused: root
        assert_eq!(join("", ""), "");
    }
}
