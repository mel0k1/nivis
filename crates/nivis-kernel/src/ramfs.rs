//! The ramfs ray: a filesystem that lives entirely in the kernel heap.
//!
//! Roadmap phase 4, part 2 - the first VFS sprout. Every file is a
//! `Vec<u8>`, every directory a list of children; nothing touches a
//! block device. Limine's module loader hands the boot files over, so
//! the ISO doubles as the system disk: `mkiso.sh` drops `/bin/busybox`
//! and `/etc/motd` into the image, and the module request imports them
//! here by their ISO paths.
//!
//! All safe Rust on top of the kernel heap - the VFS ray is
//! "crystalized" (in-frame) by the flake policy, so this module may
//! allocate and take locks like any task-context kernel code, but the
//! syscall layer stays the only place where user pointers are trusted.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

/// Node id of the root directory, fixed so boot always knows where "/" is.
const ROOT_ID: u64 = 1;

/// What a node holds: bytes, a directory's child list, or a one-hop
/// link to another path.
enum Kind {
    File(Vec<u8>),
    Dir(Vec<u64>),
    Symlink(String),
}

struct Node {
    kind: Kind,
    name: String,
    parent: u64,
}

/// Everything that can go wrong in a ramfs operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamFsError {
    /// No node under that path.
    NotFound,
    /// A directory operation hit a file, or a file operation hit a dir.
    NotDirectory,
    /// The path already exists and the caller wanted exclusivity.
    AlreadyExists,
    /// Path syntax this ramfs does not accept (`..`, empty, too long).
    BadPath,
    /// A directory with children was asked to go away.
    NotEmpty,
}

struct RamFs {
    nodes: BTreeMap<u64, Node>,
    next: u64,
}

impl RamFs {
    const fn empty() -> Self {
        Self {
            nodes: BTreeMap::new(),
            next: 0,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn node(&self, id: u64) -> Option<&Node> {
        self.nodes.get(&id)
    }

    /// Walks `path` from the root, one component at a time.
    fn resolve(&self, path: &str) -> Result<u64, RamFsError> {
        let mut current = ROOT_ID;
        for component in path.split('/').filter(|c| !c.is_empty()) {
            if component == ".." || component.len() > 255 {
                return Err(RamFsError::BadPath);
            }
            let Kind::Dir(children) = &self.node(current).ok_or(RamFsError::NotFound)?.kind else {
                return Err(RamFsError::NotDirectory);
            };
            current = children
                .iter()
                .find(|&&child| self.node(child).is_some_and(|n| n.name == component))
                .copied()
                .ok_or(RamFsError::NotFound)?;
        }
        Ok(current)
    }

    /// Creates an intermediate directory on the way to a deeper path.
    fn ensure_dir_at(&mut self, path: &str) -> Result<u64, RamFsError> {
        match self.resolve(path) {
            Ok(id) => Ok(id),
            Err(RamFsError::NotFound) => match parent_of(path) {
                None => self.mkdir_under(ROOT_ID, base_name(path)),
                Some(parent_path) => {
                    let parent = self.ensure_dir_at(parent_path)?;
                    self.mkdir_under(parent, base_name(path))
                }
            },
            Err(err) => Err(err),
        }
    }

    fn mkdir_under(&mut self, parent: u64, name: &str) -> Result<u64, RamFsError> {
        if name.is_empty() || name == ".." || name.len() > 255 {
            return Err(RamFsError::BadPath);
        }
        let Kind::Dir(children) = &self.node(parent).ok_or(RamFsError::NotFound)?.kind else {
            return Err(RamFsError::NotDirectory);
        };
        if children
            .iter()
            .any(|&c| self.node(c).is_some_and(|n| n.name == name))
        {
            return Err(RamFsError::AlreadyExists);
        }
        let id = self.alloc_id();
        self.nodes.insert(
            id,
            Node {
                kind: Kind::Dir(Vec::new()),
                name: name.to_string(),
                parent,
            },
        );
        let Kind::Dir(children) = &mut self.nodes.get_mut(&parent).expect("checked").kind else {
            return Err(RamFsError::NotDirectory);
        };
        children.push(id);
        Ok(id)
    }
}

static RAMFS: SpinLock<RamFs> = SpinLock::new(RamFs::empty());

/// The last path component; `""` for the root itself.
fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

/// Everything before the last component; `None` when the path has no
/// slash at all, `""` when it points at a root child.
fn parent_of(path: &str) -> Option<&str> {
    let cut = path.rfind('/')?;
    Some(&path[..cut])
}

/// Turns an absolute path (with an optional `boot():` module prefix)
/// into the canonical form ramfs resolves: `/bin/busybox`.
fn normalize(path: &str) -> Result<String, RamFsError> {
    let path = path.rsplit_once("):").map(|(_, rest)| rest).unwrap_or(path);
    let path = path.trim_start_matches('/');
    let mut cleaned = String::new();
    for component in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if component == ".." {
            return Err(RamFsError::BadPath);
        }
        if !cleaned.is_empty() {
            cleaned.push('/');
        }
        cleaned.push_str(component);
    }
    Ok(cleaned)
}

/// Boots the tree: root plus the directories the first programs expect.
pub fn init() {
    let mut fs = RAMFS.lock();
    fs.next = ROOT_ID;
    fs.nodes.insert(
        ROOT_ID,
        Node {
            kind: Kind::Dir(Vec::new()),
            name: String::new(),
            parent: ROOT_ID,
        },
    );
    drop(fs);
    for dir in [
        "/bin",
        "/etc",
        "/tmp",
        "/dev",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
    ] {
        let _ = create_dir(dir);
    }
}

/// Imports a boot file under its ISO path, creating missing directories.
pub fn import(iso_path: &str, bytes: &[u8]) {
    let Ok(path) = normalize(iso_path) else {
        return;
    };
    let id = match open_or_create(&path) {
        Ok(id) => id,
        Err(_) => return,
    };
    let mut fs = RAMFS.lock();
    if let Some(node) = fs.nodes.get_mut(&id) {
        node.kind = Kind::File(bytes.to_vec());
    }
    drop(fs);
    klog!("ramfs: imported /{} ({} bytes)", path, bytes.len());
}

/// Opens a path, creating it as a file when missing. Intermediate
/// directories come along on the way; the last component is always a
/// file, the way `O_CREAT` behaves.
pub fn open_or_create(path: &str) -> Result<u64, RamFsError> {
    let mut fs = RAMFS.lock();
    let parent_path = match parent_of(path) {
        Some(parent) => parent,
        None => return Err(RamFsError::BadPath),
    };
    let parent = if parent_path.is_empty() {
        ROOT_ID
    } else {
        fs.ensure_dir_at(parent_path)?
    };
    match fs.resolve(path) {
        Ok(id) => Ok(id),
        Err(RamFsError::NotFound) => {
            let id = fs.alloc_id();
            fs.nodes.insert(
                id,
                Node {
                    kind: Kind::File(Vec::new()),
                    name: base_name(path).to_string(),
                    parent,
                },
            );
            let parent_node = fs.nodes.get_mut(&parent).expect("parent exists");
            if let Kind::Dir(children) = &mut parent_node.kind {
                children.push(id);
            }
            Ok(id)
        }
        Err(err) => Err(err),
    }
}

/// Resolves `path` (absolute, or relative to `cwd`) to a node id.
pub fn lookup(cwd: &str, path: &str) -> Result<u64, RamFsError> {
    let full = join(cwd, path);
    let fs = RAMFS.lock();
    fs.resolve(&full)
}

/// [`lookup`], with symlinks followed. Two hops at most: the tree is
/// flat and boot-made, chains longer than that are a bug, not a shape.
pub fn lookup_follow(cwd: &str, path: &str) -> Result<u64, RamFsError> {
    let mut node = lookup(cwd, path)?;
    for _ in 0..2 {
        let Some(target) = link_target(node) else {
            break;
        };
        node = lookup("", &target)?;
    }
    Ok(node)
}

/// The path a symlink node points at, `None` for anything else.
pub fn link_target(id: u64) -> Option<String> {
    let fs = RAMFS.lock();
    match &fs.node(id)?.kind {
        Kind::Symlink(target) => Some(target.clone()),
        _ => None,
    }
}

/// Creates a symlink at `path` pointing at `target` (absolute).
///
/// Existing nodes win: boot creates the link farm once, and a second
/// call for the same path is a no-op, not a rewrite.
pub fn create_symlink(path: &str, target: &str) {
    let mut fs = RAMFS.lock();
    if fs.resolve(path).is_ok() {
        return;
    }
    let parent_path = match parent_of(path) {
        Some(parent) => parent,
        None => return,
    };
    let Ok(parent) = fs.ensure_dir_at(parent_path) else {
        return;
    };
    let id = fs.alloc_id();
    fs.nodes.insert(
        id,
        Node {
            kind: Kind::Symlink(target.to_string()),
            name: base_name(path).to_string(),
            parent,
        },
    );
    let parent_node = fs.nodes.get_mut(&parent).expect("parent exists");
    if let Kind::Dir(children) = &mut parent_node.kind {
        children.push(id);
    }
}

/// Joins a relative path onto the cwd, then canonicalizes the result.
pub fn join(cwd: &str, path: &str) -> String {
    let joined = if path.starts_with('/') {
        path.to_string()
    } else if cwd.is_empty() {
        format!("/{path}")
    } else {
        format!("{cwd}/{path}")
    };
    normalize(&joined).unwrap_or_default()
}

/// Creates a directory at `path` (relative to nothing - callers pass
/// resolved paths).
pub fn create_dir(path: &str) -> Result<(), RamFsError> {
    let mut fs = RAMFS.lock();
    fs.ensure_dir_at(&normalize(path)?).map(|_| ())
}

/// Deletes a file, or an empty directory. The ktest uses this to leave
/// the heap exactly where it found it.
pub fn delete(path: &str) -> Result<(), RamFsError> {
    let mut fs = RAMFS.lock();
    let id = fs.resolve(path)?;
    let (parent, empty) = {
        let node = fs.node(id).ok_or(RamFsError::NotFound)?;
        if id == ROOT_ID {
            return Err(RamFsError::BadPath);
        }
        let empty = match &node.kind {
            Kind::File(_) | Kind::Symlink(_) => true,
            Kind::Dir(children) => children.is_empty(),
        };
        (node.parent, empty)
    };
    if !empty {
        return Err(RamFsError::NotEmpty);
    }
    fs.nodes.remove(&id);
    if let Some(parent) = fs.nodes.get_mut(&parent)
        && let Kind::Dir(children) = &mut parent.kind
    {
        children.retain(|&c| c != id);
        // An emptied directory gives its child list back: the ktest
        // no-leak check proves every byte of a deleted file returns.
        children.shrink_to_fit();
    }
    Ok(())
}

/// File byte count, `None` for a directory, symlink or dead node.
pub fn size(id: u64) -> Option<u64> {
    let fs = RAMFS.lock();
    match &fs.node(id)?.kind {
        Kind::File(data) => Some(data.len() as u64),
        Kind::Dir(_) | Kind::Symlink(_) => None,
    }
}

/// True when the node is a directory.
pub fn is_dir(id: u64) -> Option<bool> {
    let fs = RAMFS.lock();
    Some(matches!(&fs.node(id)?.kind, Kind::Dir(_)))
}

/// True when the node is a symlink, without following it.
pub fn is_symlink(id: u64) -> Option<bool> {
    let fs = RAMFS.lock();
    Some(matches!(&fs.node(id)?.kind, Kind::Symlink(_)))
}

/// Reads up to `buf.len()` bytes of a file from `offset`.
pub fn read_at(id: u64, offset: u64, buf: &mut [u8]) -> usize {
    let mut fs = RAMFS.lock();
    let Some(node) = fs.nodes.get_mut(&id) else {
        return 0;
    };
    let Kind::File(data) = &mut node.kind else {
        return 0;
    };
    let start = (offset as usize).min(data.len());
    let end = (start + buf.len()).min(data.len());
    buf[..end - start].copy_from_slice(&data[start..end]);
    end - start
}

/// Writes `bytes` at `offset`, growing the file as needed. Returns the
/// byte count written.
pub fn write_at(id: u64, offset: u64, bytes: &[u8]) -> usize {
    let mut fs = RAMFS.lock();
    let Some(node) = fs.nodes.get_mut(&id) else {
        return 0;
    };
    let Kind::File(data) = &mut node.kind else {
        return 0;
    };
    let start = offset as usize;
    if start + bytes.len() > data.len() {
        data.resize(start + bytes.len(), 0);
    }
    data[start..start + bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

/// Empties a file, the `O_TRUNC` half of `open`.
pub fn truncate(id: u64) {
    let mut fs = RAMFS.lock();
    if let Some(node) = fs.nodes.get_mut(&id)
        && let Kind::File(data) = &mut node.kind
    {
        data.clear();
    }
}

/// Whole-file read by path, for kernel-side loads of boot binaries.
/// Symlinks are followed, so the link farm in `/bin` serves its target.
pub fn read_file(path: &str) -> Option<Vec<u8>> {
    let id = lookup_follow("", path).ok()?;
    let len = size(id)? as usize;
    let mut buf = vec![0u8; len];
    let got = read_at(id, 0, &mut buf);
    buf.truncate(got);
    Some(buf)
}

/// Walks a directory's children into `linux_dirent64` records.
///
/// `index` is the cursor: how many entries the caller already consumed.
/// Returns `(bytes_written, next_cursor)` - the cursor is the entry
/// position past the last record packed into the buffer - or `None`
/// when the node is not a directory. The record layout is the Linux
/// ABI's: inode, cookie-style offset, record length, type byte,
/// NUL-terminated name - 19 bytes of fixed part, padded to 8.
pub fn readdir(id: u64, index: u64, out: &mut [u8]) -> Option<(usize, u64)> {
    let fs = RAMFS.lock();
    let Kind::Dir(children) = &fs.node(id)?.kind else {
        return None;
    };
    let mut written = 0;
    let mut cursor = index;
    for (position, &child) in children.iter().enumerate().skip(index as usize) {
        let Some(node) = fs.node(child) else {
            continue;
        };
        let d_type = match &node.kind {
            Kind::Dir(_) => 4,      // DT_DIR
            Kind::File(_) => 8,     // DT_REG
            Kind::Symlink(_) => 10, // DT_LNK
        };
        let Some(step) = write_dirent(
            &mut out[written..],
            child,
            position as u64 + 1,
            d_type,
            &node.name,
        ) else {
            break; // buffer full: a short read, the caller re-issues
        };
        written += step;
        cursor = position as u64 + 1;
    }
    Some((written, cursor))
}

/// Writes one `linux_dirent64` record, `None` when `out` cannot hold it.
fn write_dirent(out: &mut [u8], ino: u64, off: u64, d_type: u8, name: &str) -> Option<usize> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The test tree is the static one; each test builds its own private
    /// instance instead of fighting the global over shared paths.
    fn tree() -> RamFs {
        let mut fs = RamFs::empty();
        fs.next = ROOT_ID;
        fs.nodes.insert(
            ROOT_ID,
            Node {
                kind: Kind::Dir(Vec::new()),
                name: String::new(),
                parent: ROOT_ID,
            },
        );
        fs
    }

    #[test]
    fn normalize_strips_module_prefixes_and_dots() {
        assert_eq!(
            normalize("boot():/bin/busybox").as_deref(),
            Ok("bin/busybox")
        );
        assert_eq!(normalize("/bin/busybox").as_deref(), Ok("bin/busybox"));
        assert_eq!(normalize("/etc/./motd").as_deref(), Ok("etc/motd"));
        assert_eq!(normalize("/tmp/../etc").is_err(), true);
    }

    #[test]
    fn directories_reshape_on_demand() {
        let mut fs = tree();
        let bin = fs.mkdir_under(ROOT_ID, "bin").expect("mkdir");
        let id = fs.alloc_id();
        fs.nodes.insert(
            id,
            Node {
                kind: Kind::File(vec![1, 2, 3]),
                name: "busybox".to_string(),
                parent: bin,
            },
        );
        let Kind::Dir(children) = &mut fs.nodes.get_mut(&bin).expect("exists").kind else {
            unreachable!()
        };
        children.push(id);
        let found = fs.resolve("bin/busybox").expect("resolved");
        assert_eq!(fs.node(found).map(|n| n.name.as_str()), Some("busybox"));
        assert!(fs.resolve("bin/missing").is_err());
        // Deep paths create every missing level.
        assert!(fs.ensure_dir_at("etc/nested").is_ok());
        assert!(fs.resolve("etc/nested").is_ok());
    }

    #[test]
    fn symlinks_resolve_in_one_hop() {
        let mut fs = tree();
        let bin = fs.mkdir_under(ROOT_ID, "bin").expect("mkdir");
        let busybox = fs.alloc_id();
        fs.nodes.insert(
            busybox,
            Node {
                kind: Kind::File(vec![0x7f]),
                name: "busybox".to_string(),
                parent: bin,
            },
        );
        let link = fs.alloc_id();
        fs.nodes.insert(
            link,
            Node {
                kind: Kind::Symlink("/bin/busybox".to_string()),
                name: "sh".to_string(),
                parent: bin,
            },
        );
        for id in [busybox, link] {
            let Kind::Dir(children) = &mut fs.nodes.get_mut(&bin).expect("exists").kind else {
                unreachable!()
            };
            children.push(id);
        }
        let found = fs.resolve("bin/sh").expect("resolved");
        assert!(matches!(
            fs.node(found).map(|n| &n.kind),
            Some(Kind::Symlink(_))
        ));
    }

    #[test]
    fn dirent_records_match_the_linux_layout() {
        let mut buf = [0u8; 64];
        let used = write_dirent(&mut buf, 7, 2, 8, "sh").expect("fits");
        assert_eq!(used, 24); // 19 fixed + 2 name + 1 nul, padded to 8
        assert_eq!(u64::from_le_bytes(buf[0..8].try_into().unwrap()), 7);
        assert_eq!(u16::from_le_bytes(buf[16..18].try_into().unwrap()), 24);
        assert_eq!(buf[18], 8);
        assert_eq!(&buf[19..21], b"sh");
        assert_eq!(buf[21], 0);
        let mut small = [0u8; 16];
        assert!(write_dirent(&mut small, 1, 1, 4, "sh").is_none());
    }

    #[test]
    fn readdir_walks_children_in_order() {
        let mut fs = tree();
        let bin = fs.ensure_dir_at("bin").expect("mkdir");
        for name in ["busybox", "sh"] {
            let id = fs.alloc_id();
            fs.nodes.insert(
                id,
                Node {
                    kind: Kind::File(vec![0]),
                    name: name.to_string(),
                    parent: bin,
                },
            );
            let Kind::Dir(children) = &mut fs.nodes.get_mut(&bin).expect("exists").kind else {
                unreachable!()
            };
            children.push(id);
        }
        let mut buf = [0u8; 128];
        let (used, cursor) = readdir(bin, 0, &mut buf).expect("dir");
        // busybox pads to 32, sh to 24: both records fit in one call.
        assert_eq!(used, 56);
        assert_eq!(cursor, 2);
        // Starting after "busybox", only "sh" is packed.
        let (used, cursor) = readdir(bin, 1, &mut buf).expect("dir");
        assert_eq!(used, 24);
        assert_eq!(cursor, 2);
        let name_start = 19;
        assert_eq!(&buf[name_start..name_start + 2], b"sh");
        assert_eq!(readdir(bin, 2, &mut buf), Some((0, 2))); // cursor at the end
    }
}
