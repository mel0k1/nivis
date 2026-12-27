//! The ramfs ray: a filesystem that lives entirely in the kernel heap.
//!
//! Roadmap phase 4, part 2 built the tree; phase 5, part 1 files it
//! under the VFS ray. `RamFs` is now the first backend behind the
//! [`crate::vfs`] traits: it implements `FileSystem`, its nodes expose
//! `VfsNode`, and nothing outside this module touches node ids or the
//! tree directly. The syscall layer resolves every path through the
//! mount table, so ext2 in part 2 slots in without the ABI surface
//! learning a thing.
//!
//! Every file is a `Vec<u8>`, every directory a list of children;
//! nothing touches a block device. Limine's module loader hands the
//! boot files over, so the ISO doubles as the system disk: `mkiso.sh`
//! drops `/bin/busybox` and `/etc/motd` into the image, and `import`
//! takes them here by their ISO paths. All safe Rust on top of the
//! kernel heap - the VFS ray is "crystalized" (in-frame) by the flake
//! policy, so this module may allocate and take locks like any
//! task-context kernel code.
//!
//! One tree is shared by the backend and every node handle it handed
//! out: the `Arc<SpinLock<Tree>>` pair. A handle keeps the tree alive
//! even if the mount goes away - an open file survives its unmount,
//! the way a Unix descriptor does.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

use crate::vfs::{FileSystem, FileType, VfsError, VfsNode, write_dirent};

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

/// The tree one `RamFs` instance owns. Shared by the backend and every
/// node handle behind an `Arc<SpinLock<Tree>>`.
struct Tree {
    nodes: BTreeMap<u64, Node>,
    next: u64,
}

impl Tree {
    fn empty() -> Self {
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

    /// Seeds an empty tree: the root with its fixed id, nothing else.
    fn seed(&mut self) {
        self.next = ROOT_ID;
        self.nodes.insert(
            ROOT_ID,
            Node {
                kind: Kind::Dir(Vec::new()),
                name: String::new(),
                parent: ROOT_ID,
            },
        );
    }

    /// Walks `path` from the root, one component at a time.
    fn resolve(&self, path: &str) -> Result<u64, VfsError> {
        let mut current = ROOT_ID;
        for component in path.split('/').filter(|c| !c.is_empty()) {
            if component == ".." || component.len() > 255 {
                return Err(VfsError::BadPath);
            }
            let Kind::Dir(children) = &self.node(current).ok_or(VfsError::NotFound)?.kind else {
                return Err(VfsError::NotDirectory);
            };
            current = children
                .iter()
                .find(|&&child| self.node(child).is_some_and(|n| n.name == component))
                .copied()
                .ok_or(VfsError::NotFound)?;
        }
        Ok(current)
    }

    /// Creates an intermediate directory on the way to a deeper path.
    fn ensure_dir_at(&mut self, path: &str) -> Result<u64, VfsError> {
        match self.resolve(path) {
            Ok(id) => Ok(id),
            Err(VfsError::NotFound) => match parent_of(path) {
                None => self.mkdir_under(ROOT_ID, base_name(path)),
                Some(parent_path) => {
                    let parent = self.ensure_dir_at(parent_path)?;
                    self.mkdir_under(parent, base_name(path))
                }
            },
            Err(err) => Err(err),
        }
    }

    fn mkdir_under(&mut self, parent: u64, name: &str) -> Result<u64, VfsError> {
        if name.is_empty() || name == ".." || name.len() > 255 {
            return Err(VfsError::BadPath);
        }
        let Kind::Dir(children) = &self.node(parent).ok_or(VfsError::NotFound)?.kind else {
            return Err(VfsError::NotDirectory);
        };
        if children
            .iter()
            .any(|&c| self.node(c).is_some_and(|n| n.name == name))
        {
            return Err(VfsError::AlreadyExists);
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
            return Err(VfsError::NotDirectory);
        };
        children.push(id);
        Ok(id)
    }

    /// The `O_CREAT` shape: opens the file, creating it when missing,
    /// intermediate directories coming along on the way. A bare name
    /// (no slash) lands in the root: mount dispatch hands back paths
    /// relative to the mount point, and those can be one component.
    fn create_file(&mut self, path: &str) -> Result<u64, VfsError> {
        let parent = match parent_of(path) {
            Some(parent_path) if !parent_path.is_empty() => self.ensure_dir_at(parent_path)?,
            _ => ROOT_ID,
        };
        match self.resolve(path) {
            Ok(id) => Ok(id),
            Err(VfsError::NotFound) => {
                let id = self.alloc_id();
                self.nodes.insert(
                    id,
                    Node {
                        kind: Kind::File(Vec::new()),
                        name: base_name(path).to_string(),
                        parent,
                    },
                );
                let parent_node = self.nodes.get_mut(&parent).expect("parent exists");
                if let Kind::Dir(children) = &mut parent_node.kind {
                    children.push(id);
                }
                Ok(id)
            }
            Err(err) => Err(err),
        }
    }

    /// Stores a symlink node, `Ok` idempotently when the path exists:
    /// boot creates the link farm once, a second call is a no-op.
    /// Bare names land in the root, like `create_file`.
    fn create_symlink_node(&mut self, path: &str, target: &str) -> Result<u64, VfsError> {
        if let Ok(id) = self.resolve(path) {
            return Ok(id);
        }
        let parent = match parent_of(path) {
            Some(parent_path) if !parent_path.is_empty() => self.ensure_dir_at(parent_path)?,
            _ => ROOT_ID,
        };
        let id = self.alloc_id();
        self.nodes.insert(
            id,
            Node {
                kind: Kind::Symlink(target.to_string()),
                name: base_name(path).to_string(),
                parent,
            },
        );
        let parent_node = self.nodes.get_mut(&parent).expect("parent exists");
        if let Kind::Dir(children) = &mut parent_node.kind {
            children.push(id);
        }
        Ok(id)
    }

    /// Deletes a file, or an empty directory. The ktest uses this to
    /// leave the heap exactly where it found it.
    fn remove(&mut self, path: &str) -> Result<(), VfsError> {
        let id = self.resolve(path)?;
        let (parent, empty) = {
            let node = self.node(id).ok_or(VfsError::NotFound)?;
            if id == ROOT_ID {
                return Err(VfsError::BadPath);
            }
            let empty = match &node.kind {
                Kind::File(_) | Kind::Symlink(_) => true,
                Kind::Dir(children) => children.is_empty(),
            };
            (node.parent, empty)
        };
        if !empty {
            return Err(VfsError::NotEmpty);
        }
        self.nodes.remove(&id);
        if let Some(parent) = self.nodes.get_mut(&parent)
            && let Kind::Dir(children) = &mut parent.kind
        {
            children.retain(|&c| c != id);
            // An emptied directory gives its child list back: the ktest
            // no-leak check proves every byte of a deleted file returns.
            children.shrink_to_fit();
        }
        Ok(())
    }

    /// Moves `old` to `new` inside this tree - the POSIX rename rules:
    /// a file target is replaced, a directory target must be empty,
    /// nothing moves into its own subtree, and renaming an entry onto
    /// itself is a plain success.
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        let id = self.resolve(old)?;
        if id == ROOT_ID {
            return Err(VfsError::BadPath);
        }
        let target = self.resolve(new).ok();
        if target == Some(id) {
            return Ok(());
        }
        if let Some(target) = target {
            if target == ROOT_ID {
                return Err(VfsError::BadPath);
            }
            let (src_is_dir, dst_is_dir, dst_empty) = {
                let src = self.node(id).ok_or(VfsError::NotFound)?;
                let dst = self.node(target).ok_or(VfsError::NotFound)?;
                let src_is_dir = matches!(src.kind, Kind::Dir(_));
                let dst_is_dir = matches!(dst.kind, Kind::Dir(_));
                let dst_empty = match &dst.kind {
                    Kind::File(_) | Kind::Symlink(_) => true,
                    Kind::Dir(children) => children.is_empty(),
                };
                (src_is_dir, dst_is_dir, dst_empty)
            };
            if src_is_dir != dst_is_dir {
                return Err(if dst_is_dir {
                    VfsError::IsDirectory
                } else {
                    VfsError::NotDirectory
                });
            }
            if dst_is_dir && !dst_empty {
                return Err(VfsError::NotEmpty);
            }
            let dst_parent = self.node(target).map(|n| n.parent).unwrap_or(ROOT_ID);
            self.nodes.remove(&target);
            if let Some(p) = self.nodes.get_mut(&dst_parent)
                && let Kind::Dir(children) = &mut p.kind
            {
                children.retain(|&c| c != target);
                children.shrink_to_fit();
            }
        }
        let new_parent = match parent_of(new) {
            Some(parent_path) if !parent_path.is_empty() => self.resolve(parent_path)?,
            _ => ROOT_ID,
        };
        if !matches!(
            self.node(new_parent).ok_or(VfsError::NotFound)?.kind,
            Kind::Dir(_)
        ) {
            return Err(VfsError::NotDirectory);
        }
        if matches!(self.node(id).ok_or(VfsError::NotFound)?.kind, Kind::Dir(_)) {
            let mut walker = new_parent;
            while walker != ROOT_ID {
                if walker == id {
                    return Err(VfsError::BadPath);
                }
                walker = self.node(walker).map(|n| n.parent).unwrap_or(ROOT_ID);
            }
        }
        let old_parent = self.node(id).map(|n| n.parent).unwrap_or(ROOT_ID);
        {
            let node = self.nodes.get_mut(&id).ok_or(VfsError::NotFound)?;
            node.name = base_name(new).to_string();
            node.parent = new_parent;
        }
        if let Some(p) = self.nodes.get_mut(&old_parent)
            && let Kind::Dir(children) = &mut p.kind
        {
            children.retain(|&c| c != id);
            children.shrink_to_fit();
        }
        if let Some(p) = self.nodes.get_mut(&new_parent)
            && let Kind::Dir(children) = &mut p.kind
        {
            children.push(id);
        }
        Ok(())
    }

    /// File byte count, 0 for a directory, symlink or dead node.
    fn size(&self, id: u64) -> u64 {
        match &self.node(id).map(|n| &n.kind) {
            Some(Kind::File(data)) => data.len() as u64,
            _ => 0,
        }
    }

    /// Reads up to `buf.len()` bytes of a file from `offset`.
    fn read_at(&self, id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let node = self.node(id).ok_or(VfsError::NotFound)?;
        let Kind::File(data) = &node.kind else {
            return Err(VfsError::NotDirectory);
        };
        let start = (offset as usize).min(data.len());
        let end = (start + buf.len()).min(data.len());
        buf[..end - start].copy_from_slice(&data[start..end]);
        Ok(end - start)
    }

    /// Writes `bytes` at `offset`, growing the file as needed. Returns
    /// the byte count written.
    fn write_at(&mut self, id: u64, offset: u64, bytes: &[u8]) -> Result<usize, VfsError> {
        let node = self.nodes.get_mut(&id).ok_or(VfsError::NotFound)?;
        let Kind::File(data) = &mut node.kind else {
            return Err(VfsError::NotDirectory);
        };
        let start = offset as usize;
        if start + bytes.len() > data.len() {
            data.resize(start + bytes.len(), 0);
        }
        data[start..start + bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Empties a file, the `O_TRUNC` half of `open`.
    fn truncate(&mut self, id: u64) -> Result<(), VfsError> {
        let node = self.nodes.get_mut(&id).ok_or(VfsError::NotFound)?;
        match &mut node.kind {
            Kind::File(data) => {
                data.clear();
                data.shrink_to_fit();
                Ok(())
            }
            _ => Err(VfsError::NotDirectory),
        }
    }

    /// Walks a directory's children into `linux_dirent64` records.
    ///
    /// `index` is the cursor: how many entries the caller already
    /// consumed. Returns `(bytes_written, next_cursor)` - the cursor is
    /// the entry position past the last record packed into the buffer -
    /// or `Err(NotDirectory)` when the node is not a directory.
    fn readdir(&self, id: u64, index: u64, out: &mut [u8]) -> Result<(usize, u64), VfsError> {
        let Kind::Dir(children) = &self.node(id).ok_or(VfsError::NotFound)?.kind else {
            return Err(VfsError::NotDirectory);
        };
        let mut written = 0;
        let mut cursor = index;
        for (position, &child) in children.iter().enumerate().skip(index as usize) {
            let Some(node) = self.node(child) else {
                continue;
            };
            let d_type = match &node.kind {
                Kind::Dir(_) => crate::vfs::DT_DIR,     // DT_DIR
                Kind::File(_) => crate::vfs::DT_REG,    // DT_REG
                Kind::Symlink(_) => crate::vfs::DT_LNK, // DT_LNK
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
        Ok((written, cursor))
    }
}

/// The first filesystem backend: an in-memory tree, mounted at the
/// root at boot. Every handle it hands out shares its tree.
pub struct RamFs {
    tree: Arc<SpinLock<Tree>>,
}

impl RamFs {
    /// A fresh, empty tree. Callers wrap it in `Arc` - the mount table
    /// and every node handle store their own share.
    pub fn new() -> Arc<Self> {
        let mut tree = Tree::empty();
        tree.seed();
        Arc::new(RamFs {
            tree: Arc::new(SpinLock::new(tree)),
        })
    }

    /// The directories the first programs expect, plus `/dev/null`:
    /// busybox opens it for the stdin of every background job, and an
    /// empty ramfs file reads EOF and swallows writes - the shape a
    /// script needs until a real device layer exists.
    pub fn make_boot_dirs(&self) {
        for dir in [
            "/bin",
            "/etc",
            "/tmp",
            "/dev",
            "/mnt",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
        ] {
            let _ = self.mkdir(dir);
        }
        let _ = FileSystem::create(self, "dev/null");
    }

    /// Imports a boot file under its ISO path, creating missing
    /// directories. The content replaces whatever the path held.
    pub fn import(&self, iso_path: &str, bytes: &[u8]) {
        let Ok(path) = normalize(iso_path) else {
            return;
        };
        let node = match self.create(&path) {
            Ok(node) => node,
            Err(_) => return,
        };
        let _ = node.truncate();
        let _ = node.write_at(0, bytes);
        klog!("ramfs: imported /{} ({} bytes)", path, bytes.len());
    }

    /// Creates a symlink at `path` pointing at `target` (absolute).
    /// Existing nodes win: boot creates the link farm once, and a
    /// second call for the same path is a no-op, not a rewrite.
    pub fn create_symlink(&self, path: &str, target: &str) {
        let mut tree = self.tree.lock();
        let _ = tree.create_symlink_node(path, target);
    }
}

impl FileSystem for RamFs {
    fn lookup(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
        let id = self.tree.lock().resolve(path)?;
        Ok(Arc::new(RamFsNode {
            tree: self.tree.clone(),
            id,
        }))
    }

    fn create(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
        let id = self.tree.lock().create_file(path)?;
        Ok(Arc::new(RamFsNode {
            tree: self.tree.clone(),
            id,
        }))
    }

    fn mkdir(&self, path: &str) -> Result<(), VfsError> {
        let mut tree = self.tree.lock();
        tree.ensure_dir_at(path).map(|_| ())
    }

    fn unlink(&self, path: &str) -> Result<(), VfsError> {
        let mut tree = self.tree.lock();
        tree.remove(path)
    }

    fn rename(&self, old: &str, new: &str) -> Result<(), VfsError> {
        let mut tree = self.tree.lock();
        tree.rename(old, new)
    }
}

/// A `VfsNode` handle: the tree it belongs to plus the node id inside
/// it. Every operation takes the tree lock for its duration, so a
/// handle stays valid even if the backend itself is unmounted and
/// dropped - the shared `Arc` keeps the tree alive.
struct RamFsNode {
    tree: Arc<SpinLock<Tree>>,
    id: u64,
}

impl VfsNode for RamFsNode {
    fn kind(&self) -> FileType {
        let tree = self.tree.lock();
        match tree.node(self.id).map(|n| &n.kind) {
            Some(Kind::Dir(_)) => FileType::Dir,
            Some(Kind::Symlink(_)) => FileType::Symlink,
            _ => FileType::File,
        }
    }

    fn ino(&self) -> u64 {
        self.id
    }

    fn size(&self) -> u64 {
        self.tree.lock().size(self.id)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.tree.lock().read_at(self.id, offset, buf)
    }

    fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<usize, VfsError> {
        self.tree.lock().write_at(self.id, offset, bytes)
    }

    fn truncate(&self) -> Result<(), VfsError> {
        self.tree.lock().truncate(self.id)
    }

    fn readdir(&self, index: u64, out: &mut [u8]) -> Result<(usize, u64), VfsError> {
        self.tree.lock().readdir(self.id, index, out)
    }

    /// The path this symlink points at, `None` for anything else.
    fn link_target(&self) -> Option<String> {
        let tree = self.tree.lock();
        match &tree.node(self.id)?.kind {
            Kind::Symlink(target) => Some(target.clone()),
            _ => None,
        }
    }
}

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
/// into the canonical form ramfs resolves: `/bin/busybox`. The VFS
/// [`crate::vfs::join`] does the plain-canonical work; this one only
/// strips the boot protocol's prefix before handing the path over.
fn normalize(path: &str) -> Result<String, VfsError> {
    let path = path.rsplit_once("):").map(|(_, rest)| rest).unwrap_or(path);
    let path = path.trim_start_matches('/');
    let mut cleaned = String::new();
    for component in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if component == ".." {
            return Err(VfsError::BadPath);
        }
        if !cleaned.is_empty() {
            cleaned.push('/');
        }
        cleaned.push_str(component);
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::dirent_type;

    /// One fresh backend per test: no global tree to fight over.
    fn fs() -> Arc<RamFs> {
        RamFs::new()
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
        let fs = fs();
        let busybox = fs.create("bin/busybox").expect("created");
        assert_eq!(busybox.kind(), FileType::File);
        assert!(fs.lookup("bin/missing").is_err());
        // A file in the middle of a path is refused, not walked through.
        assert!(fs.create("bin/busybox/child").is_err());
        // Deep paths create every missing level.
        fs.mkdir("etc/nested").expect("mkdir");
        assert_eq!(
            fs.lookup("etc/nested").expect("resolved").kind(),
            FileType::Dir
        );
        // An existing file answers `create` with the same node.
        let again = fs.create("bin/busybox").expect("reopened");
        assert_eq!(again.ino(), busybox.ino());
    }

    #[test]
    fn symlinks_store_their_target() {
        let fs = fs();
        let _ = fs.create("bin/busybox");
        fs.create_symlink("bin/sh", "/bin/busybox");
        let link = fs.lookup("bin/sh").expect("resolved");
        assert_eq!(link.kind(), FileType::Symlink);
        assert_eq!(link.link_target().as_deref(), Some("/bin/busybox"));
        // Re-creating an existing path is a no-op, not a rewrite.
        fs.create_symlink("bin/sh", "/other");
        assert_eq!(
            fs.lookup("bin/sh")
                .expect("resolved")
                .link_target()
                .as_deref(),
            Some("/bin/busybox")
        );
    }

    #[test]
    fn file_bytes_round_trip() {
        let fs = fs();
        let node = fs.create("etc/motd").expect("created");
        assert_eq!(node.write_at(0, b"nivis ramfs").expect("write"), 11);
        let mut buf = [0u8; 16];
        assert_eq!(node.read_at(0, &mut buf).expect("read"), 11);
        assert_eq!(&buf[..11], b"nivis ramfs");
        // A short read stops at the end of file.
        assert_eq!(node.read_at(8, &mut buf).expect("read"), 3);
        // Truncate empties it and hands the bytes back.
        node.truncate().expect("truncate");
        assert_eq!(node.size(), 0);
    }

    #[test]
    fn dirent_records_match_the_linux_layout() {
        // The record writer lives in the VFS ray now; the ramfs still
        // pins the layout contract from here.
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
        // The ext2 on-disk type nibbles map onto the ABI types.
        assert_eq!(dirent_type(1), crate::vfs::DT_REG);
        assert_eq!(dirent_type(2), crate::vfs::DT_DIR);
        assert_eq!(dirent_type(7), crate::vfs::DT_LNK);
        assert_eq!(dirent_type(0), crate::vfs::DT_UNKNOWN);
    }

    #[test]
    fn readdir_walks_children_in_order() {
        let fs = fs();
        let _ = fs.create("bin/busybox");
        let _ = fs.create("bin/sh");
        let dir = fs.lookup("bin").expect("resolved");
        let mut buf = [0u8; 128];
        let (used, cursor) = dir.readdir(0, &mut buf).expect("dir");
        // busybox pads to 32, sh to 24: both records fit in one call.
        assert_eq!(used, 56);
        assert_eq!(cursor, 2);
        // Starting after "busybox", only "sh" is packed.
        let (used, cursor) = dir.readdir(1, &mut buf).expect("dir");
        assert_eq!(used, 24);
        assert_eq!(cursor, 2);
        let name_start = 19;
        assert_eq!(&buf[name_start..name_start + 2], b"sh");
        assert_eq!(dir.readdir(2, &mut buf), Ok((0, 2))); // cursor at the end
    }

    #[test]
    fn unlink_removes_files_and_empty_dirs_only() {
        let fs = fs();
        let _ = fs.create("tmp/probe.txt");
        assert!(fs.unlink("tmp/probe.txt").is_ok());
        assert!(fs.lookup("tmp/probe.txt").is_err());
        // A directory with children refuses to go away.
        let _ = fs.create("tmp/keep.txt");
        assert_eq!(fs.unlink("tmp"), Err(VfsError::NotEmpty));
        assert!(fs.unlink("tmp/keep.txt").is_ok());
        assert!(fs.unlink("tmp").is_ok());
        // The root itself is permanent.
        assert_eq!(fs.unlink(""), Err(VfsError::BadPath));
    }
}
