use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    NotDirectory,
    AlreadyExists,
    NotEmpty,
    IsDirectory,
    BadPath,
    Io,
    ReadOnly,
    CrossDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    Symlink,
}

pub trait VfsNode: Send + Sync {
    fn kind(&self) -> FileType;
    fn ino(&self) -> u64;
    fn size(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError>;
    fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<usize, VfsError>;
    fn truncate(&self) -> Result<(), VfsError>;
    fn readdir(&self, index: u64, out: &mut [u8]) -> Result<(usize, u64), VfsError>;
    fn link_target(&self) -> Option<String>;
}

pub trait FileSystem: Send + Sync {
    fn lookup(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError>;
    fn create(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError>;
    fn mkdir(&self, path: &str) -> Result<(), VfsError>;
    fn unlink(&self, path: &str) -> Result<(), VfsError>;
    fn rename(&self, old: &str, new: &str) -> Result<(), VfsError>;
}

static MOUNTS: SpinLock<BTreeMap<String, Arc<dyn FileSystem>>> = SpinLock::new(BTreeMap::new());

pub fn init(root: Arc<dyn FileSystem>) {
    let mut mounts = MOUNTS.lock();
    mounts.insert(String::new(), root);
}

pub fn mount(path: &str, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
    let key = join("", path);
    let mut mounts = MOUNTS.lock();
    if key.is_empty() || mounts.contains_key(&key) {
        return Err(VfsError::AlreadyExists);
    }
    mounts.insert(key, fs);
    Ok(())
}

pub fn unmount(path: &str) -> Result<(), VfsError> {
    let key = join("", path);
    let mut mounts = MOUNTS.lock();
    if key.is_empty() {
        return Err(VfsError::BadPath);
    }
    mounts.remove(&key).map(|_| ()).ok_or(VfsError::NotFound)
}

pub fn mounted(path: &str) -> Option<Arc<dyn FileSystem>> {
    let key = join("", path);
    MOUNTS.lock().get(&key).cloned()
}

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

fn covers(mount: &str, path: &str) -> bool {
    mount.is_empty()
        || path == mount
        || (path.len() > mount.len()
            && path.starts_with(mount)
            && path.as_bytes()[mount.len()] == b'/')
}

fn relative_to(mount: &str, path: &str) -> String {
    if mount.is_empty() {
        return path.to_string();
    }
    if path.len() == mount.len() {
        return String::new();
    }
    path[mount.len() + 1..].to_string()
}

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

pub fn join_root(root: &str, cwd: &str, path: &str) -> String {
    let inner = join(cwd, path);
    if root.is_empty() {
        inner
    } else {
        join(root, &inner)
    }
}

pub fn canonical_path(path: &str) -> String {
    canonical(&join("", path))
}

pub fn covers_path(mount: &str, path: &str) -> bool {
    covers(mount, path)
}

pub const DT_UNKNOWN: u8 = 0;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;

pub(crate) fn dirent_type(ext2_type: u8) -> u8 {
    match ext2_type {
        1 => DT_REG,
        2 => DT_DIR,
        7 => DT_LNK,
        _ => DT_UNKNOWN,
    }
}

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

pub fn resolve(path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.lookup(&rel)
}

pub fn resolve_follow(root: &str, path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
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

fn parent_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

pub fn resolve_or_create(path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.create(&rel)
}

pub fn unlink(path: &str) -> Result<(), VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.unlink(&rel)
}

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

pub fn mkdir(path: &str) -> Result<(), VfsError> {
    let full = join("", path);
    let (fs, rel) = dispatch(&full).ok_or(VfsError::NotFound)?;
    fs.mkdir(&rel)
}

pub fn read_file(path: &str) -> Option<Vec<u8>> {
    let node = resolve_follow("", path).ok()?;
    node_bytes(node.as_ref())
}

pub fn node_bytes(node: &dyn VfsNode) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; node.size() as usize];
    let got = node.read_at(0, &mut buf).ok()?;
    buf.truncate(got);
    Some(buf)
}

pub(crate) fn write_dirent(
    out: &mut [u8],
    ino: u64,
    off: u64,
    d_type: u8,
    name: &str,
) -> Option<usize> {
    let fixed = 19;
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
        assert_eq!(canonical("/a/../etc"), "");
        assert_eq!(canonical(canonical("/bin/busybox").as_str()), "bin/busybox");
    }

    #[test]
    fn join_carries_the_cwd() {
        assert_eq!(join("etc", "motd"), "etc/motd");
        assert_eq!(join("", "bin/busybox"), "bin/busybox");
        assert_eq!(join("etc", "/bin"), "bin");
        assert_eq!(join("etc", ".."), "");
        assert_eq!(join("", ""), "");
    }
}
