use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::{
    AhciError, AtaError, NvmeError, VirtioError, ata_read_sectors, virtio_blk_read,
};

use crate::vfs::{DT_UNKNOWN, FileSystem, FileType, VfsError, VfsNode, dirent_type, write_dirent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Ata,
    VirtioBlk,
    Nvme,
    Ahci,
}

const ROOT_INO: u64 = 2;
const SUPER_OFFSET: usize = 1024;
const SUPER_SIZE: usize = 1024;
const SUPER_MAGIC: u16 = 0xEF53;
const INCOMPAT_FILETYPE: u32 = 0x2;
const MODE_DIR: u16 = 0x4000;
const MODE_SYMLINK: u16 = 0xA000;
const GD_SIZE: usize = 32;
const DIRENT_FIXED: usize = 8;
const FAST_LINK_MAX: usize = 60;
const SECTOR: usize = 512;
const MAX_BURST: usize = 16;

#[derive(Debug, Clone)]
struct Superblock {
    blocks_count: u64,
    inodes_count: u64,
    block_size: usize,
    blocks_per_group: u64,
    inodes_per_group: u64,
    inodes_per_block: usize,
    inode_size: usize,
    has_filetype: bool,
}

impl Superblock {
    fn parse(buf: &[u8]) -> Result<Self, VfsError> {
        let rd16 = |at: usize| u16::from_le_bytes([buf[at], buf[at + 1]]);
        let rd32 = |at: usize| u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
        if rd16(56) != SUPER_MAGIC {
            return Err(VfsError::NotFound);
        }
        let log_block_size = rd32(24);
        if log_block_size > 6 {
            return Err(VfsError::BadPath);
        }
        let block_size = 1024usize << log_block_size;
        let revision = rd32(76);
        let (inode_size, has_filetype) = if revision == 0 {
            (128, false)
        } else {
            let size = usize::from(rd16(88));
            if size < 128 || size > block_size || !size.is_power_of_two() {
                return Err(VfsError::BadPath);
            }
            (size, rd32(96) & INCOMPAT_FILETYPE != 0)
        };
        let fs = Self {
            blocks_count: u64::from(rd32(4)),
            inodes_count: u64::from(rd32(0)),
            block_size,
            blocks_per_group: u64::from(rd32(32)),
            inodes_per_group: u64::from(rd32(40)),
            inodes_per_block: block_size / inode_size,
            inode_size,
            has_filetype,
        };
        if fs.blocks_per_group == 0
            || fs.inodes_per_group == 0
            || fs.blocks_count == 0
            || fs.inodes_count == 0
            || fs.inodes_per_block == 0
        {
            return Err(VfsError::BadPath);
        }
        Ok(fs)
    }

    fn superblock_block(&self) -> u64 {
        if self.block_size == 1024 { 1 } else { 0 }
    }

    fn group_count(&self) -> u64 {
        self.inodes_count.div_ceil(self.inodes_per_group)
    }
}

#[derive(Debug, Clone, Copy)]
struct GroupDesc {
    inode_table: u64,
}

impl GroupDesc {
    fn parse(buf: &[u8]) -> Self {
        Self {
            inode_table: u64::from(u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]])),
        }
    }
}

#[derive(Debug, Clone)]
struct Inode {
    mode: u16,
    size: u64,
    sectors: u32,
    block_area: [u8; FAST_LINK_MAX],
}

impl Inode {
    fn parse(buf: &[u8]) -> Self {
        let rd16 = |at: usize| u16::from_le_bytes([buf[at], buf[at + 1]]);
        let rd32 = |at: usize| u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
        let mut block_area = [0u8; FAST_LINK_MAX];
        block_area.copy_from_slice(&buf[40..100]);
        let high = if rd16(0) & MODE_DIR == 0 {
            u64::from(rd32(108))
        } else {
            0
        };
        Self {
            mode: rd16(0),
            size: high << 32 | u64::from(rd32(4)),
            sectors: rd32(28),
            block_area,
        }
    }

    fn is_dir(&self) -> bool {
        self.mode & MODE_DIR == MODE_DIR
    }

    fn is_symlink(&self) -> bool {
        self.mode & MODE_SYMLINK == MODE_SYMLINK
    }

    fn pointers(&self) -> [u32; 15] {
        let mut out = [0u32; 15];
        for (index, word) in out.iter_mut().enumerate() {
            let at = index * 4;
            *word = u32::from_le_bytes([
                self.block_area[at],
                self.block_area[at + 1],
                self.block_area[at + 2],
                self.block_area[at + 3],
            ]);
        }
        out
    }

    fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && self.size <= FAST_LINK_MAX as u64 && self.sectors == 0
    }
}

#[derive(Debug, Clone)]
struct DirEntry {
    ino: u64,
    ext2_type: u8,
    name: String,
}

fn parse_dir_entries(data: &[u8], has_filetype: bool) -> Result<Vec<DirEntry>, VfsError> {
    let mut entries = Vec::new();
    let mut at = 0usize;
    while at + DIRENT_FIXED <= data.len() {
        let ino = u64::from(u32::from_le_bytes([
            data[at],
            data[at + 1],
            data[at + 2],
            data[at + 3],
        ]));
        let rec_len = usize::from(u16::from_le_bytes([data[at + 4], data[at + 5]]));
        let (name_len, ext2_type) = if has_filetype {
            (usize::from(data[at + 6]), data[at + 7])
        } else {
            (
                usize::from(u16::from_le_bytes([data[at + 6], data[at + 7]])),
                0,
            )
        };
        if rec_len < DIRENT_FIXED || at + rec_len > data.len() {
            return Err(VfsError::Io);
        }
        if ino != 0 && name_len > 0 && DIRENT_FIXED + name_len <= rec_len {
            entries.push(DirEntry {
                ino,
                ext2_type,
                name: String::from_utf8_lossy(
                    &data[at + DIRENT_FIXED..at + DIRENT_FIXED + name_len],
                )
                .into_owned(),
            });
        }
        at += rec_len;
    }
    Ok(entries)
}

struct Ext2Core {
    superblock: Superblock,
    groups: Vec<GroupDesc>,
    backend: Backend,
}

impl Ext2Core {
    fn read_inode(&self, ino: u64) -> Result<Inode, VfsError> {
        if ino == 0 || ino > self.superblock.inodes_count {
            return Err(VfsError::NotFound);
        }
        let index = ino - 1;
        let group = (index / self.superblock.inodes_per_group) as usize;
        let slot = (index % self.superblock.inodes_per_group) as usize;
        let group = self.groups.get(group).ok_or(VfsError::NotFound)?;
        let offset = slot * self.superblock.inode_size;
        let block = group.inode_table + (offset / self.superblock.block_size) as u64;
        let inside = offset % self.superblock.block_size;
        let raw = self.read_block(block)?;
        Ok(Inode::parse(
            &raw[inside..inside + self.superblock.inode_size],
        ))
    }

    fn read_block(&self, block: u64) -> Result<Vec<u8>, VfsError> {
        let size = self.superblock.block_size as u64;
        read_bytes(block * size, self.superblock.block_size, self.backend)
    }

    fn resolve(&self, path: &str) -> Result<(u64, Inode), VfsError> {
        let mut current = (ROOT_INO, self.read_inode(ROOT_INO)?);
        for component in path.split('/').filter(|c| !c.is_empty()) {
            if component.len() > 255 {
                return Err(VfsError::BadPath);
            }
            let entries = self.dir_entries(&current.1)?;
            let found = entries
                .iter()
                .find(|entry| entry.name == component)
                .ok_or(VfsError::NotFound)?;
            let ino = found.ino;
            current = (ino, self.read_inode(ino)?);
        }
        Ok(current)
    }

    fn dir_entries(&self, inode: &Inode) -> Result<Vec<DirEntry>, VfsError> {
        if !inode.is_dir() {
            return Err(VfsError::NotDirectory);
        }
        let data = self.inode_data(inode)?;
        parse_dir_entries(&data, self.superblock.has_filetype)
    }

    fn inode_data(&self, inode: &Inode) -> Result<Vec<u8>, VfsError> {
        let blocks = inode.size.div_ceil(self.superblock.block_size as u64);
        let mut out = vec![0u8; inode.size as usize];
        let block_size = self.superblock.block_size;
        for index in 0..blocks {
            let start = (index as usize) * block_size;
            let end = ((start + block_size) as u64).min(inode.size) as usize;
            if let Some(block) = self.file_block(inode, index)? {
                let raw = self.read_block(block)?;
                out[start..end].copy_from_slice(&raw[..end - start]);
            }
        }
        Ok(out)
    }

    fn file_block(&self, inode: &Inode, index: u64) -> Result<Option<u64>, VfsError> {
        let pointers = inode.pointers();
        let per_block = (self.superblock.block_size / 4) as u64;
        let (ptr, level, sub) = if index < 12 {
            (pointers[index as usize], 0, 0)
        } else if index < 12 + per_block {
            (pointers[12], 1, index - 12)
        } else if index < 12 + per_block * per_block {
            (pointers[13], 2, index - 12 - per_block)
        } else {
            (pointers[14], 3, index - 12 - per_block * per_block)
        };
        self.walk_tree(ptr, level, sub, per_block)
    }

    fn walk_tree(
        &self,
        ptr: u32,
        level: usize,
        sub: u64,
        per_block: u64,
    ) -> Result<Option<u64>, VfsError> {
        if ptr == 0 {
            return Ok(None);
        }
        if level == 0 {
            return Ok(Some(u64::from(ptr)));
        }
        let block = self.read_block(u64::from(ptr))?;
        let scale = per_block.pow(level as u32 - 1);
        let slot = if level == 1 { sub } else { sub / scale };
        let at = slot as usize * 4;
        if at + 4 > block.len() {
            return Err(VfsError::Io);
        }
        let next = u32::from_le_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]);
        let rest = if level == 1 { 0 } else { sub % scale };
        self.walk_tree(next, level - 1, rest, per_block)
    }

    fn link_target(&self, inode: &Inode) -> Result<String, VfsError> {
        if !inode.is_symlink() {
            return Err(VfsError::NotFound);
        }
        let raw = if inode.is_fast_symlink() {
            inode.block_area[..inode.size as usize].to_vec()
        } else {
            self.inode_data(inode)?
        };
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }
}

pub struct Ext2Fs {
    core: Arc<Ext2Core>,
}

impl Ext2Fs {
    pub fn mount() -> Result<Arc<Self>, VfsError> {
        Self::mount_backend(Backend::Ata)
    }

    pub fn mount_backend(backend: Backend) -> Result<Arc<Self>, VfsError> {
        let sb = read_bytes(SUPER_OFFSET as u64, SUPER_SIZE, backend)?;
        let superblock = Superblock::parse(&sb)?;
        let groups = superblock.group_count();
        let table_bytes = groups as usize * GD_SIZE;
        let table_start = (superblock.superblock_block() + 1) * superblock.block_size as u64;
        let table = read_bytes(table_start, table_bytes, backend)?;
        let group_descs = (0..groups as usize)
            .map(|index| GroupDesc::parse(&table[index * GD_SIZE..]))
            .collect();
        let core = Ext2Core {
            superblock,
            groups: group_descs,
            backend,
        };
        Ok(Arc::new(Self {
            core: Arc::new(core),
        }))
    }

    pub fn block_size(&self) -> usize {
        self.core.superblock.block_size
    }

    pub fn total_blocks(&self) -> u64 {
        self.core.superblock.blocks_count
    }

    pub fn total_inodes(&self) -> u64 {
        self.core.superblock.inodes_count
    }
}

impl FileSystem for Ext2Fs {
    fn lookup(&self, path: &str) -> Result<Arc<dyn VfsNode>, VfsError> {
        let (ino, inode) = self.core.resolve(path)?;
        Ok(Arc::new(Ext2Node {
            core: self.core.clone(),
            ino,
            inode,
        }))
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

struct Ext2Node {
    core: Arc<Ext2Core>,
    ino: u64,
    inode: Inode,
}

impl VfsNode for Ext2Node {
    fn kind(&self) -> FileType {
        if self.inode.is_dir() {
            FileType::Dir
        } else if self.inode.is_symlink() {
            FileType::Symlink
        } else {
            FileType::File
        }
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn size(&self) -> u64 {
        self.inode.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        if self.inode.is_dir() {
            return Err(VfsError::NotDirectory);
        }
        if self.inode.is_symlink() {
            let target = self.core.link_target(&self.inode)?;
            let start = (offset as usize).min(target.len());
            let end = (start + buf.len()).min(target.len());
            buf[..end - start].copy_from_slice(&target.as_bytes()[start..end]);
            return Ok(end - start);
        }
        let size = self.inode.size;
        let start = offset.min(size) as usize;
        let end = offset.saturating_add(buf.len() as u64).min(size) as usize;
        let block_size = self.core.superblock.block_size;
        let mut written = start;
        while written < end {
            let index = written / block_size;
            let Some(block) = self.core.file_block(&self.inode, index as u64)? else {
                let hole_end = ((index + 1) * block_size).min(end);
                buf[written - start..hole_end - start].fill(0);
                written = hole_end;
                continue;
            };
            let raw = self.core.read_block(block)?;
            let from = written % block_size;
            let take = (block_size - from).min(end - written);
            buf[written - start..written - start + take].copy_from_slice(&raw[from..from + take]);
            written += take;
        }
        Ok(end - start)
    }

    fn write_at(&self, _offset: u64, _bytes: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn truncate(&self) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn readdir(&self, index: u64, out: &mut [u8]) -> Result<(usize, u64), VfsError> {
        let entries = self.core.dir_entries(&self.inode)?;
        let mut written = 0;
        let mut cursor = index;
        for (position, entry) in entries.iter().enumerate().skip(index as usize) {
            let d_type = if self.core.superblock.has_filetype {
                dirent_type(entry.ext2_type)
            } else {
                DT_UNKNOWN
            };
            let Some(step) = write_dirent(
                &mut out[written..],
                entry.ino,
                position as u64 + 1,
                d_type,
                &entry.name,
            ) else {
                break;
            };
            written += step;
            cursor = position as u64 + 1;
        }
        Ok((written, cursor))
    }

    fn link_target(&self) -> Option<String> {
        if !self.inode.is_symlink() {
            return None;
        }
        self.core.link_target(&self.inode).ok()
    }
}

fn read_bytes(offset: u64, bytes: usize, backend: Backend) -> Result<Vec<u8>, VfsError> {
    let mut out = vec![0u8; bytes];
    let mut done = 0usize;
    while done < bytes {
        let remaining = bytes - done;
        let cap = match backend {
            Backend::Ahci => MAX_BURST / 2,
            _ => MAX_BURST,
        };
        let sectors = remaining.div_ceil(SECTOR).clamp(1, cap);
        let lba = offset / SECTOR as u64 + (done / SECTOR) as u64;
        let mut raw = vec![0u8; sectors * SECTOR];
        let result = match backend {
            Backend::Ata => match ata_read_sectors(lba, sectors, &mut raw) {
                Ok(()) => Ok(()),
                Err(AtaError::NoDrive) => Err(VfsError::NotFound),
                Err(_) => Err(VfsError::Io),
            },
            Backend::Nvme => match nivis_core::frame::nvme_read_sectors(lba, sectors, &mut raw) {
                Ok(()) => Ok(()),
                Err(NvmeError::NoDevice) => Err(VfsError::NotFound),
                Err(_) => Err(VfsError::Io),
            },
            Backend::VirtioBlk => match virtio_blk_read(lba, sectors, &mut raw) {
                Ok(()) => Ok(()),
                Err(VirtioError::NoDevice) => Err(VfsError::NotFound),
                Err(_) => Err(VfsError::Io),
            },
            Backend::Ahci => match nivis_core::frame::ahci_read_sectors(lba, sectors, &mut raw) {
                Ok(()) => Ok(()),
                Err(AhciError::NoDevice) => Err(VfsError::NotFound),
                Err(_) => Err(VfsError::Io),
            },
        };
        match result {
            Ok(()) => {
                let take = raw.len().min(remaining);
                out[done..done + take].copy_from_slice(&raw[..take]);
                done += take;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;


    fn superblock_bytes() -> Vec<u8> {
        let mut buf = vec![0u8; SUPER_SIZE];
        let wr32 = |buf: &mut [u8], at: usize, value: u32| {
            buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        let wr16 = |buf: &mut [u8], at: usize, value: u16| {
            buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
        };
        wr32(&mut buf, 0, 64);
        wr32(&mut buf, 4, 2048);
        wr32(&mut buf, 24, 0);
        wr32(&mut buf, 32, 1024);
        wr32(&mut buf, 40, 64);
        wr16(&mut buf, 56, SUPER_MAGIC);
        wr16(&mut buf, 58, 1);
        wr32(&mut buf, 76, 1);
        wr32(&mut buf, 84, 11);
        wr16(&mut buf, 88, 128);
        wr32(&mut buf, 96, INCOMPAT_FILETYPE);
        buf
    }

    fn dir_block_bytes(entries: &[(u32, u8, &str)]) -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        let count = entries.len();
        let mut at = 0;
        for (position, (ino, ext_type, name)) in entries.iter().enumerate() {
            let need = DIRENT_FIXED + name.len() + 1;
            let rec_len = if position + 1 == count {
                1024 - at
            } else {
                need.div_ceil(4) * 4
            };
            buf[at..at + 4].copy_from_slice(&ino.to_le_bytes());
            buf[at + 4..at + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
            buf[at + 6] = name.len() as u8;
            buf[at + 7] = *ext_type;
            buf[at + DIRENT_FIXED..at + DIRENT_FIXED + name.len()].copy_from_slice(name.as_bytes());
            at += rec_len;
        }
        buf
    }

    #[test]
    fn superblock_parses_geometry_and_filetype() {
        let sb = Superblock::parse(&superblock_bytes()).expect("parses");
        assert_eq!(sb.block_size, 1024);
        assert_eq!(sb.blocks_count, 2048);
        assert_eq!(sb.inodes_count, 64);
        assert_eq!(sb.inodes_per_group, 64);
        assert_eq!(sb.group_count(), 1);
        assert_eq!(sb.superblock_block(), 1);
        assert!(sb.has_filetype);
        assert_eq!(sb.inodes_per_block, 8);
    }

    #[test]
    fn superblock_refuses_garbage_and_strangers() {
        let mut buf = superblock_bytes();
        buf[56] = 0;
        assert_eq!(Superblock::parse(&buf), Err(VfsError::NotFound));

        let mut buf = superblock_bytes();
        buf[24..28].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(Superblock::parse(&buf), Err(VfsError::BadPath));

        let mut buf = superblock_bytes();
        buf[96..100].copy_from_slice(&0x200u32.to_le_bytes());
        assert_eq!(Superblock::parse(&buf), Err(VfsError::BadPath));

        let mut buf = superblock_bytes();
        buf[88..90].copy_from_slice(&100u16.to_le_bytes());
        assert_eq!(Superblock::parse(&buf), Err(VfsError::BadPath));
    }

    #[test]
    fn rev0_filesystem_has_fixed_inodes_and_no_filetype() {
        let mut buf = superblock_bytes();
        buf[76..80].copy_from_slice(&0u32.to_le_bytes());
        buf[96..100].copy_from_slice(&0u32.to_le_bytes());
        let sb = Superblock::parse(&buf).expect("parses");
        assert_eq!(sb.inode_size, 128);
        assert!(!sb.has_filetype);
    }

    #[test]
    fn directory_entries_parse_in_order_and_skip_deleted() {
        let block = dir_block_bytes(&[
            (2, 2, "."),
            (2, 2, ".."),
            (11, 2, "lost+found"),
            (12, 1, "motd"),
            (0, 0, "ghost"),
        ]);
        let entries = parse_dir_entries(&block, true).expect("parses");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec![".", "..", "lost+found", "motd"]);
        assert_eq!(entries[0].ino, 2);
        assert_eq!(entries[2].ext2_type, 2);
        assert_eq!(entries[3].ext2_type, 1);
    }

    #[test]
    fn rev0_entries_read_the_packed_name_length() {
        let mut block = dir_block_bytes(&[(12, 0, "motd")]);
        block[6] = 4;
        block[7] = 0;
        let entries = parse_dir_entries(&block, false).expect("parses");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "motd");
        assert_eq!(entries[0].ext2_type, 0);
    }

    #[test]
    fn corrupted_directory_records_are_a_refusal() {
        let mut block = dir_block_bytes(&[(2, 2, ".")]);
        block[4..6].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(parse_dir_entries(&block, true), Err(VfsError::Io));

        let mut block = dir_block_bytes(&[(2, 2, ".")]);
        block[4..6].copy_from_slice(&2000u16.to_le_bytes());
        assert_eq!(parse_dir_entries(&block, true), Err(VfsError::Io));
    }

    #[test]
    fn inode_pointers_come_out_little_endian() {
        let mut buf = vec![0u8; 128];
        buf[0..2].copy_from_slice(&MODE_DIR.to_le_bytes());
        buf[40..44].copy_from_slice(&5u32.to_le_bytes());
        buf[88..92].copy_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        let inode = Inode::parse(&buf);
        let pointers = inode.pointers();
        assert_eq!(pointers[0], 5);
        assert_eq!(pointers[12], 0x1A2B3C4D);
        assert!(inode.is_dir());
        assert!(!inode.is_symlink());
    }

    #[test]
    fn fast_symlinks_live_in_the_inode() {
        let mut buf = vec![0u8; 128];
        buf[0..2].copy_from_slice(&MODE_SYMLINK.to_le_bytes());
        buf[4..8].copy_from_slice(&11u32.to_le_bytes());
        buf[40..51].copy_from_slice(b"/bin/busybo");
        let inode = Inode::parse(&buf);
        assert!(inode.is_fast_symlink());
        assert_eq!(&inode.block_area[..11], b"/bin/busybo");

        buf[28..32].copy_from_slice(&2u32.to_le_bytes());
        let inode = Inode::parse(&buf);
        assert!(!inode.is_fast_symlink());
    }

    #[test]
    fn group_descriptors_read_the_inode_table_block() {
        let mut table = vec![0u8; GD_SIZE * 2];
        table[8..12].copy_from_slice(&48u32.to_le_bytes());
        table[GD_SIZE + 8..GD_SIZE + 12].copy_from_slice(&96u32.to_le_bytes());
        assert_eq!(GroupDesc::parse(&table).inode_table, 48);
        assert_eq!(GroupDesc::parse(&table[GD_SIZE..]).inode_table, 96);
    }
}
