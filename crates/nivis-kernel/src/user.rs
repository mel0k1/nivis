use core::sync::atomic::{AtomicU64, Ordering};

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

use nivis_core::frame::idt;
use nivis_core::frame::{PhysAddr, VirtAddr, phys_slice, phys_slice_mut};
use nivis_core::mm::paging::{Flags, Mapper};
use nivis_core::mm::{FRAME_SIZE, PmmError, addr_of_frame};

use crate::pmem;
use crate::sched;
use crate::vmem::{self, checked_backend, hhdm_offset};

const USER_STACK_TOP: u64 = 0x0000_7fff_f000_0000;
const USER_STACK_BYTES: u64 = 64 * 1024;
const USER_LIMIT: u64 = USER_STACK_TOP - USER_STACK_BYTES;

const KERNEL_STACK_WORDS: usize = sched::KERNEL_STACK_WORDS;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LE: u8 = 1;
pub const ELF_ET_EXEC: u64 = 2;
pub const ELF_ET_DYN: u64 = 3;
const ELF_EM_X86_64: u64 = 62;
const PT_LOAD: u64 = 1;
const PT_DYNAMIC: u64 = 2;
const PT_INTERP: u64 = 3;
const PF_X: u64 = 1;
const PF_W: u64 = 2;

const ET_DYN_BASE: u64 = 0x400000;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserError {
    OutOfFrames,
    InvalidImage,
}

static USER_HHDM: AtomicU64 = AtomicU64::new(0);

static SPACE_FRAMES: SpinLock<BTreeMap<u64, u64>> = SpinLock::new(BTreeMap::new());

pub fn warm_up() {
    SPACE_FRAMES.lock().insert(u64::MAX, 1);
    SPACE_FRAMES.lock().remove(&u64::MAX);
}

pub fn frames_of(space: u64) -> u64 {
    SPACE_FRAMES.lock().get(&space).copied().unwrap_or(0)
}

fn charge(space: u64) {
    let mut ledger = SPACE_FRAMES.lock();
    ledger.entry(space).and_modify(|n| *n += 1).or_insert(1);
}

pub(crate) fn uncharge(space: u64) {
    let mut ledger = SPACE_FRAMES.lock();
    if let Some(n) = ledger.get_mut(&space) {
        *n = n.saturating_sub(1);
    }
}

pub fn init(hhdm_offset: u64) {
    USER_HHDM.store(hhdm_offset, Ordering::Relaxed);
}

pub fn mmap_region_top() -> u64 {
    USER_LIMIT
}

pub struct UserImage {
    pub space: u64,
    pub saved_rsp: usize,
    pub kernel_stack: Vec<u64>,
    pub brk: u64,
    pub mmap_top: u64,
    pub interp_base: u64,
}

pub fn load_elf(name: &'static str, bytes: &[u8]) -> Result<UserImage, UserError> {
    load_elf_argv::<&str>(name, bytes, &[])
}

pub struct ExecImage {
    pub space: u64,
    pub saved_rsp: usize,
    pub brk: u64,
    pub mmap_top: u64,
}

pub fn load_elf_exec<S: AsRef<str>>(
    name: &str,
    bytes: &[u8],
    argv: &[S],
) -> Result<ExecImage, UserError> {
    let image = load_elf_argv(name, bytes, argv)?;
    Ok(ExecImage {
        space: image.space,
        saved_rsp: image.saved_rsp,
        brk: image.brk,
        mmap_top: image.mmap_top,
    })
}

pub fn load_elf_argv<S: AsRef<str>>(
    name: &str,
    bytes: &[u8],
    argv: &[S],
) -> Result<UserImage, UserError> {
    let hhdm = hhdm_offset();
    let space = new_address_space(hhdm)?;
    let owned: Vec<&str> = argv.iter().map(|arg| arg.as_ref()).collect();
    let result = load_into(name, bytes, &owned, space, hhdm);
    if result.is_err() {
        release_space(space);
    }
    result
}

fn load_into(
    name: &str,
    bytes: &[u8],
    argv: &[&str],
    space: u64,
    hhdm: u64,
) -> Result<UserImage, UserError> {
    header(bytes)?;
    let base = if le_u16(bytes, 16) == ELF_ET_DYN {
        ET_DYN_BASE
    } else {
        0
    };
    let (entry, image_end, phdr_addr, phnum) = map_segments(bytes, base, space, hhdm)?;

    let mut at_base = 0;
    let mut mmap_top = USER_LIMIT;
    let mut entry = entry;
    let app_entry = entry;
    if let Some(interp) = interp_path(bytes) {
        let interp_bytes = crate::vfs::read_file(&interp).ok_or(UserError::InvalidImage)?;
        if header(&interp_bytes).is_err()
            || le_u16(&interp_bytes, 16) != ELF_ET_DYN
            || interp_path(&interp_bytes).is_some()
        {
            return Err(UserError::InvalidImage);
        }
        let span = image_span(&interp_bytes);
        let interp_base = (USER_LIMIT - span) & !0xfff;
        let (interp_entry, _, _, _) = map_segments(&interp_bytes, interp_base, space, hhdm)?;
        entry = interp_entry;
        at_base = interp_base;
        mmap_top = interp_base;
    }

    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, space);
    let stack_base = USER_STACK_TOP - USER_STACK_BYTES;
    for page in 0..USER_STACK_BYTES / FRAME_SIZE {
        let frame = alloc_frame(space)?;
        mapper
            .map_frame(
                VirtAddr::new(stack_base + page * FRAME_SIZE),
                frame,
                Flags::USER.union(Flags::WRITABLE).union(Flags::NO_EXECUTE),
            )
            .map_err(|_| UserError::OutOfFrames)?;
    }

    let (block_start, block) = build_stack_block(argv, name, app_entry, at_base, phdr_addr, phnum);
    write_user_bytes(&mut mapper, hhdm, block_start, &block)?;

    let (words, frame_addr) = idt::initial_frame_words(
        block_start as usize,
        entry as usize,
        0,
        0,
        0x202,
        nivis_core::frame::gdt::USER_CS,
        nivis_core::frame::gdt::USER_SS,
    );
    let words_bytes: &[u8] = unsafe {
        core::slice::from_raw_parts(
            words.as_ptr() as *const u8,
            words.len() * core::mem::size_of::<u64>(),
        )
    };
    write_user_bytes(&mut mapper, hhdm, frame_addr as u64, words_bytes)?;

    let kernel_stack = alloc::vec![0u64; KERNEL_STACK_WORDS];
    klog!(
        "user: {} loaded, entry {:#x}, at_base {:#x}, stack top {:#x}, brk {:#x}",
        name,
        entry,
        at_base,
        USER_STACK_TOP,
        image_end
    );
    Ok(UserImage {
        space,
        saved_rsp: frame_addr,
        kernel_stack,
        brk: image_end,
        mmap_top,
        interp_base: at_base,
    })
}

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;

fn build_stack_block(
    argv: &[&str],
    exec_fn: &str,
    entry: u64,
    at_base: u64,
    phdr_addr: u64,
    phnum: u64,
) -> (u64, Vec<u8>) {
    let mut strings: Vec<u8> = Vec::new();
    for arg in argv {
        strings.extend_from_slice(arg.as_bytes());
        strings.push(0);
    }
    let exec_fn_offset = strings.len();
    strings.extend_from_slice(exec_fn.as_bytes());
    strings.push(0);
    let random_offset = strings.len();
    strings.extend_from_slice(&[
        0x5e, 0x1f, 0x7b, 0x2c, 0x93, 0x44, 0x08, 0x66, 0xd1, 0x22, 0x5a, 0x0b, 0x77, 0x3e, 0x91,
        0x4d,
    ]);

    let auxv_pairs = if phdr_addr != 0 { 3 } else { 0 } + 14;
    let fixed_len = 8 + (argv.len() + 1) * 8 + 8 + auxv_pairs * 2 * 8;
    let total = fixed_len + strings.len();
    let base = (USER_STACK_TOP - total as u64) & !0xf;
    let strings_base = base + fixed_len as u64;

    let mut block: Vec<u8> = vec![0u8; fixed_len];
    block[0..8].copy_from_slice(&(argv.len() as u64).to_le_bytes());
    let mut cursor = 8;
    for index in 0..argv.len() {
        let ptr = strings_base + argv_string_offset(argv, index);
        block[cursor..cursor + 8].copy_from_slice(&ptr.to_le_bytes());
        cursor += 8;
    }
    cursor += 8;
    cursor += 8;

    let mut auxv: Vec<u64> = Vec::with_capacity(auxv_pairs * 2);
    let pair = |auxv: &mut Vec<u64>, key: u64, value: u64| {
        auxv.push(key);
        auxv.push(value);
    };
    if phdr_addr != 0 {
        pair(&mut auxv, AT_PHDR, phdr_addr);
        pair(&mut auxv, AT_PHENT, 56);
        pair(&mut auxv, AT_PHNUM, phnum);
    }
    pair(&mut auxv, AT_PAGESZ, FRAME_SIZE);
    pair(&mut auxv, AT_HWCAP, 0);
    pair(&mut auxv, AT_CLKTCK, 100);
    pair(&mut auxv, AT_BASE, at_base);
    pair(&mut auxv, AT_FLAGS, 0);
    pair(&mut auxv, AT_ENTRY, entry);
    pair(&mut auxv, AT_UID, 0);
    pair(&mut auxv, AT_EUID, 0);
    pair(&mut auxv, AT_GID, 0);
    pair(&mut auxv, AT_EGID, 0);
    pair(&mut auxv, AT_SECURE, 0);
    pair(&mut auxv, AT_RANDOM, strings_base + random_offset as u64);
    pair(&mut auxv, AT_EXECFN, strings_base + exec_fn_offset as u64);
    pair(&mut auxv, AT_NULL, 0);
    for word in &auxv {
        block[cursor..cursor + 8].copy_from_slice(&word.to_le_bytes());
        cursor += 8;
    }

    block.extend_from_slice(&strings);
    (base, block)
}

fn argv_string_offset(argv: &[&str], index: usize) -> u64 {
    argv[..index].iter().map(|arg| arg.len() as u64 + 1).sum()
}

fn map_segments(
    bytes: &[u8],
    base: u64,
    space: u64,
    hhdm: u64,
) -> Result<(u64, u64, u64, u64), UserError> {
    header(bytes)?;
    let entry = le_u64(bytes, 24) + base;
    let phoff = le_u64(bytes, 32) as usize;
    let phentsize = le_u16(bytes, 54);
    let phnum = le_u16(bytes, 56) as usize;

    if phentsize != 56
        || phoff
            .checked_add(phnum * 56)
            .filter(|&end| end <= bytes.len())
            .is_none()
    {
        return Err(UserError::InvalidImage);
    }

    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let p_offset = le_u64(bytes, ph + 8) as usize;
        let vaddr = le_u64(bytes, ph + 16) + base;
        let filesz = le_u64(bytes, ph + 32) as usize;
        let memsz = le_u64(bytes, ph + 40) as usize;

        if (vaddr == 0 && base == 0)
            || memsz == 0
            || (vaddr & 0xfff) != ((p_offset as u64) & 0xfff)
            || vaddr
                .checked_add(memsz as u64)
                .is_none_or(|end| end > USER_LIMIT)
            || p_offset
                .checked_add(filesz)
                .is_none_or(|end| end > bytes.len())
            || filesz > memsz
        {
            return Err(UserError::InvalidImage);
        }
    }

    let mut rights: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
    let mut image_end = 0u64;
    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let vaddr = le_u64(bytes, ph + 16) + base;
        let memsz = le_u64(bytes, ph + 40);
        let p_flags = le_u32(bytes, ph + 4);
        image_end = image_end.max(vaddr + memsz);
        let first = vaddr & !0xfff;
        let end = (vaddr + memsz).next_multiple_of(FRAME_SIZE);
        for page in (first..end).step_by(FRAME_SIZE as usize) {
            let slot = rights.entry(page).or_insert((false, false));
            if p_flags & PF_W != 0 {
                slot.0 = true;
            }
            if p_flags & PF_X != 0 {
                slot.1 = true;
            }
        }
    }
    let brk = image_end.next_multiple_of(FRAME_SIZE);

    let phdr_addr = (0..phnum)
        .filter_map(|index| {
            let ph = phoff + index * 56;
            (le_u32(bytes, ph) == PT_LOAD)
                .then(|| {
                    let p_offset = le_u64(bytes, ph + 8) as usize;
                    let vaddr = le_u64(bytes, ph + 16) + base;
                    let filesz = le_u64(bytes, ph + 32) as usize;
                    (p_offset <= phoff && phoff < p_offset + filesz)
                        .then(|| vaddr + (phoff - p_offset) as u64)
                })
                .flatten()
        })
        .next()
        .unwrap_or(0);

    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, space);
    for (&page, &(writable, executable)) in rights.iter() {
        let mut flags = Flags::USER;
        if writable {
            flags = flags.union(Flags::WRITABLE);
        }
        if !executable {
            flags = flags.union(Flags::NO_EXECUTE);
        }
        let frame = alloc_frame(space)?;
        mapper
            .map_frame(VirtAddr::new(page), frame, flags)
            .map_err(|_| UserError::OutOfFrames)?;
    }

    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let p_offset = le_u64(bytes, ph + 8) as usize;
        let vaddr = le_u64(bytes, ph + 16) + base;
        let filesz = le_u64(bytes, ph + 32) as usize;
        let memsz = le_u64(bytes, ph + 40) as usize;
        zero_user_bytes(
            &mut mapper,
            hhdm,
            vaddr + filesz as u64,
            (memsz - filesz) as u64,
        )?;
        write_user_bytes(
            &mut mapper,
            hhdm,
            vaddr,
            &bytes[p_offset..p_offset + filesz],
        )?;
    }
    Ok((entry, brk, phdr_addr, phnum as u64))
}

fn header(bytes: &[u8]) -> Result<(), UserError> {
    if bytes.len() < 64
        || bytes[0..4] != ELF_MAGIC
        || bytes[4] != ELF_CLASS_64
        || bytes[5] != ELF_DATA_LE
    {
        return Err(UserError::InvalidImage);
    }
    let kind = le_u16(bytes, 16);
    if (kind != ELF_ET_EXEC && kind != ELF_ET_DYN) || le_u16(bytes, 18) != ELF_EM_X86_64 {
        return Err(UserError::InvalidImage);
    }
    Ok(())
}

pub fn elf_type(bytes: &[u8]) -> Option<u64> {
    header(bytes).ok()?;
    Some(le_u16(bytes, 16))
}

pub fn interp_path(bytes: &[u8]) -> Option<String> {
    if header(bytes).is_err() {
        return None;
    }
    let phoff = le_u64(bytes, 32) as usize;
    let phnum = le_u16(bytes, 56) as usize;
    phoff
        .checked_add(phnum * 56)
        .filter(|&end| end <= bytes.len())?;
    (0..phnum)
        .filter_map(|index| {
            let ph = phoff + index * 56;
            if le_u32(bytes, ph) != PT_INTERP {
                return None;
            }
            let off = le_u64(bytes, ph + 8) as usize;
            let filesz = le_u64(bytes, ph + 32) as usize;
            let raw = bytes.get(off..off.checked_add(filesz)?)?;
            let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            String::from_utf8(raw[..len].to_vec()).ok()
        })
        .next()
}

fn image_span(bytes: &[u8]) -> u64 {
    if bytes.len() < 64 {
        return 0;
    }
    let phoff = le_u64(bytes, 32) as usize;
    let phnum = le_u16(bytes, 56) as usize;
    if phoff
        .checked_add(phnum * 56)
        .filter(|&end| end <= bytes.len())
        .is_none()
    {
        return 0;
    }
    (0..phnum)
        .filter(|&index| le_u32(bytes, phoff + index * 56) == PT_LOAD)
        .map(|index| {
            let ph = phoff + index * 56;
            le_u64(bytes, ph + 16) + le_u64(bytes, ph + 40)
        })
        .max()
        .unwrap_or(0)
        .next_multiple_of(FRAME_SIZE)
}

pub fn dynamic_needed(bytes: &[u8]) -> Vec<String> {
    let mut needed = Vec::new();
    if header(bytes).is_err() {
        return needed;
    }
    let phoff = le_u64(bytes, 32) as usize;
    let phnum = le_u16(bytes, 56) as usize;
    if phoff
        .checked_add(phnum * 56)
        .filter(|&end| end <= bytes.len())
        .is_none()
    {
        return needed;
    }
    let Some((off, filesz)) = (0..phnum)
        .filter(|&index| le_u32(bytes, phoff + index * 56) == PT_DYNAMIC)
        .map(|index| {
            let ph = phoff + index * 56;
            (
                le_u64(bytes, ph + 8) as usize,
                le_u64(bytes, ph + 32) as usize,
            )
        })
        .next()
    else {
        return needed;
    };
    let Some(end) = off.checked_add(filesz).map(|end| end.min(bytes.len())) else {
        return needed;
    };
    let mut strtab = None;
    let mut entries: Vec<u64> = Vec::new();
    let mut at = off;
    while at + 16 <= end {
        let (tag, val) = (le_u64(bytes, at), le_u64(bytes, at + 8));
        at += 16;
        if tag == DT_NULL {
            break;
        }
        if tag == DT_STRTAB {
            strtab = Some(val);
        }
        if tag == DT_NEEDED {
            entries.push(val);
        }
    }
    let Some(strtab) = strtab else {
        return needed;
    };
    for val in entries {
        let name = (0..phnum)
            .filter_map(|index| {
                let ph = phoff + index * 56;
                if le_u32(bytes, ph) != PT_LOAD {
                    return None;
                }
                let p_offset = le_u64(bytes, ph + 8) as usize;
                let vaddr = le_u64(bytes, ph + 16);
                let filesz = le_u64(bytes, ph + 32) as usize;
                let name_vaddr = strtab.checked_add(val)?;
                let delta = name_vaddr.checked_sub(vaddr)?;
                if delta >= filesz as u64 {
                    return None;
                }
                let str_off = p_offset.checked_add(delta as usize)?;
                if str_off >= bytes.len() {
                    return None;
                }
                let raw = &bytes[str_off..];
                let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                core::str::from_utf8(&raw[..len]).ok().map(String::from)
            })
            .next();
        if let Some(name) = name {
            needed.push(name);
        }
    }
    needed
}

fn le_u16(bytes: &[u8], off: usize) -> u64 {
    u16::from_le_bytes(bytes[off..off + 2].try_into().expect("range checked")) as u64
}

fn le_u32(bytes: &[u8], off: usize) -> u64 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().expect("range checked")) as u64
}

fn le_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().expect("range checked"))
}

fn new_address_space(hhdm: u64) -> Result<u64, UserError> {
    let space = pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame())
        .unwrap_or(Err(PmmError::OutOfFrames))
        .map_err(|_| UserError::OutOfFrames)?;
    charge(space);
    let kernel = vmem::kernel_pml4().ok_or(UserError::InvalidImage)?;
    {
        let root = phys_slice_mut::<u64>(addr_of_frame(space), 512, hhdm)
            .map_err(|_| UserError::InvalidImage)?;
        root.fill(0);
        let kernel_root = phys_slice::<u64>(addr_of_frame(kernel), 512, hhdm)
            .map_err(|_| UserError::InvalidImage)?;
        root[256..512].copy_from_slice(&kernel_root[256..512]);
    }
    Ok(space)
}

pub fn clone_space(src: u64) -> Result<u64, UserError> {
    let hhdm = hhdm_offset();
    let dst = new_address_space(hhdm)?;
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, dst);
    match clone_table_below(src, 0, 0, &mut mapper, hhdm, dst) {
        Ok(()) => Ok(dst),
        Err(_) => {
            release_space(dst);
            Err(UserError::OutOfFrames)
        }
    }
}

fn clone_table_below(
    src_frame: u64,
    level: u8,
    base: u64,
    mapper: &mut Mapper<'_>,
    hhdm: u64,
    dst: u64,
) -> Result<(), UserError> {
    let table = phys_slice::<u64>(addr_of_frame(src_frame), 512, hhdm)
        .map_err(|_| UserError::InvalidImage)?;
    let entries = if level == 0 { &table[0..256] } else { table };
    for (index, &entry) in entries.iter().enumerate() {
        if entry & 1 == 0 {
            continue;
        }
        if entry & (1 << 7) != 0 && (1..=2).contains(&level) {
            return Err(UserError::InvalidImage);
        }
        let child_base = base | ((index as u64) << (39 - 9 * level as u64));
        if level < 3 {
            let next = entry & 0x000f_ffff_ffff_f000;
            clone_table_below(next / FRAME_SIZE, level + 1, child_base, mapper, hhdm, dst)?;
            continue;
        }
        let mut flags = Flags::USER;
        if entry & 2 != 0 {
            flags = flags.union(Flags::WRITABLE);
        }
        if entry & (1 << 63) != 0 {
            flags = flags.union(Flags::NO_EXECUTE);
        }
        let src_phys = entry & 0x000f_ffff_ffff_f000;
        let new = alloc_frame(dst)?;
        mapper
            .map_frame(VirtAddr::new(child_base), new, flags)
            .map_err(|_| UserError::OutOfFrames)?;
        let (src, dst) = (
            phys_slice::<u8>(PhysAddr::new(src_phys), FRAME_SIZE as usize, hhdm)
                .map_err(|_| UserError::InvalidImage)?,
            phys_slice_mut::<u8>(addr_of_frame(new), FRAME_SIZE as usize, hhdm)
                .map_err(|_| UserError::InvalidImage)?,
        );
        dst.copy_from_slice(src);
    }
    Ok(())
}

pub fn release_space(space: u64) {
    let hhdm = hhdm_offset();
    free_table_below(space, 0, hhdm);
    free_frame_raw(space);
    SPACE_FRAMES.lock().remove(&space);
    klog!("user: address space {} released", space);
}

fn free_table_below(frame: u64, level: u8, hhdm: u64) -> u64 {
    let Ok(table) = phys_slice::<u64>(addr_of_frame(frame), 512, hhdm) else {
        return 0;
    };
    let mut freed = 0u64;
    let entries = if level == 0 { &table[0..256] } else { table };
    for &entry in entries {
        if entry & 1 == 0 {
            continue;
        }
        let leaf_frame = entry & 0x000f_ffff_ffff_f000;
        if entry & (1 << 7) != 0 && (1..=2).contains(&level) {
            free_frame_raw(leaf_frame / FRAME_SIZE);
            freed += 1;
            continue;
        }
        if level < 3 {
            freed += free_table_below(leaf_frame / FRAME_SIZE, level + 1, hhdm);
        }
        free_frame_raw(leaf_frame / FRAME_SIZE);
        freed += 1;
    }
    freed
}

pub(crate) fn alloc_frame(space: u64) -> Result<u64, UserError> {
    let frame = pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame())
        .unwrap_or(Err(PmmError::OutOfFrames))
        .map_err(|_| UserError::OutOfFrames)?;
    charge(space);
    Ok(frame)
}

pub(crate) fn free_frame(space: u64, frame: u64) {
    let _ = pmem::with_pmm(|bitmap, _, _| bitmap.free_frame(frame));
    uncharge(space);
}

fn free_frame_raw(frame: u64) {
    let _ = pmem::with_pmm(|bitmap, _, _| bitmap.free_frame(frame));
}

pub(crate) fn write_user_bytes(
    mapper: &mut Mapper<'_>,
    hhdm: u64,
    virt: u64,
    bytes: &[u8],
) -> Result<(), UserError> {
    let mut done = 0usize;
    while done < bytes.len() {
        let addr = virt + done as u64;
        let page = addr & !0xfff;
        let offset = (addr & 0xfff) as usize;
        let chunk = core::cmp::min(FRAME_SIZE as usize - offset, bytes.len() - done);
        let phys = mapper
            .translate(VirtAddr::new(page))
            .map_err(|_| UserError::InvalidImage)?;
        let dst = phys_slice_mut::<u8>(PhysAddr::new(phys.as_u64() + offset as u64), chunk, hhdm)
            .map_err(|_| UserError::InvalidImage)?;
        dst.copy_from_slice(&bytes[done..done + chunk]);
        done += chunk;
    }
    Ok(())
}

fn zero_user_bytes(
    mapper: &mut Mapper<'_>,
    hhdm: u64,
    virt: u64,
    len: u64,
) -> Result<(), UserError> {
    let mut done = 0u64;
    while done < len {
        let addr = virt + done;
        let page = addr & !0xfff;
        let offset = (addr & 0xfff) as usize;
        let chunk = core::cmp::min(FRAME_SIZE as usize - offset, (len - done) as usize);
        let phys = mapper
            .translate(VirtAddr::new(page))
            .map_err(|_| UserError::InvalidImage)?;
        let dst = phys_slice_mut::<u8>(PhysAddr::new(phys.as_u64() + offset as u64), chunk, hhdm)
            .map_err(|_| UserError::InvalidImage)?;
        dst.fill(0);
        done += chunk as u64;
    }
    Ok(())
}

pub(crate) fn copy_from_user(user_buf: u64, dst: &mut [u8]) -> usize {
    let hhdm = hhdm_offset();
    let space = sched::current_space();
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, space);
    let mut done = 0usize;
    while done < dst.len() {
        let addr = user_buf + done as u64;
        let page = addr & !0xfff;
        let offset = (addr & 0xfff) as usize;
        let Ok(phys) = mapper.translate(VirtAddr::new(page)) else {
            break;
        };
        let chunk = core::cmp::min(FRAME_SIZE as usize - offset, dst.len() - done);
        let Ok(src) = phys_slice::<u8>(PhysAddr::new(phys.as_u64() + offset as u64), chunk, hhdm)
        else {
            break;
        };
        dst[done..done + chunk].copy_from_slice(src);
        done += chunk;
    }
    done
}

pub(crate) fn copy_to_user(user_buf: u64, src: &[u8]) -> usize {
    let hhdm = hhdm_offset();
    let space = sched::current_space();
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, space);
    let mut done = 0usize;
    while done < src.len() {
        let addr = user_buf + done as u64;
        let page = addr & !0xfff;
        let offset = (addr & 0xfff) as usize;
        let Ok(phys) = mapper.translate(VirtAddr::new(page)) else {
            break;
        };
        let chunk = core::cmp::min(FRAME_SIZE as usize - offset, src.len() - done);
        let Ok(dst) =
            phys_slice_mut::<u8>(PhysAddr::new(phys.as_u64() + offset as u64), chunk, hhdm)
        else {
            break;
        };
        dst.copy_from_slice(&src[done..done + chunk]);
        done += chunk;
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use nivis_core::frame::idt::TrapFrame;

    #[test]
    fn header_accepts_a_honest_static_image() {
        let mut image = vec![0u8; 64 + 56];
        image[0..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELF_CLASS_64;
        image[5] = ELF_DATA_LE;
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());
        image[64..68].copy_from_slice(&1u32.to_le_bytes());
        image[68..72].copy_from_slice(&5u32.to_le_bytes());
        image[72..80].copy_from_slice(&0u64.to_le_bytes());
        image[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        image[96..104].copy_from_slice(&16u64.to_le_bytes());
        image[104..112].copy_from_slice(&16u64.to_le_bytes());

        assert!(header(&image).is_ok());
        assert_eq!(le_u64(&image, 24), 0x400000);
        assert_eq!(le_u64(&image, 96), 16);
    }

    #[test]
    fn header_rejects_non_executables() {
        let mut image = vec![0u8; 64];
        image[0..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELF_CLASS_64;
        image[5] = ELF_DATA_LE;
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        let mut elf32 = image.clone();
        elf32[4] = 1;
        assert_eq!(header(&elf32), Err(UserError::InvalidImage));
        assert_eq!(header(&image[..32]), Err(UserError::InvalidImage));
        for kind in [1u64, 4] {
            let mut other = image.clone();
            other[16..18].copy_from_slice(&(kind as u16).to_le_bytes());
            assert_eq!(header(&other), Err(UserError::InvalidImage));
        }
        let mut dyn_image = image.clone();
        dyn_image[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert!(header(&dyn_image).is_ok());
        assert_eq!(elf_type(&dyn_image), Some(ELF_ET_DYN));
    }

    #[test]
    fn malformed_images_refuse_without_faulting() {
        assert_eq!(interp_path(&[0x7f, b'E', b'L', b'F']), None);
        assert_eq!(elf_type(&[0x7f, b'E', b'L', b'F']), None);
        assert!(dynamic_needed(&[0x7f, b'E', b'L', b'F']).is_empty());
        assert_eq!(image_span(&[0x7f, b'E', b'L', b'F']), 0);
        let mut image = vec![0u8; 64];
        image[0..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELF_CLASS_64;
        image[5] = ELF_DATA_LE;
        image[16..18].copy_from_slice(&ELF_ET_EXEC.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&4u16.to_le_bytes());
        let mut runaway = image.clone();
        runaway[32..40].copy_from_slice(&(image.len() as u64 + 64).to_le_bytes());
        assert_eq!(header(&runaway), Ok(()));
        assert_eq!(interp_path(&runaway), None);
        assert!(dynamic_needed(&runaway).is_empty());
        assert_eq!(image_span(&runaway), 0);
        let mut wrapping = image.clone();
        wrapping[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(interp_path(&wrapping), None);
        assert!(dynamic_needed(&wrapping).is_empty());
        assert_eq!(image_span(&wrapping), 0);
        let mut wrong_class = runaway;
        wrong_class[4] = 1;
        assert_eq!(interp_path(&wrong_class), None);
    }

    fn crafted_dynamic_image() -> Vec<u8> {
        const INTERP: &[u8] = b"/lib/ld-musl-x86_64.so.1\0";
        let mut image = vec![0u8; 64 + 2 * 56 + INTERP.len()];
        image[0..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELF_CLASS_64;
        image[5] = ELF_DATA_LE;
        image[16..18].copy_from_slice(&ELF_ET_DYN.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&2u16.to_le_bytes());
        image[64..68].copy_from_slice(&1u32.to_le_bytes());
        image[72..80].copy_from_slice(&0u64.to_le_bytes());
        image[80..88].copy_from_slice(&0u64.to_le_bytes());
        let span = image.len() as u64;
        image[96..104].copy_from_slice(&span.to_le_bytes());
        image[104..112].copy_from_slice(&span.to_le_bytes());
        image[120..124].copy_from_slice(&3u32.to_le_bytes());
        image[128..136].copy_from_slice(&((64 + 112) as u64).to_le_bytes());
        image[152..160].copy_from_slice(&(INTERP.len() as u64).to_le_bytes());
        image[176..176 + INTERP.len()].copy_from_slice(INTERP);
        image
    }

    #[test]
    fn interp_path_reads_the_interpreter_entry() {
        let image = crafted_dynamic_image();
        assert_eq!(
            interp_path(&image).as_deref(),
            Some("/lib/ld-musl-x86_64.so.1")
        );
        assert_eq!(elf_type(&image), Some(ELF_ET_DYN));
        let mut static_image = image.clone();
        static_image[120..124].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(interp_path(&static_image), None);
    }

    #[test]
    fn dynamic_needed_walks_the_string_table() {
        const SONAME: &[u8] = b"libc.musl-x86_64.so.1\0";
        let dyn_off = 64 + 2 * 56;
        let strtab_off = dyn_off + 3 * 16;
        let strtab_vaddr = 0x400000 + strtab_off as u64;
        let mut image = vec![0u8; strtab_off + SONAME.len()];
        image[0..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELF_CLASS_64;
        image[5] = ELF_DATA_LE;
        image[16..18].copy_from_slice(&ELF_ET_DYN.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&2u16.to_le_bytes());
        image[64..68].copy_from_slice(&1u32.to_le_bytes());
        image[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        let span = image.len() as u64;
        image[96..104].copy_from_slice(&span.to_le_bytes());
        image[104..112].copy_from_slice(&span.to_le_bytes());
        image[120..124].copy_from_slice(&2u32.to_le_bytes());
        image[128..136].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        image[152..160].copy_from_slice(&48u64.to_le_bytes());
        image[dyn_off..dyn_off + 8].copy_from_slice(&1u64.to_le_bytes());
        image[dyn_off + 8..dyn_off + 16].copy_from_slice(&0u64.to_le_bytes());
        image[dyn_off + 16..dyn_off + 24].copy_from_slice(&5u64.to_le_bytes());
        image[dyn_off + 24..dyn_off + 32].copy_from_slice(&strtab_vaddr.to_le_bytes());
        image[strtab_off..strtab_off + SONAME.len()].copy_from_slice(SONAME);
        assert_eq!(dynamic_needed(&image), vec!["libc.musl-x86_64.so.1"]);
        let mut static_image = image.clone();
        static_image[120..124].copy_from_slice(&0u32.to_le_bytes());
        assert!(dynamic_needed(&static_image).is_empty());
    }

    #[test]
    fn stack_block_pins_the_abi_layout() {
        let argv = ["busybox", "echo", "hi"];
        let exec_fn = "/mnt/bin/busybox-dyn";
        let (base, block) = build_stack_block(
            &argv,
            exec_fn,
            0x7f00_0001_0000,
            0x7f00_0000_0000,
            0x4000e8,
            12,
        );
        assert_eq!(base % 16, 0, "entry rsp must be 16-byte aligned");
        let word = |at: usize| -> u64 {
            u64::from_le_bytes(block[at..at + 8].try_into().expect("in range"))
        };
        assert_eq!(word(0), 3);
        let strings: usize = argv.iter().map(|a| a.len() + 1).sum() + exec_fn.len() + 1 + 16;
        let fixed_len = block.len() - strings;
        let strings_base = base + fixed_len as u64;
        for index in 0..argv.len() {
            assert_eq!(
                word(8 + index * 8),
                strings_base + argv_string_offset(&argv, index)
            );
        }
        assert_eq!(word(8 + argv.len() * 8), 0);
        assert_eq!(word(8 + (argv.len() + 1) * 8), 0);
        let auxv_at = 8 + (argv.len() + 1) * 8 + 8;
        let mut pairs = core::collections::BTreeMap::new();
        for at in (auxv_at..fixed_len).step_by(16) {
            pairs.insert(word(at), word(at + 8));
        }
        assert_eq!(pairs[&AT_BASE], 0x7f00_0000_0000);
        assert_eq!(pairs[&AT_ENTRY], 0x7f00_0001_0000);
        assert_eq!(pairs[&AT_PHDR], 0x4000e8);
        assert_eq!(pairs[&AT_PHENT], 56);
        assert_eq!(pairs[&AT_PHNUM], 12);
        assert_eq!(pairs[&AT_PAGESZ], FRAME_SIZE);
        assert_eq!(pairs[&AT_RANDOM] - base, (block.len() - 16) as u64);
        let exec_fn_addr = (pairs[&AT_EXECFN] - base) as usize;
        assert_eq!(
            &block[exec_fn_addr..exec_fn_addr + exec_fn.len()],
            exec_fn.as_bytes()
        );
    }

    #[test]
    fn initial_stack_block_fits_between_frame_and_top() {
        let argv = ["sh", "-c", "echo hi"];
        let exec_fn = "/bin/busybox";
        let strings_len: usize =
            argv.iter().map(|a| a.len() + 1).sum::<usize>() + exec_fn.len() + 1 + 16;
        let fixed = 8 + (argv.len() + 1) * 8 + 8 + (3 + 14) * 2 * 8;
        let total = fixed + strings_len;
        assert!(total as u64 + core::mem::size_of::<TrapFrame>() as u64 < USER_STACK_BYTES);
        assert!(USER_STACK_TOP - total as u64 > USER_LIMIT);
    }

    #[test]
    fn argv_string_offsets_accumulate() {
        let argv = ["sh", "-c", "cmd"];
        assert_eq!(argv_string_offset(&argv, 0), 0);
        assert_eq!(argv_string_offset(&argv, 1), 3);
        assert_eq!(argv_string_offset(&argv, 2), 6);
    }

    #[test]
    fn user_limit_keeps_the_image_below_the_stack() {
        assert!(0x400000 + 0x1000_0000 < USER_LIMIT);
        assert!(USER_STACK_TOP - USER_STACK_BYTES == USER_LIMIT);
    }

    #[test]
    fn backend_impl_is_address_space_generic() {
        use nivis_core::mm::paging::PagingBackend;
        fn takes_backend(_: &mut dyn PagingBackend) {}
        let mut backend = checked_backend();
        takes_backend(&mut backend);
    }
}
