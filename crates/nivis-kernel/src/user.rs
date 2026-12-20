//! The user ray, first sprouts: process address spaces, the ELF64
//! loader and the syscall table (roadmap phase 4, part 1).
//!
//! A process is an address space of its own - a fresh PML4 whose upper
//! half is a copy of the kernel's, so every kernel mapping is shared and
//! the lower half belongs to the program alone. [`load_elf`] walks the
//! program headers of a static ET_EXEC image, maps every `PT_LOAD`
//! segment with user rights (writable only where the file says so,
//! no-execute everywhere but code), zero-fills the tail past the file
//! (`bss` comes free with that), and puts a 64 KiB stack on top. The
//! first frame the task parks on lives on that user stack - the resume
//! path treats it exactly like a preempted one, and `iretq` lands in
//! ring 3.
//!
//! [`nivis_syscall_dispatch`] is the Rust half of the `syscall` entry:
//! the frame's stub hands it a full [`TrapFrame`], the table answers
//! from [`nivis_abi::syscall::number`], and results travel back in
//! `rax`. `exit` never returns - it hands the task to the scheduler as
//! Done and lets the round-robin carry on.
//!
//! The dispatcher runs with interrupts off (SYSCALL cleared IF through
//! FMASK), so it plays by interrupt-handler rules: no allocation, no
//! plain locks. User memory is read through checked page translations
//! into a fixed stack buffer - a hostile pointer costs the caller an
//! error code, not the kernel's health.

use core::sync::atomic::{AtomicU64, Ordering};

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use nivis_abi::error::AbiError;
use nivis_abi::syscall::number;
use nivis_core::frame::Serial;
use nivis_core::frame::idt::{self, TrapFrame};
use nivis_core::frame::phys_slice;
use nivis_core::frame::{PhysAddr, VirtAddr, phys_slice_mut};
use nivis_core::mm::paging::{Flags, Mapper, PagingError};
use nivis_core::mm::{FRAME_SIZE, PmmError, addr_of_frame};

use crate::pmem;
use crate::sched;
use crate::vmem::{self, checked_backend, hhdm_offset};

/// Where a process's stack lives: near the top of the canonical lower
/// half, far from the program image at 0x400000.
const USER_STACK_TOP: u64 = 0x0000_7fff_f000_0000;
/// Stack bytes per process: 64 KiB of user stack, sixteen pages.
const USER_STACK_BYTES: u64 = 64 * 1024;
/// Highest byte a process mapping may touch: the stack region starts
/// here, the image lives below it.
const USER_LIMIT: u64 = USER_STACK_TOP - USER_STACK_BYTES;

/// Kernel stack for a user task, same budget as a kernel thread.
const KERNEL_STACK_WORDS: usize = sched::KERNEL_STACK_WORDS;

/// The first bytes of every ELF: magic, 64-bit, little-endian.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LE: u8 = 1;
/// ET_EXEC: a static image at fixed addresses. PIE (ET_DYN) is a later
/// phase's guest, not this one's.
const ELF_ET_EXEC: u64 = 2;
const ELF_EM_X86_64: u64 = 62;
/// PT_LOAD: the only program header type this loader maps.
const PT_LOAD: u64 = 1;
const PF_X: u64 = 1;
const PF_W: u64 = 2;

/// Everything that can go wrong while loading a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserError {
    /// The frame allocator had nothing left for the process.
    OutOfFrames,
    /// The bytes are not an ELF64 x86-64 executable this loader accepts.
    InvalidImage,
}

/// The HHDM offset, captured once at boot for every later table walk.
static USER_HHDM: AtomicU64 = AtomicU64::new(0);

/// Captures the boot facts the user ray needs. Called after `vmem::init`.
pub fn init(hhdm_offset: u64) {
    USER_HHDM.store(hhdm_offset, Ordering::Relaxed);
}

/// A program loaded and ready to enter ring 3.
pub struct UserImage {
    /// Page-table root of the process, in frames.
    pub space: u64,
    /// The synthetic first frame on the user stack, valid only under the
    /// process's own page tables.
    pub saved_rsp: usize,
    /// The task's kernel stack, handed to the scheduler.
    pub kernel_stack: Vec<u64>,
}

/// Loads a static ELF64 executable into a fresh address space.
///
/// The image bytes come from wherever the kernel carries them - today
/// embedded at build time, tomorrow from a filesystem - and the result
/// is a task the scheduler can raise straight into ring 3.
pub fn load_elf(name: &'static str, bytes: &[u8]) -> Result<UserImage, UserError> {
    let hhdm = hhdm_offset();
    let space = new_address_space(hhdm)?;
    let result = load_into(name, bytes, space, hhdm);
    if result.is_err() {
        release_space(space);
    }
    result
}

fn load_into(
    name: &'static str,
    bytes: &[u8],
    space: u64,
    hhdm: u64,
) -> Result<UserImage, UserError> {
    let entry = map_segments(bytes, space, hhdm)?;

    // The user stack: mapped top-down like every real ABI stack, so the
    // frame the task parks on sits at the very end of it.
    let mut backend = checked_backend();
    let mut mapper = Mapper::at_root(&mut backend, space);
    let stack_base = USER_STACK_TOP - USER_STACK_BYTES;
    for page in 0..USER_STACK_BYTES / FRAME_SIZE {
        let frame = alloc_frame()?;
        mapper
            .map_frame(
                VirtAddr::new(stack_base + page * FRAME_SIZE),
                frame,
                Flags::USER.union(Flags::WRITABLE).union(Flags::NO_EXECUTE),
            )
            .map_err(|_| UserError::OutOfFrames)?;
    }

    // The first frame lives on the user stack: same synthetic layout the
    // kernel threads start with, but with the user selectors, so the
    // resume path's `iretq` lands the task in ring 3 with interrupts on.
    let (words, frame_addr) = idt::initial_frame_words(
        USER_STACK_TOP as usize,
        entry as usize,
        0, // argc: the first program starts with no arguments
        0, // argv
        0x202,
        nivis_core::frame::gdt::USER_CS,
        nivis_core::frame::gdt::USER_SS,
    );
    // The words are a plain array of machine words; their byte image
    // goes onto the user stack page by page.
    let words_bytes: &[u8] = unsafe {
        core::slice::from_raw_parts(
            words.as_ptr() as *const u8,
            words.len() * core::mem::size_of::<u64>(),
        )
    };
    write_user_bytes(&mut mapper, hhdm, frame_addr as u64, words_bytes)?;
    drop(mapper);

    let kernel_stack = alloc::vec![0u64; KERNEL_STACK_WORDS];
    klog!(
        "user: {} loaded, entry {:#x}, stack top {:#x}",
        name,
        entry,
        USER_STACK_TOP
    );
    Ok(UserImage {
        space,
        saved_rsp: frame_addr,
        kernel_stack,
    })
}

/// Loads the program headers into the address space, returns the entry.
fn map_segments(bytes: &[u8], space: u64, hhdm: u64) -> Result<u64, UserError> {
    header(bytes)?;
    let entry = le_u64(bytes, 24);
    let phoff = le_u64(bytes, 32) as usize;
    let phentsize = le_u16(bytes, 54);
    let phnum = le_u16(bytes, 56) as usize;

    if phentsize != 56 || phoff + phnum * 56 > bytes.len() {
        return Err(UserError::InvalidImage);
    }

    // Validate every segment up front, so a refusal never leaves a
    // half-mapped space behind.
    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let p_offset = le_u64(bytes, ph + 8) as usize;
        let vaddr = le_u64(bytes, ph + 16);
        let filesz = le_u64(bytes, ph + 32) as usize;
        let memsz = le_u64(bytes, ph + 40) as usize;

        // Congruence: the file offset and the virtual address must agree
        // modulo the page size, or no single mapping can serve both.
        if vaddr == 0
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

    // Pass 1: collect the rights every page ends up with. A page shared
    // by two segments of a small image takes the union - writable if any
    // owner writes, executable only if nothing over it says no.
    let mut rights: BTreeMap<u64, (bool, bool)> = BTreeMap::new(); // (writable, executable)
    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let vaddr = le_u64(bytes, ph + 16);
        let memsz = le_u64(bytes, ph + 40);
        let p_flags = le_u32(bytes, ph + 4);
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

    // Pass 2: map each page exactly once with its final rights.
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
        let frame = alloc_frame()?;
        mapper
            .map_frame(VirtAddr::new(page), frame, flags)
            .map_err(|_| UserError::OutOfFrames)?;
    }

    // Pass 3: fill the extents. Only the tail past the file is bss and
    // needs zeroing; the file's bytes land on top of their own range.
    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let p_offset = le_u64(bytes, ph + 8) as usize;
        let vaddr = le_u64(bytes, ph + 16);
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
    drop(mapper);
    Ok(entry)
}

/// Reads and validates the ELF identification and class fields.
fn header(bytes: &[u8]) -> Result<(), UserError> {
    if bytes.len() < 64
        || bytes[0..4] != ELF_MAGIC
        || bytes[4] != ELF_CLASS_64
        || bytes[5] != ELF_DATA_LE
        || le_u16(bytes, 16) != ELF_ET_EXEC
        || le_u16(bytes, 18) != ELF_EM_X86_64
    {
        return Err(UserError::InvalidImage);
    }
    Ok(())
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

/// A fresh lower half under a cloned kernel upper half.
fn new_address_space(hhdm: u64) -> Result<u64, UserError> {
    let space = alloc_frame()?;
    let kernel = vmem::kernel_pml4().ok_or(UserError::InvalidImage)?;
    {
        let root = phys_slice_mut::<u64>(addr_of_frame(space), 512, hhdm)
            .map_err(|_| UserError::InvalidImage)?;
        root.fill(0);
        let kernel_root = phys_slice::<u64>(addr_of_frame(kernel), 512, hhdm)
            .map_err(|_| UserError::InvalidImage)?;
        // Upper half only: kernel, HHDM and framebuffer mappings come
        // along; the lower half is the process's own blank slate.
        root[256..512].copy_from_slice(&kernel_root[256..512]);
    }
    Ok(space)
}

/// Gives every frame of a dead process back, tables and leaves alike.
///
/// Only the lower half is walked: the upper half entries point at the
/// kernel's own tables, shared with every other space and very much
/// still alive. Safe to call from task context - it rides the preemptible
/// allocator lock and touches nothing else.
pub fn release_space(space: u64) {
    let hhdm = hhdm_offset();
    free_table_below(space, 0, hhdm);
    free_frame(space);
    klog!("user: address space {} released", space);
}

/// Frees a page table and everything below it, lower half only.
///
/// `level` 0 is the PML4 (only entries 0..256 belong to the process),
/// 1 the PDPT, 2 the PD, 3 the PT. Huge leaves - which this loader never
/// creates but a hostile map could - stop the walk and free the leaf
/// itself instead of descending into a data page.
fn free_table_below(frame: u64, level: u8, hhdm: u64) {
    let Ok(table) = phys_slice::<u64>(addr_of_frame(frame), 512, hhdm) else {
        return;
    };
    // The PML4's upper half points at the kernel's own tables: shared,
    // alive, never ours to free.
    let entries = if level == 0 {
        &table[0..256]
    } else {
        &table[..]
    };
    for &entry in entries {
        if entry & 1 == 0 {
            continue; // not present
        }
        let leaf_frame = entry & 0x000f_ffff_ffff_f000;
        if entry & (1 << 7) != 0 && (1..=2).contains(&level) {
            // A 1 GiB (PDPT) or 2 MiB (PD) leaf: one frame covers it all.
            free_frame(leaf_frame / FRAME_SIZE);
            continue;
        }
        if level < 3 {
            free_table_below(leaf_frame / FRAME_SIZE, level + 1, hhdm);
        }
        free_frame(leaf_frame / FRAME_SIZE);
    }
}

fn alloc_frame() -> Result<u64, UserError> {
    pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame())
        .unwrap_or(Err(PmmError::OutOfFrames))
        .map_err(|_| UserError::OutOfFrames)
}

fn free_frame(frame: u64) {
    let _ = pmem::with_pmm(|bitmap, _, _| bitmap.free_frame(frame));
}

/// Writes bytes into a process's memory through the checked HHDM window.
fn write_user_bytes(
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

/// Zeroes an extent of a process's memory, page by page.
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

/// The size one `write` may move through the stack buffer: short writes
/// are honest POSIX behaviour, a smashed kernel stack is not.
const WRITE_CAP: usize = 1024;

/// The Rust half of the `syscall` entry. The frame stub hands over the
/// full register image; results go back in `rax`.
///
/// # Safety contract
///
/// Runs with interrupts off, on the interrupted task's kernel stack: no
/// allocation, no plain locks, no blocking. User pointers are only ever
/// dereferenced through page translations of the task's own tables.
#[unsafe(no_mangle)]
extern "C" fn nivis_syscall_dispatch(frame: *mut TrapFrame) {
    // The frame stub guarantees rdi points at a live TrapFrame on the
    // current task's kernel stack; results are written back into it.
    let frame = unsafe { &mut *frame };
    let frame_addr = core::ptr::from_ref(frame) as usize;

    frame.rax = match frame.rax {
        number::WRITE => sys_write(frame) as u64,
        number::GETPID => sched::current_id(),
        number::EXIT | number::EXIT_GROUP => {
            // The code is an int in rdi; the exit path never returns on
            // this stack - the scheduler resumes someone else from here.
            sched::exit_from_syscall(frame_addr, frame.rdi as i32);
        }
        _ => (-(AbiError::NotImplemented.errno() as i64)) as u64,
    };
}

/// `write(fd, buf, count)`: console bytes for the two standard streams.
fn sys_write(frame: &TrapFrame) -> i64 {
    let fd = frame.rdi;
    let buf = frame.rsi;
    let count = frame.rdx;
    if fd != 1 && fd != 2 {
        return -(AbiError::BadFileDescriptor.errno() as i64);
    }
    if count == 0 {
        return 0;
    }
    let len = core::cmp::min(count as usize, WRITE_CAP);
    let mut stage = [0u8; WRITE_CAP];
    let copied = copy_from_user(buf, &mut stage[..len]);
    if copied == 0 {
        return -(AbiError::InvalidArgument.errno() as i64);
    }
    Serial::com1().write_bytes(&stage[..copied]);
    copied as i64
}

/// Reads `dst.len()` bytes of user memory through page translations of
/// the interrupted task's own tables.
///
/// Returns how many bytes landed: fewer than asked for means the range
/// ran past a mapped page, and the caller turns that into an error.
fn copy_from_user(user_buf: u64, dst: &mut [u8]) -> usize {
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
            break; // unmapped user page: stop, report what landed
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal but honest ET_EXEC: ELF header plus one PT_LOAD of 16
    /// bytes at 0x400000, page-congruent, and the stack fits under the
    /// loader's limit.
    #[test]
    fn header_accepts_a_honest_static_image() {
        let mut image = vec![0u8; 64 + 56];
        image[0..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELF_CLASS_64;
        image[5] = ELF_DATA_LE;
        // e_type = ET_EXEC, e_machine = EM_X86_64
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        // e_entry = 0x400000, e_phoff = 64
        image[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_phentsize = 56, e_phnum = 1
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());
        // phdr: PT_LOAD, R+X, offset 0 (congruent with vaddr 0x400000)
        image[64..68].copy_from_slice(&1u32.to_le_bytes());
        image[68..72].copy_from_slice(&5u32.to_le_bytes());
        image[72..80].copy_from_slice(&0u64.to_le_bytes());
        image[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        image[96..104].copy_from_slice(&16u64.to_le_bytes()); // filesz
        image[104..112].copy_from_slice(&16u64.to_le_bytes()); // memsz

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
        // Wrong class: a 32-bit image wears the same magic.
        let mut elf32 = image.clone();
        elf32[4] = 1;
        assert_eq!(header(&elf32), Err(UserError::InvalidImage));
        // Truncated header.
        assert_eq!(header(&image[..32]), Err(UserError::InvalidImage));
        // Shared object, not an executable: PIE waits for a later phase.
        let mut dyn_image = image.clone();
        dyn_image[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(header(&dyn_image), Err(UserError::InvalidImage));
    }

    #[test]
    fn write_cap_stays_inside_the_kernel_stack_budget() {
        // The dispatcher buffer lives on a 16 KiB kernel stack next to a
        // 176-byte frame: a quarter of the stack is the hard ceiling.
        assert!(WRITE_CAP <= 4096);
    }

    #[test]
    fn user_limit_keeps_the_image_below_the_stack() {
        // A program mapping can never reach the stack region from below.
        assert!(0x400000 + 0x1000_0000 < USER_LIMIT);
        assert!(USER_STACK_TOP - USER_STACK_BYTES == USER_LIMIT);
    }

    // The vmem backend reuse carries no state; a compile-time shape
    // check stands in for a runtime one.
    #[test]
    fn backend_impl_is_address_space_generic() {
        use nivis_core::mm::paging::PagingBackend;
        fn takes_backend(_: &mut dyn PagingBackend) {}
        let mut backend = checked_backend();
        takes_backend(&mut backend);
    }
}
