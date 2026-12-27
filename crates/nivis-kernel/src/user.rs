//! The user ray: process address spaces, the ELF64 loader and the
//! checked user-memory primitives (roadmap phase 4).
//!
//! A process is an address space of its own - a fresh PML4 whose upper
//! half is a copy of the kernel's, so every kernel mapping is shared and
//! the lower half belongs to the program alone. [`load_elf`] walks the
//! program headers of a static ET_EXEC image, maps every `PT_LOAD`
//! segment with user rights (writable only where the file says so,
//! no-execute everywhere but code), zero-fills the tail past the file
//! (`bss` comes free with that), and puts a 64 KiB stack on top. The
//! first frame the task parks on lives on that user stack, laid out the
//! System-V way: `argc`, `argv`, `envp`, the auxiliary vector - the
//! exact block a Linux kernel leaves for `__libc_start_main` - with the
//! synthetic frame just below it. The resume path treats the result
//! exactly like a preempted frame, and `iretq` lands in ring 3.
//!
//! Phase 5, part 3 makes the loader dynamic. An image that declares a
//! `PT_INTERP` interpreter loads together with that interpreter: the
//! program is mapped where its headers say (a PIE slides to the image
//! floor, its bias is the whole relocation), the interpreter rides the
//! mmap region just below the stack, and the entry moves to ld.so while
//! the program's own facts travel in the auxiliary vector - AT_BASE for
//! the interpreter's load address, AT_ENTRY for the program's, AT_PHDR
//! for its header table, AT_EXECFN for the path execve resolved. The
//! interpreter bytes come off the same VFS every file does, symlink
//! hops included - `/lib/libc.musl-x86_64.so.1` is exactly how the musl
//! userland spells its own loader.
//!
//! [`clone_space`] is fork's other half: a walk of the lower half that
//! gives every mapped page a private copy, same address, same rights.
//! [`release_space`] walks the same tables backwards when a process
//! dies. [`copy_from_user`]/[`copy_to_user`] are the dispatcher's only
//! way to touch user memory: page-by-page translations of the task's
//! own tables, so a hostile pointer costs the caller an error code, not
//! the kernel's health.
//!
//! The syscall dispatcher itself lives in `syscalls.rs`.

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

/// Where a process's stack lives: near the top of the canonical lower
/// half, far from the program image at 0x400000.
const USER_STACK_TOP: u64 = 0x0000_7fff_f000_0000;
/// Stack bytes per process: 64 KiB of user stack, sixteen pages.
const USER_STACK_BYTES: u64 = 64 * 1024;
/// Highest byte a process mapping may touch: the stack region starts
/// here, the image and the heap live below it.
const USER_LIMIT: u64 = USER_STACK_TOP - USER_STACK_BYTES;

/// Kernel stack for a user task, same budget as a kernel thread.
const KERNEL_STACK_WORDS: usize = sched::KERNEL_STACK_WORDS;

/// The first bytes of every ELF: magic, 64-bit, little-endian.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LE: u8 = 1;
/// ET_EXEC: a static image at fixed addresses. ET_DYN: a PIE whose
/// vaddrs are near zero - the loader's base is the whole relocation.
pub const ELF_ET_EXEC: u64 = 2;
pub const ELF_ET_DYN: u64 = 3;
const ELF_EM_X86_64: u64 = 62;
/// PT_LOAD: the program headers this loader maps.
const PT_LOAD: u64 = 1;
/// PT_DYNAMIC: parsed only to name the shared objects (the ktest walks
/// DT_NEEDED); relocations stay ld.so's job.
const PT_DYNAMIC: u64 = 2;
/// PT_INTERP: where the interpreter path lives.
const PT_INTERP: u64 = 3;
const PF_X: u64 = 1;
const PF_W: u64 = 2;

/// Where ET_DYN (PIE) images load: the same floor ET_EXEC images sit
/// at. A PIE's own vaddrs are near zero, so the bias is the whole
/// relocation; nothing else claims the floor, and the brk lands right
/// past the image just like a static program's.
const ET_DYN_BASE: u64 = 0x400000;

/// Dynamic-section tags the parser names: the string table location
/// and the entries that point into it.
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;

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

/// The frame ledger: live user frames per address space, the memory
/// ray's raw material for `RLIMIT_AS`. Every `alloc_frame` charges
/// the space it serves, every release uncharges; the ledger's key is
/// the space's own PML4 frame, so `exec` (a fresh space) starts a
/// fresh count and the limit rides the process registry separately.
/// The page-table frames the mapper cuts on demand are not charged -
/// a handful per space, a known optimism in the wall, not a hole in
/// the release walk, which frees whatever the tables grew.
static SPACE_FRAMES: SpinLock<BTreeMap<u64, u64>> = SpinLock::new(BTreeMap::new());

/// Grows the ledger's map once, before any ktest heap baseline - the
/// registry warm-up pattern.
pub fn warm_up() {
    SPACE_FRAMES.lock().insert(u64::MAX, 1);
    SPACE_FRAMES.lock().remove(&u64::MAX);
}

/// Live frames charged to an address space - the enforcement check's
/// numerator. A space never seen allocates is zero.
pub fn frames_of(space: u64) -> u64 {
    SPACE_FRAMES.lock().get(&space).copied().unwrap_or(0)
}

/// Charges one more frame to `space` in the ledger.
fn charge(space: u64) {
    let mut ledger = SPACE_FRAMES.lock();
    ledger.entry(space).and_modify(|n| *n += 1).or_insert(1);
}

/// Uncharges one frame from `space`'s ledger entry; a missing entry
/// never blocks a release - the frame goes home regardless.
pub(crate) fn uncharge(space: u64) {
    let mut ledger = SPACE_FRAMES.lock();
    if let Some(n) = ledger.get_mut(&space) {
        *n = n.saturating_sub(1);
    }
}

/// Captures the boot facts the user ray needs. Called after `vmem::init`.
pub fn init(hhdm_offset: u64) {
    USER_HHDM.store(hhdm_offset, Ordering::Relaxed);
}

/// The top of the anonymous mmap region: anonymous mappings grow down
/// from just below the process stack. Registry-facing constant.
pub fn mmap_region_top() -> u64 {
    USER_LIMIT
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
    /// The initial program break: past every image segment, page-aligned.
    pub brk: u64,
    /// Top of the free mmap region: below the interpreter's image when
    /// one was loaded, the stack's floor otherwise.
    pub mmap_top: u64,
    /// Where the ELF interpreter was loaded - zero for a static image.
    /// AT_BASE's value; the ktest's interp check reads it back.
    pub interp_base: u64,
}

/// Loads a static ELF64 executable into a fresh address space, no argv.
pub fn load_elf(name: &'static str, bytes: &[u8]) -> Result<UserImage, UserError> {
    load_elf_argv::<&str>(name, bytes, &[])
}

/// What an `execve` needs: the new space, its first frame and the
/// break. No kernel stack - the execing task keeps its own.
pub struct ExecImage {
    /// Page-table root of the new image, in frames.
    pub space: u64,
    /// The synthetic first frame on the new user stack.
    pub saved_rsp: usize,
    /// The initial program break of the new image.
    pub brk: u64,
    /// Top of the free mmap region of the new image.
    pub mmap_top: u64,
}

/// Loads an image for `execve`: everything [`load_elf_argv`] builds
/// except the kernel stack, which the execing task never uses.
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

/// Loads an ELF64 executable - static or dynamic - with an `argv` to
/// hand it.
///
/// The image bytes come from wherever the kernel carries them - today
/// the ramfs and the ext2 mount - and the result is a task the
/// scheduler can raise straight into ring 3 with its arguments on the
/// stack. A `PT_INTERP` interpreter is fetched through the VFS and
/// mapped into the same space; the entry point becomes ld.so's.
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
    // The program itself: ET_EXEC at its own fixed addresses, ET_DYN
    // (PIE) slid to the image floor. One mapping loop serves both - the
    // base is the only difference. The header gate comes first: the
    // type word at byte 16 is read below, and a file the header would
    // refuse must answer ENOEXEC, not fault the kernel.
    header(bytes)?;
    let base = if le_u16(bytes, 16) == ELF_ET_DYN {
        ET_DYN_BASE
    } else {
        0
    };
    let (entry, image_end, phdr_addr, phnum) = map_segments(bytes, base, space, hhdm)?;

    // The interpreter: mapped into the same space at the top of the
    // mmap region, entry moves to it, AT_BASE names its load address.
    // The path resolves through the VFS - symlink hops included. The
    // app's own entry survives apart: AT_ENTRY carries it to the
    // loader, whose startup jumps there when the image is ready. An
    // AT_ENTRY pointing back at the interpreter makes musl rerun its
    // own startup against the now read-only RELRO - the loader's
    // second pass faults writing DT_DEBUG into the app.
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
            // ld.so itself never carries an interpreter; refusing here
            // keeps a malicious PT_INTERP from recursing forever.
            return Err(UserError::InvalidImage);
        }
        let span = image_span(&interp_bytes);
        let interp_base = (USER_LIMIT - span) & !0xfff;
        let (interp_entry, _, _, _) = map_segments(&interp_bytes, interp_base, space, hhdm)?;
        entry = interp_entry;
        at_base = interp_base;
        mmap_top = interp_base;
    }

    // The user stack: mapped top-down like every real ABI stack, so the
    // frame the task parks on sits at the very end of it.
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

    // The System-V initial stack: argc, argv, envp and the auxiliary
    // vector above the synthetic frame. `initial_frame_words` wants the
    // address userspace starts at - which is where argc lives. AT_ENTRY
    // rides with the app's own entry; the first frame below resumes the
    // interpreter's. The vDSO base goes with the vector: the pages were
    // mapped into the root tables at boot, this task inherited them
    // with its upper half.
    let (block_start, block) = build_stack_block(argv, name, app_entry, at_base, phdr_addr, phnum);
    write_user_bytes(&mut mapper, hhdm, block_start, &block)?;

    let (words, frame_addr) = idt::initial_frame_words(
        block_start as usize,
        entry as usize,
        0, // argc travels through the block, not the registers
        0, // argv likewise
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

/// Auxiliary vector keys a Linux libc startup expects to find.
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

/// Builds the System-V initial stack block: argc, argv, envp, the
/// auxiliary vector, then the strings - argv first, the exec path
/// execve resolved, then the 16 bytes AT_RANDOM points at. Pure so the
/// host tests can pin the exact layout; the kernel writes the bytes
/// verbatim.
///
/// Returns the address the block starts at - the entry `rsp`, always
/// 16-byte aligned, the guarantee libc startup code leans on - and the
/// bytes themselves. AT_BASE is the interpreter's load address (zero
/// for a static image); AT_ENTRY the program's own entry, which is
/// ld.so's business to jump to.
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

    // Sizes first: the pointers depend on the base, the base on the
    // sizes. AT_PHDR, AT_PHENT and AT_PHNUM join only when the loader
    // located the program header table in memory. AT_SYSINFO_EHDR
    // deliberately does not ride here yet: the vector pages exist, but
    // the image carries no PT_DYNAMIC, and musl 1.2.5's ld.so registers
    // a vector pair as a DSO and faults scanning its empty dynamic
    // array. The base answers the private `nivis_vdso_base` call until
    // the image grows a real dynamic section and the pair returns.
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
    cursor += 8; // argv NULL
    cursor += 8; // envp NULL - the empty environment

    // The auxiliary vector, the order a libc startup reads.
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

    // The strings land after the fixed block.
    block.extend_from_slice(&strings);
    (base, block)
}

/// Byte offset of the `index`-th argv string inside the string area.
fn argv_string_offset(argv: &[&str], index: usize) -> u64 {
    argv[..index].iter().map(|arg| arg.len() as u64 + 1).sum()
}

/// Loads the program headers into the address space, at `base` bias.
///
/// Returns the entry point (biased), the image's last byte page-aligned
/// up (the initial brk), the in-memory address of the program header
/// table and its entry count.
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

    // Validate every segment up front, so a refusal never leaves a
    // half-mapped space behind.
    for index in 0..phnum {
        let ph = phoff + index * 56;
        if le_u32(bytes, ph) != PT_LOAD {
            continue;
        }
        let p_offset = le_u64(bytes, ph + 8) as usize;
        let vaddr = le_u64(bytes, ph + 16) + base;
        let filesz = le_u64(bytes, ph + 32) as usize;
        let memsz = le_u64(bytes, ph + 40) as usize;

        // Congruence: the file offset and the virtual address must agree
        // modulo the page size, or no single mapping can serve both. A
        // zero vaddr is a PIE's home page, an ET_EXEC's nonsense.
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

    // Pass 1: collect the rights every page ends up with. A page shared
    // by two segments of a small image takes the union - writable if any
    // owner writes, executable only if nothing over it says no.
    let mut rights: BTreeMap<u64, (bool, bool)> = BTreeMap::new(); // (writable, executable)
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

    // Where the program header table ended up in memory, for AT_PHDR.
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
        let frame = alloc_frame(space)?;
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

/// Reads and validates the ELF identification and class fields.
/// Static (ET_EXEC) and dynamic (ET_DYN) images both pass. The length
/// gate comes first: the type and machine words are read below, and a
/// file too short to carry them must answer InvalidImage, not fault.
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

/// The image's `e_type` - the ktest's dynamic parse check reads it.
/// None when the bytes are not an ELF64 x86-64 image at all.
pub fn elf_type(bytes: &[u8]) -> Option<u64> {
    header(bytes).ok()?;
    Some(le_u16(bytes, 16))
}

/// The PT_INTERP interpreter path, NUL-terminated as the file spells
/// it - `/lib/ld-musl-x86_64.so.1` for the musl userland. None for a
/// static image.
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

/// The image's span from its base: the highest `vaddr + memsz` over
/// every PT_LOAD, page-rounded up - the reservation an interpreter
/// needs below the stack.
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

/// The DT_NEEDED sonames a dynamic image links against, in order - the
/// same walk ld.so does before anything is mapped. The dynamic section
/// and its string table live inside a PT_LOAD, so a vaddr walks back
/// to a file offset by the load's own congruence.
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
    // The PT_DYNAMIC's file range, when there is one.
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
    // DT_STRTAB's vaddr first - every DT_NEEDED value is an offset
    // into it, not a vaddr of its own.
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
        // The soname vaddr rides DT_STRTAB; find the PT_LOAD that
        // covers it and walk back to the file offset by congruence.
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

/// A fresh lower half under a cloned kernel upper half.
fn new_address_space(hhdm: u64) -> Result<u64, UserError> {
    // The root table is the space's identity, so the ledger key comes
    // into being with the allocation: raw frame, then charged to
    // itself.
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
        // Upper half only: kernel, HHDM and framebuffer mappings come
        // along; the lower half is the process's own blank slate.
        root[256..512].copy_from_slice(&kernel_root[256..512]);
    }
    Ok(space)
}

/// Clones a process address space for `fork`: every lower-half page
/// gets a private copy at the same address, with the same rights.
///
/// Tables themselves are rebuilt on demand by the child's mapper; only
/// leaves are copied. Huge pages - which this loader never creates -
/// refuse the clone instead of aliasing two owners onto one frame.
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

/// Recursive half of [`clone_space`]: copies every leaf below `frame`.
///
/// `level` 0 is the PML4 (only entries 0..256 belong to the process),
/// 3 the PT whose entries are the data pages. `base` is the virtual
/// address the current table governs.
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
            continue; // not present
        }
        if entry & (1 << 7) != 0 && (1..=2).contains(&level) {
            // A huge page the loader never made: refuse rather than copy.
            return Err(UserError::InvalidImage);
        }
        let child_base = base | ((index as u64) << (39 - 9 * level as u64));
        if level < 3 {
            let next = entry & 0x000f_ffff_ffff_f000;
            clone_table_below(next / FRAME_SIZE, level + 1, child_base, mapper, hhdm, dst)?;
            continue;
        }
        // Leaf page: fresh frame, same rights, byte-for-byte copy.
        let mut flags = Flags::USER;
        if entry & 2 != 0 {
            flags = flags.union(Flags::WRITABLE);
        }
        if entry & (1 << 63) != 0 {
            flags = flags.union(Flags::NO_EXECUTE);
        }
        let src_phys = entry & 0x000f_ffff_ffff_f000;
        // The child's page: charged to the child's fresh space, the
        // ledger rule that makes the fork's memory the child's own.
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

/// Gives every frame of a dead process back, tables and leaves alike.
///
/// Only the lower half is walked: the upper half entries point at the
/// kernel's own tables, shared with every other space and very much
/// still alive. Safe to call from task context - it rides the preemptible
/// allocator lock and touches nothing else.
pub fn release_space(space: u64) {
    let hhdm = hhdm_offset();
    free_table_below(space, 0, hhdm);
    free_frame_raw(space);
    // The walk freed exactly what the ledger charged: the key leaves
    // whole, so a recycled frame number starts from zero.
    SPACE_FRAMES.lock().remove(&space);
    klog!("user: address space {} released", space);
}

/// Frees a page table and everything below it, lower half only.
///
/// `level` 0 is the PML4 (only entries 0..256 belong to the process),
/// 1 the PDPT, 2 the PD, 3 the PT. Huge leaves - which this loader never
/// creates but a hostile map could - stop the walk and free the leaf
/// itself instead of descending into a data page.
fn free_table_below(frame: u64, level: u8, hhdm: u64) -> u64 {
    let Ok(table) = phys_slice::<u64>(addr_of_frame(frame), 512, hhdm) else {
        return 0;
    };
    let mut freed = 0u64;
    // The PML4's upper half points at the kernel's own tables: shared,
    // alive, never ours to free.
    let entries = if level == 0 { &table[0..256] } else { table };
    for &entry in entries {
        if entry & 1 == 0 {
            continue; // not present
        }
        let leaf_frame = entry & 0x000f_ffff_ffff_f000;
        if entry & (1 << 7) != 0 && (1..=2).contains(&level) {
            // A 1 GiB (PDPT) or 2 MiB (PD) leaf: one frame covers it all.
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

/// One frame, charged to `space` in the ledger. Every allocation a
/// process's memory grows by rides here - loader, brk, mmap, fork
/// clone - so the ledger is the whole truth about an address space.
pub(crate) fn alloc_frame(space: u64) -> Result<u64, UserError> {
    let frame = pmem::with_pmm(|bitmap, _, _| bitmap.alloc_frame())
        .unwrap_or(Err(PmmError::OutOfFrames))
        .map_err(|_| UserError::OutOfFrames)?;
    charge(space);
    Ok(frame)
}

/// One frame back, uncharged. For releases outside a whole-space
/// walk: rollback paths and decommitting unmapped pages.
pub(crate) fn free_frame(space: u64, frame: u64) {
    let _ = pmem::with_pmm(|bitmap, _, _| bitmap.free_frame(frame));
    uncharge(space);
}

/// One frame back with no ledger touch - the release walk's tool,
/// which drops the whole key at the end instead.
fn free_frame_raw(frame: u64) {
    let _ = pmem::with_pmm(|bitmap, _, _| bitmap.free_frame(frame));
}

/// Writes bytes into a process's memory through the checked HHDM window.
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

/// Reads up to `dst.len()` bytes of user memory through page
/// translations of the interrupted task's own tables.
///
/// Returns how many bytes landed: fewer than asked for means the range
/// ran past a mapped page, and the caller turns that into an error.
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

/// Writes bytes into the calling task's user memory, the mirror of
/// [`copy_from_user`]. Same page-by-page translation discipline.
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
        // A relocatable object and a core dump wear the magic too.
        for kind in [1u64, 4] {
            let mut other = image.clone();
            other[16..18].copy_from_slice(&(kind as u16).to_le_bytes());
            assert_eq!(header(&other), Err(UserError::InvalidImage));
        }
        // A shared object is the dynamic case now: accepted.
        let mut dyn_image = image.clone();
        dyn_image[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert!(header(&dyn_image).is_ok());
        assert_eq!(elf_type(&dyn_image), Some(ELF_ET_DYN));
    }

    /// Malformed images must answer `None` / empty, never fault: the
    /// loader's helpers read header fields before the header itself is
    /// trusted, so a lying `e_phoff` must not turn into an out-of-range
    /// index. Every case below once indexed past the buffer.
    #[test]
    fn malformed_images_refuse_without_faulting() {
        // A file too short to carry the type word at byte 16: the
        // `execve` of any small non-ELF file used to panic here.
        assert_eq!(interp_path(&[0x7f, b'E', b'L', b'F']), None);
        assert_eq!(elf_type(&[0x7f, b'E', b'L', b'F']), None);
        assert!(dynamic_needed(&[0x7f, b'E', b'L', b'F']).is_empty());
        assert_eq!(image_span(&[0x7f, b'E', b'L', b'F']), 0);
        // An honest header whose `e_phoff` runs past the file, and one
        // that wraps the address space when the table size is added.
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
        // The header itself lies about the ELF class: still no fault.
        let mut wrong_class = runaway;
        wrong_class[4] = 1;
        assert_eq!(interp_path(&wrong_class), None);
    }

    /// A crafted dynamic image: header, PT_LOAD covering everything at
    /// the PIE floor, PT_INTERP at the musl interpreter path.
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
        // phdr 0: PT_LOAD over the whole file, page-congruent, vaddr
        // zero - the PIE shape.
        image[64..68].copy_from_slice(&1u32.to_le_bytes());
        image[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        image[80..88].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
        let span = image.len() as u64;
        image[96..104].copy_from_slice(&span.to_le_bytes()); // p_filesz
        image[104..112].copy_from_slice(&span.to_le_bytes()); // p_memsz
        // phdr 1: PT_INTERP pointing at the string.
        image[120..124].copy_from_slice(&3u32.to_le_bytes()); // p_type
        image[128..136].copy_from_slice(&((64 + 112) as u64).to_le_bytes()); // p_offset
        image[152..160].copy_from_slice(&(INTERP.len() as u64).to_le_bytes()); // p_filesz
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
        // A static image carries no PT_INTERP and answers none.
        let mut static_image = image.clone();
        static_image[120..124].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(interp_path(&static_image), None);
    }

    #[test]
    fn dynamic_needed_walks_the_string_table() {
        // Craft the dynamic section: DT_NEEDED at strtab offset 0,
        // DT_STRTAB at its vaddr, then the string table itself.
        const SONAME: &[u8] = b"libc.musl-x86_64.so.1\0";
        let dyn_off = 64 + 2 * 56; // 176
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
        // phdr 0: PT_LOAD over the whole file at vaddr 0x400000.
        image[64..68].copy_from_slice(&1u32.to_le_bytes());
        image[80..88].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
        let span = image.len() as u64;
        image[96..104].copy_from_slice(&span.to_le_bytes()); // p_filesz
        image[104..112].copy_from_slice(&span.to_le_bytes()); // p_memsz
        // phdr 1: PT_DYNAMIC at the entry array.
        image[120..124].copy_from_slice(&2u32.to_le_bytes()); // p_type
        image[128..136].copy_from_slice(&(dyn_off as u64).to_le_bytes()); // p_offset
        image[152..160].copy_from_slice(&48u64.to_le_bytes()); // p_filesz
        // DT_NEEDED 0, DT_STRTAB strtab_vaddr, DT_NULL.
        image[dyn_off..dyn_off + 8].copy_from_slice(&1u64.to_le_bytes());
        image[dyn_off + 8..dyn_off + 16].copy_from_slice(&0u64.to_le_bytes());
        image[dyn_off + 16..dyn_off + 24].copy_from_slice(&5u64.to_le_bytes());
        image[dyn_off + 24..dyn_off + 32].copy_from_slice(&strtab_vaddr.to_le_bytes());
        image[strtab_off..strtab_off + SONAME.len()].copy_from_slice(SONAME);
        assert_eq!(dynamic_needed(&image), vec!["libc.musl-x86_64.so.1"]);
        // A static image has no PT_DYNAMIC: nothing needed.
        let mut static_image = image.clone();
        static_image[120..124].copy_from_slice(&0u32.to_le_bytes());
        assert!(dynamic_needed(&static_image).is_empty());
    }

    #[test]
    fn stack_block_pins_the_abi_layout() {
        // The dynamic startup contract, read back out of the block:
        // 16-byte-aligned entry rsp, argv/envp terminators in place,
        // AT_BASE/AT_ENTRY wired, AT_EXECFN naming the exec path,
        // AT_RANDOM pointing at 16 readable bytes.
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
        assert_eq!(word(0), 3); // argc
        let strings: usize = argv.iter().map(|a| a.len() + 1).sum() + exec_fn.len() + 1 + 16;
        let fixed_len = block.len() - strings;
        let strings_base = base + fixed_len as u64;
        for index in 0..argv.len() {
            assert_eq!(
                word(8 + index * 8),
                strings_base + argv_string_offset(&argv, index)
            );
        }
        assert_eq!(word(8 + argv.len() * 8), 0); // argv NULL
        assert_eq!(word(8 + (argv.len() + 1) * 8), 0); // envp NULL
        // Walk the auxv pairs for the keys the dynamic startup reads.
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
        // The System-V block plus the synthetic frame must fit inside the
        // 64 KiB stack with room to spare for the program's own pushes.
        let argv = ["sh", "-c", "echo hi"];
        let exec_fn = "/bin/busybox";
        let strings_len: usize =
            argv.iter().map(|a| a.len() + 1).sum::<usize>() + exec_fn.len() + 1 + 16;
        // argc + argv table + envp NULL + 17 auxv pairs (phdr group on).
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
