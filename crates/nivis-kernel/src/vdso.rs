//! The vDSO: one code page and one tick page, mapped once into the
//! kernel's own upper half and inherited by every address space the
//! loader builds - the upper-half entries ride along in the copy
//! `new_address_space` makes, so `fork` and `execve` need no mapping
//! work and the release walk, which frees the lower half only, cannot
//! free the shared frames.
//!
//! The code page is a small honest ELF: a real ehdr and two PT_LOAD
//! phdrs, `ET_DYN`, the machine code at `e_entry`. A libc that parses
//! the vector's image finds magic and shape; one that hunts
//! `__vdso_clock_gettime` through a PT_DYNAMIC finds none and falls
//! back to the syscall - the fallback is the compatibility contract.
//! The blob answers any clock id from the same tick counter, exactly
//! like the `clock_gettime` handler does.
//!
//! The tick page carries `{ magic, hz, sec, nsec }`; the scheduler's
//! tick republishes the pair through the HHDM window - two aligned
//! stores, atomic on x86-64. The worst tear is one stale tick, never
//! a backwards clock: `sec` only grows between the two loads.

use core::sync::atomic::{AtomicU64, Ordering};

use nivis_core::frame::{VirtAddr, phys_slice, phys_slice_mut};
use nivis_core::mm::{addr_of_frame, paging::Flags};

use crate::pmem;
use crate::sched::TICK_HZ;
use crate::vmem;

/// The code page's copy of the vector image; the frame carries it
/// verbatim at boot.
static VDSO_BASE: AtomicU64 = AtomicU64::new(0);
/// The shared tick page's frame; `u64::MAX` until warm-up, the
/// sentinel `publish` reads before the first map exists.
static TICK_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);

/// Where in the image the blob sits - also `e_entry` in the header.
pub const ENTRY_OFF: u64 = 0x80;
/// The tick page rides one page after the image, a fixed offset the
/// blob's RIP-relative displacements are baked against.
const TICK_PAGE_OFF: u64 = 0x1000;
/// Tick-page words: magic, hz, then the published pair - the u64
/// indexes the frame's words live at, the byte offsets the blob reads
/// derived from them.
const WORD_MAGIC: u64 = 0;
const WORD_HZ: u64 = 1;
const WORD_SEC: u64 = 2;
const WORD_NSEC: u64 = 3;
const SEC_AT: u64 = TICK_PAGE_OFF + WORD_SEC * 8;
const NSEC_AT: u64 = TICK_PAGE_OFF + WORD_NSEC * 8;
/// The magic the applet reads before it trusts the pair.
const MAGIC: u64 = u64::from_le_bytes(*b"nivs\0\0\0\0");

/// The image size, one page: header, program headers, blob.
const IMAGE_PAGES: usize = 4096;

/// The RIP the first load's displacement measures from: the
/// instruction is 7 bytes ending at `ENTRY_OFF + 7`.
const SEC_RIP: u64 = ENTRY_OFF + 7;
/// The second load starts after the first's 3-byte store: 7 bytes
/// more, ending at `SEC_RIP + 3 + 7`.
const NSEC_RIP: u64 = SEC_RIP + 3 + 7;
/// The two displacements, baked: the tick-page field's address in the
/// image minus the RIP it is measured from. `SEC_AT` already carries
/// the page offset - adding it twice aimed the load one page past the
/// tick page, and the first applet run faulted exactly there.
const SEC_DISP: u64 = SEC_AT - SEC_RIP;
const NSEC_DISP: u64 = NSEC_AT - NSEC_RIP;

/// The image: a real ELF64 header, two PT_LOAD program headers, and
/// the clock blob at `ENTRY_OFF`. Const-built so the host tests pin
/// every byte the applet's parser and the blob's caller lean on.
static IMAGE: [u8; IMAGE_PAGES] = build_image();

const fn build_image() -> [u8; IMAGE_PAGES] {
    let mut img = [0u8; IMAGE_PAGES];

    // e_ident: ELF64, little-endian, current version, SysV ABI.
    img[0] = 0x7f;
    img[1] = b'E';
    img[2] = b'L';
    img[3] = b'F';
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[7] = 0;
    // e_type ET_DYN, e_machine x86-64, e_version 1.
    img[16] = 3;
    img[17] = 0;
    img[18] = 0x3e;
    img[19] = 0;
    img[20] = 1;
    img[21] = 0;
    img[22] = 0;
    img[23] = 0;
    // e_entry - the blob's offset; the applet jumps base + this.
    img[24] = ENTRY_OFF as u8;
    img[25] = (ENTRY_OFF >> 8) as u8;
    img[26] = (ENTRY_OFF >> 16) as u8;
    img[27] = (ENTRY_OFF >> 24) as u8;
    // e_phoff - the program headers follow the ehdr.
    img[32] = 64;
    // e_ehsize 64, e_phentsize 56, e_phnum 2.
    img[52] = 64;
    img[54] = 56;
    img[56] = 2;

    // PT_LOAD 1: the code page, R+X, offset 0, vaddr 0, one page,
    // page-aligned. Field offsets: type 0, flags 4, offset 8, vaddr
    // 16, paddr 24, filesz 32, memsz 40, align 48.
    img[64] = 1;
    img[68] = 5;
    img[96] = 0x00;
    img[97] = 0x10;
    img[104] = 0x00;
    img[105] = 0x10;
    img[112] = 0x00;
    img[113] = 0x10;

    // PT_LOAD 2: the tick page, R only, offset and vaddr 0x1000.
    img[120] = 1;
    img[124] = 4;
    img[128] = 0x00;
    img[129] = 0x10;
    img[136] = 0x00;
    img[137] = 0x10;
    img[152] = 0x00;
    img[153] = 0x10;
    img[160] = 0x00;
    img[161] = 0x10;
    img[168] = 0x00;
    img[169] = 0x10;

    // The blob: load sec and nsec off the tick page, store them into
    // the caller's timespec, answer zero. rdi (the clock id) rides
    // through unread - every clock here is the same tick counter.
    let code: [u8; 24] = [
        0x48,
        0x8b,
        0x05,
        SEC_DISP as u8,
        (SEC_DISP >> 8) as u8,
        (SEC_DISP >> 16) as u8,
        (SEC_DISP >> 24) as u8,
        0x48,
        0x89,
        0x06,
        0x48,
        0x8b,
        0x05,
        NSEC_DISP as u8,
        (NSEC_DISP >> 8) as u8,
        (NSEC_DISP >> 16) as u8,
        (NSEC_DISP >> 24) as u8,
        0x48,
        0x89,
        0x46,
        0x08,
        0x31,
        0xc0,
        0xc3,
    ];
    let mut i = 0;
    while i < code.len() {
        img[ENTRY_OFF as usize + i] = code[i];
        i += 1;
    }
    img
}

/// Chooses the upper-half PML4 slot, fills the two frames, maps them
/// user-readable into the kernel's own tables. Runs once, before any
/// address space exists - every later space inherits the mapping in
/// its upper-half copy, which is the whole point.
pub fn warm_up() {
    if VDSO_BASE.load(Ordering::Relaxed) != 0 {
        return;
    }
    let hhdm = vmem::hhdm_offset();
    let Some(kernel_pml4) = vmem::kernel_pml4() else {
        return;
    };
    let Ok(root) = phys_slice::<u64>(addr_of_frame(kernel_pml4), 512, hhdm) else {
        return;
    };
    // The highest free upper-half slot: the boot protocol's kernel and
    // the heap's slot are present, so the scan lands below both - a
    // fresh slot with no tenant but the vDSO itself. The slot right
    // under the heap stays empty: the walk-diagnosis check reads the
    // missing PDPT there, its own fixture, not the vDSO's to take.
    let heap_slot = vmem::heap_base().map(|base| (base.as_u64() >> 39) & 0x1ff);
    let under_heap: Option<usize> = heap_slot
        .filter(|slot| *slot > 256)
        .map(|slot| (slot - 1) as usize);
    let mut slot: Option<usize> = None;
    for index in (256..512usize).rev() {
        if Some(index) == under_heap {
            continue;
        }
        if root[index] & 1 == 0 {
            slot = Some(index);
            break;
        }
    }
    let Some(slot) = slot else {
        return;
    };
    // Sign-extend into the canonical upper half: slots 256..511 map to
    // bits 47:39, and a raw `slot << 39` leaves the top sixteen bits
    // zero - a non-canonical address every user dereference answers
    // with GPF, which is exactly what musl's vDSO parser did first.
    let base = (slot as u64) << 39 | 0xffff_8000_0000_0000;

    let Some((code_frame, tick_frame)) = pmem::with_pmm(|bitmap, _, _| {
        let code = bitmap.alloc_frame();
        let tick = bitmap.alloc_frame();
        match (code, tick) {
            (Ok(code), Ok(tick)) => Some((code, tick)),
            _ => None,
        }
    })
    .flatten() else {
        return;
    };

    // The image goes into the code frame verbatim; the tick page
    // starts zeroed with the magic and the hz stamped in.
    let Ok(code) = phys_slice_mut::<u8>(addr_of_frame(code_frame), IMAGE_PAGES, hhdm) else {
        return;
    };
    code.copy_from_slice(&IMAGE);
    let Ok(tick) = phys_slice_mut::<u64>(addr_of_frame(tick_frame), 8, hhdm) else {
        return;
    };
    tick.fill(0);
    tick[WORD_MAGIC as usize] = MAGIC;
    tick[WORD_HZ as usize] = TICK_HZ;

    let mapped = vmem::with_mapper(|mapper| {
        // Both pages user-readable, neither writable: the blob must be
        // executable, the clock pair readable - the kernel writes the
        // pair through its own HHDM window, not this mapping.
        mapper
            .map_frame(VirtAddr::new(base), code_frame, Flags::USER)
            .and_then(|_| {
                mapper.map_frame(VirtAddr::new(base + TICK_PAGE_OFF), tick_frame, Flags::USER)
            })
    });
    if mapped.is_none() {
        return;
    }
    TICK_FRAME.store(tick_frame, Ordering::Relaxed);
    VDSO_BASE.store(base, Ordering::Relaxed);
    klog!(
        "vdso: mapped at {:#x}, tick page frame {}",
        base,
        tick_frame
    );
}

/// The base `AT_SYSINFO_EHDR` carries; zero before warm-up - a value
/// of zero is how the vector says "no vDSO".
pub fn base() -> u64 {
    VDSO_BASE.load(Ordering::Relaxed)
}

/// Republishes the tick counter as the `{ sec, nsec }` pair - the
/// scheduler's tick is the only writer, the HHDM window the only road
/// in. Before warm-up the frame is the sentinel: nothing to write.
pub fn publish(ticks: u64) {
    let frame = TICK_FRAME.load(Ordering::Relaxed);
    if frame == u64::MAX {
        return;
    }
    let hhdm = vmem::hhdm_offset();
    let Ok(page) = phys_slice_mut::<u64>(addr_of_frame(frame), 8, hhdm) else {
        return;
    };
    page[WORD_SEC as usize] = ticks / TICK_HZ;
    page[WORD_NSEC as usize] = (ticks % TICK_HZ) * (1_000_000_000 / TICK_HZ);
}

/// The pair as user space sees it, for the ktest's image check: the
/// page the blob reads, through the same HHDM window the publisher
/// uses. `None` before warm-up.
pub fn tick_pair() -> Option<(u64, u64)> {
    let frame = TICK_FRAME.load(Ordering::Relaxed);
    if frame == u64::MAX {
        return None;
    }
    let hhdm = vmem::hhdm_offset();
    let page = phys_slice::<u64>(addr_of_frame(frame), 8, hhdm).ok()?;
    Some((page[WORD_SEC as usize], page[WORD_NSEC as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_is_an_elf64_the_applet_can_parse() {
        // Magic, class, data, version - what a parser checks first.
        assert_eq!(&IMAGE[0..4], b"\x7fELF");
        assert_eq!(IMAGE[4], 2);
        assert_eq!(IMAGE[5], 1);
        // ET_DYN, x86-64.
        let e_type = u16::from_le_bytes(IMAGE[16..18].try_into().unwrap());
        let e_machine = u16::from_le_bytes(IMAGE[18..20].try_into().unwrap());
        assert_eq!(e_type, 3);
        assert_eq!(e_machine, 0x3e);
        // Entry at the blob, phdrs right behind the ehdr.
        let e_entry = u64::from_le_bytes(IMAGE[24..32].try_into().unwrap());
        assert_eq!(e_entry, ENTRY_OFF);
        assert_eq!(u64::from_le_bytes(IMAGE[32..40].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes(IMAGE[54..56].try_into().unwrap()), 56);
        assert_eq!(u16::from_le_bytes(IMAGE[56..58].try_into().unwrap()), 2);
    }

    #[test]
    fn program_headers_cover_both_pages() {
        // p_type PT_LOAD, p_flags: code R|X, tick R only.
        assert_eq!(u32::from_le_bytes(IMAGE[64..68].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(IMAGE[68..72].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(IMAGE[120..124].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(IMAGE[124..128].try_into().unwrap()), 4);
        // vaddr 0 and 0x1000: the tick page is page one of the image.
        assert_eq!(u64::from_le_bytes(IMAGE[80..88].try_into().unwrap()), 0);
        assert_eq!(
            u64::from_le_bytes(IMAGE[136..144].try_into().unwrap()),
            0x1000
        );
        // filesz = memsz = one page on both, page alignment.
        assert_eq!(
            u64::from_le_bytes(IMAGE[96..104].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(IMAGE[104..112].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(IMAGE[152..160].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(IMAGE[160..168].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(IMAGE[112..120].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(IMAGE[168..176].try_into().unwrap()),
            0x1000
        );
    }

    #[test]
    fn blob_displacements_reach_the_tick_page() {
        // mov rax, [rip+disp32] loads: rip plus the baked displacement
        // must land exactly on the field - the invariant the first
        // applet run proved matters, a twice-added page offset aimed
        // the load past the tick page and the fault named it.
        let sec_disp = i32::from_le_bytes(
            IMAGE[ENTRY_OFF as usize + 3..ENTRY_OFF as usize + 7]
                .try_into()
                .unwrap(),
        );
        let sec_rip = ENTRY_OFF + 7;
        assert_eq!(sec_rip.wrapping_add(sec_disp as u64), SEC_AT);
        // The second load sits after the first's 3-byte store.
        let nsec_at = ENTRY_OFF as usize + 10;
        let nsec_disp = i32::from_le_bytes(IMAGE[nsec_at + 3..nsec_at + 7].try_into().unwrap());
        let nsec_rip = ENTRY_OFF + 7 + 3 + 7;
        assert_eq!(nsec_rip.wrapping_add(nsec_disp as u64), NSEC_AT);
        // And the blob ends in the answer and the return.
        assert_eq!(
            &IMAGE[ENTRY_OFF as usize + 20..ENTRY_OFF as usize + 24],
            &[0x31, 0xc0, 0xc3, 0]
        );
    }

    #[test]
    fn tick_layout_matches_the_blob() {
        assert_eq!((SEC_AT, NSEC_AT), (16, 24));
        assert_eq!(MAGIC.to_le_bytes(), *b"nivs\0\0\0\0");
    }
}
