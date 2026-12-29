use core::sync::atomic::{AtomicU64, Ordering};

use nivis_core::frame::{VirtAddr, phys_slice, phys_slice_mut};
use nivis_core::mm::{addr_of_frame, paging::Flags};

use crate::pmem;
use crate::sched::TICK_HZ;
use crate::vmem;

static VDSO_BASE: AtomicU64 = AtomicU64::new(0);
static TICK_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);

pub const ENTRY_OFF: u64 = 0x80;
const TICK_PAGE_OFF: u64 = 0x1000;
const WORD_MAGIC: u64 = 0;
const WORD_HZ: u64 = 1;
const WORD_SEC: u64 = 2;
const WORD_NSEC: u64 = 3;
const SEC_AT: u64 = TICK_PAGE_OFF + WORD_SEC * 8;
const NSEC_AT: u64 = TICK_PAGE_OFF + WORD_NSEC * 8;
const MAGIC: u64 = u64::from_le_bytes(*b"nivs\0\0\0\0");

const IMAGE_PAGES: usize = 4096;

const SEC_RIP: u64 = ENTRY_OFF + 7;
const NSEC_RIP: u64 = SEC_RIP + 3 + 7;
const SEC_DISP: u64 = SEC_AT - SEC_RIP;
const NSEC_DISP: u64 = NSEC_AT - NSEC_RIP;

static IMAGE: [u8; IMAGE_PAGES] = build_image();

const fn build_image() -> [u8; IMAGE_PAGES] {
    let mut img = [0u8; IMAGE_PAGES];

    img[0] = 0x7f;
    img[1] = b'E';
    img[2] = b'L';
    img[3] = b'F';
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[7] = 0;
    img[16] = 3;
    img[17] = 0;
    img[18] = 0x3e;
    img[19] = 0;
    img[20] = 1;
    img[21] = 0;
    img[22] = 0;
    img[23] = 0;
    img[24] = ENTRY_OFF as u8;
    img[25] = (ENTRY_OFF >> 8) as u8;
    img[26] = (ENTRY_OFF >> 16) as u8;
    img[27] = (ENTRY_OFF >> 24) as u8;
    img[32] = 64;
    img[52] = 64;
    img[54] = 56;
    img[56] = 2;

    img[64] = 1;
    img[68] = 5;
    img[96] = 0x00;
    img[97] = 0x10;
    img[104] = 0x00;
    img[105] = 0x10;
    img[112] = 0x00;
    img[113] = 0x10;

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

pub fn base() -> u64 {
    VDSO_BASE.load(Ordering::Relaxed)
}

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
        assert_eq!(&IMAGE[0..4], b"\x7fELF");
        assert_eq!(IMAGE[4], 2);
        assert_eq!(IMAGE[5], 1);
        let e_type = u16::from_le_bytes(IMAGE[16..18].try_into().unwrap());
        let e_machine = u16::from_le_bytes(IMAGE[18..20].try_into().unwrap());
        assert_eq!(e_type, 3);
        assert_eq!(e_machine, 0x3e);
        let e_entry = u64::from_le_bytes(IMAGE[24..32].try_into().unwrap());
        assert_eq!(e_entry, ENTRY_OFF);
        assert_eq!(u64::from_le_bytes(IMAGE[32..40].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes(IMAGE[54..56].try_into().unwrap()), 56);
        assert_eq!(u16::from_le_bytes(IMAGE[56..58].try_into().unwrap()), 2);
    }

    #[test]
    fn program_headers_cover_both_pages() {
        assert_eq!(u32::from_le_bytes(IMAGE[64..68].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(IMAGE[68..72].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(IMAGE[120..124].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(IMAGE[124..128].try_into().unwrap()), 4);
        assert_eq!(u64::from_le_bytes(IMAGE[80..88].try_into().unwrap()), 0);
        assert_eq!(
            u64::from_le_bytes(IMAGE[136..144].try_into().unwrap()),
            0x1000
        );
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
        let sec_disp = i32::from_le_bytes(
            IMAGE[ENTRY_OFF as usize + 3..ENTRY_OFF as usize + 7]
                .try_into()
                .unwrap(),
        );
        let sec_rip = ENTRY_OFF + 7;
        assert_eq!(sec_rip.wrapping_add(sec_disp as u64), SEC_AT);
        let nsec_at = ENTRY_OFF as usize + 10;
        let nsec_disp = i32::from_le_bytes(IMAGE[nsec_at + 3..nsec_at + 7].try_into().unwrap());
        let nsec_rip = ENTRY_OFF + 7 + 3 + 7;
        assert_eq!(nsec_rip.wrapping_add(nsec_disp as u64), NSEC_AT);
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
