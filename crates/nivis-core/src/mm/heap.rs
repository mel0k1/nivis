use core::alloc::Layout;
use core::fmt;

pub const HEADER: usize = 16;

const END: usize = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapError {
    InvalidRegion,
    OutOfMemory,
    BadPointer,
    DoubleFree,
}

impl fmt::Display for HeapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidRegion => "region is misaligned or too small",
            Self::OutOfMemory => "no free block fits",
            Self::BadPointer => "free of a pointer that is not a live block",
            Self::DoubleFree => "block freed twice",
        };
        f.write_str(text)
    }
}

impl fmt::Debug for FreeListHeap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreeListHeap")
            .field("capacity", &self.storage.len())
            .field("free_head", &self.free_head)
            .field("used_bytes", &self.used_bytes)
            .field("allocated_bytes", &self.allocated_bytes)
            .finish()
    }
}

struct Fit {
    block: usize,
    block_size: usize,
    payload: usize,
    back: usize,
    needed: usize,
}

pub struct FreeListHeap {
    storage: &'static mut [u8],
    free_head: usize,
    used_bytes: usize,
    allocated_bytes: usize,
}

impl FreeListHeap {
    pub fn new(storage: &'static mut [u8]) -> Result<Self, HeapError> {
        let base = storage.as_ptr() as usize;
        if !base.is_multiple_of(HEADER) || storage.len() < HEADER * 2 {
            return Err(HeapError::InvalidRegion);
        }
        let len = storage.len();
        let mut heap = Self {
            storage,
            free_head: 0,
            used_bytes: 0,
            allocated_bytes: 0,
        };
        heap.write_block(0, len, END);
        Ok(heap)
    }

    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub const fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    pub const fn free_bytes(&self) -> usize {
        self.storage.len() - self.allocated_bytes
    }

    pub const fn capacity(&self) -> usize {
        self.storage.len()
    }

    pub fn live_diagnosis(&self) -> ([usize; 11], usize) {
        let mut free_count = 0usize;
        let mut free_list = self.free_head;
        let mut free_offsets = [false; 4096];
        while free_list != END && (free_list / HEADER) < 4096 {
            free_offsets[free_list / HEADER] = true;
            free_count += 1;
            free_list = self.read_word(free_list + 8);
        }
        let mut classes = [0usize; 11];
        let mut at = 0usize;
        while at < self.storage.len() {
            let block_size = self.read_word(at);
            if block_size == 0 || block_size > self.storage.len() - at {
                break;
            }
            let index = match block_size {
                16 => 0,
                32 => 1,
                48 => 2,
                64 => 3,
                96 => 4,
                128 => 5,
                256 => 6,
                512 => 7,
                1024 => 8,
                4096 => 9,
                _ => 10,
            };
            let slot = at / HEADER;
            if slot < 4096 && !free_offsets[slot] {
                classes[index] += 1;
            }
            at += block_size;
        }
        (classes, free_count)
    }

    pub fn alloc(&mut self, layout: Layout) -> Result<*mut u8, HeapError> {
        let size = layout.size().max(1);
        let align = layout.align().max(HEADER);
        let Some(size16) = size
            .checked_add(HEADER - 1)
            .map(|padded| padded / HEADER * HEADER)
        else {
            return Err(HeapError::OutOfMemory);
        };

        let mut previous: Option<usize> = None;
        let mut current = self.free_head;
        while current != END {
            let block_size = self.read_word(current);
            let payload = align_up(current + HEADER, align);
            let back = payload - current;
            let fits = back
                .checked_add(size16)
                .is_some_and(|needed| needed <= block_size);
            if fits {
                return Ok(self.take_block(
                    previous,
                    Fit {
                        block: current,
                        block_size,
                        payload,
                        back,
                        needed: back + size16,
                    },
                    size16,
                ));
            }
            previous = Some(current);
            current = self.read_word(current + 8);
        }
        Err(HeapError::OutOfMemory)
    }

    fn take_block(&mut self, previous: Option<usize>, fit: Fit, size16: usize) -> *mut u8 {
        let Fit {
            block,
            block_size,
            payload,
            back,
            needed,
        } = fit;
        let next = self.read_word(block + 8);
        let remainder = block_size - needed;
        let link = if remainder >= HEADER {
            self.write_block(block + needed, remainder, next);
            block + needed
        } else {
            next
        };
        match previous {
            Some(previous) => self.write_word(previous + 8, link),
            None => self.free_head = link,
        }
        self.write_word(block, needed);
        self.write_word(block + 8, back);
        if payload != block + HEADER {
            self.write_word(payload - 8, back);
        }
        self.used_bytes += size16;
        self.allocated_bytes += needed;
        (self.storage.as_ptr() as usize + payload) as *mut u8
    }

    pub fn free(&mut self, ptr: *mut u8) -> Result<(), HeapError> {
        let base = self.storage.as_ptr() as usize;
        let Some(offset) = (ptr as usize).checked_sub(base) else {
            return Err(HeapError::BadPointer);
        };
        if offset < HEADER || !offset.is_multiple_of(HEADER) || offset > self.storage.len() {
            return Err(HeapError::BadPointer);
        }
        let back = self.read_word(offset - 8);
        let Some(block) = offset.checked_sub(back) else {
            return Err(HeapError::BadPointer);
        };
        if back < HEADER || !block.is_multiple_of(HEADER) {
            return Err(HeapError::BadPointer);
        }
        let block_size = self.read_word(block);
        let Some(size16) = block_size.checked_sub(back) else {
            return Err(HeapError::BadPointer);
        };
        if block_size < back + HEADER
            || !block_size.is_multiple_of(HEADER)
            || block + block_size > self.storage.len()
        {
            return Err(HeapError::BadPointer);
        }
        self.insert_free(block, block_size)?;
        self.used_bytes -= size16;
        self.allocated_bytes -= block_size;
        Ok(())
    }

    fn insert_free(&mut self, block: usize, block_size: usize) -> Result<(), HeapError> {
        let mut previous: Option<usize> = None;
        let mut current = self.free_head;
        while current != END && current < block {
            previous = Some(current);
            current = self.read_word(current + 8);
        }
        if current == block {
            return Err(HeapError::DoubleFree);
        }
        if let Some(previous) = previous {
            if previous + self.read_word(previous) > block {
                return Err(HeapError::DoubleFree);
            }
        }
        let mut new_size = block_size;
        let mut new_next = current;
        if current != END && block + block_size == current {
            new_size += self.read_word(current);
            new_next = self.read_word(current + 8);
        }
        if let Some(previous) = previous {
            let previous_size = self.read_word(previous);
            if previous + previous_size == block {
                self.write_block(previous, previous_size + new_size, new_next);
            } else {
                self.write_block(block, new_size, new_next);
                self.write_word(previous + 8, block);
            }
        } else {
            self.write_block(block, new_size, new_next);
            self.free_head = block;
        }
        Ok(())
    }

    fn read_word(&self, at: usize) -> usize {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.storage[at..at + 8]);
        u64::from_le_bytes(bytes) as usize
    }

    fn write_word(&mut self, at: usize, value: usize) {
        self.storage[at..at + 8].copy_from_slice(&(value as u64).to_le_bytes());
    }

    fn write_block(&mut self, at: usize, block_size: usize, next: usize) {
        self.write_word(at, block_size);
        self.write_word(at + 8, next);
    }
}

const fn align_up(value: usize, align: usize) -> usize {
    match value.checked_add(align - 1) {
        Some(rounded) => rounded & !(align - 1),
        None => usize::MAX,
    }
}

#[cfg(test)]
mod tests {
    use core::alloc::Layout;
    use core::ptr;
    use std::vec::Vec;

    use super::*;

    #[repr(align(4096))]
    struct Buf<const N: usize>([u8; N]);

    fn fresh<const N: usize>() -> (FreeListHeap, usize) {
        let buf = Box::leak(Box::new(Buf([0u8; N])));
        let base = buf.0.as_ptr() as usize;
        (FreeListHeap::new(buf.0.as_mut()).unwrap(), base)
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn fresh_heap_is_one_free_block() {
        let (heap, _) = fresh::<4096>();
        assert_eq!(heap.capacity(), 4096);
        assert_eq!(heap.free_bytes(), 4096);
        assert_eq!(heap.used_bytes(), 0);
        assert_eq!(heap.allocated_bytes(), 0);
    }

    #[test]
    fn invalid_regions_are_rejected() {
        let misaligned = Box::leak(Box::new(Buf([0u8; 4096])));
        assert_eq!(
            FreeListHeap::new(&mut misaligned.0[1..]).unwrap_err(),
            HeapError::InvalidRegion
        );

        let tail = Box::leak(Box::new(Buf([0u8; 4096])));
        assert_eq!(
            FreeListHeap::new(&mut tail.0[4072..]).unwrap_err(),
            HeapError::InvalidRegion
        );
    }

    #[test]
    fn alloc_hands_out_the_header_adjacent_payload() {
        let (mut heap, base) = fresh::<4096>();
        let ptr = heap.alloc(layout(64, 16)).unwrap();
        assert_eq!(ptr as usize, base + HEADER);
        assert_eq!(heap.used_bytes(), 64);
        assert_eq!(heap.allocated_bytes(), 64 + HEADER);
        assert_eq!(heap.free_bytes(), 4096 - 64 - HEADER);
    }

    #[test]
    fn alloc_free_round_trip_restores_capacity() {
        let (mut heap, _) = fresh::<4096>();
        let ptr = heap.alloc(layout(128, 16)).unwrap();
        heap.free(ptr).unwrap();
        assert_eq!(heap.used_bytes(), 0);
        assert_eq!(heap.allocated_bytes(), 0);
        assert_eq!(heap.free_bytes(), 4096);
    }

    #[test]
    fn out_of_order_frees_merge_into_one_block() {
        let (mut heap, base) = fresh::<4096>();
        let a = heap.alloc(layout(64, 16)).unwrap();
        let b = heap.alloc(layout(64, 16)).unwrap();
        let c = heap.alloc(layout(64, 16)).unwrap();
        assert_eq!(a as usize, base + HEADER);
        assert_eq!(b as usize, base + HEADER + 80);
        assert_eq!(c as usize, base + HEADER + 160);

        heap.free(b).unwrap();
        assert_eq!(heap.free_bytes(), 4096 - 2 * 80);

        heap.free(a).unwrap();
        assert_eq!(heap.free_bytes(), 4096 - 80);

        heap.free(c).unwrap();
        assert_eq!(heap.free_bytes(), 4096);
        assert_eq!(heap.used_bytes(), 0);
        assert_eq!(heap.allocated_bytes(), 0);
    }

    #[test]
    fn reverse_order_frees_merge_too() {
        let (mut heap, _) = fresh::<8192>();
        let mut blocks = Vec::new();
        for _ in 0..64 {
            blocks.push(heap.alloc(layout(16, 16)).unwrap());
        }
        assert_eq!(heap.used_bytes(), 64 * 16);
        while let Some(block) = blocks.pop() {
            heap.free(block).unwrap();
        }
        assert_eq!(heap.free_bytes(), 8192);
        assert_eq!(heap.used_bytes(), 0);
    }

    #[test]
    fn wider_alignment_shifts_the_payload() {
        let (mut heap, base) = fresh::<4096>();
        let ptr = heap.alloc(layout(32, 32)).unwrap();
        assert_eq!((ptr as usize) % 32, 0);
        assert!(ptr as usize - base >= HEADER);
        assert_eq!(heap.used_bytes(), 32);
        heap.free(ptr).unwrap();
        assert_eq!(heap.free_bytes(), 4096);
    }

    #[test]
    fn page_wide_alignment_is_handled() {
        let (mut heap, _) = fresh::<65536>();
        let ptr = heap.alloc(layout(4096, 4096)).unwrap();
        assert_eq!((ptr as usize) % 4096, 0);
        assert_eq!(heap.used_bytes(), 4096);
        heap.free(ptr).unwrap();
        assert_eq!(heap.free_bytes(), 65536);
    }

    #[test]
    fn zero_sized_allocations_round_trip() {
        let (mut heap, _) = fresh::<4096>();
        let ptr = heap.alloc(layout(0, 8)).unwrap();
        assert!(!ptr.is_null());
        assert_eq!(heap.used_bytes(), HEADER);
        heap.free(ptr).unwrap();
        assert_eq!(heap.used_bytes(), 0);
        assert_eq!(heap.free_bytes(), 4096);
    }

    #[test]
    fn exhaustion_is_reported_then_recovered() {
        let (mut heap, _) = fresh::<4096>();
        let ptr = heap.alloc(layout(4096 - HEADER, 16)).unwrap();
        assert_eq!(
            heap.alloc(layout(1, 1)).unwrap_err(),
            HeapError::OutOfMemory
        );
        heap.free(ptr).unwrap();
        assert!(heap.alloc(layout(1, 1)).is_ok());
    }

    #[test]
    fn absurd_alignments_report_out_of_memory() {
        let (mut heap, _) = fresh::<4096>();
        let align = 1 << 40;
        assert_eq!(
            heap.alloc(layout(16, align)).unwrap_err(),
            HeapError::OutOfMemory
        );
        assert_eq!(heap.free_bytes(), 4096);
    }

    #[test]
    fn double_free_is_caught() {
        let (mut heap, _) = fresh::<4096>();
        let ptr = heap.alloc(layout(64, 16)).unwrap();
        heap.free(ptr).unwrap();
        assert!(heap.free(ptr).is_err());

        let a = heap.alloc(layout(64, 16)).unwrap();
        let b = heap.alloc(layout(64, 16)).unwrap();
        heap.free(a).unwrap();
        heap.free(b).unwrap();
        assert!(heap.free(a).is_err());
        assert_eq!(heap.free_bytes(), 4096);
        assert_eq!(heap.used_bytes(), 0);
    }

    #[test]
    fn foreign_pointers_are_rejected() {
        let (mut heap, base) = fresh::<4096>();
        assert_eq!(
            heap.free(ptr::null_mut()).unwrap_err(),
            HeapError::BadPointer
        );
        assert_eq!(
            heap.free(base as *mut u8).unwrap_err(),
            HeapError::BadPointer
        );
        assert_eq!(
            heap.free((base + 8) as *mut u8).unwrap_err(),
            HeapError::BadPointer
        );
        assert_eq!(
            heap.free((base + 4096) as *mut u8).unwrap_err(),
            HeapError::BadPointer
        );
    }

    #[test]
    fn interleaved_sizes_keep_the_account_honest() {
        let (mut heap, _) = fresh::<16384>();
        let mut live = Vec::new();
        let mut expected = 0;
        for size in [1usize, 31, 64, 100, 512, 3, 2048] {
            let ptr = heap.alloc(layout(size, 16)).unwrap();
            live.push((ptr, size.div_ceil(HEADER) * HEADER));
            expected += size.div_ceil(HEADER) * HEADER;
        }
        assert_eq!(heap.used_bytes(), expected);
        assert_eq!(heap.allocated_bytes() + heap.free_bytes(), heap.capacity());
        for (ptr, size) in live {
            heap.free(ptr).unwrap();
            expected -= size;
            assert_eq!(heap.used_bytes(), expected);
        }
        assert_eq!(heap.free_bytes(), 16384);
    }

    #[test]
    fn fragmentation_falls_through_to_later_blocks() {
        let (mut heap, _) = fresh::<16384>();
        let mut blocks = Vec::new();
        for _ in 0..16 {
            blocks.push(heap.alloc(layout(16, 16)).unwrap());
        }
        for index in (0..16).step_by(2) {
            heap.free(blocks[index]).unwrap();
        }
        let big = heap.alloc(layout(64, 16)).unwrap();
        assert!(!big.is_null());
        heap.free(big).unwrap();
        for index in (1..16).step_by(2) {
            heap.free(blocks[index]).unwrap();
        }
        assert_eq!(heap.free_bytes(), 16384);
    }
}
