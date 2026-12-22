//! Kernel heap: a linked-list allocator over one mapped region.
//!
//! The heap lives in a region the kernel mapped itself (the vmem boot in
//! nivis-kernel). The allocator is safe code over one slice: blocks are
//! addressed by offsets, never by pointers, headers are plain
//! little-endian words, and the free list stays sorted by address so
//! neighbours can merge on every free.
//!
//! Layout of a block, all offsets multiples of 16 bytes:
//!
//! ```text
//! block start   +0: block size in bytes, header included
//!               +8: free-list next / payload back-offset
//! payload       from block start + back-offset to block start + size
//! ```
//!
//! For the usual 16-byte alignment the payload starts right after the
//! header, and the second word doubles as the back-offset (16). Wider
//! alignments (SIMD types) shift the payload deeper into the block; the
//! back-offset stored at `payload - 8` tells `free` where the block
//! starts. For a free block the second word is the next free block in
//! address order, `END` for the tail.

use core::alloc::Layout;
use core::fmt;

/// Header size, and the granularity of every block and offset.
pub const HEADER: usize = 16;

/// Sentinel for "no next free block".
const END: usize = usize::MAX;

/// Everything that can go wrong in the heap ray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapError {
    /// The region is misaligned or too small to hold two headers.
    InvalidRegion,
    /// No free block fits the layout.
    OutOfMemory,
    /// `free` received something that is not a live block of this heap.
    BadPointer,
    /// `free` received a block that is already in the free list.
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
        // Storage is a raw region: bytes, not printable. The counters and
        // the free-list head are what a heap diagnosis needs.
        f.debug_struct("FreeListHeap")
            .field("capacity", &self.storage.len())
            .field("free_head", &self.free_head)
            .field("used_bytes", &self.used_bytes)
            .field("allocated_bytes", &self.allocated_bytes)
            .finish()
    }
}

/// A free block that fits the layout, with the payload placement
/// worked out: what `take_block` needs to split and link.
struct Fit {
    /// Offset of the block.
    block: usize,
    /// Whole block size, header included.
    block_size: usize,
    /// Offset of the payload.
    payload: usize,
    /// Distance from the block start to the payload: the back-offset.
    back: usize,
    /// Bytes the live block keeps: back plus payload.
    needed: usize,
}

/// The allocator over one region.
pub struct FreeListHeap {
    /// The whole mapped region; the base is 16-byte aligned.
    storage: &'static mut [u8],
    /// Offset of the first free block, `END` when the heap is full.
    free_head: usize,
    /// Payload bytes currently handed out: the leak detector.
    used_bytes: usize,
    /// Bytes inside live blocks: payload, headers, alignment padding.
    allocated_bytes: usize,
}

impl FreeListHeap {
    /// Wraps a mapped region as a fresh heap: one free block covering it all.
    ///
    /// The base must be 16-byte aligned, and for allocation requests wider
    /// than that the caller keeps the base aligned too - the kernel maps
    /// its heap at a PML4 slot boundary, aligned to everything it serves.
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

    /// Payload bytes currently handed out; zero when nothing is live.
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Bytes inside live blocks, headers and padding included.
    pub const fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    /// Bytes in the free list: the whole region minus the live blocks.
    pub const fn free_bytes(&self) -> usize {
        self.storage.len() - self.allocated_bytes
    }

    /// Size of the whole region.
    pub const fn capacity(&self) -> usize {
        self.storage.len()
    }

    /// The live-block diagnosis the leak hunt needs: how many blocks
    /// sit in each size class (block sizes are multiples of the 16-byte
    /// header: 16, 32, 48, 64, 96, 128, 256, 512, 1024, 4096, and
    /// everything bigger), plus how long the free list is. Blocks lie
    /// end to end through the region, so a straight walk classifies
    /// every one of them.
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
                break; // a walk off the rails: the diagnosis stops here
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

    /// Takes a block for `layout`, first fit over the address-ordered
    /// free list.
    pub fn alloc(&mut self, layout: Layout) -> Result<*mut u8, HeapError> {
        let size = layout.size().max(1);
        let align = layout.align().max(HEADER);
        // Payload sizes round up to the block granularity, so every block
        // stays a multiple of 16 bytes and splits stay clean.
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
            // Payload start: the header, rounded up to the alignment.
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

    /// Splits or consumes the fitted block and writes the live header.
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
            // The tail becomes its own free block in the same list slot.
            self.write_block(block + needed, remainder, next);
            block + needed
        } else {
            next
        };
        match previous {
            Some(previous) => self.write_word(previous + 8, link),
            None => self.free_head = link,
        }
        // Live header: size for `free`, back-offset for the payload start.
        // For the common 16-byte alignment the back-offset lands in the
        // header itself; for wider ones it sits before the payload too.
        self.write_word(block, needed);
        self.write_word(block + 8, back);
        if payload != block + HEADER {
            self.write_word(payload - 8, back);
        }
        self.used_bytes += size16;
        self.allocated_bytes += needed;
        (self.storage.as_ptr() as usize + payload) as *mut u8
    }

    /// Returns a block to the free list, merging with both neighbours.
    pub fn free(&mut self, ptr: *mut u8) -> Result<(), HeapError> {
        let base = self.storage.as_ptr() as usize;
        let Some(offset) = (ptr as usize).checked_sub(base) else {
            return Err(HeapError::BadPointer);
        };
        if offset < HEADER || !offset.is_multiple_of(HEADER) || offset > self.storage.len() {
            return Err(HeapError::BadPointer);
        }
        // The back-offset word sits at payload - 8 and names the block.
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

    /// Inserts a free block, keeping the list sorted and merging both
    /// neighbours when they touch.
    fn insert_free(&mut self, block: usize, block_size: usize) -> Result<(), HeapError> {
        let mut previous: Option<usize> = None;
        let mut current = self.free_head;
        while current != END && current < block {
            previous = Some(current);
            current = self.read_word(current + 8);
        }
        // Already in the list, or swallowed by a merged neighbour.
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
            // Merge with the block after: one header covers both.
            new_size += self.read_word(current);
            new_next = self.read_word(current + 8);
        }
        if let Some(previous) = previous {
            let previous_size = self.read_word(previous);
            if previous + previous_size == block {
                // Merge with the block before: it stretches over both.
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

/// Rounds `value` up to `align`, a power of two; saturates instead of
/// overflowing, and a saturated value never fits a real block.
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

    /// A 4096-byte-aligned backing store, like the kernel's heap region:
    /// the kernel maps its heap at a PML4 slot boundary, so payload
    /// offsets rounded to any power of two stay aligned in absolute
    /// addresses too. The tests keep the same guarantee.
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
        // One byte in: misaligned, whatever the allocator aligns to.
        let misaligned = Box::leak(Box::new(Buf([0u8; 4096])));
        assert_eq!(
            FreeListHeap::new(&mut misaligned.0[1..]).unwrap_err(),
            HeapError::InvalidRegion
        );

        // The tail 24 bytes are aligned but too small for two headers.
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
        // a and b touch: they merge into one 160-byte free block, and
        // only c is still live.
        assert_eq!(heap.free_bytes(), 4096 - 80);

        heap.free(c).unwrap();
        // All three merged: the whole region is free again.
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
        // The largest payload leaves room for the header only.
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
        // The heap survived the failed search intact.
        assert_eq!(heap.free_bytes(), 4096);
    }

    #[test]
    fn double_free_is_caught() {
        let (mut heap, _) = fresh::<4096>();
        let ptr = heap.alloc(layout(64, 16)).unwrap();
        heap.free(ptr).unwrap();
        // The freed block merged into its neighbour, so its back-offset
        // word became a next pointer: the second free cannot reconstruct
        // a live block, and that is the point - it never passes silently.
        // Whether the guard names it BadPointer or DoubleFree depends on
        // what the merge overwrote; the GlobalAlloc wrapper stops the
        // kernel on either.
        assert!(heap.free(ptr).is_err());

        let a = heap.alloc(layout(64, 16)).unwrap();
        let b = heap.alloc(layout(64, 16)).unwrap();
        heap.free(a).unwrap();
        heap.free(b).unwrap();
        assert!(heap.free(a).is_err());
        // The bookkeeping survived both rejected frees untouched.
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
        // The region base, a header word and a one-past-end address are
        // all outside any payload.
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
        // Sixteen 16-byte blocks, then free every second one: eight holes
        // of 32 bytes each, none big enough for a 64-byte request.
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
