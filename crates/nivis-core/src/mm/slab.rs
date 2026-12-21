//! The slab ray: object caches over the kernel heap.
//!
//! Roadmap phase 2 left the debt: `GlobalAlloc` served everything on
//! one linked-list heap, and issue #13 parked the slab until real
//! consumers showed up. Phase 6 did: sockets, their buffers and the
//! ABI-side objects alloc and free small fixed-shape records in
//! bursts, and the scheduler's task table had been a fixed pool since
//! phase 3 - the same shape, hand-rolled. This module factors the
//! shape out: a cache owns one region, cuts it into objects of one
//! type, and serves them from a free list - Bonwick 1994, minus the
//! coloring.
//!
//! What it buys over raw `GlobalAlloc`: allocation and release are
//! O(1) index pushes and pops (no free-list walk), the region is one
//! allocation the boot can claim before the ktest baseline, and every
//! cache reports its used/free/capacity counts - the numbers the
//! no-leak checks compare. What it deliberately does not buy: no
//! coloring, no per-CPU magazines, no destructor chain - the kernel's
//! consumers are records, not constructors.

use alloc::vec::Vec;

/// One object cache: a region of `CAP` slots cut from the heap once,
/// a free list of slot indices, and the counters.
///
/// The region and the free list are allocated in [`SlabCache::new`] -
/// call it before any baseline a no-leak check will compare, or pay
/// the bytes forever.
pub struct SlabCache<T, const CAP: usize> {
    slots: Vec<Option<T>>,
    free: Vec<usize>,
    used: usize,
}

impl<T, const CAP: usize> SlabCache<T, CAP> {
    /// Builds the cache: one region of `CAP` slots, all free. A
    /// capacity of zero is refused - a cache that cannot serve is a
    /// misconfiguration, not an empty pool.
    pub fn new() -> Option<Self> {
        if CAP == 0 {
            return None;
        }
        let mut free = Vec::with_capacity(CAP);
        // The free list grows downward: `pop` serves the lowest
        // address first, which keeps reuse tight and cache-local.
        for index in (0..CAP).rev() {
            free.push(index);
        }
        Some(Self {
            slots: (0..CAP).map(|_| None).collect(),
            free,
            used: 0,
        })
    }

    /// Takes one slot, storing `make`'s object in it. O(1): one pop.
    /// `None` when every slot is taken - the caller decides whether
    /// that is EMFILE, ENOMEM, or a queue-full.
    pub fn alloc(&mut self, make: impl FnOnce() -> T) -> Option<usize> {
        let index = self.free.pop()?;
        self.slots[index] = Some(make());
        self.used += 1;
        Some(index)
    }

    /// Releases slot `index`, returning the object to the caller for
    /// its own teardown (a socket drops its buffers, a task drops its
    /// fds). O(1): one push. A double release is a caller bug and
    /// returns `None` without touching the cache.
    pub fn free(&mut self, index: usize) -> Option<T> {
        let object = self.slots.get_mut(index)?.take()?;
        self.free.push(index);
        self.used -= 1;
        Some(object)
    }

    /// Runs `body` against the object in slot `index`, if taken.
    pub fn with<R>(&mut self, index: usize, body: impl FnOnce(&mut T) -> R) -> Option<R> {
        let slot = self.slots.get_mut(index)?;
        slot.as_mut().map(body)
    }

    /// Finds the first taken slot whose object satisfies `pred`.
    pub fn find_taken(&self, pred: &dyn Fn(&T) -> bool) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(pred))
    }

    /// True when the slot is taken.
    pub fn taken(&self, index: usize) -> bool {
        self.slots.get(index).is_some_and(Option::is_some)
    }

    /// Live object count.
    pub fn used(&self) -> usize {
        self.used
    }

    /// Free slot count.
    pub fn free_count(&self) -> usize {
        self.free.len()
    }

    /// The fixed capacity.
    pub fn capacity(&self) -> usize {
        CAP
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_serves_and_free_returns() {
        let mut cache: SlabCache<u32, 4> = SlabCache::new().expect("nonzero cap");
        assert_eq!(cache.free_count(), 4);
        let first = cache.alloc(|| 10).expect("slot");
        let second = cache.alloc(|| 20).expect("slot");
        assert_ne!(first, second);
        assert_eq!(cache.used(), 2);
        assert_eq!(cache.with(first, |v| *v), Some(10));
        let back = cache.free(first).expect("taken slot");
        assert_eq!(back, 10);
        assert_eq!(cache.used(), 1);
        assert_eq!(cache.free_count(), 3);
        // A double release touches nothing.
        assert!(cache.free(first).is_none());
        assert_eq!(cache.used(), 1);
    }

    #[test]
    fn exhaustion_is_visible_and_reuse_is_exact() {
        let mut cache: SlabCache<u64, 3> = SlabCache::new().expect("nonzero cap");
        let a = cache.alloc(|| 1).expect("a");
        let b = cache.alloc(|| 2).expect("b");
        let c = cache.alloc(|| 3).expect("c");
        assert!(cache.alloc(|| 4).is_none());
        assert_eq!(cache.free_count(), 0);
        // Free and take again: the same slot comes back, O(1).
        cache.free(b);
        let again = cache.alloc(|| 22).expect("reused slot");
        assert_eq!(again, b);
        assert_eq!(cache.with(again, |v| *v), Some(22));
        let _ = (a, c);
    }

    #[test]
    fn zero_capacity_is_refused() {
        let cache: Option<SlabCache<u8, 0>> = SlabCache::new();
        assert!(cache.is_none());
    }
}
