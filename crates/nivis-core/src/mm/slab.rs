use alloc::vec::Vec;

pub struct SlabCache<T, const CAP: usize> {
    slots: Vec<Option<T>>,
    free: Vec<usize>,
    used: usize,
}

impl<T, const CAP: usize> SlabCache<T, CAP> {
    pub fn new() -> Option<Self> {
        if CAP == 0 {
            return None;
        }
        let mut free = Vec::with_capacity(CAP);
        for index in (0..CAP).rev() {
            free.push(index);
        }
        Some(Self {
            slots: (0..CAP).map(|_| None).collect(),
            free,
            used: 0,
        })
    }

    pub fn alloc(&mut self, make: impl FnOnce() -> T) -> Option<usize> {
        let index = self.free.pop()?;
        self.slots[index] = Some(make());
        self.used += 1;
        Some(index)
    }

    pub fn free(&mut self, index: usize) -> Option<T> {
        let object = self.slots.get_mut(index)?.take()?;
        self.free.push(index);
        self.used -= 1;
        Some(object)
    }

    pub fn with<R>(&mut self, index: usize, body: impl FnOnce(&mut T) -> R) -> Option<R> {
        let slot = self.slots.get_mut(index)?;
        slot.as_mut().map(body)
    }

    pub fn find_taken(&self, pred: &dyn Fn(&T) -> bool) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(pred))
    }

    pub fn taken(&self, index: usize) -> bool {
        self.slots.get(index).is_some_and(Option::is_some)
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn free_count(&self) -> usize {
        self.free.len()
    }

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
