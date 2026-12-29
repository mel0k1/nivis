use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpu;

pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}

pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> SpinGuard<'_, T> {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinGuard { lock: self }
    }

    pub fn lock_irq(&self) -> SpinIrqGuard<'_, T> {
        let restore = cpu::read_rflags() & 0x200 != 0;
        cpu::disable_interrupts();
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinIrqGuard {
            lock: self,
            restore,
        }
    }
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

pub struct SpinIrqGuard<'a, T> {
    lock: &'a SpinLock<T>,
    restore: bool,
}

impl<T> Deref for SpinIrqGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinIrqGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinIrqGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        if self.restore {
            cpu::enable_interrupts();
        }
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn lock_gives_mutable_access_and_unlocks_on_drop() {
        let lock = SpinLock::new(0u32);
        {
            let mut guard = lock.lock();
            *guard = 41;
        }
        let mut guard = lock.lock();
        *guard += 1;
        assert_eq!(*guard, 42);
    }

    #[test]
    fn guards_can_be_taken_again_after_release() {
        let lock = SpinLock::new(vec![1, 2, 3]);
        assert_eq!(lock.lock().len(), 3);
        assert_eq!(lock.lock().len(), 3);
    }

    #[test]
    fn counters_survive_lock_round_trips() {
        static HITS: AtomicUsize = AtomicUsize::new(0);
        let lock = SpinLock::new(());
        for _ in 0..100 {
            drop(lock.lock());
            HITS.fetch_add(1, Ordering::Relaxed);
        }
        assert_eq!(HITS.load(Ordering::Relaxed), 100);
    }

    #[test]
    fn lock_irq_unlocks_on_drop_and_restores_nesting() {
        let lock = SpinLock::new(0u32);
        let other = SpinLock::new(0u32);
        {
            let mut outer = lock.lock_irq();
            *outer = 1;
            {
                let mut inner = other.lock_irq();
                *inner += 1;
            }
            *outer += 10;
        }
        let plain = lock.lock();
        assert_eq!(*plain, 11);
        let plain = other.lock();
        assert_eq!(*plain, 1);
    }
}
