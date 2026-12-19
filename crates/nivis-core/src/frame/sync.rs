//! Spinlock for kernel state shared across callers.
//!
//! Boot runs single-core with interrupts off, so a plain atomic flag is
//! enough today; the scheduler of phase 3 upgrades the contract without
//! changing the call sites. `unsafe` lives here because this is the frame
//! - every user of the lock sees a safe API.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// A test-and-set spinlock around `T`.
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// The lock hands out `&mut T` only to the holder, so `T` must be usable
// from one context at a time - exactly `Send`.
unsafe impl<T: Send> Sync for SpinLock<T> {}

/// Guard returned by [`SpinLock::lock`]; unlocks on drop.
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    /// Creates an unlocked lock.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Takes the lock, spinning until the previous holder releases it.
    pub fn lock(&self) -> SpinGuard<'_, T> {
        while self.locked.swap(true, Ordering::Acquire) {
            // Boot is single-core: the holder always makes progress.
            core::hint::spin_loop();
        }
        SpinGuard { lock: self }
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
        // The lock was released by the dropped guard.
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
}
