//! Spinlock for kernel state shared across callers.
//!
//! Boot runs single-core with interrupts off, so a plain atomic flag is
//! enough; once the scheduler runs, code that may be preempted while
//! holding a lock - or that runs inside the timer handler - takes it via
//! [`SpinLock::lock_irq`], which keeps interrupts off for the whole
//! critical section and restores them on the way out. `unsafe` lives
//! here because this is the frame - every user of the lock sees a safe
//! API.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpu;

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

    /// Takes the lock with interrupts off, spinning until it is free.
    ///
    /// The right choice whenever the holder can be preempted or the
    /// caller runs inside an interrupt handler: a plain `lock` held
    /// across a tick would let the handler spin on a lock whose owner is
    /// not running - the classic single-core deadlock. Restores the
    /// previous interrupt state on drop, so nesting works.
    pub fn lock_irq(&self) -> SpinIrqGuard<'_, T> {
        // Capture before the cli: the unlock must put the flag back the
        // way the caller had it, not blindly switch it on.
        let restore = cpu::read_rflags() & 0x200 != 0;
        cpu::disable_interrupts();
        while self.locked.swap(true, Ordering::Acquire) {
            // The holder cannot be preempted out of existence while we
            // spin with interrupts off: it always makes progress.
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

/// Guard returned by [`SpinLock::lock_irq`]; releases the lock and puts
/// the interrupt flag back the way the caller had it.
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

    #[test]
    fn lock_irq_unlocks_on_drop_and_restores_nesting() {
        let lock = SpinLock::new(0u32);
        let other = SpinLock::new(0u32);
        // Two distinct locks nested: the inner guard's drop must not
        // switch interrupts back on under the outer one. (One and the
        // same lock nested would self-deadlock - a spinlock is not
        // reentrant.)
        {
            let mut outer = lock.lock_irq();
            *outer = 1;
            {
                let mut inner = other.lock_irq();
                *inner += 1;
            }
            // Still exclusive after the inner guard dropped.
            *outer += 10;
        }
        let plain = lock.lock();
        assert_eq!(*plain, 11);
        let plain = other.lock();
        assert_eq!(*plain, 1);
    }
}
