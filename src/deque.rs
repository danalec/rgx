// SPDX-License-Identifier: AGPL-3.0-only

//! Lock-free Chase-Lev work-stealing deque (Lê et al., PPoPP 2013).
//!
//! Uses 128-byte cache-line padding between `top` and `bottom`, owner-local
//! cached `top`/ring pointers on [`Worker`], batch push and half-queue batch
//! steals, and deferred ring reclamation on `Inner::drop` without epoch GC.

use std::cell::{Cell, UnsafeCell};
use std::mem::MaybeUninit;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicIsize, AtomicPtr, Ordering, fence};
use std::sync::{Arc, Mutex};

const INITIAL_CAP: usize = 64;
const MAX_STEAL_BATCH: usize = 32;

#[repr(C, align(128))]
struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    #[inline]
    const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Outcome of a steal attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Steal<T> {
    Empty,
    Success(T),
    Retry,
}

struct Ring<T> {
    slots: Box<[UnsafeCell<MaybeUninit<T>>]>,
    cap: usize,
    mask: usize,
}

impl<T> Ring<T> {
    fn new(cap: usize) -> Self {
        debug_assert!(cap.is_power_of_two() && cap >= 2);
        let mut v = Vec::with_capacity(cap);
        for _ in 0..cap {
            v.push(UnsafeCell::new(MaybeUninit::uninit()));
        }
        Self {
            slots: v.into_boxed_slice(),
            cap,
            mask: cap - 1,
        }
    }

    #[inline(always)]
    fn slot_ptr(&self, idx: isize) -> *mut MaybeUninit<T> {
        // SAFETY: `mask == cap - 1` and `cap` is a power of two, so
        // `(idx as usize) & mask < cap == self.slots.len()`.
        unsafe { (*self.slots.as_ptr().add((idx as usize) & self.mask)).get() }
    }

    #[inline(always)]
    unsafe fn write(&self, idx: isize, val: T) {
        unsafe {
            self.slot_ptr(idx).write(MaybeUninit::new(val));
        }
    }

    #[inline(always)]
    unsafe fn write_uninit(&self, idx: isize, val: MaybeUninit<T>) {
        unsafe {
            self.slot_ptr(idx).write(val);
        }
    }

    #[inline(always)]
    unsafe fn read_uninit(&self, idx: isize) -> MaybeUninit<T> {
        unsafe { self.slot_ptr(idx).read() }
    }

    #[inline(always)]
    unsafe fn drop_in_place(&self, idx: isize) {
        unsafe {
            (*self.slot_ptr(idx)).assume_init_drop();
        }
    }
}

/// Retired ring pointer held until `Inner::drop` (never re-boxed while stealers exist).
struct RawRingPtr<T>(*mut Ring<T>);

// SAFETY: `Inner::drop` only runs when the `Arc` strong count reaches zero,
// transferring unique ownership of every retired ring to the dropping thread.
unsafe impl<T: Send> Send for RawRingPtr<T> {}

struct Inner<T> {
    top: CachePadded<AtomicIsize>,
    bottom: CachePadded<AtomicIsize>,
    buffer: AtomicPtr<Ring<T>>,
    retired: Mutex<Vec<RawRingPtr<T>>>,
}

impl<T> Drop for Inner<T> {
    fn drop(&mut self) {
        let t = *self.top.get_mut();
        let b = *self.bottom.get_mut();
        let ring_ptr = *self.buffer.get_mut();

        // SAFETY: `ring_ptr` was allocated via `Box::into_raw` and every slot
        // in `[t .. b)` holds an initialized `T` that was never popped/stolen.
        unsafe {
            let active = Box::from_raw(ring_ptr);
            let mut i = t;
            while b.wrapping_sub(i) > 0 {
                active.drop_in_place(i);
                i = i.wrapping_add(1);
            }
            drop(active);

            if let Ok(mut retired) = self.retired.lock() {
                for RawRingPtr(ptr) in retired.drain(..) {
                    drop(Box::from_raw(ptr));
                }
            }
        }
    }
}

/// Owning handle to a LIFO work-stealing deque (`!Sync`, `Send`).
pub struct Worker<T> {
    inner: Arc<Inner<T>>,
    cached_top: Cell<isize>,
    local_buf: Cell<*mut Ring<T>>,
}

// SAFETY: A `Worker` can be moved to its owning thread before use (`T: Send`),
// and `Cell` prevents `Worker` from implementing `Sync`.
unsafe impl<T: Send> Send for Worker<T> {}

/// Cloneable stealing handle to a [`Worker`]'s deque (`Send + Sync`).
pub struct Stealer<T> {
    inner: Arc<Inner<T>>,
}

// SAFETY: `Stealer` only accesses `Inner`'s atomic fields and rings retired
// strictly after all `Stealer`s drop.
unsafe impl<T: Send> Send for Stealer<T> {}
unsafe impl<T: Send> Sync for Stealer<T> {}

impl<T> Clone for Stealer<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Worker<T> {
    #[must_use]
    pub fn new_lifo() -> Self {
        let ring = Box::into_raw(Box::new(Ring::new(INITIAL_CAP)));
        let inner = Arc::new(Inner {
            top: CachePadded::new(AtomicIsize::new(0)),
            bottom: CachePadded::new(AtomicIsize::new(0)),
            buffer: AtomicPtr::new(ring),
            retired: Mutex::new(Vec::new()),
        });
        Self {
            inner,
            cached_top: Cell::new(0),
            local_buf: Cell::new(ring),
        }
    }

    #[must_use]
    pub fn stealer(&self) -> Stealer<T> {
        Stealer {
            inner: Arc::clone(&self.inner),
        }
    }

    #[inline]
    fn ensure_capacity(&self, b: isize, additional: usize) -> *mut Ring<T> {
        let buf = self.local_buf.get();
        let cap = unsafe { (*buf).cap };
        let approx_used = b.wrapping_sub(self.cached_top.get()).max(0) as usize;
        if approx_used.saturating_add(additional) <= cap {
            return buf;
        }
        let t = self.inner.top.load(Ordering::Acquire);
        self.cached_top.set(t);
        let real_used = b.wrapping_sub(t).max(0) as usize;
        if real_used.saturating_add(additional) <= cap {
            return buf;
        }
        unsafe { self.grow(buf, t, b, real_used + additional) }
    }

    #[cold]
    #[inline(never)]
    unsafe fn grow(
        &self,
        old_ptr: *mut Ring<T>,
        t: isize,
        b: isize,
        needed: usize,
    ) -> *mut Ring<T> {
        unsafe {
            let old_ring = &*old_ptr;
            let mut new_cap = old_ring.cap;
            while new_cap < needed {
                new_cap = new_cap
                    .checked_mul(2)
                    .expect("work-stealing deque capacity overflow");
            }
            assert!(
                new_cap <= (isize::MAX as usize) / 2,
                "work-stealing deque capacity exceeds isize bound"
            );

            let new_ring = Box::new(Ring::new(new_cap));
            let mut i = t;
            while b.wrapping_sub(i) > 0 {
                let val = old_ring.read_uninit(i);
                new_ring.write_uninit(i, val);
                i = i.wrapping_add(1);
            }

            let new_ptr = Box::into_raw(new_ring);
            // Release ensures every copied slot is visible to any stealer that
            // Acquire-loads `buffer` (or `bottom` written after this grow).
            self.inner.buffer.store(new_ptr, Ordering::Release);
            self.local_buf.set(new_ptr);
            self.inner
                .retired
                .lock()
                .expect("deque retired lock")
                .push(RawRingPtr(old_ptr));
            new_ptr
        }
    }

    /// Push one item onto the bottom of this deque (owner-only, lock-free).
    #[inline]
    pub fn push(&self, task: T) {
        let b = self.inner.bottom.load(Ordering::Relaxed);
        let buf = self.ensure_capacity(b, 1);
        unsafe {
            (*buf).write(b, task);
        }
        self.inner
            .bottom
            .store(b.wrapping_add(1), Ordering::Release);
    }

    /// Push a batch of items onto the bottom of this deque with one capacity
    /// check and a single `Release` store.
    #[inline]
    pub fn push_batch(&self, items: Vec<T>) {
        let count = items.len();
        if count == 0 {
            return;
        }
        let b = self.inner.bottom.load(Ordering::Relaxed);
        let buf = self.ensure_capacity(b, count);
        let mut idx = b;
        for item in items {
            unsafe {
                (*buf).write(idx, item);
            }
            idx = idx.wrapping_add(1);
        }
        self.inner.bottom.store(idx, Ordering::Release);
    }

    /// Pop the most recently pushed item (LIFO, owner-only, lock-free).
    #[inline]
    pub fn pop(&self) -> Option<T> {
        let b = self.inner.bottom.load(Ordering::Relaxed).wrapping_sub(1);
        let buf = self.local_buf.get();
        self.inner.bottom.store(b, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let t = self.inner.top.load(Ordering::Relaxed);
        self.cached_top.set(t);

        let size = b.wrapping_sub(t);
        if size < 0 {
            // Queue was empty; restore `bottom`.
            self.inner
                .bottom
                .store(b.wrapping_add(1), Ordering::Relaxed);
            return None;
        }

        // SAFETY: `t <= b` so slot `b` holds an initialized item written by
        // this owner; if `size == 0`, we race with stealers via CAS on `top`
        // below and only call `assume_init` on CAS success.
        let task = unsafe { (*buf).read_uninit(b) };
        if size > 0 {
            return Some(unsafe { task.assume_init() });
        }

        let won = self
            .inner
            .top
            .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
            .is_ok();
        self.inner
            .bottom
            .store(b.wrapping_add(1), Ordering::Relaxed);
        self.cached_top.set(t.wrapping_add(1));
        if won {
            Some(unsafe { task.assume_init() })
        } else {
            None
        }
    }
}

impl<T> Stealer<T> {
    /// Steal a single oldest item from the top of the deque (FIFO, lock-free).
    #[inline]
    pub fn steal(&self) -> Steal<T> {
        let t = self.inner.top.load(Ordering::Acquire);
        fence(Ordering::SeqCst);
        let b = self.inner.bottom.load(Ordering::Acquire);
        if b.wrapping_sub(t) <= 0 {
            return Steal::Empty;
        }

        // SAFETY: `buffer` is only replaced with `Release` before `bottom`
        // advances, and retired rings live until `Inner::drop`.
        let ring = unsafe { &*self.inner.buffer.load(Ordering::Acquire) };
        let task = unsafe { ring.read_uninit(t) };

        if self
            .inner
            .top
            .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
            .is_err()
        {
            return Steal::Retry;
        }
        Steal::Success(unsafe { task.assume_init() })
    }

    /// Steals up to half of the victim's items in a single CAS, returning the
    /// oldest item and pushing the rest into `dest`.
    #[allow(dead_code)]
    #[inline]
    pub fn steal_batch_and_pop(&self, dest: &Worker<T>) -> Steal<T> {
        if Arc::ptr_eq(&self.inner, &dest.inner) {
            return match dest.pop() {
                Some(t) => Steal::Success(t),
                None => Steal::Empty,
            };
        }

        let t = self.inner.top.load(Ordering::Acquire);
        fence(Ordering::SeqCst);
        let b = self.inner.bottom.load(Ordering::Acquire);
        let len = b.wrapping_sub(t);
        if len <= 0 {
            return Steal::Empty;
        }

        let ring = unsafe { &*self.inner.buffer.load(Ordering::Acquire) };
        let batch_size = (len as usize)
            .div_ceil(2)
            .min(MAX_STEAL_BATCH)
            .min(ring.cap);

        if batch_size == 1 {
            let task = unsafe { ring.read_uninit(t) };
            if self
                .inner
                .top
                .compare_exchange(t, t.wrapping_add(1), Ordering::SeqCst, Ordering::Relaxed)
                .is_err()
            {
                return Steal::Retry;
            }
            return Steal::Success(unsafe { task.assume_init() });
        }

        let rest = batch_size - 1;
        // Pre-reserve in `dest` before the CAS so post-CAS commit cannot fail or allocate.
        let dest_b = dest.inner.bottom.load(Ordering::Relaxed);
        let dest_buf = dest.ensure_capacity(dest_b, rest);

        let first = unsafe { ring.read_uninit(t) };
        let mut staged: [MaybeUninit<T>; MAX_STEAL_BATCH - 1] =
            [const { MaybeUninit::uninit() }; MAX_STEAL_BATCH - 1];
        for (k, slot) in staged.iter_mut().take(rest).enumerate() {
            *slot = unsafe { ring.read_uninit(t.wrapping_add((k + 1) as isize)) };
        }

        if self
            .inner
            .top
            .compare_exchange(
                t,
                t.wrapping_add(batch_size as isize),
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Steal::Retry;
        }

        // CAS succeeded: we exclusively own `first` and `staged[0..rest]`.
        let mut idx = dest_b;
        for slot in staged.iter_mut().take(rest) {
            let val = std::mem::replace(slot, MaybeUninit::uninit());
            unsafe {
                (*dest_buf).write_uninit(idx, val);
            }
            idx = idx.wrapping_add(1);
        }
        dest.inner.bottom.store(idx, Ordering::Release);

        Steal::Success(unsafe { first.assume_init() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn cache_padded_is_128_byte_aligned() {
        assert_eq!(std::mem::align_of::<CachePadded<AtomicIsize>>(), 128);
        assert!(std::mem::size_of::<CachePadded<AtomicIsize>>() >= 128);
    }

    #[test]
    fn lifo_pop_and_fifo_steal_order() {
        let w = Worker::new_lifo();
        let s = w.stealer();
        for i in 0..10 {
            w.push(i);
        }
        // Owner pops LIFO: 9, 8
        assert_eq!(w.pop(), Some(9));
        assert_eq!(w.pop(), Some(8));
        // Stealer steals FIFO: 0, 1
        assert_eq!(s.steal(), Steal::Success(0));
        assert_eq!(s.steal(), Steal::Success(1));
        // Batch steal takes half of remaining 6 items (2..=7 -> steals 2, 3, 4)
        let thief = Worker::new_lifo();
        assert_eq!(s.steal_batch_and_pop(&thief), Steal::Success(2));
        // Thief received 3, 4 in order; pops LIFO: 4, 3
        assert_eq!(thief.pop(), Some(4));
        assert_eq!(thief.pop(), Some(3));
        assert_eq!(thief.pop(), None);
        // Victim still holds 5, 6, 7
        assert_eq!(w.pop(), Some(7));
        assert_eq!(w.pop(), Some(6));
        assert_eq!(w.pop(), Some(5));
        assert_eq!(w.pop(), None);
        assert_eq!(s.steal(), Steal::Empty);
    }

    #[test]
    fn grows_multiple_times_and_drops_remaining_exactly_once() {
        struct Tracked(Arc<AtomicUsize>);
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        {
            let w = Worker::new_lifo();
            let s = w.stealer();
            // Force multiple grows: 64 -> 128 -> 256 -> 512 -> 1024.
            let mut batch = Vec::new();
            for _ in 0..700 {
                batch.push(Tracked(Arc::clone(&drops)));
            }
            w.push_batch(batch);
            for _ in 0..200 {
                assert!(w.pop().is_some());
            }
            for _ in 0..150 {
                assert!(matches!(s.steal(), Steal::Success(_)));
            }
            // Leave 350 items unconsumed in the deque when it drops.
            assert_eq!(drops.load(Ordering::Relaxed), 350);
        }
        // All 700 items must be dropped exactly once (zero leaks, zero double-drop).
        assert_eq!(drops.load(Ordering::Relaxed), 700);
    }

    #[test]
    fn concurrent_stress_no_loss_no_duplication_across_grows() {
        const PRODUCED: usize = 40_000;
        const THIEVES: usize = 8;

        let w = Worker::new_lifo();
        let stealer = w.stealer();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::new(
            (0..PRODUCED)
                .map(|_| AtomicUsize::new(0))
                .collect::<Vec<_>>(),
        );
        let total = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|scope| {
            for tid in 0..THIEVES {
                let s = stealer.clone();
                let done = Arc::clone(&done);
                let seen = Arc::clone(&seen);
                let total = Arc::clone(&total);
                scope.spawn(move || {
                    let local: Worker<usize> = Worker::new_lifo();
                    loop {
                        while let Some(v) = local.pop() {
                            seen[v].fetch_add(1, Ordering::Relaxed);
                            total.fetch_add(1, Ordering::Relaxed);
                        }
                        let stolen = if tid % 2 == 0 {
                            s.steal_batch_and_pop(&local)
                        } else {
                            s.steal()
                        };
                        match stolen {
                            Steal::Success(v) => {
                                seen[v].fetch_add(1, Ordering::Relaxed);
                                total.fetch_add(1, Ordering::Relaxed);
                            }
                            Steal::Retry => std::hint::spin_loop(),
                            Steal::Empty => {
                                if done.load(Ordering::Acquire) {
                                    // Final drain check after producer finished.
                                    match s.steal() {
                                        Steal::Success(v) => {
                                            seen[v].fetch_add(1, Ordering::Relaxed);
                                            total.fetch_add(1, Ordering::Relaxed);
                                        }
                                        Steal::Retry => continue,
                                        Steal::Empty => break,
                                    }
                                } else {
                                    std::thread::yield_now();
                                }
                            }
                        }
                    }
                });
            }

            // Producer mixes push, push_batch, and local pop while forcing many grows.
            let mut next = 0usize;
            while next < PRODUCED {
                let chunk = (PRODUCED - next).min(17);
                if (next / 17).is_multiple_of(2) {
                    let batch: Vec<usize> = (next..next + chunk).collect();
                    w.push_batch(batch);
                } else {
                    for v in next..next + chunk {
                        w.push(v);
                    }
                }
                next += chunk;
                for _ in 0..3 {
                    if let Some(v) = w.pop() {
                        seen[v].fetch_add(1, Ordering::Relaxed);
                        total.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            while let Some(v) = w.pop() {
                seen[v].fetch_add(1, Ordering::Relaxed);
                total.fetch_add(1, Ordering::Relaxed);
            }
            done.store(true, Ordering::Release);
        });

        assert_eq!(total.load(Ordering::Relaxed), PRODUCED);
        for (i, c) in seen.iter().enumerate() {
            assert_eq!(c.load(Ordering::Relaxed), 1, "item {i} count mismatch");
        }
    }
}
