// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std]` + `alloc` algorithmic and SWAR primitives distilled from `bpath` and `tanukijson`:
//! generation-stamped sets/tables, cold-outlined buffer growth, [`SmallBuf`], IEEE-754 total-order
//! bijections, 4-ary [`Heap4`], Dial radix bucket arenas, and Monge DAG extent coalescing.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::ptr;

/// $O(1)$-reset generation-stamped sparse boolean array (`bpath::Workspace` / `Bms.sparse_gen_equiv`).
///
/// Packs 16 stamps per 64-byte cache line and clears in 1 cycle (`cur = cur.wrapping_add(1)`)
/// without an $O(n)$ `memset`, except once every $2^{32} - 1$ resets on `u32` wrap-around.
#[derive(Clone, Debug, Default)]
pub struct GenStamp {
    stamp: Vec<u32>,
    cur: u32,
}

impl GenStamp {
    /// Allocate a fresh stamped set pre-sized for `width` indices at epoch `1`.
    #[inline]
    pub fn with_capacity(width: usize) -> Self {
        Self {
            stamp: alloc::vec![0u32; width],
            cur: 1,
        }
    }

    /// Clear all marks in $O(1)$ time while ensuring capacity for at least `min_len` indices.
    #[inline(always)]
    pub fn reset(&mut self, min_len: usize) {
        if self.stamp.len() < min_len {
            self.stamp.resize(min_len, 0);
        }
        self.cur = self.cur.wrapping_add(1);
        if self.cur == 0 {
            self.stamp.fill(0);
            self.cur = 1;
        }
    }

    /// Clear all marks in $O(1)$ time keeping current capacity.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.cur = self.cur.wrapping_add(1);
        if self.cur == 0 {
            self.stamp.fill(0);
            self.cur = 1;
        }
    }

    /// Whether `idx` is marked in the active epoch.
    #[inline(always)]
    pub fn get(&self, idx: usize) -> bool {
        self.cur != 0 && self.stamp.get(idx).copied() == Some(self.cur)
    }

    /// Mark `idx` in the active epoch (growing lazily if `idx >= len`).
    #[inline(always)]
    pub fn set(&mut self, idx: usize) {
        if self.cur == 0 {
            self.cur = 1;
        }
        if idx >= self.stamp.len() {
            let new_len = (idx + 1).next_power_of_two().max(64);
            self.stamp.resize(new_len, 0);
        }
        self.stamp[idx] = self.cur;
    }

    /// Mark `idx` in the active epoch, returning `true` if it was already marked.
    #[inline(always)]
    pub fn mark_and_check(&mut self, idx: usize) -> bool {
        if self.cur == 0 {
            self.cur = 1;
        }
        if idx >= self.stamp.len() {
            let new_len = (idx + 1).next_power_of_two().max(64);
            self.stamp.resize(new_len, 0);
        }
        let slot = &mut self.stamp[idx];
        let seen = *slot == self.cur;
        *slot = self.cur;
        seen
    }
}

/// Generation-stamped 64-bit SWAR open-addressed table `(epoch_u32 << 32) | pos_u32`
/// for $O(1)$-reset per-record key deduplication without `O(cap)` `memset`.
#[derive(Clone, Debug, Default)]
pub struct GenPosTable {
    entries: Vec<u64>,
    cur: u32,
}

impl GenPosTable {
    /// Start a new deduplication epoch over a power-of-two table of size `>= min_cap_pow2`.
    #[inline]
    pub fn begin(&mut self, min_cap: usize) -> (u64, &mut [u64]) {
        let cap = min_cap.next_power_of_two().max(32);
        if self.entries.len() < cap {
            self.entries.resize(cap, 0);
        }
        self.cur = self.cur.wrapping_add(1);
        if self.cur == 0 {
            self.entries.fill(0);
            self.cur = 1;
        }
        let epoch_hi = u64::from(self.cur) << 32;
        (epoch_hi, &mut self.entries[..cap])
    }
}

/// Cold outlined growth helper for [`fast_push`].
#[cold]
#[inline(never)]
fn push_grow<T>(v: &mut Vec<T>, item: T) {
    v.reserve(v.len().max(16));
    v.push(item);
}

/// Fast-path `Vec::push` with `#[cold] #[inline(never)]` slow growth (`bpath-rs` v0.2 pattern),
/// keeping hot inner loops free of allocator/reallocation prologue clutter.
#[inline(always)]
pub fn fast_push<T>(v: &mut Vec<T>, item: T) {
    let len = v.len();
    if len < v.capacity() {
        // SAFETY: `len < v.capacity()`, so `as_mut_ptr().add(len)` is valid for writes.
        unsafe {
            v.as_mut_ptr().add(len).write(item);
            v.set_len(len + 1);
        }
    } else {
        push_grow(v, item);
    }
}

/// Cold outlined `Vec::reserve` helper so hot `#[inline(always)]` functions never inline
/// capacity growth or allocation failure paths.
#[cold]
#[inline(never)]
pub fn vec_reserve_cold<T>(v: &mut Vec<T>, additional: usize) {
    v.reserve(additional);
}

/// Cold outlined grow+extend helper for [`fast_extend_bytes`].
#[cold]
#[inline(never)]
fn extend_bytes_grow(v: &mut Vec<u8>, src: &[u8]) {
    v.reserve(src.len().max(v.len().min(4096)));
    v.extend_from_slice(src);
}

/// Fast-path `Vec<u8>::extend_from_slice` with `#[cold]`-outlined slow growth.
#[inline(always)]
pub fn fast_extend_bytes(v: &mut Vec<u8>, src: &[u8]) {
    let len = v.len();
    let n = src.len();
    if v.capacity() - len >= n {
        // SAFETY: `v.capacity() - len >= n`; `v` is `&mut` and `src` is `&` so ranges cannot overlap.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), v.as_mut_ptr().add(len), n);
            v.set_len(len + n);
        }
    } else {
        extend_bytes_grow(v, src);
    }
}

/// Zero-allocation stack-resident inline buffer with transparent heap spill (`bpath-rs` v0.2
/// `LmVec` pattern) for short per-query/per-record slices (`<= N` elements).
pub enum SmallBuf<T, const N: usize> {
    Stack {
        buf: [MaybeUninit<T>; N],
        len: usize,
    },
    Heap(Vec<T>),
}

impl<T, const N: usize> SmallBuf<T, N> {
    /// Create an empty inline buffer (zero heap allocations).
    #[inline(always)]
    #[must_use]
    pub fn new() -> Self {
        Self::Stack {
            buf: [const { MaybeUninit::uninit() }; N],
            len: 0,
        }
    }

    /// Create an empty buffer pre-allocated on the heap only when `cap > N`.
    #[inline]
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        if cap <= N {
            Self::new()
        } else {
            Self::Heap(Vec::with_capacity(cap))
        }
    }

    /// Number of stored elements.
    #[inline(always)]
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Stack { len, .. } => *len,
            Self::Heap(v) => v.len(),
        }
    }

    /// Whether the buffer contains no elements.
    #[inline(always)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow stored elements as a contiguous slice.
    #[inline(always)]
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        match self {
            Self::Stack { buf, len } => {
                // SAFETY: `0..*len` are initialized and `*len <= N`.
                unsafe { core::slice::from_raw_parts(buf.as_ptr().cast::<T>(), *len) }
            }
            Self::Heap(v) => v.as_slice(),
        }
    }

    /// Mutably borrow stored elements as a contiguous slice.
    #[inline(always)]
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Stack { buf, len } => {
                // SAFETY: `0..*len` are initialized and `*len <= N`.
                unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<T>(), *len) }
            }
            Self::Heap(v) => v.as_mut_slice(),
        }
    }

    #[cold]
    #[inline(never)]
    fn spill_and_push(&mut self, item: T) {
        let mut v = Vec::with_capacity((N * 2).max(16));
        if let Self::Stack { buf, len } = self {
            let n = *len;
            *len = 0;
            // SAFETY: `0..n` are initialized; setting `len = 0` transfers ownership without double-drop.
            unsafe {
                ptr::copy_nonoverlapping(buf.as_ptr().cast::<T>(), v.as_mut_ptr(), n);
                v.set_len(n);
            }
        }
        v.push(item);
        *self = Self::Heap(v);
    }

    /// Append one element, spilling to the heap only once `len == N`.
    #[inline(always)]
    pub fn push(&mut self, item: T) {
        match self {
            Self::Stack { buf, len } if *len < N => {
                // SAFETY: `*len < N`.
                unsafe {
                    buf.get_unchecked_mut(*len).write(item);
                }
                *len += 1;
            }
            Self::Stack { .. } => self.spill_and_push(item),
            Self::Heap(v) => fast_push(v, item),
        }
    }

    /// Remove and return the last element, if any.
    #[inline(always)]
    pub fn pop(&mut self) -> Option<T> {
        match self {
            Self::Stack { buf, len } => {
                if *len == 0 {
                    return None;
                }
                *len -= 1;
                // SAFETY: element at new `*len` was initialized and is no longer tracked.
                Some(unsafe { buf.get_unchecked(*len).assume_init_read() })
            }
            Self::Heap(v) => v.pop(),
        }
    }

    /// Remove all elements, dropping them in place.
    #[inline]
    pub fn clear(&mut self) {
        match self {
            Self::Stack { buf, len } => {
                let n = *len;
                *len = 0;
                if core::mem::needs_drop::<T>() {
                    for slot in &mut buf[..n] {
                        // SAFETY: `0..n` are initialized and `*len` is now 0.
                        unsafe { slot.assume_init_drop() };
                    }
                }
            }
            Self::Heap(v) => v.clear(),
        }
    }

    /// Shorten the buffer to `new_len`, dropping excess elements.
    #[inline]
    pub fn truncate(&mut self, new_len: usize) {
        match self {
            Self::Stack { buf, len } => {
                if new_len < *len {
                    let old_len = *len;
                    *len = new_len;
                    if core::mem::needs_drop::<T>() {
                        for slot in &mut buf[new_len..old_len] {
                            // SAFETY: `new_len..old_len` were initialized and are now outside `0..*len`.
                            unsafe { slot.assume_init_drop() };
                        }
                    }
                }
            }
            Self::Heap(v) => v.truncate(new_len),
        }
    }

    /// Convert into an owned `Vec<T>`, reusing the heap allocation if already spilled.
    #[inline]
    #[must_use]
    pub fn into_vec(mut self) -> Vec<T> {
        match &mut self {
            Self::Stack { buf, len } => {
                let n = *len;
                *len = 0;
                let mut v = Vec::with_capacity(n);
                // SAFETY: moves `0..n` initialized items into `v`; `*len = 0` prevents double-drop.
                unsafe {
                    ptr::copy_nonoverlapping(buf.as_ptr().cast::<T>(), v.as_mut_ptr(), n);
                    v.set_len(n);
                }
                v
            }
            Self::Heap(v) => core::mem::take(v),
        }
    }
}

impl<T, const N: usize> Default for SmallBuf<T, N> {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Drop for SmallBuf<T, N> {
    #[inline]
    fn drop(&mut self) {
        if let Self::Stack { buf, len } = self {
            let n = *len;
            *len = 0;
            if core::mem::needs_drop::<T>() {
                for slot in &mut buf[..n] {
                    // SAFETY: `0..n` are initialized and owned by `self`.
                    unsafe { slot.assume_init_drop() };
                }
            }
        }
    }
}

impl<T: Clone, const N: usize> Clone for SmallBuf<T, N> {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Self::Stack { buf, len } => {
                let mut out = [const { MaybeUninit::uninit() }; N];
                // SAFETY: `0..*len` are initialized.
                let slice = unsafe { core::slice::from_raw_parts(buf.as_ptr().cast::<T>(), *len) };
                for (dst, src) in out.iter_mut().zip(slice.iter()) {
                    dst.write(src.clone());
                }
                Self::Stack {
                    buf: out,
                    len: *len,
                }
            }
            Self::Heap(v) => Self::Heap(v.clone()),
        }
    }
}

impl<T, const N: usize> Deref for SmallBuf<T, N> {
    type Target = [T];

    #[inline(always)]
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T, const N: usize> DerefMut for SmallBuf<T, N> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

/// Fast total-order key for non-negative finite IEEE-754 doubles (`>= 0.0`), canonicalizing `-0.0`.
#[inline(always)]
#[must_use]
pub fn pos_f64_to_ord64(x: f64) -> u64 {
    (x + 0.0).to_bits()
}

/// Branchless SWAR IEEE-754 total-order bijection (`f32 -> u32`) for finite signed floats.
#[inline(always)]
#[must_use]
pub fn f32_to_ord32(x: f32) -> u32 {
    let u = (x + 0.0).to_bits();
    u ^ (((u as i32) >> 31) as u32 | (1u32 << 31))
}

/// Inverse of [`f32_to_ord32`].
#[inline(always)]
#[must_use]
pub fn ord32_to_f32(o: u32) -> f32 {
    f32::from_bits(o ^ (((!(o as i32)) >> 31) as u32 | (1u32 << 31)))
}

/// Branchless SWAR IEEE-754 total-order bijection (`f64 -> u64`) for signed floats
/// (`Bms.ieeeOrd_strictMono`). Canonicalizes `-0.0` to `+0.0` and preserves strict `<`
/// across `[-inf, +inf]`.
#[inline(always)]
#[must_use]
pub fn f64_to_ord64(x: f64) -> u64 {
    let u = if x == 0.0 {
        0.0f64.to_bits()
    } else {
        x.to_bits()
    };
    u ^ (((u as i64) >> 63) as u64 | (1u64 << 63))
}

/// Inverse of [`f64_to_ord64`].
#[inline(always)]
#[must_use]
pub fn ord64_to_f64(o: u64) -> f64 {
    f64::from_bits(o ^ (((!(o as i64)) >> 63) as u64 | (1u64 << 63)))
}

/// Canonical `u64` key for signed `i64` preserving strict `<` as unsigned `u64`.
#[inline(always)]
#[must_use]
pub const fn i64_to_ord64(x: i64) -> u64 {
    (x as u64) ^ (1u64 << 63)
}

/// Inverse of [`i64_to_ord64`].
#[inline(always)]
#[must_use]
pub const fn ord64_to_i64(o: u64) -> i64 {
    (o ^ (1u64 << 63)) as i64
}

/// Load a `1..=8`-byte slice into the low bytes of a `u64` in little-endian order using
/// overlapping power-of-two unaligned loads (zero byte-by-byte loop).
#[inline(always)]
#[must_use]
pub fn swar_load_le_u64_prefix(window: &[u8]) -> u64 {
    let n = window.len();
    debug_assert!((1..=8).contains(&n));
    // SAFETY: `n` is checked in every branch before `ptr.add(...)` reads within `window`.
    unsafe {
        let p = window.as_ptr();
        match n {
            1 => u64::from(*p),
            2 => u64::from(p.cast::<u16>().read_unaligned().to_le()),
            3 => u64::from(p.cast::<u16>().read_unaligned().to_le()) | (u64::from(*p.add(2)) << 16),
            4 => u64::from(p.cast::<u32>().read_unaligned().to_le()),
            5..=7 => {
                let lo = u64::from(p.cast::<u32>().read_unaligned().to_le());
                let hi = u64::from(p.add(n - 4).cast::<u32>().read_unaligned().to_le());
                lo | (hi << ((n - 4) * 8))
            }
            8 => p.cast::<u64>().read_unaligned().to_le(),
            _ => 0,
        }
    }
}

/// Branchless, zero-carry 8-lane SWAR ASCII lowercase transform (`'A'..='Z'` -> `'a'..='z'`).
///
/// Leaves every non-uppercase byte (`0x00..=0x40`, `0x5B..=0xFF`, including `'@'`, `'['`, `'_'`,
/// and all UTF-8 bytes `>= 0x80`) bit-identical.
#[inline(always)]
#[must_use]
pub const fn swar_ascii_lowercase_u64(x: u64) -> u64 {
    let a = x & 0x7F7F_7F7F_7F7F_7F7F;
    let ge_a = a.wrapping_add(0x3F3F_3F3F_3F3F_3F3F);
    let gt_z = a.wrapping_add(0x2525_2525_2525_2525);
    let upper_bit = (ge_a & !gt_z & !x) & 0x8080_8080_8080_8080;
    x | (upper_bit >> 2)
}

/// Pack a `0..=16`-byte key into two little-endian `u64` registers (`(w0, w1)`) using
/// overlapping power-of-two unaligned loads (zero `memcmp`, zero stack scratch; distilled from
/// `tanukijson 0.5.2`'s Venturi Tier 1 `PredField` key matcher).
///
/// Callers must compare `kb.len()` alongside `(w0, w1)` so distinct lengths with trailing zero
/// bytes cannot collide.
#[inline(always)]
#[must_use]
pub fn pack_key16(kb: &[u8]) -> (u64, u64) {
    let n = kb.len();
    debug_assert!(n <= 16);
    if n == 0 {
        return (0, 0);
    }
    let p = kb.as_ptr();
    // SAFETY: `n` is checked in every branch before `ptr.add(...)` reads within `kb`.
    unsafe {
        if n <= 8 {
            let v = if n >= 4 {
                let lo = u64::from(p.cast::<u32>().read_unaligned().to_le());
                let hi = u64::from(p.add(n - 4).cast::<u32>().read_unaligned().to_le());
                lo | (hi << ((n - 4) * 8))
            } else {
                let b0 = u64::from(*p);
                let b1 = u64::from(*p.add(n >> 1));
                let b2 = u64::from(*p.add(n - 1));
                b0 | (b1 << ((n >> 1) * 8)) | (b2 << ((n - 1) * 8))
            };
            return (v, 0);
        }
        let w0 = p.cast::<u64>().read_unaligned().to_le();
        let hi = p.add(n - 8).cast::<u64>().read_unaligned().to_le();
        let w1 = hi >> ((16 - n) * 8);
        (w0, w1)
    }
}

/// Pure-register byte-slice equality using unaligned `u64` word loads and an overlapping tail
/// load (never calls libc `memcmp`, avoiding Win64 `VZEROUPPER` + `YMM`/`ZMM` register spills
/// when called beside SIMD prefilters; distilled from `tanukijson 0.5.2` `NibblePrefilter`).
#[inline(always)]
#[must_use]
pub fn swar_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    if n == 0 {
        return true;
    }
    if n <= 8 {
        return swar_load_le_u64_prefix(a) == swar_load_le_u64_prefix(b);
    }
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    // SAFETY: `n > 8` and `a.len() == b.len() == n`, so every `add(off)` with `off + 8 <= n`
    // and `add(n - 8)` reads 8 bytes strictly inside both slices.
    unsafe {
        let mut off = 0usize;
        while off + 8 <= n {
            if ap.add(off).cast::<u64>().read_unaligned()
                != bp.add(off).cast::<u64>().read_unaligned()
            {
                return false;
            }
            off += 8;
        }
        ap.add(n - 8).cast::<u64>().read_unaligned() == bp.add(n - 8).cast::<u64>().read_unaligned()
    }
}

/// Pure-register 8-byte SWAR ASCII case-insensitive equality (`'A'..='Z'` folded to `'a'..='z'`)
/// using [`swar_ascii_lowercase_u64`] without byte-by-byte scalar loops or `memcmp`.
#[inline(always)]
#[must_use]
pub fn swar_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    if n == 0 {
        return true;
    }
    if n <= 8 {
        return swar_ascii_lowercase_u64(swar_load_le_u64_prefix(a))
            == swar_ascii_lowercase_u64(swar_load_le_u64_prefix(b));
    }
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    // SAFETY: `n > 8` and `a.len() == b.len() == n`, so every 8-byte unaligned load is in bounds.
    unsafe {
        let mut off = 0usize;
        while off + 8 <= n {
            let wa = swar_ascii_lowercase_u64(ap.add(off).cast::<u64>().read_unaligned());
            let wb = swar_ascii_lowercase_u64(bp.add(off).cast::<u64>().read_unaligned());
            if wa != wb {
                return false;
            }
            off += 8;
        }
        let wa = swar_ascii_lowercase_u64(ap.add(n - 8).cast::<u64>().read_unaligned());
        let wb = swar_ascii_lowercase_u64(bp.add(n - 8).cast::<u64>().read_unaligned());
        wa == wb
    }
}

/// SoA 4-ary comparison min-heap (`bpath::queue::Heap4`) over `u64` ordered keys with
/// branchless 2-level SWAR 4-child minimum selection and exact tie-breaking Top-$K$ maintenance.
#[derive(Clone, Debug)]
pub struct Heap4<V: Copy> {
    keys: Vec<u64>,
    vals: Vec<V>,
}

impl<V: Copy> Default for Heap4<V> {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            vals: Vec::new(),
        }
    }
}

impl<V: Copy> Heap4<V> {
    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            keys: Vec::with_capacity(cap),
            vals: Vec::with_capacity(cap),
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.keys.clear();
        self.vals.clear();
    }

    #[inline(always)]
    pub fn peek(&self) -> Option<(u64, V)> {
        if self.keys.is_empty() {
            None
        } else {
            Some((self.keys[0], self.vals[0]))
        }
    }

    /// Push `(key, val)` using pure `u64` key ordering.
    #[inline(always)]
    pub fn push(&mut self, key: u64, val: V) {
        self.push_with_tie(key, val, |_, _| false);
    }

    /// Push `(key, val)` where `tie_less(a, b)` orders tied keys (`a` strictly smaller/worse than `b`).
    #[inline(always)]
    pub fn push_with_tie<F>(&mut self, key: u64, val: V, mut tie_less: F)
    where
        F: FnMut(V, V) -> bool,
    {
        let mut idx = self.keys.len();
        self.keys.push(key);
        self.vals.push(val);
        while idx > 0 {
            let p = (idx - 1) >> 2;
            let pk = self.keys[p];
            let pv = self.vals[p];
            let parent_le = if pk != key {
                pk < key
            } else {
                !tie_less(val, pv)
            };
            if parent_le {
                break;
            }
            self.keys[idx] = pk;
            self.vals[idx] = pv;
            idx = p;
        }
        self.keys[idx] = key;
        self.vals[idx] = val;
    }

    /// Replace the root (minimum) with `(key, val)` and sift down in a single pass.
    #[inline(always)]
    pub fn replace_root_with_tie<F>(&mut self, key: u64, val: V, tie_less: F)
    where
        F: FnMut(V, V) -> bool,
    {
        debug_assert!(!self.keys.is_empty());
        self.sift_down_with_tie(0, key, val, tie_less);
    }

    /// Pop the minimum `(key, val)` using pure `u64` key ordering.
    #[inline(always)]
    pub fn pop(&mut self) -> Option<(u64, V)> {
        self.pop_with_tie(|_, _| false)
    }

    /// Pop the minimum `(key, val)` with exact tie-breaking `tie_less`.
    #[inline(always)]
    pub fn pop_with_tie<F>(&mut self, tie_less: F) -> Option<(u64, V)>
    where
        F: FnMut(V, V) -> bool,
    {
        if self.keys.is_empty() {
            return None;
        }
        let min_k = self.keys[0];
        let min_v = self.vals[0];
        let last_k = self.keys.pop().unwrap();
        let last_v = self.vals.pop().unwrap();
        if !self.keys.is_empty() {
            self.sift_down_with_tie(0, last_k, last_v, tie_less);
        }
        Some((min_k, min_v))
    }

    /// Maintain the Top-$K$ largest elements: retains `(key, val)` iff `len < k` or `(key, val)`
    /// is strictly better than the current root (`key > root_key`, or `key == root_key` and
    /// `!tie_worse(val, root_val)`).
    #[inline(always)]
    pub fn push_top_k_with_tie<F>(&mut self, k: usize, key: u64, val: V, mut tie_worse: F)
    where
        F: FnMut(V, V) -> bool,
    {
        if k == 0 {
            return;
        }
        if self.keys.len() < k {
            self.push_with_tie(key, val, tie_worse);
            return;
        }
        let rk = self.keys[0];
        let better = if key != rk {
            key > rk
        } else {
            tie_worse(self.vals[0], val)
        };
        if better {
            self.replace_root_with_tie(key, val, tie_worse);
        }
    }

    #[inline(always)]
    fn sift_down_with_tie<F>(&mut self, mut idx: usize, key: u64, val: V, mut tie_less: F)
    where
        F: FnMut(V, V) -> bool,
    {
        let nlen = self.keys.len();
        while (idx << 2) + 1 < nlen {
            let c1 = (idx << 2) + 1;
            let (best, best_k) = if c1 + 3 < nlen {
                let (d0, d1, d2, d3) = (
                    self.keys[c1],
                    self.keys[c1 + 1],
                    self.keys[c1 + 2],
                    self.keys[c1 + 3],
                );
                // Fast branchless 2-level SWAR tournament when all 4 child keys are distinct
                // or minimum is unique; falls back to tie_less only when child keys tie at min.
                let (b01, m01) = if d1 < d0 { (c1 + 1, d1) } else { (c1, d0) };
                let (b23, m23) = if d3 < d2 { (c1 + 3, d3) } else { (c1 + 2, d2) };
                let (mut b, bk) = if m23 < m01 { (b23, m23) } else { (b01, m01) };
                let ties = u8::from(d0 == bk)
                    + u8::from(d1 == bk)
                    + u8::from(d2 == bk)
                    + u8::from(d3 == bk);
                if ties > 1 {
                    for off in 0..4 {
                        let ci = c1 + off;
                        if ci != b && self.keys[ci] == bk && tie_less(self.vals[ci], self.vals[b]) {
                            b = ci;
                        }
                    }
                }
                (b, bk)
            } else {
                let mut b = c1;
                let mut bk = self.keys[c1];
                let mut j = c1 + 1;
                while j < nlen {
                    let ck = self.keys[j];
                    let less = if ck != bk {
                        ck < bk
                    } else {
                        tie_less(self.vals[j], self.vals[b])
                    };
                    if less {
                        bk = ck;
                        b = j;
                    }
                    j += 1;
                }
                (b, bk)
            };
            let le_best = if key != best_k {
                key < best_k
            } else {
                !tie_less(self.vals[b_idx(best)], val)
            };
            if le_best {
                break;
            }
            self.keys[idx] = best_k;
            self.vals[idx] = self.vals[best];
            idx = best;
        }
        self.keys[idx] = key;
        self.vals[idx] = val;
    }
}

#[inline(always)]
const fn b_idx(i: usize) -> usize {
    i
}

/// `Dial2`-style flat 64-bit SWAR linked-list bucket arena `(next_u32 << 32) | payload_u32`
/// paired with a two-level `u64` occupancy bitmap (`occ0` + `occ1`) so empty buckets are
/// skipped in a single hardware `trailing_zeros` instruction.
#[derive(Clone, Debug, Default)]
pub struct SwarBucketArena {
    heads: Vec<u32>,
    tails: Vec<u32>,
    occ0: Vec<u64>,
    occ1: u64,
    /// Packed `(next_u32 << 32) | payload_u32`; slot `0` is the `NIL` sentinel.
    nodes: Vec<u64>,
}

impl SwarBucketArena {
    /// Create a flat bucket arena supporting up to `num_buckets` (`<= 4096` for 2-level `occ1`)
    /// with capacity for `expected_items` payloads.
    pub fn with_buckets(num_buckets: usize, expected_items: usize) -> Self {
        let mut nodes = Vec::with_capacity(expected_items.saturating_add(1));
        nodes.push(0); // slot 0 = NIL
        Self {
            heads: alloc::vec![0u32; num_buckets],
            tails: alloc::vec![0u32; num_buckets],
            occ0: alloc::vec![0u64; num_buckets.div_ceil(64)],
            occ1: 0,
            nodes,
        }
    }

    /// Append `payload` to bucket `b` in FIFO order ($O(1)$ amortized, zero inner `Vec` allocs).
    #[inline(always)]
    pub fn push_fifo(&mut self, b: usize, payload: u32) {
        if b >= self.heads.len() {
            let new_len = b + 1;
            self.heads.resize(new_len, 0);
            self.tails.resize(new_len, 0);
            let need_w0 = new_len.div_ceil(64);
            if self.occ0.len() < need_w0 {
                self.occ0.resize(need_w0, 0);
            }
        }
        let id = self.nodes.len() as u32;
        self.nodes.push(u64::from(payload));
        let tail = self.tails[b];
        if tail == 0 {
            self.heads[b] = id;
            self.tails[b] = id;
            let w0 = b >> 6;
            self.occ0[w0] |= 1u64 << (b & 63);
            if w0 < 64 {
                self.occ1 |= 1u64 << w0;
            }
        } else {
            let prev = &mut self.nodes[tail as usize];
            *prev = (*prev & 0xFFFF_FFFF) | (u64::from(id) << 32);
            self.tails[b] = id;
        }
    }

    /// Iterate payloads stored in bucket `b` in insertion order.
    #[inline(always)]
    pub fn iter_bucket(&self, b: usize) -> SwarBucketIter<'_> {
        SwarBucketIter {
            nodes: &self.nodes,
            cur: self.heads.get(b).copied().unwrap_or(0),
        }
    }

    /// Pop the head payload from the lowest-index non-empty bucket in $O(1)$ hardware
    /// `trailing_zeros` steps (Dial's radix priority-queue dequeue).
    #[inline]
    pub fn pop_min(&mut self) -> Option<(usize, u32)> {
        let (w0, bit) = if self.occ0.len() <= 64 {
            if self.occ1 == 0 {
                return None;
            }
            let w0 = self.occ1.trailing_zeros() as usize;
            let bit = self.occ0[w0].trailing_zeros() as usize;
            (w0, bit)
        } else {
            let (w0, &word) = self.occ0.iter().enumerate().find(|&(_, &w)| w != 0)?;
            (w0, word.trailing_zeros() as usize)
        };
        let b = (w0 << 6) | bit;
        let head = self.heads[b];
        debug_assert_ne!(head, 0);
        let packed = self.nodes[head as usize];
        let next = (packed >> 32) as u32;
        let payload = packed as u32;
        self.heads[b] = next;
        if next == 0 {
            self.tails[b] = 0;
            self.occ0[w0] &= !(1u64 << bit);
            if w0 < 64 && self.occ0[w0] == 0 {
                self.occ1 &= !(1u64 << w0);
            }
        }
        Some((b, payload))
    }

    /// Call `f(bucket_idx)` for every non-empty bucket in ascending index order,
    /// skipping empty 64-bucket blocks via `trailing_zeros`.
    pub fn for_each_occupied<F: FnMut(usize)>(&self, mut f: F) {
        if self.occ0.len() <= 64 {
            let mut m1 = self.occ1;
            while m1 != 0 {
                let w0 = m1.trailing_zeros() as usize;
                m1 &= m1 - 1;
                let mut m0 = self.occ0[w0];
                while m0 != 0 {
                    let bit = m0.trailing_zeros() as usize;
                    m0 &= m0 - 1;
                    f((w0 << 6) | bit);
                }
            }
        } else {
            for (w0, &word) in self.occ0.iter().enumerate() {
                let mut m0 = word;
                while m0 != 0 {
                    let bit = m0.trailing_zeros() as usize;
                    m0 &= m0 - 1;
                    f((w0 << 6) | bit);
                }
            }
        }
    }
}

pub struct SwarBucketIter<'a> {
    nodes: &'a [u64],
    cur: u32,
}

impl Iterator for SwarBucketIter<'_> {
    type Item = u32;

    #[inline(always)]
    fn next(&mut self) -> Option<u32> {
        if self.cur == 0 {
            return None;
        }
        let w = self.nodes[self.cur as usize];
        self.cur = (w >> 32) as u32;
        Some(w as u32)
    }
}

/// Exact $O(m)$ Monge shortest-path DAG coalescer for file extents `(start, end)`.
///
/// Splits runs at `gap >= max_gap` (or non-ascending offsets) and solves a monotonic-deque DP
/// within runs exceeding `max_unit` to place cuts across the widest interior holes.
#[must_use]
pub fn coalesce_extents_dag(
    extents: &[(u64, u64)],
    max_gap: u64,
    max_unit: u64,
) -> Vec<(usize, usize)> {
    let m = extents.len();
    if m == 0 {
        return Vec::new();
    }
    let mut groups = Vec::new();
    let mut run_start = 0usize;
    while run_start < m {
        let mut run_end = run_start + 1;
        let mut cur_max_end = extents[run_start].1;
        while run_end < m {
            let (s, e) = extents[run_end];
            // A hole at or past `max_gap` (or a non-monotonic offset) splits immediately.
            if s < extents[run_end - 1].0 || s.saturating_sub(cur_max_end) >= max_gap {
                break;
            }
            cur_max_end = cur_max_end.max(e);
            run_end += 1;
        }
        let len = run_end - run_start;
        if len == 1 || cur_max_end.saturating_sub(extents[run_start].0) <= max_unit {
            groups.push((run_start, run_end));
            run_start = run_end;
            continue;
        }

        // Exact O(len) monotonic-deque shortest-path DP inside the run:
        // dp[j] = min_{i < j, valid(i..j)} (dp[i] - a_i) + max_gap + pref_end[j].
        // When two valid predecessors tie on `dp[i] - a_i`, preferring the larger `i`
        // (more cuts at zero extra weighted cost) skips strictly more hole bytes.
        let mut dp = alloc::vec![0u128; len + 1];
        let mut prev = alloc::vec![0usize; len + 1];
        let mut pref_end = alloc::vec![0u64; len + 1];
        for t in 0..len {
            pref_end[t + 1] = pref_end[t].max(extents[run_start + t].1);
        }
        let mut dq: VecDeque<(usize, i128)> = VecDeque::with_capacity(len.min(64));
        dq.push_back((0, -(extents[run_start].0 as i128)));
        for j in 1..=len {
            let end_j = pref_end[j];
            while let Some(&(i, _)) = dq.front() {
                if i + 1 < j && end_j.saturating_sub(extents[run_start + i].0) > max_unit {
                    dq.pop_front();
                } else {
                    break;
                }
            }
            let (best_i, best_val) = dq.front().copied().unwrap_or((
                j - 1,
                dp[j - 1] as i128 - extents[run_start + j - 1].0 as i128,
            ));
            let cost = (best_val + (end_j as i128) + (max_gap as i128)).max(0) as u128;
            dp[j] = cost;
            prev[j] = best_i;
            if j < len {
                let key_j = dp[j] as i128 - extents[run_start + j].0 as i128;
                while let Some(&(_, back_val)) = dq.back() {
                    if back_val >= key_j {
                        dq.pop_back();
                    } else {
                        break;
                    }
                }
                dq.push_back((j, key_j));
            }
        }
        let base_len = groups.len();
        let mut cur = len;
        while cur > 0 {
            let p = prev[cur];
            groups.push((run_start + p, run_start + cur));
            cur = p;
        }
        groups[base_len..].reverse();
        run_start = run_end;
    }
    groups
}

/// 512-bit Hamming distance (`0..=512`) between two 8-word n-gram signatures.
#[inline]
#[must_use]
pub fn hamming_sig512(a: &[u64; 8], b: &[u64; 8]) -> u32 {
    (a[0] ^ b[0]).count_ones()
        + (a[1] ^ b[1]).count_ones()
        + (a[2] ^ b[2]).count_ones()
        + (a[3] ^ b[3]).count_ones()
        + (a[4] ^ b[4]).count_ones()
        + (a[5] ^ b[5]).count_ones()
        + (a[6] ^ b[6]).count_ones()
        + (a[7] ^ b[7]).count_ones()
}

/// Permute `0..sigs.len()` using `bpath` multi-seed Voronoi partitioning solved via Dial's
/// radix bucket queue ([`SwarBucketArena::pop_min`]) over a sparse symmetric Hamming graph.
///
/// Vocabulary-similar 512-bit n-gram signatures land consecutively inside each Voronoi cell
/// (ordered radially from their medoid seed), while zero/unsigned records (`[0; 8]`) preserve
/// their relative order at the tail.
#[must_use]
pub fn voronoi_order_sig512(sigs: &[[u64; 8]]) -> Vec<usize> {
    let n = sigs.len();
    if n <= 3 {
        return (0..n).collect();
    }
    let mut active = Vec::with_capacity(n);
    let mut zeros = Vec::new();
    for (idx, sig) in sigs.iter().enumerate() {
        if *sig == [0; 8] {
            zeros.push(idx);
        } else {
            active.push(idx);
        }
    }
    let m = active.len();
    if m <= 3 {
        active.extend(zeros);
        return active;
    }

    // Farthest-first seed selection in 512-bit Hamming space (`k = sqrt(m)` clamped to `2..=32`).
    let mut k = 2usize;
    while (k + 1) * (k + 1) <= m && k < 32 {
        k += 1;
    }
    let mut seeds = Vec::with_capacity(k);
    let mut is_seed = alloc::vec![false; m];
    seeds.push(0usize);
    is_seed[0] = true;
    let mut min_d: Vec<u32> = (0..m)
        .map(|i| hamming_sig512(&sigs[active[0]], &sigs[active[i]]))
        .collect();
    for _ in 1..k {
        let mut best = 0usize;
        let mut best_d = 0u32;
        for (i, &d) in min_d.iter().enumerate() {
            if !is_seed[i] && (d > best_d || (best_d == 0 && !is_seed[best])) {
                best = i;
                best_d = d;
            }
        }
        if is_seed[best] || best_d == 0 {
            break;
        }
        is_seed[best] = true;
        seeds.push(best);
        let sb = &sigs[active[best]];
        for (i, slot) in min_d.iter_mut().enumerate() {
            let d = hamming_sig512(sb, &sigs[active[i]]);
            if d < *slot {
                *slot = d;
            }
        }
    }

    // Sparse symmetric r-NN graph (`r <= 8`) over all seeds + a bounded 128-item local window
    // (exact all-pairs whenever `m <= 256`).
    const R_NN: usize = 8;
    let mut adj: Vec<Vec<(u32, u16)>> = alloc::vec![Vec::new(); m];
    let mut cand_seen = GenStamp::with_capacity(m);
    let mut best_nbrs = [(u32::MAX, u16::MAX); R_NN];
    for u in 0..m {
        cand_seen.clear();
        cand_seen.set(u);
        best_nbrs.fill((u32::MAX, u16::MAX));
        let su = &sigs[active[u]];

        let mut consider = |v: usize| {
            if cand_seen.mark_and_check(v) {
                return;
            }
            let w = (hamming_sig512(su, &sigs[active[v]]) as u16).max(1);
            if w < best_nbrs[R_NN - 1].1 {
                let mut pos = R_NN - 1;
                while pos > 0 && w < best_nbrs[pos - 1].1 {
                    best_nbrs[pos] = best_nbrs[pos - 1];
                    pos -= 1;
                }
                best_nbrs[pos] = (v as u32, w);
            }
        };

        if m <= 256 {
            for v in 0..m {
                consider(v);
            }
        } else {
            for &s in &seeds {
                consider(s);
            }
            let lo = u.saturating_sub(64);
            let hi = (u + 65).min(m);
            for v in lo..hi {
                consider(v);
            }
        }

        for &(v, w) in &best_nbrs {
            if v == u32::MAX {
                break;
            }
            let vi = v as usize;
            if !adj[u].iter().any(|&(n_id, _)| n_id == v) {
                adj[u].push((v, w));
            }
            let u32_id = u as u32;
            if !adj[vi].iter().any(|&(n_id, _)| n_id == u32_id) {
                adj[vi].push((u32_id, w));
            }
        }
    }

    // Multi-source Dial's algorithm via 2-level bitmap `SwarBucketArena` (buckets `0..4096`).
    const MAX_BUCKET: usize = 4095;
    let mut dial = SwarBucketArena::with_buckets(MAX_BUCKET + 1, m.saturating_mul(4));
    let mut dist = alloc::vec![u32::MAX; m];
    let mut owner = alloc::vec![u32::MAX; m];
    for (seed_id, &s) in seeds.iter().enumerate() {
        dist[s] = 0;
        owner[s] = seed_id as u32;
        dial.push_fifo(0, s as u32);
    }
    while let Some((b_dist, u_u32)) = dial.pop_min() {
        let u = u_u32 as usize;
        let du = dist[u];
        if b_dist > (du as usize).min(MAX_BUCKET) {
            continue;
        }
        let ou = owner[u];
        for &(v_u32, w) in &adj[u] {
            let v = v_u32 as usize;
            let nd = du.saturating_add(u32::from(w));
            if nd < dist[v] || (nd == dist[v] && ou < owner[v]) {
                dist[v] = nd;
                owner[v] = ou;
                dial.push_fifo((nd as usize).min(MAX_BUCKET), v_u32);
            }
        }
    }

    let mut order: Vec<usize> = (0..m).collect();
    order.sort_unstable_by_key(|&i| (owner[i], dist[i], active[i]));
    let mut out = Vec::with_capacity(n);
    for i in order {
        out.push(active[i]);
    }
    out.extend(zeros);
    out
}

/// Topological summary of a directed graph (`#![no_std]` + `alloc`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DagTopology {
    pub nodes: usize,
    pub edges: usize,
    pub components: usize,
    pub roots: usize,
    pub sinks: usize,
    pub max_fanout: usize,
    /// Longest directed path length (in edges) across acyclic topological layers.
    pub critical_depth: usize,
    pub has_cycle: bool,
    /// Up to `top_k` `(node_index, total_degree)` pairs sorted descending by degree.
    pub top_hubs: Vec<(usize, usize)>,
}

/// Compute connected components, roots/sinks, cycle presence, exact DAG critical-path depth
/// (Kahn topological DP), and [`Heap4`] Top-$K$ degree hubs in $O(V + E)$ time.
#[must_use]
pub fn analyze_directed_graph(num_nodes: usize, edges: &[(u32, u32)], top_k: usize) -> DagTopology {
    if num_nodes == 0 {
        return DagTopology::default();
    }
    let mut in_deg = alloc::vec![0u32; num_nodes];
    let mut out_deg = alloc::vec![0u32; num_nodes];
    let mut parent: Vec<u32> = (0..num_nodes as u32).collect();
    let mut comp_count = num_nodes;
    let mut valid_edges = 0usize;
    let mut self_loop = false;

    let find = |parent: &mut [u32], mut x: u32| -> u32 {
        while parent[x as usize] != x {
            let gp = parent[parent[x as usize] as usize];
            parent[x as usize] = gp;
            x = gp;
        }
        x
    };

    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui >= num_nodes || vi >= num_nodes {
            continue;
        }
        valid_edges += 1;
        out_deg[ui] = out_deg[ui].saturating_add(1);
        in_deg[vi] = in_deg[vi].saturating_add(1);
        if ui == vi {
            self_loop = true;
            continue;
        }
        let ru = find(&mut parent, u);
        let rv = find(&mut parent, v);
        if ru != rv {
            parent[rv as usize] = ru;
            comp_count -= 1;
        }
    }

    // Build CSR adjacency over non-self edges for Kahn topological DP.
    let mut head = alloc::vec![0usize; num_nodes + 1];
    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui < num_nodes && vi < num_nodes && ui != vi {
            head[ui + 1] += 1;
        }
    }
    for i in 0..num_nodes {
        head[i + 1] += head[i];
    }
    let mut csr = alloc::vec![0u32; head[num_nodes]];
    let mut write_pos = head[..num_nodes].to_vec();
    let mut kahn_in = alloc::vec![0u32; num_nodes];
    for &(u, v) in edges {
        let (ui, vi) = (u as usize, v as usize);
        if ui < num_nodes && vi < num_nodes && ui != vi {
            csr[write_pos[ui]] = v;
            write_pos[ui] += 1;
            kahn_in[vi] += 1;
        }
    }

    let mut roots = 0usize;
    let mut sinks = 0usize;
    let mut max_fanout = 0usize;
    let mut heap: Heap4<u32> = Heap4::with_capacity(top_k);
    let mut queue = Vec::with_capacity(num_nodes);

    for i in 0..num_nodes {
        if in_deg[i] == 0 {
            roots += 1;
        }
        if out_deg[i] == 0 {
            sinks += 1;
        }
        let fo = out_deg[i] as usize;
        if fo > max_fanout {
            max_fanout = fo;
        }
        let deg = (in_deg[i] as u64) + (out_deg[i] as u64);
        if deg > 0 && top_k > 0 {
            heap.push_top_k_with_tie(top_k, deg, i as u32, |a, b| a > b);
        }
        if kahn_in[i] == 0 {
            queue.push(i as u32);
        }
    }

    let mut depth = alloc::vec![0usize; num_nodes];
    let mut q_head = 0usize;
    let mut critical_depth = 0usize;
    while q_head < queue.len() {
        let u = queue[q_head] as usize;
        q_head += 1;
        let du = depth[u];
        if du > critical_depth {
            critical_depth = du;
        }
        for &v_u32 in &csr[head[u]..head[u + 1]] {
            let v = v_u32 as usize;
            if du + 1 > depth[v] {
                depth[v] = du + 1;
            }
            kahn_in[v] -= 1;
            if kahn_in[v] == 0 {
                queue.push(v_u32);
            }
        }
    }
    let has_cycle = self_loop || queue.len() < num_nodes;

    let mut top_hubs = Vec::with_capacity(heap.len());
    while let Some((deg, idx)) = heap.pop_with_tie(|a, b| a > b) {
        top_hubs.push((idx as usize, deg as usize));
    }
    top_hubs.reverse();

    DagTopology {
        nodes: num_nodes,
        edges: valid_edges,
        components: comp_count,
        roots,
        sinks,
        max_fanout,
        critical_depth,
        has_cycle,
        top_hubs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_stamp_resets_without_memset_and_handles_wrap() {
        let mut gs = GenStamp::with_capacity(8);
        assert!(!gs.get(3));
        gs.set(3);
        assert!(gs.get(3));
        assert!(gs.mark_and_check(3));
        gs.clear();
        assert!(!gs.get(3));
        assert!(!gs.mark_and_check(3));
        assert!(gs.get(3));

        // Force u32 epoch wrap-around to verify safe fallback reset.
        gs.cur = u32::MAX;
        gs.set(5);
        assert!(gs.get(5));
        gs.clear();
        assert_eq!(gs.cur, 1);
        assert!(!gs.get(5));

        // Growing via `reset` must never collide with existing stamps (`bpath` 0.2.1 `next_gen` invariant).
        gs.set(5);
        assert!(gs.get(5));
        gs.reset(64);
        assert!(!gs.get(5));
        assert!(!gs.mark_and_check(5));
        assert!(gs.mark_and_check(5));
        assert!(!gs.mark_and_check(63));
    }

    #[test]
    fn fast_push_extend_small_buf_and_f32_ord_roundtrip() {
        let mut v = Vec::new();
        for i in 0..128usize {
            fast_push(&mut v, i);
        }
        assert_eq!(v.len(), 128);
        assert_eq!(v[127], 127);

        let mut bytes = Vec::with_capacity(8);
        fast_extend_bytes(&mut bytes, b"abcd");
        fast_extend_bytes(&mut bytes, b"efghijkl");
        assert_eq!(bytes, b"abcdefghijkl");

        let mut sb: SmallBuf<u32, 4> = SmallBuf::new();
        for i in 0..4u32 {
            sb.push(i);
        }
        assert!(matches!(sb, SmallBuf::Stack { .. }));
        assert_eq!(sb.as_slice(), &[0, 1, 2, 3]);
        let cloned = sb.clone();
        assert_eq!(cloned.as_slice(), &[0, 1, 2, 3]);
        sb.push(4);
        assert!(matches!(sb, SmallBuf::Heap(_)));
        assert_eq!(sb.pop(), Some(4));
        sb.truncate(2);
        assert_eq!(sb.into_vec(), alloc::vec![0, 1]);

        let f32s = [
            f32::NEG_INFINITY,
            -1e20f32,
            -1.5,
            -0.0,
            0.0,
            1.5,
            1e20,
            f32::INFINITY,
        ];
        let keys: Vec<u32> = f32s.iter().copied().map(f32_to_ord32).collect();
        for w in keys.windows(2) {
            assert!(w[0] <= w[1]);
        }
        assert_eq!(f32_to_ord32(-0.0), f32_to_ord32(0.0));
        assert_eq!(pos_f64_to_ord64(-0.0), pos_f64_to_ord64(0.0));
        assert!(pos_f64_to_ord64(1.0) < pos_f64_to_ord64(2.5));
        for &x in &f32s {
            if x != 0.0 {
                assert_eq!(ord32_to_f32(f32_to_ord32(x)).to_bits(), x.to_bits());
            } else {
                assert_eq!(ord32_to_f32(f32_to_ord32(x)), 0.0);
            }
        }
    }

    #[test]
    fn ieee754_total_order_bijection_is_strictly_monotone() {
        let samples = [
            f64::NEG_INFINITY,
            -1e200,
            -42.5,
            -1e-300,
            -0.0,
            0.0,
            1e-300,
            1.0,
            42.5,
            1e200,
            f64::INFINITY,
        ];
        for w in samples.windows(2) {
            let a = f64_to_ord64(w[0]);
            let b = f64_to_ord64(w[1]);
            if w[0] == 0.0 && w[1] == 0.0 {
                assert_eq!(a, b);
            } else {
                assert!(a < b, "{} >= {} for {:?}", a, b, w);
            }
            let expected = if w[0] == 0.0 { 0.0 } else { w[0] };
            assert_eq!(ord64_to_f64(a).to_bits(), expected.to_bits());
        }
    }

    #[test]
    fn swar_load_and_ascii_lowercase_match_scalar_exhaustively() {
        // Test every single byte 0..=255 in every lane 0..8 and multi-byte combinations.
        for b in 0u8..=255u8 {
            let word = u64::from_le_bytes([
                b,
                b ^ 0x5A,
                255 - b,
                b.wrapping_mul(17),
                b'@',
                b'[',
                b'A',
                b'Z',
            ]);
            let swar = swar_ascii_lowercase_u64(word).to_le_bytes();
            let mut scalar = word.to_le_bytes();
            for s in &mut scalar {
                *s = s.to_ascii_lowercase();
            }
            assert_eq!(swar, scalar, "mismatch at byte {b:#04x}");
        }
        let sample = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        for n in 1..=8 {
            let mut expected = 0u64;
            for (i, &b) in sample[..n].iter().enumerate() {
                expected |= u64::from(b) << (8 * i);
            }
            assert_eq!(swar_load_le_u64_prefix(&sample[..n]), expected, "len={n}");
        }
    }

    #[test]
    fn heap4_top_k_with_ties_matches_full_sort_verbatim() {
        let items: &[(f64, &str, usize)] = &[
            (2.5, "b.rs", 10),
            (4.0, "c.rs", 5),
            (2.5, "a.rs", 20),
            (4.0, "a.rs", 9),
            (1.0, "z.rs", 1),
            (4.0, "a.rs", 3),
            (3.2, "d.rs", 2),
            (2.5, "a.rs", 4),
            (5.5, "m.rs", 1),
        ];
        for k in 1..=items.len() {
            let mut heap: Heap4<usize> = Heap4::with_capacity(k);
            let tie_worse = |ia: usize, ib: usize| {
                // `ia` is strictly worse than `ib` when `(path, line)` of `ia` > `(path, line)` of `ib`.
                (items[ia].1, items[ia].2) > (items[ib].1, items[ib].2)
            };
            for (idx, &(score, _, _)) in items.iter().enumerate() {
                heap.push_top_k_with_tie(k, f64_to_ord64(score), idx, tie_worse);
            }
            let mut got = Vec::with_capacity(heap.len());
            while let Some((_, idx)) = heap.pop_with_tie(tie_worse) {
                got.push(idx);
            }
            got.reverse();

            let mut expected: Vec<usize> = (0..items.len()).collect();
            expected.sort_by(|&a, &b| {
                items[b]
                    .0
                    .total_cmp(&items[a].0)
                    .then_with(|| items[a].1.cmp(items[b].1))
                    .then_with(|| items[a].2.cmp(&items[b].2))
            });
            expected.truncate(k);
            assert_eq!(got, expected, "Top-{k} mismatch");
        }
    }

    #[test]
    fn coalesce_extents_dag_beats_greedy_on_interior_holes() {
        // Cuts across the 50-byte hole ([0, 30) + [80, 160) = 110 B) rather than greedy [0, 100) + [100, 160).
        let extents = [(0, 30), (80, 100), (100, 160)];
        let groups = coalesce_extents_dag(&extents, 64, 100);
        assert_eq!(groups, alloc::vec![(0, 1), (1, 3)]);

        // Exact threshold parity: gap == max_gap splits, gap == max_gap - 1 merges.
        assert_eq!(
            coalesce_extents_dag(&[(0, 100), (164, 200)], 64, 1000),
            alloc::vec![(0, 1), (1, 2)]
        );
        assert_eq!(
            coalesce_extents_dag(&[(0, 100), (163, 200)], 64, 1000),
            alloc::vec![(0, 2)]
        );
    }

    #[test]
    fn swar_bucket_arena_skips_empty_buckets_via_bitmap() {
        let mut arena = SwarBucketArena::with_buckets(256, 8);
        arena.push_fifo(199, 1);
        arena.push_fifo(5, 10);
        arena.push_fifo(199, 2);
        let mut occupied = Vec::new();
        arena.for_each_occupied(|b| {
            occupied.push((b, arena.iter_bucket(b).collect::<Vec<_>>()));
        });
        assert_eq!(
            occupied,
            alloc::vec![(5, alloc::vec![10]), (199, alloc::vec![1, 2])]
        );
    }

    #[test]
    fn pack_key16_distinguishes_all_lengths_and_bytes() {
        assert_eq!(pack_key16(b""), (0, 0));
        for len in 1..=16 {
            let base: Vec<u8> = (0..len).map(|i| b'a' + (i as u8)).collect();
            let packed = pack_key16(&base);
            for pos in 0..len {
                let mut mutated = base.clone();
                mutated[pos] ^= 0x01;
                assert_ne!(
                    pack_key16(&mutated),
                    packed,
                    "bit flip at pos={pos} len={len} must change packed key"
                );
            }
        }
    }

    #[test]
    fn swar_eq_bytes_and_ci_match_scalar_across_all_lengths() {
        let alphabet = b"@AZ[`az{0123456789_-\x80\xC0\xFFhelloWORLD!?;:";
        for len in 0..=40 {
            let a: Vec<u8> = (0..len)
                .map(|i| alphabet[(i * 7 + len) % alphabet.len()])
                .collect();
            let b_upper: Vec<u8> = a.iter().map(u8::to_ascii_uppercase).collect();
            let b_lower: Vec<u8> = a.iter().map(u8::to_ascii_lowercase).collect();
            assert!(swar_eq_bytes(&a, &a));
            assert!(swar_eq_ignore_ascii_case(&a, &b_upper));
            assert!(swar_eq_ignore_ascii_case(&a, &b_lower));
            assert_eq!(swar_eq_bytes(&a, &b_upper), a == b_upper);
            for pos in 0..len {
                let mut diff = a.clone();
                diff[pos] = diff[pos].wrapping_add(1);
                assert_eq!(swar_eq_bytes(&a, &diff), a == diff);
                assert_eq!(
                    swar_eq_ignore_ascii_case(&a, &diff),
                    a.eq_ignore_ascii_case(&diff)
                );
            }
        }
        assert!(!swar_eq_bytes(b"abc", b"abcd"));
        assert!(!swar_eq_ignore_ascii_case(b"abc", b"abcd"));
    }

    #[test]
    fn dial_pop_min_and_voronoi_sig512_cluster_vocabulary_families() {
        let mut q = SwarBucketArena::with_buckets(512, 8);
        q.push_fifo(300, 30);
        q.push_fifo(12, 1);
        q.push_fifo(12, 2);
        q.push_fifo(77, 7);
        assert_eq!(q.pop_min(), Some((12, 1)));
        assert_eq!(q.pop_min(), Some((12, 2)));
        assert_eq!(q.pop_min(), Some((77, 7)));
        assert_eq!(q.pop_min(), Some((300, 30)));
        assert_eq!(q.pop_min(), None);

        // Interleaved signatures from two distinct bit families + an unsigned zero record.
        let fam_a = [0x000F_000F_000F_000Fu64; 8];
        let fam_a2 = [0x000F_000F_000F_001Fu64; 8];
        let fam_b = [0xF000_F000_F000_F000u64; 8];
        let fam_b2 = [0xF000_F000_F000_F800u64; 8];
        let sigs = [fam_a, fam_b, [0u64; 8], fam_a2, fam_b2];
        let order = voronoi_order_sig512(&sigs);
        assert_eq!(order.len(), 5);
        // Zero signature is placed last; the two A items sit adjacent and the two B items sit adjacent.
        assert_eq!(order[4], 2);
        let pos_a0 = order.iter().position(|&x| x == 0).unwrap();
        let pos_a1 = order.iter().position(|&x| x == 3).unwrap();
        let pos_b0 = order.iter().position(|&x| x == 1).unwrap();
        let pos_b1 = order.iter().position(|&x| x == 4).unwrap();
        assert_eq!(
            pos_a0.abs_diff(pos_a1),
            1,
            "family A must cluster: {order:?}"
        );
        assert_eq!(
            pos_b0.abs_diff(pos_b1),
            1,
            "family B must cluster: {order:?}"
        );
    }

    #[test]
    fn analyze_directed_graph_computes_dag_depth_components_cycles_and_hubs() {
        // Component 1: 0 -> 1 -> 2 -> 3, plus 0 -> 2 (hub 0 has out=2, hub 2 has in=2,out=1 -> deg 3)
        // Component 2: isolated node 4
        let topo = analyze_directed_graph(5, &[(0, 1), (1, 2), (2, 3), (0, 2)], 2);
        assert_eq!(topo.nodes, 5);
        assert_eq!(topo.edges, 4);
        assert_eq!(topo.components, 2);
        assert_eq!(topo.roots, 2); // nodes 0 and 4
        assert_eq!(topo.sinks, 2); // nodes 3 and 4
        assert_eq!(topo.max_fanout, 2); // node 0
        assert_eq!(topo.critical_depth, 3); // 0 -> 1 -> 2 -> 3 (3 edges)
        assert!(!topo.has_cycle);
        assert_eq!(topo.top_hubs[0], (2, 3));

        // Cyclic graph: 0 -> 1 -> 0
        let cyc = analyze_directed_graph(2, &[(0, 1), (1, 0)], 2);
        assert!(cyc.has_cycle);
        assert_eq!(cyc.components, 1);

        // Verify `#![no_std]` re-exported `bpath-simd` 0.3.0 crate works directly.
        assert!(crate::bpath_simd::detected_kernel().is_supported());
        let g = crate::bpath_simd::CsrGraph::from_directed(
            4,
            [(0, 1, 2.0), (1, 2, 3.0), (2, 3, 4.0), (0, 3, 20.0)],
        )
        .unwrap();
        let mut ws = crate::bpath_simd::Workspace::new();
        let (cost, path) = crate::bpath_simd::shortest_path(&mut ws, &g, 0, 3)
            .unwrap()
            .unwrap();
        assert_eq!(cost, 9.0);
        assert_eq!(path.as_slice(), &[0, 1, 2, 3]);
    }
}
