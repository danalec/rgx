// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` + `alloc` algorithmic and SWAR primitives distilled from
//! [`bpath`](https://github.com/danalec/bpath) and `bpath-rs`:
//!
//! - [`GenStamp`] & [`GenPosTable`]: $O(1)$-reset generation-stamped sparse visited sets and
//!   64-bit `(epoch_u32 << 32) | pos_u32` deduplication tables (`Bms.sparse_gen_equiv`, zero
//!   per-step `O(n)` `memset`).
//! - [`f64_to_ord64`] / [`ord64_to_f64`] & [`i64_to_ord64`] / [`ord64_to_i64`]: branchless SWAR
//!   IEEE-754 signed total-order bijections (`Bms.ieeeOrd_strictMono`).
//! - [`Heap4`]: SoA 4-ary min-heap with branchless 2-level SWAR 4-child minimum tournament,
//!   single-pass `replace_root`, and cardinality-stopped Top-$K$ selection (`Bms.k_stop_exact`).
//! - [`SwarBucketArena`]: `Dial2`-style flat 64-bit SWAR `(next_u32 << 32) | payload_u32` bucket
//!   chains with two-level `u64` occupancy bitmaps skipped in a single `trailing_zeros`.
//! - [`swar_load_le_u64_prefix`] & [`swar_ascii_lowercase_u64`]: zero-carry, branchless 64-bit
//!   SWAR `1..=8`-byte register loader and 8-lane ASCII `'A'..='Z'` case-folder.
//! - [`coalesce_extents_dag`]: exact $O(m)$ Monge shortest-path DAG extent coalescer using a
//!   monotonic deque to place mandatory unit-ceiling cuts on the widest interior holes.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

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
/// Minimizes total syscall-weighted byte cost $\sum_u (\text{max\_gap} + (\text{end}_u - \text{start}_u))$
/// subject to $\text{end}_u - \text{start}_u \le \text{max\_unit}$ (with single extents larger than
/// `max_unit` kept whole as solo units), breaking cost ties in favor of fewer read hole bytes.
///
/// Properties:
/// 1. Any hole $\text{gap}_k \ge \text{max\_gap}$ (or non-ascending offset) strictly ends the run,
///    preserving the exact `MAX_EXTENT_GAP` threshold rule.
/// 2. Any run whose total span fits within `max_unit` collapses into a single extent in $O(1)$
///    with zero auxiliary allocations.
/// 3. Any run whose total span exceeds `max_unit` solves the exact $O(\text{len})$ shortest-path
///    DP via a monotonic deque, placing the mandatory cuts across the widest interior holes
///    instead of blindly cutting at the first file that crosses `max_unit`.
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
        // File 0 [0, 30), 50-byte hole [30, 80), File 1 [80, 100), 0-byte gap, File 2 [100, 160).
        // Under max_gap = 64, max_unit = 100:
        // Greedy merges [0, 100) + [100, 160) = 160 B read across 2 units (wasting 50 B hole).
        // Exact DAG cuts across the 50 B hole: [0, 30) + [80, 160) = 110 B read across 2 units!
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
}
