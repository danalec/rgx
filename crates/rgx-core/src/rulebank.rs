// SPDX-License-Identifier: AGPL-3.0-only

//! Multi-rule SIMD prefilter bank sharing deduplicated `(lo_lut, hi_lut)` nibble planes.
//!
//! [`RuleBank`] interns required byte classes ([`required::match_mask`]) across rules so each
//! unique byte class is evaluated once per 64-byte candidate block and combined via shifted
//! `u64` AND-accumulators before confirming surviving starts with each rule's [`ByteRegex`].
//! [`RuleBank::screen`] optionally prunes rules upstream against a file's [`NgramSig512`].

use alloc::vec;
use alloc::vec::Vec;

use super::matcher::Matcher;
use super::ngram::{self, NgramSig512};
use super::regex::ByteRegex;
use super::required;
use super::scan::ByteClass;
use super::syntax;
use crate::Result;

const BLOCK: usize = 64;

/// Exact 16-bit nibble-grid lookup tables (`(lo_lut, hi_lut)`) for one [`ByteClass`].
///
/// Assigns one bit per distinct non-empty 16-bit low-nibble row across the 16 high nibbles
/// (up to 16 bits total, split into 8-bit `lo_l`/`hi_l` and `lo_h`/`hi_h` SIMD `pshufb` tables).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plane {
    lo_lut: [u16; 16],
    hi_lut: [u16; 16],
    lo_l: [u8; 16],
    hi_l: [u8; 16],
    lo_h: [u8; 16],
    hi_h: [u8; 16],
    two_bytes: bool,
}

impl Plane {
    /// Build an exact nibble plane for `class`.
    #[must_use]
    pub fn from_class(class: &ByteClass) -> Self {
        let mut rows = [0u16; 16];
        for b in 0..=u8::MAX {
            if class.contains(b) {
                rows[usize::from(b >> 4)] |= 1u16 << (b & 0x0F);
            }
        }
        let mut lo_lut = [0u16; 16];
        let mut hi_lut = [0u16; 16];
        let mut distinct = [0u16; 16];
        let mut num = 0usize;
        for (h, &row) in rows.iter().enumerate() {
            if row == 0 {
                continue;
            }
            let bit = match distinct[..num].iter().position(|&d| d == row) {
                Some(i) => 1u16 << i,
                None => {
                    distinct[num] = row;
                    num += 1;
                    1u16 << (num - 1)
                }
            };
            hi_lut[h] = bit;
            for (l, slot) in lo_lut.iter_mut().enumerate() {
                if row & (1u16 << l) != 0 {
                    *slot |= bit;
                }
            }
        }
        let mut lo_l = [0u8; 16];
        let mut hi_l = [0u8; 16];
        let mut lo_h = [0u8; 16];
        let mut hi_h = [0u8; 16];
        for i in 0..16 {
            lo_l[i] = (lo_lut[i] & 0xFF) as u8;
            hi_l[i] = (hi_lut[i] & 0xFF) as u8;
            lo_h[i] = (lo_lut[i] >> 8) as u8;
            hi_h[i] = (hi_lut[i] >> 8) as u8;
        }
        Self {
            lo_lut,
            hi_lut,
            lo_l,
            hi_l,
            lo_h,
            hi_h,
            two_bytes: num > 8,
        }
    }

    /// Whether `b` is a member of the class this plane was built from.
    #[inline]
    #[must_use]
    pub fn passes(&self, b: u8) -> bool {
        (self.hi_lut[usize::from(b >> 4)] & self.lo_lut[usize::from(b & 0x0F)]) != 0
    }

    /// Evaluate `plane` across `slice`, ORing bits starting at bit offset `start_bit` into `bits`.
    #[inline]
    fn fill_bits(&self, slice: &[u8], start_bit: usize, bits: &mut [u64]) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if crate::detect::avx512bw() && slice.len() >= 64 {
                // SAFETY: guarded by `crate::detect::avx512bw()`.
                unsafe { self.fill_bits_avx512(slice, start_bit, bits) };
                return;
            }
            if crate::detect::avx2() && slice.len() >= 32 {
                // SAFETY: guarded by `crate::detect::avx2()`.
                unsafe { self.fill_bits_avx2(slice, start_bit, bits) };
                return;
            }
        }
        #[cfg(target_arch = "aarch64")]
        if slice.len() >= 16 {
            // SAFETY: NEON is mandatory on AArch64.
            unsafe { self.fill_bits_neon(slice, start_bit, bits) };
            return;
        }
        for (idx, &b) in slice.iter().enumerate() {
            if self.passes(b) {
                let bit = start_bit + idx;
                bits[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[inline(never)]
    #[target_feature(enable = "avx512f,avx512bw")]
    unsafe fn fill_bits_avx512(&self, slice: &[u8], start_bit: usize, bits: &mut [u64]) {
        use core::arch::x86_64::*;
        unsafe {
            let k0f = _mm512_set1_epi8(0x0F);
            let tll = _mm512_broadcast_i32x4(_mm_loadu_si128(self.lo_l.as_ptr() as *const __m128i));
            let thl = _mm512_broadcast_i32x4(_mm_loadu_si128(self.hi_l.as_ptr() as *const __m128i));
            let mut i = 0usize;
            if self.two_bytes {
                let tlh =
                    _mm512_broadcast_i32x4(_mm_loadu_si128(self.lo_h.as_ptr() as *const __m128i));
                let thh =
                    _mm512_broadcast_i32x4(_mm_loadu_si128(self.hi_h.as_ptr() as *const __m128i));
                while i + 64 <= slice.len() {
                    let v = _mm512_loadu_si512(slice.as_ptr().add(i) as *const _);
                    let lo = _mm512_and_si512(v, k0f);
                    let hi = _mm512_and_si512(_mm512_srli_epi16(v, 4), k0f);
                    let ml = _mm512_and_si512(
                        _mm512_shuffle_epi8(tll, lo),
                        _mm512_shuffle_epi8(thl, hi),
                    );
                    let mh = _mm512_and_si512(
                        _mm512_shuffle_epi8(tlh, lo),
                        _mm512_shuffle_epi8(thh, hi),
                    );
                    let m = _mm512_or_si512(ml, mh);
                    let mask = _mm512_test_epi8_mask(m, m);
                    if mask != 0 {
                        let bit = start_bit + i;
                        let word = bit >> 6;
                        let shift = bit & 63;
                        bits[word] |= mask << shift;
                        if shift != 0 {
                            bits[word + 1] |= mask >> (64 - shift);
                        }
                    }
                    i += 64;
                }
            } else {
                while i + 64 <= slice.len() {
                    let v = _mm512_loadu_si512(slice.as_ptr().add(i) as *const _);
                    let lo = _mm512_and_si512(v, k0f);
                    let hi = _mm512_and_si512(_mm512_srli_epi16(v, 4), k0f);
                    let m = _mm512_and_si512(
                        _mm512_shuffle_epi8(tll, lo),
                        _mm512_shuffle_epi8(thl, hi),
                    );
                    let mask = _mm512_test_epi8_mask(m, m);
                    if mask != 0 {
                        let bit = start_bit + i;
                        let word = bit >> 6;
                        let shift = bit & 63;
                        bits[word] |= mask << shift;
                        if shift != 0 {
                            bits[word + 1] |= mask >> (64 - shift);
                        }
                    }
                    i += 64;
                }
            }
            while i < slice.len() {
                if self.passes(*slice.get_unchecked(i)) {
                    let bit = start_bit + i;
                    bits[bit >> 6] |= 1u64 << (bit & 63);
                }
                i += 1;
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[inline(never)]
    #[target_feature(enable = "avx2")]
    unsafe fn fill_bits_avx2(&self, slice: &[u8], start_bit: usize, bits: &mut [u64]) {
        use core::arch::x86_64::*;
        unsafe {
            let k0f = _mm256_set1_epi8(0x0F);
            let zero = _mm256_setzero_si256();
            let tll =
                _mm256_broadcastsi128_si256(_mm_loadu_si128(self.lo_l.as_ptr() as *const __m128i));
            let thl =
                _mm256_broadcastsi128_si256(_mm_loadu_si128(self.hi_l.as_ptr() as *const __m128i));
            let mut i = 0usize;
            if self.two_bytes {
                let tlh = _mm256_broadcastsi128_si256(_mm_loadu_si128(
                    self.lo_h.as_ptr() as *const __m128i
                ));
                let thh = _mm256_broadcastsi128_si256(_mm_loadu_si128(
                    self.hi_h.as_ptr() as *const __m128i
                ));
                while i + 32 <= slice.len() {
                    let v = _mm256_loadu_si256(slice.as_ptr().add(i) as *const __m256i);
                    let lo = _mm256_and_si256(v, k0f);
                    let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), k0f);
                    let ml = _mm256_and_si256(
                        _mm256_shuffle_epi8(tll, lo),
                        _mm256_shuffle_epi8(thl, hi),
                    );
                    let mh = _mm256_and_si256(
                        _mm256_shuffle_epi8(tlh, lo),
                        _mm256_shuffle_epi8(thh, hi),
                    );
                    let m = _mm256_or_si256(ml, mh);
                    let mask = (!_mm256_movemask_epi8(_mm256_cmpeq_epi8(m, zero))) as u32;
                    if mask != 0 {
                        let bit = start_bit + i;
                        let word = bit >> 6;
                        let shift = bit & 63;
                        bits[word] |= u64::from(mask) << shift;
                        if shift > 32 {
                            bits[word + 1] |= u64::from(mask) >> (64 - shift);
                        }
                    }
                    i += 32;
                }
            } else {
                while i + 32 <= slice.len() {
                    let v = _mm256_loadu_si256(slice.as_ptr().add(i) as *const __m256i);
                    let lo = _mm256_and_si256(v, k0f);
                    let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), k0f);
                    let m = _mm256_and_si256(
                        _mm256_shuffle_epi8(tll, lo),
                        _mm256_shuffle_epi8(thl, hi),
                    );
                    let mask = (!_mm256_movemask_epi8(_mm256_cmpeq_epi8(m, zero))) as u32;
                    if mask != 0 {
                        let bit = start_bit + i;
                        let word = bit >> 6;
                        let shift = bit & 63;
                        bits[word] |= u64::from(mask) << shift;
                        if shift > 32 {
                            bits[word + 1] |= u64::from(mask) >> (64 - shift);
                        }
                    }
                    i += 32;
                }
            }
            while i < slice.len() {
                if self.passes(*slice.get_unchecked(i)) {
                    let bit = start_bit + i;
                    bits[bit >> 6] |= 1u64 << (bit & 63);
                }
                i += 1;
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    unsafe fn fill_bits_neon(&self, slice: &[u8], start_bit: usize, bits: &mut [u64]) {
        use core::arch::aarch64::*;
        const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
        unsafe {
            let k0f = vdupq_n_u8(0x0F);
            let zero = vdupq_n_u8(0);
            let weights = vld1q_u8(WEIGHTS.as_ptr());
            let tll = vld1q_u8(self.lo_l.as_ptr());
            let thl = vld1q_u8(self.hi_l.as_ptr());
            let mut i = 0usize;
            if self.two_bytes {
                let tlh = vld1q_u8(self.lo_h.as_ptr());
                let thh = vld1q_u8(self.hi_h.as_ptr());
                while i + 16 <= slice.len() {
                    let v = vld1q_u8(slice.as_ptr().add(i));
                    let lo = vandq_u8(v, k0f);
                    let hi = vshrq_n_u8(v, 4);
                    let ml = vandq_u8(vqtbl1q_u8(tll, lo), vqtbl1q_u8(thl, hi));
                    let mh = vandq_u8(vqtbl1q_u8(tlh, lo), vqtbl1q_u8(thh, hi));
                    let m = vorrq_u8(ml, mh);
                    let nz = vmvnq_u8(vceqq_u8(m, zero));
                    let weighted = vandq_u8(nz, weights);
                    let p0 = vpaddq_u8(weighted, weighted);
                    let p1 = vpaddq_u8(p0, p0);
                    let p2 = vpaddq_u8(p1, p1);
                    let mask = vgetq_lane_u16(vreinterpretq_u16_u8(p2), 0);
                    if mask != 0 {
                        let bit = start_bit + i;
                        let word = bit >> 6;
                        let shift = bit & 63;
                        bits[word] |= u64::from(mask) << shift;
                        if shift > 48 {
                            bits[word + 1] |= u64::from(mask) >> (64 - shift);
                        }
                    }
                    i += 16;
                }
            } else {
                while i + 16 <= slice.len() {
                    let v = vld1q_u8(slice.as_ptr().add(i));
                    let lo = vandq_u8(v, k0f);
                    let hi = vshrq_n_u8(v, 4);
                    let m = vandq_u8(vqtbl1q_u8(tll, lo), vqtbl1q_u8(thl, hi));
                    let nz = vmvnq_u8(vceqq_u8(m, zero));
                    let weighted = vandq_u8(nz, weights);
                    let p0 = vpaddq_u8(weighted, weighted);
                    let p1 = vpaddq_u8(p0, p0);
                    let p2 = vpaddq_u8(p1, p1);
                    let mask = vgetq_lane_u16(vreinterpretq_u16_u8(p2), 0);
                    if mask != 0 {
                        let bit = start_bit + i;
                        let word = bit >> 6;
                        let shift = bit & 63;
                        bits[word] |= u64::from(mask) << shift;
                        if shift > 48 {
                            bits[word + 1] |= u64::from(mask) >> (64 - shift);
                        }
                    }
                    i += 16;
                }
            }
            while i < slice.len() {
                if self.passes(*slice.get_unchecked(i)) {
                    let bit = start_bit + i;
                    bits[bit >> 6] |= 1u64 << (bit & 63);
                }
                i += 1;
            }
        }
    }

    /// Low-nibble row-mask LUT.
    #[must_use]
    pub fn lo_lut(&self) -> &[u16; 16] {
        &self.lo_lut
    }

    /// High-nibble row-bit LUT.
    #[must_use]
    pub fn hi_lut(&self) -> &[u16; 16] {
        &self.hi_lut
    }
}

/// Byte-mode regex pattern and case-insensitivity flag for [`RuleBank::build`].
#[derive(Clone, Copy, Debug)]
pub struct RuleSpec<'a> {
    pub pattern: &'a str,
    pub case_insensitive: bool,
}

/// Confirmed rule match span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: usize,
    pub start: usize,
    pub end: usize,
}

struct RulePlan {
    branches: Vec<Vec<(usize, usize)>>,
    unconditional: bool,
    matcher: ByteRegex,
}

/// Compiled rule set with shared nibble planes, per-rule accumulators, and `ngram` screen signatures.
pub struct RuleBank {
    planes: Vec<Plane>,
    rules: Vec<RulePlan>,
    queries: Vec<Option<NgramSig512>>,
    total_conditions: usize,
    max_shift: usize,
}

impl RuleBank {
    /// Compile `rules`, deduplicating identical byte-class planes across the bank.
    pub fn build(rules: &[RuleSpec<'_>]) -> Result<Self> {
        let mut planes: Vec<Plane> = Vec::new();
        let mut plans: Vec<RulePlan> = Vec::with_capacity(rules.len());
        let mut queries: Vec<Option<NgramSig512>> = Vec::with_capacity(rules.len());
        let mut total_conditions = 0usize;
        let mut max_shift = 0usize;
        for (idx, spec) in rules.iter().enumerate() {
            let matcher = ByteRegex::new_flags(spec.pattern.as_bytes(), spec.case_insensitive)
                .map_err(|e| crate::anyhow!("rule {idx} ({}): {e}", spec.pattern))?;
            let parsed = syntax::parse_with(
                spec.pattern.as_bytes(),
                syntax::Flags {
                    case_insensitive: spec.case_insensitive,
                    ..syntax::Flags::default()
                },
            )
            .map_err(|e| crate::anyhow!("rule {idx} ({}): {e}", spec.pattern))?;
            let mut branches: Vec<Vec<(usize, usize)>> = Vec::new();
            let mut unconditional = true;
            if let Some(plan) = required::match_mask(&parsed.ast) {
                unconditional = false;
                for branch in &plan.branches {
                    let mut conds = Vec::with_capacity(branch.len());
                    for step in branch {
                        if step.class.is_empty() {
                            continue;
                        }
                        let plane = Plane::from_class(&step.class);
                        let pi = match planes.iter().position(|&p| p == plane) {
                            Some(i) => i,
                            None => {
                                planes.push(plane);
                                planes.len() - 1
                            }
                        };
                        conds.push((pi, step.at));
                        total_conditions += 1;
                        max_shift = if step.at > max_shift {
                            step.at
                        } else {
                            max_shift
                        };
                    }
                    branches.push(conds);
                }
            }
            plans.push(RulePlan {
                branches,
                unconditional,
                matcher,
            });
            queries.push(ngram::query_sig512(spec.pattern, spec.case_insensitive));
        }
        Ok(Self {
            planes,
            rules: plans,
            queries,
            total_conditions,
            max_shift,
        })
    }

    /// Number of rules in the bank.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Number of deduplicated nibble planes evaluated per block.
    #[must_use]
    pub fn unique_planes(&self) -> usize {
        self.planes.len()
    }

    /// Total `(plane, offset)` conditions across all rules and branches before deduplication.
    #[must_use]
    pub fn total_conditions(&self) -> usize {
        self.total_conditions
    }

    /// Ascending rule indices that cannot be ruled out by `file_sig` (zero false negatives).
    #[must_use]
    pub fn screen(&self, file_sig: &NgramSig512) -> Vec<usize> {
        (0..self.rules.len())
            .filter(|&i| match &self.queries[i] {
                Some(q) => file_sig.contains_query(q),
                None => true,
            })
            .collect()
    }

    /// Candidate `(rule, start_offset)` pairs across all rules, ordered by rule then offset.
    #[must_use]
    pub fn candidates(&self, hay: &[u8]) -> Vec<(usize, usize)> {
        let all: Vec<usize> = (0..self.rules.len()).collect();
        self.candidates_subset(hay, &all)
    }

    /// [`Self::candidates`] restricted to `rules` (ascending, unique rule indices).
    #[must_use]
    pub fn candidates_subset(&self, hay: &[u8], rules: &[usize]) -> Vec<(usize, usize)> {
        let groups = self.scan(hay, rules);
        let mut out = Vec::new();
        for (ri, &rule_idx) in rules.iter().enumerate() {
            if self.rules[rule_idx].unconditional {
                out.extend((0..=hay.len()).map(|off| (rule_idx, off)));
            } else {
                for &off in &groups[ri] {
                    out.push((rule_idx, off));
                }
            }
        }
        out
    }

    /// Confirmed non-overlapping leftmost-first [`RuleHit`]s across all rules in bank order.
    #[must_use]
    pub fn search(&self, hay: &[u8]) -> Vec<RuleHit> {
        let all: Vec<usize> = (0..self.rules.len()).collect();
        self.search_subset(hay, &all)
    }

    /// [`Self::search`] restricted to `rules` (ascending, unique rule indices).
    #[must_use]
    pub fn search_subset(&self, hay: &[u8], rules: &[usize]) -> Vec<RuleHit> {
        let groups = self.scan(hay, rules);
        let mut out = Vec::new();
        for (ri, &rule_idx) in rules.iter().enumerate() {
            confirm_rule(&self.rules[rule_idx], rule_idx, hay, &groups[ri], &mut out);
        }
        out
    }

    /// Compiled [`ByteRegex`] for `rule` (panics if `rule >= rule_count()`).
    #[must_use]
    pub fn matcher(&self, rule: usize) -> &ByteRegex {
        &self.rules[rule].matcher
    }

    fn scan(&self, hay: &[u8], rules: &[usize]) -> Vec<Vec<usize>> {
        let n = hay.len();
        let mut per_rule: Vec<Vec<usize>> = Vec::with_capacity(rules.len());
        let mut active_planes = vec![false; self.planes.len()];
        let mut any_active_plane = false;
        for &ri in rules {
            let offs = Vec::new();
            let plan = &self.rules[ri];
            if !plan.unconditional {
                for branch in &plan.branches {
                    for &(p, _) in branch {
                        active_planes[p] = true;
                        any_active_plane = true;
                    }
                }
            }
            per_rule.push(offs);
        }
        if !any_active_plane || n == 0 {
            return per_rule;
        }
        let wwords = (BLOCK + self.max_shift).div_ceil(64);
        let mut regs = vec![0u64; self.planes.len() * wwords];
        let mut masks = vec![0u64; rules.len()];
        let mut prev_win_end = 0usize;
        for base in (0..n).step_by(BLOCK) {
            let block_len = core::cmp::min(BLOCK, n - base);
            let win_end = core::cmp::min(n, base + BLOCK + self.max_shift);
            let eval_from = prev_win_end.max(base);
            let start_bit = eval_from - base;
            let shift_carry = base > 0 && wwords > 1;
            for (p, plane) in self.planes.iter().enumerate() {
                if !active_planes[p] {
                    continue;
                }
                let bits = &mut regs[p * wwords..(p + 1) * wwords];
                if shift_carry {
                    bits.copy_within(1..wwords, 0);
                    bits[wwords - 1] = 0;
                } else {
                    bits.fill(0);
                }
                if eval_from < win_end {
                    plane.fill_bits(&hay[eval_from..win_end], start_bit, bits);
                }
            }
            prev_win_end = win_end;
            // Only starts inside the haystack are candidates.
            let valid = if block_len == BLOCK {
                u64::MAX
            } else {
                (1u64 << block_len) - 1
            };
            let mut union = 0u64;
            for (ri, &rule_idx) in rules.iter().enumerate() {
                let plan = &self.rules[rule_idx];
                if plan.unconditional {
                    masks[ri] = 0;
                    continue;
                }
                let mut rm = 0u64;
                for branch in &plan.branches {
                    let mut bm = u64::MAX;
                    for &(p, shift) in branch {
                        bm &= shifted(&regs[p * wwords..(p + 1) * wwords], shift);
                        if bm == 0 {
                            break;
                        }
                    }
                    rm |= bm;
                }
                masks[ri] = rm & valid;
                union |= masks[ri];
            }
            if union == 0 {
                continue;
            }
            for (ri, _) in rules.iter().enumerate() {
                let mut m = masks[ri];
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    per_rule[ri].push(base + bit);
                    m &= m - 1;
                }
            }
        }
        per_rule
    }
}

/// Extracts bits `shift..shift + 64` from `words`, zero-filling past the end.
fn shifted(words: &[u64], shift: usize) -> u64 {
    let j = shift / 64;
    let r = shift % 64;
    let lo = words.get(j).copied().unwrap_or(0) >> r;
    if r == 0 {
        lo
    } else {
        lo | (words.get(j + 1).copied().unwrap_or(0) << (64 - r))
    }
}

fn confirm_rule(
    plan: &RulePlan,
    rule_idx: usize,
    hay: &[u8],
    cands: &[usize],
    out: &mut Vec<RuleHit>,
) {
    let n = hay.len();
    let m = &plan.matcher;
    let mut at = 0usize;
    if plan.unconditional {
        while at <= n {
            let Some(span) = m.find_span_at(hay, at) else {
                break;
            };
            let start = span.start;
            let end = span.end;
            out.push(RuleHit {
                rule: rule_idx,
                start,
                end,
            });
            at = if end > start { end } else { start + 1 };
        }
        return;
    }
    let mut i = 0usize;
    while at <= n {
        while i < cands.len() && cands[i] < at {
            i += 1;
        }
        let Some(&c) = cands.get(i) else {
            break;
        };
        i += 1;
        if let Some(span) = m.find_span_at(hay, c) {
            if span.start == c {
                out.push(RuleHit {
                    rule: rule_idx,
                    start: span.start,
                    end: span.end,
                });
                at = if span.end > span.start {
                    span.end
                } else {
                    c + 1
                };
            } else if span.start > c {
                at = span.start;
            }
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn independent(re: &ByteRegex, hay: &[u8]) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut at = 0usize;
        while at <= hay.len() {
            match re.find_span_at(hay, at) {
                Some(sp) => {
                    out.push((sp.start, sp.end));
                    at = if sp.end > sp.start {
                        sp.end
                    } else {
                        sp.start + 1
                    };
                }
                None => break,
            }
        }
        out
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (s >> 33) as u8
            })
            .collect()
    }

    fn haystacks() -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"no matches here at all, just prose about kittens.".to_vec(),
            b"AKIAABCDEFGHIJKLMNOP and AKIA0123456789ABCDEF tail".to_vec(),
            b"AKIAonlyseven01234".to_vec(),
            b"secret_id=abc secret_token=def secret_=nope".to_vec(),
            b"-----BEGIN RSA PRIVATE KEY-----\nbody\n-----END RSA PRIVATE KEY-----".to_vec(),
            b"deadbeefcafebabe0123456789abcdef then ZZZZZZZZZZZZZZZZZZZZ".to_vec(),
            b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U".to_vec(),
            b"mail foo.bar@example.com and x@y.zz plus a@b.co.uk".to_vec(),
            b"password=guess PASSWORD=UPPER Password=Mixed PwD=x".to_vec(),
            b"x*xxx x xxxx".to_vec(),
            b"abcd then b alone: abcd b".to_vec(),
            b"foobarbar and foobar and barbar".to_vec(),
        ];
        for pad in [0usize, 1, 2, 60, 61, 62, 63, 64, 65, 126, 127, 128, 129] {
            let mut h = vec![b'.'; pad];
            h.extend_from_slice(b"AKIAZZZZZZZZZZZZZZZZ");
            h.extend_from_slice(b"secret_id=tail");
            v.push(h);
        }
        v.push(b"AKIA".repeat(50));
        let mut hex = Vec::new();
        hex.extend_from_slice(b"0123456789abcdef".repeat(20).as_slice());
        v.push(hex);
        v.push(noise(257, 1));
        v.push(noise(64, 2));
        v.push(noise(65, 3));
        v
    }

    #[test]
    fn every_match_of_every_rule_survives_the_bank_as_a_hit_and_a_candidate() {
        let specs: &[RuleSpec<'_>] = &[
            RuleSpec {
                pattern: "AKIA[0-9A-Z]{16}",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "secret_(id|token)=",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "[0-9a-fA-F]{32,}",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "-----BEGIN [A-Z ]+-----",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "eyJ[A-Za-z0-9_-]+\\.",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "(?i)password=",
                case_insensitive: false,
            },
            // An assertion anywhere declines the mask analysis: this rule
            // is unconditional and must survive on its own merits.
            RuleSpec {
                pattern: "\\bAKIA[0-9A-Z]{16}",
                case_insensitive: false,
            },
            // Matches the empty string: every offset, end of haystack
            // included, is a candidate and the enumeration must agree.
            RuleSpec {
                pattern: "x*",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "[a-z.]+@[a-z.]+\\.[a-z]{2,}",
                case_insensitive: false,
            },
            // Branches of different widths and a match that overlaps a
            // later candidate: leftmost-first skipping is under test.
            RuleSpec {
                pattern: "abcd|b",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "(foo|foobar)bar",
                case_insensitive: false,
            },
        ];
        let bank = RuleBank::build(specs).expect("the test rules compile");
        assert_eq!(bank.rule_count(), specs.len());
        let mut checked = 0usize;
        for hay in haystacks() {
            let hits = bank.search(&hay);
            let cands = bank.candidates(&hay);
            for (ri, spec) in specs.iter().enumerate() {
                let re = ByteRegex::new_flags(spec.pattern.as_bytes(), spec.case_insensitive)
                    .expect("the test rules compile");
                let want = independent(&re, &hay);
                let got: Vec<(usize, usize)> = hits
                    .iter()
                    .filter(|h| h.rule == ri)
                    .map(|h| (h.start, h.end))
                    .collect();
                assert_eq!(
                    got, want,
                    "rule {ri} ({}) diverges from its own matcher on {hay:?}",
                    spec.pattern
                );
                for &(s, _) in &want {
                    checked += 1;
                    assert!(
                        cands.contains(&(ri, s)),
                        "rule {ri} ({}) lost match start {s} on {hay:?}",
                        spec.pattern
                    );
                }
            }
        }
        assert!(
            checked >= 50,
            "only {checked} true match starts checked; the grid has gone vacuous"
        );
    }

    #[test]
    fn a_hundred_realistic_rules_compile_with_far_fewer_unique_planes_than_conditions() {
        const SECRET_RULES: &[&str] = &[
            // AWS and GCP-shaped keys
            "AKIA[0-9A-Z]{16}",
            "ASIA[0-9A-Z]{16}",
            "AGPA[A-Z0-9]{16}",
            "AROA[A-Z0-9]{16}",
            "AIDA[A-Z0-9]{16}",
            "ANPA[A-Z0-9]{16}",
            "AIPA[A-Z0-9]{16}",
            "A3T[A-Z0-9]{17}",
            "aws_secret_access_key[ \t]*=[ \t]*[0-9a-zA-Z/+=]{40}",
            "aws_access_key_id[ \t]*=[ \t]*[0-9A-Z]{20}",
            // GitHub / GitLab / CI tokens
            "ghp_[A-Za-z0-9]{36}",
            "gho_[A-Za-z0-9]{36}",
            "ghu_[A-Za-z0-9]{36}",
            "ghs_[A-Za-z0-9]{36}",
            "ghr_[A-Za-z0-9]{36}",
            "github_pat_[A-Za-z0-9_]{82}",
            "glpat-[A-Za-z0-9_-]{20}",
            "gloas-[A-Za-z0-9_-]{20}",
            "GRD-[A-Za-z0-9_-]{20}",
            "CI_JOB_TOKEN[ \t]*=[ \t]*[0-9a-zA-Z_-]{20,}",
            // OpenAI / Anthropic / Google / Hugging Face
            "sk-[A-Za-z0-9]{20,}",
            "sk-ant-[A-Za-z0-9-]{40,}",
            "sk-proj-[A-Za-z0-9_-]{20,}",
            "sk-legacy-[A-Za-z0-9]{48}",
            "AIza[0-9A-Za-z_-]{35}",
            "ya29\\.[0-9A-Za-z_-]{40,}",
            "hf_[A-Za-z0-9]{30,}",
            "huggingface_[A-Za-z0-9]{30,}",
            // Slack / Stripe / Twilio / SendGrid / Mailgun
            "xox[baprs]-[A-Za-z0-9-]{10,}",
            "xoxe-[0-9A-Za-z-]{40,}",
            "sk_live_[0-9a-zA-Z]{24}",
            "sk_test_[0-9a-zA-Z]{24}",
            "rk_live_[0-9a-zA-Z]{24}",
            "pk_live_[0-9a-zA-Z]{24}",
            "SK[0-9a-fA-F]{32}",
            "SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}",
            "key-[0-9a-zA-Z]{32}",
            "AC[0-9a-fA-F]{32}",
            // npm / PyPI / package registries
            "npm_[A-Za-z0-9]{36}",
            "pypi-[A-Za-z0-9_-]{40}",
            "dop_v1_[0-9a-fA-F]{64}",
            "doo_v1_[0-9a-fA-F]{64}",
            "dapi_v1_[0-9a-fA-F]{64}",
            // JWTs
            "eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+",
            "eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]+",
            "eyJhbGciOi[A-Za-z0-9_-]+",
            "eyJ0eXAiOi[A-Za-z0-9_-]+",
            "Bearer [A-Za-z0-9._-]{20,}",
            "Basic [A-Za-z0-9+/=]{20,}",
            // PEM markers and key formats
            "-----BEGIN [A-Z ]+-----",
            "-----END [A-Z ]+-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN PUBLIC KEY-----",
            "PuTTY-User-Key-File-2",
            "ssh-rsa AAAA[0-9A-Za-z+/]{100,}",
            "ssh-ed25519 AAAA[0-9A-Za-z+/]{60,}",
            "OPENSSH PRIVATE KEY",
            "PRIVATE KEY-----",
            // Hex, UUIDs, hashes
            "[0-9a-fA-F]{32,}",
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "[0-9a-fA-F]{64}",
            "[0-9a-fA-F]{40}",
            "[0-9a-fA-F]{128}",
            // Secret assignments
            "secret_(id|token|key)=",
            "secret_(id|token|key)[ \t]*[:=]",
            "client_secret[ \t]*=[ \t]*['\"]?[0-9a-zA-Z+/=_-]{16,}",
            "api[_-]?key[ \t]*[:=]",
            "apikey[ \t]*[:=]",
            "private_key[ \t]*[:=]",
            "access_token[ \t]*[:=]",
            "auth_token[ \t]*[:=]",
            "refresh_token[ \t]*[:=]",
            "password[ \t]*[:=]",
            "passwd[ \t]*[:=]",
            "pwd[ \t]*[:=]",
            "credentials?[ \t]*[:=]",
            "authorization:[ \t]*Bearer ",
            "x-api-key:[ \t]*[0-9a-zA-Z-]{16,}",
            "db_password[ \t]*[:=]",
            "mysql_pwd[ \t]*[:=]",
            "postgres_password[ \t]*[:=]",
            // Connection strings
            "mongodb://[0-9a-zA-Z:.@/]+",
            "postgres://[0-9a-zA-Z:.@/]+",
            "amqp://[0-9a-zA-Z:.@/]+",
            "redis://[0-9a-zA-Z:.@/]+",
            "jdbc:[a-z]+://[0-9a-zA-Z:.@/]+",
            // Base64-ish blobs
            "[A-Za-z0-9+/]{40,}={0,2}",
            "[A-Za-z0-9+/]{60,}={0,2}",
            "[A-Za-z0-9_-]{32,}",
            "[A-Za-z0-9+/=]{20,}",
            // PII
            "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
            "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}",
            "[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}",
            "([0-9]{4}[- ]?){3}[0-9]{4}",
            "[0-9]{3}-[0-9]{2}-[0-9]{4}",
            "\\+[0-9]{10,15}",
            "[0-9]{12,19}",
            "[0-9]{15,16}",
            "[0-9]{3}-[0-9]{3,4}-[0-9]{4}",
            // Auth headers and bearer material
            "Authorization:[ \t]*[A-Za-z]+ [A-Za-z0-9._-]{20,}",
            "X-Auth-Token:[ \t]*[0-9a-zA-Z-]{16,}",
            "Set-Cookie:[ \t]*session=[A-Za-z0-9+/=_-]{16,}",
            "webhook_[A-Za-z0-9]{30,}",
            "token [A-Za-z0-9._-]{20,}",
        ];
        assert!(
            SECRET_RULES.len() >= 100,
            "the dedup claim is only measured on a real-sized bank"
        );
        let specs: Vec<RuleSpec<'_>> = SECRET_RULES
            .iter()
            .map(|&pattern| RuleSpec {
                pattern,
                case_insensitive: false,
            })
            .collect();
        let bank = RuleBank::build(&specs).expect("the rule bank compiles");
        let total = bank.total_conditions();
        let unique = bank.unique_planes();
        assert!(
            unique < total,
            "dedup did not dedup: {unique} unique planes over {total} conditions"
        );
        assert!(
            unique * 20 <= total,
            "expected unique planes <= 5% of conditions, got {unique}/{total}"
        );
    }

    #[test]
    fn the_union_screen_admits_every_rule_on_a_zero_signature_and_prunes_only_the_impossible() {
        let specs: &[RuleSpec<'_>] = &[
            RuleSpec {
                pattern: "needle",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "pub fn",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "(?i)needle",
                case_insensitive: false,
            },
        ];
        let bank = RuleBank::build(specs).expect("the test rules compile");
        assert_eq!(bank.screen(&NgramSig512::default()), vec![0, 1, 2]);
        let sig = ngram::build_stored_sig512(b"prefix needle suffix");
        let s = bank.screen(&sig);
        assert!(s.contains(&0), "the file holds rule 0's literal");
        assert!(!s.contains(&1), "the file holds no `pub fn` run");
        assert!(s.contains(&2), "a rule with no query always survives");
        let sig = ngram::build_stored_sig512(b"prefix pub fn suffix");
        let s = bank.screen(&sig);
        assert!(s.contains(&1));
        assert!(!s.contains(&0));
        let hay = b"prefix pub fn suffix".to_vec();
        let hits = bank.search_subset(&hay, &bank.screen(&ngram::build_stored_sig512(&hay)));
        assert!(hits.iter().any(|h| h.rule == 1));
    }

    #[test]
    fn a_haystack_with_no_candidates_reports_no_hits_and_never_panics() {
        let specs: &[RuleSpec<'_>] = &[
            RuleSpec {
                pattern: "AKIA[0-9A-Z]{16}",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "secret_(id|token)=",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "[0-9a-fA-F]{32,}",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "-----BEGIN [A-Z ]+-----",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "eyJ[A-Za-z0-9_-]+\\.",
                case_insensitive: false,
            },
        ];
        let bank = RuleBank::build(specs).expect("the test rules compile");
        let hay = vec![b'!'; 300];
        assert!(bank.candidates(&hay).is_empty());
        assert!(bank.search(&hay).is_empty());
        assert!(bank.candidates(b"").is_empty());
        assert!(bank.search(b"").is_empty());
    }

    #[test]
    fn a_plane_accepts_exactly_the_bytes_of_its_class() {
        let mut class = ByteClass::empty();
        for b in b"AKIA0123456789" {
            class.insert(*b);
        }
        let plane = Plane::from_class(&class);
        for b in 0..=u8::MAX {
            assert_eq!(
                plane.passes(b),
                class.contains(b),
                "plane and class disagree about {b:#04x}"
            );
        }
    }

    #[test]
    fn plane_fill_bits_simd_tiers_match_scalar() {
        // One-byte plane (two_bytes = false): <= 8 distinct low-nibble masks.
        let mut small_class = ByteClass::empty();
        for &b in b"AKIA0123456789" {
            small_class.insert(b);
        }
        let small_plane = Plane::from_class(&small_class);
        assert!(!small_plane.two_bytes);

        // Two-byte plane (two_bytes = true): > 8 distinct low-nibble classes across rows.
        let mut wide_class = ByteClass::empty();
        for row in 0..12u8 {
            // Distinct subset of low nibbles per high nibble row.
            wide_class.insert((row << 4) | (row & 0x0F));
            wide_class.insert((row << 4) | ((row + 1) & 0x0F));
        }
        let wide_plane = Plane::from_class(&wide_class);
        assert!(wide_plane.two_bytes);

        let data: Vec<u8> = (0..220u16).map(|i| ((i * 53 + 17) & 0xFF) as u8).collect();
        for (name, plane) in [("one_byte", &small_plane), ("two_bytes", &wide_plane)] {
            for start_bit in [0usize, 1, 7, 31, 32, 33, 63, 64, 65] {
                for len in [0usize, 1, 15, 16, 31, 32, 33, 63, 64, 65, 128, 195, 220] {
                    let slice = &data[..len];
                    let nwords = (start_bit + len).div_ceil(64).max(1);
                    let mut want = vec![0u64; nwords];
                    for (idx, &b) in slice.iter().enumerate() {
                        if plane.passes(b) {
                            let bit = start_bit + idx;
                            want[bit >> 6] |= 1u64 << (bit & 63);
                        }
                    }

                    let mut got = vec![0u64; nwords];
                    plane.fill_bits(slice, start_bit, &mut got);
                    assert_eq!(got, want, "{name} dispatch start={start_bit} len={len}");

                    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                    {
                        if crate::detect::avx512bw() {
                            let mut got512 = vec![0u64; nwords];
                            unsafe { plane.fill_bits_avx512(slice, start_bit, &mut got512) };
                            assert_eq!(got512, want, "{name} avx512 start={start_bit} len={len}");
                        }
                        if crate::detect::avx2() {
                            let mut got2 = vec![0u64; nwords];
                            unsafe { plane.fill_bits_avx2(slice, start_bit, &mut got2) };
                            assert_eq!(got2, want, "{name} avx2 start={start_bit} len={len}");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod fuzz {
    #[cfg(feature = "std")]
    use super::*;

    #[cfg(feature = "std")]
    fn fuzz_rules() -> Vec<RuleSpec<'static>> {
        vec![
            RuleSpec {
                pattern: "AKIA[0-9A-Z]{16}",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "\\bsecret_(id|token)=",
                case_insensitive: false,
            },
            RuleSpec {
                pattern: "x*",
                case_insensitive: false,
            },
        ]
    }

    #[cfg(feature = "std")]
    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: Vec<(&'static str, Vec<u8>)> = vec![
            ("akia", b"AKIAZZZZZZZZZZZZZZZZ tail".to_vec()),
            ("pem", b"-----BEGIN RSA PRIVATE KEY-----\nbody\n".to_vec()),
            ("hex", b"deadbeefcafebabe0123456789abcdef".to_vec()),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "rulebank", |data| {
            let bank = RuleBank::build(&fuzz_rules()).expect("fuzz rules compile");
            let _ = bank.candidates(data);
            let _ = bank.search(data);
            let _ = bank.screen(&ngram::build_stored_sig512(data));
        });
    }
}
