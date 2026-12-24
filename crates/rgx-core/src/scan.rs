// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime-dispatched SIMD and scalar byte, pair, bitmap, and class-mask scanners.
//!
//! Provides [`NibbleMask`] candidate scanning, per-buffer [`BitMap`] fills
//! (terminators, byte sets, high bytes, paired bytes), zero-bitmap line counters,
//! and multi-branch [`MatchMask`] evaluation across AVX-512BW, AVX2, SSE2, NEON, and SWAR.

use alloc::vec;
use alloc::vec::Vec;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64::*;

use super::literal::MAX_FINGERPRINT;
use super::literal::NibbleMask;

/// The number of bytes one AVX2 iteration consumes.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const LANES: usize = 32;

/// Return every offset in `hay` where a fingerprint of `mask` could start.
#[must_use]
pub fn candidates(mask: &NibbleMask, hay: &[u8]) -> Vec<usize> {
    let stats = super::maskstats::enabled();
    let record = |out: &Vec<usize>| {
        if stats {
            super::maskstats::flush(&super::maskstats::ScanDelta {
                bytes: hay.len() as u64,
                blocks: (hay.len() / block_width()) as u64,
                candidates: out.len() as u64,
                confirms: 0,
                hits: 0,
            });
        }
    };
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if hay.len() >= 64 && crate::detect::avx512bw() {
            let mut out = Vec::new();
            // SAFETY: guarded by `crate::detect::avx512bw()`.
            unsafe { avx512_candidates_into(mask, hay, &mut out) };
            record(&out);
            return out;
        }
        if crate::detect::avx2() {
            // SAFETY: guarded by the runtime feature check above, which
            // is `simd_candidates`'s documented precondition.
            let out = unsafe { simd_candidates(mask, hay) };
            record(&out);
            return out;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut out = Vec::new();
        // SAFETY: NEON is mandatory on AArch64.
        unsafe { neon_candidates_into(mask, hay, &mut out) };
        record(&out);
        out
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let out = scalar_candidates(mask, hay);
        record(&out);
        out
    }
}

/// Count candidate offsets for `mask` in `hay` without allocating.
#[must_use]
pub fn candidates_count(mask: &NibbleMask, hay: &[u8]) -> usize {
    scalar_candidates_count(mask, hay)
}

/// Append candidate offsets for `mask` in `hay` to `out`.
pub fn candidates_append(mask: &NibbleMask, hay: &[u8], out: &mut Vec<usize>) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if hay.len() >= 64 && crate::detect::avx512bw() {
            // SAFETY: guarded by `crate::detect::avx512bw()`.
            unsafe { avx512_candidates_into(mask, hay, out) };
            record_stats(mask, hay, out);
            return;
        }
        if crate::detect::avx2() {
            // SAFETY: feature check above is the documented precondition.
            unsafe { simd_candidates_into(mask, hay, out) };
            record_stats(mask, hay, out);
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe { neon_candidates_into(mask, hay, out) };
        record_stats(mask, hay, out);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scalar_candidates_into(mask, hay, out);
        record_stats(mask, hay, out);
    }
}

pub fn candidates_into(mask: &NibbleMask, hay: &[u8], out: &mut Vec<usize>) {
    out.clear();
    candidates_append(mask, hay, out);
}

/// Early-exit counterpart of [`candidates`]: returns the first offset in `hay`
/// where a fingerprint of `mask` could start, with zero heap allocation.
#[must_use]
pub fn candidates_find_first(mask: &NibbleMask, hay: &[u8]) -> Option<usize> {
    let positions = mask.positions();
    if positions == 0 || hay.is_empty() {
        return None;
    }
    if positions > MAX_FINGERPRINT {
        return scalar_candidates_find_first(mask, hay);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if hay.len() >= 64 && crate::detect::avx512bw() {
            // SAFETY: guarded by `crate::detect::avx512bw()`.
            return unsafe { avx512_candidates_find_first(mask, hay) };
        }
        if crate::detect::avx2() {
            // SAFETY: guarded by `crate::detect::avx2()`.
            return unsafe { avx2_candidates_find_first(mask, hay) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe { neon_candidates_find_first(mask, hay) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    scalar_candidates_find_first(mask, hay)
}

#[allow(dead_code)]
fn scalar_candidates_find_first(mask: &NibbleMask, hay: &[u8]) -> Option<usize> {
    let positions = mask.positions();
    if positions == 0 || hay.is_empty() {
        return None;
    }
    if positions <= MAX_FINGERPRINT {
        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        for at in 0..hay.len() {
            if accumulate_at(mask, hay, at, state, prevs) {
                return Some(at);
            }
        }
    } else {
        let mut state = vec![0u16; positions];
        let mut prevs = vec![0u16; positions];
        for at in 0..hay.len() {
            if accumulate_at(mask, hay, at, &mut state, &mut prevs) {
                return Some(at);
            }
        }
    }
    None
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn avx512_candidates_find_first(mask: &NibbleMask, hay: &[u8]) -> Option<usize> {
    unsafe {
        let positions = mask.positions();
        let mut tables = [(_mm512_setzero_si512(), _mm512_setzero_si512()); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            *slot = (
                nibble_table_512(mask.low_nibbles_at(j)),
                nibble_table_512(mask.high_nibbles_at(j)),
            );
        }
        let k0f = _mm512_set1_epi8(0x0F);
        let span64 = 64 + positions - 1;
        let span128 = 128 + positions - 1;
        let len = hay.len();
        let hptr = hay.as_ptr();
        let mut i = 0usize;
        let (tl0, th0) = tables[0];
        // Fuse position 0 AND position 1 directly in the 2x-unrolled hot loop
        // when `positions >= 2`: eliminates false hits on common single start
        // bytes (e.g. 'F' in "INFO" for `ERR_999|WARN_777|FATAL_666`) with
        // zero extra branches.
        if positions >= 2 {
            let (tl1, th1) = tables[1];
            while i + span128 <= len {
                let p0 = hptr.add(i);
                let p1 = p0.add(64);
                let c0_0 = _mm512_loadu_si512(p0 as *const _);
                let c1_0 = _mm512_loadu_si512(p0.add(1) as *const _);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let c1_1 = _mm512_loadu_si512(p1.add(1) as *const _);

                let a0 = _mm512_and_si512(
                    _mm512_and_si512(
                        _mm512_shuffle_epi8(tl0, _mm512_and_si512(c0_0, k0f)),
                        _mm512_shuffle_epi8(th0, _mm512_and_si512(_mm512_srli_epi16(c0_0, 4), k0f)),
                    ),
                    _mm512_and_si512(
                        _mm512_shuffle_epi8(tl1, _mm512_and_si512(c1_0, k0f)),
                        _mm512_shuffle_epi8(th1, _mm512_and_si512(_mm512_srli_epi16(c1_0, 4), k0f)),
                    ),
                );
                let a1 = _mm512_and_si512(
                    _mm512_and_si512(
                        _mm512_shuffle_epi8(tl0, _mm512_and_si512(c0_1, k0f)),
                        _mm512_shuffle_epi8(th0, _mm512_and_si512(_mm512_srli_epi16(c0_1, 4), k0f)),
                    ),
                    _mm512_and_si512(
                        _mm512_shuffle_epi8(tl1, _mm512_and_si512(c1_1, k0f)),
                        _mm512_shuffle_epi8(th1, _mm512_and_si512(_mm512_srli_epi16(c1_1, 4), k0f)),
                    ),
                );
                let m0 = _mm512_test_epi8_mask(a0, a0);
                let m1 = _mm512_test_epi8_mask(a1, a1);
                if (m0 | m1) != 0 {
                    for (sub, p, mut acc, mut m) in [(0usize, p0, a0, m0), (64, p1, a1, m1)] {
                        if m == 0 {
                            continue;
                        }
                        for (j, &(tl, th)) in tables[2..positions].iter().enumerate() {
                            let c = _mm512_loadu_si512(p.add(j + 2) as *const _);
                            let lo = _mm512_and_si512(c, k0f);
                            let hi = _mm512_and_si512(_mm512_srli_epi16(c, 4), k0f);
                            acc = _mm512_and_si512(
                                acc,
                                _mm512_and_si512(
                                    _mm512_shuffle_epi8(tl, lo),
                                    _mm512_shuffle_epi8(th, hi),
                                ),
                            );
                            m = _mm512_test_epi8_mask(acc, acc);
                            if m == 0 {
                                break;
                            }
                        }
                        if m != 0 {
                            return Some(i + sub + m.trailing_zeros() as usize);
                        }
                    }
                }
                i += 128;
            }
        }
        while i + span64 <= len {
            let p = hptr.add(i);
            let c0 = _mm512_loadu_si512(p as *const _);
            let lo0 = _mm512_and_si512(c0, k0f);
            let hi0 = _mm512_and_si512(_mm512_srli_epi16(c0, 4), k0f);
            let mut acc =
                _mm512_and_si512(_mm512_shuffle_epi8(tl0, lo0), _mm512_shuffle_epi8(th0, hi0));
            let mut m = _mm512_test_epi8_mask(acc, acc);
            if m != 0 {
                for (j, &(tl, th)) in tables[1..positions].iter().enumerate() {
                    let c = _mm512_loadu_si512(p.add(j + 1) as *const _);
                    let lo = _mm512_and_si512(c, k0f);
                    let hi = _mm512_and_si512(_mm512_srli_epi16(c, 4), k0f);
                    acc = _mm512_and_si512(
                        acc,
                        _mm512_and_si512(_mm512_shuffle_epi8(tl, lo), _mm512_shuffle_epi8(th, hi)),
                    );
                    m = _mm512_test_epi8_mask(acc, acc);
                    if m == 0 {
                        break;
                    }
                }
                if m != 0 {
                    return Some(i + m.trailing_zeros() as usize);
                }
            }
            i += 64;
        }
        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        for at in i..len {
            if accumulate_at(mask, hay, at, state, prevs) {
                return Some(at);
            }
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn avx2_candidates_find_first(mask: &NibbleMask, hay: &[u8]) -> Option<usize> {
    unsafe {
        let positions = mask.positions();
        let mut tables = [(_mm256_setzero_si256(), _mm256_setzero_si256()); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            *slot = (
                nibble_table(mask.low_nibbles_at(j)),
                nibble_table(mask.high_nibbles_at(j)),
            );
        }
        let k0f = _mm256_set1_epi8(0x0F);
        let zero = _mm256_setzero_si256();
        let span = 32 + positions - 1;
        let len = hay.len();
        let mut i = 0usize;
        let (tl0, th0) = tables[0];
        while i + span <= len {
            let p = hay.as_ptr().add(i);
            let c0 = _mm256_loadu_si256(p as *const __m256i);
            let lo0 = _mm256_and_si256(c0, k0f);
            let hi0 = _mm256_and_si256(_mm256_srli_epi16(c0, 4), k0f);
            let mut acc =
                _mm256_and_si256(_mm256_shuffle_epi8(tl0, lo0), _mm256_shuffle_epi8(th0, hi0));
            if _mm256_testz_si256(acc, acc) == 0 {
                for (j, &(tl, th)) in tables[1..positions].iter().enumerate() {
                    let c = _mm256_loadu_si256(p.add(j + 1) as *const __m256i);
                    let lo = _mm256_and_si256(c, k0f);
                    let hi = _mm256_and_si256(_mm256_srli_epi16(c, 4), k0f);
                    acc = _mm256_and_si256(
                        acc,
                        _mm256_and_si256(_mm256_shuffle_epi8(tl, lo), _mm256_shuffle_epi8(th, hi)),
                    );
                    if _mm256_testz_si256(acc, acc) != 0 {
                        break;
                    }
                }
                let eq_zero = _mm256_cmpeq_epi8(acc, zero);
                let hit = !(_mm256_movemask_epi8(eq_zero) as u32);
                if hit != 0 {
                    return Some(i + hit.trailing_zeros() as usize);
                }
            }
            i += 32;
        }
        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        for at in i..len {
            if accumulate_at(mask, hay, at, state, prevs) {
                return Some(at);
            }
        }
        None
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_candidates_find_first(mask: &NibbleMask, hay: &[u8]) -> Option<usize> {
    unsafe {
        let positions = mask.positions();
        let mut tables = [(vdupq_n_u8(0), vdupq_n_u8(0)); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            let mut lo = [0u8; 16];
            let mut hi = [0u8; 16];
            for (k, (&lv, &hv)) in mask
                .low_nibbles_at(j)
                .iter()
                .zip(mask.high_nibbles_at(j).iter())
                .enumerate()
            {
                debug_assert!(lv <= 0xFF && hv <= 0xFF);
                lo[k] = lv as u8;
                hi[k] = hv as u8;
            }
            *slot = (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr()));
        }
        let k0f = vdupq_n_u8(0x0F);
        let zero = vdupq_n_u8(0);
        let span = 16 + positions - 1;
        let len = hay.len();
        let mut i = 0usize;
        let (tl0, th0) = tables[0];
        while i + span <= len {
            let p = hay.as_ptr().add(i);
            let c0 = vld1q_u8(p);
            let mut acc = vandq_u8(
                vqtbl1q_u8(tl0, vandq_u8(c0, k0f)),
                vqtbl1q_u8(th0, vshrq_n_u8(c0, 4)),
            );
            if vmaxvq_u8(acc) != 0 {
                for (j, &(tl, th)) in tables[1..positions].iter().enumerate() {
                    let c = vld1q_u8(p.add(j + 1));
                    acc = vandq_u8(
                        acc,
                        vandq_u8(
                            vqtbl1q_u8(tl, vandq_u8(c, k0f)),
                            vqtbl1q_u8(th, vshrq_n_u8(c, 4)),
                        ),
                    );
                    if vmaxvq_u8(acc) == 0 {
                        break;
                    }
                }
                if vmaxvq_u8(acc) != 0 {
                    let hit = neon_movemask_16(vmvnq_u8(vceqq_u8(acc, zero)));
                    if hit != 0 {
                        return Some(i + hit.trailing_zeros() as usize);
                    }
                }
            }
            i += 16;
        }
        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        for at in i..len {
            if accumulate_at(mask, hay, at, state, prevs) {
                return Some(at);
            }
        }
        None
    }
}

fn record_stats(mask: &NibbleMask, hay: &[u8], out: &[usize]) {
    if super::maskstats::enabled() {
        super::maskstats::flush(&super::maskstats::ScanDelta {
            bytes: hay.len() as u64,
            blocks: (hay.len() / block_width()) as u64,
            candidates: out.len() as u64,
            confirms: 0,
            hits: 0,
        });
    }
    let _ = mask;
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn avx512_candidates_into(mask: &NibbleMask, hay: &[u8], out: &mut Vec<usize>) {
    unsafe {
        let positions = mask.positions();
        if positions == 0 || hay.is_empty() {
            return;
        }
        if positions > MAX_FINGERPRINT {
            scalar_candidates_into(mask, hay, out);
            return;
        }

        let mut tables = [(_mm512_setzero_si512(), _mm512_setzero_si512()); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            *slot = (
                nibble_table_512(mask.low_nibbles_at(j)),
                nibble_table_512(mask.high_nibbles_at(j)),
            );
        }

        let i = match positions {
            1 => avx512_scan_body::<1>(hay, &[tables[0]], out),
            2 => avx512_scan_body::<2>(hay, &[tables[0], tables[1]], out),
            3 => avx512_scan_body::<3>(hay, &[tables[0], tables[1], tables[2]], out),
            _ => avx512_scan_body::<4>(hay, &tables, out),
        };

        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        let mut at = i;
        while at < hay.len() {
            if accumulate_at(mask, hay, at, state, prevs) {
                out.push(at);
            }
            at += 1;
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn avx512_scan_body<const P: usize>(
    hay: &[u8],
    tables: &[(__m512i, __m512i); P],
    out: &mut Vec<usize>,
) -> usize {
    unsafe {
        const LANES512: usize = 64;
        let k0f = _mm512_set1_epi8(0x0F);
        let span = LANES512 + P - 1;
        let len = hay.len();
        let mut i = 0usize;
        let (tl0, th0) = tables[0];
        while i + span <= len {
            let p = hay.as_ptr().add(i);
            let c0 = _mm512_loadu_si512(p as *const _);
            let lo0 = _mm512_and_si512(c0, k0f);
            let hi0 = _mm512_and_si512(_mm512_srli_epi16(c0, 4), k0f);
            let mut acc =
                _mm512_and_si512(_mm512_shuffle_epi8(tl0, lo0), _mm512_shuffle_epi8(th0, hi0));
            let mut m = _mm512_test_epi8_mask(acc, acc);
            if m != 0 {
                if P > 1 {
                    for (j, &(tl, th)) in tables[1..].iter().enumerate() {
                        let c = _mm512_loadu_si512(p.add(j + 1) as *const _);
                        let lo = _mm512_and_si512(c, k0f);
                        let hi = _mm512_and_si512(_mm512_srli_epi16(c, 4), k0f);
                        acc = _mm512_and_si512(
                            acc,
                            _mm512_and_si512(
                                _mm512_shuffle_epi8(tl, lo),
                                _mm512_shuffle_epi8(th, hi),
                            ),
                        );
                        m = _mm512_test_epi8_mask(acc, acc);
                        if m == 0 {
                            break;
                        }
                    }
                }
                while m != 0 {
                    out.push(i + m.trailing_zeros() as usize);
                    m &= m - 1;
                }
            }
            i += LANES512;
        }
        i
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn nibble_table_512(src: &[u16; 16]) -> __m512i {
    let mut bytes = [0u8; 16];
    for (i, &v) in src.iter().enumerate() {
        debug_assert_eq!(v >> 8, 0, "bucket mask exceeds 8 bits");
        bytes[i] = v as u8;
    }
    unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(bytes.as_ptr() as *const __m128i)) }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn simd_candidates_into(mask: &NibbleMask, hay: &[u8], out: &mut Vec<usize>) {
    unsafe {
        let positions = mask.positions();
        // Short haystacks may still match short padded buckets when trailing don't-care positions fold.
        if positions == 0 || hay.is_empty() {
            return;
        }
        if positions > MAX_FINGERPRINT {
            scalar_candidates_into(mask, hay, out);
            return;
        }

        let mut tables = [(_mm256_setzero_si256(), _mm256_setzero_si256()); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            *slot = (
                nibble_table(mask.low_nibbles_at(j)),
                nibble_table(mask.high_nibbles_at(j)),
            );
        }

        let i = match positions {
            1 => scan_body::<1>(hay, &[tables[0]], out),
            2 => scan_body::<2>(hay, &[tables[0], tables[1]], out),
            3 => scan_body::<3>(hay, &[tables[0], tables[1], tables[2]], out),
            _ => scan_body::<4>(hay, &tables, out),
        };

        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        let mut at = i;
        while at < hay.len() {
            if accumulate_at(mask, hay, at, state, prevs) {
                out.push(at);
            }
            at += 1;
        }
    }
}

/// Bytes consumed per first-stage block iteration (32 on AVX2, 1 on scalar).
pub fn block_width() -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx2() {
            return LANES;
        }
    }
    1
}

/// AVX2 candidate scan for `mask` over `hay`.
///
/// # Safety
///
/// The caller must establish that the CPU supports AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
pub unsafe fn simd_candidates(mask: &NibbleMask, hay: &[u8]) -> Vec<usize> {
    unsafe {
        let positions = mask.positions();
        let mut out = Vec::new();
        if positions == 0 || hay.is_empty() {
            return out;
        }
        if positions > MAX_FINGERPRINT {
            return scalar_candidates(mask, hay);
        }

        let mut tables = [(_mm256_setzero_si256(), _mm256_setzero_si256()); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            *slot = (
                nibble_table(mask.low_nibbles_at(j)),
                nibble_table(mask.high_nibbles_at(j)),
            );
        }

        let i = match positions {
            1 => scan_body::<1>(hay, &[tables[0]], &mut out),
            2 => scan_body::<2>(hay, &[tables[0], tables[1]], &mut out),
            3 => scan_body::<3>(hay, &[tables[0], tables[1], tables[2]], &mut out),
            _ => scan_body::<4>(hay, &tables, &mut out),
        };

        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        let mut at = i;
        while at < hay.len() {
            if accumulate_at(mask, hay, at, state, prevs) {
                out.push(at);
            }
            at += 1;
        }
        out
    }
}

/// Unrolled AVX2 chunk loop for fingerprint length `P`.
///
/// Uses `P` overlapping unaligned 32-byte loads (`lane m` of load `j` reads `hay[i + j + m]`)
/// so position `j` aligns with a match starting at `i + m` without cross-lane shifting.
///
/// # Safety
///
/// The caller must establish that the CPU supports AVX2 and `tables` holds `P` broadcast pairs.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn scan_body<const P: usize>(
    hay: &[u8],
    tables: &[(__m256i, __m256i); P],
    out: &mut Vec<usize>,
) -> usize {
    unsafe {
        let k0f = _mm256_set1_epi8(0x0F);
        let span = LANES + P - 1;
        let len = hay.len();
        let mut i = 0usize;

        while i + span <= len {
            debug_assert!(i + span <= len, "a load window ran off the end");
            // SAFETY: `i + span <= len`, as the loop condition shows.
            let p = hay.as_ptr().add(i);
            let m = block::<P>(p, tables, k0f);
            if m != 0 {
                emit(m, i, out);
            }
            i += LANES;
        }
        i
    }
}

/// One 32-byte block: the AND of every position's `pshufb` pair, as a bitmask
/// of candidate starts.
///
/// `pshufb` indexes its table with the low four bits of each byte and zeroes
/// the lane if bit 7 is set, so masking the index to 0x0F is what keeps the
/// lookup defined.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn block<const P: usize>(
    p: *const u8,
    tables: &[(__m256i, __m256i); P],
    k0f: __m256i,
) -> u32 {
    let (tl0, th0) = tables[0];
    let c0 = unsafe { _mm256_loadu_si256(p as *const __m256i) };
    let lo0 = _mm256_and_si256(c0, k0f);
    let hi0 = _mm256_and_si256(_mm256_srli_epi16(c0, 4), k0f);
    let mut acc = _mm256_and_si256(_mm256_shuffle_epi8(tl0, lo0), _mm256_shuffle_epi8(th0, hi0));
    if _mm256_testz_si256(acc, acc) == 1 {
        return 0;
    }
    if P > 1 {
        for (j, &(tl, th)) in tables[1..].iter().enumerate() {
            let c = unsafe { _mm256_loadu_si256(p.add(j + 1) as *const __m256i) };
            let lo = _mm256_and_si256(c, k0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16(c, 4), k0f);
            acc = _mm256_and_si256(
                acc,
                _mm256_and_si256(_mm256_shuffle_epi8(tl, lo), _mm256_shuffle_epi8(th, hi)),
            );
            if j + 2 < P && _mm256_testz_si256(acc, acc) == 1 {
                return 0;
            }
        }
    }
    // Inverted from the sign bits: a set bit is a lane no bucket survived in.
    !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(acc, _mm256_setzero_si256())) as u32)
}

/// Append every start in `cand`, whose bit `k` is a candidate at `base + k`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
fn emit(mut cand: u32, base: usize, out: &mut Vec<usize>) {
    if (cand & (cand - 1)) == 0 {
        out.push(base + cand.trailing_zeros() as usize);
        return;
    }
    while cand != 0 {
        out.push(base + cand.trailing_zeros() as usize);
        cand &= cand - 1;
    }
}

/// Broadcast a 16-entry table of `u16` into the two 32-byte `pshufb` lanes,
/// narrowed to one byte per entry.
///
/// Narrowing is only correct because a bucket bitmask never exceeds
/// [`super::literal::MAX_BUCKETS`] = 8 bits, so the high byte of every `u16`
/// is zero. The assertion below is what stops that from silently becoming
/// wrong if the bucket count ever grows past 8.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn nibble_table(src: &[u16; 16]) -> __m256i {
    let mut bytes = [0u8; 32];
    for (i, &v) in src.iter().enumerate() {
        debug_assert_eq!(v >> 8, 0, "bucket mask exceeds 8 bits");
        bytes[i] = v as u8;
    }
    // Both lanes get the same 16-byte table because `pshufb` is lane-local:
    // the high lane of the haystack chunk must index the same table, not
    // zeroes.
    unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(bytes.as_ptr() as *const __m128i)) }
}

/// Scalar reference implementation of [`candidates`].
#[must_use]
pub fn scalar_candidates(mask: &NibbleMask, hay: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    scalar_candidates_into(mask, hay, &mut out);
    out
}

fn scalar_candidates_into(mask: &NibbleMask, hay: &[u8], out: &mut Vec<usize>) {
    let n = mask.positions();
    if n <= crate::literal::MAX_FINGERPRINT {
        let mut state = [0u16; crate::literal::MAX_FINGERPRINT];
        let mut prev = [0u16; crate::literal::MAX_FINGERPRINT];
        for at in 0..hay.len() {
            if accumulate_at(mask, hay, at, &mut state[..n], &mut prev[..n]) {
                out.push(at);
            }
        }
    } else {
        let mut state = vec![0u16; n];
        let mut prev = vec![0u16; n];
        for at in 0..hay.len() {
            if accumulate_at(mask, hay, at, &mut state, &mut prev) {
                out.push(at);
            }
        }
    }
}

#[must_use]
fn scalar_candidates_count(mask: &NibbleMask, hay: &[u8]) -> usize {
    let n = mask.positions();
    if n <= crate::literal::MAX_FINGERPRINT {
        let mut state = [0u16; crate::literal::MAX_FINGERPRINT];
        let mut prev = [0u16; crate::literal::MAX_FINGERPRINT];
        let mut count = 0usize;
        for at in 0..hay.len() {
            if accumulate_at(mask, hay, at, &mut state[..n], &mut prev[..n]) {
                count += 1;
            }
        }
        count
    } else {
        let mut state = vec![0u16; n];
        let mut prev = vec![0u16; n];
        let mut count = 0usize;
        for at in 0..hay.len() {
            if accumulate_at(mask, hay, at, &mut state, &mut prev) {
                count += 1;
            }
        }
        count
    }
}

/// Test whether `hay[at..]` matches any bucket's fingerprint in `mask`.
#[must_use]
fn accumulate_at(
    mask: &NibbleMask,
    hay: &[u8],
    at: usize,
    state: &mut [u16],
    prev: &mut [u16],
) -> bool {
    let positions = state.len();
    if positions == 0 || at >= hay.len() {
        return false;
    }
    let readable = core::cmp::min(positions, hay.len() - at);
    for &b in &hay[at..at + readable] {
        prev.copy_from_slice(state);
        for j in 1..positions {
            state[j] = prev[j - 1] & mask.bucket_at(j, b);
        }
        state[0] = mask.bucket_at(0, b);
    }
    // Fold trailing positions past `hay.len()` against each bucket's don't-care mask.
    if readable < positions {
        let dontcare = mask.dontcare_at();
        let mut live = state[readable - 1];
        for j in readable..positions {
            live &= dontcare.get(j).copied().unwrap_or(0);
        }
        return live != 0;
    }
    state[positions - 1] != 0
}

/// Check whether `at` is a scalar candidate offset in `hay` (allocates scratch per call).
#[must_use]
pub fn scalar_candidate_at(mask: &NibbleMask, hay: &[u8], at: usize) -> bool {
    let mut state = vec![0u16; mask.positions()];
    let mut prev = vec![0u16; mask.positions()];
    accumulate_at(mask, hay, at, &mut state, &mut prev)
}

/// Dense 1-bit-per-byte buffer map filled by SIMD passes and queried via `u64` word ops.
pub struct BitMap {
    words: Vec<u64>,
    len: usize,
}

/// Maximum haystack size (64 MiB, i.e. 8 MiB bitmap) eligible for [`BitMap`] acceleration.
pub const MAX_BITMAP_INPUT: usize = 64 * 1024 * 1024;

impl BitMap {
    /// Empty map with no initial allocation.
    #[must_use]
    pub fn new() -> Self {
        Self {
            words: Vec::new(),
            len: 0,
        }
    }

    /// Haystack byte length covered by this map.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the covered length is zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Resize and zero the map to cover `len` bytes.
    pub fn clear(&mut self, len: usize) {
        self.len = len;
        let needed = len.div_ceil(64);
        if self.words.len() >= needed {
            self.words.truncate(needed);
            self.words.fill(0);
        } else {
            self.words.fill(0);
            self.words.resize(needed, 0);
        }
    }

    #[must_use]
    fn word(&self, i: usize) -> u64 {
        self.words.get(i).copied().unwrap_or(0)
    }

    #[inline]
    fn set(&mut self, at: usize) {
        self.words[at / 64] |= 1u64 << (at % 64);
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    fn push16(&mut self, base: usize, lanes: u16) {
        if lanes == 0 {
            return;
        }
        debug_assert!(base.is_multiple_of(16), "chunk base is not 16-aligned");
        debug_assert!(base + 16 <= self.len, "chunk runs past the haystack");
        self.words[base / 64] |= u64::from(lanes) << (base % 64);
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[inline]
    fn push32(&mut self, base: usize, lanes: u32) {
        if lanes == 0 {
            return;
        }
        debug_assert!(base.is_multiple_of(32), "chunk base is not 32-aligned");
        debug_assert!(base + LANES <= self.len, "chunk runs past the haystack");
        self.words[base / 64] |= u64::from(lanes) << (base % 64);
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[inline]
    fn push64(&mut self, base: usize, bits: u64) {
        if bits == 0 {
            return;
        }
        debug_assert!(base.is_multiple_of(64), "chunk base is not 64-aligned");
        debug_assert!(base + 64 <= self.len, "chunk runs past the haystack");
        self.words[base / 64] |= bits;
    }

    /// Backing `u64` words for inline bit traversal.
    #[must_use]
    pub fn words(&self) -> &[u64] {
        &self.words
    }

    /// Mutable backing `u64` words for direct 64-byte-aligned SIMD stores.
    #[must_use]
    pub fn words_mut(&mut self) -> &mut [u64] {
        &mut self.words
    }

    /// Word containing `at` with all bits below `at` cleared.
    #[must_use]
    pub fn word_from(&self, at: usize) -> u64 {
        self.word(at / 64) & (u64::MAX << (at % 64))
    }

    /// Count set bits in `from..to`.
    #[must_use]
    pub fn count_set(&self, from: usize, to: usize) -> u64 {
        let to = to.min(self.len);
        if from >= to {
            return 0;
        }
        let first = from / 64;
        let last = (to - 1) / 64;
        let mask_from = !0u64 << (from % 64);
        let mask_to = !0u64 >> (63 - ((to - 1) % 64));
        if first == last {
            let w = self.word(first) & mask_from & mask_to;
            return w.count_ones() as u64;
        }
        let mut n = (self.word(first) & mask_from).count_ones() as u64;
        if last > first + 1 {
            let mid = &self.words[first + 1..last];
            let (chunks, remainder) = mid.as_chunks::<4>();
            for chunk in chunks {
                n += (chunk[0].count_ones()
                    + chunk[1].count_ones()
                    + chunk[2].count_ones()
                    + chunk[3].count_ones()) as u64;
            }
            for &w in remainder {
                n += w.count_ones() as u64;
            }
        }
        n + (self.word(last) & mask_to).count_ones() as u64
    }

    /// Lowest set bit offset at or after `from`, or `None`.
    #[must_use]
    pub fn next_set(&self, from: usize) -> Option<usize> {
        if from >= self.len {
            return None;
        }
        let words = &self.words;
        let mut i = from / 64;
        if i >= words.len() {
            return None;
        }
        let w = words[i] & (u64::MAX << (from % 64));
        if w != 0 {
            let pos = i * 64 + (w.trailing_zeros() as usize);
            return if pos < self.len { Some(pos) } else { None };
        }
        i += 1;
        while i + 4 <= words.len() {
            let w0 = words[i];
            let w1 = words[i + 1];
            let w2 = words[i + 2];
            let w3 = words[i + 3];
            if (w0 | w1 | w2 | w3) != 0 {
                let (w_nz, offset) = if w0 != 0 {
                    (w0, 0)
                } else if w1 != 0 {
                    (w1, 1)
                } else if w2 != 0 {
                    (w2, 2)
                } else {
                    (w3, 3)
                };
                let pos = (i + offset) * 64 + (w_nz.trailing_zeros() as usize);
                return if pos < self.len { Some(pos) } else { None };
            }
            i += 4;
        }
        while i < words.len() {
            let cur = words[i];
            if cur != 0 {
                let pos = i * 64 + (cur.trailing_zeros() as usize);
                return if pos < self.len { Some(pos) } else { None };
            }
            i += 1;
        }
        None
    }

    /// Call `f` with each offset whose bit is set, in ascending order.
    #[inline]
    pub fn for_each_set(&self, mut f: impl FnMut(usize)) {
        for (i, &word) in self.words.iter().enumerate() {
            let mut w = word;
            let base = i * 64;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                let pos = base + bit;
                if pos >= self.len {
                    return;
                }
                f(pos);
                w &= w - 1;
            }
        }
    }

    /// Append all set bit offsets to `out`.
    #[inline]
    pub fn append_offsets(&self, out: &mut Vec<usize>) {
        self.for_each_set(|pos| out.push(pos));
    }

    /// Whether any bit in `from..to` is set.
    #[must_use]
    pub fn any_set(&self, from: usize, to: usize) -> bool {
        let to = to.min(self.len);
        if from >= to {
            return false;
        }
        let first = from / 64;
        let last = (to - 1) / 64;
        let mask_from = !0u64 << (from % 64);
        let mask_to = !0u64 >> (63 - ((to - 1) % 64));
        if first == last {
            return (self.word(first) & mask_from & mask_to) != 0;
        }
        if (self.word(first) & mask_from) != 0 {
            return true;
        }
        if last > first + 1 {
            let mid = &self.words[first + 1..last];
            let (chunks, remainder) = mid.as_chunks::<4>();
            for chunk in chunks {
                if (chunk[0] | chunk[1] | chunk[2] | chunk[3]) != 0 {
                    return true;
                }
            }
            for &w in remainder {
                if w != 0 {
                    return true;
                }
            }
        }
        (self.word(last) & mask_to) != 0
    }
}

impl Default for BitMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Fill `out` with a set bit at every occurrence of `term` in `hay`.
pub fn term_bits(term: u8, hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            unsafe { avx512_bits(&[term, 0, 0], 1, hay, out) };
            return;
        }
        if crate::detect::avx2() {
            unsafe { avx2_bits(&[term, 0, 0], 1, hay, out) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_bits(&[term, 0, 0], 1, hay, out) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scalar_bits(&[term, 0, 0], 1, hay, out);
    }
}

/// Fill `out` with a set bit at every occurrence in `hay` of the first `count` (`1..=3`) bytes of `needles`.
pub fn byte_bits(needles: &[u8; 3], count: usize, hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            unsafe { avx512_bits(needles, count, hay, out) };
            return;
        }
        if crate::detect::avx2() {
            unsafe { avx2_bits(needles, count, hay, out) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_bits(needles, count, hay, out) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scalar_bits(needles, count, hay, out);
    }
}

/// Fill `out` with a set bit at every occurrence of any byte in `needles` (ORed in 3-byte chunks).
pub fn byte_bits_many(needles: &[u8], hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    if needles.is_empty() || hay.is_empty() {
        return;
    }
    for chunk in needles.chunks(3) {
        let mut pad = [0u8; 3];
        pad[..chunk.len()].copy_from_slice(chunk);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if crate::detect::avx512bw() {
                unsafe { avx512_bits(&pad, chunk.len(), hay, out) };
                continue;
            }
            if crate::detect::avx2() {
                unsafe { avx2_bits(&pad, chunk.len(), hay, out) };
                continue;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            unsafe { neon_bits(&pad, chunk.len(), hay, out) };
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            scalar_bits(&pad, chunk.len(), hay, out);
        }
    }
}

/// Fused single-pass fill of terminator (`term`) and non-ASCII (`>= 0x80`) bitmaps over `hay`.
pub fn term_high_bits(term: u8, hay: &[u8], terms: &mut BitMap, high: &mut BitMap) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            unsafe { avx512_term_high_bits(term, hay, terms, high) };
            return;
        }
        if crate::detect::avx2() {
            unsafe { avx2_term_high_bits(term, hay, terms, high) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_term_high_bits(term, hay, terms, high) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        term_bits(term, hay, terms);
        high_bits(hay, high);
    }
}

/// AArch64 NEON: convert a 16-lane `0x00`/`0xFF` mask vector to a 16-bit integer mask
/// where bit `j` corresponds to lane `j`.
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn neon_movemask_16(m: uint8x16_t) -> u16 {
    const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    unsafe {
        let weights = vld1q_u8(WEIGHTS.as_ptr());
        let masked = vandq_u8(m, weights);
        let p0 = vpaddq_u8(masked, masked);
        let p1 = vpaddq_u8(p0, p0);
        let p2 = vpaddq_u8(p1, p1);
        vgetq_lane_u16(vreinterpretq_u16_u8(p2), 0)
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_term_high_bits(term: u8, hay: &[u8], terms: &mut BitMap, high: &mut BitMap) {
    unsafe {
        terms.clear(hay.len());
        high.clear(hay.len());
        let vterm = vdupq_n_u8(term);
        let v80 = vdupq_n_u8(0x80);
        let mut i = 0usize;
        while i + 16 <= hay.len() {
            let v = vld1q_u8(hay.as_ptr().add(i));
            let t = neon_movemask_16(vceqq_u8(v, vterm));
            let h = neon_movemask_16(vtstq_u8(v, v80));
            terms.push16(i, t);
            high.push16(i, h);
            i += 16;
        }
        while i < hay.len() {
            let b = *hay.get_unchecked(i);
            if b == term {
                terms.set(i);
            }
            if b >= 0x80 {
                high.set(i);
            }
            i += 1;
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_candidates_into(mask: &NibbleMask, hay: &[u8], out: &mut Vec<usize>) {
    unsafe {
        let positions = mask.positions();
        if positions == 0 || hay.is_empty() {
            return;
        }
        if positions > MAX_FINGERPRINT {
            scalar_candidates_into(mask, hay, out);
            return;
        }
        let mut tables = [(vdupq_n_u8(0), vdupq_n_u8(0)); MAX_FINGERPRINT];
        for (j, slot) in tables.iter_mut().enumerate().take(positions) {
            let mut lo = [0u8; 16];
            let mut hi = [0u8; 16];
            for (k, (&lv, &hv)) in mask
                .low_nibbles_at(j)
                .iter()
                .zip(mask.high_nibbles_at(j).iter())
                .enumerate()
            {
                debug_assert!(lv <= 0xFF && hv <= 0xFF);
                lo[k] = lv as u8;
                hi[k] = hv as u8;
            }
            *slot = (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr()));
        }
        let k0f = vdupq_n_u8(0x0F);
        let zero = vdupq_n_u8(0);
        let span = 16 + positions - 1;
        let mut i = 0usize;
        while i + span <= hay.len() {
            let p = hay.as_ptr().add(i);
            let c0 = vld1q_u8(p);
            let mut acc = vandq_u8(
                vqtbl1q_u8(tables[0].0, vandq_u8(c0, k0f)),
                vqtbl1q_u8(tables[0].1, vshrq_n_u8(c0, 4)),
            );
            let mut alive = vmaxvq_u8(acc) != 0;
            if alive {
                for (j, tbl) in tables.iter().enumerate().take(positions).skip(1) {
                    let cj = vld1q_u8(p.add(j));
                    let mj = vandq_u8(
                        vqtbl1q_u8(tbl.0, vandq_u8(cj, k0f)),
                        vqtbl1q_u8(tbl.1, vshrq_n_u8(cj, 4)),
                    );
                    acc = vandq_u8(acc, mj);
                    if j + 1 < positions && vmaxvq_u8(acc) == 0 {
                        alive = false;
                        break;
                    }
                }
            }
            if alive {
                let nz = vmvnq_u8(vceqq_u8(acc, zero));
                let mut m = neon_movemask_16(nz);
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    out.push(i + bit);
                    m &= m - 1;
                }
            }
            i += 16;
        }
        let mut state = [0u16; MAX_FINGERPRINT];
        let mut prevs = [0u16; MAX_FINGERPRINT];
        let (state, prevs) = (&mut state[..positions], &mut prevs[..positions]);
        while i < hay.len() {
            if accumulate_at(mask, hay, i, state, prevs) {
                out.push(i);
            }
            i += 1;
        }
    }
}

/// AVX-512BW fused fill. The masks come back as `__mmask64` -- bit j is
/// byte j -- which is the map word layout already, so there is no
/// `pmovmsask` extraction and no merge: one load, two stores per 64 bytes.
/// This is the kernel the two-pass baseline was already running twice.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_term_high_bits(term: u8, hay: &[u8], terms: &mut BitMap, high: &mut BitMap) {
    unsafe {
        use core::arch::x86_64::*;
        terms.clear(hay.len());
        high.clear(hay.len());
        let mut i = 0usize;
        let t_words = terms.words_mut();
        let h_words = high.words_mut();
        let mut word_idx = 0usize;
        let n0 = _mm512_set1_epi8(term as i8);
        while i + 64 <= hay.len() {
            let v = _mm512_loadu_si512(hay.as_ptr().add(i) as *const _);
            let tm = _mm512_cmpeq_epi8_mask(v, n0) as u64;
            let hm = _mm512_movepi8_mask(v) as u64;
            t_words[word_idx] = tm;
            h_words[word_idx] = hm;
            i += 64;
            word_idx += 1;
        }
        for (k, &b) in hay[i..].iter().enumerate() {
            if b == term {
                terms.set(i + k);
            }
            if b >= 0x80 {
                high.set(i + k);
            }
        }
    }
}

/// AVX-2 fallback fused fill: `pmovmskb` of the raw register IS the
/// high-byte mask, and the term mask is one compare more. The broadcast is
/// hoisted and the word stores are unconditional -- the mask pairs are
/// what the iteration is for, and branches there cost more than the writes.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_term_high_bits(term: u8, hay: &[u8], terms: &mut BitMap, high: &mut BitMap) {
    unsafe {
        use core::arch::x86_64::*;
        terms.clear(hay.len());
        high.clear(hay.len());
        if hay.is_empty() {
            return;
        }
        let t = _mm256_set1_epi8(term as i8);
        let t_words = terms.words_mut();
        let h_words = high.words_mut();
        let mut i = 0usize;
        let mut word_idx = 0usize;
        while i + 64 <= hay.len() {
            let v0 = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
            let v1 = _mm256_loadu_si256(hay.as_ptr().add(i + 32) as *const __m256i);
            let t0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, t)) as u32;
            let t1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, t)) as u32;
            let h0 = _mm256_movemask_epi8(v0) as u32;
            let h1 = _mm256_movemask_epi8(v1) as u32;
            t_words[word_idx] = (t0 as u64) | ((t1 as u64) << 32);
            h_words[word_idx] = (h0 as u64) | ((h1 as u64) << 32);
            i += 64;
            word_idx += 1;
        }
        if i + LANES <= hay.len() {
            let v = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
            let tb = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, t)) as u32;
            let hb = _mm256_movemask_epi8(v) as u32;
            if tb != 0 {
                terms.push32(i, tb);
            }
            if hb != 0 {
                high.push32(i, hb);
            }
            i += LANES;
        }
        for (k, &b) in hay[i..].iter().enumerate() {
            if b == term {
                terms.set(i + k);
            }
            if b >= 0x80 {
                high.set(i + k);
            }
        }
    }
}
/// Fill `out` with a set bit at every non-ASCII byte (`>= 0x80`) in `hay`.
pub fn high_bits(hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            unsafe { avx512_high_bits(hay, out) };
            return;
        }
        if crate::detect::avx2() {
            unsafe { avx2_high_bits(hay, out) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_high_bits(hay, out) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scalar_high_bits(hay, 0, out);
    }
}

/// AVX-2 fill of [`high_bits`]: `_mm256_movemask_epi8` of the raw register
/// is the `>= 0x80` mask, so the compare the other kernels need is absent.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_high_bits(hay: &[u8], out: &mut BitMap) {
    unsafe {
        use core::arch::x86_64::*;
        if hay.is_empty() {
            return;
        }
        let mut i = 0usize;
        let out_words = out.words_mut();
        let mut word_idx = 0usize;
        while i + 64 <= hay.len() {
            let v0 = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
            let v1 = _mm256_loadu_si256(hay.as_ptr().add(i + 32) as *const __m256i);
            let b0 = _mm256_movemask_epi8(v0) as u32;
            let b1 = _mm256_movemask_epi8(v1) as u32;
            let word = (b0 as u64) | ((b1 as u64) << 32);
            out_words[word_idx] = word;
            i += 64;
            word_idx += 1;
        }
        if i + LANES <= hay.len() {
            let v = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
            let bits = _mm256_movemask_epi8(v) as u32;
            if bits != 0 {
                out.push32(i, bits);
            }
            i += LANES;
        }
        scalar_high_bits(&hay[i..], i, out);
    }
}

/// AVX-512BW fill of [`high_bits`]: `vpmovb2m` is the mask itself, one
/// 64-byte chunk to one map word with no compare and no merge.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_high_bits(hay: &[u8], out: &mut BitMap) {
    unsafe {
        use core::arch::x86_64::*;
        if hay.is_empty() {
            return;
        }
        let mut i = 0usize;
        let out_words = out.words_mut();
        let mut word_idx = 0usize;
        while i + 64 <= hay.len() {
            let v = _mm512_loadu_si512(hay.as_ptr().add(i) as *const _);
            let bits = _mm512_movepi8_mask(v) as u64;
            out_words[word_idx] = bits;
            i += 64;
            word_idx += 1;
        }
        scalar_high_bits(&hay[i..], i, out);
    }
}

/// NEON fill of [`high_bits`]: the chunk's maximum has its high bit set
/// exactly when some byte does, which is the whole predicate.
#[cfg(target_arch = "aarch64")]
unsafe fn neon_high_bits(hay: &[u8], out: &mut BitMap) {
    use core::arch::aarch64::*;
    if hay.is_empty() {
        return;
    }
    let mut i = 0usize;
    while i + 16 <= hay.len() {
        let v = unsafe { vld1q_u8(hay.as_ptr().add(i)) };
        if unsafe { vmaxvq_u8(v) } >= 0x80 {
            let mask = unsafe { neon_movemask_16(vcltq_s8(vreinterpretq_s8_u8(v), vdupq_n_s8(0))) };
            out.push16(i, mask);
        }
        i += 16;
    }
    scalar_high_bits(&hay[i..], i, out);
}

/// Portable fill of [`high_bits`], and the tail every kernel above falls to.
/// Bits land at `base + at`, so a kernel's tail keeps absolute offsets.
fn scalar_high_bits(hay: &[u8], base: usize, out: &mut BitMap) {
    for (at, &b) in hay.iter().enumerate() {
        if b >= 0x80 {
            out.set(base + at);
        }
    }
}
/// Count occurrences of a single byte in `data`.
///
/// Uses AVX-512 (64 bytes/cycle) or AVX2 (32 bytes/cycle) on x86_64,
/// ARM NEON (16 bytes/cycle) on aarch64, and falls back to scalar counting.
pub fn count_byte(target: u8, data: &[u8]) -> u64 {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            return unsafe { avx512_count_byte(target, data) };
        }
        if crate::detect::avx2() {
            return unsafe { avx2_count_byte(target, data) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_count_byte(target, data) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // Routes SSE2 x86_64 (4-accumulator SAD) and portable targets (64-bit
        // carry-free SWAR) through the in-house multi-tier byte counter.
        crate::memchr::memchr_iter(target, data).count() as u64
    }
}

#[allow(dead_code)]
#[inline]
fn scalar_count_byte(target: u8, data: &[u8]) -> u64 {
    let mut count = 0u64;
    for &b in data {
        if b == target {
            count += 1;
        }
    }
    count
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_count_byte(target: u8, data: &[u8]) -> u64 {
    unsafe {
        let mut count = 0u64;
        let len = data.len();
        let mut i = 0;
        let target_vec = _mm256_set1_epi8(target as i8);
        let zero = _mm256_setzero_si256();

        // Accumulate negated match lanes (-(-1) = +1 per match) across up to 63
        // 128-byte blocks (sum of 4 lanes <= 252 <= 255) before horizontal SAD.
        while i + 128 <= len {
            let mut s0 = zero;
            let mut s1 = zero;
            let mut s2 = zero;
            let mut s3 = zero;
            let mut blocks = 0usize;
            while i + 128 <= len && blocks < 63 {
                let p = data.as_ptr().add(i);
                s0 = _mm256_sub_epi8(
                    s0,
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(p as *const __m256i), target_vec),
                );
                s1 = _mm256_sub_epi8(
                    s1,
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(p.add(32) as *const __m256i), target_vec),
                );
                s2 = _mm256_sub_epi8(
                    s2,
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(p.add(64) as *const __m256i), target_vec),
                );
                s3 = _mm256_sub_epi8(
                    s3,
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(p.add(96) as *const __m256i), target_vec),
                );
                i += 128;
                blocks += 1;
            }
            let sum_01 = _mm256_add_epi8(s0, s1);
            let sum_23 = _mm256_add_epi8(s2, s3);
            let sad = _mm256_sad_epu8(_mm256_add_epi8(sum_01, sum_23), zero);
            let a = _mm256_extract_epi64::<0>(sad) as u64;
            let b = _mm256_extract_epi64::<1>(sad) as u64;
            let c = _mm256_extract_epi64::<2>(sad) as u64;
            let d = _mm256_extract_epi64::<3>(sad) as u64;
            count += a + b + c + d;
        }

        while i + 64 <= len {
            let p = data.as_ptr().add(i);
            let c0 = _mm256_loadu_si256(p as *const __m256i);
            let c1 = _mm256_loadu_si256(p.add(32) as *const __m256i);
            let m0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, target_vec)) as u32;
            let m1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c1, target_vec)) as u32;
            let m01 = (m0 as u64) | ((m1 as u64) << 32);
            count += m01.count_ones() as u64;
            i += 64;
        }

        while i + 32 <= len {
            let chunk = _mm256_loadu_si256(data.as_ptr().add(i) as *const __m256i);
            let eq = _mm256_cmpeq_epi8(chunk, target_vec);
            let mask = _mm256_movemask_epi8(eq) as u32;
            count += mask.count_ones() as u64;
            i += 32;
        }

        while i < len {
            if *data.get_unchecked(i) == target {
                count += 1;
            }
            i += 1;
        }

        count
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_count_byte(target: u8, data: &[u8]) -> u64 {
    unsafe {
        let mut count = 0u64;
        let len = data.len();
        let mut i = 0;
        let target_vec = _mm512_set1_epi8(target as i8);

        while i + 256 <= len {
            let p = data.as_ptr().add(i);
            let c0 = _mm512_loadu_si512(p as *const _);
            let c1 = _mm512_loadu_si512(p.add(64) as *const _);
            let c2 = _mm512_loadu_si512(p.add(128) as *const _);
            let c3 = _mm512_loadu_si512(p.add(192) as *const _);
            let m0 = _mm512_cmpeq_epi8_mask(c0, target_vec);
            let m1 = _mm512_cmpeq_epi8_mask(c1, target_vec);
            let m2 = _mm512_cmpeq_epi8_mask(c2, target_vec);
            let m3 = _mm512_cmpeq_epi8_mask(c3, target_vec);
            count += (m0.count_ones() + m1.count_ones() + m2.count_ones() + m3.count_ones()) as u64;
            i += 256;
        }

        while i + 64 <= len {
            let chunk = _mm512_loadu_si512(data.as_ptr().add(i) as *const _);
            let mask = _mm512_cmpeq_epi8_mask(chunk, target_vec);
            count += mask.count_ones() as u64;
            i += 64;
        }

        while i < len {
            if *data.get_unchecked(i) == target {
                count += 1;
            }
            i += 1;
        }

        count
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_count_byte(target: u8, data: &[u8]) -> u64 {
    unsafe {
        use core::arch::aarch64::*;
        let mut count = 0u64;
        let len = data.len();
        let mut i = 0;
        let target_vec = vdupq_n_u8(target);
        let zero = vdupq_n_u8(0);

        // Accumulate negated equality masks (-(-1) = +1 per matching byte) across
        // 4 independent 16-byte vectors for up to 63 iterations (max 252 <= 255
        // per lane) before a single horizontal sum.
        while i + 64 <= len {
            let mut s0 = zero;
            let mut s1 = zero;
            let mut s2 = zero;
            let mut s3 = zero;
            let mut blocks = 0usize;
            while i + 64 <= len && blocks < 63 {
                let p = data.as_ptr().add(i);
                s0 = vsubq_u8(s0, vceqq_u8(vld1q_u8(p), target_vec));
                s1 = vsubq_u8(s1, vceqq_u8(vld1q_u8(p.add(16)), target_vec));
                s2 = vsubq_u8(s2, vceqq_u8(vld1q_u8(p.add(32)), target_vec));
                s3 = vsubq_u8(s3, vceqq_u8(vld1q_u8(p.add(48)), target_vec));
                i += 64;
                blocks += 1;
            }
            let sum = vaddq_u8(vaddq_u8(s0, s1), vaddq_u8(s2, s3));
            count += vaddlvq_u8(sum) as u64;
        }

        while i + 16 <= len {
            let chunk = vld1q_u8(data.as_ptr().add(i));
            let eq = vceqq_u8(chunk, target_vec);
            let ones = vsubq_u8(zero, eq);
            count += vaddlvq_u8(ones) as u64;
            i += 16;
        }

        while i < len {
            if *data.get_unchecked(i) == target {
                count += 1;
            }
            i += 1;
        }

        count
    }
}

/// AVX-512 vector fill: 64 bytes per iteration directly into a 64-bit mask.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_bits(needles: &[u8; 3], count: usize, hay: &[u8], out: &mut BitMap) {
    unsafe {
        if hay.is_empty() {
            return;
        }
        let n0 = _mm512_set1_epi8(needles[0] as i8);
        let mut i = 0usize;
        // Direct assignment into `BitMap::words[word_idx]` along the same
        // induction variable as `i`: `push64` does the bounds check and the
        // `base / 64` divide on every non-zero chunk, and both are gone when
        // the caller carries its own `word_idx`.
        let out_words = out.words_mut();
        match count {
            1 => {
                let mut word_idx = 0usize;
                while i + 64 <= hay.len() {
                    let v = _mm512_loadu_si512(hay.as_ptr().add(i) as *const _);
                    let m = _mm512_cmpeq_epi8_mask(v, n0);
                    if m != 0 {
                        out_words[word_idx] |= m;
                    }
                    i += 64;
                    word_idx += 1;
                }
            }
            2 => {
                let n1 = _mm512_set1_epi8(needles[1] as i8);
                let mut word_idx = 0usize;
                while i + 64 <= hay.len() {
                    let v = _mm512_loadu_si512(hay.as_ptr().add(i) as *const _);
                    let m = _mm512_cmpeq_epi8_mask(v, n0) | _mm512_cmpeq_epi8_mask(v, n1);
                    if m != 0 {
                        out_words[word_idx] |= m;
                    }
                    i += 64;
                    word_idx += 1;
                }
            }
            _ => {
                let n1 = _mm512_set1_epi8(needles[1] as i8);
                let n2 = _mm512_set1_epi8(needles[2] as i8);
                let mut word_idx = 0usize;
                while i + 64 <= hay.len() {
                    let v = _mm512_loadu_si512(hay.as_ptr().add(i) as *const _);
                    let m = _mm512_cmpeq_epi8_mask(v, n0)
                        | _mm512_cmpeq_epi8_mask(v, n1)
                        | _mm512_cmpeq_epi8_mask(v, n2);
                    if m != 0 {
                        out_words[word_idx] |= m;
                    }
                    i += 64;
                    word_idx += 1;
                }
            }
        }
        for (k, &b) in hay[i..].iter().enumerate() {
            if needles[..count].contains(&b) {
                out.set(i + k);
            }
        }
    }
}

/// The vector fill: one `cmpeq` per needle, ORed, `movemask`ed, ORed into the
/// map -- 64 bytes per iteration and no per-match work at all.
///
/// # Safety
///
/// The caller must have established that the CPU supports AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_bits(needles: &[u8; 3], count: usize, hay: &[u8], out: &mut BitMap) {
    unsafe {
        if hay.is_empty() {
            return;
        }
        let n0 = _mm256_set1_epi8(needles[0] as i8);
        let mut i = 0usize;
        // Direct assignment into `BitMap::words[word_idx]`, with `word_idx`
        // walking the same `+1` induction as `i += 64`. `push64` divides by
        // 64 and bounds-checks on every non-zero chunk; the caller has
        // both numbers already, so the cost folds away.
        let out_words = out.words_mut();
        match count {
            1 => {
                let mut word_idx = 0usize;
                while i + 64 <= hay.len() {
                    let v0 = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
                    let v1 = _mm256_loadu_si256(hay.as_ptr().add(i + 32) as *const __m256i);
                    let m0 = _mm256_cmpeq_epi8(v0, n0);
                    let m1 = _mm256_cmpeq_epi8(v1, n0);
                    let b0 = _mm256_movemask_epi8(m0) as u32;
                    let b1 = _mm256_movemask_epi8(m1) as u32;
                    let word = (b0 as u64) | ((b1 as u64) << 32);
                    if word != 0 {
                        out_words[word_idx] |= word;
                    }
                    i += 64;
                    word_idx += 1;
                }
                if i + LANES <= hay.len() {
                    let v = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
                    let m = _mm256_cmpeq_epi8(v, n0);
                    let bits = _mm256_movemask_epi8(m) as u32;
                    if bits != 0 {
                        out.push32(i, bits);
                    }
                    i += LANES;
                }
            }
            2 => {
                let n1 = _mm256_set1_epi8(needles[1] as i8);
                let mut word_idx = 0usize;
                while i + 64 <= hay.len() {
                    let v0 = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
                    let v1 = _mm256_loadu_si256(hay.as_ptr().add(i + 32) as *const __m256i);
                    let m0 = _mm256_or_si256(_mm256_cmpeq_epi8(v0, n0), _mm256_cmpeq_epi8(v0, n1));
                    let m1 = _mm256_or_si256(_mm256_cmpeq_epi8(v1, n0), _mm256_cmpeq_epi8(v1, n1));
                    let b0 = _mm256_movemask_epi8(m0) as u32;
                    let b1 = _mm256_movemask_epi8(m1) as u32;
                    let word = (b0 as u64) | ((b1 as u64) << 32);
                    if word != 0 {
                        out_words[word_idx] |= word;
                    }
                    i += 64;
                    word_idx += 1;
                }
                if i + LANES <= hay.len() {
                    let v = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
                    let m = _mm256_or_si256(_mm256_cmpeq_epi8(v, n0), _mm256_cmpeq_epi8(v, n1));
                    let bits = _mm256_movemask_epi8(m) as u32;
                    if bits != 0 {
                        out.push32(i, bits);
                    }
                    i += LANES;
                }
            }
            _ => {
                let n1 = _mm256_set1_epi8(needles[1] as i8);
                let n2 = _mm256_set1_epi8(needles[2] as i8);
                let mut word_idx = 0usize;
                while i + 64 <= hay.len() {
                    let v0 = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
                    let v1 = _mm256_loadu_si256(hay.as_ptr().add(i + 32) as *const __m256i);
                    let m0 = _mm256_or_si256(
                        _mm256_or_si256(_mm256_cmpeq_epi8(v0, n0), _mm256_cmpeq_epi8(v0, n1)),
                        _mm256_cmpeq_epi8(v0, n2),
                    );
                    let m1 = _mm256_or_si256(
                        _mm256_or_si256(_mm256_cmpeq_epi8(v1, n0), _mm256_cmpeq_epi8(v1, n1)),
                        _mm256_cmpeq_epi8(v1, n2),
                    );
                    let b0 = _mm256_movemask_epi8(m0) as u32;
                    let b1 = _mm256_movemask_epi8(m1) as u32;
                    let word = (b0 as u64) | ((b1 as u64) << 32);
                    if word != 0 {
                        out_words[word_idx] |= word;
                    }
                    i += 64;
                    word_idx += 1;
                }
                if i + LANES <= hay.len() {
                    let v = _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i);
                    let m = _mm256_or_si256(
                        _mm256_or_si256(_mm256_cmpeq_epi8(v, n0), _mm256_cmpeq_epi8(v, n1)),
                        _mm256_cmpeq_epi8(v, n2),
                    );
                    let bits = _mm256_movemask_epi8(m) as u32;
                    if bits != 0 {
                        out.push32(i, bits);
                    }
                    i += LANES;
                }
            }
        }
        for (k, &b) in hay[i..].iter().enumerate() {
            if needles[..count].contains(&b) {
                out.set(i + k);
            }
        }
    }
}

/// ARM NEON vector fill: 16 bytes per iteration.
#[cfg(target_arch = "aarch64")]
unsafe fn neon_bits(needles: &[u8; 3], count: usize, hay: &[u8], out: &mut BitMap) {
    use core::arch::aarch64::*;
    if hay.is_empty() {
        return;
    }
    unsafe {
        let n0 = vdupq_n_u8(needles[0]);
        let n1 = vdupq_n_u8(needles[1]);
        let n2 = vdupq_n_u8(needles[2]);
        let mut i = 0usize;
        while i + 16 <= hay.len() {
            let v = vld1q_u8(hay.as_ptr().add(i));
            let mut m = vceqq_u8(v, n0);
            if count >= 2 {
                m = vorrq_u8(m, vceqq_u8(v, n1));
            }
            if count >= 3 {
                m = vorrq_u8(m, vceqq_u8(v, n2));
            }
            if vmaxvq_u8(m) != 0 {
                out.push16(i, neon_movemask_16(m));
            }
            i += 16;
        }
        for (k, &b) in hay[i..].iter().enumerate() {
            if needles[..count].contains(&b) {
                out.set(i + k);
            }
        }
    }
}

/// Pick the second byte offset `k` in `1..needle.len()` for paired SIMD scanning.
#[inline]
pub fn k_for_pair(needle: &[u8]) -> usize {
    if needle.len() <= 2 {
        return 1;
    }
    let limit = (needle.len() - 1).min(15);
    let mut best_k = 1;
    let mut best_rank = super::frequency::rank(needle[1]);
    for (k, &b) in needle.iter().enumerate().take(limit + 1).skip(2) {
        let r = super::frequency::rank(b);
        if r < best_rank {
            best_rank = r;
            best_k = k;
        }
    }
    best_k
}

/// Multi-byte paired-byte SIMD candidate/match offset scanner.
///
/// Tests two bytes simultaneously (offset 0 and rarest offset `k`) in 32-byte chunks
/// (or 64 bytes with AVX-512), pruning over 99.9% of blocks in a single instruction.
pub fn pair_offsets(needle: &[u8], hay: &[u8], out: &mut Vec<usize>) {
    if needle.len() < 2 || hay.len() < needle.len() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if let Some(pair) = super::frequency::rarest_pair(needle) {
            if crate::detect::avx512bw() {
                unsafe { avx512_pair_offsets(needle, pair, hay, out) };
                return;
            }
            if crate::detect::avx2() {
                unsafe { avx2_pair_offsets(needle, pair, hay, out) };
                return;
            }
        }
    }
    let k = k_for_pair(needle);
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_pair_offsets(needle, k, hay, out) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scalar_pair_offsets(needle, k, hay, out);
    }
}

/// Multi-byte paired-byte SIMD bit scanner into [`BitMap`].
pub fn pair_bits(needle: &[u8], hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    if needle.len() < 2 || hay.len() < needle.len() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if let Some(pair) = super::frequency::rarest_pair(needle) {
            if crate::detect::avx512bw() {
                unsafe { avx512_pair_bits(needle, pair, hay, out) };
                return;
            }
            if crate::detect::avx2() {
                unsafe { avx2_pair_bits(needle, pair, hay, out) };
                return;
            }
        }
    }
    let k = k_for_pair(needle);
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { neon_pair_bits(needle, k, hay, out) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scalar_pair_bits(needle, k, hay, out);
    }
}

/// Cached SIMD tier for `pair_find_with` / `pair_rfind_with`.
#[inline]
pub(crate) fn pair_tier() -> u8 {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            3
        } else if crate::detect::avx2() {
            2
        } else {
            1
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        1
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "aarch64"
    )))]
    {
        0
    }
}

#[inline]
pub(crate) fn pair_find_with(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
    tier: u8,
) -> Option<usize> {
    if needle.len() < 2 || hay.len() < needle.len() {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let hi = pair.first.max(pair.second);
        let hlen = hay.len();
        if tier >= 3 && hlen >= hi + 64 {
            unsafe { avx512_pair_find(needle, pair, hay) }
        } else if tier >= 2 && hlen >= hi + 32 {
            unsafe { avx2_pair_find(needle, pair, hay) }
        } else if tier >= 1 && hlen >= hi + 16 {
            unsafe { sse2_pair_find(needle, pair, hay) }
        } else {
            portable_pair_find(needle, pair, hay)
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if tier >= 1 && hay.len() >= pair.first.max(pair.second) + 16 {
            unsafe { neon_pair_find(needle, pair, hay) }
        } else {
            portable_pair_find(needle, pair, hay)
        }
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "aarch64"
    )))]
    {
        let _ = tier;
        portable_pair_find(needle, pair, hay)
    }
}

#[inline]
pub(crate) fn pair_rfind_with(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
    tier: u8,
) -> Option<usize> {
    if needle.len() < 2 || hay.len() < needle.len() {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let span = hay.len() - needle.len() + 1;
        if tier >= 3 && span >= 64 {
            unsafe { avx512_pair_rfind(needle, pair, hay) }
        } else if tier >= 2 && span >= 32 {
            unsafe { avx2_pair_rfind(needle, pair, hay) }
        } else if tier >= 1 && span >= 16 {
            unsafe { sse2_pair_rfind(needle, pair, hay) }
        } else {
            portable_pair_rfind(needle, pair, hay)
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if tier >= 1 && hay.len() - needle.len() + 1 >= 16 {
            unsafe { neon_pair_rfind(needle, pair, hay) }
        } else {
            portable_pair_rfind(needle, pair, hay)
        }
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "aarch64"
    )))]
    {
        let _ = tier;
        portable_pair_rfind(needle, pair, hay)
    }
}

/// First occurrence of `needle` (`len >= 2`) in `hay`, probing its two rarest bytes
/// via [`super::frequency::rarest_pair`].
pub fn pair_find(needle: &[u8], hay: &[u8]) -> Option<usize> {
    if needle.len() < 2 || hay.len() < needle.len() {
        return None;
    }
    let pair = super::frequency::rarest_pair(needle)?;
    pair_find_with(needle, pair, hay, pair_tier())
}

/// Last occurrence of `needle` (`len >= 2`) in `hay` via reverse paired-byte SIMD scan.
pub fn pair_rfind(needle: &[u8], hay: &[u8]) -> Option<usize> {
    if needle.len() < 2 || hay.len() < needle.len() {
        return None;
    }
    let pair = super::frequency::rarest_pair(needle)?;
    pair_rfind_with(needle, pair, hay, pair_tier())
}

/// Outcome of [`pair_find_or_byte`]: whichever of `needle` or `stop` occurs
/// first in `hay`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairOrByte {
    /// Neither `needle` nor `stop` occurs in `hay`.
    Neither,
    /// `needle` occurs at `pos`, and `stop` does not occur anywhere in `hay[..pos]`.
    Needle(usize),
    /// `stop` occurs at `pos`, and no occurrence of `needle` starts in `hay[..pos]`.
    Byte(usize),
}

/// Single-pass fused search for the earliest occurrence of `needle` or `stop`
/// in `hay`.
///
/// Designed for whole-slice fast-skip in `Searcher::search_windows` and
/// `Searcher::search_slice`: checks the needle's rarest byte pair AND the
/// binary sentinel byte in one SIMD pass over memory without touching bitmaps.
pub fn pair_find_or_byte(needle: &[u8], stop: u8, hay: &[u8]) -> PairOrByte {
    if needle.is_empty() {
        return PairOrByte::Needle(0);
    }
    if hay.is_empty() {
        return PairOrByte::Neither;
    }
    if needle.len() == 1 {
        let b0 = needle[0];
        if b0 == stop {
            return crate::memchr::memchr(stop, hay).map_or(PairOrByte::Neither, PairOrByte::Byte);
        }
        return match crate::memchr::memchr2(b0, stop, hay) {
            None => PairOrByte::Neither,
            Some(p) if hay[p] == stop => PairOrByte::Byte(p),
            Some(p) => PairOrByte::Needle(p),
        };
    }
    if hay.len() < needle.len() {
        return crate::memchr::memchr(stop, hay).map_or(PairOrByte::Neither, PairOrByte::Byte);
    }
    let Some(pair) = super::frequency::rarest_pair(needle) else {
        return portable_pair_find_or_byte(needle, stop, hay);
    };
    let tier = pair_tier();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 3 && hay.len() >= hi + 64 {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_pair_find_or_byte(needle, pair, stop, hay) };
        }
        if tier >= 2 && hay.len() >= hi + 32 {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_pair_find_or_byte(needle, pair, stop, hay) };
        }
        let _ = tier;
        portable_pair_find_or_byte(needle, stop, hay)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 1 && hay.len() >= hi + 16 {
            // SAFETY: NEON is mandatory on AArch64.
            return unsafe { neon_pair_find_or_byte(needle, pair, stop, hay) };
        }
        portable_pair_find_or_byte(needle, stop, hay)
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "aarch64"
    )))]
    {
        let _ = (pair, tier);
        portable_pair_find_or_byte(needle, stop, hay)
    }
}

/// Portable two-step fallback for [`pair_find_or_byte`].
fn portable_pair_find_or_byte(needle: &[u8], stop: u8, hay: &[u8]) -> PairOrByte {
    if needle.is_empty() {
        return PairOrByte::Needle(0);
    }
    if needle.len() == 1 {
        let b0 = needle[0];
        if b0 == stop {
            return crate::memchr::memchr(stop, hay).map_or(PairOrByte::Neither, PairOrByte::Byte);
        }
        return match crate::memchr::memchr2(b0, stop, hay) {
            None => PairOrByte::Neither,
            Some(p) if hay[p] == stop => PairOrByte::Byte(p),
            Some(p) => PairOrByte::Needle(p),
        };
    }
    match crate::memchr::memchr(stop, hay) {
        Some(b) => {
            // Any needle starting strictly before `b` finishes at most at
            // `(b - 1) + needle.len() - 1 < b + needle.len() - 1`.
            let prefix_end = b.saturating_add(needle.len() - 1).min(hay.len());
            match pair_find(needle, &hay[..prefix_end]) {
                Some(n) if n < b => PairOrByte::Needle(n),
                _ => PairOrByte::Byte(b),
            }
        }
        None => pair_find(needle, hay).map_or(PairOrByte::Neither, PairOrByte::Needle),
    }
}

/// Scalar oracle for [`pair_find_or_byte`].
#[allow(dead_code)]
fn scalar_pair_find_or_byte(needle: &[u8], stop: u8, hay: &[u8]) -> PairOrByte {
    if needle.is_empty() {
        return PairOrByte::Needle(0);
    }
    let len = needle.len();
    for s in 0..hay.len() {
        if hay[s] == stop {
            return PairOrByte::Byte(s);
        }
        if s + len <= hay.len() && &hay[s..s + len] == needle {
            return PairOrByte::Needle(s);
        }
    }
    PairOrByte::Neither
}

/// AVX-512BW fused pair + stop-byte scan (2x unrolled, 128 B/iter).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_find_or_byte(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    hay: &[u8],
) -> PairOrByte {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm512_set1_epi8(needle[i] as i8);
        let vj = _mm512_set1_epi8(needle[j] as i8);
        let vs = _mm512_set1_epi8(stop as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;

        // 4x unrolled bulk loop (256 B/iter) when `stop == 0` using `vpminub`
        // reduction so NUL detection across 256 bytes costs 1 single compare.
        if stop == 0
            && let Some(fit4) = hay.len().checked_sub(hi + 256)
        {
            let max4 = start.add(fit4 + 1);
            while cur < max4 {
                let p0 = cur;
                let p1 = cur.add(64);
                let p2 = cur.add(128);
                let p3 = cur.add(192);
                let c0_0 = _mm512_loadu_si512(p0 as *const _);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let c0_2 = _mm512_loadu_si512(p2 as *const _);
                let c0_3 = _mm512_loadu_si512(p3 as *const _);
                let ci0 = if i == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(p0.add(i) as *const _)
                };
                let cj0 = if j == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(p0.add(j) as *const _)
                };
                let pm0 = _mm512_cmpeq_epi8_mask(ci0, vi) & _mm512_cmpeq_epi8_mask(cj0, vj);

                let ci1 = if i == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(i) as *const _)
                };
                let cj1 = if j == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(j) as *const _)
                };
                let pm1 = _mm512_cmpeq_epi8_mask(ci1, vi) & _mm512_cmpeq_epi8_mask(cj1, vj);

                let ci2 = if i == 0 {
                    c0_2
                } else {
                    _mm512_loadu_si512(p2.add(i) as *const _)
                };
                let cj2 = if j == 0 {
                    c0_2
                } else {
                    _mm512_loadu_si512(p2.add(j) as *const _)
                };
                let pm2 = _mm512_cmpeq_epi8_mask(ci2, vi) & _mm512_cmpeq_epi8_mask(cj2, vj);

                let ci3 = if i == 0 {
                    c0_3
                } else {
                    _mm512_loadu_si512(p3.add(i) as *const _)
                };
                let cj3 = if j == 0 {
                    c0_3
                } else {
                    _mm512_loadu_si512(p3.add(j) as *const _)
                };
                let pm3 = _mm512_cmpeq_epi8_mask(ci3, vi) & _mm512_cmpeq_epi8_mask(cj3, vj);

                let min0123 =
                    _mm512_min_epu8(_mm512_min_epu8(c0_0, c0_1), _mm512_min_epu8(c0_2, c0_3));
                let any_nul = _mm512_cmpeq_epi8_mask(min0123, vs);

                if (pm0 | pm1 | pm2 | pm3 | any_nul) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    let bm0 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_0, vs)
                    } else {
                        0
                    };
                    let bm1 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_1, vs)
                    } else {
                        0
                    };
                    let bm2 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_2, vs)
                    } else {
                        0
                    };
                    let bm3 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_3, vs)
                    } else {
                        0
                    };
                    for (sub, p, mut pm, bm) in [
                        (0usize, p0, pm0, bm0),
                        (64, p1, pm1, bm1),
                        (128, p2, pm2, bm2),
                        (192, p3, pm3, bm3),
                    ] {
                        let base = base0 + sub;
                        let b_bit = if bm != 0 {
                            bm.trailing_zeros() as usize
                        } else {
                            64
                        };
                        while pm != 0 {
                            let bit = pm.trailing_zeros() as usize;
                            if bit >= b_bit {
                                break;
                            }
                            let cand = base + bit;
                            if cand <= limit && needle_at(nptr, p.add(bit), len) {
                                return PairOrByte::Needle(cand);
                            }
                            pm &= pm - 1;
                        }
                        if bm != 0 {
                            return PairOrByte::Byte(base + b_bit);
                        }
                    }
                }
                cur = cur.add(256);
            }
        }

        if let Some(fit2) = hay.len().checked_sub(hi + 128) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let c0_0 = _mm512_loadu_si512(cur as *const _);
                let bm0 = _mm512_cmpeq_epi8_mask(c0_0, vs);
                let ci0 = if i == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(cur.add(i) as *const _)
                };
                let cj0 = if j == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(cur.add(j) as *const _)
                };
                let mut pm0 = _mm512_cmpeq_epi8_mask(ci0, vi) & _mm512_cmpeq_epi8_mask(cj0, vj);

                let p1 = cur.add(64);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let bm1 = _mm512_cmpeq_epi8_mask(c0_1, vs);
                let ci1 = if i == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(i) as *const _)
                };
                let cj1 = if j == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(j) as *const _)
                };
                let mut pm1 = _mm512_cmpeq_epi8_mask(ci1, vi) & _mm512_cmpeq_epi8_mask(cj1, vj);

                if (pm0 | bm0 | pm1 | bm1) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    let b_bit0 = if bm0 != 0 {
                        bm0.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm0 != 0 {
                        let bit = pm0.trailing_zeros() as usize;
                        if bit >= b_bit0 {
                            break;
                        }
                        let cand = base0 + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm0 &= pm0 - 1;
                    }
                    if bm0 != 0 {
                        return PairOrByte::Byte(base0 + b_bit0);
                    }

                    let base1 = base0 + 64;
                    let b_bit1 = if bm1 != 0 {
                        bm1.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm1 != 0 {
                        let bit = pm1.trailing_zeros() as usize;
                        if bit >= b_bit1 {
                            break;
                        }
                        let cand = base1 + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm1 &= pm1 - 1;
                    }
                    if bm1 != 0 {
                        return PairOrByte::Byte(base1 + b_bit1);
                    }
                }
                cur = cur.add(128);
            }
        }

        if let Some(fit) = hay.len().checked_sub(hi + 64) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm512_loadu_si512(cur as *const _);
                let bm = _mm512_cmpeq_epi8_mask(c0, vs);
                let ci = if i == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(cur.add(i) as *const _)
                };
                let cj = if j == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(cur.add(j) as *const _)
                };
                let mut pm = _mm512_cmpeq_epi8_mask(ci, vi) & _mm512_cmpeq_epi8_mask(cj, vj);

                if (pm | bm) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        return PairOrByte::Byte(base + b_bit);
                    }
                }
                cur = cur.add(64);
            }
        }

        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s < hay.len() {
            if *hptr.add(s) == stop {
                return PairOrByte::Byte(s);
            }
            if s <= limit
                && *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return PairOrByte::Needle(s);
            }
            s += 1;
        }
        PairOrByte::Neither
    }
}

/// AVX2 fused pair + stop-byte scan (2x unrolled, 64 B/iter).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_find_or_byte(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    hay: &[u8],
) -> PairOrByte {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm256_set1_epi8(needle[i] as i8);
        let vj = _mm256_set1_epi8(needle[j] as i8);
        let vs = _mm256_set1_epi8(stop as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;

        if let Some(fit2) = hay.len().checked_sub(hi + 64) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let c0_0 = _mm256_loadu_si256(cur as *const __m256i);
                let b0 = _mm256_cmpeq_epi8(c0_0, vs);
                let ci0 = if i == 0 {
                    c0_0
                } else {
                    _mm256_loadu_si256(cur.add(i) as *const __m256i)
                };
                let cj0 = if j == 0 {
                    c0_0
                } else {
                    _mm256_loadu_si256(cur.add(j) as *const __m256i)
                };
                let eq0 = _mm256_and_si256(_mm256_cmpeq_epi8(ci0, vi), _mm256_cmpeq_epi8(cj0, vj));

                let p1 = cur.add(32);
                let c0_1 = _mm256_loadu_si256(p1 as *const __m256i);
                let b1 = _mm256_cmpeq_epi8(c0_1, vs);
                let ci1 = if i == 0 {
                    c0_1
                } else {
                    _mm256_loadu_si256(p1.add(i) as *const __m256i)
                };
                let cj1 = if j == 0 {
                    c0_1
                } else {
                    _mm256_loadu_si256(p1.add(j) as *const __m256i)
                };
                let eq1 = _mm256_and_si256(_mm256_cmpeq_epi8(ci1, vi), _mm256_cmpeq_epi8(cj1, vj));

                let any = _mm256_or_si256(_mm256_or_si256(eq0, b0), _mm256_or_si256(eq1, b1));
                if _mm256_movemask_epi8(any) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    let bm0 = _mm256_movemask_epi8(b0) as u32;
                    let mut pm0 = _mm256_movemask_epi8(eq0) as u32;
                    let b_bit0 = if bm0 != 0 {
                        bm0.trailing_zeros() as usize
                    } else {
                        32
                    };
                    while pm0 != 0 {
                        let bit = pm0.trailing_zeros() as usize;
                        if bit >= b_bit0 {
                            break;
                        }
                        let cand = base0 + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm0 &= pm0 - 1;
                    }
                    if bm0 != 0 {
                        return PairOrByte::Byte(base0 + b_bit0);
                    }

                    let base1 = base0 + 32;
                    let bm1 = _mm256_movemask_epi8(b1) as u32;
                    let mut pm1 = _mm256_movemask_epi8(eq1) as u32;
                    let b_bit1 = if bm1 != 0 {
                        bm1.trailing_zeros() as usize
                    } else {
                        32
                    };
                    while pm1 != 0 {
                        let bit = pm1.trailing_zeros() as usize;
                        if bit >= b_bit1 {
                            break;
                        }
                        let cand = base1 + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm1 &= pm1 - 1;
                    }
                    if bm1 != 0 {
                        return PairOrByte::Byte(base1 + b_bit1);
                    }
                }
                cur = cur.add(64);
            }
        }

        if let Some(fit) = hay.len().checked_sub(hi + 32) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm256_loadu_si256(cur as *const __m256i);
                let b0 = _mm256_cmpeq_epi8(c0, vs);
                let ci = if i == 0 {
                    c0
                } else {
                    _mm256_loadu_si256(cur.add(i) as *const __m256i)
                };
                let cj = if j == 0 {
                    c0
                } else {
                    _mm256_loadu_si256(cur.add(j) as *const __m256i)
                };
                let eq = _mm256_and_si256(_mm256_cmpeq_epi8(ci, vi), _mm256_cmpeq_epi8(cj, vj));
                if _mm256_movemask_epi8(_mm256_or_si256(eq, b0)) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let bm = _mm256_movemask_epi8(b0) as u32;
                    let mut pm = _mm256_movemask_epi8(eq) as u32;
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        32
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        return PairOrByte::Byte(base + b_bit);
                    }
                }
                cur = cur.add(32);
            }
        }

        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s < hay.len() {
            if *hptr.add(s) == stop {
                return PairOrByte::Byte(s);
            }
            if s <= limit
                && *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return PairOrByte::Needle(s);
            }
            s += 1;
        }
        PairOrByte::Neither
    }
}

/// NEON fused pair + stop-byte scan (16 B/iter).
#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_find_or_byte(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    hay: &[u8],
) -> PairOrByte {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = vdupq_n_u8(needle[i]);
        let vj = vdupq_n_u8(needle[j]);
        let vs = vdupq_n_u8(stop);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        if let Some(fit) = hay.len().checked_sub(hi + 16) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = vld1q_u8(cur);
                let b0 = vceqq_u8(c0, vs);
                let ci = if i == 0 { c0 } else { vld1q_u8(cur.add(i)) };
                let cj = if j == 0 { c0 } else { vld1q_u8(cur.add(j)) };
                let eq = vandq_u8(vceqq_u8(ci, vi), vceqq_u8(cj, vj));
                if vmaxvq_u8(vorrq_u8(eq, b0)) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let bm = neon_movemask_16(b0);
                    let mut pm = neon_movemask_16(eq);
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        16
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        return PairOrByte::Byte(base + b_bit);
                    }
                }
                cur = cur.add(16);
            }
        }

        let mut s = cur.offset_from(start) as usize;
        while s < hay.len() {
            if *start.add(s) == stop {
                return PairOrByte::Byte(s);
            }
            if s <= limit
                && *nptr.add(i) == *start.add(s + i)
                && *nptr.add(j) == *start.add(s + j)
                && needle_at(nptr, start.add(s), len)
            {
                return PairOrByte::Needle(s);
            }
            s += 1;
        }
        PairOrByte::Neither
    }
}

/// Like [`pair_find`], and simultaneously counts `term` bytes strictly before
/// the returned match offset in the same SIMD pass (zero second memory pass).
/// On `None`, returns `(None, count_byte(term, hay))` so callers skipping an
/// empty buffer get its exact line count from the same single pass.
pub fn pair_find_counting(needle: &[u8], term: u8, hay: &[u8]) -> (Option<usize>, u64) {
    if needle.len() < 2 || hay.len() < needle.len() {
        return (None, count_byte(term, hay));
    }
    let Some(pair) = super::frequency::rarest_pair(needle) else {
        return (None, count_byte(term, hay));
    };
    let tier = pair_tier();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 3 && hay.len() >= hi + 64 {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_pair_find_counting(needle, pair, term, hay) };
        }
        if tier >= 2 && hay.len() >= hi + 32 {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_pair_find_counting(needle, pair, term, hay) };
        }
    }
    let _ = (pair, tier);
    match pair_find(needle, hay) {
        Some(pos) => (Some(pos), count_byte(term, &hay[..pos])),
        None => (None, count_byte(term, hay)),
    }
}

/// Like [`pair_find_or_byte`], and simultaneously counts `term` bytes strictly
/// before the returned match or stop-byte offset in the same SIMD pass.
pub fn pair_find_or_byte_counting(
    needle: &[u8],
    stop: u8,
    term: u8,
    hay: &[u8],
) -> (PairOrByte, u64) {
    if needle.len() < 2 || hay.len() < needle.len() {
        let res = pair_find_or_byte(needle, stop, hay);
        let nl = match res {
            PairOrByte::Needle(p) | PairOrByte::Byte(p) => count_byte(term, &hay[..p]),
            PairOrByte::Neither => 0,
        };
        return (res, nl);
    }
    let Some(pair) = super::frequency::rarest_pair(needle) else {
        let res = portable_pair_find_or_byte(needle, stop, hay);
        let nl = match res {
            PairOrByte::Needle(p) | PairOrByte::Byte(p) => count_byte(term, &hay[..p]),
            PairOrByte::Neither => 0,
        };
        return (res, nl);
    };
    let tier = pair_tier();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 3 && hay.len() >= hi + 64 {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_pair_find_or_byte_counting(needle, pair, stop, term, hay) };
        }
        if tier >= 2 && hay.len() >= hi + 32 {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_pair_find_or_byte_counting(needle, pair, stop, term, hay) };
        }
    }
    let _ = (pair, tier);
    let res = pair_find_or_byte(needle, stop, hay);
    let nl = match res {
        PairOrByte::Needle(p) | PairOrByte::Byte(p) => count_byte(term, &hay[..p]),
        PairOrByte::Neither => 0,
    };
    (res, nl)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_find_counting(
    needle: &[u8],
    pair: super::frequency::RarePair,
    term: u8,
    hay: &[u8],
) -> (Option<usize>, u64) {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm512_set1_epi8(needle[i] as i8);
        let vj = _mm512_set1_epi8(needle[j] as i8);
        let vt = _mm512_set1_epi8(term as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        let mut nl = 0u64;

        if let Some(fit2) = hay.len().checked_sub(hi + 128) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let c0_0 = _mm512_loadu_si512(cur as *const _);
                let tm0 = _mm512_cmpeq_epi8_mask(c0_0, vt);
                let ci0 = if i == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(cur.add(i) as *const _)
                };
                let cj0 = if j == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(cur.add(j) as *const _)
                };
                let mut pm0 = _mm512_cmpeq_epi8_mask(ci0, vi) & _mm512_cmpeq_epi8_mask(cj0, vj);

                let p1 = cur.add(64);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let tm1 = _mm512_cmpeq_epi8_mask(c0_1, vt);
                let ci1 = if i == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(i) as *const _)
                };
                let cj1 = if j == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(j) as *const _)
                };
                let mut pm1 = _mm512_cmpeq_epi8_mask(ci1, vi) & _mm512_cmpeq_epi8_mask(cj1, vj);

                if (pm0 | pm1) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    while pm0 != 0 {
                        let bit = pm0.trailing_zeros() as usize;
                        let cand = base0 + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            let pre = (tm0 & ((1u64 << bit) - 1)).count_ones() as u64;
                            return (Some(cand), nl + pre);
                        }
                        pm0 &= pm0 - 1;
                    }
                    nl += tm0.count_ones() as u64;
                    let base1 = base0 + 64;
                    while pm1 != 0 {
                        let bit = pm1.trailing_zeros() as usize;
                        let cand = base1 + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            let pre = (tm1 & ((1u64 << bit) - 1)).count_ones() as u64;
                            return (Some(cand), nl + pre);
                        }
                        pm1 &= pm1 - 1;
                    }
                    nl += tm1.count_ones() as u64;
                } else {
                    nl += tm0.count_ones() as u64 + tm1.count_ones() as u64;
                }
                cur = cur.add(128);
            }
        }
        if let Some(fit) = hay.len().checked_sub(hi + 64) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm512_loadu_si512(cur as *const _);
                let tm = _mm512_cmpeq_epi8_mask(c0, vt);
                let ci = if i == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(cur.add(i) as *const _)
                };
                let cj = if j == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(cur.add(j) as *const _)
                };
                let mut pm = _mm512_cmpeq_epi8_mask(ci, vi) & _mm512_cmpeq_epi8_mask(cj, vj);
                if pm != 0 {
                    let base = cur.offset_from(start) as usize;
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            let pre = (tm & ((1u64 << bit) - 1)).count_ones() as u64;
                            return (Some(cand), nl + pre);
                        }
                        pm &= pm - 1;
                    }
                }
                nl += tm.count_ones() as u64;
                cur = cur.add(64);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s <= limit {
            if *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return (Some(s), nl);
            }
            if *hptr.add(s) == term {
                nl += 1;
            }
            s += 1;
        }
        while s < hay.len() {
            if *hptr.add(s) == term {
                nl += 1;
            }
            s += 1;
        }
        (None, nl)
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_find_counting(
    needle: &[u8],
    pair: super::frequency::RarePair,
    term: u8,
    hay: &[u8],
) -> (Option<usize>, u64) {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm256_set1_epi8(needle[i] as i8);
        let vj = _mm256_set1_epi8(needle[j] as i8);
        let vt = _mm256_set1_epi8(term as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        let mut nl = 0u64;

        if let Some(fit) = hay.len().checked_sub(hi + 32) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm256_loadu_si256(cur as *const __m256i);
                let tm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
                let ci = if i == 0 {
                    c0
                } else {
                    _mm256_loadu_si256(cur.add(i) as *const __m256i)
                };
                let cj = if j == 0 {
                    c0
                } else {
                    _mm256_loadu_si256(cur.add(j) as *const __m256i)
                };
                let mut pm = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(ci, vi),
                    _mm256_cmpeq_epi8(cj, vj),
                )) as u32;
                if pm != 0 {
                    let base = cur.offset_from(start) as usize;
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            let pre = (tm & ((1u32 << bit) - 1)).count_ones() as u64;
                            return (Some(cand), nl + pre);
                        }
                        pm &= pm - 1;
                    }
                }
                nl += tm.count_ones() as u64;
                cur = cur.add(32);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s <= limit {
            if *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return (Some(s), nl);
            }
            if *hptr.add(s) == term {
                nl += 1;
            }
            s += 1;
        }
        while s < hay.len() {
            if *hptr.add(s) == term {
                nl += 1;
            }
            s += 1;
        }
        (None, nl)
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_find_or_byte_counting(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    term: u8,
    hay: &[u8],
) -> (PairOrByte, u64) {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm512_set1_epi8(needle[i] as i8);
        let vj = _mm512_set1_epi8(needle[j] as i8);
        let vs = _mm512_set1_epi8(stop as i8);
        let vt = _mm512_set1_epi8(term as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        let mut nl = 0u64;

        if let Some(fit2) = hay.len().checked_sub(hi + 128) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let c0_0 = _mm512_loadu_si512(cur as *const _);
                let bm0 = _mm512_cmpeq_epi8_mask(c0_0, vs);
                let tm0 = _mm512_cmpeq_epi8_mask(c0_0, vt);
                let ci0 = if i == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(cur.add(i) as *const _)
                };
                let cj0 = if j == 0 {
                    c0_0
                } else {
                    _mm512_loadu_si512(cur.add(j) as *const _)
                };
                let mut pm0 = _mm512_cmpeq_epi8_mask(ci0, vi) & _mm512_cmpeq_epi8_mask(cj0, vj);

                let p1 = cur.add(64);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let bm1 = _mm512_cmpeq_epi8_mask(c0_1, vs);
                let tm1 = _mm512_cmpeq_epi8_mask(c0_1, vt);
                let ci1 = if i == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(i) as *const _)
                };
                let cj1 = if j == 0 {
                    c0_1
                } else {
                    _mm512_loadu_si512(p1.add(j) as *const _)
                };
                let mut pm1 = _mm512_cmpeq_epi8_mask(ci1, vi) & _mm512_cmpeq_epi8_mask(cj1, vj);

                if (pm0 | bm0 | pm1 | bm1) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    let b_bit0 = if bm0 != 0 {
                        bm0.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm0 != 0 {
                        let bit = pm0.trailing_zeros() as usize;
                        if bit >= b_bit0 {
                            break;
                        }
                        let cand = base0 + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            let pre = (tm0 & ((1u64 << bit) - 1)).count_ones() as u64;
                            return (PairOrByte::Needle(cand), nl + pre);
                        }
                        pm0 &= pm0 - 1;
                    }
                    if bm0 != 0 {
                        let pre = (tm0 & ((1u64 << b_bit0) - 1)).count_ones() as u64;
                        return (PairOrByte::Byte(base0 + b_bit0), nl + pre);
                    }
                    nl += tm0.count_ones() as u64;

                    let base1 = base0 + 64;
                    let b_bit1 = if bm1 != 0 {
                        bm1.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm1 != 0 {
                        let bit = pm1.trailing_zeros() as usize;
                        if bit >= b_bit1 {
                            break;
                        }
                        let cand = base1 + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            let pre = (tm1 & ((1u64 << bit) - 1)).count_ones() as u64;
                            return (PairOrByte::Needle(cand), nl + pre);
                        }
                        pm1 &= pm1 - 1;
                    }
                    if bm1 != 0 {
                        let pre = (tm1 & ((1u64 << b_bit1) - 1)).count_ones() as u64;
                        return (PairOrByte::Byte(base1 + b_bit1), nl + pre);
                    }
                    nl += tm1.count_ones() as u64;
                } else {
                    nl += tm0.count_ones() as u64 + tm1.count_ones() as u64;
                }
                cur = cur.add(128);
            }
        }
        if let Some(fit) = hay.len().checked_sub(hi + 64) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm512_loadu_si512(cur as *const _);
                let bm = _mm512_cmpeq_epi8_mask(c0, vs);
                let tm = _mm512_cmpeq_epi8_mask(c0, vt);
                let ci = if i == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(cur.add(i) as *const _)
                };
                let cj = if j == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(cur.add(j) as *const _)
                };
                let mut pm = _mm512_cmpeq_epi8_mask(ci, vi) & _mm512_cmpeq_epi8_mask(cj, vj);
                if (pm | bm) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            let pre = (tm & ((1u64 << bit) - 1)).count_ones() as u64;
                            return (PairOrByte::Needle(cand), nl + pre);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        let pre = (tm & ((1u64 << b_bit) - 1)).count_ones() as u64;
                        return (PairOrByte::Byte(base + b_bit), nl + pre);
                    }
                }
                nl += tm.count_ones() as u64;
                cur = cur.add(64);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s < hay.len() {
            let ch = *hptr.add(s);
            if ch == stop {
                return (PairOrByte::Byte(s), nl);
            }
            if s <= limit
                && *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return (PairOrByte::Needle(s), nl);
            }
            if ch == term {
                nl += 1;
            }
            s += 1;
        }
        (PairOrByte::Neither, 0)
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_find_or_byte_counting(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    term: u8,
    hay: &[u8],
) -> (PairOrByte, u64) {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm256_set1_epi8(needle[i] as i8);
        let vj = _mm256_set1_epi8(needle[j] as i8);
        let vs = _mm256_set1_epi8(stop as i8);
        let vt = _mm256_set1_epi8(term as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        let mut nl = 0u64;

        if let Some(fit) = hay.len().checked_sub(hi + 32) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm256_loadu_si256(cur as *const __m256i);
                let tm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
                let b0 = _mm256_cmpeq_epi8(c0, vs);
                let ci = if i == 0 {
                    c0
                } else {
                    _mm256_loadu_si256(cur.add(i) as *const __m256i)
                };
                let cj = if j == 0 {
                    c0
                } else {
                    _mm256_loadu_si256(cur.add(j) as *const __m256i)
                };
                let eq = _mm256_and_si256(_mm256_cmpeq_epi8(ci, vi), _mm256_cmpeq_epi8(cj, vj));
                if _mm256_movemask_epi8(_mm256_or_si256(eq, b0)) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let bm = _mm256_movemask_epi8(b0) as u32;
                    let mut pm = _mm256_movemask_epi8(eq) as u32;
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        32
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            let pre = (tm & ((1u32 << bit) - 1)).count_ones() as u64;
                            return (PairOrByte::Needle(cand), nl + pre);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        let pre = (tm & ((1u32 << b_bit) - 1)).count_ones() as u64;
                        return (PairOrByte::Byte(base + b_bit), nl + pre);
                    }
                }
                nl += tm.count_ones() as u64;
                cur = cur.add(32);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s < hay.len() {
            let ch = *hptr.add(s);
            if ch == stop {
                return (PairOrByte::Byte(s), nl);
            }
            if s <= limit
                && *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return (PairOrByte::Needle(s), nl);
            }
            if ch == term {
                nl += 1;
            }
            s += 1;
        }
        (PairOrByte::Neither, 0)
    }
}

/// Inline ASCII case-insensitive needle confirmation (no `memcmp` call so
/// caller's SIMD vector registers stay live across the hot loop).
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    target_arch = "aarch64"
))]
#[inline(always)]
unsafe fn needle_at_ci(needle: *const u8, hay: *const u8, len: usize) -> bool {
    unsafe {
        let mut k = 0usize;
        while k < len {
            let a = *needle.add(k);
            let b = *hay.add(k);
            if a != b && !a.eq_ignore_ascii_case(&b) {
                return false;
            }
            k += 1;
        }
        true
    }
}

/// Choose the two rarest byte offsets in `needle` under ASCII case folding.
fn rarest_pair_ci(needle: &[u8]) -> Option<super::frequency::RarePair> {
    if needle.len() < 2 {
        return None;
    }
    let mut lowered = [0u8; 64];
    let n = needle.len().min(64);
    for (dst, &b) in lowered[..n].iter_mut().zip(&needle[..n]) {
        *dst = b.to_ascii_lowercase();
    }
    super::frequency::rarest_pair(&lowered[..n])
}

/// ASCII case-insensitive paired-byte forward search (AVX-512BW / AVX2 / NEON / portable).
///
/// Uses branchless `(lane | mask) == lower` where `mask` is `0x20` for ASCII
/// letters and `0x00` for all other bytes — exact with zero false positives.
pub fn pair_find_ci(needle: &[u8], hay: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if hay.len() < needle.len() {
        return None;
    }
    if needle.len() == 1 {
        let b = needle[0];
        let flip = super::literal::ascii_flip(b);
        return if b == flip {
            crate::memchr::memchr(b, hay)
        } else {
            crate::memchr::memchr2(b, flip, hay)
        };
    }
    let pair = rarest_pair_ci(needle)?;
    let tier = pair_tier();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 3 && hay.len() >= hi + 64 {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_pair_find_ci(needle, pair, hay) };
        }
        if tier >= 2 && hay.len() >= hi + 32 {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_pair_find_ci(needle, pair, hay) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 1 && hay.len() >= hi + 16 {
            // SAFETY: NEON is mandatory on AArch64.
            return unsafe { neon_pair_find_ci(needle, pair, hay) };
        }
    }
    let _ = tier;
    portable_pair_find_ci(needle, pair, hay)
}

/// Fused single-pass ASCII case-insensitive needle OR stop-byte search.
pub fn pair_find_ci_or_byte(needle: &[u8], stop: u8, hay: &[u8]) -> PairOrByte {
    if needle.is_empty() {
        return PairOrByte::Needle(0);
    }
    if hay.is_empty() {
        return PairOrByte::Neither;
    }
    if needle.len() == 1 {
        let lo = needle[0].to_ascii_lowercase();
        let hi = needle[0].to_ascii_uppercase();
        if lo == stop || hi == stop {
            return crate::memchr::memchr(stop, hay).map_or(PairOrByte::Neither, PairOrByte::Byte);
        }
        let hit = if lo == hi {
            crate::memchr::memchr2(lo, stop, hay)
        } else {
            crate::memchr::memchr3(lo, hi, stop, hay)
        };
        return match hit {
            None => PairOrByte::Neither,
            Some(p) if hay[p] == stop => PairOrByte::Byte(p),
            Some(p) => PairOrByte::Needle(p),
        };
    }
    if hay.len() < needle.len() {
        return crate::memchr::memchr(stop, hay).map_or(PairOrByte::Neither, PairOrByte::Byte);
    }
    let Some(pair) = rarest_pair_ci(needle) else {
        return portable_pair_find_ci_or_byte(needle, stop, hay);
    };
    let tier = pair_tier();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let hi = pair.first.max(pair.second);
        if tier >= 3 && hay.len() >= hi + 64 {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_pair_find_ci_or_byte(needle, pair, stop, hay) };
        }
        if tier >= 2 && hay.len() >= hi + 32 {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_pair_find_ci_or_byte(needle, pair, stop, hay) };
        }
    }
    let _ = (pair, tier);
    portable_pair_find_ci_or_byte(needle, stop, hay)
}

fn portable_pair_find_ci(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    let len = needle.len();
    let (i, j) = (pair.first, pair.second);
    let li = needle[i].to_ascii_lowercase();
    let ui = needle[i].to_ascii_uppercase();
    let lj = needle[j].to_ascii_lowercase();
    let limit = hay.len() - len;
    let mut s = 0usize;
    while s <= limit {
        let rel = if li == ui {
            crate::memchr::memchr(li, &hay[s + i..=limit + i])?
        } else {
            crate::memchr::memchr2(li, ui, &hay[s + i..=limit + i])?
        };
        let cand = s + rel;
        if hay[cand + j].to_ascii_lowercase() == lj
            && hay[cand..cand + len].eq_ignore_ascii_case(needle)
        {
            return Some(cand);
        }
        s = cand + 1;
    }
    None
}

fn portable_pair_find_ci_or_byte(needle: &[u8], stop: u8, hay: &[u8]) -> PairOrByte {
    match crate::memchr::memchr(stop, hay) {
        Some(b) => {
            let prefix_end = b.saturating_add(needle.len() - 1).min(hay.len());
            match pair_find_ci(needle, &hay[..prefix_end]) {
                Some(n) if n < b => PairOrByte::Needle(n),
                _ => PairOrByte::Byte(b),
            }
        }
        None => pair_find_ci(needle, hay).map_or(PairOrByte::Neither, PairOrByte::Needle),
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_find_ci(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let li = needle[i].to_ascii_lowercase();
        let lj = needle[j].to_ascii_lowercase();
        let mi = if li.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let mj = if lj.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let vli = _mm512_set1_epi8(li as i8);
        let vlj = _mm512_set1_epi8(lj as i8);
        let vmi = _mm512_set1_epi8(mi as i8);
        let vmj = _mm512_set1_epi8(mj as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;

        if let Some(fit2) = hay.len().checked_sub(hi + 128) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let ci0 = _mm512_or_si512(_mm512_loadu_si512(cur.add(i) as *const _), vmi);
                let cj0 = _mm512_or_si512(_mm512_loadu_si512(cur.add(j) as *const _), vmj);
                let mut m0 = _mm512_cmpeq_epi8_mask(ci0, vli) & _mm512_cmpeq_epi8_mask(cj0, vlj);
                let p1 = cur.add(64);
                let ci1 = _mm512_or_si512(_mm512_loadu_si512(p1.add(i) as *const _), vmi);
                let cj1 = _mm512_or_si512(_mm512_loadu_si512(p1.add(j) as *const _), vmj);
                let mut m1 = _mm512_cmpeq_epi8_mask(ci1, vli) & _mm512_cmpeq_epi8_mask(cj1, vlj);
                if (m0 | m1) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    while m0 != 0 {
                        let bit = m0.trailing_zeros() as usize;
                        let cand = base0 + bit;
                        if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                            return Some(cand);
                        }
                        m0 &= m0 - 1;
                    }
                    let base1 = base0 + 64;
                    while m1 != 0 {
                        let bit = m1.trailing_zeros() as usize;
                        let cand = base1 + bit;
                        if cand <= limit && needle_at_ci(nptr, p1.add(bit), len) {
                            return Some(cand);
                        }
                        m1 &= m1 - 1;
                    }
                }
                cur = cur.add(128);
            }
        }
        if let Some(fit) = hay.len().checked_sub(hi + 64) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = _mm512_or_si512(_mm512_loadu_si512(cur.add(i) as *const _), vmi);
                let cj = _mm512_or_si512(_mm512_loadu_si512(cur.add(j) as *const _), vmj);
                let mut mask = _mm512_cmpeq_epi8_mask(ci, vli) & _mm512_cmpeq_epi8_mask(cj, vlj);
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = cur.offset_from(start) as usize + bit;
                    if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                        return Some(cand);
                    }
                    mask &= mask - 1;
                }
                cur = cur.add(64);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s <= limit {
            if ((*hptr.add(s + i) | mi) == li)
                && ((*hptr.add(s + j) | mj) == lj)
                && needle_at_ci(nptr, hptr.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_find_ci_or_byte(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    hay: &[u8],
) -> PairOrByte {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let li = needle[i].to_ascii_lowercase();
        let lj = needle[j].to_ascii_lowercase();
        let mi = if li.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let mj = if lj.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let vli = _mm512_set1_epi8(li as i8);
        let vlj = _mm512_set1_epi8(lj as i8);
        let vmi = _mm512_set1_epi8(mi as i8);
        let vmj = _mm512_set1_epi8(mj as i8);
        let vs = _mm512_set1_epi8(stop as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;

        // 4x unrolled bulk loop (256 B/iter) when `stop == 0` using `vpminub`
        // reduction so NUL detection across 256 bytes costs 1 single compare.
        if stop == 0
            && let Some(fit4) = hay.len().checked_sub(hi + 256)
        {
            let max4 = start.add(fit4 + 1);
            while cur < max4 {
                let p0 = cur;
                let p1 = cur.add(64);
                let p2 = cur.add(128);
                let p3 = cur.add(192);
                let c0_0 = _mm512_loadu_si512(p0 as *const _);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let c0_2 = _mm512_loadu_si512(p2 as *const _);
                let c0_3 = _mm512_loadu_si512(p3 as *const _);

                let ci0 = _mm512_or_si512(
                    if i == 0 {
                        c0_0
                    } else {
                        _mm512_loadu_si512(p0.add(i) as *const _)
                    },
                    vmi,
                );
                let cj0 = _mm512_or_si512(
                    if j == 0 {
                        c0_0
                    } else {
                        _mm512_loadu_si512(p0.add(j) as *const _)
                    },
                    vmj,
                );
                let pm0 = _mm512_cmpeq_epi8_mask(ci0, vli) & _mm512_cmpeq_epi8_mask(cj0, vlj);

                let ci1 = _mm512_or_si512(
                    if i == 0 {
                        c0_1
                    } else {
                        _mm512_loadu_si512(p1.add(i) as *const _)
                    },
                    vmi,
                );
                let cj1 = _mm512_or_si512(
                    if j == 0 {
                        c0_1
                    } else {
                        _mm512_loadu_si512(p1.add(j) as *const _)
                    },
                    vmj,
                );
                let pm1 = _mm512_cmpeq_epi8_mask(ci1, vli) & _mm512_cmpeq_epi8_mask(cj1, vlj);

                let ci2 = _mm512_or_si512(
                    if i == 0 {
                        c0_2
                    } else {
                        _mm512_loadu_si512(p2.add(i) as *const _)
                    },
                    vmi,
                );
                let cj2 = _mm512_or_si512(
                    if j == 0 {
                        c0_2
                    } else {
                        _mm512_loadu_si512(p2.add(j) as *const _)
                    },
                    vmj,
                );
                let pm2 = _mm512_cmpeq_epi8_mask(ci2, vli) & _mm512_cmpeq_epi8_mask(cj2, vlj);

                let ci3 = _mm512_or_si512(
                    if i == 0 {
                        c0_3
                    } else {
                        _mm512_loadu_si512(p3.add(i) as *const _)
                    },
                    vmi,
                );
                let cj3 = _mm512_or_si512(
                    if j == 0 {
                        c0_3
                    } else {
                        _mm512_loadu_si512(p3.add(j) as *const _)
                    },
                    vmj,
                );
                let pm3 = _mm512_cmpeq_epi8_mask(ci3, vli) & _mm512_cmpeq_epi8_mask(cj3, vlj);

                let min0123 =
                    _mm512_min_epu8(_mm512_min_epu8(c0_0, c0_1), _mm512_min_epu8(c0_2, c0_3));
                let any_nul = _mm512_cmpeq_epi8_mask(min0123, vs);

                if (pm0 | pm1 | pm2 | pm3 | any_nul) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    let bm0 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_0, vs)
                    } else {
                        0
                    };
                    let bm1 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_1, vs)
                    } else {
                        0
                    };
                    let bm2 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_2, vs)
                    } else {
                        0
                    };
                    let bm3 = if any_nul != 0 {
                        _mm512_cmpeq_epi8_mask(c0_3, vs)
                    } else {
                        0
                    };
                    for (sub, mut pm, bm) in [
                        (0usize, pm0, bm0),
                        (64, pm1, bm1),
                        (128, pm2, bm2),
                        (192, pm3, bm3),
                    ] {
                        let base = base0 + sub;
                        let b_bit = if bm != 0 {
                            bm.trailing_zeros() as usize
                        } else {
                            64
                        };
                        while pm != 0 {
                            let bit = pm.trailing_zeros() as usize;
                            if bit >= b_bit {
                                break;
                            }
                            let cand = base + bit;
                            if cand <= limit && hay[cand..cand + len].eq_ignore_ascii_case(needle) {
                                return PairOrByte::Needle(cand);
                            }
                            pm &= pm - 1;
                        }
                        if bm != 0 {
                            return PairOrByte::Byte(base + b_bit);
                        }
                    }
                }
                cur = cur.add(256);
            }
        }

        if let Some(fit2) = hay.len().checked_sub(hi + 128) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let c0_0 = _mm512_loadu_si512(cur as *const _);
                let bm0 = _mm512_cmpeq_epi8_mask(c0_0, vs);
                let ci0 = _mm512_or_si512(
                    if i == 0 {
                        c0_0
                    } else {
                        _mm512_loadu_si512(cur.add(i) as *const _)
                    },
                    vmi,
                );
                let cj0 = _mm512_or_si512(
                    if j == 0 {
                        c0_0
                    } else {
                        _mm512_loadu_si512(cur.add(j) as *const _)
                    },
                    vmj,
                );
                let mut pm0 = _mm512_cmpeq_epi8_mask(ci0, vli) & _mm512_cmpeq_epi8_mask(cj0, vlj);

                let p1 = cur.add(64);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let bm1 = _mm512_cmpeq_epi8_mask(c0_1, vs);
                let ci1 = _mm512_or_si512(
                    if i == 0 {
                        c0_1
                    } else {
                        _mm512_loadu_si512(p1.add(i) as *const _)
                    },
                    vmi,
                );
                let cj1 = _mm512_or_si512(
                    if j == 0 {
                        c0_1
                    } else {
                        _mm512_loadu_si512(p1.add(j) as *const _)
                    },
                    vmj,
                );
                let mut pm1 = _mm512_cmpeq_epi8_mask(ci1, vli) & _mm512_cmpeq_epi8_mask(cj1, vlj);

                if (pm0 | bm0 | pm1 | bm1) != 0 {
                    let base0 = cur.offset_from(start) as usize;
                    let b_bit0 = if bm0 != 0 {
                        bm0.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm0 != 0 {
                        let bit = pm0.trailing_zeros() as usize;
                        if bit >= b_bit0 {
                            break;
                        }
                        let cand = base0 + bit;
                        if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm0 &= pm0 - 1;
                    }
                    if bm0 != 0 {
                        return PairOrByte::Byte(base0 + b_bit0);
                    }
                    let base1 = base0 + 64;
                    let b_bit1 = if bm1 != 0 {
                        bm1.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm1 != 0 {
                        let bit = pm1.trailing_zeros() as usize;
                        if bit >= b_bit1 {
                            break;
                        }
                        let cand = base1 + bit;
                        if cand <= limit && needle_at_ci(nptr, p1.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm1 &= pm1 - 1;
                    }
                    if bm1 != 0 {
                        return PairOrByte::Byte(base1 + b_bit1);
                    }
                }
                cur = cur.add(128);
            }
        }
        if let Some(fit) = hay.len().checked_sub(hi + 64) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm512_loadu_si512(cur as *const _);
                let bm = _mm512_cmpeq_epi8_mask(c0, vs);
                let ci = _mm512_or_si512(
                    if i == 0 {
                        c0
                    } else {
                        _mm512_loadu_si512(cur.add(i) as *const _)
                    },
                    vmi,
                );
                let cj = _mm512_or_si512(
                    if j == 0 {
                        c0
                    } else {
                        _mm512_loadu_si512(cur.add(j) as *const _)
                    },
                    vmj,
                );
                let mut pm = _mm512_cmpeq_epi8_mask(ci, vli) & _mm512_cmpeq_epi8_mask(cj, vlj);
                if (pm | bm) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        64
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        return PairOrByte::Byte(base + b_bit);
                    }
                }
                cur = cur.add(64);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s < hay.len() {
            if *hptr.add(s) == stop {
                return PairOrByte::Byte(s);
            }
            if s <= limit
                && ((*hptr.add(s + i) | mi) == li)
                && ((*hptr.add(s + j) | mj) == lj)
                && needle_at_ci(nptr, hptr.add(s), len)
            {
                return PairOrByte::Needle(s);
            }
            s += 1;
        }
        PairOrByte::Neither
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_find_ci(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let li = needle[i].to_ascii_lowercase();
        let lj = needle[j].to_ascii_lowercase();
        let mi = if li.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let mj = if lj.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let vli = _mm256_set1_epi8(li as i8);
        let vlj = _mm256_set1_epi8(lj as i8);
        let vmi = _mm256_set1_epi8(mi as i8);
        let vmj = _mm256_set1_epi8(mj as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;

        if let Some(fit) = hay.len().checked_sub(hi + 32) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = _mm256_or_si256(_mm256_loadu_si256(cur.add(i) as *const __m256i), vmi);
                let cj = _mm256_or_si256(_mm256_loadu_si256(cur.add(j) as *const __m256i), vmj);
                let mut mask = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(ci, vli),
                    _mm256_cmpeq_epi8(cj, vlj),
                )) as u32;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = cur.offset_from(start) as usize + bit;
                    if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                        return Some(cand);
                    }
                    mask &= mask - 1;
                }
                cur = cur.add(32);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s <= limit {
            if ((*hptr.add(s + i) | mi) == li)
                && ((*hptr.add(s + j) | mj) == lj)
                && needle_at_ci(nptr, hptr.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_find_ci_or_byte(
    needle: &[u8],
    pair: super::frequency::RarePair,
    stop: u8,
    hay: &[u8],
) -> PairOrByte {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let li = needle[i].to_ascii_lowercase();
        let lj = needle[j].to_ascii_lowercase();
        let mi = if li.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let mj = if lj.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let vli = _mm256_set1_epi8(li as i8);
        let vlj = _mm256_set1_epi8(lj as i8);
        let vmi = _mm256_set1_epi8(mi as i8);
        let vmj = _mm256_set1_epi8(mj as i8);
        let vs = _mm256_set1_epi8(stop as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;

        if let Some(fit) = hay.len().checked_sub(hi + 32) {
            let max = start.add(fit + 1);
            while cur < max {
                let c0 = _mm256_loadu_si256(cur as *const __m256i);
                let b0 = _mm256_cmpeq_epi8(c0, vs);
                let ci = _mm256_or_si256(
                    if i == 0 {
                        c0
                    } else {
                        _mm256_loadu_si256(cur.add(i) as *const __m256i)
                    },
                    vmi,
                );
                let cj = _mm256_or_si256(
                    if j == 0 {
                        c0
                    } else {
                        _mm256_loadu_si256(cur.add(j) as *const __m256i)
                    },
                    vmj,
                );
                let eq = _mm256_and_si256(_mm256_cmpeq_epi8(ci, vli), _mm256_cmpeq_epi8(cj, vlj));
                if _mm256_movemask_epi8(_mm256_or_si256(eq, b0)) != 0 {
                    let base = cur.offset_from(start) as usize;
                    let bm = _mm256_movemask_epi8(b0) as u32;
                    let mut pm = _mm256_movemask_epi8(eq) as u32;
                    let b_bit = if bm != 0 {
                        bm.trailing_zeros() as usize
                    } else {
                        32
                    };
                    while pm != 0 {
                        let bit = pm.trailing_zeros() as usize;
                        if bit >= b_bit {
                            break;
                        }
                        let cand = base + bit;
                        if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                            return PairOrByte::Needle(cand);
                        }
                        pm &= pm - 1;
                    }
                    if bm != 0 {
                        return PairOrByte::Byte(base + b_bit);
                    }
                }
                cur = cur.add(32);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        let hptr = hay.as_ptr();
        while s < hay.len() {
            if *hptr.add(s) == stop {
                return PairOrByte::Byte(s);
            }
            if s <= limit
                && ((*hptr.add(s + i) | mi) == li)
                && ((*hptr.add(s + j) | mj) == lj)
                && needle_at_ci(nptr, hptr.add(s), len)
            {
                return PairOrByte::Needle(s);
            }
            s += 1;
        }
        PairOrByte::Neither
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_find_ci(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let li = needle[i].to_ascii_lowercase();
        let lj = needle[j].to_ascii_lowercase();
        let mi = if li.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let mj = if lj.is_ascii_lowercase() { 0x20u8 } else { 0u8 };
        let vli = vdupq_n_u8(li);
        let vlj = vdupq_n_u8(lj);
        let vmi = vdupq_n_u8(mi);
        let vmj = vdupq_n_u8(mj);
        let limit = hay.len() - len;
        let hi = i.max(j);
        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        if let Some(fit) = hay.len().checked_sub(hi + 16) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = vorrq_u8(vld1q_u8(cur.add(i)), vmi);
                let cj = vorrq_u8(vld1q_u8(cur.add(j)), vmj);
                let eq = vandq_u8(vceqq_u8(ci, vli), vceqq_u8(cj, vlj));
                if vmaxvq_u8(eq) != 0 {
                    let mut mask = neon_movemask_16(eq);
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        let cand = cur.offset_from(start) as usize + bit;
                        if cand <= limit && needle_at_ci(nptr, cur.add(bit), len) {
                            return Some(cand);
                        }
                        mask &= mask - 1;
                    }
                }
                cur = cur.add(16);
            }
        }
        let mut s = cur.offset_from(start) as usize;
        while s <= limit {
            if ((*start.add(s + i) | mi) == li)
                && ((*start.add(s + j) | mj) == lj)
                && needle_at_ci(nptr, start.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

/// Unaligned raw-pointer SWAR comparison of `len` bytes.
///
/// Avoids `memcmp` calls (which clobber live SIMD broadcast registers across the
/// caller's hot loop) and slice bounds checks (which add register pressure).
///
/// # Safety
///
/// `needle` and `hay` must each be valid for reads of `len` bytes.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    target_arch = "aarch64"
))]
#[inline(always)]
unsafe fn needle_at(needle: *const u8, hay: *const u8, len: usize) -> bool {
    unsafe {
        if len >= 8 {
            let mut k = 0usize;
            let last = len - 8;
            while k < last {
                if needle.add(k).cast::<u64>().read_unaligned()
                    != hay.add(k).cast::<u64>().read_unaligned()
                {
                    return false;
                }
                k += 8;
            }
            return needle.add(last).cast::<u64>().read_unaligned()
                == hay.add(last).cast::<u64>().read_unaligned();
        }
        if len >= 4 {
            let last = len - 4;
            return needle.cast::<u32>().read_unaligned() == hay.cast::<u32>().read_unaligned()
                && needle.add(last).cast::<u32>().read_unaligned()
                    == hay.add(last).cast::<u32>().read_unaligned();
        }
        if len >= 2 {
            let last = len - 2;
            return needle.cast::<u16>().read_unaligned() == hay.cast::<u16>().read_unaligned()
                && needle.add(last).cast::<u16>().read_unaligned()
                    == hay.add(last).cast::<u16>().read_unaligned();
        }
        len == 0 || *needle == *hay
    }
}

/// SSE2 paired-byte scan, forwards (16 candidates per block).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "sse2")]
unsafe fn sse2_pair_find(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm_set1_epi8(needle[i] as i8);
        let vj = _mm_set1_epi8(needle[j] as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        if let Some(fit) = hay.len().checked_sub(hi + 16) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = _mm_loadu_si128(cur.add(i) as *const __m128i);
                let cj = _mm_loadu_si128(cur.add(j) as *const __m128i);
                let mut mask = _mm_movemask_epi8(_mm_and_si128(
                    _mm_cmpeq_epi8(ci, vi),
                    _mm_cmpeq_epi8(cj, vj),
                )) as u16;

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = cur.offset_from(start) as usize + bit;
                    if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                        return Some(cand);
                    }
                    mask &= mask - 1;
                }
                cur = cur.add(16);
            }
        }

        let mut s = cur.offset_from(start) as usize;
        while s <= limit {
            if *nptr.add(i) == *start.add(s + i)
                && *nptr.add(j) == *start.add(s + j)
                && needle_at(nptr, start.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

/// SSE2 paired-byte scan, backwards (16 candidates per block).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "sse2")]
unsafe fn sse2_pair_rfind(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm_set1_epi8(needle[i] as i8);
        let vj = _mm_set1_epi8(needle[j] as i8);
        let limit = hay.len() - len;

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut top = limit + 1;
        while top >= 16 {
            let b = top - 16;
            let p = start.add(b);
            let ci = _mm_loadu_si128(p.add(i) as *const __m128i);
            let cj = _mm_loadu_si128(p.add(j) as *const __m128i);
            let mut mask = _mm_movemask_epi8(_mm_and_si128(
                _mm_cmpeq_epi8(ci, vi),
                _mm_cmpeq_epi8(cj, vj),
            )) as u16;

            while mask != 0 {
                let bit = 15 - mask.leading_zeros() as usize;
                let cand = b + bit;
                if cand <= limit && needle_at(nptr, p.add(bit), len) {
                    return Some(cand);
                }
                mask &= !(1u16 << bit);
            }
            top = b;
        }

        let mut cand = top;
        while cand > 0 {
            cand -= 1;
            if *nptr.add(i) == *start.add(cand + i)
                && *nptr.add(j) == *start.add(cand + j)
                && needle_at(nptr, start.add(cand), len)
            {
                return Some(cand);
            }
        }
        None
    }
}

/// NEON paired-byte scan, forwards (16 candidates per block).
#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_find(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = vdupq_n_u8(needle[i]);
        let vj = vdupq_n_u8(needle[j]);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        if let Some(fit) = hay.len().checked_sub(hi + 16) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = vld1q_u8(cur.add(i));
                let cj = vld1q_u8(cur.add(j));
                let eq = vandq_u8(vceqq_u8(ci, vi), vceqq_u8(cj, vj));
                if vmaxvq_u8(eq) != 0 {
                    let mut mask = neon_movemask_16(eq);
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        let cand = cur.offset_from(start) as usize + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return Some(cand);
                        }
                        mask &= mask - 1;
                    }
                }
                cur = cur.add(16);
            }
        }

        let mut s = cur.offset_from(start) as usize;
        while s <= limit {
            if *nptr.add(i) == *start.add(s + i)
                && *nptr.add(j) == *start.add(s + j)
                && needle_at(nptr, start.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

/// NEON paired-byte scan, backwards (16 candidates per block).
#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_rfind(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = vdupq_n_u8(needle[i]);
        let vj = vdupq_n_u8(needle[j]);
        let limit = hay.len() - len;

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut top = limit + 1;
        while top >= 16 {
            let b = top - 16;
            let p = start.add(b);
            let ci = vld1q_u8(p.add(i));
            let cj = vld1q_u8(p.add(j));
            let eq = vandq_u8(vceqq_u8(ci, vi), vceqq_u8(cj, vj));
            if vmaxvq_u8(eq) != 0 {
                let mut mask = neon_movemask_16(eq);
                while mask != 0 {
                    let bit = 15 - mask.leading_zeros() as usize;
                    let cand = b + bit;
                    if cand <= limit && needle_at(nptr, p.add(bit), len) {
                        return Some(cand);
                    }
                    mask &= !(1u16 << bit);
                }
            }
            top = b;
        }

        let mut cand = top;
        while cand > 0 {
            cand -= 1;
            if *nptr.add(i) == *start.add(cand + i)
                && *nptr.add(j) == *start.add(cand + j)
                && needle_at(nptr, start.add(cand), len)
            {
                return Some(cand);
            }
        }
        None
    }
}

/// AVX2 forward paired-byte scan using a single pointer induction variable
/// to avoid register spills in the hot loop.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_find(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm256_set1_epi8(needle[i] as i8);
        let vj = _mm256_set1_epi8(needle[j] as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        // 2x unrolled bulk loop (64 candidates/iter) with single OR-combined
        // movemask quick-skip halves loop & port-0 movemask overhead on
        // non-matching stretches without spilling registers.
        if let Some(fit2) = hay.len().checked_sub(hi + 64) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let eq0 = _mm256_and_si256(
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(cur.add(i) as *const __m256i), vi),
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(cur.add(j) as *const __m256i), vj),
                );
                let p1 = cur.add(32);
                let eq1 = _mm256_and_si256(
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(p1.add(i) as *const __m256i), vi),
                    _mm256_cmpeq_epi8(_mm256_loadu_si256(p1.add(j) as *const __m256i), vj),
                );
                if _mm256_movemask_epi8(_mm256_or_si256(eq0, eq1)) != 0 {
                    let mut m0 = _mm256_movemask_epi8(eq0) as u32;
                    while m0 != 0 {
                        let bit = m0.trailing_zeros() as usize;
                        let cand = cur.offset_from(start) as usize + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return Some(cand);
                        }
                        m0 &= m0 - 1;
                    }
                    let mut m1 = _mm256_movemask_epi8(eq1) as u32;
                    while m1 != 0 {
                        let bit = m1.trailing_zeros() as usize;
                        let cand = p1.offset_from(start) as usize + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            return Some(cand);
                        }
                        m1 &= m1 - 1;
                    }
                }
                cur = cur.add(64);
            }
        }
        // Single-vector loop for the remaining 32-candidate block.
        if let Some(fit) = hay.len().checked_sub(hi + 32) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = _mm256_loadu_si256(cur.add(i) as *const __m256i);
                let cj = _mm256_loadu_si256(cur.add(j) as *const __m256i);
                let mut mask = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(ci, vi),
                    _mm256_cmpeq_epi8(cj, vj),
                )) as u32;

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = cur.offset_from(start) as usize + bit;
                    if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                        return Some(cand);
                    }
                    mask &= mask - 1;
                }
                cur = cur.add(32);
            }
        }

        // Compare the scalar tail through raw pointers to avoid slice bounds-check spills.
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut s = cur.offset_from(start) as usize;
        while s <= limit {
            if *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

/// AVX2 backward paired-byte scan (32 candidates per block).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_rfind(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm256_set1_epi8(needle[i] as i8);
        let vj = _mm256_set1_epi8(needle[j] as i8);
        let limit = hay.len() - len;

        let start = hay.as_ptr();
        // One past the highest candidate the blocks have covered.
        let mut top = limit + 1;
        while top >= 32 {
            let b = top - 32;
            let p = start.add(b);
            let ci = _mm256_loadu_si256(p.add(i) as *const __m256i);
            let cj = _mm256_loadu_si256(p.add(j) as *const __m256i);
            let mut mask = _mm256_movemask_epi8(_mm256_and_si256(
                _mm256_cmpeq_epi8(ci, vi),
                _mm256_cmpeq_epi8(cj, vj),
            )) as u32;

            while mask != 0 {
                // The highest set bit first: a backwards search wants the
                // last match, and the block is visited from its top.
                let bit = 31 - mask.leading_zeros() as usize;
                let cand = b + bit;
                if cand <= limit && needle_at(needle.as_ptr(), p.add(bit), len) {
                    return Some(cand);
                }
                mask &= !(1u32 << bit);
            }
            top = b;
        }

        // The candidates the blocks did not cover, from the top down.
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut cand = top;
        while cand > 0 {
            cand -= 1;
            if *nptr.add(i) == *hptr.add(cand + i)
                && *nptr.add(j) == *hptr.add(cand + j)
                && needle_at(nptr, hptr.add(cand), len)
            {
                return Some(cand);
            }
        }
        None
    }
}

/// AVX-512BW forward paired-byte scan (64 candidates per block).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_find(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm512_set1_epi8(needle[i] as i8);
        let vj = _mm512_set1_epi8(needle[j] as i8);
        let limit = hay.len() - len;
        let hi = i.max(j);

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut cur = start;
        // 4x unrolled bulk loop (256 candidates/iter) saturates dual 512-bit
        // load ports and hides L2/L3/DRAM latency on sparse/rare scans.
        if let Some(fit4) = hay.len().checked_sub(hi + 256) {
            let max4 = start.add(fit4 + 1);
            while cur < max4 {
                let p0 = cur;
                let p1 = cur.add(64);
                let p2 = cur.add(128);
                let p3 = cur.add(192);
                let m0 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p0.add(i) as *const _), vi)
                    & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p0.add(j) as *const _), vj);
                let m1 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p1.add(i) as *const _), vi)
                    & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p1.add(j) as *const _), vj);
                let m2 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p2.add(i) as *const _), vi)
                    & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p2.add(j) as *const _), vj);
                let m3 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p3.add(i) as *const _), vi)
                    & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p3.add(j) as *const _), vj);
                if (m0 | m1 | m2 | m3) != 0 {
                    for (p, mut m) in [(p0, m0), (p1, m1), (p2, m2), (p3, m3)] {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            let cand = p.offset_from(start) as usize + bit;
                            if cand <= limit && needle_at(nptr, p.add(bit), len) {
                                return Some(cand);
                            }
                            m &= m - 1;
                        }
                    }
                }
                cur = cur.add(256);
            }
        }
        // 2x unrolled bulk loop (128 candidates/iter) with single k-mask OR
        // quick-skip saturates dual 512-bit load ports on Zen 4 / Ice Lake+.
        if let Some(fit2) = hay.len().checked_sub(hi + 128) {
            let max2 = start.add(fit2 + 1);
            while cur < max2 {
                let mut m0 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(cur.add(i) as *const _), vi)
                    & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(cur.add(j) as *const _), vj);
                let p1 = cur.add(64);
                let mut m1 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p1.add(i) as *const _), vi)
                    & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p1.add(j) as *const _), vj);
                if (m0 | m1) != 0 {
                    while m0 != 0 {
                        let bit = m0.trailing_zeros() as usize;
                        let cand = cur.offset_from(start) as usize + bit;
                        if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                            return Some(cand);
                        }
                        m0 &= m0 - 1;
                    }
                    while m1 != 0 {
                        let bit = m1.trailing_zeros() as usize;
                        let cand = p1.offset_from(start) as usize + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            return Some(cand);
                        }
                        m1 &= m1 - 1;
                    }
                }
                cur = cur.add(128);
            }
        }
        if let Some(fit) = hay.len().checked_sub(hi + 64) {
            let max = start.add(fit + 1);
            while cur < max {
                let ci = _mm512_loadu_si512(cur.add(i) as *const _);
                let cj = _mm512_loadu_si512(cur.add(j) as *const _);
                let mut mask = _mm512_cmpeq_epi8_mask(ci, vi) & _mm512_cmpeq_epi8_mask(cj, vj);

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = cur.offset_from(start) as usize + bit;
                    if cand <= limit && needle_at(nptr, cur.add(bit), len) {
                        return Some(cand);
                    }
                    mask &= mask - 1;
                }
                cur = cur.add(64);
            }
        }

        let mut s = cur.offset_from(start) as usize;
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        while s <= limit {
            if *nptr.add(i) == *hptr.add(s + i)
                && *nptr.add(j) == *hptr.add(s + j)
                && needle_at(nptr, hptr.add(s), len)
            {
                return Some(s);
            }
            s += 1;
        }
        None
    }
}

/// AVX-512BW backward paired-byte scan (64 candidates per block).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_rfind(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let (i, j) = (pair.first, pair.second);
        let vi = _mm512_set1_epi8(needle[i] as i8);
        let vj = _mm512_set1_epi8(needle[j] as i8);
        let limit = hay.len() - len;

        let start = hay.as_ptr();
        let nptr = needle.as_ptr();
        let mut top = limit + 1;
        while top >= 128 {
            let b0 = top - 128;
            let b1 = top - 64;
            let p0 = start.add(b0);
            let p1 = start.add(b1);
            let mut m1 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p1.add(i) as *const _), vi)
                & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p1.add(j) as *const _), vj);
            let mut m0 = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p0.add(i) as *const _), vi)
                & _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p0.add(j) as *const _), vj);
            if (m0 | m1) != 0 {
                while m1 != 0 {
                    let bit = 63 - m1.leading_zeros() as usize;
                    let cand = b1 + bit;
                    if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                        return Some(cand);
                    }
                    m1 &= !(1u64 << bit);
                }
                while m0 != 0 {
                    let bit = 63 - m0.leading_zeros() as usize;
                    let cand = b0 + bit;
                    if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                        return Some(cand);
                    }
                    m0 &= !(1u64 << bit);
                }
            }
            top = b0;
        }
        while top >= 64 {
            let b = top - 64;
            let p = start.add(b);
            let ci = _mm512_loadu_si512(p.add(i) as *const _);
            let cj = _mm512_loadu_si512(p.add(j) as *const _);
            let mut mask = _mm512_cmpeq_epi8_mask(ci, vi) & _mm512_cmpeq_epi8_mask(cj, vj);

            while mask != 0 {
                let bit = 63 - mask.leading_zeros() as usize;
                let cand = b + bit;
                if cand <= limit && needle_at(nptr, p.add(bit), len) {
                    return Some(cand);
                }
                mask &= !(1u64 << bit);
            }
            top = b;
        }

        let mut cand = top;
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        while cand > 0 {
            cand -= 1;
            if *nptr.add(i) == *hptr.add(cand + i)
                && *nptr.add(j) == *hptr.add(cand + j)
                && needle_at(nptr, hptr.add(cand), len)
            {
                return Some(cand);
            }
        }
        None
    }
}

/// Portable paired-byte scan, forwards: jumps to each occurrence of the rarest
/// byte via [`crate::memchr::memchr`] (64-bit SWAR on non-SIMD targets) and
/// confirms the second rare byte before checking the full needle.
#[allow(dead_code)]
fn portable_pair_find(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    let len = needle.len();
    let (i, j) = (pair.first, pair.second);
    let b_i = needle[i];
    let b_j = needle[j];
    let limit = hay.len() - len;
    let mut s = 0usize;
    while s <= limit {
        let rel = crate::memchr::memchr(b_i, &hay[s + i..=limit + i])?;
        let cand = s + rel;
        if hay[cand + j] == b_j && &hay[cand..cand + len] == needle {
            return Some(cand);
        }
        s = cand + 1;
    }
    None
}

/// Portable paired-byte scan, backwards: jumps to each occurrence of the
/// rarest byte via [`crate::memchr::memrchr`] and confirms the second rare
/// byte before checking the full needle.
#[allow(dead_code)]
fn portable_pair_rfind(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
) -> Option<usize> {
    let len = needle.len();
    let (i, j) = (pair.first, pair.second);
    let b_i = needle[i];
    let b_j = needle[j];
    let limit = hay.len() - len;
    let mut end_excl = limit + 1;
    while end_excl > 0 {
        let rel = crate::memchr::memrchr(b_i, &hay[i..end_excl + i])?;
        if hay[rel + j] == b_j && &hay[rel..rel + len] == needle {
            return Some(rel);
        }
        end_excl = rel;
    }
    None
}

#[allow(dead_code)]
fn scalar_pair_find(needle: &[u8], pair: super::frequency::RarePair, hay: &[u8]) -> Option<usize> {
    let len = needle.len();
    let (i, j) = (pair.first, pair.second);
    let limit = hay.len() - len;
    for s in 0..=limit {
        if hay[s + i] == needle[i] && hay[s + j] == needle[j] && &hay[s..s + len] == needle {
            return Some(s);
        }
    }
    None
}

#[allow(dead_code)]
fn scalar_pair_rfind(needle: &[u8], pair: super::frequency::RarePair, hay: &[u8]) -> Option<usize> {
    let len = needle.len();
    let (i, j) = (pair.first, pair.second);
    let limit = hay.len() - len;
    for s in (0..=limit).rev() {
        if hay[s + i] == needle[i] && hay[s + j] == needle[j] && &hay[s..s + len] == needle {
            return Some(s);
        }
    }
    None
}

/// Fused single-pass fill of `cands` (pair-confirmed `needle` starts) and `terms` (`term` positions).
pub fn pair_term_bits(needle: &[u8], term: u8, hay: &[u8], cands: &mut BitMap, terms: &mut BitMap) {
    let _ = pair_term_bits_bin(needle, term, None, hay, cands, terms);
}

/// Fused single-pass fill of `cands` (pair-confirmed needle starts), `terms`
/// (`term` positions), and optional first occurrence of `bin_byte` in `hay`.
///
/// Reuses the `c0` vector already loaded for the pair scan to detect
/// `bin_byte`, collapsing `pair_bits` + `term_bits` + `memchr(bin_byte)` from
/// three memory passes into one.
pub fn pair_term_bits_bin(
    needle: &[u8],
    term: u8,
    bin_byte: Option<u8>,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) -> Option<usize> {
    cands.clear(hay.len());
    terms.clear(hay.len());
    if hay.is_empty() {
        return None;
    }
    // A haystack shorter than the needle has no pair match. Fill terms
    // and leave cands empty -- same contract as `pair_bits`.
    if needle.len() < 2 || hay.len() < needle.len() {
        term_bits_into(term, hay, terms);
        return bin_byte.and_then(|b| crate::memchr::memchr(b, hay));
    }
    let k = k_for_pair(needle);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            return match bin_byte {
                Some(b) => unsafe {
                    avx512_pair_term_bits_bin(needle, k, term, b, hay, cands, terms)
                },
                None => {
                    unsafe { avx512_pair_term_bits(needle, k, term, hay, cands, terms) };
                    None
                }
            };
        }
        if crate::detect::avx2() {
            return match bin_byte {
                Some(b) => unsafe {
                    avx2_pair_term_bits_bin(needle, k, term, b, hay, cands, terms)
                },
                None => {
                    unsafe { avx2_pair_term_bits(needle, k, term, hay, cands, terms) };
                    None
                }
            };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        match bin_byte {
            Some(b) => unsafe { neon_pair_term_bits_bin(needle, k, term, b, hay, cands, terms) },
            None => {
                unsafe { neon_pair_term_bits(needle, k, term, hay, cands, terms) };
                None
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    scalar_pair_term_bits_bin(needle, k, term, bin_byte, hay, cands, terms)
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_term_bits_bin(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: u8,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) -> Option<usize> {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    unsafe {
        let v0 = vdupq_n_u8(b0);
        let v1 = vdupq_n_u8(b1);
        let vt = vdupq_n_u8(term);
        let vb = vdupq_n_u8(bin);
        let limit = hay.len() - len;
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;
        while i + 16 + k <= hay.len() {
            let p = hay.as_ptr().add(i);
            let c0 = vld1q_u8(p);
            let c1 = vld1q_u8(p.add(k));
            let tm = neon_movemask_16(vceqq_u8(c0, vt));
            terms.push16(i, tm);
            if first_bin.is_none() {
                let bm = vceqq_u8(c0, vb);
                if vmaxvq_u8(bm) != 0 {
                    first_bin = Some(i + neon_movemask_16(bm).trailing_zeros() as usize);
                }
            }
            let cm = vandq_u8(vceqq_u8(c0, v0), vceqq_u8(c1, v1));
            if vmaxvq_u8(cm) != 0 {
                let mut mask = neon_movemask_16(cm);
                let mut conf = 0u16;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && (len == 2 || &hay[cand..cand + len] == needle) {
                        conf |= 1u16 << bit;
                    }
                    mask &= mask - 1;
                }
                cands.push16(i, conf);
            }
            i += 16;
        }
        while i < hay.len() {
            let b = *hay.get_unchecked(i);
            if b == term {
                terms.set(i);
            }
            if b == bin && first_bin.is_none() {
                first_bin = Some(i);
            }
            if i <= limit
                && b == b0
                && *hay.get_unchecked(i + k) == b1
                && (len == 2 || &hay[i..i + len] == needle)
            {
                cands.set(i);
            }
            i += 1;
        }
        first_bin
    }
}

/// AVX-512BW fused pair + terminator + binary-byte scan.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_term_bits_bin(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: u8,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let b0 = needle[0];
        let b1 = needle[k];
        let v0 = _mm512_set1_epi8(b0 as i8);
        let v1 = _mm512_set1_epi8(b1 as i8);
        let vt = _mm512_set1_epi8(term as i8);
        let vb = _mm512_set1_epi8(bin as i8);
        let limit = hay.len().saturating_sub(len);
        let cands_words = cands.words_mut();
        let terms_words = terms.words_mut();
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;
        let mut word_idx = 0usize;

        if len == 2 {
            while i + 64 + k <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0 as *const _);
                let c1 = _mm512_loadu_si512(p0.add(k) as *const _);
                let pair_mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);
                let term_mask = _mm512_cmpeq_epi8_mask(c0, vt);
                let bin_mask = _mm512_cmpeq_epi8_mask(c0, vb);
                *cands_words.get_unchecked_mut(word_idx) = pair_mask;
                *terms_words.get_unchecked_mut(word_idx) = term_mask;
                if bin_mask != 0 && first_bin.is_none() {
                    first_bin = Some(i + bin_mask.trailing_zeros() as usize);
                }
                i += 64;
                word_idx += 1;
            }
        } else {
            while i + 64 + k <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0 as *const _);
                let c1 = _mm512_loadu_si512(p0.add(k) as *const _);
                let mut pair_mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);
                let term_mask = _mm512_cmpeq_epi8_mask(c0, vt);
                let bin_mask = _mm512_cmpeq_epi8_mask(c0, vb);
                if bin_mask != 0 && first_bin.is_none() {
                    first_bin = Some(i + bin_mask.trailing_zeros() as usize);
                }
                if pair_mask != 0 {
                    let mut conf = 0u64;
                    while pair_mask != 0 {
                        let bit = pair_mask.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u64 << bit;
                        }
                        pair_mask &= pair_mask - 1;
                    }
                    *cands_words.get_unchecked_mut(word_idx) = conf;
                }
                *terms_words.get_unchecked_mut(word_idx) = term_mask;
                i += 64;
                word_idx += 1;
            }
        }

        for (at, &b) in hay[i..].iter().enumerate() {
            let pos = i + at;
            if b == term {
                terms.set(pos);
            }
            if b == bin && first_bin.is_none() {
                first_bin = Some(pos);
            }
            if pos <= limit
                && b == b0
                && *hptr.add(pos + k) == b1
                && (len == 2 || needle_at(nptr, hptr.add(pos), len))
            {
                cands.set(pos);
            }
        }
        first_bin
    }
}

/// AVX2 fused pair + terminator + binary-byte scan.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_term_bits_bin(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: u8,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) -> Option<usize> {
    unsafe {
        let len = needle.len();
        let b0 = needle[0];
        let b1 = needle[k];
        let v0 = _mm256_set1_epi8(b0 as i8);
        let v1 = _mm256_set1_epi8(b1 as i8);
        let vt = _mm256_set1_epi8(term as i8);
        let vb = _mm256_set1_epi8(bin as i8);
        let limit = hay.len().saturating_sub(len);
        let cands_words = cands.words_mut();
        let terms_words = terms.words_mut();
        let nptr = needle.as_ptr();
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;
        let mut word_idx = 0usize;

        while i + 64 + k <= hay.len() {
            let p0 = hay.as_ptr().add(i);
            let c0_0 = _mm256_loadu_si256(p0 as *const __m256i);
            let c1_0 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
            let p1 = p0.add(32);
            let c0_1 = _mm256_loadu_si256(p1 as *const __m256i);
            let c1_1 = _mm256_loadu_si256(p1.add(k) as *const __m256i);

            let pm0 = _mm256_movemask_epi8(_mm256_and_si256(
                _mm256_cmpeq_epi8(c0_0, v0),
                _mm256_cmpeq_epi8(c1_0, v1),
            )) as u32;
            let pm1 = _mm256_movemask_epi8(_mm256_and_si256(
                _mm256_cmpeq_epi8(c0_1, v0),
                _mm256_cmpeq_epi8(c1_1, v1),
            )) as u32;

            let tm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vt)) as u32;
            let tm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vt)) as u32;
            *terms_words.get_unchecked_mut(word_idx) = u64::from(tm0) | (u64::from(tm1) << 32);

            if first_bin.is_none() {
                let bm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vb)) as u32;
                let bm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vb)) as u32;
                if bm0 != 0 {
                    first_bin = Some(i + bm0.trailing_zeros() as usize);
                } else if bm1 != 0 {
                    first_bin = Some(i + 32 + bm1.trailing_zeros() as usize);
                }
            }

            if len == 2 {
                *cands_words.get_unchecked_mut(word_idx) = u64::from(pm0) | (u64::from(pm1) << 32);
            } else if (pm0 | pm1) != 0 {
                let mut conf0 = 0u32;
                let mut m0 = pm0;
                while m0 != 0 {
                    let bit = m0.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                        conf0 |= 1u32 << bit;
                    }
                    m0 &= m0 - 1;
                }
                let mut conf1 = 0u32;
                let mut m1 = pm1;
                while m1 != 0 {
                    let bit = m1.trailing_zeros() as usize;
                    let cand = i + 32 + bit;
                    if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                        conf1 |= 1u32 << bit;
                    }
                    m1 &= m1 - 1;
                }
                *cands_words.get_unchecked_mut(word_idx) =
                    u64::from(conf0) | (u64::from(conf1) << 32);
            }
            i += 64;
            word_idx += 1;
        }
        while i + 32 + k <= hay.len() {
            let p0 = hay.as_ptr().add(i);
            let c0 = _mm256_loadu_si256(p0 as *const __m256i);
            let c1 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
            let pm = _mm256_movemask_epi8(_mm256_and_si256(
                _mm256_cmpeq_epi8(c0, v0),
                _mm256_cmpeq_epi8(c1, v1),
            )) as u32;
            let tm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
            if first_bin.is_none() {
                let bm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vb)) as u32;
                if bm != 0 {
                    first_bin = Some(i + bm.trailing_zeros() as usize);
                }
            }
            if len == 2 {
                if pm != 0 {
                    cands.push32(i, pm);
                }
            } else if pm != 0 {
                let mut conf = 0u32;
                let mut m = pm;
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                        conf |= 1u32 << bit;
                    }
                    m &= m - 1;
                }
                if conf != 0 {
                    cands.push32(i, conf);
                }
            }
            if tm != 0 {
                terms.push32(i, tm);
            }
            i += 32;
        }
        for (at, &b) in hay[i..].iter().enumerate() {
            let pos = i + at;
            if b == term {
                terms.set(pos);
            }
            if b == bin && first_bin.is_none() {
                first_bin = Some(pos);
            }
            if pos <= limit {
                if len == 2 {
                    if b == b0 && hay[pos + 1] == b1 {
                        cands.set(pos);
                    }
                } else if b == b0 && hay[pos + k] == b1 && &hay[pos..pos + len] == needle {
                    cands.set(pos);
                }
            }
        }
        first_bin
    }
}

/// Fold one 64-byte word of confirmed match starts (`conf`) and line
/// terminators (`tm`) into the running matched-line counter without any bitmap
/// storage.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(always)]
fn accumulate_word_lines(conf: u64, tm: u64, line_matched: &mut bool, count: &mut u64) {
    if conf == 0 {
        if tm != 0 {
            *line_matched = false;
        }
        return;
    }
    let mut prev_mask = 0u64;
    let mut c = conf;
    while c != 0 {
        let bit = c.trailing_zeros();
        let before_bit = (1u64 << bit) - 1;
        if (tm & (before_bit & !prev_mask)) != 0 {
            *line_matched = false;
        }
        if !*line_matched {
            *count += 1;
            *line_matched = true;
        }
        prev_mask = before_bit | (1u64 << bit);
        c &= c - 1;
    }
    if (tm & !prev_mask) != 0 {
        *line_matched = false;
    }
}

/// Count lines in `hay` containing at least one occurrence of `needle` (length
/// `>= 2`, containing neither `term` nor any binary sentinel in `bin`), in a
/// single zero-bitmap-write SIMD pass.
///
/// `bin` is `Some((byte, quit_at_bin))` for `BinaryDetection::Quit` / `Convert`
/// or `None` for `BinaryDetection::None`.
///
/// Returns `(matched_lines, first_binary_offset, bytes_searched)`:
/// - `matched_lines`: number of matching lines in the searched prefix,
/// - `first_binary_offset`: offset of the first `bin` byte encountered,
/// - `bytes_searched`: `first_bin` when `quit_at_bin` stopped early, else
///   `hay.len()`.
pub fn pair_count_lines(
    needle: &[u8],
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    if needle.len() < 2 || hay.is_empty() {
        return match bin {
            Some((b, true)) => match crate::memchr::memchr(b, hay) {
                Some(i) => (0, Some(i), i),
                None => (0, None, hay.len()),
            },
            Some((b, false)) => (0, crate::memchr::memchr(b, hay), hay.len()),
            None => (0, None, hay.len()),
        };
    }
    let k = k_for_pair(needle);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let tier = pair_tier();
        if tier >= 3 && hay.len() >= 64 + k {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_pair_count_lines(needle, k, term, bin, hay) };
        }
        if tier >= 2 && hay.len() >= 32 + k {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_pair_count_lines(needle, k, term, bin, hay) };
        }
    }
    scalar_pair_count_lines(needle, k, term, bin, hay)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_count_lines(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    unsafe {
        let len = needle.len();
        let b0 = needle[0];
        let b1 = needle[k];
        let v0 = _mm512_set1_epi8(b0 as i8);
        let v1 = _mm512_set1_epi8(b1 as i8);
        let vt = _mm512_set1_epi8(term as i8);
        let (has_bin, bin_byte, quit_at_bin) = match bin {
            Some((b, q)) => (true, b, q),
            None => (false, 0, false),
        };
        let vb = _mm512_set1_epi8(bin_byte as i8);
        let limit = hay.len().saturating_sub(len);
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut count = 0u64;
        let mut line_matched = false;
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;

        // 4x unrolled bulk loop (256 B/iter): uses `vpminub` for NUL checks
        // (1 single compare per 256 B) and skips newline comparisons completely
        // on empty blocks when `line_matched == false`.
        if !has_bin || bin_byte == 0 {
            while i + 256 + k <= hay.len() {
                let p0 = hptr.add(i);
                let p1 = p0.add(64);
                let p2 = p0.add(128);
                let p3 = p0.add(192);
                let c0_0 = _mm512_loadu_si512(p0 as *const _);
                let c1_0 = _mm512_loadu_si512(p0.add(k) as *const _);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let c1_1 = _mm512_loadu_si512(p1.add(k) as *const _);
                let c0_2 = _mm512_loadu_si512(p2 as *const _);
                let c1_2 = _mm512_loadu_si512(p2.add(k) as *const _);
                let c0_3 = _mm512_loadu_si512(p3 as *const _);
                let c1_3 = _mm512_loadu_si512(p3.add(k) as *const _);

                let pm0 = _mm512_cmpeq_epi8_mask(c0_0, v0) & _mm512_cmpeq_epi8_mask(c1_0, v1);
                let pm1 = _mm512_cmpeq_epi8_mask(c0_1, v0) & _mm512_cmpeq_epi8_mask(c1_1, v1);
                let pm2 = _mm512_cmpeq_epi8_mask(c0_2, v0) & _mm512_cmpeq_epi8_mask(c1_2, v1);
                let pm3 = _mm512_cmpeq_epi8_mask(c0_3, v0) & _mm512_cmpeq_epi8_mask(c1_3, v1);
                let any_bin = if has_bin {
                    let min0123 =
                        _mm512_min_epu8(_mm512_min_epu8(c0_0, c0_1), _mm512_min_epu8(c0_2, c0_3));
                    _mm512_cmpeq_epi8_mask(min0123, vb)
                } else {
                    0
                };
                if (pm0 | pm1 | pm2 | pm3 | any_bin) == 0 {
                    if line_matched {
                        let tm = _mm512_cmpeq_epi8_mask(c0_0, vt)
                            | _mm512_cmpeq_epi8_mask(c0_1, vt)
                            | _mm512_cmpeq_epi8_mask(c0_2, vt)
                            | _mm512_cmpeq_epi8_mask(c0_3, vt);
                        if tm != 0 {
                            line_matched = false;
                        }
                    }
                    i += 256;
                    continue;
                }
                let tm0 = _mm512_cmpeq_epi8_mask(c0_0, vt);
                let tm1 = _mm512_cmpeq_epi8_mask(c0_1, vt);
                let tm2 = _mm512_cmpeq_epi8_mask(c0_2, vt);
                let tm3 = _mm512_cmpeq_epi8_mask(c0_3, vt);
                let bm0 = if any_bin != 0 {
                    _mm512_cmpeq_epi8_mask(c0_0, vb)
                } else {
                    0
                };
                let bm1 = if any_bin != 0 {
                    _mm512_cmpeq_epi8_mask(c0_1, vb)
                } else {
                    0
                };
                let bm2 = if any_bin != 0 {
                    _mm512_cmpeq_epi8_mask(c0_2, vb)
                } else {
                    0
                };
                let bm3 = if any_bin != 0 {
                    _mm512_cmpeq_epi8_mask(c0_3, vb)
                } else {
                    0
                };
                for (sub, p, pm, mut tm, bm) in [
                    (0usize, p0, pm0, tm0, bm0),
                    (64, p1, pm1, tm1, bm1),
                    (128, p2, pm2, tm2, bm2),
                    (192, p3, pm3, tm3, bm3),
                ] {
                    let base = i + sub;
                    let mut conf = 0u64;
                    if pm != 0 {
                        if len == 2 {
                            conf = pm;
                        } else {
                            let mut m = pm;
                            while m != 0 {
                                let bit = m.trailing_zeros() as usize;
                                let cand = base + bit;
                                if cand <= limit && needle_at(nptr, p.add(bit), len) {
                                    conf |= 1u64 << bit;
                                }
                                m &= m - 1;
                            }
                        }
                    }
                    if bm != 0 {
                        let fb = bm.trailing_zeros();
                        if first_bin.is_none() {
                            first_bin = Some(base + fb as usize);
                        }
                        if quit_at_bin {
                            let before = (1u64 << fb) - 1;
                            accumulate_word_lines(
                                conf & before,
                                tm & before,
                                &mut line_matched,
                                &mut count,
                            );
                            return (count, first_bin, base + fb as usize);
                        }
                        tm |= bm;
                    }
                    accumulate_word_lines(conf, tm, &mut line_matched, &mut count);
                }
                i += 256;
            }
        }

        while i + 128 + k <= hay.len() {
            let p0 = hptr.add(i);
            let p1 = p0.add(64);
            let c0_0 = _mm512_loadu_si512(p0 as *const _);
            let c1_0 = _mm512_loadu_si512(p0.add(k) as *const _);
            let c0_1 = _mm512_loadu_si512(p1 as *const _);
            let c1_1 = _mm512_loadu_si512(p1.add(k) as *const _);

            let pm0 = _mm512_cmpeq_epi8_mask(c0_0, v0) & _mm512_cmpeq_epi8_mask(c1_0, v1);
            let pm1 = _mm512_cmpeq_epi8_mask(c0_1, v0) & _mm512_cmpeq_epi8_mask(c1_1, v1);
            let bm0 = if has_bin {
                _mm512_cmpeq_epi8_mask(c0_0, vb)
            } else {
                0
            };
            let bm1 = if has_bin {
                _mm512_cmpeq_epi8_mask(c0_1, vb)
            } else {
                0
            };
            if (pm0 | pm1) == 0 && (bm0 | bm1) == 0 {
                if line_matched {
                    let tm = _mm512_cmpeq_epi8_mask(c0_0, vt) | _mm512_cmpeq_epi8_mask(c0_1, vt);
                    if tm != 0 {
                        line_matched = false;
                    }
                }
                i += 128;
                continue;
            }
            let tm0 = _mm512_cmpeq_epi8_mask(c0_0, vt);
            let tm1 = _mm512_cmpeq_epi8_mask(c0_1, vt);
            for (sub, p, pm, mut tm, bm) in [(0usize, p0, pm0, tm0, bm0), (64, p1, pm1, tm1, bm1)] {
                let base = i + sub;
                let mut conf = 0u64;
                if pm != 0 {
                    if len == 2 {
                        conf = pm;
                    } else {
                        let mut m = pm;
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            let cand = base + bit;
                            if cand <= limit && needle_at(nptr, p.add(bit), len) {
                                conf |= 1u64 << bit;
                            }
                            m &= m - 1;
                        }
                    }
                }
                if bm != 0 {
                    let fb = bm.trailing_zeros();
                    if first_bin.is_none() {
                        first_bin = Some(base + fb as usize);
                    }
                    if quit_at_bin {
                        let before = (1u64 << fb) - 1;
                        accumulate_word_lines(
                            conf & before,
                            tm & before,
                            &mut line_matched,
                            &mut count,
                        );
                        return (count, first_bin, base + fb as usize);
                    }
                    tm |= bm;
                }
                accumulate_word_lines(conf, tm, &mut line_matched, &mut count);
            }
            i += 128;
        }
        while i + 64 + k <= hay.len() {
            let p0 = hptr.add(i);
            let c0 = _mm512_loadu_si512(p0 as *const _);
            let c1 = _mm512_loadu_si512(p0.add(k) as *const _);
            let pm = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);
            let bm = if has_bin {
                _mm512_cmpeq_epi8_mask(c0, vb)
            } else {
                0
            };
            if pm == 0 && bm == 0 {
                if line_matched && _mm512_cmpeq_epi8_mask(c0, vt) != 0 {
                    line_matched = false;
                }
                i += 64;
                continue;
            }
            let mut tm = _mm512_cmpeq_epi8_mask(c0, vt);
            let mut conf = 0u64;
            if pm != 0 {
                if len == 2 {
                    conf = pm;
                } else {
                    let mut m = pm;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u64 << bit;
                        }
                        m &= m - 1;
                    }
                }
            }
            if bm != 0 {
                let fb = bm.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(i + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(
                        conf & before,
                        tm & before,
                        &mut line_matched,
                        &mut count,
                    );
                    return (count, first_bin, i + fb as usize);
                }
                tm |= bm;
            }
            accumulate_word_lines(conf, tm, &mut line_matched, &mut count);
            i += 64;
        }
        tail_pair_count_lines(
            needle,
            k,
            term,
            bin,
            hay,
            i,
            &mut line_matched,
            &mut count,
            &mut first_bin,
        )
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_count_lines(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    unsafe {
        let len = needle.len();
        let b0 = needle[0];
        let b1 = needle[k];
        let v0 = _mm256_set1_epi8(b0 as i8);
        let v1 = _mm256_set1_epi8(b1 as i8);
        let vt = _mm256_set1_epi8(term as i8);
        let (has_bin, bin_byte, quit_at_bin) = match bin {
            Some((b, q)) => (true, b, q),
            None => (false, 0, false),
        };
        let vb = _mm256_set1_epi8(bin_byte as i8);
        let limit = hay.len().saturating_sub(len);
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut count = 0u64;
        let mut line_matched = false;
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;

        while i + 64 + k <= hay.len() {
            let p0 = hptr.add(i);
            let p1 = p0.add(32);
            let c0_0 = _mm256_loadu_si256(p0 as *const __m256i);
            let c1_0 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
            let c0_1 = _mm256_loadu_si256(p1 as *const __m256i);
            let c1_1 = _mm256_loadu_si256(p1.add(k) as *const __m256i);

            let pm0 = _mm256_movemask_epi8(_mm256_and_si256(
                _mm256_cmpeq_epi8(c0_0, v0),
                _mm256_cmpeq_epi8(c1_0, v1),
            )) as u32;
            let pm1 = _mm256_movemask_epi8(_mm256_and_si256(
                _mm256_cmpeq_epi8(c0_1, v0),
                _mm256_cmpeq_epi8(c1_1, v1),
            )) as u32;
            let pm = u64::from(pm0) | (u64::from(pm1) << 32);
            let bm = if has_bin {
                let b0m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vb)) as u32;
                let b1m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vb)) as u32;
                u64::from(b0m) | (u64::from(b1m) << 32)
            } else {
                0
            };
            if pm == 0 && bm == 0 {
                if line_matched {
                    let t0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vt)) as u32;
                    let t1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vt)) as u32;
                    if (t0 | t1) != 0 {
                        line_matched = false;
                    }
                }
                i += 64;
                continue;
            }
            let t0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vt)) as u32;
            let t1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vt)) as u32;
            let mut tm = u64::from(t0) | (u64::from(t1) << 32);
            let mut conf = 0u64;
            if pm != 0 {
                if len == 2 {
                    conf = pm;
                } else {
                    let mut m = pm;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u64 << bit;
                        }
                        m &= m - 1;
                    }
                }
            }
            if bm != 0 {
                let fb = bm.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(i + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(
                        conf & before,
                        tm & before,
                        &mut line_matched,
                        &mut count,
                    );
                    return (count, first_bin, i + fb as usize);
                }
                tm |= bm;
            }
            accumulate_word_lines(conf, tm, &mut line_matched, &mut count);
            i += 64;
        }
        tail_pair_count_lines(
            needle,
            k,
            term,
            bin,
            hay,
            i,
            &mut line_matched,
            &mut count,
            &mut first_bin,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn tail_pair_count_lines(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
    start: usize,
    line_matched: &mut bool,
    count: &mut u64,
    first_bin: &mut Option<usize>,
) -> (u64, Option<usize>, usize) {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    let limit = hay.len().saturating_sub(len);
    for (rel, &b) in hay[start..].iter().enumerate() {
        let pos = start + rel;
        if let Some((bb, quit)) = bin
            && b == bb
        {
            if first_bin.is_none() {
                *first_bin = Some(pos);
            }
            if quit {
                return (*count, *first_bin, pos);
            }
            *line_matched = false;
            continue;
        }
        if b == term {
            *line_matched = false;
            continue;
        }
        if !*line_matched
            && pos <= limit
            && b == b0
            && hay[pos + k] == b1
            && (len == 2 || &hay[pos..pos + len] == needle)
        {
            *count += 1;
            *line_matched = true;
        }
    }
    (*count, *first_bin, hay.len())
}

fn scalar_pair_count_lines(
    needle: &[u8],
    k: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    let mut line_matched = false;
    let mut count = 0u64;
    let mut first_bin = None;
    tail_pair_count_lines(
        needle,
        k,
        term,
        bin,
        hay,
        0,
        &mut line_matched,
        &mut count,
        &mut first_bin,
    )
}

/// Count lines in `hay` matching `prefix .{min_gap,} suffix` (both case-sensitive
/// literals of length `>= 2` containing neither `term` nor any sentinel in `bin`)
/// with zero bitmap storage and one streaming SIMD scan over `prefix`.
///
/// Once the earliest occurrence of `prefix` on a line is found, checking
/// `suffix` in `hay[hit + prefix.len() + min_gap .. line_end]` decides the
/// entire line: any later `prefix` on the same line searches a strict subset of
/// that suffix slice, so the scan always advances directly past `line_end`.
pub fn pair_count_lines_prefix_suffix(
    prefix: &[u8],
    suffix: &[u8],
    min_gap: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    let mut count = 0u64;
    let mut first_bin: Option<usize> = None;
    let mut pos = 0usize;
    let plen = prefix.len();
    let slen = suffix.len();
    match bin {
        None => {
            while pos < hay.len() {
                let Some(rel) = pair_find(prefix, &hay[pos..]) else {
                    break;
                };
                let hit = pos + rel;
                let after = hit + plen;
                let line_end =
                    crate::memchr::memchr(term, &hay[after..]).map_or(hay.len(), |r| after + r);
                let s_start = after + min_gap;
                if s_start + slen <= line_end
                    && pair_find(suffix, &hay[s_start..line_end]).is_some()
                {
                    count += 1;
                }
                pos = if line_end < hay.len() {
                    line_end + 1
                } else {
                    hay.len()
                };
            }
            (count, None, hay.len())
        }
        Some((b, true)) => {
            while pos < hay.len() {
                match pair_find_or_byte(prefix, b, &hay[pos..]) {
                    PairOrByte::Neither => return (count, None, hay.len()),
                    PairOrByte::Byte(rel_b) => {
                        let b_pos = pos + rel_b;
                        return (count, Some(b_pos), b_pos);
                    }
                    PairOrByte::Needle(rel_n) => {
                        let hit = pos + rel_n;
                        let after = hit + plen;
                        let s_start = after + min_gap;
                        match crate::memchr::memchr2(term, b, &hay[after..]) {
                            Some(r) if hay[after + r] == b => {
                                let b_pos = after + r;
                                if s_start + slen <= b_pos
                                    && pair_find(suffix, &hay[s_start..b_pos]).is_some()
                                {
                                    count += 1;
                                }
                                return (count, Some(b_pos), b_pos);
                            }
                            Some(r) => {
                                let line_end = after + r;
                                if s_start + slen <= line_end
                                    && pair_find(suffix, &hay[s_start..line_end]).is_some()
                                {
                                    count += 1;
                                }
                                pos = line_end + 1;
                            }
                            None => {
                                if s_start + slen <= hay.len()
                                    && pair_find(suffix, &hay[s_start..]).is_some()
                                {
                                    count += 1;
                                }
                                return (count, None, hay.len());
                            }
                        }
                    }
                }
            }
            (count, None, hay.len())
        }
        Some((b, false)) => {
            while pos < hay.len() {
                let rel_n = if first_bin.is_none() {
                    match pair_find_or_byte(prefix, b, &hay[pos..]) {
                        PairOrByte::Neither => break,
                        PairOrByte::Byte(rel_b) => {
                            let b_pos = pos + rel_b;
                            first_bin = Some(b_pos);
                            pos = b_pos + 1;
                            continue;
                        }
                        PairOrByte::Needle(n) => n,
                    }
                } else {
                    match pair_find(prefix, &hay[pos..]) {
                        None => break,
                        Some(n) => n,
                    }
                };
                let hit = pos + rel_n;
                let after = hit + plen;
                let s_start = after + min_gap;
                let line_end = match crate::memchr::memchr2(term, b, &hay[after..]) {
                    Some(r) => {
                        if hay[after + r] == b && first_bin.is_none() {
                            first_bin = Some(after + r);
                        }
                        after + r
                    }
                    None => hay.len(),
                };
                if s_start + slen <= line_end
                    && pair_find(suffix, &hay[s_start..line_end]).is_some()
                {
                    count += 1;
                }
                pos = if line_end < hay.len() {
                    line_end + 1
                } else {
                    hay.len()
                };
            }
            (count, first_bin, hay.len())
        }
    }
}

/// Count lines in `hay` containing at least one byte from `needles[..count]`
/// (`count` in `1..=3`, none equal to `term` or any sentinel in `bin`) in a
/// single zero-bitmap-write SIMD pass (2x-unrolled AVX-512BW / AVX2 / scalar).
pub fn byte_count_lines(
    needles: &[u8; 3],
    count_n: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    if count_n == 0 || count_n > 3 || hay.is_empty() {
        return match bin {
            Some((b, true)) => match crate::memchr::memchr(b, hay) {
                Some(i) => (0, Some(i), i),
                None => (0, None, hay.len()),
            },
            Some((b, false)) => (0, crate::memchr::memchr(b, hay), hay.len()),
            None => (0, None, hay.len()),
        };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let tier = pair_tier();
        if tier >= 3 && hay.len() >= 64 {
            // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
            return unsafe { avx512_byte_count_lines(needles, count_n, term, bin, hay) };
        }
        if tier >= 2 && hay.len() >= 64 {
            // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
            return unsafe { avx2_byte_count_lines(needles, count_n, term, bin, hay) };
        }
    }
    let mut line_matched = false;
    let mut count = 0u64;
    let mut first_bin = None;
    tail_byte_count_lines(
        needles,
        count_n,
        term,
        bin,
        hay,
        0,
        &mut line_matched,
        &mut count,
        &mut first_bin,
    )
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_byte_count_lines(
    needles: &[u8; 3],
    count_n: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    unsafe {
        let v0 = _mm512_set1_epi8(needles[0] as i8);
        let v1 = _mm512_set1_epi8(needles[1] as i8);
        let v2 = _mm512_set1_epi8(needles[2] as i8);
        let vt = _mm512_set1_epi8(term as i8);
        let (has_bin, bin_byte, quit_at_bin) = match bin {
            Some((b, q)) => (true, b, q),
            None => (false, 0, false),
        };
        let vb = _mm512_set1_epi8(bin_byte as i8);
        let hptr = hay.as_ptr();
        let mut count = 0u64;
        let mut line_matched = false;
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;

        while i + 128 <= hay.len() {
            let p0 = hptr.add(i);
            let p1 = p0.add(64);
            let c0 = _mm512_loadu_si512(p0 as *const _);
            let c1 = _mm512_loadu_si512(p1 as *const _);
            let (m0, m1) = match count_n {
                1 => (
                    _mm512_cmpeq_epi8_mask(c0, v0),
                    _mm512_cmpeq_epi8_mask(c1, v0),
                ),
                2 => (
                    _mm512_cmpeq_epi8_mask(c0, v0) | _mm512_cmpeq_epi8_mask(c0, v1),
                    _mm512_cmpeq_epi8_mask(c1, v0) | _mm512_cmpeq_epi8_mask(c1, v1),
                ),
                _ => (
                    _mm512_cmpeq_epi8_mask(c0, v0)
                        | _mm512_cmpeq_epi8_mask(c0, v1)
                        | _mm512_cmpeq_epi8_mask(c0, v2),
                    _mm512_cmpeq_epi8_mask(c1, v0)
                        | _mm512_cmpeq_epi8_mask(c1, v1)
                        | _mm512_cmpeq_epi8_mask(c1, v2),
                ),
            };
            let bm0 = if has_bin {
                _mm512_cmpeq_epi8_mask(c0, vb)
            } else {
                0
            };
            let bm1 = if has_bin {
                _mm512_cmpeq_epi8_mask(c1, vb)
            } else {
                0
            };
            if (m0 | m1) == 0 && (bm0 | bm1) == 0 {
                if line_matched {
                    let tm = _mm512_cmpeq_epi8_mask(c0, vt) | _mm512_cmpeq_epi8_mask(c1, vt);
                    if tm != 0 {
                        line_matched = false;
                    }
                }
                i += 128;
                continue;
            }
            let mut tm0 = _mm512_cmpeq_epi8_mask(c0, vt);
            let mut tm1 = _mm512_cmpeq_epi8_mask(c1, vt);
            if bm0 != 0 {
                let fb = bm0.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(i + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(m0 & before, tm0 & before, &mut line_matched, &mut count);
                    return (count, first_bin, i + fb as usize);
                }
                tm0 |= bm0;
            }
            accumulate_word_lines(m0, tm0, &mut line_matched, &mut count);
            if bm1 != 0 {
                let fb = bm1.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(i + 64 + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(m1 & before, tm1 & before, &mut line_matched, &mut count);
                    return (count, first_bin, i + 64 + fb as usize);
                }
                tm1 |= bm1;
            }
            accumulate_word_lines(m1, tm1, &mut line_matched, &mut count);
            i += 128;
        }
        while i + 64 <= hay.len() {
            let p0 = hptr.add(i);
            let c0 = _mm512_loadu_si512(p0 as *const _);
            let m0 = match count_n {
                1 => _mm512_cmpeq_epi8_mask(c0, v0),
                2 => _mm512_cmpeq_epi8_mask(c0, v0) | _mm512_cmpeq_epi8_mask(c0, v1),
                _ => {
                    _mm512_cmpeq_epi8_mask(c0, v0)
                        | _mm512_cmpeq_epi8_mask(c0, v1)
                        | _mm512_cmpeq_epi8_mask(c0, v2)
                }
            };
            let bm0 = if has_bin {
                _mm512_cmpeq_epi8_mask(c0, vb)
            } else {
                0
            };
            if m0 == 0 && bm0 == 0 {
                if line_matched && _mm512_cmpeq_epi8_mask(c0, vt) != 0 {
                    line_matched = false;
                }
                i += 64;
                continue;
            }
            let mut tm0 = _mm512_cmpeq_epi8_mask(c0, vt);
            if bm0 != 0 {
                let fb = bm0.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(i + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(m0 & before, tm0 & before, &mut line_matched, &mut count);
                    return (count, first_bin, i + fb as usize);
                }
                tm0 |= bm0;
            }
            accumulate_word_lines(m0, tm0, &mut line_matched, &mut count);
            i += 64;
        }
        tail_byte_count_lines(
            needles,
            count_n,
            term,
            bin,
            hay,
            i,
            &mut line_matched,
            &mut count,
            &mut first_bin,
        )
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_byte_count_lines(
    needles: &[u8; 3],
    count_n: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    unsafe {
        let v0 = _mm256_set1_epi8(needles[0] as i8);
        let v1 = _mm256_set1_epi8(needles[1] as i8);
        let v2 = _mm256_set1_epi8(needles[2] as i8);
        let vt = _mm256_set1_epi8(term as i8);
        let (has_bin, bin_byte, quit_at_bin) = match bin {
            Some((b, q)) => (true, b, q),
            None => (false, 0, false),
        };
        let vb = _mm256_set1_epi8(bin_byte as i8);
        let hptr = hay.as_ptr();
        let mut count = 0u64;
        let mut line_matched = false;
        let mut first_bin: Option<usize> = None;
        let mut i = 0usize;

        while i + 64 <= hay.len() {
            let p0 = hptr.add(i);
            let p1 = p0.add(32);
            let c0 = _mm256_loadu_si256(p0 as *const __m256i);
            let c1 = _mm256_loadu_si256(p1 as *const __m256i);
            let (m0, m1) = match count_n {
                1 => (
                    _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, v0)) as u32,
                    _mm256_movemask_epi8(_mm256_cmpeq_epi8(c1, v0)) as u32,
                ),
                2 => (
                    _mm256_movemask_epi8(_mm256_or_si256(
                        _mm256_cmpeq_epi8(c0, v0),
                        _mm256_cmpeq_epi8(c0, v1),
                    )) as u32,
                    _mm256_movemask_epi8(_mm256_or_si256(
                        _mm256_cmpeq_epi8(c1, v0),
                        _mm256_cmpeq_epi8(c1, v1),
                    )) as u32,
                ),
                _ => (
                    _mm256_movemask_epi8(_mm256_or_si256(
                        _mm256_or_si256(_mm256_cmpeq_epi8(c0, v0), _mm256_cmpeq_epi8(c0, v1)),
                        _mm256_cmpeq_epi8(c0, v2),
                    )) as u32,
                    _mm256_movemask_epi8(_mm256_or_si256(
                        _mm256_or_si256(_mm256_cmpeq_epi8(c1, v0), _mm256_cmpeq_epi8(c1, v1)),
                        _mm256_cmpeq_epi8(c1, v2),
                    )) as u32,
                ),
            };
            let m = u64::from(m0) | (u64::from(m1) << 32);
            let bm = if has_bin {
                let b0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vb)) as u32;
                let b1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c1, vb)) as u32;
                u64::from(b0) | (u64::from(b1) << 32)
            } else {
                0
            };
            if m == 0 && bm == 0 {
                if line_matched {
                    let t0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
                    let t1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c1, vt)) as u32;
                    if (t0 | t1) != 0 {
                        line_matched = false;
                    }
                }
                i += 64;
                continue;
            }
            let t0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
            let t1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c1, vt)) as u32;
            let mut tm = u64::from(t0) | (u64::from(t1) << 32);
            if bm != 0 {
                let fb = bm.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(i + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(m & before, tm & before, &mut line_matched, &mut count);
                    return (count, first_bin, i + fb as usize);
                }
                tm |= bm;
            }
            accumulate_word_lines(m, tm, &mut line_matched, &mut count);
            i += 64;
        }
        tail_byte_count_lines(
            needles,
            count_n,
            term,
            bin,
            hay,
            i,
            &mut line_matched,
            &mut count,
            &mut first_bin,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn tail_byte_count_lines(
    needles: &[u8; 3],
    count_n: usize,
    term: u8,
    bin: Option<(u8, bool)>,
    hay: &[u8],
    start: usize,
    line_matched: &mut bool,
    count: &mut u64,
    first_bin: &mut Option<usize>,
) -> (u64, Option<usize>, usize) {
    let n0 = needles[0];
    let n1 = needles[if count_n > 1 { 1 } else { 0 }];
    let n2 = needles[if count_n > 2 { 2 } else { 0 }];
    for (rel, &b) in hay[start..].iter().enumerate() {
        let pos = start + rel;
        if let Some((bb, quit)) = bin
            && b == bb
        {
            if first_bin.is_none() {
                *first_bin = Some(pos);
            }
            if quit {
                return (*count, *first_bin, pos);
            }
            *line_matched = false;
            continue;
        }
        if b == term {
            *line_matched = false;
            continue;
        }
        if !*line_matched && (b == n0 || b == n1 || b == n2) {
            *count += 1;
            *line_matched = true;
        }
    }
    (*count, *first_bin, hay.len())
}

/// Scalar fused pair + terminator + optional binary-byte scan.
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn scalar_pair_term_bits_bin(
    needle: &[u8],
    k: usize,
    term: u8,
    bin_byte: Option<u8>,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) -> Option<usize> {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    let limit = hay.len().saturating_sub(len);
    let mut first_bin = None;
    for (at, &b) in hay.iter().enumerate() {
        if b == term {
            terms.set(at);
        }
        if bin_byte == Some(b) && first_bin.is_none() {
            first_bin = Some(at);
        }
        if at <= limit {
            if len == 2 {
                if b == b0 && hay[at + 1] == b1 {
                    cands.set(at);
                }
            } else if b == b0 && hay[at + k] == b1 && &hay[at..at + len] == needle {
                cands.set(at);
            }
        }
    }
    first_bin
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_term_bits(
    needle: &[u8],
    k: usize,
    term: u8,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    unsafe {
        let v0 = vdupq_n_u8(b0);
        let v1 = vdupq_n_u8(b1);
        let vt = vdupq_n_u8(term);
        let limit = hay.len() - len;
        let mut i = 0usize;
        while i + 16 + k <= hay.len() {
            let p = hay.as_ptr().add(i);
            let c0 = vld1q_u8(p);
            let c1 = vld1q_u8(p.add(k));
            let tm = neon_movemask_16(vceqq_u8(c0, vt));
            terms.push16(i, tm);
            let cm = vandq_u8(vceqq_u8(c0, v0), vceqq_u8(c1, v1));
            if vmaxvq_u8(cm) != 0 {
                let mut mask = neon_movemask_16(cm);
                let mut conf = 0u16;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && (len == 2 || &hay[cand..cand + len] == needle) {
                        conf |= 1u16 << bit;
                    }
                    mask &= mask - 1;
                }
                cands.push16(i, conf);
            }
            i += 16;
        }
        while i < hay.len() {
            let b = *hay.get_unchecked(i);
            if b == term {
                terms.set(i);
            }
            if i <= limit
                && b == b0
                && *hay.get_unchecked(i + k) == b1
                && (len == 2 || &hay[i..i + len] == needle)
            {
                cands.set(i);
            }
            i += 1;
        }
    }
}

/// AVX-512 fused pair + terminator scan.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_term_bits(
    needle: &[u8],
    k: usize,
    term: u8,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) {
    unsafe {
        let len = needle.len();
        let b0 = needle[0];
        let b1 = needle[k];
        let v0 = _mm512_set1_epi8(b0 as i8);
        let v1 = _mm512_set1_epi8(b1 as i8);
        let vt = _mm512_set1_epi8(term as i8);
        let limit = hay.len().saturating_sub(len);
        let cands_words = cands.words_mut();
        let terms_words = terms.words_mut();
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut i = 0usize;
        let mut word_idx = 0usize;

        if len == 2 {
            while i + 64 + k <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0 as *const _);
                let c1 = _mm512_loadu_si512(p0.add(k) as *const _);
                let pair_mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);
                let term_mask = _mm512_cmpeq_epi8_mask(c0, vt);
                if pair_mask != 0 {
                    cands_words[word_idx] |= pair_mask;
                }
                if term_mask != 0 {
                    terms_words[word_idx] |= term_mask;
                }
                i += 64;
                word_idx += 1;
            }
        } else {
            while i + 64 + k <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0 as *const _);
                let c1 = _mm512_loadu_si512(p0.add(k) as *const _);
                let mut pair_mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);
                let term_mask = _mm512_cmpeq_epi8_mask(c0, vt);

                if pair_mask != 0 {
                    let mut conf = 0u64;
                    while pair_mask != 0 {
                        let bit = pair_mask.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u64 << bit;
                        }
                        pair_mask &= pair_mask - 1;
                    }
                    if conf != 0 {
                        cands_words[word_idx] |= conf;
                    }
                }
                if term_mask != 0 {
                    terms_words[word_idx] |= term_mask;
                }
                i += 64;
                word_idx += 1;
            }
        }

        for (at, &b) in hay[i..].iter().enumerate() {
            let pos = i + at;
            if b == term {
                terms.set(pos);
            }
            if pos <= limit
                && b == b0
                && *hptr.add(pos + k) == b1
                && (len == 2 || needle_at(nptr, hptr.add(pos), len))
            {
                cands.set(pos);
            }
        }
    }
}

/// Fill only `terms` from a pre-cleared map (the pair scan was skipped).
fn term_bits_into(term: u8, hay: &[u8], terms: &mut BitMap) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            unsafe { avx512_bits(&[term, 0, 0], 1, hay, terms) };
            return;
        }
        if crate::detect::avx2() {
            unsafe { avx2_bits(&[term, 0, 0], 1, hay, terms) };
            return;
        }
    }
    scalar_bits(&[term, 0, 0], 1, hay, terms);
}

/// AVX2 fused pair + terminator scan.
///
/// The pair comparison needs loads at `i` and `i+k`; the terminator
/// comparison needs a load at `i`. The pair's `i` load is shared with the
/// term comparison — that is the whole saving. Six loads become four per
/// 64-byte chunk, and two `movemask`+store rounds happen from one pass
/// instead of two.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_term_bits(
    needle: &[u8],
    k: usize,
    term: u8,
    hay: &[u8],
    cands: &mut BitMap,
    terms: &mut BitMap,
) {
    unsafe {
        let len = needle.len();
        let b0 = needle[0];
        let b1 = needle[k];
        let v0 = _mm256_set1_epi8(b0 as i8);
        let v1 = _mm256_set1_epi8(b1 as i8);
        let vt = _mm256_set1_epi8(term as i8);
        let limit = hay.len().saturating_sub(len);
        let cands_words = cands.words_mut();
        let terms_words = terms.words_mut();
        let mut i = 0usize;

        if len == 2 {
            let mut word_idx = 0usize;
            // 64-byte chunks: two 32-byte halves, both maps from one pass.
            while i + 64 + k <= hay.len() {
                let p0 = hay.as_ptr().add(i);
                let c0_0 = _mm256_loadu_si256(p0 as *const __m256i);
                let c1_0 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
                let p1 = p0.add(32);
                let c0_1 = _mm256_loadu_si256(p1 as *const __m256i);
                let c1_1 = _mm256_loadu_si256(p1.add(k) as *const __m256i);

                let pm0 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_0, v0),
                    _mm256_cmpeq_epi8(c1_0, v1),
                )) as u32;
                let pm1 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_1, v0),
                    _mm256_cmpeq_epi8(c1_1, v1),
                )) as u32;
                let pair_word = u64::from(pm0) | (u64::from(pm1) << 32);

                // Term mask reuses c0_0 / c0_1 — no extra load.
                let tm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vt)) as u32;
                let tm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vt)) as u32;
                let term_word = u64::from(tm0) | (u64::from(tm1) << 32);

                if pair_word != 0 {
                    cands_words[word_idx] |= pair_word;
                }
                if term_word != 0 {
                    terms_words[word_idx] |= term_word;
                }
                i += 64;
                word_idx += 1;
            }
            // 32-byte tail chunk.
            while i + 32 + k <= hay.len() {
                let p0 = hay.as_ptr().add(i);
                let c0 = _mm256_loadu_si256(p0 as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
                let pm = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0, v0),
                    _mm256_cmpeq_epi8(c1, v1),
                )) as u32;
                let tm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
                if pm != 0 {
                    cands.push32(i, pm);
                }
                if tm != 0 {
                    terms.push32(i, tm);
                }
                i += 32;
            }
        } else {
            // 3+-byte needle: pair is a prefilter, each hit needs verification.
            let nptr = needle.as_ptr();
            let mut word_idx = 0usize;
            while i + 64 + k <= hay.len() {
                let p0 = hay.as_ptr().add(i);
                let c0_0 = _mm256_loadu_si256(p0 as *const __m256i);
                let c1_0 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
                let p1 = p0.add(32);
                let c0_1 = _mm256_loadu_si256(p1 as *const __m256i);
                let c1_1 = _mm256_loadu_si256(p1.add(k) as *const __m256i);

                let pm0 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_0, v0),
                    _mm256_cmpeq_epi8(c1_0, v1),
                )) as u32;
                let pm1 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_1, v0),
                    _mm256_cmpeq_epi8(c1_1, v1),
                )) as u32;

                let tm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_0, vt)) as u32;
                let tm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0_1, vt)) as u32;
                let term_word = u64::from(tm0) | (u64::from(tm1) << 32);

                if (pm0 | pm1) != 0 {
                    let mut conf0 = 0u32;
                    let mut m0 = pm0;
                    while m0 != 0 {
                        let bit = m0.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf0 |= 1u32 << bit;
                        }
                        m0 &= m0 - 1;
                    }
                    let mut conf1 = 0u32;
                    let mut m1 = pm1;
                    while m1 != 0 {
                        let bit = m1.trailing_zeros() as usize;
                        let cand = i + 32 + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            conf1 |= 1u32 << bit;
                        }
                        m1 &= m1 - 1;
                    }
                    let pair_word = u64::from(conf0) | (u64::from(conf1) << 32);
                    if pair_word != 0 {
                        cands_words[word_idx] |= pair_word;
                    }
                }
                if term_word != 0 {
                    terms_words[word_idx] |= term_word;
                }
                i += 64;
                word_idx += 1;
            }
            while i + 32 + k <= hay.len() {
                let p0 = hay.as_ptr().add(i);
                let c0 = _mm256_loadu_si256(p0 as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(k) as *const __m256i);
                let pm = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0, v0),
                    _mm256_cmpeq_epi8(c1, v1),
                )) as u32;
                let tm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c0, vt)) as u32;
                if pm != 0 {
                    let mut conf = 0u32;
                    let mut m = pm;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u32 << bit;
                        }
                        m &= m - 1;
                    }
                    if conf != 0 {
                        cands.push32(i, conf);
                    }
                }
                if tm != 0 {
                    terms.push32(i, tm);
                }
                i += 32;
            }
        }
        // Scalar tail for both maps.
        for (at, &b) in hay[i..].iter().enumerate() {
            let pos = i + at;
            if b == term {
                terms.set(pos);
            }
            if pos <= limit {
                if len == 2 {
                    if hay[pos] == b0 && hay[pos + 1] == b1 {
                        cands.set(pos);
                    }
                } else if hay[pos] == b0 && hay[pos + k] == b1 && &hay[pos..pos + len] == needle {
                    cands.set(pos);
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_offsets(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
    out: &mut Vec<usize>,
) {
    unsafe {
        let len = needle.len();
        let (i0, i1) = (pair.first, pair.second);
        let hi = i0.max(i1);
        let b0 = needle[i0];
        let b1 = needle[i1];
        let v0 = _mm512_set1_epi8(b0 as i8);
        let v1 = _mm512_set1_epi8(b1 as i8);
        let limit = hay.len() - len;
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut i = 0usize;

        if len == 2 {
            while i + 64 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0.add(i0) as *const _);
                let c1 = _mm512_loadu_si512(p0.add(i1) as *const _);
                let mut mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    out.push(i + bit);
                    mask &= mask - 1;
                }
                i += 64;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0 && *hptr.add(i + i1) == b1 {
                    out.push(i);
                }
                i += 1;
            }
        } else {
            while i + 64 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0.add(i0) as *const _);
                let c1 = _mm512_loadu_si512(p0.add(i1) as *const _);
                let mut mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                        out.push(cand);
                    }
                    mask &= mask - 1;
                }
                i += 64;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0
                    && *hptr.add(i + i1) == b1
                    && needle_at(nptr, hptr.add(i), len)
                {
                    out.push(i);
                }
                i += 1;
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512bw")]
unsafe fn avx512_pair_bits(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
    out: &mut BitMap,
) {
    unsafe {
        let len = needle.len();
        let (i0, i1) = (pair.first, pair.second);
        let hi = i0.max(i1);
        let b0 = needle[i0];
        let b1 = needle[i1];
        let v0 = _mm512_set1_epi8(b0 as i8);
        let v1 = _mm512_set1_epi8(b1 as i8);
        let limit = hay.len() - len;
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut i = 0usize;
        let out_words = out.words_mut();
        let mut word_idx = 0usize;

        if len == 2 {
            while i + 64 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0.add(i0) as *const _);
                let c1 = _mm512_loadu_si512(p0.add(i1) as *const _);
                let mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);

                if mask != 0 {
                    out_words[word_idx] |= mask;
                }
                i += 64;
                word_idx += 1;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0 && *hptr.add(i + i1) == b1 {
                    out.set(i);
                }
                i += 1;
            }
        } else {
            while i + 64 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0.add(i0) as *const _);
                let c1 = _mm512_loadu_si512(p0.add(i1) as *const _);
                let mut mask = _mm512_cmpeq_epi8_mask(c0, v0) & _mm512_cmpeq_epi8_mask(c1, v1);

                if mask != 0 {
                    let mut conf: u64 = 0;
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u64 << bit;
                        }
                        mask &= mask - 1;
                    }
                    if conf != 0 {
                        out_words[word_idx] |= conf;
                    }
                }
                i += 64;
                word_idx += 1;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0
                    && *hptr.add(i + i1) == b1
                    && needle_at(nptr, hptr.add(i), len)
                {
                    out.set(i);
                }
                i += 1;
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_offsets(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
    out: &mut Vec<usize>,
) {
    unsafe {
        let len = needle.len();
        let (i0, i1) = (pair.first, pair.second);
        let hi = i0.max(i1);
        let b0 = needle[i0];
        let b1 = needle[i1];
        let v0 = _mm256_set1_epi8(b0 as i8);
        let v1 = _mm256_set1_epi8(b1 as i8);
        let limit = hay.len() - len;
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut i = 0usize;

        if len == 2 {
            while i + 32 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm256_loadu_si256(p0.add(i0) as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(i1) as *const __m256i);
                let mut mask = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0, v0),
                    _mm256_cmpeq_epi8(c1, v1),
                )) as u32;

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    out.push(i + bit);
                    mask &= mask - 1;
                }
                i += 32;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0 && *hptr.add(i + i1) == b1 {
                    out.push(i);
                }
                i += 1;
            }
        } else {
            while i + 32 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm256_loadu_si256(p0.add(i0) as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(i1) as *const __m256i);
                let mut mask = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0, v0),
                    _mm256_cmpeq_epi8(c1, v1),
                )) as u32;

                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                        out.push(cand);
                    }
                    mask &= mask - 1;
                }
                i += 32;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0
                    && *hptr.add(i + i1) == b1
                    && needle_at(nptr, hptr.add(i), len)
                {
                    out.push(i);
                }
                i += 1;
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_pair_bits(
    needle: &[u8],
    pair: super::frequency::RarePair,
    hay: &[u8],
    out: &mut BitMap,
) {
    unsafe {
        let len = needle.len();
        let (i0, i1) = (pair.first, pair.second);
        let hi = i0.max(i1);
        let b0 = needle[i0];
        let b1 = needle[i1];
        let v0 = _mm256_set1_epi8(b0 as i8);
        let v1 = _mm256_set1_epi8(b1 as i8);
        let limit = hay.len() - len;
        let nptr = needle.as_ptr();
        let hptr = hay.as_ptr();
        let mut i = 0usize;
        let out_words = out.words_mut();
        let mut word_idx = 0usize;

        if len == 2 {
            while i + 64 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0_0 = _mm256_loadu_si256(p0.add(i0) as *const __m256i);
                let c1_0 = _mm256_loadu_si256(p0.add(i1) as *const __m256i);
                let p1 = p0.add(32);
                let c0_1 = _mm256_loadu_si256(p1.add(i0) as *const __m256i);
                let c1_1 = _mm256_loadu_si256(p1.add(i1) as *const __m256i);

                let mask0 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_0, v0),
                    _mm256_cmpeq_epi8(c1_0, v1),
                )) as u32;
                let mask1 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_1, v0),
                    _mm256_cmpeq_epi8(c1_1, v1),
                )) as u32;
                let res = u64::from(mask0) | (u64::from(mask1) << 32);

                if res != 0 {
                    out_words[word_idx] |= res;
                }
                i += 64;
                word_idx += 1;
            }

            while i + 32 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm256_loadu_si256(p0.add(i0) as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(i1) as *const __m256i);
                let mask = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0, v0),
                    _mm256_cmpeq_epi8(c1, v1),
                )) as u32;

                if mask != 0 {
                    out.push32(i, mask);
                }
                i += 32;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0 && *hptr.add(i + i1) == b1 {
                    out.set(i);
                }
                i += 1;
            }
        } else {
            while i + 64 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0_0 = _mm256_loadu_si256(p0.add(i0) as *const __m256i);
                let c1_0 = _mm256_loadu_si256(p0.add(i1) as *const __m256i);
                let p1 = p0.add(32);
                let c0_1 = _mm256_loadu_si256(p1.add(i0) as *const __m256i);
                let c1_1 = _mm256_loadu_si256(p1.add(i1) as *const __m256i);

                let mask0 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_0, v0),
                    _mm256_cmpeq_epi8(c1_0, v1),
                )) as u32;
                let mask1 = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0_1, v0),
                    _mm256_cmpeq_epi8(c1_1, v1),
                )) as u32;

                if (mask0 | mask1) != 0 {
                    let mut conf0 = 0u32;
                    let mut m0 = mask0;
                    while m0 != 0 {
                        let bit = m0.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf0 |= 1u32 << bit;
                        }
                        m0 &= m0 - 1;
                    }

                    let mut conf1 = 0u32;
                    let mut m1 = mask1;
                    while m1 != 0 {
                        let bit = m1.trailing_zeros() as usize;
                        let cand = i + 32 + bit;
                        if cand <= limit && needle_at(nptr, p1.add(bit), len) {
                            conf1 |= 1u32 << bit;
                        }
                        m1 &= m1 - 1;
                    }

                    let res = u64::from(conf0) | (u64::from(conf1) << 32);
                    if res != 0 {
                        out_words[word_idx] |= res;
                    }
                }
                i += 64;
                word_idx += 1;
            }

            while i + 32 + hi <= hay.len() {
                let p0 = hptr.add(i);
                let c0 = _mm256_loadu_si256(p0.add(i0) as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(i1) as *const __m256i);
                let mut mask = _mm256_movemask_epi8(_mm256_and_si256(
                    _mm256_cmpeq_epi8(c0, v0),
                    _mm256_cmpeq_epi8(c1, v1),
                )) as u32;

                if mask != 0 {
                    let mut conf = 0u32;
                    while mask != 0 {
                        let bit = mask.trailing_zeros() as usize;
                        let cand = i + bit;
                        if cand <= limit && needle_at(nptr, p0.add(bit), len) {
                            conf |= 1u32 << bit;
                        }
                        mask &= mask - 1;
                    }
                    if conf != 0 {
                        out.push32(i, conf);
                    }
                }
                i += 32;
            }

            while i <= limit {
                if *hptr.add(i + i0) == b0
                    && *hptr.add(i + i1) == b1
                    && needle_at(nptr, hptr.add(i), len)
                {
                    out.set(i);
                }
                i += 1;
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_offsets(needle: &[u8], k: usize, hay: &[u8], out: &mut Vec<usize>) {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    unsafe {
        let v0 = vdupq_n_u8(b0);
        let v1 = vdupq_n_u8(b1);
        let limit = hay.len() - len;
        let mut i = 0usize;

        while i + 16 + k <= hay.len() {
            let p0 = hay.as_ptr().add(i);
            let c0 = vld1q_u8(p0);
            let c1 = vld1q_u8(p0.add(k));
            let m = vandq_u8(vceqq_u8(c0, v0), vceqq_u8(c1, v1));
            if vmaxvq_u8(m) != 0 {
                let mut mask = neon_movemask_16(m);
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && (len == 2 || &hay[cand..cand + len] == needle) {
                        out.push(cand);
                    }
                    mask &= mask - 1;
                }
            }
            i += 16;
        }

        while i <= limit {
            if hay[i] == b0 && hay[i + k] == b1 && (len == 2 || &hay[i..i + len] == needle) {
                out.push(i);
            }
            i += 1;
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_pair_bits(needle: &[u8], k: usize, hay: &[u8], out: &mut BitMap) {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    unsafe {
        let v0 = vdupq_n_u8(b0);
        let v1 = vdupq_n_u8(b1);
        let limit = hay.len() - len;
        let mut i = 0usize;

        while i + 16 + k <= hay.len() {
            let p0 = hay.as_ptr().add(i);
            let c0 = vld1q_u8(p0);
            let c1 = vld1q_u8(p0.add(k));
            let m = vandq_u8(vceqq_u8(c0, v0), vceqq_u8(c1, v1));
            if vmaxvq_u8(m) != 0 {
                let mut mask = neon_movemask_16(m);
                let mut conf = 0u16;
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    let cand = i + bit;
                    if cand <= limit && (len == 2 || &hay[cand..cand + len] == needle) {
                        conf |= 1u16 << bit;
                    }
                    mask &= mask - 1;
                }
                out.push16(i, conf);
            }
            i += 16;
        }

        while i <= limit {
            if hay[i] == b0 && hay[i + k] == b1 && (len == 2 || &hay[i..i + len] == needle) {
                out.set(i);
            }
            i += 1;
        }
    }
}

// The oracle of the paired-byte paths, for the reason `scalar_count_byte`
// carries: it stays compiled on every target, and a build without the
// test harness calls nothing here.
#[allow(dead_code)]
fn scalar_pair_offsets(needle: &[u8], k: usize, hay: &[u8], out: &mut Vec<usize>) {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    let limit = hay.len() - len;
    if len == 2 {
        for i in 0..=limit {
            if hay[i] == b0 && hay[i + 1] == b1 {
                out.push(i);
            }
        }
    } else {
        for i in 0..=limit {
            if hay[i] == b0 && hay[i + k] == b1 && &hay[i..i + len] == needle {
                out.push(i);
            }
        }
    }
}

// The oracle of the paired-byte paths, for the reason `scalar_count_byte`
// carries: it stays compiled on every target, and a build without the
// test harness calls nothing here.
#[allow(dead_code)]
fn scalar_pair_bits(needle: &[u8], k: usize, hay: &[u8], out: &mut BitMap) {
    let len = needle.len();
    let b0 = needle[0];
    let b1 = needle[k];
    let limit = hay.len() - len;
    if len == 2 {
        for i in 0..=limit {
            if hay[i] == b0 && hay[i + 1] == b1 {
                out.set(i);
            }
        }
    } else {
        for i in 0..=limit {
            if hay[i] == b0 && hay[i + k] == b1 && &hay[i..i + len] == needle {
                out.set(i);
            }
        }
    }
}

/// The definition [`avx2_bits`] implements in vector form. The tests hold the
/// two to it on every input, and it is what runs when AVX2 is absent.
fn scalar_bits(needles: &[u8; 3], count: usize, hay: &[u8], out: &mut BitMap) {
    for (at, &b) in hay.iter().enumerate() {
        if needles[..count].contains(&b) {
            out.set(at);
        }
    }
}

/// 256-bit byte membership set for [`MatchMask`] terms.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ByteClass {
    words: [u64; 4],
}

impl ByteClass {
    /// The class of exactly `b`.
    #[must_use]
    pub fn single(b: u8) -> Self {
        let mut c = Self::default();
        c.insert(b);
        c
    }

    /// The class of no bytes at all, which matches nothing and is not the same
    /// answer as a class of every byte.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// The class of every byte.
    #[must_use]
    pub fn any() -> Self {
        Self {
            words: [u64::MAX; 4],
        }
    }

    /// The class of every byte except `b`.
    #[must_use]
    pub fn any_except(b: u8) -> Self {
        let mut c = Self::any();
        c.remove(b);
        c
    }

    /// Add `b`.
    pub fn insert(&mut self, b: u8) {
        self.words[usize::from(b >> 6)] |= 1u64 << (b & 63);
    }

    /// Drop `b`.
    pub fn remove(&mut self, b: u8) {
        self.words[usize::from(b >> 6)] &= !(1u64 << (b & 63));
    }

    /// Whether `b` is a member.
    #[inline]
    pub fn contains(&self, b: u8) -> bool {
        (self.words[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0
    }

    /// Whether the class is a single byte, and which.
    #[must_use]
    pub fn sole(&self) -> Option<u8> {
        let mut found = None;
        for (i, &w) in self.words.iter().enumerate() {
            let mut w = w;
            while w != 0 {
                if found.is_some() {
                    return None;
                }
                found = Some((i as u8) * 64 + w.trailing_zeros() as u8);
                w &= w - 1;
            }
        }
        found
    }

    /// How many bytes the class accepts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Whether the class accepts nothing, which would make every AND through
    /// it zero and the mask a prefilter that filters everything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Union of two classes.
    #[must_use]
    pub fn union(mut self, other: &Self) -> Self {
        for (a, b) in self.words.iter_mut().zip(&other.words) {
            *a |= *b;
        }
        self
    }

    /// The two `pshufb` lookup tables, as `[lo, hi]`, or `None` if the class
    /// cannot be partitioned into 8 or fewer distinct low-nibble masks.
    ///
    /// Each distinct non-empty low-nibble mask across the 16 high nibbles is
    /// assigned a unique bit in `0..8`. High nibble `h` sets this bit in
    /// `hi[h]`, and each member low nibble `l` sets this bit in `lo[l]`.
    /// Then `lo[l] & hi[h] != 0` is true if and only if `(h << 4) | l` is
    /// strictly a member of the class, eliminating false positives from the
    /// Cartesian product of high and low nibbles.
    #[must_use]
    pub fn tables(&self) -> Option<[[u8; 32]; 2]> {
        let (mut lo, mut hi) = ([0u8; 16], [0u8; 16]);
        let mut distinct_masks = [0u16; 8];
        let mut num_distinct = 0usize;

        for (h, hi_slot) in hi.iter_mut().enumerate() {
            let mut l_mask = 0u16;
            for l in 0..16usize {
                if self.contains((h * 16 + l) as u8) {
                    l_mask |= 1 << l;
                }
            }
            if l_mask == 0 {
                continue;
            }
            let bit_idx = if let Some(pos) = distinct_masks[..num_distinct]
                .iter()
                .position(|&m| m == l_mask)
            {
                pos
            } else {
                if num_distinct >= 8 {
                    return None;
                }
                distinct_masks[num_distinct] = l_mask;
                let idx = num_distinct;
                num_distinct += 1;
                idx
            };
            let bit = 1u8 << bit_idx;
            *hi_slot |= bit;
            for (l, lo_slot) in lo.iter_mut().enumerate() {
                if (l_mask & (1 << l)) != 0 {
                    *lo_slot |= bit;
                }
            }
        }

        let mut out = [[0u8; 32]; 2];
        out[0][..16].copy_from_slice(&lo);
        out[0][16..].copy_from_slice(&lo);
        out[1][..16].copy_from_slice(&hi);
        out[1][16..].copy_from_slice(&hi);
        Some(out)
    }
}

/// Maximum distinct non-singleton byte classes per [`MatchMask`] (16 `vpshufb` register pairs).
pub const MAX_MASK_CLASSES: usize = 16;

/// Maximum total AND terms across all branches of a [`MatchMask`].
pub const MAX_MASK_TERMS: usize = 24;

/// Maximum branches per [`MatchMask`].
pub const MAX_MASK_BRANCHES: usize = 8;

/// Single byte-class requirement at `shift` bytes from match start.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MaskTerm {
    pub class: ByteClass,
    pub shift: usize,
}

/// Conjunction of [`MaskTerm`]s representing one way a match can start.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MaskBranch {
    pub terms: Vec<MaskTerm>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Op {
    shift: u8,
    class: u8,
    byte: u8,
}

impl Op {
    const SINGLE: u8 = 0xFF;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Branch {
    start: u32,
    /// Prefix count of single-byte (`vpcmpeqb`) ops before general nibble-lookup ops.
    split: u8,
    len: u8,
}

/// Disjunction of conjunctions of shifted [`ByteClass`] tests evaluated into a [`BitMap`].
///
/// Each term at `shift` is evaluated by loading `hay[base + shift ..]` directly without
/// bit-shifting. When `decides` is true, set bits represent complete matches rather than
/// mere prefilter candidates.
#[derive(Clone, Debug)]
pub struct MatchMask {
    classes: Vec<ByteClass>,
    tables: Vec<[u8; 32]>,
    ops: Vec<Op>,
    branches: Vec<Branch>,
    width: usize,
    decides: bool,
    line_cut: Option<usize>,
}

/// Return the narrowest branch width when `decides` is true and every branch covers
/// contiguous offsets `0..len` with classes rejecting `b'\n'`.
///
/// Under those two invariants, any branch wider than `narrowest` starting within the
/// trailing `narrowest - 1` bytes of a line must inspect `buf[line_end]` (`b'\n'`) at
/// one of its contiguous terms and reject it, so cutting `narrowest - 1` bytes from the
/// line end settles every branch soundly.
fn line_cut(branches: &[Vec<(usize, ByteClass)>], decides: bool) -> Option<usize> {
    if !decides || branches.is_empty() {
        return None;
    }
    let mut narrowest = usize::MAX;
    for v in branches {
        for (want, (shift, class)) in v.iter().enumerate() {
            if *shift != want || class.contains(b'\n') {
                return None;
            }
        }
        narrowest = core::cmp::min(narrowest, v.len());
    }
    Some(narrowest)
}

impl MatchMask {
    /// Compile `branches` into a SIMD-evaluatable mask, or `None` if out of budget,
    /// empty, contradictory at any offset, or unpartitionable into 8-bit nibble tables.
    #[must_use]
    pub fn new(branches: Vec<MaskBranch>, decides: bool) -> Option<Self> {
        if branches.is_empty() || branches.len() > MAX_MASK_BRANCHES {
            return None;
        }
        let mut ordered: Vec<Vec<(usize, ByteClass)>> = Vec::with_capacity(branches.len());
        for b in &branches {
            let mut v: Vec<(usize, ByteClass)> =
                b.terms.iter().map(|t| (t.shift, t.class)).collect();
            if v.iter().any(|(s, c)| c.is_empty() || *s > u8::MAX as usize) {
                return None;
            }
            v.sort_unstable_by_key(|(s, _)| *s);
            if v.windows(2).any(|w| w[0].0 == w[1].0) {
                return None;
            }
            ordered.push(v);
        }
        // Merge branches with identical offset shapes by unioning their classes.
        let mut merged: Vec<Vec<(usize, ByteClass)>> = Vec::new();
        for v in ordered {
            match merged
                .iter_mut()
                .find(|m| m.len() == v.len() && m.iter().zip(&v).all(|(a, b)| a.0 == b.0))
            {
                Some(m) => {
                    for (a, (_, b)) in m.iter_mut().zip(&v) {
                        a.1 = a.1.union(b);
                    }
                }
                None => merged.push(v),
            }
        }
        let mut mask = Self {
            classes: Vec::new(),
            tables: Vec::new(),
            ops: Vec::new(),
            branches: Vec::with_capacity(merged.len()),
            width: 0,
            decides,
            line_cut: line_cut(&merged, decides),
        };
        for v in &merged {
            if mask.ops.len() + v.len() > MAX_MASK_TERMS {
                return None;
            }
            let start = mask.ops.len() as u32;
            let mut split = 0u8;
            for want_single in [true, false] {
                for (shift, class) in v {
                    let sole = class.sole();
                    if sole.is_some() != want_single {
                        continue;
                    }
                    let op = match sole {
                        Some(b) => Op {
                            shift: *shift as u8,
                            class: Op::SINGLE,
                            byte: b,
                        },
                        None => {
                            let ci = match mask.classes.iter().position(|k| k == class) {
                                Some(i) => i,
                                None => {
                                    if mask.classes.len() >= MAX_MASK_CLASSES {
                                        return None;
                                    }
                                    let tables = class.tables()?;
                                    mask.classes.push(*class);
                                    mask.tables.extend_from_slice(&tables);
                                    mask.classes.len() - 1
                                }
                            };
                            Op {
                                shift: *shift as u8,
                                class: u8::try_from(ci).ok()?,
                                byte: 0,
                            }
                        }
                    };
                    if want_single {
                        split += 1;
                    }
                    mask.ops.push(op);
                    mask.width = core::cmp::max(mask.width, shift + 1);
                }
            }
            let len = mask.ops.len() - start as usize;
            mask.branches.push(Branch {
                start,
                split,
                len: u8::try_from(len).ok()?,
            });
        }
        Some(mask)
    }

    /// Return merged branches as `(offset, class)` lists for inspection and tests.
    #[must_use]
    pub fn branches(&self) -> Vec<Vec<(usize, ByteClass)>> {
        self.branches
            .iter()
            .map(|b| {
                self.ops[b.start as usize..b.start as usize + b.len as usize]
                    .iter()
                    .map(|o| {
                        let c = if o.class == Op::SINGLE {
                            ByteClass::single(o.byte)
                        } else {
                            self.classes[usize::from(o.class)]
                        };
                        (o.shift as usize, c)
                    })
                    .collect()
            })
            .collect()
    }

    /// Widest span (`max(shift) + 1`) read across all branches.
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    /// Narrowest branch width for gap-free `\n`-rejecting deciding masks, or `None`.
    #[must_use]
    pub fn line_cut(&self) -> Option<usize> {
        self.line_cut
    }

    /// Total ops across all merged branches.
    #[must_use]
    pub fn term_count(&self) -> usize {
        self.ops.len()
    }

    /// True when set bits settle matches directly rather than acting as prefilter candidates.
    #[must_use]
    pub fn decides(&self) -> bool {
        self.decides
    }

    /// Scalar reference test of whether this mask holds at `hay[at..]`.
    #[must_use]
    pub fn holds(&self, hay: &[u8], at: usize) -> bool {
        self.branches.iter().any(|b| {
            self.ops[b.start as usize..b.start as usize + b.len as usize]
                .iter()
                .all(|o| {
                    hay.get(at + o.shift as usize).is_some_and(|&x| {
                        if o.class == Op::SINGLE {
                            x == o.byte
                        } else {
                            self.classes[usize::from(o.class)].contains(x)
                        }
                    })
                })
        })
    }

    /// Fill `out` with a bit at every offset of `hay` where a match can start.
    pub fn match_bits(&self, hay: &[u8], out: &mut BitMap) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if crate::detect::avx512bw() {
                // SAFETY: guarded by the runtime feature check above.
                unsafe { avx512_match_bits(self, hay, out) };
                return;
            }
            if crate::detect::avx2() {
                // SAFETY: guarded by the runtime feature check above, which is
                // `avx2_match_bits`'s documented precondition.
                unsafe { avx2_match_bits(self, hay, out) };
                return;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON is mandatory on AArch64.
            unsafe { neon_match_bits(self, hay, out) };
        }
        #[cfg(not(target_arch = "aarch64"))]
        scalar_match_bits(self, hay, out);
    }

    /// Early-exit counterpart of [`Self::match_bits`]: returns the first offset
    /// in `hay` where this mask holds without clearing or writing a `BitMap`.
    #[must_use]
    pub fn find_first(&self, hay: &[u8]) -> Option<usize> {
        if self.ops.is_empty() || hay.is_empty() {
            return None;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if crate::detect::avx512bw() {
                // SAFETY: guarded by `crate::detect::avx512bw()`.
                return unsafe { avx512_match_find_first(self, hay) };
            }
            if crate::detect::avx2() {
                // SAFETY: guarded by `crate::detect::avx2()`.
                return unsafe { avx2_match_find_first(self, hay) };
            }
        }
        (0..hay.len()).find(|&at| self.holds(hay, at))
    }

    /// Returns `true` if any op in any branch can match byte `b`.
    #[must_use]
    pub fn accepts_byte(&self, b: u8) -> bool {
        self.ops.iter().any(|o| {
            if o.class == Op::SINGLE {
                o.byte == b
            } else {
                self.classes[usize::from(o.class)].contains(b)
            }
        })
    }

    /// Count matching lines directly in SIMD registers with zero bitmap
    /// allocation or writes.
    ///
    /// Precondition: `self.line_cut().is_some()` and `term == b'\n'`. Works
    /// across all [`BinaryDetection`](super::searcher::BinaryDetection) modes
    /// even when a class (such as `.`) accepts the binary sentinel byte.
    #[must_use]
    pub fn count_lines(
        &self,
        term: u8,
        bin: Option<(u8, bool)>,
        hay: &[u8],
    ) -> (u64, Option<usize>, usize) {
        if self.ops.is_empty() || hay.is_empty() {
            return match bin {
                Some((b, true)) => match crate::memchr::memchr(b, hay) {
                    Some(i) => (0, Some(i), i),
                    None => (0, None, hay.len()),
                },
                Some((b, false)) => (0, crate::memchr::memchr(b, hay), hay.len()),
                None => (0, None, hay.len()),
            };
        }
        let accepts_bin = bin.is_some_and(|(b, _)| self.accepts_byte(b));
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if crate::detect::avx512bw() && hay.len() >= 64 + self.width {
                // SAFETY: guarded by `crate::detect::avx512bw()`.
                return unsafe { avx512_match_count_lines(self, term, bin, accepts_bin, hay) };
            }
        }
        let mut line_matched = false;
        let mut count = 0u64;
        let mut first_bin = None;
        tail_match_count_lines(
            self,
            term,
            bin,
            accepts_bin,
            hay,
            0,
            &mut line_matched,
            &mut count,
            &mut first_bin,
        )
    }

    /// Like [`Self::holds`], rejecting any branch that reads `bin_byte` (which
    /// `Convert(bin_byte)` turns into `\n` and `Quit(bin_byte)` turns into EOF).
    #[inline]
    fn holds_excluding_bin(&self, hay: &[u8], at: usize, bin_byte: u8) -> bool {
        self.branches.iter().any(|b| {
            self.ops[b.start as usize..b.start as usize + b.len as usize]
                .iter()
                .all(|o| {
                    hay.get(at + o.shift as usize).is_some_and(|&x| {
                        if x == bin_byte {
                            return false;
                        }
                        if o.class == Op::SINGLE {
                            x == o.byte
                        } else {
                            self.classes[usize::from(o.class)].contains(x)
                        }
                    })
                })
        })
    }
}

/// Fast SIMD classification for a [`ByteClass`] in AVX-512BW:
/// - `NotByte(v)`: 255-member complement of a single byte (e.g. `.` = `!= '\n'`) -> 1 instruction
/// - `Range(vlo, vspan)`: contiguous byte range `lo..=hi` (e.g. `[0-9]`, `[a-z]`) -> 2 instructions
/// - `Nibble(tl, th)`: general byte class -> dual `vpshufb` nibble lookup
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[derive(Clone, Copy)]
enum SimdClass512 {
    NotByte(__m512i),
    Range(__m512i, __m512i),
    Nibble(__m512i, __m512i),
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn class_single_excluded(class: &ByteClass) -> Option<u8> {
    let mut missing: Option<u8> = None;
    for b in 0u8..=255 {
        if !class.contains(b) {
            if missing.is_some() {
                return None;
            }
            missing = Some(b);
        }
    }
    missing
}

/// If `class` is a single contiguous non-full byte range `lo..=hi`, returns
/// `Some((lo, hi - lo))` so SIMD can test `byte.wrapping_sub(lo) <= span` in
/// two instructions instead of a 6-instruction dual-`pshufb` nibble lookup.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn class_contiguous_range(class: &ByteClass) -> Option<(u8, u8)> {
    let mut lo: Option<u8> = None;
    let mut hi: u8 = 0;
    let mut count = 0usize;
    for b in 0u8..=255 {
        if class.contains(b) {
            if lo.is_none() {
                lo = Some(b);
            }
            hi = b;
            count += 1;
        }
    }
    let lo = lo?;
    let span = hi - lo;
    if span < 255 && usize::from(span) + 1 == count {
        Some((lo, span))
    } else {
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
unsafe fn eval_match_block_512(
    plan: &MatchMask,
    p0: *const u8,
    c0: __m512i,
    single_vecs: &[__m512i; MAX_MASK_TERMS],
    classes: &[SimdClass512; MAX_MASK_CLASSES],
    k0f: __m512i,
) -> u64 {
    unsafe {
        let mut res: u64 = 0;
        for b in &plan.branches {
            let ops = &plan.ops[b.start as usize..b.start as usize + b.len as usize];
            let mut acc: u64 = !0u64;
            for (idx, o) in ops[..b.split as usize].iter().enumerate() {
                let v = single_vecs[b.start as usize + idx];
                let a = if o.shift == 0 {
                    c0
                } else {
                    _mm512_loadu_si512(p0.add(o.shift as usize) as *const _)
                };
                let eq = _mm512_cmpeq_epi8_mask(a, v);
                acc = if idx == 0 { eq } else { acc & eq };
                if acc == 0 {
                    break;
                }
            }
            if acc != 0 {
                for o in &ops[b.split as usize..] {
                    let a = if o.shift == 0 {
                        c0
                    } else {
                        _mm512_loadu_si512(p0.add(o.shift as usize) as *const _)
                    };
                    match classes[usize::from(o.class)] {
                        SimdClass512::NotByte(vnot) => {
                            acc &= _mm512_cmpneq_epi8_mask(a, vnot);
                        }
                        SimdClass512::Range(vlo, vspan) => {
                            let sub = _mm512_sub_epi8(a, vlo);
                            acc &= _mm512_cmple_epu8_mask(sub, vspan);
                        }
                        SimdClass512::Nibble(tl, th) => {
                            let lo = _mm512_and_si512(a, k0f);
                            let hi = _mm512_and_si512(_mm512_srli_epi16(a, 4), k0f);
                            let m = _mm512_and_si512(
                                _mm512_shuffle_epi8(tl, lo),
                                _mm512_shuffle_epi8(th, hi),
                            );
                            acc &= _mm512_test_epi8_mask(m, m);
                        }
                    }
                    if acc == 0 {
                        break;
                    }
                }
            }
            res |= acc;
        }
        res
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn avx512_match_count_lines(
    plan: &MatchMask,
    term: u8,
    bin: Option<(u8, bool)>,
    accepts_bin: bool,
    hay: &[u8],
) -> (u64, Option<usize>, usize) {
    unsafe {
        let k0f = _mm512_set1_epi8(0x0F);
        let vt = _mm512_set1_epi8(term as i8);
        let (has_bin, bin_byte, quit_at_bin) = match bin {
            Some((b, q)) => (true, b, q),
            None => (false, 0, false),
        };
        let vb = _mm512_set1_epi8(bin_byte as i8);
        let mut classes = [SimdClass512::NotByte(_mm512_setzero_si512()); MAX_MASK_CLASSES];
        for (ci, cls) in plan.classes.iter().enumerate() {
            if let Some(ex) = class_single_excluded(cls) {
                classes[ci] = SimdClass512::NotByte(_mm512_set1_epi8(ex as i8));
            } else if let Some((lo, span)) = class_contiguous_range(cls) {
                classes[ci] =
                    SimdClass512::Range(_mm512_set1_epi8(lo as i8), _mm512_set1_epi8(span as i8));
            } else {
                let lo128 = _mm_loadu_si128(plan.tables[2 * ci].as_ptr() as *const __m128i);
                let hi128 = _mm_loadu_si128(plan.tables[2 * ci + 1].as_ptr() as *const __m128i);
                classes[ci] = SimdClass512::Nibble(
                    _mm512_broadcast_i32x4(lo128),
                    _mm512_broadcast_i32x4(hi128),
                );
            }
        }
        let mut single_vecs = [_mm512_setzero_si512(); MAX_MASK_TERMS];
        for (i, op) in plan.ops.iter().enumerate() {
            if op.class == Op::SINGLE {
                single_vecs[i] = _mm512_set1_epi8(op.byte as i8);
            }
        }
        let hptr = hay.as_ptr();
        let look = plan.width.saturating_sub(1);
        let mut count = 0u64;
        let mut line_matched = false;
        let mut first_bin: Option<usize> = None;
        let mut base = 0usize;

        // 2x-unrolled 128-byte loop.
        while base + 127 + plan.width <= hay.len() {
            let p0 = hptr.add(base);
            let p1 = p0.add(64);
            let c0 = _mm512_loadu_si512(p0 as *const _);
            let c1 = _mm512_loadu_si512(p1 as *const _);
            let bm0 = if has_bin {
                _mm512_cmpeq_epi8_mask(c0, vb)
            } else {
                0
            };
            let bm1 = if has_bin {
                _mm512_cmpeq_epi8_mask(c1, vb)
            } else {
                0
            };
            let res0 = eval_match_block_512(plan, p0, c0, &single_vecs, &classes, k0f);
            let res1 = eval_match_block_512(plan, p1, c1, &single_vecs, &classes, k0f);

            let look_has_bin = has_bin
                && accepts_bin
                && look > 0
                && hay[base + 128..base + 128 + look].contains(&bin_byte);
            if accepts_bin && ((bm0 | bm1) != 0 || look_has_bin) {
                for pos in base..base + 128 {
                    let b = *hay.get_unchecked(pos);
                    if b == bin_byte {
                        if first_bin.is_none() {
                            first_bin = Some(pos);
                        }
                        if quit_at_bin {
                            return (count, first_bin, pos);
                        }
                        line_matched = false;
                        continue;
                    }
                    if b == term {
                        line_matched = false;
                        continue;
                    }
                    if !line_matched && plan.holds_excluding_bin(hay, pos, bin_byte) {
                        count += 1;
                        line_matched = true;
                    }
                }
                base += 128;
                continue;
            }
            if (res0 | res1) == 0 && (bm0 | bm1) == 0 {
                if line_matched {
                    let tm = _mm512_cmpeq_epi8_mask(c0, vt) | _mm512_cmpeq_epi8_mask(c1, vt);
                    if tm != 0 {
                        line_matched = false;
                    }
                }
                base += 128;
                continue;
            }
            let mut tm0 = _mm512_cmpeq_epi8_mask(c0, vt);
            let mut tm1 = _mm512_cmpeq_epi8_mask(c1, vt);
            if bm0 != 0 {
                let fb = bm0.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(base + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(
                        res0 & before,
                        tm0 & before,
                        &mut line_matched,
                        &mut count,
                    );
                    return (count, first_bin, base + fb as usize);
                }
                tm0 |= bm0;
            }
            accumulate_word_lines(res0, tm0, &mut line_matched, &mut count);
            if bm1 != 0 {
                let fb = bm1.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(base + 64 + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(
                        res1 & before,
                        tm1 & before,
                        &mut line_matched,
                        &mut count,
                    );
                    return (count, first_bin, base + 64 + fb as usize);
                }
                tm1 |= bm1;
            }
            accumulate_word_lines(res1, tm1, &mut line_matched, &mut count);
            base += 128;
        }

        while base + 63 + plan.width <= hay.len() {
            let p0 = hptr.add(base);
            let c0 = _mm512_loadu_si512(p0 as *const _);
            let bm = if has_bin {
                _mm512_cmpeq_epi8_mask(c0, vb)
            } else {
                0
            };
            let look_has_bin = has_bin
                && accepts_bin
                && look > 0
                && hay[base + 64..base + 64 + look].contains(&bin_byte);
            if accepts_bin && (bm != 0 || look_has_bin) {
                for pos in base..base + 64 {
                    let b = *hay.get_unchecked(pos);
                    if b == bin_byte {
                        if first_bin.is_none() {
                            first_bin = Some(pos);
                        }
                        if quit_at_bin {
                            return (count, first_bin, pos);
                        }
                        line_matched = false;
                        continue;
                    }
                    if b == term {
                        line_matched = false;
                        continue;
                    }
                    if !line_matched && plan.holds_excluding_bin(hay, pos, bin_byte) {
                        count += 1;
                        line_matched = true;
                    }
                }
                base += 64;
                continue;
            }
            let res = eval_match_block_512(plan, p0, c0, &single_vecs, &classes, k0f);
            if res == 0 && bm == 0 {
                if line_matched && _mm512_cmpeq_epi8_mask(c0, vt) != 0 {
                    line_matched = false;
                }
                base += 64;
                continue;
            }
            let mut tm = _mm512_cmpeq_epi8_mask(c0, vt);
            if bm != 0 {
                let fb = bm.trailing_zeros();
                if first_bin.is_none() {
                    first_bin = Some(base + fb as usize);
                }
                if quit_at_bin {
                    let before = (1u64 << fb) - 1;
                    accumulate_word_lines(res & before, tm & before, &mut line_matched, &mut count);
                    return (count, first_bin, base + fb as usize);
                }
                tm |= bm;
            }
            accumulate_word_lines(res, tm, &mut line_matched, &mut count);
            base += 64;
        }
        tail_match_count_lines(
            plan,
            term,
            bin,
            accepts_bin,
            hay,
            base,
            &mut line_matched,
            &mut count,
            &mut first_bin,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn tail_match_count_lines(
    plan: &MatchMask,
    term: u8,
    bin: Option<(u8, bool)>,
    accepts_bin: bool,
    hay: &[u8],
    start: usize,
    line_matched: &mut bool,
    count: &mut u64,
    first_bin: &mut Option<usize>,
) -> (u64, Option<usize>, usize) {
    for (rel, &b) in hay[start..].iter().enumerate() {
        let pos = start + rel;
        if let Some((bb, quit)) = bin
            && b == bb
        {
            if first_bin.is_none() {
                *first_bin = Some(pos);
            }
            if quit {
                return (*count, *first_bin, pos);
            }
            *line_matched = false;
            continue;
        }
        if b == term {
            *line_matched = false;
            continue;
        }
        if !*line_matched {
            let matched = if accepts_bin && let Some((bb, _)) = bin {
                plan.holds_excluding_bin(hay, pos, bb)
            } else {
                plan.holds(hay, pos)
            };
            if matched {
                *count += 1;
                *line_matched = true;
            }
        }
    }
    (*count, *first_bin, hay.len())
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn avx512_match_find_first(plan: &MatchMask, hay: &[u8]) -> Option<usize> {
    unsafe {
        let k0f = _mm512_set1_epi8(0x0F);
        let mut tables = [(_mm512_setzero_si512(), _mm512_setzero_si512()); MAX_MASK_CLASSES];
        for op in &plan.ops {
            if op.class == Op::SINGLE {
                continue;
            }
            let ci = usize::from(op.class);
            let lo128 = _mm_loadu_si128(plan.tables[2 * ci].as_ptr() as *const __m128i);
            let hi128 = _mm_loadu_si128(plan.tables[2 * ci + 1].as_ptr() as *const __m128i);
            tables[ci] = (_mm512_broadcast_i32x4(lo128), _mm512_broadcast_i32x4(hi128));
        }
        let mut single_vecs = [_mm512_setzero_si512(); MAX_MASK_TERMS];
        for (i, op) in plan.ops.iter().enumerate() {
            if op.class == Op::SINGLE {
                single_vecs[i] = _mm512_set1_epi8(op.byte as i8);
            }
        }
        let mut base = 0usize;
        while base + 63 + plan.width <= hay.len() {
            let mut res: u64 = 0;
            for b in &plan.branches {
                let ops = &plan.ops[b.start as usize..b.start as usize + b.len as usize];
                let mut acc: u64 = !0u64;
                for (idx, o) in ops[..b.split as usize].iter().enumerate() {
                    let p = hay.as_ptr().add(base + o.shift as usize);
                    let v = single_vecs[b.start as usize + idx];
                    let eq = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p as *const _), v);
                    acc = if idx == 0 { eq } else { acc & eq };
                    if acc == 0 {
                        break;
                    }
                }
                if acc != 0 {
                    for o in &ops[b.split as usize..] {
                        let p = hay.as_ptr().add(base + o.shift as usize);
                        let (tl, th) = tables[usize::from(o.class)];
                        let a = _mm512_loadu_si512(p as *const _);
                        let lo = _mm512_and_si512(a, k0f);
                        let hi = _mm512_and_si512(_mm512_srli_epi16(a, 4), k0f);
                        let m = _mm512_and_si512(
                            _mm512_shuffle_epi8(tl, lo),
                            _mm512_shuffle_epi8(th, hi),
                        );
                        acc &= _mm512_test_epi8_mask(m, m);
                        if acc == 0 {
                            break;
                        }
                    }
                }
                res |= acc;
            }
            if res != 0 {
                return Some(base + res.trailing_zeros() as usize);
            }
            base += 64;
        }
        for at in base..hay.len() {
            if plan.holds(hay, at) {
                return Some(at);
            }
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_match_find_first(plan: &MatchMask, hay: &[u8]) -> Option<usize> {
    unsafe {
        let k0f = _mm256_set1_epi8(0x0F);
        let zero = _mm256_setzero_si256();
        let mut tables = [(_mm256_setzero_si256(), _mm256_setzero_si256()); MAX_MASK_CLASSES];
        for op in &plan.ops {
            if op.class == Op::SINGLE {
                continue;
            }
            let ci = usize::from(op.class);
            tables[ci] = (
                broadcast(&plan.tables[2 * ci]),
                broadcast(&plan.tables[2 * ci + 1]),
            );
        }
        let mut single_vecs = [_mm256_setzero_si256(); MAX_MASK_TERMS];
        for (i, op) in plan.ops.iter().enumerate() {
            if op.class == Op::SINGLE {
                single_vecs[i] = _mm256_set1_epi8(op.byte as i8);
            }
        }
        let mut base = 0usize;
        while base + 63 + plan.width <= hay.len() {
            let mut res: u64 = 0;
            for b in &plan.branches {
                let ops = &plan.ops[b.start as usize..b.start as usize + b.len as usize];
                let mut acc_lo = _mm256_set1_epi8(-1);
                let mut acc_hi = _mm256_set1_epi8(-1);
                let mut dead = false;
                for (idx, o) in ops[..b.split as usize].iter().enumerate() {
                    let p = hay.as_ptr().add(base + o.shift as usize);
                    let v = single_vecs[b.start as usize + idx];
                    let a = _mm256_loadu_si256(p as *const __m256i);
                    let b2 = _mm256_loadu_si256(p.add(32) as *const __m256i);
                    let eq_lo = _mm256_cmpeq_epi8(a, v);
                    let eq_hi = _mm256_cmpeq_epi8(b2, v);
                    if idx == 0 {
                        acc_lo = eq_lo;
                        acc_hi = eq_hi;
                    } else {
                        acc_lo = _mm256_and_si256(acc_lo, eq_lo);
                        acc_hi = _mm256_and_si256(acc_hi, eq_hi);
                    }
                    let or_acc = _mm256_or_si256(acc_lo, acc_hi);
                    if _mm256_testz_si256(or_acc, or_acc) != 0 {
                        dead = true;
                        break;
                    }
                }
                if !dead {
                    for o in &ops[b.split as usize..] {
                        let p = hay.as_ptr().add(base + o.shift as usize);
                        let (tl, th) = tables[usize::from(o.class)];
                        let a = _mm256_loadu_si256(p as *const __m256i);
                        let b2 = _mm256_loadu_si256(p.add(32) as *const __m256i);
                        let m_a = lookup(a, tl, th, k0f);
                        let m_b = lookup(b2, tl, th, k0f);
                        acc_lo = _mm256_andnot_si256(_mm256_cmpeq_epi8(m_a, zero), acc_lo);
                        acc_hi = _mm256_andnot_si256(_mm256_cmpeq_epi8(m_b, zero), acc_hi);
                        let or_acc = _mm256_or_si256(acc_lo, acc_hi);
                        if _mm256_testz_si256(or_acc, or_acc) != 0 {
                            dead = true;
                            break;
                        }
                    }
                }
                if !dead {
                    res |= lanes(acc_lo) | (lanes(acc_hi) << 32);
                }
            }
            if res != 0 {
                return Some(base + res.trailing_zeros() as usize);
            }
            base += 64;
        }
        for at in base..hay.len() {
            if plan.holds(hay, at) {
                return Some(at);
            }
        }
        None
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn neon_match_bits(plan: &MatchMask, hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    if plan.ops.is_empty() || hay.is_empty() {
        return;
    }
    unsafe {
        let k0f = vdupq_n_u8(0x0F);
        let zero = vdupq_n_u8(0);
        let mut tables = [(vdupq_n_u8(0), vdupq_n_u8(0)); MAX_MASK_CLASSES];
        for op in &plan.ops {
            if op.class == Op::SINGLE {
                continue;
            }
            let ci = usize::from(op.class);
            tables[ci] = (
                vld1q_u8(plan.tables[2 * ci].as_ptr()),
                vld1q_u8(plan.tables[2 * ci + 1].as_ptr()),
            );
        }
        let mut single_vecs = [vdupq_n_u8(0); MAX_MASK_TERMS];
        for (i, op) in plan.ops.iter().enumerate() {
            if op.class == Op::SINGLE {
                single_vecs[i] = vdupq_n_u8(op.byte);
            }
        }
        let mut base = 0usize;
        while base + 15 + plan.width <= hay.len() {
            let mut res = zero;
            for b in &plan.branches {
                let ops = &plan.ops[b.start as usize..b.start as usize + b.len as usize];
                let mut acc = vdupq_n_u8(0xFF);
                let mut dead = false;
                for (idx, o) in ops[..b.split as usize].iter().enumerate() {
                    let v = single_vecs[b.start as usize + idx];
                    let a = vld1q_u8(hay.as_ptr().add(base + o.shift as usize));
                    let eq = vceqq_u8(a, v);
                    acc = if idx == 0 { eq } else { vandq_u8(acc, eq) };
                    if idx + 1 < b.split as usize && vmaxvq_u8(acc) == 0 {
                        dead = true;
                        break;
                    }
                }
                if !dead && (b.split as usize) < ops.len() && vmaxvq_u8(acc) == 0 {
                    dead = true;
                }
                if !dead {
                    for (c_idx, o) in ops[b.split as usize..].iter().enumerate() {
                        let a = vld1q_u8(hay.as_ptr().add(base + o.shift as usize));
                        let (tl, th) = tables[usize::from(o.class)];
                        let m = vandq_u8(
                            vqtbl1q_u8(tl, vandq_u8(a, k0f)),
                            vqtbl1q_u8(th, vshrq_n_u8(a, 4)),
                        );
                        acc = vandq_u8(vmvnq_u8(vceqq_u8(m, zero)), acc);
                        if c_idx + 1 < ops.len() - (b.split as usize) && vmaxvq_u8(acc) == 0 {
                            dead = true;
                            break;
                        }
                    }
                    if !dead {
                        res = vorrq_u8(res, acc);
                    }
                }
            }
            if vmaxvq_u8(res) != 0 {
                let mask = neon_movemask_16(res);
                out.push16(base, mask);
            }
            base += 16;
        }
        for at in base..hay.len() {
            if plan.holds(hay, at) {
                out.set(at);
            }
        }
    }
}

/// The definition [`avx2_match_bits`] implements in vector form, and what runs
/// when AVX2 is absent. One byte at a time, because a reference which cannot
/// be measured is not a reference.
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn scalar_match_bits(plan: &MatchMask, hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    for at in 0..hay.len() {
        if plan.holds(hay, at) {
            out.set(at);
        }
    }
}

/// AVX-512BW 64-byte match-mask fill into `out`, evaluating single-byte ops via
/// `_mm512_cmpeq_epi8_mask` and class ops via AVX2 `vpshufb` pairs.
///
/// # Safety
///
/// The caller must establish that the CPU supports AVX2 and AVX-512BW.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2,avx512bw")]
unsafe fn avx512_match_bits(plan: &MatchMask, hay: &[u8], out: &mut BitMap) {
    unsafe {
        out.clear(hay.len());
        if plan.ops.is_empty() || hay.is_empty() {
            return;
        }
        let k0f = _mm256_set1_epi8(0x0F);
        let zero = _mm256_setzero_si256();
        let mut tables = [(_mm256_setzero_si256(), _mm256_setzero_si256()); MAX_MASK_CLASSES];
        for op in &plan.ops {
            if op.class == Op::SINGLE {
                continue;
            }
            let ci = usize::from(op.class);
            tables[ci] = (
                broadcast(&plan.tables[2 * ci]),
                broadcast(&plan.tables[2 * ci + 1]),
            );
        }
        let mut single_vecs = [_mm512_setzero_si512(); MAX_MASK_TERMS];
        for (i, op) in plan.ops.iter().enumerate() {
            if op.class == Op::SINGLE {
                single_vecs[i] = _mm512_set1_epi8(op.byte as i8);
            }
        }
        let mut base = 0usize;
        while base + 63 + plan.width <= hay.len() {
            let mut res: u64 = 0;
            for b in &plan.branches {
                let ops = &plan.ops[b.start as usize..b.start as usize + b.len as usize];
                let mut acc: u64 = !0u64;

                for (idx, o) in ops[..b.split as usize].iter().enumerate() {
                    let p = hay.as_ptr().add(base + o.shift as usize);
                    let v = single_vecs[b.start as usize + idx];
                    let a = _mm512_loadu_si512(p as *const _);
                    let eq = _mm512_cmpeq_epi8_mask(a, v);
                    if idx == 0 {
                        acc = eq;
                    } else {
                        acc &= eq;
                    }
                    if acc == 0 {
                        break;
                    }
                }

                if acc != 0 && (b.split as usize) < ops.len() {
                    let mut acc_lo = _mm256_set1_epi8(-1);
                    let mut acc_hi = _mm256_set1_epi8(-1);
                    for (c_idx, o) in ops[b.split as usize..].iter().enumerate() {
                        let p = hay.as_ptr().add(base + o.shift as usize);
                        let (tl, th) = tables[usize::from(o.class)];
                        let a = _mm256_loadu_si256(p as *const __m256i);
                        let b2 = _mm256_loadu_si256(p.add(32) as *const __m256i);
                        let m_a = lookup(a, tl, th, k0f);
                        let m_b = lookup(b2, tl, th, k0f);
                        acc_lo = _mm256_andnot_si256(_mm256_cmpeq_epi8(m_a, zero), acc_lo);
                        acc_hi = _mm256_andnot_si256(_mm256_cmpeq_epi8(m_b, zero), acc_hi);
                        if c_idx + 1 < ops.len() - (b.split as usize) {
                            let or_acc = _mm256_or_si256(acc_lo, acc_hi);
                            if _mm256_testz_si256(or_acc, or_acc) == 1 {
                                acc = 0;
                                break;
                            }
                        }
                    }
                    if acc != 0 {
                        let class_mask = lanes(acc_lo) | (lanes(acc_hi) << 32);
                        acc &= class_mask;
                    }
                }

                res |= acc;
            }
            if res != 0 {
                out.push64(base, res);
            }
            base += 64;
        }
        for at in base..hay.len() {
            if plan.holds(hay, at) {
                out.set(at);
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_match_bits(plan: &MatchMask, hay: &[u8], out: &mut BitMap) {
    out.clear(hay.len());
    if plan.ops.is_empty() || hay.is_empty() {
        return;
    }
    let k0f = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    // Only the classes a GENERAL op names need a table, and a pattern with no
    // general op at all -- `pub fn`, `let mut` -- pays nothing for them.
    let mut tables = [(_mm256_setzero_si256(), _mm256_setzero_si256()); MAX_MASK_CLASSES];
    for op in &plan.ops {
        if op.class == Op::SINGLE {
            continue;
        }
        let ci = usize::from(op.class);
        tables[ci] = (
            broadcast(&plan.tables[2 * ci]),
            broadcast(&plan.tables[2 * ci + 1]),
        );
    }
    let mut single_vecs = [_mm256_setzero_si256(); MAX_MASK_TERMS];
    for (i, op) in plan.ops.iter().enumerate() {
        if op.class == Op::SINGLE {
            single_vecs[i] = _mm256_set1_epi8(op.byte as i8);
        }
    }
    let mut base = 0usize;
    // The highest byte any read touches is `base + shift + 63` for the largest
    // shift, `width - 1`, so this is the condition under which both loads of
    // every op are inside the haystack.
    while base + 63 + plan.width <= hay.len() {
        let mut res_lo = _mm256_setzero_si256();
        let mut res_hi = _mm256_setzero_si256();
        for b in &plan.branches {
            let ops = &plan.ops[b.start as usize..b.start as usize + b.len as usize];
            let mut acc_lo = _mm256_set1_epi8(-1);
            let mut acc_hi = _mm256_set1_epi8(-1);
            let mut dead = false;

            // The single-byte ops: one `cmpeq` against a broadcast, where a
            // class costs a `pshufb` pair and this machine retires one
            // `vpshufb` to four `vpcmpeqb`.
            for (idx, o) in ops[..b.split as usize].iter().enumerate() {
                // SAFETY: `base + o.shift + 63 < hay.len()` is the loop
                // condition and `o.shift <= width - 1`.
                let p = unsafe { hay.as_ptr().add(base + o.shift as usize) };
                let v = single_vecs[b.start as usize + idx];
                // SAFETY: as above.
                let a = unsafe { _mm256_loadu_si256(p as *const __m256i) };
                // SAFETY: as above.
                let b2 = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };
                let eq_lo = _mm256_cmpeq_epi8(a, v);
                let eq_hi = _mm256_cmpeq_epi8(b2, v);
                if idx == 0 {
                    acc_lo = eq_lo;
                    acc_hi = eq_hi;
                } else {
                    acc_lo = _mm256_and_si256(acc_lo, eq_lo);
                    acc_hi = _mm256_and_si256(acc_hi, eq_hi);
                }
                if idx + 1 < b.split as usize {
                    let or_acc = _mm256_or_si256(acc_lo, acc_hi);
                    if _mm256_testz_si256(or_acc, or_acc) == 1 {
                        dead = true;
                        break;
                    }
                }
            }

            // If the accumulator is already zero, skip the expensive class ops.
            if !dead && (b.split as usize) < ops.len() {
                let or_acc = _mm256_or_si256(acc_lo, acc_hi);
                if _mm256_testz_si256(or_acc, or_acc) == 1 {
                    dead = true;
                }
            }

            if !dead {
                // Then the class ops, which need the nibble pair.
                for (c_idx, o) in ops[b.split as usize..].iter().enumerate() {
                    // SAFETY: as above.
                    let p = unsafe { hay.as_ptr().add(base + o.shift as usize) };
                    let (tl, th) = tables[usize::from(o.class)];
                    // SAFETY: as above.
                    let a = unsafe { _mm256_loadu_si256(p as *const __m256i) };
                    // SAFETY: as above.
                    let b2 = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };
                    let m_a = lookup(a, tl, th, k0f);
                    let m_b = lookup(b2, tl, th, k0f);
                    acc_lo = _mm256_andnot_si256(_mm256_cmpeq_epi8(m_a, zero), acc_lo);
                    acc_hi = _mm256_andnot_si256(_mm256_cmpeq_epi8(m_b, zero), acc_hi);
                    if c_idx + 1 < ops.len() - (b.split as usize) {
                        let or_acc = _mm256_or_si256(acc_lo, acc_hi);
                        if _mm256_testz_si256(or_acc, or_acc) == 1 {
                            dead = true;
                            break;
                        }
                    }
                }
                if !dead {
                    res_lo = _mm256_or_si256(res_lo, acc_lo);
                    res_hi = _mm256_or_si256(res_hi, acc_hi);
                }
            }
        }
        let res = lanes(res_lo) | (lanes(res_hi) << 32);
        if res != 0 {
            out.push64(base, res);
        }
        base += 64;
    }
    for at in base..hay.len() {
        if plan.holds(hay, at) {
            out.set(at);
        }
    }
}

/// Broadcast one 16-byte table into both `pshufb` lanes.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn broadcast(src: &[u8; 32]) -> __m256i {
    // Both lanes carry the same table because `pshufb` is lane-local: the
    // high lane of a haystack chunk must index the same table, not zeroes.
    // SAFETY: `src` is a whole `[u8; 32]`, so the 16-byte load is in bounds.
    unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(src.as_ptr() as *const __m128i)) }
}

/// Two `vpshufb` nibble lookups ANDed together, masking indices with `0x0F` so bit 7 never zeroes lanes.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn lookup(v: __m256i, tl: __m256i, th: __m256i, k0f: __m256i) -> __m256i {
    let lo = _mm256_and_si256(v, k0f);
    let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), k0f);
    _mm256_and_si256(_mm256_shuffle_epi8(tl, lo), _mm256_shuffle_epi8(th, hi))
}

/// One 32-byte lane set as the low 32 bits of a `u64`, a set bit for every
/// byte whose sign bit came out of [`lookup`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn lanes(v: __m256i) -> u64 {
    u64::from(_mm256_movemask_epi8(v) as u32)
}

/// Fast SIMD exact-match prefilter for 2 or 3 case-sensitive literals (`>= 2`
/// bytes each, e.g. `ERR_999|WARN_777|FATAL_666`).
///
/// Picks the rarest adjacent 2-byte bigram `(d, d + 1)` inside each literal so
/// all 2 or 3 branches share only TWO unaligned vector loads (`p` and `p + 1`)
/// per 64-byte AVX-512BW (or 32-byte AVX2) step with 4–6 `vpcmpeqb` compares
/// and zero `vpshufb`/nibble overhead.
#[derive(Clone, Debug)]
pub struct MultiLitFinder {
    count: usize,
    lits: [Vec<u8>; 3],
    pair_off: [usize; 3],
    b0: [u8; 3],
    b1: [u8; 3],
    min_off: usize,
    max_off: usize,
    min_len: usize,
    max_len: usize,
}

impl MultiLitFinder {
    /// Compile a fast 2- or 3-literal alternation finder.
    #[must_use]
    pub fn new(lits: &[&[u8]]) -> Option<Self> {
        if !(2..=3).contains(&lits.len()) || lits.iter().any(|l| l.len() < 2) {
            return None;
        }
        let mut owned: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut pair_off = [0usize; 3];
        let mut b0 = [0u8; 3];
        let mut b1 = [0u8; 3];
        let mut min_off = usize::MAX;
        let mut max_off = 0usize;
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        for (m, lit) in lits.iter().enumerate() {
            owned[m] = lit.to_vec();
            let mut best_d = 0usize;
            let mut best_score = u16::MAX;
            for d in 0..lit.len() - 1 {
                let score = u16::from(super::frequency::rank(lit[d]))
                    + u16::from(super::frequency::rank(lit[d + 1]));
                if score < best_score {
                    best_score = score;
                    best_d = d;
                }
            }
            pair_off[m] = best_d;
            b0[m] = lit[best_d];
            b1[m] = lit[best_d + 1];
            min_off = min_off.min(best_d);
            max_off = max_off.max(best_d);
            min_len = min_len.min(lit.len());
            max_len = max_len.max(lit.len());
        }
        Some(Self {
            count: lits.len(),
            lits: owned,
            pair_off,
            b0,
            b1,
            min_off,
            max_off,
            min_len,
            max_len,
        })
    }

    #[inline(always)]
    fn confirm_at(&self, hay: &[u8], cand_pos: usize) -> Option<usize> {
        let x0 = hay[cand_pos];
        let x1 = hay[cand_pos + 1];
        let mut best: Option<usize> = None;
        for m in 0..self.count {
            if x0 == self.b0[m]
                && x1 == self.b1[m]
                && let Some(start) = cand_pos.checked_sub(self.pair_off[m])
            {
                let lit = &self.lits[m];
                if start + lit.len() <= hay.len() && hay[start..start + lit.len()] == lit[..] {
                    best = Some(best.map_or(start, |p| p.min(start)));
                }
            }
        }
        best
    }

    /// Earliest offset in `hay` where any literal in this set matches.
    #[must_use]
    pub fn find(&self, hay: &[u8]) -> Option<usize> {
        if hay.len() < self.min_len {
            return None;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            let tier = pair_tier();
            if tier >= 3 && hay.len() >= self.min_off + 65 {
                // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
                return unsafe { self.avx512_find(hay) };
            }
            if tier >= 2 && hay.len() >= self.min_off + 33 {
                // SAFETY: guarded by `pair_tier() >= 2` (AVX2).
                return unsafe { self.avx2_find(hay) };
            }
        }
        self.scalar_find(hay, self.min_off, None)
    }

    /// Single-pass fused search for the earliest match of any literal in this
    /// set OR `stop` byte.
    #[must_use]
    pub fn find_or_byte(&self, stop: u8, hay: &[u8]) -> PairOrByte {
        if hay.is_empty() {
            return PairOrByte::Neither;
        }
        if hay.len() < self.min_len {
            return crate::memchr::memchr(stop, hay).map_or(PairOrByte::Neither, PairOrByte::Byte);
        }
        if self.min_off > 0 {
            let prefix = self.min_off.min(hay.len());
            if let Some(b_pos) = crate::memchr::memchr(stop, &hay[..prefix]) {
                let bound = b_pos.saturating_add(self.max_len - 1).min(hay.len());
                if let Some(n) = self.find(&hay[..bound])
                    && n < b_pos
                {
                    return PairOrByte::Needle(n);
                }
                return PairOrByte::Byte(b_pos);
            }
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            let tier = pair_tier();
            if tier >= 3 && hay.len() >= self.min_off + 65 {
                // SAFETY: guarded by `pair_tier() >= 3` (AVX-512BW).
                return unsafe { self.avx512_find_or_byte(stop, hay) };
            }
        }
        match crate::memchr::memchr(stop, &hay[self.min_off..]) {
            Some(rel) => {
                let b_pos = self.min_off + rel;
                let bound = b_pos.saturating_add(self.max_len - 1).min(hay.len());
                match self.find(&hay[..bound]) {
                    Some(n) if n < b_pos => PairOrByte::Needle(n),
                    _ => PairOrByte::Byte(b_pos),
                }
            }
            None => self
                .find(hay)
                .map_or(PairOrByte::Neither, PairOrByte::Needle),
        }
    }

    fn scalar_find(&self, hay: &[u8], start_pos: usize, mut best: Option<usize>) -> Option<usize> {
        let mut i = start_pos;
        while i + 1 < hay.len() {
            if let Some(b) = best
                && i >= b + self.max_off
            {
                return Some(b);
            }
            if let Some(s) = self.confirm_at(hay, i) {
                best = Some(best.map_or(s, |p| p.min(s)));
            }
            i += 1;
        }
        best
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx512bw")]
    unsafe fn avx512_find(&self, hay: &[u8]) -> Option<usize> {
        unsafe {
            let va0 = _mm512_set1_epi8(self.b0[0] as i8);
            let vb0 = _mm512_set1_epi8(self.b1[0] as i8);
            let va1 = _mm512_set1_epi8(self.b0[1] as i8);
            let vb1 = _mm512_set1_epi8(self.b1[1] as i8);
            let va2 = _mm512_set1_epi8(self.b0[2] as i8);
            let vb2 = _mm512_set1_epi8(self.b1[2] as i8);
            let three = self.count == 3;
            let hptr = hay.as_ptr();
            let len = hay.len();
            let mut i = self.min_off;
            let mut best: Option<usize> = None;

            while i + 129 <= len {
                let p0 = hptr.add(i);
                let p1 = p0.add(64);
                let c0_0 = _mm512_loadu_si512(p0 as *const _);
                let c1_0 = _mm512_loadu_si512(p0.add(1) as *const _);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let c1_1 = _mm512_loadu_si512(p1.add(1) as *const _);

                let mut m0 = (_mm512_cmpeq_epi8_mask(c0_0, va0)
                    & _mm512_cmpeq_epi8_mask(c1_0, vb0))
                    | (_mm512_cmpeq_epi8_mask(c0_0, va1) & _mm512_cmpeq_epi8_mask(c1_0, vb1));
                let mut m1 = (_mm512_cmpeq_epi8_mask(c0_1, va0)
                    & _mm512_cmpeq_epi8_mask(c1_1, vb0))
                    | (_mm512_cmpeq_epi8_mask(c0_1, va1) & _mm512_cmpeq_epi8_mask(c1_1, vb1));
                if three {
                    m0 |= _mm512_cmpeq_epi8_mask(c0_0, va2) & _mm512_cmpeq_epi8_mask(c1_0, vb2);
                    m1 |= _mm512_cmpeq_epi8_mask(c0_1, va2) & _mm512_cmpeq_epi8_mask(c1_1, vb2);
                }
                if (m0 | m1) != 0 {
                    for (sub, mut m) in [(0usize, m0), (64, m1)] {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            let cand = i + sub + bit;
                            if let Some(b) = best
                                && cand >= b + self.max_off
                            {
                                return Some(b);
                            }
                            if let Some(s) = self.confirm_at(hay, cand) {
                                best = Some(best.map_or(s, |p| p.min(s)));
                            }
                            m &= m - 1;
                        }
                    }
                }
                i += 128;
                if let Some(b) = best
                    && i >= b + self.max_off
                {
                    return Some(b);
                }
            }
            while i + 65 <= len {
                let p0 = hptr.add(i);
                let c0 = _mm512_loadu_si512(p0 as *const _);
                let c1 = _mm512_loadu_si512(p0.add(1) as *const _);
                let mut m = (_mm512_cmpeq_epi8_mask(c0, va0) & _mm512_cmpeq_epi8_mask(c1, vb0))
                    | (_mm512_cmpeq_epi8_mask(c0, va1) & _mm512_cmpeq_epi8_mask(c1, vb1));
                if three {
                    m |= _mm512_cmpeq_epi8_mask(c0, va2) & _mm512_cmpeq_epi8_mask(c1, vb2);
                }
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    let cand = i + bit;
                    if let Some(b) = best
                        && cand >= b + self.max_off
                    {
                        return Some(b);
                    }
                    if let Some(s) = self.confirm_at(hay, cand) {
                        best = Some(best.map_or(s, |p| p.min(s)));
                    }
                    m &= m - 1;
                }
                i += 64;
                if let Some(b) = best
                    && i >= b + self.max_off
                {
                    return Some(b);
                }
            }
            self.scalar_find(hay, i, best)
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx512bw")]
    unsafe fn avx512_find_or_byte(&self, stop: u8, hay: &[u8]) -> PairOrByte {
        unsafe {
            let va0 = _mm512_set1_epi8(self.b0[0] as i8);
            let vb0 = _mm512_set1_epi8(self.b1[0] as i8);
            let va1 = _mm512_set1_epi8(self.b0[1] as i8);
            let vb1 = _mm512_set1_epi8(self.b1[1] as i8);
            let va2 = _mm512_set1_epi8(self.b0[2] as i8);
            let vb2 = _mm512_set1_epi8(self.b1[2] as i8);
            let vs = _mm512_set1_epi8(stop as i8);
            let three = self.count == 3;
            let hptr = hay.as_ptr();
            let len = hay.len();
            let mut i = self.min_off;
            let mut best: Option<usize> = None;

            while i + 129 <= len {
                let p0 = hptr.add(i);
                let p1 = p0.add(64);
                let c0_0 = _mm512_loadu_si512(p0 as *const _);
                let c1_0 = _mm512_loadu_si512(p0.add(1) as *const _);
                let c0_1 = _mm512_loadu_si512(p1 as *const _);
                let c1_1 = _mm512_loadu_si512(p1.add(1) as *const _);

                let mut m0 = (_mm512_cmpeq_epi8_mask(c0_0, va0)
                    & _mm512_cmpeq_epi8_mask(c1_0, vb0))
                    | (_mm512_cmpeq_epi8_mask(c0_0, va1) & _mm512_cmpeq_epi8_mask(c1_0, vb1));
                let mut m1 = (_mm512_cmpeq_epi8_mask(c0_1, va0)
                    & _mm512_cmpeq_epi8_mask(c1_1, vb0))
                    | (_mm512_cmpeq_epi8_mask(c0_1, va1) & _mm512_cmpeq_epi8_mask(c1_1, vb1));
                if three {
                    m0 |= _mm512_cmpeq_epi8_mask(c0_0, va2) & _mm512_cmpeq_epi8_mask(c1_0, vb2);
                    m1 |= _mm512_cmpeq_epi8_mask(c0_1, va2) & _mm512_cmpeq_epi8_mask(c1_1, vb2);
                }
                let any_stop = if stop == 0 {
                    _mm512_cmpeq_epi8_mask(_mm512_min_epu8(c0_0, c0_1), vs)
                } else {
                    _mm512_cmpeq_epi8_mask(c0_0, vs) | _mm512_cmpeq_epi8_mask(c0_1, vs)
                };

                if (m0 | m1 | any_stop) != 0 {
                    for (sub, mut m) in [(0usize, m0), (64, m1)] {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            let cand = i + sub + bit;
                            if let Some(s) = self.confirm_at(hay, cand) {
                                best = Some(best.map_or(s, |p| p.min(s)));
                            }
                            m &= m - 1;
                        }
                    }
                    if any_stop != 0 {
                        let bm0 = _mm512_cmpeq_epi8_mask(c0_0, vs);
                        let b_pos = if bm0 != 0 {
                            i + bm0.trailing_zeros() as usize
                        } else {
                            let bm1 = _mm512_cmpeq_epi8_mask(c0_1, vs);
                            i + 64 + bm1.trailing_zeros() as usize
                        };
                        let bound = b_pos.saturating_add(self.max_len - 1).min(len);
                        let extra = self.scalar_find(&hay[..bound], i + 128, best);
                        return match extra {
                            Some(n) if n < b_pos => PairOrByte::Needle(n),
                            _ => PairOrByte::Byte(b_pos),
                        };
                    }
                }
                i += 128;
                if let Some(b) = best
                    && i >= b + self.max_off
                {
                    return PairOrByte::Needle(b);
                }
            }
            match crate::memchr::memchr(stop, &hay[i..]) {
                Some(rel) => {
                    let b_pos = i + rel;
                    let bound = b_pos.saturating_add(self.max_len - 1).min(len);
                    match self.scalar_find(&hay[..bound], i, best) {
                        Some(n) if n < b_pos => PairOrByte::Needle(n),
                        _ => PairOrByte::Byte(b_pos),
                    }
                }
                None => self
                    .scalar_find(hay, i, best)
                    .map_or(PairOrByte::Neither, PairOrByte::Needle),
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2")]
    unsafe fn avx2_find(&self, hay: &[u8]) -> Option<usize> {
        unsafe {
            let va0 = _mm256_set1_epi8(self.b0[0] as i8);
            let vb0 = _mm256_set1_epi8(self.b1[0] as i8);
            let va1 = _mm256_set1_epi8(self.b0[1] as i8);
            let vb1 = _mm256_set1_epi8(self.b1[1] as i8);
            let va2 = _mm256_set1_epi8(self.b0[2] as i8);
            let vb2 = _mm256_set1_epi8(self.b1[2] as i8);
            let three = self.count == 3;
            let hptr = hay.as_ptr();
            let len = hay.len();
            let mut i = self.min_off;
            let mut best: Option<usize> = None;

            while i + 33 <= len {
                let p0 = hptr.add(i);
                let c0 = _mm256_loadu_si256(p0 as *const __m256i);
                let c1 = _mm256_loadu_si256(p0.add(1) as *const __m256i);
                let mut eq = _mm256_or_si256(
                    _mm256_and_si256(_mm256_cmpeq_epi8(c0, va0), _mm256_cmpeq_epi8(c1, vb0)),
                    _mm256_and_si256(_mm256_cmpeq_epi8(c0, va1), _mm256_cmpeq_epi8(c1, vb1)),
                );
                if three {
                    eq = _mm256_or_si256(
                        eq,
                        _mm256_and_si256(_mm256_cmpeq_epi8(c0, va2), _mm256_cmpeq_epi8(c1, vb2)),
                    );
                }
                let mut m = _mm256_movemask_epi8(eq) as u32;
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    let cand = i + bit;
                    if let Some(b) = best
                        && cand >= b + self.max_off
                    {
                        return Some(b);
                    }
                    if let Some(s) = self.confirm_at(hay, cand) {
                        best = Some(best.map_or(s, |p| p.min(s)));
                    }
                    m &= m - 1;
                }
                i += 32;
                if let Some(b) = best
                    && i >= b + self.max_off
                {
                    return Some(b);
                }
            }
            self.scalar_find(hay, i, best)
        }
    }
}

#[cfg(test)]
mod mask_tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{BitMap, ByteClass, MAX_MASK_TERMS, MaskBranch, MaskTerm, MatchMask};
    // The scalar definition is the oracle the vector path is held against, and
    // that comparison only exists on x86_64 -- so the *import* is gated with
    // the test that uses it and not with the function, which is compiled on
    // every target because it is also the fallback when AVX2 is absent.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    use super::scalar_match_bits;

    /// The offsets a map reports, which is a bitmap's whole contract.
    fn offsets(m: &BitMap) -> Vec<usize> {
        let mut out = Vec::new();
        m.append_offsets(&mut out);
        out
    }

    /// Every offset where the definition says a match can start.
    fn want(plan: &MatchMask, hay: &[u8]) -> Vec<usize> {
        (0..hay.len()).filter(|&i| plan.holds(hay, i)).collect()
    }

    fn cls(spec: &[u8]) -> ByteClass {
        let mut c = ByteClass::empty();
        for &b in spec {
            c.insert(b);
        }
        c
    }

    fn lower() -> ByteClass {
        cls(b"abcdefghijklmnopqrstuvwxyz")
    }

    fn pub_fn_branches() -> Vec<MaskBranch> {
        vec![
            MaskBranch {
                terms: vec![
                    MaskTerm {
                        class: cls(b"p"),
                        shift: 0,
                    },
                    MaskTerm {
                        class: cls(b"u"),
                        shift: 1,
                    },
                    MaskTerm {
                        class: cls(b"b"),
                        shift: 2,
                    },
                    MaskTerm {
                        class: cls(b" "),
                        shift: 3,
                    },
                    MaskTerm {
                        class: lower(),
                        shift: 4,
                    },
                ],
            },
            MaskBranch {
                terms: vec![
                    MaskTerm {
                        class: cls(b"f"),
                        shift: 0,
                    },
                    MaskTerm {
                        class: cls(b"n"),
                        shift: 1,
                    },
                    MaskTerm {
                        class: cls(b" "),
                        shift: 2,
                    },
                    MaskTerm {
                        class: lower(),
                        shift: 3,
                    },
                ],
            },
        ]
    }

    fn pub_fn_mask() -> MatchMask {
        MatchMask::new(pub_fn_branches(), true).expect("builds")
    }

    #[test]
    fn the_high_byte_fill_agrees_with_a_byte_test_at_every_length() {
        let mut lens: Vec<usize> = (0..130).collect();
        lens.extend([255, 256, 257, 511, 512, 513, 1023, 1024, 1025]);
        for len in lens {
            let mut hay = alloc::vec![b'a'; len];
            let mut out = BitMap::new();
            super::high_bits(&hay, &mut out);
            assert_eq!(out.count_set(0, len), 0, "clean len {len}");
            for at in 0..len {
                hay[at] = 0xC3;
                super::high_bits(&hay, &mut out);
                assert_eq!(out.count_set(0, len), 1, "one high byte at {at}/{len}");
                assert!(out.any_set(at, at + 1), "bit at {at}/{len}");
                assert!(!out.any_set(0, at), "no bit before {at}/{len}");
                hay[at] = b'a';
            }
        }
        // A dense fill of only high bytes, to exercise every merge.
        let hay: Vec<u8> = alloc::vec![0xFF; 300];
        let mut out = BitMap::new();
        super::high_bits(&hay, &mut out);
        assert_eq!(out.count_set(0, 300), 300, "dense high bytes");
    }
    #[test]
    fn the_fused_fill_agrees_with_the_two_separate_fills() {
        let mut lens: Vec<usize> = (0..130).collect();
        lens.extend([255, 256, 257, 511, 512, 513, 1023, 1024, 1025]);
        for len in lens {
            for &term in b"a\nz" {
                let mut hay = alloc::vec![b'a'; len];
                // Term bytes and high bytes sprinkled at the edges of the
                // word and lane boundaries the kernels special-case.
                for at in [0usize, 1, 31, 32, 63, 64, 95, 96] {
                    if at < len {
                        hay[at] = 0xC3;
                    }
                }
                let (mut t1, mut h1) = (BitMap::new(), BitMap::new());
                let (mut t2, mut h2) = (BitMap::new(), BitMap::new());
                super::term_high_bits(term, &hay, &mut t1, &mut h1);
                super::term_bits(term, &hay, &mut t2);
                super::high_bits(&hay, &mut h2);
                for at in 0..len {
                    assert_eq!(
                        t1.any_set(at, at + 1),
                        t2.any_set(at, at + 1),
                        "term bit at {at}/{len} differs (term {term:#x})"
                    );
                    assert_eq!(
                        h1.any_set(at, at + 1),
                        h2.any_set(at, at + 1),
                        "high bit at {at}/{len} differs"
                    );
                }
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_vector_fill_agrees_with_the_definition_at_every_length() {
        if !crate::detect::avx2() {
            return;
        }
        let mut lens: Vec<usize> = (0..200).collect();
        lens.extend([255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4096]);
        let mut plans: Vec<(&str, MatchMask)> = vec![("(pub|fn) [a-z]+", pub_fn_mask())];
        plans.push((
            "e[0-9]",
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![
                        MaskTerm {
                            class: cls(b"e"),
                            shift: 0,
                        },
                        MaskTerm {
                            class: cls(b"0123456789"),
                            shift: 1,
                        },
                    ],
                }],
                true,
            )
            .expect("builds"),
        ));
        plans.push((
            "a|b|c",
            MatchMask::new(
                vec![
                    MaskBranch {
                        terms: vec![MaskTerm {
                            class: cls(b"a"),
                            shift: 0,
                        }],
                    },
                    MaskBranch {
                        terms: vec![MaskTerm {
                            class: cls(b"b"),
                            shift: 0,
                        }],
                    },
                    MaskBranch {
                        terms: vec![MaskTerm {
                            class: cls(b"c"),
                            shift: 0,
                        }],
                    },
                ],
                true,
            )
            .expect("builds"),
        ));
        plans.push((
            "e.",
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![
                        MaskTerm {
                            class: cls(b"e"),
                            shift: 0,
                        },
                        MaskTerm {
                            class: ByteClass::any_except(b'\n'),
                            shift: 1,
                        },
                    ],
                }],
                true,
            )
            .expect("builds"),
        ));
        for (name, plan) in &plans {
            for len in lens.iter().copied() {
                // Sparse: hits every 71 bytes, so most words are zero and the
                // walk has to cross them.
                let sparse: Vec<u8> = (0..len)
                    .map(|i| {
                        if i % 71 == 0 {
                            b"pub fn e0 abcdef a\n"[i % 19]
                        } else {
                            b'.'
                        }
                    })
                    .collect();
                let mut got = BitMap::new();
                plan.match_bits(&sparse, &mut got);
                assert_eq!(
                    want(plan, &sparse),
                    offsets(&got),
                    "{name} sparse len={len}"
                );
                let mut scalar = BitMap::new();
                scalar_match_bits(plan, &sparse, &mut scalar);
                assert_eq!(offsets(&scalar), offsets(&got), "{name} scalar len={len}");
                // Dense: built out of the bytes the pattern actually names,
                // so a lane-alignment defect cannot pass by finding nothing.
                let dense: Vec<u8> = (0..len).map(|i| b"pub fn abc a.b|c\n"[i % 17]).collect();
                plan.match_bits(&dense, &mut got);
                assert_eq!(want(plan, &dense), offsets(&got), "{name} dense len={len}");
            }
        }
    }

    #[test]
    fn the_line_cut_is_the_narrowest_branch_or_nothing() {
        assert_eq!(
            pub_fn_mask().line_cut(),
            Some(4),
            "`(pub|fn) [a-z]+` is four wide in its `fn ` branch and five in its `pub ` branch"
        );
        assert_eq!(
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![MaskTerm {
                        class: cls(b"a|b|c"),
                        shift: 0
                    }],
                }],
                true,
            )
            .expect("builds")
            .line_cut(),
            Some(1),
        );
        assert_eq!(
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![
                        MaskTerm {
                            class: cls(b"e"),
                            shift: 0
                        },
                        MaskTerm {
                            class: cls(b"0123456789"),
                            shift: 1
                        },
                    ],
                }],
                true,
            )
            .expect("builds")
            .line_cut(),
            Some(2),
        );
        // The gap: `a` at 0 and `c` at 2, with nothing at 1.
        assert_eq!(
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![
                        MaskTerm {
                            class: cls(b"a"),
                            shift: 0
                        },
                        MaskTerm {
                            class: cls(b"c"),
                            shift: 2
                        },
                    ],
                }],
                true,
            )
            .expect("builds")
            .line_cut(),
            None,
            "a branch with no term at shift 1 has nothing to put on the terminator"
        );
        // The class that takes the terminator, which is the same hole with a
        // term in it: `e` then anything, and anything here includes `\n`.
        assert_eq!(
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![
                        MaskTerm {
                            class: cls(b"e"),
                            shift: 0
                        },
                        MaskTerm {
                            class: ByteClass::any(),
                            shift: 1
                        },
                    ],
                }],
                true,
            )
            .expect("builds")
            .line_cut(),
            None,
            "a class holding the terminator cannot be cut at"
        );
        // The prefilter. Same mask, no claim.
        assert_eq!(
            MatchMask::new(pub_fn_branches(), false)
                .expect("builds")
                .line_cut(),
            None
        );
    }

    #[test]
    fn the_line_cut_settles_every_line_exactly_as_the_confirm_does() {
        let cases: Vec<(&str, MatchMask)> = vec![
            ("(pub|fn) [a-z]+", pub_fn_mask()),
            (
                "e[0-9]",
                MatchMask::new(
                    vec![MaskBranch {
                        terms: vec![
                            MaskTerm {
                                class: cls(b"e"),
                                shift: 0,
                            },
                            MaskTerm {
                                class: cls(b"0123456789"),
                                shift: 1,
                            },
                        ],
                    }],
                    true,
                )
                .expect("builds"),
            ),
            (
                "a|b|c",
                MatchMask::new(
                    vec![
                        MaskBranch {
                            terms: vec![MaskTerm {
                                class: cls(b"a"),
                                shift: 0,
                            }],
                        },
                        MaskBranch {
                            terms: vec![MaskTerm {
                                class: cls(b"b"),
                                shift: 0,
                            }],
                        },
                        MaskBranch {
                            terms: vec![MaskTerm {
                                class: cls(b"c"),
                                shift: 0,
                            }],
                        },
                    ],
                    true,
                )
                .expect("builds"),
            ),
            (
                "e.",
                MatchMask::new(
                    vec![MaskBranch {
                        terms: vec![
                            MaskTerm {
                                class: cls(b"e"),
                                shift: 0,
                            },
                            MaskTerm {
                                class: ByteClass::any_except(b'\n'),
                                shift: 1,
                            },
                        ],
                    }],
                    true,
                )
                .expect("builds"),
            ),
        ];
        // Every three-byte window of this is a line, over a filler that makes
        // the surroundings useless: `pub ` and `fn x` at a line end, `pub` and
        // `fn` short of one, and the `x` of `pub x` landing where a term would
        // read past the line.
        let hay: Vec<u8> = b"\npub \nfn x\npub\nfn\nxpub \n\nfn  x\npub x\nfn x\nxe\n".to_vec();
        for (name, plan) in &cases {
            let cut = plan.line_cut().expect("this shape is cuttable");
            let mut bits = BitMap::new();
            plan.match_bits(&hay, &mut bits);
            let mut ls = 0usize;
            while ls < hay.len() {
                let le = match hay[ls..].iter().position(|&b| b == b'\n') {
                    Some(i) => ls + i,
                    None => hay.len(),
                };
                let line = &hay[ls..le];
                // What the searcher would answer from the bits it keeps: the
                // range is `[ls, le - cut]` inclusive, and a line too short for
                // one whole match keeps nothing at all.
                let upto = if le >= ls + cut { le - cut + 1 } else { 0 };
                let from_bits = bits.any_set(ls, upto);
                // What the confirm answers: the mask over the line's own bytes.
                let by_confirm = (0..line.len()).any(|at| plan.holds(line, at));
                assert_eq!(
                    from_bits,
                    by_confirm,
                    "{name}: {:?} settles differently from the confirm",
                    String::from_utf8_lossy(line),
                );
                ls = le + 1;
            }
        }
    }

    /// The fill must not read past the haystack, and the only way to see that
    /// from outside is to put a completing match in the bytes just after it.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_fill_does_not_read_past_the_haystack() {
        if !crate::detect::avx2() {
            return;
        }
        let plan = pub_fn_mask();
        for len in 60usize..=140 {
            let mut backing = vec![b'.'; len + 16];
            backing[len..len + 5].copy_from_slice(b"pub x");
            let hay = &backing[..len];
            let mut got = BitMap::new();
            plan.match_bits(hay, &mut got);
            assert_eq!(want(&plan, hay), offsets(&got), "len={len}");
            assert!(
                got.next_set(len).is_none(),
                "a bit past the haystack at len={len}"
            );
        }
    }

    /// The padding bits above the haystack must read as clear, for the same
    /// reason `push32`'s does: a reader that trusted them would hand the
    /// searcher an offset that is not in the buffer.
    #[test]
    fn the_padding_bits_are_clear() {
        let plan = pub_fn_mask();
        let mut m = BitMap::new();
        plan.match_bits(b"pub x", &mut m);
        assert_eq!(m.next_set(0), Some(0));
        assert!(m.next_set(5).is_none());
        let five = b"pub xpub xpub xpub xpub x";
        plan.match_bits(five, &mut m);
        assert_eq!(offsets(&m), vec![0, 5, 10, 15, 20]);
        assert!(m.next_set(five.len()).is_none());
        assert!(!m.any_set(five.len(), 128));
    }

    /// Reuse must not leak the previous fill, for the reason it does for
    /// `BitMap`: a map that grows without zeroing turns every match after the
    /// first fill into a false one.
    #[test]
    fn clear_removes_the_previous_fill() {
        let plan = pub_fn_mask();
        let mut m = BitMap::new();
        plan.match_bits(b"pub xpub xpub x", &mut m);
        assert_eq!(offsets(&m), vec![0, 5, 10]);
        // The same map, a SHORTER haystack: the words the longer one used must
        // be gone, or the map reports offsets past what it now describes.
        plan.match_bits(b"pub x", &mut m);
        assert_eq!(m.len(), 5);
        assert_eq!(offsets(&m), vec![0]);
        assert!(m.next_set(5).is_none());
    }

    /// Three branches of one offset are one class, and the merge is the
    /// distributive law rather than a special case: it is what stops `a|b|c`
    /// from costing three fills.
    #[test]
    fn same_shaped_branches_merge_into_one() {
        let one = |a: u8, b: u8, c: u8| {
            MatchMask::new(
                vec![
                    MaskBranch {
                        terms: vec![MaskTerm {
                            class: cls(&[a]),
                            shift: 0,
                        }],
                    },
                    MaskBranch {
                        terms: vec![MaskTerm {
                            class: cls(&[b]),
                            shift: 0,
                        }],
                    },
                    MaskBranch {
                        terms: vec![MaskTerm {
                            class: cls(&[c]),
                            shift: 0,
                        }],
                    },
                ],
                true,
            )
            .expect("builds")
        };
        let m = one(b'a', b'b', b'c');
        assert_eq!(
            m.term_count(),
            1,
            "three branches of one offset are one term"
        );
        let hay = b"abcabc";
        let mut got = BitMap::new();
        m.match_bits(hay, &mut got);
        assert_eq!(want(&m, hay), offsets(&got));
        assert_eq!(offsets(&got), (0..6).collect::<Vec<_>>());
    }

    /// Branches of DIFFERENT shapes stay apart, and the class table is shared
    /// where the (class, offset) pair repeats. `(pub|fn) [a-z]+` names the
    /// space twice and the letter class twice, at two offsets each.
    #[test]
    fn differently_shaped_branches_stay_apart_and_share_terms() {
        let m = pub_fn_mask();
        assert_eq!(m.branches.len(), 2);
        assert_eq!(
            m.term_count(),
            9,
            "p,u,b,sp@3,l@4 and f,n,sp@2,l@3: four shared, nine in all"
        );
        assert_eq!(m.width(), 5);
        assert!(m.decides());
        let hay = b"pub x\nfn y\npubfn\npub 1\nfn  z\n";
        let mut got = BitMap::new();
        m.match_bits(hay, &mut got);
        assert_eq!(want(&m, hay), offsets(&got));
        assert_eq!(offsets(&got), vec![0, 6]);
    }

    /// The shapes that would silently drop a match are refused, not carried.
    #[test]
    fn degenerate_shapes_are_refused() {
        // An empty class: nothing can satisfy it, so the mask would match
        // nothing and a prefilter that matches nothing drops every line.
        assert!(
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![MaskTerm {
                        class: ByteClass::empty(),
                        shift: 0
                    }]
                }],
                true,
            )
            .is_none()
        );
        // Two requirements at one offset: a match has one byte there.
        assert!(
            MatchMask::new(
                vec![MaskBranch {
                    terms: vec![
                        MaskTerm {
                            class: cls(b"a"),
                            shift: 0
                        },
                        MaskTerm {
                            class: cls(b"b"),
                            shift: 0
                        },
                    ],
                }],
                true,
            )
            .is_none()
        );
        // No branches at all.
        assert!(MatchMask::new(Vec::new(), true).is_none());
        // Past the term budget: the fill would have to spill, and the cap is
        // there so that it cannot.
        let long: Vec<MaskBranch> = (0..=MAX_MASK_TERMS as u8)
            .map(|i| MaskBranch {
                terms: vec![MaskTerm {
                    class: cls(b"a"),
                    shift: i as usize,
                }],
            })
            .collect();
        assert!(MatchMask::new(long, true).is_none());
    }

    /// The published shapes of the AND, read off the mask rather than off the
    /// pattern text: `M_pub` is five terms and `M_fn` four, the space at
    /// offsets 3 and 2, and the letter class at 4 and 3.
    #[test]
    fn the_published_mask_has_the_published_terms() {
        let m = pub_fn_mask();
        let named = |c: ByteClass| (0..=255u8).filter(|&b| c.contains(b)).collect::<Vec<u8>>();
        let got: Vec<Vec<(usize, Vec<u8>)>> = m
            .branches()
            .iter()
            .map(|b| b.iter().map(|&(s, c)| (s, named(c))).collect())
            .collect();
        assert_eq!(
            got,
            vec![
                vec![
                    (0, b"p".to_vec()),
                    (1, b"u".to_vec()),
                    (2, b"b".to_vec()),
                    (3, b" ".to_vec()),
                    (4, named(lower())),
                ],
                vec![
                    (0, b"f".to_vec()),
                    (1, b"n".to_vec()),
                    (2, b" ".to_vec()),
                    (3, named(lower())),
                ],
            ]
        );
    }

    #[test]
    #[ignore = "a measurement, not a gate"]
    fn mask_fill_price() {
        use std::time::Instant;
        let path = format!(
            "{}/.rgx-bench/big235.rs",
            std::env::var("USERPROFILE").unwrap_or_default()
        );
        let hay = match std::fs::read(&path) {
            Ok(h) => h,
            Err(_) => {
                std::eprintln!("no corpus at {path}; skipping the price");
                return;
            }
        };
        std::eprintln!(
            "corpus {:.1} MiB, 64 KiB fills, min of 5",
            hay.len() as f64 / 1048576.0
        );
        let cases: Vec<(&str, MatchMask)> = vec![
            ("1 term  (a|b|c)", {
                MatchMask::new(
                    vec![
                        MaskBranch {
                            terms: vec![MaskTerm {
                                class: cls(b"a"),
                                shift: 0,
                            }],
                        },
                        MaskBranch {
                            terms: vec![MaskTerm {
                                class: cls(b"b"),
                                shift: 0,
                            }],
                        },
                        MaskBranch {
                            terms: vec![MaskTerm {
                                class: cls(b"c"),
                                shift: 0,
                            }],
                        },
                    ],
                    true,
                )
                .expect("builds")
            }),
            ("2 terms (e[0-9])", {
                MatchMask::new(
                    vec![MaskBranch {
                        terms: vec![
                            MaskTerm {
                                class: cls(b"e"),
                                shift: 0,
                            },
                            MaskTerm {
                                class: cls(b"0123456789"),
                                shift: 1,
                            },
                        ],
                    }],
                    true,
                )
                .expect("builds")
            }),
            ("7 terms (let mut)", {
                let b = b"let mut";
                MatchMask::new(
                    vec![MaskBranch {
                        terms: b
                            .iter()
                            .enumerate()
                            .map(|(i, &x)| MaskTerm {
                                class: cls(&[x]),
                                shift: i,
                            })
                            .collect(),
                    }],
                    true,
                )
                .expect("builds")
            }),
            ("9 terms ((pub|fn) [a-z]+)", pub_fn_mask()),
        ];
        let mut map = BitMap::new();
        for (name, m) in &cases {
            let mut best = f64::INFINITY;
            let mut bits = 0u64;
            for _ in 0..6 {
                let t = Instant::now();
                let mut n = 0u64;
                for blk in hay.chunks(64 * 1024) {
                    m.match_bits(blk, &mut map);
                    n += map.count_set(0, blk.len());
                }
                let ms = t.elapsed().as_secs_f64() * 1e3;
                best = best.min(ms);
                bits = n;
            }
            std::eprintln!(
                "  {name:26} {best:7.2} ms  {:5.2} GB/s  {:5.3} ns/byte  {bits} bits",
                hay.len() as f64 / 1e9 / (best / 1e3),
                best * 1e6 / hay.len() as f64
            );
        }
    }
}

#[cfg(test)]
mod bit_tests {
    use alloc::vec::Vec;

    use super::{BitMap, byte_bits, byte_bits_many, term_bits};
    // Same gate as the import above, and for the same reason: the scalar
    // definition is the oracle, the oracle is compared against the vector
    // path, and the vector path is x86_64.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    use super::scalar_bits;

    /// The set the map reports, as offsets. Every other test here compares
    /// this, because a bitmap's whole contract is which bits it sets.
    fn offsets(m: &BitMap) -> Vec<usize> {
        let mut out = Vec::new();
        m.append_offsets(&mut out);
        out
    }

    fn want(hay: &[u8], needles: &[u8]) -> Vec<usize> {
        (0..hay.len())
            .filter(|&i| needles.contains(&hay[i]))
            .collect()
    }

    /// The needle list padded to the three bytes the vector kernels take.
    /// x86_64 only, because the only caller is the vector/scalar comparison.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    fn pad3(needles: &[u8]) -> [u8; 3] {
        [
            needles[0],
            *needles.get(1).unwrap_or(&0),
            *needles.get(2).unwrap_or(&0),
        ]
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn avx2_and_scalar_agree_at_every_boundary() {
        if !crate::detect::avx2() {
            return;
        }
        let mut lens: Vec<usize> = (0..200).collect();
        lens.extend([255, 256, 257, 511, 512, 513, 1023, 1024, 1025]);
        for len in lens {
            for needles in [&b"a"[..], &b"ab"[..], &b"abc"[..], &b"\n"[..], &b"\nz"[..]] {
                let p = pad3(needles);
                // A haystack that matches at EVERY offset, so a lane-alignment
                // defect cannot pass by finding nothing to find.
                let all: Vec<u8> = (0..len).map(|i| needles[i % needles.len()]).collect();
                let mut got = BitMap::new();
                byte_bits(&p, needles.len(), &all, &mut got);
                assert_eq!(
                    want(&all, needles),
                    offsets(&got),
                    "dense len={len} needles={needles:?}"
                );
                // The scalar definition on the SAME input, so the two paths can
                // never drift apart silently. It is the reference every
                // assertion above is really making. The kernels fill rather
                // than clear -- `byte_bits_many` ORs several passes into one
                // map -- so the reference clears first the way the public
                // entry points do.
                let mut scalar = BitMap::new();
                scalar.clear(all.len());
                scalar_bits(&p, needles.len(), &all, &mut scalar);
                assert_eq!(offsets(&scalar), offsets(&got), "scalar len={len}");
                // And a sparse haystack, where most words are zero and the walk
                // has to cross them.
                let sparse: Vec<u8> = (0..len)
                    .map(|i| if i % 71 == 0 { needles[0] } else { b'.' })
                    .collect();
                byte_bits(&p, needles.len(), &sparse, &mut got);
                assert_eq!(
                    want(&sparse, needles),
                    offsets(&got),
                    "sparse len={len} needles={needles:?}"
                );
            }
        }
    }

    /// The dispatching entry point is what a caller without AVX2 reaches, and
    /// it is what a caller WITH AVX2 reaches too -- so the entry point is the
    /// thing under test, not the vector body.
    #[test]
    fn the_entry_point_agrees_with_the_definition() {
        let hay: Vec<u8> = (0..1000u32)
            .map(|i| if i % 17 == 0 { b'e' } else { b'x' })
            .collect();
        let mut m = BitMap::new();
        byte_bits(&[b'e', 0, 0], 1, &hay, &mut m);
        assert_eq!(want(&hay, b"e"), offsets(&m));
        term_bits(b'\n', &hay, &mut m);
        assert_eq!(want(&hay, b"\n"), offsets(&m));
    }

    /// `next_set` is what the line loop and the candidate iterator are built
    /// on, so its three answers -- a hit, a miss, and a `from` past the end --
    /// are pinned at every offset of every length, including offsets inside
    /// the last partial word where a stray high bit would read past the map.
    #[test]
    fn next_set_is_exact_at_every_offset() {
        for len in 0..200usize {
            let hay: Vec<u8> = (0..len)
                .map(|i| if i % 13 == 0 { b'e' } else { b'.' })
                .collect();
            let mut m = BitMap::new();
            byte_bits(&[b'e', 0, 0], 1, &hay, &mut m);
            let all = want(&hay, b"e");
            for from in 0..=len {
                assert_eq!(
                    m.next_set(from),
                    all.iter().copied().find(|&i| i >= from),
                    "len={len} from={from}"
                );
            }
            assert_eq!(m.next_set(len + 100), None);
        }
    }

    /// `any_set` is the range query the candidate stream asks before it builds
    /// an iterator. Its edges are where an off-by-one reports a candidate one
    /// byte outside the line, so every sub-range of a small haystack is checked
    /// against the definition.
    #[test]
    fn any_set_is_exact_over_every_range() {
        for len in 0..140usize {
            let hay: Vec<u8> = (0..len)
                .map(|i| if i % 13 == 0 { b'e' } else { b'.' })
                .collect();
            let mut m = BitMap::new();
            byte_bits(&[b'e', 0, 0], 1, &hay, &mut m);
            let all = want(&hay, b"e");
            for from in 0..=len {
                for to in from..=len {
                    assert_eq!(
                        m.any_set(from, to),
                        all.iter().any(|&i| i >= from && i < to),
                        "len={len} range={from}..{to}"
                    );
                    // `count_set` is the early exit's line counter and answers
                    // the same range with a number, so it is held to the same
                    // definition rather than trusted because `any_set` is.
                    assert_eq!(
                        m.count_set(from, to),
                        all.iter().filter(|&&i| i >= from && i < to).count() as u64,
                        "len={len} range={from}..{to}"
                    );
                }
            }
            assert!(!m.any_set(len + 1, len + 50));
            assert_eq!(m.count_set(len + 1, len + 50), 0);
            assert!(!m.any_set(5, 5));
            assert_eq!(m.count_set(5, 5), 0);
        }
    }

    /// Reusing a map must not let the previous fill's bits leak into this one.
    /// The searcher clears once per fill and the fills are unrelated, so a map
    /// that grows without zeroing turns every match after the first fill into
    /// a false one.
    #[test]
    fn clear_removes_the_previous_fill() {
        let mut m = BitMap::new();
        let first = vec![b'e'; 200];
        byte_bits(&[b'e', 0, 0], 1, &first, &mut m);
        assert!(!offsets(&m).is_empty());
        let second = vec![b'.'; 200];
        byte_bits(&[b'.', 0, 0], 1, &second, &mut m);
        assert_eq!(offsets(&m), want(&second, b"."));
        // And a SHORTER fill: the words the longer one used must be gone, or
        // the map reports offsets past the haystack it now describes.
        let third = vec![b'e'; 40];
        byte_bits(&[b'e', 0, 0], 1, &third, &mut m);
        assert_eq!(m.len(), 40);
        assert_eq!(offsets(&m), want(&third, b"e"));
        assert_eq!(m.next_set(40), None);
    }

    /// The same contract for [`byte_bits_many`], which `map_candidates`'s
    /// `ByteN` arm calls on the searcher's reused map. A fill that ORed into
    /// the map as it stood would keep every previous fill's bits, and the
    /// reader path would emit false candidates from fill two onward.
    #[test]
    fn byte_bits_many_clears_the_previous_fill() {
        let set = b"+|-";
        let mut m = BitMap::new();
        let first: Vec<u8> = (0..300).map(|i| set[i % set.len()]).collect();
        byte_bits_many(set, &first, &mut m);
        assert_eq!(offsets(&m), want(&first, set));
        // A second fill with a DIFFERENT set over a haystack that holds none
        // of the first set's bytes: the map must read empty, not carry the
        // first fill forward.
        let second = vec![b'.'; 300];
        byte_bits_many(b":,;", &second, &mut m);
        assert_eq!(offsets(&m), Vec::<usize>::new());
        // And a shorter fill, so the words the longer one used are covered too.
        let third: Vec<u8> = (0..40).map(|i| set[i % set.len()]).collect();
        byte_bits_many(set, &third, &mut m);
        assert_eq!(m.len(), 40);
        assert_eq!(offsets(&m), want(&third, set));
        assert_eq!(m.next_set(40), None);
    }

    /// The padding bits above the haystack must read as clear. They are never
    /// written, and a reader that trusted them would hand the searcher an
    /// offset inside the padding -- which for the candidate stream is a
    /// subtraction past the end of a line.
    #[test]
    fn the_padding_bits_are_clear() {
        let mut m = BitMap::new();
        byte_bits(&[b'e', 0, 0], 1, b"eeeee", &mut m);
        assert_eq!(m.next_set(5), None);
        assert!(!m.any_set(5, 64));
        // One byte long: the padding is 63 bits, so all of them are exercised
        // at once.
        byte_bits(&[b'e', 0, 0], 1, b"e", &mut m);
        assert_eq!(m.next_set(1), None);
        assert!(m.any_set(0, 1));
        assert!(!m.any_set(1, 64));
    }

    /// An empty haystack must produce an empty map and must not index it, which
    /// a reader that walks words before checking the length would.
    #[test]
    fn an_empty_haystack_is_an_empty_map() {
        let mut m = BitMap::new();
        byte_bits(&[b'e', 0, 0], 1, b"", &mut m);
        term_bits(b'\n', b"", &mut m);
        assert!(m.is_empty());
        assert_eq!(m.next_set(0), None);
        assert!(!m.any_set(0, 10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::literal::{Literal, LiteralSet, MAX_FINGERPRINT, build_mask};

    fn mask_for(lits: &[&[u8]], caseless: bool) -> NibbleMask {
        let set = LiteralSet::exact(
            lits.iter()
                .map(|l| {
                    if caseless {
                        Literal::caseless(l)
                    } else {
                        Literal::new(l)
                    }
                })
                .collect(),
        );
        build_mask(&set, MAX_FINGERPRINT).expect("mask")
    }

    /// The load-bearing test: the vector path and the scalar path must agree
    /// on the *set* of candidates, for every input. A one-byte disagreement is
    /// a missed match, which is the one failure this whole module cannot have.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn simd_matches_scalar_on_random_input() {
        if !crate::detect::avx2() {
            return;
        }
        // A dependency-free xorshift, so the test does not need a crate and
        // the corpus is reproducible.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mask = mask_for(&[b"error", b"parse"], true);
        for len in [0usize, 1, 15, 31, 32, 33, 63, 64, 65, 100, 255, 1024] {
            for alphabet in [1u8, 4, 26, 255] {
                let hay: Vec<u8> = (0..len)
                    .map(|_| (next() % u64::from(alphabet)) as u8)
                    .collect();
                let want = scalar_candidates(&mask, &hay);
                // SAFETY: guarded by the feature check at the top.
                let got = unsafe { simd_candidates(&mask, &hay) };
                assert_eq!(want, got, "len={len} alphabet={alphabet}");
            }
        }
    }

    /// The same equality on input that looks like text, where the candidate
    /// positions are clustered rather than spread. Random bytes put a
    /// candidate every few hundred bytes; real text puts thousands in a
    /// line, and a bug that only shows up when `out` is being appended to
    /// rapidly would not appear above.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn simd_matches_scalar_on_document_shaped_input() {
        if !crate::detect::avx2() {
            return;
        }
        let mask = mask_for(&[b"error", b"parse"], true);
        let mut doc = Vec::new();
        for i in 0..2000 {
            doc.extend_from_slice(
                format!("line {i}: an error occurred while parsing the value\n").as_bytes(),
            );
        }
        let want = scalar_candidates(&mask, &doc);
        // SAFETY: guarded by the feature check at the top.
        let got = unsafe { simd_candidates(&mask, &doc) };
        assert_eq!(want, got);
        // And the fixture must actually be exercising the path.
        assert!(want.len() > 1000, "fixture is too sparse: {}", want.len());
    }

    /// A haystack that is all one byte must produce either zero candidates or
    /// every offset, and both paths must say the same thing. This is the
    /// "mask matches everything" degenerate case, where a lane-order bug would
    /// show up as a partial set.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn a_uniform_haystack_agrees() {
        if !crate::detect::avx2() {
            return;
        }
        let mask = mask_for(&[b"aa"], false);
        for byte in *b"ab" {
            for len in [32usize, 33, 64, 96] {
                let hay = vec![byte; len];
                // SAFETY: guarded by the feature check at the top.
                let got = unsafe { simd_candidates(&mask, &hay) };
                let want = scalar_candidates(&mask, &hay);
                assert_eq!(want, got, "byte={byte} len={len}");
            }
        }
    }

    /// The scan must not read one byte past the haystack, and the only way to
    /// see that from outside is to put a byte there that would complete a
    /// match. A haystack whose allocation continues with `d`, and whose last
    /// three bytes are `abc`, turns one byte read too far into a candidate at
    /// `len - 3` that the scalar reference cannot report -- the loop bound is
    /// `LANES + positions - 1` precisely so that block never runs.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_scan_does_not_read_past_the_haystack() {
        if !crate::detect::avx2() {
            return;
        }
        let mask = mask_for(&[b"abcd"], false);
        for len in 32usize..=40 {
            let mut backing = vec![b'.'; len + 1];
            backing[len - 3..len].copy_from_slice(b"abc");
            backing[len] = b'd';
            let hay = &backing[..len];
            // SAFETY: guarded by the feature check at the top.
            let got = unsafe { simd_candidates(&mask, hay) };
            assert_eq!(scalar_candidates(&mask, hay), got, "len={len}");
        }
    }

    /// The dispatching entry point must agree with the scalar path too, since
    /// that is what a caller actually reaches for.
    #[test]
    fn the_entry_point_agrees_with_scalar() {
        let mask = mask_for(&[b"error"], true);
        let doc = b"error\nparse\nno match here\nError again\n".to_vec();
        assert_eq!(scalar_candidates(&mask, &doc), candidates(&mask, &doc));
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn every_start_is_found_at_every_length_around_the_chunk_boundary() {
        if !crate::detect::avx2() {
            return;
        }
        assert_eq!(
            block_width(),
            LANES,
            "the vector path is not the one running"
        );
        let needle = b"abcd";
        let mask = mask_for(&[needle], false);
        let span = LANES + mask.positions() - 1;
        let mut lens = vec![0usize, 1, needle.len()];
        lens.extend((span - 2)..=(span + 2));
        lens.extend((2 * LANES - 2)..=(2 * LANES + span + 2));
        for len in lens {
            if len < needle.len() {
                continue;
            }
            for start in 0..=len - needle.len() {
                let mut hay = vec![b'.'; len];
                hay[start..start + needle.len()].copy_from_slice(needle);
                // SAFETY: guarded by the feature check at the top.
                let got = unsafe { simd_candidates(&mask, &hay) };
                assert_eq!(
                    scalar_candidates(&mask, &hay),
                    got,
                    "len={len} start={start}"
                );
            }
        }
    }

    /// Each fingerprint depth gets its own instantiation of the chunk loop,
    /// and `build_mask` refuses anything under `MIN_FINGERPRINT`, so a
    /// one-position mask is only reachable through `add` directly.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn every_fingerprint_depth_agrees_with_scalar() {
        if !crate::detect::avx2() {
            return;
        }
        let doc = b"a ab abc abcd abcde abcd abc ab abcde aaa abcd abcd".to_vec();
        for depth in 1..=MAX_FINGERPRINT {
            let print = &b"abcd"[..depth];
            let mut mask = NibbleMask::new();
            assert!(mask.add(0, print, false));
            assert_eq!(mask.positions(), depth);
            // SAFETY: guarded by the feature check at the top.
            let got = unsafe { simd_candidates(&mask, &doc) };
            assert_eq!(scalar_candidates(&mask, &doc), got, "depth={depth}");
        }
    }

    /// A mask with no positions matches nothing, on both paths, rather than
    /// indexing an empty table pair.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn an_empty_mask_finds_nothing() {
        if !crate::detect::avx2() {
            return;
        }
        let mask = NibbleMask::new();
        let doc = vec![b'a'; 200];
        assert_eq!(scalar_candidates(&mask, &doc), Vec::<usize>::new());
        // SAFETY: guarded by the feature check at the top.
        assert_eq!(unsafe { simd_candidates(&mask, &doc) }, Vec::<usize>::new());
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_result_is_strictly_ascending() {
        if !crate::detect::avx2() {
            return;
        }
        let mask = mask_for(&[b"error", b"parse"], true);
        let mut doc = Vec::new();
        for i in 0..3000 {
            doc.extend_from_slice(
                format!("line {i}: an error occurred while parsing the value\n").as_bytes(),
            );
        }
        // SAFETY: guarded by the feature check at the top.
        let got = unsafe { simd_candidates(&mask, &doc) };
        assert!(got.len() > 1000, "fixture is too sparse: {}", got.len());
        assert!(
            got.windows(2).all(|w| w[0] < w[1]),
            "not strictly ascending around {:?}",
            got.windows(2).position(|w| w[0] >= w[1])
        );
    }

    /// The lane-broadcast is the subtle part: `pshufb` is lane-local, so if
    /// the high lane carried zeroes instead of the table, every candidate in
    /// bytes 16..32 of a chunk would vanish. A haystack of exactly one chunk
    /// with the literal starting past byte 16 is the smallest input that
    /// catches it.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn a_candidate_in_the_high_lane_is_not_lost() {
        if !crate::detect::avx2() {
            return;
        }
        let mask = mask_for(&[b"zq"], false);
        for start in [0usize, 15, 16, 17, 31, 32] {
            let mut hay = vec![b'x'; 64];
            hay[start] = b'z';
            hay[start + 1] = b'q';
            // SAFETY: guarded by the feature check at the top.
            let got = unsafe { simd_candidates(&mask, &hay) };
            assert!(
                got.contains(&start),
                "candidate at {start} was lost (got {got:?})"
            );
        }
    }

    #[test]
    fn pair_offsets_and_pair_bits_match_scalar_at_all_offsets() {
        let needles: &[&[u8]] = &[b"pub fn", b"fn", b"let mut", b"xyz123"];
        for &needle in needles {
            let mut hay = Vec::new();
            for i in 0..1000 {
                if i % 13 == 0 {
                    hay.extend_from_slice(needle);
                } else {
                    hay.extend_from_slice(b"some other text line padding\n");
                }
            }
            let mut got_offsets = Vec::new();
            pair_offsets(needle, &hay, &mut got_offsets);

            let mut want_offsets = Vec::new();
            scalar_pair_offsets(needle, k_for_pair(needle), &hay, &mut want_offsets);
            assert_eq!(
                got_offsets, want_offsets,
                "offsets mismatch for needle {:?}",
                needle
            );

            let mut got_bits = BitMap::new();
            pair_bits(needle, &hay, &mut got_bits);
            for &off in &want_offsets {
                assert!(got_bits.any_set(off, off + 1), "missing bit at {}", off);
            }
        }
    }

    #[test]
    fn count_byte_matches_scalar_at_all_lengths() {
        for len in [0, 1, 7, 15, 16, 31, 32, 63, 64, 127, 128, 255, 300, 1000] {
            let mut data = vec![b'a'; len];
            for i in (0..len).step_by(5) {
                data[i] = b'\n';
            }
            let want = scalar_count_byte(b'\n', &data);
            let got = count_byte(b'\n', &data);
            assert_eq!(got, want, "len={len}");
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn avx512_candidates_and_high_bits_match_scalar() {
        if !crate::detect::avx512bw() {
            return;
        }
        let mut doc = Vec::new();
        for i in 0..260u32 {
            doc.push(match i % 11 {
                0 => b'a',
                1 => b'b',
                2 => b'c',
                3 => b'd',
                4 => b'e',
                5 => b'\n',
                6 => 0x80,
                7 => 0xFF,
                _ => b'x',
            });
        }

        // Test every depth P = 1..=4 across seam lengths including short-bucket masks.
        for depth in 1..=MAX_FINGERPRINT {
            let mut mask = NibbleMask::new();
            assert!(mask.add(0, &b"abcd"[..depth], false));
            if depth >= 3 {
                assert!(mask.add(1, b"ab", false));
            }
            for len in [0usize, 1, 3, 31, 32, 63, 64, 65, 66, 67, 68, 128, 195, 260] {
                let hay = &doc[..len];
                let want = scalar_candidates(&mask, hay);
                let mut got512 = Vec::new();
                // SAFETY: guarded by `crate::detect::avx512bw()` above.
                unsafe { avx512_candidates_into(&mask, hay, &mut got512) };
                assert_eq!(got512, want, "avx512 candidates depth={depth} len={len}");
                let mut got_dispatch = Vec::new();
                candidates_into(&mask, hay, &mut got_dispatch);
                assert_eq!(
                    got_dispatch, want,
                    "dispatch candidates depth={depth} len={len}"
                );
            }
        }

        // Verify branchless direct-store term_high_bits and high_bits across both AVX-512 and AVX2.
        for len in [0usize, 1, 31, 32, 33, 63, 64, 65, 128, 193, 260] {
            let hay = &doc[..len];
            let mut t512 = BitMap::new();
            let mut h512 = BitMap::new();
            unsafe { avx512_term_high_bits(b'\n', hay, &mut t512, &mut h512) };
            let mut t2 = BitMap::new();
            let mut h2 = BitMap::new();
            if crate::detect::avx2() {
                unsafe { avx2_term_high_bits(b'\n', hay, &mut t2, &mut h2) };
                assert_eq!(t512.words(), t2.words(), "term_high_bits terms len={len}");
                assert_eq!(h512.words(), h2.words(), "term_high_bits high len={len}");
            }
            for (idx, &b) in hay.iter().enumerate() {
                assert_eq!(
                    t512.any_set(idx, idx + 1),
                    b == b'\n',
                    "term idx={idx} len={len}"
                );
                assert_eq!(
                    h512.any_set(idx, idx + 1),
                    b >= 0x80,
                    "high idx={idx} len={len}"
                );
            }
        }
    }

    #[test]
    fn pair_find_or_byte_matches_scalar_oracle() {
        let needles: &[&[u8]] = &[
            b"",
            b"z",
            b"\0",
            b"ab",
            b"ab\0cd",
            b"\0xy",
            b"needle_1234",
            b"ZZZZ_NEVER_MATCH",
        ];
        for &needle in needles {
            for len in [
                0usize, 1, 2, 5, 15, 16, 31, 32, 63, 64, 65, 127, 128, 129, 256, 300,
            ] {
                // Base haystack with neither needle nor NUL.
                let base = vec![b'x'; len];
                assert_eq!(
                    pair_find_or_byte(needle, 0, &base),
                    scalar_pair_find_or_byte(needle, 0, &base),
                    "empty-hit needle={needle:?} len={len}"
                );
                // Place needle and/or NUL at various positions.
                let positions: Vec<usize> = [
                    0,
                    1,
                    15,
                    16,
                    31,
                    32,
                    63,
                    64,
                    127,
                    128,
                    len.saturating_sub(1),
                    len.saturating_sub(needle.len()),
                ]
                .into_iter()
                .filter(|&p| p < len)
                .collect();
                for &np in &positions {
                    let mut h = base.clone();
                    if !needle.is_empty() && np + needle.len() <= len {
                        h[np..np + needle.len()].copy_from_slice(needle);
                    }
                    assert_eq!(
                        pair_find_or_byte(needle, 0, &h),
                        scalar_pair_find_or_byte(needle, 0, &h),
                        "needle-only needle={needle:?} len={len} np={np}"
                    );
                    for &bp in &positions {
                        let mut hb = h.clone();
                        hb[bp] = 0;
                        let want = scalar_pair_find_or_byte(needle, 0, &hb);
                        let got = pair_find_or_byte(needle, 0, &hb);
                        assert_eq!(
                            got, want,
                            "both needle={needle:?} len={len} np={np} bp={bp}"
                        );
                        assert_eq!(
                            portable_pair_find_or_byte(needle, 0, &hb),
                            want,
                            "portable needle={needle:?} len={len} np={np} bp={bp}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn pair_term_bits_bin_matches_scalar_oracle() {
        let needles: &[&[u8]] = &[b"ab", b"fn ", b"needle_xyz"];
        for &needle in needles {
            let k = k_for_pair(needle);
            for len in [
                0usize, 1, 2, 15, 16, 31, 32, 33, 63, 64, 65, 128, 131, 260, 300,
            ] {
                let mut hay = vec![b'a'; len];
                for i in (0..len).step_by(17) {
                    hay[i] = b'\n';
                }
                for off in [0usize, 13, 63, 64, 127, 200] {
                    if off + needle.len() <= len {
                        hay[off..off + needle.len()].copy_from_slice(needle);
                    }
                }
                for bin_pos in [
                    None,
                    Some(0),
                    Some(31),
                    Some(63),
                    Some(64),
                    Some(len.saturating_sub(1)),
                ] {
                    let mut h = hay.clone();
                    if let Some(bp) = bin_pos
                        && bp < len
                    {
                        h[bp] = 0;
                    }
                    let mut gc = BitMap::new();
                    let mut gt = BitMap::new();
                    let got_bin = pair_term_bits_bin(needle, b'\n', Some(0), &h, &mut gc, &mut gt);

                    let mut sc = BitMap::new();
                    let mut st = BitMap::new();
                    sc.clear(h.len());
                    st.clear(h.len());
                    let want_bin = if h.len() < needle.len() {
                        scalar_bits(&[b'\n', 0, 0], 1, &h, &mut st);
                        crate::memchr::memchr(0, &h)
                    } else {
                        scalar_pair_term_bits_bin(needle, k, b'\n', Some(0), &h, &mut sc, &mut st)
                    };
                    assert_eq!(
                        got_bin, want_bin,
                        "bin needle={needle:?} len={len} bp={bin_pos:?}"
                    );
                    assert_eq!(
                        gc.words(),
                        sc.words(),
                        "cands needle={needle:?} len={len} bp={bin_pos:?}"
                    );
                    assert_eq!(
                        gt.words(),
                        st.words(),
                        "terms needle={needle:?} len={len} bp={bin_pos:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn counting_caseless_and_early_exit_masks_match_scalar_oracles() {
        let mut hay = Vec::new();
        for i in 0..300usize {
            if i == 173 {
                hay.extend_from_slice(b"hit_needle_99 payload\n");
            } else {
                hay.extend_from_slice(b"plain line text 0123456789\n");
            }
        }
        let (p, nl) = pair_find_counting(b"hit_needle_99", b'\n', &hay);
        let want_p = pair_find(b"hit_needle_99", &hay).unwrap();
        assert_eq!(p, Some(want_p));
        assert_eq!(nl, count_byte(b'\n', &hay[..want_p]));

        let (res, nl2) = pair_find_or_byte_counting(b"hit_needle_99", 0, b'\n', &hay);
        assert_eq!(res, PairOrByte::Needle(want_p));
        assert_eq!(nl2, nl);

        let mut with_nul = hay.clone();
        with_nul[1000] = 0;
        let (res3, nl3) = pair_find_or_byte_counting(b"hit_needle_99", 0, b'\n', &with_nul);
        assert_eq!(res3, PairOrByte::Byte(1000));
        assert_eq!(nl3, count_byte(b'\n', &with_nul[..1000]));

        let mut ci_hay = vec![b'.'; 300];
        ci_hay[197..210].copy_from_slice(b"HiT_NeEdLe_99");
        assert_eq!(pair_find_ci(b"hit_needle_99", &ci_hay), Some(197));
        assert_eq!(pair_find_ci(b"HIT_NEEDLE_99", &ci_hay), Some(197));
        assert_eq!(
            pair_find_ci_or_byte(b"hit_needle_99", 0, &ci_hay),
            PairOrByte::Needle(197)
        );
        ci_hay[100] = 0;
        assert_eq!(
            pair_find_ci_or_byte(b"hit_needle_99", 0, &ci_hay),
            PairOrByte::Byte(100)
        );

        let mut nmask = NibbleMask::new();
        assert!(nmask.add(0, b"ERR_", false));
        assert!(nmask.add(1, b"WARN", false));
        let mut alt_hay = vec![b'x'; 260];
        assert_eq!(candidates_find_first(&nmask, &alt_hay), None);
        alt_hay[191..195].copy_from_slice(b"WARN");
        assert_eq!(candidates_find_first(&nmask, &alt_hay), Some(191));
        assert_eq!(
            candidates_find_first(&nmask, &alt_hay),
            candidates(&nmask, &alt_hay).first().copied()
        );

        let mut lower = ByteClass::empty();
        for b in b'a'..=b'z' {
            lower.insert(b);
        }
        let mm = MatchMask::new(
            vec![MaskBranch {
                terms: vec![
                    MaskTerm {
                        class: ByteClass::single(b'f'),
                        shift: 0,
                    },
                    MaskTerm {
                        class: ByteClass::single(b'n'),
                        shift: 1,
                    },
                    MaskTerm {
                        class: ByteClass::single(b' '),
                        shift: 2,
                    },
                    MaskTerm {
                        class: lower,
                        shift: 3,
                    },
                ],
            }],
            true,
        )
        .unwrap();
        let mut mhay = vec![b'X'; 260];
        assert_eq!(mm.find_first(&mhay), None);
        mhay[135..139].copy_from_slice(b"fn z");
        assert_eq!(mm.find_first(&mhay), Some(135));

        // Miss path of `pair_find_counting` must return the full `term` count.
        let (miss_p, miss_nl) = pair_find_counting(b"ABSENT_NEEDLE_ZZ", b'\n', &hay);
        assert_eq!(miss_p, None);
        assert_eq!(miss_nl, count_byte(b'\n', &hay));
    }

    #[test]
    fn multi_lit_finder_matches_scalar_oracle_across_boundaries_and_overlaps() {
        let sets: &[&[&[u8]]] = &[
            &[b"ERR_999", b"WARN_777", b"FATAL_666"],
            &[b"alpha_ZZ", b"beta_YY"],
            &[b"xxQQQ", b"RRxx"],
        ];
        for &lits in sets {
            let mf = super::MultiLitFinder::new(lits).unwrap();
            let oracle_find = |hay: &[u8]| -> Option<usize> {
                (0..hay.len()).find(|&pos| lits.iter().any(|l| hay[pos..].starts_with(l)))
            };
            let oracle_or_byte = |stop: u8, hay: &[u8]| -> PairOrByte {
                let first_b = hay.iter().position(|&b| b == stop);
                let first_n = oracle_find(hay);
                match (first_n, first_b) {
                    (Some(n), Some(b)) if n < b => PairOrByte::Needle(n),
                    (_, Some(b)) => PairOrByte::Byte(b),
                    (Some(n), None) => PairOrByte::Needle(n),
                    (None, None) => PairOrByte::Neither,
                }
            };

            let empty_hay = vec![b'a'; 600];
            assert_eq!(mf.find(&empty_hay), None);
            assert_eq!(mf.find_or_byte(0, &empty_hay), PairOrByte::Neither);

            // Sweep match positions across 64/128/256-byte SIMD block boundaries.
            for &pos in &[
                0usize, 1, 2, 30, 31, 32, 62, 63, 64, 126, 127, 128, 255, 512,
            ] {
                for (li, &lit) in lits.iter().enumerate() {
                    let mut hay = vec![b'a'; 600];
                    hay[pos..pos + lit.len()].copy_from_slice(lit);
                    // Also place a later literal right nearby to test overlap ordering.
                    let other = lits[(li + 1) % lits.len()];
                    if pos + 2 + other.len() <= hay.len() {
                        hay[pos + 2..pos + 2 + other.len()].copy_from_slice(other);
                    }
                    assert_eq!(mf.find(&hay), oracle_find(&hay), "find pos={pos} li={li}");
                    for &nul_at in &[
                        0usize,
                        pos.saturating_sub(1),
                        pos,
                        pos + 1,
                        (pos + 15).min(599),
                    ] {
                        let mut nh = hay.clone();
                        nh[nul_at] = 0;
                        assert_eq!(
                            mf.find_or_byte(0, &nh),
                            oracle_or_byte(0, &nh),
                            "find_or_byte pos={pos} li={li} nul={nul_at}"
                        );
                    }
                }
            }
        }
    }
}
