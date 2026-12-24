// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime-dispatched multi-tier SIMD byte search (`AVX-512BW` / `AVX2` /
//! `SSE2` on `x86_64`, `NEON` on `aarch64`, and portable 64-bit `SWAR`
//! fallback) via [`crate::detect`].

use core::fmt;
use core::iter::Rev;

/// Search for the first occurrence of `needle` in `haystack`.
#[inline]
#[must_use]
pub fn memchr(needle: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::one_find(needle, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_one_find(needle, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_one_find(needle, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_one_find(needle, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_one_find(needle, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::one_find(needle, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::one_find(needle, haystack)
}

/// Search for the last occurrence of `needle` in `haystack`.
#[inline]
#[must_use]
pub fn memrchr(needle: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::one_rfind(needle, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_one_rfind(needle, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_one_rfind(needle, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_one_rfind(needle, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_one_rfind(needle, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::one_rfind(needle, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::one_rfind(needle, haystack)
}

/// Search for the first occurrence of either `needle1` or `needle2`.
#[inline]
#[must_use]
pub fn memchr2(needle1: u8, needle2: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::two_find(needle1, needle2, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_two_find(needle1, needle2, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_two_find(needle1, needle2, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_two_find(needle1, needle2, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_two_find(needle1, needle2, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::two_find(needle1, needle2, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::two_find(needle1, needle2, haystack)
}

/// Search for the last occurrence of either `needle1` or `needle2`.
#[inline]
#[must_use]
pub fn memrchr2(needle1: u8, needle2: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::two_rfind(needle1, needle2, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_two_rfind(needle1, needle2, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_two_rfind(needle1, needle2, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_two_rfind(needle1, needle2, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_two_rfind(needle1, needle2, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::two_rfind(needle1, needle2, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::two_rfind(needle1, needle2, haystack)
}

/// Search for the first occurrence of any of the three needles.
#[inline]
#[must_use]
pub fn memchr3(needle1: u8, needle2: u8, needle3: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::three_find(needle1, needle2, needle3, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_three_find(needle1, needle2, needle3, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_three_find(needle1, needle2, needle3, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_three_find(needle1, needle2, needle3, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_three_find(needle1, needle2, needle3, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::three_find(needle1, needle2, needle3, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::three_find(needle1, needle2, needle3, haystack)
}

/// Search for the last occurrence of any of the three needles.
#[inline]
#[must_use]
pub fn memrchr3(needle1: u8, needle2: u8, needle3: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::three_rfind(needle1, needle2, needle3, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_three_rfind(needle1, needle2, needle3, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_three_rfind(needle1, needle2, needle3, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_three_rfind(needle1, needle2, needle3, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_three_rfind(needle1, needle2, needle3, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::three_rfind(needle1, needle2, needle3, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::three_rfind(needle1, needle2, needle3, haystack)
}

/// Single-pass vectorized popcount of `needle` occurrences in `haystack`.
#[inline]
fn count_one(needle: u8, haystack: &[u8]) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        let len = haystack.len();
        if len < 16 {
            return swar::one_count(needle, haystack);
        }
        if len < 32 {
            // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
            return unsafe { x86_64::sse2_one_count(needle, haystack) };
        }
        if len >= 64 && crate::detect::avx512bw() {
            // SAFETY: `crate::detect::avx512bw()` verified AVX-512F+BW and OS ZMM state; `len >= 64`.
            return unsafe { x86_64::avx512_one_count(needle, haystack) };
        }
        if crate::detect::avx2() {
            // SAFETY: `crate::detect::avx2()` verified AVX2 and OS YMM state; `len >= 32`.
            return unsafe { x86_64::avx2_one_count(needle, haystack) };
        }
        // SAFETY: `target_feature = "sse2"` is enabled and `len >= 16`.
        unsafe { x86_64::sse2_one_count(needle, haystack) }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64 and `haystack.len() >= 16`.
            return unsafe { neon::one_count(needle, haystack) };
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    swar::one_count(needle, haystack)
}

/// Returns an iterator over all occurrences of the needle in a haystack.
#[inline]
#[must_use]
pub fn memchr_iter<'h>(needle: u8, haystack: &'h [u8]) -> Memchr<'h> {
    Memchr::new(needle, haystack)
}

/// Returns an iterator over all occurrences of the needle in a haystack, in
/// reverse.
#[inline]
pub fn memrchr_iter<'h>(needle: u8, haystack: &'h [u8]) -> Rev<Memchr<'h>> {
    Memchr::new(needle, haystack).rev()
}

/// Returns an iterator over all occurrences of the needles in a haystack.
#[inline]
#[must_use]
pub fn memchr2_iter<'h>(needle1: u8, needle2: u8, haystack: &'h [u8]) -> Memchr2<'h> {
    Memchr2::new(needle1, needle2, haystack)
}

/// Returns an iterator over all occurrences of the needles in a haystack, in
/// reverse.
#[inline]
pub fn memrchr2_iter<'h>(needle1: u8, needle2: u8, haystack: &'h [u8]) -> Rev<Memchr2<'h>> {
    Memchr2::new(needle1, needle2, haystack).rev()
}

/// Returns an iterator over all occurrences of the needles in a haystack.
#[inline]
#[must_use]
pub fn memchr3_iter<'h>(needle1: u8, needle2: u8, needle3: u8, haystack: &'h [u8]) -> Memchr3<'h> {
    Memchr3::new(needle1, needle2, needle3, haystack)
}

/// Returns an iterator over all occurrences of the needles in a haystack, in
/// reverse.
#[inline]
pub fn memrchr3_iter<'h>(
    needle1: u8,
    needle2: u8,
    needle3: u8,
    haystack: &'h [u8],
) -> Rev<Memchr3<'h>> {
    Memchr3::new(needle1, needle2, needle3, haystack).rev()
}

/// Portable endian-neutral 64-bit SWAR byte scanners.
mod swar {
    const LO_BITS: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const HI_BITS: u64 = 0x8080_8080_8080_8080;

    #[inline(always)]
    const fn splat(b: u8) -> u64 {
        u64::from_ne_bytes([b; 8])
    }

    /// Exact per-lane zero-byte mask: bit 7 of lane `k` is `1` iff lane `k`
    /// of `x` is `0x00`. Adding `0x7F` to `x & 0x7F` never carries past bit 7
    /// into lane `k + 1`, so adjacent lanes cannot interfere.
    #[inline(always)]
    const fn zero_mask(x: u64) -> u64 {
        let non_zero = ((x & LO_BITS).wrapping_add(LO_BITS) | x) & HI_BITS;
        !non_zero & HI_BITS
    }

    #[inline(always)]
    fn load_le_u64(slice: &[u8], offset: usize) -> u64 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&slice[offset..offset + 8]);
        u64::from_le_bytes(buf)
    }

    #[inline]
    pub(super) fn one_find(needle: u8, haystack: &[u8]) -> Option<usize> {
        let len = haystack.len();
        if len < 8 {
            for (i, &b) in haystack.iter().enumerate() {
                if b == needle {
                    return Some(i);
                }
            }
            return None;
        }
        let v = splat(needle);
        let mut i = 0usize;
        let last = len - 8;
        while i < last {
            let m = zero_mask(load_le_u64(haystack, i) ^ v);
            if m != 0 {
                return Some(i + (m.trailing_zeros() >> 3) as usize);
            }
            i += 8;
        }
        let m = zero_mask(load_le_u64(haystack, last) ^ v);
        if m != 0 {
            return Some(last + (m.trailing_zeros() >> 3) as usize);
        }
        None
    }

    #[inline]
    pub(super) fn one_rfind(needle: u8, haystack: &[u8]) -> Option<usize> {
        let len = haystack.len();
        if len < 8 {
            for (i, &b) in haystack.iter().enumerate().rev() {
                if b == needle {
                    return Some(i);
                }
            }
            return None;
        }
        let v = splat(needle);
        let mut cur = len;
        while cur > 8 {
            cur -= 8;
            let m = zero_mask(load_le_u64(haystack, cur) ^ v);
            if m != 0 {
                return Some(cur + (7 - (m.leading_zeros() >> 3) as usize));
            }
        }
        let m = zero_mask(load_le_u64(haystack, 0) ^ v);
        if m != 0 {
            return Some(7 - (m.leading_zeros() >> 3) as usize);
        }
        None
    }

    #[inline]
    pub(super) fn one_count(needle: u8, haystack: &[u8]) -> usize {
        let v = splat(needle);
        let mut count = 0usize;
        let mut i = 0usize;
        let len = haystack.len();
        while i + 8 <= len {
            count += zero_mask(load_le_u64(haystack, i) ^ v).count_ones() as usize;
            i += 8;
        }
        while i < len {
            count += usize::from(haystack[i] == needle);
            i += 1;
        }
        count
    }

    #[inline]
    pub(super) fn two_find(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
        let len = haystack.len();
        if len < 8 {
            for (i, &b) in haystack.iter().enumerate() {
                if b == n1 || b == n2 {
                    return Some(i);
                }
            }
            return None;
        }
        let v1 = splat(n1);
        let v2 = splat(n2);
        let mut i = 0usize;
        let last = len - 8;
        while i < last {
            let w = load_le_u64(haystack, i);
            let m = zero_mask(w ^ v1) | zero_mask(w ^ v2);
            if m != 0 {
                return Some(i + (m.trailing_zeros() >> 3) as usize);
            }
            i += 8;
        }
        let w = load_le_u64(haystack, last);
        let m = zero_mask(w ^ v1) | zero_mask(w ^ v2);
        if m != 0 {
            return Some(last + (m.trailing_zeros() >> 3) as usize);
        }
        None
    }

    #[inline]
    pub(super) fn two_rfind(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
        let len = haystack.len();
        if len < 8 {
            for (i, &b) in haystack.iter().enumerate().rev() {
                if b == n1 || b == n2 {
                    return Some(i);
                }
            }
            return None;
        }
        let v1 = splat(n1);
        let v2 = splat(n2);
        let mut cur = len;
        while cur > 8 {
            cur -= 8;
            let w = load_le_u64(haystack, cur);
            let m = zero_mask(w ^ v1) | zero_mask(w ^ v2);
            if m != 0 {
                return Some(cur + (7 - (m.leading_zeros() >> 3) as usize));
            }
        }
        let w = load_le_u64(haystack, 0);
        let m = zero_mask(w ^ v1) | zero_mask(w ^ v2);
        if m != 0 {
            return Some(7 - (m.leading_zeros() >> 3) as usize);
        }
        None
    }

    #[inline]
    pub(super) fn three_find(n1: u8, n2: u8, n3: u8, haystack: &[u8]) -> Option<usize> {
        let len = haystack.len();
        if len < 8 {
            for (i, &b) in haystack.iter().enumerate() {
                if b == n1 || b == n2 || b == n3 {
                    return Some(i);
                }
            }
            return None;
        }
        let v1 = splat(n1);
        let v2 = splat(n2);
        let v3 = splat(n3);
        let mut i = 0usize;
        let last = len - 8;
        while i < last {
            let w = load_le_u64(haystack, i);
            let m = zero_mask(w ^ v1) | zero_mask(w ^ v2) | zero_mask(w ^ v3);
            if m != 0 {
                return Some(i + (m.trailing_zeros() >> 3) as usize);
            }
            i += 8;
        }
        let w = load_le_u64(haystack, last);
        let m = zero_mask(w ^ v1) | zero_mask(w ^ v2) | zero_mask(w ^ v3);
        if m != 0 {
            return Some(last + (m.trailing_zeros() >> 3) as usize);
        }
        None
    }

    #[inline]
    pub(super) fn three_rfind(n1: u8, n2: u8, n3: u8, haystack: &[u8]) -> Option<usize> {
        let len = haystack.len();
        if len < 8 {
            for (i, &b) in haystack.iter().enumerate().rev() {
                if b == n1 || b == n2 || b == n3 {
                    return Some(i);
                }
            }
            return None;
        }
        let v1 = splat(n1);
        let v2 = splat(n2);
        let v3 = splat(n3);
        let mut cur = len;
        while cur > 8 {
            cur -= 8;
            let w = load_le_u64(haystack, cur);
            let m = zero_mask(w ^ v1) | zero_mask(w ^ v2) | zero_mask(w ^ v3);
            if m != 0 {
                return Some(cur + (7 - (m.leading_zeros() >> 3) as usize));
            }
        }
        let w = load_le_u64(haystack, 0);
        let m = zero_mask(w ^ v1) | zero_mask(w ^ v2) | zero_mask(w ^ v3);
        if m != 0 {
            return Some(7 - (m.leading_zeros() >> 3) as usize);
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86_64 {
    use core::arch::x86_64::*;

    #[inline(always)]
    unsafe fn sse2_eq1(p: *const u8, v1: __m128i) -> __m128i {
        unsafe { _mm_cmpeq_epi8(_mm_loadu_si128(p as *const __m128i), v1) }
    }

    #[inline(always)]
    unsafe fn sse2_eq2(p: *const u8, v1: __m128i, v2: __m128i) -> __m128i {
        unsafe {
            let chunk = _mm_loadu_si128(p as *const __m128i);
            _mm_or_si128(_mm_cmpeq_epi8(chunk, v1), _mm_cmpeq_epi8(chunk, v2))
        }
    }

    #[inline(always)]
    unsafe fn sse2_eq3(p: *const u8, v1: __m128i, v2: __m128i, v3: __m128i) -> __m128i {
        unsafe {
            let chunk = _mm_loadu_si128(p as *const __m128i);
            _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(chunk, v1), _mm_cmpeq_epi8(chunk, v2)),
                _mm_cmpeq_epi8(chunk, v3),
            )
        }
    }

    macro_rules! define_sse2_find {
        ($fn_name:ident, ($($n:ident),+), $eq:ident) => {
            #[target_feature(enable = "sse2")]
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 16;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = _mm_set1_epi8($n as i8);)+

                    let m0 = _mm_movemask_epi8($eq(start, $($n),+)) as u16;
                    if m0 != 0 {
                        return Some(m0.trailing_zeros() as usize);
                    }
                    if len == W {
                        return None;
                    }

                    let misalign = (start as usize) & (W - 1);
                    let mut cur = start.add(W - misalign);

                    if len >= 4 * W {
                        let bulk_end = end.sub(4 * W);
                        while cur <= bulk_end {
                            let c0 = $eq(cur, $($n),+);
                            let c1 = $eq(cur.add(W), $($n),+);
                            let c2 = $eq(cur.add(2 * W), $($n),+);
                            let c3 = $eq(cur.add(3 * W), $($n),+);
                            let any = _mm_or_si128(_mm_or_si128(c0, c1), _mm_or_si128(c2, c3));
                            if _mm_movemask_epi8(any) != 0 {
                                let base = cur.offset_from(start) as usize;
                                let m = _mm_movemask_epi8(c0) as u16;
                                if m != 0 {
                                    return Some(base + m.trailing_zeros() as usize);
                                }
                                let m = _mm_movemask_epi8(c1) as u16;
                                if m != 0 {
                                    return Some(base + W + m.trailing_zeros() as usize);
                                }
                                let m = _mm_movemask_epi8(c2) as u16;
                                if m != 0 {
                                    return Some(base + 2 * W + m.trailing_zeros() as usize);
                                }
                                let m = _mm_movemask_epi8(c3) as u16;
                                return Some(base + 3 * W + m.trailing_zeros() as usize);
                            }
                            cur = cur.add(4 * W);
                        }
                    }

                    let single_end = end.sub(W);
                    while cur < single_end {
                        let m = _mm_movemask_epi8($eq(cur, $($n),+)) as u16;
                        if m != 0 {
                            return Some(cur.offset_from(start) as usize + m.trailing_zeros() as usize);
                        }
                        cur = cur.add(W);
                    }

                    if cur < end {
                        let m = _mm_movemask_epi8($eq(single_end, $($n),+)) as u16;
                        if m != 0 {
                            return Some((len - W) + m.trailing_zeros() as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    macro_rules! define_sse2_rfind {
        ($fn_name:ident, ($($n:ident),+), $eq:ident) => {
            #[target_feature(enable = "sse2")]
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 16;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = _mm_set1_epi8($n as i8);)+

                    let last_ptr = end.sub(W);
                    let m0 = _mm_movemask_epi8($eq(last_ptr, $($n),+)) as u16;
                    if m0 != 0 {
                        return Some((len - W) + (15 - m0.leading_zeros() as usize));
                    }
                    if len == W {
                        return None;
                    }

                    let tail_misalign = (end as usize) & (W - 1);
                    let mut cur = if tail_misalign == 0 {
                        last_ptr
                    } else {
                        end.sub(tail_misalign)
                    };

                    if len >= 4 * W {
                        let bulk_start = start.add(4 * W);
                        while cur >= bulk_start {
                            let p = cur.sub(4 * W);
                            let c0 = $eq(p, $($n),+);
                            let c1 = $eq(p.add(W), $($n),+);
                            let c2 = $eq(p.add(2 * W), $($n),+);
                            let c3 = $eq(p.add(3 * W), $($n),+);
                            let any = _mm_or_si128(_mm_or_si128(c0, c1), _mm_or_si128(c2, c3));
                            if _mm_movemask_epi8(any) != 0 {
                                let base = p.offset_from(start) as usize;
                                let m = _mm_movemask_epi8(c3) as u16;
                                if m != 0 {
                                    return Some(base + 3 * W + (15 - m.leading_zeros() as usize));
                                }
                                let m = _mm_movemask_epi8(c2) as u16;
                                if m != 0 {
                                    return Some(base + 2 * W + (15 - m.leading_zeros() as usize));
                                }
                                let m = _mm_movemask_epi8(c1) as u16;
                                if m != 0 {
                                    return Some(base + W + (15 - m.leading_zeros() as usize));
                                }
                                let m = _mm_movemask_epi8(c0) as u16;
                                return Some(base + (15 - m.leading_zeros() as usize));
                            }
                            cur = p;
                        }
                    }

                    let single_start = start.add(W);
                    while cur > single_start {
                        cur = cur.sub(W);
                        let m = _mm_movemask_epi8($eq(cur, $($n),+)) as u16;
                        if m != 0 {
                            return Some(cur.offset_from(start) as usize + (15 - m.leading_zeros() as usize));
                        }
                    }

                    if cur > start {
                        let m = _mm_movemask_epi8($eq(start, $($n),+)) as u16;
                        if m != 0 {
                            return Some(15 - m.leading_zeros() as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    define_sse2_find!(sse2_one_find, (n1), sse2_eq1);
    define_sse2_find!(sse2_two_find, (n1, n2), sse2_eq2);
    define_sse2_find!(sse2_three_find, (n1, n2, n3), sse2_eq3);
    define_sse2_rfind!(sse2_one_rfind, (n1), sse2_eq1);
    define_sse2_rfind!(sse2_two_rfind, (n1, n2), sse2_eq2);
    define_sse2_rfind!(sse2_three_rfind, (n1, n2, n3), sse2_eq3);

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn sse2_one_count(needle: u8, haystack: &[u8]) -> usize {
        const W: usize = 16;
        unsafe {
            let len = haystack.len();
            let v = _mm_set1_epi8(needle as i8);
            let zero = _mm_setzero_si128();
            let start = haystack.as_ptr();
            let end = start.add(len);
            let mut cur = start;
            let mut count = 0usize;

            // Accumulate negated match lanes (-(-1) = +1) across 4 independent
            // accumulators for up to 63 iterations (4 KB per SAD flush, sum of
            // 4 lanes <= 252 <= 255) to avoid the port-0 movemask bottleneck.
            if len >= 4 * W {
                let bulk_end = end.sub(4 * W);
                while cur <= bulk_end {
                    let mut s0 = zero;
                    let mut s1 = zero;
                    let mut s2 = zero;
                    let mut s3 = zero;
                    let mut blocks = 0u32;
                    while blocks < 63 && cur <= bulk_end {
                        s0 = _mm_sub_epi8(s0, sse2_eq1(cur, v));
                        s1 = _mm_sub_epi8(s1, sse2_eq1(cur.add(W), v));
                        s2 = _mm_sub_epi8(s2, sse2_eq1(cur.add(2 * W), v));
                        s3 = _mm_sub_epi8(s3, sse2_eq1(cur.add(3 * W), v));
                        cur = cur.add(4 * W);
                        blocks += 1;
                    }
                    let sum = _mm_add_epi8(_mm_add_epi8(s0, s1), _mm_add_epi8(s2, s3));
                    let sad = _mm_sad_epu8(sum, zero);
                    let lo = _mm_cvtsi128_si64(sad) as u64;
                    let hi = _mm_cvtsi128_si64(_mm_srli_si128::<8>(sad)) as u64;
                    count += (lo + hi) as usize;
                }
            }

            if len >= W {
                let single_end = end.sub(W);
                while cur <= single_end {
                    let m = _mm_movemask_epi8(sse2_eq1(cur, v)) as u16;
                    count += m.count_ones() as usize;
                    cur = cur.add(W);
                }
            }

            let done = cur.offset_from(start) as usize;
            count + super::swar::one_count(needle, &haystack[done..])
        }
    }

    #[inline(always)]
    unsafe fn avx2_eq1(p: *const u8, v1: __m256i) -> __m256i {
        unsafe { _mm256_cmpeq_epi8(_mm256_loadu_si256(p as *const __m256i), v1) }
    }

    #[inline(always)]
    unsafe fn avx2_eq2(p: *const u8, v1: __m256i, v2: __m256i) -> __m256i {
        unsafe {
            let chunk = _mm256_loadu_si256(p as *const __m256i);
            _mm256_or_si256(_mm256_cmpeq_epi8(chunk, v1), _mm256_cmpeq_epi8(chunk, v2))
        }
    }

    #[inline(always)]
    unsafe fn avx2_eq3(p: *const u8, v1: __m256i, v2: __m256i, v3: __m256i) -> __m256i {
        unsafe {
            let chunk = _mm256_loadu_si256(p as *const __m256i);
            _mm256_or_si256(
                _mm256_or_si256(_mm256_cmpeq_epi8(chunk, v1), _mm256_cmpeq_epi8(chunk, v2)),
                _mm256_cmpeq_epi8(chunk, v3),
            )
        }
    }

    macro_rules! define_avx2_find {
        ($fn_name:ident, ($($n:ident),+), $eq:ident) => {
            #[target_feature(enable = "sse2", enable = "avx2")]
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 32;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = _mm256_set1_epi8($n as i8);)+

                    let m0 = _mm256_movemask_epi8($eq(start, $($n),+)) as u32;
                    if m0 != 0 {
                        return Some(m0.trailing_zeros() as usize);
                    }
                    if len == W {
                        return None;
                    }

                    let misalign = (start as usize) & (W - 1);
                    let mut cur = start.add(W - misalign);

                    if len >= 4 * W {
                        let bulk_end = end.sub(4 * W);
                        while cur <= bulk_end {
                            let c0 = $eq(cur, $($n),+);
                            let c1 = $eq(cur.add(W), $($n),+);
                            let c2 = $eq(cur.add(2 * W), $($n),+);
                            let c3 = $eq(cur.add(3 * W), $($n),+);
                            let any =
                                _mm256_or_si256(_mm256_or_si256(c0, c1), _mm256_or_si256(c2, c3));
                            if _mm256_movemask_epi8(any) != 0 {
                                let base = cur.offset_from(start) as usize;
                                let m = _mm256_movemask_epi8(c0) as u32;
                                if m != 0 {
                                    return Some(base + m.trailing_zeros() as usize);
                                }
                                let m = _mm256_movemask_epi8(c1) as u32;
                                if m != 0 {
                                    return Some(base + W + m.trailing_zeros() as usize);
                                }
                                let m = _mm256_movemask_epi8(c2) as u32;
                                if m != 0 {
                                    return Some(base + 2 * W + m.trailing_zeros() as usize);
                                }
                                let m = _mm256_movemask_epi8(c3) as u32;
                                return Some(base + 3 * W + m.trailing_zeros() as usize);
                            }
                            cur = cur.add(4 * W);
                        }
                    }

                    let single_end = end.sub(W);
                    while cur < single_end {
                        let m = _mm256_movemask_epi8($eq(cur, $($n),+)) as u32;
                        if m != 0 {
                            return Some(cur.offset_from(start) as usize + m.trailing_zeros() as usize);
                        }
                        cur = cur.add(W);
                    }

                    if cur < end {
                        let m = _mm256_movemask_epi8($eq(single_end, $($n),+)) as u32;
                        if m != 0 {
                            return Some((len - W) + m.trailing_zeros() as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    macro_rules! define_avx2_rfind {
        ($fn_name:ident, ($($n:ident),+), $eq:ident) => {
            #[target_feature(enable = "sse2", enable = "avx2")]
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 32;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = _mm256_set1_epi8($n as i8);)+

                    let last_ptr = end.sub(W);
                    let m0 = _mm256_movemask_epi8($eq(last_ptr, $($n),+)) as u32;
                    if m0 != 0 {
                        return Some((len - W) + (31 - m0.leading_zeros() as usize));
                    }
                    if len == W {
                        return None;
                    }

                    let tail_misalign = (end as usize) & (W - 1);
                    let mut cur = if tail_misalign == 0 {
                        last_ptr
                    } else {
                        end.sub(tail_misalign)
                    };

                    if len >= 4 * W {
                        let bulk_start = start.add(4 * W);
                        while cur >= bulk_start {
                            let p = cur.sub(4 * W);
                            let c0 = $eq(p, $($n),+);
                            let c1 = $eq(p.add(W), $($n),+);
                            let c2 = $eq(p.add(2 * W), $($n),+);
                            let c3 = $eq(p.add(3 * W), $($n),+);
                            let any =
                                _mm256_or_si256(_mm256_or_si256(c0, c1), _mm256_or_si256(c2, c3));
                            if _mm256_movemask_epi8(any) != 0 {
                                let base = p.offset_from(start) as usize;
                                let m = _mm256_movemask_epi8(c3) as u32;
                                if m != 0 {
                                    return Some(base + 3 * W + (31 - m.leading_zeros() as usize));
                                }
                                let m = _mm256_movemask_epi8(c2) as u32;
                                if m != 0 {
                                    return Some(base + 2 * W + (31 - m.leading_zeros() as usize));
                                }
                                let m = _mm256_movemask_epi8(c1) as u32;
                                if m != 0 {
                                    return Some(base + W + (31 - m.leading_zeros() as usize));
                                }
                                let m = _mm256_movemask_epi8(c0) as u32;
                                return Some(base + (31 - m.leading_zeros() as usize));
                            }
                            cur = p;
                        }
                    }

                    let single_start = start.add(W);
                    while cur > single_start {
                        cur = cur.sub(W);
                        let m = _mm256_movemask_epi8($eq(cur, $($n),+)) as u32;
                        if m != 0 {
                            return Some(cur.offset_from(start) as usize + (31 - m.leading_zeros() as usize));
                        }
                    }

                    if cur > start {
                        let m = _mm256_movemask_epi8($eq(start, $($n),+)) as u32;
                        if m != 0 {
                            return Some(31 - m.leading_zeros() as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    define_avx2_find!(avx2_one_find, (n1), avx2_eq1);
    define_avx2_find!(avx2_two_find, (n1, n2), avx2_eq2);
    define_avx2_find!(avx2_three_find, (n1, n2, n3), avx2_eq3);
    define_avx2_rfind!(avx2_one_rfind, (n1), avx2_eq1);
    define_avx2_rfind!(avx2_two_rfind, (n1, n2), avx2_eq2);
    define_avx2_rfind!(avx2_three_rfind, (n1, n2, n3), avx2_eq3);

    #[target_feature(enable = "sse2", enable = "avx2")]
    pub(super) unsafe fn avx2_one_count(needle: u8, haystack: &[u8]) -> usize {
        const W: usize = 32;
        unsafe {
            let len = haystack.len();
            let v = _mm256_set1_epi8(needle as i8);
            let zero = _mm256_setzero_si256();
            let start = haystack.as_ptr();
            let end = start.add(len);
            let mut cur = start;
            let mut count = 0usize;

            // Accumulate negated match lanes (-(-1) = +1) across 4 independent
            // accumulators for up to 63 iterations (8 KB per SAD flush, sum of
            // 4 lanes <= 252 <= 255) to saturate vector ALU ports without
            // port-0 movemask contention.
            if len >= 4 * W {
                let bulk_end = end.sub(4 * W);
                while cur <= bulk_end {
                    let mut s0 = zero;
                    let mut s1 = zero;
                    let mut s2 = zero;
                    let mut s3 = zero;
                    let mut blocks = 0u32;
                    while blocks < 63 && cur <= bulk_end {
                        s0 = _mm256_sub_epi8(s0, avx2_eq1(cur, v));
                        s1 = _mm256_sub_epi8(s1, avx2_eq1(cur.add(W), v));
                        s2 = _mm256_sub_epi8(s2, avx2_eq1(cur.add(2 * W), v));
                        s3 = _mm256_sub_epi8(s3, avx2_eq1(cur.add(3 * W), v));
                        cur = cur.add(4 * W);
                        blocks += 1;
                    }
                    let sum = _mm256_add_epi8(_mm256_add_epi8(s0, s1), _mm256_add_epi8(s2, s3));
                    let sad = _mm256_sad_epu8(sum, zero);
                    let a = _mm256_extract_epi64::<0>(sad) as u64;
                    let b = _mm256_extract_epi64::<1>(sad) as u64;
                    let c = _mm256_extract_epi64::<2>(sad) as u64;
                    let d = _mm256_extract_epi64::<3>(sad) as u64;
                    count += (a + b + c + d) as usize;
                }
            }

            if len >= W {
                let single_end = end.sub(W);
                while cur <= single_end {
                    let m = _mm256_movemask_epi8(avx2_eq1(cur, v)) as u32;
                    count += m.count_ones() as usize;
                    cur = cur.add(W);
                }
            }

            let done = cur.offset_from(start) as usize;
            count + super::swar::one_count(needle, &haystack[done..])
        }
    }

    #[inline(always)]
    unsafe fn avx512_mask1(p: *const u8, v1: __m512i) -> u64 {
        unsafe { _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(p as *const _), v1) }
    }

    #[inline(always)]
    unsafe fn avx512_mask2(p: *const u8, v1: __m512i, v2: __m512i) -> u64 {
        unsafe {
            let chunk = _mm512_loadu_si512(p as *const _);
            _mm512_cmpeq_epi8_mask(chunk, v1) | _mm512_cmpeq_epi8_mask(chunk, v2)
        }
    }

    #[inline(always)]
    unsafe fn avx512_mask3(p: *const u8, v1: __m512i, v2: __m512i, v3: __m512i) -> u64 {
        unsafe {
            let chunk = _mm512_loadu_si512(p as *const _);
            _mm512_cmpeq_epi8_mask(chunk, v1)
                | _mm512_cmpeq_epi8_mask(chunk, v2)
                | _mm512_cmpeq_epi8_mask(chunk, v3)
        }
    }

    macro_rules! define_avx512_find {
        ($fn_name:ident, ($($n:ident),+), $mask:ident) => {
            #[target_feature(enable = "avx512bw")]
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 64;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = _mm512_set1_epi8($n as i8);)+

                    let m0 = $mask(start, $($n),+);
                    if m0 != 0 {
                        return Some(m0.trailing_zeros() as usize);
                    }
                    if len == W {
                        return None;
                    }

                    let misalign = (start as usize) & (W - 1);
                    let mut cur = start.add(W - misalign);

                    if len >= 4 * W {
                        let bulk_end = end.sub(4 * W);
                        while cur <= bulk_end {
                            let m0 = $mask(cur, $($n),+);
                            let m1 = $mask(cur.add(W), $($n),+);
                            let m2 = $mask(cur.add(2 * W), $($n),+);
                            let m3 = $mask(cur.add(3 * W), $($n),+);
                            if (m0 | m1 | m2 | m3) != 0 {
                                let base = cur.offset_from(start) as usize;
                                if m0 != 0 {
                                    return Some(base + m0.trailing_zeros() as usize);
                                }
                                if m1 != 0 {
                                    return Some(base + W + m1.trailing_zeros() as usize);
                                }
                                if m2 != 0 {
                                    return Some(base + 2 * W + m2.trailing_zeros() as usize);
                                }
                                return Some(base + 3 * W + m3.trailing_zeros() as usize);
                            }
                            cur = cur.add(4 * W);
                        }
                    }

                    let single_end = end.sub(W);
                    while cur < single_end {
                        let m = $mask(cur, $($n),+);
                        if m != 0 {
                            return Some(cur.offset_from(start) as usize + m.trailing_zeros() as usize);
                        }
                        cur = cur.add(W);
                    }

                    if cur < end {
                        let m = $mask(single_end, $($n),+);
                        if m != 0 {
                            return Some((len - W) + m.trailing_zeros() as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    macro_rules! define_avx512_rfind {
        ($fn_name:ident, ($($n:ident),+), $mask:ident) => {
            #[target_feature(enable = "avx512bw")]
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 64;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = _mm512_set1_epi8($n as i8);)+

                    let last_ptr = end.sub(W);
                    let m0 = $mask(last_ptr, $($n),+);
                    if m0 != 0 {
                        return Some((len - W) + (63 - m0.leading_zeros() as usize));
                    }
                    if len == W {
                        return None;
                    }

                    let tail_misalign = (end as usize) & (W - 1);
                    let mut cur = if tail_misalign == 0 {
                        last_ptr
                    } else {
                        end.sub(tail_misalign)
                    };

                    if len >= 4 * W {
                        let bulk_start = start.add(4 * W);
                        while cur >= bulk_start {
                            let p = cur.sub(4 * W);
                            let m0 = $mask(p, $($n),+);
                            let m1 = $mask(p.add(W), $($n),+);
                            let m2 = $mask(p.add(2 * W), $($n),+);
                            let m3 = $mask(p.add(3 * W), $($n),+);
                            if (m0 | m1 | m2 | m3) != 0 {
                                let base = p.offset_from(start) as usize;
                                if m3 != 0 {
                                    return Some(base + 3 * W + (63 - m3.leading_zeros() as usize));
                                }
                                if m2 != 0 {
                                    return Some(base + 2 * W + (63 - m2.leading_zeros() as usize));
                                }
                                if m1 != 0 {
                                    return Some(base + W + (63 - m1.leading_zeros() as usize));
                                }
                                return Some(base + (63 - m0.leading_zeros() as usize));
                            }
                            cur = p;
                        }
                    }

                    let single_start = start.add(W);
                    while cur > single_start {
                        cur = cur.sub(W);
                        let m = $mask(cur, $($n),+);
                        if m != 0 {
                            return Some(cur.offset_from(start) as usize + (63 - m.leading_zeros() as usize));
                        }
                    }

                    if cur > start {
                        let m = $mask(start, $($n),+);
                        if m != 0 {
                            return Some(63 - m.leading_zeros() as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    define_avx512_find!(avx512_one_find, (n1), avx512_mask1);
    define_avx512_find!(avx512_two_find, (n1, n2), avx512_mask2);
    define_avx512_find!(avx512_three_find, (n1, n2, n3), avx512_mask3);
    define_avx512_rfind!(avx512_one_rfind, (n1), avx512_mask1);
    define_avx512_rfind!(avx512_two_rfind, (n1, n2), avx512_mask2);
    define_avx512_rfind!(avx512_three_rfind, (n1, n2, n3), avx512_mask3);

    #[target_feature(enable = "avx512bw")]
    pub(super) unsafe fn avx512_one_count(needle: u8, haystack: &[u8]) -> usize {
        const W: usize = 64;
        unsafe {
            let len = haystack.len();
            let v = _mm512_set1_epi8(needle as i8);
            let start = haystack.as_ptr();
            let end = start.add(len);
            let mut cur = start;
            let mut count = 0usize;

            if len >= 4 * W {
                let bulk_end = end.sub(4 * W);
                while cur <= bulk_end {
                    let m0 = avx512_mask1(cur, v);
                    let m1 = avx512_mask1(cur.add(W), v);
                    let m2 = avx512_mask1(cur.add(2 * W), v);
                    let m3 = avx512_mask1(cur.add(3 * W), v);
                    count += (m0.count_ones() + m1.count_ones() + m2.count_ones() + m3.count_ones())
                        as usize;
                    cur = cur.add(4 * W);
                }
            }

            if len >= W {
                let single_end = end.sub(W);
                while cur <= single_end {
                    count += avx512_mask1(cur, v).count_ones() as usize;
                    cur = cur.add(W);
                }
            }

            let done = cur.offset_from(start) as usize;
            count + super::swar::one_count(needle, &haystack[done..])
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod neon {
    use core::arch::aarch64::*;

    /// Collapse a 16-byte `0x00`/`0xFF` comparison vector into a 64-bit nibble
    /// mask (`0x0` or `0xF` per lane, lane `k` in bits `4*k..4*k+4`).
    #[inline(always)]
    unsafe fn nibble_mask(eq: uint8x16_t) -> u64 {
        unsafe {
            let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
            vget_lane_u64(vreinterpret_u64_u8(narrowed), 0)
        }
    }

    #[inline(always)]
    unsafe fn neon_eq1(p: *const u8, v1: uint8x16_t) -> uint8x16_t {
        unsafe { vceqq_u8(vld1q_u8(p), v1) }
    }

    #[inline(always)]
    unsafe fn neon_eq2(p: *const u8, v1: uint8x16_t, v2: uint8x16_t) -> uint8x16_t {
        unsafe {
            let chunk = vld1q_u8(p);
            vorrq_u8(vceqq_u8(chunk, v1), vceqq_u8(chunk, v2))
        }
    }

    #[inline(always)]
    unsafe fn neon_eq3(p: *const u8, v1: uint8x16_t, v2: uint8x16_t, v3: uint8x16_t) -> uint8x16_t {
        unsafe {
            let chunk = vld1q_u8(p);
            vorrq_u8(
                vorrq_u8(vceqq_u8(chunk, v1), vceqq_u8(chunk, v2)),
                vceqq_u8(chunk, v3),
            )
        }
    }

    macro_rules! define_neon_find {
        ($fn_name:ident, ($($n:ident),+), $eq:ident) => {
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 16;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = vdupq_n_u8($n);)+

                    let m0 = nibble_mask($eq(start, $($n),+));
                    if m0 != 0 {
                        return Some((m0.trailing_zeros() >> 2) as usize);
                    }
                    if len == W {
                        return None;
                    }

                    let misalign = (start as usize) & (W - 1);
                    let mut cur = start.add(W - misalign);

                    if len >= 4 * W {
                        let bulk_end = end.sub(4 * W);
                        while cur <= bulk_end {
                            let c0 = $eq(cur, $($n),+);
                            let c1 = $eq(cur.add(W), $($n),+);
                            let c2 = $eq(cur.add(2 * W), $($n),+);
                            let c3 = $eq(cur.add(3 * W), $($n),+);
                            let any = vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3));
                            if vmaxvq_u8(any) != 0 {
                                let base = cur.offset_from(start) as usize;
                                let m = nibble_mask(c0);
                                if m != 0 {
                                    return Some(base + (m.trailing_zeros() >> 2) as usize);
                                }
                                let m = nibble_mask(c1);
                                if m != 0 {
                                    return Some(base + W + (m.trailing_zeros() >> 2) as usize);
                                }
                                let m = nibble_mask(c2);
                                if m != 0 {
                                    return Some(base + 2 * W + (m.trailing_zeros() >> 2) as usize);
                                }
                                let m = nibble_mask(c3);
                                return Some(base + 3 * W + (m.trailing_zeros() >> 2) as usize);
                            }
                            cur = cur.add(4 * W);
                        }
                    }

                    let single_end = end.sub(W);
                    while cur < single_end {
                        let m = nibble_mask($eq(cur, $($n),+));
                        if m != 0 {
                            return Some(
                                cur.offset_from(start) as usize + (m.trailing_zeros() >> 2) as usize,
                            );
                        }
                        cur = cur.add(W);
                    }

                    if cur < end {
                        let m = nibble_mask($eq(single_end, $($n),+));
                        if m != 0 {
                            return Some((len - W) + (m.trailing_zeros() >> 2) as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    macro_rules! define_neon_rfind {
        ($fn_name:ident, ($($n:ident),+), $eq:ident) => {
            pub(super) unsafe fn $fn_name($($n: u8,)+ haystack: &[u8]) -> Option<usize> {
                const W: usize = 16;
                unsafe {
                    let len = haystack.len();
                    debug_assert!(len >= W);
                    let start = haystack.as_ptr();
                    let end = start.add(len);
                    $(let $n = vdupq_n_u8($n);)+

                    let last_ptr = end.sub(W);
                    let m0 = nibble_mask($eq(last_ptr, $($n),+));
                    if m0 != 0 {
                        return Some((len - W) + ((63 - m0.leading_zeros()) >> 2) as usize);
                    }
                    if len == W {
                        return None;
                    }

                    let tail_misalign = (end as usize) & (W - 1);
                    let mut cur = if tail_misalign == 0 {
                        last_ptr
                    } else {
                        end.sub(tail_misalign)
                    };

                    if len >= 4 * W {
                        let bulk_start = start.add(4 * W);
                        while cur >= bulk_start {
                            let p = cur.sub(4 * W);
                            let c0 = $eq(p, $($n),+);
                            let c1 = $eq(p.add(W), $($n),+);
                            let c2 = $eq(p.add(2 * W), $($n),+);
                            let c3 = $eq(p.add(3 * W), $($n),+);
                            let any = vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3));
                            if vmaxvq_u8(any) != 0 {
                                let base = p.offset_from(start) as usize;
                                let m = nibble_mask(c3);
                                if m != 0 {
                                    return Some(
                                        base + 3 * W + ((63 - m.leading_zeros()) >> 2) as usize,
                                    );
                                }
                                let m = nibble_mask(c2);
                                if m != 0 {
                                    return Some(
                                        base + 2 * W + ((63 - m.leading_zeros()) >> 2) as usize,
                                    );
                                }
                                let m = nibble_mask(c1);
                                if m != 0 {
                                    return Some(
                                        base + W + ((63 - m.leading_zeros()) >> 2) as usize,
                                    );
                                }
                                let m = nibble_mask(c0);
                                return Some(base + ((63 - m.leading_zeros()) >> 2) as usize);
                            }
                            cur = p;
                        }
                    }

                    let single_start = start.add(W);
                    while cur > single_start {
                        cur = cur.sub(W);
                        let m = nibble_mask($eq(cur, $($n),+));
                        if m != 0 {
                            return Some(
                                cur.offset_from(start) as usize
                                    + ((63 - m.leading_zeros()) >> 2) as usize,
                            );
                        }
                    }

                    if cur > start {
                        let m = nibble_mask($eq(start, $($n),+));
                        if m != 0 {
                            return Some(((63 - m.leading_zeros()) >> 2) as usize);
                        }
                    }
                    None
                }
            }
        };
    }

    define_neon_find!(one_find, (n1), neon_eq1);
    define_neon_find!(two_find, (n1, n2), neon_eq2);
    define_neon_find!(three_find, (n1, n2, n3), neon_eq3);
    define_neon_rfind!(one_rfind, (n1), neon_eq1);
    define_neon_rfind!(two_rfind, (n1, n2), neon_eq2);
    define_neon_rfind!(three_rfind, (n1, n2, n3), neon_eq3);

    pub(super) unsafe fn one_count(needle: u8, haystack: &[u8]) -> usize {
        const W: usize = 16;
        unsafe {
            let len = haystack.len();
            let v = vdupq_n_u8(needle);
            let start = haystack.as_ptr();
            let end = start.add(len);
            let mut cur = start;
            let mut total = 0usize;

            // Accumulate up to 63 * 4 = 252 vectors per `u8` lane before
            // horizontal widening so no lane can wrap past 255.
            if len >= 4 * W {
                let bulk_end = end.sub(4 * W);
                while cur <= bulk_end {
                    let mut acc = vdupq_n_u8(0);
                    let mut batches = 0u32;
                    while batches < 63 && cur <= bulk_end {
                        acc = vsubq_u8(acc, neon_eq1(cur, v));
                        acc = vsubq_u8(acc, neon_eq1(cur.add(W), v));
                        acc = vsubq_u8(acc, neon_eq1(cur.add(2 * W), v));
                        acc = vsubq_u8(acc, neon_eq1(cur.add(3 * W), v));
                        cur = cur.add(4 * W);
                        batches += 1;
                    }
                    total += usize::from(vaddlvq_u8(acc));
                }
            }

            if len >= W {
                let single_end = end.sub(W);
                let mut acc = vdupq_n_u8(0);
                while cur <= single_end {
                    acc = vsubq_u8(acc, neon_eq1(cur, v));
                    cur = cur.add(W);
                }
                total += usize::from(vaddlvq_u8(acc));
            }

            let done = cur.offset_from(start) as usize;
            total + super::swar::one_count(needle, &haystack[done..])
        }
    }
}

macro_rules! byte_iterator {
    (
        $(#[$doc:meta])*
        $name:ident,
        needles: [$($needle:ident),+],
        find: $find:path,
        rfind: $rfind:path,
        count: $count:path $(,)?
    ) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name<'h> {
            $($needle: u8,)+
            haystack: &'h [u8],
            front: usize,
            back: usize,
        }

        impl<'h> $name<'h> {
            /// Returns a double-ended iterator over all matching byte offsets in `haystack`.
            #[inline]
            #[must_use]
            pub fn new($($needle: u8),+, haystack: &'h [u8]) -> $name<'h> {
                $name {
                    $($needle,)+
                    haystack,
                    front: 0,
                    back: haystack.len(),
                }
            }
        }

        impl<'h> Iterator for $name<'h> {
            type Item = usize;

            #[inline]
            fn next(&mut self) -> Option<usize> {
                if self.front >= self.back {
                    return None;
                }
                let at = $find(
                    $(self.$needle),+,
                    &self.haystack[self.front..self.back],
                )?;
                self.front += at + 1;
                Some(self.front - 1)
            }

            #[inline]
            fn count(self) -> usize {
                $count(
                    $(self.$needle),+,
                    &self.haystack[self.front..self.back],
                )
            }

            #[inline]
            fn size_hint(&self) -> (usize, Option<usize>) {
                (0, Some(self.back - self.front))
            }
        }

        impl<'h> DoubleEndedIterator for $name<'h> {
            #[inline]
            fn next_back(&mut self) -> Option<usize> {
                if self.front >= self.back {
                    return None;
                }
                let at = $rfind(
                    $(self.$needle),+,
                    &self.haystack[self.front..self.back],
                )?;
                self.back = self.front + at;
                Some(self.back)
            }
        }

        impl<'h> core::iter::FusedIterator for $name<'h> {}

        impl<'h> fmt::Debug for $name<'h> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("needles", &[$(&self.$needle),+])
                    .field("at", &self.front)
                    .finish()
            }
        }
    };
}

fn count_many(needles: &[u8], haystack: &[u8]) -> usize {
    let mut n = 0usize;
    let mut front = 0usize;
    while front < haystack.len() {
        let at = match needles.len() {
            2 => memchr2(needles[0], needles[1], &haystack[front..]),
            _ => memchr3(needles[0], needles[1], needles[2], &haystack[front..]),
        };
        match at {
            Some(at) => {
                n += 1;
                front += at + 1;
            }
            None => break,
        }
    }
    n
}

fn count_two(needle1: u8, needle2: u8, haystack: &[u8]) -> usize {
    count_many(&[needle1, needle2], haystack)
}

fn count_three(needle1: u8, needle2: u8, needle3: u8, haystack: &[u8]) -> usize {
    count_many(&[needle1, needle2, needle3], haystack)
}

byte_iterator! {
    /// Double-ended iterator over occurrences of a single byte in a haystack.
    Memchr,
    needles: [needle],
    find: memchr,
    rfind: memrchr,
    count: count_one,
}

byte_iterator! {
    /// Double-ended iterator over occurrences of either of two bytes in a haystack.
    Memchr2,
    needles: [needle1, needle2],
    find: memchr2,
    rfind: memrchr2,
    count: count_two,
}

byte_iterator! {
    /// Double-ended iterator over occurrences of any of three bytes in a haystack.
    Memchr3,
    needles: [needle1, needle2, needle3],
    find: memchr3,
    rfind: memrchr3,
    count: count_three,
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    fn oracle_find1(n: u8, h: &[u8]) -> Option<usize> {
        h.iter().position(|&b| b == n)
    }
    fn oracle_rfind1(n: u8, h: &[u8]) -> Option<usize> {
        h.iter().rposition(|&b| b == n)
    }
    fn oracle_count1(n: u8, h: &[u8]) -> usize {
        h.iter().filter(|&&b| b == n).count()
    }
    fn oracle_find2(n1: u8, n2: u8, h: &[u8]) -> Option<usize> {
        h.iter().position(|&b| b == n1 || b == n2)
    }
    fn oracle_rfind2(n1: u8, n2: u8, h: &[u8]) -> Option<usize> {
        h.iter().rposition(|&b| b == n1 || b == n2)
    }
    fn oracle_find3(n1: u8, n2: u8, n3: u8, h: &[u8]) -> Option<usize> {
        h.iter().position(|&b| b == n1 || b == n2 || b == n3)
    }
    fn oracle_rfind3(n1: u8, n2: u8, n3: u8, h: &[u8]) -> Option<usize> {
        h.iter().rposition(|&b| b == n1 || b == n2 || b == n3)
    }

    #[test]
    fn dispatch_matches_scalar_oracle_across_lengths_and_positions() {
        for len in [
            0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 127, 128, 129,
            191, 192, 255, 256, 257, 270, 513, 1029,
        ] {
            let mut buf = vec![0x01u8; len + 3];
            for shift in [0usize, 1, 3] {
                let hay = &mut buf[shift..shift + len];
                hay.fill(0x01);

                for &n in &[0x00u8, 0x7F, 0x80, 0xFF, b'z'] {
                    assert_eq!(super::memchr(n, hay), None);
                    assert_eq!(super::memrchr(n, hay), None);
                    assert_eq!(super::memchr_iter(n, hay).count(), 0);
                    assert_eq!(super::memchr2(n, 0x02, hay), None);
                    assert_eq!(super::memrchr2(n, 0x02, hay), None);
                    assert_eq!(super::memchr3(n, 0x02, 0xFE, hay), None);
                    assert_eq!(super::memrchr3(n, 0x02, 0xFE, hay), None);
                }

                let step = if len <= 130 { 1 } else { 17 };
                let mut pos = 0;
                while pos < len {
                    for &n in &[0x00u8, 0x7F, 0x80, 0xFF] {
                        hay[pos] = n;
                        assert_eq!(super::memchr(n, hay), Some(pos), "len={len} shift={shift}");
                        assert_eq!(super::memrchr(n, hay), Some(pos), "len={len} shift={shift}");
                        assert_eq!(super::memchr_iter(n, hay).count(), 1);
                        assert_eq!(super::memchr2(0x02, n, hay), Some(pos));
                        assert_eq!(super::memrchr2(0x02, n, hay), Some(pos));
                        assert_eq!(super::memchr3(0x02, 0x03, n, hay), Some(pos));
                        assert_eq!(super::memrchr3(0x02, 0x03, n, hay), Some(pos));
                        hay[pos] = 0x01;
                    }
                    pos += step;
                }
            }
        }
    }

    #[test]
    fn every_tier_matches_scalar_oracle() {
        let mut hay = Vec::with_capacity(4300);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..4300 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            hay.push((x & 0xFF) as u8);
        }
        let all_a = vec![b'a'; 4300];
        let samples: &[&[u8]] = &[
            &hay[..0],
            &hay[..1],
            &hay[..7],
            &hay[..8],
            &hay[..15],
            &hay[..16],
            &hay[..31],
            &hay[..32],
            &hay[..63],
            &hay[..64],
            &hay[1..260],
            &hay[3..4299],
            &all_a[..],
        ];
        let needles1 = [0x00u8, 0x01, b'a', 0x7F, 0x80, 0xFF];
        let needles2 = [(0x00u8, 0x01), (b'a', b'z'), (0x7F, 0x80), (0xFF, 0xFF)];
        let needles3 = [(0x00u8, 0x01, 0x02), (b'a', b'm', b'z'), (0x7F, 0x80, 0xFF)];

        for &h in samples {
            for &n in &needles1 {
                let f = oracle_find1(n, h);
                let r = oracle_rfind1(n, h);
                let c = oracle_count1(n, h);

                assert_eq!(super::swar::one_find(n, h), f);
                assert_eq!(super::swar::one_rfind(n, h), r);
                assert_eq!(super::swar::one_count(n, h), c);

                assert_eq!(super::memchr(n, h), f);
                assert_eq!(super::memrchr(n, h), r);
                assert_eq!(super::memchr_iter(n, h).count(), c);

                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                unsafe {
                    if h.len() >= 16 {
                        assert_eq!(super::x86_64::sse2_one_find(n, h), f);
                        assert_eq!(super::x86_64::sse2_one_rfind(n, h), r);
                        assert_eq!(super::x86_64::sse2_one_count(n, h), c);
                    }
                    if h.len() >= 32 && crate::detect::avx2() {
                        assert_eq!(super::x86_64::avx2_one_find(n, h), f);
                        assert_eq!(super::x86_64::avx2_one_rfind(n, h), r);
                        assert_eq!(super::x86_64::avx2_one_count(n, h), c);
                    }
                    if h.len() >= 64 && crate::detect::avx512bw() {
                        assert_eq!(super::x86_64::avx512_one_find(n, h), f);
                        assert_eq!(super::x86_64::avx512_one_rfind(n, h), r);
                        assert_eq!(super::x86_64::avx512_one_count(n, h), c);
                    }
                }
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                unsafe {
                    if h.len() >= 16 {
                        assert_eq!(super::neon::one_find(n, h), f);
                        assert_eq!(super::neon::one_rfind(n, h), r);
                        assert_eq!(super::neon::one_count(n, h), c);
                    }
                }
            }

            for &(n1, n2) in &needles2 {
                let f = oracle_find2(n1, n2, h);
                let r = oracle_rfind2(n1, n2, h);

                assert_eq!(super::swar::two_find(n1, n2, h), f);
                assert_eq!(super::swar::two_rfind(n1, n2, h), r);
                assert_eq!(super::memchr2(n1, n2, h), f);
                assert_eq!(super::memrchr2(n1, n2, h), r);

                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                unsafe {
                    if h.len() >= 16 {
                        assert_eq!(super::x86_64::sse2_two_find(n1, n2, h), f);
                        assert_eq!(super::x86_64::sse2_two_rfind(n1, n2, h), r);
                    }
                    if h.len() >= 32 && crate::detect::avx2() {
                        assert_eq!(super::x86_64::avx2_two_find(n1, n2, h), f);
                        assert_eq!(super::x86_64::avx2_two_rfind(n1, n2, h), r);
                    }
                    if h.len() >= 64 && crate::detect::avx512bw() {
                        assert_eq!(super::x86_64::avx512_two_find(n1, n2, h), f);
                        assert_eq!(super::x86_64::avx512_two_rfind(n1, n2, h), r);
                    }
                }
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                unsafe {
                    if h.len() >= 16 {
                        assert_eq!(super::neon::two_find(n1, n2, h), f);
                        assert_eq!(super::neon::two_rfind(n1, n2, h), r);
                    }
                }
            }

            for &(n1, n2, n3) in &needles3 {
                let f = oracle_find3(n1, n2, n3, h);
                let r = oracle_rfind3(n1, n2, n3, h);

                assert_eq!(super::swar::three_find(n1, n2, n3, h), f);
                assert_eq!(super::swar::three_rfind(n1, n2, n3, h), r);
                assert_eq!(super::memchr3(n1, n2, n3, h), f);
                assert_eq!(super::memrchr3(n1, n2, n3, h), r);

                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                unsafe {
                    if h.len() >= 16 {
                        assert_eq!(super::x86_64::sse2_three_find(n1, n2, n3, h), f);
                        assert_eq!(super::x86_64::sse2_three_rfind(n1, n2, n3, h), r);
                    }
                    if h.len() >= 32 && crate::detect::avx2() {
                        assert_eq!(super::x86_64::avx2_three_find(n1, n2, n3, h), f);
                        assert_eq!(super::x86_64::avx2_three_rfind(n1, n2, n3, h), r);
                    }
                    if h.len() >= 64 && crate::detect::avx512bw() {
                        assert_eq!(super::x86_64::avx512_three_find(n1, n2, n3, h), f);
                        assert_eq!(super::x86_64::avx512_three_rfind(n1, n2, n3, h), r);
                    }
                }
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                unsafe {
                    if h.len() >= 16 {
                        assert_eq!(super::neon::three_find(n1, n2, n3, h), f);
                        assert_eq!(super::neon::three_rfind(n1, n2, n3, h), r);
                    }
                }
            }
        }
    }

    #[test]
    fn the_iterator_walks_the_same_offsets_from_both_ends() {
        let hay = b"the quick brown fox jumps over the lazy dog";
        let expected: Vec<usize> = hay
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (b == b'o').then_some(i))
            .collect();
        let forward: Vec<usize> = super::memchr_iter(b'o', hay).collect();
        let backward: Vec<usize> = super::memrchr_iter(b'o', hay).collect();
        assert_eq!(forward, expected);
        assert_eq!(super::memchr_iter(b'o', hay).count(), expected.len());

        let mut both = super::memchr_iter(b'o', hay);
        let mut mixed = Vec::new();
        while let Some(at) = both.next() {
            mixed.push(at);
            if let Some(at) = both.next_back() {
                mixed.push(at);
            }
        }
        mixed.sort_unstable();
        assert_eq!(forward, mixed);
        let mut backward_sorted = backward;
        backward_sorted.sort_unstable();
        assert_eq!(forward, backward_sorted);

        let expected2: Vec<usize> = hay
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (b == b'o' || b == b'e').then_some(i))
            .collect();
        assert_eq!(
            super::memchr2_iter(b'o', b'e', hay).collect::<Vec<_>>(),
            expected2
        );
        assert_eq!(
            super::memchr2_iter(b'o', b'e', hay).count(),
            expected2.len()
        );
        let mut rev2 = expected2;
        rev2.reverse();
        assert_eq!(
            super::memrchr2_iter(b'o', b'e', hay).collect::<Vec<_>>(),
            rev2
        );

        let expected3: Vec<usize> = hay
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (b == b'o' || b == b'e' || b == b'a').then_some(i))
            .collect();
        assert_eq!(
            super::memchr3_iter(b'o', b'e', b'a', hay).collect::<Vec<_>>(),
            expected3
        );
        assert_eq!(
            super::memchr3_iter(b'o', b'e', b'a', hay).count(),
            expected3.len()
        );
        let mut rev3 = expected3;
        rev3.reverse();
        assert_eq!(
            super::memrchr3_iter(b'o', b'e', b'a', hay).collect::<Vec<_>>(),
            rev3
        );
    }
}
