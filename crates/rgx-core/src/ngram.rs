// SPDX-License-Identifier: AGPL-3.0-only

//! Per-file 4-gram Bloom signatures (`NgramSig256` / `NgramSig512`) for zero-false-negative file pruning.
//!
//! Each low-frequency 4-gram sets one bit in the forward-hash half and one bit
//! in the reverse-hash half of the signature; a file is skipped only when a
//! required query bit is absent (all-zero signatures represent unknown/unindexed files and never reject).

use alloc::vec::Vec;

use crate::frequency::{cost, rank};

/// Background-frequency cost cutoff (`255^4 = 4,228,250,625`); 4-grams above this are skipped as high-frequency noise.
pub const NOISE_THRESHOLD_COST: u64 = 3_800_000_000;

/// 256-bit per-file 4-gram signature (2 forward words + 2 reverse words).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct NgramSig256 {
    w: [u64; 4],
}

impl NgramSig256 {
    /// Insert one 4-gram unless its cost exceeds [`NOISE_THRESHOLD_COST`].
    #[inline(always)]
    pub fn insert_ngram(&mut self, gram: &[u8]) {
        if cost(gram) > NOISE_THRESHOLD_COST {
            return;
        }
        let h1 = hash_ngram_forward(gram);
        let word_fwd = (h1 >> 6) & 1;
        let bit_fwd = h1 & 63;
        self.w[word_fwd as usize] |= 1u64 << bit_fwd;

        let h2 = hash_ngram_reverse(gram);
        let word_rev = 2 + ((h2 >> 6) & 1);
        let bit_rev = h2 & 63;
        self.w[word_rev as usize] |= 1u64 << bit_rev;
    }

    /// True if all bits of `q` are set in `self` (or `self` is all-zero, indicating unknown content).
    #[inline(always)]
    pub fn contains_query(&self, q: &NgramSig256) -> bool {
        if self.w == [0; 4] {
            return true;
        }
        if (self.w[0] & q.w[0]) != q.w[0] || (self.w[1] & q.w[1]) != q.w[1] {
            return false;
        }
        (self.w[2] & q.w[2]) == q.w[2] && (self.w[3] & q.w[3]) == q.w[3]
    }
}

/// 512-bit per-file 4-gram signature (4 forward words + 4 reverse words).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NgramSig512 {
    w: [u64; 8],
}

impl NgramSig512 {
    /// Insert one 4-gram unless its cost exceeds [`NOISE_THRESHOLD_COST`].
    #[inline(always)]
    pub fn insert_ngram(&mut self, gram: &[u8]) {
        if cost(gram) > NOISE_THRESHOLD_COST {
            return;
        }
        let h1 = hash_ngram_forward(gram);
        let word_fwd = (h1 >> 6) & 3;
        let bit_fwd = h1 & 63;
        self.w[word_fwd as usize] |= 1u64 << bit_fwd;

        let h2 = hash_ngram_reverse(gram);
        let word_rev = 4 + ((h2 >> 6) & 3);
        let bit_rev = h2 & 63;
        self.w[word_rev as usize] |= 1u64 << bit_rev;
    }

    #[inline]
    pub fn into_words(self) -> [u64; 8] {
        self.w
    }

    #[inline]
    pub fn from_words(w: [u64; 8]) -> Self {
        Self { w }
    }

    /// True if all bits of `q` are set in `self` (or `self` is all-zero, indicating unknown content).
    #[inline(always)]
    pub fn contains_query(&self, q: &NgramSig512) -> bool {
        if self.w == [0; 8] {
            return true;
        }
        let miss = (q.w[0] & !self.w[0])
            | (q.w[1] & !self.w[1])
            | (q.w[2] & !self.w[2])
            | (q.w[3] & !self.w[3])
            | (q.w[4] & !self.w[4])
            | (q.w[5] & !self.w[5])
            | (q.w[6] & !self.w[6])
            | (q.w[7] & !self.w[7]);
        miss == 0
    }
}

#[inline(always)]
fn insert_4gram_vals(b: [u8; 4], r: [u64; 4]) -> (u64, u64) {
    let mut hf = 0xcbf29ce484222325u64;
    hf = (hf ^ (b[0] as u64) ^ (r[0] << 4)).wrapping_mul(0x100000001b3);
    hf = (hf ^ (b[1] as u64) ^ (r[1] << 4)).wrapping_mul(0x100000001b3);
    hf = (hf ^ (b[2] as u64) ^ (r[2] << 4)).wrapping_mul(0x100000001b3);
    hf = (hf ^ (b[3] as u64) ^ (r[3] << 4)).wrapping_mul(0x100000001b3);

    let mut hr = 0x9e3779b97f4a7c15u64;
    hr = (hr ^ (b[3] as u64) ^ (r[3] << 5))
        .rotate_left(11)
        .wrapping_mul(0x517cc1b727220a95);
    hr = (hr ^ (b[2] as u64) ^ (r[2] << 5))
        .rotate_left(11)
        .wrapping_mul(0x517cc1b727220a95);
    hr = (hr ^ (b[1] as u64) ^ (r[1] << 5))
        .rotate_left(11)
        .wrapping_mul(0x517cc1b727220a95);
    hr = (hr ^ (b[0] as u64) ^ (r[0] << 5))
        .rotate_left(11)
        .wrapping_mul(0x517cc1b727220a95);
    (hf, hr)
}

#[inline(always)]
fn hash_ngram_forward(gram: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in gram {
        let r = rank(b) as u64;
        h ^= (b as u64) ^ (r << 4);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline(always)]
fn hash_ngram_reverse(gram: &[u8]) -> u64 {
    let mut h = 0x9e3779b97f4a7c15u64;
    for &b in gram.iter().rev() {
        let r = rank(b) as u64;
        h ^= (b as u64) ^ (r << 5);
        h = h.rotate_left(11).wrapping_mul(0x517cc1b727220a95);
    }
    h
}

/// Packed per-byte LUT for vectorized 4-gram signature construction:
/// - bits `0..8`: `rank(b)` (0..=255)
/// - bits `8..16`: `(b ^ (rank(b) << 4)) & 0xFF` (exact mod-256 forward-hash input)
/// - bits `16..29`: `b ^ (rank(b) << 5)` (exact 13-bit reverse-hash input)
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const NGRAM_LUT: [u32; 256] = {
    let mut lut = [0u32; 256];
    let mut b = 0usize;
    while b < 256 {
        let r = rank(b as u8) as u32;
        let fm = ((b as u32) ^ (r << 4)) & 0xFF;
        let rm = (b as u32) ^ (r << 5);
        lut[b] = r | (fm << 8) | (rm << 16);
        b += 1;
    }
    lut
};

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86_build {
    use super::*;
    use core::arch::x86_64::*;

    const REV_SEED: u64 = 0x9e37_79b9_7f4a_7c15;
    const REV_MUL: u64 = 0x517c_c1b7_2722_0a95;

    #[inline(never)]
    #[target_feature(enable = "avx512f,avx512dq")]
    pub(super) unsafe fn build_sig_avx512dq<const SIG512: bool>(bytes: &[u8]) -> [u64; 8] {
        unsafe {
            let mut w = [0u64; 8];
            let n = bytes.len();
            if n < 4 {
                return w;
            }
            let thresh_v = _mm512_set1_epi64(NOISE_THRESHOLD_COST as i64);
            let seed_v = _mm512_set1_epi64(REV_SEED as i64);
            let rev_mul_v = _mm512_set1_epi64(REV_MUL as i64);
            let mask_r = _mm512_set1_epi64(0xFF);
            let mask_fm = _mm512_set1_epi64(if SIG512 { 0xFF } else { 0x7F });
            let mask_rm = _mm512_set1_epi64(0x1FFF);
            let c25 = _mm512_set1_epi64(0x25);
            let c_mul = _mm512_set1_epi64(if SIG512 { 0xB3 } else { 0x33 });

            macro_rules! step8 {
                ($lp:expr) => {{
                    let lp = $lp;
                    let l0 = _mm512_loadu_si512(lp as _);
                    let l1 = _mm512_loadu_si512(lp.add(1) as _);
                    let l2 = _mm512_loadu_si512(lp.add(2) as _);
                    let l3 = _mm512_loadu_si512(lp.add(3) as _);

                    let r0 = _mm512_and_si512(l0, mask_r);
                    let r1 = _mm512_and_si512(l1, mask_r);
                    let r2 = _mm512_and_si512(l2, mask_r);
                    let r3 = _mm512_and_si512(l3, mask_r);
                    let cost =
                        _mm512_mullo_epi64(_mm512_mullo_epi64(r0, r1), _mm512_mullo_epi64(r2, r3));
                    let mut keep = !_mm512_cmpgt_epu64_mask(cost, thresh_v);
                    if keep != 0 {
                        let fm0 = _mm512_and_si512(_mm512_srli_epi64::<8>(l0), mask_fm);
                        let fm1 = _mm512_and_si512(_mm512_srli_epi64::<8>(l1), mask_fm);
                        let fm2 = _mm512_and_si512(_mm512_srli_epi64::<8>(l2), mask_fm);
                        let fm3 = _mm512_and_si512(_mm512_srli_epi64::<8>(l3), mask_fm);
                        let s0 = _mm512_and_si512(
                            _mm512_mullo_epi64(_mm512_xor_si512(c25, fm0), c_mul),
                            mask_fm,
                        );
                        let s1 = _mm512_mullo_epi64(_mm512_xor_si512(s0, fm1), c_mul);
                        let s2 = _mm512_mullo_epi64(_mm512_xor_si512(s1, fm2), c_mul);
                        let fbit_v = _mm512_and_si512(
                            _mm512_mullo_epi64(_mm512_xor_si512(s2, fm3), c_mul),
                            mask_fm,
                        );

                        let rm0 = _mm512_and_si512(_mm512_srli_epi64::<16>(l0), mask_rm);
                        let rm1 = _mm512_and_si512(_mm512_srli_epi64::<16>(l1), mask_rm);
                        let rm2 = _mm512_and_si512(_mm512_srli_epi64::<16>(l2), mask_rm);
                        let rm3 = _mm512_and_si512(_mm512_srli_epi64::<16>(l3), mask_rm);
                        let st = |h, rm| {
                            _mm512_mullo_epi64(
                                _mm512_rol_epi64::<11>(_mm512_xor_si512(h, rm)),
                                rev_mul_v,
                            )
                        };
                        let rbit_v =
                            _mm512_and_si512(st(st(st(st(seed_v, rm3), rm2), rm1), rm0), mask_fm);

                        let mut fb = [0u64; 8];
                        let mut rb = [0u64; 8];
                        _mm512_storeu_si512(fb.as_mut_ptr() as _, fbit_v);
                        _mm512_storeu_si512(rb.as_mut_ptr() as _, rbit_v);
                        while keep != 0 {
                            let lane = keep.trailing_zeros() as usize;
                            let f = fb[lane] as usize;
                            let r = rb[lane] as usize;
                            if SIG512 {
                                *w.get_unchecked_mut(f >> 6) |= 1u64 << (f & 63);
                                *w.get_unchecked_mut(4 + (r >> 6)) |= 1u64 << (r & 63);
                            } else {
                                *w.get_unchecked_mut(f >> 6) |= 1u64 << (f & 63);
                                *w.get_unchecked_mut(2 + (r >> 6)) |= 1u64 << (r & 63);
                            }
                            keep &= keep - 1;
                        }
                    }
                }};
            }

            let mut idx = 0usize;
            if n >= 67 {
                let mut lbuf = [0u64; 67];
                for (k, slot) in lbuf[..3].iter_mut().enumerate() {
                    *slot = u64::from(*NGRAM_LUT.get_unchecked(*bytes.get_unchecked(k) as usize));
                }
                while idx + 67 <= n {
                    for k in 0..64usize {
                        *lbuf.get_unchecked_mut(3 + k) = u64::from(
                            *NGRAM_LUT.get_unchecked(*bytes.get_unchecked(idx + 3 + k) as usize),
                        );
                    }
                    let mut sub = 0usize;
                    while sub < 64 {
                        step8!(lbuf.as_ptr().add(sub));
                        sub += 8;
                    }
                    lbuf.copy_within(64..67, 0);
                    idx += 64;
                    if (idx & 255) == 0 {
                        let sat = if SIG512 {
                            (w[0] & w[1] & w[2] & w[3] & w[4] & w[5] & w[6] & w[7]) == u64::MAX
                        } else {
                            (w[0] & w[1] & w[2] & w[3]) == u64::MAX
                        };
                        if sat {
                            return w;
                        }
                    }
                }
            }
            while idx + 11 <= n {
                let mut l = [0u64; 11];
                for (k, slot) in l.iter_mut().enumerate() {
                    *slot =
                        u64::from(*NGRAM_LUT.get_unchecked(*bytes.get_unchecked(idx + k) as usize));
                }
                step8!(l.as_ptr());
                idx += 8;
            }
            for k in idx..=n - 4 {
                let b = [
                    *bytes.get_unchecked(k),
                    *bytes.get_unchecked(k + 1),
                    *bytes.get_unchecked(k + 2),
                    *bytes.get_unchecked(k + 3),
                ];
                let r = [
                    rank(b[0]) as u64,
                    rank(b[1]) as u64,
                    rank(b[2]) as u64,
                    rank(b[3]) as u64,
                ];
                if r[0] * r[1] * r[2] * r[3] <= NOISE_THRESHOLD_COST {
                    let (hf, hr) = insert_4gram_vals(b, r);
                    if SIG512 {
                        w[((hf >> 6) & 3) as usize] |= 1u64 << (hf & 63);
                        w[4 + ((hr >> 6) & 3) as usize] |= 1u64 << (hr & 63);
                    } else {
                        w[((hf >> 6) & 1) as usize] |= 1u64 << (hf & 63);
                        w[2 + ((hr >> 6) & 1) as usize] |= 1u64 << (hr & 63);
                    }
                }
            }
            w
        }
    }

    #[inline(never)]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn build_sig_avx2<const SIG512: bool>(bytes: &[u8]) -> [u64; 8] {
        unsafe {
            let mut w = [0u64; 8];
            let n = bytes.len();
            if n < 4 {
                return w;
            }
            let sign = _mm256_set1_epi32(i32::MIN);
            let thresh_flip = _mm256_xor_si256(
                _mm256_set1_epi32((NOISE_THRESHOLD_COST as u32).wrapping_add(1) as i32),
                sign,
            );
            let mask_r = _mm256_set1_epi32(0xFF);
            let mask_fm = _mm256_set1_epi32(if SIG512 { 0xFF } else { 0x7F });
            let c25 = _mm256_set1_epi32(0x25);
            let c_mul = _mm256_set1_epi32(if SIG512 { 0xB3 } else { 0x33 });

            let rm_mask64 = _mm256_set1_epi64x(0x1FFF);
            let seed64 = _mm256_set1_epi64x(REV_SEED as i64);
            let mul_lo = _mm256_set1_epi32(REV_MUL as u32 as i32);
            let mul_hi = _mm256_set1_epi32((REV_MUL >> 32) as i32);
            let mul64 = |x| {
                let lo_lo = _mm256_mul_epu32(x, mul_lo);
                let hi_lo = _mm256_mul_epu32(_mm256_srli_epi64::<32>(x), mul_lo);
                let lo_hi = _mm256_mul_epu32(x, mul_hi);
                _mm256_add_epi64(
                    lo_lo,
                    _mm256_slli_epi64::<32>(_mm256_add_epi64(hi_lo, lo_hi)),
                )
            };
            let st64 = |h, rm| {
                let t = _mm256_xor_si256(h, rm);
                let rot = _mm256_or_si256(_mm256_slli_epi64::<11>(t), _mm256_srli_epi64::<53>(t));
                mul64(rot)
            };

            macro_rules! step8 {
                ($lp:expr) => {{
                    let lp = $lp;
                    let l0 = _mm256_loadu_si256(lp as _);
                    let l1 = _mm256_loadu_si256(lp.add(1) as _);
                    let l2 = _mm256_loadu_si256(lp.add(2) as _);
                    let l3 = _mm256_loadu_si256(lp.add(3) as _);
                    let cost = _mm256_mullo_epi32(
                        _mm256_mullo_epi32(
                            _mm256_and_si256(l0, mask_r),
                            _mm256_and_si256(l1, mask_r),
                        ),
                        _mm256_mullo_epi32(
                            _mm256_and_si256(l2, mask_r),
                            _mm256_and_si256(l3, mask_r),
                        ),
                    );
                    let cmp = _mm256_cmpgt_epi32(thresh_flip, _mm256_xor_si256(cost, sign));
                    let mut keep = _mm256_movemask_ps(_mm256_castsi256_ps(cmp)) as u32;
                    if keep != 0 {
                        let s0 = _mm256_and_si256(
                            _mm256_mullo_epi32(
                                _mm256_xor_si256(
                                    c25,
                                    _mm256_and_si256(_mm256_srli_epi32::<8>(l0), mask_fm),
                                ),
                                c_mul,
                            ),
                            mask_fm,
                        );
                        let s1 = _mm256_mullo_epi32(
                            _mm256_xor_si256(
                                s0,
                                _mm256_and_si256(_mm256_srli_epi32::<8>(l1), mask_fm),
                            ),
                            c_mul,
                        );
                        let s2 = _mm256_mullo_epi32(
                            _mm256_xor_si256(
                                s1,
                                _mm256_and_si256(_mm256_srli_epi32::<8>(l2), mask_fm),
                            ),
                            c_mul,
                        );
                        let fbit_v = _mm256_and_si256(
                            _mm256_mullo_epi32(
                                _mm256_xor_si256(
                                    s2,
                                    _mm256_and_si256(_mm256_srli_epi32::<8>(l3), mask_fm),
                                ),
                                c_mul,
                            ),
                            mask_fm,
                        );
                        let mut fb = [0u32; 8];
                        _mm256_storeu_si256(fb.as_mut_ptr() as _, fbit_v);

                        let mut rb = [0u64; 8];
                        for half in 0..2usize {
                            if (keep & (0xF << (half * 4))) == 0 {
                                continue;
                            }
                            let off = half * 4;
                            let g = |o: usize| {
                                _mm256_and_si256(
                                    _mm256_srli_epi64::<16>(_mm256_cvtepu32_epi64(
                                        _mm_loadu_si128(lp.add(o) as _),
                                    )),
                                    rm_mask64,
                                )
                            };
                            let rv = st64(
                                st64(st64(st64(seed64, g(off + 3)), g(off + 2)), g(off + 1)),
                                g(off),
                            );
                            _mm256_storeu_si256(rb.as_mut_ptr().add(off) as _, rv);
                        }
                        let rmask: u64 = if SIG512 { 0xFF } else { 0x7F };
                        while keep != 0 {
                            let lane = keep.trailing_zeros() as usize;
                            let f = fb[lane] as usize;
                            let r = (rb[lane] & rmask) as usize;
                            if SIG512 {
                                *w.get_unchecked_mut(f >> 6) |= 1u64 << (f & 63);
                                *w.get_unchecked_mut(4 + (r >> 6)) |= 1u64 << (r & 63);
                            } else {
                                *w.get_unchecked_mut(f >> 6) |= 1u64 << (f & 63);
                                *w.get_unchecked_mut(2 + (r >> 6)) |= 1u64 << (r & 63);
                            }
                            keep &= keep - 1;
                        }
                    }
                }};
            }

            let mut idx = 0usize;
            if n >= 67 {
                let mut lbuf = [0u32; 67];
                for (k, slot) in lbuf[..3].iter_mut().enumerate() {
                    *slot = *NGRAM_LUT.get_unchecked(*bytes.get_unchecked(k) as usize);
                }
                while idx + 67 <= n {
                    for k in 0..64usize {
                        *lbuf.get_unchecked_mut(3 + k) =
                            *NGRAM_LUT.get_unchecked(*bytes.get_unchecked(idx + 3 + k) as usize);
                    }
                    let mut sub = 0usize;
                    while sub < 64 {
                        step8!(lbuf.as_ptr().add(sub));
                        sub += 8;
                    }
                    lbuf.copy_within(64..67, 0);
                    idx += 64;
                    if (idx & 255) == 0 {
                        let sat = if SIG512 {
                            (w[0] & w[1] & w[2] & w[3] & w[4] & w[5] & w[6] & w[7]) == u64::MAX
                        } else {
                            (w[0] & w[1] & w[2] & w[3]) == u64::MAX
                        };
                        if sat {
                            return w;
                        }
                    }
                }
            }
            while idx + 11 <= n {
                let mut l = [0u32; 11];
                for (k, slot) in l.iter_mut().enumerate() {
                    *slot = *NGRAM_LUT.get_unchecked(*bytes.get_unchecked(idx + k) as usize);
                }
                step8!(l.as_ptr());
                idx += 8;
            }
            for k in idx..=n - 4 {
                let b = [
                    *bytes.get_unchecked(k),
                    *bytes.get_unchecked(k + 1),
                    *bytes.get_unchecked(k + 2),
                    *bytes.get_unchecked(k + 3),
                ];
                let r = [
                    rank(b[0]) as u64,
                    rank(b[1]) as u64,
                    rank(b[2]) as u64,
                    rank(b[3]) as u64,
                ];
                if r[0] * r[1] * r[2] * r[3] <= NOISE_THRESHOLD_COST {
                    let (hf, hr) = insert_4gram_vals(b, r);
                    if SIG512 {
                        w[((hf >> 6) & 3) as usize] |= 1u64 << (hf & 63);
                        w[4 + ((hr >> 6) & 3) as usize] |= 1u64 << (hr & 63);
                    } else {
                        w[((hf >> 6) & 1) as usize] |= 1u64 << (hf & 63);
                        w[2 + ((hr >> 6) & 1) as usize] |= 1u64 << (hr & 63);
                    }
                }
            }
            w
        }
    }
}

/// Build a 256-bit signature across all stride-1 contiguous 4-grams of `bytes`.
pub fn build_sig256(bytes: &[u8]) -> NgramSig256 {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if bytes.len() >= 11 {
        if crate::detect::avx512dq() {
            // SAFETY: guarded by `crate::detect::avx512dq()`.
            let w = unsafe { x86_build::build_sig_avx512dq::<false>(bytes) };
            return NgramSig256 {
                w: [w[0], w[1], w[2], w[3]],
            };
        }
        if crate::detect::avx2() {
            // SAFETY: guarded by `crate::detect::avx2()`.
            let w = unsafe { x86_build::build_sig_avx2::<false>(bytes) };
            return NgramSig256 {
                w: [w[0], w[1], w[2], w[3]],
            };
        }
    }
    build_sig256_scalar(bytes)
}

fn build_sig256_scalar(bytes: &[u8]) -> NgramSig256 {
    let mut sig = NgramSig256::default();
    if bytes.len() < 4 {
        return sig;
    }
    let (mut b0, mut b1, mut b2) = (bytes[0], bytes[1], bytes[2]);
    let (mut r0, mut r1, mut r2) = (rank(b0) as u64, rank(b1) as u64, rank(b2) as u64);
    for (step, &b3) in bytes[3..].iter().enumerate() {
        let r3 = rank(b3) as u64;
        if r0 * r1 * r2 * r3 <= NOISE_THRESHOLD_COST {
            let (hf, hr) = insert_4gram_vals([b0, b1, b2, b3], [r0, r1, r2, r3]);
            let word_fwd = (hf >> 6) & 1;
            let bit_fwd = hf & 63;
            sig.w[word_fwd as usize] |= 1u64 << bit_fwd;
            let word_rev = 2 + ((hr >> 6) & 1);
            let bit_rev = hr & 63;
            sig.w[word_rev as usize] |= 1u64 << bit_rev;
        }
        b0 = b1;
        b1 = b2;
        b2 = b3;
        r0 = r1;
        r1 = r2;
        r2 = r3;
        if (step & 255) == 255 && (sig.w[0] & sig.w[1] & sig.w[2] & sig.w[3]) == u64::MAX {
            break;
        }
    }
    sig
}

/// 512-bit form of [`build_sig256`].
pub fn build_sig512(bytes: &[u8]) -> NgramSig512 {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if bytes.len() >= 11 {
        if crate::detect::avx512dq() {
            // SAFETY: guarded by `crate::detect::avx512dq()`.
            let w = unsafe { x86_build::build_sig_avx512dq::<true>(bytes) };
            return NgramSig512::from_words(w);
        }
        if crate::detect::avx2() {
            // SAFETY: guarded by `crate::detect::avx2()`.
            let w = unsafe { x86_build::build_sig_avx2::<true>(bytes) };
            return NgramSig512::from_words(w);
        }
    }
    build_sig512_scalar(bytes)
}

fn build_sig512_scalar(bytes: &[u8]) -> NgramSig512 {
    let mut sig = NgramSig512::default();
    if bytes.len() < 4 {
        return sig;
    }
    let (mut b0, mut b1, mut b2) = (bytes[0], bytes[1], bytes[2]);
    let (mut r0, mut r1, mut r2) = (rank(b0) as u64, rank(b1) as u64, rank(b2) as u64);
    for (step, &b3) in bytes[3..].iter().enumerate() {
        let r3 = rank(b3) as u64;
        if r0 * r1 * r2 * r3 <= NOISE_THRESHOLD_COST {
            let (hf, hr) = insert_4gram_vals([b0, b1, b2, b3], [r0, r1, r2, r3]);
            let word_fwd = (hf >> 6) & 3;
            let bit_fwd = hf & 63;
            sig.w[word_fwd as usize] |= 1u64 << bit_fwd;
            let word_rev = 4 + ((hr >> 6) & 3);
            let bit_rev = hr & 63;
            sig.w[word_rev as usize] |= 1u64 << bit_rev;
        }
        b0 = b1;
        b1 = b2;
        b2 = b3;
        r0 = r1;
        r1 = r2;
        r2 = r3;
        if (step & 255) == 255
            && (sig.w[0]
                & sig.w[1]
                & sig.w[2]
                & sig.w[3]
                & sig.w[4]
                & sig.w[5]
                & sig.w[6]
                & sig.w[7])
                == u64::MAX
        {
            break;
        }
    }
    sig
}

fn literal_runs(bytes: &[u8], min: usize) -> Vec<&[u8]> {
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        let is_lit = b.is_ascii_alphanumeric() || b == b' ' || b == b'_';
        if is_lit {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min
        {
            chunks.push(&bytes[s..i]);
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= min
    {
        chunks.push(&bytes[s..bytes.len()]);
    }
    chunks
}

/// Fixed-string 256-bit query signature over `>= 4`-byte alphanumeric/space/`_` runs (`None` if none; use [`query_sig512`] for regexes).
pub fn build_query256(pattern: &str) -> Option<NgramSig256> {
    let bytes = pattern.as_bytes();
    let chunks = literal_runs(bytes, 4);
    if chunks.is_empty() {
        return None;
    }
    let mut sig = NgramSig256::default();
    let mut inserted = 0;
    for chunk in chunks {
        let mut i = 0usize;
        while i + 4 <= chunk.len() {
            sig.insert_ngram(&chunk[i..i + 4]);
            inserted += 1;
            i += 1;
        }
    }
    if inserted == 0 { None } else { Some(sig) }
}

/// 512-bit form of [`build_query256`].
pub fn build_query512(pattern: &str) -> Option<NgramSig512> {
    let bytes = pattern.as_bytes();
    let chunks = literal_runs(bytes, 4);
    if chunks.is_empty() {
        return None;
    }
    let mut sig = NgramSig512::default();
    let mut inserted = 0;
    for chunk in chunks {
        let mut i = 0usize;
        while i + 4 <= chunk.len() {
            sig.insert_ngram(&chunk[i..i + 4]);
            inserted += 1;
            i += 1;
        }
    }
    if inserted == 0 { None } else { Some(sig) }
}

/// 512-bit signature over BOM-decoded `content` (matching the text seen by `search_slice`).
pub fn build_stored_sig512(content: &[u8]) -> NgramSig512 {
    match crate::encoding::sniff(content) {
        Some(bom) => build_sig512(&crate::encoding::decode(bom, content)),
        None => build_sig512(content),
    }
}

/// True when a raw-byte search over a stored record is soundly covered by its stored signature.
#[inline]
pub fn covered_raw_bytes(sig_covers_adapter: bool, rollup_ok: bool) -> bool {
    rollup_ok || !sig_covers_adapter
}

/// True when an adapter-pipeline search over a stored record is soundly covered by its stored signature.
#[inline]
pub fn covered_pipeline_units(claimed: bool, sig_covers_adapter: bool, rollup_ok: bool) -> bool {
    !claimed || (sig_covers_adapter && rollup_ok)
}

/// Returns `true` when `covered` holds and `ngram` lacks at least one bit required by `query`.
#[inline]
pub fn may_reject(ngram: &[u64; 8], covered: bool, query: &NgramSig512) -> bool {
    covered && !NgramSig512::from_words(*ngram).contains_query(query)
}

/// Multi-branch [`may_reject`]: rejects only when `covered` holds and every signature in `queries` is absent from `ngram`.
#[inline]
pub fn may_reject_any(ngram: &[u64; 8], covered: bool, queries: &[NgramSig512]) -> bool {
    if !covered || queries.is_empty() {
        return false;
    }
    let s = NgramSig512::from_words(*ngram);
    queries.iter().all(|q| !s.contains_query(q))
}

fn sig_from_ast(ast: &crate::syntax::Ast) -> Option<NgramSig512> {
    let r = crate::required::anywhere(ast)?;
    if r.caseless || r.bytes.len() < 4 {
        return None;
    }
    let sig = build_sig512(&r.bytes);
    if sig.w == [0; 8] {
        return None;
    }
    Some(sig)
}

fn unwrap_alt_branches(mut ast: &crate::syntax::Ast) -> Option<&[crate::syntax::Ast]> {
    loop {
        match ast {
            crate::syntax::Ast::Group { node, .. } => ast = node,
            crate::syntax::Ast::Concat(items) => {
                let mut non_assert = items
                    .iter()
                    .filter(|item| !matches!(item, crate::syntax::Ast::Assert(_)));
                let single = non_assert.next()?;
                if non_assert.next().is_some() {
                    return None;
                }
                ast = single;
            }
            crate::syntax::Ast::Alt(branches) => return Some(branches),
            _ => return None,
        }
    }
}

/// Required 512-bit query signature derived from `pattern`'s AST (`None` if no `>= 4`-byte case-sensitive literal is required).
pub fn query_sig512(pattern: &str, case_insensitive: bool) -> Option<NgramSig512> {
    let parsed = crate::syntax::parse_with(
        pattern.as_bytes(),
        crate::syntax::Flags {
            case_insensitive,
            ..crate::syntax::Flags::default()
        },
    )
    .ok()?;
    sig_from_ast(&parsed.ast)
}

/// Required n-gram signatures for `pattern` (one for a single required literal, or one per branch for `2..=32`-arm alternations).
pub fn query_sigs512(pattern: &str, case_insensitive: bool) -> Option<Vec<NgramSig512>> {
    let parsed = crate::syntax::parse_with(
        pattern.as_bytes(),
        crate::syntax::Flags {
            case_insensitive,
            ..crate::syntax::Flags::default()
        },
    )
    .ok()?;
    if let Some(sig) = sig_from_ast(&parsed.ast) {
        return Some(alloc::vec![sig]);
    }
    let branches = unwrap_alt_branches(&parsed.ast)?;
    if !(2..=32).contains(&branches.len()) {
        return None;
    }
    branches.iter().map(sig_from_ast).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_holding_the_query_always_passes_the_filter() {
        let cases: &[(&[u8], &[&str])] = &[
            (
                b"prefix pub fn compute_totals suffix",
                &["pub fn", "prefix", "totals", "compute_totals"],
            ),
            (b"hello needle world", &["needle", "hello", "world"]),
            (b"aaaaaaaaaa pub fn short", &["pub fn", "aaaa", "short"]),
            (
                b"one\ntwo\nthree\nfour\n",
                &["three", "four", "three\nfour"],
            ),
        ];
        for (hay, probes) in cases {
            for probe in probes.iter() {
                let q = build_query256(probe).expect("probe has a literal run");
                assert!(
                    build_sig256(hay).contains_query(&q),
                    "{probe:?} must not be pruned from {hay:?}"
                );
                let q5 = build_query512(probe).expect("probe has a literal run");
                assert!(
                    build_sig512(hay).contains_query(&q5),
                    "{probe:?} must not be pruned from {hay:?} at 512 bits"
                );
            }
        }
    }

    #[test]
    fn a_file_without_the_query_is_pruned() {
        let hay = b"completely unrelated content with no such run at all";
        let q = build_query256("pub fn").expect("probe has a literal run");
        assert!(!build_sig256(hay).contains_query(&q));
        let q5 = build_query512("pub fn").expect("probe has a literal run");
        assert!(!build_sig512(hay).contains_query(&q5));
    }

    #[test]
    fn a_pattern_with_no_literal_run_declines_to_filter() {
        assert!(build_query256("[a-z]{4}").is_none());
        assert!(build_query512("").is_none());
        assert!(build_query256("ab|cd").is_none());
    }

    #[test]
    fn the_wider_signature_prunes_no_more_than_the_narrower() {
        let hay = b"the quick brown fox jumps over the lazy dog";
        for probe in ["quick", "brown fox", "lazy dog", "the quick"] {
            let q256 = build_query256(probe).expect("probe has a literal run");
            let q512 = build_query512(probe).expect("probe has a literal run");
            if build_sig256(hay).contains_query(&q256) {
                assert!(
                    build_sig512(hay).contains_query(&q512),
                    "{probe:?} admitted at 256 must be admitted at 512"
                );
            }
        }
    }

    #[test]
    fn a_zero_signature_never_rejects() {
        let q5 = build_query512("pub fn").expect("probe has a literal run");
        assert!(NgramSig512::default().contains_query(&q5));
        let q2 = build_query256("pub fn").expect("probe has a literal run");
        assert!(NgramSig256::default().contains_query(&q2));
    }

    #[test]
    fn the_stored_signature_covers_what_the_searcher_sees() {
        let q = query_sig512("needle", false).expect("literal engages");
        let mut raw = vec![0xff, 0xfe];
        for b in b"xx needle yy" {
            raw.push(*b);
            raw.push(0x00);
        }
        assert!(
            build_stored_sig512(&raw).contains_query(&q),
            "the decoded text holds the literal, so the stored signature must too"
        );
        assert!(
            !build_sig512(&raw).contains_query(&q),
            "the raw UTF-16 bytes hold no ASCII run; if this passes, the \
             premise of the rule above is wrong"
        );
        let mut utf8 = vec![0xef, 0xbb, 0xbf];
        utf8.extend_from_slice(b"xx needle yy");
        assert!(build_stored_sig512(&utf8).contains_query(&q));
        assert!(build_stored_sig512(b"xx needle yy").contains_query(&q));
    }

    #[test]
    fn the_query_filter_never_prunes_a_file_that_matches() {
        let cases: &[(&str, bool, &[u8])] = &[
            ("abcd|efgh", false, b"zz efgh yy"),
            ("abcd|efgh", false, b"zz abcd yy"),
            ("xabcde|yabcde", false, b"zz xabcde yy"),
            ("xabcde|yabcde", false, b"zz yabcde yy"),
            ("foo(barx|bazy)quxw", false, b"zz foobarxquxw yy"),
            ("foo(barx|bazy)quxw", false, b"zz foobazquxw yy"),
            ("abcd*", false, b"zz abc yy"),
            ("abcd?efgh", false, b"zz abcefgh yy"),
            ("(?i)needle", false, b"xx NEEDLE yy"),
            ("(?i)needle", false, b"xx Needle yy"),
            ("needle", true, b"xx NEEDLE yy"),
            ("(?i)abc5def", false, b"xx ABC5DEF yy"),
            ("^abcde", false, b"abcde\nrest\n"),
            ("ab[0-9]cdefgh", false, b"ab3cdefgh"),
            ("a{2}bcdef", false, b"zz aabcdef yy"),
            (
                "pub fn compute_totals",
                false,
                b"prefix pub fn compute_totals suffix",
            ),
        ];
        for (pat, ci, hay) in cases {
            let Some(q) = query_sig512(pat, *ci) else {
                continue;
            };
            assert!(
                build_stored_sig512(hay).contains_query(&q),
                "pattern {pat:?} (case_insensitive={ci}) pruned a file it matches: {hay:?}"
            );
        }
    }

    #[test]
    fn the_query_builder_engages_where_it_must_and_stands_down_where_it_must() {
        for (pat, ci) in [
            ("pub fn compute_totals", false),
            ("abcd?efgh", false),
            ("xabcde|yabcde", false),
            ("ab[0-9]cdefgh", false),
            ("^abcde", false),
            ("a{2}bcdef", false),
            ("foo(barx|bazy)quxw", false),
        ] {
            assert!(
                query_sig512(pat, ci).is_some(),
                "{pat:?} must engage the filter"
            );
        }
        for (pat, ci) in [
            ("abcd|efgh", false),
            ("[a-z]{4}", false),
            ("a|b", false),
            ("", false),
            ("needle", true),
            ("(?i)needle", false),
        ] {
            assert!(
                query_sig512(pat, ci).is_none(),
                "{pat:?} (case_insensitive={ci}) must stand the filter down"
            );
        }
    }

    #[test]
    fn alternation_query_builder_prunes_unrelated_files_without_false_negatives() {
        let sigs = query_sigs512("abcd|efgh", false).expect("two exact 4-byte branches");
        assert_eq!(sigs.len(), 2);

        let has_first = build_stored_sig512(b"xx abcd yy").into_words();
        let has_second = build_stored_sig512(b"xx efgh yy").into_words();
        let has_neither = build_stored_sig512(b"unrelated content only").into_words();

        assert!(!may_reject_any(&has_first, true, &sigs));
        assert!(!may_reject_any(&has_second, true, &sigs));
        assert!(may_reject_any(&has_neither, true, &sigs));
        assert!(!may_reject_any(&has_neither, false, &sigs));

        assert!(query_sigs512("abcd|xy", false).is_none());
        assert!(query_sigs512("(?i)abcd|efgh", false).is_none());
        assert!(query_sigs512("abcd|efgh", true).is_none());
    }

    #[test]
    fn simd_builders_match_scalar_bit_for_bit() {
        let mut lcg = 0x1234_5678_9ABC_DEF0u64;
        let mut next_u8 = || -> u8 {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (lcg >> 33) as u8
        };

        let mut samples: Vec<Vec<u8>> = alloc::vec![
            Vec::new(),
            alloc::vec![b' '; 300],
            (0..=255u8).collect(),
            (0..1024).map(|_| next_u8()).collect(),
        ];
        for len in [
            0usize, 1, 3, 4, 7, 10, 11, 12, 15, 16, 31, 32, 63, 64, 65, 66, 67, 68, 127, 128, 130,
            131, 255, 256, 260, 300,
        ] {
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                // Mix common ASCII (triggers noise filter) and rare bytes.
                let b = if i % 7 == 0 { b' ' } else { next_u8() };
                buf.push(b);
            }
            samples.push(buf);
        }

        for (idx, data) in samples.iter().enumerate() {
            let want256 = build_sig256_scalar(data);
            let want512 = build_sig512_scalar(data);
            assert_eq!(
                build_sig256(data).w,
                want256.w,
                "build_sig256 mismatch on sample {idx} (len={})",
                data.len()
            );
            assert_eq!(
                build_sig512(data).into_words(),
                want512.into_words(),
                "build_sig512 mismatch on sample {idx} (len={})",
                data.len()
            );

            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            {
                if data.len() >= 11 && crate::detect::avx512dq() {
                    let w256 = unsafe { x86_build::build_sig_avx512dq::<false>(data) };
                    assert_eq!(
                        [w256[0], w256[1], w256[2], w256[3]],
                        want256.w,
                        "avx512dq sig256 mismatch on sample {idx} (len={})",
                        data.len()
                    );
                    let w512 = unsafe { x86_build::build_sig_avx512dq::<true>(data) };
                    assert_eq!(
                        w512,
                        want512.into_words(),
                        "avx512dq sig512 mismatch on sample {idx} (len={})",
                        data.len()
                    );
                }
                if data.len() >= 11 && crate::detect::avx2() {
                    let w256 = unsafe { x86_build::build_sig_avx2::<false>(data) };
                    assert_eq!(
                        [w256[0], w256[1], w256[2], w256[3]],
                        want256.w,
                        "avx2 sig256 mismatch on sample {idx} (len={})",
                        data.len()
                    );
                    let w512 = unsafe { x86_build::build_sig_avx2::<true>(data) };
                    assert_eq!(
                        w512,
                        want512.into_words(),
                        "avx2 sig512 mismatch on sample {idx} (len={})",
                        data.len()
                    );
                }
            }
        }
    }
}
