// SPDX-License-Identifier: Apache-2.0

//! CRC-32 as IEEE 802.3 specifies it: the checksum ZIP, gzip and PNG carry.
//!
//! Independent reimplementation of the published CRC, written from the
//! polynomial and the bit-at-a-time recurrence rather than from any
//! implementation's source. The register starts all-ones, each input bit
//! is mixed in least-significant-first against the reflected polynomial
//! `0x04C11DB7` (held here as `0xEDB88320`), and the result is
//! complemented. Everything below is that recurrence: the table is it
//! evaluated for one byte, and the wide loops fold more bytes per step
//! around it.

/// The reflected polynomial `x^32+x^26+x^23+x^22+x^16+x^12+x^11+x^10+
/// x^8+x^7+x^5+x^4+x^2+x+1`. Its low bit is set, so every step of the
/// recurrence either shifts right or shifts right and folds this in.
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const POLY: u32 = 0xEDB8_8320;

/// The register value before any input, and its complement after.
const INIT: u32 = 0xFFFF_FFFF;

/// `STEP[k]` absorbs byte `k` of an 8-byte little-endian step: it is the
/// one-byte table folded `k` more zero bytes deep. Eight input bytes then
/// cost eight independent lookups and seven XORs instead of eight
/// dependent lookup-shift rounds — the dependency chain is what a
/// byte-at-a-time CRC spends its time on, because every byte would
/// otherwise wait for the previous register.
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const STEP: [[u32; 256]; 8] = build_step();

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const fn build_step() -> [[u32; 256]; 8] {
    let mut step = [[0u32; 256]; 8];
    // Table 0: the recurrence itself, one byte in, one register update out.
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        step[0][i] = crc;
        i += 1;
    }
    // Tables 1..8: fold one more zero byte into the previous table.
    let mut k = 1;
    while k < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = step[k - 1][i];
            step[k][i] = (prev >> 8) ^ step[0][(prev & 0xFF) as usize];
            i += 1;
        }
        k += 1;
    }
    step
}

/// CRC-32 checksum of data.
///
/// # Example
///
/// ```
/// # use rgx_core::compress::crc32::crc32;
/// let data = b"123456789";
/// assert_eq!(crc32(data), 0xCBF43926);
/// ```
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(INIT, data) ^ INIT
}

/// Advance a reflected CRC-32 state by `bits` zero bits modulo `POLY`.
#[cfg(target_arch = "x86_64")]
const fn step_zero_bits(mut state: u32, mut bits: u32) -> u32 {
    while bits > 0 {
        state = if state & 1 != 0 {
            (state >> 1) ^ POLY
        } else {
            state >> 1
        };
        bits -= 1;
    }
    state
}

/// Reflected polynomial `Q(y) = 1 + y * POLY(y)` (degree 32).
#[cfg(target_arch = "x86_64")]
const Q_POLY: u64 = ((POLY as u64) << 1) | 1;

/// `Q(y)^(-1) mod y^32` over GF(2), for 1-step Barrett reduction.
#[cfg(target_arch = "x86_64")]
const BARRETT_MU: u64 = {
    let mut inv = 1u64;
    let mut i = 1u32;
    while i < 32 {
        // Compute bit `i` of clmul32(Q_POLY, inv).
        let mut bit = 0u64;
        let mut j = 0u32;
        while j <= i {
            bit ^= ((Q_POLY >> j) & 1) & ((inv >> (i - j)) & 1);
            j += 1;
        }
        if bit != 0 {
            inv |= 1u64 << i;
        }
        i += 1;
    }
    inv
};

/// Fold constant for shifting 64 bits forward by `dist` bits: `y^(-dist) mod Q(y)`.
/// Feeding `1` at bit 0 followed by `dist - 1` zeros advances by `dist` bits.
#[cfg(target_arch = "x86_64")]
const fn fold_const(dist: u32) -> u64 {
    step_zero_bits(1, dist) as u64
}

#[cfg(target_arch = "x86_64")]
const K_512: u64 = fold_const(512);
#[cfg(target_arch = "x86_64")]
const K_448: u64 = fold_const(512 - 64);
#[cfg(target_arch = "x86_64")]
const K_128: u64 = fold_const(128);
#[cfg(target_arch = "x86_64")]
const K_64: u64 = fold_const(64);
#[cfg(target_arch = "x86_64")]
const K_32: u64 = fold_const(32);

/// Update CRC-32 with additional data.
///
/// Use this for streaming CRC calculation. `crc` is the register as the
/// previous call left it: start from `0xFFFFFFFF`, then complement the
/// final register to publish.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if data.len() >= 64 && crate::detect::pclmulqdq() && crate::detect::sse4_1() {
            // SAFETY: CPU probe verified PCLMULQDQ and SSE4.1 support.
            return unsafe { crc32_pclmul(crc, data) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        crc32_arm_hw(crc, data)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32_scalar(crc, data)
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq,sse4.1")]
unsafe fn crc32_pclmul(crc: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::*;

    let mut crc = crc;
    let mut buf = data;
    // Consume 64-byte strides using 4 independent 128-bit lanes folded by 512 bits.
    if buf.len() >= 64 {
        // SAFETY: `buf.len() >= 64`.
        let (mut x0, mut x1, mut x2, mut x3) = unsafe {
            let p = buf.as_ptr();
            (
                _mm_loadu_si128(p.cast::<__m128i>()),
                _mm_loadu_si128(p.add(16).cast::<__m128i>()),
                _mm_loadu_si128(p.add(32).cast::<__m128i>()),
                _mm_loadu_si128(p.add(48).cast::<__m128i>()),
            )
        };
        x0 = _mm_xor_si128(x0, _mm_cvtsi32_si128(crc as i32));
        buf = &buf[64..];

        let k512 = _mm_set_epi64x(K_448 as i64, K_512 as i64);
        while buf.len() >= 64 {
            // SAFETY: `buf.len() >= 64`.
            let (y0, y1, y2, y3) = unsafe {
                let p = buf.as_ptr();
                (
                    _mm_loadu_si128(p.cast::<__m128i>()),
                    _mm_loadu_si128(p.add(16).cast::<__m128i>()),
                    _mm_loadu_si128(p.add(32).cast::<__m128i>()),
                    _mm_loadu_si128(p.add(48).cast::<__m128i>()),
                )
            };

            let t0 = _mm_clmulepi64_si128(x0, k512, 0x00);
            let h0 = _mm_clmulepi64_si128(x0, k512, 0x11);
            x0 = _mm_xor_si128(y0, _mm_xor_si128(t0, h0));

            let t1 = _mm_clmulepi64_si128(x1, k512, 0x00);
            let h1 = _mm_clmulepi64_si128(x1, k512, 0x11);
            x1 = _mm_xor_si128(y1, _mm_xor_si128(t1, h1));

            let t2 = _mm_clmulepi64_si128(x2, k512, 0x00);
            let h2 = _mm_clmulepi64_si128(x2, k512, 0x11);
            x2 = _mm_xor_si128(y2, _mm_xor_si128(t2, h2));

            let t3 = _mm_clmulepi64_si128(x3, k512, 0x00);
            let h3 = _mm_clmulepi64_si128(x3, k512, 0x11);
            x3 = _mm_xor_si128(y3, _mm_xor_si128(t3, h3));

            buf = &buf[64..];
        }

        // Fold 4 lanes down to 1 lane (step 128 bits at a time).
        let k128 = _mm_set_epi64x(K_64 as i64, K_128 as i64);
        let t0 = _mm_clmulepi64_si128(x0, k128, 0x00);
        let h0 = _mm_clmulepi64_si128(x0, k128, 0x11);
        x0 = _mm_xor_si128(x1, _mm_xor_si128(t0, h0));

        let t1 = _mm_clmulepi64_si128(x0, k128, 0x00);
        let h1 = _mm_clmulepi64_si128(x0, k128, 0x11);
        x0 = _mm_xor_si128(x2, _mm_xor_si128(t1, h1));

        let t2 = _mm_clmulepi64_si128(x0, k128, 0x00);
        let h2 = _mm_clmulepi64_si128(x0, k128, 0x11);
        x0 = _mm_xor_si128(x3, _mm_xor_si128(t2, h2));

        // Consume remaining 16-byte chunks.
        while buf.len() >= 16 {
            // SAFETY: `buf.len() >= 16`.
            let y = unsafe { _mm_loadu_si128(buf.as_ptr().cast::<__m128i>()) };
            let t = _mm_clmulepi64_si128(x0, k128, 0x00);
            let h = _mm_clmulepi64_si128(x0, k128, 0x11);
            x0 = _mm_xor_si128(y, _mm_xor_si128(t, h));
            buf = &buf[16..];
        }

        // Reduce 128-bit `x0` -> 64 bits -> 32 bits via Barrett reduction.
        // X(y) = lo64 + y^64 * hi64 === y^64 * (clmul(lo64, K_64) + hi64)
        let s = _mm_xor_si128(
            _mm_clmulepi64_si128(x0, k128, 0x10),
            _mm_srli_si128::<8>(x0),
        );
        // S(y) = S_0..32 + y^32 * S_32..96 === y^32 * (clmul(S_0..32, K_32) + S_32..96)
        let k32 = _mm_cvtsi64_si128(K_32 as i64);
        let mask32 = _mm_set_epi32(0, 0, 0, -1);
        let s_lo32 = _mm_and_si128(s, mask32);
        let t = _mm_xor_si128(
            _mm_clmulepi64_si128(s_lo32, k32, 0x00),
            _mm_srli_si128::<4>(s),
        );
        // Barrett: reduce 64-bit T(y) modulo Q(y): q = clmul(T_lo32, mu) & 0xFFFF_FFFF
        let barrett = _mm_set_epi64x(Q_POLY as i64, BARRETT_MU as i64);
        let t_lo32 = _mm_and_si128(t, mask32);
        let q = _mm_and_si128(_mm_clmulepi64_si128(t_lo32, barrett, 0x00), mask32);
        let p = _mm_clmulepi64_si128(q, barrett, 0x10);
        crc = _mm_extract_epi32::<1>(_mm_xor_si128(t, p)) as u32;
    }

    crc32_scalar(crc, buf)
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
fn crc32_arm_hw(mut crc: u32, mut data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};
    while data.len() >= 8 {
        let v = u64::from_le_bytes(data[..8].try_into().unwrap());
        crc = unsafe { __crc32d(crc, v) };
        data = &data[8..];
    }
    if data.len() >= 4 {
        let v = u32::from_le_bytes(data[..4].try_into().unwrap());
        crc = unsafe { __crc32w(crc, v) };
        data = &data[4..];
    }
    if data.len() >= 2 {
        let v = u16::from_le_bytes(data[..2].try_into().unwrap());
        crc = unsafe { __crc32h(crc, v) };
        data = &data[2..];
    }
    if let Some(&b) = data.first() {
        crc = unsafe { __crc32b(crc, b) };
    }
    crc
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
fn crc32_scalar(mut crc: u32, data: &[u8]) -> u32 {
    let mut buf = data;
    while buf.len() >= 16 {
        let a = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let b = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let c = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let d = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        buf = &buf[16..];
        let first = fold8(crc ^ a, b);
        crc = fold8(first ^ c, d);
    }
    while buf.len() >= 8 {
        let a = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let b = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        buf = &buf[8..];
        crc = fold8(crc ^ a, b);
    }
    for &byte in buf {
        let index = ((crc ^ byte as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ STEP[0][index];
    }
    crc
}

/// Fold one little-endian word pair `(lo, hi)` into the register: eight
/// bytes absorbed through the eight tables with no two lookups dependent
/// on each other.
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
fn fold8(lo_mix: u32, hi: u32) -> u32 {
    STEP[7][(lo_mix & 0xFF) as usize]
        ^ STEP[6][((lo_mix >> 8) & 0xFF) as usize]
        ^ STEP[5][((lo_mix >> 16) & 0xFF) as usize]
        ^ STEP[4][((lo_mix >> 24) & 0xFF) as usize]
        ^ STEP[3][(hi & 0xFF) as usize]
        ^ STEP[2][((hi >> 8) & 0xFF) as usize]
        ^ STEP[1][((hi >> 16) & 0xFF) as usize]
        ^ STEP[0][((hi >> 24) & 0xFF) as usize]
}

/// CRC-32 calculator for streaming operations.
#[derive(Debug, Clone, Default)]
pub struct Crc32Calculator {
    crc: u32,
}

impl Crc32Calculator {
    /// Create a new CRC-32 calculator.
    pub fn new() -> Self {
        Self { crc: INIT }
    }

    /// Update with additional data.
    pub fn update(&mut self, data: &[u8]) {
        self.crc = crc32_update(self.crc, data);
    }

    /// Get the final CRC-32 value.
    pub fn finish(self) -> u32 {
        self.crc ^ INIT
    }

    /// Reset the calculator.
    pub fn reset(&mut self) {
        self.crc = INIT;
    }

    /// Get current CRC value without finalizing.
    pub fn current(&self) -> u32 {
        self.crc ^ INIT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_empty() {
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn test_crc32_known() {
        // Test vector from PNG spec
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
    }

    #[test]
    fn test_crc32_streaming() {
        let mut calc = Crc32Calculator::new();
        calc.update(b"123");
        calc.update(b"456");
        calc.update(b"789");
        assert_eq!(calc.finish(), 0xCBF43926);
    }

    #[test]
    fn test_crc32_update_consistency() {
        let full = crc32(b"Hello, World!");

        let mut partial = 0xFFFFFFFF;
        partial = crc32_update(partial, b"Hello, ");
        partial = crc32_update(partial, b"World!");

        assert_eq!(partial ^ 0xFFFFFFFF, full);
    }

    #[test]
    fn test_crc32_various_inputs() {
        assert_eq!(crc32(b"a"), 0xE8B7BE43);
        assert_eq!(crc32(b"ab"), 0x9E83486D);
        assert_eq!(crc32(b"abc"), 0x352441C2);
        assert_eq!(crc32(b"abcd"), 0xED82CD11);
    }

    /// Slice-by-8 only reads eight bytes at a time, so every length around a
    /// word boundary is a place it can be wrong, and a wrong CRC here is a
    /// corrupt pack that verifies. Seven is all tail; eight is one whole
    /// slice; nine is one slice and one byte.
    #[test]
    fn test_crc32_around_the_slice_boundary() {
        assert_eq!(crc32(&[b'c'; 7]), 0x8EA9DC7D);
        assert_eq!(crc32(&[b'd'; 8]), 0x01798D55);
        assert_eq!(crc32(&[b'd'; 9]), 0x83DD963A);
        assert_eq!(crc32(&[b'a'; 1000]), 0x9A38DA03);
        assert_eq!(crc32(&[b'b'; 4096]), 0x41A6F66B);
        let mut pangram = alloc::vec::Vec::new();
        for _ in 0..40 {
            pangram.extend_from_slice(b"The quick brown fox jumps over the lazy dog. ");
        }
        assert_eq!(crc32(&pangram), 0x6495C3E6);
    }

    /// Splitting a buffer anywhere must give the same answer as not splitting
    /// it. A pack reader depends on this when it hashes a record and then
    /// the rest of the payload.
    #[test]
    fn test_crc32_splits_anywhere() {
        let data: alloc::vec::Vec<u8> = (0..1000u32)
            .map(|i| (i.wrapping_mul(31) >> 3) as u8)
            .collect();
        let full = crc32(&data);
        for split in [1usize, 7, 8, 9, 15, 16, 63, 64, 511, 512, 999] {
            let mut c = 0xFFFF_FFFF;
            c = crc32_update(c, &data[..split]);
            c = crc32_update(c, &data[split..]);
            assert_eq!(c ^ 0xFFFF_FFFF, full, "split at {split}");
        }
    }

    /// The bit-at-a-time recurrence the specification states, computed
    /// without any table. The table and the wide folds must agree with it
    /// on every input, not just on the published check value: a table
    /// built wrong fails here for every length whose bytes hit the bad
    /// entry, while "123456789" alone can hide that.
    #[test]
    fn the_tables_agree_with_the_spec_recurrence() {
        fn spec_crc(data: &[u8]) -> u32 {
            let mut crc = INIT;
            for &byte in data {
                crc ^= byte as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ POLY
                    } else {
                        crc >> 1
                    };
                }
            }
            crc ^ INIT
        }
        let shapes: [&[u8]; 6] = [
            b"",
            b"a",
            b"123456789",
            &[0xFF; 17],
            &[0x00, 0xFF, 0x00, 0xFF, 0x55, 0xAA],
            b"The quick brown fox jumps over the lazy dog",
        ];
        for shape in shapes {
            assert_eq!(crc32(shape), spec_crc(shape), "len {}", shape.len());
        }
    }

    /// A checksum that panics on arbitrary bytes is a crash every
    /// corrupted file can trigger; Err is fine, panic is not.
    #[cfg(feature = "std")]
    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: alloc::vec::Vec<(&str, alloc::vec::Vec<u8>)> = alloc::vec![
            ("empty", alloc::vec![]),
            ("check", b"123456789".to_vec()),
            ("long", alloc::vec![0xA5; 5000]),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "crc32", |data| {
            let _ = crc32(data);
            let mut calc = Crc32Calculator::new();
            if data.len() > 3 {
                calc.update(&data[..3]);
                calc.update(&data[3..]);
                let _ = calc.finish();
            }
        });
    }

    #[test]
    fn simd_and_scalar_match_spec_across_all_lengths() {
        let mut buf = alloc::vec![0u8; 65_536 + 17];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i.wrapping_mul(73) ^ (i >> 5)) as u8;
        }
        for len in (0usize..=300).chain([511, 512, 513, 1000, 4096, 16384, 65536, 65553]) {
            let slice = &buf[..len];
            let scalar = crc32_update(INIT, slice) ^ INIT;
            assert_eq!(scalar, crc32_scalar(INIT, slice) ^ INIT, "len={len}");
            if len <= 512 {
                let mut bit_crc = INIT;
                for &byte in slice {
                    bit_crc ^= byte as u32;
                    for _ in 0..8 {
                        bit_crc = if bit_crc & 1 != 0 {
                            (bit_crc >> 1) ^ POLY
                        } else {
                            bit_crc >> 1
                        };
                    }
                }
                assert_eq!(scalar, bit_crc ^ INIT, "spec len={len}");
            }
        }
    }
}
