// SPDX-License-Identifier: Apache-2.0

//! CRC-64/XZ, the check type `0x04` of the .xz container format.
//!
//! Independent reimplementation of the published CRC parameters, written
//! from the polynomial and the bit-at-a-time recurrence rather than from
//! any implementation's source. The register starts all-ones, bits are
//! mixed least-significant-first, and the result is complemented — which
//! is what distinguishes this variant from its neighbours.
//!
//! | parameter | value                           |
//! |-----------|---------------------------------|
//! | width     | 64                              |
//! | poly      | `0x42F0E1EBA9EA3693` (ECMA-182) |
//! | init      | `0xFFFFFFFFFFFFFFFF`            |
//! | refin     | true (LSB-first)                |
//! | refout    | true                            |
//! | xorout    | `0xFFFFFFFFFFFFFFFF`            |
//!
//! `check("123456789") = 0x995DC9BBDF1939FA`
//!
//! Two neighbours this must not drift into: CRC-64/ECMA-182 proper
//! (`init = 0`, MSB-first, `xorout = 0`, check `0x6C40DF5F0B497347`), and
//! the unnamed CRC you get by feeding the un-reflected polynomial to an
//! LSB-first loop (check `0xB86883E6FA710A9F`). The loop below works on
//! the reflected form `0xC96C5795D7870F42`, derived here from the normal
//! form rather than typed in.

/// The ECMA-182 polynomial in its normal (MSB-first) form.
const ECMA_182: u64 = 0x42F0_E1EB_A9EA_3693;

/// Reflected forms are what an LSB-first recurrence steps against.
const fn reflect64(value: u64) -> u64 {
    let mut out = 0u64;
    let mut i = 0;
    while i < 64 {
        out = (out << 1) | ((value >> i) & 1);
        i += 1;
    }
    out
}

/// ECMA-182 as the recurrence below consumes it.
const POLY: u64 = reflect64(ECMA_182);

// The one bug this module has had is the un-reflected polynomial here;
// pinning the expected value keeps a future edit honest.
const _: () = assert!(POLY == 0xC96C_5795_D787_0F42);

/// The register before any input, and its complement after.
const INIT: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// `STEP[k]` absorbs byte `k` of an 8-byte little-endian step: the
/// one-byte recurrence folded `k` more zero bytes deep. Eight input bytes
/// then cost eight independent lookups and seven XORs instead of eight
/// dependent lookup-shift rounds.
const STEP: [[u64; 256]; 8] = build_step();

const fn build_step() -> [[u64; 256]; 8] {
    let mut step = [[0u64; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u64;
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

/// Advance a reflected CRC-64/XZ state by `bits` zero bits modulo `POLY`.
#[cfg(target_arch = "x86_64")]
const fn step_zero_bits(mut state: u64, mut bits: u32) -> u64 {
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

/// Low 64 bits of reflected `Q(y) = 1 + y * POLY(y)` (bit 64 is implicitly 1).
#[cfg(target_arch = "x86_64")]
const Q_POLY_LO64: u64 = (POLY << 1) | 1;

/// `Q(y)^(-1) mod y^64` over GF(2), for Barrett reduction.
#[cfg(target_arch = "x86_64")]
const BARRETT_MU64: u64 = {
    let mut inv = 1u64;
    let mut i = 1u32;
    while i < 64 {
        let mut bit = 0u64;
        let mut j = 0u32;
        while j <= i {
            bit ^= ((Q_POLY_LO64 >> j) & 1) & ((inv >> (i - j)) & 1);
            j += 1;
        }
        if bit != 0 {
            inv |= 1u64 << i;
        }
        i += 1;
    }
    inv
};

#[cfg(target_arch = "x86_64")]
const K64_512: u64 = step_zero_bits(1, 512);
#[cfg(target_arch = "x86_64")]
const K64_448: u64 = step_zero_bits(1, 512 - 64);
#[cfg(target_arch = "x86_64")]
const K64_128: u64 = step_zero_bits(1, 128);
#[cfg(target_arch = "x86_64")]
const K64_64: u64 = step_zero_bits(1, 64);

/// Calculate the CRC-64/XZ of `data` (check type `0x04`).
///
/// # Example
///
/// ```
/// # use rgx_core::compress::xz::crc64::crc64;
/// assert_eq!(crc64(b"123456789"), 0x995D_C9BB_DF19_39FA);
/// ```
#[must_use]
pub fn crc64(data: &[u8]) -> u64 {
    crc64_update(0, data)
}

/// Incrementally update CRC-64/XZ with `data` (`crc64_update(0, data) == crc64(data)`).
#[must_use]
pub fn crc64_update(prev_crc: u64, data: &[u8]) -> u64 {
    let init = prev_crc ^ INIT;
    #[cfg(target_arch = "x86_64")]
    {
        if data.len() >= 64 && crate::detect::pclmulqdq() && crate::detect::sse4_1() {
            // SAFETY: CPU probe verified PCLMULQDQ and SSE4.1 support.
            return unsafe { crc64_pclmul(init, data) };
        }
    }
    crc64_scalar(init, data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq,sse4.1")]
unsafe fn crc64_pclmul(init: u64, data: &[u8]) -> u64 {
    use core::arch::x86_64::*;

    let mut buf = data;
    // SAFETY: caller guarantees `data.len() >= 64`.
    let (mut x0, mut x1, mut x2, mut x3) = unsafe {
        let p = buf.as_ptr();
        (
            _mm_loadu_si128(p.cast::<__m128i>()),
            _mm_loadu_si128(p.add(16).cast::<__m128i>()),
            _mm_loadu_si128(p.add(32).cast::<__m128i>()),
            _mm_loadu_si128(p.add(48).cast::<__m128i>()),
        )
    };
    x0 = _mm_xor_si128(x0, _mm_cvtsi64_si128(init as i64));
    buf = &buf[64..];

    let k512 = _mm_set_epi64x(K64_448 as i64, K64_512 as i64);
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

    let k128 = _mm_set_epi64x(K64_64 as i64, K64_128 as i64);
    let t0 = _mm_clmulepi64_si128(x0, k128, 0x00);
    let h0 = _mm_clmulepi64_si128(x0, k128, 0x11);
    x0 = _mm_xor_si128(x1, _mm_xor_si128(t0, h0));

    let t1 = _mm_clmulepi64_si128(x0, k128, 0x00);
    let h1 = _mm_clmulepi64_si128(x0, k128, 0x11);
    x0 = _mm_xor_si128(x2, _mm_xor_si128(t1, h1));

    let t2 = _mm_clmulepi64_si128(x0, k128, 0x00);
    let h2 = _mm_clmulepi64_si128(x0, k128, 0x11);
    x0 = _mm_xor_si128(x3, _mm_xor_si128(t2, h2));

    while buf.len() >= 16 {
        // SAFETY: `buf.len() >= 16`.
        let y = unsafe { _mm_loadu_si128(buf.as_ptr().cast::<__m128i>()) };
        let t = _mm_clmulepi64_si128(x0, k128, 0x00);
        let h = _mm_clmulepi64_si128(x0, k128, 0x11);
        x0 = _mm_xor_si128(y, _mm_xor_si128(t, h));
        buf = &buf[16..];
    }

    // Fold 128-bit X = lo64 + y^64 * hi64 -> S(y) = clmul(lo64, K64_64) + hi64
    let s = _mm_xor_si128(
        _mm_clmulepi64_si128(x0, k128, 0x10),
        _mm_srli_si128::<8>(x0),
    );
    // Barrett reduction modulo Q(y) = Q_POLY_LO64 + y^64:
    // q = lo64(clmul(s_lo64, BARRETT_MU64))
    // res = s_hi64 ^ hi64(clmul(q, Q_POLY_LO64)) ^ q
    let barrett = _mm_set_epi64x(Q_POLY_LO64 as i64, BARRETT_MU64 as i64);
    let q = _mm_clmulepi64_si128(s, barrett, 0x00);
    let p = _mm_clmulepi64_si128(q, barrett, 0x10);
    let s_hi = _mm_extract_epi64::<1>(s) as u64;
    let p_hi = _mm_extract_epi64::<1>(p) as u64;
    let q_lo = _mm_cvtsi128_si64(q) as u64;
    let crc = s_hi ^ p_hi ^ q_lo;

    crc64_scalar(crc, buf)
}

fn crc64_scalar(mut crc: u64, data: &[u8]) -> u64 {
    let mut buf = data;
    while buf.len() >= 8 {
        let block = u64::from_le_bytes(buf[..8].try_into().unwrap());
        buf = &buf[8..];
        crc ^= block;
        crc = fold8(crc);
    }
    for &b in buf {
        crc = (crc >> 8) ^ STEP[0][(crc as u8 ^ b) as usize];
    }
    !crc
}

/// Fold all eight bytes of a just-XORed little-endian word through the
/// eight tables, no two lookups dependent on each other.
fn fold8(mix: u64) -> u64 {
    STEP[7][(mix & 0xFF) as usize]
        ^ STEP[6][((mix >> 8) & 0xFF) as usize]
        ^ STEP[5][((mix >> 16) & 0xFF) as usize]
        ^ STEP[4][((mix >> 24) & 0xFF) as usize]
        ^ STEP[3][((mix >> 32) & 0xFF) as usize]
        ^ STEP[2][((mix >> 40) & 0xFF) as usize]
        ^ STEP[1][((mix >> 48) & 0xFF) as usize]
        ^ STEP[0][((mix >> 56) & 0xFF) as usize]
}

#[cfg(all(test, feature = "xz"))]
mod tests {
    use alloc::vec::Vec;

    use super::{POLY, crc64};

    /// Bit-at-a-time CRC-64/XZ, transcribed straight from the parameter model
    /// above, to cross-check the table-driven path.
    fn reference(data: &[u8]) -> u64 {
        let mut crc = 0xFFFF_FFFF_FFFF_FFFFu64;
        for &b in data {
            crc ^= u64::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ POLY
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[test]
    fn catalogue_check_value() {
        // CRC-64/XZ check value for the ASCII string "123456789".
        assert_eq!(crc64(b"123456789"), 0x995D_C9BB_DF19_39FA);
    }

    #[test]
    fn empty_input() {
        assert_eq!(crc64(b""), 0);
    }

    #[test]
    fn not_crc64_ecma182() {
        // CRC-64/ECMA-182 (init 0, MSB-first, xorout 0) is a different variant
        // of the same polynomial family and must not agree.
        assert_ne!(crc64(b"123456789"), 0x6C40_DF5F_0B49_7347);
    }

    #[test]
    fn not_the_bit_reversed_polynomial() {
        // The previous bug: the un-reflected ECMA-182 polynomial in an
        // LSB-first loop. Pinned so it cannot come back silently.
        assert_ne!(crc64(b"123456789"), 0xB868_83E6_FA71_0A9F);
    }

    #[test]
    fn matches_bitwise_reference() {
        let mut data = Vec::new();
        let mut x: u32 = 0x1234_5678;
        for _ in 0..4096 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            data.push((x >> 16) as u8);
        }
        for len in [
            0, 1, 2, 7, 8, 9, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1000, 4096,
        ] {
            assert_eq!(crc64(&data[..len]), reference(&data[..len]), "len {len}");
        }
        let big = alloc::vec![0x5Au8; 65_553];
        assert_eq!(crc64(&big), super::crc64_scalar(super::INIT, &big));
    }

    #[test]
    fn matches_real_xz_block_check() {
        // A real .xz stream written by liblzma with check type CRC64
        // (`xz --check=crc64`). Stream Flags say 0x04, and the 8 bytes at
        // offset 84 are the Block Check for the 105-byte plaintext below,
        // stored little-endian per the .xz format.
        const STREAM: &[u8] = &[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x04, 0xc0,
            0x33, 0x69, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x35, 0x84, 0x8d, 0x8a, 0xe0, 0x00, 0x68, 0x00, 0x2b, 0x5d, 0x00, 0x39, 0x19, 0xcb,
            0x72, 0x22, 0x16, 0x16, 0x6f, 0x95, 0x09, 0x3a, 0xa4, 0x23, 0x3f, 0xd1, 0xc4, 0x76,
            0xa3, 0xeb, 0xf1, 0xae, 0x6f, 0x3b, 0x92, 0xdd, 0xae, 0xc0, 0x63, 0x06, 0x2d, 0x9e,
            0x8a, 0x1b, 0x00, 0xec, 0x40, 0x59, 0x3a, 0xf1, 0x19, 0x18, 0x00, 0x00, 0x00, 0x00,
            0x8f, 0x61, 0x92, 0x10, 0x0f, 0x2a, 0xad, 0xbf, 0x00, 0x01, 0x4f, 0x69, 0x1d, 0x3f,
            0x09, 0x63, 0x1f, 0xb6, 0xf3, 0x7d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
        ];
        const PLAINTEXT: &[u8] = b"rgx xz CRC-64 known-answer vector.\n\
                                    rgx xz CRC-64 known-answer vector.\n\
                                    rgx xz CRC-64 known-answer vector.\n";

        assert_eq!(&STREAM[..6], b"\xfd7zXZ\x00", "stream magic");
        assert_eq!(STREAM[7], 0x04, "check type is CRC-64");

        let stored = u64::from_le_bytes(STREAM[84..92].try_into().unwrap());
        assert_eq!(crc64(PLAINTEXT), stored);
        assert_eq!(stored, 0xBFAD_2A0F_1092_618F);
    }

    /// A checksum that panics on arbitrary bytes is a crash every
    /// corrupted file can trigger; Err is fine, panic is not.
    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: Vec<(&str, Vec<u8>)> = alloc::vec![
            ("empty", alloc::vec![]),
            ("check", b"123456789".to_vec()),
            ("long", alloc::vec![0x5A; 4096]),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "crc64", |data| {
            let _ = crc64(data);
        });
    }
}
