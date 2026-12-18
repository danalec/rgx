// SPDX-License-Identifier: Apache-2.0

//! The zlib wrapper format (RFC 1950): a two-byte header, a DEFLATE
//! body, and a four-byte Adler-32 trailer.
//!
//! Independent reimplementation of the published framing, written from
//! the RFC rather than from any implementation's source: the CMF/FLG
//! header check (CM must be 8, the two bytes as a 16-bit value must be a
//! multiple of 31), the FDICT refusal, and the Adler-32 checksum the
//! trailer carries. The body is decoded by [`super::deflate`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::cap::Bounded;
use super::deflate::DeflateDecoder;
#[cfg(any(test, feature = "encoders"))]
use super::deflate::{CompressionLevel, DeflateEncoder};
use super::error::CompressError;

/// Adler-32 of `data`, as RFC 1950 defines it: two running sums, `a`
/// over the bytes and `b` over `a`, both modulo 65521, with `a` seeded
/// to 1 so an empty input hashes to 1.
#[inline]
pub(crate) fn adler32(data: &[u8]) -> u32 {
    adler32_update(1, data)
}

/// Incrementally update a packed Adler-32 checksum `(b << 16) | a` with `data`.
pub(crate) fn adler32_update(state: u32, data: &[u8]) -> u32 {
    let a = (state & 0xFFFF) % 65521;
    let b = (state >> 16) % 65521;
    #[cfg(target_arch = "x86_64")]
    {
        if data.len() >= 128 && crate::detect::avx512bw() {
            // SAFETY: CPU probe verified AVX-512BW (and AVX-512F) support.
            return unsafe { adler32_avx512_with(a, b, data) };
        }
        if data.len() >= 64 && crate::detect::avx2() {
            // SAFETY: CPU probe verified AVX2 support.
            return unsafe { adler32_avx2_with(a, b, data) };
        }
        if data.len() >= 32 && crate::detect::ssse3() {
            // SAFETY: CPU probe verified SSSE3 support.
            return unsafe { adler32_ssse3_with(a, b, data) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if data.len() >= 32 {
            // SAFETY: NEON is baseline on aarch64.
            return unsafe { adler32_neon_with(a, b, data) };
        }
    }
    adler32_scalar(a, b, data)
}

#[inline]
fn adler32_scalar(mut a: u32, mut b: u32, data: &[u8]) -> u32 {
    // 5552 is the largest run over which `b` cannot overflow u32 given
    // `a, b < 65521` on entry (255*n(n+1)/2 + (n+1)*65520 <= 2^32-1), so
    // the modulus only needs to run per chunk and over the tail.
    const CHUNK: usize = 5552;
    let mut rest = data;
    while rest.len() >= CHUNK {
        let (chunk, tail) = rest.split_at(CHUNK);
        rest = tail;
        for &byte in chunk {
            a = a.wrapping_add(byte as u32);
            b = b.wrapping_add(a);
        }
        a %= 65521;
        b %= 65521;
    }
    for &byte in rest {
        a = a.wrapping_add(byte as u32);
        b = b.wrapping_add(a);
    }
    a %= 65521;
    b %= 65521;

    (b << 16) | a
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn adler32_avx512_with(mut a: u32, mut b: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::*;

    const BASE: u64 = 65521;
    // 86 * 64 = 5504 <= 5552; max `_mm512_maddubs_epi16` pair is 255*(64+63) = 32385 <= i16::MAX,
    // and 86 iterations keep i32 weighted lanes (< 5.6e6) and u64 accumulators exact.
    const CHUNK: usize = 5504;
    const WEIGHTS: [i8; 64] = [
        64, 63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47, 46, 45, 44, 43, 42,
        41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19,
        18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
    ];

    let zero = _mm512_setzero_si512();
    let ones16 = _mm512_set1_epi16(1);
    let weights = unsafe { _mm512_loadu_si512(WEIGHTS.as_ptr().cast()) };

    let mut rest = data;

    while rest.len() >= 64 {
        let block_len = (rest.len() & !63).min(CHUNK);
        let iters = block_len / 64;
        let (block, tail) = rest.split_at(block_len);
        rest = tail;

        let mut vec_a = zero;
        let mut vec_a_acc = zero;
        let mut vec_b = zero;

        let mut p = block.as_ptr();
        for _ in 0..iters {
            // SAFETY: `p..p+64` is within `block`.
            let chunk = unsafe { _mm512_loadu_si512(p.cast()) };
            p = unsafe { p.add(64) };

            vec_a_acc = _mm512_add_epi64(vec_a_acc, vec_a);
            let sad = _mm512_sad_epu8(chunk, zero);
            vec_a = _mm512_add_epi64(vec_a, sad);

            let mad16 = _mm512_maddubs_epi16(chunk, weights);
            let mad32 = _mm512_madd_epi16(mad16, ones16);
            vec_b = _mm512_add_epi32(vec_b, mad32);
        }

        let delta_a = _mm512_reduce_add_epi64(vec_a) as u64;
        let sum_a_acc = _mm512_reduce_add_epi64(vec_a_acc) as u64;
        let sum_b = _mm512_reduce_add_epi32(vec_b) as u32 as u64;

        let new_b = b as u64 + (block_len as u64) * (a as u64) + sum_a_acc * 64 + sum_b;
        let new_a = a as u64 + delta_a;
        a = (new_a % BASE) as u32;
        b = (new_b % BASE) as u32;
    }

    adler32_scalar(a, b, rest)
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn adler32_avx2_with(mut a: u32, mut b: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::*;

    const BASE: u64 = 65521;
    // 173 * 32 = 5536 <= 5552, keeping weighted i16 sums (< 5.6e6) and u64 accumulators exact.
    const CHUNK: usize = 5536;

    let zero = _mm256_setzero_si256();
    let ones16 = _mm256_set1_epi16(1);
    let weights = _mm256_setr_epi8(
        32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10,
        9, 8, 7, 6, 5, 4, 3, 2, 1,
    );

    let mut rest = data;

    while rest.len() >= 32 {
        let block_len = (rest.len() & !31).min(CHUNK);
        let iters = block_len / 32;
        let (block, tail) = rest.split_at(block_len);
        rest = tail;

        let mut vec_a = zero;
        let mut vec_a_acc = zero;
        let mut vec_b = zero;

        let mut p = block.as_ptr();
        for _ in 0..iters {
            // SAFETY: `p..p+32` is within `block`.
            let chunk = unsafe { _mm256_loadu_si256(p.cast::<__m256i>()) };
            p = unsafe { p.add(32) };

            vec_a_acc = _mm256_add_epi64(vec_a_acc, vec_a);
            let sad = _mm256_sad_epu8(chunk, zero);
            vec_a = _mm256_add_epi64(vec_a, sad);

            let mad16 = _mm256_maddubs_epi16(chunk, weights);
            let mad32 = _mm256_madd_epi16(mad16, ones16);
            vec_b = _mm256_add_epi32(vec_b, mad32);
        }

        let mut tmp_a = [0u64; 4];
        let mut tmp_acc = [0u64; 4];
        let mut tmp_b = [0i32; 8];
        // SAFETY: aligned/unaligned store to stack arrays.
        unsafe {
            _mm256_storeu_si256(tmp_a.as_mut_ptr().cast::<__m256i>(), vec_a);
            _mm256_storeu_si256(tmp_acc.as_mut_ptr().cast::<__m256i>(), vec_a_acc);
            _mm256_storeu_si256(tmp_b.as_mut_ptr().cast::<__m256i>(), vec_b);
        }

        let delta_a = tmp_a[0] + tmp_a[1] + tmp_a[2] + tmp_a[3];
        let sum_a_acc = tmp_acc[0] + tmp_acc[1] + tmp_acc[2] + tmp_acc[3];
        let sum_b: u64 = tmp_b.iter().map(|&v| v as u32 as u64).sum();

        let new_b = b as u64 + (block_len as u64) * (a as u64) + sum_a_acc * 32 + sum_b;
        let new_a = a as u64 + delta_a;
        a = (new_a % BASE) as u32;
        b = (new_b % BASE) as u32;
    }

    adler32_scalar(a, b, rest)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn adler32_ssse3_with(mut a: u32, mut b: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::*;

    const BASE: u64 = 65521;
    // 347 * 16 = 5552 exact.
    const CHUNK: usize = 5552;

    let zero = _mm_setzero_si128();
    let ones16 = _mm_set1_epi16(1);
    let weights = _mm_setr_epi8(16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1);

    let mut rest = data;

    while rest.len() >= 16 {
        let block_len = (rest.len() & !15).min(CHUNK);
        let iters = block_len / 16;
        let (block, tail) = rest.split_at(block_len);
        rest = tail;

        let mut vec_a = zero;
        let mut vec_a_acc = zero;
        let mut vec_b = zero;

        let mut p = block.as_ptr();
        for _ in 0..iters {
            // SAFETY: `p..p+16` is within `block`.
            let chunk = unsafe { _mm_loadu_si128(p.cast::<__m128i>()) };
            p = unsafe { p.add(16) };

            vec_a_acc = _mm_add_epi64(vec_a_acc, vec_a);
            let sad = _mm_sad_epu8(chunk, zero);
            vec_a = _mm_add_epi64(vec_a, sad);

            let mad16 = _mm_maddubs_epi16(chunk, weights);
            let mad32 = _mm_madd_epi16(mad16, ones16);
            vec_b = _mm_add_epi32(vec_b, mad32);
        }

        let mut tmp_a = [0u64; 2];
        let mut tmp_acc = [0u64; 2];
        let mut tmp_b = [0i32; 4];
        // SAFETY: unaligned store to stack arrays.
        unsafe {
            _mm_storeu_si128(tmp_a.as_mut_ptr().cast::<__m128i>(), vec_a);
            _mm_storeu_si128(tmp_acc.as_mut_ptr().cast::<__m128i>(), vec_a_acc);
            _mm_storeu_si128(tmp_b.as_mut_ptr().cast::<__m128i>(), vec_b);
        }

        let delta_a = tmp_a[0] + tmp_a[1];
        let sum_a_acc = tmp_acc[0] + tmp_acc[1];
        let sum_b: u64 = tmp_b.iter().map(|&v| v as u32 as u64).sum();

        let new_b = b as u64 + (block_len as u64) * (a as u64) + sum_a_acc * 16 + sum_b;
        let new_a = a as u64 + delta_a;
        a = (new_a % BASE) as u32;
        b = (new_b % BASE) as u32;
    }

    adler32_scalar(a, b, rest)
}

#[cfg(target_arch = "aarch64")]
unsafe fn adler32_neon_with(mut a: u32, mut b: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::*;

    const BASE: u64 = 65521;
    const CHUNK: usize = 5552;
    let weights_bytes: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
    let w_lo = unsafe { vld1_u8(weights_bytes.as_ptr()) };
    let w_hi = unsafe { vld1_u8(weights_bytes.as_ptr().add(8)) };

    let mut rest = data;

    while rest.len() >= 16 {
        let block_len = (rest.len() & !15).min(CHUNK);
        let iters = block_len / 16;
        let (block, tail) = rest.split_at(block_len);
        rest = tail;

        let mut vec_a = unsafe { vdupq_n_u32(0) };
        let mut vec_a_acc = unsafe { vdupq_n_u32(0) };
        let mut sum_w = unsafe { vdupq_n_u32(0) };

        let mut p = block.as_ptr();
        for _ in 0..iters {
            let chunk = unsafe { vld1q_u8(p) };
            p = unsafe { p.add(16) };

            vec_a_acc = unsafe { vaddq_u32(vec_a_acc, vec_a) };
            vec_a = unsafe { vpadalq_u16(vec_a, vpaddlq_u8(chunk)) };

            let p_lo = unsafe { vmull_u8(vget_low_u8(chunk), w_lo) };
            let p_hi = unsafe { vmull_u8(vget_high_u8(chunk), w_hi) };
            sum_w = unsafe { vpadalq_u16(sum_w, vaddq_u16(p_lo, p_hi)) };
        }

        let delta_a = unsafe { vaddvq_u32(vec_a) } as u64;
        let sum_a_acc = unsafe { vaddvq_u32(vec_a_acc) } as u64;
        let sum_b = unsafe { vaddvq_u32(sum_w) } as u64;
        let new_b = b as u64 + (block_len as u64) * (a as u64) + sum_a_acc * 16 + sum_b;
        let new_a = a as u64 + delta_a;
        a = (new_a % BASE) as u32;
        b = (new_b % BASE) as u32;
    }

    adler32_scalar(a, b, rest)
}

#[derive(Debug, Clone)]
pub struct ZlibError {
    pub message: String,
}

impl fmt::Display for ZlibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZLIB error: {}", self.message)
    }
}

impl From<CompressError> for ZlibError {
    fn from(e: CompressError) -> Self {
        ZlibError {
            message: format!("DEFLATE error: {:?}", e),
        }
    }
}

pub type ZlibResult<T> = Result<T, ZlibError>;

impl core::error::Error for ZlibError {}

/// What the RFC 1950 header says. The decompressed size is not in there,
/// which is why the bounded decode has only a running ceiling to work
/// with.
#[derive(Debug, Clone, Copy)]
struct ZlibHeader {
    /// The FLEVEL field (bits 6-7 of FLG): a hint, not a constraint.
    #[allow(dead_code)]
    flevel: u8,
}

/// Parse and check CMF/FLG. Returns the header and the offset the
/// DEFLATE body starts at.
fn parse_header(data: &[u8]) -> ZlibResult<(ZlibHeader, usize)> {
    if data.len() < 2 {
        return Err(ZlibError {
            message: "Data too short for ZLIB".into(),
        });
    }
    let cmf = data[0];
    let flg = data[1];

    if cmf & 0x0F != 8 {
        return Err(ZlibError {
            message: format!("Unsupported compression method: {}", cmf & 0x0F),
        });
    }
    // FDICT set means a 4-byte dictionary id follows and the body is
    // compressed against a dictionary this decoder does not have.
    if flg & 0x20 != 0 {
        return Err(ZlibError {
            message: "ZLIB stream uses a preset dictionary".into(),
        });
    }
    if (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 {
        return Err(ZlibError {
            message: "Invalid ZLIB header checksum".into(),
        });
    }

    Ok((ZlibHeader { flevel: flg >> 6 }, 2))
}

#[cfg(any(test, feature = "encoders"))]
pub struct ZlibEncoder {
    level: CompressionLevel,
}

#[cfg(any(test, feature = "encoders"))]
impl ZlibEncoder {
    pub fn new() -> Self {
        Self::with_level(CompressionLevel::Default)
    }

    pub fn with_level(level: CompressionLevel) -> Self {
        Self { level }
    }

    /// CMF/FLG as the RFC composes them: CM = 8 (deflate), CINFO = 7
    /// (32 KiB window), FLEVEL from the compression level, and FCHECK
    /// chosen so the two bytes read as a 16-bit value are a multiple of
    /// 31.
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();

        let cmf: u8 = 0x78;
        let flevel: u8 = match self.level {
            CompressionLevel::None => 0,
            CompressionLevel::Fast => 1,
            CompressionLevel::Default => 2,
            CompressionLevel::Best => 3,
        };
        let flg_partial = (flevel << 6) as u16;
        let fcheck = (31 - ((cmf as u16 * 256 + flg_partial) % 31)) % 31;
        let flg: u8 = (flevel << 6) | (fcheck as u8);
        output.push(cmf);
        output.push(flg);

        let mut encoder = DeflateEncoder::with_level(self.level as u8);
        let compressed = encoder.encode(data);
        output.extend_from_slice(&compressed);

        let adler = adler32(data);
        output.extend_from_slice(&adler.to_be_bytes());

        output
    }
}

#[cfg(any(test, feature = "encoders"))]
impl Default for ZlibEncoder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ZlibDecoder;

impl ZlibDecoder {
    pub fn new() -> Self {
        Self
    }

    pub fn decode(&self, data: &[u8]) -> ZlibResult<Vec<u8>> {
        self.decode_bounded(data, super::cap::UNLIMITED)
            .map(|b| b.bytes)
    }

    /// Decode without expanding past `limit` bytes.
    ///
    /// RFC 1950 declares no uncompressed size, so there is nothing to refuse
    /// early from and the ceiling is the running one, in the deflate pass.
    /// A stream the cap stops comes back short and flagged, and its ADLER32
    /// is not checked: the checksum covers bytes the decode never saw.
    pub fn decode_bounded_with_consumed(
        &self,
        data: &[u8],
        limit: u64,
    ) -> ZlibResult<(Bounded, usize)> {
        if data.len() < 6 {
            return Err(ZlibError {
                message: "Data too short for ZLIB".into(),
            });
        }

        let (_, body_at) = parse_header(data)?;
        let deflate_data = &data[body_at..];

        let mut decoder = DeflateDecoder::new();
        let (decompressed, consumed_deflate) = decoder
            .decode_bounded_with_consumed(deflate_data, limit)
            .map_err(ZlibError::from)?;

        let total_consumed = body_at + consumed_deflate + 4;
        if total_consumed > data.len() {
            return Err(ZlibError {
                message: "Unexpected EOF in ZLIB stream".into(),
            });
        }

        if decompressed.capped {
            return Ok((decompressed, total_consumed));
        }

        let trailer_offset = body_at + consumed_deflate;
        let expected_adler = u32::from_be_bytes([
            data[trailer_offset],
            data[trailer_offset + 1],
            data[trailer_offset + 2],
            data[trailer_offset + 3],
        ]);

        let actual_adler = adler32(&decompressed.bytes);
        if actual_adler != expected_adler {
            return Err(ZlibError {
                message: format!(
                    "ADLER32 mismatch: expected {}, got {}",
                    expected_adler, actual_adler
                ),
            });
        }

        Ok((decompressed, total_consumed))
    }

    /// Decode a buffer that holds exactly one zlib stream: header, body,
    /// and the trailer as its last four bytes.
    pub fn decode_bounded(&self, data: &[u8], limit: u64) -> ZlibResult<Bounded> {
        if data.len() < 6 {
            return Err(ZlibError {
                message: "Data too short for ZLIB".into(),
            });
        }

        let (_, body_at) = parse_header(data)?;
        let deflate_data = &data[body_at..data.len() - 4];

        let mut decoder = DeflateDecoder::new();
        let decompressed = decoder
            .decode_bounded(deflate_data, limit)
            .map_err(ZlibError::from)?;

        if decompressed.capped {
            return Ok(decompressed);
        }

        let trailer_offset = data.len() - 4;
        let expected_adler = u32::from_be_bytes([
            data[trailer_offset],
            data[trailer_offset + 1],
            data[trailer_offset + 2],
            data[trailer_offset + 3],
        ]);

        let actual_adler = adler32(&decompressed.bytes);
        if actual_adler != expected_adler {
            return Err(ZlibError {
                message: format!(
                    "ADLER32 mismatch: expected {}, got {}",
                    expected_adler, actual_adler
                ),
            });
        }

        Ok(decompressed)
    }

    /// Stream decoded chunks through `on_chunk`, stopping cleanly when `on_chunk`
    /// returns `false` or `limit` bytes have been emitted. Returns
    /// `(stopped_early_or_capped, total_bytes_consumed)`.
    pub fn decode_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        data: &[u8],
        limit: u64,
        mut on_chunk: F,
    ) -> ZlibResult<(bool, usize)> {
        if data.len() < 6 {
            return Err(ZlibError {
                message: "Data too short for ZLIB".into(),
            });
        }
        let (_, body_at) = parse_header(data)?;
        let deflate_data = &data[body_at..];

        let mut adler = 1u32;
        let mut emitted = 0u64;
        let mut callback_stopped = false;
        let mut decoder = DeflateDecoder::new();
        let (stopped, consumed_deflate) = decoder
            .decode_stream(deflate_data, limit, &mut |chunk| {
                emitted += chunk.len() as u64;
                adler = adler32_update(adler, chunk);
                if !on_chunk(chunk) {
                    callback_stopped = true;
                    return false;
                }
                true
            })
            .map_err(ZlibError::from)?;

        let total_consumed = body_at + consumed_deflate + 4;
        if stopped || callback_stopped || decoder.capped() {
            return Ok((true, total_consumed.min(data.len())));
        }
        if total_consumed > data.len() {
            return Err(ZlibError {
                message: "Unexpected EOF in ZLIB stream".into(),
            });
        }
        let trailer_offset = body_at + consumed_deflate;
        let expected_adler = u32::from_be_bytes([
            data[trailer_offset],
            data[trailer_offset + 1],
            data[trailer_offset + 2],
            data[trailer_offset + 3],
        ]);
        if adler != expected_adler {
            return Err(ZlibError {
                message: format!("ADLER32 mismatch: expected {expected_adler}, got {adler}"),
            });
        }
        Ok((false, total_consumed))
    }
}

impl Default for ZlibDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, feature = "zlib"))]
mod tests {
    use super::*;

    #[test]
    fn test_zlib_empty() {
        let encoder = ZlibEncoder::new();
        let compressed = encoder.encode(b"");
        let decoder = ZlibDecoder::new();
        let decompressed = decoder.decode(&compressed).unwrap();
        assert!(decompressed.is_empty());
    }

    #[test]
    fn test_zlib_simple() {
        let data = b"Hello, World!";
        let encoder = ZlibEncoder::new();
        let compressed = encoder.encode(data);
        let decoder = ZlibDecoder::new();
        let decompressed = decoder.decode(&compressed).unwrap();
        assert_eq!(decompressed, data.as_slice());
    }

    #[test]
    fn test_zlib_levels() {
        let data = b"This is a test string for compression with repeated patterns.";

        for level in [
            CompressionLevel::Fast,
            CompressionLevel::Default,
            CompressionLevel::Best,
        ] {
            let encoder = ZlibEncoder::with_level(level);
            let compressed = encoder.encode(data);
            let decoder = ZlibDecoder::new();
            let decompressed = decoder.decode(&compressed).unwrap();
            assert_eq!(decompressed, data.as_slice());
        }
    }

    #[test]
    fn test_adler32() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"a"), 0x00620062);
        assert_eq!(adler32(b"abc"), 0x024D0127);
        assert_eq!(adler32(b"Hello, World!"), 0x1F9E046A);
    }

    /// Third-party vectors: zlib streams produced by CPython's zlib
    /// (default level) over empty/text/repetitive/binary payloads.
    #[test]
    fn test_zlib_third_party_vectors() {
        macro_rules! case {
            ($name:literal) => {{
                let compressed = include_bytes!(concat!("../../testdata/zlib_", $name, ".bin"));
                let expected = include_bytes!(concat!("../../testdata/zlib_", $name, ".expected"));
                let out = ZlibDecoder::new()
                    .decode(compressed)
                    .expect(concat!("zlib_", $name));
                assert_eq!(out, &expected[..], concat!("zlib_", $name));
            }};
        }
        case!("empty");
        case!("text");
        case!("repeat");
        case!("binary");
        case!("mixed");
    }

    /// RFC 1950 has no uncompressed size in its header, so the ceiling is
    /// the running one. A stream the cap stops is not an error: the prefix
    /// comes back flagged, and its ADLER32 is not checked, because the
    /// checksum covers bytes the decode never saw.
    #[test]
    fn decode_bounded_stops_at_the_cap() {
        let compressed = include_bytes!("../../testdata/zlib_repeat.bin");
        let expected = include_bytes!("../../testdata/zlib_repeat.expected");
        let b = ZlibDecoder::new()
            .decode_bounded(compressed, 1000)
            .expect("bounded");
        assert!(b.capped);
        assert_eq!(b.declared, None);
        assert!(b.bytes.len() <= 1000, "emitted {} bytes", b.bytes.len());
        assert_eq!(b.bytes, &expected[..b.bytes.len()], "not the real prefix");

        let whole = ZlibDecoder::new()
            .decode_bounded(compressed, expected.len() as u64)
            .expect("exact");
        assert!(!whole.capped);
        assert_eq!(whole.bytes, expected);
    }

    /// FDICT set means the body is compressed against a dictionary the
    /// stream only names by id. Decoding it against nothing would produce
    /// bytes and then blame the Adler-32; the header refuses it instead.
    #[test]
    fn a_preset_dictionary_is_refused() {
        // CMF=0x78, FLG with FDICT set (bit 5) and a valid FCHECK so the
        // two bytes still pass the RFC's multiple-of-31 check.
        let cmf = 0x78u8;
        let fdict = 0x20u8;
        let base = u16::from(cmf) * 256 + u16::from(fdict);
        let fcheck = (31 - (base % 31)) % 31;
        let flg = fdict | fcheck as u8;
        assert_eq!((u16::from(cmf) * 256 + u16::from(flg)) % 31, 0);
        assert_ne!(flg & 0x20, 0, "FDICT must be set for this test");

        let mut stream = alloc::vec![cmf, flg];
        stream.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]); // DICTID
        stream.extend_from_slice(&[0x03, 0x00]); // a tiny deflate tail
        stream.extend_from_slice(&0u32.to_be_bytes());
        let err = ZlibDecoder::new().decode(&stream).unwrap_err();
        assert!(
            err.message.contains("dictionary"),
            "unexpected error: {}",
            err.message
        );
    }

    /// A corrupt zlib stream is untrusted input: wrong method, wrong
    /// check, truncated body, or garbage after a valid header — none may
    /// panic.
    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: alloc::vec::Vec<(&str, alloc::vec::Vec<u8>)> = alloc::vec![
            ("empty", alloc::vec![]),
            ("one", alloc::vec![0x78]),
            ("good_head", alloc::vec![0x78, 0x9C]),
            ("short", alloc::vec![0x78, 0x9C, 0x01]),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "zlib", |data| {
            let _ = ZlibDecoder::new().decode(data);
            let _ = ZlibDecoder::new().decode_bounded(data, 64);
            let _ = ZlibDecoder::new().decode_bounded_with_consumed(data, 64);
        });
    }

    #[test]
    fn adler32_simd_matches_scalar_oracle() {
        let mut buf = alloc::vec![0u8; 12_500];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i.wrapping_mul(131) ^ (i >> 4)) as u8;
        }
        for len in [
            0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 1024, 5503, 5504, 5505, 5535,
            5536, 5537, 5551, 5552, 5553, 11008, 11072, 12000,
        ] {
            let slice = &buf[..len];
            let want = adler32_scalar(1, 0, slice);
            assert_eq!(adler32(slice), want, "pattern len={len}");
            #[cfg(target_arch = "x86_64")]
            {
                if crate::detect::avx512bw() {
                    assert_eq!(
                        unsafe { adler32_avx512_with(1, 0, slice) },
                        want,
                        "avx512 pattern len={len}"
                    );
                }
                if crate::detect::avx2() {
                    assert_eq!(
                        unsafe { adler32_avx2_with(1, 0, slice) },
                        want,
                        "avx2 pattern len={len}"
                    );
                }
                if crate::detect::ssse3() {
                    assert_eq!(
                        unsafe { adler32_ssse3_with(1, 0, slice) },
                        want,
                        "ssse3 pattern len={len}"
                    );
                }
            }
        }
        let max_bytes = alloc::vec![0xFFu8; 12_000];
        for (a0, b0) in [(1u32, 0u32), (65520, 65520), (12345, 54321)] {
            for len in [
                32usize, 64, 128, 5504, 5536, 5552, 5553, 11008, 11072, 12_000,
            ] {
                let slice = &max_bytes[..len];
                let want = adler32_scalar(a0, b0, slice);
                assert_eq!(
                    adler32_update((b0 << 16) | a0, slice),
                    want,
                    "0xff seed=({a0},{b0}) len={len}"
                );
                #[cfg(target_arch = "x86_64")]
                {
                    if crate::detect::avx512bw() {
                        assert_eq!(
                            unsafe { adler32_avx512_with(a0, b0, slice) },
                            want,
                            "avx512 0xff seed=({a0},{b0}) len={len}"
                        );
                    }
                    if crate::detect::avx2() {
                        assert_eq!(
                            unsafe { adler32_avx2_with(a0, b0, slice) },
                            want,
                            "avx2 0xff seed=({a0},{b0}) len={len}"
                        );
                    }
                    if crate::detect::ssse3() {
                        assert_eq!(
                            unsafe { adler32_ssse3_with(a0, b0, slice) },
                            want,
                            "ssse3 0xff seed=({a0},{b0}) len={len}"
                        );
                    }
                }
            }
        }
        let alt: alloc::vec::Vec<u8> = (0..6000)
            .map(|i| if i % 2 == 0 { 0xFF } else { 0x00 })
            .collect();
        assert_eq!(adler32(&alt), adler32_scalar(1, 0, &alt));
    }

    #[test]
    fn decode_stream_matches_buffered_and_stops_early() {
        let compressed = include_bytes!("../../testdata/zlib_repeat.bin");
        let expected = include_bytes!("../../testdata/zlib_repeat.expected");
        let mut out = alloc::vec::Vec::new();
        let (stopped, consumed) = ZlibDecoder::new()
            .decode_stream(compressed, super::super::cap::UNLIMITED, |c| {
                out.extend_from_slice(c);
                true
            })
            .expect("stream decode");
        assert!(!stopped);
        assert_eq!(consumed, compressed.len());
        assert_eq!(out, expected);

        let mut count = 0usize;
        let (early, _) = ZlibDecoder::new()
            .decode_stream(compressed, super::super::cap::UNLIMITED, |c| {
                count += c.len();
                false
            })
            .expect("early stop");
        assert!(early);
        assert!(count > 0 && count <= expected.len());
    }
}
