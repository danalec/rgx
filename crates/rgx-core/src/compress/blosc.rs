// SPDX-License-Identifier: AGPL-3.0-only

//! c-blosc v2 frame decoder (16-byte header, block offset table, optional per-element byte
//! unshuffle with AVX2/SSE2/NEON/SWAR kernels, and blosclz/LZ4/Snappy/zlib/zstd block codecs).

use super::cap::{Bounded, OutputCap, UNLIMITED};
use super::error::{CompressError, CompressResult};
use super::lz4::Lz4Decoder;
use super::snappy::SnappyDecoder;
use super::zlib::ZlibDecoder;
use super::zstd::ZstdDecoder;
use alloc::vec::Vec;

const HEADER: usize = 16;
const VERSION: u8 = 2;
const DOSHUFFLE: u8 = 0x01;
const MEMCPYED: u8 = 0x02;
const DOBITSHUFFLE: u8 = 0x04;
const DONT_SPLIT: u8 = 0x10;
const CODEC_MASK: u8 = 0xe0;
const CODEC_SHIFT: u32 = 5;
const MAX_SPLITS: usize = 16;
const MIN_SPLIT: usize = 128;

/// Frame-header codec ID (note: wire codes 0..=4 differ from c-blosc's C API enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    BloscLz,
    Lz4,
    Snappy,
    Zlib,
    Zstd,
}

impl Codec {
    /// Parse a Blosc frame flag codec code (`0` blosclz, `1` lz4/lz4hc, `2` snappy, `3` zlib, `4` zstd).
    pub fn from_code(code: u8) -> Option<Codec> {
        match code {
            0 => Some(Codec::BloscLz),
            1 => Some(Codec::Lz4),
            2 => Some(Codec::Snappy),
            3 => Some(Codec::Zlib),
            4 => Some(Codec::Zstd),
            _ => None,
        }
    }

    /// Canonical Zarr manifest codec name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Codec::BloscLz => "blosclz",
            Codec::Lz4 => "lz4",
            Codec::Snappy => "snappy",
            Codec::Zlib => "zlib",
            Codec::Zstd => "zstd",
        }
    }
}

/// Blosc frame decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct BloscDecoder {
    _priv: (),
}

impl BloscDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self { _priv: () }
    }

    pub fn decode(&self, data: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_bounded(data, UNLIMITED).map(|b| b.bytes)
    }

    /// Decode one Blosc frame, stopping at `limit` emitted bytes.
    pub fn decode_bounded(&self, data: &[u8], limit: u64) -> CompressResult<Bounded> {
        let mut cap = OutputCap::new(limit);
        self.decompress(data, &mut cap)
    }

    /// Inspect the frame's codec header field.
    pub fn codec(&self, data: &[u8]) -> CompressResult<Codec> {
        let header = data.get(..HEADER).ok_or(CompressError::UnexpectedEof)?;
        let code = (header[2] & CODEC_MASK) >> CODEC_SHIFT;
        Codec::from_code(code).ok_or_else(|| unknown_codec(code))
    }

    /// Decode one Blosc frame against a shared [`OutputCap`].
    pub fn decompress(&self, data: &[u8], cap: &mut OutputCap) -> CompressResult<Bounded> {
        let limit = cap.limit();
        let initial_rem = usize::try_from(cap.remaining()).unwrap_or(usize::MAX);
        let mut out: Vec<u8> = Vec::new();
        let mut reserved = false;
        let (declared, stopped) = self.decompress_with(data, cap, &mut |total_hint, chunk| {
            if !reserved {
                if let Some(hint) = total_hint {
                    out.reserve(hint.min(initial_rem).min(4 * 1024 * 1024));
                }
                reserved = true;
            }
            out.extend_from_slice(chunk);
            true
        })?;
        if stopped {
            Ok(Bounded::stopped(out, declared, limit))
        } else {
            Ok(Bounded::complete(out, declared, limit))
        }
    }

    /// Stream decoded blocks to `on_chunk` without buffering the whole frame.
    ///
    /// Returns `Ok(true)` if the entire frame was emitted, or `Ok(false)` if
    /// `cap` or `on_chunk` stopped streaming early.
    pub fn decompress_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        data: &[u8],
        cap: &mut OutputCap,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        let mut halted = false;
        let (_declared, stopped) = self.decompress_with(data, cap, &mut |_, chunk| {
            if !on_chunk(chunk) {
                halted = true;
                false
            } else {
                true
            }
        })?;
        Ok(!stopped && !halted)
    }

    fn decompress_with<F: FnMut(Option<usize>, &[u8]) -> bool>(
        &self,
        data: &[u8],
        cap: &mut OutputCap,
        on_chunk: &mut F,
    ) -> CompressResult<(Option<u64>, bool)> {
        let header = data.get(..HEADER).ok_or(CompressError::UnexpectedEof)?;
        if header[0] != VERSION {
            return Err(CompressError::Unsupported(
                "the blosc frame has a version this reader does not know",
            ));
        }
        let flags = header[2];
        let typesize = usize::from(header[3]);
        let nbytes = le32(header, 4)? as usize;
        let blocksize = le32(header, 8)? as usize;
        if flags & DOBITSHUFFLE != 0 {
            return Err(CompressError::Unsupported(
                "the blosc frame shuffles the bits, which is not decoded here",
            ));
        }
        if typesize == 0 || blocksize == 0 {
            return Err(CompressError::InvalidFormat(
                "the blosc frame has no element size or no block",
            ));
        }
        let codec = Codec::from_code((flags & CODEC_MASK) >> CODEC_SHIFT)
            .ok_or_else(|| unknown_codec((flags & CODEC_MASK) >> CODEC_SHIFT))?;
        let declared = Some(nbytes as u64);
        let mut scratch: Vec<u8> = Vec::new();

        if flags & MEMCPYED != 0 {
            let end = HEADER
                .checked_add(nbytes)
                .ok_or(CompressError::UnexpectedEof)?;
            let bytes = data.get(HEADER..end).ok_or(CompressError::UnexpectedEof)?;
            if !cap.take(nbytes as u64) {
                return Ok((declared, true));
            }
            if flags & DOSHUFFLE != 0 && typesize > 1 {
                scratch.resize(nbytes, 0);
                unshuffle_into(bytes, &mut scratch, typesize);
                let _ = on_chunk(Some(nbytes), &scratch);
            } else {
                let _ = on_chunk(Some(nbytes), bytes);
            }
            return Ok((declared, false));
        }

        let nblocks = nbytes.div_ceil(blocksize);
        let mut chunk: Vec<u8> = Vec::new();
        for block in 0..nblocks {
            let off_pos = block
                .checked_mul(4)
                .and_then(|o| HEADER.checked_add(o))
                .ok_or(CompressError::UnexpectedEof)?;
            let start = le32(data, off_pos)? as usize;
            let leftover = block + 1 == nblocks && !nbytes.is_multiple_of(blocksize);
            let bsize = if leftover {
                nbytes % blocksize
            } else {
                blocksize
            };
            let pieces = if flags & DONT_SPLIT == 0
                && typesize <= MAX_SPLITS
                && bsize.is_multiple_of(typesize)
                && bsize / typesize >= MIN_SPLIT
                && !leftover
            {
                typesize
            } else {
                1
            };
            let piece_size = bsize / pieces;
            let mut at = start;
            let prealloc = bsize
                .min(usize::try_from(cap.remaining()).unwrap_or(usize::MAX))
                .min(4 * 1024 * 1024);
            chunk.clear();
            chunk.reserve(prealloc);
            for _ in 0..pieces {
                let cbytes = le32(data, at)? as usize;
                at = at.checked_add(4).ok_or(CompressError::UnexpectedEof)?;
                let pay_end = at.checked_add(cbytes).ok_or(CompressError::UnexpectedEof)?;
                let payload = data.get(at..pay_end).ok_or(CompressError::UnexpectedEof)?;
                at = pay_end;
                if cbytes == piece_size {
                    if !cap.take(piece_size as u64) {
                        return Ok((declared, true));
                    }
                    chunk.extend_from_slice(payload);
                    continue;
                }
                let budget = cap.remaining();
                let room = budget.min(piece_size as u64);
                let mut inner = OutputCap::new(room);
                let piece = decode_piece(codec, payload, &mut inner)?;
                if piece.capped {
                    if budget < piece_size as u64 {
                        return Ok((declared, true));
                    }
                    return Err(CompressError::CorruptedData(
                        "the piece of a blosc block holds more than the frame says",
                    ));
                }
                let piece = piece.bytes;
                if piece.len() != piece_size {
                    return Err(CompressError::CorruptedData(
                        "the piece of a blosc block does not hold what the frame says",
                    ));
                }
                if !cap.take(piece.len() as u64) {
                    return Ok((declared, true));
                }
                chunk.extend_from_slice(&piece);
            }
            let emit = if flags & DOSHUFFLE != 0 && typesize > 1 {
                scratch.resize(chunk.len(), 0);
                unshuffle_into(&chunk, &mut scratch, typesize);
                scratch.as_slice()
            } else {
                chunk.as_slice()
            };
            if !on_chunk(Some(nbytes), emit) {
                return Ok((declared, true));
            }
        }
        Ok((declared, false))
    }
}

fn decode_piece(codec: Codec, payload: &[u8], cap: &mut OutputCap) -> CompressResult<Bounded> {
    match codec {
        Codec::BloscLz => blosclz::decompress(payload, cap),
        Codec::Lz4 => Lz4Decoder::new().decompress(payload, cap),
        Codec::Snappy => SnappyDecoder::new().decompress(payload, cap),
        Codec::Zlib => ZlibDecoder::new()
            .decode_bounded(payload, cap.limit())
            .map_err(|e| CompressError::DecompressionFailed(e.message)),
        Codec::Zstd => ZstdDecoder::new().decode_bounded(payload, cap.limit()),
    }
}

fn unknown_codec(code: u8) -> CompressError {
    CompressError::UnsupportedFormat(format!(
        "blosc: the frame names codec {code}, which is not one of the format's codecs"
    ))
}

mod blosclz {
    use super::super::cap::{Bounded, OutputCap};
    use super::super::error::{CompressError, CompressResult};
    use alloc::vec::Vec;

    const FAR_OFS: usize = 31 << 8;
    const FAR_DISTANCE: usize = 8191;

    pub fn decompress(data: &[u8], cap: &mut OutputCap) -> CompressResult<Bounded> {
        let limit = cap.limit();
        let mut out: Vec<u8> = Vec::new();
        let Some(&first) = data.first() else {
            return Err(CompressError::UnexpectedEof);
        };
        // Bit 5 of the initial control byte is a format marker; low 5 bits hold literal count - 1.
        let mut ctrl = u32::from(first & 31);
        let mut at = 1usize;
        loop {
            if ctrl >= 32 {
                let mut length = u64::from((ctrl >> 5) - 1);
                let ofs = usize::from((ctrl & 31) as u8) << 8;
                if length == 6 {
                    loop {
                        let code = *data.get(at).ok_or(CompressError::UnexpectedEof)?;
                        at += 1;
                        length += u64::from(code);
                        if code != 255 {
                            break;
                        }
                    }
                }
                let code = *data.get(at).ok_or(CompressError::UnexpectedEof)?;
                at += 1;
                length += 3;
                let mut back = ofs + usize::from(code) + 1;
                if code == 255 && ofs == FAR_OFS {
                    let hi = *data.get(at).ok_or(CompressError::UnexpectedEof)?;
                    let lo = *data.get(at + 1).ok_or(CompressError::UnexpectedEof)?;
                    at += 2;
                    back = (usize::from(hi) << 8) + usize::from(lo) + FAR_DISTANCE + 1;
                }
                let length = usize::try_from(length).map_err(|_| {
                    CompressError::CorruptedData(
                        "the blosclz block copies more bytes than a frame holds",
                    )
                })?;
                if back == 0 || back > out.len() {
                    return Err(CompressError::CorruptedData(
                        "the blosclz block copies from before it begins",
                    ));
                }
                if at >= data.len() {
                    break;
                }
                let next = u32::from(data[at]);
                at += 1;
                if !cap.take(length as u64) {
                    return Ok(Bounded::stopped(out, None, limit));
                }
                copy_back(&mut out, back, length);
                ctrl = next;
            } else {
                let count = ctrl as usize + 1;
                let end = at.checked_add(count).ok_or(CompressError::UnexpectedEof)?;
                let bytes = data.get(at..end).ok_or(CompressError::UnexpectedEof)?;
                at = end;
                if !cap.take(count as u64) {
                    return Ok(Bounded::stopped(out, None, limit));
                }
                out.extend_from_slice(bytes);
                if at >= data.len() {
                    break;
                }
                ctrl = u32::from(data[at]);
                at += 1;
            }
        }
        Ok(Bounded::complete(out, None, limit))
    }

    #[inline]
    fn copy_back(out: &mut Vec<u8>, back: usize, length: usize) {
        super::super::copy_match_fast(out, back, length);
    }
}

#[cfg(test)]
fn unshuffle(block: &mut [u8], typesize: usize) {
    let mut out = vec![0u8; block.len()];
    unshuffle_into(block, &mut out, typesize);
    block.copy_from_slice(&out);
}

fn unshuffle_into(src: &[u8], dst: &mut [u8], typesize: usize) {
    debug_assert_eq!(src.len(), dst.len());
    let count = src.len() / typesize;
    let filled = count * typesize;
    if filled < src.len() {
        dst[filled..].copy_from_slice(&src[filled..]);
    }

    let done = {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if count >= 32 && crate::detect::avx2() {
                // SAFETY: guarded by `crate::detect::avx2()`.
                let n = unsafe { unshuffle_avx2(src, dst, typesize, count) };
                if n + 16 <= count {
                    unshuffle_sse2_from(src, dst, typesize, count, n)
                } else {
                    n
                }
            } else {
                unshuffle_sse2_from(src, dst, typesize, count, 0)
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            unshuffle_neon(src, dst, typesize, count)
        }
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "aarch64"
        )))]
        {
            unshuffle_swar(src, dst, typesize, count)
        }
    };

    for i in done..count {
        for j in 0..typesize {
            dst[i * typesize + j] = src[j * count + i];
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn unshuffle_avx2(src: &[u8], dst: &mut [u8], typesize: usize, count: usize) -> usize {
    use core::arch::x86_64::*;

    let mut i = 0usize;
    match typesize {
        2 => {
            while i + 32 <= count {
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = _mm256_loadu_si256(sp.add(i).cast::<__m256i>());
                    let p1 = _mm256_loadu_si256(sp.add(count + i).cast::<__m256i>());
                    let lo = _mm256_unpacklo_epi8(p0, p1);
                    let hi = _mm256_unpackhi_epi8(p0, p1);
                    let out0 = _mm256_permute2x128_si256::<0x20>(lo, hi);
                    let out1 = _mm256_permute2x128_si256::<0x31>(lo, hi);
                    let dp = dst.as_mut_ptr().add(i * 2);
                    _mm256_storeu_si256(dp.cast::<__m256i>(), out0);
                    _mm256_storeu_si256(dp.add(32).cast::<__m256i>(), out1);
                }
                i += 32;
            }
        }
        4 => {
            while i + 32 <= count {
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = _mm256_loadu_si256(sp.add(i).cast::<__m256i>());
                    let p1 = _mm256_loadu_si256(sp.add(count + i).cast::<__m256i>());
                    let p2 = _mm256_loadu_si256(sp.add(2 * count + i).cast::<__m256i>());
                    let p3 = _mm256_loadu_si256(sp.add(3 * count + i).cast::<__m256i>());

                    let lo01 = _mm256_unpacklo_epi8(p0, p1);
                    let hi01 = _mm256_unpackhi_epi8(p0, p1);
                    let lo23 = _mm256_unpacklo_epi8(p2, p3);
                    let hi23 = _mm256_unpackhi_epi8(p2, p3);

                    let q0 = _mm256_unpacklo_epi16(lo01, lo23);
                    let q1 = _mm256_unpackhi_epi16(lo01, lo23);
                    let q2 = _mm256_unpacklo_epi16(hi01, hi23);
                    let q3 = _mm256_unpackhi_epi16(hi01, hi23);

                    let dp = dst.as_mut_ptr().add(i * 4);
                    _mm256_storeu_si256(
                        dp.cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x20>(q0, q1),
                    );
                    _mm256_storeu_si256(
                        dp.add(32).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x20>(q2, q3),
                    );
                    _mm256_storeu_si256(
                        dp.add(64).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x31>(q0, q1),
                    );
                    _mm256_storeu_si256(
                        dp.add(96).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x31>(q2, q3),
                    );
                }
                i += 32;
            }
        }
        8 => {
            while i + 32 <= count {
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = _mm256_loadu_si256(sp.add(i).cast::<__m256i>());
                    let p1 = _mm256_loadu_si256(sp.add(count + i).cast::<__m256i>());
                    let p2 = _mm256_loadu_si256(sp.add(2 * count + i).cast::<__m256i>());
                    let p3 = _mm256_loadu_si256(sp.add(3 * count + i).cast::<__m256i>());
                    let p4 = _mm256_loadu_si256(sp.add(4 * count + i).cast::<__m256i>());
                    let p5 = _mm256_loadu_si256(sp.add(5 * count + i).cast::<__m256i>());
                    let p6 = _mm256_loadu_si256(sp.add(6 * count + i).cast::<__m256i>());
                    let p7 = _mm256_loadu_si256(sp.add(7 * count + i).cast::<__m256i>());

                    let a01l = _mm256_unpacklo_epi8(p0, p1);
                    let a23l = _mm256_unpacklo_epi8(p2, p3);
                    let a45l = _mm256_unpacklo_epi8(p4, p5);
                    let a67l = _mm256_unpacklo_epi8(p6, p7);

                    let b03l = _mm256_unpacklo_epi16(a01l, a23l);
                    let b03h = _mm256_unpackhi_epi16(a01l, a23l);
                    let b47l = _mm256_unpacklo_epi16(a45l, a67l);
                    let b47h = _mm256_unpackhi_epi16(a45l, a67l);

                    let r0 = _mm256_unpacklo_epi32(b03l, b47l);
                    let r1 = _mm256_unpackhi_epi32(b03l, b47l);
                    let r2 = _mm256_unpacklo_epi32(b03h, b47h);
                    let r3 = _mm256_unpackhi_epi32(b03h, b47h);

                    let a01h = _mm256_unpackhi_epi8(p0, p1);
                    let a23h = _mm256_unpackhi_epi8(p2, p3);
                    let a45h = _mm256_unpackhi_epi8(p4, p5);
                    let a67h = _mm256_unpackhi_epi8(p6, p7);

                    let c03l = _mm256_unpacklo_epi16(a01h, a23h);
                    let c03h = _mm256_unpackhi_epi16(a01h, a23h);
                    let c47l = _mm256_unpacklo_epi16(a45h, a67h);
                    let c47h = _mm256_unpackhi_epi16(a45h, a67h);

                    let r4 = _mm256_unpacklo_epi32(c03l, c47l);
                    let r5 = _mm256_unpackhi_epi32(c03l, c47l);
                    let r6 = _mm256_unpacklo_epi32(c03h, c47h);
                    let r7 = _mm256_unpackhi_epi32(c03h, c47h);

                    let dp = dst.as_mut_ptr().add(i * 8);
                    _mm256_storeu_si256(
                        dp.cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x20>(r0, r1),
                    );
                    _mm256_storeu_si256(
                        dp.add(32).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x20>(r2, r3),
                    );
                    _mm256_storeu_si256(
                        dp.add(64).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x20>(r4, r5),
                    );
                    _mm256_storeu_si256(
                        dp.add(96).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x20>(r6, r7),
                    );
                    _mm256_storeu_si256(
                        dp.add(128).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x31>(r0, r1),
                    );
                    _mm256_storeu_si256(
                        dp.add(160).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x31>(r2, r3),
                    );
                    _mm256_storeu_si256(
                        dp.add(192).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x31>(r4, r5),
                    );
                    _mm256_storeu_si256(
                        dp.add(224).cast::<__m256i>(),
                        _mm256_permute2x128_si256::<0x31>(r6, r7),
                    );
                }
                i += 32;
            }
        }
        _ => {}
    }
    i
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn unshuffle_sse2_from(
    src: &[u8],
    dst: &mut [u8],
    typesize: usize,
    count: usize,
    mut i: usize,
) -> usize {
    use core::arch::x86_64::*;

    match typesize {
        2 => {
            while i + 16 <= count {
                // SAFETY: `p0..p0+16`, `p1..p1+16`, and `dst+i*2..dst+i*2+32` are in bounds.
                unsafe {
                    let p0 = _mm_loadu_si128(src.as_ptr().add(i).cast::<__m128i>());
                    let p1 = _mm_loadu_si128(src.as_ptr().add(count + i).cast::<__m128i>());
                    let lo = _mm_unpacklo_epi8(p0, p1);
                    let hi = _mm_unpackhi_epi8(p0, p1);
                    let dp = dst.as_mut_ptr().add(i * 2);
                    _mm_storeu_si128(dp.cast::<__m128i>(), lo);
                    _mm_storeu_si128(dp.add(16).cast::<__m128i>(), hi);
                }
                i += 16;
            }
        }
        4 => {
            while i + 16 <= count {
                // SAFETY: all 4 planes (`j * count + i..+16`) and 64 bytes of `dst` are in bounds.
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = _mm_loadu_si128(sp.add(i).cast::<__m128i>());
                    let p1 = _mm_loadu_si128(sp.add(count + i).cast::<__m128i>());
                    let p2 = _mm_loadu_si128(sp.add(2 * count + i).cast::<__m128i>());
                    let p3 = _mm_loadu_si128(sp.add(3 * count + i).cast::<__m128i>());

                    let lo01 = _mm_unpacklo_epi8(p0, p1);
                    let hi01 = _mm_unpackhi_epi8(p0, p1);
                    let lo23 = _mm_unpacklo_epi8(p2, p3);
                    let hi23 = _mm_unpackhi_epi8(p2, p3);

                    let dp = dst.as_mut_ptr().add(i * 4);
                    _mm_storeu_si128(dp.cast::<__m128i>(), _mm_unpacklo_epi16(lo01, lo23));
                    _mm_storeu_si128(dp.add(16).cast::<__m128i>(), _mm_unpackhi_epi16(lo01, lo23));
                    _mm_storeu_si128(dp.add(32).cast::<__m128i>(), _mm_unpacklo_epi16(hi01, hi23));
                    _mm_storeu_si128(dp.add(48).cast::<__m128i>(), _mm_unpackhi_epi16(hi01, hi23));
                }
                i += 16;
            }
        }
        8 => {
            while i + 16 <= count {
                // SAFETY: all 8 planes (`j * count + i..+16`) and 128 bytes of `dst` are in bounds.
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = _mm_loadu_si128(sp.add(i).cast::<__m128i>());
                    let p1 = _mm_loadu_si128(sp.add(count + i).cast::<__m128i>());
                    let p2 = _mm_loadu_si128(sp.add(2 * count + i).cast::<__m128i>());
                    let p3 = _mm_loadu_si128(sp.add(3 * count + i).cast::<__m128i>());
                    let p4 = _mm_loadu_si128(sp.add(4 * count + i).cast::<__m128i>());
                    let p5 = _mm_loadu_si128(sp.add(5 * count + i).cast::<__m128i>());
                    let p6 = _mm_loadu_si128(sp.add(6 * count + i).cast::<__m128i>());
                    let p7 = _mm_loadu_si128(sp.add(7 * count + i).cast::<__m128i>());

                    let a01 = _mm_unpacklo_epi8(p0, p1);
                    let a23 = _mm_unpacklo_epi8(p2, p3);
                    let a45 = _mm_unpacklo_epi8(p4, p5);
                    let a67 = _mm_unpacklo_epi8(p6, p7);

                    let b03l = _mm_unpacklo_epi16(a01, a23);
                    let b03h = _mm_unpackhi_epi16(a01, a23);
                    let b47l = _mm_unpacklo_epi16(a45, a67);
                    let b47h = _mm_unpackhi_epi16(a45, a67);

                    let dp = dst.as_mut_ptr().add(i * 8);
                    _mm_storeu_si128(dp.cast::<__m128i>(), _mm_unpacklo_epi32(b03l, b47l));
                    _mm_storeu_si128(dp.add(16).cast::<__m128i>(), _mm_unpackhi_epi32(b03l, b47l));
                    _mm_storeu_si128(dp.add(32).cast::<__m128i>(), _mm_unpacklo_epi32(b03h, b47h));
                    _mm_storeu_si128(dp.add(48).cast::<__m128i>(), _mm_unpackhi_epi32(b03h, b47h));

                    let a01h = _mm_unpackhi_epi8(p0, p1);
                    let a23h = _mm_unpackhi_epi8(p2, p3);
                    let a45h = _mm_unpackhi_epi8(p4, p5);
                    let a67h = _mm_unpackhi_epi8(p6, p7);

                    let c03l = _mm_unpacklo_epi16(a01h, a23h);
                    let c03h = _mm_unpackhi_epi16(a01h, a23h);
                    let c47l = _mm_unpacklo_epi16(a45h, a67h);
                    let c47h = _mm_unpackhi_epi16(a45h, a67h);

                    _mm_storeu_si128(dp.add(64).cast::<__m128i>(), _mm_unpacklo_epi32(c03l, c47l));
                    _mm_storeu_si128(dp.add(80).cast::<__m128i>(), _mm_unpackhi_epi32(c03l, c47l));
                    _mm_storeu_si128(dp.add(96).cast::<__m128i>(), _mm_unpacklo_epi32(c03h, c47h));
                    _mm_storeu_si128(
                        dp.add(112).cast::<__m128i>(),
                        _mm_unpackhi_epi32(c03h, c47h),
                    );
                }
                i += 16;
            }
        }
        _ => {}
    }
    i
}

#[cfg(target_arch = "aarch64")]
fn unshuffle_neon(src: &[u8], dst: &mut [u8], typesize: usize, count: usize) -> usize {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    match typesize {
        2 => {
            while i + 16 <= count {
                // SAFETY: 16 bytes per plane and 32 bytes of `dst` are in bounds.
                unsafe {
                    let p0 = vld1q_u8(src.as_ptr().add(i));
                    let p1 = vld1q_u8(src.as_ptr().add(count + i));
                    let dp = dst.as_mut_ptr().add(i * 2);
                    vst1q_u8(dp, vzip1q_u8(p0, p1));
                    vst1q_u8(dp.add(16), vzip2q_u8(p0, p1));
                }
                i += 16;
            }
        }
        4 => {
            while i + 16 <= count {
                // SAFETY: 16 bytes per plane and 64 bytes of `dst` are in bounds.
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = vld1q_u8(sp.add(i));
                    let p1 = vld1q_u8(sp.add(count + i));
                    let p2 = vld1q_u8(sp.add(2 * count + i));
                    let p3 = vld1q_u8(sp.add(3 * count + i));

                    let lo01 = vreinterpretq_u16_u8(vzip1q_u8(p0, p1));
                    let hi01 = vreinterpretq_u16_u8(vzip2q_u8(p0, p1));
                    let lo23 = vreinterpretq_u16_u8(vzip1q_u8(p2, p3));
                    let hi23 = vreinterpretq_u16_u8(vzip2q_u8(p2, p3));

                    let dp = dst.as_mut_ptr().add(i * 4);
                    vst1q_u8(dp, vreinterpretq_u8_u16(vzip1q_u16(lo01, lo23)));
                    vst1q_u8(dp.add(16), vreinterpretq_u8_u16(vzip2q_u16(lo01, lo23)));
                    vst1q_u8(dp.add(32), vreinterpretq_u8_u16(vzip1q_u16(hi01, hi23)));
                    vst1q_u8(dp.add(48), vreinterpretq_u8_u16(vzip2q_u16(hi01, hi23)));
                }
                i += 16;
            }
        }
        8 => {
            while i + 16 <= count {
                // SAFETY: 16 bytes per plane and 128 bytes of `dst` are in bounds.
                unsafe {
                    let sp = src.as_ptr();
                    let p0 = vld1q_u8(sp.add(i));
                    let p1 = vld1q_u8(sp.add(count + i));
                    let p2 = vld1q_u8(sp.add(2 * count + i));
                    let p3 = vld1q_u8(sp.add(3 * count + i));
                    let p4 = vld1q_u8(sp.add(4 * count + i));
                    let p5 = vld1q_u8(sp.add(5 * count + i));
                    let p6 = vld1q_u8(sp.add(6 * count + i));
                    let p7 = vld1q_u8(sp.add(7 * count + i));

                    let a01l = vreinterpretq_u16_u8(vzip1q_u8(p0, p1));
                    let a23l = vreinterpretq_u16_u8(vzip1q_u8(p2, p3));
                    let a45l = vreinterpretq_u16_u8(vzip1q_u8(p4, p5));
                    let a67l = vreinterpretq_u16_u8(vzip1q_u8(p6, p7));

                    let b03l = vreinterpretq_u32_u16(vzip1q_u16(a01l, a23l));
                    let b03h = vreinterpretq_u32_u16(vzip2q_u16(a01l, a23l));
                    let b47l = vreinterpretq_u32_u16(vzip1q_u16(a45l, a67l));
                    let b47h = vreinterpretq_u32_u16(vzip2q_u16(a45l, a67l));

                    let dp = dst.as_mut_ptr().add(i * 8);
                    vst1q_u8(dp, vreinterpretq_u8_u32(vzip1q_u32(b03l, b47l)));
                    vst1q_u8(dp.add(16), vreinterpretq_u8_u32(vzip2q_u32(b03l, b47l)));
                    vst1q_u8(dp.add(32), vreinterpretq_u8_u32(vzip1q_u32(b03h, b47h)));
                    vst1q_u8(dp.add(48), vreinterpretq_u8_u32(vzip2q_u32(b03h, b47h)));

                    let a01h = vreinterpretq_u16_u8(vzip2q_u8(p0, p1));
                    let a23h = vreinterpretq_u16_u8(vzip2q_u8(p2, p3));
                    let a45h = vreinterpretq_u16_u8(vzip2q_u8(p4, p5));
                    let a67h = vreinterpretq_u16_u8(vzip2q_u8(p6, p7));

                    let c03l = vreinterpretq_u32_u16(vzip1q_u16(a01h, a23h));
                    let c03h = vreinterpretq_u32_u16(vzip2q_u16(a01h, a23h));
                    let c47l = vreinterpretq_u32_u16(vzip1q_u16(a45h, a67h));
                    let c47h = vreinterpretq_u32_u16(vzip2q_u16(a45h, a67h));

                    vst1q_u8(dp.add(64), vreinterpretq_u8_u32(vzip1q_u32(c03l, c47l)));
                    vst1q_u8(dp.add(80), vreinterpretq_u8_u32(vzip2q_u32(c03l, c47l)));
                    vst1q_u8(dp.add(96), vreinterpretq_u8_u32(vzip1q_u32(c03h, c47h)));
                    vst1q_u8(dp.add(112), vreinterpretq_u8_u32(vzip2q_u32(c03h, c47h)));
                }
                i += 16;
            }
        }
        _ => {}
    }
    i
}

#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    target_arch = "aarch64"
)))]
fn unshuffle_swar(src: &[u8], dst: &mut [u8], typesize: usize, count: usize) -> usize {
    let mut i = 0usize;
    if typesize == 4 {
        while i + 4 <= count {
            for k in 0..4 {
                let w = u32::from_le_bytes([
                    src[i + k],
                    src[count + i + k],
                    src[2 * count + i + k],
                    src[3 * count + i + k],
                ]);
                dst[(i + k) * 4..(i + k + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
            i += 4;
        }
    }
    i
}

fn le32(data: &[u8], at: usize) -> CompressResult<u32> {
    let end = at.checked_add(4).ok_or(CompressError::UnexpectedEof)?;
    let bytes = data.get(at..end).ok_or(CompressError::UnexpectedEof)?;
    Ok(u32::from(bytes[0])
        | u32::from(bytes[1]) << 8
        | u32::from(bytes[2]) << 16
        | u32::from(bytes[3]) << 24)
}

#[cfg(all(test, feature = "blosc"))]
mod tests {
    use super::*;
    use alloc::vec;

    fn frame(payload: &[u8], nbytes: usize, typesize: usize, blocksize: usize) -> Vec<u8> {
        frame_of(payload, nbytes, typesize, blocksize, 1)
    }

    fn frame_of(
        payload: &[u8],
        nbytes: usize,
        typesize: usize,
        blocksize: usize,
        codec: u8,
    ) -> Vec<u8> {
        let mut out = vec![0u8; HEADER + 8 + payload.len()];
        out[0] = VERSION;
        out[2] = (codec << CODEC_SHIFT) | DONT_SPLIT;
        out[3] = typesize as u8;
        out[4..8].copy_from_slice(&(nbytes as u32).to_le_bytes());
        out[8..12].copy_from_slice(&(blocksize as u32).to_le_bytes());
        let total = out.len() as u32;
        out[12..16].copy_from_slice(&total.to_le_bytes());
        out[16..20].copy_from_slice(&((HEADER + 4) as u32).to_le_bytes());
        out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[HEADER + 8..].copy_from_slice(payload);
        out
    }

    #[test]
    fn a_frame_of_literals_decodes_to_them() {
        let payload = [0x30, b'a', b'b', b'c'];
        let frame = frame(&payload, 3, 1, 3);
        let out = BloscDecoder::new().decode(&frame).unwrap();
        assert_eq!(out, b"abc");
    }

    /// An LZ4 block of literals only.
    fn literals_block(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8];
        if bytes.len() < 15 {
            out[0] = (bytes.len() as u8) << 4;
        } else {
            out[0] = 0xf0;
            let mut rest = bytes.len() - 15;
            while rest >= 255 {
                out.push(255);
                rest -= 255;
            }
            out.push(rest as u8);
        }
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn a_block_big_enough_is_split_into_pieces() {
        let typesize = 8usize;
        let elements = 256usize;
        let nbytes = typesize * elements;
        let data: Vec<u8> = (0..nbytes).map(|i| (i % 251) as u8).collect();
        let mut shuffled = vec![0u8; nbytes];
        for j in 0..typesize {
            for i in 0..elements {
                shuffled[j * elements + i] = data[i * typesize + j];
            }
        }
        let piece_size = nbytes / typesize;
        let mut block = Vec::new();
        for piece in 0..typesize {
            let literals = &shuffled[piece * piece_size..(piece + 1) * piece_size];
            let bytes = literals_block(literals);
            block.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            block.extend_from_slice(&bytes);
        }
        let mut frame = vec![0u8; HEADER + 4 + block.len()];
        frame[0] = VERSION;
        frame[2] = (1 << CODEC_SHIFT) | DOSHUFFLE;
        frame[3] = typesize as u8;
        frame[4..8].copy_from_slice(&(nbytes as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&(nbytes as u32).to_le_bytes());
        let total = frame.len() as u32;
        frame[12..16].copy_from_slice(&total.to_le_bytes());
        frame[16..20].copy_from_slice(&((HEADER + 4) as u32).to_le_bytes());
        frame[HEADER + 4..].copy_from_slice(&block);
        let out = BloscDecoder::new().decode(&frame).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn the_codec_the_frame_names_is_reported() {
        let payload = [0x30, b'a', b'b', b'c'];
        let frame = frame(&payload, 3, 1, 3);
        assert_eq!(BloscDecoder::new().codec(&frame).unwrap(), Codec::Lz4);
    }

    #[test]
    fn the_codec_codes_are_the_frames_own() {
        assert_eq!(Codec::from_code(0), Some(Codec::BloscLz));
        assert_eq!(Codec::from_code(1), Some(Codec::Lz4));
        assert_eq!(Codec::from_code(2), Some(Codec::Snappy));
        assert_eq!(Codec::from_code(3), Some(Codec::Zlib));
        assert_eq!(Codec::from_code(4), Some(Codec::Zstd));
        assert_eq!(Codec::from_code(5), None);
    }

    #[test]
    fn a_frame_naming_the_codec_that_does_not_exist_is_refused_by_its_number() {
        let payload = [0x30, b'a', b'b', b'c'];
        let mut frame = frame(&payload, 3, 1, 3);
        frame[2] = (5 << CODEC_SHIFT) | DONT_SPLIT;
        let err = BloscDecoder::new().decode(&frame).unwrap_err();
        let CompressError::UnsupportedFormat(msg) = &err else {
            panic!("expected the refusal to name the codec, got {err:?}");
        };
        assert!(msg.contains('5'), "{msg}");
    }

    #[test]
    fn a_frame_of_another_version_is_refused() {
        let payload = [0x30, b'a', b'b', b'c'];
        let mut frame = frame(&payload, 3, 1, 3);
        frame[0] = 3;
        let err = BloscDecoder::new().decode(&frame).unwrap_err();
        assert!(matches!(err, CompressError::Unsupported(_)), "{err:?}");
    }

    #[test]
    fn unshuffle_simd_matches_scalar_oracle() {
        for typesize in 1usize..=16 {
            for count in [
                0usize, 1, 3, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 97, 257,
            ] {
                for extra in [0usize, if typesize > 1 { 1 } else { 0 }] {
                    let len = count * typesize + extra;
                    let src: Vec<u8> = (0..len)
                        .map(|i| (i.wrapping_mul(37) ^ (i >> 3)) as u8)
                        .collect();
                    let mut got = vec![0u8; len];
                    unshuffle_into(&src, &mut got, typesize);

                    let mut expected = vec![0u8; len];
                    for i in 0..count {
                        for j in 0..typesize {
                            expected[i * typesize + j] = src[j * count + i];
                        }
                    }
                    let filled = count * typesize;
                    expected[filled..].copy_from_slice(&src[filled..]);
                    assert_eq!(
                        got, expected,
                        "typesize={typesize} count={count} extra={extra}"
                    );

                    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                    if matches!(typesize, 2 | 4 | 8) {
                        let mut sse_out = vec![0u8; len];
                        sse_out[filled..].copy_from_slice(&src[filled..]);
                        let done = unshuffle_sse2_from(&src, &mut sse_out, typesize, count, 0);
                        for i in done..count {
                            for j in 0..typesize {
                                sse_out[i * typesize + j] = src[j * count + i];
                            }
                        }
                        assert_eq!(
                            sse_out, expected,
                            "sse2 typesize={typesize} count={count} extra={extra}"
                        );

                        if crate::detect::avx2() {
                            let mut avx_out = vec![0u8; len];
                            avx_out[filled..].copy_from_slice(&src[filled..]);
                            let done =
                                unsafe { unshuffle_avx2(&src, &mut avx_out, typesize, count) };
                            for i in done..count {
                                for j in 0..typesize {
                                    avx_out[i * typesize + j] = src[j * count + i];
                                }
                            }
                            assert_eq!(
                                avx_out, expected,
                                "avx2 typesize={typesize} count={count} extra={extra}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_shuffle_puts_the_bytes_of_each_element_back() {
        // Two elements of two bytes: the shuffled bytes are the first byte
        // of each element and then the second byte of each.
        let mut block = vec![1u8, 2, 3, 4];
        unshuffle(&mut block, 2);
        assert_eq!(block, vec![1, 3, 2, 4]);
    }

    #[test]
    fn the_bytes_of_a_partial_element_are_left_where_they_are() {
        // Three elements of two bytes and a half. The shuffled bytes are
        // the first byte of each element, then the second byte of each, and
        // the byte of the half element, which does not move.
        let mut block = vec![1u8, 3, 5, 2, 4, 6, 7];
        unshuffle(&mut block, 2);
        assert_eq!(block, vec![1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn a_frame_shorter_than_its_header_is_an_error() {
        let err = BloscDecoder::new().decode(&[0u8; 4]).unwrap_err();
        assert!(matches!(err, CompressError::UnexpectedEof), "{err:?}");
    }

    #[test]
    fn the_cap_stops_the_decode() {
        let payload = [0x40, b'a', b'b', b'c', b'd'];
        let frame = frame(&payload, 4, 1, 4);
        let out = BloscDecoder::new().decode_bounded(&frame, 2).unwrap();
        assert!(out.capped);
        assert!(out.bytes.is_empty());
    }

    /// The sixteen octets the header of each fixture carries, as numcodecs
    /// wrote them:
    ///
    /// ```python
    /// from numcodecs.blosc import Blosc
    /// import numpy as np
    /// Blosc(cname="blosclz", clevel=5, shuffle=Blosc.SHUFFLE, typesize=8)
    ///     .encode(np.arange(64, dtype="<f8").tobytes())
    /// ```
    ///
    /// The codec sits in the top three bits of the flags, the third octet.
    #[test]
    fn the_header_of_each_fixture_names_the_codec_the_frame_says() {
        let cases: [(&[u8], &[u8], Codec); 5] = [
            (
                include_bytes!("../../testdata/blosc_blosclz.bin"),
                b"\x02\x01\x11\x08\x00\x02\x00\x00\x00\x02\x00\x00\x72\x00\x00\x00",
                Codec::BloscLz,
            ),
            (
                include_bytes!("../../testdata/blosc_lz4.bin"),
                b"\x02\x01\x31\x08\x00\x02\x00\x00\x00\x02\x00\x00\x74\x00\x00\x00",
                Codec::Lz4,
            ),
            (
                include_bytes!("../../testdata/blosc_zlib.bin"),
                b"\x02\x01\x71\x08\x00\x02\x00\x00\x00\x02\x00\x00\x6c\x00\x00\x00",
                Codec::Zlib,
            ),
            (
                include_bytes!("../../testdata/blosc_zstd.bin"),
                b"\x02\x01\x91\x08\x00\x02\x00\x00\x00\x02\x00\x00\x74\x00\x00\x00",
                Codec::Zstd,
            ),
            (
                include_bytes!("../../testdata/blosc_snappy.bin"),
                b"\x02\x01\x51\x08\x00\x02\x00\x00\x00\x02\x00\x00\x7b\x00\x00\x00",
                Codec::Snappy,
            ),
        ];
        for (frame, header, codec) in cases {
            assert_eq!(&frame[..HEADER], header);
            assert_eq!(BloscDecoder::new().codec(frame).unwrap(), codec);
        }
    }

    #[test]
    fn a_frame_of_blosclz_decodes_to_the_bytes_it_holds() {
        let frame = include_bytes!("../../testdata/blosc_blosclz.bin");
        let expected = include_bytes!("../../testdata/blosc_blosclz.expected");
        let out = BloscDecoder::new().decode(frame).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_frame_of_lz4_decodes_to_the_bytes_it_holds() {
        let frame = include_bytes!("../../testdata/blosc_lz4.bin");
        let expected = include_bytes!("../../testdata/blosc_lz4.expected");
        let out = BloscDecoder::new().decode(frame).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_frame_of_snappy_decodes_to_the_bytes_it_holds() {
        let frame = include_bytes!("../../testdata/blosc_snappy.bin");
        let expected = include_bytes!("../../testdata/blosc_snappy.expected");
        let out = BloscDecoder::new().decode(frame).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_frame_of_zlib_decodes_to_the_bytes_it_holds() {
        let frame = include_bytes!("../../testdata/blosc_zlib.bin");
        let expected = include_bytes!("../../testdata/blosc_zlib.expected");
        let out = BloscDecoder::new().decode(frame).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_frame_of_zstd_decodes_to_the_bytes_it_holds() {
        let frame = include_bytes!("../../testdata/blosc_zstd.bin");
        let expected = include_bytes!("../../testdata/blosc_zstd.expected");
        let out = BloscDecoder::new().decode(frame).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_frame_of_snappy_decodes_to_the_bytes_its_piece_holds() {
        let piece = include_bytes!("../../testdata/snappy_lit.bin");
        let expected = include_bytes!("../../testdata/snappy_lit.expected");
        let frame = frame_of(piece, expected.len(), 1, expected.len(), 2);
        let out = BloscDecoder::new().decode(&frame).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }

    fn blosclz_literals(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let n = rest.len().min(32);
            let count = n as u8 - 1;
            let ctrl = if out.is_empty() { count | 0x20 } else { count };
            out.push(ctrl);
            out.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
        }
        out
    }

    #[test]
    fn a_blosclz_block_of_literals_decodes_to_them() {
        let block = blosclz_literals(b"abcd");
        let mut cap = OutputCap::unlimited();
        let out = blosclz::decompress(&block, &mut cap).unwrap();
        assert_eq!(out.bytes, b"abcd");
    }

    #[test]
    fn a_blosclz_block_copies_the_bytes_it_points_at() {
        let mut block = blosclz_literals(b"abcd");
        block.push(0x20); // length code 1, distance high 0
        block.push(0x03); // distance 4
        block.push(0x00); // trailing literal (c-blosc stops before a trailing copy)
        block.push(b'Z');
        let mut cap = OutputCap::unlimited();
        let out = blosclz::decompress(&block, &mut cap).unwrap();
        assert_eq!(out.bytes, b"abcdabcZ");
    }

    #[test]
    fn a_blosclz_block_repeats_the_byte_it_points_at() {
        let mut block = blosclz_literals(b"aaaa");
        block.push(0x20);
        block.push(0x00);
        block.push(0x00);
        block.push(b'Z');
        let mut cap = OutputCap::unlimited();
        let out = blosclz::decompress(&block, &mut cap).unwrap();
        assert_eq!(out.bytes, b"aaaaaaaZ");
    }

    #[test]
    fn a_blosclz_block_reaches_far() {
        let literals: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        let mut block = blosclz_literals(&literals);
        block.push(0x3f);
        block.push(0xff);
        block.push(0x00);
        block.push(0x00);
        block.push(0x00);
        block.push(b'Z');
        let mut cap = OutputCap::unlimited();
        let out = blosclz::decompress(&block, &mut cap).unwrap();
        let mut expected = literals.clone();
        expected.extend_from_slice(&literals[..3]);
        expected.push(b'Z');
        assert_eq!(out.bytes, expected);
    }

    #[test]
    fn a_blosclz_block_that_copies_from_before_it_begins_is_refused() {
        let block = [0x20u8, b'A', 0x20, 0x03, 0x00, b'Z'];
        let mut cap = OutputCap::unlimited();
        let err = blosclz::decompress(&block, &mut cap).unwrap_err();
        assert!(matches!(err, CompressError::CorruptedData(_)), "{err:?}");
    }
}
