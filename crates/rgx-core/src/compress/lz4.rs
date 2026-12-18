// SPDX-License-Identifier: Apache-2.0

//! LZ4 — the block format (decoding and compression).
//!
//! Written from the published block format: a run of sequences, each opening
//! with a token whose high nibble is the length of the literals that follow
//! and whose low nibble is the length of the match minus four. The literals
//! come next, then the two-byte little-endian distance of the match, and the
//! match copies that many bytes from that distance back. A length of fifteen
//! means the real length follows in extra bytes of 255 and a remainder.
//!
//! **The frame wrapper is not read here.** A `.lz4` file is a frame around
//! this, and the frame is read by the archive crate's own decoder — the one
//! that replaced `lz4_flex` for the search path. What is here is the block,
//! because the blosc frame and the extraction cache are made of LZ4 blocks.
//!
//! Two properties of the format are worth naming, because each one is a way
//! to write a decoder that passes the easy cases and fails on real data:
//!
//! - **The distance is measured back from the write position**, not from the
//!   start of the output. Read as an absolute index, a stream decodes to the
//!   right length and the wrong bytes.
//! - **A match may overlap what it is producing.** That is the run-length
//!   case — one byte and then a copy of distance 1 — and a decoder that
//!   copies the source range in one go produces a short result instead of a
//!   repeated pattern.

use super::cap::{Bounded, OutputCap, UNLIMITED};
use super::error::{CompressError, CompressResult};
use alloc::vec::Vec;

/// LZ4 block decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct Lz4Decoder {
    _priv: (),
}

impl Lz4Decoder {
    /// Create a decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self { _priv: () }
    }

    /// Decode one block under an unlimited cap.
    pub fn decode(&self, data: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_bounded(data, UNLIMITED).map(|b| b.bytes)
    }

    /// Decode one block, stopping at `limit` emitted bytes.
    ///
    /// The block format declares no length: the sequences are the only thing
    /// that fills it, so the decode runs and is stopped by the cap as bytes
    /// leave it.
    pub fn decode_bounded(&self, data: &[u8], limit: u64) -> CompressResult<Bounded> {
        let mut cap = OutputCap::new(limit);
        self.decompress(data, &mut cap)
    }

    /// The decode itself, with a caller-supplied cap so a container can
    /// spend one budget across several blocks.
    pub fn decompress(&self, data: &[u8], cap: &mut OutputCap) -> CompressResult<Bounded> {
        let limit = cap.limit();
        let mut out: Vec<u8> = Vec::with_capacity(data.len().min(64 * 1024));
        if !self.decompress_into(data, &mut out, cap)? {
            return Ok(Bounded::stopped(out, None, limit));
        }
        Ok(Bounded::complete(out, None, limit))
    }

    /// Decode one independent block directly into `out`, returning
    /// `Ok(false)` when `cap` stops emission. Back-references are resolved
    /// strictly against bytes written during this call (`chunk_base..out.len()`).
    pub fn decompress_into(
        &self,
        data: &[u8],
        out: &mut Vec<u8>,
        cap: &mut OutputCap,
    ) -> CompressResult<bool> {
        decompress_from_base(data, out, out.len(), cap)
    }

    /// Decode one dependent (linked) block directly into `out`, allowing
    /// back-references up to 64 KiB across prior blocks in `out` (`0..out.len()`).
    pub fn decompress_linked_into(
        &self,
        data: &[u8],
        out: &mut Vec<u8>,
        cap: &mut OutputCap,
    ) -> CompressResult<bool> {
        decompress_from_base(data, out, 0, cap)
    }
}

fn decompress_from_base(
    data: &[u8],
    out: &mut Vec<u8>,
    chunk_base: usize,
    cap: &mut OutputCap,
) -> CompressResult<bool> {
    let mut p = 0usize;
    while p < data.len() {
        let token = data[p];
        p += 1;
        // The literals.
        let mut literals = usize::from(token >> 4);
        if literals == 15 {
            literals = literals.checked_add(extended_len(data, &mut p)?).ok_or(
                CompressError::CorruptedData("the length of a sequence does not fit in a usize"),
            )?;
        }
        let end = p
            .checked_add(literals)
            .ok_or(CompressError::UnexpectedEof)?;
        let bytes = data.get(p..end).ok_or(CompressError::UnexpectedEof)?;
        p = end;
        if !cap.take(literals as u64) {
            return Ok(false);
        }
        out.extend_from_slice(bytes);
        // The last sequence of a block is literals only.
        if p >= data.len() {
            break;
        }
        // The match: the distance, then the length.
        let offset = le16(data, &mut p)?;
        let mut length = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            length = length.checked_add(extended_len(data, &mut p)?).ok_or(
                CompressError::CorruptedData("the length of a sequence does not fit in a usize"),
            )?;
        }
        if !emit_copy(out, chunk_base, offset, length, cap)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The extra bytes of a length that does not fit in the token: 255 and 255
/// and so on, and then the remainder.
fn extended_len(data: &[u8], p: &mut usize) -> CompressResult<usize> {
    let mut total = 0usize;
    loop {
        let byte = *data.get(*p).ok_or(CompressError::UnexpectedEof)?;
        *p += 1;
        total = total
            .checked_add(usize::from(byte))
            .ok_or(CompressError::CorruptedData(
                "the length of a sequence does not fit in a usize",
            ))?;
        if byte != 255 {
            return Ok(total);
        }
    }
}

/// A little-endian 16-bit number.
fn le16(data: &[u8], p: &mut usize) -> CompressResult<usize> {
    let end = p.checked_add(2).ok_or(CompressError::UnexpectedEof)?;
    let bytes = data.get(*p..end).ok_or(CompressError::UnexpectedEof)?;
    *p = end;
    Ok(usize::from(bytes[0]) | usize::from(bytes[1]) << 8)
}

/// One back-reference. `Ok(false)` means the cap stopped the decode.
///
/// The copy is applied a byte at a time because the ranges overlap by
/// design: a distance of 1 with a length of sixty is a run, and it reads
/// bytes this copy is still producing. Copying the source range in one go
/// would borrow the output immutably while extending it and could only copy
/// the bytes that existed when the copy began.
#[inline]
fn emit_copy(
    out: &mut Vec<u8>,
    chunk_base: usize,
    off: usize,
    len: usize,
    cap: &mut OutputCap,
) -> CompressResult<bool> {
    let written = out.len() - chunk_base;
    if off == 0 || off > written {
        return Err(CompressError::CorruptedData(
            "copy reaches before the start of the output",
        ));
    }
    if !cap.take(len as u64) {
        return Ok(false);
    }
    super::copy_match_fast(out, off, len);
    Ok(true)
}

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;
const MAX_DISTANCE: usize = 65_535;
const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;

#[inline]
fn hash4(data: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize
}

#[inline]
fn write_ext_len(out: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    out.push(extra as u8);
}

#[inline]
fn emit_trailing_literals(out: &mut Vec<u8>, literals: &[u8]) {
    if literals.is_empty() {
        return;
    }
    let lit_len = literals.len();
    let nibble = lit_len.min(15) as u8;
    out.push(nibble << 4);
    if lit_len >= 15 {
        write_ext_len(out, lit_len - 15);
    }
    out.extend_from_slice(literals);
}

/// Compress `input` into a standard LZ4 raw block (`#![no_std]` + `alloc`, zero `unsafe`).
#[must_use]
pub fn compress_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    compress_block_into(input, &mut out);
    out
}

/// Append the compressed LZ4 raw block of `input` into `out`.
pub fn compress_block_into(input: &[u8], out: &mut Vec<u8>) {
    if input.is_empty() {
        return;
    }
    if input.len() < MF_LIMIT {
        emit_trailing_literals(out, input);
        return;
    }

    let mut table = [u32::MAX; HASH_SIZE];
    table[hash4(input, 0)] = 0;
    let limit = input.len() - LAST_LITERALS;
    let mf_stop = input.len() - MF_LIMIT;
    let mut anchor = 0usize;
    let mut ip = 1usize;
    let mut find_match_attempts = 1usize << 6;

    while ip <= mf_stop {
        let step = find_match_attempts >> 6;
        let h = hash4(input, ip);
        let cand = table[h];
        table[h] = ip as u32;

        let matched = if cand != u32::MAX {
            let cand = cand as usize;
            let dist = ip.saturating_sub(cand);
            (1..=MAX_DISTANCE).contains(&dist) && input[cand..cand + 4] == input[ip..ip + 4]
        } else {
            false
        };

        if !matched {
            ip += step;
            find_match_attempts += 1;
            continue;
        }

        find_match_attempts = 1usize << 6;
        let cand = cand as usize;
        let max_extra = limit - (ip + MIN_MATCH);
        let mlen = MIN_MATCH
            + super::match_len_swar(
                &input[cand + MIN_MATCH..cand + MIN_MATCH + max_extra],
                &input[ip + MIN_MATCH..limit],
            );

        let lit_len = ip - anchor;
        let ml_enc = mlen - MIN_MATCH;
        let offset = (ip - cand) as u16;
        let lit_nibble = lit_len.min(15) as u8;
        let ml_nibble = ml_enc.min(15) as u8;

        out.push((lit_nibble << 4) | ml_nibble);
        if lit_len >= 15 {
            write_ext_len(out, lit_len - 15);
        }
        out.extend_from_slice(&input[anchor..ip]);
        out.extend_from_slice(&offset.to_le_bytes());
        if ml_enc >= 15 {
            write_ext_len(out, ml_enc - 15);
        }

        ip += mlen;
        anchor = ip;
        if ip <= mf_stop && ip >= 2 {
            let h_prev = hash4(input, ip - 2);
            table[h_prev] = (ip - 2) as u32;
        }
    }

    emit_trailing_literals(out, &input[anchor..]);
}

/// Compress `input` into a 4-byte little-endian uncompressed-length prefix
/// followed by a raw LZ4 block (`lz4_flex::block::compress_prepend_size` wire format).
#[must_use]
pub fn compress_prepend_size(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + input.len() / 2);
    let len_u32 = u32::try_from(input.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len_u32.to_le_bytes());
    compress_block_into(input, &mut out);
    out
}

/// Decompress a 4-byte little-endian uncompressed-length prefixed LZ4 block.
pub fn decompress_size_prepended(input: &[u8]) -> CompressResult<Vec<u8>> {
    let header = input.get(..4).ok_or(CompressError::UnexpectedEof)?;
    let expected = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let payload = &input[4..];
    if expected == 0 && payload.is_empty() {
        return Ok(Vec::new());
    }
    let decoded = Lz4Decoder::new().decode_bounded(payload, expected as u64)?;
    if decoded.capped || decoded.bytes.len() != expected {
        return Err(CompressError::CorruptedData(
            "lz4 uncompressed size header disagrees with decoded length",
        ));
    }
    Ok(decoded.bytes)
}

#[cfg(all(test, feature = "lz4"))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn literals_alone_decode_to_themselves() {
        // One token, three literals, and no match: the last sequence of a
        // block is literals only.
        let out = Lz4Decoder::new().decode(&[0x30, b'a', b'b', b'c']).unwrap();
        assert_eq!(out, b"abc");
    }

    #[test]
    fn a_run_of_one_byte_repeats() {
        // A literal and then a match of distance one and length four: the
        // run-length case, where the copy reads the bytes it is producing.
        let out = Lz4Decoder::new().decode(&[0x10, b'x', 0x01, 0x00]).unwrap();
        assert_eq!(out, b"xxxxx");
    }

    #[test]
    fn a_distance_past_the_output_is_corruption() {
        let err = Lz4Decoder::new()
            .decode(&[0x10, b'x', 0x40, 0x00])
            .unwrap_err();
        assert!(matches!(err, CompressError::CorruptedData(_)), "{err:?}");
    }

    #[test]
    fn the_cap_stops_the_decode() {
        let mut cap = OutputCap::new(2);
        let out = Lz4Decoder::new()
            .decompress(&[0x40, b'a', b'b', b'c', b'd'], &mut cap)
            .unwrap();
        assert!(out.capped);
        assert!(out.bytes.is_empty());
    }

    #[test]
    fn an_empty_block_is_empty() {
        let out = Lz4Decoder::new().decode(&[]).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn a_token_that_runs_off_the_end_is_an_error() {
        let err = Lz4Decoder::new().decode(&[0x50, b'a']).unwrap_err();
        assert!(matches!(err, CompressError::UnexpectedEof), "{err:?}");
    }

    #[test]
    fn the_extra_bytes_of_a_long_length_are_counted() {
        // A token that says fifteen literals, and then the extra bytes that
        // say there are two more.
        let mut data = vec![0xf0, 0x02];
        data.extend(core::iter::repeat_n(b'a', 17));
        let out = Lz4Decoder::new().decode(&data).unwrap();
        assert_eq!(out.len(), 17);
    }

    #[test]
    fn compress_round_trips_empty_tiny_repetitive_and_large_inputs() {
        let mut inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello world".to_vec(),
            vec![b'R'; 1000],
            b"the quick brown fox jumps over the lazy dog. ".repeat(500),
        ];
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let noise: Vec<u8> = (0..16_384)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        inputs.push(noise);

        for orig in inputs {
            let compressed = compress_prepend_size(&orig);
            if orig.len() >= 64 && orig.iter().all(|&b| b == orig[0]) {
                assert!(compressed.len() < orig.len() + 4);
            }
            let round = decompress_size_prepended(&compressed).unwrap();
            assert_eq!(round, orig, "mismatch for len {}", orig.len());
        }
    }

    #[test]
    fn decompress_size_prepended_rejects_bad_header() {
        assert!(matches!(
            decompress_size_prepended(&[1, 2, 3]),
            Err(CompressError::UnexpectedEof)
        ));
        let mut corrupted = compress_prepend_size(b"hello world hello world hello world");
        corrupted[0] ^= 0xFF;
        assert!(matches!(
            decompress_size_prepended(&corrupted),
            Err(CompressError::CorruptedData(_))
        ));
    }
}
