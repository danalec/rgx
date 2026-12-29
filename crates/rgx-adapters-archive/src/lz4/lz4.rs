// SPDX-License-Identifier: AGPL-3.0-only

//! LZ4 frame and legacy container decoder backed by [`rgx_core::compress::lz4`].

use super::error::{CompressError, CompressResult};
use alloc::vec::Vec;
use rgx_core::compress::cap::{Bounded, OutputCap, UNLIMITED};
use rgx_core::compress::lz4::Lz4Decoder as CoreLz4Decoder;

/// LZ4 frame magic number (little-endian on the wire).
pub const LZ4_MAGIC: u32 = 0x184D_2204;

/// Magic of the deprecated *legacy* container, as emitted by `lz4 -l`.
pub const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;

/// Largest compressed size a single legacy block can occupy (8 MiB uncompressed + worst-case expansion).
pub const LZ4_LEGACY_BLOCK_MAX_COMPRESSED: usize = 8 * 1024 * 1024 + (8 * 1024 * 1024) / 255 + 16;

/// LZ4 block, frame, and legacy container decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct Lz4Decoder {
    _priv: (),
}

impl Lz4Decoder {
    /// Creates a new LZ4 decoder.
    pub const fn new() -> Self {
        Self { _priv: () }
    }

    /// Decompresses raw LZ4 block format (no frame header).
    pub fn decode_block(&self, input: &[u8]) -> CompressResult<Vec<u8>> {
        CoreLz4Decoder::new().decode(input)
    }

    /// Decompresses raw LZ4 block format under a byte cap.
    pub fn decode_block_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded> {
        CoreLz4Decoder::new().decode_bounded(input, limit)
    }

    /// Decompresses an LZ4 frame.
    pub fn decode(&self, input: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_bounded(input, UNLIMITED).map(|b| b.bytes)
    }

    /// Stream an LZ4 frame's decoded bytes through `on_chunk`, returning `true`
    /// when stopped early by `limit` or `on_chunk`.
    pub fn decode_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        input: &[u8],
        limit: u64,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        if input.len() < 4 {
            return Err(CompressError::UnexpectedEof);
        }
        let magic = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        if magic != LZ4_MAGIC {
            return Err(CompressError::InvalidFormat("invalid LZ4 magic number"));
        }

        let mut pos = 4usize;
        let flg = *input.get(pos).ok_or(CompressError::UnexpectedEof)?;
        pos += 1;
        let _bd = *input.get(pos).ok_or(CompressError::UnexpectedEof)?;
        pos += 1;

        let independent_blocks = (flg & 0x20) != 0;
        let has_content_size = (flg & 0x08) != 0;
        if has_content_size {
            if pos.checked_add(8).is_none_or(|e| e > input.len()) {
                return Err(CompressError::UnexpectedEof);
            }
            let n = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
            pos += 8;
            if n > limit {
                return Ok(true);
            }
        }
        let mut cap = OutputCap::new(limit);

        if (flg & 0x01) != 0 {
            if pos.checked_add(4).is_none_or(|e| e > input.len()) {
                return Err(CompressError::UnexpectedEof);
            }
            pos += 4;
        }
        if pos >= input.len() {
            return Err(CompressError::UnexpectedEof);
        }
        pos += 1;

        let has_block_checksum = (flg & 0x10) != 0;
        let mut output = Vec::new();
        let core = CoreLz4Decoder::new();

        loop {
            if pos.checked_add(4).is_none_or(|e| e > input.len()) {
                if input[pos..].iter().all(|&b| b == 0) {
                    break;
                }
                return Err(CompressError::UnexpectedEof);
            }
            let hdr = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let block_size = (hdr & 0x7FFF_FFFF) as usize;
            let uncompressed = (hdr & (1 << 31)) != 0;
            if block_size == 0 {
                break;
            }
            let block_end = pos
                .checked_add(block_size)
                .filter(|&e| e <= input.len())
                .ok_or(CompressError::UnexpectedEof)?;
            let block_start = pos;
            let block = &input[pos..block_end];

            let prev_len = output.len();
            if uncompressed {
                if !cap.take(block_size as u64) {
                    return Ok(true);
                }
                output.extend_from_slice(block);
            } else {
                let ok = if independent_blocks {
                    core.decompress_into(block, &mut output, &mut cap)?
                } else {
                    core.decompress_linked_into(block, &mut output, &mut cap)?
                };
                if output.len() > prev_len && !on_chunk(&output[prev_len..]) {
                    return Ok(true);
                }
                if !ok {
                    return Ok(true);
                }
            }
            if uncompressed && output.len() > prev_len && !on_chunk(&output[prev_len..]) {
                return Ok(true);
            }
            if independent_blocks {
                output.clear();
            } else if output.len() > 65_536 + 256 * 1024 {
                let keep = output.len() - 65_536;
                output.copy_within(keep.., 0);
                output.truncate(65_536);
            }

            pos = block_end;
            if has_block_checksum {
                let cksum_end = pos
                    .checked_add(4)
                    .filter(|&e| e <= input.len())
                    .ok_or(CompressError::UnexpectedEof)?;
                let stored = u32::from_le_bytes(input[pos..cksum_end].try_into().unwrap());
                pos = cksum_end;
                let actual = xxh32(&input[block_start..block_start + block_size]);
                if stored != actual {
                    return Err(CompressError::CrcMismatch {
                        expected: stored,
                        actual,
                    });
                }
            }
        }

        if (flg & 0x04) != 0 && pos.checked_add(4).is_none_or(|e| e > input.len()) {
            return Err(CompressError::UnexpectedEof);
        }
        Ok(false)
    }

    /// Stream either standard frame or legacy container, chosen by magic.
    pub fn decode_auto_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        input: &[u8],
        limit: u64,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        if Self::is_legacy(input) {
            if input.len() < 4 {
                return Err(CompressError::UnexpectedEof);
            }
            let mut pos = 4usize;
            let mut output = Vec::new();
            let mut cap = OutputCap::new(limit);
            let core = CoreLz4Decoder::new();
            while pos < input.len() {
                let hdr_end = pos
                    .checked_add(4)
                    .filter(|&e| e <= input.len())
                    .ok_or(CompressError::UnexpectedEof)?;
                let block_size =
                    u32::from_le_bytes(input[pos..hdr_end].try_into().unwrap()) as usize;
                pos = hdr_end;
                if block_size == 0 || block_size > LZ4_LEGACY_BLOCK_MAX_COMPRESSED {
                    break;
                }
                let block_end = pos
                    .checked_add(block_size)
                    .filter(|&e| e <= input.len())
                    .ok_or(CompressError::UnexpectedEof)?;
                let prev = output.len();
                let ok =
                    core.decompress_linked_into(&input[pos..block_end], &mut output, &mut cap)?;
                if output.len() > prev && !on_chunk(&output[prev..]) {
                    return Ok(true);
                }
                if !ok {
                    return Ok(true);
                }
                if output.len() > 65_536 + 256 * 1024 {
                    let keep = output.len() - 65_536;
                    output.copy_within(keep.., 0);
                    output.truncate(65_536);
                }
                pos = block_end;
            }
            Ok(false)
        } else {
            self.decode_stream(input, limit, on_chunk)
        }
    }

    /// Decompresses an LZ4 frame, refusing to expand past `limit` bytes.
    pub fn decode_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded> {
        if input.len() < 4 {
            return Err(CompressError::UnexpectedEof);
        }
        let magic = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        if magic != LZ4_MAGIC {
            return Err(CompressError::InvalidFormat("invalid LZ4 magic number"));
        }

        let mut pos = 4usize;
        let flg = *input.get(pos).ok_or(CompressError::UnexpectedEof)?;
        pos += 1;
        let _bd = *input.get(pos).ok_or(CompressError::UnexpectedEof)?;
        pos += 1;

        let independent_blocks = (flg & 0x20) != 0;
        let has_content_size = (flg & 0x08) != 0;
        let content_size = if has_content_size {
            if pos + 8 > input.len() {
                return Err(CompressError::UnexpectedEof);
            }
            let n = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
            pos += 8;
            Some(n)
        } else {
            None
        };

        if let Some(n) = content_size
            && n > limit
        {
            return Ok(Bounded::stopped(Vec::new(), Some(n), limit));
        }
        let mut cap = OutputCap::new(limit);

        if (flg & 0x01) != 0 {
            if pos + 4 > input.len() {
                return Err(CompressError::UnexpectedEof);
            }
            pos += 4;
        }
        if pos >= input.len() {
            return Err(CompressError::UnexpectedEof);
        }
        pos += 1; // Header checksum byte.

        let has_block_checksum = (flg & 0x10) != 0;
        let mut output = match content_size {
            Some(n) => {
                let hint = usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .min(4 * 1024 * 1024);
                Vec::with_capacity(hint)
            }
            None => Vec::new(),
        };
        let core = CoreLz4Decoder::new();

        loop {
            if pos + 4 > input.len() {
                if input[pos..].iter().all(|&b| b == 0) {
                    break;
                }
                return Err(CompressError::UnexpectedEof);
            }
            let hdr = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let block_size = (hdr & 0x7FFF_FFFF) as usize;
            let uncompressed = (hdr & (1 << 31)) != 0;
            if block_size == 0 {
                break;
            }
            let block_end = pos
                .checked_add(block_size)
                .filter(|&e| e <= input.len())
                .ok_or(CompressError::UnexpectedEof)?;
            let block_start = pos;
            let block = &input[pos..block_end];
            if uncompressed {
                if !cap.take(block_size as u64) {
                    return Ok(Bounded::stopped(output, content_size, limit));
                }
                output.extend_from_slice(block);
            } else {
                let ok = if independent_blocks {
                    core.decompress_into(block, &mut output, &mut cap)?
                } else {
                    core.decompress_linked_into(block, &mut output, &mut cap)?
                };
                if !ok {
                    return Ok(Bounded::stopped(output, content_size, limit));
                }
            }

            pos += block_size;
            if has_block_checksum {
                if pos + 4 > input.len() {
                    return Err(CompressError::UnexpectedEof);
                }
                let stored = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let actual = xxh32(&input[block_start..block_start + block_size]);
                if stored != actual {
                    return Err(CompressError::CrcMismatch {
                        expected: stored,
                        actual,
                    });
                }
            }
        }

        if (flg & 0x04) != 0 && pos + 4 > input.len() {
            return Err(CompressError::UnexpectedEof);
        }

        Ok(Bounded::complete(output, content_size, limit))
    }

    /// Reads the deprecated *legacy* container (`0x184C2102`).
    pub fn decode_legacy(&self, input: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_legacy_bounded(input, UNLIMITED)
            .map(|b| b.bytes)
    }

    /// Reads the deprecated *legacy* container under a byte cap.
    pub fn decode_legacy_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded> {
        if input.len() < 4 {
            return Err(CompressError::UnexpectedEof);
        }
        let magic = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        if magic != LZ4_LEGACY_MAGIC {
            return Err(CompressError::InvalidFormat(
                "not an LZ4 legacy container (magic 0x184C2102)",
            ));
        }

        let mut pos = 4usize;
        let mut output = Vec::new();
        let mut cap = OutputCap::new(limit);
        let core = CoreLz4Decoder::new();

        while pos < input.len() {
            if pos + 4 > input.len() {
                return Err(CompressError::UnexpectedEof);
            }
            let block_size = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if block_size == 0 || block_size > LZ4_LEGACY_BLOCK_MAX_COMPRESSED {
                break;
            }
            if pos + block_size > input.len() {
                return Err(CompressError::UnexpectedEof);
            }
            if !core.decompress_linked_into(&input[pos..pos + block_size], &mut output, &mut cap)? {
                return Ok(Bounded::stopped(output, None, limit));
            }
            pos += block_size;
        }

        Ok(Bounded::complete(output, None, limit))
    }

    /// Decompresses either standard frame or legacy container, chosen by magic.
    pub fn decode_auto(&self, input: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_auto_bounded(input, UNLIMITED).map(|b| b.bytes)
    }

    /// [`Self::decode_auto`] under a byte cap.
    pub fn decode_auto_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded> {
        if Self::is_legacy(input) {
            self.decode_legacy_bounded(input, limit)
        } else {
            self.decode_bounded(input, limit)
        }
    }

    /// Reports whether `input` starts with the legacy container magic.
    pub fn is_legacy(input: &[u8]) -> bool {
        input.len() >= 4
            && u32::from_le_bytes([input[0], input[1], input[2], input[3]]) == LZ4_LEGACY_MAGIC
    }
}

/// XXH32 with seed 0 (used to verify optional per-block checksums).
fn xxh32(data: &[u8]) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;

    #[inline]
    fn round(seed: u32, lane: u32) -> u32 {
        (seed.wrapping_add(lane.wrapping_mul(P2)).rotate_left(13)).wrapping_mul(P1)
    }

    let n = data.len();
    let mut i = 0usize;
    let mut h = if n >= 16 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u32;
        let mut v4 = 0u32.wrapping_sub(P1);
        while i + 16 <= n {
            let lane = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            v1 = round(v1, lane(i));
            v2 = round(v2, lane(i + 4));
            v3 = round(v3, lane(i + 8));
            v4 = round(v4, lane(i + 12));
            i += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
            .wrapping_add(n as u32)
    } else {
        P5.wrapping_add(n as u32)
    };

    while i + 4 <= n {
        let lane = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        h = h
            .wrapping_add(lane.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        i += 4;
    }
    while i < n {
        h = h
            .wrapping_add((data[i] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        i += 1;
    }

    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgx_core::compress::lz4::compress_block;

    fn frame_with_block(payload: &[u8]) -> Vec<u8> {
        let block = compress_block(payload);
        let mut desc = vec![0x68u8, 0x40]; // version 01, independent, content_size
        desc.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        let hc = (xxh32(&desc) >> 8) as u8;

        let mut frame = Vec::new();
        frame.extend_from_slice(&LZ4_MAGIC.to_le_bytes());
        frame.extend_from_slice(&desc);
        frame.push(hc);
        frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block);
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame
    }

    #[test]
    fn roundtrip_blocks_and_frame_via_core_codec() {
        let dec = Lz4Decoder::new();
        for data in [
            &b""[..],
            b"hello world",
            &b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"[..],
            b"the quick brown fox jumps over the lazy dog and the quick brown fox jumps again",
        ] {
            let block = compress_block(data);
            assert_eq!(dec.decode_block(&block).unwrap(), data);
            let frame = frame_with_block(data);
            assert_eq!(dec.decode(&frame).unwrap(), data);
        }
        assert!(matches!(
            dec.decode(&[0, 0, 0, 0]),
            Err(CompressError::InvalidFormat(_))
        ));
        assert!(matches!(
            dec.decode(&[1, 2]),
            Err(CompressError::UnexpectedEof)
        ));
    }

    #[test]
    fn decode_bounded_refuses_from_the_frame_descriptor() {
        let frame = include_bytes!("../../testdata/lz4_text_csize.lz4");
        let expected = include_bytes!("../../testdata/lz4_text.expected");
        let b = Lz4Decoder::new()
            .decode_auto_bounded(frame, 1000)
            .expect("bounded");
        assert!(b.capped);
        assert_eq!(b.declared, Some(expected.len() as u64));
        assert!(b.bytes.is_empty());

        let whole = Lz4Decoder::new()
            .decode_auto_bounded(frame, expected.len() as u64)
            .expect("exact");
        assert!(!whole.capped);
        assert_eq!(whole.bytes, expected);
    }

    #[test]
    fn decode_bounded_stops_a_frame_without_content_size_and_legacy() {
        let frame = include_bytes!("../../testdata/lz4_text_plain.lz4");
        let expected = include_bytes!("../../testdata/lz4_text.expected");
        let b = Lz4Decoder::new()
            .decode_auto_bounded(frame, 1000)
            .expect("bounded");
        assert!(b.capped);
        assert_eq!(b.declared, None);
        assert!(b.bytes.len() <= 1000);
        assert_eq!(b.bytes, &expected[..b.bytes.len()]);

        let legacy = include_bytes!("../../testdata/lz4legacy_text.lz4");
        let lexp = include_bytes!("../../testdata/lz4legacy_text.expected");
        let lb = Lz4Decoder::new()
            .decode_auto_bounded(legacy, 1000)
            .expect("legacy bounded");
        assert!(lb.capped);
        assert!(lb.bytes.len() <= 1000 && !lb.bytes.is_empty());
        assert_eq!(lb.bytes, &lexp[..lb.bytes.len()]);
    }

    #[test]
    fn a_bad_block_checksum_is_rejected() {
        let mut frame = include_bytes!("../../testdata/lz4_text_bx.lz4").to_vec();
        assert!(Lz4Decoder::new().decode(&frame).is_ok());
        let hdr = u32::from_le_bytes(frame[7..11].try_into().unwrap());
        let csum_at = 11 + (hdr & 0x7FFF_FFFF) as usize;
        frame[csum_at] ^= 0x01;
        assert!(matches!(
            Lz4Decoder::new().decode(&frame),
            Err(CompressError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn the_largest_legacy_fixture_matches_the_reference_cli() {
        let frame = include_bytes!("../../testdata/lz4legacy_multiblock.lz4");
        let got = Lz4Decoder::new()
            .decode_auto(frame)
            .expect("legacy multiblock");
        assert_eq!(got.len(), 41_943_040);
        let mid = got.len() / 2;
        for (slice, want) in [
            (
                &got[..65536],
                "05721d3cb20e54029faf8f9bac0a2bb11d506723ce967626917d581ffdf3c3c2",
            ),
            (
                &got[mid..mid + 4096],
                "32daa20cb5f966c93119df1ffbc21f8747c67939d2bc9917008ae3957227d4ee",
            ),
            (
                &got[got.len() - 65536..],
                "109af08213aa96b3de3b4c2b792f5b46b04b154220c3d2c1ac830a371d434138",
            ),
        ] {
            let mut h = rgx_core::sha256::Sha256::new();
            h.update(slice);
            let hex: alloc::string::String =
                h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, want);
        }
    }
}
