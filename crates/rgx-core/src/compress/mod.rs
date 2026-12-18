// SPDX-License-Identifier: Apache-2.0

//! In-house compression codecs.
//!
//! **Provenance.** The codec modules here are independent reimplementations
//! of the published formats, written from those specifications rather than
//! translated from any implementation's source:
//!
//! - `crc32` / `xz::crc64` — the IEEE 802.3 / FIPS CRC-32 and the XZ
//!   CRC-64, both specified by their polynomial and bit-at-a-time
//!   recurrence.
//! - `lz77`, `huffman`, `deflate` — RFC 1951 (DEFLATE), with RFC 1950
//!   (zlib) and RFC 1952 (gzip) framing in `zlib` and `gzip`.
//! - `bwt`, `bzip2` — the bzip2 algorithm: RLE, Burrows-Wheeler,
//!   move-to-front, Huffman, and the block framing the format defines.
//! - `lzma` — the LZMA algorithm as published in the LZMA specification
//!   (range coding, Markov probability models, the literal/match state
//!   machine), plus the LZMA2 chunk framing.
//! - `xz` — the XZ container format specification (stream header, blocks,
//!   index, footer, check types) over the LZMA2 decoder.
//! - `zstd` — RFC 8878, decoding only.
//! - `snappy` — Google's Snappy format, decoding only: the preamble and the
//!   literal/copy element stream. It is here because LevelDB and RocksDB
//!   compress their blocks with it, and without it their `.ldb`/`.sst` files
//!   are compressed noise to a search tool.
//! - `lz4` — the LZ4 block format (decoding and compression). The `.lz4`
//!   file wrapper is read by the archive crate's own decoder; both Blosc
//!   chunks and the `rgx` extraction cache use these LZ4 blocks.
//! - `blosc` — the frame of c-blosc, decoding only: the header, the table of
//!   block offsets, the blocks and the byte shuffle. It is here because the
//!   chunks zarr-python writes by default are blosc frames.
//!
//! `error` and `cap` are rgx's own: the error vocabulary the decoders fail
//! with, and the ceiling on how many bytes one decode may emit. The cap is
//! a bomb guard, counted as bytes are emitted — decoding first and
//! measuring afterwards costs exactly what a compression bomb was built to
//! cost.
//!
//! The `.lz4` file wrapper is not read here: this module owns the raw
//! block codec (used by both the Blosc frame reader and `rgx`'s persistent
//! extraction cache). The `.lz4` frame wrapper is read by the archive crate.

#[cfg(feature = "blosc")]
pub mod blosc;
#[cfg(feature = "bwt")]
pub mod bwt;
#[cfg(feature = "bzip2")]
pub mod bzip2;
pub mod cap;
pub mod crc32;
#[cfg(feature = "deflate")]
pub mod deflate;
pub mod error;
#[cfg(feature = "gzip")]
pub mod gzip;
#[cfg(feature = "huffman")]
pub mod huffman;
#[cfg(feature = "lz4")]
pub mod lz4;
#[cfg(feature = "lz77")]
pub mod lz77;
#[cfg(feature = "lzma")]
pub mod lzma;
#[cfg(feature = "snappy")]
pub mod snappy;
#[cfg(feature = "xz")]
pub mod xz;
#[cfg(feature = "zlib")]
pub mod zlib;
#[cfg(feature = "zstd")]
pub mod zstd;

#[cfg(feature = "blosc")]
pub use blosc::{BloscDecoder, Codec as BloscCodec};
#[cfg(feature = "bzip2")]
pub use bzip2::Bzip2Decoder;
pub use cap::{Bounded, OutputCap, UNLIMITED};
#[cfg(feature = "deflate")]
pub use deflate::DeflateDecoder;
#[cfg(all(feature = "gzip", any(test, feature = "encoders")))]
pub use gzip::GzipWriter;
#[cfg(feature = "gzip")]
pub use gzip::{GzipError, GzipReader, GzipResult};
#[cfg(feature = "lz4")]
pub use lz4::{Lz4Decoder, compress_block, compress_prepend_size, decompress_size_prepended};
#[cfg(feature = "snappy")]
pub use snappy::SnappyDecoder;
#[cfg(feature = "xz")]
pub use xz::XzReader;
#[cfg(feature = "zlib")]
pub use zlib::ZlibDecoder;
#[cfg(all(feature = "zlib", any(test, feature = "encoders")))]
pub use zlib::ZlibEncoder;
#[cfg(feature = "zstd")]
pub use zstd::ZstdDecoder;

/// Fast LZ-style backward copy supporting overlapping runs (`off < len`).
///
/// Precondition: `0 < off && off <= out.len()`.
#[inline]
pub fn copy_match_fast(out: &mut alloc::vec::Vec<u8>, off: usize, len: usize) {
    debug_assert!(off > 0 && off <= out.len());
    if len == 0 {
        return;
    }
    if off >= len {
        let start = out.len() - off;
        out.extend_from_within(start..start + len);
        return;
    }
    if off == 1 {
        let b = out[out.len() - 1];
        out.resize(out.len() + len, b);
        return;
    }
    out.reserve(len);
    if off == 2 || off == 4 || off == 8 {
        let start = out.len() - off;
        let pat: [u8; 8] = match off {
            2 => {
                let a = out[start];
                let b = out[start + 1];
                [a, b, a, b, a, b, a, b]
            }
            4 => {
                let [a, b, c, d] = [out[start], out[start + 1], out[start + 2], out[start + 3]];
                [a, b, c, d, a, b, c, d]
            }
            _ => [
                out[start],
                out[start + 1],
                out[start + 2],
                out[start + 3],
                out[start + 4],
                out[start + 5],
                out[start + 6],
                out[start + 7],
            ],
        };
        let mut rem = len;
        while rem >= 8 {
            out.extend_from_slice(&pat);
            rem -= 8;
        }
        if rem > 0 {
            out.extend_from_slice(&pat[..rem]);
        }
        return;
    }
    let start = out.len() - off;
    out.extend_from_within(start..start + off);
    let mut done = off;
    while done < len {
        let step = done.min(len - done);
        let s = out.len() - done;
        out.extend_from_within(s..s + step);
        done += step;
    }
}

/// SWAR 8-byte common prefix length between two byte slices.
#[inline]
pub fn match_len_swar(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len());
    let mut i = 0usize;
    while i + 8 <= limit {
        let wa = u64::from_le_bytes(a[i..i + 8].try_into().unwrap());
        let wb = u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let diff = wa ^ wb;
        if diff != 0 {
            return i + (diff.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < limit && a[i] == b[i] {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn copy_match_fast_matches_scalar_oracle() {
        for off in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 64] {
            for len in [0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 64, 129, 260] {
                let prefix: Vec<u8> = (0..off as u8)
                    .map(|i| i.wrapping_mul(13).wrapping_add(5))
                    .collect();
                let mut expected = prefix.clone();
                for _ in 0..len {
                    let b = expected[expected.len() - off];
                    expected.push(b);
                }
                let mut got = prefix;
                copy_match_fast(&mut got, off, len);
                assert_eq!(got, expected, "off={off} len={len}");
            }
        }
    }

    #[test]
    fn match_len_swar_matches_all_alignments() {
        let base: Vec<u8> = (0..40u8).collect();
        for pos in 0..=33 {
            let mut mutated = base[..33].to_vec();
            if pos < 33 {
                mutated[pos] ^= 0x5A;
            }
            assert_eq!(match_len_swar(&base[..33], &mutated), pos, "pos={pos}");
        }
    }
}
