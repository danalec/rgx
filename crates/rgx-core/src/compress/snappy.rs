// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded Snappy block decoder (varint uncompressed-length preamble + literal/copy stream).

use super::cap::{Bounded, OutputCap, UNLIMITED};
use super::error::{CompressError, CompressResult};
use alloc::vec::Vec;

// Cap initial allocation against untrusted varint preambles.
const MAX_PREALLOC: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct SnappyDecoder {
    _priv: (),
}

impl SnappyDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self { _priv: () }
    }

    /// Decode one Snappy block without an output cap.
    pub fn decode(&self, data: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_bounded(data, UNLIMITED).map(|b| b.bytes)
    }

    /// Decode one Snappy block, stopping at `limit` emitted bytes.
    pub fn decode_bounded(&self, data: &[u8], limit: u64) -> CompressResult<Bounded> {
        let mut cap = OutputCap::new(limit);
        self.decompress(data, &mut cap)
    }

    /// Decode one Snappy block against a shared [`OutputCap`].
    pub fn decompress(&self, data: &[u8], cap: &mut OutputCap) -> CompressResult<Bounded> {
        let limit = cap.limit();
        let mut p = 0usize;
        let declared = read_varint(data, &mut p).ok_or(CompressError::UnexpectedEof)?;
        let prealloc = declared.min(MAX_PREALLOC as u64) as usize;
        let mut out: Vec<u8> = Vec::with_capacity(prealloc);

        while p < data.len() {
            let tag = data[p];
            p += 1;
            match tag & 3 {
                0 => {
                    let n = literal_len(tag, data, &mut p)?;
                    let end = p.checked_add(n).ok_or(CompressError::UnexpectedEof)?;
                    let bytes = data.get(p..end).ok_or(CompressError::UnexpectedEof)?;
                    p = end;
                    if !cap.take(n as u64) {
                        return Ok(Bounded::stopped(out, Some(declared), limit));
                    }
                    out.extend_from_slice(bytes);
                }
                1 => {
                    let byte = *data.get(p).ok_or(CompressError::UnexpectedEof)?;
                    p += 1;
                    let len = 4 + usize::from((tag >> 2) & 7);
                    let off = (usize::from(tag >> 5) << 8) | usize::from(byte);
                    if !emit_copy(&mut out, off, len, cap)? {
                        return Ok(Bounded::stopped(out, Some(declared), limit));
                    }
                }
                2 => {
                    let len = usize::from(tag >> 2) + 1;
                    let off = le(data, &mut p, 2)?;
                    if !emit_copy(&mut out, off, len, cap)? {
                        return Ok(Bounded::stopped(out, Some(declared), limit));
                    }
                }
                _ => {
                    let len = usize::from(tag >> 2) + 1;
                    let off = le(data, &mut p, 4)?;
                    if !emit_copy(&mut out, off, len, cap)? {
                        return Ok(Bounded::stopped(out, Some(declared), limit));
                    }
                }
            }
        }

        if out.len() as u64 != declared {
            return Err(CompressError::CorruptedData(
                "elements produced a different length than the preamble declared",
            ));
        }
        Ok(Bounded::complete(out, Some(declared), limit))
    }
}

fn literal_len(tag: u8, data: &[u8], p: &mut usize) -> CompressResult<usize> {
    let n = usize::from(tag >> 2);
    if n < 60 {
        return Ok(n + 1);
    }
    let extra = n - 59; // 1..=4 trailing length bytes
    le(data, p, extra)?
        .checked_add(1)
        .ok_or(CompressError::CorruptedData(
            "the literal length in snappy overflows",
        ))
}

#[inline]
fn le(data: &[u8], p: &mut usize, n: usize) -> CompressResult<usize> {
    let end = p.checked_add(n).ok_or(CompressError::UnexpectedEof)?;
    let bytes = data.get(*p..end).ok_or(CompressError::UnexpectedEof)?;
    *p = end;
    Ok(match n {
        1 => usize::from(bytes[0]),
        2 => usize::from(u16::from_le_bytes([bytes[0], bytes[1]])),
        3 => usize::from(bytes[0]) | (usize::from(bytes[1]) << 8) | (usize::from(bytes[2]) << 16),
        _ => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize,
    })
}

fn read_varint(data: &[u8], p: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    while let Some(&b) = data.get(*p) {
        *p += 1;
        if shift >= 64 {
            return None;
        }
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
    }
    None
}

#[inline]
fn emit_copy(
    out: &mut Vec<u8>,
    off: usize,
    len: usize,
    cap: &mut OutputCap,
) -> CompressResult<bool> {
    if off == 0 || off > out.len() {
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

#[cfg(all(test, feature = "snappy"))]
mod tests {
    use super::*;

    fn fixtures() -> Vec<(&'static str, &'static [u8], &'static [u8])> {
        vec![
            (
                "empty",
                include_bytes!("../../testdata/snappy_empty.bin"),
                include_bytes!("../../testdata/snappy_empty.expected"),
            ),
            (
                "lit",
                include_bytes!("../../testdata/snappy_lit.bin"),
                include_bytes!("../../testdata/snappy_lit.expected"),
            ),
            (
                "short",
                include_bytes!("../../testdata/snappy_short.bin"),
                include_bytes!("../../testdata/snappy_short.expected"),
            ),
            (
                "repeat",
                include_bytes!("../../testdata/snappy_repeat.bin"),
                include_bytes!("../../testdata/snappy_repeat.expected"),
            ),
            (
                "two_lines",
                include_bytes!("../../testdata/snappy_two_lines.bin"),
                include_bytes!("../../testdata/snappy_two_lines.expected"),
            ),
            (
                "json",
                include_bytes!("../../testdata/snappy_json.bin"),
                include_bytes!("../../testdata/snappy_json.expected"),
            ),
            (
                "len59",
                include_bytes!("../../testdata/snappy_len59.bin"),
                include_bytes!("../../testdata/snappy_len59.expected"),
            ),
            (
                "len60",
                include_bytes!("../../testdata/snappy_len60.bin"),
                include_bytes!("../../testdata/snappy_len60.expected"),
            ),
            (
                "len61",
                include_bytes!("../../testdata/snappy_len61.bin"),
                include_bytes!("../../testdata/snappy_len61.expected"),
            ),
            (
                "len62",
                include_bytes!("../../testdata/snappy_len62.bin"),
                include_bytes!("../../testdata/snappy_len62.expected"),
            ),
            (
                "len63",
                include_bytes!("../../testdata/snappy_len63.bin"),
                include_bytes!("../../testdata/snappy_len63.expected"),
            ),
            (
                "len64",
                include_bytes!("../../testdata/snappy_len64.bin"),
                include_bytes!("../../testdata/snappy_len64.expected"),
            ),
            (
                "len65",
                include_bytes!("../../testdata/snappy_len65.bin"),
                include_bytes!("../../testdata/snappy_len65.expected"),
            ),
            (
                "len255",
                include_bytes!("../../testdata/snappy_len255.bin"),
                include_bytes!("../../testdata/snappy_len255.expected"),
            ),
            (
                "len256",
                include_bytes!("../../testdata/snappy_len256.bin"),
                include_bytes!("../../testdata/snappy_len256.expected"),
            ),
            (
                "len300",
                include_bytes!("../../testdata/snappy_len300.bin"),
                include_bytes!("../../testdata/snappy_len300.expected"),
            ),
            (
                "incompressible",
                include_bytes!("../../testdata/snappy_incompressible.bin"),
                include_bytes!("../../testdata/snappy_incompressible.expected"),
            ),
            (
                "long_run",
                include_bytes!("../../testdata/snappy_long_run.bin"),
                include_bytes!("../../testdata/snappy_long_run.expected"),
            ),
            (
                "block",
                include_bytes!("../../testdata/snappy_block.bin"),
                include_bytes!("../../testdata/snappy_block.expected"),
            ),
            (
                "copy4_far",
                include_bytes!("../../testdata/snappy_copy4_far.bin"),
                include_bytes!("../../testdata/snappy_copy4_far.expected"),
            ),
            (
                "lit_ext24",
                include_bytes!("../../testdata/snappy_lit_ext24.bin"),
                include_bytes!("../../testdata/snappy_lit_ext24.expected"),
            ),
            (
                "copy1_max",
                include_bytes!("../../testdata/snappy_copy1_max.bin"),
                include_bytes!("../../testdata/snappy_copy1_max.expected"),
            ),
            (
                "copy2_boundary",
                include_bytes!("../../testdata/snappy_copy2_boundary.bin"),
                include_bytes!("../../testdata/snappy_copy2_boundary.expected"),
            ),
            (
                "overlap",
                include_bytes!("../../testdata/snappy_overlap.bin"),
                include_bytes!("../../testdata/snappy_overlap.expected"),
            ),
        ]
    }

    #[test]
    fn every_fixture_decodes_to_its_plaintext() {
        let mut bytes = 0usize;
        for (name, compressed, expected) in fixtures() {
            let got = SnappyDecoder::new()
                .decode(compressed)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(got.len(), expected.len(), "{name}: length");
            assert_eq!(got.as_slice(), expected, "{name}: bytes");
            bytes += expected.len();
        }
        assert!(bytes > 250_000, "corpus is only {bytes} bytes of plaintext");
    }

    #[derive(Default)]
    struct Coverage {
        literal_inline: usize,
        literal_ext: [usize; 4],
        copy: [usize; 3],
    }

    fn coverage(compressed: &[u8]) -> Coverage {
        let mut c = Coverage::default();
        let mut p = 0usize;
        read_varint(compressed, &mut p).expect("preamble");
        while p < compressed.len() {
            let tag = compressed[p];
            p += 1;
            match tag & 3 {
                0 => {
                    let n = usize::from(tag >> 2);
                    if n < 60 {
                        c.literal_inline += 1;
                        p += n + 1;
                    } else {
                        let extra = n - 59;
                        c.literal_ext[extra - 1] += 1;
                        let len = le(compressed, &mut p, extra).expect("length") + 1;
                        p += len;
                    }
                }
                1 => {
                    c.copy[0] += 1;
                    p += 1;
                }
                2 => {
                    c.copy[1] += 1;
                    let _ = le(compressed, &mut p, 2).expect("offset");
                }
                _ => {
                    c.copy[2] += 1;
                    let _ = le(compressed, &mut p, 4).expect("offset");
                }
            }
        }
        c
    }

    #[test]
    fn the_corpus_reaches_every_element_form() {
        let mut total = Coverage::default();
        for (_, compressed, _) in fixtures() {
            let c = coverage(compressed);
            total.literal_inline += c.literal_inline;
            for i in 0..4 {
                total.literal_ext[i] += c.literal_ext[i];
            }
            for i in 0..3 {
                total.copy[i] += c.copy[i];
            }
        }
        assert!(total.literal_inline > 0, "no inline literals");
        for (i, n) in total.literal_ext.iter().enumerate().take(3) {
            assert!(
                *n > 0,
                "literal length extension of {} bytes untested",
                i + 1
            );
        }
        for (i, n) in total.copy.iter().enumerate() {
            assert!(*n > 0, "copy with a {}-byte offset untested", i + 1);
        }
    }

    #[test]
    fn an_overlapping_copy_repeats_what_it_is_producing() {
        let got = SnappyDecoder::new()
            .decode(include_bytes!("../../testdata/snappy_overlap.bin"))
            .expect("decode");
        assert_eq!(&got[..4], b"rgx-");
        assert_eq!(got.len(), 64);
        for chunk in got[4..].chunks(4) {
            assert_eq!(chunk, b"rgx-", "the run must stay uniform");
        }
    }

    #[test]
    fn the_ceiling_stops_the_decode_and_says_so() {
        let full = SnappyDecoder::new()
            .decode(include_bytes!("../../testdata/snappy_long_run.bin"))
            .expect("whole");
        let b = SnappyDecoder::new()
            .decode_bounded(include_bytes!("../../testdata/snappy_long_run.bin"), 1000)
            .expect("bounded");
        assert!(b.capped, "the ceiling must be reported, not hidden");
        assert!(b.capped || b.bytes.len() == full.len());
        assert!(b.bytes.len() <= 1000, "emitted {} bytes", b.bytes.len());
        assert_eq!(
            &b.bytes[..],
            &full[..b.bytes.len()],
            "a prefix, not a scramble"
        );
    }

    #[test]
    fn a_huge_declaration_costs_nothing_and_the_ceiling_stops_the_elements() {
        let mut stream = vec![0x80, 0x80, 0x80, 0x80, 0x10];
        for _ in 0..3 {
            stream.push((50u8 - 1) << 2);
            stream.extend(core::iter::repeat_n(b'x', 50));
        }

        let b = SnappyDecoder::new()
            .decode_bounded(&stream, 60)
            .expect("a cap stops this, it does not fail it");
        assert!(b.capped, "the ceiling must be reported");
        assert_eq!(
            b.bytes.len(),
            50,
            "the prefix is a whole number of literals"
        );
        assert_eq!(&b.bytes[..5], b"xxxxx");
        assert_eq!(
            b.declared,
            Some(4 << 30),
            "the claim is echoed, not adopted"
        );
    }

    #[test]
    fn a_declaration_the_elements_do_not_meet_is_refused() {
        // Says 9, delivers 4.
        let stream = [9u8, (4u8 - 1) << 2, b'a', b'b', b'c', b'd'];
        match SnappyDecoder::new().decode(&stream) {
            Err(CompressError::CorruptedData(_)) => {}
            other => panic!("expected corruption, got {other:?}"),
        }
    }

    #[test]
    fn a_copy_that_reaches_before_the_start_is_corruption_not_a_ceiling() {
        // One literal 'a', then a 2-byte-offset copy of offset 4 with
        // nothing behind it.
        let mut stream = vec![2u8, 0x00, b'a', ((3u8 - 1) << 2) | 2];
        stream.extend_from_slice(&4u16.to_le_bytes());
        match SnappyDecoder::new().decode(&stream) {
            Err(CompressError::CorruptedData(_)) => {}
            other => panic!("expected corruption, got {other:?}"),
        }
    }

    #[test]
    fn a_copy_of_offset_zero_is_refused() {
        let mut stream = vec![5u8, 0x00, b'a', ((3u8 - 1) << 2) | 2];
        stream.extend_from_slice(&0u16.to_le_bytes());
        assert!(SnappyDecoder::new().decode(&stream).is_err());
    }

    #[test]
    fn a_truncated_element_is_refused() {
        // A literal of ten bytes with four of them present.
        let stream = [10u8, (9u8 << 2), b'a', b'b', b'c', b'd'];
        assert!(SnappyDecoder::new().decode(&stream).is_err());
    }

    #[test]
    fn an_empty_input_is_refused_rather_than_read_as_empty_output() {
        assert!(SnappyDecoder::new().decode(&[]).is_err());
    }

    #[test]
    fn a_preamble_that_overflows_is_refused() {
        // Eleven continuation bytes: the length is longer than a u64.
        let stream = [0xffu8; 12];
        assert!(SnappyDecoder::new().decode(&stream).is_err());
    }

    mod fuzz {
        use super::*;

        #[test]
        fn never_panics_on_arbitrary_bytes() {
            let mut corpus: Vec<(&str, Vec<u8>)> = fixtures()
                .into_iter()
                .map(|(name, compressed, _)| (name, compressed.to_vec()))
                .collect();
            // Plaintext as a seed too: a stream built from it is the shape
            // that survives mutation into something structurally valid.
            corpus.push(("repeated", b"rgx-".repeat(2000)));
            corpus.push(("empty", Vec::new()));
            crate::fuzzkit::assert_never_panics(corpus, 2000, "snappy", |data| {
                let d = SnappyDecoder::new();
                let _ = d.decode(data);
                let _ = d.decode_bounded(data, 1024);
            });
        }
    }
}
