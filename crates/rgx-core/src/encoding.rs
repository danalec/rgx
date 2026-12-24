// SPDX-License-Identifier: AGPL-3.0-only

//! BOM sniffing (`UTF-8`, `UTF-16LE`, `UTF-16BE`), streaming UTF-16 -> UTF-8 transcoding,
//! and whole-file post-BOM binary NUL detection matching ripgrep's line model.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp;
use core::fmt;

/// A byte-order mark the reference searcher acts on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bom {
    /// `ef bb bf`: stripped, the rest is already UTF-8.
    Utf8,
    /// `ff fe`: decoded to UTF-8.
    Utf16Le,
    /// `fe ff`: decoded to UTF-8.
    Utf16Be,
}

impl Bom {
    /// The mark's own length in bytes.
    // Never zero for any variant, so an `is_empty` would be constant `false`.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(self) -> usize {
        match self {
            Bom::Utf8 => 3,
            Bom::Utf16Le | Bom::Utf16Be => 2,
        }
    }
}

/// Sniff a leading UTF-8 or UTF-16 BOM (`ff fe 00 00` is treated as UTF-16LE, matching ripgrep).
pub fn sniff(bytes: &[u8]) -> Option<Bom> {
    let &[b0, b1, ..] = bytes else {
        return None;
    };
    if b0 == 0xef {
        if b1 == 0xbb && bytes.get(2) == Some(&0xbf) {
            return Some(Bom::Utf8);
        }
    } else if b0 == 0xfe && b1 == 0xff {
        return Some(Bom::Utf16Be);
    } else if b0 == 0xff && b1 == 0xfe {
        return Some(Bom::Utf16Le);
    }
    None
}

/// Streaming BOM-stripping and UTF-16 -> UTF-8 transcoder (zero-copy pass-through when unmarked).
pub struct Transcoder {
    head: [u8; 4],
    nhead: usize,
    bom: Option<Bom>,
    decided: bool,
    utf16: Utf16,
    out: Vec<u8>,
    at: usize,
    scratch: Vec<u8>,
    eof: bool,
}

impl Default for Transcoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcoder {
    /// How much of a UTF-16 stream is read at a time.
    const CHUNK: usize = 64 * 1024;

    pub fn new() -> Self {
        Self {
            head: [0; 4],
            nhead: 0,
            bom: None,
            decided: false,
            utf16: Utf16::new(true),
            out: Vec::new(),
            at: 0,
            scratch: Vec::new(),
            eof: false,
        }
    }

    /// Construct a transcoder with an explicit encoding (`-E`), treating any leading BOM as data.
    pub fn forced(bom: Bom) -> Self {
        Self {
            head: [0; 4],
            nhead: 0,
            bom: Some(bom),
            decided: true,
            utf16: Utf16::new(bom != Bom::Utf16Be),
            out: Vec::new(),
            at: 0,
            scratch: Vec::new(),
            eof: false,
        }
    }

    /// Read decoded UTF-8 bytes into `dst` from `src`; returns `0` on EOF.
    pub fn read<R>(&mut self, dst: &mut [u8], src: &mut R) -> Result<usize, fmt::Error>
    where
        R: FnMut(&mut [u8]) -> Result<usize, fmt::Error>,
    {
        loop {
            if self.at < self.out.len() {
                let n = cmp::min(dst.len(), self.out.len() - self.at);
                dst[..n].copy_from_slice(&self.out[self.at..self.at + n]);
                self.at += n;
                if self.at == self.out.len() {
                    self.out.clear();
                    self.at = 0;
                    // On unmarked / UTF-8-BOM pass-through streams, top up the
                    // remainder of `dst` directly from `src` so the 4-byte BOM
                    // probe does not split the first read into a 4-byte fill.
                    if !self.is_utf16() && !self.eof && n < dst.len() {
                        let extra = src(&mut dst[n..])?;
                        if extra == 0 {
                            self.eof = true;
                        }
                        return Ok(n + extra);
                    }
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            if !self.decided {
                self.decide(src)?;
                continue;
            }
            // Nothing pending: pass-through streams read directly into the
            // caller's full buffer instead of chunking/copying through `out`.
            if !self.is_utf16() {
                return src(dst);
            }
            self.decode(src)?;
        }
    }

    fn is_utf16(&self) -> bool {
        matches!(self.bom, Some(Bom::Utf16Le) | Some(Bom::Utf16Be))
    }

    fn decide<R>(&mut self, src: &mut R) -> Result<(), fmt::Error>
    where
        R: FnMut(&mut [u8]) -> Result<usize, fmt::Error>,
    {
        while self.nhead < 4 {
            let n = src(&mut self.head[self.nhead..4])?;
            if n == 0 {
                self.eof = true;
                break;
            }
            self.nhead += n;
        }
        let head = &self.head[..self.nhead];
        self.bom = sniff(head);
        self.utf16 = Utf16::new(self.bom != Some(Bom::Utf16Be));
        self.decided = true;
        self.out.clear();
        self.at = 0;
        let bom = match self.bom {
            Some(bom) => bom,
            None => {
                self.out.extend_from_slice(head);
                self.nhead = 0;
                return Ok(());
            }
        };
        let body = &head[bom.len()..];
        if self.is_utf16() {
            self.utf16.push(body, &mut self.out);
            if self.eof {
                self.utf16.finish(&mut self.out);
            }
        } else {
            self.out.extend_from_slice(body);
        }
        self.nhead = 0;
        Ok(())
    }

    /// Pull a chunk and decode it into `out`.
    fn decode<R>(&mut self, src: &mut R) -> Result<(), fmt::Error>
    where
        R: FnMut(&mut [u8]) -> Result<usize, fmt::Error>,
    {
        self.out.clear();
        self.at = 0;
        if self.scratch.len() < Self::CHUNK {
            self.scratch.resize(Self::CHUNK, 0);
        }
        let n = src(&mut self.scratch)?;
        if n == 0 {
            self.eof = true;
            if self.is_utf16() {
                self.utf16.finish(&mut self.out);
            }
            return Ok(());
        }
        if self.is_utf16() {
            self.utf16.push(&self.scratch[..n], &mut self.out);
        } else {
            self.out.extend_from_slice(&self.scratch[..n]);
        }
        Ok(())
    }
}

struct Utf16 {
    le: bool,
    high: Option<u16>,
    odd: Option<u8>,
}

impl Utf16 {
    fn new(le: bool) -> Self {
        Self {
            le,
            high: None,
            odd: None,
        }
    }

    /// Decode `bytes`, appending UTF-8 to `out`.
    fn push(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        let mut i = 0;
        if let Some(lo) = self.odd.take() {
            if let Some(&hi) = bytes.first() {
                let unit = self.unit(&[lo, hi]);
                i = 1;
                self.emit(unit, out);
            } else {
                self.odd = Some(lo);
            }
        }
        while i + 1 < bytes.len() {
            let unit = self.unit(&bytes[i..i + 2]);
            i += 2;
            self.emit(unit, out);
        }
        if i < bytes.len() {
            self.odd = Some(bytes[i]);
        }
    }

    /// Emit whatever is still held, at end of input.
    fn finish(&mut self, out: &mut Vec<u8>) {
        if self.odd.take().is_some() {
            out.extend_from_slice(&REPLACEMENT);
        }
        if self.high.take().is_some() {
            out.extend_from_slice(&REPLACEMENT);
        }
    }

    #[inline]
    fn unit(&self, b: &[u8]) -> u16 {
        if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    }

    fn emit(&mut self, unit: u16, out: &mut Vec<u8>) {
        if let Some(high) = self.high.take() {
            if (0xdc00..=0xdfff).contains(&unit) {
                let cp = 0x10000 + (((high as u32) - 0xd800) << 10) + ((unit as u32) - 0xdc00);
                encode(cp, out);
                return;
            }
            // A high surrogate followed by anything else: the high one stands
            // alone, and this unit is still to be dealt with.
            out.extend_from_slice(&REPLACEMENT);
        }
        if (0xd800..=0xdbff).contains(&unit) {
            self.high = Some(unit);
        } else if (0xdc00..=0xdfff).contains(&unit) {
            out.extend_from_slice(&REPLACEMENT);
        } else {
            encode(unit as u32, out);
        }
    }
}

const REPLACEMENT: [u8; 3] = [0xef, 0xbf, 0xbd];

/// Append the UTF-8 of one codepoint. `cp` is never a surrogate by the time it
/// gets here.
fn encode(cp: u32, out: &mut Vec<u8>) {
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push(0xc0 | (cp >> 6) as u8);
        out.push(0x80 | (cp & 0x3f) as u8);
    } else if cp < 0x10000 {
        out.push(0xe0 | (cp >> 12) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3f) as u8);
        out.push(0x80 | (cp & 0x3f) as u8);
    } else {
        out.push(0xf0 | (cp >> 18) as u8);
        out.push(0x80 | ((cp >> 12) & 0x3f) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3f) as u8);
        out.push(0x80 | (cp & 0x3f) as u8);
    }
}

/// Strip `bom` from the front of `bytes`.
pub fn strip_bom(bom: Bom, bytes: &[u8]) -> &[u8] {
    &bytes[bom.len()..]
}

/// Strip `bom` and decode the remainder of `bytes` to UTF-8.
pub fn decode(bom: Bom, bytes: &[u8]) -> Vec<u8> {
    if bom == Bom::Utf8 {
        return bytes[bom.len()..].to_vec();
    }
    decode_utf16(bom == Bom::Utf16Be, &bytes[bom.len()..])
}

/// Decode raw UTF-16 bytes (`be` = big-endian) to UTF-8 without stripping a BOM.
pub fn decode_utf16(be: bool, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut d = Utf16::new(!be);
    d.push(bytes, &mut out);
    d.finish(&mut out);
    out
}

/// Append little-endian UTF-16 `bytes` directly into `out` as UTF-8 without allocating
/// an intermediate `Vec<u16>`, preserving surrogate pairs and substituting U+FFFD on
/// unpaired surrogates or an odd trailing byte.
#[inline]
pub fn push_utf16_le(bytes: &[u8], out: &mut String) {
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c));
    for ch in core::char::decode_utf16(iter) {
        out.push(ch.unwrap_or('\u{FFFD}'));
    }
    if bytes.len() % 2 == 1 {
        out.push('\u{FFFD}');
    }
}

/// Append little-endian UTF-16 `bytes` up to the first `0x0000` NUL code unit directly
/// into `out` without allocating an intermediate `Vec<u16>`.
#[inline]
pub fn push_utf16_le_nul(bytes: &[u8], out: &mut String) {
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0);
    for ch in core::char::decode_utf16(iter) {
        out.push(ch.unwrap_or('\u{FFFD}'));
    }
}

/// Decode `bytes` with an explicit encoding `bom`, treating any leading BOM as data.
pub fn force_decode(bom: Bom, bytes: &[u8]) -> Vec<u8> {
    if bom == Bom::Utf8 {
        return bytes.to_vec();
    }
    decode_utf16(bom == Bom::Utf16Be, bytes)
}

/// Return `true` if `bytes` contains a decoded NUL (`0x00` for UTF-8/unmarked, aligned `0x0000`
/// code unit after a UTF-16 BOM).
pub fn is_binary(bytes: &[u8]) -> bool {
    match sniff(bytes) {
        None => crate::memchr::memchr(0, bytes).is_some(),
        Some(Bom::Utf8) => crate::memchr::memchr(0, &bytes[Bom::Utf8.len()..]).is_some(),
        Some(bom) => {
            let body = &bytes[bom.len()..];
            let mut at = 0;
            while let Some(off) = crate::memchr::memchr(0, &body[at..]) {
                let i = at + off;
                if i % 2 == 0 && body.get(i + 1) == Some(&0) {
                    return true;
                }
                at = i + 1;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn u16le(text: &str) -> Vec<u8> {
        let mut v = vec![0xff, 0xfe];
        for u in text.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }

    fn u16be(text: &str) -> Vec<u8> {
        let mut v = vec![0xfe, 0xff];
        for u in text.encode_utf16() {
            v.extend_from_slice(&u.to_be_bytes());
        }
        v
    }

    /// Run the whole raw slice through a `Transcoder`, reading `cap` bytes at a
    /// time so the chunk boundaries are the test's to choose.
    fn through(raw: &[u8], cap: usize) -> Vec<u8> {
        let mut dec = Transcoder::new();
        let mut rest = raw;
        let mut got = Vec::new();
        let mut buf = vec![0u8; cap];
        loop {
            let mut src = |b: &mut [u8]| {
                let k = cmp::min(b.len(), rest.len());
                b[..k].copy_from_slice(&rest[..k]);
                rest = &rest[k..];
                Ok(k)
            };
            let n = dec.read(&mut buf, &mut src).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    }

    /// The whole mark and each byte width.
    #[test]
    fn sniff_picks_the_mark_the_reference_picks() {
        assert_eq!(sniff(b"\xef\xbb\xbfx"), Some(Bom::Utf8));
        assert_eq!(
            sniff(b"\xff\xfe\x00\x00x"),
            Some(Bom::Utf16Le),
            "as UTF-16LE"
        );
        assert_eq!(sniff(b"\xff\xfex\x00"), Some(Bom::Utf16Le));
        assert_eq!(sniff(b"\xfe\xff\x00x"), Some(Bom::Utf16Be));
        assert_eq!(sniff(b"plain"), None);
        assert_eq!(sniff(b""), None);
        assert_eq!(sniff(b"\xff"), None);
        assert_eq!(sniff(b"\xef\xbb"), None);
    }

    #[test]
    fn decode_round_trips_through_both_byte_orders() {
        for bom in [Bom::Utf16Le, Bom::Utf16Be] {
            for text in [
                "",
                "a",
                "alpha\nbeta\n",
                "caf\u{e9} \u{4f60}\u{597d}\n",
                "\u{1f600}!",
            ] {
                let raw = if bom == Bom::Utf16Le {
                    u16le(text)
                } else {
                    u16be(text)
                };
                assert_eq!(
                    String::from_utf8(decode(bom, &raw)).unwrap(),
                    text,
                    "bom={bom:?} text={text:?}"
                );
                for cap in [1usize, 2, 3, 5, 64] {
                    assert_eq!(
                        String::from_utf8(through(&raw, cap)).unwrap(),
                        text,
                        "bom={bom:?} text={text:?} cap={cap}"
                    );
                }
            }
        }
    }

    /// A surrogate pair and a code unit both straddle a read boundary at some
    /// offset, so every offset is walked rather than a convenient one assumed.
    #[test]
    fn a_surrogate_pair_split_across_reads_still_decodes() {
        let raw = u16le("a\u{1f600}b");
        for cap in 1..=raw.len() {
            assert_eq!(
                String::from_utf8(through(&raw, cap)).unwrap(),
                "a\u{1f600}b",
                "cap={cap}"
            );
        }
    }

    /// Unpaired surrogates and a unit the stream ended inside are replacement
    /// characters, so a damaged file is searched rather than skipped.
    #[test]
    fn malformed_input_decodes_to_replacement_characters() {
        // p, then U+1F600 as a pair, then a high surrogate with no partner, Y.
        let paired = b"\xff\xfep\x00\x3d\xd8\x00\xde\x59\x00";
        assert_eq!(
            String::from_utf8(through(paired, 3)).unwrap(),
            "p\u{1f600}Y"
        );
        // A low surrogate with no high one, then a high one with no low one.
        let halves = b"\xff\xfe\x00\xdc\x3d\xd8\x59\x00";
        assert_eq!(
            String::from_utf8(through(halves, 3)).unwrap(),
            "\u{fffd}\u{fffd}Y"
        );
        // An odd number of bytes: the last code unit is incomplete.
        let odd = b"\xff\xfep\x00\x59";
        assert_eq!(String::from_utf8(through(odd, 8)).unwrap(), "p\u{fffd}");
    }

    /// No mark means no work: the caller's buffer is filled from the source
    /// with nothing in between.
    #[test]
    fn an_unmarked_stream_is_passed_through_byte_for_byte() {
        let raw = b"plain ascii\nno mark here\n\xff\xfe not a mark at zero\n";
        for cap in [1usize, 3, 5, 64] {
            assert_eq!(through(raw, cap), raw, "cap={cap}");
        }
        assert_eq!(
            through(b"\xef\xbb\xbfonly a utf-8 mark\n", 5),
            b"only a utf-8 mark\n"
        );
    }

    #[test]
    fn a_binary_decision_is_over_the_whole_file_and_after_the_mark() {
        // Unmarked, anywhere in the file.
        assert!(!is_binary(b"plain text, no nul at all\n"));
        assert!(is_binary(b"nul at the front\x00"));
        let mut late = vec![b'a'; 4096];
        late.extend_from_slice(b"\x00tail");
        assert!(is_binary(&late), "a NUL at byte 4,096 is still a NUL");
        let mut just_past = vec![b'a'; 1023];
        just_past.push(0);
        assert!(
            is_binary(&just_past),
            "one byte past the old 1 KiB head, which is the whole defect"
        );

        // UTF-8 mark: preamble stripped, and a NUL after it is still a NUL.
        let mut utf8 = b"\xef\xbb\xbf".to_vec();
        utf8.extend_from_slice(b"marked, no nul\n");
        assert!(!is_binary(&utf8));
        let mut utf8_nul = utf8.clone();
        utf8_nul.push(0);
        assert!(is_binary(&utf8_nul));

        // UTF-16, both orders: a NUL is the code unit, never the lone byte that
        // follows every ASCII character in the file.
        for raw in [u16le("plain\nmarked\n"), u16be("plain\nmarked\n")] {
            assert!(!is_binary(&raw), "a UTF-16 file of ASCII is not half NULs");
        }
        for raw in [
            u16le("plain\nmarked\n\u{0}tail\n"),
            u16be("plain\nmarked\n\u{0}tail\n"),
        ] {
            assert!(is_binary(&raw), "a real U+0000 is the code unit 0x0000");
        }
        // Half a code unit at the end is not a NUL, in either order; the pair
        // it completes is.
        for mut raw in [u16le("plain\n"), u16be("plain\n")] {
            raw.push(0);
            assert!(!is_binary(&raw), "an odd tail byte decodes to U+FFFD");
            raw.push(0);
            assert!(is_binary(&raw), "and the code unit it completes is a NUL");
        }
    }

    #[test]
    fn unmarked_utf8_passes_through_at_full_buffer_width() {
        let input = vec![b'a'; 128 * 1024];
        let mut rest: &[u8] = &input;
        let mut max_req = 0usize;
        let mut calls = 0usize;
        let mut src = |dst: &mut [u8]| -> Result<usize, fmt::Error> {
            calls += 1;
            max_req = max_req.max(dst.len());
            let n = cmp::min(dst.len(), rest.len());
            dst[..n].copy_from_slice(&rest[..n]);
            rest = &rest[n..];
            Ok(n)
        };
        let mut tr = Transcoder::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        loop {
            let n = tr.read(&mut buf, &mut src).unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert_eq!(total, input.len());
        assert_eq!(
            max_req,
            64 * 1024,
            "unmarked stream must read straight into full 64 KiB caller buffer"
        );
        assert!(
            calls <= 4,
            "expected <= 4 source reads for 128 KiB (4B probe + two 64 KiB fills + EOF), got {calls}"
        );
    }
}
