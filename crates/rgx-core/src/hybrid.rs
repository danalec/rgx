// SPDX-License-Identifier: AGPL-3.0-only

//! Per-line hybrid dispatch between [`ByteRegex`] and a caller-supplied [`UnicodeMatcher`].
//!
//! [`HybridMatcher`] runs [`ByteRegex`] on pure-ASCII windows (where byte and
//! codepoint classes coincide) and delegates non-ASCII lines or windows to
//! [`UnicodeMatcher`].

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::matcher::Matcher;
use super::regex::ByteRegex;
use super::searcher::{CandidateSource, Candidates, LineCandidates, Origin};

/// Line-oriented Unicode regex delegate (`line` excludes its line terminator).
pub trait UnicodeMatcher: Send + Sync {
    /// Span of the leftmost match at or after `at` in `line`, or `None`.
    fn find_span(&self, line: &[u8], at: usize) -> Option<core::ops::Range<usize>>;

    /// Whether a match begins exactly at `at`.
    fn is_match_at(&self, line: &[u8], at: usize) -> bool {
        matches!(self.find_span(line, at), Some(s) if s.start == at)
    }

    /// Whether the pattern can match at all.
    fn can_match(&self) -> bool {
        true
    }
}

/// True if every byte in `bytes` is `< 0x80`.
#[inline]
pub fn is_ascii(bytes: &[u8]) -> bool {
    bytes.is_ascii()
}

/// Dispatches ASCII windows/lines to [`ByteRegex`] and non-ASCII ones to `D`.
pub struct HybridMatcher<'a, D> {
    byte: &'a ByteRegex,
    unicode: D,
    /// Caseless non-ASCII pattern: Unicode folding can match ASCII lines differently.
    fold_risky: bool,
    /// Case-sensitive literal or pure-ASCII pattern where `byte` and `unicode` always agree.
    byte_always_decides: bool,
    /// Cached whole-buffer ASCII check recorded during candidate generation.
    buffer_ascii: AtomicBool,
}

impl<'a, D: UnicodeMatcher> HybridMatcher<'a, D> {
    /// Pair `byte` with `unicode` fallback for lines `byte` cannot decide alone.
    pub fn new(byte: &'a ByteRegex, unicode: D) -> Self {
        let fold_risky = byte.is_case_insensitive() && !byte.as_bytes().is_ascii();
        let byte_always_decides =
            (byte.has_fast_literal() || byte.is_pure_ascii()) && !byte.is_case_insensitive();
        HybridMatcher {
            byte,
            unicode,
            fold_risky,
            byte_always_decides,
            buffer_ascii: AtomicBool::new(false),
        }
    }

    /// Wrap `byte` when `unicode` is an identical byte-mode delegate so `byte` decides everything.
    pub fn byte_only(byte: &'a ByteRegex, unicode: D) -> Self {
        HybridMatcher {
            byte,
            unicode,
            fold_risky: false,
            byte_always_decides: true,
            buffer_ascii: AtomicBool::new(false),
        }
    }

    #[inline]
    fn byte_decides(&self, hay: &[u8]) -> bool {
        if self.byte_always_decides {
            return true;
        }
        !self.fold_risky && (self.buffer_ascii.load(Ordering::Relaxed) || is_ascii(hay))
    }
}

impl<'a, D: UnicodeMatcher> Matcher for HybridMatcher<'a, D> {
    #[inline]
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize> {
        if self.byte_decides(hay) {
            self.byte.find_at(hay, at)
        } else {
            self.unicode.find_span(hay, at).map(|s| s.start)
        }
    }

    #[inline]
    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        if self.byte_decides(hay) {
            self.byte.find_span_at(hay, at)
        } else {
            self.unicode.find_span(hay, at)
        }
    }

    #[inline]
    fn is_match_at(&self, hay: &[u8], at: usize) -> bool {
        if self.byte_decides(hay) {
            self.byte.is_match_at(hay, at)
        } else {
            self.unicode.is_match_at(hay, at)
        }
    }

    #[inline]
    fn any_match_in(&self, line: &[u8], cands: LineCandidates<'_>, origin: Origin) -> bool {
        if self.byte_decides(line) {
            self.byte.any_match_in(line, cands, origin)
        } else {
            self.unicode.find_span(line, 0).is_some()
        }
    }

    fn line_anchored(&self) -> bool {
        self.byte.line_anchored()
    }

    fn can_match(&self) -> bool {
        self.byte.can_match() && self.unicode.can_match()
    }

    fn decides_window(&self, _window: &[u8], window_ascii: bool) -> bool {
        self.byte_always_decides || (!self.fold_risky && window_ascii)
    }

    fn may_decline_lines(&self) -> bool {
        !self.byte_always_decides && !self.fold_risky
    }
}

impl<'a, D: UnicodeMatcher> CandidateSource for HybridMatcher<'a, D> {
    fn candidates<'b>(&'b self, hay: &'b [u8], out: &'b mut Vec<usize>) -> Candidates<'b> {
        if self.fold_risky || !self.byte.has_prefilter() {
            return Candidates::every(hay.len());
        }
        if self.byte_always_decides {
            if let Some(c) = self.byte.fast_candidates_lazy(hay) {
                return c;
            }
            out.clear();
            let anchor = self.byte.fast_candidates_with_origin(hay, out);
            return Candidates::of(out).with_origin(anchor);
        }
        let needs_widening = !self.byte.has_pure_ascii_prefilter();
        let all_ascii = is_ascii(hay);
        self.buffer_ascii.store(all_ascii, Ordering::Relaxed);
        if all_ascii || !needs_widening {
            if let Some(c) = self.byte.fast_candidates_lazy(hay) {
                return c;
            }
            out.clear();
            let anchor = self.byte.fast_candidates_with_origin(hay, out);
            return Candidates::of(out).with_origin(anchor);
        }
        out.clear();
        let anchor = self.byte.fast_candidates_with_origin(hay, out);
        widen_to_non_ascii_lines(hay, out);
        Candidates::of(out).with_origin(anchor)
    }

    fn map_candidates(
        &self,
        hay: &[u8],
        out: &mut crate::scan::BitMap,
    ) -> Option<super::searcher::Origin> {
        if self.fold_risky || !self.byte.has_prefilter() {
            return None;
        }
        let needs_widening = !self.byte.has_pure_ascii_prefilter();
        if !self.byte_always_decides {
            let all_ascii = is_ascii(hay);
            self.buffer_ascii
                .store(all_ascii, core::sync::atomic::Ordering::Relaxed);
            if !all_ascii && needs_widening {
                return None;
            }
        }
        self.byte.map_candidates(hay, out)
    }

    fn map_is_match_mask(&self, hay: &[u8]) -> Option<(usize, usize)> {
        if self.fold_risky || !self.byte.has_prefilter() {
            return None;
        }
        self.byte.map_is_match_mask(hay)
    }

    fn pair_needle(&self) -> Option<(usize, &[u8])> {
        if self.byte_always_decides || (!self.fold_risky && self.byte.has_pure_ascii_prefilter()) {
            self.byte.pair_needle()
        } else {
            None
        }
    }

    fn fast_skip_find(&self, hay: &[u8]) -> Option<Option<usize>> {
        if self.byte_always_decides || (!self.fold_risky && self.byte.has_pure_ascii_prefilter()) {
            self.byte.fast_skip_find(hay)
        } else {
            None
        }
    }

    fn fast_skip_find_or_byte(&self, hay: &[u8], stop: u8) -> Option<crate::scan::PairOrByte> {
        if self.byte_always_decides || (!self.fold_risky && self.byte.has_pure_ascii_prefilter()) {
            self.byte.fast_skip_find_or_byte(hay, stop)
        } else {
            None
        }
    }

    fn deciding_match_mask(&self) -> Option<&crate::scan::MatchMask> {
        if self.byte_always_decides {
            self.byte.deciding_match_mask()
        } else {
            None
        }
    }

    fn direct_prefix_suffix(&self) -> Option<(&[u8], &[u8], usize)> {
        if self.byte_always_decides {
            self.byte.direct_prefix_suffix()
        } else {
            None
        }
    }

    fn exact_byte_set(&self) -> Option<([u8; 3], usize)> {
        if self.byte_always_decides {
            self.byte.exact_byte_set()
        } else {
            None
        }
    }
}

/// Merge start offsets of non-ASCII lines into `out` while preserving strictly
/// ascending order for `Candidates::in_line`.
fn widen_to_non_ascii_lines(hay: &[u8], out: &mut Vec<usize>) {
    let mut extra: Vec<usize> = Vec::new();
    let mut start = 0usize;
    while start < hay.len() {
        let end = match crate::memchr::memchr(b'\n', &hay[start..]) {
            Some(i) => start + i,
            None => hay.len(),
        };
        if !is_ascii(&hay[start..end]) {
            extra.push(start);
        }
        start = end + 1;
    }
    if extra.is_empty() {
        return;
    }
    let mut merged = Vec::with_capacity(out.len() + extra.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < out.len() || j < extra.len() {
        let take = match (out.get(i), extra.get(j)) {
            (Some(&a), Some(&b)) if a < b => {
                i += 1;
                a
            }
            (Some(&a), Some(&b)) if a > b => {
                j += 1;
                b
            }
            (Some(&a), Some(_)) => {
                i += 1;
                j += 1;
                a
            }
            (Some(&a), None) => {
                i += 1;
                a
            }
            (None, Some(&b)) => {
                j += 1;
                b
            }
            (None, None) => break,
        };
        merged.push(take);
    }
    *out = merged;
}

#[cfg(test)]
mod tests {
    use super::is_ascii;
    use alloc::vec::Vec;

    #[test]
    fn is_ascii_agrees_with_a_byte_test_at_every_length() {
        for len in 0..200usize {
            let clean = alloc::vec![b'a'; len];
            assert!(is_ascii(&clean), "len {len}");
            for at in 0..len {
                let mut dirty = clean.clone();
                dirty[at] = 0xC3;
                assert!(!is_ascii(&dirty), "len {len} high byte at {at}");
            }
        }
        assert!(is_ascii(b""));
        assert!(!is_ascii(b"\x80"));
        assert!(!is_ascii(b"\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x80"));
    }

    #[test]
    fn widening_keeps_the_stream_ascending() {
        use super::widen_to_non_ascii_lines;
        let cases: &[&[u8]] = &[
            b"plain\n",
            "caf\u{e9}\nplain\n".as_bytes(),
            "plain\ncaf\u{e9}\n".as_bytes(),
            "needle\ncaf\u{e9} needle\nneedle\n".as_bytes(),
            "caf\u{e9} needle\nplain needle\n".as_bytes(),
        ];
        for hay in cases {
            for lit in [0usize, 2, 5, 7] {
                let mut out: Vec<usize> = (0..lit).map(|i| i * 3).collect();
                out.sort_unstable();
                out.retain(|&o| o < hay.len());
                let before = out.clone();
                widen_to_non_ascii_lines(hay, &mut out);
                for w in out.windows(2) {
                    assert!(w[0] < w[1], "not ascending: {out:?} for {hay:?}");
                }
                for o in &before {
                    assert!(out.contains(o), "lost literal candidate {o}");
                }
            }
        }
    }
}
