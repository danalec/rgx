// SPDX-License-Identifier: AGPL-3.0-only

//! Byte-oriented pattern-matching trait driving the line searcher.

use alloc::vec::Vec;

use super::searcher::{LineCandidates, Origin};

/// A compiled pattern that can be located in a byte slice.
pub trait Matcher: Send + Sync {
    /// Byte offset of the first match at or after `at`, or `None`.
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize>;

    /// Byte span of the first match at or after `at`, or `None`.
    /// Its `start` must agree with [`find_at`](Matcher::find_at).
    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<core::ops::Range<usize>>;

    /// Whether a match begins at `at` (must agree with [`find_at`](Matcher::find_at)).
    fn is_match_at(&self, hay: &[u8], at: usize) -> bool;

    /// Whether a byte-engine match spanning `window` settles its line directly.
    ///
    /// May depend only on `window_ascii` so callers can hoist the check once per
    /// buffer. Matchers returning `false` must handle `any_match_in` without candidates.
    fn decides_window(&self, _window: &[u8], _window_ascii: bool) -> bool {
        true
    }

    /// Whether [`decides_window`](Matcher::decides_window) can ever return `false`.
    /// Controls whether the searcher populates its non-ASCII bitmap.
    fn may_decline_lines(&self) -> bool {
        false
    }

    /// Whether any match begins in `line`, optionally accelerating via `cands`
    /// (offsets relative to `line` whose interpretation is given by `origin`).
    fn any_match_in(&self, line: &[u8], cands: LineCandidates<'_>, origin: Origin) -> bool {
        let _ = (cands, origin);
        self.find_span_at(line, 0).is_some()
    }

    /// Whether every match must start at offset 0 of a line (`^`-anchored).
    fn line_anchored(&self) -> bool {
        false
    }

    /// Whether the pattern can match any input (false for empty literals).
    fn can_match(&self) -> bool {
        true
    }

    /// Whether the pattern matches an empty line, gating whole-buffer prefilter skips.
    fn matches_empty(&self) -> bool {
        self.find_span_at(b"", 0).is_some()
    }
}

/// Fixed byte-string matcher with optional ASCII-only case folding.
pub struct LiteralMatcher {
    needle: Vec<u8>,
    case_insensitive: bool,
}

impl LiteralMatcher {
    /// An exact-match matcher for `needle`.
    pub fn new(needle: &[u8]) -> Self {
        Self {
            needle: needle.to_vec(),
            case_insensitive: false,
        }
    }

    /// An ASCII-case-insensitive matcher.
    pub fn new_case_insensitive(needle: &[u8]) -> Self {
        Self {
            needle: needle.to_vec(),
            case_insensitive: true,
        }
    }

    /// The pattern bytes, as given.
    pub fn needle(&self) -> &[u8] {
        &self.needle
    }

    /// True when the pattern is worth looking for at all.
    pub fn is_fast(&self) -> bool {
        !self.needle.is_empty()
    }

    #[inline]
    fn byte_eq(&self, a: u8, b: u8) -> bool {
        if self.case_insensitive {
            a.eq_ignore_ascii_case(&b)
        } else {
            a == b
        }
    }
}

impl Matcher for LiteralMatcher {
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize> {
        let n = self.needle.len();
        if n == 0 || at > hay.len() || hay.len() - at < n {
            return None;
        }
        if !self.case_insensitive {
            return crate::memchr::memmem::find(&hay[at..], &self.needle).map(|rel| at + rel);
        }
        crate::text_util::find_ascii_ci(hay, at, &self.needle)
    }

    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        self.find_at(hay, at)
            .map(|start| start..start + self.needle.len())
    }

    fn is_match_at(&self, hay: &[u8], at: usize) -> bool {
        let n = self.needle.len();
        if n == 0 {
            return false;
        }
        let Some(end) = at.checked_add(n) else {
            return false;
        };
        let Some(window) = hay.get(at..end) else {
            return false;
        };
        window
            .iter()
            .zip(self.needle.iter())
            .all(|(&a, &b)| self.byte_eq(a, b))
    }

    fn can_match(&self) -> bool {
        !self.needle.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn finds_at_every_offset() {
        let m = LiteralMatcher::new(b"needle");
        let hay = b"a needle b needle c";
        assert_eq!(m.find_at(hay, 0), Some(2));
        assert_eq!(m.find_at(hay, 3), Some(11));
        assert_eq!(m.find_at(hay, 12), None);
        assert_eq!(m.find_at(hay, 13), None);
    }

    #[test]
    fn honours_the_start_offset() {
        let m = LiteralMatcher::new(b"aa");
        let hay = b"aaaa";
        assert_eq!(m.find_at(hay, 0), Some(0));
        assert_eq!(m.find_at(hay, 1), Some(1));
        assert_eq!(m.find_at(hay, 2), Some(2));
        assert_eq!(m.find_at(hay, 3), None);
        assert_eq!(m.find_at(hay, 4), None);
    }

    #[test]
    fn is_match_at_agrees_with_find_at() {
        let cases: &[(&[u8], &[u8], bool)] = &[
            (b"hello world", b"world", false),
            (b"hello world", b"hello", false),
            (b"hello world", b"zzz", false),
            (b"aXbXc", b"X", false),
        ];
        for (hay, needle, ci) in cases {
            let m = if *ci {
                LiteralMatcher::new_case_insensitive(needle)
            } else {
                LiteralMatcher::new(needle)
            };
            for at in 0..=hay.len() {
                let anchored = m.is_match_at(hay, at);
                let found = m.find_at(hay, at);
                if anchored {
                    assert_eq!(
                        found,
                        Some(at),
                        "is_match_at true but find_at != at at={at}"
                    );
                }
                if let Some(f) = found {
                    assert!(
                        m.is_match_at(hay, f),
                        "find_at gave {f} but is_match_at says no"
                    );
                }
            }
        }
    }

    #[test]
    fn case_insensitive_is_ascii_only() {
        let m = LiteralMatcher::new_case_insensitive(b"ABC");
        assert_eq!(m.find_at(b"xxabcxx", 0), Some(2));
        assert_eq!(m.find_at(b"xxABCxx", 0), Some(2));
        assert_eq!(m.find_at(b"xx\xC3\xA9xx", 0), None);
    }

    #[test]
    fn empty_needle_cannot_match() {
        let m = LiteralMatcher::new(b"");
        assert!(!m.can_match());
        assert!(!m.is_fast());
        assert_eq!(m.find_at(b"anything", 0), None);
        assert!(!m.is_match_at(b"anything", 0));
    }

    #[test]
    fn out_of_range_offsets_are_safe() {
        let m = LiteralMatcher::new(b"abc");
        let hay = b"abc";
        assert_eq!(m.find_at(hay, 4), None);
        assert_eq!(m.find_at(hay, usize::MAX), None);
        assert!(!m.is_match_at(hay, 3));
        assert!(!m.is_match_at(hay, usize::MAX));
    }

    #[test]
    fn needle_longer_than_haystack() {
        let m = LiteralMatcher::new(b"abcdefgh");
        assert_eq!(m.find_at(b"abc", 0), None);
    }

    #[test]
    fn works_on_non_utf8_bytes() {
        let m = LiteralMatcher::new(&[0xFF, 0xFE]);
        let hay = vec![0x00, 0xFF, 0xFE, 0x00];
        assert_eq!(m.find_at(&hay, 0), Some(1));
        assert!(m.is_match_at(&hay, 1));
    }
}
