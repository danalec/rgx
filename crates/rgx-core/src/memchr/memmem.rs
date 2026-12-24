// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime-dispatched SIMD substring search via [`crate::scan::pair_find`]
//! and [`crate::scan::pair_rfind`], yielding non-overlapping match offsets.

use core::fmt;

/// Returns the index of the first occurrence of `needle` in `haystack`.
///
/// If `needle` is empty, this returns `Some(0)`.
///
/// # Example
///
/// ```
/// use rgx_core::memchr::memmem;
///
/// assert_eq!(memmem::find(b"abcde", b"cd"), Some(2));
/// assert_eq!(memmem::find(b"abcde", b"xx"), None);
/// ```
#[must_use]
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() == 1 {
        return crate::memchr::memchr(needle[0], haystack);
    }
    crate::scan::pair_find(needle, haystack)
}

/// Returns the index of the last occurrence of `needle` in `haystack`.
///
/// If `needle` is empty, this returns `Some(haystack.len())`.
///
/// # Example
///
/// ```
/// use rgx_core::memchr::memmem;
///
/// assert_eq!(memmem::rfind(b"abcde", b"cd"), Some(2));
/// assert_eq!(memmem::rfind(b"abcde", b"xx"), None);
/// ```
#[must_use]
pub fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    if needle.len() == 1 {
        return crate::memchr::memrchr(needle[0], haystack);
    }
    crate::scan::pair_rfind(needle, haystack)
}

/// Returns an iterator over non-overlapping match start offsets of `needle` in `haystack`.
///
/// # Example
///
/// ```
/// use rgx_core::memchr::memmem;
///
/// let mut matches = memmem::find_iter(b"abcabcabc", b"abc");
/// assert_eq!(matches.next(), Some(0));
/// assert_eq!(matches.next(), Some(3));
/// assert_eq!(matches.next(), Some(6));
/// assert_eq!(matches.next(), None);
/// ```
#[must_use]
pub fn find_iter<'h, 'n, N: ?Sized + AsRef<[u8]>>(
    haystack: &'h [u8],
    needle: &'n N,
) -> FindIter<'h, 'n> {
    let needle = needle.as_ref();
    FindIter {
        haystack,
        needle,
        pair: if needle.len() >= 2 {
            crate::frequency::rarest_pair(needle)
        } else {
            None
        },
        tier: crate::scan::pair_tier(),
        pos: 0,
    }
}

/// Returns a reverse iterator over non-overlapping match start offsets of `needle` in `haystack`.
///
/// # Example
///
/// ```
/// use rgx_core::memchr::memmem;
///
/// let mut matches = memmem::rfind_iter(b"abcabcabc", b"abc");
/// assert_eq!(matches.next(), Some(6));
/// assert_eq!(matches.next(), Some(3));
/// assert_eq!(matches.next(), Some(0));
/// assert_eq!(matches.next(), None);
/// ```
#[must_use]
pub fn rfind_iter<'h, 'n, N: ?Sized + AsRef<[u8]>>(
    haystack: &'h [u8],
    needle: &'n N,
) -> FindRevIter<'h, 'n> {
    let needle = needle.as_ref();
    FindRevIter {
        haystack,
        needle,
        pair: if needle.len() >= 2 {
            crate::frequency::rarest_pair(needle)
        } else {
            None
        },
        tier: crate::scan::pair_tier(),
        pos: Some(haystack.len()),
    }
}

#[inline]
fn find_precomputed(
    haystack: &[u8],
    needle: &[u8],
    pair: Option<crate::frequency::RarePair>,
    tier: u8,
) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() == 1 {
        return crate::memchr::memchr(needle[0], haystack);
    }
    let p = pair?;
    crate::scan::pair_find_with(needle, p, haystack, tier)
}

#[inline]
fn rfind_precomputed(
    haystack: &[u8],
    needle: &[u8],
    pair: Option<crate::frequency::RarePair>,
    tier: u8,
) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    if needle.len() == 1 {
        return crate::memchr::memrchr(needle[0], haystack);
    }
    let p = pair?;
    crate::scan::pair_rfind_with(needle, p, haystack, tier)
}

/// Reusable substring searcher with precomputed rare-byte pair and SIMD tier.
///
/// # Example
///
/// ```
/// use rgx_core::memchr::memmem::Finder;
///
/// let finder = Finder::new(b"needle");
/// assert_eq!(finder.find(b"a needle here"), Some(2));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finder<'n> {
    needle: &'n [u8],
    pair: Option<crate::frequency::RarePair>,
    tier: u8,
}

impl<'n> Finder<'n> {
    /// Creates a new finder for the given needle.
    #[must_use]
    pub fn new<B: ?Sized + AsRef<[u8]>>(needle: &'n B) -> Finder<'n> {
        let needle = needle.as_ref();
        Finder {
            needle,
            pair: if needle.len() >= 2 {
                crate::frequency::rarest_pair(needle)
            } else {
                None
            },
            tier: crate::scan::pair_tier(),
        }
    }

    /// Returns the index of the first occurrence of the needle in the
    /// given haystack.
    #[must_use]
    pub fn find(&self, haystack: &[u8]) -> Option<usize> {
        find_precomputed(haystack, self.needle, self.pair, self.tier)
    }

    /// Returns the index of the last occurrence for the needle in the given
    /// haystack.
    #[must_use]
    pub fn rfind(&self, haystack: &[u8]) -> Option<usize> {
        rfind_precomputed(haystack, self.needle, self.pair, self.tier)
    }

    /// Returns an iterator over all non-overlapping occurrences of the
    /// needle in the given haystack.
    #[must_use]
    pub fn find_iter<'h>(&self, haystack: &'h [u8]) -> FindIter<'h, 'n> {
        FindIter {
            haystack,
            needle: self.needle,
            pair: self.pair,
            tier: self.tier,
            pos: 0,
        }
    }

    /// Returns an iterator over all non-overlapping occurrences of the
    /// needle in the given haystack, in reverse order.
    #[must_use]
    pub fn rfind_iter<'h>(&self, haystack: &'h [u8]) -> FindRevIter<'h, 'n> {
        FindRevIter {
            haystack,
            needle: self.needle,
            pair: self.pair,
            tier: self.tier,
            pos: Some(haystack.len()),
        }
    }

    /// The needle this finder searches for.
    #[must_use]
    pub fn needle(&self) -> &[u8] {
        self.needle
    }
}

/// A searcher for the *last* occurrence of a substring, built once and used
/// on many haystacks.
///
/// # Example
///
/// ```
/// use rgx_core::memchr::memmem::FinderRev;
///
/// let finder = FinderRev::new(b"needle");
/// assert_eq!(finder.rfind(b"a needle and a needle"), Some(15));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinderRev<'n> {
    needle: &'n [u8],
    pair: Option<crate::frequency::RarePair>,
    tier: u8,
}

impl<'n> FinderRev<'n> {
    /// Creates a new finder for the given needle.
    #[must_use]
    pub fn new<B: ?Sized + AsRef<[u8]>>(needle: &'n B) -> FinderRev<'n> {
        let needle = needle.as_ref();
        FinderRev {
            needle,
            pair: if needle.len() >= 2 {
                crate::frequency::rarest_pair(needle)
            } else {
                None
            },
            tier: crate::scan::pair_tier(),
        }
    }

    /// Returns the index of the last occurrence for the needle in the given
    /// haystack.
    #[must_use]
    pub fn rfind(&self, haystack: &[u8]) -> Option<usize> {
        rfind_precomputed(haystack, self.needle, self.pair, self.tier)
    }

    /// Returns an iterator over all non-overlapping occurrences of the
    /// needle in the given haystack, in reverse order.
    #[must_use]
    pub fn rfind_iter<'h>(&self, haystack: &'h [u8]) -> FindRevIter<'h, 'n> {
        FindRevIter {
            haystack,
            needle: self.needle,
            pair: self.pair,
            tier: self.tier,
            pos: Some(haystack.len()),
        }
    }

    /// The needle this finder searches for.
    #[must_use]
    pub fn needle(&self) -> &[u8] {
        self.needle
    }
}

/// A builder for a [`Finder`] and a [`FinderRev`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FinderBuilder {
    _private: (),
}

impl FinderBuilder {
    /// Create a new builder.
    #[must_use]
    pub fn new() -> FinderBuilder {
        FinderBuilder { _private: () }
    }

    /// Build a [`Finder`] for the given needle.
    #[must_use]
    pub fn build<'n, B: ?Sized + AsRef<[u8]>>(&self, needle: &'n B) -> Finder<'n> {
        Finder::new(needle)
    }

    /// Build a [`FinderRev`] for the given needle.
    #[must_use]
    pub fn build_rev<'n, B: ?Sized + AsRef<[u8]>>(&self, needle: &'n B) -> FinderRev<'n> {
        FinderRev::new(needle)
    }

    /// Build a [`Matcher`] for the given haystack and needle.
    #[must_use]
    pub fn matcher<'h, 'n, B: ?Sized + AsRef<[u8]>>(
        &self,
        haystack: &'h [u8],
        needle: &'n B,
    ) -> Matcher<'h, 'n> {
        Matcher {
            haystack,
            finder: Finder::new(needle),
        }
    }
}

/// A matcher for a substring in a particular haystack.
#[derive(Clone, Debug)]
pub struct Matcher<'h, 'n> {
    haystack: &'h [u8],
    finder: Finder<'n>,
}

impl<'h, 'n> Matcher<'h, 'n> {
    /// Returns the index of the first occurrence for the needle in the
    /// haystack.
    #[must_use]
    pub fn find(&self) -> Option<usize> {
        self.finder.find(self.haystack)
    }

    /// Returns the index of the last occurrence for the needle in the
    /// haystack.
    #[must_use]
    pub fn rfind(&self) -> Option<usize> {
        self.finder.rfind(self.haystack)
    }

    /// Returns an iterator over all non-overlapping occurrences of the
    /// needle in the haystack.
    #[must_use]
    pub fn find_iter(&self) -> FindIter<'h, 'n> {
        self.finder.find_iter(self.haystack)
    }

    /// Returns an iterator over all non-overlapping occurrences of the
    /// needle in the haystack, in reverse order.
    #[must_use]
    pub fn rfind_iter(&self) -> FindRevIter<'h, 'n> {
        self.finder.rfind_iter(self.haystack)
    }
}

/// Iterator over non-overlapping match start offsets of a substring in a haystack.
#[derive(Clone, Debug)]
pub struct FindIter<'h, 'n> {
    haystack: &'h [u8],
    needle: &'n [u8],
    pair: Option<crate::frequency::RarePair>,
    tier: u8,
    pos: usize,
}

impl<'h, 'n> Iterator for FindIter<'h, 'n> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let haystack = self.haystack.get(self.pos..)?;
        let idx = find_precomputed(haystack, self.needle, self.pair, self.tier)?;
        let pos = self.pos + idx;
        // Advance by at least 1 byte so empty needles terminate.
        self.pos = pos + self.needle.len().max(1);
        Some(pos)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self.haystack.len().checked_sub(self.pos) {
            None => (0, Some(0)),
            Some(haystack_len) => match self.needle.len() {
                0 => (haystack_len.saturating_add(1), haystack_len.checked_add(1)),
                needle_len => (0, Some(haystack_len / needle_len)),
            },
        }
    }
}

/// Reverse iterator over non-overlapping match start offsets of a substring in a haystack.
#[derive(Clone, Debug)]
pub struct FindRevIter<'h, 'n> {
    haystack: &'h [u8],
    needle: &'n [u8],
    pair: Option<crate::frequency::RarePair>,
    tier: u8,
    pos: Option<usize>,
}

impl<'h, 'n> Iterator for FindRevIter<'h, 'n> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let pos = self.pos?;
        let result = rfind_precomputed(&self.haystack[..pos], self.needle, self.pair, self.tier)?;
        // Step down by 1 when `pos == result` so empty needles terminate.
        if pos == result {
            self.pos = pos.checked_sub(1);
        } else {
            self.pos = Some(result);
        }
        Some(result)
    }
}

impl fmt::Debug for FinderBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FinderBuilder")
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    fn naive_find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() > haystack.len() {
            return None;
        }
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    fn naive_rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(haystack.len());
        }
        if needle.len() > haystack.len() {
            return None;
        }
        haystack.windows(needle.len()).rposition(|w| w == needle)
    }

    fn naive_find_iter(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos <= haystack.len() {
            let Some(rel) = naive_find(&haystack[pos..], needle) else {
                break;
            };
            let hit = pos + rel;
            out.push(hit);
            pos = hit + needle.len().max(1);
        }
        out
    }

    fn naive_rfind_iter(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut pos = Some(haystack.len());
        while let Some(end) = pos {
            let Some(hit) = naive_rfind(&haystack[..end], needle) else {
                break;
            };
            out.push(hit);
            pos = if hit == end {
                end.checked_sub(1)
            } else {
                Some(hit)
            };
        }
        out
    }

    #[test]
    fn memmem_matches_scalar_oracle() {
        let haystacks: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"abc",
            b"abcabcabc",
            b"aaaaaaaaaaaaaaaa",
            b"the quick brown fox jumps over the lazy dog",
            b"needle12345",
            b"needle12345 needle12345 needle12345",
            &[b'x'; 16],
            &[b'x'; 17],
            &[b'x'; 32],
            &[b'x'; 33],
            &[b'x'; 64],
            &[b'x'; 65],
            &[b'x'; 128],
        ];
        let needles: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"abc",
            b"xx",
            b"needle",
            b"needle12345",
            b"zz",
            b"quick",
            b"e",
        ];
        let builder = super::FinderBuilder::new();
        for hay in haystacks {
            for needle in needles {
                let want_f = naive_find(hay, needle);
                let want_r = naive_rfind(hay, needle);
                let want_fi = naive_find_iter(hay, needle);
                let want_ri = naive_rfind_iter(hay, needle);

                assert_eq!(
                    super::find(hay, needle),
                    want_f,
                    "find({needle:?}) over {} bytes",
                    hay.len()
                );
                assert_eq!(
                    super::rfind(hay, needle),
                    want_r,
                    "rfind({needle:?}) over {} bytes",
                    hay.len()
                );
                assert_eq!(
                    super::find_iter(hay, needle).collect::<Vec<_>>(),
                    want_fi,
                    "find_iter({needle:?}) over {} bytes",
                    hay.len()
                );
                assert_eq!(
                    super::rfind_iter(hay, needle).collect::<Vec<_>>(),
                    want_ri,
                    "rfind_iter({needle:?}) over {} bytes",
                    hay.len()
                );

                let finder = builder.build(needle);
                let finder_rev = builder.build_rev(needle);
                let matcher = builder.matcher(hay, needle);
                assert_eq!(finder.needle(), *needle);
                assert_eq!(finder_rev.needle(), *needle);
                assert_eq!(finder.find(hay), want_f);
                assert_eq!(finder.rfind(hay), want_r);
                assert_eq!(finder_rev.rfind(hay), want_r);
                assert_eq!(matcher.find(), want_f);
                assert_eq!(matcher.rfind(), want_r);
                assert_eq!(matcher.find_iter().collect::<Vec<_>>(), want_fi);
                assert_eq!(matcher.rfind_iter().collect::<Vec<_>>(), want_ri);
            }
        }
    }

    #[test]
    fn every_pair_tier_matches_scalar_oracle() {
        let mut hay = Vec::new();
        let mut x: u64 = 0x243f_6a88_85a3_08d3;
        for _ in 0..300 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            hay.push((x % 17) as u8 + b'a');
        }
        let max_tier = crate::scan::pair_tier();
        for (needle, at) in [
            (&b"qq"[..], 0usize),
            (&b"qq"[..], 15),
            (&b"qq"[..], 16),
            (&b"qq"[..], 31),
            (&b"qq"[..], 32),
            (&b"qq"[..], 63),
            (&b"qq"[..], 64),
            (&b"zzz"[..], 128),
            (&b"zzz"[..], 297),
            (&b"needle12345"[..], 289),
        ] {
            let mut h = hay.clone();
            h[at..at + needle.len()].copy_from_slice(needle);
            let want_f = naive_find(&h, needle);
            let want_r = naive_rfind(&h, needle);
            let pair = crate::frequency::rarest_pair(needle).expect("len >= 2");

            for tier in 0..=max_tier {
                assert_eq!(
                    crate::scan::pair_find_with(needle, pair, &h, tier),
                    want_f,
                    "tier={tier} find({needle:?}) planted at {at}"
                );
                assert_eq!(
                    crate::scan::pair_rfind_with(needle, pair, &h, tier),
                    want_r,
                    "tier={tier} rfind({needle:?}) planted at {at}"
                );
            }
        }
    }
}
