// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming line searcher driving a [`Matcher`] and reporting matches and
//! context lines through a [`Sink`].
//!
//! Supports single-pass slice search ([`Searcher::search_slice`]), zero-copy
//! line-aligned window search ([`Searcher::search_windows`]), and rolling-buffer
//! stream search ([`Searcher::search_reader`]) with BOM transcoding and
//! optional buffer-level [`CandidateSource`] prefiltering.

use alloc::vec::Vec;
use core::fmt;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64::*;

use super::matcher::Matcher;
use super::scan::{BitMap, MAX_BITMAP_INPUT};

use crate::encoding;

/// The line terminator, and the byte treated as binary.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LineTerminator {
    /// The byte that ends a line.
    pub line_term: u8,
}

impl Default for LineTerminator {
    fn default() -> Self {
        Self { line_term: b'\n' }
    }
}

/// How binary data is handled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BinaryDetection {
    /// Do nothing. A NUL is an ordinary byte.
    None,
    /// Stop at the first occurrence of this byte, reporting only matches before it.
    Quit(u8),
    /// Replace every occurrence of this byte with the line terminator and keep searching.
    Convert(u8),
}

/// Prefix window inspected for a binary sentinel before searching a slice.
const BINARY_PROBE: usize = 64 * 1024;

/// Optional buffer-level prefilter producing a superset of match start offsets.
pub trait CandidateSource: Send + Sync {
    /// Return ascending candidate offsets in `hay`, reusing `out` as scratch.
    fn candidates<'a>(&'a self, hay: &'a [u8], out: &'a mut Vec<usize>) -> Candidates<'a>;

    /// Fill `out` with a set bit at each candidate offset in `hay`, returning its [`Origin`].
    fn map_candidates(&self, _hay: &[u8], _out: &mut BitMap) -> Option<Origin> {
        None
    }

    /// The pair-anchored needle and its offset in every match, when the
    /// source's kernel is `pair_bits`. Used by the caller to fuse the pair
    /// scan with `term_bits` via [`super::scan::pair_term_bits`].
    fn pair_needle(&self) -> Option<(usize, &[u8])> {
        None
    }

    /// Fast zero-bitmap-write check for the earliest possible candidate offset
    /// in `hay`.
    ///
    /// Returns:
    /// - `Some(None)` when `hay` is guaranteed to contain no match,
    /// - `Some(Some(pos))` when every byte strictly before `pos` cannot start a
    ///   required anchor,
    /// - `None` when this source has no whole-slice fast-skip kernel.
    fn fast_skip_find(&self, _hay: &[u8]) -> Option<Option<usize>> {
        None
    }

    /// Fused single-pass fast-skip and binary sentinel (`stop`) probe.
    fn fast_skip_find_or_byte(&self, _hay: &[u8], _stop: u8) -> Option<crate::scan::PairOrByte> {
        None
    }

    /// A deciding, gap-free [`crate::scan::MatchMask`] whose line cut holds
    /// across the whole pattern, used for zero-bitmap-write bulk line counting.
    fn deciding_match_mask(&self) -> Option<&crate::scan::MatchMask> {
        None
    }

    /// Exact case-sensitive `prefix .{min_gap,} suffix` shape (both `>= 2`
    /// bytes) when the pattern matches iff `prefix` is followed by `suffix`
    /// on the same line, used for zero-bitmap-write bulk line counting.
    fn direct_prefix_suffix(&self) -> Option<(&[u8], &[u8], usize)> {
        None
    }

    /// Exact 1-, 2-, or 3-byte whole-pattern set (`e`, `a|b`, `a|b|c`) when a
    /// hit of any byte in the set IS a match, used for zero-bitmap-write bulk
    /// line counting.
    fn exact_byte_set(&self) -> Option<([u8; 3], usize)> {
        None
    }

    /// Return `(line_cut, window_span)` when [`Self::map_candidates`] fills a deciding match mask.
    fn map_is_match_mask(&self, _hay: &[u8]) -> Option<(usize, usize)> {
        None
    }
}

/// Ascending candidate offsets of one buffer, yielded once each.
pub struct Candidates<'a> {
    supply: Supply<'a>,
    idx: usize,
    origin: Origin,
    /// True when every candidate bit settles a match without literal confirmation.
    decides: bool,
    /// Narrowest branch width of a deciding match mask (used for line-end cut).
    mask_width: usize,
    /// Widest branch width of a deciding match mask (tested by the ASCII window rule).
    window_span: usize,
}

/// How a candidate offset relates to the match start during confirmation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// Match begins this many bytes before the candidate.
    Fixed(usize),
    /// Match is anchored at line start (`^`); candidate proves liveness only.
    LineStart,
    /// Match start offset relative to the candidate is unbounded; confirm the whole line.
    Unknown,
}

enum Supply<'a> {
    Reported(&'a [usize]),
    Every(usize),
    Scan {
        hay: &'a [u8],
        scan: ByteSet,
        at: usize,
    },
    Bits {
        bits: &'a BitMap,
        at: usize,
    },
}

/// A 1-, 2-, or 3-byte needle set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ByteSet {
    /// Single byte.
    One(u8),
    /// Either of two bytes.
    Two(u8, u8),
    /// Any of three bytes.
    Three(u8, u8, u8),
}

impl ByteSet {
    /// Build a 1- or 2-byte set, collapsing equal bytes to [`Self::One`].
    #[must_use]
    pub fn of(a: u8, b: u8) -> Self {
        if a == b {
            Self::One(a)
        } else {
            Self::Two(a, b)
        }
    }

    /// First offset in `hay[start..stop]` matching a member of this set.
    #[inline]
    fn find(&self, hay: &[u8], start: usize, stop: usize) -> Option<usize> {
        let s = &hay[start..stop];
        let at = match *self {
            Self::One(a) => crate::memchr::memchr(a, s),
            Self::Two(a, b) if a == b => crate::memchr::memchr(a, s),
            Self::Two(a, b) => crate::memchr::memchr2(a, b, s),
            Self::Three(a, b, c) => crate::memchr::memchr3(a, b, c, s),
        };
        at.map(|i| start + i)
    }
}

impl<'a> Candidates<'a> {
    /// A stream over `offsets`, which must be ascending.
    pub fn of(offsets: &'a [usize]) -> Self {
        Self {
            supply: Supply::Reported(offsets),
            idx: 0,
            origin: Origin::Fixed(0),
            decides: false,
            mask_width: 0,
            window_span: 0,
        }
    }

    /// A stream over every offset in a buffer of `len` bytes.
    pub fn every(len: usize) -> Self {
        Self {
            supply: Supply::Every(len),
            idx: 0,
            origin: Origin::Fixed(0),
            decides: false,
            mask_width: 0,
            window_span: 0,
        }
    }

    /// Stream offsets of `needle` in `hay` on demand.
    pub fn of_byte(hay: &'a [u8], needle: u8) -> Self {
        Self::of_bytes2(hay, needle, needle)
    }

    /// Stream offsets of `needle` or `needle2` in `hay` on demand.
    pub fn of_bytes2(hay: &'a [u8], needle: u8, needle2: u8) -> Self {
        Self::of_set(hay, ByteSet::of(needle, needle2))
    }

    /// Stream offsets of `hay` holding a member of `set`.
    pub fn of_set(hay: &'a [u8], set: ByteSet) -> Self {
        Self {
            supply: Supply::Scan {
                hay,
                scan: set,
                at: 0,
            },
            idx: 0,
            origin: Origin::Fixed(0),
            decides: false,
            mask_width: 0,
            window_span: 0,
        }
    }

    /// Stream candidate offsets marked in `bits` (which must cover `hay`).
    pub fn of_bits(bits: &'a BitMap) -> Self {
        Self {
            supply: Supply::Bits { bits, at: 0 },
            idx: 0,
            origin: Origin::Fixed(0),
            decides: false,
            mask_width: 0,
            window_span: 0,
        }
    }

    /// Stream a deciding match mask where `width` is the narrowest branch width
    /// (line-end cut) and `span` is the widest branch span (ASCII window test).
    pub fn of_mask(bits: &'a BitMap, width: usize, span: usize) -> Self {
        Self {
            supply: Supply::Bits { bits, at: 0 },
            idx: 0,
            origin: Origin::Fixed(0),
            decides: width != 0,
            mask_width: width,
            window_span: span,
        }
    }

    /// Whether a candidate in this stream IS a match. See [`Self::decides`].
    #[must_use]
    pub fn decides(&self) -> bool {
        self.decides
    }

    /// How many bytes a match needs at the end of a line for a bit inside it
    /// to be a match of that line. Zero when this stream is not a match mask.
    #[must_use]
    pub fn mask_width(&self) -> usize {
        self.mask_width
    }

    /// How many bytes a match at a bit can cover at the widest -- the span
    /// the window rule tests. Zero when this stream is not a match mask.
    #[must_use]
    pub fn mask_window(&self) -> usize {
        self.window_span
    }

    /// The underlying candidate bitmap words when this stream is backed by
    /// `Supply::Bits`, or `None` otherwise.
    #[inline]
    fn bitmap_words(&self) -> Option<&[u64]> {
        match self.supply {
            Supply::Bits { bits, .. } => Some(bits.words()),
            _ => None,
        }
    }

    /// Attach the match [`Origin`] for candidate confirmation.
    #[must_use]
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    /// Match [`Origin`] of candidates in this stream.
    #[must_use]
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// Return `true` when `[from, to)` contains no candidates.
    #[must_use]
    pub fn is_empty_in(&self, from: usize, to: usize) -> bool {
        match &self.supply {
            Supply::Reported(offsets) => !offsets.iter().any(|&o| o >= from && o < to),
            Supply::Every(len) => to.min(*len) <= from,
            Supply::Scan { hay, scan, .. } => {
                let stop = to.min(hay.len());
                from >= stop || scan.find(hay, from, stop).is_none()
            }
            Supply::Bits { bits, .. } => !bits.any_set(from, to),
        }
    }

    /// Return `true` when the stream filters offsets (`false` for unanchored streams
    /// covering every byte, where jumping would not advance).
    #[must_use]
    pub fn has_anchor(&self) -> bool {
        !matches!(self.supply, Supply::Every(_))
    }

    /// First candidate at or after `from`, parking the stream cursor on the hit
    /// so a subsequent [`Self::in_line`] still yields it.
    pub fn next_offset(&mut self, from: usize) -> Option<usize> {
        match &mut self.supply {
            Supply::Reported(offsets) => {
                let offsets: &'a [usize] = offsets;
                while self.idx < offsets.len() && offsets[self.idx] < from {
                    self.idx += 1;
                }
                offsets.get(self.idx).copied()
            }
            Supply::Every(len) => (from < *len).then_some(from),
            Supply::Scan { hay, scan, at } => {
                let (hay, scan): (&'a [u8], ByteSet) = (*hay, *scan);
                let f = core::cmp::max(*at, from).min(hay.len());
                let hit = scan.find(hay, f, hay.len());
                *at = hit.unwrap_or(hay.len());
                hit
            }
            Supply::Bits { bits, at } => {
                let words = bits.words();
                let stop = bits.len();
                let start = core::cmp::max(*at, from).min(stop);
                let mut i = start / 64;
                if i >= words.len() {
                    *at = stop;
                    return None;
                }
                let w = words[i] & (!0u64 << (start % 64));
                if w != 0 {
                    let hit = i * 64 + w.trailing_zeros() as usize;
                    *at = core::cmp::min(hit, stop);
                    return (hit < stop).then_some(hit);
                }
                i += 1;
                while i + 4 <= words.len() {
                    let w0 = words[i];
                    let w1 = words[i + 1];
                    let w2 = words[i + 2];
                    let w3 = words[i + 3];
                    if (w0 | w1 | w2 | w3) != 0 {
                        let (w_nz, offset) = if w0 != 0 {
                            (w0, 0)
                        } else if w1 != 0 {
                            (w1, 1)
                        } else if w2 != 0 {
                            (w2, 2)
                        } else {
                            (w3, 3)
                        };
                        let hit = (i + offset) * 64 + w_nz.trailing_zeros() as usize;
                        *at = core::cmp::min(hit, stop);
                        return (hit < stop).then_some(hit);
                    }
                    i += 4;
                }
                while i < words.len() {
                    let cur = words[i];
                    if cur != 0 {
                        let hit = i * 64 + cur.trailing_zeros() as usize;
                        *at = core::cmp::min(hit, stop);
                        return (hit < stop).then_some(hit);
                    }
                    i += 1;
                }
                *at = stop;
                None
            }
        }
    }

    /// Settle whether `[start, end)` matches from a deciding mask's bits, cutting
    /// the trailing `mask_width - 1` bytes that cannot fit a full match.
    #[inline]
    pub fn line_matches(&mut self, start: usize, end: usize) -> Option<bool> {
        if !self.decides {
            return None;
        }
        let cut = if self.mask_width > 1 {
            end.saturating_sub(self.mask_width - 1).max(start)
        } else {
            end
        };
        match &mut self.supply {
            Supply::Bits { bits, at } => {
                let from = core::cmp::max(*at, start);
                *at = end;
                Some(bits.any_set(from, cut))
            }
            _ => None,
        }
    }

    /// Yield candidates within `[start, end)` as offsets relative to `start`,
    /// advancing the stream cursor to `end`.
    pub fn in_line(&mut self, start: usize, end: usize) -> LineCandidates<'a> {
        let cut = if self.mask_width > 1 {
            end.saturating_sub(self.mask_width - 1).max(start)
        } else {
            end
        };
        let supply = match &mut self.supply {
            Supply::Reported(offsets) => {
                let offsets: &'a [usize] = offsets;
                while self.idx < offsets.len() && offsets[self.idx] < start {
                    self.idx += 1;
                }
                let mut to = self.idx;
                while to < offsets.len() && offsets[to] < end {
                    to += 1;
                }
                let taken = &offsets[self.idx..to];
                self.idx = to;
                LineSupply::Reported(taken.iter())
            }
            Supply::Every(len) => {
                let to = core::cmp::min(end, *len);
                let from = core::cmp::max(self.idx, start);
                self.idx = core::cmp::max(self.idx, to);
                LineSupply::Run(from..to)
            }
            Supply::Scan { hay, scan, at } => {
                let (hay, scan): (&'a [u8], ByteSet) = (*hay, *scan);
                let stop = end.min(hay.len());
                let from = core::cmp::max(*at, start).min(stop);
                let line = &hay[start.min(stop)..stop];
                *at = end;
                match scan.find(hay, from, stop) {
                    Some(found) => LineSupply::Scan {
                        line,
                        scan,
                        first: found - start.min(stop),
                        from: 0,
                    },
                    None => LineSupply::Run(0..0),
                }
            }
            Supply::Bits { bits, at } => {
                let stop = cut.min(bits.len());
                let from = core::cmp::max(*at, start).min(stop);
                *at = end;
                let mut hit: Option<(u64, usize, usize)> = None;
                if from < stop {
                    let words = bits.words();
                    let mut i = from >> 6;
                    let mut w = words[i] & (u64::MAX << (from & 63));
                    loop {
                        if w != 0 {
                            let f = i * 64 + (w.trailing_zeros() as usize);
                            if f < stop {
                                hit = Some((w, i, f));
                            }
                            break;
                        }
                        i += 1;
                        if i * 64 >= stop {
                            break;
                        }
                        w = words[i];
                    }
                }
                match hit {
                    // `at` is the 64-byte word base with bits below the first hit masked out.
                    Some((word, i, _f)) => LineSupply::Bits {
                        words: bits.words(),
                        word,
                        at: i * 64,
                    },
                    None => LineSupply::Run(0..0),
                }
            }
        };
        LineCandidates {
            supply,
            base: start,
            end: cut,
            marker: core::marker::PhantomData,
        }
    }
}

/// Candidate offsets within one line, relative to the line's first byte.
pub struct LineCandidates<'a> {
    supply: LineSupply<'a>,
    base: usize,
    /// Exclusive upper bound on absolute buffer offsets belonging to this line.
    end: usize,
    marker: core::marker::PhantomData<&'a [u8]>,
}

enum LineSupply<'a> {
    Reported(core::slice::Iter<'a, usize>),
    Run(core::ops::Range<usize>),
    Scan {
        line: &'a [u8],
        scan: ByteSet,
        first: usize,
        from: usize,
    },
    Bits {
        words: &'a [u64],
        word: u64,
        at: usize,
    },
}

const NONE: usize = usize::MAX;
const EXHAUSTED: usize = usize::MAX;

impl<'a> Iterator for LineCandidates<'a> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match &mut self.supply {
            LineSupply::Reported(it) => it.next().map(|&o| o - self.base),
            LineSupply::Run(range) => range.next().map(|o| o - self.base),
            LineSupply::Scan {
                line,
                scan,
                first,
                from,
            } => {
                if *first != NONE {
                    let at = *first;
                    *first = NONE;
                    *from = at + 1;
                    return Some(at);
                }
                if *from == EXHAUSTED {
                    return None;
                }
                let start = (*from).min(line.len());
                match scan.find(line, start, line.len()) {
                    Some(at) => {
                        *from = at + 1;
                        Some(at)
                    }
                    None => {
                        *from = EXHAUSTED;
                        None
                    }
                }
            }
            LineSupply::Bits { words, word, at } => loop {
                if *word != 0 {
                    let hit = *at + (word.trailing_zeros() as usize);
                    if hit >= self.end {
                        return None;
                    }
                    *word &= *word - 1;
                    return Some(hit - self.base);
                }
                let next = *at + 64;
                if next >= self.end {
                    return None;
                }
                let w = match words.get(next >> 6) {
                    Some(&w) => w,
                    None => return None,
                };
                *at = next;
                *word = w;
            },
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.supply {
            LineSupply::Reported(it) => it.size_hint(),
            LineSupply::Run(range) => range.size_hint(),
            LineSupply::Scan { first, from, .. } => {
                if *first != NONE || *from != EXHAUSTED {
                    (1, None)
                } else {
                    (0, Some(0))
                }
            }
            LineSupply::Bits { word, .. } => {
                if *word != 0 {
                    (1, None)
                } else {
                    (0, Some(0))
                }
            }
        }
    }
}

impl LineCandidates<'_> {
    /// Whether the line has no candidate at all, which is the answer to
    /// "is this line worth confirming".
    pub fn is_empty(&self) -> bool {
        self.size_hint().0 == 0
    }

    /// Whether `f` accepts any candidate, stopping at the first that it does.
    ///
    /// Takes `self` by value so a confirmation reads as a single expression
    /// over the offsets a line owns.
    pub fn any<F: FnMut(usize) -> bool>(mut self, f: F) -> bool {
        Iterator::any(&mut self, f)
    }
}

/// Count matching lines in `[0, len)` directly from L1-resident terminator and
/// deciding-candidate bitmaps (64 bytes per `u64` word, zero reads of `buf`).
///
/// A line `[line_start, nl)` matches iff its earliest candidate bit `c`
/// satisfies `c < nl.saturating_sub(cut)`, where `cut == mask_width - 1`.
/// Mirrors `Candidates::line_matches` bit-for-bit, including an unterminated
/// trailing line at EOF.
#[inline]
fn count_matched_lines_from_bitmaps(
    t_words: &[u64],
    c_words: &[u64],
    len: usize,
    cut: usize,
) -> u64 {
    let n_words = len.div_ceil(64).min(t_words.len()).min(c_words.len());
    let mut first_cand = usize::MAX;
    let mut count = 0u64;

    for w in 0..n_words {
        let base = w << 6;
        let mut tw = t_words[w];
        let cw = c_words[w];

        if tw == 0 {
            if first_cand == usize::MAX && cw != 0 {
                first_cand = base + cw.trailing_zeros() as usize;
            }
            continue;
        }
        if cw == 0 {
            if first_cand != usize::MAX {
                let nl = base + tw.trailing_zeros() as usize;
                if first_cand < nl.saturating_sub(cut) {
                    count += 1;
                }
                first_cand = usize::MAX;
            }
            continue;
        }

        let mut prev = 0u32;
        while tw != 0 {
            let nl_bit = tw.trailing_zeros();
            let nl = base + nl_bit as usize;
            if first_cand == usize::MAX {
                let seg = cw & ((1u64 << nl_bit) - 1) & (u64::MAX << prev);
                if seg != 0 {
                    let c_abs = base + seg.trailing_zeros() as usize;
                    if c_abs < nl.saturating_sub(cut) {
                        count += 1;
                    }
                }
            } else if first_cand < nl.saturating_sub(cut) {
                count += 1;
            }
            first_cand = usize::MAX;
            tw &= tw - 1;
            prev = nl_bit + 1;
        }
        if prev < 64 {
            let tail = cw & (u64::MAX << prev);
            if tail != 0 {
                first_cand = base + tail.trailing_zeros() as usize;
            }
        }
    }

    if first_cand != usize::MAX && first_cand < len.saturating_sub(cut) {
        count += 1;
    }
    count
}

/// Count set bits in `[from, to)` across `words`.
#[inline]
fn count_set_in(words: &[u64], from: usize, to: usize) -> u64 {
    // Require `words` to cover `[from, to)` before entering raw-pointer SIMD loops.
    if words.len() < to.div_ceil(64) {
        return 0;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512_vpopcntdq() {
            // SAFETY: guarded by `crate::detect::avx512_vpopcntdq()` and the
            // coverage check above establishes `[from, to)` lies inside `words`.
            return unsafe { avx512_count_set_in(words, from, to) };
        }
        if crate::detect::avx2() {
            // SAFETY: guarded by the runtime feature check above, which is
            // `avx2_count_set_in`'s documented precondition; the coverage
            // check above establishes the other half, that `[from, to)` lies
            // inside `words`.
            return unsafe { avx2_count_set_in(words, from, to) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is baseline on aarch64 and `[from, to)` lies inside `words`.
        unsafe { neon_count_set_in(words, from, to) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    scalar_count_set_in(words, from, to)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512vpopcntdq")]
unsafe fn avx512_count_set_in(words: &[u64], from: usize, to: usize) -> u64 {
    unsafe {
        if to <= from {
            return 0;
        }
        let last = (to - 1) / 64;
        let hi = (to - 1) % 64;
        let first = from / 64;
        let from_mask = !0u64 << (from % 64);
        let to_mask = if hi == 63 {
            !0u64
        } else {
            (1u64 << (hi + 1)) - 1
        };
        if first == last {
            return (words[first] & from_mask & to_mask).count_ones() as u64;
        }
        let mut n = (words[first] & from_mask).count_ones() as u64;
        n += (words[last] & to_mask).count_ones() as u64;
        let mut i = first + 1;
        let end = last;
        if end >= i + 8 {
            let ptr = words.as_ptr();
            let mut acc0 = _mm512_setzero_si512();
            let mut acc1 = _mm512_setzero_si512();
            let mut acc2 = _mm512_setzero_si512();
            let mut acc3 = _mm512_setzero_si512();
            while i + 32 <= end {
                acc0 = _mm512_add_epi64(
                    acc0,
                    _mm512_popcnt_epi64(_mm512_loadu_si512(ptr.add(i) as *const _)),
                );
                acc1 = _mm512_add_epi64(
                    acc1,
                    _mm512_popcnt_epi64(_mm512_loadu_si512(ptr.add(i + 8) as *const _)),
                );
                acc2 = _mm512_add_epi64(
                    acc2,
                    _mm512_popcnt_epi64(_mm512_loadu_si512(ptr.add(i + 16) as *const _)),
                );
                acc3 = _mm512_add_epi64(
                    acc3,
                    _mm512_popcnt_epi64(_mm512_loadu_si512(ptr.add(i + 24) as *const _)),
                );
                i += 32;
            }
            let mut acc =
                _mm512_add_epi64(_mm512_add_epi64(acc0, acc1), _mm512_add_epi64(acc2, acc3));
            while i + 8 <= end {
                acc = _mm512_add_epi64(
                    acc,
                    _mm512_popcnt_epi64(_mm512_loadu_si512(ptr.add(i) as *const _)),
                );
                i += 8;
            }
            n += _mm512_reduce_add_epi64(acc) as u64;
        }
        while i < end {
            n += words[i].count_ones() as u64;
            i += 1;
        }
        n
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn neon_count_set_in(words: &[u64], from: usize, to: usize) -> u64 {
    use core::arch::aarch64::*;
    unsafe {
        if to <= from {
            return 0;
        }
        let last = (to - 1) / 64;
        let hi = (to - 1) % 64;
        let first = from / 64;
        let from_mask = !0u64 << (from % 64);
        let to_mask = if hi == 63 {
            !0u64
        } else {
            (1u64 << (hi + 1)) - 1
        };
        if first == last {
            return (words[first] & from_mask & to_mask).count_ones() as u64;
        }
        let mut n = (words[first] & from_mask).count_ones() as u64;
        n += (words[last] & to_mask).count_ones() as u64;
        let mut i = first + 1;
        let end = last;
        if end >= i + 8 {
            let ptr = words.as_ptr() as *const u8;
            let mut acc = vdupq_n_u64(0);
            while i + 8 <= end {
                let b = ptr.add(i * 8);
                let c0 = vcntq_u8(vld1q_u8(b));
                let c1 = vcntq_u8(vld1q_u8(b.add(16)));
                let c2 = vcntq_u8(vld1q_u8(b.add(32)));
                let c3 = vcntq_u8(vld1q_u8(b.add(48)));
                let sum16 = vaddq_u16(
                    vpadalq_u8(vpaddlq_u8(c0), c1),
                    vpadalq_u8(vpaddlq_u8(c2), c3),
                );
                acc = vpadalq_u32(acc, vpaddlq_u16(sum16));
                i += 8;
            }
            n += vaddvq_u64(acc);
        }
        while i < end {
            n += words[i].count_ones() as u64;
            i += 1;
        }
        n
    }
}

#[allow(dead_code)]
#[inline]
fn scalar_count_set_in(words: &[u64], from: usize, to: usize) -> u64 {
    if to <= from {
        return 0;
    }
    let first = from / 64;
    let last = (to - 1) / 64;
    let hi = (to - 1) % 64;
    let from_mask = !0u64 << (from % 64);
    let to_mask = if hi == 63 {
        !0u64
    } else {
        (1u64 << (hi + 1)) - 1
    };
    if first == last {
        return (words.get(first).copied().unwrap_or(0) & from_mask & to_mask).count_ones() as u64;
    }
    let mut n = (words.get(first).copied().unwrap_or(0) & from_mask).count_ones() as u64;
    if last > first + 1 {
        let mid = match words.get(first + 1..last) {
            Some(s) => s,
            None => &[],
        };
        let (chunks, remainder) = mid.as_chunks::<4>();
        for chunk in chunks {
            n += (chunk[0].count_ones()
                + chunk[1].count_ones()
                + chunk[2].count_ones()
                + chunk[3].count_ones()) as u64;
        }
        for &w in remainder {
            n += w.count_ones() as u64;
        }
    }
    n + (words.get(last).copied().unwrap_or(0) & to_mask).count_ones() as u64
}

/// AVX2 nibble-LUT + `_mm256_sad_epu8` popcount of `[from, to)` in `words`.
///
/// # Safety
///
/// The caller must establish that the CPU supports AVX2 and `words` covers `to`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_count_set_in(words: &[u64], from: usize, to: usize) -> u64 {
    unsafe {
        if to <= from {
            return 0;
        }
        let last = (to - 1) / 64;
        let hi = (to - 1) % 64;
        let first = from / 64;
        let from_mask = !0u64 << (from % 64);
        let to_mask = if hi == 63 {
            !0u64
        } else {
            (1u64 << (hi + 1)) - 1
        };
        if first == last {
            let w = words[first] & from_mask & to_mask;
            return w.count_ones() as u64;
        }
        let mut n = (words[first] & from_mask).count_ones() as u64;
        n += (words[last] & to_mask).count_ones() as u64;
        // The body: words strictly between `first` and `last`, scanned whole.
        // Aligned to multiples of 4 on each side -- the partial head and tail
        // here are not masked because the body's range is a whole word wide on
        // both ends.
        let body_lo = first + 1;
        let body_hi = last;
        if body_hi >= body_lo + 4 {
            // 4-word group loop. `i` is the index of the first word in the
            // group; the group covers `i..i + 4`.
            let aligned_start = body_lo + ((4 - body_lo % 4) % 4);
            let aligned_end = body_hi - (body_hi % 4);
            if aligned_end > aligned_start {
                let ptr = words.as_ptr();
                let zero = _mm256_setzero_si256();
                let lut = _mm256_setr_epi8(
                    0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 0, 1, 1, 2, 1, 2, 2, 3, 1, 2,
                    2, 3, 2, 3, 3, 4,
                );
                let nibble = _mm256_set1_epi8(0x0F);
                let mut acc = _mm256_setzero_si256();
                let mut i = aligned_start;
                while i + 8 <= aligned_end {
                    let v0 = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
                    let v1 = _mm256_loadu_si256(ptr.add(i + 4) as *const __m256i);
                    let lo0 = _mm256_shuffle_epi8(lut, _mm256_and_si256(v0, nibble));
                    let lo1 = _mm256_shuffle_epi8(lut, _mm256_and_si256(v1, nibble));
                    let hi_idx0 = _mm256_srli_epi16(v0, 4);
                    let hi_idx1 = _mm256_srli_epi16(v1, 4);
                    let hi0 = _mm256_shuffle_epi8(lut, _mm256_and_si256(hi_idx0, nibble));
                    let hi1 = _mm256_shuffle_epi8(lut, _mm256_and_si256(hi_idx1, nibble));
                    let lo_sum0 = _mm256_sad_epu8(lo0, zero);
                    let lo_sum1 = _mm256_sad_epu8(lo1, zero);
                    let hi_sum0 = _mm256_sad_epu8(hi0, zero);
                    let hi_sum1 = _mm256_sad_epu8(hi1, zero);
                    let sum0 = _mm256_add_epi64(lo_sum0, hi_sum0);
                    let sum1 = _mm256_add_epi64(lo_sum1, hi_sum1);
                    acc = _mm256_add_epi64(acc, _mm256_add_epi64(sum0, sum1));
                    i += 8;
                }
                while i + 4 <= aligned_end {
                    let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
                    let lo = _mm256_shuffle_epi8(lut, _mm256_and_si256(v, nibble));
                    let hi_idx = _mm256_srli_epi16(v, 4);
                    let hi = _mm256_shuffle_epi8(lut, _mm256_and_si256(hi_idx, nibble));
                    let lo_sum = _mm256_sad_epu8(lo, zero);
                    let hi_sum = _mm256_sad_epu8(hi, zero);
                    acc = _mm256_add_epi64(acc, _mm256_add_epi64(lo_sum, hi_sum));
                    i += 4;
                }
                let a = _mm256_extract_epi64(acc, 0) as u64;
                let b = _mm256_extract_epi64(acc, 1) as u64;
                let c = _mm256_extract_epi64(acc, 2) as u64;
                let d = _mm256_extract_epi64(acc, 3) as u64;
                n += a + b + c + d;
            }
            // Leftover words at each end of the body. These are whole in the
            // requested range, so the scalar popcount is exact.
            for &w in &words[body_lo..aligned_start] {
                n += w.count_ones() as u64;
            }
            for &w in &words[aligned_end..body_hi] {
                n += w.count_ones() as u64;
            }
        } else {
            // Body is shorter than 4 words: scalar is cheaper than the
            // AVX2 setup.
            for &w in &words[body_lo..body_hi] {
                n += w.count_ones() as u64;
            }
        }
        n
    }
}

/// Highest set bit offset strictly below `from` in `words`.
#[inline]
fn prev_term(words: &[u64], from: usize) -> Option<usize> {
    if from == 0 {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::detect::avx512bw() {
            // SAFETY: guarded by `crate::detect::avx512bw()` (implies AVX512F).
            return unsafe { avx512_prev_term(words, from) };
        }
        if crate::detect::avx2() {
            // SAFETY: guarded by the runtime feature check above, which is
            // `avx2_prev_term`'s documented precondition.
            return unsafe { avx2_prev_term(words, from) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is baseline on aarch64.
        unsafe { neon_prev_term(words, from) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    scalar_prev_term(words, from)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
#[target_feature(enable = "avx512f")]
unsafe fn avx512_prev_term(words: &[u64], from: usize) -> Option<usize> {
    unsafe {
        if from == 0 {
            return None;
        }
        let start_word = (from - 1) >> 6;
        if start_word >= words.len() {
            return None;
        }
        let top = words[start_word] & (!0u64 >> (63 - ((from - 1) & 63)));
        if top != 0 {
            return Some((start_word << 6) + (63 - top.leading_zeros() as usize));
        }
        if start_word == 0 {
            return None;
        }
        let mut i = start_word - 1;
        while i >= 7 {
            let base = i - 7;
            let v = _mm512_loadu_si512(words.as_ptr().add(base) as *const _);
            let m = _mm512_test_epi64_mask(v, v);
            if m != 0 {
                let lane = 7 - m.leading_zeros() as usize;
                let w_idx = base + lane;
                let w = *words.get_unchecked(w_idx);
                return Some((w_idx << 6) + (63 - w.leading_zeros() as usize));
            }
            if i < 8 {
                return None;
            }
            i -= 8;
        }
        loop {
            let w = words[i];
            if w != 0 {
                return Some((i << 6) + (63 - w.leading_zeros() as usize));
            }
            if i == 0 {
                return None;
            }
            i -= 1;
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn neon_prev_term(words: &[u64], from: usize) -> Option<usize> {
    use core::arch::aarch64::*;
    unsafe {
        if from == 0 {
            return None;
        }
        let start_word = (from - 1) >> 6;
        if start_word >= words.len() {
            return None;
        }
        let top = words[start_word] & (!0u64 >> (63 - ((from - 1) & 63)));
        if top != 0 {
            return Some((start_word << 6) + (63 - top.leading_zeros() as usize));
        }
        if start_word == 0 {
            return None;
        }
        let mut i = start_word - 1;
        while i >= 3 {
            let p = words.as_ptr().add(i - 3);
            let v0 = vld1q_u64(p);
            let v1 = vld1q_u64(p.add(2));
            let any = vorrq_u32(vreinterpretq_u32_u64(v0), vreinterpretq_u32_u64(v1));
            if vmaxvq_u32(any) != 0 {
                for off in 0..4usize {
                    let idx = i - off;
                    let w = *words.get_unchecked(idx);
                    if w != 0 {
                        return Some((idx << 6) + (63 - w.leading_zeros() as usize));
                    }
                }
            }
            if i < 4 {
                return None;
            }
            i -= 4;
        }
        loop {
            let w = words[i];
            if w != 0 {
                return Some((i << 6) + (63 - w.leading_zeros() as usize));
            }
            if i == 0 {
                return None;
            }
            i -= 1;
        }
    }
}

#[allow(dead_code)]
#[inline]
fn scalar_prev_term(words: &[u64], from: usize) -> Option<usize> {
    if from == 0 {
        return None;
    }
    let mut i = (from - 1) >> 6;
    if i >= words.len() {
        return None;
    }
    let mut w = words[i] & (!0u64 >> (63 - ((from - 1) & 63)));
    loop {
        if w != 0 {
            return Some((i << 6) + (63 - w.leading_zeros() as usize));
        }
        if i == 0 {
            return None;
        }
        i -= 1;
        w = words[i];
    }
}

/// AVX2 backward 4-word scan for the highest set bit below `from`.
///
/// # Safety
///
/// The caller must establish that the CPU supports AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn avx2_prev_term(words: &[u64], from: usize) -> Option<usize> {
    unsafe {
        if from == 0 {
            return None;
        }
        let start_word = (from - 1) >> 6;
        if start_word >= words.len() {
            return None;
        }
        // The masked word. Only the first iteration applies the from-bits mask;
        // every word below it is scanned whole.
        let top = words[start_word] & (!0u64 >> (63 - ((from - 1) & 63)));
        if top != 0 {
            return Some((start_word << 6) + (63 - top.leading_zeros() as usize));
        }
        if start_word == 0 {
            return None;
        }
        // First 4-word group going down: words at indices
        // `start_word - 1, start_word - 2, start_word - 3, start_word - 4`. The
        // top of the group is `start_word - 1`; the next group is below that.
        let mut i = start_word - 1;
        while i >= 3 {
            // Load the four u64s at indices [i - 3, i - 2, i - 1, i].
            let p = words.as_ptr().add(i - 3);
            let v = _mm256_loadu_si256(p as *const __m256i);
            if _mm256_testz_si256(v, v) == 0 {
                // Pick the highest-indexed word with a set bit; lane 3 corresponds to i.
                let l3 = _mm256_extract_epi64(v, 3) as u64;
                if l3 != 0 {
                    return Some(i * 64 + (63 - l3.leading_zeros() as usize));
                }
                let l2 = _mm256_extract_epi64(v, 2) as u64;
                if l2 != 0 {
                    return Some((i - 1) * 64 + (63 - l2.leading_zeros() as usize));
                }
                let l1 = _mm256_extract_epi64(v, 1) as u64;
                if l1 != 0 {
                    return Some((i - 2) * 64 + (63 - l1.leading_zeros() as usize));
                }
                let l0 = _mm256_extract_epi64(v, 0) as u64;
                return Some((i - 3) * 64 + (63 - l0.leading_zeros() as usize));
            }
            if i < 4 {
                return None;
            }
            i -= 4;
        }
        // Tail: 0..3 words at the start of the buffer, scanned backward scalar.
        loop {
            let w = words.get(i).copied().unwrap_or(0);
            if w != 0 {
                return Some(i * 64 + (63 - w.leading_zeros() as usize));
            }
            if i == 0 {
                return None;
            }
            i -= 1;
        }
    }
}

/// Line-searcher options (ripgrep-compatible defaults).
#[derive(Clone, Debug)]
pub struct Config {
    /// Line terminator.
    pub line_term: LineTerminator,
    /// Binary handling.
    pub binary: BinaryDetection,
    /// Report `before` lines before each match (`-B`).
    pub before: usize,
    /// Report `after` lines after each match (`-A`).
    pub after: usize,
    /// Report only the count of matching lines (`-c`).
    pub count: bool,
    /// Stop on the first match without emitting line text (`-q`).
    pub quiet: bool,
    /// Invert matching to report non-matching lines (`-v`).
    pub invert: bool,
    /// Stop after this many matching lines (`-m`).
    pub quit_after: Option<u64>,
    /// Track 1-based line numbers (`-n`).
    pub line_numbers: bool,
    /// Initial allocation capacity for [`LineBuffer`] in [`Searcher::search_reader`].
    pub buffer_capacity: usize,
    /// Sniff a leading UTF-8/UTF-16 BOM and transcode to UTF-8 before searching.
    pub bom_sniffing: bool,
    /// Explicit input encoding (`-E`); overrides [`Self::bom_sniffing`] on raw input.
    pub forced_bom: Option<encoding::Bom>,
    /// Allow matches to span line terminators (`-U`), reporting on the ending line.
    pub multi_line: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            line_term: LineTerminator::default(),
            binary: BinaryDetection::Quit(0),
            before: 0,
            after: 0,
            count: false,
            quiet: false,
            invert: false,
            quit_after: None,
            line_numbers: false,
            buffer_capacity: LineBuffer::INITIAL_BUF,
            bom_sniffing: true,
            forced_bom: None,
            multi_line: false,
        }
    }
}

impl Config {
    /// The larger context setting, i.e. how much a roll must retain.
    fn max_context(&self) -> usize {
        if self.before > self.after {
            self.before
        } else {
            self.after
        }
    }

    /// Whether any line reaches a sink at all beyond quiet/count.
    fn needs_line_output(&self) -> bool {
        !self.count && !self.quiet
    }

    /// True when 1-based line numbers must be tracked (`-n` or context grouping).
    fn wants_line_numbers(&self) -> bool {
        self.line_numbers || self.before > 0 || self.after > 0
    }
}

/// Matching line payload delivered to [`Sink::matched`].
pub struct SinkMatch<'a> {
    /// Line bytes, including its terminator if present.
    pub bytes: &'a [u8],
    /// 1-based line number (starting line for `-U` multi-line matches), when tracked.
    pub line_number: Option<u64>,
    /// Absolute byte offset of `bytes` in the searched input.
    pub absolute_byte_offset: u64,
    /// Range of `bytes` within the current buffer.
    pub bytes_range_in_buffer: core::ops::Range<usize>,
}

/// Context line payload delivered to [`Sink::context`].
pub struct SinkContext<'a> {
    /// Line bytes, including its terminator if present.
    pub bytes: &'a [u8],
    /// 1-based line number, when tracked.
    pub line_number: Option<u64>,
    /// Absolute byte offset of the line's first byte.
    pub absolute_byte_offset: u64,
    /// Range of `bytes` within the current buffer.
    pub bytes_range_in_buffer: core::ops::Range<usize>,
    /// Whether this line precedes or follows its match.
    pub kind: ContextKind,
}

/// Position of a context line relative to its match.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContextKind {
    /// Precedes a match (`-B`).
    Before,
    /// Follows a match (`-A`).
    After,
    /// Separator region between context windows.
    Other,
}

/// Summary delivered to [`Sink::finish`] at the end of a search.
pub struct SinkFinish<'a> {
    /// Total bytes searched.
    pub byte_count: u64,
    /// Absolute offset where binary data was first detected, if any.
    pub binary_byte_offset: Option<u64>,
    pub _marker: core::marker::PhantomData<&'a ()>,
}

/// Receiver of line-search matches, context lines, and completion metadata.
///
/// Returning `Ok(false)` from [`Self::matched`] or [`Self::context`] stops the search early.
pub trait Sink {
    type Error;

    /// Receive a matching line.
    fn matched(&mut self, mat: &SinkMatch<'_>) -> Result<bool, Self::Error>;

    /// Receive a context line neighbouring a match.
    fn context(&mut self, ctx: &SinkContext<'_>) -> Result<bool, Self::Error>;

    /// Called once when the search finishes.
    fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), Self::Error>;

    /// Return `true` if this sink accepts bulk line-match counts via [`Self::add_match_count`].
    #[inline]
    fn supports_bulk_count(&self) -> bool {
        false
    }

    /// Record `count` matching lines in bulk.
    #[inline]
    fn add_match_count(&mut self, _count: u64) {}

    /// Return `false` if this sink ignores [`SinkFinish::binary_byte_offset`] when zero matches occurred.
    #[inline]
    fn needs_binary_offset_on_miss(&self) -> bool {
        true
    }
}

/// Line-oriented searcher pairing a [`Matcher`] with an optional [`CandidateSource`].
pub struct Searcher<'m> {
    matcher: &'m dyn Matcher,
    candidates: Option<&'m dyn CandidateSource>,
    config: Config,
    skipped: core::sync::atomic::AtomicU64,
    jumped: core::sync::atomic::AtomicU64,
    jumped_lines: core::sync::atomic::AtomicU64,
}

impl<'m> Searcher<'m> {
    /// Build a searcher that evaluates `matcher` on every line.
    pub fn new(matcher: &'m dyn Matcher, config: Config) -> Self {
        Self {
            matcher,
            candidates: None,
            config,
            skipped: core::sync::atomic::AtomicU64::new(0),
            jumped: core::sync::atomic::AtomicU64::new(0),
            jumped_lines: core::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Number of buffers or slices proven match-free and skipped.
    #[must_use]
    pub fn skipped_buffers(&self) -> u64 {
        self.skipped.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Number of non-empty line gaps stepped over by per-candidate jumping.
    #[must_use]
    pub fn jumped_gaps(&self) -> u64 {
        self.jumped.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Total lines stepped over by per-candidate jumping.
    #[must_use]
    pub fn jumped_lines(&self) -> u64 {
        self.jumped_lines
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Build a searcher that prefilters each buffer via `candidates`.
    pub fn with_candidates(
        matcher: &'m dyn Matcher,
        candidates: &'m dyn CandidateSource,
        config: Config,
    ) -> Self {
        Self {
            matcher,
            candidates: Some(candidates),
            config,
            skipped: core::sync::atomic::AtomicU64::new(0),
            jumped: core::sync::atomic::AtomicU64::new(0),
            jumped_lines: core::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The config this searcher was built with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    fn candidates_for<'a>(
        &'a self,
        hay: &'a [u8],
        out: &'a mut Vec<usize>,
    ) -> Option<Candidates<'a>> {
        self.candidates.as_ref().map(|c| c.candidates(hay, out))
    }

    /// Build per-buffer candidate, terminator, and optional non-ASCII bitmaps when
    /// `hay.len() <= MAX_BITMAP_INPUT`, falling back to offset candidates otherwise.
    #[allow(clippy::too_many_arguments)]
    fn map_candidates_with_bin<'a>(
        &'a self,
        hay: &'a [u8],
        cands_map: &'a mut BitMap,
        mut terms_map: Option<&mut BitMap>,
        mut nonascii_map: Option<&mut BitMap>,
        term: u8,
        offsets: &'a mut Vec<usize>,
        has_converted_bin: bool,
    ) -> Option<Candidates<'a>> {
        if hay.len() > MAX_BITMAP_INPUT {
            return self.candidates_for(hay, offsets);
        }
        // `MatchMask::line_cut` only checks that classes reject `\n`, not a
        // converted binary byte. When the current buffer/window has ZERO
        // converted binary bytes (`!has_converted_bin`), `Convert(b)` is
        // identical to `BinaryDetection::None` on this slice, so the deciding
        // line-mask and bulk `-c` bitmap counter stay enabled.
        let allow_line_mask = term == b'\n' && !has_converted_bin;
        match self.candidates.as_ref() {
            Some(src) => {
                // Fused pair + terminator scan in one pass. Only for
                // pair-based sources with a terms map to fill.
                if let (Some((at, needle)), Some(t)) = (src.pair_needle(), terms_map.as_deref_mut())
                {
                    super::scan::pair_term_bits(needle, term, hay, cands_map, t);
                    if let Some(m) = nonascii_map {
                        super::scan::high_bits(hay, m);
                    }
                    return match if allow_line_mask {
                        src.map_is_match_mask(hay)
                    } else {
                        None
                    } {
                        Some((cut, span)) => Some(
                            Candidates::of_mask(cands_map, cut, span)
                                .with_origin(Origin::Fixed(at)),
                        ),
                        None => Some(Candidates::of_bits(cands_map).with_origin(Origin::Fixed(at))),
                    };
                }
                // Fill terms BEFORE the candidate map so it is populated
                // even when `map_candidates` declines and the caller falls
                // through to `candidates_for`. The non-ASCII map rides the
                // same pass.
                if let (Some(t), Some(m)) = (terms_map.as_deref_mut(), nonascii_map.as_deref_mut())
                {
                    super::scan::term_high_bits(term, hay, t, m);
                } else {
                    if let Some(t) = terms_map {
                        super::scan::term_bits(term, hay, t);
                    }
                    if let Some(m) = nonascii_map {
                        super::scan::high_bits(hay, m);
                    }
                }
                match src.map_candidates(hay, cands_map) {
                    Some(origin) => match if allow_line_mask {
                        src.map_is_match_mask(hay)
                    } else {
                        None
                    } {
                        Some((cut, span)) => {
                            Some(Candidates::of_mask(cands_map, cut, span).with_origin(origin))
                        }
                        None => Some(Candidates::of_bits(cands_map).with_origin(origin)),
                    },
                    None => self.candidates_for(hay, offsets),
                }
            }
            None => Some(Candidates::every(hay.len())),
        }
    }
}

/// Rolling line buffer for [`Searcher::search_reader`], retaining before-context
/// lines across reads and growing up to `Self::MAX_BUF` for long lines.
pub struct LineBuffer {
    buf: Vec<u8>,
    pos: usize,
    last_lineterm: usize,
    end: usize,
    absolute_byte_offset: u64,
    binary_byte_offset: Option<u64>,
    binary: BinaryDetection,
    line_term: u8,
    initial_buf: usize,
    scratch: Scratch,
}

/// Reusable per-buffer bitmaps for line terminators, candidates, and non-ASCII bytes.
pub struct Scratch {
    terms: BitMap,
    cands: BitMap,
    nonascii: BitMap,
}

impl Scratch {
    pub fn new() -> Self {
        Self {
            terms: BitMap::new(),
            cands: BitMap::new(),
            nonascii: BitMap::new(),
        }
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

impl LineBuffer {
    const INITIAL_BUF: usize = 64 * 1024;
    const MAX_BUF: usize = 8 * 1024 * 1024;

    /// Build a buffer configured from `config` (allocated lazily on first fill).
    pub fn new(config: &Config) -> Self {
        Self {
            initial_buf: config.buffer_capacity.max(1),
            buf: Vec::new(),
            pos: 0,
            last_lineterm: 0,
            end: 0,
            absolute_byte_offset: 0,
            binary_byte_offset: None,
            binary: config.binary,
            line_term: config.line_term.line_term,
            scratch: Scratch::new(),
        }
    }

    /// Build a buffer for a stream of known length `len`.
    pub fn new_sized(config: &Config, len: u64) -> Self {
        let _ = len;
        Self::new(config)
    }

    /// Reset cursors and counters so a caller can reuse the backing
    /// allocation and dense scratch bit maps across multiple files.
    pub fn reset(&mut self) {
        self.pos = 0;
        self.last_lineterm = 0;
        self.end = 0;
        self.absolute_byte_offset = 0;
        self.binary_byte_offset = None;
    }

    /// The searchable bytes: complete lines only, from `pos` to the last
    /// terminator. A partial trailing line is excluded — it may grow on the
    /// next fill.
    pub fn buffer(&self) -> &[u8] {
        &self.buf[self.pos..self.last_lineterm]
    }

    /// Split-borrow searchable complete lines and scratch bitmaps simultaneously.
    pub(crate) fn buffer_and_scratch(&mut self) -> (&[u8], &mut Scratch) {
        (&self.buf[self.pos..self.last_lineterm], &mut self.scratch)
    }

    /// Absolute byte offset of the unconsumed buffer start.
    pub fn absolute_byte_offset(&self) -> u64 {
        self.absolute_byte_offset
    }

    /// Absolute byte offset where binary data was first seen, if any.
    pub fn binary_byte_offset(&self) -> Option<u64> {
        self.binary_byte_offset
    }

    /// Advance the consumed cursor by `amt` bytes.
    pub fn consume(&mut self, amt: usize) {
        debug_assert!(amt <= self.buffer().len());
        self.pos += amt;
        self.absolute_byte_offset += amt as u64;
    }

    /// Move unconsumed bytes (`pos..end`) to the front of the buffer.
    pub fn roll(&mut self) {
        if self.pos == self.end {
            self.pos = 0;
            self.last_lineterm = 0;
            self.end = 0;
            return;
        }
        let roll_len = self.end - self.pos;
        self.buf.copy_within(self.pos..self.end, 0);
        self.pos = 0;
        self.last_lineterm = roll_len;
        self.end = roll_len;
    }

    /// Grow the backing buffer by doubling up to [`Self::MAX_BUF`] when full.
    fn ensure_capacity(&mut self) {
        if self.end < self.buf.len() {
            return;
        }
        let want = if self.buf.is_empty() {
            self.initial_buf
        } else {
            core::cmp::min(self.buf.len() * 2, Self::MAX_BUF)
        };
        self.buf.resize(want, 0);
    }

    /// Read more from `rdr`. Returns `false` at EOF, or as soon as a binary
    /// byte is seen under [`BinaryDetection::Quit`].
    ///
    /// The loop reads until there is a complete line, because a line may
    /// straddle any number of `read` calls.
    pub fn fill(
        &mut self,
        rdr: &mut dyn FnMut(&mut [u8]) -> Result<usize, fmt::Error>,
    ) -> Result<bool, fmt::Error> {
        // Under Quit, once binary data has been seen we stop reading and
        // behave as at EOF, so the caller drains what is left.
        if matches!(self.binary, BinaryDetection::Quit(_)) && self.binary_byte_offset.is_some() {
            return Ok(!self.buffer().is_empty());
        }
        self.roll();
        loop {
            self.ensure_capacity();
            let oldend = self.end;
            let readlen = rdr(&mut self.buf[self.end..])?;
            if readlen == 0 {
                // EOF: the trailing bytes, terminator or not, are a line.
                self.last_lineterm = self.end;
                return Ok(!self.buffer().is_empty());
            }
            self.end += readlen;

            // Binary detection on the freshly read bytes only, so a NUL is
            // found once and the buffer is never rescanned for it.
            let (before, after) = self.buf.split_at_mut(oldend);
            let newbytes = &mut after[..self.end - oldend];
            match self.binary {
                BinaryDetection::None => {}
                BinaryDetection::Quit(byte) => {
                    if let Some(i) = crate::memchr::memchr(byte, newbytes) {
                        let _ = before;
                        self.end = oldend + i;
                        self.last_lineterm = self.end;
                        self.binary_byte_offset = Some(self.absolute_byte_offset + self.end as u64);
                        return Ok(self.pos < self.end);
                    }
                }
                BinaryDetection::Convert(byte) => {
                    // Locate binary bytes with `memchr` and rewrite in place only when present.
                    if let Some(first) = crate::memchr::memchr(byte, newbytes) {
                        let _ = before;
                        if self.binary_byte_offset.is_none() {
                            self.binary_byte_offset =
                                Some(self.absolute_byte_offset + (oldend + first) as u64);
                        }
                        newbytes[first] = self.line_term;
                        let mut offset = first + 1;
                        while offset < newbytes.len() {
                            if let Some(rel) = crate::memchr::memchr(byte, &newbytes[offset..]) {
                                let idx = offset + rel;
                                newbytes[idx] = self.line_term;
                                offset = idx + 1;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }

            // A complete line exists once a terminator is in the new bytes.
            if let Some(i) = crate::memchr::memrchr(self.line_term, newbytes) {
                self.last_lineterm = oldend + i + 1;
                return Ok(true);
            }
            // If the buffer hit `MAX_BUF` with no terminator, emit it as an unterminated line.
            if self.end == self.buf.len() && self.buf.len() >= Self::MAX_BUF {
                self.last_lineterm = self.end;
                return Ok(true);
            }
        }
    }
}

/// Mutable per-search state across one or more buffer/window runs.
struct Core<'c, 'm> {
    config: &'c Config,
    matcher: &'m dyn Matcher,
    /// End offset of the last sunk line (match or context).
    last_line_visited: usize,
    /// 1-based number of the next line, or 0 when line numbers are disabled.
    line_number: u64,
    after_context_left: usize,
    /// Buffer offset up to which lines have been emitted, preventing duplicate context.
    reported_upto: usize,
    match_count: u64,
    #[allow(dead_code)]
    has_matched: bool,
    byte_count: u64,
    matches_empty: bool,
    skipped: u64,
    jumped: u64,
    jumped_lines: u64,
}

impl<'c, 'm> Core<'c, 'm> {
    fn new(config: &'c Config, matcher: &'m dyn Matcher) -> Self {
        Self {
            config,
            matcher,
            last_line_visited: 0,
            line_number: if config.wants_line_numbers() { 1 } else { 0 },
            after_context_left: 0,
            reported_upto: 0,
            match_count: 0,
            has_matched: false,
            byte_count: 0,
            matches_empty: matcher.matches_empty(),
            skipped: 0,
            jumped: 0,
            jumped_lines: 0,
        }
    }

    /// Count lines in `buf[from..to]`, using `words` when it covers `to`.
    fn count_lines(buf: &[u8], from: usize, to: usize, term: u8, words: Option<&[u64]>) -> u64 {
        let region = match buf.get(from..to) {
            Some(r) => r,
            None => return 0,
        };
        if region.is_empty() {
            return 0;
        }
        let words = words.filter(|w| w.len() >= to.div_ceil(64));
        let newlines = match words {
            Some(w) => count_set_in(w, from, to),
            None => crate::scan::count_byte(term, region),
        };
        if region[region.len() - 1] == term {
            newlines
        } else {
            newlines + 1
        }
    }

    /// Emit up to `config.before` unsunk lines preceding `upto` in oldest-first order.
    fn sink_before_context<S: Sink>(
        &mut self,
        sink: &mut S,
        buf: &[u8],
        abs: u64,
        upto: usize,
    ) -> Result<bool, S::Error> {
        let term = self.config.line_term.line_term;
        let mut starts: Vec<usize> = Vec::new();
        let mut at = upto;
        while at > self.reported_upto && starts.len() < self.config.before {
            let start = line_start(buf, at, term);
            if start < at {
                starts.push(start);
            }
            if start == 0 {
                break;
            }
            at = start;
        }
        for start in starts.iter().rev().copied() {
            let end = match crate::memchr::memchr(term, &buf[start..]) {
                Some(i) => start + i + 1,
                None => buf.len(),
            };
            let back = starts_before(&starts, start);
            let ctx = SinkContext {
                bytes: &buf[start..end],
                line_number: if self.line_number > 0 {
                    Some(self.line_number.saturating_sub(back as u64))
                } else {
                    None
                },
                bytes_range_in_buffer: start..end,
                absolute_byte_offset: abs + start as u64,
                kind: ContextKind::Before,
            };
            if !sink.context(&ctx)? {
                return Ok(false);
            }
            self.reported_upto = end;
        }
        Ok(true)
    }

    /// Byte offset up to which `buf` can be dropped on roll while preserving before-context.
    fn roll_target(&self, buf: &[u8], max_context: usize) -> usize {
        if max_context == 0 {
            return buf.len();
        }
        let context_start =
            preceding_lines(buf, self.config.line_term.line_term, self.config.before);
        if context_start > self.last_line_visited {
            context_start
        } else {
            self.last_line_visited
        }
    }

    /// Search `buf[skip..]`, retaining `buf[..skip]` for before-context lookup.
    #[allow(clippy::too_many_arguments)]
    fn run<const MULTI: bool, S: Sink>(
        &mut self,
        sink: &mut S,
        buf: &[u8],
        abs: u64,
        skip: usize,
        candidates: Option<Candidates<'_>>,
        terms: Option<&BitMap>,
        nonascii: Option<&BitMap>,
    ) -> Result<bool, S::Error> {
        let term = self.config.line_term.line_term;
        let routes_delegate = self.matcher.may_decline_lines();
        let clean_window_settles = self.matcher.decides_window(&[], true);
        let invert = self.config.invert;
        let multi_line = MULTI;
        let matches_empty = self.matches_empty;
        let mut ml_span: Option<(usize, usize)> = None;
        let after = self.config.after;
        let before = self.config.before;
        let needs_output = self.config.needs_line_output();
        let quit_after = self.config.quit_after;
        let start = skip.min(buf.len());
        let mut pos = start;
        let origin = if self.matcher.line_anchored() {
            Origin::LineStart
        } else {
            candidates.as_ref().map_or(Origin::Fixed(0), |c| c.origin())
        };
        let mut cand = candidates;

        let map_opt: Option<&[u64]> = terms.map(BitMap::words);
        let mut jumped = 0u64;
        let mut jumped_lines = 0u64;

        let skippable = !invert
            && !multi_line
            && self.after_context_left == 0
            && !matches_empty
            && cand.as_ref().is_some_and(|c| c.is_empty_in(pos, buf.len()));
        if skippable {
            if self.line_number > 0 {
                self.line_number += Self::count_lines(buf, pos, buf.len(), term, map_opt);
            }
            // Leave `reported_upto` and `last_line_visited` unchanged so `-B` can reach back.
            self.byte_count += (buf.len() - start) as u64;
            self.skipped += 1;
            return Ok(true);
        }

        // Bulk `-c` line-match count directly from terminator and deciding-mask bitmaps.
        if sink.supports_bulk_count()
            && !invert
            && !multi_line
            && !matches_empty
            && quit_after.is_none()
            && after == 0
            && before == 0
            && !routes_delegate
            && self.line_number == 0
            && start == 0
            && let (Some(t_words), Some(c)) = (map_opt, cand.as_ref())
            && c.decides()
            && c.mask_width() >= 1
            && let Some(c_words) = c.bitmap_words()
        {
            let count =
                count_matched_lines_from_bitmaps(t_words, c_words, buf.len(), c.mask_width() - 1);
            if count > 0 {
                sink.add_match_count(count);
                self.match_count += count;
                self.has_matched = true;
            }
            self.byte_count += buf.len() as u64;
            return Ok(true);
        }

        // Hoist the active terminator bitmap word into locals across the line loop.
        let map_words: &[u64] = terms.map_or(&[], BitMap::words);
        let mut tw_word_idx = pos >> 6;
        let mut tw_at = tw_word_idx << 6;
        let mut tw = if terms.is_some() && tw_word_idx < map_words.len() {
            map_words[tw_word_idx] & (u64::MAX << (pos & 63))
        } else {
            0
        };
        let mut tw_done = terms.is_none() || tw_word_idx >= map_words.len();

        // Jump directly between candidate lines when anchored and not owed after-context.
        // Stand down into exponential-backoff probation after `DENSE_RUN` consecutive
        // same-line landings so dense clusters walk lines sequentially without `prev_term`.
        let mut jumping = !invert
            && !matches_empty
            && !multi_line
            && terms.is_some()
            && cand.as_ref().is_some_and(|c| c.has_anchor());
        const DENSE_RUN: u32 = 4;
        let mut dense = 0u32;
        let mut probation: u32 = 0;
        let mut probation_len: u32 = 64;
        let mut lines_since_probe: u32 = 0;

        while pos < buf.len() {
            if jumping && self.after_context_left == 0 {
                let hit = cand
                    .as_mut()
                    .expect("jumping implies a candidate stream")
                    .next_offset(pos);
                match hit {
                    None => {
                        if self.line_number > 0 {
                            self.line_number +=
                                Self::count_lines(buf, pos, buf.len(), term, map_opt);
                        }
                        break;
                    }
                    Some(c) => {
                        let ls = prev_term(map_words, c).map_or(0, |p| p + 1).max(pos);
                        if ls == pos {
                            dense += 1;
                            if dense >= DENSE_RUN {
                                jumping = false;
                                probation = probation_len;
                                lines_since_probe = 0;
                            }
                        } else {
                            dense = 0;
                            probation_len = 64;
                        }
                        if ls > pos {
                            let gap = if self.line_number > 0 {
                                Self::count_lines(buf, pos, ls, term, map_opt)
                            } else {
                                0
                            };
                            jumped += 1;
                            jumped_lines += gap;
                            if self.line_number > 0 {
                                self.line_number += gap;
                            }
                        }
                        pos = ls;
                        // Re-point the forward terminator cursor at the landed line start.
                        tw_word_idx = pos >> 6;
                        tw_at = tw_word_idx << 6;
                        tw = if tw_word_idx < map_words.len() {
                            map_words[tw_word_idx] & (u64::MAX << (pos & 63))
                        } else {
                            0
                        };
                    }
                }
            }

            if probation > 0 {
                lines_since_probe += 1;
                if lines_since_probe >= probation {
                    probation = 0;
                    lines_since_probe = 0;
                    probation_len = (probation_len * 2).min(4096);
                    dense = 0;
                    jumping = true;
                }
            }

            let (line_start, line_end) = if tw_done {
                match find_line(buf, pos, term) {
                    Some(x) => x,
                    None => break,
                }
            } else {
                loop {
                    if tw != 0 {
                        let nl = tw_at + (tw.trailing_zeros() as usize);
                        tw &= tw - 1;
                        break (pos, nl + 1);
                    }
                    tw_word_idx += 1;
                    tw_at += 64;
                    if tw_at >= buf.len() || tw_word_idx >= map_words.len() {
                        tw_done = true;
                        break (pos, buf.len());
                    }
                    tw = map_words[tw_word_idx];
                }
            };
            let line = &buf[line_start..line_end];

            // Strip the trailing line terminator so greedy patterns and `$` stop at line end.
            let content_end = if tw_done && !(line_end > line_start && buf[line_end - 1] == term) {
                line_end
            } else {
                line_end - 1
            };
            let content = &buf[line_start..content_end];

            // Under `-U`, cache the earliest match reaching past `pos` and report it on the line where it ends.
            let ml_span = if !multi_line {
                None
            } else if ml_span.is_some_and(|(_, e)| e > pos) {
                ml_span
            } else {
                ml_span = self
                    .matcher
                    .find_span_at(buf, pos)
                    .map(|span| (span.start, span.end));
                ml_span
            };

            let is_match = if multi_line {
                ml_span.is_some_and(|(start, end)| {
                    (start == end && start >= line_start && start < line_end)
                        || (end > line_start && end <= line_end)
                })
            } else {
                match cand.as_mut() {
                    Some(c) => {
                        if content.is_empty() {
                            matches_empty
                        } else if routes_delegate && c.decides() {
                            let line_ascii = match nonascii {
                                Some(m) => !m.any_set(line_start, content_end),
                                None => content.is_ascii(),
                            };
                            if line_ascii && clean_window_settles {
                                c.line_matches(line_start, content_end).unwrap_or(false)
                            } else {
                                // Window rule: a deciding mask bit whose widest match span is accepted
                                // settles the line without invoking the Unicode delegate.
                                let span = c.mask_window();
                                let line_len = content.len();
                                let mut saw_bit = false;
                                let mut settled = false;
                                for rel in c.in_line(line_start, content_end) {
                                    saw_bit = true;
                                    let w_end = (rel + span).min(line_len);
                                    let window_ascii = match nonascii {
                                        Some(m) => !m.any_set(line_start + rel, line_start + w_end),
                                        None => content[rel..w_end].is_ascii(),
                                    };
                                    if (window_ascii && clean_window_settles)
                                        || self
                                            .matcher
                                            .decides_window(&content[rel..w_end], window_ascii)
                                    {
                                        settled = true;
                                        break;
                                    }
                                }
                                if settled {
                                    true
                                } else if !saw_bit {
                                    false
                                } else {
                                    let line_cands = c.in_line(line_start, content_end);
                                    self.matcher.any_match_in(content, line_cands, origin)
                                }
                            }
                        } else {
                            match c.line_matches(line_start, content_end) {
                                Some(m) => m,
                                None => {
                                    let line_cands = c.in_line(line_start, content_end);
                                    let has = !line_cands.is_empty();
                                    if has && c.decides() {
                                        true
                                    } else {
                                        has && self
                                            .matcher
                                            .any_match_in(content, line_cands, origin)
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        if content.is_empty() {
                            matches_empty
                        } else {
                            self.matcher.find_span_at(content, 0).is_some()
                        }
                    }
                }
            };

            // Key output and context emission on `report` (rather than `is_match`) so `-v` gets context.
            let report = is_match != invert;

            if report {
                self.match_count += 1;
                self.has_matched = true;
                if after > 0 {
                    self.after_context_left = after;
                }
                if before > 0
                    && needs_output
                    && !self.sink_before_context(sink, buf, abs, line_start)?
                {
                    return Ok(false);
                }
                if needs_output {
                    let span = match (multi_line, ml_span) {
                        (true, Some((s, e))) if s < e && e > line_start && e <= line_end => {
                            Some((s, e))
                        }
                        _ => None,
                    };
                    let range = span.map_or(line_start..line_end, |(s, e)| s..e);
                    let line_number = match (span, self.line_number_opt()) {
                        (Some((s, _)), Some(cur)) => Some(cur.saturating_sub(
                            buf[s..line_start].iter().filter(|&&b| b == term).count() as u64,
                        )),
                        _ => self.line_number_opt(),
                    };
                    let m = SinkMatch {
                        bytes: &buf[range.start..range.end],
                        line_number,
                        absolute_byte_offset: abs + range.start as u64,
                        bytes_range_in_buffer: range,
                    };
                    if !sink.matched(&m)? {
                        return Ok(false);
                    }
                }
                self.reported_upto = line_end;
                self.last_line_visited = line_end;
            } else if self.after_context_left > 0 {
                if needs_output {
                    let ctx = SinkContext {
                        bytes: line,
                        line_number: self.line_number_opt(),
                        bytes_range_in_buffer: line_start..line_end,
                        absolute_byte_offset: abs + line_start as u64,
                        kind: ContextKind::After,
                    };
                    if !sink.context(&ctx)? {
                        return Ok(false);
                    }
                }
                self.reported_upto = line_end;
                self.last_line_visited = line_end;
                self.after_context_left -= 1;
            }

            // Drain owed after-context lines before honouring `quit_after` (`-m` + `-A`).
            let limit_reached = matches!(quit_after, Some(n) if self.match_count >= n);
            if limit_reached && self.after_context_left == 0 {
                self.last_line_visited = line_end;
                return Ok(false);
            }
            // Only sunk lines advance `last_line_visited`, keeping `roll_target` anchored for `-B`.
            if self.line_number > 0 {
                self.line_number += 1;
            }
            pos = line_end;
        }
        self.jumped += jumped;
        self.jumped_lines += jumped_lines;
        self.byte_count += (buf.len() - start) as u64;
        Ok(true)
    }

    fn line_number_opt(&self) -> Option<u64> {
        if self.line_number == 0 {
            None
        } else {
            Some(self.line_number)
        }
    }

    fn finish<S: Sink>(&mut self, sink: &mut S, binary: Option<u64>) -> Result<(), S::Error> {
        let fin = SinkFinish {
            byte_count: self.byte_count,
            binary_byte_offset: binary,
            _marker: core::marker::PhantomData,
        };
        sink.finish(&fin)
    }
}

impl<'m> Searcher<'m> {
    /// Search a complete in-memory slice line by line.
    ///
    /// Under [`BinaryDetection::Quit`], a sentinel within the first 64 KiB
    /// (`BINARY_PROBE`) aborts immediately (`byte_count = 0`); beyond that prefix,
    /// matches prior to the sentinel are reported.
    pub fn search_slice<S: Sink>(&self, hay: &[u8], sink: &mut S) -> Result<bool, S::Error> {
        let mut scratch = Scratch::new();
        let mut offsets = Vec::new();
        self.search_slice_with_scratch(hay, sink, &mut scratch, &mut offsets)
    }

    /// Fused single-pass fast-skip + binary sentinel probe for callers holding
    /// a complete small buffer (such as a walked file `<= 64 KiB`).
    ///
    /// Returns `None` whenever the searcher configuration prevents skipping
    /// (inverted match, multi-line, empty-matching pattern, forced/sniffed BOM,
    /// or no fast-skip kernel on the candidate source).
    #[inline]
    pub fn fast_skip_find_or_byte(&self, hay: &[u8], stop: u8) -> Option<crate::scan::PairOrByte> {
        if self.config.invert
            || self.config.multi_line
            || self.config.forced_bom.is_some()
            || self.matcher.matches_empty()
            || !self.matcher.can_match()
        {
            return None;
        }
        if self.config.bom_sniffing && crate::encoding::sniff(hay).is_some() {
            return None;
        }
        self.candidates
            .as_ref()
            .and_then(|c| c.fast_skip_find_or_byte(hay, stop))
    }

    /// Zero-bitmap-write bulk `-c` fast path shared by `search_slice_with_scratch`
    /// and `search_windows`.
    ///
    /// When `quit_probe_zero` is `true` (slice semantics), any `Quit(b)` byte
    /// within the first `BINARY_PROBE` bytes suppresses all matches and reports
    /// `byte_count = 0`.
    fn try_bulk_count_slice<S: Sink>(
        &self,
        hay: &[u8],
        quit_probe_zero: bool,
        sink: &mut S,
    ) -> Option<Result<bool, S::Error>> {
        if !sink.supports_bulk_count()
            || self.config.invert
            || self.config.multi_line
            || self.matcher.matches_empty()
            || self.matcher.may_decline_lines()
            || self.config.before != 0
            || self.config.after != 0
            || self.config.quit_after.is_some()
        {
            return None;
        }
        let src = self.candidates.as_ref()?;
        let term = self.config.line_term.line_term;
        let (bin_byte, quit_at_bin) = match self.config.binary {
            BinaryDetection::Quit(b) => (Some(b), true),
            BinaryDetection::Convert(b) => (Some(b), false),
            BinaryDetection::None => (None, false),
        };
        let bin_spec = bin_byte.map(|b| (b, quit_at_bin));

        let res = if let Some((0, needle)) = src.pair_needle()
            && needle.len() >= 2
            && !needle.contains(&term)
            && bin_byte.is_none_or(|b| !needle.contains(&b))
            && src.map_is_match_mask(hay) == Some((needle.len(), needle.len()))
        {
            Some(crate::scan::pair_count_lines(needle, term, bin_spec, hay))
        } else if let Some((needles, cnt)) = src.exact_byte_set()
            && !needles[..cnt].contains(&term)
            && bin_byte.is_none_or(|b| !needles[..cnt].contains(&b))
        {
            Some(crate::scan::byte_count_lines(
                &needles, cnt, term, bin_spec, hay,
            ))
        } else if term == b'\n'
            && let Some(mask) = src.deciding_match_mask()
        {
            Some(mask.count_lines(term, bin_spec, hay))
        } else if term == b'\n'
            && let Some((prefix, suffix, min_gap)) = src.direct_prefix_suffix()
            && !prefix.contains(&term)
            && !suffix.contains(&term)
            && bin_byte.is_none_or(|b| !prefix.contains(&b) && !suffix.contains(&b))
        {
            Some(crate::scan::pair_count_lines_prefix_suffix(
                prefix, suffix, min_gap, term, bin_spec, hay,
            ))
        } else {
            None
        }?;

        let (matched_lines, first_bin, searched) = res;
        if quit_probe_zero
            && quit_at_bin
            && let Some(bi) = first_bin
            && bi < BINARY_PROBE
        {
            let fin = SinkFinish {
                byte_count: 0,
                binary_byte_offset: Some(bi as u64),
                _marker: core::marker::PhantomData,
            };
            return Some(sink.finish(&fin).map(|()| false));
        }
        if matched_lines > 0 {
            sink.add_match_count(matched_lines);
        }
        let fin = SinkFinish {
            byte_count: searched as u64,
            binary_byte_offset: first_bin.map(|b| b as u64),
            _marker: core::marker::PhantomData,
        };
        let keep = if quit_probe_zero {
            true
        } else {
            first_bin.is_none() || !quit_at_bin
        };
        Some(sink.finish(&fin).map(|()| keep))
    }

    /// Search an in-memory buffer, reusing caller-provided scratch space for
    /// candidate bit maps and offsets across multiple searches.
    pub fn search_slice_with_scratch<S: Sink>(
        &self,
        hay: &[u8],
        sink: &mut S,
        scratch: &mut Scratch,
        offsets: &mut Vec<usize>,
    ) -> Result<bool, S::Error> {
        if !self.matcher.can_match() {
            return Ok(false);
        }
        // A declared encoding outranks the sniff: the caller said what these
        // bytes are (`Config::forced_bom`), and a mark at the front is data,
        // not a claim to overrule it.
        if let Some(bom) = self.config.forced_bom {
            let decoded = encoding::force_decode(bom, hay);
            let mut rest: &[u8] = &decoded;
            let mut read = |b: &mut [u8]| -> Result<usize, fmt::Error> {
                let n = core::cmp::min(b.len(), rest.len());
                b[..n].copy_from_slice(&rest[..n]);
                rest = &rest[n..];
                Ok(n)
            };
            let mut buf = LineBuffer::new(&self.config);
            return self
                .search_reader_inner(&mut read, sink, &mut buf)
                .map(|(k, _)| k);
        }
        if self.config.bom_sniffing
            && let Some(bom) = encoding::sniff(hay)
        {
            let decoded = encoding::decode(bom, hay);
            let mut rest: &[u8] = &decoded;
            let mut read = |b: &mut [u8]| -> Result<usize, fmt::Error> {
                let n = core::cmp::min(b.len(), rest.len());
                b[..n].copy_from_slice(&rest[..n]);
                rest = &rest[n..];
                Ok(n)
            };
            let mut buf = LineBuffer::new(&self.config);
            return self
                .search_reader_inner(&mut read, sink, &mut buf)
                .map(|(k, _)| k);
        }
        if let Some(res) = self.try_bulk_count_slice(hay, true, sink) {
            return res;
        }
        match self.config.binary {
            BinaryDetection::None => {
                self.search_slice_inner_with_scratch(hay, sink, None, scratch, offsets)
            }
            BinaryDetection::Quit(byte) => {
                let upto = core::cmp::min(hay.len(), BINARY_PROBE);
                // Fused single-pass fast-skip for small slices (<= 64 KiB):
                // checks candidates and binary sentinel in one pass without
                // clearing or filling candidate bitmaps on misses.
                if hay.len() <= BINARY_PROBE
                    && !self.config.invert
                    && !self.config.multi_line
                    && !self.matcher.matches_empty()
                    && let Some(src) = self.candidates.as_ref()
                    && let Some(probe) = src.fast_skip_find_or_byte(hay, byte)
                {
                    match probe {
                        crate::scan::PairOrByte::Neither => {
                            self.skipped
                                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            let mut core = Core::new(&self.config, self.matcher);
                            core.byte_count = hay.len() as u64;
                            core.finish(sink, None)?;
                            return Ok(true);
                        }
                        crate::scan::PairOrByte::Byte(i) => {
                            let mut core = Core::new(&self.config, self.matcher);
                            core.finish(sink, Some(i as u64))?;
                            return Ok(false);
                        }
                        crate::scan::PairOrByte::Needle(n_pos) => {
                            if let Some(rel) = crate::memchr::memchr(byte, &hay[n_pos..]) {
                                let mut core = Core::new(&self.config, self.matcher);
                                core.finish(sink, Some((n_pos + rel) as u64))?;
                                return Ok(false);
                            }
                            return self.search_slice_inner_with_scratch(
                                hay, sink, None, scratch, offsets,
                            );
                        }
                    }
                }
                if let Some(i) = crate::memchr::memchr(byte, &hay[..upto]) {
                    let mut core = Core::new(&self.config, self.matcher);
                    core.finish(sink, Some(i as u64))?;
                    return Ok(false);
                }
                match crate::memchr::memchr(byte, &hay[upto..]) {
                    Some(rel) => {
                        let i = upto + rel;
                        self.search_slice_inner_with_scratch(
                            &hay[..i],
                            sink,
                            Some(i as u64),
                            scratch,
                            offsets,
                        )
                    }
                    None => self.search_slice_inner_with_scratch(hay, sink, None, scratch, offsets),
                }
            }
            BinaryDetection::Convert(byte) => {
                if !self.config.invert
                    && !self.config.multi_line
                    && !self.matcher.matches_empty()
                    && let Some(src) = self.candidates.as_ref()
                    && let Some(probe) = src.fast_skip_find_or_byte(hay, byte)
                {
                    match probe {
                        crate::scan::PairOrByte::Neither => {
                            self.skipped
                                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            let mut core = Core::new(&self.config, self.matcher);
                            core.byte_count = hay.len() as u64;
                            core.finish(sink, None)?;
                            return Ok(true);
                        }
                        crate::scan::PairOrByte::Byte(i) => {
                            if matches!(src.fast_skip_find(&hay[i..]), Some(None)) {
                                self.skipped
                                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                let mut core = Core::new(&self.config, self.matcher);
                                core.byte_count = hay.len() as u64;
                                core.finish(sink, Some(i as u64))?;
                                return Ok(true);
                            }
                            return self.search_slice_inner_with_scratch(
                                hay,
                                sink,
                                Some(i as u64),
                                scratch,
                                offsets,
                            );
                        }
                        crate::scan::PairOrByte::Needle(n_pos) => {
                            let at = crate::memchr::memchr(byte, &hay[n_pos..])
                                .map(|r| (n_pos + r) as u64);
                            return self
                                .search_slice_inner_with_scratch(hay, sink, at, scratch, offsets);
                        }
                    }
                }
                let at = crate::memchr::memchr(byte, hay).map(|i| i as u64);
                self.search_slice_inner_with_scratch(hay, sink, at, scratch, offsets)
            }
        }
    }

    /// The slice path proper, with binary handling already resolved.
    fn search_slice_inner_with_scratch<S: Sink>(
        &self,
        hay: &[u8],
        sink: &mut S,
        binary: Option<u64>,
        scratch: &mut Scratch,
        offsets: &mut Vec<usize>,
    ) -> Result<bool, S::Error> {
        offsets.clear();
        let term = self.config.line_term.line_term;
        let terms_avail = hay.len() <= MAX_BITMAP_INPUT;
        let routes_delegate = self.matcher.may_decline_lines();
        let has_converted_bin =
            matches!(self.config.binary, BinaryDetection::Convert(_)) && binary.is_some();
        // Fast zero-bitmap-write early exit for any fast-skip-capable pattern.
        let fast_hit = if !self.config.invert
            && !self.config.multi_line
            && !self.matcher.matches_empty()
            && let Some(found) = self.candidates.as_ref().and_then(|c| c.fast_skip_find(hay))
        {
            if found.is_none() {
                self.skipped
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let mut core = Core::new(&self.config, self.matcher);
                core.byte_count = hay.len() as u64;
                core.finish(sink, binary)?;
                return Ok(true);
            }
            true
        } else {
            false
        };
        // When `fast_hit` already proved the slice is non-empty, build the
        // candidate and terminator maps together (fusing `pair_term_bits` when
        // pair-anchored).
        let (candidates, terms_filled) = if fast_hit && terms_avail {
            let cands = self.map_candidates_with_bin(
                hay,
                &mut scratch.cands,
                Some(&mut scratch.terms),
                routes_delegate.then_some(&mut scratch.nonascii),
                term,
                offsets,
                has_converted_bin,
            );
            (cands, true)
        } else {
            // Candidates first and alone, deferring the terminator and high-byte
            // bit maps until the skip check below knows the buffer will be walked.
            let cands = self.map_candidates_with_bin(
                hay,
                &mut scratch.cands,
                None,
                None,
                term,
                offsets,
                has_converted_bin,
            );
            (cands, false)
        };
        let skippable = !self.config.invert
            && !self.config.multi_line
            && !self.matcher.matches_empty()
            && candidates
                .as_ref()
                .is_some_and(|c| c.is_empty_in(0, hay.len()));
        if skippable {
            self.skipped
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let mut core = Core::new(&self.config, self.matcher);
            core.byte_count = hay.len() as u64;
            core.finish(sink, binary)?;
            return Ok(true);
        }
        if terms_avail && !terms_filled {
            if routes_delegate {
                crate::scan::term_high_bits(term, hay, &mut scratch.terms, &mut scratch.nonascii);
            } else {
                crate::scan::term_bits(term, hay, &mut scratch.terms);
            }
        }
        let terms = if terms_avail {
            Some(&scratch.terms as &BitMap)
        } else {
            None
        };
        let nonascii = if terms_avail && routes_delegate {
            Some(&scratch.nonascii as &BitMap)
        } else {
            None
        };
        let mut core = Core::new(&self.config, self.matcher);
        let keep_going = if self.config.multi_line {
            core.run::<true, _>(sink, hay, 0, 0, candidates, terms, nonascii)?
        } else {
            core.run::<false, _>(sink, hay, 0, 0, candidates, terms, nonascii)?
        };
        if core.skipped != 0 {
            self.skipped
                .fetch_add(core.skipped, core::sync::atomic::Ordering::Relaxed);
        }
        if core.jumped != 0 {
            self.jumped
                .fetch_add(core.jumped, core::sync::atomic::Ordering::Relaxed);
        }
        if core.jumped_lines != 0 {
            self.jumped_lines
                .fetch_add(core.jumped_lines, core::sync::atomic::Ordering::Relaxed);
        }
        #[cfg(feature = "std")]
        if crate::profile_enabled() {
            crate::profile_add("jump_gaps", core.jumped);
            crate::profile_add("jump_lines", core.jumped_lines);
            if terms.is_some() {
                crate::profile_add("terms_on", 1);
            } else {
                crate::profile_add("terms_off", 1);
            }
        }
        core.finish(sink, binary)?;
        Ok(keep_going)
    }

    /// Search an addressable byte slice (such as a memory mapping) in zero-copy,
    /// line-aligned 64 KiB windows with reader-equivalent binary detection.
    ///
    /// Context and multi-line searches require rolling or cross-window spans and
    /// are routed by callers to `search_reader` / `search_slice`; BOM-encoded
    /// inputs fall back to the streaming transcoder automatically.
    pub fn search_windows<S: Sink>(
        &self,
        hay: &[u8],
        sink: &mut S,
        scratch: &mut Scratch,
        offsets: &mut Vec<usize>,
    ) -> Result<bool, S::Error> {
        if !self.matcher.can_match() {
            return Ok(false);
        }
        if self.config.forced_bom.is_some()
            || (self.config.bom_sniffing && crate::encoding::sniff(hay).is_some())
        {
            let mut rest = hay;
            let mut read = |b: &mut [u8]| -> Result<usize, fmt::Error> {
                let n = core::cmp::min(b.len(), rest.len());
                b[..n].copy_from_slice(&rest[..n]);
                rest = &rest[n..];
                Ok(n)
            };
            let mut buf = LineBuffer::new(&self.config);
            return self.search_reader(&mut read, sink, &mut buf);
        }
        const WINDOW: usize = 64 * 1024;
        let term = self.config.line_term.line_term;
        // The binary byte and what finding it means. `Quit` stops the
        // search at the first one and reports its offset; `Convert` splits
        // lines there and keeps going; `None` (`--text`) never looks.
        let (bin_byte, quit_at_bin) = match self.config.binary {
            BinaryDetection::Quit(b) => (Some(b), true),
            BinaryDetection::Convert(b) => (Some(b), false),
            BinaryDetection::None => (None, false),
        };
        // Zero-bitmap-write whole-file bulk `-c` fast paths.
        if let Some(res) = self.try_bulk_count_slice(hay, false, sink) {
            return res;
        }
        let mut core: Option<Core<'_, 'm>> = None;
        let mut line_number: u64 = if self.config.wants_line_numbers() {
            1
        } else {
            0
        };
        let mut skipped_bytes: u64 = 0;
        let mut bin_offset: Option<u64> = None;
        let mut keep = true;
        let mut pos = 0usize;
        // Whole-slice fused fast-skip when no context or inversion prevents
        // jumping directly to the next matching line.
        let can_whole_skip = !self.config.invert
            && !self.config.multi_line
            && !self.matcher.matches_empty()
            && self.config.before == 0
            && self.config.after == 0;
        let fast_pair_needle = if can_whole_skip {
            self.candidates
                .as_ref()
                .and_then(|c| c.pair_needle())
                .filter(|&(_, n)| n.len() >= 2)
        } else {
            None
        };
        while pos < hay.len() {
            // Jump directly over non-matching megabytes via a single fused
            // SIMD pass (`pair_find_or_byte[_counting]` / `pair_find[_counting]`),
            // avoiding 64 KiB window cuts, bitmap clears/writes, and duplicate
            // NUL or newline scans.
            if let Some((_, needle)) = fast_pair_needle {
                let tail = &hay[pos..];
                match (bin_byte, quit_at_bin) {
                    (None, _) => {
                        let (found, nl_count) = if line_number > 0 {
                            crate::scan::pair_find_counting(needle, term, tail)
                        } else {
                            (crate::scan::pair_find(needle, tail), 0)
                        };
                        match found {
                            None => {
                                self.skipped
                                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                skipped_bytes += tail.len() as u64;
                                break;
                            }
                            Some(rel) => {
                                let abs_hit = pos + rel;
                                let line_start =
                                    match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                        Some(nl) => pos + nl + 1,
                                        None => pos,
                                    };
                                if line_start > pos {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += (line_start - pos) as u64;
                                    if line_number > 0 {
                                        line_number += nl_count;
                                        if let Some(c) = core.as_mut() {
                                            c.line_number = line_number;
                                        }
                                    }
                                    pos = line_start;
                                }
                            }
                        }
                    }
                    (Some(b), true) => {
                        let (res, nl_count) = if line_number > 0 {
                            crate::scan::pair_find_or_byte_counting(needle, b, term, tail)
                        } else {
                            (crate::scan::pair_find_or_byte(needle, b, tail), 0)
                        };
                        match res {
                            crate::scan::PairOrByte::Neither => {
                                self.skipped
                                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                skipped_bytes += tail.len() as u64;
                                break;
                            }
                            crate::scan::PairOrByte::Byte(rel_b) => {
                                if bin_offset.is_none() {
                                    bin_offset = Some((pos + rel_b) as u64);
                                }
                                self.skipped
                                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                skipped_bytes += rel_b as u64;
                                break;
                            }
                            crate::scan::PairOrByte::Needle(rel_n) => {
                                let abs_hit = pos + rel_n;
                                let line_start =
                                    match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                        Some(nl) => pos + nl + 1,
                                        None => pos,
                                    };
                                if line_start > pos {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += (line_start - pos) as u64;
                                    if line_number > 0 {
                                        line_number += nl_count;
                                        if let Some(c) = core.as_mut() {
                                            c.line_number = line_number;
                                        }
                                    }
                                    pos = line_start;
                                }
                            }
                        }
                    }
                    (Some(b), false) => {
                        // On the very first scan (`pos == 0`), skip NUL checking
                        // when the sink ignores `binary_offset` on a miss so
                        // zero-match files run pure 4x-unrolled `pair_find`.
                        // Once a match exists (`pos > 0`), stay in the fused
                        // single-pass `pair_find_or_byte[_counting]` kernel so
                        // sparse multi-hit files never scan gaps twice.
                        if pos == 0 && bin_offset.is_none() && !sink.needs_binary_offset_on_miss() {
                            let (found, nl_count) = if line_number > 0 {
                                crate::scan::pair_find_counting(needle, term, tail)
                            } else {
                                (crate::scan::pair_find(needle, tail), 0)
                            };
                            match found {
                                None => {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += tail.len() as u64;
                                    break;
                                }
                                Some(rel_n) => {
                                    let abs_hit = pos + rel_n;
                                    let pre_bin = crate::memchr::memchr(b, &hay[pos..abs_hit]);
                                    if let Some(rel_b) = pre_bin {
                                        bin_offset = Some((pos + rel_b) as u64);
                                    }
                                    let line_start = if pre_bin.is_some() {
                                        match crate::memchr::memrchr2(term, b, &hay[pos..abs_hit]) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        }
                                    } else {
                                        match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        }
                                    };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += nl_count;
                                            if pre_bin.is_some() && b != term {
                                                line_number += crate::scan::count_byte(
                                                    b,
                                                    &hay[pos..line_start],
                                                );
                                            }
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                }
                            }
                        } else if bin_offset.is_none() {
                            let (res, nl_count) = if line_number > 0 {
                                crate::scan::pair_find_or_byte_counting(needle, b, term, tail)
                            } else {
                                (crate::scan::pair_find_or_byte(needle, b, tail), 0)
                            };
                            match res {
                                crate::scan::PairOrByte::Neither => {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += tail.len() as u64;
                                    break;
                                }
                                crate::scan::PairOrByte::Byte(rel_b) => {
                                    bin_offset = Some((pos + rel_b) as u64);
                                    let line_start = match crate::memchr::memrchr(
                                        term,
                                        &hay[pos..pos + rel_b],
                                    ) {
                                        Some(nl) => pos + nl + 1,
                                        None => pos,
                                    };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += nl_count;
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                    // `bin_offset` is now known; re-enter once so the
                                    // `bin_offset.is_some()` arm jumps straight to the
                                    // next `needle` (or exits if none remain).
                                    continue;
                                }
                                crate::scan::PairOrByte::Needle(rel_n) => {
                                    let abs_hit = pos + rel_n;
                                    let line_start =
                                        match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += nl_count;
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                }
                            }
                        } else {
                            let (found, nl_count) = if line_number > 0 {
                                crate::scan::pair_find_counting(needle, term, tail)
                            } else {
                                (crate::scan::pair_find(needle, tail), 0)
                            };
                            match found {
                                None => {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += tail.len() as u64;
                                    break;
                                }
                                Some(rel_n) => {
                                    let abs_hit = pos + rel_n;
                                    let line_start = match crate::memchr::memrchr2(
                                        term,
                                        b,
                                        &hay[pos..abs_hit],
                                    ) {
                                        Some(nl) => pos + nl + 1,
                                        None => pos,
                                    };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += nl_count;
                                            if b != term {
                                                line_number += crate::scan::count_byte(
                                                    b,
                                                    &hay[pos..line_start],
                                                );
                                            }
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                }
                            }
                        }
                    }
                }
            } else if can_whole_skip && let Some(src) = self.candidates.as_ref() {
                let tail = &hay[pos..];
                match (bin_byte, quit_at_bin) {
                    (None, _) => {
                        if let Some(found) = src.fast_skip_find(tail) {
                            match found {
                                None => {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += tail.len() as u64;
                                    break;
                                }
                                Some(rel) => {
                                    let abs_hit = pos + rel;
                                    let line_start =
                                        match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += crate::scan::count_byte(
                                                term,
                                                &hay[pos..line_start],
                                            );
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                }
                            }
                        }
                    }
                    (Some(b), true) => {
                        if let Some(res) = src.fast_skip_find_or_byte(tail, b) {
                            match res {
                                crate::scan::PairOrByte::Neither => {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += tail.len() as u64;
                                    break;
                                }
                                crate::scan::PairOrByte::Byte(rel_b) => {
                                    if bin_offset.is_none() {
                                        bin_offset = Some((pos + rel_b) as u64);
                                    }
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += rel_b as u64;
                                    break;
                                }
                                crate::scan::PairOrByte::Needle(rel_n) => {
                                    let abs_hit = pos + rel_n;
                                    let line_start =
                                        match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += crate::scan::count_byte(
                                                term,
                                                &hay[pos..line_start],
                                            );
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                }
                            }
                        }
                    }
                    (Some(b), false) => {
                        if pos == 0 && bin_offset.is_none() && !sink.needs_binary_offset_on_miss() {
                            if let Some(found) = src.fast_skip_find(tail) {
                                match found {
                                    None => {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += tail.len() as u64;
                                        break;
                                    }
                                    Some(rel_n) => {
                                        let abs_hit = pos + rel_n;
                                        let pre_bin = crate::memchr::memchr(b, &hay[pos..abs_hit]);
                                        if let Some(rel_b) = pre_bin {
                                            bin_offset = Some((pos + rel_b) as u64);
                                        }
                                        let line_start = if pre_bin.is_some() {
                                            match crate::memchr::memrchr2(
                                                term,
                                                b,
                                                &hay[pos..abs_hit],
                                            ) {
                                                Some(nl) => pos + nl + 1,
                                                None => pos,
                                            }
                                        } else {
                                            match crate::memchr::memrchr(term, &hay[pos..abs_hit]) {
                                                Some(nl) => pos + nl + 1,
                                                None => pos,
                                            }
                                        };
                                        if line_start > pos {
                                            self.skipped.fetch_add(
                                                1,
                                                core::sync::atomic::Ordering::Relaxed,
                                            );
                                            skipped_bytes += (line_start - pos) as u64;
                                            if line_number > 0 {
                                                line_number += crate::scan::count_byte(
                                                    term,
                                                    &hay[pos..line_start],
                                                );
                                                if pre_bin.is_some() && b != term {
                                                    line_number += crate::scan::count_byte(
                                                        b,
                                                        &hay[pos..line_start],
                                                    );
                                                }
                                                if let Some(c) = core.as_mut() {
                                                    c.line_number = line_number;
                                                }
                                            }
                                            pos = line_start;
                                        }
                                    }
                                }
                            }
                        } else if bin_offset.is_none() {
                            if let Some(res) = src.fast_skip_find_or_byte(tail, b) {
                                match res {
                                    crate::scan::PairOrByte::Neither => {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += tail.len() as u64;
                                        break;
                                    }
                                    crate::scan::PairOrByte::Byte(rel_b) => {
                                        bin_offset = Some((pos + rel_b) as u64);
                                        let line_start = match crate::memchr::memrchr(
                                            term,
                                            &hay[pos..pos + rel_b],
                                        ) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        };
                                        if line_start > pos {
                                            self.skipped.fetch_add(
                                                1,
                                                core::sync::atomic::Ordering::Relaxed,
                                            );
                                            skipped_bytes += (line_start - pos) as u64;
                                            if line_number > 0 {
                                                line_number += crate::scan::count_byte(
                                                    term,
                                                    &hay[pos..line_start],
                                                );
                                                if let Some(c) = core.as_mut() {
                                                    c.line_number = line_number;
                                                }
                                            }
                                            pos = line_start;
                                        }
                                        continue;
                                    }
                                    crate::scan::PairOrByte::Needle(rel_n) => {
                                        let abs_hit = pos + rel_n;
                                        let line_start = match crate::memchr::memrchr(
                                            term,
                                            &hay[pos..abs_hit],
                                        ) {
                                            Some(nl) => pos + nl + 1,
                                            None => pos,
                                        };
                                        if line_start > pos {
                                            self.skipped.fetch_add(
                                                1,
                                                core::sync::atomic::Ordering::Relaxed,
                                            );
                                            skipped_bytes += (line_start - pos) as u64;
                                            if line_number > 0 {
                                                line_number += crate::scan::count_byte(
                                                    term,
                                                    &hay[pos..line_start],
                                                );
                                                if let Some(c) = core.as_mut() {
                                                    c.line_number = line_number;
                                                }
                                            }
                                            pos = line_start;
                                        }
                                    }
                                }
                            }
                        } else if let Some(found) = src.fast_skip_find(tail) {
                            match found {
                                None => {
                                    self.skipped
                                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                    skipped_bytes += tail.len() as u64;
                                    break;
                                }
                                Some(rel_n) => {
                                    let abs_hit = pos + rel_n;
                                    let line_start = match crate::memchr::memrchr2(
                                        term,
                                        b,
                                        &hay[pos..abs_hit],
                                    ) {
                                        Some(nl) => pos + nl + 1,
                                        None => pos,
                                    };
                                    if line_start > pos {
                                        self.skipped
                                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                        skipped_bytes += (line_start - pos) as u64;
                                        if line_number > 0 {
                                            line_number += crate::scan::count_byte(
                                                term,
                                                &hay[pos..line_start],
                                            );
                                            if b != term {
                                                line_number += crate::scan::count_byte(
                                                    b,
                                                    &hay[pos..line_start],
                                                );
                                            }
                                            if let Some(c) = core.as_mut() {
                                                c.line_number = line_number;
                                            }
                                        }
                                        pos = line_start;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            #[cfg(feature = "std")]
            let cut_t0 = crate::profile_enabled().then(std::time::Instant::now);
            // Cut at the last line end inside the window. Under `Convert`
            // the binary byte IS a line end -- the reader's rewrite makes
            // it one -- so the cut counts both. A window with no line end
            // grows to the next one past it, and at EOF the trailing bytes
            // are a line, terminator or not.
            let mut end = core::cmp::min(pos + WINDOW, hay.len());
            if end < hay.len() {
                let last = match bin_byte {
                    // `Quit` cannot reach a byte past the first binary one
                    // -- the walk below stops there -- so its cut is the
                    // terminator cut.
                    Some(b) if !quit_at_bin => crate::memchr::memrchr2(term, b, &hay[pos..end]),
                    _ => crate::memchr::memrchr(term, &hay[pos..end]),
                };
                end = match last {
                    Some(i) => pos + i + 1,
                    None => {
                        let ahead = match bin_byte {
                            Some(b) if !quit_at_bin => crate::memchr::memchr2(term, b, &hay[end..]),
                            _ => crate::memchr::memchr(term, &hay[end..]),
                        };
                        match ahead {
                            Some(i) => end + i + 1,
                            None => hay.len(),
                        }
                    }
                };
            }
            #[cfg(feature = "std")]
            if let Some(t0) = cut_t0 {
                crate::profile_add("win_cut_ns", t0.elapsed().as_nanos() as u64);
            }
            let win = &hay[pos..end];
            offsets.clear();
            #[cfg(feature = "std")]
            let map_t0 = crate::profile_enabled().then(std::time::Instant::now);
            let terms_avail = win.len() <= MAX_BITMAP_INPUT;
            let want_nonascii = terms_avail && self.matcher.may_decline_lines();

            // Single-pass fused candidate + terminator + binary-byte scan when
            // the fast-skip already proved this window contains a pair hit.
            let (cands, hit, region, terms_ready) =
                if let (Some((at, needle)), true) = (fast_pair_needle, terms_avail) {
                    let hit = crate::scan::pair_term_bits_bin(
                        needle,
                        term,
                        bin_byte,
                        win,
                        &mut scratch.cands,
                        &mut scratch.terms,
                    );
                    if let Some(i) = hit {
                        let at_abs = pos as u64 + i as u64;
                        if bin_offset.is_none() {
                            bin_offset = Some(at_abs);
                        }
                    }
                    let (region, allow_line_mask) = match (hit, quit_at_bin, bin_byte) {
                        (Some(i), true, _) => {
                            let r = &win[..i];
                            // Truncate cleanly at `i` so no candidate/term bit past
                            // the binary byte survives.
                            crate::scan::pair_term_bits(
                                needle,
                                term,
                                r,
                                &mut scratch.cands,
                                &mut scratch.terms,
                            );
                            (r, term == b'\n')
                        }
                        (Some(_), false, Some(b)) => {
                            // Under `Convert(b)` with a binary byte inside `win`,
                            // `b` also splits lines and `line_cut` must not decide.
                            crate::scan::byte_bits(&[term, b, 0], 2, win, &mut scratch.terms);
                            (win, false)
                        }
                        _ => (win, term == b'\n'),
                    };
                    if want_nonascii {
                        crate::scan::high_bits(region, &mut scratch.nonascii);
                    }
                    let c = match if allow_line_mask {
                        self.candidates
                            .as_ref()
                            .and_then(|s| s.map_is_match_mask(region))
                    } else {
                        None
                    } {
                        Some((cut, span)) => Some(
                            Candidates::of_mask(&scratch.cands, cut, span)
                                .with_origin(Origin::Fixed(at)),
                        ),
                        None => {
                            Some(Candidates::of_bits(&scratch.cands).with_origin(Origin::Fixed(at)))
                        }
                    };
                    #[cfg(feature = "std")]
                    if let Some(t0) = map_t0 {
                        crate::profile_add("win_map_ns", t0.elapsed().as_nanos() as u64);
                    }
                    (c, hit, region, true)
                } else {
                    // Non-pair or oversized-line fallback: detect binary byte first
                    // so NUL-free `Convert(b)` windows still unlock deciding masks
                    // and single-byte terminator scans.
                    let hit = bin_byte.and_then(|b| crate::memchr::memchr(b, win));
                    let region = match (hit, quit_at_bin) {
                        (Some(i), true) => &win[..i],
                        _ => win,
                    };
                    if let Some(i) = hit {
                        let at_abs = pos as u64 + i as u64;
                        if bin_offset.is_none() {
                            bin_offset = Some(at_abs);
                        }
                    }
                    let has_converted_bin = !quit_at_bin && hit.is_some();
                    let cands = self.map_candidates_with_bin(
                        region,
                        &mut scratch.cands,
                        None,
                        None,
                        term,
                        offsets,
                        has_converted_bin,
                    );
                    #[cfg(feature = "std")]
                    if let Some(t0) = map_t0 {
                        crate::profile_add("win_map_ns", t0.elapsed().as_nanos() as u64);
                    }
                    (cands, hit, region, false)
                };
            let empty = !terms_ready
                && !self.config.invert
                && !self.config.multi_line
                && !self.matcher.matches_empty()
                && cands
                    .as_ref()
                    .is_some_and(|c| c.is_empty_in(0, region.len()));
            if empty && core.is_none() {
                self.skipped
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                skipped_bytes += region.len() as u64;
                if line_number > 0 {
                    // Under `Convert` a binary byte ends a line; skip the
                    // extra pass when this window has zero binary bytes.
                    line_number += match (bin_byte, quit_at_bin, hit) {
                        (Some(b), false, Some(_)) if b != term => {
                            crate::scan::count_byte(term, region)
                                + crate::scan::count_byte(b, region)
                        }
                        _ => crate::scan::count_byte(term, region),
                    };
                }
                if quit_at_bin && hit.is_some() {
                    break;
                }
                pos = end;
                continue;
            }
            // The walk needs the terminator map; build it now, in its own
            // pass, only for windows that were not already fused above.
            if terms_avail && !terms_ready {
                match (bin_byte, quit_at_bin, hit) {
                    (Some(b), false, Some(_)) => {
                        crate::scan::byte_bits(&[term, b, 0], 2, region, &mut scratch.terms);
                        if want_nonascii {
                            crate::scan::high_bits(region, &mut scratch.nonascii);
                        }
                    }
                    _ => {
                        if want_nonascii {
                            crate::scan::term_high_bits(
                                term,
                                region,
                                &mut scratch.terms,
                                &mut scratch.nonascii,
                            );
                        } else {
                            crate::scan::term_bits(term, region, &mut scratch.terms);
                        }
                    }
                }
            }
            let nonascii = if want_nonascii {
                Some(&scratch.nonascii as &BitMap)
            } else {
                None
            };
            let terms = if terms_avail {
                Some(&scratch.terms as &BitMap)
            } else {
                None
            };
            let before_skips = core.as_ref().map_or(0, |c| c.skipped);
            if core.is_none() {
                // Fold the caller's line counter into the freshly built
                // `Core` so the first reported line number is right.
                let mut c = Core::new(&self.config, self.matcher);
                c.line_number = line_number;
                core = Some(c);
            }
            let core_ref = core.as_mut().expect("Core just inserted");
            #[cfg(feature = "std")]
            let run_t0 = crate::profile_enabled().then(std::time::Instant::now);
            // If a single line exceeds MAX_BITMAP_INPUT and contains a converted
            // binary byte, rewrite `b` -> `term` so `Core::run`'s non-bitmap
            // `find_line` splits identically to the bitmap path.
            let converted_buf = (!terms_avail)
                .then(|| match (bin_byte, quit_at_bin, hit) {
                    (Some(b), false, Some(_)) if b != term => {
                        let mut owned = region.to_vec();
                        for byte in &mut owned {
                            if *byte == b {
                                *byte = term;
                            }
                        }
                        Some(owned)
                    }
                    _ => None,
                })
                .flatten();
            let run_region = converted_buf.as_deref().unwrap_or(region);
            keep = if self.config.multi_line {
                core_ref.run::<true, _>(sink, run_region, pos as u64, 0, cands, terms, nonascii)?
            } else {
                core_ref.run::<false, _>(sink, run_region, pos as u64, 0, cands, terms, nonascii)?
            };
            #[cfg(feature = "std")]
            if let Some(t0) = run_t0 {
                crate::profile_add("win_run_ns", t0.elapsed().as_nanos() as u64);
            }
            // Refresh the caller-level line counter from what `Core::run`
            // left behind, so a later lazy skip starts from the right place.
            line_number = core_ref.line_number;
            self.skipped.fetch_add(
                core_ref.skipped - before_skips,
                core::sync::atomic::Ordering::Relaxed,
            );
            if !keep || (quit_at_bin && hit.is_some()) {
                break;
            }
            pos = end;
        }
        match core.as_mut() {
            Some(c) => {
                c.byte_count += skipped_bytes;
                c.finish(sink, bin_offset)?;
            }
            None => {
                let mut c = Core::new(&self.config, self.matcher);
                c.line_number = line_number;
                c.byte_count = skipped_bytes;
                c.finish(sink, bin_offset)?;
            }
        }
        Ok(keep)
    }

    /// Search a streaming reader by rolling [`LineBuffer`] across fills,
    /// preserving before-context lines and decoding BOM-prefixed inputs when enabled.
    pub fn search_reader<S: Sink, R: FnMut(&mut [u8]) -> Result<usize, fmt::Error>>(
        &self,
        rdr: &mut R,
        sink: &mut S,
        line_buffer: &mut LineBuffer,
    ) -> Result<bool, S::Error> {
        self.search_reader_counting(rdr, sink, line_buffer)
            .map(|(keep, _)| keep)
    }

    /// Like [`Self::search_reader`], and also returns the total number of lines
    /// observed when line numbers were tracked (`0` otherwise), avoiding an
    /// extra `count_byte(b'\n')` pass for parallel chunked `-n` merging.
    pub fn search_reader_counting<S: Sink, R: FnMut(&mut [u8]) -> Result<usize, fmt::Error>>(
        &self,
        rdr: &mut R,
        sink: &mut S,
        line_buffer: &mut LineBuffer,
    ) -> Result<(bool, u64), S::Error> {
        if !self.matcher.can_match() {
            return Ok((false, 0));
        }
        // A declared encoding outranks the sniff; see `Config::forced_bom`.
        let transcode = match self.config.forced_bom {
            Some(bom) => Some(encoding::Transcoder::forced(bom)),
            None if self.config.bom_sniffing => Some(encoding::Transcoder::new()),
            None => None,
        };
        if let Some(mut dec) = transcode {
            let mut decoded = |b: &mut [u8]| dec.read(b, rdr);
            return self.search_reader_inner(&mut decoded, sink, line_buffer);
        }
        self.search_reader_inner(rdr, sink, line_buffer)
    }

    fn search_reader_inner<S: Sink, R: FnMut(&mut [u8]) -> Result<usize, fmt::Error>>(
        &self,
        rdr: &mut R,
        sink: &mut S,
        line_buffer: &mut LineBuffer,
    ) -> Result<(bool, u64), S::Error> {
        let mut core: Option<Core<'_, 'm>> = None;
        let mut line_number: u64 = if self.config.wants_line_numbers() {
            1
        } else {
            0
        };
        let mut keep_going = true;
        let mut skipped_bytes: u64 = 0;
        let mut offsets = Vec::new();
        let matches_empty = self.matcher.matches_empty();
        loop {
            // Compute how many bytes to drop before rolling and reading more data.
            let seen = line_buffer.buffer();
            let max_context = self.config.max_context();
            let drop = drop_before_next_fill(
                core.as_ref(),
                seen,
                max_context,
                self.config.line_term.line_term,
                self.config.before,
            );
            let retained = seen.len() - drop;

            line_buffer.consume(drop);
            if let Some(c) = core.as_mut() {
                c.reported_upto = c.reported_upto.saturating_sub(drop);
                c.last_line_visited = 0;
            }

            #[cfg(feature = "std")]
            let fill_t0 = crate::profile_enabled().then(std::time::Instant::now);
            let more = match line_buffer.fill(rdr) {
                Ok(m) => m,
                Err(_) => return Ok((false, 0)),
            };
            #[cfg(feature = "std")]
            if let Some(t0) = fill_t0 {
                crate::profile_add("reader_fill_ns", t0.elapsed().as_nanos() as u64);
            }
            let abs = line_buffer.absolute_byte_offset();
            let (buf, scratch) = line_buffer.buffer_and_scratch();
            if buf.len() <= retained {
                break;
            }

            let terms_avail = buf.len() <= MAX_BITMAP_INPUT;
            let term = self.config.line_term.line_term;
            let routes_delegate = self.matcher.may_decline_lines();
            let after_ctx = core.as_ref().map_or(0, |c| c.after_context_left);
            // Zero-bitmap-write bulk `-c` fast paths for exact literals,
            // deciding `MatchMask`s, and `prefix.*suffix`: each line-aligned
            // buffer is counted directly in SIMD registers with no bitmap
            // clears or writes (`LineBuffer::fill` already handled binary
            // Quit/Convert).
            if sink.supports_bulk_count()
                && retained == 0
                && !self.config.invert
                && !self.config.multi_line
                && after_ctx == 0
                && !matches_empty
                && !routes_delegate
                && self.config.before == 0
                && self.config.after == 0
                && self.config.quit_after.is_none()
                && let Some(src) = self.candidates.as_ref()
            {
                let bulk_counted = if let Some((0, needle)) = src.pair_needle()
                    && needle.len() >= 2
                    && !needle.contains(&term)
                    && src.map_is_match_mask(buf) == Some((needle.len(), needle.len()))
                {
                    let (matched_lines, _, _) =
                        crate::scan::pair_count_lines(needle, term, None, buf);
                    Some(matched_lines)
                } else if let Some((needles, cnt)) = src.exact_byte_set()
                    && !needles[..cnt].contains(&term)
                {
                    let (matched_lines, _, _) =
                        crate::scan::byte_count_lines(&needles, cnt, term, None, buf);
                    Some(matched_lines)
                } else if term == b'\n'
                    && let Some(mask) = src.deciding_match_mask()
                {
                    let (matched_lines, _, _) = mask.count_lines(term, None, buf);
                    Some(matched_lines)
                } else if term == b'\n'
                    && let Some((prefix, suffix, min_gap)) = src.direct_prefix_suffix()
                    && !prefix.contains(&term)
                    && !suffix.contains(&term)
                {
                    let (matched_lines, _, _) = crate::scan::pair_count_lines_prefix_suffix(
                        prefix, suffix, min_gap, term, None, buf,
                    );
                    Some(matched_lines)
                } else {
                    None
                };
                if let Some(matched_lines) = bulk_counted {
                    if matched_lines > 0 {
                        sink.add_match_count(matched_lines);
                    }
                    skipped_bytes += buf.len() as u64;
                    if !keep_going || !more {
                        break;
                    }
                    continue;
                }
            }
            // Zero-bitmap-write early exit for any fast-skip-capable pattern:
            // avoids clearing and writing both 8 KiB bitmaps on empty reads.
            // When line numbers are active on a pair-anchored needle, fuses
            // `\n` counting into the same single SIMD pass (`pair_find_counting`).
            if !self.config.invert
                && !self.config.multi_line
                && after_ctx == 0
                && !matches_empty
                && (core.is_none() || (self.config.before == 0 && self.config.after == 0))
                && let Some(src) = self.candidates.as_ref()
            {
                let skipped_nl = if line_number > 0
                    && let Some((_, needle)) = src.pair_needle()
                    && needle.len() >= 2
                {
                    match crate::scan::pair_find_counting(needle, term, &buf[retained..]) {
                        (None, nl) => Some(nl),
                        (Some(_), _) => None,
                    }
                } else if matches!(src.fast_skip_find(&buf[retained..]), Some(None)) {
                    Some(if line_number > 0 {
                        crate::scan::count_byte(term, &buf[retained..])
                    } else {
                        0
                    })
                } else {
                    None
                };
                if let Some(nl) = skipped_nl {
                    if line_number > 0 {
                        line_number += nl;
                        if let Some(c) = core.as_mut() {
                            c.line_number = line_number;
                        }
                    }
                    skipped_bytes += (buf.len() - retained) as u64;
                    self.skipped
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    if !keep_going || !more {
                        break;
                    }
                    continue;
                }
            }
            #[cfg(feature = "std")]
            let map_t0 = crate::profile_enabled().then(std::time::Instant::now);
            // `LineBuffer::fill` already rewrote any `Convert(b)` binary byte
            // into `term` in place inside `buf`, so `buf` never carries
            // unconverted binary bytes and deciding line-masks stay sound.
            let cands = self.map_candidates_with_bin(
                buf,
                &mut scratch.cands,
                if terms_avail {
                    Some(&mut scratch.terms as &mut BitMap)
                } else {
                    None
                },
                if terms_avail && routes_delegate {
                    Some(&mut scratch.nonascii as &mut BitMap)
                } else {
                    None
                },
                term,
                &mut offsets,
                false,
            );
            #[cfg(feature = "std")]
            if let Some(t0) = map_t0 {
                crate::profile_add("reader_map_ns", t0.elapsed().as_nanos() as u64);
            }
            let terms = if terms_avail {
                Some(&scratch.terms as &BitMap)
            } else {
                None
            };
            let nonascii = if terms_avail && routes_delegate {
                Some(&scratch.nonascii as &BitMap)
            } else {
                None
            };
            let buffer_empty = !self.config.invert
                && !self.config.multi_line
                && after_ctx == 0
                && !matches_empty
                && cands
                    .as_ref()
                    .is_some_and(|c| c.is_empty_in(retained, buf.len()));
            if buffer_empty && core.is_none() {
                if line_number > 0 {
                    line_number += match terms {
                        Some(t) => t.count_set(retained, buf.len()),
                        None => crate::scan::count_byte(term, &buf[retained..]),
                    };
                }
                skipped_bytes += (buf.len() - retained) as u64;
                self.skipped
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                if !keep_going {
                    break;
                }
                if !more {
                    break;
                }
                continue;
            }

            #[cfg(feature = "std")]
            if crate::profile_enabled() {
                if terms.is_some() {
                    crate::profile_add("reader_terms_on", 1);
                } else {
                    let bucket = buf.len().div_ceil(256 * 1024).clamp(1, 8);
                    crate::profile_add("reader_terms_off", 1);
                    crate::profile_add(
                        match bucket {
                            1 => "reader_terms_off_256k",
                            2 => "reader_terms_off_512k",
                            3 => "reader_terms_off_768k",
                            4 => "reader_terms_off_1m",
                            _ => "reader_terms_off_2m_plus",
                        },
                        1,
                    );
                }
            }
            let before_skips = core.as_ref().map_or(0, |c| c.skipped);
            let before_jumps = core.as_ref().map_or(0, |c| c.jumped);
            let before_jump_lines = core.as_ref().map_or(0, |c| c.jumped_lines);
            if core.is_none() {
                // Fold the caller's line counter into the freshly built
                // `Core` so the first reported line number is right.
                let mut c = Core::new(&self.config, self.matcher);
                c.line_number = line_number;
                core = Some(c);
            }
            let core_ref = core.as_mut().expect("Core just inserted");
            let keep = if self.config.multi_line {
                core_ref.run::<true, _>(sink, buf, abs, retained, cands, terms, nonascii)?
            } else {
                core_ref.run::<false, _>(sink, buf, abs, retained, cands, terms, nonascii)?
            };
            // Refresh the caller-level line counter from what `Core::run`
            // left behind, so a later lazy skip starts from the right
            // place.
            line_number = core_ref.line_number;
            keep_going = keep;
            self.skipped.fetch_add(
                core_ref.skipped - before_skips,
                core::sync::atomic::Ordering::Relaxed,
            );
            self.jumped.fetch_add(
                core_ref.jumped - before_jumps,
                core::sync::atomic::Ordering::Relaxed,
            );
            self.jumped_lines.fetch_add(
                core_ref.jumped_lines - before_jump_lines,
                core::sync::atomic::Ordering::Relaxed,
            );
            if !keep_going {
                break;
            }
            if !more {
                break;
            }
        }
        // A search that skipped every buffer never built a `Core`, so
        // `finish` has to be called without one. The bytes searched
        // are the reader's own `absolute_byte_offset`; the binary
        // offset is the `LineBuffer`'s, exactly what `Core::finish`
        // would have handed the sink.
        match core.as_mut() {
            Some(c) => {
                c.byte_count += skipped_bytes;
                c.finish(sink, line_buffer.binary_byte_offset())?;
            }
            None => {
                let fin = SinkFinish {
                    byte_count: skipped_bytes,
                    binary_byte_offset: line_buffer.binary_byte_offset(),
                    _marker: core::marker::PhantomData,
                };
                sink.finish(&fin)?;
            }
        }
        Ok((keep_going, line_number.saturating_sub(1)))
    }
}

/// Bytes of `seen` to drop before the next fill (`retained = seen.len() - drop`).
///
/// When `core` is `None` and `before == 0`, drops all of `seen` (`seen.len()`) so
/// the buffer does not accumulate across skipped fills.
fn drop_before_next_fill(
    core: Option<&Core>,
    seen: &[u8],
    max_context: usize,
    term: u8,
    before: usize,
) -> usize {
    match core {
        Some(c) => c.roll_target(seen, max_context).min(seen.len()),
        None if before > 0 => preceding_lines(seen, term, before).min(seen.len()),
        None => seen.len(),
    }
}

/// Number of entries in newest-first `starts` at or after `target` (1-based distance back from the match).
fn starts_before(starts: &[usize], target: usize) -> usize {
    starts.iter().filter(|&&s| s >= target).count()
}

/// Start offset of the line ending at `at`.
fn line_start(buf: &[u8], at: usize, term: u8) -> usize {
    if at == 0 {
        return 0;
    }
    match crate::memchr::memrchr(term, &buf[..at.saturating_sub(1)]) {
        Some(i) => i + 1,
        None => 0,
    }
}

/// Bounds `(start, end)` of the line at `pos` (terminator included if present).
fn find_line(buf: &[u8], pos: usize, term: u8) -> Option<(usize, usize)> {
    if pos >= buf.len() {
        return None;
    }
    match crate::memchr::memchr(term, &buf[pos..]) {
        Some(i) => Some((pos, pos + i + 1)),
        None => Some((pos, buf.len())),
    }
}

/// Start offset of the line sitting `count` lines before the line ending at `buf.len()`.
fn preceding_lines(buf: &[u8], term: u8, count: usize) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let mut pos = buf.len();
    if buf[pos - 1] == term {
        pos -= 1;
    }
    let mut count = count;
    loop {
        match crate::memchr::memrchr(term, &buf[..pos]) {
            None => return 0,
            Some(i) => {
                if count == 0 {
                    return i + 1;
                } else if i == 0 {
                    return 0;
                }
                count -= 1;
                pos = i;
            }
        }
    }
}

#[cfg(test)]
#[path = "searcher/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "searcher/oracle.rs"]
mod oracle;

#[test]
fn the_read_buffer_starts_where_the_config_says() {
    let fill = |capacity: usize, n: usize| {
        let cfg = Config {
            buffer_capacity: capacity,
            ..Config::default()
        };
        let mut lb = LineBuffer::new(&cfg);
        let mut data = vec![b'a'; n];
        let mut done = 0usize;
        while done < n {
            let mut r = |b: &mut [u8]| {
                let take = core::cmp::min(b.len(), n - done);
                b[..take].copy_from_slice(&data[done..done + take]);
                done += take;
                Ok(take)
            };
            if !lb.fill(&mut r).unwrap() {
                break;
            }
            // A fill with no terminator never returns complete lines, so the
            // loop is bounded by the data and not by the buffer.
            data[done..].fill(b'\n');
            if done >= n {
                break;
            }
        }
        lb.buffer().len()
    };
    // The default is 64 KiB and a caller that says nothing gets it.
    assert_eq!(LineBuffer::INITIAL_BUF, 64 * 1024);
    assert_eq!(Config::default().buffer_capacity, LineBuffer::INITIAL_BUF);
    // A caller that says 8 KiB gets a buffer that starts at 8 KiB: the first
    // fill of a 4 KB line cannot have come from a 64 KiB allocation.
    let small = fill(8 * 1024, 4 * 1024);
    let default = fill(64 * 1024, 4 * 1024);
    assert_eq!(small, default, "the same four kilobytes either way");
}

#[test]
fn bitmap_bulk_line_counter_matches_scalar_oracle() {
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for len in [0usize, 1, 2, 63, 64, 65, 127, 128, 129, 255, 513] {
        for cut in [0usize, 1, 3, 7] {
            let mut t_words = vec![0u64; len.div_ceil(64)];
            let mut c_words = vec![0u64; len.div_ceil(64)];
            let mut buf = vec![b'.'; len];
            let mut cand_pos = vec![false; len];
            for i in 0..len {
                let r = next() % 19;
                if r == 0 || i == 63 || i == 64 {
                    buf[i] = b'\n';
                    t_words[i >> 6] |= 1u64 << (i & 63);
                } else if r <= 3 {
                    cand_pos[i] = true;
                    c_words[i >> 6] |= 1u64 << (i & 63);
                }
            }
            // Scalar oracle: mirror `Candidates::line_matches` across every line.
            let mut want = 0u64;
            let mut pos = 0usize;
            while pos < len {
                let end = buf[pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(len, |rel| pos + rel);
                let lim = end.saturating_sub(cut);
                if (pos..lim).any(|p| cand_pos[p]) {
                    want += 1;
                }
                pos = if end < len { end + 1 } else { len };
            }
            let got = count_matched_lines_from_bitmaps(&t_words, &c_words, len, cut);
            assert_eq!(got, want, "len={len} cut={cut}");
        }
    }
}

#[cfg(test)]
#[test]
fn search_windows_fast_skip_and_fused_fill_match_reader_oracle() {
    use crate::regex::ByteRegex;
    use alloc::vec;

    struct CollectSink {
        lines: Vec<(Option<u64>, u64, Vec<u8>)>,
        bulk_count: u64,
        use_bulk: bool,
        bin_off: Option<u64>,
        byte_count: u64,
    }
    impl CollectSink {
        fn new(use_bulk: bool) -> Self {
            Self {
                lines: Vec::new(),
                bulk_count: 0,
                use_bulk,
                bin_off: None,
                byte_count: 0,
            }
        }
    }
    impl Sink for CollectSink {
        type Error = fmt::Error;
        fn matched(&mut self, mat: &SinkMatch<'_>) -> Result<bool, Self::Error> {
            self.lines.push((
                mat.line_number,
                mat.absolute_byte_offset,
                mat.bytes.to_vec(),
            ));
            self.bulk_count += 1;
            Ok(true)
        }
        fn context(&mut self, _ctx: &SinkContext<'_>) -> Result<bool, Self::Error> {
            Ok(true)
        }
        fn supports_bulk_count(&self) -> bool {
            self.use_bulk
        }
        fn add_match_count(&mut self, count: u64) {
            self.bulk_count += count;
        }
        fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), Self::Error> {
            self.bin_off = fin.binary_byte_offset;
            self.byte_count = fin.byte_count;
            Ok(())
        }
    }

    // Build 220 KiB test haystacks (> 3 windows) covering:
    // 1) rare zero-match text
    // 2) sparse matches across windows
    // 3) dense matches across windows
    // 4) binary NUL before match, between matches, and after match
    let mut sparse = Vec::new();
    for i in 0..4500u32 {
        if i == 100 || i == 2500 || i == 4490 {
            sparse.extend_from_slice(b"prefix needle_hit suffix\n");
        } else {
            sparse.extend_from_slice(b"ordinary filler line without target text 0123456789\n");
        }
    }
    let mut dense = Vec::new();
    for i in 0..4500u32 {
        if i % 3 == 0 {
            dense.extend_from_slice(b"dense needle_hit line 1234567890\n");
        } else {
            dense.extend_from_slice(b"filler line without match 0123456789\n");
        }
    }
    let mut bin_mid = sparse.clone();
    bin_mid[75_000] = 0;
    let mut bin_early = sparse.clone();
    bin_early[50] = 0;
    let empty_hit = vec![b'a'; 200_000];

    let matcher = ByteRegex::new(b"needle_hit").expect("valid literal");
    assert!(
        matcher.pair_needle().is_some(),
        "test must exercise pair_needle fast path"
    );
    for (name, hay) in [
        ("empty_hit", empty_hit.as_slice()),
        ("sparse", sparse.as_slice()),
        ("dense", dense.as_slice()),
        ("bin_mid", bin_mid.as_slice()),
        ("bin_early", bin_early.as_slice()),
    ] {
        for binary in [
            BinaryDetection::None,
            BinaryDetection::Quit(0),
            BinaryDetection::Convert(0),
        ] {
            for (line_numbers, use_bulk) in [(true, false), (false, false), (false, true)] {
                let cfg = Config {
                    binary,
                    line_numbers,
                    count: false,
                    ..Config::default()
                };
                let searcher = Searcher::with_candidates(&matcher, &matcher, cfg.clone());
                let mut win_sink = CollectSink::new(use_bulk);
                let mut scratch = Scratch::new();
                let mut offsets = Vec::new();
                searcher
                    .search_windows(hay, &mut win_sink, &mut scratch, &mut offsets)
                    .expect("windows ok");

                // Oracle: streaming `search_reader` with no bulk-count shortcut.
                let mut rdr_sink = CollectSink::new(false);
                let mut rest = hay;
                let mut read = |b: &mut [u8]| -> Result<usize, fmt::Error> {
                    let n = core::cmp::min(b.len(), rest.len());
                    b[..n].copy_from_slice(&rest[..n]);
                    rest = &rest[n..];
                    Ok(n)
                };
                let mut lb = LineBuffer::new(&cfg);
                searcher
                    .search_reader(&mut read, &mut rdr_sink, &mut lb)
                    .expect("reader ok");

                assert_eq!(
                    win_sink.bulk_count, rdr_sink.bulk_count,
                    "count mismatch case={name} bin={binary:?} ln={line_numbers} bulk={use_bulk}"
                );
                assert_eq!(
                    win_sink.bin_off, rdr_sink.bin_off,
                    "bin_off mismatch case={name} bin={binary:?} ln={line_numbers} bulk={use_bulk}"
                );
                if !use_bulk {
                    assert_eq!(
                        win_sink.lines.len(),
                        rdr_sink.lines.len(),
                        "line len mismatch case={name} bin={binary:?} ln={line_numbers}"
                    );
                    for (idx, (w, r)) in win_sink.lines.iter().zip(&rdr_sink.lines).enumerate() {
                        assert_eq!(
                            (w.0, w.1),
                            (r.0, r.1),
                            "line meta mismatch idx={idx} case={name} bin={binary:?} ln={line_numbers}"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn search_windows_fast_skip_patterns_match_reader_oracle() {
    use crate::regex::ByteRegex;

    struct RecSink {
        lines: Vec<(Option<u64>, u64, Vec<u8>)>,
        bin_off: Option<u64>,
    }
    impl Sink for RecSink {
        type Error = fmt::Error;
        fn matched(&mut self, m: &SinkMatch<'_>) -> Result<bool, fmt::Error> {
            self.lines
                .push((m.line_number, m.absolute_byte_offset, m.bytes.to_vec()));
            Ok(true)
        }
        fn context(&mut self, _ctx: &SinkContext<'_>) -> Result<bool, fmt::Error> {
            Ok(true)
        }
        fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), fmt::Error> {
            self.bin_off = fin.binary_byte_offset;
            Ok(())
        }
    }

    let mut hay = Vec::new();
    for i in 0..4000usize {
        if i == 17 {
            hay.extend_from_slice(b"prefix NEEDLE_HIT suffix\n");
        } else if i == 420 {
            hay.extend_from_slice(b"case SPARSE_NEEDLE_TARGET_999999 end\n");
        } else if i == 901 {
            hay.extend_from_slice(b"warn line WARN_888 here\n");
        } else if i == 1805 {
            hay.extend_from_slice(b"code pub zzz_alpha() {}\n");
        } else if i == 2500 {
            hay.extend_from_slice("temp \u{212A}elvin_hit end\n".as_bytes());
        } else if i == 3100 {
            hay.extend_from_slice(b"mid_bin\0ERR_999 after_nul\n");
        } else if i == 3700 {
            hay.extend_from_slice(b"late needle_hit and FATAL_777\n");
        } else {
            hay.extend_from_slice(b"filler line without targets 0123456789 abcdefghij\n");
        }
    }

    let patterns: &[(&str, &[u8], bool)] = &[
        ("caseless_lit", b"needle_hit", true),
        ("caseless_kelvin", b"kelvin_hit", true),
        (
            "caseless_long_s_unknown_sub",
            b"sparse_needle_target_999999",
            true,
        ),
        ("unknown_offset_sub", b".*NEEDLE_HIT", false),
        ("alt_nibble", b"ERR_999|WARN_888|FATAL_777", false),
        ("regex_mask", b"(pub|fn) zzz_[a-z]+", false),
        ("pair_sub", b"needle_hit", false),
    ];

    for &(name, pat, ci) in patterns {
        let matcher = ByteRegex::new_flags(pat, ci).expect("valid regex");
        for binary in [
            BinaryDetection::None,
            BinaryDetection::Quit(0),
            BinaryDetection::Convert(0),
        ] {
            for line_numbers in [false, true] {
                let cfg = Config {
                    binary,
                    line_numbers,
                    ..Config::default()
                };
                let searcher = Searcher::with_candidates(&matcher, &matcher, cfg.clone());
                let mut win_sink = RecSink {
                    lines: Vec::new(),
                    bin_off: None,
                };
                let mut scratch = Scratch::new();
                let mut offsets = Vec::new();
                searcher
                    .search_windows(&hay, &mut win_sink, &mut scratch, &mut offsets)
                    .expect("windows ok");

                let mut rdr_sink = RecSink {
                    lines: Vec::new(),
                    bin_off: None,
                };
                let mut rest = hay.as_slice();
                let mut read = |b: &mut [u8]| -> Result<usize, fmt::Error> {
                    let n = core::cmp::min(b.len(), rest.len());
                    b[..n].copy_from_slice(&rest[..n]);
                    rest = &rest[n..];
                    Ok(n)
                };
                let mut lb = LineBuffer::new(&cfg);
                searcher
                    .search_reader(&mut read, &mut rdr_sink, &mut lb)
                    .expect("reader ok");

                assert_eq!(
                    win_sink.bin_off, rdr_sink.bin_off,
                    "bin_off mismatch pat={name} bin={binary:?} ln={line_numbers}"
                );
                assert_eq!(
                    win_sink.lines, rdr_sink.lines,
                    "lines mismatch pat={name} bin={binary:?} ln={line_numbers}"
                );
            }
        }
    }
}
