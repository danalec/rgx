// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded-band Levenshtein literal search (`k` unit-cost insertions, deletions, and substitutions).
//!
//! Uses Myers' bit-parallel scan (`pat.len() <= 64 && k < pat.len()`) to skip
//! non-matching prefixes before running a `|i - j| <= k` banded DP relaxation
//! that reports the lowest-edit, shortest non-empty window per start offset.

use alloc::vec::Vec;
use core::ops::Range;

use super::matcher::Matcher;

/// One approximate occurrence: the window and its edit count.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FuzzyMatch {
    /// Byte offset of the window's first byte.
    pub start: usize,
    /// Byte offset one past the window's last byte.
    pub end: usize,
    /// Unit-cost edit distance between the pattern and `hay[start..end]`.
    pub edits: u32,
}

/// Band-sweep counters for testing and diagnostics.
#[derive(Clone, Copy, Default, Debug)]
pub struct FuzzyStats {
    pub starts_scanned: u64,
    pub cells_admitted: u64,
    pub cells_quenched: u64,
}

/// Returns `true` (`k > 0`) when exact-literal prefilters must be bypassed to avoid false negatives.
pub fn exact_prefilter_stands_down(k: u32) -> bool {
    k > 0
}

#[derive(Default)]
struct Rows {
    prev: Vec<u32>,
    cur: Vec<u32>,
}

const DEAD: u32 = u32::MAX;

impl Rows {
    fn reset(&mut self, width: usize) {
        self.prev.clear();
        self.prev.resize(width, DEAD);
        for (i, cell) in self.prev.iter_mut().enumerate() {
            *cell = i as u32;
        }
        self.cur.clear();
        self.cur.resize(width, DEAD);
    }
}

fn best_at_start(
    pat: &[u8],
    hay: &[u8],
    s: usize,
    k: u32,
    stats: &mut FuzzyStats,
    rows: &mut Rows,
) -> Option<FuzzyMatch> {
    let m = pat.len();
    debug_assert!(m > 0);
    let ku = k as usize;
    let max_l = m.saturating_add(ku);
    let cap = core::cmp::min(hay.len() - s, max_l);
    let min_l = m.saturating_sub(ku).max(1);
    if min_l > cap {
        return None;
    }

    rows.reset(cap + 1);
    stats.starts_scanned += 1;
    let admitted_before = stats.cells_admitted;

    let mut dead_early = false;
    for j in 1..=m {
        // Restrict row j to the |i - j| <= k diagonal band and prune cells > k.
        let lo = j.saturating_sub(ku);
        let hi = core::cmp::min(cap, j + ku);
        let mut row_alive = false;
        if lo > hi {
            dead_early = true;
            break;
        } else {
            for i in lo..=hi {
                let v = if i == 0 {
                    j as u32
                } else {
                    let cost = u32::from(pat[j - 1] != hay[s + i - 1]);
                    let sub = rows.prev[i - 1].saturating_add(cost);
                    let del = rows.prev[i].saturating_add(1);
                    let ins = if i > lo {
                        rows.cur[i - 1].saturating_add(1)
                    } else {
                        DEAD
                    };
                    sub.min(del).min(ins)
                };
                if v <= k {
                    rows.cur[i] = v;
                    row_alive = true;
                    stats.cells_admitted += 1;
                } else {
                    rows.cur[i] = DEAD;
                }
            }
        }
        if !row_alive {
            dead_early = true;
            break;
        }
        core::mem::swap(&mut rows.prev, &mut rows.cur);
    }

    if dead_early {
        let total = (m + 1) * (cap + 1);
        let admitted = (stats.cells_admitted - admitted_before) as usize;
        stats.cells_quenched += (total - admitted) as u64;
        return None;
    }

    let mut best: Option<(u32, usize)> = None;
    for (l, &e) in rows.prev.iter().enumerate().take(cap + 1).skip(min_l) {
        if e == DEAD {
            continue;
        }
        match best {
            Some((be, bl)) if (be, bl) <= (e, l) => {}
            _ => best = Some((e, l)),
        }
    }

    let total = (m + 1) * (cap + 1);
    let admitted = (stats.cells_admitted - admitted_before) as usize;
    stats.cells_quenched += (total - admitted) as u64;

    best.map(|(edits, l)| FuzzyMatch {
        start: s,
        end: s + l,
        edits,
    })
}

/// Best window for every start at or after `at`, scanning starts left to
/// right and returning the first that qualifies.
pub fn find_from(pat: &[u8], hay: &[u8], at: usize, k: u32) -> Option<FuzzyMatch> {
    if pat.is_empty() {
        return None;
    }
    let mut stats = FuzzyStats::default();
    find_from_counted(pat, hay, at, k, &mut stats)
}

/// Myers' bit-parallel unanchored Levenshtein scan: returns the first 1-based
/// end position in `hay[at..]` where some substring starting at `>= at` is
/// within `k` edits of `pat` (`pat.len() <= 64 && k < pat.len()`), or `None`
/// when no substring qualifies.
fn myers_first_end_with_peq(
    m: usize,
    peq: &[u64; 256],
    hay: &[u8],
    at: usize,
    k: u32,
) -> Option<usize> {
    debug_assert!(m > 0 && m <= 64);
    let high_bit = 1u64 << (m - 1);
    let mut pv = !0u64;
    let mut mv = 0u64;
    let mut score = m as u32;
    for (rel, &b) in hay[at..].iter().enumerate() {
        let eq = peq[usize::from(b)];
        let xv = eq | mv;
        let xh = ((eq & pv).wrapping_add(pv)) ^ pv | eq;
        let mut ph = mv | !(xh | pv);
        let mut mh = pv & xh;
        if (ph & high_bit) != 0 {
            score += 1;
        } else if (mh & high_bit) != 0 {
            score -= 1;
        }
        ph <<= 1;
        mh <<= 1;
        pv = mh | !(xv | ph);
        mv = ph & xv;
        if score <= k {
            return Some(at + rel + 1);
        }
    }
    None
}

fn myers_first_end(pat: &[u8], hay: &[u8], at: usize, k: u32) -> Option<usize> {
    let m = pat.len();
    let mut peq = [0u64; 256];
    for (i, &b) in pat.iter().enumerate() {
        peq[usize::from(b)] |= 1u64 << i;
    }
    myers_first_end_with_peq(m, &peq, hay, at, k)
}

/// [`find_from`] with the sweep's counters exposed.
pub fn find_from_counted(
    pat: &[u8],
    hay: &[u8],
    at: usize,
    k: u32,
    stats: &mut FuzzyStats,
) -> Option<FuzzyMatch> {
    if pat.is_empty() || at >= hay.len() {
        return None;
    }
    let mut start_s = at;
    if pat.len() <= 64 && (k as usize) < pat.len() {
        let first_end = myers_first_end(pat, hay, at, k)?;
        start_s = at.max(first_end.saturating_sub(pat.len() + k as usize));
    }
    let mut rows = Rows::default();
    for s in start_s..hay.len() {
        if let Some(hit) = best_at_start(pat, hay, s, k, stats, &mut rows) {
            return Some(hit);
        }
    }
    None
}

/// Every start's best window within `k` edits, plus the sweep's counters.
pub fn find_all(pat: &[u8], hay: &[u8], k: u32) -> (Vec<FuzzyMatch>, FuzzyStats) {
    let mut out = Vec::new();
    let mut stats = FuzzyStats::default();
    if pat.is_empty() {
        return (out, stats);
    }
    let mut rows = Rows::default();
    for s in 0..hay.len() {
        if let Some(hit) = best_at_start(pat, hay, s, k, &mut stats, &mut rows) {
            out.push(hit);
        }
    }
    (out, stats)
}

/// Literal [`Matcher`] within `k` unit-cost edits (use with [`crate::searcher::Searcher::new`], without exact-literal candidates).
pub struct FuzzyMatcher {
    pat: Vec<u8>,
    k: u32,
    peq: Option<[u64; 256]>,
}

impl FuzzyMatcher {
    /// A matcher for `pat` within `k` unit-cost edits. An empty pattern is
    /// accepted and matches nothing ([`Matcher::can_match`]).
    pub fn new(pat: &[u8], k: u32) -> Self {
        let peq = (!pat.is_empty() && pat.len() <= 64).then(|| {
            let mut tbl = [0u64; 256];
            for (i, &b) in pat.iter().enumerate() {
                tbl[usize::from(b)] |= 1u64 << i;
            }
            tbl
        });
        Self {
            pat: pat.to_vec(),
            k,
            peq,
        }
    }

    /// The edit budget this matcher was built with.
    pub fn max_edits(&self) -> u32 {
        self.k
    }

    /// Best window at this exact start, or `None`.
    pub fn best_at(&self, hay: &[u8], at: usize) -> Option<FuzzyMatch> {
        if self.pat.is_empty() || at >= hay.len() {
            return None;
        }
        let mut stats = FuzzyStats::default();
        let mut rows = Rows::default();
        best_at_start(&self.pat, hay, at, self.k, &mut stats, &mut rows)
    }

    /// Best window at or after `at`, or `None`.
    pub fn find_from(&self, hay: &[u8], at: usize) -> Option<FuzzyMatch> {
        if self.pat.is_empty() || at >= hay.len() {
            return None;
        }
        let mut start_s = at;
        if let Some(ref peq) = self.peq
            && (self.k as usize) < self.pat.len()
        {
            let first_end = myers_first_end_with_peq(self.pat.len(), peq, hay, at, self.k)?;
            start_s = at.max(first_end.saturating_sub(self.pat.len() + self.k as usize));
        }
        let mut stats = FuzzyStats::default();
        let mut rows = Rows::default();
        for s in start_s..hay.len() {
            if let Some(hit) = best_at_start(&self.pat, hay, s, self.k, &mut stats, &mut rows) {
                return Some(hit);
            }
        }
        None
    }
}

impl Matcher for FuzzyMatcher {
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize> {
        self.find_from(hay, at).map(|m| m.start)
    }

    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<Range<usize>> {
        self.find_from(hay, at).map(|m| m.start..m.end)
    }

    fn is_match_at(&self, hay: &[u8], at: usize) -> bool {
        self.best_at(hay, at).is_some()
    }

    fn can_match(&self) -> bool {
        !self.pat.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzkit::Rng;
    use crate::literal::NibbleMask;
    use crate::prefilter::Prefilter;
    use crate::searcher::{Config, Searcher, Sink, SinkContext, SinkFinish, SinkMatch};

    fn reference_best_at_start(pat: &[u8], hay: &[u8], s: usize, k: u32) -> Option<FuzzyMatch> {
        let m = pat.len();
        let ku = k as usize;
        let max_l = m.saturating_add(ku);
        let cap = core::cmp::min(hay.len() - s, max_l);
        let min_l = m.saturating_sub(ku).max(1);
        if min_l > cap {
            return None;
        }
        // Full (m+1) x (cap+1) matrix, every cell computed.
        let mut prev: Vec<u32> = (0..=cap as u32).collect();
        let mut cur = vec![0u32; cap + 1];
        for j in 1..=m {
            cur[0] = j as u32;
            for i in 1..=cap {
                let sub = prev[i - 1] + u32::from(pat[j - 1] != hay[s + i - 1]);
                let del = prev[i] + 1;
                let ins = cur[i - 1] + 1;
                cur[i] = sub.min(del).min(ins);
            }
            core::mem::swap(&mut prev, &mut cur);
        }
        let mut best: Option<(u32, usize)> = None;
        for (l, &e) in prev.iter().enumerate().take(cap + 1).skip(min_l) {
            if e > k {
                continue; // the budget: the band cuts the same cells
            }
            match best {
                Some((be, bl)) if (be, bl) <= (e, l) => {}
                _ => best = Some((e, l)),
            }
        }
        best.map(|(edits, l)| FuzzyMatch {
            start: s,
            end: s + l,
            edits,
        })
    }

    fn reference_find_all(pat: &[u8], hay: &[u8], k: u32) -> Vec<FuzzyMatch> {
        if pat.is_empty() {
            return Vec::new();
        }
        (0..hay.len())
            .filter_map(|s| reference_best_at_start(pat, hay, s, k))
            .collect()
    }

    fn mismatch_count(a: &[FuzzyMatch], b: &[FuzzyMatch]) -> usize {
        let mut bad = a.len().abs_diff(b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            if x != y {
                bad += 1;
            }
        }
        bad
    }

    fn assert_parity(pat: &[u8], hay: &[u8], k: u32) {
        let (got, _stats) = find_all(pat, hay, k);
        let want = reference_find_all(pat, hay, k);
        assert_eq!(
            mismatch_count(&got, &want),
            0,
            "parity broke for pat={pat:?} hay={hay:?} k={k}: got {got:?} want {want:?}"
        );
    }

    #[test]
    fn parity_on_handcrafted_shapes() {
        let cases: &[(&[u8], &[u8], u32)] = &[
            (b"abc", b"abc", 0),
            (b"abc", b"abc", 1),
            (b"abc", b"abd", 1),
            (b"abc", b"abd", 0),
            (b"abc", b"ab", 1),
            (b"abc", b"ab", 2),
            (b"abc", b"", 3),
            (b"abc", b"", 2),
            (b"a", b"aaaa", 0),
            (b"a", b"bbbb", 1),
            (b"abc", b"abXabc", 1),
            (b"needle", b"the neddle is here", 1),
            (b"needle", b"the neddle is here", 0),
            (b"aaaa", b"aaaaaaaaaa", 2),
            (b"xyz", b"xy", 3),
            (b"ab", b"ba", 1),
            (b"ab", b"ba", 0),
            (b"abc", b"abbc", 1),
            (b"abc", b"aabc", 1),
            (b"abc", b"aXbXc", 2),
            (b"abc", b"aXbXc", 1),
        ];
        for &(pat, hay, k) in cases {
            assert_parity(pat, hay, k);
        }
    }

    #[test]
    fn parity_on_deterministic_random_slices() {
        let mut rng = Rng::new(0x5EED_1234);
        for round in 0..200 {
            let alphabet: &[u8] = if round % 2 == 0 { b"ab" } else { b"abcX" };
            let m = 1 + rng.below(7);
            let n = rng.below(18);
            let k = (rng.below(4)) as u32;
            let pat: Vec<u8> = (0..m)
                .map(|_| alphabet[rng.below(alphabet.len())])
                .collect();
            let hay: Vec<u8> = (0..n)
                .map(|_| alphabet[rng.below(alphabet.len())])
                .collect();
            assert_parity(&pat, &hay, k);
        }
    }

    #[test]
    fn negative_control_corruption_is_caught() {
        let (mut got, _) = find_all(b"abc", b"abXabc", 1);
        let want = reference_find_all(b"abc", b"abXabc", 1);
        assert_eq!(mismatch_count(&got, &want), 0);
        got[0].edits += 1;
        assert!(
            mismatch_count(&got, &want) > 0,
            "the parity comparator cannot fail"
        );
    }

    #[test]
    fn band_prunes_cells() {
        let pat: Vec<u8> = (0..24u8).collect();
        let hay: Vec<u8> = (0..200u8).map(|i| i.wrapping_mul(7)).collect();
        let (_hits, stats) = find_all(&pat, &hay, 1);
        assert!(
            stats.cells_quenched > 0,
            "the band quenched nothing -- the discard-only cut is not wired up"
        );
        assert!(
            stats.cells_admitted > 0,
            "the sweep computed no cells at all"
        );
        assert!(
            stats.cells_admitted < stats.cells_quenched,
            "admitted {} quenched {}: the band is not pruning",
            stats.cells_admitted,
            stats.cells_quenched
        );
    }

    #[test]
    fn exact_prefilter_would_drop_a_one_edit_match() {
        let hay = b"zzabXdzz";
        let fm = FuzzyMatcher::new(b"abcd", 1);
        let hit = fm
            .find_from(hay, 0)
            .expect("the band must find the one-edit window");
        assert_eq!(&hay[hit.start..hit.end], b"abXd");
        assert_eq!(hit.edits, 1);

        let mut mask = NibbleMask::new();
        assert!(mask.add(0, b"abcd", false));
        let pre = Prefilter::new(&mask).expect("a non-empty mask yields a prefilter");
        assert_eq!(
            pre.find(hay, 0),
            None,
            "the exact prefilter fired on a line it would have had to prune"
        );

        assert!(exact_prefilter_stands_down(1));
        assert!(exact_prefilter_stands_down(2));
        assert!(!exact_prefilter_stands_down(0));
    }

    #[test]
    fn matcher_methods_agree() {
        let fm = FuzzyMatcher::new(b"abc", 1);
        let hay = b"abXabc";
        for at in 0..=hay.len() {
            let found = fm.find_at(hay, at);
            assert_eq!(
                fm.is_match_at(hay, at),
                found == Some(at),
                "is_match_at disagreed with find_at at {at}"
            );
            if let (Some(s), Some(span)) = (found, fm.find_span_at(hay, at)) {
                assert_eq!(span.start, s, "span start disagreed with find_at at {at}");
                assert!(fm.best_at(hay, s).is_some());
            }
        }
        let empty = FuzzyMatcher::new(b"", 3);
        assert!(!empty.can_match());
        assert!(empty.find_from(b"anything", 0).is_none());
    }

    #[test]
    fn zero_width_windows_are_refused() {
        let fm = FuzzyMatcher::new(b"abc", 3);
        assert!(fm.find_from(b"", 0).is_none());
    }

    #[derive(Default)]
    struct LineSink {
        lines: Vec<Vec<u8>>,
    }

    impl Sink for LineSink {
        type Error = core::convert::Infallible;

        fn matched(&mut self, mat: &SinkMatch<'_>) -> Result<bool, Self::Error> {
            self.lines.push(mat.bytes.to_vec());
            Ok(true)
        }

        fn context(&mut self, _ctx: &SinkContext<'_>) -> Result<bool, Self::Error> {
            Ok(true)
        }

        fn finish(&mut self, _fin: &SinkFinish<'_>) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn searcher_consumes_the_matcher_without_a_candidate_tier() {
        let fm = FuzzyMatcher::new(b"abcdef", 1);
        let searcher = Searcher::new(&fm, Config::default());
        let mut sink = LineSink::default();
        let hay = b"plain line\nzzabcXefzz\nanother line\n";
        let stopped = searcher
            .search_slice(hay, &mut sink)
            .expect("infallible sink");
        assert!(stopped, "the search ran to completion");
        assert_eq!(sink.lines.len(), 1, "exactly the one-edit line matched");
        assert!(
            sink.lines[0].starts_with(b"zzabcXefzz"),
            "wrong line matched: {:?}",
            sink.lines[0]
        );
    }
}
