// SPDX-License-Identifier: AGPL-3.0-only

//! Two-stage [`NibbleMask`] prefilter with packed `u64` confirm keys.

use alloc::vec::Vec;

use super::literal::NibbleMask;

/// One confirmed hit: the offset of the literal, and which bucket it was.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hit {
    /// Byte offset of the start of the literal in the haystack.
    pub at: usize,
    /// The bucket whose literal matched.
    pub bucket: usize,
}

/// A prefilter over a haystack, built once and reused across haystacks.
///
/// Holds the mask plus a flattened copy of the confirm keys, so the hot loop
/// reads two fixed-size arrays and touches no allocation.
pub struct Prefilter<'a> {
    mask: &'a NibbleMask,
    keys: [Option<u64>; super::literal::MAX_BUCKETS],
    lengths: [usize; super::literal::MAX_BUCKETS],
    caseless: [bool; super::literal::MAX_BUCKETS],
    prints: [&'a [Vec<u8>]; super::literal::MAX_BUCKETS],
    print_bytes: usize,
}

impl<'a> Prefilter<'a> {
    pub fn new(mask: &'a NibbleMask) -> Option<Self> {
        if mask.is_empty() {
            return None;
        }
        let mut keys = [None; super::literal::MAX_BUCKETS];
        let mut lengths = [0usize; super::literal::MAX_BUCKETS];
        let mut prints: [&'a [Vec<u8>]; super::literal::MAX_BUCKETS] =
            [&[][..]; super::literal::MAX_BUCKETS];
        let mut caseless = [false; super::literal::MAX_BUCKETS];
        let mut print_bytes = 0;
        for b in 0..super::literal::MAX_BUCKETS {
            let bucket = mask.bucket_of(b).unwrap_or(&[]);
            let is_caseless = mask.is_caseless_bucket(b);
            if bucket.is_empty() {
                continue;
            }
            let first = &bucket[0];
            keys[b] = if bucket.len() == 1 {
                NibbleMask::confirm_key(first, is_caseless)
            } else {
                None
            };
            lengths[b] = first.len();
            prints[b] = bucket;
            caseless[b] = is_caseless;
            print_bytes += bucket.iter().map(Vec::len).sum::<usize>();
        }
        Some(Self {
            mask,
            keys,
            lengths,
            prints,
            caseless,
            print_bytes,
        })
    }

    /// The total number of fingerprint bytes the prefilter tests per
    /// candidate-bearing position, which is the numerator of the cost model.
    #[must_use]
    pub fn print_bytes(&self) -> usize {
        self.print_bytes
    }

    /// All confirmed literal hits in `hay`.
    #[must_use]
    pub fn candidates(&self, hay: &[u8]) -> Vec<Hit> {
        let mut out = Vec::new();
        let stats = super::maskstats::enabled();
        let mut confirms = 0u64;
        let used = self.mask.used_buckets();
        for start in super::scan::candidates(self.mask, hay) {
            let mut m = used;
            while m != 0 {
                let bucket = m.trailing_zeros() as usize;
                m &= m - 1;
                if self.confirm(hay, start, bucket) {
                    out.push(Hit { at: start, bucket });
                }
                confirms += 1;
            }
        }
        if stats {
            super::maskstats::flush(&super::maskstats::ScanDelta {
                bytes: 0,
                blocks: 0,
                candidates: 0,
                confirms,
                hits: out.len() as u64,
            });
        }
        out
    }

    /// Byte offset of the first confirmed hit at or after `at`, if any.
    #[must_use]
    pub fn find(&self, hay: &[u8], at: usize) -> Option<usize> {
        if at >= hay.len() {
            return None;
        }
        let stats = super::maskstats::enabled();
        let mut confirms = 0u64;
        let used = self.mask.used_buckets();
        let tail = &hay[at..];
        let pos_len = self.mask.positions();
        const CHUNK: usize = 4096;
        let mut cands: Vec<usize> = Vec::new();
        let mut off = 0usize;
        while off < tail.len() {
            let chunk_len = (tail.len() - off).min(CHUNK);
            let win_end = (off + chunk_len + pos_len.saturating_sub(1)).min(tail.len());
            super::scan::candidates_into(self.mask, &tail[off..win_end], &mut cands);
            for &start in &cands {
                if start >= chunk_len {
                    continue;
                }
                let hay_at = at + off + start;
                let mut m = used;
                while m != 0 {
                    let bucket = m.trailing_zeros() as usize;
                    m &= m - 1;
                    if self.confirm(hay, hay_at, bucket) {
                        if stats {
                            super::maskstats::flush(&super::maskstats::ScanDelta {
                                bytes: 0,
                                blocks: 0,
                                candidates: 0,
                                confirms: confirms + 1,
                                hits: 1,
                            });
                        }
                        return Some(hay_at);
                    }
                    confirms += 1;
                }
            }
            off += chunk_len;
        }
        if stats {
            super::maskstats::flush(&super::maskstats::ScanDelta {
                bytes: 0,
                blocks: 0,
                candidates: 0,
                confirms,
                hits: 0,
            });
        }
        None
    }
    /// Whether bucket `bucket`'s literal is confirmed at `at`.
    #[inline]
    fn confirm(&self, hay: &[u8], at: usize, bucket: usize) -> bool {
        let is_caseless = self.caseless[bucket];
        if let Some(key) = self.keys[bucket] {
            let n = self.lengths[bucket];
            if n == 0 {
                return false;
            }
            let Some(window) = hay.get(at..at.saturating_add(n)) else {
                return false;
            };
            let raw = super::bpath_prim::swar_load_le_u64_prefix(window);
            let got = if is_caseless {
                super::bpath_prim::swar_ascii_lowercase_u64(raw)
            } else {
                raw
            };
            return got == key;
        }
        for print in self.prints[bucket] {
            if print.is_empty() {
                continue;
            }
            let Some(window) = hay.get(at..at.saturating_add(print.len())) else {
                continue;
            };
            let matched = if is_caseless {
                super::bpath_prim::swar_eq_ignore_ascii_case(window, print)
            } else {
                super::bpath_prim::swar_eq_bytes(window, print)
            };
            if matched {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::super::literal::{Literal, LiteralSet, MAX_FINGERPRINT};
    use super::*;
    use alloc::vec;

    fn prefilter_for(set: &LiteralSet) -> Option<NibbleMask> {
        super::super::literal::build_mask(set, MAX_FINGERPRINT)
    }

    #[test]
    fn mask_counters_see_a_real_scan() {
        let set = LiteralSet::exact(vec![Literal::new(b"error")]);
        let mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&mask).unwrap();
        let hay = b"an error here, and an error there, and one more error";

        super::super::maskstats::begin_local();

        let hits = pf.candidates(hay);
        let after = super::super::maskstats::end_local();

        assert_eq!(hits.len(), 3, "the fixture has three occurrences");
        assert!(after.scans >= 1, "a scan must have been counted");
        assert!(after.bytes >= hay.len() as u64, "bytes must be counted");
        assert!(after.blocks >= 1, "vector blocks must be counted");
        assert_eq!(
            after.candidates,
            hits.len() as u64,
            "every admitted candidate is counted"
        );
        assert_eq!(
            after.hits,
            hits.len() as u64,
            "every confirmed hit is counted"
        );
        assert!(
            after.confirms >= after.candidates,
            "each candidate fans out over buckets, so confirms >= candidates"
        );
        assert_eq!(
            after.confirms, after.candidates,
            "one confirm per candidate per used bucket, and one of eight is used"
        );
        assert!(
            (after.hit_rate() - 1.0).abs() < 1e-12,
            "every confirm is against the one bucket that holds the literal, \
             so every confirm hits"
        );
    }

    #[test]
    fn every_literal_occurrence_is_reported() {
        let set = LiteralSet::exact(vec![Literal::new(b"error")]);
        let mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&mask).unwrap();
        let hay = b"an error here, and an error there, and one more error";
        let hits: Vec<usize> = pf.candidates(hay).iter().map(|h| h.at).collect();
        let mut from = 0;
        let mut expected = Vec::new();
        while let Some(p) = find_plain(hay, b"error", from) {
            expected.push(p);
            from = p + 1;
        }
        assert!(!expected.is_empty(), "the fixture must contain the literal");
        assert_eq!(expected, hits, "every occurrence, and only those");
    }

    #[test]
    fn case_sensitive_does_not_match_a_variant() {
        let set = LiteralSet::exact(vec![Literal::new(b"error")]);
        let mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&mask).unwrap();
        for variant in [&b"ERROR"[..], b"Error", b"eRRoR"] {
            assert_eq!(
                None,
                pf.find(variant, 0),
                "{variant:?} must not match a case-sensitive literal"
            );
        }
        assert_eq!(Some(0), pf.find(b"error", 0));
    }

    fn find_plain(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        if needle.is_empty() || hay.len() < needle.len() {
            return None;
        }
        (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
    }

    #[test]
    fn caseless_finds_every_variant_and_nothing_else() {
        let set = LiteralSet::exact(vec![Literal::caseless(b"error")]);
        let mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&mask).unwrap();
        let hay = b"error ERROR Error eRrOr Errors";
        for at in [0usize, 6, 12, 18] {
            assert!(
                pf.candidates(hay).iter().any(|h| h.at == at),
                "variant at {at} missed"
            );
        }
        for h in pf.candidates(hay) {
            assert!(h.at % 6 == 0, "spurious candidate at {}", h.at);
        }
    }

    #[test]
    fn an_empty_mask_yields_no_prefilter() {
        assert!(Prefilter::new(&NibbleMask::new()).is_none());
    }

    #[test]
    fn a_short_haystack_never_panics() {
        let set = LiteralSet::exact(vec![Literal::new(b"function")]);
        let mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&mask).unwrap();
        for n in 0..12usize {
            let hay = vec![b'f'; n];
            let _ = pf.candidates(&hay);
            let _ = pf.find(&hay, 0);
            let _ = pf.find(&hay, n);
            let _ = pf.find(&hay, n + 100);
        }
    }

    #[test]
    fn find_agrees_with_candidates() {
        let set = LiteralSet::inexact(vec![
            Literal::new(b"alpha"),
            Literal::new(b"beta"),
            Literal::caseless(b"gamma"),
        ]);
        let mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&mask).unwrap();
        let hay = b"alpha beta GAMMA delta alphabeta gamma";
        let all = pf.candidates(hay);
        assert_eq!(all.first().map(|h| h.at), pf.find(hay, 0));
        for h in &all {
            assert_eq!(Some(h.at), pf.find(hay, h.at), "find lost {}", h.at);
        }
        assert_eq!(None, pf.find(hay, hay.len()));
    }

    #[test]
    fn a_long_fingerprint_falls_back_to_byte_compare() {
        let mut mask = NibbleMask::new();
        let long = b"abcdefghij";
        assert!(mask.add(0, long, false));
        let long_bucket = alloc::vec![long.to_vec()];
        let mut pf = Prefilter::new(&mask).unwrap();
        pf.keys[0] = None;
        pf.lengths[0] = long.len();
        pf.prints[0] = &long_bucket;
        let hay = b"xxabcdefghijyy";
        let hits = pf.candidates(hay);
        assert!(hits.iter().any(|h| h.at == 2), "long literal missed");
        assert!(pf.find(hay, 0).is_some());
        assert_eq!(pf.find(b"xxABCDEFGHIJyy", 0), None);
    }

    #[test]
    fn multi_literal_bucket_confirms_all_entries() {
        let mut mask = NibbleMask::new();
        assert!(mask.add(0, b"alpha", false));
        assert!(mask.add(0, b"omega", false));
        let pf = Prefilter::new(&mask).unwrap();
        assert_eq!(pf.find(b"xxomegazz", 0), Some(2));
        assert_eq!(pf.find(b"xxOMEGAzz", 0), None);
    }

    #[test]
    fn a_frequency_chosen_window_is_the_same_prefilter_over_a_pattern_corpus() {
        use super::super::frequency;
        use super::super::literal::MAX_FINGERPRINT;

        let alphabet = b"ab_ ";
        let mut needles: Vec<Vec<u8>> = Vec::new();
        for len in 2..=MAX_FINGERPRINT {
            let mut idx = vec![0usize; len];
            loop {
                needles.push(idx.iter().map(|&i| alphabet[i]).collect());
                let mut p = len;
                loop {
                    if p == 0 {
                        break;
                    }
                    p -= 1;
                    idx[p] += 1;
                    if idx[p] < alphabet.len() {
                        break;
                    }
                    idx[p] = 0;
                    if p == 0 {
                        break;
                    }
                }
                if idx.iter().all(|&i| i == 0) {
                    break;
                }
            }
        }
        assert!(
            needles.len() > 100,
            "the corpus must be a corpus, got {}",
            needles.len()
        );

        let hay = b"aa ab a_ a b_  ab_ b__ _a __ aabbabaab ab_a_a bb aaabba";
        let mut total_current = 0usize;
        let mut total_frequency = 0usize;
        let mut moved = 0usize;

        for width in [1usize, 2, 3] {
            for caseless in [false, true] {
                for chunk in needles.chunks(width) {
                    let lits: Vec<Literal> = chunk
                        .iter()
                        .map(|n| {
                            if caseless {
                                Literal::caseless(n)
                            } else {
                                Literal::new(n)
                            }
                        })
                        .collect();

                    let current = LiteralSet::inexact(lits);
                    let cm = prefilter_for(&current).unwrap();
                    let cur_hits = Prefilter::new(&cm).unwrap().candidates(hay);

                    let windows: Vec<Literal> = chunk
                        .iter()
                        .map(|lit| {
                            let w = frequency::fingerprint(lit, MAX_FINGERPRINT).unwrap();
                            if w.at != 0 {
                                moved += 1;
                            }
                            assert!(
                                w.at == 0,
                                "a {}-byte needle must not move: {:?} picked {w:?}",
                                lit.len(),
                                lit,
                            );
                            let win = &lit[w.at..w.at + w.width];
                            if caseless {
                                Literal::caseless(win)
                            } else {
                                Literal::new(win)
                            }
                        })
                        .collect();
                    let fm = prefilter_for(&LiteralSet::inexact(windows)).unwrap();
                    assert_eq!(cm, fm, "the two criteria built different masks");
                    let freq_hits = Prefilter::new(&fm).unwrap().candidates(hay);

                    assert_eq!(cur_hits, freq_hits, "criteria disagree on {chunk:?}");
                    total_current += cur_hits.len();
                    total_frequency += freq_hits.len();
                }
            }
        }
        assert_eq!(moved, 0, "no short needle has anything to choose");
        assert_eq!(
            total_current, total_frequency,
            "the entry totals must be exactly equal"
        );
        assert!(
            total_current > 0,
            "the corpus must actually hit, got {total_current}"
        );
    }

    #[test]
    fn a_moved_window_changes_what_a_candidate_means_until_the_offset_is_carried() {
        use super::super::frequency;

        let needle = b"pub fn";
        let w = frequency::fingerprint(needle, MAX_FINGERPRINT).unwrap();
        assert_eq!(
            w.at, 1,
            "the table must move this one, or the test is vacuous"
        );
        let window = &needle[w.at..w.at + w.width];
        assert_eq!(window, b"ub f");

        let hay = b"zzxub fyzz";
        let at = 3;
        assert_eq!(&hay[at..at + w.width], window);

        let set = LiteralSet::exact(vec![Literal::new(window)]);
        let moved_mask = prefilter_for(&set).unwrap();
        let pf = Prefilter::new(&moved_mask).unwrap();
        let hits = pf.candidates(hay);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].at, at);
        assert_ne!(
            hay.get(at..at + needle.len()),
            Some(&needle[..]),
            "offset {at} must not be a `pub fn`, or the test proves nothing"
        );

        let cur = LiteralSet::exact(vec![Literal::new(needle)]);
        let cur_mask = prefilter_for(&cur).unwrap();
        let cur_hits = Prefilter::new(&cur_mask).unwrap().candidates(hay);
        assert!(
            cur_hits.is_empty(),
            "`pub fn` does not occur in {hay:?}, so the current prefilter must say so"
        );

        let real = b"aa pub fn zz";
        let set = LiteralSet::exact(vec![Literal::new(window)]);
        let real_mask = prefilter_for(&set).unwrap();
        let hits = Prefilter::new(&real_mask).unwrap().candidates(real);
        assert!(
            hits.iter().any(|h| h.at == 4 && h.at - w.at == 3),
            "the window at 4 must re-anchor to the needle at 3, got {hits:?}"
        );
        assert_eq!(&real[3..3 + needle.len()], &needle[..]);
    }
}
