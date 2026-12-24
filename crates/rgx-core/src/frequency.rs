// SPDX-License-Identifier: AGPL-3.0-only

//! Background byte-frequency rankings for prefilter byte and window selection.
//!
//! [`RANK`] and [`rarest_pair`] use the heuristic background byte-rank table and
//! `packedpair` tie-breaking algorithm from the `memchr` crate (`default_rank.rs`).

use core::mem;

/// Heuristic background frequency rank for each byte value (lower is rarer).
pub const RANK: [u8; 256] = [
    55, 52, 51, 50, 49, 48, 47, 46, 45, 103, 242, 66, 67, 229, 44, 43, 42, 41, 40, 39, 38, 37, 36,
    35, 34, 33, 56, 32, 31, 30, 29, 28, 255, 148, 164, 149, 136, 160, 155, 173, 221, 222, 134, 122,
    232, 202, 215, 224, 208, 220, 204, 187, 183, 179, 177, 168, 178, 200, 226, 195, 154, 184, 174,
    126, 120, 191, 157, 194, 170, 189, 162, 161, 150, 193, 142, 137, 171, 176, 185, 167, 186, 112,
    175, 192, 188, 156, 140, 143, 123, 133, 128, 147, 138, 146, 114, 223, 151, 249, 216, 238, 236,
    253, 227, 218, 230, 247, 135, 180, 241, 233, 246, 244, 231, 139, 245, 243, 251, 235, 201, 196,
    240, 214, 152, 182, 205, 181, 127, 27, 212, 211, 210, 213, 228, 197, 169, 159, 131, 172, 105,
    80, 98, 96, 97, 81, 207, 145, 116, 115, 144, 130, 153, 121, 107, 132, 109, 110, 124, 111, 82,
    108, 118, 141, 113, 129, 119, 125, 165, 117, 92, 106, 83, 72, 99, 93, 65, 79, 166, 237, 163,
    199, 190, 225, 209, 203, 198, 217, 219, 206, 234, 248, 158, 239, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255,
];

/// Heuristic background frequency rank of `b` (lower is rarer).
#[must_use]
pub const fn rank(b: u8) -> u8 {
    RANK[b as usize]
}

/// Distinct offsets of the two rarest bytes in a needle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RarePair {
    /// Offset of the rarest byte.
    pub first: usize,
    /// Offset of the second-rarest byte, distinct from [`Self::first`].
    pub second: usize,
}

/// Offsets of the two rarest bytes in `needle` (ties broken toward earlier offsets),
/// or `None` if `needle.len() <= 1`.
#[must_use]
pub fn rarest_pair(needle: &[u8]) -> Option<RarePair> {
    if needle.len() <= 1 {
        return None;
    }
    let (mut rare1, mut index1) = (needle[0], 0);
    let (mut rare2, mut index2) = (needle[1], 1);
    if rank(rare2) < rank(rare1) {
        mem::swap(&mut rare1, &mut rare2);
        mem::swap(&mut index1, &mut index2);
    }
    for (i, &b) in needle.iter().enumerate().take(usize::from(u8::MAX)).skip(2) {
        if rank(b) < rank(rare1) {
            rare2 = rare1;
            index2 = index1;
            rare1 = b;
            index1 = i;
        } else if b != rare1 && rank(b) < rank(rare2) {
            rare2 = b;
            index2 = i;
        }
    }
    Some(RarePair {
        first: index1,
        second: index2,
    })
}

/// A contiguous window within a needle or sequence of byte sets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Window {
    /// Start offset within the needle.
    pub at: usize,
    /// Non-zero window width in bytes.
    pub width: usize,
}

/// Product of byte [`rank`]s in `bytes` (saturating at `u64::MAX`; lower is rarer).
#[must_use]
pub fn cost(bytes: &[u8]) -> u64 {
    let mut c = 1u64;
    for &b in bytes {
        c = c.saturating_mul(u64::from(rank(b)));
    }
    c
}

/// Sum of member [`rank`]s for a byte class (`0` for an empty set; lower is rarer).
#[must_use]
pub fn set_cost(set: &[u8]) -> u32 {
    set.iter().map(|&b| u32::from(rank(b))).sum()
}

/// Contiguous `width`-element slice of `sets` with the lowest total [`set_cost`],
/// breaking ties toward earlier offsets.
#[must_use]
pub fn rarest_run(sets: &[&[u8]], width: usize) -> Option<Window> {
    if width == 0 || sets.len() < width {
        return None;
    }
    let mut best_at = 0;
    let mut best = u32::MAX;
    for at in 0..=sets.len() - width {
        let c: u32 = sets[at..at + width].iter().map(|s| set_cost(s)).sum();
        if c < best {
            best = c;
            best_at = at;
        }
    }
    Some(Window { at: best_at, width })
}

/// Contiguous `width`-byte window of `needle` with the lowest [`cost`],
/// breaking ties toward earlier offsets.
#[must_use]
pub fn rarest_window(needle: &[u8], width: usize) -> Option<Window> {
    if width == 0 || needle.len() < width {
        return None;
    }
    let mut best_at = 0;
    let mut best = u64::MAX;
    for at in 0..=needle.len() - width {
        let c = cost(&needle[at..at + width]);
        if c < best {
            best = c;
            best_at = at;
        }
    }
    Some(Window { at: best_at, width })
}

/// Selects the rarest contiguous window of up to `max` bytes within `needle`.
///
/// Returns the entire needle at offset 0 when `needle.len() <= max`; callers must
/// account for [`Window::at`] when re-anchoring candidate offsets to match starts.
#[must_use]
pub fn fingerprint(needle: &[u8], max: usize) -> Option<Window> {
    if needle.is_empty() {
        return None;
    }
    let width = if needle.len() < max {
        needle.len()
    } else {
        max
    };
    rarest_window(needle, width)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn the_table_is_a_total_order_on_the_bytes_the_docs_name() {
        assert_eq!(RANK.len(), 256);
        assert!(rank(b'e') > rank(b'Z'), "e is commoner than Z");
        assert!(rank(b' ') > rank(b'Z'), "space is commoner than Z");
        assert!(rank(b'\n') > rank(b'0'), "newline is commoner than a digit");
        assert!(rank(b'a') > rank(b'q'), "a is commoner than q");
        let lo = RANK.iter().copied().min().unwrap();
        assert!(lo > 0, "a zero rank would zero every cost product");
    }

    #[test]
    fn rank_agrees_with_the_table_at_every_byte() {
        for b in 0..=255u8 {
            assert_eq!(rank(b), RANK[usize::from(b)], "byte {b:#04x}");
        }
    }

    #[test]
    fn rarest_pair_picks_the_two_rarest_offsets() {
        let p = rarest_pair(b"pub fn").unwrap();
        assert_eq!(p.first, 2, "b is the rarest of `pub fn`");
        assert_eq!(p.second, 4, "f is the next");
        assert_ne!(p.first, p.second);
    }

    #[test]
    fn rarest_pair_needs_two_offsets_not_two_bytes() {
        assert!(rarest_pair(b"").is_none());
        assert!(rarest_pair(b"a").is_none());
        let p = rarest_pair(b"aaaa").unwrap();
        assert_eq!(p.first, 0);
        assert_eq!(p.second, 1);
    }

    #[test]
    fn rarest_pair_breaks_ties_towards_the_earlier_offset() {
        for n in 2..12usize {
            let needle = vec![b'q'; n];
            let p = rarest_pair(&needle).unwrap();
            assert_eq!((p.first, p.second), (0, 1), "n = {n}");
        }
        assert_eq!(rank(b' '), rank(0xC0));
        let p = rarest_pair(b"q \xC0").unwrap();
        assert_eq!((p.first, p.second), (0, 1));
    }

    #[test]
    fn rarest_window_moves_off_the_prefix_when_it_can() {
        let w = rarest_window(b"pub fn", 4).unwrap();
        assert_eq!(w.width, 4);
        assert_eq!(w.at, 1, "`ub f` is rarer than `pub `");
        assert_eq!(&b"pub fn"[w.at..w.at + w.width], b"ub f");
        assert!(cost(&b"pub fn"[w.at..w.at + w.width]) < cost(b"pub "));
    }

    #[test]
    fn rarest_window_follows_the_table() {
        let needle = b"abcdefgh";
        let w = rarest_window(needle, 4).unwrap();
        assert_eq!(&needle[w.at..w.at + w.width], b"efgh");
    }

    #[test]
    fn a_window_that_does_not_fit_is_refused() {
        assert!(rarest_window(b"ab", 3).is_none());
        assert!(rarest_window(b"", 1).is_none());
        assert!(rarest_window(b"abcd", 0).is_none());
    }

    #[test]
    fn fingerprint_is_the_prefix_verbatim_whenever_the_needle_fits() {
        for max in 1..=8usize {
            for n in 1..=max {
                let needle: Vec<u8> = (0..n).map(|i| b"pub fnxyz"[i]).collect();
                let w = fingerprint(&needle, max).unwrap();
                assert_eq!(w.width, n);
                assert_eq!(
                    w.at, 0,
                    "a {n}-byte needle that fits a {max}-byte window must not move"
                );
            }
        }
        assert!(fingerprint(b"", 4).is_none());
    }

    #[test]
    fn fingerprint_moves_only_for_a_needle_longer_than_the_window() {
        let w = fingerprint(b"pub fn", 4).unwrap();
        assert_eq!((w.at, w.width), (1, 4));
        let w = fingerprint(b"pub fnx", 4).unwrap();
        assert_eq!(w.width, 4);
        assert_eq!(&b"pub fnx"[w.at..w.at + w.width], b"ub f");
    }

    #[test]
    fn cost_is_a_product_that_saturates() {
        assert_eq!(cost(b""), 1);
        assert_eq!(
            cost(b"abc"),
            u64::from(rank(b'a')) * u64::from(rank(b'b')) * u64::from(rank(b'c'))
        );
        assert_eq!(cost(&[0u8; 64]), u64::MAX, "must saturate, not wrap");
    }

    #[test]
    fn a_set_is_scored_by_the_sum_of_its_members() {
        assert_eq!(set_cost(b""), 0);
        assert_eq!(set_cost(b"e"), 253);
        let digits = b"0123456789";
        assert_eq!(set_cost(digits), 1904);
        assert!(set_cost(digits) > set_cost(b"e"));
        assert!(set_cost(b"eZ") > set_cost(b"e"));
    }

    #[test]
    fn rarest_run_picks_the_cheapest_run_of_classes() {
        let e: &[u8] = b"e";
        let digits: &[u8] = b"0123456789";
        let space: &[u8] = b" ";
        let word: &[u8] = b"word";

        assert_eq!(rarest_run(&[e, digits], 2).unwrap().at, 0);
        let w = rarest_run(&[word, space, e], 2).unwrap();
        assert_eq!((w.at, w.width), (1, 2));

        assert!(rarest_run(&[e], 2).is_none());
        assert!(rarest_run(&[e, space], 0).is_none());
    }
}
