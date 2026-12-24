// SPDX-License-Identifier: AGPL-3.0-only

//! Compile-time Unicode simple case folding for pattern characters.
//!
//! Uses the generated [`crate::casefold_table`] (`CaseFolding.txt` `C` + `S` mappings)
//! to expand cased pattern characters into byte alternations at parse time.
//! Avoids multi-codepoint full case mappings (`ß` folds with `ẞ`, not `SS`);
//! Greek final sigma (`ς`) folds unconditionally with `σ`/`Σ`.

use crate::casefold_table::{REVERSE, SIMPLE};

/// Maximum simple-folding equivalence class size in `CaseFolding.txt` (4).
const MAX_CLASS: usize = 4;

/// Simple case-folding equivalence class for a single character (including itself).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaseVariants {
    chars: [char; MAX_CLASS],
    count: u8,
}

impl CaseVariants {
    const fn empty() -> Self {
        Self {
            chars: ['\0'; MAX_CLASS],
            count: 0,
        }
    }

    fn push(&mut self, c: char) {
        let n = self.count as usize;
        if n >= MAX_CLASS {
            return;
        }
        if self.chars[..n].contains(&c) {
            return;
        }
        self.chars[n] = c;
        self.count += 1;
    }

    /// The members of the class, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = char> + '_ {
        self.chars[..self.count as usize].iter().copied()
    }

    /// Number of members.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// True when the class is empty, which never happens for a real character.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// True when every member encodes to the same UTF-8 byte length.
    pub fn uniform_len(&self) -> bool {
        let n = self.count as usize;
        if n == 0 {
            return false;
        }
        let first = self.chars[0].len_utf8();
        self.chars[..n].iter().all(|c| c.len_utf8() == first)
    }
}

/// Returns the full simple case-folding equivalence class of `c` across all UTF-8 widths.
pub fn fold_char(c: char) -> CaseVariants {
    fold_class(c)
}

/// True when `b` is ASCII and every member of its simple case-folding class is also ASCII
/// (false for `k`/`K` due to U+212A and `s`/`S` due to `ſ`).
pub fn fold_stays_ascii(b: u8) -> bool {
    b < 128 && fold_char(b as char).iter().all(|c| (c as u32) < 0x80)
}

fn fold_class(c: char) -> CaseVariants {
    let cp = c as u32;
    let key = match SIMPLE.binary_search_key(cp) {
        Ok(i) => SIMPLE.get(i).1,
        Err(_) => cp,
    };

    let mut out = CaseVariants::empty();
    if let Ok(mut i) = REVERSE.binary_search_key(key) {
        while i > 0 && REVERSE.get(i - 1).0 == key {
            i -= 1;
        }
        while i < REVERSE.len() && REVERSE.get(i).0 == key {
            if let Some(ch) = char::from_u32(REVERSE.get(i).1) {
                out.push(ch);
            }
            i += 1;
        }
    }
    if let Some(key_ch) = char::from_u32(key) {
        out.push(key_ch);
    }
    out.push(c);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn class_of(c: char) -> Vec<char> {
        let mut v: Vec<char> = fold_class(c).iter().collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    fn folded(c: char) -> Vec<char> {
        let mut v: Vec<char> = fold_char(c).iter().collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn folding_is_an_equivalence_relation() {
        for (src, tgt) in SIMPLE.iter() {
            let s = char::from_u32(src).expect("source is a scalar value");
            let t = char::from_u32(tgt).expect("target is a scalar value");
            assert!(
                class_of(s).contains(&t),
                "U+{src:04X} does not fold to U+{tgt:04X} through its class"
            );
        }
    }

    #[test]
    fn folding_is_symmetric() {
        for (src, tgt) in SIMPLE.iter() {
            let (s, t) = (
                char::from_u32(src).expect("scalar"),
                char::from_u32(tgt).expect("scalar"),
            );
            assert_eq!(
                class_of(s).contains(&t),
                class_of(t).contains(&s),
                "U+{src:04X} / U+{tgt:04X} fold asymmetrically"
            );
        }
    }

    // `fold_class` assumes `SIMPLE` sources and targets are disjoint (1-step canonical target).
    #[test]
    fn no_codepoint_is_both_a_source_and_a_target() {
        let mut overlap = 0usize;
        for (_src, tgt) in SIMPLE.iter() {
            if SIMPLE.binary_search_key(tgt).is_ok() {
                overlap += 1;
            }
        }
        assert_eq!(
            overlap, 0,
            "a codepoint is both a source and a target; `fold_char` assumes \
             it is not"
        );
    }

    #[test]
    fn both_indexes_are_sorted_for_binary_search() {
        assert!(
            (0..SIMPLE.len().saturating_sub(1)).all(|i| SIMPLE.get(i).0 < SIMPLE.get(i + 1).0),
            "SIMPLE is not sorted by source"
        );
        assert!(
            (0..REVERSE.len().saturating_sub(1)).all(|i| REVERSE.get(i).0 <= REVERSE.get(i + 1).0),
            "REVERSE is not sorted by target"
        );
    }

    #[test]
    fn ascii_pairs_fold_both_ways() {
        assert_eq!(folded('a'), vec!['A', 'a']);
        assert_eq!(folded('A'), vec!['A', 'a']);
        assert_eq!(folded('Z'), vec!['Z', 'z']);
        assert_eq!(folded('5'), vec!['5']);
    }

    #[test]
    fn sharp_s_folds_to_capital_sharp_s_not_to_ss() {
        let full = class_of('ß');
        assert!(full.contains(&'ẞ'), "class is {full:?}");
        assert!(!full.contains(&'S'), "must not fold to S: {full:?}");
        assert!(
            folded('ß').contains(&'ẞ'),
            "ß folds to ẞ at three bytes against two: {full:?}"
        );
    }

    #[test]
    fn three_and_four_member_classes() {
        assert_eq!(class_of('k'), vec!['K', 'k', '\u{212A}']);
        assert_eq!(folded('k'), vec!['K', 'k', '\u{212A}']);
        assert_eq!(folded('K'), vec!['K', 'k', '\u{212A}']);
        assert_eq!(folded('\u{212A}'), vec!['K', 'k', '\u{212A}']);
        let micro = class_of('\u{00B5}');
        assert!(micro.contains(&'\u{039C}'), "class is {micro:?}");
        assert_eq!(folded('\u{00B5}').len(), 3, "all of {micro:?} are 2 bytes");
    }

    #[test]
    fn mixed_width_classes_fold_every_member_at_every_width() {
        assert_eq!(class_of('в').len(), 3, "В, в and U+1C80");
        assert_eq!(folded('в').len(), 3);
        assert_eq!(class_of('т').len(), 4, "Т, т, U+1C84, U+1C85");
        assert_eq!(folded('т').len(), 4);
    }

    #[test]
    fn final_sigma_folds_with_sigma() {
        assert!(class_of('ς').contains(&'σ'));
        assert!(folded('ς').contains(&'σ'));
        assert!(folded('Σ').contains(&'ς'));
        assert!(folded('σ').contains(&'ς'));
    }

    #[test]
    fn dotless_i_has_no_simple_fold() {
        assert_eq!(class_of('\u{0131}'), vec!['\u{0131}']);
    }

    #[test]
    fn no_class_exceeds_the_declared_ceiling() {
        for (src, _) in SIMPLE.iter() {
            let s = char::from_u32(src).expect("source is a scalar value");
            assert!(
                (1..=MAX_CLASS).contains(&fold_class(s).len()),
                "class of U+{src:04X} is out of range"
            );
        }
    }

    #[test]
    fn a_fold_reaches_every_width_of_its_class() {
        let k = fold_char('k');
        let chars: Vec<char> = k.iter().collect();
        assert!(chars.contains(&'K'), "k folds to K");
        assert!(
            chars.contains(&'\u{212A}'),
            "k folds to KELVIN SIGN, three bytes against one"
        );
        assert!(
            !k.uniform_len(),
            "that class is exactly the mixed-width case"
        );
        let sharp = fold_char('\u{DF}');
        let chars: Vec<char> = sharp.iter().collect();
        assert!(
            chars.contains(&'\u{1E9E}'),
            "ß folds to ẞ, two bytes against three"
        );
    }
}
