// SPDX-License-Identifier: AGPL-3.0-only

//! Direct byte-predicate confirmation bypassing the Pike VM for fixed-length patterns.
//!
//! Compiles patterns consisting solely of fixed-count single-byte classes and
//! literals (no alternations, variable repetitions, captures, or assertions) into
//! either a contiguous literal comparison or a sequence of 256-bit membership tables.

use alloc::vec::Vec;

use super::byteclass::ByteSet;
use super::syntax::Ast;

/// Maximum pattern width compiled by [`Fixed`].
pub const MAX_LEN: usize = 64;

const TABLE_WORDS: usize = 4;

/// Compiled fixed-width byte predicate.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fixed {
    len: usize,
    /// Fast-path literal when every position accepts a single byte.
    lit: Option<Vec<u8>>,
    /// Per-position 256-bit membership tables when `lit` is `None`.
    sets: Vec<[u64; TABLE_WORDS]>,
}

impl Fixed {
    /// Compile `ast` if it is a non-empty fixed-length byte predicate of at most [`MAX_LEN`] bytes.
    #[must_use]
    pub fn compile(ast: &Ast) -> Option<Self> {
        let mut sets: Vec<[u64; TABLE_WORDS]> = Vec::new();
        if !lower(ast, &mut sets) {
            return None;
        }
        if sets.is_empty() || sets.len() > MAX_LEN {
            return None;
        }
        let lit = sets
            .iter()
            .map(|t| sole_byte(*t))
            .collect::<Option<Vec<u8>>>();
        let sets = if lit.is_some() { Vec::new() } else { sets };
        Some(Self {
            len: sets.len() + lit.as_ref().map_or(0, Vec::len),
            lit,
            sets,
        })
    }

    /// Exact byte width consumed by every match.
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if every position accepts a single byte.
    #[must_use]
    pub fn is_literal(&self) -> bool {
        self.lit.is_some()
    }

    /// Returns `true` if a match begins at `start` and fits within `hay`.
    #[inline]
    #[must_use]
    pub fn confirm(&self, hay: &[u8], start: usize) -> bool {
        let Some(end) = start.checked_add(self.len) else {
            return false;
        };
        let Some(win) = hay.get(start..end) else {
            return false;
        };
        match &self.lit {
            Some(lit) => lit_eq(lit, win),
            None => {
                let sets = &self.sets;
                match sets.len() {
                    1 => (sets[0][usize::from(win[0] >> 6)] & (1u64 << (win[0] & 63))) != 0,
                    2 => {
                        (sets[0][usize::from(win[0] >> 6)] & (1u64 << (win[0] & 63))) != 0
                            && (sets[1][usize::from(win[1] >> 6)] & (1u64 << (win[1] & 63))) != 0
                    }
                    3 => {
                        (sets[0][usize::from(win[0] >> 6)] & (1u64 << (win[0] & 63))) != 0
                            && (sets[1][usize::from(win[1] >> 6)] & (1u64 << (win[1] & 63))) != 0
                            && (sets[2][usize::from(win[2] >> 6)] & (1u64 << (win[2] & 63))) != 0
                    }
                    _ => sets
                        .iter()
                        .zip(win)
                        .all(|(&t, &b)| (t[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0),
                }
            }
        }
    }
}

/// The one byte `t` accepts, or `None` when it accepts more (or fewer).
fn sole_byte(t: [u64; TABLE_WORDS]) -> Option<u8> {
    let mut found = None;
    for (i, word) in t.iter().enumerate() {
        let mut w = *word;
        while w != 0 {
            let bit = w.trailing_zeros();
            if found.is_some() {
                return None;
            }
            found = Some((i as u32 * 64 + bit) as u8);
            w &= w - 1;
        }
    }
    found
}

#[inline]
fn lit_eq(lit: &[u8], win: &[u8]) -> bool {
    match (win, lit) {
        ([a], [b]) => a == b,
        ([a, b], [x, y]) => a == x && b == y,
        ([a, b, c], [x, y, z]) => a == x && b == y && c == z,
        ([a, b, c, d], [x, y, z, w]) => a == x && b == y && c == z && d == w,
        ([a, b, c, d, e], [x, y, z, w, j]) => a == x && b == y && c == z && d == w && e == j,
        ([a, b, c, d, e, f], [x, y, z, w, j, k]) => {
            a == x && b == y && c == z && d == w && e == j && f == k
        }
        ([a, b, c, d, e, f, g], [x, y, z, w, j, k, l]) => {
            a == x && b == y && c == z && d == w && e == j && f == k && g == l
        }
        ([a, b, c, d, e, f, g, h], [x, y, z, w, j, k, l, m]) => {
            a == x && b == y && c == z && d == w && e == j && f == k && g == l && h == m
        }
        _ => win == lit,
    }
}

fn lower(ast: &Ast, out: &mut Vec<[u64; TABLE_WORDS]>) -> bool {
    if out.len() >= MAX_LEN {
        return false;
    }
    match ast {
        Ast::Class(set) => {
            out.push(class_table(set));
            true
        }
        Ast::Empty => true,
        Ast::Concat(items) => items.iter().all(|i| lower(i, out)),
        Ast::Group { index: None, node } => lower(node, out),
        Ast::Group { index: Some(_), .. } => false,
        Ast::Repeat {
            node,
            min,
            max: Some(max),
            ..
        } if max == min => (0..*min).all(|_| lower(node, out)),
        Ast::Repeat { .. } | Ast::Alt(_) | Ast::Assert(_) => false,
    }
}

fn class_table(set: &ByteSet) -> [u64; TABLE_WORDS] {
    let mut t = [0u64; TABLE_WORDS];
    for b in set.iter() {
        t[usize::from(b) >> 6] |= 1u64 << (b & 63);
    }
    t
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::super::syntax::parse;
    use super::*;

    fn fx(pat: &[u8]) -> Option<Fixed> {
        Fixed::compile(&parse(pat).expect("parses").ast)
    }

    /// What the specialised confirm and the VM say about the same thing.
    fn agrees(pat: &[u8], hay: &[u8]) {
        let Some(f) = fx(pat) else {
            return;
        };
        let p = parse(pat).expect("parses");
        let prog = super::super::nfa::compile(&p.ast, p.groups);
        for at in 0..=hay.len() + 2 {
            assert_eq!(
                f.confirm(hay, at),
                super::super::vm::matches_at(&prog, hay, at),
                "{:?} at {at} of {:?}",
                String::from_utf8_lossy(pat),
                String::from_utf8_lossy(hay),
            );
        }
    }

    #[test]
    fn the_shapes_it_is_for_are_accepted() {
        for pat in [
            &b"e"[..],
            b"e.",
            b"e..",
            b"e[0-9]",
            b"pub fn",
            b"fn main",
            b"let mut",
            b"a.c",
            b"[a-z]x[0-9]",
            b"a{3}",
            b"(?i)Er.",
            b"[[:alpha:]]x",
            b"a{2,2}b",
        ] {
            assert!(
                fx(pat).is_some(),
                "{:?} should compile",
                String::from_utf8_lossy(pat)
            );
        }
    }

    #[test]
    fn the_shapes_it_must_decline_are_declined() {
        for pat in [
            &b""[..],
            b"a*",
            b"a+",
            b"a?",
            b"[a-z]+[0-9]",
            b"(?:ab|cd)x",
            b"(pub|fn) [a-z]+",
            b"foo.*bar",
            b"^a",
            b"a$",
            b"\\ba",
            b"(a)(b)c",
            b"x{2,3}y",
            b"\\d+em",
            b"a{100}",
        ] {
            assert!(
                fx(pat).is_none(),
                "{:?} should decline",
                String::from_utf8_lossy(pat)
            );
        }
    }

    #[test]
    fn end_of_line_runs_are_answered_against_the_vm() {
        for pat in [&b"e."[..], b"e[0-9]", b"pub fn", b"let mut", b"a.c"] {
            for n in 0..12usize {
                for filler in *b"eax" {
                    let mut hay = vec![filler; n];
                    if n > 0 {
                        hay[0] = b'e';
                    }
                    agrees(pat, &hay);
                    let mut short = hay.clone();
                    short.push(filler);
                    agrees(pat, &short);
                }
            }
        }
    }

    #[test]
    fn agrees_with_the_vm_offset_by_offset() {
        const PATS: &[&[u8]] = &[
            b"e",
            b"e.",
            b"e..",
            b"e[0-9]",
            b"pub fn",
            b"fn main",
            b"let mut",
            b"a.c",
            b"a.b",
            b"[a-z]x",
            b"x[a-z]",
            b"[0-9][a-z]",
            b"a[0-9]b[0-9]c",
            b"a{3}",
            b"(?:ab|cd)x",
            b"(?i)Er.",
            b"[[:alpha:]]x",
            b"[0-9]em",
            b"a.b.c",
            b"[-a-z]x",
            b"\x00\x01",
        ];
        const HAYS: &[&[u8]] = &[
            b"",
            b"e",
            b"x",
            b"ex",
            b"e0",
            b"e\xC3\xA9",
            b"a\nb",
            b"pub fn main() {}",
            b"let mut value = parse_error(x);",
            b"a1b2c3",
            b"abx cdx",
            b"ER! er! Er! eR!",
            b"ax1 bx2 cx3",
            b"\x00\x01\x02",
            b"abcdefghijklmnopqrstuvwxyz",
            b"0123456789",
        ];
        for pat in PATS {
            for hay in HAYS {
                agrees(pat, hay);
            }
        }
    }

    #[test]
    fn non_ascii_bytes_are_tabled_correctly() {
        for pat in [
            &b"\xE9."[..],
            b"[\x80-\xFF]x",
            b"[\x00\x7F\xFF]y",
            b"[\xC3\xA9]z",
        ] {
            for hay in [
                b"".as_slice(),
                b"\xE9".as_slice(),
                b"\xE9\xE9".as_slice(),
                b"\x80x",
                b"\xFFx",
                b"\x00x",
                b"\x7Fx",
                b"\xC3\xA9z",
                b"\xA9z",
            ] {
                agrees(pat, hay);
            }
        }
    }

    #[test]
    fn every_literal_length_agrees_with_the_vm() {
        for n in 1..=24usize {
            let lit: Vec<u8> = (0..n)
                .map(|i| b'a' + u8::try_from(i % 26).unwrap())
                .collect();
            let mut hay = lit.clone();
            hay.push(b'!');
            hay.extend_from_slice(&lit);
            agrees(&lit, &hay);
        }
    }

    #[test]
    fn a_window_that_does_not_fit_is_not_a_match() {
        let f = fx(b"ee").expect("compiles");
        assert!(f.confirm(b"ee", 0));
        assert!(!f.confirm(b"e", 0));
        assert!(!f.confirm(b"", 0));
        assert!(f.confirm(b"eee", 1));
        assert!(!f.confirm(b"eee", 2));
        assert!(!f.confirm(b"ee", 2));
        assert!(!f.confirm(b"ee", usize::MAX));
    }

    #[test]
    fn the_last_byte_of_a_line_is_reachable() {
        let f = fx(b"e").expect("compiles");
        assert!(f.confirm(b"e", 0));
        assert!(!f.confirm(b"e", 1));
        let f2 = fx(b"e.").expect("compiles");
        assert!(!f2.confirm(b"e", 0), "one byte is not two");
        assert!(f2.confirm(b"ex", 0));
        assert!(!f2.confirm(b"ex", 1));
    }

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn gen_pattern(r: &mut Lcg, depth: u32) -> String {
        let leaf = |r: &mut Lcg| -> String {
            match r.below(10) {
                0 => "'a'".into(),
                1 => "'e'".into(),
                2 => "'\\n'".into(),
                3 => "[0-9]".into(),
                4 => "[a-z]".into(),
                5 => "[^ae0]".into(),
                6 => "[[:alpha:]]".into(),
                7 => "\\w".into(),
                8 => ".".into(),
                _ => "x".into(),
            }
        };
        if depth == 0 {
            return leaf(r);
        }
        match r.below(12) {
            0 => format!("({})", gen_pattern(r, depth - 1)),
            1 => format!("(?:{}{})", gen_pattern(r, 0), gen_pattern(r, 0)),
            2 => format!("{}|{}", gen_pattern(r, 0), gen_pattern(r, 0)),
            3 => format!("{}+", gen_pattern(r, 0)),
            4 => format!("{}[0-9]", gen_pattern(r, 0)),
            5 => format!("({})", gen_pattern(r, 0)),
            6 => format!("(?i){}", gen_pattern(r, 0)),
            7 => format!("^{}", gen_pattern(r, 0)),
            8 => format!("{}$", gen_pattern(r, 0)),
            9 => alloc::string::String::from(".{2}"),
            10 => format!("{}.", gen_pattern(r, 0)),
            _ => format!("{}{}", gen_pattern(r, 0), gen_pattern(r, 0)),
        }
    }

    fn gen_hay(r: &mut Lcg) -> Vec<u8> {
        let n = match r.below(6) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4 + r.below(6),
            _ => 1 + r.below(12),
        };
        const ALPHA: &[u8] = b"aeE0x\n \t.:;";
        (0..n).map(|_| ALPHA[r.below(ALPHA.len())]).collect()
    }

    #[test]
    fn generated_patterns_agree_with_the_vm_pair_by_pair() {
        use super::super::matcher::Matcher as _;
        use super::super::nfa;
        use super::super::regex::ByteRegex;

        let mut r = Lcg(0x5EED_1234_ABCD_0001);
        let mut hays: Vec<Vec<u8>> =
            vec![Vec::new(), b"a".to_vec(), b"e".to_vec(), b"a\n".to_vec()];
        for _ in 0..200 {
            hays.push(gen_hay(&mut r));
        }
        // A few fixed shapes so the grid is not only whatever the generator
        // felt like producing: the empty pattern, one that matches the empty
        // string, and one that matches everything.
        hays.push(b"aaaaaaaaaaaaaaaa".to_vec());
        hays.push(b"................".to_vec());
        hays.push(b"EEEEeeee0000".to_vec());

        let mut compiled = 0usize;
        let mut declined = 0usize;
        for _ in 0..4000 {
            let pat = gen_pattern(&mut r, 2);
            let Ok(parsed) = parse(pat.as_bytes()) else {
                continue;
            };
            let prog = nfa::compile(&parsed.ast, parsed.groups);
            let Some(f) = Fixed::compile(&parsed.ast) else {
                declined += 1;
                continue;
            };
            compiled += 1;
            // And the same check through the engine's own door, so the wiring
            // in `regex.rs` is in the loop rather than assumed to follow.
            let re = ByteRegex::new(pat.as_bytes()).expect("parses");
            for hay in &hays {
                for at in 0..=hay.len() {
                    let want = super::super::vm::matches_at(&prog, hay, at);
                    assert_eq!(
                        f.confirm(hay, at),
                        want,
                        "confirm: {pat:?} at {at} of {:?}",
                        String::from_utf8_lossy(hay),
                    );
                    assert_eq!(
                        re.is_match_at(hay, at),
                        want,
                        "is_match_at: {pat:?} at {at} of {:?}",
                        String::from_utf8_lossy(hay),
                    );
                }
                // The whole-line question the searcher actually asks, and the
                // leftmost match it would report.
                assert_eq!(
                    re.find_span_at(hay, 0).is_some(),
                    super::super::vm::find(&prog, hay, 0).is_some(),
                    "find_span_at: {pat:?} in {:?}",
                    String::from_utf8_lossy(hay),
                );
                if let (Some(got), Some(want)) = (
                    re.find_span_at(hay, 0),
                    super::super::vm::find(&prog, hay, 0),
                ) {
                    assert_eq!(
                        got,
                        want.start..want.end,
                        "span: {pat:?} in {:?}",
                        String::from_utf8_lossy(hay),
                    );
                }
            }
        }
        assert!(
            compiled > 100,
            "the grid specialised almost nothing ({compiled})"
        );
        assert!(
            declined > 100,
            "the grid declined almost nothing ({declined})"
        );
    }

    #[test]
    fn a_match_across_the_fill_boundary_agrees_with_the_vm() {
        use super::super::matcher::Matcher as _;
        use super::super::nfa;
        use super::super::regex::ByteRegex;

        const FILL: usize = 64 * 1024;
        for pat in [
            &b"e."[..],
            b"e[0-9]",
            b"pub fn",
            b"let mut",
            b"a.c",
            b"xx[0-9]zz",
        ] {
            let f = fx(pat).expect("compiles");
            let re = ByteRegex::new(pat).expect("parses");
            let parsed = parse(pat).expect("parses");
            let prog = nfa::compile(&parsed.ast, parsed.groups);
            let mut hay = vec![b'.'; FILL + 64];
            for off in [FILL - 8, FILL - 3, FILL - 2, FILL - 1, FILL, FILL + 1] {
                for tail in [
                    &b"e1"[..],
                    &b"pub fn"[..],
                    &b"let mut"[..],
                    &b"axc"[..],
                    &b"xx7zz"[..],
                ] {
                    let n = core::cmp::min(tail.len(), hay.len() - off);
                    hay[off..off + n].copy_from_slice(&tail[..n]);
                    for at in off.saturating_sub(12)..=off + tail.len() + 2 {
                        if at > hay.len() {
                            break;
                        }
                        assert_eq!(
                            f.confirm(&hay, at),
                            super::super::vm::matches_at(&prog, &hay, at),
                            "{:?} at {at} across the fill boundary",
                            String::from_utf8_lossy(pat),
                        );
                        assert_eq!(
                            re.is_match_at(&hay, at),
                            super::super::vm::matches_at(&prog, &hay, at),
                            "{:?} at {at} across the fill boundary (engine)",
                            String::from_utf8_lossy(pat),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_haystack_without_a_trailing_newline_agrees_with_the_vm() {
        use super::super::nfa;

        for pat in [&b"e."[..], b"e[0-9]", b"pub fn", b"let mut", b"tail\n"] {
            let parsed = parse(pat).expect("parses");
            let prog = nfa::compile(&parsed.ast, parsed.groups);
            let Some(f) = Fixed::compile(&parsed.ast) else {
                continue;
            };
            for hay in [
                b"".as_slice(),
                b"e".as_slice(),
                b"ex".as_slice(),
                b"tail\n".as_slice(),
                b"last line has no terminator".as_slice(),
            ] {
                for at in 0..=hay.len() {
                    assert_eq!(
                        f.confirm(hay, at),
                        super::super::vm::matches_at(&prog, hay, at),
                        "{:?} at {at} of {:?}",
                        String::from_utf8_lossy(pat),
                        String::from_utf8_lossy(hay),
                    );
                }
            }
        }
    }
}
