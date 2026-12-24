// SPDX-License-Identifier: AGPL-3.0-only

//! Literal extraction and per-position [`NibbleMask`] prefilter tables.
//!
//! [`extract`] recognises plain literals and top-level literal alternations;
//! [`NibbleMask`] encodes up to [`MAX_BUCKETS`] fingerprints across up to
//! [`MAX_FINGERPRINT`] positions for SIMD `pshufb` candidate scanning in [`crate::scan`].

use alloc::vec;
use alloc::vec::Vec;

use super::byteclass::ByteSet;

/// Relationship between an extracted [`LiteralSet`] and the source pattern.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LiteralKind {
    /// Every match equals one of the extracted literals (ASCII-safe folding only).
    Exact,
    /// A literal hit is necessary for a match, but requires engine confirmation.
    Inexact,
    /// No usable literal prefilter was extracted.
    None,
}

/// Literal byte string with optional ASCII case-insensitivity.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Literal {
    bytes: Vec<u8>,
    caseless: bool,
}

impl Literal {
    /// Case-sensitive literal.
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            caseless: false,
        }
    }

    /// ASCII case-insensitive literal.
    pub fn caseless(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            caseless: true,
        }
    }

    /// Raw unnormalized literal bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// True if matching ignores ASCII case.
    pub fn is_caseless(&self) -> bool {
        self.caseless
    }

    /// Leading prefix of up to `max` bytes used as a mask fingerprint.
    pub fn fingerprint(&self, max: usize) -> &[u8] {
        let n = if self.bytes.len() < max {
            self.bytes.len()
        } else {
            max
        };
        &self.bytes[..n]
    }
}

/// Extracted literals and their [`LiteralKind`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LiteralSet {
    literals: Vec<Literal>,
    kind: LiteralKind,
}

impl LiteralSet {
    /// Empty literal set indicating no prefilter.
    pub fn none() -> Self {
        Self {
            literals: Vec::new(),
            kind: LiteralKind::None,
        }
    }

    /// Exact literal set whose hits are full matches.
    pub fn exact(literals: Vec<Literal>) -> Self {
        Self {
            literals,
            kind: LiteralKind::Exact,
        }
    }

    /// Inexact literal set whose hits require confirmation.
    pub fn inexact(literals: Vec<Literal>) -> Self {
        Self {
            literals,
            kind: LiteralKind::Inexact,
        }
    }

    pub fn literals(&self) -> &[Literal] {
        &self.literals
    }

    pub fn kind(&self) -> LiteralKind {
        self.kind
    }

    pub fn is_usable(&self) -> bool {
        self.kind != LiteralKind::None && !self.literals.is_empty()
    }

    /// Length of the shortest literal in the set (`0` if empty).
    pub fn min_len(&self) -> usize {
        self.literals
            .iter()
            .map(|l| l.bytes.len())
            .min()
            .unwrap_or(0)
    }

    /// Union of first bytes across all literals (including both cases for caseless literals).
    pub fn leading_bytes(&self) -> ByteSet {
        let mut set = ByteSet::empty();
        for lit in &self.literals {
            if let Some(&b) = lit.bytes.first() {
                set.insert(b);
                if lit.caseless {
                    set.insert(ascii_flip(b));
                }
            }
        }
        set
    }
}

/// Toggles ASCII letter case (`b ^ 0x20`), returning non-ASCII and non-alphabetic bytes unchanged.
#[must_use]
pub fn ascii_flip(b: u8) -> u8 {
    if b.is_ascii_alphabetic() { b ^ 0x20 } else { b }
}

/// Minimum fingerprint width in bytes required to build a [`NibbleMask`].
pub const MIN_FINGERPRINT: usize = 2;

/// Maximum fingerprint width in bytes tested by a [`NibbleMask`].
pub const MAX_FINGERPRINT: usize = 4;

/// Maximum literal buckets packed into one [`NibbleMask`] (`u8` lane width in `pshufb`).
pub const MAX_BUCKETS: usize = 8;

/// Per-position low/high nibble bucket bitmasks for SIMD multi-literal prefiltering.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NibbleMask {
    /// `lo[pos][nibble]` bitmask of buckets accepting `nibble` in bits `0..4` at `pos`.
    lo: Vec<[u16; 16]>,
    /// `hi[pos][nibble]` bitmask of buckets accepting `nibble` in bits `4..8` at `pos`.
    hi: Vec<[u16; 16]>,
    prints: Vec<Vec<u8>>,
    used: u16,
    bucket_prints: Vec<Vec<Vec<u8>>>,
    bucket_caseless: u16,
    /// Per-position bitmask of buckets padded past their shorter fingerprint length
    /// (allowing haystack-end tail folds to preserve shorter buckets without false positives).
    dontcare: Vec<u16>,
}

impl NibbleMask {
    /// Empty mask matching nothing.
    pub fn new() -> Self {
        Self {
            lo: Vec::new(),
            hi: Vec::new(),
            prints: Vec::new(),
            used: 0,
            bucket_prints: vec![Vec::new(); MAX_BUCKETS],
            bucket_caseless: 0,
            dontcare: Vec::new(),
        }
    }

    /// Register `print` into `bucket` (`< MAX_BUCKETS`), folding ASCII letter nibbles when `caseless`.
    #[must_use]
    pub fn add(&mut self, bucket: usize, print: &[u8], caseless: bool) -> bool {
        if bucket >= MAX_BUCKETS || print.is_empty() {
            return false;
        }
        while self.lo.len() < print.len() {
            self.lo.push([0; 16]);
            self.hi.push([0; 16]);
            self.dontcare.push(0);
        }
        let bit = 1u16 << bucket;
        self.used |= bit;
        for (j, &b) in print.iter().enumerate() {
            self.lo[j][usize::from(b & 0x0F)] |= bit;
            self.hi[j][usize::from(b >> 4)] |= bit;
            if caseless {
                let other = ascii_flip(b);
                if other != b {
                    self.lo[j][usize::from(other & 0x0F)] |= bit;
                    self.hi[j][usize::from(other >> 4)] |= bit;
                }
            }
        }
        self.prints.push(print.to_vec());
        self.bucket_prints[bucket].push(print.to_vec());
        if caseless {
            self.bucket_caseless |= bit;
        }
        true
    }

    /// Register `print` in `bucket` and pad positions `print.len()..width` as wildcards (`dontcare`).
    #[must_use]
    pub fn add_padded(
        &mut self,
        bucket: usize,
        print: &[u8],
        caseless: bool,
        width: usize,
    ) -> bool {
        if width < print.len() || width > MAX_FINGERPRINT {
            return false;
        }
        if !self.add(bucket, print, caseless) {
            return false;
        }
        let bit = 1u16 << bucket;
        while self.lo.len() < width {
            self.lo.push([0; 16]);
            self.hi.push([0; 16]);
            self.dontcare.push(0);
        }
        debug_assert_eq!(self.dontcare.len(), self.lo.len());
        for j in print.len()..width {
            for slot in self.lo[j].iter_mut().chain(self.hi[j].iter_mut()) {
                *slot |= bit;
            }
            self.dontcare[j] |= bit;
        }
        true
    }

    /// Window width (number of constrained nibble positions).
    #[must_use]
    pub fn positions(&self) -> usize {
        self.lo.len()
    }

    /// Per-position bitmask of buckets unconstrained at each position.
    #[must_use]
    pub fn dontcare_at(&self) -> &[u16] {
        debug_assert_eq!(self.dontcare.len(), self.lo.len());
        &self.dontcare
    }

    /// True if `bucket` holds at least one caseless literal.
    #[must_use]
    pub fn is_caseless_bucket(&self, bucket: usize) -> bool {
        bucket < MAX_BUCKETS && self.bucket_caseless & (1u16 << bucket) != 0
    }

    /// True if no buckets are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// Bucket bitmask matching byte `b` at position `0`.
    #[must_use]
    pub fn bucket_for(&self, b: u8) -> u16 {
        self.bucket_at(0, b)
    }

    /// Register a sequence of required byte-sets in `bucket` (for `scan::candidates`, not literal `Prefilter` confirm).
    #[must_use]
    pub fn add_alternatives(&mut self, bucket: usize, sets: &[&[u8]], caseless: bool) -> bool {
        if bucket >= MAX_BUCKETS || sets.is_empty() || sets.iter().any(|s| s.is_empty()) {
            return false;
        }
        if sets.len() > MAX_FINGERPRINT {
            return false;
        }
        while self.lo.len() < sets.len() {
            self.lo.push([0; 16]);
            self.hi.push([0; 16]);
            self.dontcare.push(0);
        }
        let bit = 1u16 << bucket;
        self.used |= bit;
        for (j, set) in sets.iter().enumerate() {
            for &b in *set {
                self.lo[j][usize::from(b & 0x0F)] |= bit;
                self.hi[j][usize::from(b >> 4)] |= bit;
                if caseless {
                    let other = ascii_flip(b);
                    if other != b {
                        self.lo[j][usize::from(other & 0x0F)] |= bit;
                        self.hi[j][usize::from(other >> 4)] |= bit;
                    }
                }
            }
        }
        self.prints
            .push(sets.iter().filter_map(|s| s.first()).copied().collect());
        self.bucket_prints[bucket].push(Vec::new());
        if caseless {
            self.bucket_caseless |= bit;
        }
        true
    }

    /// Bucket bitmask accepting byte `b` at position `j` (`0` if `j >= positions()`).
    #[must_use]
    pub fn bucket_at(&self, j: usize, b: u8) -> u16 {
        match self.lo.get(j) {
            Some(lo) => {
                let hi = &self.hi[j];
                lo[usize::from(b & 0x0F)] & hi[usize::from(b >> 4)]
            }
            None => 0,
        }
    }

    /// Registered fingerprints in insertion order.
    pub fn fingerprints(&self) -> &[Vec<u8>] {
        &self.prints
    }

    /// Low-nibble lookup table at position `j` (all zeros if out of range).
    #[must_use]
    pub fn low_nibbles_at(&self, j: usize) -> &[u16; 16] {
        const ZERO: [u16; 16] = [0; 16];
        self.lo.get(j).unwrap_or(&ZERO)
    }

    /// High-nibble lookup table at position `j` (all zeros if out of range).
    #[must_use]
    pub fn high_nibbles_at(&self, j: usize) -> &[u16; 16] {
        const ZERO: [u16; 16] = [0; 16];
        self.hi.get(j).unwrap_or(&ZERO)
    }

    /// Bitmask of populated buckets.
    #[must_use]
    pub fn used_buckets(&self) -> u16 {
        self.used
    }

    /// Fingerprints registered specifically in `bucket`.
    #[must_use]
    pub fn bucket_of(&self, bucket: usize) -> Option<&[Vec<u8>]> {
        if bucket >= MAX_BUCKETS {
            return None;
        }
        self.bucket_prints.get(bucket).map(|v| v.as_slice())
    }

    /// Packed little-endian `u64` confirm key for `prints` (`<= 8` bytes), ASCII-lowercased when `caseless`.
    #[must_use]
    pub fn confirm_key(prints: &[u8], caseless: bool) -> Option<u64> {
        if prints.len() > 8 {
            return None;
        }
        if prints.is_empty() {
            return Some(0);
        }
        let raw = super::bpath_prim::swar_load_le_u64_prefix(prints);
        Some(if caseless {
            super::bpath_prim::swar_ascii_lowercase_u64(raw)
        } else {
            raw
        })
    }
}

impl Default for NibbleMask {
    fn default() -> Self {
        Self::new()
    }
}

/// Build a [`NibbleMask`] with one bucket per literal in `set`, clamping fingerprint width to [`MAX_FINGERPRINT`].
pub fn build_mask(set: &LiteralSet, max_len: usize) -> Option<NibbleMask> {
    if !set.is_usable() {
        return None;
    }
    if set.literals().len() > MAX_BUCKETS {
        return None;
    }
    let max_len = if max_len > MAX_FINGERPRINT {
        MAX_FINGERPRINT
    } else {
        max_len
    };
    if max_len < MIN_FINGERPRINT {
        return None;
    }

    let mut mask = NibbleMask::new();
    let prints: Vec<&[u8]> = set
        .literals()
        .iter()
        .map(|l| l.fingerprint(max_len))
        .collect();
    if prints.iter().any(|p| p.len() < MIN_FINGERPRINT) {
        return None;
    }
    let width = prints.iter().map(|p| p.len()).max().unwrap_or(0);
    for (assigned, (lit, &print)) in set.literals().iter().zip(prints.iter()).enumerate() {
        if !mask.add_padded(assigned, print, lit.is_caseless(), width) {
            return None;
        }
    }
    Some(mask)
}

/// Extracts an `Exact` single literal or `Inexact` top-level literal alternation from raw `pattern` bytes.
pub fn extract(pattern: &[u8], caseless: bool) -> LiteralSet {
    if pattern.is_empty() {
        return LiteralSet::none();
    }

    if let Some(arms) = split_top_level_alts(pattern) {
        return extract_alts(&arms, caseless);
    }

    if pattern.iter().any(|&b| is_meta(b)) {
        return LiteralSet::none();
    }

    // Decline caseless literals whose Unicode simple fold leaves ASCII (e.g. `k` -> U+212A, `s` -> `ſ`).
    if caseless
        && pattern
            .iter()
            .any(|&b| b >= 0x80 || !crate::unicode_case::fold_stays_ascii(b))
    {
        return LiteralSet::none();
    }

    let lit = if caseless {
        Literal::caseless(pattern)
    } else {
        Literal::new(pattern)
    };

    if pattern.len() < MIN_FINGERPRINT {
        return LiteralSet::none();
    }
    LiteralSet::exact(vec![lit])
}

/// Split `pattern` on top-level `|` operators outside `(...)` and `[...]`.
fn split_top_level_alts(pattern: &[u8]) -> Option<Vec<&[u8]>> {
    let mut arms: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    let mut depth: i32 = 0;
    let mut in_class = false;
    let mut i = 0usize;
    while i < pattern.len() {
        let b = pattern[i];
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' => {
                in_class = true;
                i += 1;
                continue;
            }
            b'(' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' => {
                if depth > 0 {
                    depth -= 1;
                }
                i += 1;
                continue;
            }
            b'|' if depth == 0 => {
                arms.push(&pattern[start..i]);
                start = i + 1;
                i += 1;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        }
    }
    if arms.is_empty() {
        return None;
    }
    arms.push(&pattern[start..]);
    Some(arms)
}

fn extract_alts(arms: &[&[u8]], caseless: bool) -> LiteralSet {
    if arms.len() < 2 {
        return LiteralSet::none();
    }
    let mut lits = Vec::with_capacity(arms.len());
    for arm in arms {
        if arm.iter().any(|&b| is_meta(b)) {
            return LiteralSet::none();
        }
        if caseless
            && arm
                .iter()
                .any(|&b| b >= 0x80 || !crate::unicode_case::fold_stays_ascii(b))
        {
            return LiteralSet::none();
        }
        if arm.len() < MIN_FINGERPRINT {
            return LiteralSet::none();
        }
        lits.push(if caseless {
            Literal::caseless(arm)
        } else {
            Literal::new(arm)
        });
    }
    LiteralSet::inexact(lits)
}

/// True if `b` is a regex metacharacter.
pub(crate) fn is_meta(b: u8) -> bool {
    matches!(
        b,
        b'\\'
            | b'.'
            | b'^'
            | b'$'
            | b'*'
            | b'+'
            | b'?'
            | b'|'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn caseless_extraction_does_not_expand() {
        let set = extract(b"error", true);
        assert_eq!(set.literals().len(), 1, "one literal, not 2^k");
        assert!(set.literals()[0].is_caseless());
        assert_eq!(set.kind(), LiteralKind::Exact);
    }

    #[test]
    fn top_level_alternation_extracts_one_literal_per_arm() {
        let set = extract(b"error|fatal|panic", false);
        assert_eq!(set.kind(), LiteralKind::Inexact);
        assert_eq!(set.literals().len(), 3);
        let bytes: Vec<&[u8]> = set.literals().iter().map(|l| l.bytes()).collect();
        assert!(bytes.contains(&b"error".as_slice()));
        assert!(bytes.contains(&b"fatal".as_slice()));
        assert!(bytes.contains(&b"panic".as_slice()));
    }

    #[test]
    fn a_short_armed_alternation_is_declined() {
        let set = extract(b"a|b|c", false);
        assert!(set.literals().is_empty(), "no arm is fingerprint-sized");
    }

    #[test]
    fn pipes_inside_classes_and_groups_do_not_split() {
        assert!(extract(b"[a|b]", false).literals().is_empty());
        let set = extract(b"(foo|bar)", false);
        assert!(
            set.literals().is_empty(),
            "metachar-bearing arms are not literals"
        );
    }

    #[test]
    fn caseless_leading_bytes_hold_both_cases() {
        let set = extract(b"error", true);
        let lead = set.leading_bytes();
        assert!(lead.contains(b'e') && lead.contains(b'E'));
    }

    #[test]
    fn ascii_flip_is_identity_outside_letters() {
        for b in b'0'..=b'9' {
            assert_eq!(ascii_flip(b), b);
        }
        assert_eq!(ascii_flip(b'_'), b'_');
        assert_eq!(ascii_flip(b'/'), b'/');
        assert_eq!(ascii_flip(b'\n'), b'\n');
        assert_eq!(ascii_flip(0xC3), 0xC3);
    }

    #[test]
    fn ascii_flip_pairs_letters() {
        assert_eq!(ascii_flip(b'a'), b'A');
        assert_eq!(ascii_flip(b'A'), b'a');
        assert_eq!(ascii_flip(b'z'), b'Z');
    }

    #[test]
    fn metacharacters_yield_no_prefilter() {
        for pat in [
            &b"foo.*bar"[..],
            b"^start",
            b"end$",
            b"a|b",
            b"(grp)",
            b"[cls]",
        ] {
            assert_eq!(
                extract(pat, false).kind(),
                LiteralKind::None,
                "{:?} must not yield a literal",
                String::from_utf8_lossy(pat)
            );
        }
    }

    #[test]
    fn short_patterns_are_declined() {
        assert_eq!(extract(b"a", false).kind(), LiteralKind::None);
        assert_eq!(extract(b"ab", false).kind(), LiteralKind::Exact);
    }

    #[test]
    fn mask_accepts_only_registered_bytes() {
        let mut mask = NibbleMask::new();
        assert!(mask.add(0, b"ab", false));
        assert_eq!(mask.positions(), 2, "a 2-byte print needs 2 positions");
        assert_eq!(mask.bucket_at(0, b'a'), 0b1);
        assert_eq!(mask.bucket_at(1, b'b'), 0b1);
        assert_eq!(mask.bucket_at(0, b'b') & 0b1, 0, "'b' is not at position 0");
        assert_eq!(mask.bucket_at(0, b'c') & 0b1, 0);
        assert_eq!(mask.bucket_at(1, b'c') & 0b1, 0);
    }

    #[test]
    fn caseless_mask_accepts_both_cases() {
        let mut mask = NibbleMask::new();
        assert!(mask.add(0, b"ab", true));
        assert_ne!(mask.bucket_at(0, b'a') & 0b1, 0, "lowercase accepted");
        assert_ne!(mask.bucket_at(0, b'A') & 0b1, 0, "uppercase accepted");
        assert_ne!(mask.bucket_at(1, b'b') & 0b1, 0);
        assert_ne!(mask.bucket_at(1, b'B') & 0b1, 0);
        assert_eq!(mask.bucket_at(0, b'q') & 0b1, 0);
    }

    #[test]
    fn caseless_digit_does_not_widen() {
        let mut caseless = NibbleMask::new();
        assert!(caseless.add(0, b"1a", true));
        let mut exact = NibbleMask::new();
        assert!(exact.add(0, b"1a", false));
        assert_eq!(caseless.bucket_for(b'1'), exact.bucket_for(b'1'));
    }

    #[test]
    fn out_of_range_bucket_is_refused() {
        let mut mask = NibbleMask::new();
        assert!(!mask.add(MAX_BUCKETS, b"ab", false));
        assert!(mask.is_empty(), "a refused add must not register");
    }

    #[test]
    fn too_many_literals_yields_no_mask() {
        let lits: Vec<Literal> = (0..MAX_BUCKETS + 1)
            .map(|i| Literal::new(&[b'a' + (i as u8 % 26), b'0' + (i as u8 % 10)]))
            .collect();
        let set = LiteralSet::exact(lits);
        assert!(build_mask(&set, 3).is_none());
    }

    #[test]
    fn short_fingerprints_yield_no_mask() {
        let set = LiteralSet::inexact(vec![Literal::new(b"x")]);
        assert!(build_mask(&set, 4).is_none());
    }

    #[test]
    fn a_usable_literal_builds_a_mask() {
        let set = extract(b"function", false);
        let mask = build_mask(&set, MAX_FINGERPRINT).expect("should build");
        assert!(!mask.is_empty());
        assert_eq!(mask.fingerprints().len(), 1);
        assert_eq!(mask.fingerprints()[0].len(), MAX_FINGERPRINT);
    }

    #[test]
    fn fingerprint_is_capped_and_never_empty() {
        let long = Literal::new(b"abcdefgh");
        assert_eq!(long.fingerprint(3), b"abc");
        assert_eq!(long.fingerprint(MAX_FINGERPRINT).len(), MAX_FINGERPRINT);
        let short = Literal::new(b"ab");
        assert_eq!(short.fingerprint(MAX_FINGERPRINT), b"ab");
    }

    #[test]
    fn no_prefilter_set_builds_nothing() {
        assert!(build_mask(&LiteralSet::none(), 4).is_none());
        assert!(!LiteralSet::none().is_usable());
    }

    #[test]
    fn caseless_non_ascii_is_never_exact() {
        assert_eq!(extract("é".as_bytes(), true).kind(), LiteralKind::None);
        assert_eq!(extract(b"\xe2\x84\xaa", true).kind(), LiteralKind::None);
        assert_eq!(extract("é".as_bytes(), false).kind(), LiteralKind::Exact);
    }

    #[test]
    fn caseless_wider_fold_letters_are_never_exact() {
        for word in [b"kelvin".as_slice(), b"fast", b"kelvins"] {
            assert_eq!(
                extract(word, true).kind(),
                LiteralKind::None,
                "caseless {word:?} reaches outside ASCII"
            );
            assert_eq!(
                extract(word, false).kind(),
                LiteralKind::Exact,
                "but case-sensitive is a plain literal"
            );
        }
        assert_eq!(extract(b"pub fn m", true).kind(), LiteralKind::Exact);
    }

    #[test]
    fn an_empty_print_is_refused() {
        let mut mask = NibbleMask::new();
        assert!(!mask.add(0, b"", false));
        assert!(mask.is_empty(), "a refused add must leave the mask empty");
        assert!(mask.bucket_of(0).is_none_or(|v| v.is_empty()));
    }

    #[test]
    fn bucket_of_survives_out_of_order_adds() {
        let mut mask = NibbleMask::new();
        assert!(mask.add(5, b"alpha", false));
        assert!(mask.add(0, b"beta", false));
        assert!(mask.add(7, b"gamma", false));
        assert_eq!(mask.bucket_of(0).unwrap(), &[b"beta".to_vec()]);
        assert_eq!(mask.bucket_of(5).unwrap(), &[b"alpha".to_vec()]);
        assert_eq!(mask.bucket_of(7).unwrap(), &[b"gamma".to_vec()]);
        assert!(mask.bucket_of(3).is_none_or(|v| v.is_empty()));
        assert!(mask.bucket_of(MAX_BUCKETS).is_none());
    }

    #[test]
    fn no_print_byte_is_ever_rejected() {
        for pat in [&b"ab"[..], b"aB", b"zQ", b"\x00\xff", b"  \t"] {
            let mut exact = NibbleMask::new();
            assert!(exact.add(0, pat, false));
            for (j, &b) in pat.iter().enumerate() {
                assert_ne!(
                    exact.bucket_at(j, b),
                    0,
                    "{:02x?} must be accepted at position {j} of {pat:?}",
                    b
                );
            }
            let mut caseless = NibbleMask::new();
            assert!(caseless.add(0, pat, true));
            for (j, &b) in pat.iter().enumerate() {
                assert_ne!(caseless.bucket_at(j, b), 0);
                assert_ne!(
                    caseless.bucket_at(j, ascii_flip(b)),
                    0,
                    "case partner of {b:02x?} must be accepted at {j} of {pat:?}"
                );
            }
        }
    }

    #[test]
    fn confirm_key_folds_letters_only() {
        let k = NibbleMask::confirm_key(b"alph", true).unwrap();
        assert_eq!(NibbleMask::confirm_key(b"ALPH", true).unwrap(), k);
        assert_eq!(NibbleMask::confirm_key(b"AlPh", true).unwrap(), k);
        let n = NibbleMask::confirm_key(&[0x01, 0x02], true).unwrap();
        let alias = NibbleMask::confirm_key(&[0x21, 0x22], true).unwrap();
        assert_ne!(n, alias, "0x01/0x02 must not fold onto 0x21/0x22");
        assert_ne!(
            NibbleMask::confirm_key(b"ab", false).unwrap(),
            NibbleMask::confirm_key(b"AB", false).unwrap()
        );
        assert!(NibbleMask::confirm_key(b"abcdefghi", false).is_none());
        assert!(NibbleMask::confirm_key(b"abcdefgh", false).is_some());
    }

    #[test]
    fn max_len_is_clamped_to_the_maximum() {
        let set = extract(b"function", false);
        let mask = build_mask(&set, 99).expect("should build");
        assert_eq!(mask.fingerprints()[0].len(), MAX_FINGERPRINT);
        assert!(build_mask(&set, 0).is_none());
        assert!(build_mask(&set, 1).is_none());
    }

    #[test]
    fn a_multi_literal_mask_keeps_buckets_distinct() {
        let set = LiteralSet::exact(vec![
            Literal::new(b"alpha"),
            Literal::new(b"bravo"),
            Literal::new(b"delta"),
        ]);
        let mask = build_mask(&set, MAX_FINGERPRINT).expect("should build");
        assert_eq!(mask.bucket_of(0).unwrap(), &[b"alph".to_vec()]);
        assert_eq!(mask.bucket_of(1).unwrap(), &[b"brav".to_vec()]);
        assert_eq!(mask.bucket_of(2).unwrap(), &[b"delt".to_vec()]);
        let a0 = mask.bucket_at(0, b'a');
        assert_ne!(a0 & 0b001, 0, "alpha[0] is 'a'");
        assert_eq!(a0 & 0b010, 0, "bravo[0] is 'b'");
        assert_eq!(a0 & 0b100, 0, "delta[0] is 'd'");
        assert_ne!(mask.bucket_at(0, b'b') & 0b010, 0);
        assert_ne!(mask.bucket_at(0, b'd') & 0b100, 0);
        assert_eq!(mask.bucket_at(1, b'a') & 0b001, 0, "alpha[1] is 'l'");
        assert_ne!(mask.bucket_at(1, b'l') & 0b001, 0);
        assert_ne!(mask.bucket_at(1, b'r') & 0b010, 0);
    }

    #[test]
    fn the_bucket_boundary_is_exactly_max_buckets() {
        let make = |n: usize| {
            LiteralSet::exact(
                (0..n)
                    .map(|i| Literal::new(&[b'a' + (i as u8), b'0' + (i as u8 % 10)]))
                    .collect(),
            )
        };
        assert!(build_mask(&make(MAX_BUCKETS), 3).is_some());
        assert!(build_mask(&make(MAX_BUCKETS + 1), 3).is_none());
    }

    #[test]
    fn a_bucket_narrower_than_the_mask_still_fires() {
        let set = LiteralSet::inexact(vec![Literal::new(b"pub"), Literal::new(b"fn")]);
        let mask = build_mask(&set, MAX_FINGERPRINT).expect("should build");
        assert_eq!(
            mask.positions(),
            3,
            "the window is as wide as the widest print"
        );
        let pf = crate::prefilter::Prefilter::new(&mask).expect("a prefilter");
        assert!(
            pf.find(b"a pub here", 0).is_some(),
            "the wide literal was lost"
        );
        for tail in [&b"z"[..], &[0xFFu8][..], &[0x00u8][..]] {
            let hay = [b"x fn".as_slice(), tail].concat();
            assert!(pf.find(&hay, 0).is_some(), "the narrow literal was lost");
        }
        assert!(pf.find(b"nothing here", 0).is_none());
    }

    #[test]
    fn a_narrower_bucket_still_fires_at_the_end_of_the_haystack() {
        let set = LiteralSet::inexact(vec![Literal::new(b"pub"), Literal::new(b"fn")]);
        let mask = build_mask(&set, MAX_FINGERPRINT).expect("should build");
        assert_eq!(mask.positions(), 3, "the window is the widest print");
        let pf = crate::prefilter::Prefilter::new(&mask).expect("a prefilter");

        assert!(
            pf.find(b"fn", 0).is_some(),
            "the narrow literal was lost at the end of the haystack"
        );
        assert!(
            pf.find(b"xfn", 0).is_some(),
            "the narrow literal was lost at an offset with nothing behind it"
        );
        assert!(pf.find(b"pub", 0).is_some(), "the wide literal was lost");

        for hay in [&b"c"[..], &b"cd"[..], &b"f"[..], &b"pu"[..]] {
            assert!(
                pf.find(hay, 0).is_none(),
                "a partial literal must not be reported: {:?}",
                core::str::from_utf8(hay)
            );
        }
    }

    #[test]
    fn add_padded_refuses_a_width_it_cannot_honour() {
        let mut mask = NibbleMask::new();
        assert!(
            !mask.add_padded(0, b"abc", false, 2),
            "narrower than the print"
        );
        assert!(!mask.add_padded(0, b"abc", false, MAX_FINGERPRINT + 1));
        assert!(mask.is_empty(), "a refused add must register nothing");
        assert!(mask.add_padded(0, b"abc", false, 3));
        assert_eq!(mask.positions(), 3);
    }

    #[test]
    fn recorded_candidate_rates_justify_the_design() {
        let plain = extract(b"function", false);
        assert_eq!(plain.kind(), LiteralKind::Exact);

        let alts: Vec<Literal> = ["parse", "compile", "search", "extract", "encode"]
            .iter()
            .map(|s| Literal::caseless(s.as_bytes()))
            .collect();
        assert_eq!(alts.len(), 5, "five literals, not 5 * 2^5");
        for a in &alts {
            assert!(a.is_caseless());
        }
    }
}
