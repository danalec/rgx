// SPDX-License-Identifier: AGPL-3.0-only

//! Byte-oriented regular expression engine ([`ByteRegex`]).
//!
//! Compiles byte patterns into a Thompson NFA executed by a Pike VM, paired with
//! SIMD literal, nibble-mask, and shifted byte-class prefilters. Operates directly
//! on raw `&[u8]` slices without requiring valid UTF-8.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::byteclass::ByteSet;
pub use super::matcher::Matcher;
use super::nfa::{self, Program};
use super::syntax::{self, SyntaxError};
use super::vm;

/// A compiled byte-oriented regular expression.
pub struct ByteRegex {
    prog: Program,
    source: Vec<u8>,
    case_insensitive: bool,
    names: Vec<String>,
    fast: Option<FastLiteral>,
    /// `true` when variable-length repeats make existence confirmation cheaper than span finding.
    boolean_confirm: bool,
    /// `true` when anchored with `^` at the start of a line.
    line_anchored: bool,
    /// `true` when the entire pattern is a single case-sensitive literal.
    whole_literal: bool,
    fixed: Option<super::fixed::Fixed>,
    direct: Option<DirectConfirm>,
    pure_ascii: bool,
}

/// Builds a deciding [`FastScan::Mask`] anchor for `ast`, if supported.
fn mask_anchor(ast: &syntax::Ast) -> Option<FastScan> {
    if crate::ablate_mask() {
        return None;
    }
    let plan = super::required::match_mask(ast)?;
    if !plan.decides {
        return None;
    }
    let branches: Vec<super::scan::MaskBranch> = plan
        .branches
        .iter()
        .map(|b| super::scan::MaskBranch {
            terms: b
                .iter()
                .map(|s| super::scan::MaskTerm {
                    class: s.class,
                    shift: s.at,
                })
                .collect(),
        })
        .collect();
    let mask = super::scan::MatchMask::new(branches, plan.decides)?;
    Some(FastScan::Mask {
        mask: alloc::boxed::Box::new(mask),
        decides: plan.decides,
    })
}

fn offer_mask(anchors: &mut Vec<Anchor>, ast: &syntax::Ast) {
    if let Some(scan) = mask_anchor(ast) {
        anchors.push(Anchor {
            at: 0,
            scan,
            known: true,
        });
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct FastLit {
    bytes: Vec<u8>,
    caseless: bool,
}

/// Compiled prefilter state, candidate anchors, and pre-VM necessary checks.
struct FastLiteral {
    lits: Vec<FastLit>,
    multi_lit: Option<super::scan::MultiLitFinder>,
    scan: FastScan,
    /// `true` when matching the literal at offset 0 is equivalent to matching the pattern.
    exact: bool,
    planned_len: AtomicUsize,
    chosen: AtomicUsize,
    evidence: Evidence,
    anchors: Vec<Anchor>,
    checks: Vec<Check>,
    ranged: Vec<RangedCheck>,
    suffix_checks: Vec<SuffixCheck>,
    confirm_ns: f64,
}

/// Pooled anchor hit counts and sampled byte total across adaptive replans.
struct Evidence {
    hits: Vec<AtomicUsize>,
    sampled: AtomicUsize,
}

impl Evidence {
    fn new(anchors: usize) -> Self {
        Self {
            hits: (0..anchors).map(|_| AtomicUsize::new(0)).collect(),
            sampled: AtomicUsize::new(0),
        }
    }
}

/// Required byte-set membership test over a bounded `[lo, hi]` offset window.
#[derive(Clone, Copy)]
struct RangedCheck {
    lo: usize,
    hi: usize,
    bits: [u64; 4],
}

impl RangedCheck {
    /// Returns `true` if any byte in `line[start + lo ..= min(start + hi, line.len() - 1)]` is in `bits`.
    #[inline]
    fn holds(&self, line: &[u8], start: usize) -> bool {
        let lo = start.saturating_add(self.lo);
        let hi = core::cmp::min(start.saturating_add(self.hi).saturating_add(1), line.len());
        if lo >= hi {
            return false;
        }
        line[lo..hi]
            .iter()
            .any(|&b| (self.bits[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0)
    }
}

const CHECK_SPAN: usize = 4;

/// Required byte-set membership test at a fixed offset from match start.
#[derive(Clone, Copy)]
struct Check {
    off: usize,
    bits: [u64; 4],
}

impl Check {
    #[inline]
    fn holds(&self, line: &[u8], start: usize) -> bool {
        line.get(start + self.off)
            .is_some_and(|&b| (self.bits[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0)
    }
}

/// Required trailing literal check after a variable-length repeat.
#[derive(Clone, PartialEq, Eq, Debug)]
struct SuffixCheck {
    min_offset: usize,
    needle: Vec<u8>,
    caseless: bool,
    dot_all: bool,
}

impl SuffixCheck {
    #[inline]
    fn holds(&self, hay: &[u8], s: usize) -> bool {
        let Some(tail) = hay.get(s + self.min_offset..) else {
            return false;
        };
        if self.needle.is_empty() {
            return true;
        }
        if tail.len() < self.needle.len() {
            return false;
        }
        let tail = if self.dot_all || self.needle.contains(&b'\n') {
            tail
        } else {
            match crate::memchr::memchr(b'\n', tail) {
                Some(nl) => &tail[..nl],
                None => tail,
            }
        };
        if tail.len() < self.needle.len() {
            return false;
        }
        if self.caseless {
            if self.needle.len() == 1 {
                let b = self.needle[0];
                let b_flip = super::literal::ascii_flip(b);
                return crate::memchr::memchr2(b, b_flip, tail).is_some();
            }
            let b0 = self.needle[0];
            let b0_flip = super::literal::ascii_flip(b0);
            let mut at = 0;
            while let Some(idx) = crate::memchr::memchr2(b0, b0_flip, &tail[at..]) {
                let pos = at + idx;
                if let Some(cand) = tail.get(pos..pos + self.needle.len()) {
                    if cand.eq_ignore_ascii_case(&self.needle) {
                        return true;
                    }
                } else {
                    return false;
                }
                at = pos + 1;
            }
            false
        } else {
            if self.needle.len() == 1 {
                return crate::memchr::memchr(self.needle[0], tail).is_some();
            }
            crate::memchr::memmem::find(tail, &self.needle).is_some()
        }
    }
}

/// Direct `Prefix .{min_gap,} Suffix` confirmation bypassing the Pike VM.
#[derive(Clone, Debug)]
struct DirectConfirm {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    min_gap: usize,
    prefix_caseless: bool,
    suffix_caseless: bool,
    dot_all: bool,
    prefix_rare_off: usize,
    suffix_rare_off: usize,
}

#[inline]
fn rarest_byte_offset(needle: &[u8]) -> usize {
    let mut best_off = 0usize;
    let mut best_rank = u8::MAX;
    for (i, &b) in needle.iter().enumerate() {
        let r = crate::frequency::rank(b);
        if i == 0 || r < best_rank {
            best_rank = r;
            best_off = i;
        }
    }
    best_off
}

fn has_assert(ast: &syntax::Ast) -> bool {
    match ast {
        syntax::Ast::Assert(_) => true,
        syntax::Ast::Concat(v) | syntax::Ast::Alt(v) => v.iter().any(has_assert),
        syntax::Ast::Group { node, .. } | syntax::Ast::Repeat { node, .. } => has_assert(node),
        syntax::Ast::Empty | syntax::Ast::Class(_) => false,
    }
}

impl DirectConfirm {
    /// Compile `ast` into a `DirectConfirm` if it matches `Prefix .* Suffix`.
    fn compile(ast: &syntax::Ast, _case_insensitive: bool) -> Option<Self> {
        let mut root = ast;
        while let syntax::Ast::Group { node, .. } = root {
            root = node;
        }
        let syntax::Ast::Concat(items) = root else {
            return None;
        };

        if has_assert(root) {
            return None;
        }

        let mut repeat_idx = None;
        for (i, it) in items.iter().enumerate() {
            if matches!(it, syntax::Ast::Repeat { .. }) {
                if repeat_idx.is_some() {
                    return None;
                }
                repeat_idx = Some(i);
            }
        }
        let rep_idx = repeat_idx?;
        let syntax::Ast::Repeat { node, min, max, .. } = &items[rep_idx] else {
            return None;
        };
        if max.is_some() {
            return None;
        }
        let syntax::Ast::Class(set) = node.as_ref() else {
            return None;
        };
        let dot_all = *set == ByteSet::any();
        let not_nl = *set == ByteSet::any_except_newline();
        if !dot_all && !not_nl {
            return None;
        }

        let prefix_items = &items[..rep_idx];
        let suffix_items = &items[rep_idx + 1..];
        if prefix_items.is_empty() || suffix_items.is_empty() {
            return None;
        }

        let f_pre = super::required::facts(&syntax::Ast::Concat(prefix_items.to_vec()));
        if f_pre.exact_len != Some(f_pre.min_len) || f_pre.min_len == 0 {
            return None;
        }
        let pre_run = super::required::run_from_zero(&f_pre.bytes)?;
        if pre_run.bytes.len() != f_pre.min_len {
            return None;
        }

        let f_suf = super::required::facts(&syntax::Ast::Concat(suffix_items.to_vec()));
        if f_suf.exact_len != Some(f_suf.min_len) || f_suf.min_len == 0 {
            return None;
        }
        let suf_run = super::required::run_from_zero(&f_suf.bytes)?;
        if suf_run.bytes.len() != f_suf.min_len {
            return None;
        }
        if !dot_all && suf_run.bytes.contains(&b'\n') {
            return None;
        }

        let prefix_caseless = pre_run.caseless;
        let prefix_rare_off = rarest_byte_offset(&pre_run.bytes);

        let suffix_caseless = suf_run.caseless;
        let suffix_rare_off = rarest_byte_offset(&suf_run.bytes);

        Some(Self {
            prefix: pre_run.bytes,
            suffix: suf_run.bytes,
            min_gap: *min as usize,
            prefix_caseless,
            suffix_caseless,
            dot_all,
            prefix_rare_off,
            suffix_rare_off,
        })
    }

    #[inline]
    fn confirm(&self, line: &[u8], s: usize) -> bool {
        let Some(pre_end) = s.checked_add(self.prefix.len()) else {
            return false;
        };
        let Some(after_prefix) = line.get(s..pre_end) else {
            return false;
        };
        if self.prefix_caseless {
            if !after_prefix.eq_ignore_ascii_case(&self.prefix) {
                return false;
            }
        } else if after_prefix != self.prefix.as_slice() {
            return false;
        }

        let Some(after_gap) = pre_end.checked_add(self.min_gap) else {
            return false;
        };
        if !self.dot_all && self.min_gap > 0 {
            let Some(gap) = line.get(pre_end..after_gap) else {
                return false;
            };
            if crate::memchr::memchr(b'\n', gap).is_some() {
                return false;
            }
        }
        let Some(tail) = line.get(after_gap..) else {
            return false;
        };

        if self.suffix.is_empty() {
            return true;
        }
        if tail.len() < self.suffix.len() {
            return false;
        }

        let tail = if self.dot_all || self.suffix.contains(&b'\n') {
            tail
        } else {
            match crate::memchr::memchr(b'\n', tail) {
                Some(nl) => &tail[..nl],
                None => tail,
            }
        };
        if tail.len() < self.suffix.len() {
            return false;
        }

        if self.suffix_caseless {
            if self.suffix.len() == 1 {
                let b = self.suffix[0];
                let b_flip = super::literal::ascii_flip(b);
                return crate::memchr::memchr2(b, b_flip, tail).is_some();
            }
            let b0 = self.suffix[0];
            let b0_flip = super::literal::ascii_flip(b0);
            let mut at = 0;
            while let Some(idx) = crate::memchr::memchr2(b0, b0_flip, &tail[at..]) {
                let pos = at + idx;
                if let Some(cand) = tail.get(pos..pos + self.suffix.len()) {
                    if cand.eq_ignore_ascii_case(&self.suffix) {
                        return true;
                    }
                } else {
                    return false;
                }
                at = pos + 1;
            }
            false
        } else if self.suffix.len() == 1 {
            crate::memchr::memchr(self.suffix[0], tail).is_some()
        } else if tail.len() > 256 {
            crate::memchr::memmem::find(tail, &self.suffix).is_some()
        } else {
            let roff = self.suffix_rare_off;
            let rb = self.suffix[roff];
            let end_rare = tail.len() - self.suffix.len() + roff;
            let mut at = roff;
            while at <= end_rare {
                let Some(idx) = crate::memchr::memchr(rb, &tail[at..=end_rare]) else {
                    return false;
                };
                let s = at + idx - roff;
                if tail[s..s + self.suffix.len()] == self.suffix[..] {
                    return true;
                }
                at = at + idx + 1;
            }
            false
        }
    }

    #[inline]
    fn matches_line(&self, line: &[u8]) -> bool {
        let min_line_len = self.prefix.len() + self.min_gap + self.suffix.len();
        if line.len() < min_line_len {
            return false;
        }
        if self.prefix.is_empty() {
            return self.confirm(line, 0);
        }
        let limit = line.len() - self.prefix.len() - self.min_gap - self.suffix.len();
        if !self.prefix_caseless {
            let roff = self.prefix_rare_off;
            let rb = self.prefix[roff];
            let mut at = roff;
            let end = limit + roff;
            while at <= end {
                let Some(idx) = crate::memchr::memchr(rb, &line[at..=end]) else {
                    break;
                };
                let s = at + idx - roff;
                if self.confirm(line, s) {
                    return true;
                }
                at = at + idx + 1;
            }
            return false;
        }
        let p0 = self.prefix[0];
        let p0_flip = super::literal::ascii_flip(p0);
        let mut at = 0;
        while at <= limit {
            let Some(idx) = crate::memchr::memchr2(p0, p0_flip, &line[at..=limit]) else {
                break;
            };
            let s = at + idx;
            if self.confirm(line, s) {
                return true;
            }
            at = s + 1;
        }
        false
    }
}

#[derive(Clone)]
struct Anchor {
    at: usize,
    scan: FastScan,
    /// `false` when the literal follows a variable-length prefix and requires whole-line confirm.
    known: bool,
}

/// Public summary of a candidate prefilter anchor; see [`ByteRegex::anchor_info`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AnchorInfo {
    pub kind: &'static str,
    pub at: usize,
    pub known: bool,
    pub needle: Vec<u8>,
}

fn anchor_info_of(a: &Anchor) -> AnchorInfo {
    let (kind, needle) = match &a.scan {
        FastScan::Byte { .. } => ("byte", Vec::new()),
        FastScan::Byte3 { .. } => ("byte3", Vec::new()),
        FastScan::ByteN { .. } => ("byten", Vec::new()),
        FastScan::Masked(_) => ("masked", Vec::new()),
        FastScan::Mask2 { .. } => ("mask2", Vec::new()),
        FastScan::Mask { decides, .. } => {
            (if *decides { "matchmask" } else { "premask" }, Vec::new())
        }
        FastScan::Sub { needle } => ("sub", needle.clone()),
    };
    AnchorInfo {
        kind,
        at: a.at,
        known: a.known,
        needle,
    }
}

/// Cost-model breakdown for a single anchor on a sampled buffer.
#[derive(Clone, Debug)]
pub struct AnchorCost {
    pub info: AnchorInfo,
    pub density: f64,
    pub ns_per_byte: f64,
    pub confirm_ns: f64,
    pub materialise_ns: f64,
    pub cost: f64,
}

/// SIMD candidate scanner backing an [`Anchor`].
#[derive(Clone)]
enum FastScan {
    Byte {
        a: u8,
        b: u8,
    },
    Byte3 {
        a: u8,
        b: u8,
        c: u8,
    },
    ByteN {
        bytes: [u8; 8],
        count: u8,
    },
    Masked(super::literal::NibbleMask),
    Mask2 {
        mask: super::literal::NibbleMask,
        at: usize,
        checks: Vec<Check>,
    },
    Mask {
        mask: alloc::boxed::Box<super::scan::MatchMask>,
        decides: bool,
    },
    /// Case-sensitive multi-byte substring scan (`>= 2` bytes).
    Sub {
        needle: Vec<u8>,
    },
}

/// Yields all (including overlapping) case-sensitive occurrences of `needle` in `hay`.
fn sub_offsets(hay: &[u8], needle: &[u8]) -> alloc::vec::IntoIter<usize> {
    let mut out: Vec<usize> = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out.into_iter();
    }
    if needle.len() >= 3 {
        super::scan::pair_offsets(needle, hay, &mut out);
        return out.into_iter();
    }
    let finder = crate::memchr::memmem::Finder::new(needle);
    let mut at = 0usize;
    while let Some(i) = finder.find(&hay[at..]) {
        let p = at + i;
        out.push(p);
        at = p + 1;
    }
    out.into_iter()
}

impl FastLiteral {
    fn at(&self, line: &[u8], at: usize) -> bool {
        match &self.scan {
            FastScan::Byte { a, b } => line
                .get(at)
                .is_some_and(|&x| x == *a || (*b != *a && x == *b)),
            FastScan::Byte3 { a, b, c } => {
                line.get(at).is_some_and(|&x| x == *a || x == *b || x == *c)
            }
            FastScan::ByteN { bytes, count } => line
                .get(at)
                .is_some_and(|&x| bytes[..*count as usize].contains(&x)),
            FastScan::Mask2 {
                at: run, checks, ..
            } => at
                .checked_sub(*run)
                .is_some_and(|start| checks.iter().all(|c| c.holds(line, start))),
            FastScan::Sub { needle } => line.get(at..).is_some_and(|tail| tail.starts_with(needle)),
            FastScan::Mask { mask, .. } => mask.holds(line, at),
            FastScan::Masked(_) if self.exact => lit_at(line, at, &self.lits[0]),
            FastScan::Masked(_) => self.lits.iter().any(|l| lit_at(line, at, l)),
        }
    }

    #[inline]
    fn admits(&self, hay: &[u8], s: usize) -> bool {
        self.suffix_checks.iter().all(|sc| sc.holds(hay, s))
            && self.checks.iter().all(|c| c.holds(hay, s))
            && self.ranged.iter().all(|r| r.holds(hay, s))
    }

    fn verify(
        &self,
        prog: &Program,
        fixed: Option<&super::fixed::Fixed>,
        hay: &[u8],
        at: usize,
        p: usize,
        origin: usize,
    ) -> Option<vm::Match> {
        let s = p.checked_sub(origin)?;
        if s < at {
            return None;
        }
        if let Some(fx) = fixed {
            let end = s.checked_add(fx.len())?;
            return fx.confirm(hay, s).then(|| vm::Match {
                start: s,
                end,
                groups: Vec::new(),
            });
        }
        if !self.admits(hay, s) {
            return None;
        }
        vm::find_at(prog, hay, s)
    }

    /// Selects the lowest-cost anchor for `hay`, caching the decision until a
    /// buffer [`REPLAN`] times larger arrives.
    fn plan(&self, hay: &[u8]) -> &Anchor {
        let first = &self.anchors[0];
        if self.anchors.len() == 1 || hay.is_empty() {
            return first;
        }
        let planned = self.planned_len.load(Ordering::Relaxed);
        if planned != 0 && hay.len() < planned.saturating_mul(REPLAN) {
            let i = self.chosen.load(Ordering::Relaxed);
            return &self.anchors[i.min(self.anchors.len() - 1)];
        }
        self.measure(hay)
    }

    #[cold]
    #[inline(never)]
    fn measure(&self, hay: &[u8]) -> &Anchor {
        let chunks = sample_chunks(hay);
        let n = chunks.iter().map(|(a, b)| b - a).sum::<usize>();
        let sampled = self.evidence.sampled.fetch_add(n, Ordering::Relaxed) + n;
        let mut best = 0usize;
        let mut best_score = f64::INFINITY;
        for (i, a) in self.anchors.iter().enumerate() {
            let hits: usize = chunks
                .iter()
                .map(|&(lo, hi)| a.scan.count_in(&hay[lo..hi]))
                .sum();
            let pooled = self.evidence.hits[i].fetch_add(hits, Ordering::Relaxed) + hits;
            let score = a.cost(pooled as f64 / sampled as f64, self.confirm_ns);
            if score < best_score {
                best_score = score;
                best = i;
            }
        }
        self.planned_len.fetch_max(hay.len(), Ordering::Relaxed);
        self.chosen.store(best, Ordering::Relaxed);
        &self.anchors[best]
    }
}

/// Buffer growth factor triggering anchor density re-sampling.
pub const REPLAN: usize = 4;

impl Check {
    fn new(entry: &super::required::Entry) -> Option<Self> {
        if entry.alts.is_empty() {
            return None;
        }
        let mut bits = [0u64; 4];
        for b in &entry.alts {
            bits[usize::from(*b >> 6)] |= 1 << (*b & 63);
            if entry.caseless {
                let other = super::literal::ascii_flip(*b);
                bits[usize::from(other >> 6)] |= 1 << (other & 63);
            }
        }
        Some(Self {
            off: entry.at,
            bits,
        })
    }
}

impl RangedCheck {
    fn new(run: &super::required::MinRun) -> Option<Self> {
        if run.alts.is_empty() {
            return None;
        }
        let (lo, hi) = run.bounded()?;
        if lo == hi {
            return None;
        }
        if hi - lo + 1 > CHECK_SPAN {
            return None;
        }
        let mut bits = [0u64; 4];
        for b in &run.alts {
            bits[usize::from(*b >> 6)] |= 1 << (*b & 63);
            if run.caseless {
                let other = super::literal::ascii_flip(*b);
                bits[usize::from(other >> 6)] |= 1 << (other & 63);
            }
        }
        Some(Self { lo, hi, bits })
    }
}

fn runs(skeleton: &[super::required::Entry]) -> Vec<Vec<&super::required::Entry>> {
    let mut out: Vec<Vec<&super::required::Entry>> = Vec::new();
    for e in skeleton {
        match out.last_mut() {
            Some(last) if last.last().is_some_and(|p| p.at + 1 == e.at) => last.push(e),
            _ => out.push(alloc::vec![e]),
        }
    }
    out
}

const SAMPLE_CHUNKS: usize = 16;
const SAMPLE_CHUNK: usize = 512;

/// Returns 16 evenly spaced 512-byte sample windows across `hay`.
fn sample_chunks(hay: &[u8]) -> [(usize, usize); SAMPLE_CHUNKS] {
    let n = hay.len();
    let mut out = [(0, 0); SAMPLE_CHUNKS];
    let step = n.saturating_sub(SAMPLE_CHUNK) / (SAMPLE_CHUNKS - 1);
    for (i, slot) in out.iter_mut().enumerate() {
        let lo = core::cmp::min(i * step, n);
        *slot = (lo, core::cmp::min(lo + SAMPLE_CHUNK, n));
    }
    out
}

/// Sampling strategy for [`ByteRegex::anchor_costs_sampled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sampling {
    Spread16,
    Spread32,
    Spread64,
    Prefix8k,
    Whole,
    TwoScaleMin,
}

/// Returns byte ranges in `hay` corresponding to `how`.
pub fn sample_windows(hay: &[u8], how: Sampling) -> Vec<(usize, usize)> {
    let spread = |n: usize, window: usize| -> Vec<(usize, usize)> {
        let mut out = Vec::with_capacity(n);
        let step = hay.len().saturating_sub(window) / (n - 1);
        for i in 0..n {
            let lo = core::cmp::min(i * step, hay.len());
            out.push((lo, core::cmp::min(lo + window, hay.len())));
        }
        out
    };
    match how {
        Sampling::Spread16 => sample_chunks(hay).to_vec(),
        Sampling::Spread32 => spread(32, SAMPLE_CHUNK),
        Sampling::Spread64 => spread(64, SAMPLE_CHUNK),
        Sampling::Prefix8k => {
            let hi = core::cmp::min(hay.len(), 16 * SAMPLE_CHUNK);
            if hi == 0 {
                Vec::new()
            } else {
                alloc::vec![(0, hi)]
            }
        }
        Sampling::Whole => {
            if hay.is_empty() {
                Vec::new()
            } else {
                alloc::vec![(0, hay.len())]
            }
        }
        Sampling::TwoScaleMin => spread(64, 128),
    }
}

const CONFIRM_NS: f64 = 8.0;
const TAILED_CONFIRM_NS: f64 = 250.0;
const MASK_CONFIRM_NS: f64 = 8.0;
const MATERIALISE_NS: f64 = 4.0;
const UNKNOWN_ORIGIN_NS: f64 = 0.15;

fn scan_for_set(alts: &[u8], caseless: bool) -> Option<FastScan> {
    let mut alts = alts.to_vec();
    if caseless {
        let partners: Vec<u8> = alts
            .iter()
            .map(|b| super::literal::ascii_flip(*b))
            .collect();
        alts.extend(partners);
    }
    alts.sort_unstable();
    alts.dedup();
    match alts.as_slice() {
        [] => None,
        [a] => Some(FastScan::Byte { a: *a, b: *a }),
        [a, b] => Some(FastScan::Byte { a: *a, b: *b }),
        [a, b, c] => Some(FastScan::Byte3 {
            a: *a,
            b: *b,
            c: *c,
        }),
        bytes => run_mask(&[bytes.to_vec()]),
    }
}

fn run_mask(sets: &[Vec<u8>]) -> Option<FastScan> {
    if sets.is_empty() {
        return None;
    }
    let sets = &sets[..sets.len().min(super::literal::MAX_FINGERPRINT)];
    let borrowed: Vec<&[u8]> = sets.iter().map(|s| s.as_slice()).collect();
    let mut mask = super::literal::NibbleMask::new();
    if !mask.add_alternatives(0, &borrowed, false) {
        return None;
    }
    let checks = sets
        .iter()
        .enumerate()
        .map(|(i, set)| {
            let mut bits = [0u64; 4];
            for b in set.iter() {
                bits[usize::from(*b >> 6)] |= 1 << (*b & 63);
            }
            Check { off: i, bits }
        })
        .collect();
    Some(FastScan::Mask2 {
        mask,
        at: 0,
        checks,
    })
}

fn starts_line_anchored(ast: &syntax::Ast) -> bool {
    match ast {
        syntax::Ast::Concat(v) => matches!(
            v.first(),
            Some(syntax::Ast::Assert(
                syntax::Assert::StartText | syntax::Assert::StartLine
            ))
        ),
        _ => false,
    }
}

fn has_variable_repeat(ast: &syntax::Ast) -> bool {
    match ast {
        syntax::Ast::Repeat { node, min, max, .. } => {
            *max != Some(*min) || has_variable_repeat(node)
        }
        syntax::Ast::Concat(items) | syntax::Ast::Alt(items) => {
            items.iter().any(has_variable_repeat)
        }
        syntax::Ast::Group { node, .. } => has_variable_repeat(node),
        syntax::Ast::Class(_) | syntax::Ast::Empty | syntax::Ast::Assert(_) => false,
    }
}

impl FastScan {
    fn count_in(&self, hay: &[u8]) -> usize {
        match self {
            FastScan::Byte { a, b } if a == b => crate::memchr::memchr_iter(*a, hay).count(),
            FastScan::Byte { a, b } => crate::memchr::memchr2_iter(*a, *b, hay).count(),
            FastScan::Byte3 { a, b, c } => crate::memchr::memchr3_iter(*a, *b, *c, hay).count(),
            FastScan::ByteN { bytes, count } => {
                let set = &bytes[..*count as usize];
                hay.iter().filter(|b| set.contains(b)).count()
            }
            FastScan::Masked(m) | FastScan::Mask2 { mask: m, .. } => {
                super::scan::candidates_count(m, hay)
            }
            FastScan::Mask { mask, .. } => {
                let mut n = 0usize;
                for blk in hay.chunks(64 * 1024) {
                    let mut m = super::scan::BitMap::new();
                    mask.match_bits(blk, &mut m);
                    n += m.count_set(0, blk.len()) as usize;
                }
                n
            }
            FastScan::Sub { needle } => sub_offsets(hay, needle).count(),
        }
    }

    fn ns_per_byte(&self) -> f64 {
        match self {
            FastScan::Byte { a, b } if a == b => 0.02,
            FastScan::Byte { .. } => 0.03,
            FastScan::Byte3 { .. } => 0.05,
            FastScan::ByteN { .. } => 0.05,
            FastScan::Masked(_) => 0.05,
            FastScan::Mask2 { .. } => 0.05,
            FastScan::Sub { .. } => 0.03,
            FastScan::Mask { mask, .. } => {
                const PER_BYTE: f64 = 0.015;
                const PER_CLASS: f64 = 0.025;
                let mut singles = 0.0;
                let mut classes = 0.0;
                for b in mask.branches() {
                    for (_, c) in b {
                        if c.sole().is_some() {
                            singles += 1.0;
                        } else {
                            classes += 1.0;
                        }
                    }
                }
                0.030 + PER_BYTE * singles + PER_CLASS * classes
            }
        }
    }

    fn materialises(&self) -> bool {
        matches!(
            self,
            FastScan::Masked(_) | FastScan::Mask2 { .. } | FastScan::Sub { .. }
        )
    }
}

impl Anchor {
    fn cost(&self, density: f64, confirm_ns: f64) -> f64 {
        if !self.known {
            return UNKNOWN_ORIGIN_NS;
        }
        if let FastScan::Mask { mask, decides } = &self.scan
            && *decides
            && mask.width() == 1
        {
            return self.scan.ns_per_byte();
        }
        let confirm_ns = self.effective_confirm(confirm_ns);
        let mut c = self.scan.ns_per_byte() + density * confirm_ns;
        if self.scan.materialises() {
            c += density * MATERIALISE_NS;
        }
        c
    }

    fn effective_confirm(&self, confirm_ns: f64) -> f64 {
        match &self.scan {
            FastScan::Mask { .. } => MASK_CONFIRM_NS,
            _ => confirm_ns,
        }
    }
}

enum Offsets<'h> {
    Byte(crate::memchr::Memchr<'h>, usize),
    Byte2(crate::memchr::Memchr2<'h>, usize),
    Byte3(crate::memchr::Memchr3<'h>, usize),
    Masked(alloc::vec::IntoIter<usize>),
}

impl Iterator for Offsets<'_> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        match self {
            Offsets::Byte(it, base) => it.next().map(|i| *base + i),
            Offsets::Byte2(it, base) => it.next().map(|i| *base + i),
            Offsets::Byte3(it, base) => it.next().map(|i| *base + i),
            Offsets::Masked(it) => it.next(),
        }
    }
}

/// Whether `lit`'s bytes sit at `at` in `line`.
fn lit_at(line: &[u8], at: usize, lit: &FastLit) -> bool {
    let Some(win) = line.get(at..at.saturating_add(lit.bytes.len())) else {
        return false;
    };
    win.iter().zip(lit.bytes.iter()).all(|(&a, &b)| {
        if lit.caseless {
            a.eq_ignore_ascii_case(&b)
        } else {
            a == b
        }
    })
}

impl ByteRegex {
    /// Compiles a byte pattern with default flags.
    pub fn new(pattern: &[u8]) -> Result<Self, SyntaxError> {
        Self::new_flags(pattern, false)
    }

    /// Compiles `pattern` with optional case-insensitive matching (`-i`).
    pub fn new_flags(pattern: &[u8], case_insensitive: bool) -> Result<Self, SyntaxError> {
        Self::new_multiline(pattern, case_insensitive, false)
    }

    /// Compiles `pattern` with builder-level `case_insensitive` (`-i`) and `dot_all` (`-U`).
    pub fn new_multiline(
        pattern: &[u8],
        case_insensitive: bool,
        dot_all: bool,
    ) -> Result<Self, SyntaxError> {
        let flags = syntax::Flags {
            case_insensitive,
            dot_all,
            ..syntax::Flags::default()
        };
        let parsed = syntax::parse_with(pattern, flags)?;
        let prog = nfa::try_compile(&parsed.ast, parsed.groups)?;
        let (fast, whole_literal) = Self::fast_literal(pattern, &parsed.ast, case_insensitive);
        let direct = DirectConfirm::compile(&parsed.ast, case_insensitive);
        let pure_ascii = parsed.pure_ascii && !case_insensitive;
        Ok(Self {
            prog,
            source: pattern.to_vec(),
            names: parsed.names,
            case_insensitive,
            fast,
            whole_literal,
            boolean_confirm: has_variable_repeat(&parsed.ast),
            line_anchored: starts_line_anchored(&parsed.ast),
            fixed: super::fixed::Fixed::compile(&parsed.ast),
            direct,
            pure_ascii,
        })
    }

    fn fast_literal(
        pattern: &[u8],
        ast: &syntax::Ast,
        caseless: bool,
    ) -> (Option<FastLiteral>, bool) {
        if let Some((fast, whole)) = Self::whole_pattern_literal(pattern, caseless) {
            return (Some(fast), whole);
        }
        if let Some(fast) = Self::whole_pattern_byte_alternation(ast, caseless) {
            return (Some(fast), false);
        }
        (Self::required_prefilter(ast), false)
    }

    fn whole_pattern_byte_alternation(ast: &syntax::Ast, caseless: bool) -> Option<FastLiteral> {
        if caseless {
            return None;
        }
        let syntax::Ast::Alt(branches) = ast else {
            return None;
        };
        if !(2..=8).contains(&branches.len()) {
            return None;
        }
        let mut bytes = Vec::with_capacity(branches.len());
        for b in branches {
            let syntax::Ast::Class(set) = b else {
                return None;
            };
            let mut members = set.iter();
            let first = members.next()?;
            if members.next().is_some() {
                return None;
            }
            bytes.push(first);
        }
        let scan = match bytes.len() {
            2 => FastScan::Byte {
                a: bytes[0],
                b: bytes[1],
            },
            3 => FastScan::Byte3 {
                a: bytes[0],
                b: bytes[1],
                c: bytes[2],
            },
            n => {
                let mut arr = [0u8; 8];
                arr[..n].copy_from_slice(&bytes[..n]);
                FastScan::ByteN {
                    bytes: arr,
                    count: n as u8,
                }
            }
        };
        let mut anchors = alloc::vec![Anchor {
            at: 0,
            scan: scan.clone(),
            known: true,
        }];
        offer_mask(&mut anchors, ast);
        Some(FastLiteral {
            lits: bytes
                .iter()
                .map(|&b| FastLit {
                    bytes: alloc::vec![b],
                    caseless: false,
                })
                .collect(),
            multi_lit: None,
            scan,
            exact: true,
            planned_len: AtomicUsize::new(0),
            chosen: AtomicUsize::new(0),
            evidence: Evidence::new(anchors.len()),
            anchors,
            checks: Vec::new(),
            ranged: Vec::new(),
            suffix_checks: Vec::new(),
            confirm_ns: CONFIRM_NS,
        })
    }

    fn whole_pattern_literal(pattern: &[u8], caseless: bool) -> Option<(FastLiteral, bool)> {
        if pattern.len() == 1 && !caseless && !super::literal::is_meta(pattern[0]) {
            let b = pattern[0];
            return Some((
                FastLiteral {
                    lits: vec![FastLit {
                        bytes: vec![b],
                        caseless: false,
                    }],
                    multi_lit: None,
                    scan: FastScan::Byte { a: b, b },
                    exact: true,
                    planned_len: AtomicUsize::new(0),
                    chosen: AtomicUsize::new(0),
                    evidence: Evidence::new(1),
                    anchors: alloc::vec![Anchor {
                        at: 0,
                        scan: FastScan::Byte { a: b, b },
                        known: true,
                    }],
                    checks: Vec::new(),
                    ranged: Vec::new(),
                    suffix_checks: Vec::new(),
                    confirm_ns: CONFIRM_NS,
                },
                true,
            ));
        }
        let set = super::literal::extract(pattern, caseless);
        if set.kind() != super::literal::LiteralKind::Exact {
            return None;
        }
        let lits = set.literals();
        let fast: Vec<FastLit> = lits
            .iter()
            .map(|l| FastLit {
                bytes: l.bytes().to_vec(),
                caseless: l.is_caseless(),
            })
            .collect();
        let build = |scan: FastScan| FastLiteral {
            lits: fast,
            multi_lit: None,
            scan: scan.clone(),
            exact: true,
            planned_len: AtomicUsize::new(0),
            chosen: AtomicUsize::new(0),
            evidence: Evidence::new(1),
            anchors: alloc::vec![Anchor {
                at: 0,
                scan,
                known: true,
            }],
            checks: Vec::new(),
            ranged: Vec::new(),
            suffix_checks: Vec::new(),
            confirm_ns: CONFIRM_NS,
        };
        if !caseless && (2..=8).contains(&lits.len()) && lits.iter().all(|l| l.bytes().len() == 1) {
            let scan = match lits.len() {
                2 => FastScan::Byte {
                    a: lits[0].bytes()[0],
                    b: lits[1].bytes()[0],
                },
                3 => FastScan::Byte3 {
                    a: lits[0].bytes()[0],
                    b: lits[1].bytes()[0],
                    c: lits[2].bytes()[0],
                },
                n => {
                    let mut arr = [0u8; 8];
                    for (slot, lit) in arr.iter_mut().zip(lits.iter()) {
                        *slot = lit.bytes()[0];
                    }
                    let _ = n;
                    FastScan::ByteN {
                        bytes: arr,
                        count: lits.len() as u8,
                    }
                }
            };
            return Some((build(scan), false));
        }
        if lits.len() != 1 {
            return None;
        }
        if !caseless && lits[0].bytes().len() >= 2 {
            return Some((
                build(FastScan::Sub {
                    needle: lits[0].bytes().to_vec(),
                }),
                true,
            ));
        }
        let mask = super::literal::build_mask(&set, super::literal::MAX_FINGERPRINT)?;
        Some((build(FastScan::Masked(mask)), true))
    }

    fn required_prefilter(ast: &syntax::Ast) -> Option<FastLiteral> {
        use super::required::Prefilter;
        let pre = super::required::required(ast);
        let whole: Option<(usize, Vec<u8>, bool)> = match &pre {
            Prefilter::One(r) => Some((r.at, r.bytes.clone(), r.caseless)),
            _ => None,
        };
        let (at, lits) = match pre {
            Prefilter::None => (0, Vec::new()),
            Prefilter::One(r) => (r.at, vec![r]),
            Prefilter::Alt(a) => (a.at, a.lits),
        };
        let lits: Vec<FastLit> = lits
            .into_iter()
            .map(|r| FastLit {
                bytes: r.bytes,
                caseless: r.caseless,
            })
            .collect();
        let mut anchors: Vec<Anchor> = match Self::scan_for(&lits) {
            Some(scan) if !lits.is_empty() => alloc::vec![Anchor {
                at,
                scan,
                known: true,
            }],
            _ => Vec::new(),
        };
        let skeleton = super::required::skeleton(ast);
        for run in runs(&skeleton) {
            if run.iter().all(|e| e.alts.len() == 1) {
                continue;
            }
            if run.len() == 1 {
                if let Some(scan) = scan_for_set(&run[0].alts, run[0].caseless) {
                    anchors.push(Anchor {
                        at: run[0].at,
                        scan,
                        known: true,
                    });
                }
                continue;
            }
            let sets: Vec<Vec<u8>> = run
                .iter()
                .map(|e| {
                    let mut v = e.alts.clone();
                    if e.caseless {
                        let p: Vec<u8> = v.iter().map(|b| super::literal::ascii_flip(*b)).collect();
                        v.extend(p);
                    }
                    v
                })
                .collect();
            let Some(FastScan::Mask2 {
                mask, checks: rc, ..
            }) = run_mask(&sets)
            else {
                continue;
            };
            let first = run[0].at;
            anchors.push(Anchor {
                at: first,
                scan: FastScan::Mask2 {
                    mask,
                    at: first,
                    checks: rc,
                },
                known: true,
            });
        }
        let checks = if anchors.len() > 1 {
            skeleton.iter().filter_map(Check::new).collect()
        } else {
            Vec::new()
        };
        let ranged = super::required::min_runs(ast)
            .iter()
            .filter_map(RangedCheck::new)
            .collect();
        let suffix_checks = super::required::trailing_literals(ast)
            .into_iter()
            .map(|sl| SuffixCheck {
                min_offset: sl.min_offset,
                needle: sl.bytes,
                caseless: sl.caseless,
                dot_all: sl.dot_all,
            })
            .collect();
        // Case-sensitive known-offset substring scan (`FastScan::Sub` does not case-fold).
        if let Some((rat, needle, false)) = whole
            && needle.len() >= 2
            && needle.len() <= super::required::MAX_LITERAL
        {
            anchors.push(Anchor {
                at: rat,
                scan: FastScan::Sub { needle },
                known: true,
            });
        }
        // Unknown-offset required literal (`>= 2` case-sensitive bytes, when not already covered by a known anchor).
        if let Some(r) = super::required::anywhere(ast)
            && r.bytes.len() >= 2
            && !r.caseless
            && !anchors.iter().any(|a| {
                a.known && matches!(&a.scan, FastScan::Sub { needle } if *needle == r.bytes)
            })
        {
            anchors.push(Anchor {
                at: 0,
                scan: FastScan::Sub { needle: r.bytes },
                known: false,
            });
        }
        if let Some(scan) = mask_anchor(ast) {
            anchors.push(Anchor {
                at: 0,
                scan,
                known: true,
            });
        }
        anchors.dedup_by(|a, b| a.at == b.at && Self::same_scan(&a.scan, &b.scan));
        if anchors.is_empty() {
            return None;
        }
        let scan = anchors[0].scan.clone();
        let multi_lit = if (2..=3).contains(&lits.len())
            && lits.iter().all(|l| !l.caseless && l.bytes.len() >= 2)
            && anchors
                .iter()
                .any(|a| matches!(a.scan, FastScan::Masked(_)))
        {
            let refs: Vec<&[u8]> = lits.iter().map(|l| l.bytes.as_slice()).collect();
            super::scan::MultiLitFinder::new(&refs)
        } else {
            None
        };
        Some(FastLiteral {
            lits,
            multi_lit,
            scan,
            exact: false,
            evidence: Evidence::new(anchors.len()),
            anchors,
            checks,
            ranged,
            suffix_checks,
            confirm_ns: if has_variable_repeat(ast) {
                TAILED_CONFIRM_NS
            } else {
                CONFIRM_NS
            },
            planned_len: AtomicUsize::new(0),
            chosen: AtomicUsize::new(0),
        })
    }

    fn scan_for(lits: &[FastLit]) -> Option<FastScan> {
        if lits.len() == 1 && lits[0].bytes.len() == 1 {
            return Some(FastScan::Byte {
                a: lits[0].bytes[0],
                b: if lits[0].caseless {
                    super::literal::ascii_flip(lits[0].bytes[0])
                } else {
                    lits[0].bytes[0]
                },
            });
        }
        if lits.len() == 2 && lits.iter().all(|l| l.bytes.len() == 1) {
            return Some(FastScan::Byte {
                a: lits[0].bytes[0],
                b: lits[1].bytes[0],
            });
        }
        if lits.len() == 3 && lits.iter().all(|l| l.bytes.len() == 1) {
            return Some(FastScan::Byte3 {
                a: lits[0].bytes[0],
                b: lits[1].bytes[0],
                c: lits[2].bytes[0],
            });
        }
        if lits.len() <= super::literal::MAX_BUCKETS
            && lits
                .iter()
                .all(|l| l.bytes.len() >= super::literal::MIN_FINGERPRINT)
        {
            let set = super::literal::LiteralSet::inexact(
                lits.iter()
                    .map(|l| {
                        if l.caseless {
                            super::literal::Literal::caseless(&l.bytes)
                        } else {
                            super::literal::Literal::new(&l.bytes)
                        }
                    })
                    .collect(),
            );
            let mask = super::literal::build_mask(&set, super::literal::MAX_FINGERPRINT)?;
            return Some(FastScan::Masked(mask));
        }
        None
    }

    fn same_scan(a: &FastScan, b: &FastScan) -> bool {
        match (a, b) {
            (FastScan::Byte { a: x1, b: x2 }, FastScan::Byte { a: y1, b: y2 }) => {
                x1 == y1 && x2 == y2
            }
            (
                FastScan::Byte3 {
                    a: x1,
                    b: x2,
                    c: x3,
                },
                FastScan::Byte3 {
                    a: y1,
                    b: y2,
                    c: y3,
                },
            ) => x1 == y1 && x2 == y2 && x3 == y3,
            (FastScan::Sub { needle: n1 }, FastScan::Sub { needle: n2 }) => n1 == n2,
            _ => false,
        }
    }

    /// Compiles a UTF-8 pattern string.
    pub fn new_str(pattern: &str) -> Result<Self, SyntaxError> {
        Self::new(pattern.as_bytes())
    }

    /// Returns the raw pattern bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.source
    }

    /// Returns `true` if compiled with case-insensitive matching.
    pub fn is_case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    /// Returns `true` if the entire pattern is a single case-sensitive literal.
    pub fn has_fast_literal(&self) -> bool {
        self.whole_literal
    }

    /// Returns `true` if all AST leaves accept only ASCII bytes (`< 128`) without Unicode word boundaries or case folding.
    pub fn is_pure_ascii(&self) -> bool {
        self.pure_ascii && !self.case_insensitive
    }

    /// Returns `true` if the pattern has a required case-sensitive ASCII prefilter literal.
    pub fn has_pure_ascii_prefilter(&self) -> bool {
        if self.case_insensitive {
            return false;
        }
        let Some(fast) = &self.fast else {
            return false;
        };
        !fast.lits.is_empty()
            && fast
                .lits
                .iter()
                .all(|l| !l.caseless && !l.bytes.is_empty() && l.bytes.iter().all(|&b| b < 128))
    }

    /// Returns `true` if any required-byte or mask prefilter was extracted.
    pub fn has_prefilter(&self) -> bool {
        self.fast.is_some()
    }

    /// Returns `true` if the primary prefilter anchor is a single case-sensitive byte.
    pub fn has_single_byte_prefilter(&self) -> bool {
        let Some(fast) = &self.fast else { return false };
        match fast.anchors[0].scan {
            FastScan::Byte { a, b } => a == b,
            _ => false,
        }
    }

    /// Appends candidate literal offsets for `hay` to `out` and returns the chosen [`Origin`](super::searcher::Origin).
    pub fn fast_candidates_with_origin(
        &self,
        hay: &[u8],
        out: &mut Vec<usize>,
    ) -> super::searcher::Origin {
        let Some(fast) = &self.fast else {
            return super::searcher::Origin::Fixed(0);
        };
        let anchor = fast.plan(hay);
        Self::collect_scan_offsets(&anchor.scan, hay, out);
        if anchor.known {
            super::searcher::Origin::Fixed(anchor.at)
        } else {
            super::searcher::Origin::Unknown
        }
    }

    /// Appends candidate literal offsets for `hay` to `out`.
    pub fn fast_candidates(&self, hay: &[u8], out: &mut Vec<usize>) {
        let Some(fast) = &self.fast else { return };
        Self::collect_scan_offsets(&fast.plan(hay).scan, hay, out);
    }

    fn collect_scan_offsets(scan: &FastScan, hay: &[u8], out: &mut Vec<usize>) {
        match scan {
            FastScan::Byte { a, b } if a == b => out.extend(crate::memchr::memchr_iter(*a, hay)),
            FastScan::Byte { a, b } => out.extend(crate::memchr::memchr2_iter(*a, *b, hay)),
            FastScan::Byte3 { a, b, c } => out.extend(crate::memchr::memchr3_iter(*a, *b, *c, hay)),
            FastScan::ByteN { bytes, count } => {
                let set = &bytes[..*count as usize];
                out.extend(
                    hay.iter()
                        .enumerate()
                        .filter_map(|(i, b)| set.contains(b).then_some(i)),
                );
            }
            FastScan::Masked(mask) | FastScan::Mask2 { mask, .. } => {
                super::scan::candidates_append(mask, hay, out);
            }
            FastScan::Mask { mask, .. } => {
                let mut bits = super::scan::BitMap::new();
                mask.match_bits(hay, &mut bits);
                bits.append_offsets(out);
            }
            FastScan::Sub { needle } => out.extend(sub_offsets(hay, needle)),
        }
    }

    /// Returns the number of candidate prefilter anchors compiled for this pattern.
    pub fn anchor_count(&self) -> usize {
        self.fast.as_ref().map_or(0, |f| f.anchors.len())
    }

    /// Returns descriptions of all compiled prefilter anchors.
    #[must_use]
    pub fn anchor_info(&self) -> alloc::vec::Vec<AnchorInfo> {
        self.fast
            .as_ref()
            .map(|f| f.anchors.iter().map(anchor_info_of).collect())
            .unwrap_or_default()
    }

    /// Returns the anchor selected by the cost model for `hay`.
    #[must_use]
    pub fn chosen_anchor(&self, hay: &[u8]) -> Option<AnchorInfo> {
        self.fast.as_ref().map(|f| anchor_info_of(f.plan(hay)))
    }

    /// Evaluates cost-model rows for every anchor on `hay` using [`Sampling::Spread16`].
    #[must_use]
    pub fn anchor_costs(&self, hay: &[u8]) -> Vec<AnchorCost> {
        self.anchor_costs_sampled(hay, Sampling::Spread16)
    }

    /// Evaluates cost-model rows for every anchor on `hay` using `how`.
    #[must_use]
    pub fn anchor_costs_sampled(&self, hay: &[u8], how: Sampling) -> Vec<AnchorCost> {
        let Some(fast) = &self.fast else {
            return Vec::new();
        };
        let density_of = |a: &Anchor, chunks: &[(usize, usize)]| -> f64 {
            let n: usize = chunks.iter().map(|(a, b)| b - a).sum();
            if n == 0 {
                return 0.0;
            }
            let hits: usize = chunks
                .iter()
                .map(|&(lo, hi)| a.scan.count_in(&hay[lo..hi]))
                .sum();
            hits as f64 / n as f64
        };
        let coarse =
            (how == Sampling::TwoScaleMin).then(|| sample_windows(hay, Sampling::Spread16));
        let chunks = sample_windows(hay, how);
        fast.anchors
            .iter()
            .map(|a| {
                let mut density = density_of(a, &chunks);
                if let Some(coarse) = &coarse {
                    density = density.min(density_of(a, coarse));
                }
                AnchorCost {
                    info: anchor_info_of(a),
                    density,
                    ns_per_byte: a.scan.ns_per_byte(),
                    confirm_ns: a.effective_confirm(fast.confirm_ns),
                    materialise_ns: if a.scan.materialises() {
                        MATERIALISE_NS
                    } else {
                        0.0
                    },
                    cost: a.cost(density, fast.confirm_ns),
                }
            })
            .collect()
    }

    /// Evaluates cost-model rows for caller-supplied per-anchor `densities`.
    #[must_use]
    pub fn anchor_costs_at(&self, densities: &[f64]) -> Vec<AnchorCost> {
        let Some(fast) = &self.fast else {
            return Vec::new();
        };
        fast.anchors
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let density = densities
                    .get(i)
                    .copied()
                    .filter(|d| d.is_finite())
                    .unwrap_or(f64::INFINITY);
                AnchorCost {
                    info: anchor_info_of(a),
                    density,
                    ns_per_byte: a.scan.ns_per_byte(),
                    confirm_ns: a.effective_confirm(fast.confirm_ns),
                    materialise_ns: if a.scan.materialises() {
                        MATERIALISE_NS
                    } else {
                        0.0
                    },
                    cost: if density.is_finite() {
                        a.cost(density, fast.confirm_ns)
                    } else {
                        f64::INFINITY
                    },
                }
            })
            .collect()
    }

    /// Computes exact hit densities across all of `hay` for every anchor.
    #[must_use]
    pub fn anchor_densities(&self, hay: &[u8]) -> Vec<f64> {
        let Some(fast) = &self.fast else {
            return Vec::new();
        };
        if hay.is_empty() {
            return alloc::vec![0.0; fast.anchors.len()];
        }
        let n = hay.len() as f64;
        fast.anchors
            .iter()
            .map(|a| a.scan.count_in(hay) as f64 / n)
            .collect()
    }

    /// Counts exact hit totals across all of `hay` for every anchor.
    #[must_use]
    pub fn anchor_hits(&self, hay: &[u8]) -> Vec<usize> {
        let Some(fast) = &self.fast else {
            return Vec::new();
        };
        fast.anchors.iter().map(|a| a.scan.count_in(hay)).collect()
    }

    /// Returns `(hits, sampled_bytes)` per anchor on `hay` under `how`.
    #[must_use]
    pub fn anchor_hits_sampled(&self, hay: &[u8], how: Sampling) -> Vec<(usize, usize)> {
        let Some(fast) = &self.fast else {
            return Vec::new();
        };
        let density = |a: &Anchor, chunks: &[(usize, usize)]| -> (usize, usize) {
            let n: usize = chunks.iter().map(|(a, b)| b - a).sum();
            if n == 0 {
                return (0, 0);
            }
            let h: usize = chunks
                .iter()
                .map(|&(lo, hi)| a.scan.count_in(&hay[lo..hi]))
                .sum();
            (h, n)
        };
        let coarse =
            (how == Sampling::TwoScaleMin).then(|| sample_windows(hay, Sampling::Spread16));
        let chunks = sample_windows(hay, how);
        fast.anchors
            .iter()
            .map(|a| {
                let (h, n) = density(a, &chunks);
                match &coarse {
                    Some(coarse) => {
                        let (hc, nc) = density(a, coarse);
                        (core::cmp::min(h * nc / n.max(1), hc), n)
                    }
                    None => (h, n),
                }
            })
            .collect()
    }

    /// Returns the per-candidate confirmation price (in ns) assigned by the cost model.
    #[must_use]
    pub fn confirm_price(&self) -> f64 {
        self.fast.as_ref().map_or(0.0, |f| f.confirm_ns)
    }

    /// Returns the [`Origin`](super::searcher::Origin) of the anchor chosen for `hay`.
    #[must_use]
    pub fn anchor_for(&self, hay: &[u8]) -> super::searcher::Origin {
        self.fast
            .as_ref()
            .map_or(super::searcher::Origin::Fixed(0), |f| {
                let a = f.plan(hay);
                if a.known {
                    super::searcher::Origin::Fixed(a.at)
                } else {
                    super::searcher::Origin::Unknown
                }
            })
    }

    /// Returns an on-demand lazy candidate stream when the chosen anchor is a 1–3 byte scan.
    pub fn fast_candidates_lazy<'a>(
        &'a self,
        hay: &'a [u8],
    ) -> Option<super::searcher::Candidates<'a>> {
        let fast = self.fast.as_ref()?;
        let anchor = fast.plan(hay);
        let set = match &anchor.scan {
            FastScan::Byte { a, b } => super::searcher::ByteSet::of(*a, *b),
            FastScan::Byte3 { a, b, c } => super::searcher::ByteSet::Three(*a, *b, *c),
            FastScan::ByteN { .. } => return None,
            FastScan::Masked(_) | FastScan::Mask2 { .. } | FastScan::Sub { .. } => return None,
            FastScan::Mask { .. } => return None,
        };
        Some(
            super::searcher::Candidates::of_set(hay, set).with_origin(if anchor.known {
                super::searcher::Origin::Fixed(anchor.at)
            } else {
                super::searcher::Origin::Unknown
            }),
        )
    }

    fn stream<'a>(
        &'a self,
        hay: &'a [u8],
        out: &'a mut alloc::vec::Vec<usize>,
    ) -> super::searcher::Candidates<'a> {
        let Some(fast) = &self.fast else {
            return super::searcher::Candidates::every(hay.len());
        };
        // `MatchMask` is only profitable via `map_candidates`; substitute a non-mask anchor on list streams.
        let chosen = fast.plan(hay);
        let mut anchor = chosen;
        if matches!(anchor.scan, FastScan::Mask { .. }) {
            match fast
                .anchors
                .iter()
                .find(|a| !matches!(a.scan, FastScan::Mask { .. }))
            {
                Some(a) => anchor = a,
                None => return super::searcher::Candidates::every(hay.len()),
            }
        }
        let origin = |a: &Anchor| {
            if a.known {
                super::searcher::Origin::Fixed(a.at)
            } else {
                super::searcher::Origin::Unknown
            }
        };
        match &anchor.scan {
            FastScan::Byte { a, b } => {
                let set = super::searcher::ByteSet::of(*a, *b);
                super::searcher::Candidates::of_set(hay, set).with_origin(origin(anchor))
            }
            FastScan::Byte3 { a, b, c } => {
                let set = super::searcher::ByteSet::Three(*a, *b, *c);
                super::searcher::Candidates::of_set(hay, set).with_origin(origin(anchor))
            }
            FastScan::ByteN { .. } => {
                out.clear();
                self.fast_candidates(hay, out);
                super::searcher::Candidates::of(out).with_origin(origin(anchor))
            }
            FastScan::Sub { needle } => {
                out.clear();
                if needle.len() >= 2 {
                    super::scan::pair_offsets(needle, hay, out);
                } else {
                    out.extend(sub_offsets(hay, needle));
                }
                super::searcher::Candidates::of(out).with_origin(origin(anchor))
            }
            FastScan::Masked(m) | FastScan::Mask2 { mask: m, .. } => {
                super::scan::candidates_into(m, hay, out);
                super::searcher::Candidates::of(out).with_origin(origin(anchor))
            }
            FastScan::Mask { .. } => {
                out.clear();
                self.fast_candidates(hay, out);
                super::searcher::Candidates::of(out).with_origin(origin(anchor))
            }
        }
    }

    /// Finds the leftmost match at or after `at`, including capture group spans.
    pub fn search(&self, hay: &[u8], at: usize) -> Option<vm::Match> {
        let Some(fast) = &self.fast else {
            return vm::find(&self.prog, hay, at);
        };
        let stats = super::maskstats::enabled();
        let mut confirms = 0u64;
        let mut hits = 0u64;

        let anchor = fast.plan(hay);
        if !anchor.known {
            return vm::find(&self.prog, hay, at);
        }
        if fast.exact {
            let h = hay.get(at..)?;
            match &anchor.scan {
                FastScan::Byte { a, b } => {
                    return if a == b {
                        crate::memchr::memchr(*a, h)
                    } else {
                        crate::memchr::memchr2(*a, *b, h)
                    }
                    .map(|found| {
                        let start = at + found;
                        if stats {
                            super::maskstats::flush(&super::maskstats::ScanDelta {
                                bytes: (start + 1 - at) as u64,
                                blocks: 0,
                                candidates: 0,
                                confirms: 1,
                                hits: 1,
                            });
                        }
                        vm::Match {
                            start,
                            end: start + 1,
                            groups: Vec::new(),
                        }
                    });
                }
                FastScan::Byte3 { a, b, c } => {
                    return crate::memchr::memchr3(*a, *b, *c, h).map(|found| {
                        let start = at + found;
                        if stats {
                            super::maskstats::flush(&super::maskstats::ScanDelta {
                                bytes: (start + 1 - at) as u64,
                                blocks: 0,
                                candidates: 0,
                                confirms: 1,
                                hits: 1,
                            });
                        }
                        vm::Match {
                            start,
                            end: start + 1,
                            groups: Vec::new(),
                        }
                    });
                }
                _ => {}
            }
        }

        let scan_from = at.saturating_add(anchor.at);
        let slice = hay.get(scan_from..).unwrap_or(&[]);
        for rel in Self::fast_offsets_for(slice, &anchor.scan) {
            let p = scan_from + rel;
            confirms += 1;
            let found = if fast.exact {
                if let Some(s) = p.checked_sub(anchor.at) {
                    (s >= at && fast.at(hay, s)).then(|| vm::Match {
                        start: s,
                        end: s + fast.lits[0].bytes.len(),
                        groups: Vec::new(),
                    })
                } else {
                    None
                }
            } else {
                fast.verify(&self.prog, self.fixed.as_ref(), hay, at, p, anchor.at)
            };
            if let Some(m) = found {
                hits += 1;
                if stats {
                    super::maskstats::flush(&super::maskstats::ScanDelta {
                        bytes: 0,
                        blocks: 0,
                        candidates: 0,
                        confirms,
                        hits,
                    });
                }
                return Some(m);
            }
        }
        if stats {
            super::maskstats::flush(&super::maskstats::ScanDelta {
                bytes: 0,
                blocks: 0,
                candidates: 0,
                confirms,
                hits,
            });
        }
        None
    }

    fn fast_offsets_for<'h>(hay: &'h [u8], scan: &FastScan) -> Offsets<'h> {
        match scan {
            FastScan::Byte { a, b } if a == b => {
                Offsets::Byte(crate::memchr::memchr_iter(*a, hay), 0)
            }
            FastScan::Byte { a, b } => Offsets::Byte2(crate::memchr::memchr2_iter(*a, *b, hay), 0),
            FastScan::Byte3 { a, b, c } => {
                Offsets::Byte3(crate::memchr::memchr3_iter(*a, *b, *c, hay), 0)
            }
            FastScan::ByteN { bytes, count } => {
                let set = &bytes[..*count as usize];
                Offsets::Masked(
                    hay.iter()
                        .enumerate()
                        .filter_map(|(i, b)| set.contains(b).then_some(i))
                        .collect::<alloc::vec::Vec<usize>>()
                        .into_iter(),
                )
            }
            FastScan::Masked(mask) | FastScan::Mask2 { mask, .. } => {
                Offsets::Masked(super::scan::candidates(mask, hay).into_iter())
            }
            FastScan::Mask { mask, .. } => {
                let mut bits = super::scan::BitMap::new();
                mask.match_bits(hay, &mut bits);
                let mut out = Vec::new();
                bits.append_offsets(&mut out);
                Offsets::Masked(out.into_iter())
            }
            FastScan::Sub { needle } => Offsets::Masked(sub_offsets(hay, needle)),
        }
    }

    /// Returns the number of capture groups (excluding group 0).
    pub fn group_count(&self) -> usize {
        self.prog.slots / 2 - 1
    }

    /// Returns capture group names in index order (`group_names()[i - 1]` for group `i`, empty if unnamed).
    pub fn group_names(&self) -> &[String] {
        &self.names
    }

    /// Iterates over non-overlapping matches in `hay` from left to right.
    pub fn captures_iter<'a>(&'a self, hay: &'a [u8]) -> CapturesIter<'a> {
        CapturesIter {
            re: self,
            hay,
            at: 0,
            prev_end: None,
        }
    }

    /// Expands replacement `template` (`$$`, `$0`, `$N`, `${N}`, `${name}`) against `m` into `out`.
    pub fn expand(&self, m: &super::vm::Match, template: &[u8], hay: &[u8], out: &mut Vec<u8>) {
        let mut i = 0usize;
        while i < template.len() {
            if template[i] != b'$' {
                let start = i;
                while i < template.len() && template[i] != b'$' {
                    i += 1;
                }
                out.extend_from_slice(&template[start..i]);
                continue;
            }
            i += 1;
            match template.get(i) {
                Some(b'$') => {
                    out.push(b'$');
                    i += 1;
                }
                Some(b'{') => {
                    let start = i + 1;
                    let end = match template[start..].iter().position(|&b| b == b'}') {
                        Some(p) => start + p,
                        None => {
                            out.push(b'{');
                            i = start;
                            continue;
                        }
                    };
                    let word = &template[start..end];
                    self.expand_group(word, m, hay, out);
                    i = end + 1;
                }
                // Bare `$ident` consumes the full ASCII identifier/digit run (ripgrep replacement rule).
                Some(&b) if b.is_ascii_alphanumeric() || b == b'_' => {
                    let start = i;
                    while i < template.len()
                        && (template[i].is_ascii_alphanumeric() || template[i] == b'_')
                    {
                        i += 1;
                    }
                    self.expand_group(&template[start..i], m, hay, out);
                }
                _ => out.push(b'$'),
            }
        }
    }

    /// Replaces up to `count` non-overlapping matches (`0` replaces all) in `hay` using `template`.
    pub fn replace(&self, hay: &[u8], template: &[u8], count: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(hay.len());
        let mut at = 0usize;
        let limit = if count == 0 { usize::MAX } else { count };
        for m in self.captures_iter(hay).take(limit) {
            out.extend_from_slice(&hay[at..m.start]);
            self.expand(&m, template, hay, &mut out);
            at = m.end;
        }
        out.extend_from_slice(&hay[at..]);
        out
    }

    fn expand_group(&self, word: &[u8], m: &super::vm::Match, hay: &[u8], out: &mut Vec<u8>) {
        if word.is_empty() {
            return;
        }
        let slot = if word.iter().all(|&b| b.is_ascii_digit()) {
            word.iter().fold(0usize, |n, &b| {
                n.saturating_mul(10).saturating_add((b - b'0') as usize)
            })
        } else {
            let name = String::from_utf8_lossy(word);
            match self.names.iter().position(|n| n.as_str() == name.as_ref()) {
                Some(i) => i + 1,
                None => return,
            }
        };
        if slot == 0 {
            out.extend_from_slice(&hay[m.start..m.end]);
            return;
        }
        if let Some(Some((s, e))) = m.groups.get(slot - 1) {
            out.extend_from_slice(&hay[*s..*e]);
        }
    }

    /// Returns the union of all consumable bytes in the compiled program, or `None` if none.
    pub fn first_bytes(&self) -> Option<ByteSet> {
        vm::first_bytes(&self.prog)
    }

    /// Returns `true` if the pattern can consume at least one byte.
    pub fn consumes(&self) -> bool {
        self.prog.consumes
    }

    fn line_matches(&self, line: &[u8]) -> bool {
        if let Some(dc) = &self.direct {
            return dc.matches_line(line);
        }
        if self.boolean_confirm {
            vm::matches_anywhere(&self.prog, line)
        } else {
            vm::find(&self.prog, line, 0).is_some()
        }
    }
}

/// Non-overlapping match iterator returned by [`ByteRegex::captures_iter`].
pub struct CapturesIter<'a> {
    re: &'a ByteRegex,
    hay: &'a [u8],
    at: usize,
    prev_end: Option<usize>,
}

impl<'a> Iterator for CapturesIter<'a> {
    type Item = super::vm::Match;

    fn next(&mut self) -> Option<super::vm::Match> {
        loop {
            let m = self.re.search(self.hay, self.at)?;
            let empty = m.start == m.end;
            self.at = if empty { m.end + 1 } else { m.end };
            if empty && self.prev_end == Some(m.start) {
                continue;
            }
            self.prev_end = Some(m.end);
            return Some(m);
        }
    }
}

/// Escapes regex metacharacters and control bytes in `pattern` so it matches literally.
pub fn escape(pattern: &[u8]) -> Vec<u8> {
    fn meta(b: u8) -> bool {
        matches!(
            b,
            b'\\'
                | b'^'
                | b'$'
                | b'.'
                | b'|'
                | b'?'
                | b'*'
                | b'+'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'-'
        )
    }
    fn hex(nibble: u8) -> u8 {
        if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + nibble - 10
        }
    }
    let mut out = Vec::with_capacity(pattern.len() + 8);
    for &b in pattern {
        if b.is_ascii_alphanumeric() || (!b.is_ascii_control() && !meta(b)) {
            out.push(b);
        } else if meta(b) {
            out.push(b'\\');
            out.push(b);
        } else {
            out.extend_from_slice(b"\\x");
            out.push(hex(b >> 4));
            out.push(hex(b & 0xF));
        }
    }
    out
}

impl core::fmt::Debug for ByteRegex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ByteRegex")
            .field("source", &String::from_utf8_lossy(&self.source))
            .field("insts", &self.prog.insts.len())
            .field("groups", &self.group_count())
            .finish()
    }
}

impl Matcher for ByteRegex {
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize> {
        self.search(hay, at).map(|m| m.start)
    }

    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        self.search(hay, at).map(|m| m.start..m.end)
    }

    fn any_match_in(
        &self,
        line: &[u8],
        cands: super::searcher::LineCandidates<'_>,
        origin: super::searcher::Origin,
    ) -> bool {
        match &self.fast {
            Some(fast) if fast.exact => cands.any(|at| fast.at(line, at)),
            Some(fast) => match origin {
                super::searcher::Origin::LineStart => {
                    if let FastScan::Mask { mask, .. } = &fast.plan(line).scan {
                        return mask.holds(line, 0);
                    }
                    if let Some(fx) = &self.fixed {
                        return fx.confirm(line, 0);
                    }
                    if let Some(dc) = &self.direct {
                        return dc.confirm(line, 0);
                    }
                    vm::matches_at(&self.prog, line, 0)
                }
                super::searcher::Origin::Unknown => {
                    let _ = fast;
                    self.line_matches(line)
                }
                super::searcher::Origin::Fixed(origin) => {
                    if origin == 0 {
                        if let FastScan::Mask { mask, .. } = &fast.plan(line).scan {
                            return cands.any(|at| mask.holds(line, at));
                        }
                        if let Some(fx) = &self.fixed {
                            return cands.any(|at| fx.confirm(line, at));
                        }
                        if let Some(dc) = &self.direct {
                            return cands.any(|at| dc.confirm(line, at));
                        }
                        if self.boolean_confirm {
                            return cands.any(|at| {
                                fast.admits(line, at) && vm::matches_at(&self.prog, line, at)
                            });
                        } else {
                            return cands.any(|at| {
                                fast.admits(line, at) && vm::find_at(&self.prog, line, at).is_some()
                            });
                        }
                    }
                    if let FastScan::Mask { mask, .. } = &fast.plan(line).scan {
                        return cands
                            .any(|at| at.checked_sub(origin).is_some_and(|s| mask.holds(line, s)));
                    }
                    if let Some(fx) = &self.fixed {
                        return cands
                            .any(|at| at.checked_sub(origin).is_some_and(|s| fx.confirm(line, s)));
                    }
                    if let Some(dc) = &self.direct {
                        return cands
                            .any(|at| at.checked_sub(origin).is_some_and(|s| dc.confirm(line, s)));
                    }
                    if self.boolean_confirm {
                        cands.any(|at| {
                            at.checked_sub(origin).is_some_and(|s| {
                                fast.admits(line, s) && vm::matches_at(&self.prog, line, s)
                            })
                        })
                    } else {
                        cands.any(|at| {
                            at.checked_sub(origin).is_some_and(|s| {
                                fast.admits(line, s) && vm::find_at(&self.prog, line, s).is_some()
                            })
                        })
                    }
                }
            },
            None => self.find_span_at(line, 0).is_some(),
        }
    }

    fn is_match_at(&self, hay: &[u8], at: usize) -> bool {
        if let Some(dc) = &self.direct {
            return dc.confirm(hay, at);
        }
        if let Some(fast) = &self.fast
            && fast.exact
            && fast.lits.len() == 1
        {
            return fast.at(hay, at);
        }
        if let Some(fixed) = &self.fixed {
            return fixed.confirm(hay, at);
        }
        vm::matches_at(&self.prog, hay, at)
    }

    fn line_anchored(&self) -> bool {
        self.line_anchored
    }

    fn can_match(&self) -> bool {
        true
    }

    fn matches_empty(&self) -> bool {
        vm::find(&self.prog, b"", 0).is_some()
    }
}

impl super::searcher::CandidateSource for ByteRegex {
    fn candidates<'a>(
        &'a self,
        hay: &'a [u8],
        out: &'a mut Vec<usize>,
    ) -> super::searcher::Candidates<'a> {
        self.stream(hay, out)
    }

    fn map_candidates(
        &self,
        hay: &[u8],
        out: &mut super::scan::BitMap,
    ) -> Option<super::searcher::Origin> {
        let fast = self.fast.as_ref()?;
        for a in &fast.anchors {
            if let FastScan::Mask { mask, .. } = &a.scan {
                mask.match_bits(hay, out);
                return Some(super::searcher::Origin::Fixed(0));
            }
        }
        let anchor = fast.plan(hay);
        let origin = if anchor.known {
            super::searcher::Origin::Fixed(anchor.at)
        } else {
            super::searcher::Origin::Unknown
        };
        if let FastScan::Mask { mask, .. } = &anchor.scan {
            mask.match_bits(hay, out);
            return Some(super::searcher::Origin::Fixed(0));
        }
        if let FastScan::Sub { needle } = &anchor.scan
            && anchor.known
            && needle.len() >= 2
        {
            super::scan::pair_bits(needle, hay, out);
            return Some(origin);
        }
        if let FastScan::ByteN { bytes, count } = &anchor.scan {
            super::scan::byte_bits_many(&bytes[..*count as usize], hay, out);
            return Some(origin);
        }
        let (needles, count): ([u8; 3], usize) = match &anchor.scan {
            FastScan::Byte { a, b } if a == b => ([*a, *b, 0], 1),
            FastScan::Byte { a, b } => ([*a, *b, 0], 2),
            FastScan::Byte3 { a, b, c } => ([*a, *b, *c], 3),
            FastScan::Masked(_) | FastScan::Mask2 { .. } | FastScan::Sub { .. } => return None,
            FastScan::ByteN { .. } => unreachable!("taken above"),
            FastScan::Mask { .. } => unreachable!("taken above"),
        };
        super::scan::byte_bits(&needles, count, hay, out);
        Some(origin)
    }

    /// The pair-anchored needle and its match offset when the scan or any
    /// known-offset anchor is `Sub` with a 2+ byte needle.
    fn pair_needle(&self) -> Option<(usize, &[u8])> {
        let fast = self.fast.as_ref()?;
        if let FastScan::Sub { needle } = &fast.scan
            && needle.len() >= 2
            && fast.anchors.first().is_some_and(|a| a.known)
        {
            return Some((fast.anchors[0].at, needle.as_slice()));
        }
        // Only promote a known-offset `Sub` anchor when no deciding `Mask`
        // anchor outranks it (so `(pub|fn) [a-z]+` keeps its deciding mask).
        if fast
            .anchors
            .iter()
            .any(|a| matches!(&a.scan, FastScan::Mask { .. }))
        {
            return None;
        }
        for a in &fast.anchors {
            if a.known
                && let FastScan::Sub { needle } = &a.scan
                && needle.len() >= 2
            {
                return Some((a.at, needle.as_slice()));
            }
        }
        None
    }

    fn fast_skip_find(&self, hay: &[u8]) -> Option<Option<usize>> {
        let fast = self.fast.as_ref()?;
        // 1) Any 2+-byte case-sensitive literal anchor (even unknown-offset
        //    like `.*needle` or `foo.*bar`).
        for a in &fast.anchors {
            if let FastScan::Sub { needle } = &a.scan
                && needle.len() >= 2
            {
                return Some(super::scan::pair_find(needle, hay));
            }
        }
        // 2) Single 2+-byte ASCII case-insensitive required literal (`-i`).
        if fast.lits.len() == 1
            && fast.lits[0].caseless
            && fast.lits[0].bytes.len() >= 2
            && fast.lits[0]
                .bytes
                .iter()
                .all(|&b| b < 128 && super::unicode_case::fold_stays_ascii(b))
        {
            return Some(super::scan::pair_find_ci(&fast.lits[0].bytes, hay));
        }
        // 2b) Fast 2- or 3-literal case-sensitive alternation (`ERR_999|WARN_777|FATAL_666`).
        if let Some(mf) = &fast.multi_lit {
            return Some(mf.find(hay));
        }
        // 3) Structured MatchMask (`(pub|fn) [a-z]+`, `[0-9]{4}-[0-9]{2}`).
        for a in &fast.anchors {
            if let FastScan::Mask { mask, .. } = &a.scan {
                return Some(mask.find_first(hay));
            }
        }
        // 4) Packed NibbleMask alternation (`ERROR|WARN|FATAL`, `alpha|beta|gamma`).
        for a in &fast.anchors {
            if let FastScan::Masked(mask) | FastScan::Mask2 { mask, .. } = &a.scan {
                return Some(super::scan::candidates_find_first(mask, hay));
            }
        }
        // 5) 1-3 byte set (`x`, `-i x`, `a|b|c`).
        for a in &fast.anchors {
            match &a.scan {
                FastScan::Byte { a: x, b: y } if x == y => {
                    return Some(crate::memchr::memchr(*x, hay));
                }
                FastScan::Byte { a: x, b: y } => {
                    return Some(crate::memchr::memchr2(*x, *y, hay));
                }
                FastScan::Byte3 { a: x, b: y, c: z } => {
                    return Some(crate::memchr::memchr3(*x, *y, *z, hay));
                }
                _ => {}
            }
        }
        None
    }

    fn fast_skip_find_or_byte(&self, hay: &[u8], stop: u8) -> Option<super::scan::PairOrByte> {
        let fast = self.fast.as_ref()?;
        // 1) Fused single-pass case-sensitive pair + stop byte.
        for a in &fast.anchors {
            if let FastScan::Sub { needle } = &a.scan
                && needle.len() >= 2
            {
                return Some(super::scan::pair_find_or_byte(needle, stop, hay));
            }
        }
        // 2) Fused single-pass ASCII case-insensitive pair + stop byte.
        if fast.lits.len() == 1
            && fast.lits[0].caseless
            && fast.lits[0].bytes.len() >= 2
            && fast.lits[0]
                .bytes
                .iter()
                .all(|&b| b < 128 && super::unicode_case::fold_stays_ascii(b))
        {
            return Some(super::scan::pair_find_ci_or_byte(
                &fast.lits[0].bytes,
                stop,
                hay,
            ));
        }
        // 2b) Fast 2- or 3-literal case-sensitive alternation fused with stop byte.
        if let Some(mf) = &fast.multi_lit {
            return Some(mf.find_or_byte(stop, hay));
        }
        // 3) Structured MatchMask with L1-chunked stop-byte check (O(distance to hit)).
        for a in &fast.anchors {
            if let FastScan::Mask { mask, .. } = &a.scan {
                let overlap = mask.width().saturating_sub(1);
                return Some(chunked_find_or_byte(hay, stop, overlap, |chunk| {
                    mask.find_first(chunk)
                }));
            }
        }
        // 4) Packed NibbleMask alternation with L1-chunked stop-byte check.
        for a in &fast.anchors {
            if let FastScan::Masked(mask) | FastScan::Mask2 { mask, .. } = &a.scan {
                let overlap = mask.positions().saturating_sub(1);
                return Some(chunked_find_or_byte(hay, stop, overlap, |chunk| {
                    super::scan::candidates_find_first(mask, chunk)
                }));
            }
        }
        // 5) 1-3 byte set fused with `stop` via memchr2/memchr3 where possible.
        for a in &fast.anchors {
            match &a.scan {
                FastScan::Byte { a: x, b: y } if x == y => {
                    if *x == stop {
                        return Some(crate::memchr::memchr(stop, hay).map_or(
                            super::scan::PairOrByte::Neither,
                            super::scan::PairOrByte::Byte,
                        ));
                    }
                    return Some(match crate::memchr::memchr2(*x, stop, hay) {
                        None => super::scan::PairOrByte::Neither,
                        Some(p) if hay[p] == stop => super::scan::PairOrByte::Byte(p),
                        Some(p) => super::scan::PairOrByte::Needle(p),
                    });
                }
                FastScan::Byte { a: x, b: y } => {
                    if *x == stop || *y == stop {
                        let other = if *x == stop { *y } else { *x };
                        return Some(match crate::memchr::memchr2(other, stop, hay) {
                            None => super::scan::PairOrByte::Neither,
                            Some(p) if hay[p] == stop => super::scan::PairOrByte::Byte(p),
                            Some(p) => super::scan::PairOrByte::Needle(p),
                        });
                    }
                    return Some(match crate::memchr::memchr3(*x, *y, stop, hay) {
                        None => super::scan::PairOrByte::Neither,
                        Some(p) if hay[p] == stop => super::scan::PairOrByte::Byte(p),
                        Some(p) => super::scan::PairOrByte::Needle(p),
                    });
                }
                FastScan::Byte3 { a: x, b: y, c: z } => {
                    return Some(chunked_find_or_byte(hay, stop, 0, |chunk| {
                        crate::memchr::memchr3(*x, *y, *z, chunk)
                    }));
                }
                _ => {}
            }
        }
        None
    }

    fn deciding_match_mask(&self) -> Option<&super::scan::MatchMask> {
        let fast = self.fast.as_ref()?;
        for a in &fast.anchors {
            if let FastScan::Mask { mask, .. } = &a.scan
                && mask.line_cut().is_some()
            {
                return Some(mask);
            }
        }
        None
    }

    fn direct_prefix_suffix(&self) -> Option<(&[u8], &[u8], usize)> {
        let dc = self.direct.as_ref()?;
        if !dc.prefix_caseless
            && !dc.suffix_caseless
            && dc.prefix.len() >= 2
            && dc.suffix.len() >= 2
        {
            Some((dc.prefix.as_slice(), dc.suffix.as_slice(), dc.min_gap))
        } else {
            None
        }
    }

    fn exact_byte_set(&self) -> Option<([u8; 3], usize)> {
        let fast = self.fast.as_ref()?;
        let anchor = fast.anchors.first()?;
        if !anchor.known || anchor.at != 0 {
            return None;
        }
        match &anchor.scan {
            FastScan::Byte { a, b } if self.whole_literal && a == b => Some(([*a, *a, *a], 1)),
            FastScan::Byte { a, b } if fast.exact && a != b => Some(([*a, *b, *a], 2)),
            FastScan::Byte3 { a, b, c } if fast.exact => Some(([*a, *b, *c], 3)),
            _ => None,
        }
    }

    fn map_is_match_mask(&self, hay: &[u8]) -> Option<(usize, usize)> {
        let fast = self.fast.as_ref()?;
        for a in &fast.anchors {
            if let FastScan::Mask { mask, .. } = &a.scan {
                return Some((mask.line_cut()?, mask.width()));
            }
        }
        let anchor = fast.plan(hay);
        match &anchor.scan {
            FastScan::Mask { mask, .. } => Some((mask.line_cut()?, mask.width())),
            FastScan::Sub { needle } => {
                if self.whole_literal && anchor.known && anchor.at == 0 && !needle.contains(&b'\n')
                {
                    Some((needle.len(), needle.len()))
                } else {
                    None
                }
            }
            FastScan::Byte { a, b } => {
                if self.whole_literal && a == b && anchor.known && anchor.at == 0 && *a != b'\n' {
                    Some((1, 1))
                } else {
                    None
                }
            }
            FastScan::Byte3 { a, b, c } => {
                if fast.exact
                    && anchor.known
                    && anchor.at == 0
                    && *a != b'\n'
                    && *b != b'\n'
                    && *c != b'\n'
                {
                    Some((1, 1))
                } else {
                    None
                }
            }
            FastScan::ByteN { bytes, count } => {
                let set = &bytes[..*count as usize];
                if fast.exact && anchor.known && anchor.at == 0 && !set.contains(&b'\n') {
                    Some((1, 1))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "regex/tests.rs"]
mod ranged_tests;

/// Scans `hay` in 32 KiB chunks for the earliest candidate from `find_needle` or `stop` byte.
fn chunked_find_or_byte(
    hay: &[u8],
    stop: u8,
    overlap: usize,
    mut find_needle: impl FnMut(&[u8]) -> Option<usize>,
) -> super::scan::PairOrByte {
    const CHUNK: usize = 32 * 1024;
    let mut off = 0usize;
    while off < hay.len() {
        let end = (off + CHUNK).min(hay.len());
        let ext_end = (end + overlap).min(hay.len());
        let needle = find_needle(&hay[off..ext_end]).filter(|&rel| off + rel < end);
        let stop_limit = match needle {
            Some(rel) => off + rel,
            None => end,
        };
        if let Some(sb) = crate::memchr::memchr(stop, &hay[off..stop_limit]) {
            return super::scan::PairOrByte::Byte(off + sb);
        }
        if let Some(rel) = needle {
            return super::scan::PairOrByte::Needle(off + rel);
        }
        off = end;
    }
    super::scan::PairOrByte::Neither
}

#[cfg(test)]
mod single_byte_prefilter_tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::regex::ByteRegex;
    use crate::searcher::CandidateSource;

    #[test]
    fn a_one_byte_prefilter_is_distinguished_from_every_other_scan() {
        for pat in [&b"e"[..], b"e.", b"a+", b"e[0-9]", b"x{2,4}", b"w"] {
            let r = ByteRegex::new(pat).expect("compiles");
            assert!(
                r.has_single_byte_prefilter(),
                "{:?} should be a one-byte prefilter",
                String::from_utf8_lossy(pat)
            );
        }
        for pat in [&b"ab"[..], b"pub", b"pub fn", b"a|b|c"] {
            let r = ByteRegex::new(pat).expect("compiles");
            assert!(
                !r.has_single_byte_prefilter(),
                "{:?} is not one byte",
                String::from_utf8_lossy(pat)
            );
        }
        for pat in [&b"[a-z]+"[..], br"\d", b"[0-9]", b"[^x]"] {
            let r = ByteRegex::new(pat).expect("compiles");
            assert!(
                !r.has_single_byte_prefilter(),
                "{:?} is a class, not a literal",
                String::from_utf8_lossy(pat)
            );
        }
        let folded = ByteRegex::new_flags(b"(?i)PUB", true).expect("compiles");
        assert!(!folded.has_single_byte_prefilter());
    }

    #[test]
    fn a_byte_alternation_does_not_double_anchor() {
        for pat in [
            &b"a|b|c"[..],
            &b"a|b"[..],
            &b"x|y|z"[..],
            &b"a|b|c|d"[..],
            &b"a|b|c|d|e|f|g|h"[..],
        ] {
            let r = ByteRegex::new(pat).expect("compiles");
            let info = r.anchor_info();
            let bytes = info
                .iter()
                .filter(|a| matches!(a.kind, "byte" | "byte3" | "byten"))
                .count();
            assert!(
                bytes <= 1,
                "{:?} should keep at most one memchr anchor, got {info:?}",
                String::from_utf8_lossy(pat),
            );
        }
    }

    #[test]
    fn a_four_to_eight_byte_alternation_has_a_prefilter_that_agrees() {
        for pat in [
            &b"a|b|c|d"[..],
            &b"a|b|c|d|e"[..],
            &b"w|x|y|z|0|1"[..],
            &b"a|b|c|d|e|f|g|h"[..],
            &b"[abcd]"[..],
            &b"[abcde]"[..],
            &b"[wxyz01]"[..],
            &b"[abcdefgh]"[..],
        ] {
            let r = ByteRegex::new(pat).expect("compiles");
            assert!(
                r.has_prefilter(),
                "{:?} lost its prefilter; a pure byte alternation must keep one",
                String::from_utf8_lossy(pat)
            );
            assert!(
                !r.has_single_byte_prefilter(),
                "{:?} is more than one byte",
                String::from_utf8_lossy(pat)
            );
            let mut hay = b"aqbwecxrydz0s1t".to_vec();
            hay.resize(hay.len() + 200, b'q');
            let mut got = Vec::new();
            r.fast_candidates(&hay, &mut got);
            let set: &[u8] = match pat {
                b"a|b|c|d" | b"[abcd]" => b"abcd",
                b"a|b|c|d|e" | b"[abcde]" => b"abcde",
                b"w|x|y|z|0|1" | b"[wxyz01]" => b"wxyz01",
                b"a|b|c|d|e|f|g|h" | b"[abcdefgh]" => b"abcdefgh",
                other => panic!("unlisted pattern {:?}", String::from_utf8_lossy(other)),
            };
            let want: Vec<usize> = hay
                .iter()
                .enumerate()
                .filter_map(|(i, b)| set.contains(b).then_some(i))
                .collect();
            assert_eq!(
                got,
                want,
                "{:?} prefilter disagreed with the byte set on {:?}",
                String::from_utf8_lossy(pat),
                String::from_utf8_lossy(&hay)
            );
        }
    }

    #[test]
    fn a_four_to_eight_byte_alternation_map_agrees_with_the_list() {
        for pat in [
            &b"a|b|c|d"[..],
            &b"a|b|c|d|e"[..],
            &b"w|x|y|z|0|1"[..],
            &b"a|b|c|d|e|f|g|h"[..],
        ] {
            let r = ByteRegex::new(pat).expect("compiles");
            let mut hay = Vec::new();
            for i in 0..500u32 {
                let arm = pat[(i as usize) % pat.len()];
                if arm == b'|' {
                    hay.push(b'.');
                } else {
                    hay.push(arm);
                }
            }
            let mut list = Vec::new();
            r.fast_candidates(&hay, &mut list);

            let mut map = crate::scan::BitMap::new();
            let origin = r.map_candidates(&hay, &mut map);
            assert!(
                origin.is_some(),
                "{:?} produced no map",
                String::from_utf8_lossy(pat)
            );
            let mut mapped = Vec::new();
            map.append_offsets(&mut mapped);
            assert_eq!(
                list,
                mapped,
                "{:?} map and list disagreed",
                String::from_utf8_lossy(pat)
            );
        }
    }

    #[test]
    fn a_short_branch_at_the_haystack_end_is_found_beside_a_longer_one() {
        use crate::matcher::Matcher as _;
        let r = ByteRegex::new_flags(b"ab|cde", false).expect("compiles");
        assert!(
            r.find_at(b"abx", 0).is_some(),
            "the pattern matches when the match is not at the end"
        );
        assert!(
            r.find_at(b"ab", 0).is_some(),
            "and the short branch is found when it ends at the haystack end"
        );
    }

    #[test]
    fn unicode_case_insensitive_matching() {
        use crate::matcher::Matcher as _;
        let r_cafe = ByteRegex::new_flags("café".as_bytes(), true).expect("compiles");
        assert!(
            r_cafe.find_at("CAFÉ".as_bytes(), 0).is_some(),
            "café matches CAFÉ"
        );
        assert!(
            r_cafe.find_at("Café".as_bytes(), 0).is_some(),
            "café matches Café"
        );
        assert!(
            r_cafe.find_at("café".as_bytes(), 0).is_some(),
            "café matches café"
        );
        assert!(
            r_cafe.find_at("caf".as_bytes(), 0).is_none(),
            "café does not match caf"
        );

        let r_greek = ByteRegex::new_flags("σῖγμα".as_bytes(), true).expect("compiles");
        assert!(
            r_greek.find_at("Σῖγμα".as_bytes(), 0).is_some(),
            "σῖγμα matches Σῖγμα"
        );

        let r_cyr = ByteRegex::new_flags("привет".as_bytes(), true).expect("compiles");
        assert!(
            r_cyr.find_at("ПРИВЕТ".as_bytes(), 0).is_some(),
            "привет matches ПРИВЕТ"
        );
        assert!(
            r_cyr.find_at("Привет".as_bytes(), 0).is_some(),
            "привет matches Привет"
        );

        assert!(
            r_cafe.find_at("x CAFÉ".as_bytes(), 0).is_some(),
            "café matches CAFÉ at the end of the haystack"
        );
    }

    #[test]
    fn multi_character_case_mapping_matches_as_a_sequence_not_a_union() {
        use crate::matcher::Matcher as _;

        let sharp_s = ByteRegex::new_flags("ß".as_bytes(), true).expect("compiles");
        assert!(
            sharp_s.find_at("ß".as_bytes(), 0).is_some(),
            "ß matches itself"
        );
        assert!(
            sharp_s.find_at("Straße".as_bytes(), 0).is_some(),
            "ß matches inside Straße"
        );
        assert!(
            sharp_s.find_at("The S is here".as_bytes(), 0).is_none(),
            "ß must not match a bare capital S -- this is the bug"
        );
        assert!(
            !sharp_s.find_at("SS".as_bytes(), 0).is_some(),
            "ß does not match SS: simple folding has no SS entry"
        );
        assert!(
            !sharp_s.find_at("x STRASSE y".as_bytes(), 0).is_some(),
            "ß does not match STRASSE, matching ripgrep"
        );

        let dotted_i = ByteRegex::new_flags("\u{0130}".as_bytes(), true).expect("compiles");
        assert!(
            dotted_i.find_at("\u{0130}".as_bytes(), 0).is_some(),
            "İ matches itself"
        );
        assert!(
            dotted_i.find_at("plain i here".as_bytes(), 0).is_none(),
            "İ must not match a bare i"
        );
        assert!(
            dotted_i
                .find_at("a lone \u{307} dot".as_bytes(), 0)
                .is_none(),
            "İ must not match a bare combining dot -- this is the bug"
        );
        assert!(
            !dotted_i.find_at("i\u{307}".as_bytes(), 0).is_some(),
            "İ does not fold: simple folding has no entry for U+0130"
        );

        let ligature = ByteRegex::new_flags("\u{FB01}".as_bytes(), true).expect("compiles");
        assert!(
            ligature.find_at("\u{FB01}".as_bytes(), 0).is_some(),
            "ﬁ matches itself"
        );
        assert!(
            ligature.find_at("F".as_bytes(), 0).is_none(),
            "ﬁ must not match a bare F"
        );
        assert!(
            !ligature.find_at("FI".as_bytes(), 0).is_some(),
            "ﬁ does not fold to FI: simple folding has no entry for U+FB01"
        );
    }

    #[test]
    fn case_folding_is_differential_against_the_regex_crate() {
        use crate::matcher::Matcher as _;

        let agree: &[(&str, &str, bool)] = &[
            ("é", "café", true),
            ("é", "CAFÉ", true),
            ("é", "cafe", false),
            ("Σ", "σ", true),
            ("σ", "Σ", true),
            ("привет", "ПРИВЕТ", true),
            ("привет", "Привет", true),
            ("ß", "ß", true),
            ("é", "CAFÉ", true),
        ];

        for (pat, hay, expected) in agree {
            let mine = ByteRegex::new_flags(pat.as_bytes(), true).expect("compiles");
            let got = mine.find_at(hay.as_bytes(), 0).is_some();
            let theirs = regex::RegexBuilder::new(&regex::escape(pat))
                .case_insensitive(true)
                .build()
                .expect("oracle compiles")
                .is_match(hay);
            assert_eq!(
                got, *expected,
                "rgx vs expectation for (?i){pat:?} against {hay:?}"
            );
            assert_eq!(
                got, theirs,
                "rgx disagrees with the regex crate for (?i){pat:?} against {hay:?}"
            );
        }
    }

    #[test]
    fn escaped_and_bare_non_ascii_fold_the_same_way() {
        use crate::matcher::Matcher as _;
        for pattern in ["\u{e9}".as_bytes(), b"\\\xc3\xa9"] {
            let r = ByteRegex::new_flags(pattern, true).expect("compiles");
            for (hay, want) in [
                ("\u{e9}", true),
                ("\u{c9}", true),
                ("CAF\u{c9}", true),
                ("cafe", false),
            ] {
                assert_eq!(
                    r.find_at(hay.as_bytes(), 0).is_some(),
                    want,
                    "{pattern:?} against {hay:?}"
                );
            }
        }
    }

    #[test]
    fn a_class_of_one_multibyte_character_matches_one_character() {
        use crate::matcher::Matcher as _;
        let r = ByteRegex::new_flags("[\u{e9}]".as_bytes(), false).expect("compiles");
        assert!(r.find_at("\u{e9}".as_bytes(), 0).is_some(), "[é] matches é");
        assert!(
            r.find_at("x \u{e9} y".as_bytes(), 0).is_some(),
            "[é] inside a line"
        );
        for (hay, why) in [
            ("\u{c3}", "a lone Ã is byte 0xC3"),
            ("\u{a9}", "a lone © is byte 0xA9"),
            (
                "\u{c1}",
                "Á is C3 81: lead byte is a class member, the pair is not",
            ),
            (
                "\u{c3}\u{a9}",
                "Ã© is C3 A9: the two bytes, not the character",
            ),
            ("cafe", "ASCII must not match"),
            ("\u{c9}", "É is not é, and there is no (?i)"),
            ("\u{c8}", "È is not é either"),
        ] {
            assert!(
                !r.find_at(hay.as_bytes(), 0).is_some(),
                "[é] wrongly matched, {why}: {hay:?}"
            );
        }
        let folded = ByteRegex::new_flags("[\u{e9}]".as_bytes(), true).expect("compiles");
        assert!(
            folded.find_at("\u{c9}".as_bytes(), 0).is_some(),
            "(?i)[é] matches É"
        );
        assert!(
            !folded.find_at("\u{c3}".as_bytes(), 0).is_some(),
            "(?i)[é] still must not match a lone Ã"
        );
    }

    #[test]
    fn an_explicit_byte_inside_a_character_is_still_its_own_member() {
        use crate::matcher::Matcher as _;
        let patterns: [&[u8]; 2] = [b"[\\xA9\xc3\xa9]", b"[\xc3\xa9\\xA9]"];
        for pattern in patterns {
            let r = ByteRegex::new_flags(pattern, false).expect("compiles");
            assert!(
                r.find_at(b"\xA9", 0).is_some(),
                "{pattern:?} must still match the explicit \\xA9 byte"
            );
            assert!(
                r.find_at("\u{e9}".as_bytes(), 0).is_some(),
                "{pattern:?} must still match é"
            );
        }
    }

    #[test]
    #[ignore = "class_item has its own escape path and a ByteSet cannot hold a character"]
    fn an_escaped_character_inside_a_class_over_matches() {
        use crate::matcher::Matcher as _;
        let r = ByteRegex::new_flags("[\\\u{e9}]".as_bytes(), false).expect("compiles");
        assert!(
            !r.find_at("\u{fc}".as_bytes(), 0).is_some(),
            "[\\é] must not match ü (C3 BC)"
        );
        assert!(
            r.find_at("\u{e9}".as_bytes(), 0).is_some(),
            "[\\é] should match é"
        );
    }

    #[test]
    #[ignore = "needs negation over a sequence, which ByteSet cannot express"]
    fn a_negated_class_of_a_multibyte_character_over_matches() {
        use crate::matcher::Matcher as _;
        let r = ByteRegex::new_flags("[^\u{e9}]".as_bytes(), false).expect("compiles");
        assert!(
            !r.find_at("\u{e9}".as_bytes(), 0).is_some(),
            "[^é] must not match é"
        );
        assert!(
            !r.find_at("\u{c3}".as_bytes(), 0).is_some(),
            "[^é] must not match a lone Ã"
        );
    }

    #[test]
    #[ignore = "needs an Ast mixing a ByteSet with sequences, and a Pike VM that can search unequal-length alternation branches"]
    fn a_class_mixing_ascii_and_a_multibyte_character_over_matches() {
        use crate::matcher::Matcher as _;
        let r = ByteRegex::new_flags("[a-z\u{e9}]".as_bytes(), false).expect("compiles");
        assert!(
            !r.find_at("\u{c1}".as_bytes(), 0).is_some(),
            "[a-zé] should not match Á (C3 81), whose lead byte is a class member"
        );
        assert!(
            r.find_at("\u{e9}".as_bytes(), 0).is_some(),
            "and it should match é itself"
        );
    }

    #[test]
    fn case_folding_reaches_every_width_the_oracle_does() {
        use crate::matcher::Matcher as _;

        let sigma = ByteRegex::new_flags("Σ".as_bytes(), true).expect("compiles");
        let oracle = regex::RegexBuilder::new(&regex::escape("Σ"))
            .case_insensitive(true)
            .build()
            .expect("oracle compiles");
        assert!(
            sigma.find_at("ς".as_bytes(), 0).is_some(),
            "rgx folds ς to σ, matching the table"
        );
        for hay in ["ς", "αςβ", "Σ", "σ"] {
            assert_eq!(
                sigma.find_at(hay.as_bytes(), 0).is_some(),
                oracle.is_match(hay),
                "rgx and the oracle disagree on {hay:?}"
            );
        }

        let sharp_s = ByteRegex::new_flags("ß".as_bytes(), true).expect("compiles");
        let oracle = regex::RegexBuilder::new(&regex::escape("ß"))
            .case_insensitive(true)
            .build()
            .expect("oracle compiles");
        for hay in ["ẞ", "ß", "SS", "STRASSE"] {
            assert_eq!(
                sharp_s.find_at(hay.as_bytes(), 0).is_some(),
                oracle.is_match(hay),
                "rgx and the oracle disagree on {hay:?}"
            );
        }

        let kelvin = ByteRegex::new_flags("k".as_bytes(), true).expect("compiles");
        let oracle = regex::RegexBuilder::new(&regex::escape("k"))
            .case_insensitive(true)
            .build()
            .expect("oracle compiles");
        for hay in ["K", "k", "\u{212A}", "x"] {
            assert_eq!(
                kelvin.find_at(hay.as_bytes(), 0).is_some(),
                oracle.is_match(hay),
                "rgx and the oracle disagree on {hay:?}"
            );
        }
        let word = ByteRegex::new_flags("kelvin".as_bytes(), true).expect("compiles");
        assert!(
            word.find_at("\u{212A}ELVIN".as_bytes(), 0).is_some(),
            "the whole word reaches the sign in the first letter of it"
        );
    }

    #[test]
    fn replace_named_group_after_unnamed_and_empty_braces() {
        let re = ByteRegex::new(b"(a)(?<x>b)").unwrap();
        assert_eq!(re.replace(b"ab", b"${x}-${1}-${}", 0), b"b-a-");
    }
}
