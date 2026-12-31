// SPDX-License-Identifier: AGPL-3.0-only

//! AST-level extraction of required byte literals and match masks.
//!
//! Reports only bytes present in every match at an exact offset (or bounded
//! offset range), guaranteeing zero false negatives when used for prefiltering
//! or SIMD bitmask candidate generation.

use alloc::vec::Vec;

use super::syntax::Ast;

/// Maximum length of an extracted required literal.
pub const MAX_LITERAL: usize = 24;

/// A required byte literal at an exact offset from match start.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Required {
    pub bytes: Vec<u8>,
    pub caseless: bool,
    /// Exact byte offset from the start of every match.
    pub at: usize,
}

/// Alternative required literals sharing a single exact offset.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AltLiterals {
    pub at: usize,
    pub lits: Vec<Required>,
}

/// Result of exact-offset required literal extraction.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Prefilter {
    None,
    One(Required),
    Alt(AltLiterals),
}

impl Prefilter {
    #[must_use]
    pub fn is_none(&self) -> bool {
        matches!(self, Prefilter::None)
    }
}

/// A required byte class at an exact offset from match start.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MaskStep {
    pub at: usize,
    pub class: super::scan::ByteClass,
}

/// Conjunction of required byte classes for one match branch.
pub type MaskBranch = Vec<MaskStep>;

/// Disjunction of [`MaskBranch`]es describing valid match start offsets.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MaskPlan {
    pub branches: Vec<MaskBranch>,
    /// `true` when matching any branch is both necessary and sufficient for a match.
    pub decides: bool,
}

/// Maximum number of byte steps per mask branch.
pub const MAX_MASK_STEPS: usize = 8;

/// Lowers `ast` into a SIMD [`MaskPlan`], returning `None` for patterns with
/// assertions or empty-match branches.
#[must_use]
pub fn match_mask(ast: &Ast) -> Option<MaskPlan> {
    let (branches, decides, _) = lower(ast)?;
    if branches.is_empty() || branches.iter().any(Vec::is_empty) {
        return None;
    }
    Some(MaskPlan { branches, decides })
}

/// Lowers `ast` to `(branches, decides, fixed_width)`, or `None` if unsupported.
fn lower(ast: &Ast) -> Option<(Vec<MaskBranch>, bool, bool)> {
    match ast {
        Ast::Empty => Some((vec![Vec::new()], true, true)),
        Ast::Assert(_) => None,
        Ast::Class(set) => {
            let mut class = super::scan::ByteClass::empty();
            for b in set.iter() {
                class.insert(b);
            }
            if class.is_empty() {
                return None;
            }
            Some((vec![alloc::vec![MaskStep { at: 0, class }]], true, true))
        }
        Ast::Group { node, .. } => lower(node),
        Ast::Alt(branches) => {
            let mut out: Vec<MaskBranch> = Vec::new();
            let mut decides = true;
            let mut fixed_width = true;
            for b in branches {
                let (v, d, fw) = lower(b)?;
                out.extend(v);
                decides &= d;
                fixed_width &= fw;
                if out.len() > super::scan::MAX_MASK_BRANCHES {
                    decides = false;
                }
            }
            Some((out, decides, fixed_width))
        }
        Ast::Concat(items) => lower_concat(items),
        Ast::Repeat { node, min, max, .. } => {
            if *min == 0 {
                let fixed_zero = max.is_some_and(|m| m == 0);
                return Some((vec![Vec::new()], true, fixed_zero));
            }
            let (v, d, fw) = lower(node)?;
            if !d || !fw || v.iter().any(Vec::is_empty) {
                return Some((v, false, false));
            }
            let Some(out) = repeat(&v, *min as usize) else {
                return Some((v, false, false));
            };
            let sized = out.len() <= super::scan::MAX_MASK_BRANCHES
                && out.iter().all(|b| b.len() <= MAX_MASK_STEPS);
            let fixed = max.is_some_and(|m| m == *min);
            Some((out, sized, sized && fixed))
        }
    }
}

fn lower_concat(items: &[Ast]) -> Option<(Vec<MaskBranch>, bool, bool)> {
    let n = items.len();
    let mut cur: Vec<MaskBranch> = alloc::vec![Vec::new()];
    let mut all_fixed = true;
    for (i, item) in items.iter().enumerate() {
        if let Ast::Repeat { node, min, max, .. } = item {
            let (body, body_exact, body_fw) = match lower(node) {
                Some(v) => v,
                None => return Some((cur, false, false)),
            };
            let fixed_rep = max.is_some_and(|m| m == *min) && body_fw;
            if *min >= 1 && body_exact && body_fw && !body.iter().any(Vec::is_empty) {
                let tail = i + 1 == n;
                if tail || fixed_rep {
                    let Some(rep) = repeat(&body, *min as usize) else {
                        return Some((cur, false, false));
                    };
                    cur = cross(&cur, &rep);
                } else {
                    cur = cross(&cur, &body);
                    return Some((cur, false, false));
                }
                if cur.len() > super::scan::MAX_MASK_BRANCHES
                    || cur.iter().any(|b| b.len() > MAX_MASK_STEPS)
                {
                    return Some((cur, false, false));
                }
                all_fixed &= fixed_rep;
                if !fixed_rep {
                    return Some((cur, true, false));
                }
                continue;
            }
            return Some((cur, false, false));
        }
        let (v, d, fw) = lower(item)?;
        cur = cross(&cur, &v);
        if !d
            || cur.len() > super::scan::MAX_MASK_BRANCHES
            || cur.iter().any(|b| b.len() > MAX_MASK_STEPS)
        {
            return Some((cur, false, false));
        }
        all_fixed &= fw;
        if !fw && i + 1 < n {
            return Some((cur, false, false));
        }
    }
    Some((cur, true, all_fixed))
}

/// Appends every branch of `add` onto every branch of `cur` at each branch's own width.
fn cross(cur: &[MaskBranch], add: &[MaskBranch]) -> Vec<MaskBranch> {
    let mut out = Vec::with_capacity(cur.len() * add.len());
    for a in cur {
        let w = width_of(a);
        for b in add {
            let mut v = Vec::with_capacity(a.len() + b.len());
            v.extend_from_slice(a);
            for s in b {
                v.push(MaskStep {
                    at: w + s.at,
                    class: s.class,
                });
            }
            out.push(v);
        }
    }
    out
}

/// Repeats `body` `times` end-to-end via Cartesian product across alternations.
fn repeat(body: &[MaskBranch], times: usize) -> Option<Vec<MaskBranch>> {
    if times == 0 {
        return Some(alloc::vec![Vec::new()]);
    }
    if times == 1 {
        return Some(body.to_vec());
    }
    if body.len() == 1 {
        let b = &body[0];
        let w = width_of(b);
        let mut v = Vec::with_capacity(b.len().saturating_mul(times));
        for k in 0..times {
            for s in b {
                v.push(MaskStep {
                    at: s.at + k * w,
                    class: s.class,
                });
            }
        }
        return Some(alloc::vec![v]);
    }
    let mut out = body.to_vec();
    for _ in 1..times {
        if out.len().saturating_mul(body.len()) > super::scan::MAX_MASK_BRANCHES {
            return None;
        }
        out = cross(&out, body);
    }
    Some(out)
}

fn width_of(b: &[MaskStep]) -> usize {
    b.iter().map(|s| s.at + 1).max().unwrap_or(0)
}

/// Extracts the longest literal present in every match of `ast` regardless of offset.
#[must_use]
pub fn anywhere(ast: &Ast) -> Option<Required> {
    let mut best: Option<Required> = None;
    let take = |r: Required, best: &mut Option<Required>| {
        if best.as_ref().is_none_or(|b| b.bytes.len() < r.bytes.len()) {
            *best = Some(r);
        }
    };
    if let Some(r) = best_run(&facts(ast).bytes) {
        take(r, &mut best);
    }
    match ast {
        Ast::Concat(items) => {
            for seg in segments(items) {
                if let Some(r) = best_run(&seg) {
                    take(r, &mut best);
                }
            }
            for item in items {
                if let Some(r) = anywhere(item) {
                    take(r, &mut best);
                }
            }
        }
        Ast::Alt(branches) => {
            let mut common: Option<Vec<Required>> = None;
            for b in branches {
                let r = anywhere(b);
                common = Some(match (common, r) {
                    (None, r) => r.into_iter().collect(),
                    (Some(mut acc), Some(r)) => {
                        acc.retain(|x| x.bytes == r.bytes && x.caseless == r.caseless);
                        acc
                    }
                    (Some(_), None) => Vec::new(),
                });
            }
            for r in common.unwrap_or_default() {
                take(r, &mut best);
            }
        }
        Ast::Group { node, .. } => {
            if let Some(r) = anywhere(node) {
                take(r, &mut best);
            }
        }
        Ast::Repeat { node, min, .. } => {
            if *min >= 1
                && let Some(r) = anywhere(node)
            {
                take(r, &mut best);
            }
        }
        Ast::Class(set) => {
            if let Some(e) = class_entry(set) {
                if e.caseless {
                    take(
                        Required {
                            bytes: e.alts,
                            caseless: true,
                            at: 0,
                        },
                        &mut best,
                    );
                } else if let Some(b) = e.single() {
                    take(
                        Required {
                            bytes: alloc::vec![b],
                            caseless: false,
                            at: 0,
                        },
                        &mut best,
                    );
                }
            }
        }
        Ast::Empty | Ast::Assert(_) => {}
    }
    best
}

/// Splits a concatenation into maximal segments with fixed relative offsets.
fn segments(items: &[Ast]) -> Vec<Vec<Entry>> {
    let mut out: Vec<Vec<Entry>> = Vec::new();
    let mut abs = 0usize;
    let mut rel = 0usize;
    let mut exact = true;
    for item in items {
        let f = facts(item);
        if out.is_empty() {
            out.push(Vec::new());
        }
        let base = if exact { abs } else { rel };
        out.last_mut()
            .expect("non-empty")
            .extend(f.bytes.iter().map(|e| Entry {
                at: e.at + base,
                alts: e.alts.clone(),
                caseless: e.caseless,
            }));
        // Fixed-length items extend the active segment; mandatory repeats (`min >= 1`)
        // close the segment and seed the next with one copy of the body.
        if let Some(len) = f.exact_len {
            if exact {
                abs += len;
            } else {
                rel += len;
            }
        } else {
            exact = false;
            let mut next_seg = Vec::new();
            if let Ast::Repeat { node, min, .. } = item
                && *min >= 1
            {
                let bf = facts(node);
                if let Some(blen) = bf.exact_len {
                    next_seg.extend(bf.bytes.iter().map(|e| Entry {
                        at: e.at,
                        alts: e.alts.clone(),
                        caseless: e.caseless,
                    }));
                    rel = blen;
                } else {
                    rel = 0;
                }
            } else {
                rel = 0;
            }
            out.push(next_seg);
        }
    }
    out.retain(|s| !s.is_empty());
    out
}

/// Maximum number of alternative bytes allowed in one skeleton [`Entry`].
pub const MAX_ALTS: usize = 16;

/// A required byte set at an exact offset from match start.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub at: usize,
    pub alts: Vec<u8>,
    pub caseless: bool,
}

impl Entry {
    /// Returns the required byte when `alts` contains a single member.
    #[must_use]
    pub fn single(&self) -> Option<u8> {
        if self.alts.len() == 1 {
            self.alts.first().copied()
        } else {
            None
        }
    }
}

/// Returns all exact-offset required byte sets in ascending offset order.
#[must_use]
pub fn skeleton(ast: &Ast) -> Vec<Entry> {
    facts(ast).bytes
}

/// A required byte set and the `[min_at, max_at]` offset range where it must appear.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MinRun {
    pub alts: Vec<u8>,
    pub caseless: bool,
    pub min_at: usize,
    /// Maximum offset from match start, or [`UNBOUNDED`].
    pub max_at: usize,
}

/// Sentinel `max_at` value for unbounded upper offsets.
pub const UNBOUNDED: usize = usize::MAX;

impl MinRun {
    /// Returns `(min_at, max_at)` when `max_at` is finite.
    #[must_use]
    pub fn bounded(&self) -> Option<(usize, usize)> {
        if self.max_at == UNBOUNDED {
            return None;
        }
        Some((self.min_at, self.max_at))
    }

    /// Returns the single byte when `min_at == max_at` and `alts.len() == 1`.
    #[must_use]
    pub fn single(&self) -> Option<u8> {
        if self.min_at == self.max_at && self.alts.len() == 1 {
            self.alts.first().copied()
        } else {
            None
        }
    }
}

/// Returns all required byte sets and their offset ranges across `ast`.
#[must_use]
pub fn min_runs(ast: &Ast) -> Vec<MinRun> {
    let mut out: Vec<MinRun> = Vec::new();
    collect_min_runs(ast, 0, Some(0), &mut out);
    out.sort_by_key(|r| (r.min_at, r.max_at));
    out.dedup_by(|a, b| {
        a.min_at == b.min_at && a.max_at == b.max_at && a.alts == b.alts && a.caseless == b.caseless
    });
    out
}

fn collect_min_runs(node: &Ast, at_min: usize, at_max: Option<usize>, out: &mut Vec<MinRun>) {
    let hi = at_max.unwrap_or(UNBOUNDED);
    match node {
        Ast::Concat(items) => {
            let mut lo = at_min;
            let mut top = at_max;
            for item in items {
                collect_min_runs(item, lo, top, out);
                let f = facts(item);
                lo = lo.saturating_add(f.min_len);
                top = match (top, f.max_len) {
                    (Some(a), Some(b)) => a.checked_add(b),
                    _ => None,
                };
            }
        }
        Ast::Group { node, .. } => collect_min_runs(node, at_min, at_max, out),
        Ast::Repeat { node, min, .. } => {
            if *min >= 1 {
                collect_min_runs(node, at_min, at_max, out);
            }
        }
        Ast::Alt(branches) => {
            let mut common: Option<Vec<Entry>> = None;
            for b in branches {
                let f = facts(b);
                common = Some(match common {
                    None => f.bytes,
                    Some(acc) => acc.into_iter().filter(|e| f.bytes.contains(e)).collect(),
                });
            }
            for e in common.unwrap_or_default() {
                out.push(MinRun {
                    alts: e.alts,
                    caseless: e.caseless,
                    min_at: at_min.saturating_add(e.at),
                    max_at: hi.saturating_add(e.at),
                });
            }
        }
        Ast::Class(set) => {
            if let Some(e) = class_entry(set) {
                out.push(MinRun {
                    alts: e.alts,
                    caseless: e.caseless,
                    min_at: at_min,
                    max_at: hi,
                });
            }
        }
        Ast::Empty | Ast::Assert(_) => {}
    }
}

pub(crate) struct Facts {
    pub(crate) min_len: usize,
    pub(crate) max_len: Option<usize>,
    pub(crate) exact_len: Option<usize>,
    pub(crate) bytes: Vec<Entry>,
    pub(crate) alt: Option<AltLiterals>,
}

impl Facts {
    fn empty() -> Self {
        Self {
            min_len: 0,
            max_len: Some(0),
            exact_len: Some(0),
            bytes: Vec::new(),
            alt: None,
        }
    }
}

/// Extracts the primary exact-offset [`Prefilter`] from a parsed [`Ast`].
#[must_use]
pub fn required(ast: &Ast) -> Prefilter {
    let f = facts(ast);
    if let Some(r) = best_run(&f.bytes) {
        return Prefilter::One(r);
    }
    match f.alt {
        Some(alt) if alt.lits.len() >= 2 => Prefilter::Alt(alt),
        _ => Prefilter::None,
    }
}

/// Finds the longest contiguous single-byte run with uniform case-folding in `bytes`.
fn best_run(bytes: &[Entry]) -> Option<Required> {
    let mut best: Option<Required> = None;
    let mut i = 0;
    while i < bytes.len() {
        let Some(b0) = bytes[i].single() else {
            i += 1;
            continue;
        };
        let start = bytes[i].at;
        let fold = bytes[i].caseless;
        let mut j = i + 1;
        while j < bytes.len()
            && bytes[j].at == bytes[j - 1].at + 1
            && bytes[j].caseless == fold
            && bytes[j].single().is_some()
        {
            j += 1;
        }
        let len = core::cmp::min(j - i, MAX_LITERAL);
        if best.as_ref().is_none_or(|b| b.bytes.len() < len) {
            best = Some(Required {
                bytes: bytes[i..i + len]
                    .iter()
                    .map(|e| e.single().unwrap_or(b0))
                    .collect(),
                caseless: fold,
                at: start,
            });
        }
        i = j;
    }
    best
}

/// Extracts the contiguous literal run starting at offset 0, if any.
pub(crate) fn run_from_zero(bytes: &[Entry]) -> Option<Required> {
    let first = bytes.first()?;
    let b0 = first.single()?;
    if first.at != 0 {
        return None;
    }
    let fold = first.caseless;
    let mut n = 1;
    while n < bytes.len()
        && bytes[n].at == n
        && bytes[n].caseless == fold
        && bytes[n].single().is_some()
        && n < MAX_LITERAL
    {
        n += 1;
    }
    Some(Required {
        bytes: bytes[..n]
            .iter()
            .map(|e| e.single().unwrap_or(b0))
            .collect(),
        caseless: fold,
        at: 0,
    })
}

/// A required literal occurring after a variable-length gap.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SuffixLiteral {
    pub bytes: Vec<u8>,
    pub caseless: bool,
    pub min_offset: usize,
    pub dot_all: bool,
}

fn is_repeat_dot_all(ast: &Ast) -> bool {
    let mut node = ast;
    while let Ast::Group { node: inner, .. } = node {
        node = inner;
    }
    if let Ast::Repeat { node: inner, .. } = node {
        let mut inner_node = inner.as_ref();
        while let Ast::Group { node: g, .. } = inner_node {
            inner_node = g;
        }
        if let Ast::Class(set) = inner_node {
            return set.contains(b'\n');
        }
    }
    true
}

/// Extracts required literals occurring after variable-length repeats in `ast`.
#[must_use]
pub fn trailing_literals(ast: &Ast) -> Vec<SuffixLiteral> {
    let mut root = ast;
    while let Ast::Group { node, .. } = root {
        root = node;
    }
    let Ast::Concat(items) = root else {
        return Vec::new();
    };

    let mut out: Vec<SuffixLiteral> = Vec::new();
    let mut min_pos = 0usize;
    let mut saw_variable = false;
    let mut cur_dot_all = false;
    let mut cur_entries: Vec<Entry> = Vec::new();
    let mut cur_min_start = 0usize;
    let mut rel_pos = 0usize;

    for item in items {
        let f = facts(item);
        if f.exact_len.is_some() && !saw_variable {
            min_pos = min_pos.saturating_add(f.min_len);
            continue;
        }

        if f.exact_len.is_none() {
            saw_variable = true;
            if is_repeat_dot_all(item) {
                cur_dot_all = true;
            }
            if let Some(r) = best_run(&cur_entries)
                && !r.bytes.is_empty()
            {
                out.push(SuffixLiteral {
                    bytes: r.bytes,
                    caseless: r.caseless,
                    min_offset: cur_min_start,
                    dot_all: cur_dot_all,
                });
            }
            cur_entries.clear();
            min_pos = min_pos.saturating_add(f.min_len);
            cur_min_start = min_pos;
            rel_pos = 0;
        } else {
            if cur_entries.is_empty() {
                cur_min_start = min_pos;
                rel_pos = 0;
            }
            cur_entries.extend(f.bytes.iter().map(|e| Entry {
                at: rel_pos + e.at,
                alts: e.alts.clone(),
                caseless: e.caseless,
            }));
            let len = f.exact_len.unwrap_or(f.min_len);
            rel_pos = rel_pos.saturating_add(len);
            min_pos = min_pos.saturating_add(len);
        }
    }

    if let Some(r) = best_run(&cur_entries)
        && !r.bytes.is_empty()
    {
        out.push(SuffixLiteral {
            bytes: r.bytes,
            caseless: r.caseless,
            min_offset: cur_min_start,
            dot_all: cur_dot_all,
        });
    }

    out
}

pub(crate) fn facts(ast: &Ast) -> Facts {
    match ast {
        Ast::Empty | Ast::Assert(_) => Facts::empty(),
        Ast::Class(set) => {
            // Small multi-byte classes (`2..=MAX_ALTS/2`) also populate `alt`
            // for disjoint single-byte prefiltering without triggering on wide ranges.
            let bytes: Vec<Entry> = class_entry(set).into_iter().collect();
            let alt: Option<AltLiterals> = if (2..=MAX_ALTS as u32 / 2).contains(&set.len()) {
                let lits: Vec<Required> = (0..=255u8)
                    .filter(|&b| set.contains(b))
                    .map(|b| Required {
                        bytes: alloc::vec![b],
                        caseless: false,
                        at: 0,
                    })
                    .collect();
                if lits.len() >= 2 {
                    Some(AltLiterals { at: 0, lits })
                } else {
                    None
                }
            } else {
                None
            };
            Facts {
                min_len: 1,
                max_len: Some(1),
                exact_len: Some(1),
                bytes,
                alt,
            }
        }
        Ast::Concat(items) => {
            let mut pos = 0usize;
            let mut pos_max = Some(0usize);
            let mut known = true;
            let mut bytes: Vec<Entry> = Vec::new();
            let mut alt: Option<AltLiterals> = None;
            for item in items {
                let f = facts(item);
                if known {
                    bytes.extend(f.bytes.iter().map(|e| Entry {
                        at: e.at + pos,
                        alts: e.alts.clone(),
                        caseless: e.caseless,
                    }));
                    if alt.is_none() {
                        alt = f.alt.map(|a| AltLiterals {
                            at: a.at + pos,
                            lits: a.lits,
                        });
                    }
                }
                pos = pos.saturating_add(f.min_len);
                pos_max = f.max_len.and_then(|m| pos_max?.checked_add(m));
                known = known && f.exact_len.is_some();
            }
            Facts {
                min_len: pos,
                max_len: pos_max,
                exact_len: if known { Some(pos) } else { None },
                bytes,
                alt,
            }
        }
        Ast::Group { node, .. } => facts(node),
        Ast::Repeat { node, min, max, .. } => {
            let f = facts(node);
            let min_len = f.min_len.saturating_mul(*min as usize);
            let max_len = match (max, f.max_len) {
                (Some(m), Some(l)) => Some(l.saturating_mul(*m as usize)),
                _ => None,
            };
            let exact_len = match (max, f.exact_len) {
                (Some(m), Some(l)) if m == min => Some(l.saturating_mul(*min as usize)),
                _ => None,
            };
            let (bytes, alt) = if *min >= 1 {
                (f.bytes, f.alt)
            } else {
                (Vec::new(), None)
            };
            Facts {
                min_len,
                max_len,
                exact_len,
                bytes,
                alt,
            }
        }
        Ast::Alt(branches) => {
            let fs: Vec<Facts> = branches.iter().map(facts).collect();
            let min_len = fs.iter().map(|f| f.min_len).min().unwrap_or(0);
            let mut max_len = Some(0usize);
            for f in &fs {
                let (Some(best), Some(l)) = (max_len, f.max_len) else {
                    max_len = None;
                    break;
                };
                max_len = Some(best.max(l));
            }
            let lens: Vec<Option<usize>> = fs.iter().map(|f| f.exact_len).collect();
            let exact_len = if lens.windows(2).all(|w| w[0] == w[1]) {
                lens.first().copied().flatten()
            } else {
                None
            };
            // Intersect exact-offset entries requiring identical `(at, alts, caseless)`.
            let mut bytes: Vec<Entry> = fs.first().map(|f| f.bytes.clone()).unwrap_or_default();
            for f in fs.iter().skip(1) {
                bytes.retain(|e| f.bytes.contains(e));
            }
            bytes.sort_unstable_by_key(|e| e.at);
            let alt = {
                let mut lits: Option<Vec<Required>> = Some(Vec::new());
                for f in &fs {
                    let Some(r) = run_from_zero(&f.bytes) else {
                        lits = None;
                        break;
                    };
                    lits.as_mut().expect("set above").push(r);
                }
                lits.map(|lits| AltLiterals { at: 0, lits })
            };
            Facts {
                min_len,
                max_len,
                exact_len,
                bytes,
                alt,
            }
        }
    }
}

/// Converts a character class of at most [`MAX_ALTS`] bytes into an [`Entry`],
/// collapsing ASCII case pairs into a single caseless byte.
fn class_entry(set: &super::byteclass::ByteSet) -> Option<Entry> {
    let mut alts: Vec<u8> = set.iter().collect();
    if alts.is_empty() || alts.len() > MAX_ALTS {
        return None;
    }
    alts.sort_unstable();
    alts.dedup();
    let caseless =
        alts.len() == 2 && alts[0].eq_ignore_ascii_case(&alts[1]) && alts[0].is_ascii_alphabetic();
    Some(Entry {
        at: 0,
        alts: if caseless {
            alloc::vec![alts[0].to_ascii_lowercase()]
        } else {
            alts
        },
        caseless,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    /// Whether `win` holds `lit`'s bytes, folding where the literal folds.
    fn lit_at(win: &[u8], lit: &Required) -> bool {
        if win.len() < lit.bytes.len() {
            return false;
        }
        win.iter().zip(lit.bytes.iter()).all(|(&a, &b)| {
            if lit.caseless {
                a.eq_ignore_ascii_case(&b)
            } else {
                a == b
            }
        })
    }

    fn req(pat: &[u8]) -> Prefilter {
        let parsed = super::super::syntax::parse(pat).expect("parses");
        required(&parsed.ast)
    }

    fn one(pat: &[u8]) -> Required {
        match req(pat) {
            Prefilter::One(r) => r,
            other => panic!("{pat:?} gave {other:?}, expected one literal"),
        }
    }

    const TRAPS: &[&[u8]] = &[
        b"e",
        b"e.",
        b"e..",
        b"foo.*bar",
        b"e[0-9]",
        b"a|b",
        b"a|b|c",
        b"a|bb|ccc",
        b"[a]bc",
        b"a?bc",
        b"a*bc",
        b"ab*c",
        b"(ab|cd)ef",
        b"(ab|c)d",
        b"(a|(b|c))d",
        b"(?:foo|fop)bar",
        b"^a.*b$",
        b"pub fn",
        b"pub.*fn",
        b"(pub|fn) [a-z]+",
        b"(?i)e.",
        b"(?i)[ab]cd",
        b"a{2,3}b",
        b"(ab)+c",
        b"[a-z]x",
        b"x[a-z]",
        b"a.b.c",
        b"\\d+em",
        b"[a-z]*xyz",
        b"[[:alpha:]]bc",
        b"(a)(b)c",
        b"[0-9][a-z]",
        b"a[0-9]b[0-9]c",
        b"(\\d|\\w)x",
    ];

    const HAYS: &[&[u8]] = &[
        b"e",
        b"x",
        b"abc",
        b"foofoobarfoo",
        b"foo bar fooXbar",
        b"a",
        b"b",
        b"c",
        b"abcabc",
        b"public fn",
        b"pub fn",
        b"pub Xfn",
        b"pubfn",
        b"function",
        b"aXbXc",
        b"1em 2em 3em",
        b"em 1em 12em",
        b"xyz 1xyz 22xyz",
        b"abbc",
        b"aabbc",
        b"XYabc",
        b"a b c",
        b"E. e. E.",
        b"..e..",
        b"aaab",
        b"0a 9z 5a9b7c",
        b"a1b2c",
        b"3x 5x",
        b"pub fn main() {}\n",
        b"    pub fn helper(&self) -> u32 {\n        42\n    }\n",
    ];

    #[test]
    fn a_metacharacter_after_a_literal_keeps_the_literal() {
        let r = one(b"e.");
        assert_eq!(r.bytes, b"e".to_vec());
        assert_eq!(r.at, 0);
        assert!(!r.caseless);
    }

    #[test]
    fn an_unbounded_repeat_hides_what_follows_it() {
        let r = one(b"foo.*bar");
        assert_eq!(r.bytes, b"foo".to_vec());
        assert_eq!(r.at, 0);
    }

    #[test]
    fn a_wide_class_contributes_nothing_and_the_byte_before_it_does() {
        let r = one(b"e[0-9]");
        assert_eq!(r.bytes, b"e".to_vec());
        assert_eq!(r.at, 0);
    }

    #[test]
    fn a_single_member_class_is_a_literal_byte() {
        assert_eq!(one(b"[a]bc").bytes, b"abc".to_vec());
        assert_eq!(one(b"[a]bc").at, 0);
    }

    #[test]
    fn an_alternation_of_two_different_bytes_yields_only_the_alternation() {
        match req(b"a|b") {
            Prefilter::Alt(a) => {
                assert_eq!(a.at, 0);
                let mut got: Vec<Vec<u8>> = a.lits.iter().map(|l| l.bytes.clone()).collect();
                got.sort();
                assert_eq!(got, vec![b"a".to_vec(), b"b".to_vec()]);
            }
            Prefilter::None => panic!("a|b must not yield no literal"),
            other => panic!("a|b gave {other:?}"),
        }
    }

    #[test]
    fn an_optional_byte_is_never_required() {
        assert!(req(b"a?bc").is_none());
        assert!(req(b"a*bc").is_none());
        let r = one(b"ab*c");
        assert_eq!(r.bytes, b"a".to_vec());
        assert_eq!(r.at, 0, "`c` is at offset 2 or later and unusable");
    }

    #[test]
    fn equal_length_branches_leave_the_tail_exact() {
        let r = one(b"(ab|cd)ef");
        assert_eq!(r.bytes, b"ef".to_vec());
        assert_eq!(r.at, 2);
    }

    #[test]
    fn unequal_length_branches_hide_the_tail() {
        match req(b"(ab|c)d") {
            Prefilter::Alt(a) => {
                assert_eq!(a.at, 0);
                let mut got: Vec<Vec<u8>> = a.lits.iter().map(|l| l.bytes.clone()).collect();
                got.sort();
                assert_eq!(got, vec![b"ab".to_vec(), b"c".to_vec()]);
            }
            other => panic!("(ab|c)d gave {other:?}"),
        }
    }

    #[test]
    fn an_anchor_and_a_tail_leave_only_the_anchored_byte() {
        let r = one(b"^a.*b$");
        assert_eq!(r.bytes, b"a".to_vec());
        assert_eq!(r.at, 0);
    }

    #[test]
    fn branches_sharing_a_prefix_share_the_prefilter() {
        let r = one(b"foo|fop");
        assert_eq!(r.bytes, b"fo".to_vec());
        assert_eq!(r.at, 0);
    }

    #[test]
    fn a_caseless_letter_is_a_caseless_literal() {
        let r = one(b"(?i)E.");
        assert_eq!(r.bytes, b"e".to_vec());
        assert!(r.caseless, "the two members are one folded literal");
        let d = one(b"(?i)5.");
        assert!(!d.caseless);
    }

    #[test]
    fn a_wide_caseless_class_contributes_nothing() {
        let r = one(b"(?i)[ab]cd");
        assert_eq!(r.bytes, b"cd".to_vec());
        assert_eq!(r.at, 1);
        assert!(r.caseless);
    }

    #[test]
    fn a_reported_literal_is_present_at_its_offset_in_every_match() {
        let pats: &[&[u8]] = TRAPS;
        let hays: &[&[u8]] = HAYS;
        for pat in pats {
            let Ok(parsed) = super::super::syntax::parse(pat) else {
                continue;
            };
            let prog = super::super::nfa::compile(&parsed.ast, parsed.groups);
            let pre = required(&parsed.ast);
            for hay in hays {
                let mut at = 0usize;
                while at <= hay.len() {
                    let Some(m) = super::super::vm::find(&prog, hay, at) else {
                        break;
                    };
                    match &pre {
                        Prefilter::None => {}
                        Prefilter::One(r) => {
                            let off = m.start + r.at;
                            let got = hay.get(off..off + r.bytes.len());
                            assert!(
                                got.is_some_and(|w| lit_at(w, r)),
                                "{:?} claims {:?} at offset {} of a match {:?} in {:?}",
                                String::from_utf8_lossy(pat),
                                String::from_utf8_lossy(&r.bytes),
                                r.at,
                                m,
                                String::from_utf8_lossy(hay),
                            );
                        }
                        Prefilter::Alt(a) => {
                            let off = m.start + a.at;
                            let end = (off + MAX_LITERAL).min(hay.len());
                            let got = hay.get(off..end);
                            assert!(
                                got.is_some_and(|w| a.lits.iter().any(|l| lit_at(w, l))),
                                "{:?} claims one of {:?} at offset {} of a match {:?} in {:?}",
                                String::from_utf8_lossy(pat),
                                a.lits.iter().map(|l| l.bytes.clone()).collect::<Vec<_>>(),
                                a.at,
                                m,
                                String::from_utf8_lossy(hay),
                            );
                        }
                    }
                    at = m.start + 1;
                }
            }
        }
    }

    #[test]
    fn a_reported_entry_is_present_at_its_offset_in_every_match() {
        for pat in TRAPS {
            let Ok(parsed) = super::super::syntax::parse(pat) else {
                continue;
            };
            let prog = super::super::nfa::compile(&parsed.ast, parsed.groups);
            for e in skeleton(&parsed.ast) {
                for hay in HAYS {
                    let mut at = 0usize;
                    while at <= hay.len() {
                        let Some(m) = super::super::vm::find(&prog, hay, at) else {
                            break;
                        };
                        let off = m.start + e.at;
                        let got = hay.get(off);
                        assert!(
                            got.is_some_and(|&b| {
                                e.alts.contains(&b)
                                    || (e.caseless
                                        && e.alts.iter().any(|a| b.eq_ignore_ascii_case(a)))
                            }),
                            "{:?} claims one of {:?} at offset {} of a match {:?} in {:?}",
                            String::from_utf8_lossy(pat),
                            e.alts,
                            e.at,
                            m,
                            String::from_utf8_lossy(hay),
                        );
                        at = m.start + 1;
                    }
                }
            }
        }
    }

    #[test]
    fn a_reported_anywhere_literal_is_in_every_match() {
        for pat in TRAPS {
            let Ok(parsed) = super::super::syntax::parse(pat) else {
                continue;
            };
            let prog = super::super::nfa::compile(&parsed.ast, parsed.groups);
            let Some(r) = anywhere(&parsed.ast) else {
                continue;
            };
            for hay in HAYS {
                let mut at = 0usize;
                while at <= hay.len() {
                    let Some(m) = super::super::vm::find(&prog, hay, at) else {
                        break;
                    };
                    let got = hay.get(m.start..m.end).unwrap_or_default();
                    assert!(
                        lit_in(got, &r.bytes, r.caseless),
                        "{:?} claims {:?} is in the match {:?} of {:?}",
                        String::from_utf8_lossy(pat),
                        String::from_utf8_lossy(&r.bytes),
                        m,
                        String::from_utf8_lossy(hay),
                    );
                    at = m.start + 1;
                }
            }
        }
    }

    /// Whether `needle` occurs in `win`, folding where the literal folds.
    fn lit_in(win: &[u8], needle: &[u8], caseless: bool) -> bool {
        if needle.len() > win.len() {
            return false;
        }
        (0..=win.len() - needle.len()).any(|i| {
            win[i..i + needle.len()]
                .iter()
                .zip(needle.iter())
                .all(|(&a, &b)| {
                    if caseless {
                        a.eq_ignore_ascii_case(&b)
                    } else {
                        a == b
                    }
                })
        })
    }

    fn run_in_match(hay: &[u8], m: &super::super::vm::Match, run: &MinRun) -> bool {
        let from = m.start + run.min_at;
        let to = m.start + run.max_at.min(hay.len().saturating_sub(1));
        if from >= hay.len() {
            return false;
        }
        (from..=to).any(|i| {
            hay.get(i).is_some_and(|&b| {
                run.alts.contains(&b)
                    || (run.caseless && run.alts.iter().any(|a| b.eq_ignore_ascii_case(a)))
            })
        })
    }

    #[test]
    fn a_reported_min_run_is_in_every_match_somewhere_in_its_range() {
        for pat in TRAPS {
            let Ok(parsed) = super::super::syntax::parse(pat) else {
                continue;
            };
            let prog = super::super::nfa::compile(&parsed.ast, parsed.groups);
            for run in min_runs(&parsed.ast) {
                for hay in HAYS {
                    let mut at = 0usize;
                    while at <= hay.len() {
                        let Some(m) = super::super::vm::find(&prog, hay, at) else {
                            break;
                        };
                        assert!(
                            run_in_match(hay, &m, &run),
                            "{:?} claims one of {:?} at offset {}..={} of a match {:?} in {:?}",
                            String::from_utf8_lossy(pat),
                            run.alts,
                            run.min_at,
                            if run.max_at == UNBOUNDED {
                                UNBOUNDED
                            } else {
                                run.max_at
                            },
                            m,
                            String::from_utf8_lossy(hay),
                        );
                        at = m.start + 1;
                    }
                }
            }
        }
    }

    #[test]
    fn a_variable_prefix_reports_a_range_and_not_a_point() {
        let runs = |pat: &[u8]| {
            let parsed = super::super::syntax::parse(pat).expect("parses");
            min_runs(&parsed.ast)
        };
        let find = |rs: &[MinRun], byte: u8| -> (usize, usize) {
            let r = rs
                .iter()
                .find(|r| r.alts == [byte])
                .unwrap_or_else(|| panic!("no entry for {:?} in {rs:?}", byte as char));
            (r.min_at, r.max_at)
        };

        let rs = runs(b"foo.*bar");
        assert_eq!(
            find(&rs, b'b'),
            (3, UNBOUNDED),
            "`bar` is at offset 3 or later"
        );
        assert_eq!(find(&rs, b'f'), (0, 0), "`foo` is exact");

        let rs = runs(b"\\d+em");
        assert_eq!(find(&rs, b'e'), (1, UNBOUNDED));

        let rs = runs(b"(pub|fn) [a-z]+");
        let sp = rs
            .iter()
            .find(|r| r.alts == *b" ")
            .expect("the space after the alternation is required");
        assert_eq!(
            (sp.min_at, sp.max_at),
            (2, 3),
            "`fn ` puts it at 2, `pub ` at 3"
        );
        assert!(
            sp.bounded().is_some(),
            "a two-wide range is what a check can be made of"
        );

        let rs = runs(b"(ab|cd)ef");
        assert_eq!(find(&rs, b'e'), (2, 2));
    }

    #[test]
    fn nothing_is_ranged_that_the_pattern_does_not_require() {
        let runs = |pat: &[u8]| {
            let parsed = super::super::syntax::parse(pat).expect("parses");
            min_runs(&parsed.ast)
        };
        let find = |rs: &[MinRun], byte: u8| -> (usize, usize) {
            let r = rs
                .iter()
                .find(|r| r.alts == [byte])
                .unwrap_or_else(|| panic!("no entry for {:?} in {rs:?}", byte as char));
            (r.min_at, r.max_at)
        };
        let rs = runs(b"bar.*foo");
        assert_eq!(find(&rs, b'r'), (2, 2), "`bar` is exact");
        assert_eq!(find(&rs, b'f'), (3, UNBOUNDED), "`foo` is after the `.*`");
        assert!(runs(b"a|b").iter().all(|r| r.min_at == 0 && r.max_at == 0));
        let ab = runs(b"a|b");
        assert_eq!(ab.len(), 1, "the coalesced class is one run");
        let mut alts = ab[0].alts.clone();
        alts.sort();
        assert_eq!(alts, vec![b'a', b'b']);
        assert_eq!(find(&runs(b"a?bc"), b'b'), (0, 1));
        assert_eq!(find(&runs(b"a*bc"), b'b'), (0, UNBOUNDED));
        for pat in [&b"\\w+"[..], b".", b"x*", b"[0-9]*", b"(a|b|)"] {
            let rs = runs(pat);
            assert!(
                rs.iter().all(|r| r.min_at == 0 && r.max_at == 0),
                "{:?} has nothing to range over, got {rs:?}",
                String::from_utf8_lossy(pat)
            );
        }
    }

    #[test]
    fn a_caseless_literal_is_present_for_every_spelling() {
        let parsed = super::super::syntax::parse(b"(?i)Er.").expect("parses");
        let pre = required(&parsed.ast);
        let Prefilter::One(r) = pre else {
            panic!("(?i)Er. must yield one literal");
        };
        assert_eq!(r.bytes, b"er".to_vec());
        assert!(r.caseless);
        for hay in [b"ER!", b"er!", b"Er!", b"eR!"] {
            let got = hay.get(r.at..r.at + r.bytes.len()).expect("in range");
            assert!(got.eq_ignore_ascii_case(&r.bytes), "{:?}", hay);
        }
    }

    #[test]
    fn no_offset_appears_twice_in_a_skeleton() {
        for pat in [
            &b"aa"[..],
            b"(ab|ab)c",
            b"a{2,4}b",
            b"(?:aa)+b",
            b"(a)(a)b",
            b"(a*)*b",
            b"a{3}",
            b"(?:abc){2,3}d",
        ] {
            let parsed = super::super::syntax::parse(pat).expect("parses");
            assert_skeleton_sane(&parsed.ast, pat);
        }
    }

    fn assert_skeleton_sane(ast: &Ast, pat: &[u8]) {
        let f = facts(ast);
        for w in f.bytes.windows(2) {
            assert!(
                w[1].at > w[0].at,
                "{:?} repeats or unsorts offsets: {:?}",
                String::from_utf8_lossy(pat),
                f.bytes,
            );
        }
        match ast {
            Ast::Concat(items) | Ast::Alt(items) => {
                for it in items {
                    assert_skeleton_sane(it, pat);
                }
            }
            Ast::Group { node, .. } => assert_skeleton_sane(node, pat),
            Ast::Repeat { node, .. } => assert_skeleton_sane(node, pat),
            Ast::Class(_) | Ast::Empty | Ast::Assert(_) => {}
        }
    }

    #[test]
    fn shapes_with_nothing_required_report_nothing() {
        for pat in [
            &b"a?b"[..],
            b"a*b",
            b".",
            b"(a|)",
            b"[0-9]",
            b"\\w+",
            b"(a|b|)c",
        ] {
            let p = req(pat);
            assert!(
                matches!(p, Prefilter::None | Prefilter::Alt(_)),
                "{:?} gave {:?}",
                String::from_utf8_lossy(pat),
                p,
            );
            assert!(
                !matches!(p, Prefilter::Alt(_)),
                "{:?} has no single byte in common",
                String::from_utf8_lossy(pat),
            );
        }
    }

    #[test]
    fn a_pattern_that_can_match_nothing_but_empty_claims_no_byte() {
        assert!(req(b"a*").is_none());
        assert!(req(b"(a|)").is_none());
        assert!(req(b"").is_none());
    }

    #[test]
    fn a_reported_mask_holds_for_every_match_and_is_exact_when_it_decides() {
        for pat in TRAPS {
            let Ok(parsed) = super::super::syntax::parse(pat) else {
                continue;
            };
            let prog = super::super::nfa::compile(&parsed.ast, parsed.groups);
            let Some(plan) = match_mask(&parsed.ast) else {
                continue;
            };
            let mask = super::super::scan::MatchMask::new(
                plan.branches
                    .iter()
                    .map(|b| super::super::scan::MaskBranch {
                        terms: b
                            .iter()
                            .map(|s| super::super::scan::MaskTerm {
                                class: s.class,
                                shift: s.at,
                            })
                            .collect(),
                    })
                    .collect(),
                plan.decides,
            )
            .expect("the plan is inside the producer's budget");
            for hay in HAYS {
                let mut ls = 0usize;
                while ls < hay.len() {
                    let le = hay[ls..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(hay.len(), |i| ls + i);
                    let line = &hay[ls..le];
                    let width = mask.line_cut().unwrap_or_else(|| mask.width());
                    let mut at = 0usize;
                    while let Some(m) = super::super::vm::find(&prog, line, at) {
                        assert!(
                            mask.holds(line, m.start),
                            "{:?} drops the match {m:?} of {:?}",
                            String::from_utf8_lossy(pat),
                            String::from_utf8_lossy(line),
                        );
                        at = m.start + 1;
                    }
                    if plan.decides {
                        for at in 0..line.len().saturating_sub(width - 1) {
                            assert_eq!(
                                mask.holds(line, at),
                                super::super::vm::matches_at(&prog, line, at),
                                "{:?} DECIDES and disagrees at {at} of {:?}",
                                String::from_utf8_lossy(pat),
                                String::from_utf8_lossy(line),
                            );
                        }
                    }
                    ls = le + 1;
                }
            }
        }
    }

    #[test]
    fn the_published_patterns_lower_to_the_published_masks() {
        let named = |pat: &[u8], _width: usize| -> Vec<Vec<(usize, String)>> {
            let parsed = super::super::syntax::parse(pat).expect("parses");
            let plan = match_mask(&parsed.ast).unwrap_or_else(|| panic!("{pat:?} has no mask"));
            assert!(plan.decides, "{pat:?} does not decide");
            plan.branches
                .iter()
                .map(|b| {
                    b.iter()
                        .map(|s| {
                            let members: String = (0..=255u8)
                                .filter(|&x| s.class.contains(x))
                                .map(|x| x as char)
                                .collect();
                            (s.at, members)
                        })
                        .collect()
                })
                .collect()
        };
        assert_eq!(
            named(b"e[0-9]", 2),
            vec![vec![(0, "e".into()), (1, "0123456789".into())]]
        );
        assert_eq!(named(b"a|b|c", 1), vec![vec![(0, "abc".into())]]);
        assert_eq!(named(b"e", 1), vec![vec![(0, "e".into())]]);
        assert_eq!(
            named(b"(pub|fn) [a-z]+", 5),
            vec![
                vec![
                    (0, "p".into()),
                    (1, "u".into()),
                    (2, "b".into()),
                    (3, " ".into()),
                    (4, "abcdefghijklmnopqrstuvwxyz".into()),
                ],
                vec![
                    (0, "f".into()),
                    (1, "n".into()),
                    (2, " ".into()),
                    (3, "abcdefghijklmnopqrstuvwxyz".into()),
                ],
            ]
        );
        assert_eq!(named(b"let mut", 7).len(), 1);
        assert_eq!(named(b"e.", 2).len(), 1);
    }

    #[test]
    fn a_mask_is_never_more_than_the_pattern() {
        let plan = |pat: &[u8]| {
            let parsed = super::super::syntax::parse(pat).expect("parses");
            match_mask(&parsed.ast)
        };
        assert!(plan(b"^pub fn").is_none());
        assert!(plan(b"pub fn$").is_none());
        assert!(plan(b"\\bpub").is_none());
        assert!(plan(b"(pub) fn").is_some());
        assert!(plan(b"a*").is_none());
        assert!(plan(b"x?").is_none());
        assert!(plan(b"").is_none());
        assert!(plan(b"a|").is_none());
        let p = plan(b"foo.*bar").expect("the prefix still masks");
        assert!(!p.decides, "`.*` slides, so `bar` cannot be placed");
        assert_eq!(p.branches.len(), 1);
        assert_eq!(p.branches[0].len(), 3);
        assert!(p.branches[0].iter().all(|s| s.at < 3));
        let p = plan(b"(?:a|bc.*d)e").expect("the prefix still masks");
        assert!(!p.decides);
        assert_eq!(
            p.branches
                .iter()
                .map(|b| b.iter().map(|s| s.at).collect::<Vec<_>>())
                .collect::<Vec<_>>(),
            vec![vec![0], vec![0, 1]],
            "the sliding branch keeps its own exact bytes and nothing behind them"
        );
        let p = plan(b"a{2,5}").expect("a fixed lower bound still lowers");
        assert!(p.decides);
        assert_eq!(p.branches[0].len(), 2);
        let p = plan(b"ab+").expect("lowers");
        assert!(p.decides);
        assert_eq!(
            p.branches[0].iter().map(|s| s.at).collect::<Vec<_>>(),
            vec![0, 1]
        );
        let p = plan(b"[a-z][a-z]+").expect("lowers");
        assert!(p.decides);
        assert_eq!(
            p.branches[0].iter().map(|s| s.at).collect::<Vec<_>>(),
            vec![0, 1],
            "a `+` after an identical class is a SECOND letter, not a repeat of the first"
        );
    }

    #[test]
    fn a_plain_literal_is_reported_whole_and_at_zero() {
        let r = one(b"pub fn");
        assert_eq!(r.bytes, b"pub fn".to_vec());
        assert_eq!(r.at, 0);
    }
}
