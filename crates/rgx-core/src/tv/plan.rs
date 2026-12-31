// SPDX-License-Identifier: AGPL-3.0-only

//! Query planner for TV packs: record filtering, n-gram pruning, and file-boundary
//! extent coalescing into claimable [`Unit`] slices.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::tv::format::{FileLoc, FileRecord, Manifest, ManifestHead, ManifestSoA, RawManifest};
use crate::tv::query::{ReadMode, SearchConfig, SearchMatch};

/// Calibrated `max_gap` threshold (in bytes) for [`cut_units_with_gap`] per [`ReadMode`].
///
/// - [`ReadMode::Mmap`]: `8 KiB` (two 4 KiB OS pages — no `read(2)` syscall overhead).
/// - [`ReadMode::Buffered`]: `4 KiB` (already resident in RAM).
/// - [`ReadMode::ParallelBuffered`]: [`MAX_EXTENT_GAP`] (`64 KiB`, amortizing `seek` + `read`).
#[inline]
#[must_use]
pub const fn extent_gap_for_mode(mode: ReadMode) -> u64 {
    match mode {
        ReadMode::Mmap => 8 * 1024,
        ReadMode::Buffered => 4 * 1024,
        ReadMode::ParallelBuffered => MAX_EXTENT_GAP as u64,
    }
}

/// Sorts keyed result buckets and concatenates them in deterministic claim order.
pub fn merge_buckets<K: Ord>(
    mut buckets: Vec<(K, Vec<SearchMatch>)>,
    total_lines: usize,
) -> Vec<SearchMatch> {
    buckets.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out: Vec<SearchMatch> = Vec::with_capacity(total_lines);
    for (_, mut b) in buckets {
        out.append(&mut b);
    }
    out
}

/// Partitions kept [`FileRecord`]s into non-empty active records and 0-byte records.
pub fn split_owned(
    files: Vec<FileRecord>,
    config: &SearchConfig,
) -> (Vec<FileRecord>, Vec<FileRecord>) {
    let mut active = Vec::new();
    let mut empty = Vec::new();
    for f in files {
        if !kept(&f, config) {
            continue;
        }
        if f.is_empty {
            empty.push(f);
        } else {
            active.push(f);
        }
    }
    (active, empty)
}

#[inline]
pub fn kept(f: &FileRecord, config: &SearchConfig) -> bool {
    kept_flags(f.is_deleted, f.is_binary, f.length, config)
}

#[inline]
pub fn kept_loc(f: &FileLoc, config: &SearchConfig) -> bool {
    kept_flags(f.is_deleted(), f.is_binary(), f.length, config)
}

/// Returns true if a record is live, satisfies binary-file policy, and fits within `max_file_size`.
#[inline]
pub fn kept_flags(is_deleted: bool, is_binary: bool, length: u64, config: &SearchConfig) -> bool {
    if is_deleted {
        return false;
    }
    if !config.search_binary && is_binary {
        return false;
    }
    match config.max_file_size {
        Some(max) if length > max => return false,
        _ => {}
    }
    true
}

/// Filters cached record indices against `config`'s binary and file-size rules.
pub fn narrow(idx: &[u32], manifest: &Manifest, config: &SearchConfig) -> Vec<u32> {
    if config.search_binary && config.max_file_size.is_none() {
        return idx.to_vec();
    }
    idx.iter()
        .copied()
        .filter(|&i| kept(&manifest.files[i as usize], config))
        .collect()
}

/// Partitions `locs` indices into non-empty active records and 0-byte records.
pub fn split_locs(locs: &[FileLoc], config: &SearchConfig) -> (Vec<u32>, Vec<u32>) {
    let mut active = Vec::with_capacity(locs.len());
    let mut empty = Vec::new();
    for (i, f) in locs.iter().enumerate() {
        if !kept_loc(f, config) {
            continue;
        }
        if f.is_empty() {
            empty.push(i as u32);
        } else {
            active.push(i as u32);
        }
    }
    (active, empty)
}

/// Vertical SoA equivalent of [`split_locs`]: touches only `flags` and `lengths`
/// instead of striding across full 112-byte [`FileLoc`] structs.
pub fn split_soa(soa: &ManifestSoA, config: &SearchConfig) -> (Vec<u32>, Vec<u32>) {
    let n = soa.len();
    let mut active = Vec::with_capacity(n);
    let mut empty = Vec::new();
    for i in 0..n {
        let flags = soa.flags[i];
        let is_deleted = flags & FileLoc::FLAG_DELETED != 0;
        let is_binary = flags & FileLoc::FLAG_BINARY != 0;
        let length = soa.lengths[i];
        if !kept_flags(is_deleted, is_binary, length, config) {
            continue;
        }
        if flags & FileLoc::FLAG_EMPTY != 0 {
            empty.push(i as u32);
        } else {
            active.push(i as u32);
        }
    }
    (active, empty)
}

/// Vertical SoA pre-plan n-gram pruning: iterates contiguous [`ManifestSoA::ngrams`]
/// and [`ManifestSoA::flags`] arrays with minimal cache footprint.
pub fn prune_by_ngram_soa(
    active: Vec<u32>,
    soa: &ManifestSoA,
    query: Option<&crate::ngram::NgramSig512>,
    rollup_ok: bool,
) -> (Vec<u32>, usize) {
    if crate::ablate_extents() {
        return (active, 0);
    }
    let Some(q) = query else {
        return (active, 0);
    };
    let mut pruned = 0usize;
    let mut out = Vec::with_capacity(active.len());
    for i in active {
        let idx = i as usize;
        let sig_covers_adapter = soa.flags[idx] & FileLoc::SIG_COVERS_ADAPTER != 0;
        if crate::ngram::may_reject(
            &soa.ngrams[idx],
            crate::ngram::covered_raw_bytes(sig_covers_adapter, rollup_ok),
            q,
        ) {
            pruned += 1;
        } else {
            out.push(i);
        }
    }
    (out, pruned)
}

/// Multi-branch SoA pre-plan n-gram pruning: rejects a record only if every
/// query signature in `queries` rejects it.
pub fn prune_by_ngram_any_soa(
    active: Vec<u32>,
    soa: &ManifestSoA,
    queries: Option<&[crate::ngram::NgramSig512]>,
    rollup_ok: bool,
) -> (Vec<u32>, usize) {
    if crate::ablate_extents() {
        return (active, 0);
    }
    let Some(qs) = queries else {
        return (active, 0);
    };
    if qs.is_empty() {
        return (active, 0);
    }
    if qs.len() == 1 {
        return prune_by_ngram_soa(active, soa, Some(&qs[0]), rollup_ok);
    }
    let mut pruned = 0usize;
    let mut out = Vec::with_capacity(active.len());
    for i in active {
        let idx = i as usize;
        let sig_covers_adapter = soa.flags[idx] & FileLoc::SIG_COVERS_ADAPTER != 0;
        let covered = crate::ngram::covered_raw_bytes(sig_covers_adapter, rollup_ok);
        if qs
            .iter()
            .all(|q| crate::ngram::may_reject(&soa.ngrams[idx], covered, q))
        {
            pruned += 1;
        } else {
            out.push(i);
        }
    }
    (out, pruned)
}

/// Filters `active` record indices by `query`'s n-gram signature (skipped when `RGX_ABLATE_EXTENTS` is set).
pub fn prune_by_ngram(
    active: Vec<u32>,
    locs: &[FileLoc],
    query: Option<&crate::ngram::NgramSig512>,
    rollup_ok: bool,
) -> (Vec<u32>, usize) {
    if crate::ablate_extents() {
        return (active, 0);
    }
    let Some(q) = query else {
        return (active, 0);
    };
    let mut pruned = 0usize;
    let mut out = Vec::with_capacity(active.len());
    for i in active {
        let f = &locs[i as usize];
        if crate::ngram::may_reject(
            &f.ngram,
            crate::ngram::covered_raw_bytes(f.sig_covers_adapter(), rollup_ok),
            q,
        ) {
            pruned += 1;
        } else {
            out.push(i);
        }
    }
    (out, pruned)
}

#[derive(Clone, Copy)]
pub struct Unit {
    /// Index into the plan's pack order.
    pub pack: u32,
    /// Half-open index range `files[first..last]` covered by this unit.
    pub first: u32,
    pub last: u32,
    /// Byte range `start..start + len` within the pack payload (`u64` for >4 GiB single-file packs).
    pub start: u64,
    pub len: u64,
}

/// Target byte size per claimable unit (1 MiB); single files exceeding this form dedicated units.
pub const UNIT_BYTES: u32 = 1 << 20;

/// Default maximum unread gap (64 KiB) spanned between consecutive surviving files in one unit.
pub const MAX_EXTENT_GAP: u32 = 64 * 1024;

/// Planned pack reads, surviving file ranges, and longest-first claimable [`Unit`]s.
pub struct PackPlan {
    pub raw: Arc<RawManifest>,
    pub locs: Arc<Vec<FileLoc>>,
    /// Original 0-based manifest record index for each `locs` entry (keeps `subsig.tvs` aligned).
    pub orig_indices: Arc<Vec<u32>>,
    pub files: Vec<u32>,
    /// Pack `p` owns `files[bounds[p]..bounds[p + 1]]`.
    pub bounds: Vec<u32>,
    /// Claimable pack extents sorted longest-first.
    pub units: Vec<Unit>,
}

enum SlotLookup {
    Dense(Vec<u32>),
    Sparse(alloc::collections::BTreeMap<u32, u32>),
}

impl SlotLookup {
    fn from_head(head: &ManifestHead) -> Self {
        const DENSE_LIMIT: usize = 1 << 16;
        let max_id = head.packs.iter().map(|p| p.pack_id).max().unwrap_or(0) as usize;
        if max_id <= DENSE_LIMIT {
            let mut slot_of = vec![u32::MAX; max_id + 1];
            for (pos, p) in head.packs.iter().enumerate() {
                slot_of[p.pack_id as usize] = pos as u32;
            }
            Self::Dense(slot_of)
        } else {
            let mut map = alloc::collections::BTreeMap::new();
            for (pos, p) in head.packs.iter().enumerate() {
                map.insert(p.pack_id, pos as u32);
            }
            Self::Sparse(map)
        }
    }

    fn get(&self, id: u32) -> Option<u32> {
        match self {
            Self::Dense(v) => v.get(id as usize).copied().filter(|&p| p != u32::MAX),
            Self::Sparse(m) => m.get(&id).copied(),
        }
    }
}

impl PackPlan {
    pub fn build(
        raw: Arc<RawManifest>,
        head: &ManifestHead,
        locs: Arc<Vec<FileLoc>>,
        active: &[u32],
    ) -> PackPlan {
        let np = head.packs.len();
        let lookup = SlotLookup::from_head(head);

        let mut counts = vec![0u32; np];
        for &fi in active {
            if let Some(pos) = lookup.get(locs[fi as usize].pack_id) {
                counts[pos as usize] += 1;
            }
        }

        let mut bounds = vec![0u32; np + 1];
        for i in 0..np {
            bounds[i + 1] = bounds[i] + counts[i];
        }

        // `active` is ascending, so every pack's run comes out ascending too.
        let mut files = vec![0u32; bounds[np] as usize];
        let mut fill: Vec<u32> = bounds[..np].to_vec();
        for &fi in active {
            if let Some(pos) = lookup.get(locs[fi as usize].pack_id) {
                let w = &mut fill[pos as usize];
                files[*w as usize] = fi;
                *w += 1;
            }
        }

        let orig_indices = Arc::new((0..locs.len() as u32).collect());
        let units = cut_units(&files, &bounds, &locs);
        PackPlan {
            raw,
            locs,
            orig_indices,
            files,
            bounds,
            units,
        }
    }

    /// Build a [`PackPlan`] directly from [`super::format::ManifestSoA`] + `active`
    /// indices, materializing [`FileLoc`] structs **only** for surviving records.
    pub fn build_from_soa(
        raw: Arc<RawManifest>,
        head: &ManifestHead,
        soa: &super::format::ManifestSoA,
        active: &[u32],
    ) -> PackPlan {
        Self::build_from_soa_with_gap(raw, head, soa, active, u64::from(MAX_EXTENT_GAP))
    }

    /// Backend-calibrated form of [`Self::build_from_soa`] passing `max_gap` to
    /// [`cut_units_with_gap`] (`bpath` Monge DAG extent coalescer).
    pub fn build_from_soa_with_gap(
        raw: Arc<RawManifest>,
        head: &ManifestHead,
        soa: &super::format::ManifestSoA,
        active: &[u32],
        max_gap: u64,
    ) -> PackPlan {
        let np = head.packs.len();
        let lookup = SlotLookup::from_head(head);

        let mut counts = vec![0u32; np];
        let mut locs = Vec::with_capacity(active.len());
        let mut orig_indices = Vec::with_capacity(active.len());
        let mut kept_pos: Vec<u32> = Vec::with_capacity(active.len());
        for &fi in active {
            let pid = soa.pack_ids[fi as usize];
            if let Some(pos) = lookup.get(pid) {
                counts[pos as usize] += 1;
                locs.push(soa.loc(fi as usize));
                orig_indices.push(fi);
                kept_pos.push(pos);
            }
        }

        let mut bounds = vec![0u32; np + 1];
        for i in 0..np {
            bounds[i + 1] = bounds[i] + counts[i];
        }

        let mut files = vec![0u32; bounds[np] as usize];
        let mut fill: Vec<u32> = bounds[..np].to_vec();
        for (dense_idx, pos) in kept_pos.into_iter().enumerate() {
            let w = &mut fill[pos as usize];
            files[*w as usize] = dense_idx as u32;
            *w += 1;
        }

        let locs = Arc::new(locs);
        let orig_indices = Arc::new(orig_indices);
        let units = cut_units_with_gap(&files, &bounds, &locs, max_gap);
        PackPlan {
            raw,
            locs,
            orig_indices,
            files,
            bounds,
            units,
        }
    }
}

/// Cuts each pack's surviving file run into file-aligned units of at most [`UNIT_BYTES`]
/// using [`MAX_EXTENT_GAP`], sorted longest-first.
pub fn cut_units(files: &[u32], bounds: &[u32], locs: &[FileLoc]) -> Vec<Unit> {
    cut_units_with_gap(files, bounds, locs, u64::from(MAX_EXTENT_GAP))
}

/// Cut every pack's surviving file run into units of at most [`UNIT_BYTES`] using
/// `bpath`'s exact $O(m)$ Monge shortest-path DAG coalescer parameterized by `max_gap`.
///
/// Any hole of `max_gap` bytes or more splits immediately; inside runs whose total span
/// exceeds [`UNIT_BYTES`], mandatory cuts are placed across the widest interior holes so
/// unread rejected bytes are skipped rather than spanned greedily. Under
/// `RGX_ABLATE_EXTENTS`, every hole is spanned up to [`UNIT_BYTES`] verbatim.
pub fn cut_units_with_gap(
    files: &[u32],
    bounds: &[u32],
    locs: &[FileLoc],
    max_gap: u64,
) -> Vec<Unit> {
    let ablate = crate::ablate_extents();
    let mut units: Vec<Unit> = Vec::with_capacity(bounds.len());
    let mut extents: Vec<(u64, u64)> = Vec::new();
    for p in 0..bounds.len().saturating_sub(1) {
        let (from, to) = (bounds[p] as usize, bounds[p + 1] as usize);
        if from >= to {
            continue;
        }
        if ablate {
            let mut k = from;
            while k < to {
                let first = k;
                let start = locs[files[k] as usize].offset;
                let mut end = start;
                while k < to {
                    let f = &locs[files[k] as usize];
                    let f_end = f.offset.saturating_add(f.length);
                    if k > first && f_end.saturating_sub(start) > u64::from(UNIT_BYTES) {
                        break;
                    }
                    end = end.max(f_end);
                    k += 1;
                }
                units.push(Unit {
                    pack: p as u32,
                    first: first as u32,
                    last: k as u32,
                    start,
                    len: end.saturating_sub(start),
                });
            }
            continue;
        }

        extents.clear();
        extents.reserve(to - from);
        for &fi in &files[from..to] {
            let f = &locs[fi as usize];
            extents.push((f.offset, f.offset.saturating_add(f.length)));
        }
        let groups =
            crate::bpath_prim::coalesce_extents_dag(&extents, max_gap, u64::from(UNIT_BYTES));
        for (gf, gl) in groups {
            let start = extents[gf].0;
            let mut end = start;
            for &(_, e) in &extents[gf..gl] {
                end = end.max(e);
            }
            units.push(Unit {
                pack: p as u32,
                first: (from + gf) as u32,
                last: (from + gl) as u32,
                start,
                len: end.saturating_sub(start),
            });
        }
    }
    units.sort_by_key(|u| core::cmp::Reverse(u.len));
    units
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ngram::{build_stored_sig512, query_sig512};
    use crate::tv::format::FileLoc;

    fn loc(id: u64, offset: u64, length: u64) -> FileLoc {
        FileLoc::test_loc(id, 0, offset, length, 0)
    }

    fn with_sig(mut f: FileLoc, text: &[u8]) -> FileLoc {
        f.ngram = build_stored_sig512(text).into_words();
        f
    }

    #[test]
    fn a_gap_at_the_threshold_ends_the_unit_and_one_under_it_does_not() {
        let at = u64::from(MAX_EXTENT_GAP);
        let under = u64::from(MAX_EXTENT_GAP - 1);

        let locs = vec![loc(0, 0, 100), loc(1, 100 + at, 50)];
        let units = cut_units(&[0, 1], &[0, 2], &locs);
        assert_eq!(
            units.len(),
            2,
            "a hole exactly at MAX_EXTENT_GAP must end the unit, not be read"
        );

        let locs = vec![loc(0, 0, 100), loc(1, 100 + under, 50)];
        let units = cut_units(&[0, 1], &[0, 2], &locs);
        assert_eq!(
            units.len(),
            1,
            "a hole one byte under MAX_EXTENT_GAP must be read with its files"
        );
    }

    #[test]
    fn a_chain_of_small_gaps_collapses_into_one_unit() {
        // f0 [0,100), f1 [110,210), f2 [220,320): two 10-byte holes.
        let locs = vec![loc(0, 0, 100), loc(1, 110, 100), loc(2, 220, 100)];
        let units = cut_units(&[0, 1, 2], &[0, 3], &locs);
        assert_eq!(units.len(), 1, "small holes merge into one extent");
        assert_eq!((units[0].start, units[0].len), (0, 320));
    }

    #[test]
    fn every_file_sits_whole_inside_exactly_one_unit() {
        let locs = vec![
            loc(0, 0, 100),
            loc(1, 200, 50),
            loc(2, 100_000, 50),
            loc(3, 100_100, 10),
        ];
        let units = cut_units(&[0, 1, 2, 3], &[0, 4], &locs);
        for (i, f) in locs.iter().enumerate() {
            let covering: Vec<&Unit> = units
                .iter()
                .filter(|u| (u.first..u.last).contains(&(i as u32)))
                .collect();
            assert_eq!(
                covering.len(),
                1,
                "file {i} must be claimed by exactly one unit"
            );
            let u = covering[0];
            let (s, e) = (u.start, u.start + u.len);
            assert!(
                f.offset >= s && f.offset + f.length <= e,
                "file {i} must sit whole inside its unit's byte range"
            );
        }
        for u in &units {
            let (s, e) = (u.start, u.start + u.len);
            assert!(
                !(s < 250 && e > 100_000),
                "no unit may span the hole past the threshold"
            );
        }
    }

    #[test]
    fn the_pre_plan_filter_leaves_holes_the_cut_never_reads() {
        let q = query_sig512("needle", false).expect("a literal query has a signature");
        let a = with_sig(loc(0, 0, 100), b"needle at the start");
        let b = with_sig(loc(1, 100, 70_000), b"nothing to see here at all");
        let c = with_sig(loc(2, 70_100, 100), b"needle at the end");
        let locs = vec![a, b, c];

        let (kept, pruned) = prune_by_ngram(vec![0, 1, 2], &locs, Some(&q), true);
        assert_eq!(
            pruned, 1,
            "the record without the needle's grams is rejected"
        );
        assert_eq!(kept, vec![0, 2]);

        let units = cut_units(&kept, &[0, 2], &locs);
        assert_eq!(
            units.len(),
            2,
            "the rejected record's 70,000-byte span is a hole the cut skips"
        );
        let read: u64 = units.iter().map(|u| u.len).sum();
        assert_eq!(
            read, 200,
            "only the kept spans are read; the hole is never paid for"
        );
    }

    #[test]
    fn a_small_hole_is_read_rather_than_issued_around() {
        let q = query_sig512("needle", false).expect("a literal query has a signature");
        let a = with_sig(loc(0, 0, 100), b"needle at the start");
        let b = with_sig(loc(1, 100, 1_000), b"nothing to see here at all");
        let c = with_sig(loc(2, 1_100, 100), b"needle at the end");
        let locs = vec![a, b, c];

        let (kept, pruned) = prune_by_ngram(vec![0, 1, 2], &locs, Some(&q), true);
        assert_eq!((kept.as_slice(), pruned), (&[0u32, 2u32][..], 1));
        let units = cut_units(&kept, &[0, 2], &locs);
        assert_eq!(
            units.len(),
            1,
            "a hole under the threshold is read with its neighbours: one \
             extent per surviving file would cost more than the skip saves"
        );
    }

    #[test]
    fn a_rollup_under_a_foreign_fingerprint_is_never_rejected() {
        let q = query_sig512("needle", false).expect("a literal query has a signature");
        let plain = with_sig(loc(0, 0, 100), b"nothing to see here at all");
        let rollup = with_sig(
            FileLoc::test_loc(1, 0, 100, 100, FileLoc::SIG_COVERS_ADAPTER),
            b"nothing to see here at all",
        );
        let locs = vec![plain, rollup];

        let (kept, pruned) = prune_by_ngram(vec![0, 1], &locs, Some(&q), false);
        assert_eq!(pruned, 1);
        assert_eq!(
            kept,
            vec![1],
            "a rollup the query cannot vouch for must stand unfiltered"
        );

        let (kept, pruned) = prune_by_ngram(vec![0, 1], &locs, Some(&q), true);
        assert_eq!(pruned, 2);
        assert!(kept.is_empty());
    }

    #[test]
    fn the_ablation_rejects_nothing() {
        let _guard = crate::ABLATE_EXTENTS_LOCK.lock().unwrap();
        let q = query_sig512("needle", false).expect("a literal query has a signature");
        let a = with_sig(loc(0, 0, 100), b"nothing to see here at all");
        let locs = vec![a];

        let (_, pruned) = prune_by_ngram(vec![0], &locs, Some(&q), true);
        assert_eq!(pruned, 1);

        crate::set_ablate_extents(true);
        let (kept, pruned) = prune_by_ngram(vec![0], &locs, Some(&q), true);
        let hole = vec![loc(0, 0, 100), loc(1, 100 + u64::from(MAX_EXTENT_GAP), 50)];
        let units = cut_units(&[0, 1], &[0, 2], &hole);
        crate::set_ablate_extents(false);
        assert_eq!(
            pruned, 0,
            "the ablation's cost is the plan, never the answer"
        );
        assert_eq!(kept, vec![0]);
        assert_eq!(
            units.len(),
            1,
            "under the ablation no hole is skipped, at any size"
        );
    }

    #[test]
    fn soa_split_and_prune_match_aos_locs() {
        let q = query_sig512("needle", false).expect("literal query");
        let a = with_sig(loc(0, 0, 100), b"needle inside alpha");
        let b = with_sig(
            FileLoc::test_loc(1, 0, 100, 200, FileLoc::FLAG_BINARY),
            b"nothing here",
        );
        let c = with_sig(FileLoc::test_loc(2, 0, 300, 0, FileLoc::FLAG_EMPTY), b"");
        let d = with_sig(loc(3, 300, 500), b"plain text without match");
        let locs = vec![a, b, c, d];
        let loc_flags = |l: &FileLoc| {
            (if l.is_empty() { FileLoc::FLAG_EMPTY } else { 0 })
                | (if l.is_deleted() {
                    FileLoc::FLAG_DELETED
                } else {
                    0
                })
                | (if l.is_binary() {
                    FileLoc::FLAG_BINARY
                } else {
                    0
                })
                | (if l.sig_covers_adapter() {
                    FileLoc::SIG_COVERS_ADAPTER
                } else {
                    0
                })
                | (if l.is_pre_extracted() {
                    FileLoc::FLAG_PRE_EXTRACTED
                } else {
                    0
                })
        };
        let soa = ManifestSoA {
            file_ids: locs.iter().map(|l| l.file_id).collect(),
            pack_ids: locs.iter().map(|l| l.pack_id).collect(),
            offsets: locs.iter().map(|l| l.offset).collect(),
            lengths: locs.iter().map(|l| l.length).collect(),
            path_at: locs.iter().map(|l| l.path_at).collect(),
            path_len: locs.iter().map(|l| l.path_len).collect(),
            ngrams: locs.iter().map(|l| l.ngram).collect(),
            flags: locs.iter().map(loc_flags).collect(),
        };
        let cfg = SearchConfig {
            threads: 1,
            ngram_queries: None,
            start_threads: None,
            widen: false,
            read_mode: crate::tv::query::ReadMode::ParallelBuffered,
            packs_per_thread: 1,
            line_numbers: true,
            count_only: false,
            before_context: 0,
            after_context: 0,
            engine: crate::tv::query::EngineMode::Auto,
            buffer_capacity: None,
            validate_freshness: false,
            search_binary: false,
            max_file_size: None,
            unmap: crate::tv::query::Unmap::Explicit,
            extract_fp: None,
            ngram_query: Some(q),
            verify_crc: true,
        };
        let (act_aos, emp_aos) = split_locs(&locs, &cfg);
        let (act_soa, emp_soa) = split_soa(&soa, &cfg);
        assert_eq!(act_aos, act_soa);
        assert_eq!(emp_aos, emp_soa);
        assert_eq!(
            prune_by_ngram(act_aos, &locs, Some(&q), true),
            prune_by_ngram_soa(act_soa, &soa, Some(&q), true)
        );
    }

    #[test]
    fn dag_cut_places_mandatory_unit_split_on_interior_hole_instead_of_reading_it() {
        // Total span > UNIT_BYTES (1 MiB) forces 2 units even though the 60 KiB
        // hole is under MAX_EXTENT_GAP (64 KiB). A greedy left-to-right cut spans
        // the 60 KiB hole in unit 0 and splits at the 0-byte boundary before file 2;
        // the Monge DAG cut places the mandatory split across the 60 KiB hole so
        // zero hole bytes are read.
        let hole = 60 * 1024;
        let f0 = loc(0, 0, 400 * 1024);
        let f1 = loc(1, 400 * 1024 + hole, 500 * 1024);
        let f2 = loc(2, 900 * 1024 + hole, 450 * 1024);
        let locs = vec![f0, f1, f2];
        let units = cut_units(&[0, 1, 2], &[0, 3], &locs);
        assert_eq!(units.len(), 2);
        let total_read: u64 = units.iter().map(|u| u.len).sum();
        assert_eq!(
            total_read,
            (400 + 500 + 450) * 1024,
            "the 60 KiB rejected hole is skipped completely at the mandatory unit boundary"
        );
    }
}
