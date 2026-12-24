// SPDX-License-Identifier: AGPL-3.0-only

//! Sidecar signature index (`subsig.tvs`): digit-partitioned 512-bit file signatures,
//! 4 KiB (+255 B overlap) sub-block windows for 64 KiB+ files, and JSON `\uXXXX` /
//! clean-RFC-8259 metadata flags.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::compress::crc32::crc32;
use crate::memmap2::Mmap;
use crate::tanukijson::tesla::{JsonSig512, build_sig512};
use crate::tanukijson::{has_leading_jsonc, is_jsonc_candidate};

use super::builder::UnitSigner;
use super::format::{Manifest, PackHeader};

pub const SUBSIG_FILENAME: &str = "subsig.tvs";
const SUBSIG_MAGIC: &[u8; 8] = b"RGXTVSS1";
const SUBSIG_VERSION: u32 = 1;
pub const WINDOW_STRIDE: usize = 4096;
pub const WINDOW_OVERLAP: usize = 255;
pub const MAX_CLAUSE_LITERAL_LEN: usize = WINDOW_OVERLAP + 1; // 256 bytes
const MAX_WINDOWS_PER_FILE: usize = 16_384; // 64 MiB cap per file for sub-block pool
const HEADER_SIZE: usize = 64;

pub const FLAG_VALID: u8 = 1 << 0;
pub const FLAG_HAS_UNICODE_ESC: u8 = 1 << 1;
pub const FLAG_CLEAN_JSON: u8 = 1 << 2;

/// Precomputed per-record sidecar signature entry produced during parallel store ingestion.
#[derive(Clone, Debug)]
pub struct PreparedSubsig {
    pub file_sig: [u64; 8],
    pub flags: u8,
    pub blocks: Vec<[u64; 8]>,
}

impl PreparedSubsig {
    pub fn empty() -> Self {
        Self {
            file_sig: [0u64; 8],
            flags: 0,
            blocks: Vec::new(),
        }
    }
}

#[inline]
fn decoded_cow(bytes: &[u8]) -> alloc::borrow::Cow<'_, [u8]> {
    match crate::encoding::sniff(bytes) {
        Some(crate::encoding::Bom::Utf8) => alloc::borrow::Cow::Borrowed(
            crate::encoding::strip_bom(crate::encoding::Bom::Utf8, bytes),
        ),
        Some(bom) => alloc::borrow::Cow::Owned(crate::encoding::decode(bom, bytes)),
        None => alloc::borrow::Cow::Borrowed(bytes),
    }
}

#[inline]
fn is_json_like_path(rel_path: &str) -> bool {
    let lower = rel_path.as_bytes();
    let dot = lower.iter().rposition(|&b| b == b'.');
    let Some(pos) = dot else {
        return false;
    };
    let ext = &rel_path[pos + 1..];
    ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("jsonc")
        || ext.eq_ignore_ascii_case("jsonl")
        || ext.eq_ignore_ascii_case("ndjson")
}

/// Computes a [`PreparedSubsig`] for `raw_bytes` (plus any extra adapter `extra_units`).
pub fn build_prepared_subsig(
    rel_path: &str,
    raw_bytes: &[u8],
    is_binary: bool,
    extra_units: &[Vec<u8>],
) -> PreparedSubsig {
    if raw_bytes.is_empty() {
        return PreparedSubsig::empty();
    }
    let mut flags = FLAG_VALID;
    if crate::memchr::memmem::find(raw_bytes, b"\\u").is_some() {
        flags |= FLAG_HAS_UNICODE_ESC;
    }
    if !is_binary
        && is_json_like_path(rel_path)
        && !has_leading_jsonc(raw_bytes)
        && !is_jsonc_candidate(raw_bytes)
    {
        flags |= FLAG_CLEAN_JSON;
    }

    let primary = decoded_cow(raw_bytes);
    let mut sig: JsonSig512 = build_sig512(&primary);
    for unit in extra_units {
        let dec = decoded_cow(unit);
        sig.merge_or(&build_sig512(&dec));
    }

    // Build 4 KiB (+255 B overlap) sub-block window signatures for single-stream non-binary files
    // larger than one window so file-level Bloom saturation on 64 KiB+ files never blinds pruning.
    let mut blocks = Vec::new();
    if extra_units.is_empty()
        && !is_binary
        && primary.len() > WINDOW_STRIDE
        && primary.len() <= MAX_WINDOWS_PER_FILE * WINDOW_STRIDE
    {
        let n_win = primary.len().div_ceil(WINDOW_STRIDE);
        blocks.reserve_exact(n_win);
        let mut start = 0usize;
        while start < primary.len() {
            let end = (start + WINDOW_STRIDE + WINDOW_OVERLAP).min(primary.len());
            blocks.push(build_sig512(&primary[start..end]).into_words());
            start += WINDOW_STRIDE;
        }
    }

    PreparedSubsig {
        file_sig: sig.into_words(),
        flags,
        blocks,
    }
}

#[inline]
fn pack_meta(block_start: u32, block_count: u16, flags: u8) -> u64 {
    u64::from(block_start) | (u64::from(block_count) << 32) | (u64::from(flags) << 48)
}

#[inline]
fn unpack_meta(word: u64) -> (u32, u16, u8) {
    (word as u32, (word >> 32) as u16, (word >> 48) as u8)
}

#[inline]
fn align64(n: usize) -> usize {
    (n + 63) & !63
}

/// Atomically writes `store_dir/subsig.tvs` for `generation` from `entries` (1:1 with `manifest.files`).
pub fn publish_subsig_atomic(
    store_dir: &Path,
    generation: u64,
    entries: &[PreparedSubsig],
) -> io::Result<()> {
    let file_count = entries.len();
    let total_blocks: usize = entries
        .iter()
        .map(|e| {
            if e.blocks.len() <= u16::MAX as usize {
                e.blocks.len()
            } else {
                0
            }
        })
        .sum();
    if total_blocks > u32::MAX as usize {
        return Ok(());
    }

    let sigs_bytes = file_count * 64;
    let meta_bytes = align64(file_count * 8);
    let blocks_bytes = total_blocks * 64;
    let body_len = sigs_bytes + meta_bytes + blocks_bytes;
    let mut buf = Vec::with_capacity(HEADER_SIZE + body_len);
    buf.resize(HEADER_SIZE, 0);

    // Section 1A: file_sigs (`file_count * 64` bytes, 64-byte aligned).
    for e in entries {
        for &w in &e.file_sig {
            buf.extend_from_slice(&w.to_le_bytes());
        }
    }

    // Section 1B: file_meta (`file_count * 8` bytes, padded to 64-byte alignment).
    let mut cur_block: u32 = 0;
    for e in entries {
        let bcount = if e.blocks.len() <= u16::MAX as usize {
            e.blocks.len() as u16
        } else {
            0
        };
        let meta = pack_meta(cur_block, bcount, e.flags);
        buf.extend_from_slice(&meta.to_le_bytes());
        cur_block += u32::from(bcount);
    }
    buf.resize(HEADER_SIZE + sigs_bytes + meta_bytes, 0);

    // Section 2: block_sigs (`total_blocks * 64` bytes, 64-byte aligned).
    for e in entries {
        if e.blocks.len() <= u16::MAX as usize {
            for blk in &e.blocks {
                for &w in blk {
                    buf.extend_from_slice(&w.to_le_bytes());
                }
            }
        }
    }

    debug_assert_eq!(buf.len(), HEADER_SIZE + body_len);
    let body_crc = crc32(&buf[HEADER_SIZE..]);

    buf[0..8].copy_from_slice(SUBSIG_MAGIC);
    buf[8..12].copy_from_slice(&SUBSIG_VERSION.to_le_bytes());
    buf[12..16].copy_from_slice(&(WINDOW_STRIDE as u32).to_le_bytes());
    buf[16..24].copy_from_slice(&generation.to_le_bytes());
    buf[24..32].copy_from_slice(&(file_count as u64).to_le_bytes());
    buf[32..40].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    buf[40..44].copy_from_slice(&body_crc.to_le_bytes());

    let tmp_path = store_dir.join("subsig.tvs.tmp");
    let dst_path = store_dir.join(SUBSIG_FILENAME);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&buf)?;
    }
    fs::rename(&tmp_path, &dst_path)?;
    Ok(())
}

/// Captures reusable [`PreparedSubsig`] entries from an existing `subsig.tvs` matching
/// `prev_manifest`, keyed by `(file_id, length, crc32)` so incremental updates and
/// compaction carry forward unchanged signatures in `O(1)` without re-reading `.tvp` packs.
pub fn capture_reusable_subsigs(
    store_dir: &Path,
    prev_manifest: &Manifest,
) -> Option<HashMap<(u64, u64, u32), PreparedSubsig>> {
    let pv = SubsigView::open_unchecked_gen(store_dir)?;
    if pv.generation != prev_manifest.generation || pv.file_count > prev_manifest.files.len() {
        return None;
    }
    let mut map = HashMap::with_capacity(pv.file_count);
    for (idx, f) in prev_manifest.files[..pv.file_count].iter().enumerate() {
        if f.is_deleted || f.is_empty || f.length == 0 {
            continue;
        }
        if let Some(prep) = pv.extract_prepared(idx)
            && (prep.flags & FLAG_VALID) != 0
        {
            map.insert((f.file_id, f.length, f.crc32), prep);
        }
    }
    Some(map)
}

/// Rebuilds or carries forward `subsig.tvs` for an updated or compacted `Manifest`.
pub fn sync_subsig_for_manifest(
    store_dir: &Path,
    manifest: &Manifest,
    signer: Option<&UnitSigner>,
) -> io::Result<()> {
    sync_subsig_for_manifest_with_prev(store_dir, manifest, signer, None)
}

/// Like [`sync_subsig_for_manifest`], reusing any pre-captured unchanged entries from `prev_map`
/// without opening or hashing unchanged `.tvp` pack slices.
pub fn sync_subsig_for_manifest_with_prev(
    store_dir: &Path,
    manifest: &Manifest,
    signer: Option<&UnitSigner>,
    prev_map: Option<&HashMap<(u64, u64, u32), PreparedSubsig>>,
) -> io::Result<()> {
    let mut pack_paths: HashMap<u32, std::path::PathBuf> = HashMap::new();
    for p in &manifest.packs {
        pack_paths.insert(p.pack_id, store_dir.join(&p.filename));
    }
    let mut open_packs: HashMap<u32, File> = HashMap::new();
    let mut scratch_buf: Vec<u8> = Vec::new();
    let mut entries: Vec<PreparedSubsig> = Vec::with_capacity(manifest.files.len());

    for f in &manifest.files {
        if f.is_deleted || f.is_empty || f.length == 0 {
            entries.push(PreparedSubsig::empty());
            continue;
        }
        if let Some(pmap) = prev_map
            && let Some(reused) = pmap.get(&(f.file_id, f.length, f.crc32))
        {
            entries.push(reused.clone());
            continue;
        }
        let Some(pack_path) = pack_paths.get(&f.pack_id) else {
            entries.push(PreparedSubsig::empty());
            continue;
        };
        if !open_packs.contains_key(&f.pack_id) {
            if open_packs.len() >= 32 {
                open_packs.clear();
            }
            if let Ok(pf) = File::open(pack_path) {
                open_packs.insert(f.pack_id, pf);
            } else {
                entries.push(PreparedSubsig::empty());
                continue;
            }
        }
        let pf = open_packs.get_mut(&f.pack_id).unwrap();
        if pf
            .seek(SeekFrom::Start(PackHeader::SIZE as u64 + f.offset))
            .is_err()
        {
            entries.push(PreparedSubsig::empty());
            continue;
        }
        let rlen = f.length as usize;
        if scratch_buf.len() < rlen {
            scratch_buf.resize(rlen, 0);
        }
        if pf.read_exact(&mut scratch_buf[..rlen]).is_err() {
            entries.push(PreparedSubsig::empty());
            continue;
        }
        let slice = &scratch_buf[..rlen];
        let extra = if !f.is_pre_extracted
            && f.sig_covers_adapter
            && let Some(s) = signer
        {
            s(&f.rel_path, slice)
        } else {
            Vec::new()
        };
        entries.push(build_prepared_subsig(
            &f.rel_path,
            slice,
            f.is_binary,
            &extra,
        ));
    }

    publish_subsig_atomic(store_dir, manifest.generation, &entries)
}

/// Zero-copy memory-mapped reader over `subsig.tvs`.
pub struct SubsigView {
    mmap: Mmap,
    pub generation: u64,
    pub file_count: usize,
    pub block_count: usize,
    meta_off: usize,
    blocks_off: usize,
}

impl SubsigView {
    fn open_unchecked_gen(store_dir: &Path) -> Option<Self> {
        let f = File::open(store_dir.join(SUBSIG_FILENAME)).ok()?;
        // SAFETY: `subsig.tvs` is immutable once published via atomic rename.
        let mmap = unsafe { Mmap::map(&f).ok()? };
        if mmap.len() < HEADER_SIZE || &mmap[0..8] != SUBSIG_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(mmap[8..12].try_into().ok()?);
        let stride = u32::from_le_bytes(mmap[12..16].try_into().ok()?) as usize;
        if version != SUBSIG_VERSION || stride != WINDOW_STRIDE {
            return None;
        }
        let generation = u64::from_le_bytes(mmap[16..24].try_into().ok()?);
        let file_count = usize::try_from(u64::from_le_bytes(mmap[24..32].try_into().ok()?)).ok()?;
        let block_count =
            usize::try_from(u64::from_le_bytes(mmap[32..40].try_into().ok()?)).ok()?;
        let sigs_bytes = file_count.checked_mul(64)?;
        let meta_bytes = align64(file_count.checked_mul(8)?);
        let blocks_bytes = block_count.checked_mul(64)?;
        let meta_off = HEADER_SIZE.checked_add(sigs_bytes)?;
        let blocks_off = meta_off.checked_add(meta_bytes)?;
        let total_len = blocks_off.checked_add(blocks_bytes)?;
        if mmap.len() != total_len {
            return None;
        }
        Some(Self {
            mmap,
            generation,
            file_count,
            block_count,
            meta_off,
            blocks_off,
        })
    }

    /// Opens `store_dir/subsig.tvs` if present and matching `(generation, file_count)`
    /// with no unsealed `hot_tail.tvl` overlay.
    pub fn open_for_generation(
        store_dir: &Path,
        generation: u64,
        file_count: usize,
    ) -> Option<Self> {
        if store_dir.join(super::format::HOT_TAIL_FILENAME).is_file() {
            return None;
        }
        let view = Self::open_unchecked_gen(store_dir)?;
        if view.generation != generation || view.file_count != file_count {
            return None;
        }
        Some(view)
    }

    /// Opens `store_dir/subsig.tvs` if present and matching `(manifest.generation, manifest.files.len())`
    /// with no unsealed `hot_tail.tvl` overlay.
    pub fn open_for_manifest(store_dir: &Path, manifest: &Manifest) -> Option<Self> {
        Self::open_for_generation(store_dir, manifest.generation, manifest.files.len())
    }

    #[inline]
    pub fn file_flags(&self, idx: usize) -> u8 {
        if idx >= self.file_count {
            return 0;
        }
        let off = self.meta_off + idx * 8;
        let word = u64::from_le_bytes(self.mmap[off..off + 8].try_into().unwrap());
        unpack_meta(word).2
    }

    pub fn extract_prepared(&self, idx: usize) -> Option<PreparedSubsig> {
        if idx >= self.file_count {
            return None;
        }
        let off = self.meta_off + idx * 8;
        let meta = u64::from_le_bytes(self.mmap[off..off + 8].try_into().ok()?);
        let (blk_start, blk_count, flags) = unpack_meta(meta);
        let file_sig = self.file_sig(idx).into_words();
        let bstart = blk_start as usize;
        let bcnt = usize::from(blk_count);
        let mut blocks = Vec::with_capacity(bcnt);
        if bcnt > 0 && bstart + bcnt <= self.block_count {
            for b in 0..bcnt {
                blocks.push(self.block_sig(bstart + b).into_words());
            }
        }
        Some(PreparedSubsig {
            file_sig,
            flags,
            blocks,
        })
    }

    #[inline]
    fn file_sig(&self, idx: usize) -> JsonSig512 {
        let off = HEADER_SIZE + idx * 64;
        // SAFETY: `HEADER_SIZE` and `64 * idx` are 8-byte (and 64-byte) aligned within `mmap`,
        // and `idx < self.file_count` was bounds-checked by caller.
        let mut w = [0u64; 8];
        let src = &self.mmap[off..off + 64];
        for (i, slot) in w.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        JsonSig512::from_words(w)
    }

    #[inline]
    fn block_sig(&self, blk_idx: usize) -> JsonSig512 {
        let off = self.blocks_off + blk_idx * 64;
        let mut w = [0u64; 8];
        let src = &self.mmap[off..off + 64];
        for (i, slot) in w.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        JsonSig512::from_words(w)
    }

    /// Returns `true` when record `idx` is provably unable to match `clauses` (`FNR = 0`).
    ///
    /// - `covered`: whether record `idx`'s signature covers all pipeline units the query searches.
    /// - `forbid_unicode_esc`: pass `true` when `--json-path` unescapes JSON strings so files
    ///   containing `\uXXXX` stand down instead of risking false negatives.
    #[inline]
    pub fn may_reject(
        &self,
        idx: usize,
        covered: bool,
        forbid_unicode_esc: bool,
        clauses: &[Vec<JsonSig512>],
    ) -> bool {
        if !covered || clauses.is_empty() || idx >= self.file_count {
            return false;
        }
        let off = self.meta_off + idx * 8;
        let meta = u64::from_le_bytes(self.mmap[off..off + 8].try_into().unwrap());
        let (blk_start, blk_count, flags) = unpack_meta(meta);
        if (flags & FLAG_VALID) == 0 {
            return false;
        }
        if forbid_unicode_esc && (flags & FLAG_HAS_UNICODE_ESC) != 0 {
            return false;
        }

        // Fast Tier A (1 cache line): file-level digit-partitioned 512-bit check.
        let fsig = self.file_sig(idx);
        if fsig.is_zero() {
            return false;
        }
        if !clauses.iter().all(|clause| fsig.contains_any_query(clause)) {
            return true;
        }

        // Fast Tier B: 4 KiB (+255 B overlap) sub-block window check for large files.
        let bcnt = usize::from(blk_count);
        let bstart = blk_start as usize;
        if bcnt >= 2 && bstart + bcnt <= self.block_count {
            for clause in clauses {
                let mut clause_hit = false;
                for b in 0..bcnt {
                    let bsig = self.block_sig(bstart + b);
                    if bsig.is_zero() || bsig.contains_any_query(clause) {
                        clause_hit = true;
                        break;
                    }
                }
                if !clause_hit {
                    return true;
                }
            }
        }
        false
    }
}

fn sig_from_required_ast(ast: &crate::syntax::Ast) -> Option<JsonSig512> {
    let r = crate::required::anywhere(ast)?;
    if r.caseless || r.bytes.len() < 4 {
        return None;
    }
    let clipped = &r.bytes[..r.bytes.len().min(MAX_CLAUSE_LITERAL_LEN)];
    let mut sig = JsonSig512::default();
    for w in clipped.windows(4) {
        sig.insert_ngram(w);
    }
    if sig.is_zero() { None } else { Some(sig) }
}

fn clause_from_ast(mut ast: &crate::syntax::Ast) -> Option<Vec<JsonSig512>> {
    if let Some(sig) = sig_from_required_ast(ast) {
        return Some(vec![sig]);
    }
    loop {
        match ast {
            crate::syntax::Ast::Group { node, .. } => ast = node,
            crate::syntax::Ast::Alt(branches) => {
                if !(2..=32).contains(&branches.len()) {
                    return None;
                }
                return branches.iter().map(sig_from_required_ast).collect();
            }
            _ => return None,
        }
    }
}

/// Compiles CNF diodic query clauses (`AND` of `OR` branches of [`JsonSig512`]) for `pattern`.
///
/// Extracts all conjunctive mandatory clauses across `Concat` (`a.*b`) as well as top-level
/// `2..=32`-branch alternations (`a|b|c`), capping each literal run to [`MAX_CLAUSE_LITERAL_LEN`]
/// (`256` bytes) so every required literal is guaranteed to fit inside a single 4 KiB (+255 B
/// overlap) window. Returns `None` when no sound `>= 4`-byte case-sensitive clause exists.
pub fn query_subsig_clauses(pattern: &str, case_insensitive: bool) -> Option<Vec<Vec<JsonSig512>>> {
    let parsed = crate::syntax::parse_with(
        pattern.as_bytes(),
        crate::syntax::Flags {
            case_insensitive,
            ..crate::syntax::Flags::default()
        },
    )
    .ok()?;

    let mut cur = &parsed.ast;
    while let crate::syntax::Ast::Group { node, .. } = cur {
        cur = node;
    }

    if let crate::syntax::Ast::Concat(items) = cur {
        let mut clauses: Vec<Vec<JsonSig512>> = Vec::new();
        for item in items {
            if let Some(cl) = clause_from_ast(item)
                && !clauses.contains(&cl)
            {
                clauses.push(cl);
                if clauses.len() >= 4 {
                    break;
                }
            }
        }
        if !clauses.is_empty() {
            return Some(clauses);
        }
    }

    clause_from_ast(cur).map(|c| vec![c])
}

/// Multi-pattern (`-e pat1 -e pat2`) wrapper for [`query_subsig_clauses`]: returns a single
/// disjunctive clause only when *every* pattern supplies a sound 1-clause disjunctive set.
pub fn query_subsig_clauses_multi(
    patterns: &[String],
    fixed_strings: bool,
    ignore_case: bool,
    smart_case: bool,
) -> Option<Vec<Vec<JsonSig512>>> {
    if patterns.is_empty() || patterns.len() > 16 {
        return None;
    }
    let mut merged: Vec<JsonSig512> = Vec::with_capacity(patterns.len());
    for pat in patterns {
        let ci = ignore_case || (smart_case && !pat.chars().any(char::is_uppercase));
        if ci {
            return None;
        }
        if fixed_strings {
            let b = pat.as_bytes();
            if b.len() < 4 || b.contains(&b'\n') || b.contains(&b'\r') {
                return None;
            }
            let clipped = &b[..b.len().min(MAX_CLAUSE_LITERAL_LEN)];
            let mut sig = JsonSig512::default();
            for w in clipped.windows(4) {
                sig.insert_ngram(w);
            }
            if sig.is_zero() {
                return None;
            }
            merged.push(sig);
        } else {
            let mut cls = query_subsig_clauses(pat, false)?;
            if cls.len() == 1 {
                merged.extend(cls.pop().unwrap());
            } else {
                // Keep first clause of conjunctive pattern as sound over-approximation in OR.
                merged.extend(cls.swap_remove(0));
            }
        }
        if merged.len() > 32 {
            return None;
        }
    }
    if merged.is_empty() {
        None
    } else {
        Some(vec![merged])
    }
}
