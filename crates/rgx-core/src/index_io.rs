// SPDX-License-Identifier: Apache-2.0

//! On-disk format for the token index, written to `.ugi` files by
//! `rgx --index-build <dir>` and read back by `rgx --index <dir>`.
//!
//! # Formats
//!
//! Supports both v1 (sequential) and v2 (mmap-ready zero-copy directory with
//! O(log T) binary search on sorted token entries and O(1) file-path lookup):
//!
//! ```text
//! Header (21 bytes, LE):
//!   0..7   MAGIC ("RGXIDX\0")
//!   7      version (0x01 or 0x02)
//!   8      flags (bit 0 = case_insensitive)
//!   9..13  file_count: u32
//!   13..17 token_count: u32
//!   17..21 posting_count: u32
//!
//! v2 body:
//!   file_dir:    file_count * 12 bytes (path_off: u64, path_len: u32)
//!   token_dir:   token_count * 24 bytes (tok_off: u64, tok_len: u32, post_count: u32, post_off: u64)
//!   path_blob:   UTF-8 file paths concatenated
//!   token_blob:  token bytes concatenated (sorted ascending per token_dir)
//!   posting_blob: (file_id: u32, line: u32) pairs sorted ascending per token
//! ```
//!
//! `save` writes v2 directly in one contiguous buffer. [`query_bytes`] queries
//! v2 zero-copy via binary search over `token_dir` and skips non-matching
//! posting lists in v1 too. [`load`] accepts both v1 and v2.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use super::index::{Posting, TokenIndex};

const MAGIC: &[u8; 7] = b"RGXIDX\0";
const VERSION_V1: u8 = 0x01;
const VERSION_V2: u8 = 0x02;
const HEADER_LEN: usize = 21;
const FILE_ENTRY_LEN: usize = 12;
const TOKEN_ENTRY_LEN: usize = 24;
/// Bit 0 of the flags byte. 1 = index was built case-insensitive, so
/// queries with `case_insensitive: true` will hit the index and
/// queries with `case_insensitive: false` should be rejected.
const FLAG_CASE_INSENSITIVE: u8 = 0x01;

/// Write `index` to `out` in the rgx `.ugi` v2 format (mmap-friendly sorted directory).
pub fn save(index: &TokenIndex, case_insensitive: bool, out: &mut Vec<u8>) {
    out.clear();
    let file_count = index.file_count() as usize;
    let token_count = index.token_count();
    let posting_count = index.posting_count();

    let mut path_bytes_total = 0usize;
    for i in 0..index.file_count() {
        if let Some(p) = index.file_path(i) {
            path_bytes_total += p.len();
        }
    }
    let mut tok_bytes_total = 0usize;
    for (tok, _) in index_token_iter(index) {
        tok_bytes_total += tok.len();
    }

    let file_dir_off = HEADER_LEN;
    let token_dir_off = file_dir_off + file_count * FILE_ENTRY_LEN;
    let path_blob_off = token_dir_off + token_count * TOKEN_ENTRY_LEN;
    let tok_blob_off = path_blob_off + path_bytes_total;
    let post_blob_off = tok_blob_off + tok_bytes_total;
    let total_size = post_blob_off + posting_count * 8;

    out.reserve(total_size);
    out.extend_from_slice(MAGIC);
    out.push(VERSION_V2);
    out.push(if case_insensitive {
        FLAG_CASE_INSENSITIVE
    } else {
        0
    });
    out.extend_from_slice(&(file_count as u32).to_le_bytes());
    out.extend_from_slice(&(token_count as u32).to_le_bytes());
    out.extend_from_slice(&(posting_count as u32).to_le_bytes());

    let mut cur_path_off = path_blob_off as u64;
    for i in 0..index.file_count() {
        let len = index.file_path(i).map_or(0, str::len);
        out.extend_from_slice(&cur_path_off.to_le_bytes());
        out.extend_from_slice(&(len as u32).to_le_bytes());
        cur_path_off += len as u64;
    }

    let mut cur_tok_off = tok_blob_off as u64;
    let mut cur_post_off = post_blob_off as u64;
    for (tok, postings) in index_token_iter(index) {
        out.extend_from_slice(&cur_tok_off.to_le_bytes());
        out.extend_from_slice(&(tok.len() as u32).to_le_bytes());
        out.extend_from_slice(&(postings.len() as u32).to_le_bytes());
        out.extend_from_slice(&cur_post_off.to_le_bytes());
        cur_tok_off += tok.len() as u64;
        cur_post_off += (postings.len() * 8) as u64;
    }

    for i in 0..index.file_count() {
        if let Some(p) = index.file_path(i) {
            out.extend_from_slice(p.as_bytes());
        }
    }
    for (tok, _) in index_token_iter(index) {
        out.extend_from_slice(tok);
    }
    for (_, postings) in index_token_iter(index) {
        for p in postings {
            out.extend_from_slice(&p.file_id.to_le_bytes());
            out.extend_from_slice(&p.line.to_le_bytes());
        }
    }
}

#[derive(Clone, Copy)]
struct Header {
    version: u8,
    file_count: usize,
    token_count: usize,
}

fn parse_header(bytes: &[u8], case_insensitive: bool) -> Result<Header, &'static str> {
    if bytes.len() < MAGIC.len() {
        return Err("truncated header");
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err("not an rgx index file (magic mismatch)");
    }
    if bytes.len() < HEADER_LEN {
        return Err("truncated header");
    }
    let version = bytes[7];
    if version != VERSION_V1 && version != VERSION_V2 {
        return Err("unsupported index version");
    }
    let flags = bytes[8];
    let built_ci = (flags & FLAG_CASE_INSENSITIVE) != 0;
    if built_ci != case_insensitive {
        return Err(if built_ci {
            "index was built case-insensitive; rerun with -i"
        } else {
            "index was built case-sensitive; rerun without -i"
        });
    }
    let file_count = u32::from_le_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]) as usize;
    let token_count = u32::from_le_bytes([bytes[13], bytes[14], bytes[15], bytes[16]]) as usize;
    Ok(Header {
        version,
        file_count,
        token_count,
    })
}

#[inline]
fn read_u32(bytes: &[u8], at: usize) -> Result<u32, &'static str> {
    let b = bytes.get(at..at + 4).ok_or("truncated header")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64(bytes: &[u8], at: usize) -> Result<u64, &'static str> {
    let b = bytes.get(at..at + 8).ok_or("truncated header")?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline]
fn read_slice(bytes: &[u8], off: u64, len: usize) -> Result<&[u8], &'static str> {
    let start = usize::try_from(off).map_err(|_| "truncated header")?;
    let end = start.checked_add(len).ok_or("truncated header")?;
    bytes.get(start..end).ok_or("truncated header")
}

#[inline]
fn read_posting_at(post_bytes: &[u8], idx: usize) -> Posting {
    let base = idx * 8;
    let file_id = u32::from_le_bytes([
        post_bytes[base],
        post_bytes[base + 1],
        post_bytes[base + 2],
        post_bytes[base + 3],
    ]);
    let line = u32::from_le_bytes([
        post_bytes[base + 4],
        post_bytes[base + 5],
        post_bytes[base + 6],
        post_bytes[base + 7],
    ]);
    Posting { file_id, line }
}

fn decode_posting_slice(post_bytes: &[u8]) -> Vec<Posting> {
    let n = post_bytes.len() / 8;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(read_posting_at(post_bytes, i));
    }
    out
}

fn intersect_posting_slices(mut slices: Vec<&[u8]>) -> Vec<Posting> {
    if slices.is_empty() {
        return Vec::new();
    }
    slices.sort_by_key(|s| s.len());
    let mut out = decode_posting_slice(slices[0]);
    out.dedup();
    for slice in &slices[1..] {
        let len_j = slice.len() / 8;
        let mut next = Vec::with_capacity(out.len().min(len_j));
        if len_j > out.len().saturating_mul(8) {
            let mut j = 0usize;
            for &needle in &out {
                if j >= len_j {
                    break;
                }
                let mut step = 1usize;
                let mut hi = j;
                while hi < len_j && read_posting_at(slice, hi) < needle {
                    j = hi;
                    hi = j.saturating_add(step);
                    step = step.saturating_mul(2);
                }
                let mut lo = j;
                let mut bound = hi.min(len_j);
                while lo < bound {
                    let mid = lo + (bound - lo) / 2;
                    if read_posting_at(slice, mid) < needle {
                        lo = mid + 1;
                    } else {
                        bound = mid;
                    }
                }
                if lo < len_j && read_posting_at(slice, lo) == needle {
                    next.push(needle);
                    j = lo + 1;
                } else {
                    j = lo;
                }
            }
        } else {
            let mut i = 0usize;
            let mut j = 0usize;
            while i < out.len() && j < len_j {
                let pj = read_posting_at(slice, j);
                match out[i].cmp(&pj) {
                    core::cmp::Ordering::Less => i += 1,
                    core::cmp::Ordering::Greater => j += 1,
                    core::cmp::Ordering::Equal => {
                        next.push(out[i]);
                        i += 1;
                        j += 1;
                    }
                }
            }
        }
        out = next;
        if out.is_empty() {
            return out;
        }
    }
    out
}

fn v2_dir_bounds(bytes: &[u8], h: Header) -> Result<(usize, usize), &'static str> {
    let file_dir_off = HEADER_LEN;
    let file_dir_bytes = h
        .file_count
        .checked_mul(FILE_ENTRY_LEN)
        .ok_or("truncated header")?;
    let token_dir_off = file_dir_off
        .checked_add(file_dir_bytes)
        .ok_or("truncated header")?;
    let token_dir_bytes = h
        .token_count
        .checked_mul(TOKEN_ENTRY_LEN)
        .ok_or("truncated header")?;
    let end = token_dir_off
        .checked_add(token_dir_bytes)
        .ok_or("truncated header")?;
    if end > bytes.len() {
        return Err("truncated header");
    }
    Ok((file_dir_off, token_dir_off))
}

fn v2_file_path(
    bytes: &[u8],
    file_dir_off: usize,
    file_count: usize,
    file_id: u32,
) -> Result<&str, &'static str> {
    let id = file_id as usize;
    if id >= file_count {
        return Err("truncated header");
    }
    let e = file_dir_off + id * FILE_ENTRY_LEN;
    let off = read_u64(bytes, e)?;
    let len = read_u32(bytes, e + 8)? as usize;
    let slice = read_slice(bytes, off, len)?;
    core::str::from_utf8(slice).map_err(|_| "non-utf8 file path")
}

/// Grouped indexed query hits: `(file_id, path, sorted_deduped_lines)` plus total candidate count.
pub type QueryHits = (Vec<(u32, String, Vec<u32>)>, usize);

/// Zero-copy indexed lookup directly against serialized `.ugi` bytes (v1 or v2).
///
/// On v2 indexes, binary-searches the sorted token directory in O(log T) without
/// deserializing unrelated tokens or posting lists and resolves only matched
/// file paths. On legacy v1 indexes, skips non-matching posting lists in O(1)
/// without allocating a `BTreeMap`.
///
/// Returns `(grouped_hits, total_candidate_count)` where each entry is
/// `(file_id, path, sorted_deduped_lines)`.
pub fn query_bytes(
    bytes: &[u8],
    query: &[u8],
    case_insensitive: bool,
) -> Result<QueryHits, &'static str> {
    let h = parse_header(bytes, case_insensitive)?;
    let mut toks = crate::tokenize::tokens(query, case_insensitive);
    if toks.is_empty() {
        return Ok((Vec::new(), 0));
    }
    toks.sort_unstable();
    toks.dedup();

    if h.version == VERSION_V2 {
        let (file_dir_off, token_dir_off) = v2_dir_bounds(bytes, h)?;
        let mut matched_slices: Vec<&[u8]> = Vec::with_capacity(toks.len());
        for qtok in &toks {
            let mut lo = 0usize;
            let mut hi = h.token_count;
            let mut found_slice: Option<&[u8]> = None;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let entry = token_dir_off + mid * TOKEN_ENTRY_LEN;
                let tok_off = read_u64(bytes, entry)?;
                let tok_len = read_u32(bytes, entry + 8)? as usize;
                let tok_bytes = read_slice(bytes, tok_off, tok_len)?;
                match tok_bytes.cmp(qtok.as_slice()) {
                    core::cmp::Ordering::Less => lo = mid + 1,
                    core::cmp::Ordering::Greater => hi = mid,
                    core::cmp::Ordering::Equal => {
                        let post_count = read_u32(bytes, entry + 12)? as usize;
                        let post_off = read_u64(bytes, entry + 16)?;
                        let post_byte_len = post_count.checked_mul(8).ok_or("truncated header")?;
                        found_slice = Some(read_slice(bytes, post_off, post_byte_len)?);
                        break;
                    }
                }
            }
            let Some(slice) = found_slice else {
                return Ok((Vec::new(), 0));
            };
            matched_slices.push(slice);
        }

        let candidates = intersect_posting_slices(matched_slices);
        let cand_count = candidates.len();
        let mut grouped: Vec<(u32, String, Vec<u32>)> = Vec::new();
        for p in candidates {
            if let Some((last_id, _, lines)) = grouped.last_mut()
                && *last_id == p.file_id
            {
                if lines.last().copied() != Some(p.line) {
                    lines.push(p.line);
                }
            } else {
                let path = v2_file_path(bytes, file_dir_off, h.file_count, p.file_id)?;
                grouped.push((p.file_id, String::from(path), alloc::vec![p.line]));
            }
        }
        return Ok((grouped, cand_count));
    }

    // Legacy v1 path: index path spans lazily, skip non-matching posting lists.
    const MAX_V1_PREALLOC: usize = 1 << 20;
    let mut p = HEADER_LEN;
    let max_entries = bytes.len().saturating_sub(HEADER_LEN) / 4;
    let mut path_spans: Vec<(usize, usize)> =
        Vec::with_capacity(h.file_count.min(max_entries).min(MAX_V1_PREALLOC));
    for _ in 0..h.file_count {
        let n = read_u32(bytes, p)? as usize;
        p = p.checked_add(4).ok_or("truncated header")?;
        let end = p.checked_add(n).ok_or("truncated header")?;
        if end > bytes.len() {
            return Err("truncated header");
        }
        path_spans.push((p, end));
        p = end;
    }

    let mut matched_slices: Vec<&[u8]> = Vec::with_capacity(toks.len());
    let mut matched_tok = vec![false; toks.len()];
    for _ in 0..h.token_count {
        let n = read_u32(bytes, p)? as usize;
        p = p.checked_add(4).ok_or("truncated header")?;
        let tok_end = p.checked_add(n).ok_or("truncated header")?;
        if tok_end.checked_add(4).is_none_or(|e| e > bytes.len()) {
            return Err("truncated header");
        }
        let tok_bytes = &bytes[p..tok_end];
        p = tok_end;
        let post_n = read_u32(bytes, p)? as usize;
        p += 4;
        let post_byte_len = post_n.checked_mul(8).ok_or("truncated header")?;
        let post_end = p.checked_add(post_byte_len).ok_or("truncated header")?;
        if post_end > bytes.len() {
            return Err("truncated header");
        }
        if let Ok(tok_idx) = toks.binary_search_by(|t| t.as_slice().cmp(tok_bytes)) {
            matched_tok[tok_idx] = true;
            matched_slices.push(&bytes[p..post_end]);
        }
        p = post_end;
    }
    if matched_tok.iter().any(|&seen| !seen) {
        return Ok((Vec::new(), 0));
    }

    let candidates = intersect_posting_slices(matched_slices);
    let cand_count = candidates.len();
    let mut grouped: Vec<(u32, String, Vec<u32>)> = Vec::new();
    for cand in candidates {
        if let Some((last_id, _, lines)) = grouped.last_mut()
            && *last_id == cand.file_id
        {
            if lines.last().copied() != Some(cand.line) {
                lines.push(cand.line);
            }
        } else {
            let &(start, end) = path_spans
                .get(cand.file_id as usize)
                .ok_or("truncated header")?;
            let path =
                core::str::from_utf8(&bytes[start..end]).map_err(|_| "non-utf8 file path")?;
            grouped.push((cand.file_id, String::from(path), alloc::vec![cand.line]));
        }
    }
    Ok((grouped, cand_count))
}

/// Read the bytes of a `.ugi` file (v1 or v2) back into a `TokenIndex`.
///
/// Returns an `Err(&'static str)` describing the first inconsistency
/// (bad magic, bad version, truncated length, etc.). The string is
/// a static diagnostic, not a heap allocation.
pub fn load(bytes: &[u8], case_insensitive: bool) -> Result<TokenIndex, &'static str> {
    let h = parse_header(bytes, case_insensitive)?;
    if h.version == VERSION_V2 {
        let (file_dir_off, token_dir_off) = v2_dir_bounds(bytes, h)?;
        let mut index = TokenIndex::new();
        for id in 0..h.file_count {
            let path = v2_file_path(bytes, file_dir_off, h.file_count, id as u32)?;
            index.intern_path(path);
        }
        for t in 0..h.token_count {
            let entry = token_dir_off + t * TOKEN_ENTRY_LEN;
            let tok_off = read_u64(bytes, entry)?;
            let tok_len = read_u32(bytes, entry + 8)? as usize;
            let post_count = read_u32(bytes, entry + 12)? as usize;
            let post_off = read_u64(bytes, entry + 16)?;
            let tok = read_slice(bytes, tok_off, tok_len)?.to_vec();
            let post_byte_len = post_count.checked_mul(8).ok_or("truncated header")?;
            let post_bytes = read_slice(bytes, post_off, post_byte_len)?;
            let postings = decode_posting_slice(post_bytes);
            index.tokens_mut().insert(tok, postings);
        }
        return Ok(index);
    }

    let mut p = HEADER_LEN;
    let take = |p: &mut usize, n: usize| -> Result<&[u8], &'static str> {
        let end = p.checked_add(n).ok_or("truncated header")?;
        if end > bytes.len() {
            return Err("truncated header");
        }
        let out = &bytes[*p..end];
        *p = end;
        Ok(out)
    };
    let take_u32 = |p: &mut usize| -> Result<u32, &'static str> {
        let b = take(p, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };

    let mut index = TokenIndex::new();
    for _ in 0..h.file_count {
        let n = take_u32(&mut p)? as usize;
        let path_bytes = take(&mut p, n)?;
        let path = core::str::from_utf8(path_bytes).map_err(|_| "non-utf8 file path")?;
        index.intern_path(path);
    }
    for _ in 0..h.token_count {
        let n = take_u32(&mut p)? as usize;
        let tok = take(&mut p, n)?.to_vec();
        let post_n = take_u32(&mut p)? as usize;
        let mut postings = Vec::with_capacity(post_n.min((bytes.len() - p) / 8));
        for _ in 0..post_n {
            let file_id = take_u32(&mut p)?;
            let line = take_u32(&mut p)?;
            postings.push(Posting { file_id, line });
        }
        index.tokens_mut().insert(tok, postings);
    }
    Ok(index)
}

/// Iterate over `(token, &postings)` in token-sorted order. The
/// `TokenIndex` keeps the map private; this helper is the single
/// read-only accessor the format needs.
fn index_token_iter(index: &TokenIndex) -> impl Iterator<Item = (&[u8], &[Posting])> {
    index.tokens_iter()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::TokenIndex;

    fn round_trip(ci: bool) {
        let mut idx = TokenIndex::new();
        let a = idx.intern_path("alpha.txt");
        let b = idx.intern_path("beta.txt");
        idx.add_text(a, b"foo bar\nfoo baz\nqux\n", ci);
        idx.add_text(b, b"foo bar\nfoo\n", ci);
        let mut buf = Vec::new();
        save(&idx, ci, &mut buf);
        let back = load(&buf, ci).expect("round-trip");
        assert_eq!(back.file_count(), 2);
        assert_eq!(back.token_count(), idx.token_count());
        assert_eq!(back.posting_count(), idx.posting_count());
        for tok in [b"foo", b"bar", b"baz", b"qux"] {
            let a = idx.postings(tok).unwrap_or(&[]);
            let b = back.postings(tok).unwrap_or(&[]);
            assert_eq!(a, b, "postings for {tok:?} diverged");
        }
        let (q_hits, q_cands) = query_bytes(&buf, b"foo bar", ci).expect("zero-copy query");
        assert_eq!(q_cands, 2);
        assert_eq!(
            q_hits,
            vec![
                (0, String::from("alpha.txt"), vec![1]),
                (1, String::from("beta.txt"), vec![1]),
            ]
        );
        let (miss_hits, miss_cands) =
            query_bytes(&buf, b"foo missing_tok", ci).expect("miss query");
        assert!(miss_hits.is_empty());
        assert_eq!(miss_cands, 0);
    }

    #[test]
    fn save_load_round_trip_case_sensitive() {
        round_trip(false);
    }

    #[test]
    fn save_load_round_trip_case_insensitive() {
        round_trip(true);
    }

    #[test]
    fn v1_legacy_index_loads_and_queries_via_query_bytes() {
        // Hand-built v1 buffer: 2 files ("a.txt", "b.txt"), 2 sorted tokens ("bar", "foo").
        let mut v1 = Vec::new();
        v1.extend_from_slice(MAGIC);
        v1.push(VERSION_V1);
        v1.push(0);
        v1.extend_from_slice(&2u32.to_le_bytes());
        v1.extend_from_slice(&2u32.to_le_bytes());
        v1.extend_from_slice(&3u32.to_le_bytes());
        for p in ["a.txt", "b.txt"] {
            v1.extend_from_slice(&(p.len() as u32).to_le_bytes());
            v1.extend_from_slice(p.as_bytes());
        }
        v1.extend_from_slice(&3u32.to_le_bytes());
        v1.extend_from_slice(b"bar");
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&4u32.to_le_bytes());

        v1.extend_from_slice(&3u32.to_le_bytes());
        v1.extend_from_slice(b"foo");
        v1.extend_from_slice(&2u32.to_le_bytes());
        v1.extend_from_slice(&0u32.to_le_bytes());
        v1.extend_from_slice(&2u32.to_le_bytes());
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&4u32.to_le_bytes());

        let loaded = load(&v1, false).expect("v1 loads");
        assert_eq!(loaded.file_count(), 2);
        let (hits, cands) = query_bytes(&v1, b"foo bar", false).expect("v1 query_bytes");
        assert_eq!(cands, 1);
        assert_eq!(hits, vec![(1, String::from("b.txt"), vec![4])]);
    }

    #[test]
    fn bad_magic_is_rejected() {
        let mut buf = b"NOTRGI\0\x02\x00".to_vec();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        assert!(load(&buf, false).is_err());
        assert!(query_bytes(&buf, b"foo", false).is_err());
    }

    #[test]
    fn ci_mismatch_is_rejected() {
        let mut idx = TokenIndex::new();
        idx.intern_path("a");
        idx.add_text(0, b"foo", false);
        let mut buf = Vec::new();
        save(&idx, false, &mut buf);
        assert!(load(&buf, true).is_err());
        assert!(query_bytes(&buf, b"foo", true).is_err());
    }
}
