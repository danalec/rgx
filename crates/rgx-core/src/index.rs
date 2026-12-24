// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std]` inverted token index (`token -> Vec<Posting>`) mapping word tokens to sorted
//! 1-based `(file_id, line)` candidate postings for multi-token intersection queries.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::tokenize::{ascii_lower, is_word_byte, tokens};

/// Candidate token occurrence at 1-based `line` within `file_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Posting {
    pub file_id: u32,
    pub line: u32,
}

/// Deterministic `BTreeMap`-backed inverted token index.
#[derive(Default, Debug)]
pub struct TokenIndex {
    file_paths: Vec<String>,
    path_to_id: BTreeMap<String, u32>,
    /// Token bytes -> sorted, deduplicated `(file_id, line)` postings.
    tokens: BTreeMap<Vec<u8>, Vec<Posting>>,
}

impl TokenIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn file_count(&self) -> u32 {
        self.file_paths.len() as u32
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub fn posting_count(&self) -> usize {
        self.tokens.values().map(|v| v.len()).sum()
    }

    pub fn file_path(&self, file_id: u32) -> Option<&str> {
        self.file_paths.get(file_id as usize).map(String::as_str)
    }

    /// Intern `path` and return its `file_id` (idempotent if already present).
    pub fn intern_path(&mut self, path: &str) -> u32 {
        if let Some(&id) = self.path_to_id.get(path) {
            return id;
        }
        let id = self.file_paths.len() as u32;
        let owned = String::from(path);
        self.path_to_id.insert(owned.clone(), id);
        self.file_paths.push(owned);
        id
    }

    /// Tokenize `text` in a single line-tracking pass and append deduplicated postings for `file_id`.
    pub fn add_text(&mut self, file_id: u32, text: &[u8], case_insensitive: bool) {
        let mut line: u32 = 1;
        let mut tok_start: Option<usize> = None;
        let mut low_buf = [0u8; 64];
        let mut low_len = 0usize;
        let mut low_heap: Vec<u8> = Vec::new();
        for (i, &b) in text.iter().enumerate() {
            if is_word_byte(b) {
                if !case_insensitive {
                    if tok_start.is_none() {
                        tok_start = Some(i);
                    }
                } else {
                    let lb = ascii_lower(b);
                    if low_heap.is_empty() && low_len < low_buf.len() {
                        low_buf[low_len] = lb;
                        low_len += 1;
                    } else {
                        if low_heap.is_empty() {
                            low_heap.extend_from_slice(&low_buf[..low_len]);
                        }
                        low_heap.push(lb);
                    }
                }
            } else {
                if !case_insensitive {
                    if let Some(start) = tok_start.take() {
                        self.push_token_posting(&text[start..i], Posting { file_id, line });
                    }
                } else if !low_heap.is_empty() {
                    let slice = low_heap.as_slice();
                    let posting = Posting { file_id, line };
                    if let Some(list) = self.tokens.get_mut(slice) {
                        if list.last() != Some(&posting) {
                            list.push(posting);
                        }
                    } else {
                        self.tokens
                            .entry(core::mem::take(&mut low_heap))
                            .or_default()
                            .push(posting);
                    }
                    low_heap.clear();
                    low_len = 0;
                } else if low_len > 0 {
                    self.push_token_posting(&low_buf[..low_len], Posting { file_id, line });
                    low_len = 0;
                }
                if b == b'\n' {
                    line += 1;
                }
            }
        }
        if !case_insensitive {
            if let Some(start) = tok_start {
                self.push_token_posting(&text[start..], Posting { file_id, line });
            }
        } else if !low_heap.is_empty() {
            let posting = Posting { file_id, line };
            if let Some(list) = self.tokens.get_mut(low_heap.as_slice()) {
                if list.last() != Some(&posting) {
                    list.push(posting);
                }
            } else {
                self.tokens.entry(low_heap).or_default().push(posting);
            }
        } else if low_len > 0 {
            self.push_token_posting(&low_buf[..low_len], Posting { file_id, line });
        }
    }

    #[inline]
    fn push_token_posting(&mut self, slice: &[u8], posting: Posting) {
        if let Some(list) = self.tokens.get_mut(slice) {
            if list.last() != Some(&posting) {
                list.push(posting);
            }
        } else {
            self.tokens.insert(slice.to_vec(), alloc::vec![posting]);
        }
    }

    /// Sorted `(file_id, line)` posting list for `token`, if indexed.
    pub fn postings(&self, token: &[u8]) -> Option<&[Posting]> {
        self.tokens.get(token).map(Vec::as_slice)
    }

    /// Iterate over `(token, postings)` in sorted token order.
    pub fn tokens_iter(&self) -> impl Iterator<Item = (&[u8], &[Posting])> {
        self.tokens
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
    }

    /// Mutable access to the token map for deserializers inserting pre-sorted posting lists.
    pub fn tokens_mut(&mut self) -> &mut BTreeMap<Vec<u8>, Vec<Posting>> {
        &mut self.tokens
    }

    /// Merge another [`TokenIndex`] into `self`, remapping `file_id`s cleanly
    /// and preserving sorted/deduped `(file_id, line)` posting lists.
    pub fn merge(&mut self, other: TokenIndex) {
        if other.file_paths.is_empty() && other.tokens.is_empty() {
            return;
        }
        let mut id_map = Vec::with_capacity(other.file_paths.len());
        let mut identity = true;
        for path in other.file_paths {
            let expected = id_map.len() as u32;
            let mapped = self.intern_path(&path);
            if mapped != expected {
                identity = false;
            }
            id_map.push(mapped);
        }
        if identity && self.tokens.is_empty() {
            self.tokens = other.tokens;
            return;
        }
        for (tok, mut list) in other.tokens {
            list.retain_mut(|p| {
                if let Some(&mapped) = id_map.get(p.file_id as usize) {
                    p.file_id = mapped;
                    true
                } else {
                    false
                }
            });
            let list_sorted = list.windows(2).all(|w| w[0] < w[1]);
            match self.tokens.get_mut(tok.as_slice()) {
                Some(existing) => {
                    let append_in_order = list_sorted
                        && existing
                            .last()
                            .is_none_or(|pm| list.first().is_none_or(|nm| pm < nm));
                    existing.extend(list);
                    if !append_in_order {
                        existing.sort_unstable();
                        existing.dedup();
                    }
                }
                None => {
                    if !list_sorted {
                        list.sort_unstable();
                        list.dedup();
                    }
                    self.tokens.insert(tok, list);
                }
            }
        }
    }

    /// Intersect posting lists for all tokens in `query`, returning sorted candidate `(file_id, line)` pairs.
    pub fn candidates(&self, query: &[u8], case_insensitive: bool) -> Vec<Posting> {
        let toks = tokens(query, case_insensitive);
        if toks.is_empty() {
            return Vec::new();
        }
        let mut lists: Vec<&[Posting]> = Vec::with_capacity(toks.len());
        for t in &toks {
            let Some(list) = self.postings(t) else {
                return Vec::new();
            };
            lists.push(list);
        }
        lists.sort_by_key(|l| l.len());
        let mut out: Vec<Posting> = lists[0].to_vec();
        out.dedup();
        for list in &lists[1..] {
            let mut next: Vec<Posting> = Vec::with_capacity(out.len().min(list.len()));
            if list.len() > out.len().saturating_mul(8) {
                // Gallop (exponential search + binary search) on skewed posting lists.
                let mut j = 0usize;
                for &needle in &out {
                    if j >= list.len() {
                        break;
                    }
                    let mut step = 1usize;
                    let mut prev = j;
                    while prev < list.len() && list[prev] < needle {
                        j = prev;
                        let next_step = step.saturating_mul(2);
                        prev = j.saturating_add(step);
                        step = next_step;
                    }
                    let hi = prev.min(list.len());
                    let rel = list[j..hi].partition_point(|&p| p < needle);
                    let pos = j + rel;
                    if pos < list.len() && list[pos] == needle {
                        next.push(needle);
                        j = pos + 1;
                    } else {
                        j = pos;
                    }
                }
            } else {
                let mut i = 0;
                let mut j = 0;
                while i < out.len() && j < list.len() {
                    match out[i].cmp(&list[j]) {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample() -> TokenIndex {
        let mut idx = TokenIndex::new();
        let a = idx.intern_path("a.rs");
        let b = idx.intern_path("b.rs");
        idx.add_text(a, b"foo bar\nfoo baz\nqux\n", false);
        idx.add_text(b, b"foo bar\nfoo\n", false);
        idx
    }

    #[test]
    fn file_path_round_trip() {
        let idx = build_sample();
        assert_eq!(idx.file_path(0), Some("a.rs"));
        assert_eq!(idx.file_path(1), Some("b.rs"));
        assert_eq!(idx.file_path(2), None);
    }

    #[test]
    fn intern_path_is_idempotent() {
        let mut idx = TokenIndex::new();
        let a = idx.intern_path("dup.rs");
        let b = idx.intern_path("dup.rs");
        assert_eq!(a, b);
    }

    #[test]
    fn single_token_query_returns_all_postings() {
        let idx = build_sample();
        let got = idx.postings(b"foo").unwrap();
        assert_eq!(got.len(), 4);
    }

    #[test]
    fn unknown_token_returns_none() {
        let idx = build_sample();
        assert!(idx.postings(b"missing").is_none());
    }

    #[test]
    fn multi_token_intersection_is_correct() {
        let idx = build_sample();
        let got = idx.candidates(b"foo bar", false);
        let pairs: Vec<(u32, u32)> = got.iter().map(|p| (p.file_id, p.line)).collect();
        assert_eq!(pairs, vec![(0, 1), (1, 1)]);
    }

    #[test]
    fn no_tokens_yields_no_candidates() {
        let idx = build_sample();
        assert!(idx.candidates(b"   ", false).is_empty());
    }

    #[test]
    fn missing_token_in_multi_token_query_yields_empty_intersection() {
        let idx = build_sample();
        assert!(idx.candidates(b"foo nonexistent_token", false).is_empty());
    }

    #[test]
    fn merge_matches_single_index_build() {
        let mut combined = TokenIndex::new();
        let a_id = combined.intern_path("a.rs");
        combined.add_text(a_id, b"foo bar\nfoo baz\n", false);
        let b_id = combined.intern_path("b.rs");
        combined.add_text(b_id, b"foo qux\nbar foo\n", false);

        let mut left = TokenIndex::new();
        let la = left.intern_path("a.rs");
        left.add_text(la, b"foo bar\nfoo baz\n", false);

        let mut right = TokenIndex::new();
        let rb = right.intern_path("b.rs");
        right.add_text(rb, b"foo qux\nbar foo\n", false);

        left.merge(right);
        assert_eq!(left.file_count(), combined.file_count());
        assert_eq!(left.token_count(), combined.token_count());
        assert_eq!(left.posting_count(), combined.posting_count());
        for tok in [b"foo".as_slice(), b"bar", b"baz", b"qux"] {
            assert_eq!(left.postings(tok), combined.postings(tok));
        }
    }
}
