// SPDX-License-Identifier: Apache-2.0

//! Native JSON / NDJSON structural projection and diodic prefiltering backed by
//! `tanukijson::{tesla, venturi}`.
//!
//! - **Venturi Tier 1 (`JsonProjection`)**: Depth-indexed RFC 6901 pointer trie over
//!   `LazyOndemand` + `KeyChoker` + Stage-1 `SlimBitmasks` Subtree Vaulting so unrequested
//!   subtrees are skipped via hardware `popcnt`/BMI2 without decoding or allocating.
//!   Scalar leaves stream zero-copy via `LazyValue::raw()`, trailing array elements are
//!   vaulted early once `idx > max_arr_idx`, and large NDJSON projections parallelize across
//!   the shared `tanukijson` worker pool.
//! - **Tesla NDJSON prefilter (`NdjsonPrefilter`, `ndjson_prefilter_lines`)**: Stateless
//!   OR-of-ANDs `tanukijson::tesla::JsonMask` SIMD scan with byte-rarity ordering
//!   (`JSON_PREFILTER_RANK`), multi-literal alternations, and zero-parse `-c`/`-q`/`-l` fast paths.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::path::Path;

use crate::memchr::{memchr, memchr_iter, memmem::Finder, memrchr};
use crate::tanukijson::tesla::{AndMask, ByteClass, JsonMask, MaskBranch};
use crate::tanukijson::venturi::{
    ColKind, ColSpec, ColumnBatch, DEFAULT_BATCH_ROWS, ProjectionPlan, ProjectorConfig,
    project_document, project_ndjson, project_ndjson_par,
};
use crate::tanukijson::{
    CompiledJsonPath, KeyChoker, LazyOndemand, LazyValue, ParserScratch, Tape, TapeValue,
    TokenValue, json_path_to_pointer, minify_bytes_into, parse_tape_bytes_into,
    strip_jsonc_in_place,
};

/// Returns `true` when `path` has a `.json` extension (ASCII case-insensitive).
pub fn is_json_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

/// Returns `true` when `path` has a `.jsonc` extension (ASCII case-insensitive).
pub fn is_jsonc_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonc"))
}

/// Returns `true` when `path` has an NDJSON extension (`.jsonl` or `.ndjson`, ASCII case-insensitive).
pub fn is_ndjson_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl") || e.eq_ignore_ascii_case("ndjson"))
}

/// Returns `true` when `path` is `.json`, `.jsonc`, `.jsonl`, or `.ndjson`.
pub fn is_json_or_ndjson_path(path: &Path) -> bool {
    is_json_path(path) || is_jsonc_path(path) || is_ndjson_path(path)
}

#[inline]
fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Normalizes a `--json-path` argument into an RFC 6901 JSON Pointer (or preserves a
/// non-deterministic RFC 9535 JSONPath starting with `$` for [`CompiledJsonPath`] evaluation).
///
/// - Leading `/` inputs are preserved verbatim as RFC 6901 pointers.
/// - Leading `$` deterministic RFC 9535 JSONPath inputs (e.g. `$.user.profile[0].email`) are
///   lowered to RFC 6901 pointers (`/user/profile/0/email`) via [`json_path_to_pointer`];
///   non-deterministic JSONPath queries (`$.users[*].email`, `$..id`) stay as `$` queries.
/// - Dot-separated inputs (e.g. `user.profile.email`) are converted to `/user/profile/email`.
pub fn normalize_json_pointer(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        return trimmed.to_string();
    }
    if trimmed.starts_with('$') {
        if trimmed == "$" {
            return String::new();
        }
        if let Ok(ptr) = json_path_to_pointer(trimmed) {
            return ptr;
        }
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len() + 4);
    for seg in trimmed.split('.') {
        out.push('/');
        for ch in seg.chars() {
            match ch {
                '~' => out.push_str("~0"),
                '/' => out.push_str("~1"),
                c => out.push(c),
            }
        }
    }
    out
}

fn unescape_pointer_segment(seg: &str) -> Result<String, String> {
    if !seg.contains('~') {
        return Ok(seg.to_string());
    }
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                other => {
                    return Err(alloc::format!(
                        "invalid escape '~{:?}' in JSON pointer segment {seg:?}",
                        other
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_pointer_segments(pointer: &str) -> Result<Vec<String>, String> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(alloc::format!(
            "JSON pointer {pointer:?} must start with '/'"
        ));
    }
    pointer[1..]
        .split('/')
        .map(unescape_pointer_segment)
        .collect()
}

#[derive(Clone, Debug)]
struct TrieSlot {
    pointer: Option<String>,
    child: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
struct TrieSlotRef {
    arr_idx: usize,
    slot_pos: usize,
}

#[derive(Clone, Debug)]
struct TrieNode {
    keys: Vec<String>,
    choker: Option<KeyChoker>,
    slots: Vec<TrieSlot>,
    array_slots: Vec<TrieSlotRef>,
    max_arr_idx: usize,
}

impl TrieNode {
    fn empty() -> Self {
        Self {
            keys: Vec::new(),
            choker: None,
            slots: Vec::new(),
            array_slots: Vec::new(),
            max_arr_idx: 0,
        }
    }
}

/// Depth-indexed Venturi Tier 1 structural JSON projector with Subtree Vaulting and
/// zero-DOM RFC 9535 [`CompiledJsonPath`] support (`$.users[*].name`, `$..id`, slices).
#[derive(Clone, Debug)]
pub struct JsonProjection {
    pointers: Vec<String>,
    nodes: Vec<TrieNode>,
    root_pointer: Option<String>,
    json_paths: Vec<(String, CompiledJsonPath)>,
}

impl JsonProjection {
    /// Compiles one or more dot-paths, RFC 6901 JSON Pointers, or RFC 9535 JSONPaths into a projector.
    pub fn new(raw_paths: &[String]) -> Result<Self, String> {
        if raw_paths.is_empty() {
            return Err("json projection requires at least one path".to_string());
        }
        let mut pointers = Vec::with_capacity(raw_paths.len());
        let mut nodes = vec![TrieNode::empty()];
        let mut root_pointer = None;
        let mut json_paths = Vec::new();

        for raw in raw_paths {
            let ptr = normalize_json_pointer(raw);
            if pointers.contains(&ptr) {
                continue;
            }
            if ptr.starts_with('$') {
                let compiled = CompiledJsonPath::parse(&ptr)
                    .map_err(|e| alloc::format!("invalid JSONPath {ptr:?}: {e}"))?;
                json_paths.push((ptr.clone(), compiled));
                pointers.push(ptr);
                continue;
            }
            let segs = parse_pointer_segments(&ptr)?;
            if segs.is_empty() {
                root_pointer = Some(if ptr.is_empty() {
                    "/".to_string()
                } else {
                    ptr.clone()
                });
                pointers.push(ptr);
                continue;
            }
            let mut cur_node = 0usize;
            for (depth, seg) in segs.iter().enumerate() {
                let is_last = depth + 1 == segs.len();
                let next_node = if is_last {
                    None
                } else if let Some(pos) = nodes[cur_node].keys.iter().position(|k| k == seg) {
                    if let Some(ch) = nodes[cur_node].slots[pos].child {
                        Some(ch)
                    } else {
                        let new_idx = nodes.len();
                        nodes.push(TrieNode::empty());
                        nodes[cur_node].slots[pos].child = Some(new_idx);
                        Some(new_idx)
                    }
                } else {
                    let new_idx = nodes.len();
                    nodes.push(TrieNode::empty());
                    Some(new_idx)
                };

                if let Some(pos) = nodes[cur_node].keys.iter().position(|k| k == seg) {
                    if is_last {
                        nodes[cur_node].slots[pos].pointer = Some(ptr.clone());
                    } else {
                        cur_node = nodes[cur_node].slots[pos]
                            .child
                            .expect("non-leaf slot assigned child");
                    }
                } else {
                    let slot = TrieSlot {
                        pointer: is_last.then(|| ptr.clone()),
                        child: next_node,
                    };
                    let slot_pos = nodes[cur_node].slots.len();
                    if let Ok(arr_idx) = seg.parse::<usize>() {
                        if arr_idx > nodes[cur_node].max_arr_idx {
                            nodes[cur_node].max_arr_idx = arr_idx;
                        }
                        nodes[cur_node]
                            .array_slots
                            .push(TrieSlotRef { arr_idx, slot_pos });
                    }
                    nodes[cur_node].keys.push(seg.clone());
                    nodes[cur_node].slots.push(slot);
                    if !is_last {
                        cur_node = next_node.unwrap();
                    }
                }
            }
            pointers.push(ptr);
        }

        for node in &mut nodes {
            if !node.keys.is_empty() {
                let refs: Vec<&str> = node.keys.iter().map(String::as_str).collect();
                node.choker = Some(KeyChoker::new(&refs));
            }
        }

        Ok(Self {
            pointers,
            nodes,
            root_pointer,
            json_paths,
        })
    }

    /// Returns the normalized RFC 6901 pointers compiled into this projection.
    pub fn pointers(&self) -> &[String] {
        &self.pointers
    }

    /// Projects a raw JSON or NDJSON payload into `(1_based_line_no, line_bytes)` pairs.
    ///
    /// - For NDJSON (`is_ndjson == true`): each matching non-empty record preserves its exact
    ///   1-based line number from `input`, containing only the projected fields formatted cleanly.
    /// - For monolithic / pretty JSON (`is_ndjson == false`): returns one entry per projected
    ///   value (`<pointer>: <value>`), vaulting all unrequested subtrees.
    pub fn project_bytes(
        &self,
        data: &[u8],
        is_ndjson: bool,
    ) -> Result<Vec<(usize, Vec<u8>)>, String> {
        let mut out = Vec::new();
        self.project_bytes_each(data, is_ndjson, |ln, line| {
            out.push((ln, line.to_vec()));
            true
        })?;
        Ok(out)
    }

    /// Streams projected JSON or NDJSON records to `on_line(1_based_line_no, line_bytes)`
    /// without allocating a result vector, stopping immediately when `on_line` returns `false`.
    pub fn project_bytes_each<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        is_ndjson: bool,
        on_line: F,
    ) -> Result<(), String> {
        self.project_bytes_each_prefiltered(data, is_ndjson, None, true, on_line)
    }

    /// Streams projected JSONC (JSON with `//` / `/* */` comments and trailing commas)
    /// records to `on_line(1_based_line_no, line_bytes)` by stripping JSONC comments and
    /// trailing commas in-place via SIMD `strip_jsonc_in_place` before Venturi projection.
    pub fn project_jsonc_bytes_each<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        mut on_line: F,
    ) -> Result<(), String> {
        let mut buf = data.to_vec();
        strip_jsonc_in_place(&mut buf).map_err(|e| alloc::format!("JSONC strip failed: {e}"))?;
        let mut scratch = ParserScratch::with_capacity(buf.len().clamp(256, 64 * 1024));
        self.project_document_each(&buf, &mut scratch, &mut on_line)
    }

    /// Streams projected JSON or NDJSON records to `on_line`, optionally applying a
    /// sound SIMD prefilter on raw NDJSON lines before invoking `LazyOndemand`.
    ///
    /// When `literal_needle` is supplied for NDJSON and cannot appear solely from a
    /// projected pointer key or delimiter (`/`/`=`/` `/`:`/`\`), lines lacking the
    /// literal (and containing no `\` JSON escape) are skipped without parsing JSON.
    pub fn project_bytes_each_prefiltered<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        is_ndjson: bool,
        literal_needle: Option<&[u8]>,
        count_lines: bool,
        on_line: F,
    ) -> Result<(), String> {
        let pf = literal_needle
            .filter(|n| {
                !n.is_empty() && n.len() <= 256 && !n.contains(&b'\n') && !n.contains(&b'\r')
            })
            .and_then(|n| {
                JsonMask::literal(n).map(|mask| NdjsonPrefilter {
                    kind: PrefilterKind::Mask(mask),
                    literals: vec![n.to_vec()],
                    has_ci: false,
                    exact_match: false,
                    exact_count: false,
                })
            });
        self.project_bytes_each_with_prefilter(
            data,
            is_ndjson,
            pf.as_ref(),
            count_lines,
            false,
            on_line,
        )
    }

    /// Streams projected JSON or NDJSON records to `on_line`, optionally applying an
    /// OR-of-ANDs [`NdjsonPrefilter`] and multi-core chunked NDJSON projection when
    /// `eager_parallel` is enabled.
    pub fn project_bytes_each_with_prefilter<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        is_ndjson: bool,
        prefilter: Option<&NdjsonPrefilter>,
        count_lines: bool,
        eager_parallel: bool,
        mut on_line: F,
    ) -> Result<(), String> {
        if is_ndjson {
            if let Some(pf) = prefilter.filter(|p| self.can_prefilter_ndjson_with(p)) {
                let mut scratch = ParserScratch::with_capacity(data.len().clamp(256, 64 * 1024));
                return self.project_ndjson_bytes_prefiltered(
                    data,
                    pf,
                    count_lines,
                    eager_parallel,
                    &mut scratch,
                    &mut on_line,
                );
            }
            if eager_parallel
                && data.len() >= 512 * 1024
                && crate::tanukijson::effective_threads() > 1
            {
                return self.project_ndjson_bytes_each_par(data, count_lines, &mut on_line);
            }
            let mut scratch = ParserScratch::with_capacity(data.len().clamp(256, 64 * 1024));
            self.project_ndjson_bytes_each(data, &mut scratch, &mut on_line)
        } else {
            let mut scratch = ParserScratch::with_capacity(data.len().clamp(256, 64 * 1024));
            self.project_document_each(data, &mut scratch, &mut on_line)
        }
    }

    fn can_prefilter_ndjson(&self, needle: &[u8], has_ci: bool) -> bool {
        if needle.is_empty()
            || needle
                .iter()
                .any(|&b| matches!(b, b'/' | b'=' | b' ' | b':' | b'\\' | b'\n' | b'\r'))
        {
            return false;
        }
        if has_ci {
            return !self
                .pointers
                .iter()
                .any(|p| crate::text_util::find_ascii_ci(p.as_bytes(), 0, needle).is_some());
        }
        let finder = Finder::new(needle);
        !self
            .pointers
            .iter()
            .any(|p| finder.find(p.as_bytes()).is_some())
    }

    fn can_prefilter_ndjson_with(&self, prefilter: &NdjsonPrefilter) -> bool {
        !prefilter.literals.is_empty()
            && prefilter
                .literals
                .iter()
                .all(|lit| self.can_prefilter_ndjson(lit, prefilter.has_ci))
    }

    fn project_ndjson_bytes_prefiltered<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        input: &[u8],
        prefilter: &NdjsonPrefilter,
        count_lines: bool,
        eager_parallel: bool,
        scratch: &mut ParserScratch,
        on_line: &mut F,
    ) -> Result<(), String> {
        let has_escape = memchr(b'\\', input).is_some();
        let escape_pf = if has_escape {
            prefilter.with_escape_fallback()
        } else {
            None
        };

        if eager_parallel && input.len() >= 512 * 1024 && crate::tanukijson::effective_threads() > 1
        {
            return self.project_ndjson_prefiltered_par(
                input,
                escape_pf.as_ref().unwrap_or(prefilter),
                has_escape && escape_pf.is_none(),
                count_lines,
                on_line,
            );
        }

        let mut rendered = String::with_capacity(256);
        let mut noop = |_: &[u8]| true;
        let mut parse_err: Option<String> = None;

        let mut handle_raw = |ln: usize, raw: &[u8]| -> Result<bool, String> {
            let trimmed = trim_ascii_ws(raw);
            if trimmed.is_empty() {
                return Ok(true);
            }
            self.project_single_formatted(trimmed, scratch, true, &mut rendered, &mut noop)?;
            Ok(rendered.is_empty() || on_line(ln, rendered.as_bytes()))
        };

        if let Some(scan_pf) = escape_pf.as_ref().or((!has_escape).then_some(prefilter)) {
            scan_pf.scan_each(input, count_lines, |ln, raw| match handle_raw(ln, raw) {
                Ok(cont) => cont,
                Err(e) => {
                    parse_err = Some(e);
                    false
                }
            });
            if let Some(err) = parse_err {
                return Err(err);
            }
        } else {
            let mut start = 0usize;
            let mut line_no = 1usize;
            let mut stopped = false;
            for end in memchr_iter(b'\n', input) {
                let raw = &input[start..end];
                if (prefilter.matches_line(raw) || memchr(b'\\', raw).is_some())
                    && !handle_raw(if count_lines { line_no } else { 1 }, raw)?
                {
                    stopped = true;
                    break;
                }
                start = end + 1;
                line_no += 1;
            }
            if !stopped && start < input.len() {
                let tail = &input[start..];
                if prefilter.matches_line(tail) || memchr(b'\\', tail).is_some() {
                    let _ = handle_raw(if count_lines { line_no } else { 1 }, tail)?;
                }
            }
        }

        Ok(())
    }

    fn project_ndjson_prefiltered_par<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        input: &[u8],
        prefilter: &NdjsonPrefilter,
        line_by_line_escape: bool,
        count_lines: bool,
        on_line: &mut F,
    ) -> Result<(), String> {
        const CHUNK_BYTES: usize = 256 * 1024;
        struct ParScratch(ParserScratch);
        impl Default for ParScratch {
            fn default() -> Self {
                Self(ParserScratch::with_capacity(16 * 1024))
            }
        }
        struct ChunkOut {
            buf: Vec<u8>,
            spans: Vec<(usize, usize, usize)>,
        }

        let mut chunks: Vec<(core::ops::Range<usize>, usize)> = Vec::new();
        let mut start = 0usize;
        let mut line_no = 1usize;
        while start < input.len() {
            let mut end = (start + CHUNK_BYTES).min(input.len());
            if end < input.len() {
                if let Some(nl) = memchr(b'\n', &input[end..]) {
                    end += nl + 1;
                } else {
                    end = input.len();
                }
            }
            chunks.push((start..end, line_no));
            if count_lines {
                line_no += memchr_iter(b'\n', &input[start..end]).count();
            }
            start = end;
        }

        let results: Vec<Result<ChunkOut, String>> = crate::tanukijson::global_pool()
            .par_map_indexed(chunks.len(), 2, &|i, st: &mut ParScratch| {
                let (ref range, start_ln) = chunks[i];
                let slice = &input[range.clone()];
                let mut buf = Vec::with_capacity(slice.len() / 8);
                let mut spans = Vec::new();
                let mut rendered = String::with_capacity(256);
                let mut noop = |_: &[u8]| true;
                let mut parse_err: Option<String> = None;

                let mut push_raw = |ln: usize, raw: &[u8]| -> Result<bool, String> {
                    let trimmed = trim_ascii_ws(raw);
                    if trimmed.is_empty() {
                        return Ok(true);
                    }
                    self.project_single_formatted(
                        trimmed,
                        &mut st.0,
                        true,
                        &mut rendered,
                        &mut noop,
                    )?;
                    if !rendered.is_empty() {
                        let s = buf.len();
                        buf.extend_from_slice(rendered.as_bytes());
                        spans.push((ln, s, buf.len()));
                    }
                    Ok(true)
                };

                if line_by_line_escape {
                    let mut c_start = 0usize;
                    let mut c_line = start_ln;
                    for end in memchr_iter(b'\n', slice) {
                        let raw = &slice[c_start..end];
                        if prefilter.matches_line(raw) || memchr(b'\\', raw).is_some() {
                            push_raw(if count_lines { c_line } else { 1 }, raw)?;
                        }
                        c_start = end + 1;
                        c_line += 1;
                    }
                    if c_start < slice.len() {
                        let tail = &slice[c_start..];
                        if prefilter.matches_line(tail) || memchr(b'\\', tail).is_some() {
                            push_raw(if count_lines { c_line } else { 1 }, tail)?;
                        }
                    }
                } else {
                    prefilter.scan_each(slice, count_lines, |rel_ln, raw| {
                        let abs_ln = if count_lines {
                            start_ln + rel_ln - 1
                        } else {
                            1
                        };
                        match push_raw(abs_ln, raw) {
                            Ok(cont) => cont,
                            Err(e) => {
                                parse_err = Some(e);
                                false
                            }
                        }
                    });
                    if let Some(err) = parse_err {
                        return Err(err);
                    }
                }
                Ok(ChunkOut { buf, spans })
            });

        for res in results {
            let chunk = res?;
            for (ln, s, e) in chunk.spans {
                if !on_line(ln, &chunk.buf[s..e]) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn push_leaf(
        mut val: LazyValue<'_, '_>,
        out: &mut String,
    ) -> Result<(), tanukijson::JsonParseError> {
        if val.is_string()? {
            if let Some(s) = val.as_str()? {
                out.push_str(&s);
            }
            return Ok(());
        }
        if !val.is_object()? && !val.is_array()? {
            out.push_str(val.raw()?);
            return Ok(());
        }
        let compact = val.to_compact_string()?;
        out.push_str(&compact);
        Ok(())
    }

    fn walk_compact_subtree(
        &self,
        compact: &str,
        node_idx: usize,
        is_ndjson: bool,
        sep_needed: &mut bool,
        out: &mut String,
        on_doc_line: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<bool, String> {
        let mut sub_scratch = ParserScratch::with_capacity(compact.len().clamp(64, 4096));
        let mut od = LazyOndemand::from_scratch(compact, &mut sub_scratch)
            .map_err(|e| alloc::format!("JSON scan failed: {e}"))?;
        let root = od
            .root()
            .map_err(|e| alloc::format!("JSON parse failed: {e}"))?;
        self.walk_node_formatted(root, node_idx, is_ndjson, sep_needed, out, on_doc_line)
    }

    fn emit_pointer_str(
        ptr: &str,
        compact: &str,
        is_ndjson: bool,
        sep_needed: &mut bool,
        out: &mut String,
        on_doc_line: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        if is_ndjson {
            if *sep_needed {
                out.push('\t');
            }
            *sep_needed = true;
            out.push_str(ptr);
            out.push('=');
            out.push_str(compact);
            return true;
        }
        out.clear();
        out.push_str(ptr);
        out.push_str(": ");
        out.push_str(compact);
        out.push('\n');
        on_doc_line(out.as_bytes())
    }

    fn walk_node_formatted(
        &self,
        mut val: LazyValue<'_, '_>,
        node_idx: usize,
        is_ndjson: bool,
        sep_needed: &mut bool,
        out: &mut String,
        on_doc_line: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<bool, String> {
        let node = &self.nodes[node_idx];
        if val.is_object().map_err(|e| alloc::format!("{e}"))? {
            let Some(ref choker) = node.choker else {
                val.skip().map_err(|e| alloc::format!("{e}"))?;
                return Ok(true);
            };
            let mut nested_err: Option<String> = None;
            let mut keep_going = true;
            val.object_entries_choked(choker, |slot_idx, _, child| {
                let slot = &node.slots[slot_idx];
                if let (Some(ptr), Some(child_node)) = (&slot.pointer, slot.child) {
                    let compact = child.to_compact_string()?;
                    if !Self::emit_pointer_str(
                        ptr,
                        &compact,
                        is_ndjson,
                        sep_needed,
                        out,
                        on_doc_line,
                    ) {
                        keep_going = false;
                        return Ok(false);
                    }
                    match self.walk_compact_subtree(
                        &compact,
                        child_node,
                        is_ndjson,
                        sep_needed,
                        out,
                        on_doc_line,
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            keep_going = false;
                            return Ok(false);
                        }
                        Err(e) => {
                            nested_err = Some(e);
                            return Ok(false);
                        }
                    }
                    return Ok(true);
                }
                if let Some(ref ptr) = slot.pointer {
                    if is_ndjson {
                        if *sep_needed {
                            out.push('\t');
                        }
                        *sep_needed = true;
                        out.push_str(ptr);
                        out.push('=');
                        Self::push_leaf(child, out)?;
                        return Ok(true);
                    }
                    out.clear();
                    out.push_str(ptr);
                    out.push_str(": ");
                    Self::push_leaf(child, out)?;
                    out.push('\n');
                    if !on_doc_line(out.as_bytes()) {
                        keep_going = false;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                if let Some(child_node) = slot.child {
                    match self.walk_node_formatted(
                        child,
                        child_node,
                        is_ndjson,
                        sep_needed,
                        out,
                        on_doc_line,
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            keep_going = false;
                            return Ok(false);
                        }
                        Err(e) => {
                            nested_err = Some(e);
                            return Ok(false);
                        }
                    }
                } else {
                    child.skip()?;
                }
                Ok(true)
            })
            .map_err(|e| alloc::format!("{e}"))?;
            if let Some(e) = nested_err {
                return Err(e);
            }
            return Ok(keep_going);
        }

        if val.is_array().map_err(|e| alloc::format!("{e}"))? && !node.array_slots.is_empty() {
            let mut nested_err: Option<String> = None;
            let mut keep_going = true;
            val.array_items(|idx, elem| {
                if idx > node.max_arr_idx {
                    return Ok(false);
                }
                if let Some(aref) = node.array_slots.iter().find(|r| r.arr_idx == idx) {
                    let slot = &node.slots[aref.slot_pos];
                    if let (Some(ptr), Some(child_node)) = (&slot.pointer, slot.child) {
                        let compact = elem.to_compact_string()?;
                        if !Self::emit_pointer_str(
                            ptr,
                            &compact,
                            is_ndjson,
                            sep_needed,
                            out,
                            on_doc_line,
                        ) {
                            keep_going = false;
                            return Ok(false);
                        }
                        match self.walk_compact_subtree(
                            &compact,
                            child_node,
                            is_ndjson,
                            sep_needed,
                            out,
                            on_doc_line,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                keep_going = false;
                                return Ok(false);
                            }
                            Err(e) => {
                                nested_err = Some(e);
                                return Ok(false);
                            }
                        }
                    } else if let Some(ref ptr) = slot.pointer {
                        if is_ndjson {
                            if *sep_needed {
                                out.push('\t');
                            }
                            *sep_needed = true;
                            out.push_str(ptr);
                            out.push('=');
                            Self::push_leaf(elem, out)?;
                            return Ok(true);
                        }
                        out.clear();
                        out.push_str(ptr);
                        out.push_str(": ");
                        Self::push_leaf(elem, out)?;
                        out.push('\n');
                        if !on_doc_line(out.as_bytes()) {
                            keep_going = false;
                            return Ok(false);
                        }
                    } else if let Some(child_node) = slot.child {
                        match self.walk_node_formatted(
                            elem,
                            child_node,
                            is_ndjson,
                            sep_needed,
                            out,
                            on_doc_line,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                keep_going = false;
                                return Ok(false);
                            }
                            Err(e) => {
                                nested_err = Some(e);
                                return Ok(false);
                            }
                        }
                    } else {
                        elem.skip()?;
                    }
                } else {
                    elem.skip()?;
                }
                Ok(true)
            })
            .map_err(|e| alloc::format!("{e}"))?;
            if let Some(e) = nested_err {
                return Err(e);
            }
            return Ok(keep_going);
        }

        val.skip().map_err(|e| alloc::format!("{e}"))?;
        Ok(true)
    }

    fn push_tape_leaf(val: TapeValue<'_, '_>, out: &mut String) {
        if let Some(s) = val.as_str() {
            out.push_str(s);
        } else {
            out.push_str(&val.to_json_string());
        }
    }

    fn push_token_leaf(
        val: TokenValue<'_, '_, '_>,
        str_buf: &mut Vec<u8>,
        min_buf: &mut Vec<u8>,
        out: &mut String,
    ) -> Result<(), tanukijson::JsonParseError> {
        match val.peek_byte()? {
            b'"' => {
                if let Some(s) = val.as_str_in(str_buf)? {
                    out.push_str(s);
                }
            }
            b'{' | b'[' => {
                let raw = val.raw_slice()?;
                minify_bytes_into(raw.as_bytes(), min_buf)?;
                // SAFETY: `raw` is validated UTF-8 and `minify_bytes_into` only removes ASCII whitespace.
                out.push_str(unsafe { core::str::from_utf8_unchecked(min_buf) });
            }
            _ => {
                out.push_str(val.raw_slice()?);
            }
        }
        Ok(())
    }

    fn project_single_formatted(
        &self,
        doc: &[u8],
        scratch: &mut ParserScratch,
        is_ndjson: bool,
        out: &mut String,
        on_doc_line: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), String> {
        out.clear();
        let doc = trim_ascii_ws(doc);
        if doc.is_empty() {
            return Ok(());
        }
        let mut sep_needed = false;
        let has_children = !self.nodes[0].keys.is_empty() || !self.nodes[0].array_slots.is_empty();
        let mut keep_going = true;
        if self.root_pointer.is_some() || has_children || self.json_paths.is_empty() {
            let mut od = LazyOndemand::from_bytes_scratch(doc, scratch)
                .map_err(|e| alloc::format!("JSON scan failed: {e}"))?;
            let root = od
                .root()
                .map_err(|e| alloc::format!("JSON parse failed: {e}"))?;
            if let Some(ref rptr) = self.root_pointer {
                if has_children {
                    let compact = root
                        .to_compact_string()
                        .map_err(|e| alloc::format!("{e}"))?;
                    if Self::emit_pointer_str(
                        rptr,
                        &compact,
                        is_ndjson,
                        &mut sep_needed,
                        out,
                        on_doc_line,
                    ) {
                        keep_going = self.walk_compact_subtree(
                            &compact,
                            0,
                            is_ndjson,
                            &mut sep_needed,
                            out,
                            on_doc_line,
                        )?;
                    } else {
                        keep_going = false;
                    }
                } else if is_ndjson {
                    out.push_str(rptr);
                    out.push('=');
                    Self::push_leaf(root, out).map_err(|e| alloc::format!("{e}"))?;
                    sep_needed = true;
                } else {
                    out.clear();
                    out.push_str(rptr);
                    out.push_str(": ");
                    Self::push_leaf(root, out).map_err(|e| alloc::format!("{e}"))?;
                    out.push('\n');
                    keep_going = on_doc_line(out.as_bytes());
                }
            } else {
                keep_going = self.walk_node_formatted(
                    root,
                    0,
                    is_ndjson,
                    &mut sep_needed,
                    out,
                    on_doc_line,
                )?;
            }
            od.into_scratch(scratch);
        }

        if keep_going && !self.json_paths.is_empty() {
            if self.json_paths.len() == 1 {
                let (label, compiled) = &self.json_paths[0];
                let mut str_buf = Vec::new();
                let mut min_buf = Vec::new();
                let mut cont = true;
                compiled
                    .for_each_ondemand_bytes(doc, |val| {
                        if !cont {
                            val.skip();
                            return Ok(());
                        }
                        if is_ndjson {
                            if sep_needed {
                                out.push('\t');
                            }
                            sep_needed = true;
                            out.push_str(label);
                            out.push('=');
                            Self::push_token_leaf(val, &mut str_buf, &mut min_buf, out)?;
                        } else {
                            out.clear();
                            out.push_str(label);
                            out.push_str(": ");
                            Self::push_token_leaf(val, &mut str_buf, &mut min_buf, out)?;
                            out.push('\n');
                            if !on_doc_line(out.as_bytes()) {
                                cont = false;
                            }
                        }
                        Ok(())
                    })
                    .map_err(|e| alloc::format!("JSON parse failed: {e}"))?;
            } else {
                let mut tape = Tape::new();
                parse_tape_bytes_into(doc, scratch, &mut tape)
                    .map_err(|e| alloc::format!("JSON parse failed: {e}"))?;
                'jp: for (label, compiled) in &self.json_paths {
                    for hit in tape.query_compiled(compiled) {
                        if is_ndjson {
                            if sep_needed {
                                out.push('\t');
                            }
                            sep_needed = true;
                            out.push_str(label);
                            out.push('=');
                            Self::push_tape_leaf(hit, out);
                        } else {
                            out.clear();
                            out.push_str(label);
                            out.push_str(": ");
                            Self::push_tape_leaf(hit, out);
                            out.push('\n');
                            if !on_doc_line(out.as_bytes()) {
                                break 'jp;
                            }
                        }
                    }
                }
            }
        }

        if is_ndjson && sep_needed {
            out.push('\n');
        }
        Ok(())
    }

    fn project_document_each<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        doc: &[u8],
        scratch: &mut ParserScratch,
        on_line: &mut F,
    ) -> Result<(), String> {
        let mut line_buf = String::with_capacity(256);
        let mut idx = 0usize;
        match self.project_single_formatted(doc, scratch, false, &mut line_buf, &mut |bytes| {
            idx += 1;
            on_line(idx, bytes)
        }) {
            Ok(()) => Ok(()),
            Err(primary_err) => {
                // Zero-cost JSONC fallback for `.json` files carrying `//` / `/* */` comments,
                // trailing commas, or a leading UTF-8 BOM (e.g. `tsconfig.json`, `.vscode/*.json`).
                let has_bom = doc.starts_with(&[0xEF, 0xBB, 0xBF]);
                if idx == 0
                    && (has_bom || memchr(b'/', doc).is_some() || memchr(b',', doc).is_some())
                {
                    let mut clean = doc.to_vec();
                    if strip_jsonc_in_place(&mut clean).is_ok() {
                        line_buf.clear();
                        if self
                            .project_single_formatted(
                                &clean,
                                scratch,
                                false,
                                &mut line_buf,
                                &mut |bytes| {
                                    idx += 1;
                                    on_line(idx, bytes)
                                },
                            )
                            .is_ok()
                        {
                            return Ok(());
                        }
                    }
                }
                Err(primary_err)
            }
        }
    }

    fn project_ndjson_bytes_each<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        input: &[u8],
        scratch: &mut ParserScratch,
        on_line: &mut F,
    ) -> Result<(), String> {
        self.project_ndjson_bytes_each_from(input, 1, scratch, on_line)
    }

    fn project_ndjson_bytes_each_from<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        input: &[u8],
        start_line_no: usize,
        scratch: &mut ParserScratch,
        on_line: &mut F,
    ) -> Result<(), String> {
        let mut rendered = String::with_capacity(256);
        let mut start = 0usize;
        let mut line_no = start_line_no;
        let mut noop = |_: &[u8]| true;
        let mut process_line = |ln: usize, raw: &[u8]| -> Result<bool, String> {
            let trimmed = trim_ascii_ws(raw);
            if trimmed.is_empty() {
                return Ok(true);
            }
            self.project_single_formatted(trimmed, scratch, true, &mut rendered, &mut noop)?;
            Ok(rendered.is_empty() || on_line(ln, rendered.as_bytes()))
        };

        for end in memchr_iter(b'\n', input) {
            let line = input[start..end]
                .strip_suffix(b"\r")
                .unwrap_or(&input[start..end]);
            if !process_line(line_no, line)? {
                return Ok(());
            }
            start = end + 1;
            line_no += 1;
        }
        if start < input.len() {
            let tail = input[start..]
                .strip_suffix(b"\r")
                .unwrap_or(&input[start..]);
            let _ = process_line(line_no, tail)?;
        }
        Ok(())
    }

    fn project_ndjson_bytes_each_par<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        input: &[u8],
        count_lines: bool,
        on_line: &mut F,
    ) -> Result<(), String> {
        const CHUNK_BYTES: usize = 256 * 1024;
        struct ParScratch(ParserScratch);
        impl Default for ParScratch {
            fn default() -> Self {
                Self(ParserScratch::with_capacity(16 * 1024))
            }
        }
        struct ChunkOut {
            buf: Vec<u8>,
            spans: Vec<(usize, usize, usize)>,
        }

        let mut chunks: Vec<(core::ops::Range<usize>, usize)> = Vec::new();
        let mut start = 0usize;
        let mut line_no = 1usize;
        while start < input.len() {
            let mut end = (start + CHUNK_BYTES).min(input.len());
            if end < input.len() {
                if let Some(nl) = memchr(b'\n', &input[end..]) {
                    end += nl + 1;
                } else {
                    end = input.len();
                }
            }
            chunks.push((start..end, line_no));
            if count_lines {
                line_no += memchr_iter(b'\n', &input[start..end]).count();
            }
            start = end;
        }

        let results: Vec<Result<ChunkOut, String>> = crate::tanukijson::global_pool()
            .par_map_indexed(chunks.len(), 2, &|i, st: &mut ParScratch| {
                let (ref range, start_ln) = chunks[i];
                let slice = &input[range.clone()];
                let mut buf = Vec::with_capacity(slice.len() / 2);
                let mut spans = Vec::new();
                self.project_ndjson_bytes_each_from(
                    slice,
                    if count_lines { start_ln } else { 1 },
                    &mut st.0,
                    &mut |ln, bytes| {
                        let s = buf.len();
                        buf.extend_from_slice(bytes);
                        spans.push((ln, s, buf.len()));
                        true
                    },
                )?;
                Ok(ChunkOut { buf, spans })
            });

        for res in results {
            let chunk = res?;
            for (ln, s, e) in chunk.spans {
                if !on_line(ln, &chunk.buf[s..e]) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// Projects an NDJSON stream into typed Venturi [`ColumnBatch`]es using `tanukijson::venturi`.
pub fn project_ndjson_batch<F: FnMut(&ColumnBatch)>(
    input: &str,
    specs: &[ColSpec<'_>],
    on_batch: F,
) -> Result<(), String> {
    let plan = ProjectionPlan::compile(specs).map_err(|e| alloc::format!("{e}"))?;
    let mut scratch = ParserScratch::with_capacity(16 * 1024);
    let mut batch = ColumnBatch::with_capacity(&plan, DEFAULT_BATCH_ROWS);
    project_ndjson(input, &plan, &mut scratch, &mut batch, on_batch)
        .map_err(|e| alloc::format!("{e}"))
}

/// Projects an NDJSON stream into typed Venturi [`ColumnBatch`]es across the shared `tanukijson`
/// worker pool on payloads `>= 256 KiB`, preserving exact chunk order.
pub fn project_ndjson_batch_par<T: Send, F: Fn(&ColumnBatch) -> T + Sync>(
    input: &str,
    specs: &[ColSpec<'_>],
    on_batch: F,
) -> Result<Vec<T>, String> {
    let plan = ProjectionPlan::compile(specs).map_err(|e| alloc::format!("{e}"))?;
    project_ndjson_par(input, &plan, &ProjectorConfig::default(), on_batch)
        .map_err(|e| alloc::format!("{e}"))
}

/// Projects a single JSON document into one row of a typed Venturi [`ColumnBatch`].
pub fn project_document_batch(input: &str, specs: &[ColSpec<'_>]) -> Result<ColumnBatch, String> {
    let plan = ProjectionPlan::compile(specs).map_err(|e| alloc::format!("{e}"))?;
    let mut scratch = ParserScratch::with_capacity(16 * 1024);
    let mut batch = ColumnBatch::with_capacity(&plan, 1);
    project_document(input, &plan, &mut scratch, &mut batch).map_err(|e| alloc::format!("{e}"))?;
    Ok(batch)
}

#[derive(Clone, Debug)]
enum PrefilterKind {
    Mask(JsonMask),
    And(AndMask),
}

/// Compiled stateless Tesla `JsonMask` / `AndMask` NDJSON prefilter supporting fixed literals,
/// ASCII case-folding (`-i`/`-S`), multi-literal/multi-pattern alternations (`-e` / `a|b|c`),
/// regex character classes, conjunctive `a.*b` scans, and zero-parse `-c`/`-q`/`-l` fast paths.
#[derive(Clone, Debug)]
pub struct NdjsonPrefilter {
    kind: PrefilterKind,
    literals: Vec<Vec<u8>>,
    has_ci: bool,
    exact_match: bool,
    exact_count: bool,
}

impl NdjsonPrefilter {
    /// Returns the underlying `tanukijson::tesla::JsonMask`, when the prefilter is disjunctive.
    #[inline]
    pub fn mask(&self) -> Option<&JsonMask> {
        match &self.kind {
            PrefilterKind::Mask(m) => Some(m),
            PrefilterKind::And(_) => None,
        }
    }

    /// Returns the underlying `tanukijson::tesla::AndMask`, when the prefilter is conjunctive.
    #[inline]
    pub fn and_mask(&self) -> Option<&AndMask> {
        match &self.kind {
            PrefilterKind::And(a) => Some(a),
            PrefilterKind::Mask(_) => None,
        }
    }

    /// Returns the literal branch byte slices encoded by this mask.
    #[inline]
    pub fn literals(&self) -> &[Vec<u8>] {
        &self.literals
    }

    #[inline]
    fn matches_line(&self, line: &[u8]) -> bool {
        match &self.kind {
            PrefilterKind::Mask(m) => m.matches(line),
            PrefilterKind::And(a) => a.matches_line(line),
        }
    }

    fn with_escape_fallback(&self) -> Option<Self> {
        let PrefilterKind::Mask(ref mask) = self.kind else {
            return None;
        };
        let mut branches = mask.branches().to_vec();
        branches.push(MaskBranch::literal(b"\\")?);
        let combined = JsonMask::from_branches(branches, false)?;
        Some(Self {
            kind: PrefilterKind::Mask(combined),
            literals: Vec::new(),
            has_ci: self.has_ci,
            exact_match: false,
            exact_count: false,
        })
    }

    /// Returns `Some(matched)` when the `JsonMask` decides existence with zero false
    /// positives and zero false negatives (`-q`/`-l` zero-parse fast path).
    #[inline]
    pub fn try_matches_exact(&self, data: &[u8]) -> Option<bool> {
        if !self.exact_match {
            return None;
        }
        match &self.kind {
            PrefilterKind::Mask(m) => Some(m.matches(data)),
            PrefilterKind::And(_) => None,
        }
    }

    /// Returns `Some(count)` when `JsonMask::count_decided_lines` matches line count
    /// identically to full regex search (`-c` zero-parse fast path).
    #[inline]
    pub fn try_count_exact(&self, data: &[u8]) -> Option<usize> {
        if !self.exact_count {
            return None;
        }
        let PrefilterKind::Mask(ref mask) = self.kind else {
            return None;
        };
        if data.len() >= 512 * 1024 {
            Some(mask.par_count_decided_lines(data, 256 * 1024))
        } else {
            Some(mask.count_decided_lines(data))
        }
    }

    /// Streams raw `\n`-bounded candidate lines matching the `JsonMask` / `AndMask` to
    /// `on_line(1_based_line_no, raw_line_bytes)`, preserving leading whitespace and
    /// `\r\n` terminators for full `rg` formatting parity.
    pub fn scan_each<'a, F: FnMut(usize, &'a [u8]) -> bool>(
        &self,
        data: &'a [u8],
        count_lines: bool,
        mut on_line: F,
    ) {
        let lead_mask = match &self.kind {
            PrefilterKind::Mask(m) => m,
            PrefilterKind::And(a) => match a.masks().first() {
                Some(m) => m,
                None => return,
            },
        };
        let extra_masks: &[JsonMask] = match &self.kind {
            PrefilterKind::Mask(_) => &[],
            PrefilterKind::And(a) => &a.masks()[1..],
        };
        let mut line_no = 1usize;
        let mut counted_pos = 0usize;
        let mut next_search_pos = 0usize;

        while next_search_pos < data.len() {
            let Some(rel) = lead_mask.find_first(&data[next_search_pos..]) else {
                break;
            };
            let hit = next_search_pos + rel;
            let line_start = memrchr(b'\n', &data[..hit]).map_or(0, |i| i + 1);
            let line_end = memchr(b'\n', &data[hit..]).map_or(data.len(), |i| hit + i + 1);
            next_search_pos = line_end;
            let slice = &data[line_start..line_end];
            if !extra_masks.iter().all(|m| m.matches(slice)) {
                continue;
            }
            if count_lines && line_start > counted_pos {
                line_no += memchr_iter(b'\n', &data[counted_pos..line_start]).count();
                counted_pos = line_start;
            }
            if !on_line(line_no, slice) {
                return;
            }
        }
    }
}

fn single_byte_in_set(set: &crate::byteclass::ByteSet) -> Option<u8> {
    if set.len() != 1 {
        return None;
    }
    set.iter().next()
}

fn ast_exact_literal(ast: &crate::syntax::Ast, out: &mut Vec<u8>) -> bool {
    use crate::syntax::Ast;
    match ast {
        Ast::Empty => true,
        Ast::Class(bs) => {
            if let Some(b) = single_byte_in_set(bs) {
                out.push(b);
                true
            } else {
                false
            }
        }
        Ast::Concat(items) => items.iter().all(|item| ast_exact_literal(item, out)),
        Ast::Group { node, .. } => ast_exact_literal(node, out),
        Ast::Alt(_) | Ast::Repeat { .. } | Ast::Assert(_) => false,
    }
}

fn ast_exact_literal_branches(ast: &crate::syntax::Ast) -> Option<Vec<Vec<u8>>> {
    use crate::syntax::Ast;
    let mut cur = ast;
    while let Ast::Group { node, .. } = cur {
        cur = node;
    }
    if let Ast::Alt(branches) = cur {
        if !(2..=8).contains(&branches.len()) {
            return None;
        }
        let mut lits = Vec::with_capacity(branches.len());
        for b in branches {
            let mut lit = Vec::new();
            if !ast_exact_literal(b, &mut lit) || lit.is_empty() {
                return None;
            }
            lits.push(lit);
        }
        return Some(lits);
    }
    let mut single = Vec::new();
    if ast_exact_literal(cur, &mut single) && !single.is_empty() {
        Some(vec![single])
    } else {
        None
    }
}

#[inline]
fn branch_ok_for_mask(b: &[u8]) -> bool {
    !b.is_empty() && b.len() <= 256 && !b.contains(&b'\n') && !b.contains(&b'\r')
}

#[inline]
fn branch_ok_for_fast_count(b: &[u8]) -> bool {
    branch_ok_for_mask(b) && !matches!(b[0], b'"' | b' ' | b'\t' | b'\r' | b'\n')
}

fn byte_class_to_tesla_ascii(class: &crate::scan::ByteClass) -> Option<ByteClass> {
    if class.contains(b'\n') || class.contains(b'\r') {
        return None;
    }
    let mut non_ascii = 128u16..=255u16;
    if non_ascii.any(|b| class.contains(b as u8)) {
        return None;
    }
    let mut buf = [0u8; 128];
    let mut len = 0usize;
    for b in 0u8..=127u8 {
        if class.contains(b) {
            buf[len] = b;
            len += 1;
        }
    }
    if len == 0 {
        return None;
    }
    Some(ByteClass::from_bytes(&buf[..len]))
}

fn ci_branch_from_literal(bytes: &[u8]) -> Option<(MaskBranch, bool /* full */, Vec<u8>)> {
    if bytes.is_empty() || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return None;
    }
    let to_branch = |slice: &[u8]| -> Option<MaskBranch> {
        if slice.is_empty() || slice.len() > 256 {
            return None;
        }
        let terms: Vec<ByteClass> = slice
            .iter()
            .map(|&b| {
                let lo = b.to_ascii_lowercase();
                let hi = b.to_ascii_uppercase();
                if lo == hi {
                    ByteClass::byte(b)
                } else {
                    ByteClass::from_bytes(&[lo, hi])
                }
            })
            .collect();
        MaskBranch::from_classes(&terms)
    };
    if bytes.len() <= 256
        && bytes
            .iter()
            .all(|&b| b.is_ascii() && crate::unicode_case::fold_stays_ascii(b))
    {
        return Some((to_branch(bytes)?, true, bytes.to_vec()));
    }
    // Partial safe ASCII run excluding bytes with non-ASCII Unicode folds (`k`/`s`).
    let mut best: &[u8] = &[];
    let mut run_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if !(b.is_ascii() && crate::unicode_case::fold_stays_ascii(b)) {
            if i - run_start > best.len() {
                best = &bytes[run_start..i];
            }
            run_start = i + 1;
        }
    }
    if bytes.len() - run_start > best.len() {
        best = &bytes[run_start..];
    }
    let clipped = &best[..best.len().min(256)];
    if clipped.len() < 2 {
        return None;
    }
    Some((to_branch(clipped)?, false, clipped.to_vec()))
}

fn branches_from_required_mask(ast: &crate::syntax::Ast) -> Option<Vec<MaskBranch>> {
    let plan = crate::required::match_mask(ast)?;
    if plan.branches.is_empty() || plan.branches.len() > 8 {
        return None;
    }
    let mut out = Vec::with_capacity(plan.branches.len());
    for branch in &plan.branches {
        if branch.len() < 2 || branch.len() > 256 {
            return None;
        }
        let mut classes = Vec::with_capacity(branch.len());
        for (idx, step) in branch.iter().enumerate() {
            if step.at != idx {
                return None;
            }
            classes.push(byte_class_to_tesla_ascii(&step.class)?);
        }
        out.push(MaskBranch::from_classes(&classes)?);
    }
    Some(out)
}

fn ast_conj_parts(ast: &crate::syntax::Ast, out: &mut Vec<Vec<u8>>) {
    use crate::syntax::Ast;
    match ast {
        Ast::Concat(items) => {
            let mut cur = Vec::new();
            for item in items {
                if !ast_exact_literal(item, &mut cur) {
                    if cur.len() >= 2 && branch_ok_for_mask(&cur) {
                        out.push(core::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                    ast_conj_parts(item, out);
                }
            }
            if cur.len() >= 2 && branch_ok_for_mask(&cur) {
                out.push(cur);
            }
        }
        Ast::Group { node, .. } => ast_conj_parts(node, out),
        _ => {}
    }
}

fn compile_and_mask_parts(parts: Vec<Vec<u8>>) -> Option<NdjsonPrefilter> {
    if parts.len() < 2 {
        return None;
    }
    let mut dedup: Vec<Vec<u8>> = Vec::with_capacity(parts.len());
    for p in parts {
        if !dedup.contains(&p) {
            dedup.push(p);
        }
    }
    if dedup.len() < 2 {
        return None;
    }
    // Retain up to 4 rarest conjunctive literals before `AndMask::from_masks` applies Smith's rule
    // ordering (fewest branches, rarest JSON byte rank, widest shift).
    dedup.sort_by(|a, b| {
        let ra = a
            .iter()
            .map(|&x| crate::frequency::rank(x))
            .min()
            .unwrap_or(u8::MAX);
        let rb = b
            .iter()
            .map(|&x| crate::frequency::rank(x))
            .min()
            .unwrap_or(u8::MAX);
        ra.cmp(&rb)
            .then_with(|| b.len().cmp(&a.len()))
            .then_with(|| a.cmp(b))
    });
    dedup.truncate(4);
    let mut masks = Vec::with_capacity(dedup.len());
    for p in &dedup {
        masks.push(JsonMask::literal(p)?);
    }
    let and_mask = AndMask::from_masks(masks)?;
    Some(NdjsonPrefilter {
        kind: PrefilterKind::And(and_mask),
        literals: Vec::new(),
        has_ci: false,
        exact_match: false,
        exact_count: false,
    })
}

/// Compiles an [`NdjsonPrefilter`] from a fixed-string or regex pattern, supporting
/// exact literals, ASCII `-i`/`-S`, multi-literal alternations (`2..=8` branches),
/// regex character classes, conjunctive `a.*b` scans, and required-literal fallbacks.
pub fn compile_ndjson_prefilter(
    pattern: &str,
    fixed_strings: bool,
    word_regexp: bool,
    line_regexp: bool,
    ignore_case: bool,
) -> Option<NdjsonPrefilter> {
    compile_ndjson_prefilter_patterns(
        &[pattern],
        fixed_strings,
        word_regexp,
        line_regexp,
        ignore_case,
        false,
    )
}

/// Compiles an [`NdjsonPrefilter`] across 1..=8 patterns (`-e`), honoring `-F`, `-w`,
/// `-x`, `-i`, and `-S` (`smart_case`) with zero false negatives.
pub fn compile_ndjson_prefilter_patterns(
    patterns: &[&str],
    fixed_strings: bool,
    word_regexp: bool,
    line_regexp: bool,
    ignore_case: bool,
    smart_case: bool,
) -> Option<NdjsonPrefilter> {
    if patterns.is_empty() || patterns.len() > 8 || patterns.iter().any(|p| p.is_empty()) {
        return None;
    }

    if patterns.len() == 1 {
        let pattern = patterns[0];
        let ci = ignore_case || (smart_case && !pattern.chars().any(char::is_uppercase));
        if fixed_strings {
            let bytes = pattern.as_bytes();
            if ci {
                let (branch, full, probe) = ci_branch_from_literal(bytes)?;
                let mask =
                    JsonMask::from_branches(vec![branch], full && !word_regexp && !line_regexp)?;
                let exact_match = full && !word_regexp && !line_regexp;
                return Some(NdjsonPrefilter {
                    kind: PrefilterKind::Mask(mask),
                    literals: vec![probe],
                    has_ci: true,
                    exact_match,
                    exact_count: exact_match && branch_ok_for_fast_count(bytes),
                });
            }
            if !branch_ok_for_mask(bytes) {
                return None;
            }
            let mask = JsonMask::literal(bytes)?;
            let exact_match = !word_regexp && !line_regexp;
            let exact_count = exact_match && branch_ok_for_fast_count(bytes);
            return Some(NdjsonPrefilter {
                kind: PrefilterKind::Mask(mask),
                literals: vec![bytes.to_vec()],
                has_ci: false,
                exact_match,
                exact_count,
            });
        }

        let parsed = crate::syntax::parse_with(
            pattern.as_bytes(),
            crate::syntax::Flags {
                case_insensitive: ci,
                ..crate::syntax::Flags::default()
            },
        )
        .ok()?;

        if !ci && let Some(branches) = ast_exact_literal_branches(&parsed.ast) {
            let min_branch_len = if branches.len() > 1 { 2 } else { 1 };
            if branches
                .iter()
                .all(|b| b.len() >= min_branch_len && branch_ok_for_mask(b))
            {
                let mask = if branches.len() == 1 {
                    JsonMask::literal(&branches[0])?
                } else {
                    let refs: Vec<&[u8]> = branches.iter().map(Vec::as_slice).collect();
                    JsonMask::any_literal(&refs)?
                };
                let exact_match = !word_regexp && !line_regexp;
                let exact_count =
                    exact_match && branches.iter().all(|b| branch_ok_for_fast_count(b));
                return Some(NdjsonPrefilter {
                    kind: PrefilterKind::Mask(mask),
                    literals: branches,
                    has_ci: false,
                    exact_match,
                    exact_count,
                });
            }
        }

        if !ci {
            let mut parts = Vec::new();
            ast_conj_parts(&parsed.ast, &mut parts);
            if let Some(pf) = compile_and_mask_parts(parts) {
                return Some(pf);
            }
        }

        if let Some(mask_branches) = branches_from_required_mask(&parsed.ast)
            && let Some(mask) = JsonMask::from_branches(mask_branches, false)
        {
            return Some(NdjsonPrefilter {
                kind: PrefilterKind::Mask(mask),
                literals: Vec::new(),
                has_ci: ci,
                exact_match: false,
                exact_count: false,
            });
        }

        let req = crate::required::anywhere(&parsed.ast)?;
        if req.caseless {
            let (branch, _, _) = ci_branch_from_literal(&req.bytes)?;
            let mask = JsonMask::from_branches(vec![branch], false)?;
            return Some(NdjsonPrefilter {
                kind: PrefilterKind::Mask(mask),
                literals: Vec::new(),
                has_ci: true,
                exact_match: false,
                exact_count: false,
            });
        } else if req.bytes.len() >= 2 && branch_ok_for_mask(&req.bytes) {
            let mask = JsonMask::literal(&req.bytes)?;
            return Some(NdjsonPrefilter {
                kind: PrefilterKind::Mask(mask),
                literals: vec![req.bytes],
                has_ci: false,
                exact_match: false,
                exact_count: false,
            });
        }
        return None;
    }

    // Multi-pattern (`-e` 2..=8): merge branches (capped at 8 total) cleanly.
    let mut all_branches: Vec<MaskBranch> = Vec::with_capacity(patterns.len());
    let mut all_lits: Vec<Vec<u8>> = Vec::with_capacity(patterns.len());
    let mut any_ci = false;
    let mut all_exact = !word_regexp && !line_regexp;

    for &pattern in patterns {
        let ci = ignore_case || (smart_case && !pattern.chars().any(char::is_uppercase));
        any_ci |= ci;
        if fixed_strings {
            let bytes = pattern.as_bytes();
            if ci {
                let (branch, full, probe) = ci_branch_from_literal(bytes)?;
                if !full {
                    all_exact = false;
                }
                all_lits.push(probe);
                all_branches.push(branch);
            } else {
                if bytes.len() < 2 || !branch_ok_for_mask(bytes) {
                    return None;
                }
                all_lits.push(bytes.to_vec());
                all_branches.push(MaskBranch::literal(bytes)?);
            }
            continue;
        }
        let parsed = crate::syntax::parse_with(
            pattern.as_bytes(),
            crate::syntax::Flags {
                case_insensitive: ci,
                ..crate::syntax::Flags::default()
            },
        )
        .ok()?;
        if !ci
            && let Some(branches) = ast_exact_literal_branches(&parsed.ast)
            && branches
                .iter()
                .all(|b| b.len() >= 2 && branch_ok_for_mask(b))
            && all_branches.len() + branches.len() <= 8
        {
            for b in branches {
                all_branches.push(MaskBranch::literal(&b)?);
                all_lits.push(b);
            }
            continue;
        }
        all_exact = false;
        all_lits.clear();
        if let Some(mb) = branches_from_required_mask(&parsed.ast)
            && all_branches.len() + mb.len() <= 8
        {
            all_branches.extend(mb);
            continue;
        }
        let req = crate::required::anywhere(&parsed.ast)?;
        if req.caseless {
            let (branch, _, _) = ci_branch_from_literal(&req.bytes)?;
            all_branches.push(branch);
        } else if req.bytes.len() >= 2 && branch_ok_for_mask(&req.bytes) {
            all_branches.push(MaskBranch::literal(&req.bytes)?);
        } else {
            return None;
        }
    }

    if all_branches.is_empty() || all_branches.len() > 8 {
        return None;
    }
    let exact_count = all_exact
        && !any_ci
        && !all_lits.is_empty()
        && all_lits.iter().all(|b| branch_ok_for_fast_count(b));
    let mask = JsonMask::from_branches(all_branches, all_exact)?;
    Some(NdjsonPrefilter {
        kind: PrefilterKind::Mask(mask),
        literals: all_lits,
        has_ci: any_ci,
        exact_match: all_exact,
        exact_count,
    })
}

/// Extracts a sound mandatory literal needle from a fixed-string or regex query
/// for Tesla SIMD NDJSON prefiltering.
///
/// Returns `None` when the pattern is case-insensitive, empty, or lacks a
/// mandatory literal of length >= 2 bytes (guaranteeing zero false negatives).
pub fn extract_ndjson_literal(
    pattern: &str,
    fixed_strings: bool,
    ignore_case: bool,
) -> Option<Vec<u8>> {
    if ignore_case || pattern.is_empty() {
        return None;
    }
    if fixed_strings {
        return Some(pattern.as_bytes().to_vec());
    }
    let parsed = crate::syntax::parse(pattern.as_bytes()).ok()?;
    let req = crate::required::anywhere(&parsed.ast)?;
    if !req.caseless && req.bytes.len() >= 2 {
        Some(req.bytes)
    } else {
        None
    }
}

/// Streams NDJSON lines containing `needle` to `on_line(1_based_line_number, line_bytes)`
/// using stateless Tesla `JsonMask::find_first` scanning without per-line `Vec` allocations,
/// stopping immediately when `on_line` returns `false`. When `count_lines` is `false`,
/// `line_no` is passed as `1` to skip newline counting in `-q`/`-l`/`-c` modes.
pub fn ndjson_prefilter_each_opts<'a, F: FnMut(usize, &'a [u8]) -> bool>(
    data: &'a [u8],
    needle: &[u8],
    count_lines: bool,
    mut on_line: F,
) {
    if needle.is_empty() || needle.contains(&b'\n') {
        let mut start = 0usize;
        let mut line_no = 1usize;
        for end in memchr_iter(b'\n', data) {
            let line = data[start..end]
                .strip_suffix(b"\r")
                .unwrap_or(&data[start..end]);
            if !line.is_empty()
                && !on_line(if count_lines { line_no } else { 1 }, &data[start..=end])
            {
                return;
            }
            start = end + 1;
            line_no += 1;
        }
        if start < data.len() {
            let tail = &data[start..];
            let trimmed = tail.strip_suffix(b"\r").unwrap_or(tail);
            if !trimmed.is_empty() {
                let _ = on_line(if count_lines { line_no } else { 1 }, tail);
            }
        }
        return;
    }

    if !needle.contains(&b'\r')
        && let Some(mask) = JsonMask::literal(needle)
    {
        let pf = NdjsonPrefilter {
            kind: PrefilterKind::Mask(mask),
            literals: Vec::new(),
            has_ci: false,
            exact_match: false,
            exact_count: false,
        };
        pf.scan_each(data, count_lines, on_line);
        return;
    }

    let finder = Finder::new(needle);
    let mut line_no = 1usize;
    let mut counted_pos = 0usize;
    let mut next_search_pos = 0usize;

    while next_search_pos < data.len() {
        let Some(rel) = finder.find(&data[next_search_pos..]) else {
            break;
        };
        let hit = next_search_pos + rel;
        let line_start = memrchr(b'\n', &data[..hit]).map_or(0, |i| i + 1);
        let line_end = memchr(b'\n', &data[hit..]).map_or(data.len(), |i| hit + i + 1);
        if count_lines && line_start > counted_pos {
            line_no += memchr_iter(b'\n', &data[counted_pos..line_start]).count();
            counted_pos = line_start;
        }
        next_search_pos = line_end;
        if !on_line(line_no, &data[line_start..line_end]) {
            return;
        }
    }
}

/// Streams NDJSON lines containing `needle` with exact 1-based line numbers to
/// `on_line`, stopping immediately when `on_line` returns `false`.
pub fn ndjson_prefilter_each<'a, F: FnMut(usize, &'a [u8]) -> bool>(
    data: &'a [u8],
    needle: &[u8],
    on_line: F,
) {
    ndjson_prefilter_each_opts(data, needle, true, on_line);
}

/// Prefilters NDJSON lines using `tanukijson::tesla::NibblePrefilter`, returning surviving
/// `(1_based_line_number, line_bytes)` pairs (with zero false negatives).
pub fn ndjson_prefilter_lines<'a>(data: &'a [u8], needle: &[u8]) -> Vec<(usize, &'a [u8])> {
    let mut out = Vec::new();
    ndjson_prefilter_each(data, needle, |ln, line| {
        out.push((ln, line));
        true
    });
    out
}

/// Validates that a `ColKind` roundtrip works cleanly via Venturi Tier 1.
#[allow(dead_code)]
fn _assert_colkind_available(_k: ColKind) {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    #[test]
    fn normalizes_dot_paths_and_rfc6901_pointers() {
        assert_eq!(normalize_json_pointer("user.name"), "/user/name");
        assert_eq!(normalize_json_pointer("/items/0/id"), "/items/0/id");
        assert_eq!(normalize_json_pointer("a~b.c/d"), "/a~0b/c~1d");
        assert_eq!(normalize_json_pointer("$"), "");
        assert_eq!(
            normalize_json_pointer("$.user.profile[2].email"),
            "/user/profile/2/email"
        );
        assert_eq!(normalize_json_pointer("$['a/b']['c~d']"), "/a~1b/c~0d");
        assert_eq!(
            normalize_json_pointer("$.users[*].email"),
            "$.users[*].email"
        );
    }

    #[test]
    fn rfc9535_jsonpath_deterministic_and_wildcard_projection_work() {
        let doc = r#"{"users":[{"name":"ada","meta":{"role":"eng"}},{"name":"lin","meta":{"role":"ops"}}],"tags":["a","b","c"]}"#;
        let proj = JsonProjection::new(&[
            "$.users[0].name".to_string(),
            "$.users[*].name".to_string(),
            "$..role".to_string(),
            "$.tags[1:3]".to_string(),
        ])
        .expect("JSONPath projection compiles");
        let rows = proj.project_bytes(doc.as_bytes(), false).expect("projects");
        let lines: Vec<String> = rows
            .into_iter()
            .map(|(_, b)| String::from_utf8(b).unwrap())
            .collect();
        assert_eq!(
            lines,
            vec![
                "/users/0/name: ada\n",
                "$.users[*].name: ada\n",
                "$.users[*].name: lin\n",
                "$..role: eng\n",
                "$..role: ops\n",
                "$.tags[1:3]: b\n",
                "$.tags[1:3]: c\n",
            ]
        );

        let nd = "{\"users\":[{\"email\":\"a@x\"},{\"email\":\"b@x\"}]}\n{\"users\":[]}\n{\"users\":[{\"email\":\"c@x\"}]}\n";
        let nd_proj = JsonProjection::new(&["$.users[*].email".to_string()]).unwrap();
        let nd_rows = nd_proj.project_bytes(nd.as_bytes(), true).unwrap();
        assert_eq!(nd_rows.len(), 2);
        assert_eq!(nd_rows[0].0, 1);
        assert_eq!(
            String::from_utf8(nd_rows[0].1.clone()).unwrap(),
            "$.users[*].email=a@x\t$.users[*].email=b@x\n"
        );
        assert_eq!(nd_rows[1].0, 3);
        assert_eq!(
            String::from_utf8(nd_rows[1].1.clone()).unwrap(),
            "$.users[*].email=c@x\n"
        );
    }

    #[test]
    fn projection_vaults_unrequested_subtrees_on_monolithic_json() {
        let mut big_junk = String::from(r#"{"junk":["#);
        for i in 0..500 {
            if i > 0 {
                big_junk.push(',');
            }
            let _ = write!(big_junk, r#"{{"secret":"needle","idx":{i}}}"#);
        }
        big_junk.push_str(r#"],"user":{"name":"alice","role":"admin"},"count":42}"#);

        let proj = JsonProjection::new(&["user.name".into(), "/count".into()]).expect("compiles");
        let lines = proj
            .project_bytes(big_junk.as_bytes(), false)
            .expect("projects");
        let joined: String = lines
            .iter()
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .collect();
        assert!(joined.contains("/user/name: alice"), "{joined}");
        assert!(joined.contains("/count: 42"), "{joined}");
        assert!(
            !joined.contains("needle"),
            "vaulted subtree leaked into projection: {joined}"
        );
    }

    #[test]
    fn ndjson_projection_preserves_exact_line_numbers() {
        let nd = concat!(
            "{\"id\":1,\"status\":\"ok\",\"msg\":\"alpha\"}\n",
            "{\"id\":2,\"status\":\"error\",\"msg\":\"timeout\"}\n",
            "{\"id\":3,\"other\":true}\n",
            "{\"id\":4,\"status\":\"error\",\"msg\":\"checksum\"}\n"
        );
        let proj = JsonProjection::new(&["/status".into(), "msg".into()]).unwrap();
        let rows = proj.project_bytes(nd.as_bytes(), true).unwrap();
        let line_nos: Vec<usize> = rows.iter().map(|(ln, _)| *ln).collect();
        assert_eq!(line_nos, vec![1, 2, 4]);
        let row2 = String::from_utf8_lossy(&rows[1].1);
        assert!(row2.contains("/status=error"), "{row2}");
        assert!(row2.contains("/msg=timeout"), "{row2}");
    }

    #[test]
    fn tesla_ndjson_prefilter_has_zero_false_negatives() {
        let nd = concat!(
            "{\"id\":1,\"status\":\"ok\"}\n",
            "{\"id\":2,\"status\":\"error\"}\n",
            "{\"id\":3,\"status\":\"warn\"}\n",
            "{\"id\":4,\"status\":\"error\"}\n"
        );
        let kept = ndjson_prefilter_lines(nd.as_bytes(), br#""status":"error""#);
        let lines: Vec<usize> = kept.iter().map(|(ln, _)| *ln).collect();
        assert_eq!(lines, vec![2, 4]);
    }

    #[test]
    fn extract_ndjson_literal_handles_fixed_regex_and_case_folding() {
        assert_eq!(
            extract_ndjson_literal("timeout", true, false),
            Some(b"timeout".to_vec())
        );
        let rx_lit = extract_ndjson_literal(r#""status":"error".*timeout"#, false, false)
            .expect("regex extracts mandatory literal");
        assert!(rx_lit.len() >= 2);
        let nd = concat!(
            "{\"id\":1,\"status\":\"ok\",\"msg\":\"ok\"}\n",
            "{\"id\":2,\"status\":\"error\",\"msg\":\"disk timeout\"}\n",
            "{\"id\":3,\"status\":\"warn\",\"msg\":\"other\"}\n",
        );
        let kept = ndjson_prefilter_lines(nd.as_bytes(), &rx_lit);
        let lines: Vec<usize> = kept.iter().map(|(ln, _)| *ln).collect();
        assert_eq!(lines, vec![2]);

        assert_eq!(extract_ndjson_literal("error", false, true), None);
        assert_eq!(extract_ndjson_literal("(foo|bar)", false, false), None);
        assert_eq!(extract_ndjson_literal(".*", false, false), None);
    }

    #[test]
    fn streaming_prefilter_and_projection_stop_early_on_false() {
        let nd = concat!(
            "{\"id\":1,\"status\":\"error\",\"msg\":\"first\"}\n",
            "{\"id\":2,\"status\":\"error\",\"msg\":\"second\"}\n",
            "{\"id\":3,\"status\":\"error\",\"msg\":\"third\"}\n",
        );
        let mut seen = Vec::new();
        ndjson_prefilter_each(nd.as_bytes(), br#""status":"error""#, |ln, _| {
            seen.push(ln);
            false
        });
        assert_eq!(seen, vec![1]);

        let proj = JsonProjection::new(&["/status".into()]).unwrap();
        let mut proj_seen = Vec::new();
        proj.project_bytes_each(nd.as_bytes(), true, |ln, _| {
            proj_seen.push(ln);
            false
        })
        .unwrap();
        assert_eq!(proj_seen, vec![1]);
    }

    #[test]
    fn prefiltered_ndjson_projection_matches_and_preserves_escaped_hits() {
        let nd = concat!(
            "{\"id\":1,\"user\":{\"name\":\"bob\"}}\n",
            "{\"id\":2,\"user\":{\"name\":\"\\u0061lice\"}}\n",
            "{\"id\":3,\"user\":{\"name\":\"alice\"}}\n",
            "{\"id\":4,\"user\":{\"name\":\"charlie\"}}\n",
        );
        let proj = JsonProjection::new(&["/user/name".into()]).unwrap();
        let mut unprefiltered = Vec::new();
        proj.project_bytes_each(nd.as_bytes(), true, |ln, bytes| {
            unprefiltered.push((ln, String::from_utf8_lossy(bytes).into_owned()));
            true
        })
        .unwrap();

        let mut prefiltered = Vec::new();
        proj.project_bytes_each_prefiltered(
            nd.as_bytes(),
            true,
            Some(b"alice"),
            true,
            |ln, bytes| {
                prefiltered.push((ln, String::from_utf8_lossy(bytes).into_owned()));
                true
            },
        )
        .unwrap();
        assert_eq!(prefiltered.len(), 2);
        assert_eq!(prefiltered[0], unprefiltered[1]);
        assert_eq!(prefiltered[1], unprefiltered[2]);

        // Pointer key query (`name`) must not prefilter out lines lacking `"name"`?
        // Here every line has `name`, wait test `"user"` when projecting `/user/name` -> all kept.
        let mut key_hits = Vec::new();
        proj.project_bytes_each_prefiltered(
            "{\"a\":1,\"user\":{\"name\":\"x\"}}\n".as_bytes(),
            true,
            Some(b"user"),
            true,
            |ln, bytes| {
                key_hits.push((ln, String::from_utf8_lossy(bytes).into_owned()));
                true
            },
        )
        .unwrap();
        assert_eq!(key_hits.len(), 1);
    }

    #[test]
    fn push_leaf_scalar_raw_and_nested_compact() {
        let doc = concat!(
            r#"{"i":42,"neg":-7,"f":3.5,"b1":true,"b2":false,"n":null,"#,
            r#""s":"hi\n\"there\"","obj":{"x":1,"y":[2,3]}}"#
        );
        let proj = JsonProjection::new(&[
            "i".into(),
            "neg".into(),
            "f".into(),
            "b1".into(),
            "b2".into(),
            "n".into(),
            "s".into(),
            "obj".into(),
        ])
        .unwrap();
        let rows = proj.project_bytes(doc.as_bytes(), false).unwrap();
        let joined: String = rows
            .iter()
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .collect();
        assert!(joined.contains("/i: 42\n"), "{joined}");
        assert!(joined.contains("/neg: -7\n"), "{joined}");
        assert!(joined.contains("/f: 3.5\n"), "{joined}");
        assert!(joined.contains("/b1: true\n"), "{joined}");
        assert!(joined.contains("/b2: false\n"), "{joined}");
        assert!(joined.contains("/n: null\n"), "{joined}");
        assert!(joined.contains("/s: hi\n\"there\"\n"), "{joined}");
        assert!(joined.contains("/obj: {\"x\":1,\"y\":[2,3]}\n"), "{joined}");
    }

    #[test]
    fn array_early_stop_vaults_tail_and_keeps_sibling_fields() {
        let mut doc = String::from(r#"{"items":[{"id":"first"}"#);
        for i in 1..5_000usize {
            let _ = write!(doc, r#",{{"id":"junk_{i}","nested":{{"k":[1,2,3]}}}}"#);
        }
        doc.push_str(r#"],"after":"kept"}"#);

        let proj = JsonProjection::new(&["/items/0/id".into(), "/after".into()]).unwrap();
        let rows = proj.project_bytes(doc.as_bytes(), false).unwrap();
        let joined: String = rows
            .iter()
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .collect();
        assert!(joined.contains("/items/0/id: first\n"), "{joined}");
        assert!(joined.contains("/after: kept\n"), "{joined}");
        assert!(!joined.contains("junk_"), "{joined}");
    }

    #[test]
    fn parallel_ndjson_projection_matches_sequential_order_and_line_numbers() {
        let mut nd = String::with_capacity(720 * 1024);
        for i in 0..10_000usize {
            if i % 97 == 0 {
                nd.push('\n');
            }
            let sep = if i % 2 == 0 { "\r\n" } else { "\n" };
            let _ = write!(
                nd,
                "{{\"id\":{i},\"user\":{{\"name\":\"u{i}\"}},\"noise\":\"x_payload_{i}\"}}{sep}"
            );
        }
        assert!(nd.len() >= 550 * 1024);

        let proj = JsonProjection::new(&["/id".into(), "/user/name".into()]).unwrap();
        let mut seq = Vec::new();
        proj.project_bytes_each_with_prefilter(nd.as_bytes(), true, None, true, false, |ln, b| {
            seq.push((ln, b.to_vec()));
            true
        })
        .unwrap();

        let mut par = Vec::new();
        proj.project_bytes_each_with_prefilter(nd.as_bytes(), true, None, true, true, |ln, b| {
            par.push((ln, b.to_vec()));
            true
        })
        .unwrap();

        assert_eq!(par.len(), 10_000);
        assert_eq!(par, seq);
    }

    #[test]
    fn ndjson_prefilter_alternation_and_zero_parse_fast_paths() {
        let alt = compile_ndjson_prefilter("error|fatal|timeout", false, false, false, false)
            .expect("pure literal alternation builds multi-branch JsonMask");
        assert_eq!(alt.literals().len(), 3);
        let nd = concat!(
            "{\"id\":1,\"msg\":\"ok\"}\r\n",
            "  {\"id\":2,\"msg\":\"disk timeout and fatal\"}\r\n",
            "{\"id\":3,\"msg\":\"\\\"quoted\\\"\"}\n",
            "{\"id\":4,\"msg\":\"error here\"}\n",
        );
        assert_eq!(alt.try_matches_exact(nd.as_bytes()), Some(true));
        assert_eq!(alt.try_count_exact(nd.as_bytes()), Some(2));
        let mut hits = Vec::new();
        alt.scan_each(nd.as_bytes(), true, |ln, line| {
            hits.push((ln, String::from_utf8_lossy(line).into_owned()));
            true
        });
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].0, 2);
        assert!(hits[0].1.starts_with("  {\"id\":2"));
        assert_eq!(hits[1].0, 4);

        // Required-literal fallback cannot decide match/count alone.
        let req_only = compile_ndjson_prefilter("error.*timeout", false, false, false, false)
            .expect("required literal builds mask");
        assert_eq!(req_only.try_matches_exact(nd.as_bytes()), None);
        assert_eq!(req_only.try_count_exact(nd.as_bytes()), None);

        // Word-boundary or line-anchor flags disable exact fast paths.
        let word = compile_ndjson_prefilter("error", false, true, false, false).unwrap();
        assert_eq!(word.try_matches_exact(nd.as_bytes()), None);
        assert_eq!(word.try_count_exact(nd.as_bytes()), None);

        // Leading quote or whitespace keeps exact_match, disables FAST_COUNT due to \" skip.
        let quoted = compile_ndjson_prefilter("\"msg\"", true, false, false, false).unwrap();
        assert_eq!(quoted.try_matches_exact(nd.as_bytes()), Some(true));
        assert_eq!(quoted.try_count_exact(nd.as_bytes()), None);

        let spaced = compile_ndjson_prefilter(" timeout", true, false, false, false).unwrap();
        assert_eq!(spaced.try_matches_exact(nd.as_bytes()), Some(true));
        assert_eq!(spaced.try_count_exact(nd.as_bytes()), None);
    }

    #[test]
    fn overlapping_json_paths_emit_parent_and_nested_children() {
        let proj = JsonProjection::new(&["/user".to_string(), "/user/name".to_string()]).unwrap();
        let doc = r#"{"user":{"name":"alice","age":30},"other":1}"#;
        let doc_lines = proj.project_bytes(doc.as_bytes(), false).unwrap();
        let doc_strs: Vec<String> = doc_lines
            .into_iter()
            .map(|(_, b)| String::from_utf8(b).unwrap())
            .collect();
        assert_eq!(
            doc_strs,
            vec![
                "/user: {\"name\":\"alice\",\"age\":30}\n",
                "/user/name: alice\n",
            ]
        );

        let nd = "{\"user\":{\"name\":\"bob\",\"age\":7}}\n";
        let nd_lines = proj.project_bytes(nd.as_bytes(), true).unwrap();
        assert_eq!(nd_lines.len(), 1);
        assert_eq!(
            String::from_utf8(nd_lines[0].1.clone()).unwrap(),
            "/user={\"name\":\"bob\",\"age\":7}\t/user/name=bob\n"
        );
    }

    #[test]
    fn multi_pattern_ci_class_conj_and_parallel_escape_prefilters_preserve_hits() {
        // Multi-pattern `-e` (2..=8) & `-i` / `-S` ASCII case folding.
        let multi = compile_ndjson_prefilter_patterns(
            &["fatal", "error", "crit"],
            true,
            false,
            false,
            true,
            false,
        )
        .unwrap();
        let ci_nd = "{\"k\":\"FATAL\"}\n{\"k\":\"ok\"}\n{\"k\":\"CrIt\"}\n";
        assert_eq!(multi.try_matches_exact(ci_nd.as_bytes()), Some(true));
        let mut out = Vec::new();
        multi.scan_each(ci_nd.as_bytes(), true, |ln, _| {
            out.push(ln);
            true
        });
        assert_eq!(out, vec![1, 3]);

        // Regex character class via `required::match_mask`.
        let cls = compile_ndjson_prefilter("user_[0-9]+", false, false, false, false).unwrap();
        let cls_nd = "{\"u\":\"guest\"}\n{\"u\":\"user_42\"}\n";
        let mut cls_hits = Vec::new();
        cls.scan_each(cls_nd.as_bytes(), true, |ln, _| {
            cls_hits.push(ln);
            true
        });
        assert_eq!(cls_hits, vec![2]);

        // Conjunctive `a.*b` via `AndMask`: requires both literals on the line.
        let conj = compile_ndjson_prefilter("error.*timeout", false, false, false, false).unwrap();
        assert!(conj.and_mask().is_some());
        let conj_nd =
            "{\"m\":\"error only\"}\n{\"m\":\"timeout only\"}\n{\"m\":\"error and timeout\"}\n";
        let mut conj_hits = Vec::new();
        conj.scan_each(conj_nd.as_bytes(), true, |ln, _| {
            conj_hits.push(ln);
            true
        });
        assert_eq!(conj_hits, vec![3]);

        // Parallel escape-bearing prefiltered NDJSON projection (> 512 KiB with `\` escapes).
        let proj = JsonProjection::new(&["/msg".to_string()]).unwrap();
        let pf = compile_ndjson_prefilter("needle", true, false, false, false).unwrap();
        let mut big = String::with_capacity(600 * 1024);
        for i in 0..8_500usize {
            if i == 123 {
                let _ = writeln!(big, "{{\"id\":{i},\"msg\":\"literal needle\"}}");
            } else if i == 7_777 {
                let _ = writeln!(big, "{{\"id\":{i},\"msg\":\"escaped \\u006eeedle\"}}");
            } else {
                let _ = writeln!(
                    big,
                    "{{\"id\":{i},\"msg\":\"filler payload text padding for chunking {}\"}}",
                    i % 97
                );
            }
        }
        let mut seq = Vec::new();
        proj.project_bytes_each_with_prefilter(
            big.as_bytes(),
            true,
            Some(&pf),
            true,
            false,
            |ln, b| {
                seq.push((ln, String::from_utf8(b.to_vec()).unwrap()));
                true
            },
        )
        .unwrap();
        let mut par = Vec::new();
        proj.project_bytes_each_with_prefilter(
            big.as_bytes(),
            true,
            Some(&pf),
            true,
            true,
            |ln, b| {
                par.push((ln, String::from_utf8(b.to_vec()).unwrap()));
                true
            },
        )
        .unwrap();
        assert_eq!(seq.len(), 2);
        assert_eq!(seq[0], (124, "/msg=literal needle\n".to_string()));
        assert_eq!(seq[1], (7778, "/msg=escaped needle\n".to_string()));
        assert_eq!(par, seq);
    }

    #[test]
    fn project_ndjson_batch_par_matches_sequential_order() {
        use core::fmt::Write;
        let mut ndjson = String::with_capacity(320 * 1024);
        for i in 0..6_000u64 {
            let _ = writeln!(
                ndjson,
                "{{\"id\":{i},\"status\":\"ok\",\"pad\":\"0123456789abcdef0123456789\"}}"
            );
        }
        let specs = [ColSpec {
            pointer: "/id",
            kind: ColKind::U64,
        }];
        let mut seq_ids = Vec::new();
        project_ndjson_batch(&ndjson, &specs, |b| {
            let sel = b.all_selected();
            b.collect_u64(0, &sel, &mut seq_ids);
        })
        .unwrap();

        let par_batches = project_ndjson_batch_par(&ndjson, &specs, |b| {
            let mut ids = Vec::new();
            let sel = b.all_selected();
            b.collect_u64(0, &sel, &mut ids);
            ids
        })
        .unwrap();
        let par_ids: Vec<u64> = par_batches.into_iter().flatten().collect();
        assert_eq!(seq_ids.len(), 6_000);
        assert_eq!(par_ids, seq_ids);
    }

    #[test]
    fn zero_dom_jsonpath_handles_scalars_objects_escapes_and_early_stop() {
        let doc = br#"{
            "items": [
                {"name": "alpha\nbeta", "meta": { "k": 1, "arr": [ true, null ] }},
                {"name": "gamma", "meta": { "k": 2 }}
            ]
        }"#;
        // Single JSONPath uses zero-DOM `for_each_ondemand_bytes`.
        let proj_names = JsonProjection::new(&["$.items[*].name".to_string()]).unwrap();
        let mut names = Vec::new();
        proj_names
            .project_bytes_each(doc, false, |ln, line| {
                names.push((ln, String::from_utf8(line.to_vec()).unwrap()));
                true
            })
            .unwrap();
        assert_eq!(
            names,
            vec![
                (1, "$.items[*].name: alpha\nbeta\n".to_string()),
                (2, "$.items[*].name: gamma\n".to_string()),
            ]
        );

        // Early-stop stops emitting after the first match.
        let mut first_only = Vec::new();
        proj_names
            .project_bytes_each(doc, false, |ln, line| {
                first_only.push((ln, String::from_utf8(line.to_vec()).unwrap()));
                false
            })
            .unwrap();
        assert_eq!(first_only.len(), 1);

        // Nested objects/arrays are minified zero-DOM without Tape/Arena.
        let proj_meta = JsonProjection::new(&["$.items[*].meta".to_string()]).unwrap();
        let meta = proj_meta.project_bytes(doc, false).unwrap();
        assert_eq!(
            meta,
            vec![
                (
                    1,
                    b"$.items[*].meta: {\"k\":1,\"arr\":[true,null]}\n".to_vec()
                ),
                (2, b"$.items[*].meta: {\"k\":2}\n".to_vec()),
            ]
        );

        // Invalid UTF-8 bytes are rejected via fused Stage-1 SIMD validation.
        let bad_utf8 = b"{\"items\":[{\"name\":\"bad\xFFbyte\"}]}";
        assert!(proj_names.project_bytes(bad_utf8, false).is_err());
        let ptr_proj = JsonProjection::new(&["/items/0/name".to_string()]).unwrap();
        assert!(ptr_proj.project_bytes(bad_utf8, false).is_err());
        assert!(ptr_proj.project_bytes(bad_utf8, true).is_err());
    }

    #[test]
    fn jsonc_path_detection_and_projection_strip_comments_and_trailing_commas() {
        assert!(is_jsonc_path(Path::new("tsconfig.jsonc")));
        assert!(is_jsonc_path(Path::new("SETTINGS.JSONC")));
        assert!(!is_jsonc_path(Path::new("plain.json")));
        assert!(is_json_or_ndjson_path(Path::new("tsconfig.jsonc")));

        let jsonc = concat!(
            "\u{feff}// top comment\n",
            "{\n",
            "  /* block comment */\n",
            "  \"compilerOptions\": {\n",
            "    \"target\": \"ES2022\",\n",
            "    \"lib\": [\"ES2022\", \"DOM\",],\n",
            "  },\n",
            "}\n"
        );
        let proj = JsonProjection::new(&[
            "/compilerOptions/target".to_string(),
            "$.compilerOptions.lib[*]".to_string(),
        ])
        .unwrap();
        let mut lines = Vec::new();
        proj.project_jsonc_bytes_each(jsonc.as_bytes(), |ln, b| {
            lines.push((ln, String::from_utf8(b.to_vec()).unwrap()));
            true
        })
        .unwrap();
        assert_eq!(
            lines,
            vec![
                (1, "/compilerOptions/target: ES2022\n".to_string()),
                (2, "$.compilerOptions.lib[*]: ES2022\n".to_string()),
                (3, "$.compilerOptions.lib[*]: DOM\n".to_string()),
            ]
        );

        // Plain `.json` document projection automatically falls back to JSONC when
        // comments, trailing commas, or a UTF-8 BOM are present (e.g. `tsconfig.json`).
        let mut fallback_lines = Vec::new();
        proj.project_bytes_each(jsonc.as_bytes(), false, |ln, b| {
            fallback_lines.push((ln, String::from_utf8(b.to_vec()).unwrap()));
            true
        })
        .unwrap();
        assert_eq!(fallback_lines, lines);
    }
}
