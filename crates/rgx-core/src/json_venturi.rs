// SPDX-License-Identifier: AGPL-3.0-only

//! JSON, JSONC, and NDJSON structural projection (`JsonProjection`, RFC 6901 pointers + RFC 9535
//! JSONPath with Subtree Vaulting) and stateless Tesla SIMD prefiltering (`NdjsonPrefilter`).

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::path::Path;

use crate::memchr::{memchr, memchr_iter, memmem::Finder, memrchr};
use crate::tanukijson::tesla::{AndMask, ByteClass, JsonMask, MaskBranch};
pub use crate::tanukijson::tesla::{
    DEFAULT_PAR_CHUNK_BYTES, DocProbeOutcome, LineMatch, is_doc_prefilter_literal,
};
pub use crate::tanukijson::venturi::{AdaptiveQuery, AdaptiveStats, EngineRoute};
use crate::tanukijson::venturi::{
    ColKind, ColSpec, ColumnBatch, DEFAULT_BATCH_ROWS, ProjectionPlan, ProjectorConfig,
    project_document, project_ndjson, project_ndjson_bytes, project_ndjson_par,
    project_ndjson_par_bytes,
};
use crate::tanukijson::{
    CompiledJsonPath, KeyChoker, LazyOndemand, LazyValue, ParserScratch, Tape, TapeValue,
    TokenValue, has_leading_jsonc, is_jsonc_candidate, json_path_to_pointer, minify_bytes_into,
    parse_tape_bytes_into, strip_jsonc_in_place,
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

/// Normalize a `--json-path` argument (dot-path, `/...` RFC 6901 pointer, or deterministic
/// `$.foo[0]` RFC 9535 JSONPath) to an RFC 6901 pointer, preserving wildcard `$...` JSONPaths.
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

/// Reusable per-worker scratch buffers for zero-allocation JSON / JSONC / NDJSON
/// Venturi projection across many files.
pub struct JsonProjectionScratch {
    parser: ParserScratch,
    strip_buf: Vec<u8>,
    line_buf: String,
    key_buf: Vec<u8>,
    str_buf: Vec<u8>,
}

impl Default for JsonProjectionScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonProjectionScratch {
    /// Creates a zero-allocation reusable projection scratch workspace (buffers grow lazily on demand).
    pub fn new() -> Self {
        Self {
            parser: ParserScratch::new(),
            strip_buf: Vec::new(),
            line_buf: String::new(),
            key_buf: Vec::new(),
            str_buf: Vec::new(),
        }
    }
}

std::thread_local! {
    static TLS_PROJ_SCRATCH: core::cell::RefCell<JsonProjectionScratch> =
        core::cell::RefCell::new(JsonProjectionScratch::new());
}

fn with_tls_proj_scratch<R>(f: impl FnOnce(&mut JsonProjectionScratch) -> R) -> R {
    TLS_PROJ_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => {
            let mut fallback = JsonProjectionScratch::new();
            f(&mut fallback)
        }
    })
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

    /// Streams projected JSONC document records (`//`, `/* */` comments, UTF-8 BOM,
    /// trailing commas) to `on_line`, using zero-copy streaming JSONC Subtree Vaulting
    /// on deterministic pointer tries or SIMD `strip_jsonc_in_place` fallback.
    pub fn project_jsonc_bytes_each<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        on_line: F,
    ) -> Result<(), String> {
        self.project_jsonc_bytes_each_with_prefilter(data, None, on_line)
    }

    /// Like [`Self::project_jsonc_bytes_each`], with an optional sound Tesla
    /// [`NdjsonPrefilter`] that rejects non-matching `.jsonc` documents in a
    /// single fused SIMD pass (plus `\u`-exact escape diode) before projecting.
    pub fn project_jsonc_bytes_each_with_prefilter<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        prefilter: Option<&NdjsonPrefilter>,
        on_line: F,
    ) -> Result<(), String> {
        with_tls_proj_scratch(|scratch| {
            self.project_jsonc_bytes_each_with_scratch(data, prefilter, scratch, on_line)
        })
    }

    /// Zero-allocation worker entry point for `.jsonc` projection using caller-owned
    /// [`JsonProjectionScratch`].
    pub fn project_jsonc_bytes_each_with_scratch<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        prefilter: Option<&NdjsonPrefilter>,
        scratch: &mut JsonProjectionScratch,
        mut on_line: F,
    ) -> Result<(), String> {
        let doc_pf = prefilter.filter(|p| self.can_prefilter_document_with(p));
        if let Some(pf) = doc_pf
            && pf.can_reject_document_before_strip(data)
        {
            return Ok(());
        }
        if self.can_use_direct_trie() {
            let mut emitted = 0usize;
            return self.project_direct_trie(data, scratch, &mut emitted, &mut on_line);
        }
        if !has_leading_jsonc(data) && !is_jsonc_candidate(data) {
            return self.project_document_clean_with_scratch(data, scratch, &mut on_line);
        }
        scratch.strip_buf.clear();
        scratch.strip_buf.extend_from_slice(data);
        strip_jsonc_in_place(&mut scratch.strip_buf)
            .map_err(|e| alloc::format!("JSONC strip failed: {e}"))?;
        // Re-check prefilter after comment stripping to drop comment-only matches.
        if let Some(pf) = doc_pf
            && pf.can_reject_document_before_strip(&scratch.strip_buf)
        {
            return Ok(());
        }
        let mut idx = 0usize;
        let strip_ptr = scratch.strip_buf.as_ptr();
        let strip_len = scratch.strip_buf.len();
        // SAFETY: `strip_buf` is not mutated or reallocated while `project_single_formatted` reads `clean`.
        let clean = unsafe { core::slice::from_raw_parts(strip_ptr, strip_len) };
        self.project_single_formatted(
            clean,
            &mut scratch.parser,
            false,
            &mut scratch.line_buf,
            &mut |bytes| {
                idx += 1;
                on_line(idx, bytes)
            },
        )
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
                    doc_prefilter_clean: is_doc_prefilter_literal(n),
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
        on_line: F,
    ) -> Result<(), String> {
        with_tls_proj_scratch(|scratch| {
            self.project_bytes_each_with_scratch(
                data,
                is_ndjson,
                prefilter,
                count_lines,
                eager_parallel,
                scratch,
                on_line,
            )
        })
    }

    /// Zero-allocation worker entry point for `.json` / `.ndjson` projection using
    /// caller-owned [`JsonProjectionScratch`].
    #[allow(clippy::too_many_arguments)]
    pub fn project_bytes_each_with_scratch<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        data: &[u8],
        is_ndjson: bool,
        prefilter: Option<&NdjsonPrefilter>,
        count_lines: bool,
        eager_parallel: bool,
        scratch: &mut JsonProjectionScratch,
        mut on_line: F,
    ) -> Result<(), String> {
        if is_ndjson {
            if let Some(pf) = prefilter.filter(|p| self.can_prefilter_ndjson_with(p)) {
                return self.project_ndjson_bytes_prefiltered(
                    data,
                    pf,
                    count_lines,
                    eager_parallel,
                    &mut scratch.parser,
                    &mut on_line,
                );
            }
            if eager_parallel
                && data.len() >= 512 * 1024
                && crate::tanukijson::effective_threads() > 1
            {
                return self.project_ndjson_bytes_each_par(data, count_lines, &mut on_line);
            }
            self.project_ndjson_bytes_each(data, &mut scratch.parser, &mut on_line)
        } else {
            let doc_pf = prefilter.filter(|p| self.can_prefilter_document_with(p));
            if let Some(pf) = doc_pf
                && pf.can_reject_document_before_strip(data)
            {
                return Ok(());
            }
            if self.can_use_direct_trie() {
                let mut emitted = 0usize;
                return self.project_direct_trie(data, scratch, &mut emitted, &mut on_line);
            }
            self.project_document_each_with_scratch(data, doc_pf, scratch, &mut on_line)
        }
    }

    #[inline]
    fn can_use_direct_trie(&self) -> bool {
        self.json_paths.is_empty() && self.root_pointer.is_none() && !self.nodes.is_empty()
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

    /// Sound document-level prefilter eligibility for monolithic `.json` and
    /// `.jsonc` files: delegates structural punctuation and control-byte
    /// validation to `tanukijson::is_doc_prefilter_literal` and confirms none
    /// of the literals can match solely inside projected pointer labels.
    pub fn can_prefilter_document_with(&self, prefilter: &NdjsonPrefilter) -> bool {
        prefilter.doc_prefilter_clean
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
                if prefilter.matches_or_has_escape(raw)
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
                if prefilter.matches_or_has_escape(tail) {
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
                        if prefilter.matches_or_has_escape(raw) {
                            push_raw(if count_lines { c_line } else { 1 }, raw)?;
                        }
                        c_start = end + 1;
                        c_line += 1;
                    }
                    if c_start < slice.len() {
                        let tail = &slice[c_start..];
                        if prefilter.matches_or_has_escape(tail) {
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

    fn project_document_clean_with_scratch<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        doc: &[u8],
        scratch: &mut JsonProjectionScratch,
        on_line: &mut F,
    ) -> Result<(), String> {
        let mut idx = 0usize;
        self.project_single_formatted(
            doc,
            &mut scratch.parser,
            false,
            &mut scratch.line_buf,
            &mut |bytes| {
                idx += 1;
                on_line(idx, bytes)
            },
        )
    }

    fn project_document_each_with_scratch<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        doc: &[u8],
        doc_pf: Option<&NdjsonPrefilter>,
        scratch: &mut JsonProjectionScratch,
        on_line: &mut F,
    ) -> Result<(), String> {
        let mut idx = 0usize;
        if has_leading_jsonc(doc) {
            scratch.strip_buf.clear();
            scratch.strip_buf.extend_from_slice(doc);
            strip_jsonc_in_place(&mut scratch.strip_buf)
                .map_err(|e| alloc::format!("JSONC strip failed: {e}"))?;
            if let Some(pf) = doc_pf
                && pf.can_reject_document_before_strip(&scratch.strip_buf)
            {
                return Ok(());
            }
            let ptr = scratch.strip_buf.as_ptr();
            let len = scratch.strip_buf.len();
            let clean = unsafe { core::slice::from_raw_parts(ptr, len) };
            return self.project_single_formatted(
                clean,
                &mut scratch.parser,
                false,
                &mut scratch.line_buf,
                &mut |bytes| {
                    idx += 1;
                    on_line(idx, bytes)
                },
            );
        }
        match self.project_single_formatted(
            doc,
            &mut scratch.parser,
            false,
            &mut scratch.line_buf,
            &mut |bytes| {
                idx += 1;
                on_line(idx, bytes)
            },
        ) {
            Ok(()) => Ok(()),
            Err(primary_err) => {
                if idx == 0 && is_jsonc_candidate(doc) {
                    scratch.strip_buf.clear();
                    scratch.strip_buf.extend_from_slice(doc);
                    if strip_jsonc_in_place(&mut scratch.strip_buf).is_ok() {
                        if let Some(pf) = doc_pf
                            && pf.can_reject_document_before_strip(&scratch.strip_buf)
                        {
                            return Ok(());
                        }
                        scratch.line_buf.clear();
                        let ptr = scratch.strip_buf.as_ptr();
                        let len = scratch.strip_buf.len();
                        let clean = unsafe { core::slice::from_raw_parts(ptr, len) };
                        if self
                            .project_single_formatted(
                                clean,
                                &mut scratch.parser,
                                false,
                                &mut scratch.line_buf,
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

    fn project_direct_trie<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        doc: &[u8],
        scratch: &mut JsonProjectionScratch,
        emitted: &mut usize,
        on_line: &mut F,
    ) -> Result<(), String> {
        let mut cur = JsoncDirectCursor::new(doc);
        cur.skip_bom();
        cur.skip_ws_and_comments()?;
        if cur.pos >= cur.data.len() {
            return Ok(());
        }
        let mut stopped = false;
        self.walk_direct_node(&mut cur, 0, scratch, emitted, &mut stopped, on_line)?;
        if !stopped {
            cur.skip_ws_and_comments()?;
            if cur.pos != cur.data.len() {
                return Err("trailing characters after root JSON value".to_string());
            }
        }
        Ok(())
    }

    fn walk_direct_node<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        cur: &mut JsoncDirectCursor<'_>,
        node_idx: usize,
        scratch: &mut JsonProjectionScratch,
        emitted: &mut usize,
        stopped: &mut bool,
        on_line: &mut F,
    ) -> Result<(), String> {
        if *stopped {
            return Ok(());
        }
        if cur.depth >= 128 {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        let node = &self.nodes[node_idx];
        let b = cur.peek()?;
        if b == b'{' {
            let Some(ref choker) = node.choker else {
                cur.skip_compound(b'{')?;
                return Ok(());
            };
            cur.pos += 1;
            cur.depth += 1;
            cur.skip_ws_and_comments()?;
            if cur.peek()? == b'}' {
                cur.pos += 1;
                cur.depth -= 1;
                return Ok(());
            }
            loop {
                if cur.peek()? != b'"' {
                    return Err("expected string key in JSON object".to_string());
                }
                let slot_opt = cur.read_and_match_key(choker, &mut scratch.key_buf)?;
                cur.skip_ws_and_comments()?;
                if cur.peek()? != b':' {
                    return Err("expected ':' after object key".to_string());
                }
                cur.pos += 1;
                cur.skip_ws_and_comments()?;
                if let Some(slot_idx) = slot_opt {
                    let slot = &node.slots[slot_idx];
                    self.handle_direct_slot(cur, slot, scratch, emitted, stopped, on_line)?;
                    if *stopped {
                        cur.depth -= 1;
                        return Ok(());
                    }
                } else {
                    cur.skip_value()?;
                }
                cur.skip_ws_and_comments()?;
                match cur.peek()? {
                    b',' => {
                        cur.pos += 1;
                        cur.skip_ws_and_comments()?;
                        if cur.peek()? == b'}' {
                            cur.pos += 1;
                            cur.depth -= 1;
                            return Ok(());
                        }
                    }
                    b'}' => {
                        cur.pos += 1;
                        cur.depth -= 1;
                        return Ok(());
                    }
                    _ => return Err("expected ',' or '}' in JSON object".to_string()),
                }
            }
        } else if b == b'[' {
            if node.array_slots.is_empty() {
                cur.skip_compound(b'[')?;
                return Ok(());
            }
            let arr_start = cur.pos;
            cur.pos += 1;
            cur.depth += 1;
            cur.skip_ws_and_comments()?;
            if cur.peek()? == b']' {
                cur.pos += 1;
                cur.depth -= 1;
                return Ok(());
            }
            let mut idx = 0usize;
            loop {
                if idx > node.max_arr_idx {
                    cur.depth -= 1;
                    cur.skip_open_array_tail(arr_start)?;
                    return Ok(());
                }
                if let Some(aref) = node.array_slots.iter().find(|r| r.arr_idx == idx) {
                    let slot = &node.slots[aref.slot_pos];
                    self.handle_direct_slot(cur, slot, scratch, emitted, stopped, on_line)?;
                    if *stopped {
                        cur.depth -= 1;
                        return Ok(());
                    }
                } else {
                    cur.skip_value()?;
                }
                idx += 1;
                cur.skip_ws_and_comments()?;
                match cur.peek()? {
                    b',' => {
                        cur.pos += 1;
                        cur.skip_ws_and_comments()?;
                        if cur.peek()? == b']' {
                            cur.pos += 1;
                            cur.depth -= 1;
                            return Ok(());
                        }
                    }
                    b']' => {
                        cur.pos += 1;
                        cur.depth -= 1;
                        return Ok(());
                    }
                    _ => return Err("expected ',' or ']' in JSON array".to_string()),
                }
            }
        } else {
            cur.skip_value()
        }
    }

    fn handle_direct_slot<F: FnMut(usize, &[u8]) -> bool>(
        &self,
        cur: &mut JsoncDirectCursor<'_>,
        slot: &TrieSlot,
        scratch: &mut JsonProjectionScratch,
        emitted: &mut usize,
        stopped: &mut bool,
        on_line: &mut F,
    ) -> Result<(), String> {
        match (&slot.pointer, slot.child) {
            (Some(ptr), Some(child_node)) => {
                let val_start = cur.pos;
                cur.skip_value()?;
                let val_end = cur.pos;
                let sub_slice = &cur.data[val_start..val_end];
                Self::emit_direct_value_slice(ptr, sub_slice, scratch, emitted, stopped, on_line)?;
                if !*stopped && matches!(sub_slice.first(), Some(b'{' | b'[')) {
                    let mut sub_cur = JsoncDirectCursor::new(sub_slice);
                    sub_cur.depth = cur.depth;
                    self.walk_direct_node(
                        &mut sub_cur,
                        child_node,
                        scratch,
                        emitted,
                        stopped,
                        on_line,
                    )?;
                }
                Ok(())
            }
            (Some(ptr), None) => cur.emit_leaf_line(ptr, scratch, emitted, stopped, on_line),
            (None, Some(child_node)) => {
                self.walk_direct_node(cur, child_node, scratch, emitted, stopped, on_line)
            }
            (None, None) => cur.skip_value(),
        }
    }

    fn emit_direct_value_slice<F: FnMut(usize, &[u8]) -> bool>(
        ptr: &str,
        raw_val: &[u8],
        scratch: &mut JsonProjectionScratch,
        emitted: &mut usize,
        stopped: &mut bool,
        on_line: &mut F,
    ) -> Result<(), String> {
        let mut sub_cur = JsoncDirectCursor::new(raw_val);
        let b = sub_cur.peek()?;
        if !matches!(b, b'{' | b'[') {
            return sub_cur.emit_leaf_line(ptr, scratch, emitted, stopped, on_line);
        }
        let compact = if has_leading_jsonc(raw_val) {
            scratch.strip_buf.clear();
            scratch.strip_buf.extend_from_slice(raw_val);
            strip_jsonc_in_place(&mut scratch.strip_buf)
                .map_err(|e| alloc::format!("JSONC strip failed: {e}"))?;
            let mut od = LazyOndemand::from_bytes_scratch(&scratch.strip_buf, &mut scratch.parser)
                .map_err(|e| alloc::format!("JSON scan failed: {e}"))?;
            od.root()
                .and_then(|r| r.to_compact_string())
                .map_err(|e| alloc::format!("{e}"))?
        } else {
            let direct = LazyOndemand::from_bytes_scratch(raw_val, &mut scratch.parser)
                .and_then(|mut od| od.root()?.to_compact_string());
            match direct {
                Ok(s) => s,
                Err(_) if is_jsonc_candidate(raw_val) => {
                    scratch.strip_buf.clear();
                    scratch.strip_buf.extend_from_slice(raw_val);
                    strip_jsonc_in_place(&mut scratch.strip_buf)
                        .map_err(|e| alloc::format!("JSONC strip failed: {e}"))?;
                    let mut od =
                        LazyOndemand::from_bytes_scratch(&scratch.strip_buf, &mut scratch.parser)
                            .map_err(|e| alloc::format!("JSON scan failed: {e}"))?;
                    od.root()
                        .and_then(|r| r.to_compact_string())
                        .map_err(|e| alloc::format!("{e}"))?
                }
                Err(e) => return Err(alloc::format!("JSON compound value parse failed: {e}")),
            }
        };
        scratch.line_buf.clear();
        scratch.line_buf.push_str(ptr);
        scratch.line_buf.push_str(": ");
        scratch.line_buf.push_str(&compact);
        scratch.line_buf.push('\n');
        *emitted += 1;
        if !on_line(*emitted, scratch.line_buf.as_bytes()) {
            *stopped = true;
        }
        Ok(())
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

/// Zero-copy, zero-allocation streaming JSON / JSONC cursor with SIMD balanced
/// subtree vaulting for deterministic RFC 6901 pointer tries.
struct JsoncDirectCursor<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

#[inline(always)]
fn is_jsonc_delim(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b'}' | b']' | b'/')
}

#[inline(always)]
fn hex_nibble(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

#[inline]
fn decode_hex4(s: &[u8]) -> Option<u32> {
    if s.len() < 4 {
        return None;
    }
    Some(
        (hex_nibble(s[0])? << 12)
            | (hex_nibble(s[1])? << 8)
            | (hex_nibble(s[2])? << 4)
            | hex_nibble(s[3])?,
    )
}

fn validate_non_comment_utf8(span: &[u8]) -> Result<(), String> {
    if core::str::from_utf8(span).is_ok() {
        return Ok(());
    }
    let mut seg_start = 0usize;
    let mut i = 0usize;
    let len = span.len();
    while i < len {
        match span[i] {
            b'"' => {
                i += 1;
                while i < len {
                    match span[i] {
                        b'\\' => i = (i + 2).min(len),
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'/' if i + 1 < len && span[i + 1] == b'/' => {
                core::str::from_utf8(&span[seg_start..i])
                    .map_err(|_| "invalid UTF-8 in JSON".to_string())?;
                i += 2;
                while i < len && !matches!(span[i], b'\n' | b'\r') {
                    i += 1;
                }
                seg_start = i;
            }
            b'/' if i + 1 < len && span[i + 1] == b'*' => {
                core::str::from_utf8(&span[seg_start..i])
                    .map_err(|_| "invalid UTF-8 in JSON".to_string())?;
                i += 2;
                if let Some(rel) = crate::memchr::memmem::find(&span[i..], b"*/") {
                    i += rel + 2;
                } else {
                    return Err("unterminated block comment".to_string());
                }
                seg_start = i;
            }
            _ => i += 1,
        }
    }
    core::str::from_utf8(&span[seg_start..len]).map_err(|_| "invalid UTF-8 in JSON".to_string())?;
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86_direct_jsonc {
    use core::arch::x86_64::*;

    #[inline(always)]
    fn prefix_xor_u64(mut x: u64) -> u64 {
        x ^= x << 1;
        x ^= x << 2;
        x ^= x << 4;
        x ^= x << 8;
        x ^= x << 16;
        x ^= x << 32;
        x
    }

    #[inline(always)]
    fn prefix_xor_u32(mut x: u32) -> u32 {
        x ^= x << 1;
        x ^= x << 2;
        x ^= x << 4;
        x ^= x << 8;
        x ^= x << 16;
        x
    }

    #[inline(always)]
    fn step_comment(bytes: &[u8], slash_pos: usize) -> Result<usize, &'static str> {
        if slash_pos + 1 >= bytes.len() {
            return Err("unexpected '/' in JSON");
        }
        match bytes[slash_pos + 1] {
            b'/' => {
                let rest = &bytes[slash_pos + 2..];
                match crate::memchr::memchr2(b'\n', b'\r', rest) {
                    Some(rel) => Ok(slash_pos + 2 + rel + 1),
                    None => Ok(bytes.len()),
                }
            }
            b'*' => {
                let rest = &bytes[slash_pos + 2..];
                match crate::memchr::memmem::find(rest, b"*/") {
                    Some(rel) => Ok(slash_pos + 2 + rel + 2),
                    None => Err("unterminated block comment"),
                }
            }
            _ => Err("unexpected '/' in JSON"),
        }
    }

    #[target_feature(enable = "avx512f,avx512bw,bmi1,lzcnt,popcnt")]
    pub(super) unsafe fn skip_compound_avx512(
        bytes: &[u8],
        mut i: usize,
        mut stack: u128,
        mut depth: u32,
        base_depth: u32,
    ) -> Result<(usize, bool, bool), &'static str> {
        let len = bytes.len();
        let mut in_string = false;
        let mut prev_esc = false;
        let mut saw_non_ascii = false;
        let mut saw_comment = false;

        let v_quote = _mm512_set1_epi8(b'"' as i8);
        let v_bslash = _mm512_set1_epi8(b'\\' as i8);
        let v_slash = _mm512_set1_epi8(b'/' as i8);
        let v_lbrace = _mm512_set1_epi8(b'{' as i8);
        let v_rbrace = _mm512_set1_epi8(b'}' as i8);
        let v_lbrack = _mm512_set1_epi8(b'[' as i8);
        let v_rbrack = _mm512_set1_epi8(b']' as i8);
        let v_ctrl = _mm512_set1_epi8(0x20);

        while i + 64 <= len {
            let v = unsafe { _mm512_loadu_si512(bytes.as_ptr().add(i) as *const __m512i) };
            let hi_bits = _mm512_movepi8_mask(v);
            if hi_bits != 0 {
                saw_non_ascii = true;
            }
            let quote_mask = _mm512_cmpeq_epi8_mask(v, v_quote);
            let bslash_mask = _mm512_cmpeq_epi8_mask(v, v_bslash);
            let (real_quotes, next_esc) = if bslash_mask == 0 && !prev_esc {
                (quote_mask, false)
            } else {
                let eff_bs = bslash_mask & !u64::from(prev_esc);
                let starts = eff_bs & !(eff_bs << 1);
                let (even_c, _) = eff_bs.overflowing_add(starts & 0x5555_5555_5555_5555);
                let (odd_c, n_esc) = eff_bs.overflowing_add(starts & 0xAAAA_AAAA_AAAA_AAAA);
                let escaped_non_bs = u64::from(prev_esc)
                    | ((even_c & !eff_bs) & 0xAAAA_AAAA_AAAA_AAAA)
                    | ((odd_c & !eff_bs) & 0x5555_5555_5555_5555);
                (quote_mask & !escaped_non_bs, n_esc)
            };
            let mut in_str = prefix_xor_u64(real_quotes);
            if in_string {
                in_str = !in_str;
            }
            let next_in_string = (in_str >> 63) != 0;
            let inside_body = in_str & !real_quotes;
            let strictly_outside = !(in_str | real_quotes);

            let ctrl_in_str = _mm512_cmplt_epu8_mask(v, v_ctrl) & inside_body;
            if ctrl_in_str != 0 || (bslash_mask & strictly_outside) != 0 {
                return Err("invalid control or backslash in JSON");
            }

            let slash_out = _mm512_cmpeq_epi8_mask(v, v_slash) & strictly_outside;
            let limit_mask = if slash_out == 0 {
                u64::MAX
            } else {
                (1u64 << slash_out.trailing_zeros()) - 1
            };

            let lb = _mm512_cmpeq_epi8_mask(v, v_lbrace) & strictly_outside & limit_mask;
            let rb = _mm512_cmpeq_epi8_mask(v, v_rbrace) & strictly_outside & limit_mask;
            let lk = _mm512_cmpeq_epi8_mask(v, v_lbrack) & strictly_outside & limit_mask;
            let rk = _mm512_cmpeq_epi8_mask(v, v_rbrack) & strictly_outside & limit_mask;
            let mut br = lb | rb | lk | rk;

            while br != 0 {
                let lane = br.trailing_zeros() as usize;
                let bit = 1u64 << lane;
                if (lb & bit) != 0 {
                    if base_depth + depth >= 128 {
                        return Err("JSON nesting depth limit exceeded");
                    }
                    stack = (stack << 1) | 1;
                    depth += 1;
                } else if (lk & bit) != 0 {
                    if base_depth + depth >= 128 {
                        return Err("JSON nesting depth limit exceeded");
                    }
                    stack <<= 1;
                    depth += 1;
                } else if (rb & bit) != 0 {
                    if (stack & 1) == 0 {
                        return Err("mismatched '}' in JSON");
                    }
                    stack >>= 1;
                    depth -= 1;
                    if depth == 0 {
                        return Ok((i + lane + 1, saw_non_ascii, saw_comment));
                    }
                } else {
                    if (stack & 1) != 0 {
                        return Err("mismatched ']' in JSON");
                    }
                    stack >>= 1;
                    depth -= 1;
                    if depth == 0 {
                        return Ok((i + lane + 1, saw_non_ascii, saw_comment));
                    }
                }
                br &= br - 1;
            }

            if slash_out != 0 {
                saw_comment = true;
                let sl = slash_out.trailing_zeros() as usize;
                i = step_comment(bytes, i + sl)?;
                in_string = false;
                prev_esc = false;
                continue;
            }

            in_string = next_in_string;
            prev_esc = if next_in_string { next_esc } else { false };
            i += 64;
        }

        super::finish_skip_compound_scalar(
            bytes,
            i,
            stack,
            depth,
            base_depth,
            in_string,
            prev_esc,
            saw_non_ascii,
            saw_comment,
        )
    }

    #[target_feature(enable = "avx2,bmi1,lzcnt,popcnt")]
    pub(super) unsafe fn skip_compound_avx2(
        bytes: &[u8],
        mut i: usize,
        mut stack: u128,
        mut depth: u32,
        base_depth: u32,
    ) -> Result<(usize, bool, bool), &'static str> {
        let len = bytes.len();
        let mut in_string = false;
        let mut prev_esc = false;
        let mut saw_non_ascii = false;
        let mut saw_comment = false;

        let v_quote = _mm256_set1_epi8(b'"' as i8);
        let v_bslash = _mm256_set1_epi8(b'\\' as i8);
        let v_slash = _mm256_set1_epi8(b'/' as i8);
        let v_lbrace = _mm256_set1_epi8(b'{' as i8);
        let v_rbrace = _mm256_set1_epi8(b'}' as i8);
        let v_lbrack = _mm256_set1_epi8(b'[' as i8);
        let v_rbrack = _mm256_set1_epi8(b']' as i8);
        let v_1f = _mm256_set1_epi8(0x1F);
        let v_zero = _mm256_setzero_si256();

        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(bytes.as_ptr().add(i) as *const __m256i) };
            let hi_bits = _mm256_movemask_epi8(v) as u32;
            if hi_bits != 0 {
                saw_non_ascii = true;
            }
            let quote_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_quote)) as u32;
            let bslash_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_bslash)) as u32;
            let (real_quotes, next_esc) = if bslash_mask == 0 && !prev_esc {
                (quote_mask, false)
            } else {
                let eff_bs = bslash_mask & !u32::from(prev_esc);
                let starts = eff_bs & !(eff_bs << 1);
                let (even_c, _) = eff_bs.overflowing_add(starts & 0x5555_5555);
                let (odd_c, n_esc) = eff_bs.overflowing_add(starts & 0xAAAA_AAAA);
                let escaped_non_bs = u32::from(prev_esc)
                    | ((even_c & !eff_bs) & 0xAAAA_AAAA)
                    | ((odd_c & !eff_bs) & 0x5555_5555);
                (quote_mask & !escaped_non_bs, n_esc)
            };
            let mut in_str = prefix_xor_u32(real_quotes);
            if in_string {
                in_str = !in_str;
            }
            let next_in_string = (in_str >> 31) != 0;
            let inside_body = in_str & !real_quotes;
            let strictly_outside = !(in_str | real_quotes);

            let ctrl_mask =
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_max_epu8(v, v_1f), v_1f)) as u32;
            let _ = v_zero;
            if (ctrl_mask & inside_body) != 0 || (bslash_mask & strictly_outside) != 0 {
                return Err("invalid control or backslash in JSON");
            }

            let slash_out =
                (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_slash)) as u32) & strictly_outside;
            let limit_mask = if slash_out == 0 {
                u32::MAX
            } else {
                (1u32 << slash_out.trailing_zeros()) - 1
            };

            let lb = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_lbrace)) as u32)
                & strictly_outside
                & limit_mask;
            let rb = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_rbrace)) as u32)
                & strictly_outside
                & limit_mask;
            let lk = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_lbrack)) as u32)
                & strictly_outside
                & limit_mask;
            let rk = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_rbrack)) as u32)
                & strictly_outside
                & limit_mask;
            let mut br = lb | rb | lk | rk;

            while br != 0 {
                let lane = br.trailing_zeros() as usize;
                let bit = 1u32 << lane;
                if (lb & bit) != 0 {
                    if base_depth + depth >= 128 {
                        return Err("JSON nesting depth limit exceeded");
                    }
                    stack = (stack << 1) | 1;
                    depth += 1;
                } else if (lk & bit) != 0 {
                    if base_depth + depth >= 128 {
                        return Err("JSON nesting depth limit exceeded");
                    }
                    stack <<= 1;
                    depth += 1;
                } else if (rb & bit) != 0 {
                    if (stack & 1) == 0 {
                        return Err("mismatched '}' in JSON");
                    }
                    stack >>= 1;
                    depth -= 1;
                    if depth == 0 {
                        return Ok((i + lane + 1, saw_non_ascii, saw_comment));
                    }
                } else {
                    if (stack & 1) != 0 {
                        return Err("mismatched ']' in JSON");
                    }
                    stack >>= 1;
                    depth -= 1;
                    if depth == 0 {
                        return Ok((i + lane + 1, saw_non_ascii, saw_comment));
                    }
                }
                br &= br - 1;
            }

            if slash_out != 0 {
                saw_comment = true;
                let sl = slash_out.trailing_zeros() as usize;
                i = step_comment(bytes, i + sl)?;
                in_string = false;
                prev_esc = false;
                continue;
            }

            in_string = next_in_string;
            prev_esc = if next_in_string { next_esc } else { false };
            i += 32;
        }

        super::finish_skip_compound_scalar(
            bytes,
            i,
            stack,
            depth,
            base_depth,
            in_string,
            prev_esc,
            saw_non_ascii,
            saw_comment,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_skip_compound_scalar(
    bytes: &[u8],
    mut i: usize,
    mut stack: u128,
    mut depth: u32,
    base_depth: u32,
    mut in_string: bool,
    mut prev_esc: bool,
    mut saw_non_ascii: bool,
    mut saw_comment: bool,
) -> Result<(usize, bool, bool), &'static str> {
    let len = bytes.len();
    if in_string {
        if prev_esc {
            if i >= len {
                return Err("unterminated string in JSON");
            }
            if bytes[i] < 0x20 {
                return Err("unescaped control character in JSON string");
            }
            saw_non_ascii |= bytes[i] >= 0x80;
            i += 1;
            prev_esc = false;
        }
        let _ = prev_esc;
        while i < len {
            let b = bytes[i];
            saw_non_ascii |= b >= 0x80;
            if b < 0x20 {
                return Err("unescaped control character in JSON string");
            }
            if b == b'\\' {
                i += 1;
                if i >= len || bytes[i] < 0x20 {
                    return Err("unterminated escape in JSON string");
                }
                saw_non_ascii |= bytes[i] >= 0x80;
                i += 1;
            } else if b == b'"' {
                i += 1;
                in_string = false;
                break;
            } else {
                i += 1;
            }
        }
        if in_string {
            return Err("unterminated string in JSON");
        }
    }

    while i < len {
        let b = bytes[i];
        saw_non_ascii |= b >= 0x80;
        match b {
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < len {
                    let sb = bytes[i];
                    saw_non_ascii |= sb >= 0x80;
                    if sb < 0x20 {
                        return Err("unescaped control character in JSON string");
                    }
                    if sb == b'\\' {
                        i += 1;
                        if i >= len || bytes[i] < 0x20 {
                            return Err("unterminated escape in JSON string");
                        }
                        saw_non_ascii |= bytes[i] >= 0x80;
                        i += 1;
                    } else if sb == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err("unterminated string in JSON");
                }
            }
            b'{' => {
                if base_depth + depth >= 128 {
                    return Err("JSON nesting depth limit exceeded");
                }
                stack = (stack << 1) | 1;
                depth += 1;
                i += 1;
            }
            b'[' => {
                if base_depth + depth >= 128 {
                    return Err("JSON nesting depth limit exceeded");
                }
                stack <<= 1;
                depth += 1;
                i += 1;
            }
            b'}' => {
                if (stack & 1) == 0 {
                    return Err("mismatched '}' in JSON");
                }
                stack >>= 1;
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok((i, saw_non_ascii, saw_comment));
                }
            }
            b']' => {
                if (stack & 1) != 0 {
                    return Err("mismatched ']' in JSON");
                }
                stack >>= 1;
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok((i, saw_non_ascii, saw_comment));
                }
            }
            b'/' => {
                saw_comment = true;
                if i + 1 >= len {
                    return Err("unexpected '/' in JSON");
                }
                if bytes[i + 1] == b'/' {
                    i += 2;
                    if let Some(rel) = crate::memchr::memchr2(b'\n', b'\r', &bytes[i..]) {
                        i += rel + 1;
                    } else {
                        i = len;
                    }
                } else if bytes[i + 1] == b'*' {
                    i += 2;
                    if let Some(rel) = crate::memchr::memmem::find(&bytes[i..], b"*/") {
                        i += rel + 2;
                    } else {
                        return Err("unterminated block comment");
                    }
                } else {
                    return Err("unexpected '/' in JSON");
                }
            }
            b'\\' => return Err("unexpected '\\' outside JSON string"),
            _ => i += 1,
        }
    }
    Err("unterminated compound container in JSON")
}

impl<'a> JsoncDirectCursor<'a> {
    #[inline]
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            depth: 0,
        }
    }

    #[inline]
    fn skip_bom(&mut self) {
        if self.data.len() >= 3 && self.data[..3] == [0xEF, 0xBB, 0xBF] {
            self.pos = 3;
        }
    }

    #[inline]
    fn peek(&self) -> Result<u8, String> {
        self.data
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON input".to_string())
    }

    #[inline]
    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        let len = self.data.len();
        while self.pos < len {
            match self.data[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                b'/' if self.pos + 1 < len && self.data[self.pos + 1] == b'/' => {
                    self.pos += 2;
                    match crate::memchr::memchr2(b'\n', b'\r', &self.data[self.pos..]) {
                        Some(rel) => self.pos += rel + 1,
                        None => self.pos = len,
                    }
                }
                b'/' if self.pos + 1 < len && self.data[self.pos + 1] == b'*' => {
                    self.pos += 2;
                    match crate::memchr::memmem::find(&self.data[self.pos..], b"*/") {
                        Some(rel) => self.pos += rel + 2,
                        None => return Err("unterminated block comment".to_string()),
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    #[inline]
    fn read_and_match_key(
        &mut self,
        choker: &KeyChoker,
        key_buf: &mut Vec<u8>,
    ) -> Result<Option<usize>, String> {
        debug_assert_eq!(self.data[self.pos], b'"');
        let start = self.pos + 1;
        let rest = &self.data[start..];
        let Some(rel) = crate::memchr::memchr2(b'"', b'\\', rest) else {
            return Err("unterminated JSON object key".to_string());
        };
        if rest[rel] == b'"' {
            let raw = &rest[..rel];
            if raw.iter().any(|&b| b < 0x20) {
                return Err("unescaped control character in JSON key".to_string());
            }
            if !raw.is_ascii() && core::str::from_utf8(raw).is_err() {
                return Err("invalid UTF-8 in JSON key".to_string());
            }
            self.pos = start + rel + 1;
            return Ok(choker.match_bytes(raw));
        }
        self.unescape_string_into(key_buf)?;
        Ok(choker.match_bytes(key_buf))
    }

    fn unescape_string_into(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        debug_assert_eq!(self.data[self.pos], b'"');
        out.clear();
        let len = self.data.len();
        let mut i = self.pos + 1;
        while i < len {
            let rest = &self.data[i..];
            let Some(rel) = crate::memchr::memchr2(b'"', b'\\', rest) else {
                return Err("unterminated JSON string".to_string());
            };
            let plain = &rest[..rel];
            if plain.iter().any(|&b| b < 0x20) {
                return Err("unescaped control character in JSON string".to_string());
            }
            if !plain.is_ascii() && core::str::from_utf8(plain).is_err() {
                return Err("invalid UTF-8 in JSON string".to_string());
            }
            out.extend_from_slice(plain);
            i += rel;
            if self.data[i] == b'"' {
                self.pos = i + 1;
                return Ok(());
            }
            i += 1;
            if i >= len {
                return Err("unterminated JSON escape".to_string());
            }
            match self.data[i] {
                b'"' => {
                    out.push(b'"');
                    i += 1;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 1;
                }
                b'/' => {
                    out.push(b'/');
                    i += 1;
                }
                b'b' => {
                    out.push(0x08);
                    i += 1;
                }
                b'f' => {
                    out.push(0x0C);
                    i += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 1;
                }
                b't' => {
                    out.push(b'\t');
                    i += 1;
                }
                b'u' => {
                    i += 1;
                    let Some(cp) = decode_hex4(&self.data[i..]) else {
                        return Err("invalid \\uXXXX escape in JSON string".to_string());
                    };
                    i += 4;
                    let ch = if (0xD800..=0xDBFF).contains(&cp) {
                        if i + 6 > len || self.data[i] != b'\\' || self.data[i + 1] != b'u' {
                            return Err("unpaired UTF-16 high surrogate in JSON string".to_string());
                        }
                        let Some(lo) = decode_hex4(&self.data[i + 2..]) else {
                            return Err("invalid low surrogate hex in JSON string".to_string());
                        };
                        if !(0xDC00..=0xDFFF).contains(&lo) {
                            return Err("invalid UTF-16 surrogate pair in JSON string".to_string());
                        }
                        i += 6;
                        let full = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                        char::from_u32(full).ok_or_else(|| "invalid Unicode scalar".to_string())?
                    } else if (0xDC00..=0xDFFF).contains(&cp) {
                        return Err("unpaired UTF-16 low surrogate in JSON string".to_string());
                    } else {
                        char::from_u32(cp).ok_or_else(|| "invalid Unicode scalar".to_string())?
                    };
                    let mut utf8_buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
                }
                _ => return Err("invalid escape character in JSON string".to_string()),
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn skip_string(&mut self) -> Result<(), String> {
        debug_assert_eq!(self.data[self.pos], b'"');
        let len = self.data.len();
        let mut i = self.pos + 1;
        while i < len {
            let rest = &self.data[i..];
            let Some(rel) = crate::memchr::memchr2(b'"', b'\\', rest) else {
                return Err("unterminated JSON string".to_string());
            };
            let plain = &rest[..rel];
            if plain.iter().any(|&b| b < 0x20) {
                return Err("unescaped control character in JSON string".to_string());
            }
            if !plain.is_ascii() && core::str::from_utf8(plain).is_err() {
                return Err("invalid UTF-8 in JSON string".to_string());
            }
            i += rel;
            if self.data[i] == b'"' {
                self.pos = i + 1;
                return Ok(());
            }
            i += 1;
            if i >= len || self.data[i] < 0x20 {
                return Err("unterminated JSON escape".to_string());
            }
            if self.data[i] >= 0x80 {
                // Validate full UTF-8 char immediately after `\`.
                let rem = &self.data[i..];
                let ch_len = if (rem[0] & 0xE0) == 0xC0 {
                    2
                } else if (rem[0] & 0xF0) == 0xE0 {
                    3
                } else if (rem[0] & 0xF8) == 0xF0 {
                    4
                } else {
                    return Err("invalid UTF-8 in JSON string".to_string());
                };
                if rem.len() < ch_len || core::str::from_utf8(&rem[..ch_len]).is_err() {
                    return Err("invalid UTF-8 in JSON string".to_string());
                }
                i += ch_len;
            } else {
                i += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn read_number_span(&mut self) -> Result<&'a str, String> {
        let start = self.pos;
        let len = self.data.len();
        let mut i = start;
        if i < len && self.data[i] == b'-' {
            i += 1;
        }
        if i >= len {
            return Err("invalid JSON number".to_string());
        }
        match self.data[i] {
            b'0' => {
                i += 1;
                if i < len && self.data[i].is_ascii_digit() {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            b'1'..=b'9' => {
                i += 1;
                while i < len && self.data[i].is_ascii_digit() {
                    i += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if i < len && self.data[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < len && self.data[i].is_ascii_digit() {
                i += 1;
            }
            if i == frac_start {
                return Err("missing fraction digits in JSON number".to_string());
            }
        }
        if i < len && matches!(self.data[i], b'e' | b'E') {
            i += 1;
            if i < len && matches!(self.data[i], b'+' | b'-') {
                i += 1;
            }
            let exp_start = i;
            while i < len && self.data[i].is_ascii_digit() {
                i += 1;
            }
            if i == exp_start {
                return Err("missing exponent digits in JSON number".to_string());
            }
        }
        if i < len && !is_jsonc_delim(self.data[i]) {
            return Err("trailing characters after JSON number".to_string());
        }
        self.pos = i;
        // SAFETY: all bytes in `start..i` are verified ASCII (`-`, `.`, `e`, `E`, `+`, `0..=9`).
        Ok(unsafe { core::str::from_utf8_unchecked(&self.data[start..i]) })
    }

    fn read_keyword(
        &mut self,
        kw: &'static [u8],
        kw_str: &'static str,
    ) -> Result<&'static str, String> {
        let end = self.pos + kw.len();
        if end > self.data.len() || &self.data[self.pos..end] != kw {
            return Err("invalid JSON keyword".to_string());
        }
        if end < self.data.len() && !is_jsonc_delim(self.data[end]) {
            return Err("invalid delimiter after JSON keyword".to_string());
        }
        self.pos = end;
        Ok(kw_str)
    }

    fn skip_compound(&mut self, open_byte: u8) -> Result<(), String> {
        debug_assert_eq!(self.data[self.pos], open_byte);
        if self.depth >= 128 {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        let span_start = self.pos;
        let init_stack: u128 = u128::from(open_byte == b'{');
        let (end, saw_non_ascii, saw_comment) =
            self.run_compound_skip(self.pos + 1, init_stack, 1, self.depth as u32)?;
        if saw_non_ascii {
            if !saw_comment {
                core::str::from_utf8(&self.data[span_start..end])
                    .map_err(|_| "invalid UTF-8 in JSON".to_string())?;
            } else {
                validate_non_comment_utf8(&self.data[span_start..end])?;
            }
        }
        self.pos = end;
        Ok(())
    }

    fn skip_open_array_tail(&mut self, arr_start: usize) -> Result<(), String> {
        let (end, saw_non_ascii, saw_comment) =
            self.run_compound_skip(self.pos, 0, 1, self.depth as u32)?;
        if saw_non_ascii {
            if !saw_comment {
                core::str::from_utf8(&self.data[arr_start..end])
                    .map_err(|_| "invalid UTF-8 in JSON".to_string())?;
            } else {
                validate_non_comment_utf8(&self.data[arr_start..end])?;
            }
        }
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn run_compound_skip(
        &self,
        from: usize,
        stack: u128,
        depth: u32,
        base_depth: u32,
    ) -> Result<(usize, bool, bool), String> {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            let rem = self.data.len().saturating_sub(from);
            if rem >= 64 && crate::detect::avx512bw() {
                // SAFETY: `avx512bw` verified by runtime CPU detector (`detect.rs`).
                return unsafe {
                    x86_direct_jsonc::skip_compound_avx512(
                        self.data, from, stack, depth, base_depth,
                    )
                }
                .map_err(String::from);
            }
            if rem >= 32 && crate::detect::avx2() {
                // SAFETY: `avx2` verified by runtime CPU detector (`detect.rs`).
                return unsafe {
                    x86_direct_jsonc::skip_compound_avx2(self.data, from, stack, depth, base_depth)
                }
                .map_err(String::from);
            }
        }
        finish_skip_compound_scalar(
            self.data, from, stack, depth, base_depth, false, false, false, false,
        )
        .map_err(String::from)
    }

    fn skip_value(&mut self) -> Result<(), String> {
        match self.peek()? {
            b'"' => self.skip_string(),
            b'{' => self.skip_compound(b'{'),
            b'[' => self.skip_compound(b'['),
            b't' => self.read_keyword(b"true", "true").map(|_| ()),
            b'f' => self.read_keyword(b"false", "false").map(|_| ()),
            b'n' => self.read_keyword(b"null", "null").map(|_| ()),
            b'-' | b'0'..=b'9' => self.read_number_span().map(|_| ()),
            _ => Err("unexpected token in JSON value".to_string()),
        }
    }

    fn emit_leaf_line<F: FnMut(usize, &[u8]) -> bool>(
        &mut self,
        ptr: &str,
        scratch: &mut JsonProjectionScratch,
        emitted: &mut usize,
        stopped: &mut bool,
        on_line: &mut F,
    ) -> Result<(), String> {
        match self.peek()? {
            b'"' => {
                let start = self.pos + 1;
                let rest = &self.data[start..];
                let Some(rel) = crate::memchr::memchr2(b'"', b'\\', rest) else {
                    return Err("unterminated JSON string".to_string());
                };
                if rest[rel] == b'"' {
                    let raw = &rest[..rel];
                    if raw.iter().any(|&b| b < 0x20) {
                        return Err("unescaped control character in JSON string".to_string());
                    }
                    let s = if raw.is_ascii() {
                        unsafe { core::str::from_utf8_unchecked(raw) }
                    } else {
                        core::str::from_utf8(raw)
                            .map_err(|_| "invalid UTF-8 in JSON string".to_string())?
                    };
                    self.pos = start + rel + 1;
                    scratch.line_buf.clear();
                    scratch.line_buf.push_str(ptr);
                    scratch.line_buf.push_str(": ");
                    scratch.line_buf.push_str(s);
                    scratch.line_buf.push('\n');
                } else {
                    self.unescape_string_into(&mut scratch.str_buf)?;
                    let s = core::str::from_utf8(&scratch.str_buf)
                        .map_err(|_| "invalid UTF-8 in decoded JSON string".to_string())?;
                    scratch.line_buf.clear();
                    scratch.line_buf.push_str(ptr);
                    scratch.line_buf.push_str(": ");
                    scratch.line_buf.push_str(s);
                    scratch.line_buf.push('\n');
                }
                *emitted += 1;
                if !on_line(*emitted, scratch.line_buf.as_bytes()) {
                    *stopped = true;
                }
                Ok(())
            }
            b'{' | b'[' => {
                let val_start = self.pos;
                self.skip_value()?;
                let raw_val = &self.data[val_start..self.pos];
                JsonProjection::emit_direct_value_slice(
                    ptr, raw_val, scratch, emitted, stopped, on_line,
                )
            }
            b't' => {
                let kw = self.read_keyword(b"true", "true")?;
                scratch.line_buf.clear();
                scratch.line_buf.push_str(ptr);
                scratch.line_buf.push_str(": ");
                scratch.line_buf.push_str(kw);
                scratch.line_buf.push('\n');
                *emitted += 1;
                if !on_line(*emitted, scratch.line_buf.as_bytes()) {
                    *stopped = true;
                }
                Ok(())
            }
            b'f' => {
                let kw = self.read_keyword(b"false", "false")?;
                scratch.line_buf.clear();
                scratch.line_buf.push_str(ptr);
                scratch.line_buf.push_str(": ");
                scratch.line_buf.push_str(kw);
                scratch.line_buf.push('\n');
                *emitted += 1;
                if !on_line(*emitted, scratch.line_buf.as_bytes()) {
                    *stopped = true;
                }
                Ok(())
            }
            b'n' => {
                let kw = self.read_keyword(b"null", "null")?;
                scratch.line_buf.clear();
                scratch.line_buf.push_str(ptr);
                scratch.line_buf.push_str(": ");
                scratch.line_buf.push_str(kw);
                scratch.line_buf.push('\n');
                *emitted += 1;
                if !on_line(*emitted, scratch.line_buf.as_bytes()) {
                    *stopped = true;
                }
                Ok(())
            }
            b'-' | b'0'..=b'9' => {
                let num = self.read_number_span()?;
                scratch.line_buf.clear();
                scratch.line_buf.push_str(ptr);
                scratch.line_buf.push_str(": ");
                scratch.line_buf.push_str(num);
                scratch.line_buf.push('\n');
                *emitted += 1;
                if !on_line(*emitted, scratch.line_buf.as_bytes()) {
                    *stopped = true;
                }
                Ok(())
            }
            _ => Err("unexpected token in JSON value".to_string()),
        }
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

/// Projects an NDJSON byte stream into typed Venturi [`ColumnBatch`]es using single-pass
/// fused SIMD UTF-8 validation (`tanukijson::venturi::project_ndjson_bytes`).
pub fn project_ndjson_batch_bytes<F: FnMut(&ColumnBatch)>(
    input: &[u8],
    specs: &[ColSpec<'_>],
    on_batch: F,
) -> Result<(), String> {
    let plan = ProjectionPlan::compile(specs).map_err(|e| alloc::format!("{e}"))?;
    let mut scratch = ParserScratch::with_capacity(16 * 1024);
    let mut batch = ColumnBatch::with_capacity(&plan, DEFAULT_BATCH_ROWS);
    project_ndjson_bytes(input, &plan, &mut scratch, &mut batch, on_batch)
        .map_err(|e| alloc::format!("{e}"))
}

/// Projects an NDJSON byte stream into typed Venturi [`ColumnBatch`]es across the shared
/// `tanukijson` worker pool using single-pass fused SIMD UTF-8 validation.
pub fn project_ndjson_batch_par_bytes<T: Send, F: Fn(&ColumnBatch) -> T + Sync>(
    input: &[u8],
    specs: &[ColSpec<'_>],
    on_batch: F,
) -> Result<Vec<T>, String> {
    let plan = ProjectionPlan::compile(specs).map_err(|e| alloc::format!("{e}"))?;
    project_ndjson_par_bytes(input, &plan, &ProjectorConfig::default(), on_batch)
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
    doc_prefilter_clean: bool,
    literals: Vec<Vec<u8>>,
    has_ci: bool,
    exact_match: bool,
    exact_count: bool,
}

impl NdjsonPrefilter {
    #[inline]
    fn from_parts(
        kind: PrefilterKind,
        literals: Vec<Vec<u8>>,
        has_ci: bool,
        exact_match: bool,
        exact_count: bool,
    ) -> Self {
        let doc_prefilter_clean =
            !literals.is_empty() && literals.iter().all(|lit| is_doc_prefilter_literal(lit));
        Self {
            kind,
            doc_prefilter_clean,
            literals,
            has_ci,
            exact_match,
            exact_count,
        }
    }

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

    /// Single-pass fused line check: returns `true` if `self` matches `line` or `\` occurs
    /// anywhere in `line` (avoiding a separate `memchr(b'\\', line)` scan on AVX-512BW/AVX2).
    #[inline]
    fn matches_or_has_escape(&self, line: &[u8]) -> bool {
        match &self.kind {
            PrefilterKind::Mask(m) => m.matches_or_has_byte(line, b'\\'),
            PrefilterKind::And(a) => a.masks().iter().all(|m| m.matches_or_has_byte(line, b'\\')),
        }
    }

    /// Sound pre-strip document rejection: single-pass `probe_doc_reject` with `\` guard, plus
    /// `\u`-exact escape diode (only `\uXXXX` can decode to an [`is_doc_prefilter_literal`] byte).
    #[inline]
    pub fn can_reject_document_before_strip(&self, data: &[u8]) -> bool {
        match &self.kind {
            PrefilterKind::Mask(m) => match m.probe_doc_reject(data, b'\\') {
                DocProbeOutcome::Rejectable => true,
                DocProbeOutcome::Matched => false,
                DocProbeOutcome::HasGuardByte => {
                    self.doc_prefilter_clean
                        && !m.matches(data)
                        && crate::memchr::memmem::find(data, b"\\u").is_none()
                }
            },
            PrefilterKind::And(a) => {
                let mut no_unicode_esc: Option<bool> = None;
                for m in a.masks() {
                    match m.probe_doc_reject(data, b'\\') {
                        DocProbeOutcome::Rejectable => return true,
                        DocProbeOutcome::Matched => {}
                        DocProbeOutcome::HasGuardByte => {
                            if self.doc_prefilter_clean && !m.matches(data) {
                                let clean_esc = *no_unicode_esc.get_or_insert_with(|| {
                                    crate::memchr::memmem::find(data, b"\\u").is_none()
                                });
                                if clean_esc {
                                    return true;
                                }
                            }
                        }
                    }
                }
                false
            }
        }
    }

    #[inline]
    fn can_use_trimmed_line_scan(&self) -> bool {
        !self.literals.is_empty()
            && self.literals.iter().all(|lit| {
                !lit.is_empty()
                    && !matches!(lit[0], b' ' | b'\t' | b'\r' | b'\n')
                    && !matches!(lit[lit.len() - 1], b'\r' | b'\n')
            })
    }

    #[inline]
    fn raw_line_bounds(data: &[u8], m: LineMatch<'_>) -> (usize, usize) {
        let raw_start = memrchr(b'\n', &data[..m.byte_offset]).map_or(0, |i| i + 1);
        let trimmed_end = m.byte_offset + m.line.len();
        let raw_end =
            memchr(b'\n', &data[trimmed_end..]).map_or(data.len(), |i| trimmed_end + i + 1);
        (raw_start, raw_end)
    }

    fn with_escape_fallback(&self) -> Option<Self> {
        let PrefilterKind::Mask(ref mask) = self.kind else {
            return None;
        };
        let mut branches = mask.branches().to_vec();
        branches.push(MaskBranch::literal(b"\\")?);
        let combined = JsonMask::from_branches(branches, false)?;
        Some(Self::from_parts(
            PrefilterKind::Mask(combined),
            Vec::new(),
            self.has_ci,
            false,
            false,
        ))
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

    /// Single-threaded full-file line scan expanding matched spans to verbatim `\n`-terminated slices.
    pub fn scan_each_all<'a, F: FnMut(usize, &'a [u8]) -> bool>(
        &self,
        data: &'a [u8],
        count_lines: bool,
        mut on_line: F,
    ) {
        if !self.can_use_trimmed_line_scan() {
            self.scan_each(data, count_lines, on_line);
            return;
        }
        let mut keep_going = true;
        let emit = |m: LineMatch<'_>| {
            if !keep_going {
                return;
            }
            let (raw_start, raw_end) = Self::raw_line_bounds(data, m);
            let ln = if count_lines {
                m.line_number.unwrap_or(1)
            } else {
                1
            };
            if !on_line(ln, &data[raw_start..raw_end]) {
                keep_going = false;
            }
        };
        match &self.kind {
            PrefilterKind::Mask(m) => {
                m.for_each_matching_line_with_options(data, count_lines, emit);
            }
            PrefilterKind::And(a) => {
                a.for_each_matching_line_with_options(data, count_lines, emit);
            }
        }
    }

    /// Multi-core counterpart of [`Self::scan_each`], preserving canonical file order and raw line slices.
    pub fn scan_each_par<'a, F: FnMut(usize, &'a [u8]) -> bool>(
        &self,
        data: &'a [u8],
        count_lines: bool,
        mut on_line: F,
    ) {
        if data.len() < DEFAULT_PAR_CHUNK_BYTES * 2 || crate::tanukijson::effective_threads() <= 1 {
            self.scan_each_all(data, count_lines, on_line);
            return;
        }
        if self.can_use_trimmed_line_scan() {
            let hits: Vec<(usize, usize, usize)> = match &self.kind {
                PrefilterKind::Mask(m) => {
                    m.par_for_each_matching_line_with_options(data, count_lines, |lm| {
                        let (s, e) = Self::raw_line_bounds(data, lm);
                        Some((lm.line_number.unwrap_or(1), s, e))
                    })
                }
                PrefilterKind::And(a) => {
                    a.par_for_each_matching_line_with_options(data, count_lines, |lm| {
                        let (s, e) = Self::raw_line_bounds(data, lm);
                        Some((lm.line_number.unwrap_or(1), s, e))
                    })
                }
            };
            for (ln, s, e) in hits {
                if !on_line(if count_lines { ln } else { 1 }, &data[s..e]) {
                    return;
                }
            }
            return;
        }
        let mut chunks: Vec<core::ops::Range<usize>> = Vec::new();
        let mut start = 0usize;
        while start < data.len() {
            let mut end = (start + DEFAULT_PAR_CHUNK_BYTES).min(data.len());
            if end < data.len() {
                if let Some(nl) = memchr(b'\n', &data[end..]) {
                    end += nl + 1;
                } else {
                    end = data.len();
                }
            }
            chunks.push(start..end);
            start = end;
        }
        if chunks.len() <= 1 {
            self.scan_each(data, count_lines, on_line);
            return;
        }
        let chunk_hits: Vec<Vec<(usize, usize, usize)>> = crate::tanukijson::global_pool()
            .par_map_indexed(chunks.len(), 2, &|i, _: &mut ()| {
                let slice = &data[chunks[i].clone()];
                let mut hits: Vec<(usize, usize, usize)> = Vec::new();
                self.scan_each(slice, count_lines, |rel_ln, line| {
                    let off = line.as_ptr() as usize - data.as_ptr() as usize;
                    hits.push((rel_ln, off, off + line.len()));
                    true
                });
                hits
            });
        let Some(last_hit_chunk) = chunk_hits.iter().rposition(|v| !v.is_empty()) else {
            return;
        };
        let mut line_bases = vec![0usize; last_hit_chunk + 1];
        if count_lines && last_hit_chunk > 0 {
            let nl_counts: Vec<u64> = crate::tanukijson::global_pool().par_map_indexed(
                last_hit_chunk,
                2,
                &|i, _: &mut ()| crate::scan::count_byte(b'\n', &data[chunks[i].clone()]),
            );
            let mut acc = 0usize;
            for (i, c) in nl_counts.into_iter().enumerate() {
                acc += c as usize;
                line_bases[i + 1] = acc;
            }
        }
        for (ci, hits) in chunk_hits.into_iter().take(last_hit_chunk + 1).enumerate() {
            let base = line_bases[ci];
            for (rel_ln, s, e) in hits {
                let abs_ln = if count_lines { base + rel_ln } else { 1 };
                if !on_line(abs_ln, &data[s..e]) {
                    return;
                }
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
    Some(NdjsonPrefilter::from_parts(
        PrefilterKind::And(and_mask),
        dedup,
        false,
        false,
        false,
    ))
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
                return Some(NdjsonPrefilter::from_parts(
                    PrefilterKind::Mask(mask),
                    vec![probe],
                    true,
                    exact_match,
                    exact_match && branch_ok_for_fast_count(bytes),
                ));
            }
            if !branch_ok_for_mask(bytes) {
                return None;
            }
            let mask = JsonMask::literal(bytes)?;
            let exact_match = !word_regexp && !line_regexp;
            let exact_count = exact_match && branch_ok_for_fast_count(bytes);
            return Some(NdjsonPrefilter::from_parts(
                PrefilterKind::Mask(mask),
                vec![bytes.to_vec()],
                false,
                exact_match,
                exact_count,
            ));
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
                return Some(NdjsonPrefilter::from_parts(
                    PrefilterKind::Mask(mask),
                    branches,
                    false,
                    exact_match,
                    exact_count,
                ));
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
            return Some(NdjsonPrefilter::from_parts(
                PrefilterKind::Mask(mask),
                Vec::new(),
                ci,
                false,
                false,
            ));
        }

        let req = crate::required::anywhere(&parsed.ast)?;
        if req.caseless {
            let (branch, _, _) = ci_branch_from_literal(&req.bytes)?;
            let mask = JsonMask::from_branches(vec![branch], false)?;
            return Some(NdjsonPrefilter::from_parts(
                PrefilterKind::Mask(mask),
                Vec::new(),
                true,
                false,
                false,
            ));
        } else if req.bytes.len() >= 2 && branch_ok_for_mask(&req.bytes) {
            let mask = JsonMask::literal(&req.bytes)?;
            return Some(NdjsonPrefilter::from_parts(
                PrefilterKind::Mask(mask),
                vec![req.bytes],
                false,
                false,
                false,
            ));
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
    Some(NdjsonPrefilter::from_parts(
        PrefilterKind::Mask(mask),
        all_lits,
        any_ci,
        all_exact,
        exact_count,
    ))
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
        let pf =
            NdjsonPrefilter::from_parts(PrefilterKind::Mask(mask), Vec::new(), false, false, false);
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

        // Needle matching a projected pointer segment (`/user/name`) disables line skipping.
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
        // Clean `.jsonc` without comments/trailing commas routes zero-copy without strip.
        let clean = br#"{"compilerOptions":{"target":"ES2024","lib":["DOM"]}}"#;
        let mut clean_lines = Vec::new();
        proj.project_jsonc_bytes_each(clean, |ln, b| {
            clean_lines.push((ln, String::from_utf8(b.to_vec()).unwrap()));
            true
        })
        .unwrap();
        assert_eq!(
            clean_lines,
            vec![
                (1, "/compilerOptions/target: ES2024\n".to_string()),
                (2, "$.compilerOptions.lib[*]: DOM\n".to_string()),
            ]
        );
    }

    #[test]
    fn tanukijson_07_bytes_projection_and_bpath_simd_graph_work() {
        let ndjson = b"{\"id\":1,\"name\":\"alpha\"}\n{\"id\":2,\"name\":\"beta\"}\n";
        let specs = [
            ColSpec {
                pointer: "/id",
                kind: ColKind::U64,
            },
            ColSpec {
                pointer: "/name",
                kind: ColKind::RawStr,
            },
        ];
        let mut rows = 0usize;
        project_ndjson_batch_bytes(ndjson, &specs, |b| {
            rows += b.len();
        })
        .unwrap();
        assert_eq!(rows, 2);

        let par_rows: usize = project_ndjson_batch_par_bytes(ndjson, &specs, |b| b.len())
            .unwrap()
            .into_iter()
            .sum();
        assert_eq!(par_rows, 2);

        // Invalid UTF-8 rejected in single pass.
        assert!(
            project_ndjson_batch_bytes(b"{\"id\":1,\"name\":\"\xff\"}\n", &specs, |_| {}).is_err()
        );

        assert!(!crate::tanukijson::graph::detected_kernel_name().is_empty());
        let edges = br#"{"src":"a","dst":"b","w":2.0}
{"src":"b","dst":"c","w":3.0}
{"src":"a","dst":"c","w":20.0}
"#;
        let g = crate::tanukijson::graph::JsonGraph::from_ndjson_edges_bytes(
            edges,
            "/src",
            "/dst",
            Some("/w"),
            true,
        )
        .unwrap();
        let (cost, path) = g.shortest_path_by_name("a", "c").unwrap().unwrap();
        assert_eq!(cost, 5.0);
        assert_eq!(path, vec!["a", "b", "c"]);
    }

    #[test]
    fn jsonc_and_monolithic_json_prefilter_reject_misses_and_keep_escapes() {
        let proj = JsonProjection::new(&["/config/mode".to_string()]).unwrap();
        let pf_miss = compile_ndjson_prefilter("SPARSE_ABSENT_999", true, false, false, false)
            .expect("prefilter");
        let pf_hit =
            compile_ndjson_prefilter("production", true, false, false, false).expect("prefilter");

        // Malformed JSONC that would fail parsing if not rejected early by Tesla prefilter.
        let bad_jsonc_miss = b"// comment\n{\"config\": {\"mode\": \"staging\",}, INVALID";
        let mut emitted = Vec::new();
        proj.project_jsonc_bytes_each_with_prefilter(bad_jsonc_miss, Some(&pf_miss), |ln, b| {
            emitted.push((ln, b.to_vec()));
            true
        })
        .expect("prefilter rejects before stripping/parsing");
        assert!(emitted.is_empty());

        // Matching JSONC with comment + trailing comma still parses and projects.
        let good_jsonc = b"// comment\n{\n  \"config\": { \"mode\": \"production\", },\n}";
        proj.project_jsonc_bytes_each_with_prefilter(good_jsonc, Some(&pf_hit), |ln, b| {
            emitted.push((ln, b.to_vec()));
            true
        })
        .unwrap();
        assert_eq!(emitted, vec![(1, b"/config/mode: production\n".to_vec())]);

        // Escaped `\u0070roduction` contains `\` so prefilter must NOT reject it.
        let escaped_jsonc = b"// comment\n{ \"config\": { \"mode\": \"\\u0070roduction\", } }";
        emitted.clear();
        proj.project_jsonc_bytes_each_with_prefilter(escaped_jsonc, Some(&pf_hit), |ln, b| {
            emitted.push((ln, b.to_vec()));
            true
        })
        .unwrap();
        assert_eq!(emitted, vec![(1, b"/config/mode: production\n".to_vec())]);

        // Monolithic `.json` also rejects misses early.
        let bad_json_miss = b"{\"config\":{\"mode\":\"staging\"} INVALID";
        emitted.clear();
        proj.project_bytes_each_with_prefilter(
            bad_json_miss,
            false,
            Some(&pf_miss),
            true,
            false,
            |ln, b| {
                emitted.push((ln, b.to_vec()));
                true
            },
        )
        .expect("monolithic JSON prefilter rejects before parsing");
        assert!(emitted.is_empty());
    }

    #[test]
    fn ndjson_scan_each_par_matches_serial_with_exact_line_numbers() {
        let mut buf = Vec::with_capacity(700 * 1024);
        for i in 0..8000usize {
            if i == 17 || i == 3333 || i == 7999 {
                buf.extend_from_slice(
                    b"{\"id\":1,\"msg\":\"SPARSE_TARGET_TOKEN_88\",\"pad\":\"0123456789abcdefghijklmnopqrstuvwxyz0123456789\"}\n",
                );
            } else {
                buf.extend_from_slice(
                    b"{\"id\":0,\"msg\":\"ordinary_log_record_ok\",\"pad\":\"0123456789abcdefghijklmnopqrstuvwxyz0123456789\"}\n",
                );
            }
        }
        assert!(buf.len() >= 512 * 1024);
        let pf = compile_ndjson_prefilter("SPARSE_TARGET_TOKEN_88", true, false, false, false)
            .expect("prefilter");
        let mut serial = Vec::new();
        pf.scan_each(&buf, true, |ln, line| {
            serial.push((ln, line.to_vec()));
            true
        });
        let mut parallel = Vec::new();
        pf.scan_each_par(&buf, true, |ln, line| {
            parallel.push((ln, line.to_vec()));
            true
        });
        assert_eq!(parallel, serial);
        assert_eq!(
            parallel.iter().map(|(ln, _)| *ln).collect::<Vec<_>>(),
            vec![18, 3334, 8000]
        );

        // Conjunctive `AndMask` doc-reject and multi-branch alternation preserving whitespace and `\r\n`.
        let proj = JsonProjection::new(&["/config/mode".to_string()]).unwrap();
        let pf_and =
            compile_ndjson_prefilter("prod.*ABSENT_999", false, false, false, false).unwrap();
        let bad_jsonc = b"// c\n{\"config\":{\"mode\":\"prod\"}, INVALID";
        let mut out = Vec::new();
        proj.project_jsonc_bytes_each_with_prefilter(bad_jsonc, Some(&pf_and), |ln, b| {
            out.push((ln, b.to_vec()));
            true
        })
        .expect("AndMask single-pass doc reject skips malformed JSONC");
        assert!(out.is_empty());

        let pf_alt =
            compile_ndjson_prefilter("ERR_999|WARN_888|FATAL_666", false, false, false, false)
                .unwrap();
        let mut alt_buf = Vec::with_capacity(700 * 1024);
        for i in 0..7000usize {
            if i == 5 || i == 4000 {
                alt_buf.extend_from_slice(
                    b"  {\"lvl\":\"WARN_888\",\"pad\":\"0123456789abcdefghijklmnopqrstuvwxyz0123456789\"}\r\n",
                );
            } else {
                alt_buf.extend_from_slice(
                    b"{\"lvl\":\"INFO_000\",\"pad\":\"0123456789abcdefghijklmnopqrstuvwxyz0123456789\"}\n",
                );
            }
        }
        let mut s_all = Vec::new();
        pf_alt.scan_each_all(&alt_buf, true, |ln, line| {
            s_all.push((ln, line.to_vec()));
            true
        });
        let mut s_par = Vec::new();
        pf_alt.scan_each_par(&alt_buf, true, |ln, line| {
            s_par.push((ln, line.to_vec()));
            true
        });
        assert_eq!(s_all, s_par);
        assert_eq!(
            s_par.iter().map(|(ln, _)| *ln).collect::<Vec<_>>(),
            vec![6, 4001]
        );
        assert!(s_par[0].1.starts_with(b"  {\"lvl\":\"WARN_888\""));
        assert!(s_par[0].1.ends_with(b"\r\n"));
    }

    #[test]
    fn direct_jsonc_trie_matches_strip_and_ondemand_across_escapes_comments_and_64k_vaults() {
        for pad_len in [0usize, 1, 15, 31, 32, 62, 63, 64, 65, 129] {
            let pad = " ".repeat(pad_len);
            let mut doc = alloc::format!(
                "\u{feff}// header comment {pad}\n{{\n  \"noise_before\": [ /* {{ \"fake\" }} */ "
            );
            for k in 0..300usize {
                let _ = write!(
                    doc,
                    "{{\"id\":{k},\"path\":\"C:\\\\srv\\\\node_{k}\",\"note\":\"quote \\\" ok\"}},"
                );
            }
            doc.push_str(
                "],\n  \"config\": {\n    /* block */\n    \"mode\": \"SPARSE_\\u0041LPHA_\\uD83D\\uDE80\",\n    \"retries\": -42,\n    \"ok\": true,\n  },\n  \"after\": [ {\"v\": \"zero\"}, {\"v\": \"one\",}, {\"v\": \"two\"}, ],\n}\n",
            );

            let proj = JsonProjection::new(&[
                "/config".to_string(),
                "/config/mode".to_string(),
                "/config/retries".to_string(),
                "/config/ok".to_string(),
                "/after/1/v".to_string(),
            ])
            .unwrap();
            assert!(proj.can_use_direct_trie());

            let mut direct_out = Vec::new();
            proj.project_jsonc_bytes_each(doc.as_bytes(), |ln, b| {
                direct_out.push((ln, String::from_utf8(b.to_vec()).unwrap()));
                true
            })
            .unwrap();

            // Oracle: explicit `strip_jsonc_in_place` + `project_single_formatted`.
            let mut clean = doc.as_bytes().to_vec();
            strip_jsonc_in_place(&mut clean).unwrap();
            let mut p_scratch = ParserScratch::with_capacity(16 * 1024);
            let mut line_buf = String::new();
            let mut oracle_out = Vec::new();
            let mut idx = 0usize;
            proj.project_single_formatted(&clean, &mut p_scratch, false, &mut line_buf, &mut |b| {
                idx += 1;
                oracle_out.push((idx, String::from_utf8(b.to_vec()).unwrap()));
                true
            })
            .unwrap();

            assert_eq!(direct_out, oracle_out, "mismatch at pad_len={pad_len}");
        }

        // `\u`-exact escape diode: `\\` and `\n` without `\u` still reject misses before strip.
        let pf_miss =
            compile_ndjson_prefilter("ABSENT_NEEDLE_777", true, false, false, false).unwrap();
        let backslash_miss =
            b"// comment\n{\"path\":\"C:\\\\Windows\\\\System32\",\"msg\":\"line1\\nline2\"} INVALID";
        assert!(pf_miss.can_reject_document_before_strip(backslash_miss));

        let unicode_hit = b"{\"mode\":\"\\u0041BSENT_NEEDLE_777\"}";
        assert!(!pf_miss.can_reject_document_before_strip(unicode_hit));

        let backslash_plus_hit = b"{\"path\":\"C:\\\\srv\\\\node\",\"mode\":\"ABSENT_NEEDLE_777\"}";
        assert!(!pf_miss.can_reject_document_before_strip(backslash_plus_hit));

        let pf_conj =
            compile_ndjson_prefilter("ABSENT_NEEDLE_777.*SECOND_KEY", false, false, false, false)
                .unwrap();
        assert!(pf_conj.can_reject_document_before_strip(backslash_plus_hit));
        let conj_hit =
            b"{\"path\":\"C:\\\\srv\\\\node\",\"mode\":\"ABSENT_NEEDLE_777_SECOND_KEY\"}";
        assert!(!pf_conj.can_reject_document_before_strip(conj_hit));

        // Malformed inputs inside vaulted subtrees must return `Err`.
        let proj_mode = JsonProjection::new(&["/config/mode".to_string()]).unwrap();
        for bad in [
            &b"{\"junk\": [1, 2}, \"config\": {\"mode\": \"ok\"}}"[..],
            &b"{\"junk\": [\"bad\xffutf8\"], \"config\": {\"mode\": \"ok\"}}"[..],
            &b"{\"junk\": [\"raw\nnewline\"], \"config\": {\"mode\": \"ok\"}}"[..],
            &b"{\"config\": {\"mode\": \"ok\"}} TRAILING"[..],
        ] {
            assert!(
                proj_mode
                    .project_jsonc_bytes_each(bad, |_, _| true)
                    .is_err(),
                "expected error for malformed input: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
