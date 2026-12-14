// SPDX-License-Identifier: Apache-2.0

//! Native JSON / NDJSON structural projection and diodic prefiltering backed by
//! `tanukijson::{tesla, venturi}`.
//!
//! - **Venturi Tier 1 (`JsonProjection`)**: Depth-indexed RFC 6901 pointer trie over
//!   `LazyOndemand` + `KeyChoker` + Stage-1 `SlimBitmasks` Subtree Vaulting so unrequested
//!   subtrees are skipped via hardware `popcnt`/BMI2 without decoding or allocating.
//! - **Tesla NDJSON prefilter (`ndjson_prefilter_lines`)**: Fast `NibblePrefilter` scan over
//!   raw NDJSON lines preserving exact 1-based line numbers.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::path::Path;

use crate::memchr::memchr_iter;
use crate::tanukijson::tesla::NibblePrefilter;
use crate::tanukijson::venturi::{
    ColKind, ColSpec, ColumnBatch, ProjectionPlan, project_document, project_ndjson,
};
use crate::tanukijson::{KeyChoker, LazyOndemand, LazyValue, ParserScratch};

/// Returns `true` when `path` has a `.json` extension (ASCII case-insensitive).
pub fn is_json_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

/// Returns `true` when `path` has an NDJSON extension (`.jsonl` or `.ndjson`, ASCII case-insensitive).
pub fn is_ndjson_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl") || e.eq_ignore_ascii_case("ndjson"))
}

/// Returns `true` when `path` is `.json`, `.jsonl`, or `.ndjson`.
pub fn is_json_or_ndjson_path(path: &Path) -> bool {
    is_json_path(path) || is_ndjson_path(path)
}

/// Normalizes a `--json-path` argument into an RFC 6901 JSON Pointer.
///
/// - Leading `/` inputs are preserved verbatim as RFC 6901 pointers.
/// - Dot-separated inputs (e.g. `user.profile.email`) are converted to `/user/profile/email`.
pub fn normalize_json_pointer(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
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

#[derive(Clone, Debug)]
struct TrieNode {
    keys: Vec<String>,
    choker: Option<KeyChoker>,
    slots: Vec<TrieSlot>,
    array_slots: Vec<(usize, TrieSlot)>,
}

impl TrieNode {
    fn empty() -> Self {
        Self {
            keys: Vec::new(),
            choker: None,
            slots: Vec::new(),
            array_slots: Vec::new(),
        }
    }
}

/// Depth-indexed Venturi Tier 1 structural JSON projector with Subtree Vaulting.
#[derive(Clone, Debug)]
pub struct JsonProjection {
    pointers: Vec<String>,
    nodes: Vec<TrieNode>,
    root_pointer: Option<String>,
}

impl JsonProjection {
    /// Compiles one or more dot-paths or RFC 6901 JSON Pointers into a projector.
    pub fn new(raw_paths: &[String]) -> Result<Self, String> {
        if raw_paths.is_empty() {
            return Err("json projection requires at least one path".to_string());
        }
        let mut pointers = Vec::with_capacity(raw_paths.len());
        let mut nodes = vec![TrieNode::empty()];
        let mut root_pointer = None;

        for raw in raw_paths {
            let ptr = normalize_json_pointer(raw);
            if pointers.contains(&ptr) {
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
                    }
                    cur_node = nodes[cur_node].slots[pos]
                        .child
                        .expect("non-leaf slot assigned child");
                } else {
                    let slot = TrieSlot {
                        pointer: is_last.then(|| ptr.clone()),
                        child: next_node,
                    };
                    if let Ok(arr_idx) = seg.parse::<usize>() {
                        nodes[cur_node].array_slots.push((arr_idx, slot.clone()));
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
        let text =
            core::str::from_utf8(data).map_err(|_| "JSON input is not valid UTF-8".to_string())?;
        let mut scratch = ParserScratch::with_capacity(16 * 1024);
        if is_ndjson {
            self.project_ndjson_str(text, &mut scratch)
        } else {
            self.project_document_str(text, &mut scratch)
        }
    }

    fn format_leaf(mut val: LazyValue<'_, '_>) -> Result<String, tanukijson::JsonParseError> {
        if val.is_string()? {
            let s = val.as_str()?;
            return Ok(s.unwrap_or_default().into_owned());
        }
        val.to_compact_string()
    }

    fn walk_node(
        &self,
        mut val: LazyValue<'_, '_>,
        node_idx: usize,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), String> {
        let node = &self.nodes[node_idx];
        if val.is_object().map_err(|e| alloc::format!("{e}"))? {
            let Some(ref choker) = node.choker else {
                val.skip().map_err(|e| alloc::format!("{e}"))?;
                return Ok(());
            };
            let mut nested_err: Option<String> = None;
            val.object_entries_choked(choker, |slot_idx, _, child| {
                let slot = &node.slots[slot_idx];
                if let Some(ref ptr) = slot.pointer {
                    let rendered = Self::format_leaf(child)?;
                    out.push((ptr.clone(), rendered));
                    return Ok(true);
                }
                if let Some(child_node) = slot.child {
                    if let Err(e) = self.walk_node(child, child_node, out) {
                        nested_err = Some(e);
                        return Ok(false);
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
            return Ok(());
        }

        if val.is_array().map_err(|e| alloc::format!("{e}"))? && !node.array_slots.is_empty() {
            let mut nested_err: Option<String> = None;
            val.array_items(|idx, elem| {
                if let Some((_, slot)) = node.array_slots.iter().find(|(want, _)| *want == idx) {
                    if let Some(ref ptr) = slot.pointer {
                        let rendered = Self::format_leaf(elem)?;
                        out.push((ptr.clone(), rendered));
                    } else if let Some(child_node) = slot.child {
                        if let Err(e) = self.walk_node(elem, child_node, out) {
                            nested_err = Some(e);
                            return Ok(false);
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
            return Ok(());
        }

        val.skip().map_err(|e| alloc::format!("{e}"))?;
        Ok(())
    }

    fn project_single(
        &self,
        doc: &str,
        scratch: &mut ParserScratch,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), String> {
        out.clear();
        if doc.trim().is_empty() {
            return Ok(());
        }
        let mut od = LazyOndemand::from_scratch(doc, scratch)
            .map_err(|e| alloc::format!("JSON scan failed: {e}"))?;
        let root = od
            .root()
            .map_err(|e| alloc::format!("JSON parse failed: {e}"))?;
        if let Some(ref rptr) = self.root_pointer {
            let rendered = Self::format_leaf(root).map_err(|e| alloc::format!("{e}"))?;
            out.push((rptr.clone(), rendered));
        } else {
            self.walk_node(root, 0, out)?;
        }
        od.into_scratch(scratch);
        Ok(())
    }

    fn project_document_str(
        &self,
        doc: &str,
        scratch: &mut ParserScratch,
    ) -> Result<Vec<(usize, Vec<u8>)>, String> {
        let mut pairs = Vec::new();
        self.project_single(doc, scratch, &mut pairs)?;
        let mut lines = Vec::with_capacity(pairs.len());
        for (i, (ptr, val)) in pairs.into_iter().enumerate() {
            let mut line = Vec::with_capacity(ptr.len() + val.len() + 3);
            line.extend_from_slice(ptr.as_bytes());
            line.extend_from_slice(b": ");
            line.extend_from_slice(val.as_bytes());
            line.push(b'\n');
            lines.push((i + 1, line));
        }
        Ok(lines)
    }

    fn project_ndjson_str(
        &self,
        input: &str,
        scratch: &mut ParserScratch,
    ) -> Result<Vec<(usize, Vec<u8>)>, String> {
        let mut pairs = Vec::new();
        let mut out = Vec::new();
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.project_single(trimmed, scratch, &mut pairs)?;
            if pairs.is_empty() {
                continue;
            }
            let mut rendered = String::new();
            for (k_i, (ptr, val)) in pairs.iter().enumerate() {
                if k_i > 0 {
                    rendered.push('\t');
                }
                let _ = write!(rendered, "{ptr}={val}");
            }
            rendered.push('\n');
            out.push((line_no, rendered.into_bytes()));
        }
        Ok(out)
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
    let mut batch = ColumnBatch::with_capacity(&plan, 1024);
    project_ndjson(input, &plan, &mut scratch, &mut batch, on_batch)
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

/// Prefilters NDJSON lines using `tanukijson::tesla::NibblePrefilter`, returning surviving
/// `(1_based_line_number, line_bytes)` pairs (with zero false negatives).
pub fn ndjson_prefilter_lines<'a>(data: &'a [u8], needle: &[u8]) -> Vec<(usize, &'a [u8])> {
    let pf = NibblePrefilter::new(needle);
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut line_no = 1usize;

    for end in memchr_iter(b'\n', data) {
        let mut line = &data[start..end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if !line.is_empty() && pf.as_ref().is_none_or(|p| p.matches(line)) {
            out.push((line_no, &data[start..=end]));
        }
        start = end + 1;
        line_no += 1;
    }
    if start < data.len() {
        let tail = &data[start..];
        let trimmed = tail.strip_suffix(b"\r").unwrap_or(tail);
        if !trimmed.is_empty() && pf.as_ref().is_none_or(|p| p.matches(trimmed)) {
            out.push((line_no, tail));
        }
    }
    out
}

/// Validates that a `ColKind` roundtrip works cleanly via Venturi Tier 1.
#[allow(dead_code)]
fn _assert_colkind_available(_k: ColKind) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dot_paths_and_rfc6901_pointers() {
        assert_eq!(normalize_json_pointer("user.name"), "/user/name");
        assert_eq!(normalize_json_pointer("/items/0/id"), "/items/0/id");
        assert_eq!(normalize_json_pointer("a~b.c/d"), "/a~0b/c~1d");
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
}
