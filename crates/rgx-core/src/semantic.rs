// SPDX-License-Identifier: Apache-2.0

//! Format-aware semantic section detection, token-budget estimation, relevance
//! scoring, and structural `--outline` summaries (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

#[cfg(not(feature = "std"))]
fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}
use crate::{Field, Found};

const MAX_SECTIONS: usize = 16_384;
const MAX_OUTLINE_ITEMS: usize = 64;
const MAX_CONTAINER_MEMBERS: usize = 100;

/// A logical boundary inside an extracted or raw text buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// Byte offset where this section starts in the unit buffer.
    pub start: usize,
    /// Byte offset where this section ends (exclusive).
    pub end: usize,
    /// 1-based line number of `start`.
    pub line: u64,
    /// Human- and agent-readable label (`page=3`, `section=Sheet1`, `table=users`, ...).
    pub label: String,
}

/// Fast `#![no_std]` token-count estimate (~4 bytes per LLM token).
#[inline]
pub fn estimate_tokens(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        0
    } else {
        bytes.len().div_ceil(4)
    }
}

/// Relevance score for ranking candidate chunks / search hits within a token budget.
#[inline]
pub fn score_chunk(match_count: usize, bytes_len: usize, section_match: bool) -> f64 {
    let matches = match_count.max(1) as f64;
    let density = 1.0 + 200.0 / (bytes_len.max(1) as f64 + 200.0);
    let bonus = if section_match { 1.5 } else { 0.0 };
    matches * density + bonus
}

/// Locate the semantic section covering byte `offset`, if any.
pub fn section_for_offset(sections: &[Section], offset: usize) -> Option<&Section> {
    if sections.is_empty() {
        return None;
    }
    let idx = sections.partition_point(|s| s.start <= offset);
    if idx == 0 {
        return None;
    }
    let sec = &sections[idx - 1];
    (offset >= sec.start && offset < sec.end).then_some(sec)
}

/// Scan `data` once and return contiguous semantic sections for adapter `via`.
pub fn find_sections(via: &str, data: &[u8]) -> Vec<Section> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut markers: Vec<(usize, u64, String)> = Vec::new();
    let mut line_num: u64 = 1;
    let mut line_start = 0usize;
    let mut in_fence = false;
    let mut msg_seq = 0usize;

    while line_start < data.len() && markers.len() < MAX_SECTIONS {
        let line_end = crate::memchr::memchr(b'\n', &data[line_start..])
            .map(|p| line_start + p)
            .unwrap_or(data.len());
        let raw_line = &data[line_start..line_end];

        // PDF form-feed breaks may appear mid-line or as standalone separators.
        if via == "pdf" && raw_line.contains(&0x0c) {
            let trimmed = trim_ascii_slice(raw_line);
            if trimmed == [0x0c] {
                msg_seq += 1;
                markers.push((line_start, line_num, format!("page={msg_seq}")));
                line_start = if line_end < data.len() {
                    line_end + 1
                } else {
                    data.len()
                };
                line_num += 1;
                continue;
            }
        }

        if let Ok(line_str) = core::str::from_utf8(raw_line) {
            let trimmed = line_str.trim();
            if matches!(via, "raw" | "markup")
                && (trimmed.starts_with("```") || trimmed.starts_with("~~~"))
            {
                in_fence = !in_fence;
            }
            if !in_fence && let Some(label) = detect_marker(via, trimmed) {
                markers.push((line_start, line_num, label));
            }
        }

        line_start = if line_end < data.len() {
            line_end + 1
        } else {
            data.len()
        };
        line_num += 1;
    }

    if markers.is_empty() {
        return Vec::new();
    }

    let mut sections = Vec::with_capacity(markers.len());
    for i in 0..markers.len() {
        let (start, line, ref label) = markers[i];
        let end = markers
            .get(i + 1)
            .map(|(next_s, _, _)| *next_s)
            .unwrap_or(data.len());
        if end > start {
            sections.push(Section {
                start,
                end,
                line,
                label: label.clone(),
            });
        }
    }
    sections
}

fn trim_ascii_slice(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn detect_marker(via: &str, trimmed: &str) -> Option<String> {
    if trimmed.is_empty() {
        return None;
    }
    match via {
        "pdf" => {
            if let Some(rest) = trimmed.strip_prefix("Page ")
                && let Some(num) = rest.strip_suffix(':')
                && !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(format!("page={num}"));
            }
            None
        }
        "office" | "xls" | "ppt" | "visio" => {
            if let Some(inner) = trimmed
                .strip_prefix("=== ")
                .and_then(|s| s.strip_suffix(" ==="))
                && !inner.is_empty()
            {
                return Some(format!("section={inner}"));
            }
            None
        }
        "mbox" | "eml" | "emlx" | "msg" | "pst" | "mmdf" => {
            if let Some(rest) = trimmed.strip_prefix("--- message-")
                && let Some(num) = rest.strip_suffix(".eml ---")
            {
                return Some(format!("message={num}"));
            }
            if let Some(sender) = trimmed.strip_prefix("From: ") {
                let sender = sender.trim();
                if !sender.is_empty() && sender.len() <= 160 {
                    return Some(format!("from={}", cap_text(sender, 80)));
                }
            }
            None
        }
        "sqlite" | "duckdb" | "mdb" | "dbf" | "parquet" | "arrow" | "firebird" => {
            if let Some(tbl) = trimmed
                .strip_prefix("-- table: ")
                .and_then(|s| s.strip_suffix(" --"))
                && !tbl.is_empty()
            {
                return Some(format!("table={tbl}"));
            }
            None
        }
        "evtx" => {
            if let Some(rest) = trimmed.strip_prefix("record ")
                && let Some((id, _)) = rest.split_once(':')
                && !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(format!("record={id}"));
            }
            None
        }
        "journal" => {
            if let Some(rest) = trimmed.strip_prefix("entry ")
                && let Some((seq, _)) = rest.split_once(' ')
                && !seq.is_empty()
                && seq.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(format!("entry={seq}"));
            }
            None
        }
        "onnx" | "tflite" | "coreml" => {
            if let Some(g) = trimmed.strip_prefix("graph: ") {
                return Some(format!("graph={}", cap_text(g.trim(), 80)));
            }
            if let Some(sg) = trimmed
                .strip_prefix("subgraph ")
                .and_then(|s| s.split(':').next())
            {
                return Some(format!("subgraph={}", cap_text(sg.trim(), 80)));
            }
            if let Some(fn_part) = trimmed
                .strip_prefix("function ")
                .and_then(|s| s.split(':').next())
            {
                return Some(format!("function={}", cap_text(fn_part.trim(), 80)));
            }
            if trimmed.starts_with("mlprogram:") {
                return Some(String::from("mlprogram"));
            }
            None
        }
        "raw" | "markup" => {
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=3).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                let title = trimmed[hashes + 1..].trim();
                if !title.is_empty() {
                    return Some(format!("heading={}", cap_text(title, 80)));
                }
            }
            None
        }
        _ => None,
    }
}

fn cap_text(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        String::from(s)
    } else {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}

/// Compact structural map of a file (`--outline` / MCP `outline`).
#[derive(Clone, Debug)]
pub struct Outline {
    pub path: String,
    pub size: usize,
    pub adapters: Vec<&'static str>,
    pub unit_count: usize,
    pub summary_facts: Vec<(String, String)>,
    pub sections: Vec<String>,
}

impl Outline {
    /// Render the outline as compact, grep-friendly text.
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "Outline: {} ({} bytes)\nAdapters: {} (units: {})\n",
            self.path,
            self.size,
            self.adapters.join(", "),
            self.unit_count
        );
        if !self.summary_facts.is_empty() {
            out.push_str("\nMetadata:\n");
            for (k, v) in &self.summary_facts {
                let _ = writeln!(out, "  {k}: {v}");
            }
        }
        out.push_str("\nStructure:\n");
        if self.sections.is_empty() {
            out.push_str("  (no explicit structural markers)\n");
        } else {
            for item in &self.sections {
                let _ = writeln!(out, "  {item}");
            }
        }
        out
    }

    /// Render the outline as single-object JSON.
    #[cfg(feature = "std")]
    pub fn render_json(&self) -> String {
        crate::tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_str("path", &self.path)
                    .field_u64("size", self.size as u64)
                    .field_u64("unit_count", self.unit_count as u64)
                    .field_array("adapters", |w| {
                        for a in &self.adapters {
                            w.value_str(a);
                        }
                    })
                    .field_array("facts", |w| {
                        for (k, v) in &self.summary_facts {
                            w.object(|w| {
                                w.field_str("name", k).field_str("value", v);
                            });
                        }
                    })
                    .field_array("sections", |w| {
                        for s in &self.sections {
                            w.value_str(s);
                        }
                    });
            });
        })
    }

    /// Render the outline as single-object JSON (`#![no_std]` fallback).
    #[cfg(not(feature = "std"))]
    pub fn render_json(&self) -> String {
        let mut out = String::from("{\"path\":\"");
        push_json_escaped(&mut out, &self.path);
        let _ = write!(
            out,
            "\",\"size\":{},\"unit_count\":{},\"adapters\":[",
            self.size, self.unit_count
        );
        for (i, a) in self.adapters.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            push_json_escaped(&mut out, a);
            out.push('"');
        }
        out.push_str("],\"facts\":[");
        for (i, (k, v)) in self.summary_facts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":\"");
            push_json_escaped(&mut out, k);
            out.push_str("\",\"value\":\"");
            push_json_escaped(&mut out, v);
            out.push_str("\"}");
        }
        out.push_str("],\"sections\":[");
        for (i, s) in self.sections.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            push_json_escaped(&mut out, s);
            out.push('"');
        }
        out.push_str("]}");
        out
    }
}

/// Build a structural TOC / outline for `path` from its extracted `units` and `facts`.
pub fn build_outline(path: &str, size: usize, units: &[Found], facts: &[Field]) -> Outline {
    let mut adapters: Vec<&'static str> = Vec::new();
    for u in units {
        if !adapters.contains(&u.via) {
            adapters.push(u.via);
        }
    }
    if adapters.is_empty() {
        adapters.push("raw");
    }

    let mut summary_facts: Vec<(String, String)> = Vec::new();
    for f in facts {
        if f.name == "path" || f.name == "ext" {
            continue;
        }
        if summary_facts.len() >= 32 {
            break;
        }
        summary_facts.push((f.name.clone(), cap_text(&f.value, 160)));
    }

    let mut sections: Vec<String> = Vec::new();
    if units.len() > 1 {
        for (idx, u) in units.iter().enumerate() {
            if idx >= MAX_CONTAINER_MEMBERS {
                sections.push(format!("... (+{} more units)", units.len() - idx));
                break;
            }
            sections.push(format!(
                "{} (via {}, {} bytes)",
                u.path,
                u.via,
                u.bytes.len()
            ));
        }
    } else if let Some(u) = units.first() {
        let secs = find_sections(u.via, &u.bytes);
        if !secs.is_empty() {
            for sec in secs.iter().take(MAX_OUTLINE_ITEMS) {
                let snippet = first_preview_line(&u.bytes[sec.start..sec.end]);
                if snippet.is_empty() {
                    sections.push(format!("L{}: [{}]", sec.line, sec.label));
                } else {
                    sections.push(format!("L{}: [{}] {}", sec.line, sec.label, snippet));
                }
            }
            if secs.len() > MAX_OUTLINE_ITEMS {
                sections.push(format!(
                    "... (+{} more sections)",
                    secs.len() - MAX_OUTLINE_ITEMS
                ));
            }
        } else {
            #[cfg(feature = "std")]
            if u.via == "raw" {
                collect_json_outline(path, &u.bytes, &mut sections);
            }
            if sections.is_empty() {
                collect_fallback_structure(u.via, &u.bytes, &mut sections);
            }
        }
    }

    Outline {
        path: String::from(path),
        size,
        adapters,
        unit_count: units.len(),
        summary_facts,
        sections,
    }
}

fn first_preview_line(slice: &[u8]) -> String {
    let text = String::from_utf8_lossy(&slice[..slice.len().min(1024)]);
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Skip the boundary header line itself when a content line follows.
        if idx == 0
            && (t.starts_with("Page ")
                || t.starts_with("=== ")
                || t.starts_with("-- table:")
                || t.starts_with("--- message-")
                || t.starts_with('#'))
        {
            continue;
        }
        return cap_text(t, 100);
    }
    String::new()
}

fn collect_fallback_structure(via: &str, bytes: &[u8], out: &mut Vec<String>) {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return;
    };
    for (idx, line) in text.lines().enumerate() {
        if out.len() >= MAX_OUTLINE_ITEMS {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let interesting = match via {
            "onnx" | "tflite" | "coreml" | "sentencepiece" => {
                t.starts_with("input ")
                    || t.starts_with("output ")
                    || t.starts_with("ops:")
                    || t.starts_with("topology:")
                    || t.starts_with("tensor ")
                    || t.starts_with("signature ")
                    || t.starts_with("model_type:")
                    || t.starts_with("vocab_size:")
            }
            "class" | "pyc" => {
                t.starts_with("class:")
                    || t.starts_with("module:")
                    || t.starts_with("method ")
                    || t.starts_with("field ")
                    || t.starts_with("record component:")
                    || t.starts_with("filename:")
                    || t.starts_with("qualname:")
                    || t.starts_with("code:")
            }
            "flatgeobuf" | "cbor" | "msgpack" | "sqlite" | "duckdb" | "parquet" => {
                t.starts_with("column ")
                    || t.starts_with("schema:")
                    || t.starts_with("name:")
                    || t.starts_with("crs:")
                    || !t.contains('.')
            }
            "usd" | "pcap" => !t.is_empty(),
            _ => is_code_declaration(t),
        };
        if interesting {
            out.push(format!("L{}: {}", idx + 1, cap_text(t, 120)));
        }
    }
}

fn is_code_declaration(t: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "pub fn ",
        "pub async fn ",
        "fn ",
        "async fn ",
        "pub struct ",
        "struct ",
        "pub enum ",
        "enum ",
        "pub trait ",
        "trait ",
        "impl ",
        "impl<",
        "class ",
        "def ",
        "async def ",
        "function ",
        "export function ",
        "export class ",
        "func ",
        "type ",
        "interface ",
    ];
    PREFIXES.iter().any(|p| t.starts_with(p))
}

#[cfg(feature = "std")]
#[inline]
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(feature = "std")]
#[inline]
fn json_kind_name(first_byte: u8) -> &'static str {
    match first_byte {
        b'{' => "object",
        b'[' => "array",
        b'"' => "string",
        b't' | b'f' => "bool",
        b'n' => "null",
        b'-' | b'0'..=b'9' => "number",
        _ => "value",
    }
}

#[cfg(feature = "std")]
struct SchemaKeyStat {
    name: String,
    kind: &'static str,
    count: u64,
}

#[cfg(feature = "std")]
fn intern_schema_key(
    key: &str,
    kind: &'static str,
    epoch_hi: u64,
    table: &mut [u64],
    stats: &mut Vec<SchemaKeyStat>,
    seen_in_rec: &mut crate::bpath_prim::GenStamp,
) {
    let mask = table.len() - 1;
    let mut slot = (fnv1a64(key.as_bytes()) as usize) & mask;
    let key_id = loop {
        let entry = table[slot];
        if (entry & 0xFFFF_FFFF_0000_0000) != epoch_hi {
            if stats.len() * 2 >= table.len() {
                return;
            }
            let id = stats.len();
            stats.push(SchemaKeyStat {
                name: String::from(key),
                kind,
                count: 0,
            });
            table[slot] = epoch_hi | ((id as u64) + 1);
            break id;
        }
        let id = ((entry as u32) - 1) as usize;
        if stats[id].name == key {
            if stats[id].kind == "null" && kind != "null" {
                stats[id].kind = kind;
            }
            break id;
        }
        slot = (slot + 1) & mask;
    };
    if !seen_in_rec.mark_and_check(key_id) {
        stats[key_id].count += 1;
    }
}

#[cfg(feature = "std")]
fn emit_ranked_schema_keys(
    prefix: &str,
    sampled: usize,
    stats: &[SchemaKeyStat],
    max_keys: usize,
    out: &mut Vec<String>,
) {
    let mut heap: crate::bpath_prim::Heap4<usize> =
        crate::bpath_prim::Heap4::with_capacity(max_keys);
    for (idx, st) in stats.iter().enumerate() {
        heap.push_top_k_with_tie(max_keys, st.count, idx, |a, b| {
            stats[a].name > stats[b].name
        });
    }
    let mut ranked = Vec::with_capacity(heap.len());
    while let Some((_, idx)) = heap.pop_with_tie(|a, b| stats[a].name > stats[b].name) {
        ranked.push(idx);
    }
    ranked.reverse();
    for idx in ranked {
        let st = &stats[idx];
        out.push(format!(
            "{prefix}{}: {} ({}/{sampled})",
            st.name, st.kind, st.count
        ));
    }
}

#[cfg(feature = "std")]
fn collect_json_outline(path: &str, bytes: &[u8], out: &mut Vec<String>) {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let is_ndjson = ext.eq_ignore_ascii_case("jsonl") || ext.eq_ignore_ascii_case("ndjson");
    let is_jsonc = ext.eq_ignore_ascii_case("jsonc");
    let is_json = ext.eq_ignore_ascii_case("json") || is_jsonc;
    if !is_json && !is_ndjson {
        return;
    }

    if is_ndjson {
        const MAX_SAMPLE_RECORDS: usize = 512;
        const TABLE_CAP: usize = 2048;
        let mut scratch = crate::tanukijson::ParserScratch::with_capacity(4096);
        let mut pos_table = crate::bpath_prim::GenPosTable::default();
        let (epoch_hi, table) = pos_table.begin(TABLE_CAP);
        let mut stats: Vec<SchemaKeyStat> = Vec::new();
        let mut seen_in_rec = crate::bpath_prim::GenStamp::with_capacity(128);
        let mut key_buf = Vec::with_capacity(64);
        let mut total_records = 0usize;
        let mut sampled_records = 0usize;

        let mut start = 0usize;
        while start < bytes.len() {
            let end = crate::memchr::memchr(b'\n', &bytes[start..])
                .map(|p| start + p)
                .unwrap_or(bytes.len());
            let line = trim_ascii_slice(&bytes[start..end]);
            start = end.saturating_add(1);
            if line.is_empty() {
                continue;
            }
            total_records += 1;
            if sampled_records < MAX_SAMPLE_RECORDS {
                seen_in_rec.clear();
                let ok = crate::tanukijson::TokenOndemand::with_bytes_scratch(
                    line,
                    &mut scratch,
                    |od| {
                        let root = od.root()?;
                        if root.peek_byte()? == b'{' {
                            let mut obj = root.object()?;
                            while let Some((k, v)) = obj.next_field_in(&mut key_buf)? {
                                let kind = json_kind_name(v.peek_byte()?);
                                intern_schema_key(
                                    k,
                                    kind,
                                    epoch_hi,
                                    table,
                                    &mut stats,
                                    &mut seen_in_rec,
                                );
                            }
                        }
                        Ok(())
                    },
                )
                .is_ok();
                if ok {
                    sampled_records += 1;
                }
            }
        }
        if total_records > 0 && sampled_records > 0 {
            out.push(format!(
                "NDJSON stream: {total_records} records ({} distinct top-level keys across {sampled_records} sampled)",
                stats.len()
            ));
            emit_ranked_schema_keys(
                "key /",
                sampled_records,
                &stats,
                MAX_OUTLINE_ITEMS.saturating_sub(1),
                out,
            );
        }
        return;
    }

    let mut scratch =
        crate::tanukijson::ParserScratch::with_capacity(bytes.len().clamp(256, 32 * 1024));
    let mut parse_doc = |doc_bytes: &[u8], out: &mut Vec<String>| -> bool {
        let mut local = Vec::new();
        let res =
            crate::tanukijson::TokenOndemand::with_bytes_scratch(doc_bytes, &mut scratch, |od| {
                let root = od.root()?;
                match root.peek_byte()? {
                    b'{' => {
                        let mut obj = root.object()?;
                        let mut key_buf = Vec::with_capacity(64);
                        let mut sub_buf = Vec::with_capacity(64);
                        let mut str_buf = Vec::with_capacity(64);
                        let mut total_keys = 0usize;
                        while let Some((k, v)) = obj.next_field_in(&mut key_buf)? {
                            total_keys += 1;
                            if local.len() >= MAX_OUTLINE_ITEMS {
                                continue;
                            }
                            let key_owned = String::from(k);
                            let summary = match v.peek_byte()? {
                                b'{' => {
                                    let mut sub = v.object()?;
                                    let mut n = 0usize;
                                    while sub.next_field_in(&mut sub_buf)?.is_some() {
                                        n += 1;
                                    }
                                    format!("object ({n} keys)")
                                }
                                b'[' => {
                                    let mut arr = v.array()?;
                                    let mut n = 0usize;
                                    while arr.skip_next()? {
                                        n += 1;
                                    }
                                    format!("array ({n} items)")
                                }
                                b'"' => {
                                    let preview = v
                                        .as_str_in(&mut str_buf)?
                                        .map(|s| cap_text(s, 48))
                                        .unwrap_or_default();
                                    format!("string ({preview:?})")
                                }
                                b't' | b'f' => {
                                    let raw = v.raw_slice()?;
                                    format!("bool ({raw})")
                                }
                                b'n' => {
                                    let _ = v.raw_slice()?;
                                    String::from("null")
                                }
                                b'-' | b'0'..=b'9' => {
                                    let raw = cap_text(v.raw_slice()?, 32);
                                    format!("number ({raw})")
                                }
                                _ => String::from("value"),
                            };
                            local.push(format!("/{key_owned}: {summary}"));
                        }
                        if total_keys > MAX_OUTLINE_ITEMS {
                            if local.len() == MAX_OUTLINE_ITEMS {
                                local.pop();
                            }
                            local.push(format!(
                                "... (+{} more top-level keys)",
                                total_keys - local.len()
                            ));
                        }
                    }
                    b'[' => {
                        let mut arr = root.array()?;
                        let mut pos_table = crate::bpath_prim::GenPosTable::default();
                        let (epoch_hi, table) = pos_table.begin(1024);
                        let mut stats: Vec<SchemaKeyStat> = Vec::new();
                        let mut seen_in_rec = crate::bpath_prim::GenStamp::with_capacity(64);
                        let mut key_buf = Vec::with_capacity(64);
                        let mut count = 0usize;
                        let mut sampled_objs = 0usize;
                        while let Some(elem) = arr.next_value()? {
                            count += 1;
                            if sampled_objs < 256 && elem.peek_byte()? == b'{' {
                                seen_in_rec.clear();
                                let mut obj = elem.object()?;
                                while let Some((k, v)) = obj.next_field_in(&mut key_buf)? {
                                    let kind = json_kind_name(v.peek_byte()?);
                                    intern_schema_key(
                                        k,
                                        kind,
                                        epoch_hi,
                                        table,
                                        &mut stats,
                                        &mut seen_in_rec,
                                    );
                                }
                                sampled_objs += 1;
                            }
                        }
                        local.push(format!("root array: {count} items"));
                        if sampled_objs > 0 && !stats.is_empty() {
                            emit_ranked_schema_keys(
                                "[*].",
                                sampled_objs,
                                &stats,
                                MAX_OUTLINE_ITEMS.saturating_sub(1),
                                &mut local,
                            );
                        }
                    }
                    _ => {
                        root.skip();
                    }
                }
                od.finish()
            });
        if res.is_ok() && !local.is_empty() {
            *out = local;
            true
        } else {
            false
        }
    };

    if !is_jsonc && parse_doc(bytes, out) {
        return;
    }
    if is_jsonc
        || bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || crate::memchr::memchr(b'/', bytes).is_some()
        || crate::memchr::memchr(b',', bytes).is_some()
    {
        let mut clean = bytes.to_vec();
        if crate::tanukijson::strip_jsonc_in_place(&mut clean).is_ok() {
            let _ = parse_doc(&clean, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_pdf_office_mail_sqlite_evtx_journal_and_markdown_sections() {
        let pdf = b"Page 1:\nIntro line\n\nPage 2:\nSecond page match\n";
        let psec = find_sections("pdf", pdf);
        assert_eq!(psec.len(), 2);
        assert_eq!(psec[0].label, "page=1");
        assert_eq!(psec[1].label, "page=2");
        assert_eq!(section_for_offset(&psec, 25).unwrap().label, "page=2");

        let xls = b"=== Revenue ===\nA1: 100\n=== Costs ===\nA1: 40\n";
        let osec = find_sections("office", xls);
        assert_eq!(osec.len(), 2);
        assert_eq!(osec[0].label, "section=Revenue");
        assert_eq!(osec[1].label, "section=Costs");

        let evtx = b"record 10: <Event> First\nrecord 11: <Event> Second\n";
        let esec = find_sections("evtx", evtx);
        assert_eq!(esec.len(), 2);
        assert_eq!(esec[0].label, "record=10");
        assert_eq!(esec[1].label, "record=11");

        let md = b"# Title\nbody\n```\n# not a heading\n```\n## Details\ntext\n";
        let msec = find_sections("raw", md);
        assert_eq!(msec.len(), 2);
        assert_eq!(msec[0].label, "heading=Title");
        assert_eq!(msec[1].label, "heading=Details");
    }

    #[test]
    fn estimates_tokens_scores_and_builds_outline() {
        assert_eq!(estimate_tokens(b""), 0);
        assert_eq!(estimate_tokens(b"abcd"), 1);
        assert_eq!(estimate_tokens(b"abcde"), 2);
        assert!(score_chunk(3, 100, true) > score_chunk(1, 500, false));

        let units = vec![Found {
            path: "report.pdf".into(),
            via: "pdf",
            bytes: b"Page 1:\nExecutive summary\nPage 2:\nFinancial results\n".to_vec(),
        }];
        let facts = vec![Field::new("author", "ACME"), Field::new("path", "ignored")];
        let outline = build_outline("report.pdf", 4096, &units, &facts);
        let txt = outline.render_text();
        assert!(txt.contains("Adapters: pdf (units: 1)\n"), "{txt}");
        assert!(txt.contains("author: ACME\n"), "{txt}");
        assert!(txt.contains("L1: [page=1] Executive summary\n"), "{txt}");
        assert!(txt.contains("L3: [page=2] Financial results\n"), "{txt}");

        let json = outline.render_json();
        assert!(json.contains("\"path\":\"report.pdf\""), "{json}");
        #[cfg(feature = "std")]
        {
            let parsed = crate::tanukijson::parse(&json).unwrap();
            assert_eq!(
                parsed.root().get(&parsed, "path").unwrap().as_str(&parsed),
                Some("report.pdf")
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn builds_zero_dom_outline_for_json_jsonc_and_ndjson() {
        let jsonc_doc = br#"{
            // tsconfig-style comment
            "compilerOptions": { "target": "ES2022", "strict": true, },
            "include": ["src", "tests",],
            "version": 1,
        }"#;
        let units = vec![Found {
            path: "tsconfig.json".into(),
            via: "raw",
            bytes: jsonc_doc.to_vec(),
        }];
        let outline = build_outline("tsconfig.json", jsonc_doc.len(), &units, &[]);
        let txt = outline.render_text();
        assert!(txt.contains("/compilerOptions: object (2 keys)"), "{txt}");
        assert!(txt.contains("/include: array (2 items)"), "{txt}");
        assert!(txt.contains("/version: number (1)"), "{txt}");

        let ndjson = concat!(
            "{\"id\":1,\"event\":\"login\",\"ok\":true}\n",
            "{\"id\":2,\"event\":\"query\",\"latency\":12}\n",
            "{\"id\":3,\"event\":\"logout\"}\n",
        );
        let nd_units = vec![Found {
            path: "events.jsonl".into(),
            via: "raw",
            bytes: ndjson.as_bytes().to_vec(),
        }];
        let nd_outline = build_outline("events.jsonl", ndjson.len(), &nd_units, &[]);
        let nd_txt = nd_outline.render_text();
        assert!(nd_txt.contains("NDJSON stream: 3 records"), "{nd_txt}");
        assert!(nd_txt.contains("key /event: string (3/3)"), "{nd_txt}");
        assert!(nd_txt.contains("key /id: number (3/3)"), "{nd_txt}");
        assert!(nd_txt.contains("key /latency: number (1/3)"), "{nd_txt}");
    }
}
