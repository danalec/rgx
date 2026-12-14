// SPDX-License-Identifier: Apache-2.0

//! Format-aware semantic section detection, token-budget estimation, relevance
//! scoring, and structural `--outline` summaries (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

#[cfg(feature = "std")]
#[inline]
fn push_json_escaped(out: &mut String, s: &str) {
    let _ = crate::tanukijson::write_escaped(out, s);
}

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
            collect_fallback_structure(u.via, &u.bytes, &mut sections);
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
}
