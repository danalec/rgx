// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std]` + `alloc` Graphviz DOT / GV (`digraph` & `graph`) structural
//! renderer and topological analyzer backed by
//! `rgx_core::bpath_prim::{GenPosTable, analyze_directed_graph}`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::bpath_prim::{GenPosTable, analyze_directed_graph};
use rgx_core::{Adapter, Field, Outcome, Reach, Result, decline};

const MAX_DOT_NODES: usize = 32_768;
const MAX_DOT_EDGES: usize = 65_536;
const MAX_DOT_OUT_BYTES: usize = 8 << 20;

pub struct Dot;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    EdgeDir,
    EdgeUndir,
    Eq,
    Semi,
    Comma,
    Colon,
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+') || b >= 0x80
}

fn lex_dot(src: &str) -> Option<Vec<Tok>> {
    let b = src.as_bytes();
    let mut i = 0usize;
    // Skip optional UTF-8 BOM.
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        i = 3;
    }
    let mut toks = Vec::new();
    while i < b.len() && toks.len() < 262_144 {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // `//` line comment or `/* ... */` block comment.
        if c == b'/' && i + 1 < b.len() {
            if b[i + 1] == b'/' {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b[i + 1] == b'*' {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
                continue;
            }
        }
        // `#` line comment / preprocessor directive.
        if c == b'#' {
            i += 1;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Edge operators `->` and `--`.
        if c == b'-' && i + 1 < b.len() {
            if b[i + 1] == b'>' {
                toks.push(Tok::EdgeDir);
                i += 2;
                continue;
            }
            if b[i + 1] == b'-' {
                toks.push(Tok::EdgeUndir);
                i += 2;
                continue;
            }
        }
        match c {
            b'{' => {
                toks.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
                i += 1;
            }
            b'[' => {
                toks.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                toks.push(Tok::RBracket);
                i += 1;
            }
            b'=' => {
                toks.push(Tok::Eq);
                i += 1;
            }
            b';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b':' => {
                toks.push(Tok::Colon);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                while i < b.len() {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        match b[i + 1] {
                            b'n' | b'l' | b'r' => s.push(' '),
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            other => s.push(other as char),
                        }
                        i += 2;
                        continue;
                    }
                    if b[i] == b'"' {
                        i += 1;
                        break;
                    }
                    let ch = src[i..].chars().next()?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
                toks.push(Tok::Ident(s));
            }
            b'<' => {
                // HTML-like label `< ... >` with nested `<tag>` depth tracking.
                i += 1;
                let start = i;
                let mut depth = 1usize;
                let mut plain = String::new();
                let mut in_tag = false;
                while i < b.len() && depth > 0 {
                    if b[i] == b'<' {
                        depth += 1;
                        in_tag = true;
                        i += 1;
                    } else if b[i] == b'>' {
                        depth -= 1;
                        in_tag = false;
                        i += 1;
                    } else {
                        let ch = src[i..].chars().next()?;
                        if !in_tag {
                            plain.push(ch);
                        }
                        i += ch.len_utf8();
                    }
                }
                let trimmed = plain.trim();
                if !trimmed.is_empty() {
                    toks.push(Tok::Ident(String::from(trimmed)));
                } else {
                    let end = i.saturating_sub(1).max(start);
                    toks.push(Tok::Ident(String::from(src[start..end].trim())));
                }
            }
            _ if is_ident_byte(c) => {
                let start = i;
                while i < b.len() {
                    // Stop before `->` or `--` inside unspaced chains (`a->b`, `a--b`).
                    if b[i] == b'-' && i + 1 < b.len() && matches!(b[i + 1], b'>' | b'-') {
                        break;
                    }
                    if is_ident_byte(b[i]) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i > start {
                    toks.push(Tok::Ident(String::from(&src[start..i])));
                } else {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    Some(toks)
}

#[inline]
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

struct NodeEntry {
    name: String,
    label: Option<String>,
}

struct DotParsed {
    is_strict: bool,
    is_directed: bool,
    graph_name: String,
    nodes: Vec<NodeEntry>,
    edges: Vec<(u32, u32)>,
    edge_labels: Vec<(u32, u32, Option<String>)>,
}

fn intern_node(
    name: &str,
    epoch_hi: u64,
    table: &mut [u64],
    nodes: &mut Vec<NodeEntry>,
) -> Option<u32> {
    if name.is_empty() || nodes.len() >= MAX_DOT_NODES {
        return None;
    }
    let mask = table.len() - 1;
    let mut slot = (fnv1a64(name.as_bytes()) as usize) & mask;
    for _ in 0..table.len() {
        let entry = table[slot];
        if (entry & 0xFFFF_FFFF_0000_0000) != epoch_hi {
            let id = nodes.len() as u32;
            nodes.push(NodeEntry {
                name: String::from(name),
                label: None,
            });
            table[slot] = epoch_hi | (u64::from(id) + 1);
            return Some(id);
        }
        let id = (entry as u32) - 1;
        if nodes[id as usize].name == name {
            return Some(id);
        }
        slot = (slot + 1) & mask;
    }
    None
}

fn parse_attr_blocks(toks: &[Tok], pos: &mut usize) -> Option<String> {
    let mut label = None;
    while *pos < toks.len() && toks[*pos] == Tok::LBracket {
        *pos += 1;
        let mut depth = 1usize;
        while *pos < toks.len() && depth > 0 {
            match &toks[*pos] {
                Tok::LBracket => {
                    depth += 1;
                    *pos += 1;
                }
                Tok::RBracket => {
                    depth -= 1;
                    *pos += 1;
                }
                Tok::Ident(k)
                    if depth == 1
                        && (k.eq_ignore_ascii_case("label")
                            || k.eq_ignore_ascii_case("xlabel")) =>
                {
                    *pos += 1;
                    if *pos < toks.len() && toks[*pos] == Tok::Eq {
                        *pos += 1;
                        if let Some(Tok::Ident(val)) = toks.get(*pos) {
                            if !val.is_empty() {
                                label = Some(val.clone());
                            }
                            *pos += 1;
                        }
                    }
                }
                _ => {
                    *pos += 1;
                }
            }
        }
    }
    label
}

fn skip_port(toks: &[Tok], pos: &mut usize) {
    while *pos < toks.len() && toks[*pos] == Tok::Colon {
        *pos += 1;
        if matches!(toks.get(*pos), Some(Tok::Ident(_))) {
            *pos += 1;
        }
    }
}

fn parse_dot(data: &[u8]) -> Option<DotParsed> {
    if data.is_empty() || rgx_core::memchr::memchr(0, data).is_some() {
        return None;
    }
    let src = core::str::from_utf8(data).ok()?;
    let toks = lex_dot(src)?;
    if toks.len() < 3 {
        return None;
    }

    let mut pos = 0usize;
    let mut is_strict = false;
    if let Some(Tok::Ident(w)) = toks.get(pos)
        && w.eq_ignore_ascii_case("strict")
    {
        is_strict = true;
        pos += 1;
    }
    let is_directed = match toks.get(pos) {
        Some(Tok::Ident(w)) if w.eq_ignore_ascii_case("digraph") => true,
        Some(Tok::Ident(w)) if w.eq_ignore_ascii_case("graph") => false,
        _ => return None,
    };
    pos += 1;

    let mut graph_name = String::new();
    if let Some(Tok::Ident(name)) = toks.get(pos) {
        graph_name = name.clone();
        pos += 1;
    }
    if toks.get(pos) != Some(&Tok::LBrace) {
        return None;
    }
    pos += 1;

    let mut pos_tbl = GenPosTable::default();
    let (epoch_hi, table) = pos_tbl.begin(MAX_DOT_NODES * 2);
    let mut nodes: Vec<NodeEntry> = Vec::new();
    let mut edges: Vec<(u32, u32)> = Vec::new();
    let mut edge_labels: Vec<(u32, u32, Option<String>)> = Vec::new();

    let mut brace_depth = 1usize;
    while pos < toks.len() && brace_depth > 0 {
        match &toks[pos] {
            Tok::LBrace => {
                brace_depth += 1;
                pos += 1;
            }
            Tok::RBrace => {
                brace_depth -= 1;
                pos += 1;
            }
            Tok::Semi | Tok::Comma => {
                pos += 1;
            }
            Tok::Ident(kw) if kw.eq_ignore_ascii_case("subgraph") => {
                pos += 1;
                if matches!(toks.get(pos), Some(Tok::Ident(_))) {
                    pos += 1;
                }
            }
            Tok::Ident(kw)
                if (kw.eq_ignore_ascii_case("graph")
                    || kw.eq_ignore_ascii_case("node")
                    || kw.eq_ignore_ascii_case("edge"))
                    && matches!(toks.get(pos + 1), Some(Tok::LBracket)) =>
            {
                pos += 1;
                let _ = parse_attr_blocks(&toks, &mut pos);
            }
            Tok::Ident(first_name) => {
                let name0 = first_name.clone();
                pos += 1;
                // Graph-level attribute assignment `rankdir = LR`.
                if toks.get(pos) == Some(&Tok::Eq) {
                    pos += 1;
                    if pos < toks.len() {
                        pos += 1;
                    }
                    continue;
                }
                skip_port(&toks, &mut pos);

                // Edge chain `a -> b -> c [label="..."]` or `a -- b`.
                if matches!(toks.get(pos), Some(Tok::EdgeDir | Tok::EdgeUndir)) {
                    let mut chain: Vec<u32> = Vec::new();
                    if let Some(u) = intern_node(&name0, epoch_hi, table, &mut nodes) {
                        chain.push(u);
                    }
                    while matches!(toks.get(pos), Some(Tok::EdgeDir | Tok::EdgeUndir)) {
                        pos += 1;
                        if let Some(Tok::Ident(next_name)) = toks.get(pos) {
                            let n_owned = next_name.clone();
                            pos += 1;
                            skip_port(&toks, &mut pos);
                            if let Some(v) = intern_node(&n_owned, epoch_hi, table, &mut nodes) {
                                chain.push(v);
                            }
                        } else if toks.get(pos) == Some(&Tok::LBrace) {
                            // Edge to/from anonymous node group `{ b c }`.
                            pos += 1;
                            let mut grp_depth = 1usize;
                            while pos < toks.len() && grp_depth > 0 {
                                match &toks[pos] {
                                    Tok::LBrace => {
                                        grp_depth += 1;
                                        pos += 1;
                                    }
                                    Tok::RBrace => {
                                        grp_depth -= 1;
                                        pos += 1;
                                    }
                                    Tok::Ident(gn) if grp_depth == 1 => {
                                        let g_owned = gn.clone();
                                        pos += 1;
                                        skip_port(&toks, &mut pos);
                                        if let (Some(&prev), Some(v)) = (
                                            chain.last(),
                                            intern_node(&g_owned, epoch_hi, table, &mut nodes),
                                        ) && edges.len() < MAX_DOT_EDGES
                                        {
                                            edges.push((prev, v));
                                            edge_labels.push((prev, v, None));
                                        }
                                    }
                                    _ => {
                                        pos += 1;
                                    }
                                }
                            }
                        } else {
                            break;
                        }
                    }
                    let elabel = parse_attr_blocks(&toks, &mut pos);
                    for pair in chain.windows(2) {
                        if edges.len() < MAX_DOT_EDGES {
                            edges.push((pair[0], pair[1]));
                            edge_labels.push((pair[0], pair[1], elabel.clone()));
                        }
                    }
                } else {
                    let nlabel = parse_attr_blocks(&toks, &mut pos);
                    if let Some(id) = intern_node(&name0, epoch_hi, table, &mut nodes)
                        && let Some(lbl) = nlabel
                    {
                        nodes[id as usize].label = Some(lbl);
                    }
                }
            }
            _ => {
                pos += 1;
            }
        }
    }

    Some(DotParsed {
        is_strict,
        is_directed,
        graph_name,
        nodes,
        edges,
        edge_labels,
    })
}

impl Adapter for Dot {
    fn name(&self) -> &'static str {
        "dot"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["gv", "dot"]
    }

    fn reach(&self) -> Reach {
        Reach::Render
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(parsed) = parse_dot(data) else {
            decline!("dot: not a Graphviz DOT/GV graph");
        };
        let topo = analyze_directed_graph(parsed.nodes.len(), &parsed.edges, 5);
        let mut out = String::new();
        let strict_pfx = if parsed.is_strict { "strict " } else { "" };
        let kind = if parsed.is_directed {
            "digraph"
        } else {
            "graph"
        };
        let gname = if parsed.graph_name.is_empty() {
            "(anonymous)"
        } else {
            parsed.graph_name.as_str()
        };
        let _ = writeln!(
            out,
            "dot: {strict_pfx}{kind} {gname} (nodes={}, edges={})",
            parsed.nodes.len(),
            parsed.edges.len()
        );
        if parsed.is_directed {
            let _ = writeln!(
                out,
                "topology: components={} dag_depth={} cyclic={} max_fanout={} roots={} sinks={}",
                topo.components,
                topo.critical_depth,
                if topo.has_cycle { "yes" } else { "no" },
                topo.max_fanout,
                topo.roots,
                topo.sinks
            );
        } else {
            let _ = writeln!(
                out,
                "topology: components={} max_degree={}",
                topo.components, topo.max_fanout
            );
        }
        if !topo.top_hubs.is_empty() {
            out.push_str("hubs: ");
            for (i, (nid, deg)) in topo.top_hubs.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{} (deg={deg})", parsed.nodes[*nid].name);
            }
            out.push('\n');
        }
        for n in &parsed.nodes {
            if out.len() >= MAX_DOT_OUT_BYTES {
                break;
            }
            if let Some(ref lbl) = n.label {
                let _ = writeln!(out, "node {}: label={lbl}", n.name);
            } else {
                let _ = writeln!(out, "node {}", n.name);
            }
        }
        let arrow = if parsed.is_directed { "->" } else { "--" };
        for (u, v, lbl) in &parsed.edge_labels {
            if out.len() >= MAX_DOT_OUT_BYTES {
                break;
            }
            let uname = &parsed.nodes[*u as usize].name;
            let vname = &parsed.nodes[*v as usize].name;
            if let Some(l) = lbl {
                let _ = writeln!(out, "edge {uname} {arrow} {vname}: label={l}");
            } else {
                let _ = writeln!(out, "edge {uname} {arrow} {vname}");
            }
        }
        Ok(Outcome::Text(out.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(parsed) = parse_dot(data) else {
            return Vec::new();
        };
        let topo = analyze_directed_graph(parsed.nodes.len(), &parsed.edges, 1);
        let kind = if parsed.is_directed {
            "digraph"
        } else {
            "graph"
        };
        let mut out = Vec::with_capacity(7);
        out.push(Field::new("dot.kind", kind));
        out.push(Field::new("dot.nodes", &parsed.nodes.len().to_string()));
        out.push(Field::new("dot.edges", &parsed.edges.len().to_string()));
        out.push(Field::new("dot.components", &topo.components.to_string()));
        if parsed.is_directed {
            out.push(Field::new(
                "dot.dag_depth",
                &topo.critical_depth.to_string(),
            ));
            out.push(Field::new(
                "dot.cyclic",
                if topo.has_cycle { "true" } else { "false" },
            ));
        }
        if let Some((hub_idx, _)) = topo.top_hubs.first() {
            out.push(Field::new("dot.hub", &parsed.nodes[*hub_idx].name));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_parses_digraph_computes_bpath_dag_topology_and_declines_non_dot() {
        let gv = br#"
// Call graph
strict digraph Pipeline {
    rankdir = LR;
    parse [label="Stage 1 SIMD"];
    vault [label="Subtree Vault"];
    parse -> vault -> emit [label="fast"];
    parse -> fallback -> emit;
    isolated_node;
}
"#;
        let Outcome::Text(bytes) = Dot.extract(gv, "pipeline.gv").unwrap() else {
            panic!("expected Text");
        };
        let txt = String::from_utf8(bytes).unwrap();
        assert!(
            txt.contains("dot: strict digraph Pipeline (nodes=5, edges=4)"),
            "{txt}"
        );
        assert!(
            txt.contains(
                "topology: components=2 dag_depth=2 cyclic=no max_fanout=2 roots=2 sinks=2"
            ),
            "{txt}"
        );
        assert!(txt.contains("node parse: label=Stage 1 SIMD"), "{txt}");
        assert!(txt.contains("edge parse -> vault: label=fast"), "{txt}");

        let facts = Dot.facts(gv, "pipeline.gv");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "dot.kind" && f.value == "digraph"),
            "{facts:?}"
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "dot.dag_depth" && f.value == "2"),
            "{facts:?}"
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "dot.cyclic" && f.value == "false"),
            "{facts:?}"
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "dot.components" && f.value == "2"),
            "{facts:?}"
        );

        // Cyclic graph detection.
        let cyc = b"digraph G { a -> b -> c -> a; }";
        let cfacts = Dot.facts(cyc, "cyc.dot");
        assert!(
            cfacts
                .iter()
                .any(|f| f.name == "dot.cyclic" && f.value == "true"),
            "{cfacts:?}"
        );

        // Non-DOT plain text or binary MS Word template `.dot` declines cleanly.
        assert!(
            Dot.extract(b"Dear {{name}}, welcome!", "letter.dot")
                .is_err()
        );
        assert!(
            Dot.extract(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "word.dot")
                .is_err()
        );

        rgx_core::fuzzkit::assert_never_panics(
            vec![
                ("gv", gv.to_vec()),
                ("cyc", cyc.to_vec()),
                ("empty", vec![]),
            ],
            500,
            "dot",
            |d| {
                let _ = Dot.extract(d, "fuzz.gv");
                let _ = Dot.facts(d, "fuzz.gv");
            },
        );
    }
}
