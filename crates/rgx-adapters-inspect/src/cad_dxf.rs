// SPDX-License-Identifier: AGPL-3.0-only

//! AutoCAD DXF (`Reach::Render`) adapter.
//!
//! Pairs group codes with their values and joins entity types, layers, and XYZ coordinates onto searchable lines.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, NoStdFloat, Outcome, Reach, Result, bail, decline};

/// Maximum rendered output size.
const MAX_RENDER: usize = 64 << 20;

/// AutoCAD DXF renderer.
pub struct Dxf;

impl Adapter for Dxf {
    fn name(&self) -> &'static str {
        "dxf"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["dxf"]
    }

    fn reach(&self) -> Reach {
        Reach::Render
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_dxf(data)?.into_bytes()))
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
}

struct Pair {
    code: u16,
    value: String,
}

enum PairErr {
    End,
    NotACode(String),
    NoValue(u16),
}

enum Await {
    SectionName,
    TableType,
    BlockName,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Entity,
    Entry,
    Table,
    Block,
    Variable,
    Loose,
}

struct Item {
    kind: Kind,
    name: String,
    codes: Vec<(u16, String)>,
}

#[derive(Default)]
struct Stats {
    entities: usize,
    kinds: Vec<String>,
    layers: Vec<String>,
}

fn render_dxf(data: &[u8]) -> Result<String> {
    let raw = String::from_utf8_lossy(data);
    // A UTF-8 BOM is not part of the first group code.
    let src: &str = raw.strip_prefix('\u{feff}').unwrap_or(raw.as_ref());
    let lines: Vec<&str> = src.lines().collect();

    let mut body = String::new();
    let mut stats = Stats::default();
    let mut at = 0usize;
    let mut seen_section = false;
    let mut seen_eof = false;

    let mut section = String::new();
    let mut table = String::new();
    let mut item: Option<Item> = None;
    let mut await_: Option<Await> = None;

    loop {
        let pair = match next_pair(&lines, &mut at) {
            Ok(p) => p,
            Err(PairErr::End) => break,
            Err(PairErr::NotACode(line)) => {
                if seen_section || seen_eof {
                    bail!("dxf: {:?} is not a group code", line);
                }
                decline!("dxf: the file does not open with a group code");
            }
            Err(PairErr::NoValue(code)) => {
                if seen_section || seen_eof {
                    bail!("dxf: group code {code} has no value: the file is truncated");
                }
                decline!("dxf: the file does not open with a group code");
            }
        };

        if let Some(role) = await_.take() {
            match role {
                Await::SectionName => {
                    if pair.code != 2 {
                        bail!("dxf: a section is named by group code 2, not {}", pair.code);
                    }
                    section = pair.value.clone();
                    seen_section = true;
                    let _ = writeln!(body, "section: {section}");
                    continue;
                }
                Await::TableType => {
                    if pair.code != 2 {
                        bail!("dxf: a table is named by group code 2, not {}", pair.code);
                    }
                    table = pair.value.clone();
                    let _ = writeln!(body, "  table: {table}");
                    item = Some(Item {
                        kind: Kind::Table,
                        name: table.clone(),
                        codes: Vec::new(),
                    });
                    continue;
                }
                Await::BlockName => {
                    if pair.code != 2 {
                        bail!("dxf: a block is named by group code 2, not {}", pair.code);
                    }
                    let _ = writeln!(body, "block: {}", pair.value);
                    item = Some(Item {
                        kind: Kind::Block,
                        name: pair.value,
                        codes: Vec::new(),
                    });
                    continue;
                }
            }
        }

        if pair.code == 9 && section == "HEADER" {
            flush(&mut body, &mut item, &table, &mut stats);
            item = Some(Item {
                kind: Kind::Variable,
                name: pair.value.clone(),
                codes: Vec::new(),
            });
            continue;
        }

        if pair.code == 0 {
            flush(&mut body, &mut item, &table, &mut stats);
            match pair.value.as_str() {
                "SECTION" => {
                    await_ = Some(Await::SectionName);
                    continue;
                }
                "ENDSEC" => {
                    section.clear();
                    table.clear();
                    continue;
                }
                "EOF" => {
                    seen_eof = true;
                    break;
                }
                "TABLE" => {
                    await_ = Some(Await::TableType);
                    continue;
                }
                "ENDTAB" => {
                    table.clear();
                    continue;
                }
                "BLOCK" => {
                    await_ = Some(Await::BlockName);
                    continue;
                }
                "ENDBLK" => continue,
                "SEQEND" => continue,
                other => {
                    let kind = if section == "TABLES" {
                        Kind::Entry
                    } else {
                        Kind::Entity
                    };
                    item = Some(Item {
                        kind,
                        name: other.to_string(),
                        codes: Vec::new(),
                    });
                    continue;
                }
            }
        }

        if item.is_none() {
            item = Some(Item {
                kind: Kind::Loose,
                name: String::new(),
                codes: Vec::new(),
            });
        }
        if let Some(it) = item.as_mut() {
            it.codes.push((pair.code, pair.value));
        }
    }

    flush(&mut body, &mut item, &table, &mut stats);

    if !seen_eof {
        if seen_section {
            bail!("dxf: the file ends without 0/EOF");
        }
        decline!("dxf: no 0/SECTION and no 0/EOF");
    }

    Ok(finish(&summary(&stats), &body))
}

fn next_pair(lines: &[&str], at: &mut usize) -> Result<Pair, PairErr> {
    let Some(line) = lines.get(*at) else {
        return Err(PairErr::End);
    };
    *at += 1;
    let Some((code, end)) = group_code(line) else {
        return Err(PairErr::NotACode((*line).to_string()));
    };
    let rest = line[end..].trim();
    if !rest.is_empty() {
        return Ok(Pair {
            code,
            value: rest.to_string(),
        });
    }
    let Some(value) = lines.get(*at) else {
        return Err(PairErr::NoValue(code));
    };
    *at += 1;
    Ok(Pair {
        code,
        value: value.trim().to_string(),
    })
}

fn group_code(line: &str) -> Option<(u16, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start || i - start > 6 {
        return None;
    }
    let code = line[start..i].parse::<u16>().ok()?;
    Some((code, i))
}

fn flush(out: &mut String, item: &mut Option<Item>, table: &str, stats: &mut Stats) {
    let Some(it) = item.take() else {
        return;
    };
    match it.kind {
        Kind::Entity => {
            stats.entities += 1;
            push_unique(&mut stats.kinds, &it.name.to_lowercase());
            if let Some((_, layer)) = it.codes.iter().find(|(c, _)| *c == 8) {
                push_unique(&mut stats.layers, layer);
            }
            render_entity(out, &it.name, &it.codes);
        }
        Kind::Entry => {
            if table == "LAYER"
                && let Some((_, name)) = it.codes.iter().find(|(c, _)| *c == 2)
            {
                push_unique(&mut stats.layers, name);
            }
            render_entry(out, &it.codes);
        }
        Kind::Table => render_table_header(out, &it.codes),
        Kind::Block => render_block(out, &it.codes),
        Kind::Variable => render_variable(out, &it.name, &it.codes),
        Kind::Loose => render_loose(out, &it.codes),
    }
}

fn render_table_header(out: &mut String, codes: &[(u16, String)]) {
    for (code, value) in codes {
        let field = match *code {
            5 => "handle",
            70 => "entries",
            100 | 1001 => "subclass",
            _ => {
                let mut label = String::new();
                let _ = write!(label, "value [{code}]");
                emit_field(out, "    ", &label, value);
                continue;
            }
        };
        emit_field(out, "    ", field, value);
    }
}

fn render_loose(out: &mut String, codes: &[(u16, String)]) {
    for (code, value) in codes {
        let mut label = String::new();
        let _ = write!(label, "value [{code}]");
        emit_field(out, "  ", &label, value);
    }
}

/// Renders an entity heading (`type` + `layer`) and its grouped fields.
fn render_entity(out: &mut String, name: &str, codes: &[(u16, String)]) {
    match codes.iter().find(|(c, _)| *c == 8) {
        Some((_, layer)) => {
            let _ = writeln!(out, "entity: {name} on layer {layer}");
        }
        None => {
            let _ = writeln!(out, "entity: {name}");
        }
    }

    let mut i = 0usize;
    while i < codes.len() {
        let (code, value) = &codes[i];

        // Group codes 10..=13 pair with +10 (Y) and +20 (Z).
        if matches!(*code, 10..=13) {
            let label = point_label(name, *code);
            let (y_code, z_code) = match *code {
                11 => (21, 31),
                12 => (22, 32),
                13 => (23, 33),
                _ => (20, 30),
            };
            let mut parts: Vec<String> = Vec::new();
            parts.push(real(value));
            let mut j = i + 1;
            if let Some((c, v)) = codes.get(j)
                && *c == y_code
            {
                parts.push(real(v));
                j += 1;
                if let Some((c, v)) = codes.get(j)
                    && *c == z_code
                {
                    parts.push(real(v));
                    j += 1;
                }
            }
            while parts.len() < 3 {
                parts.push(String::from("0.0"));
            }
            let _ = writeln!(out, "  {label}: {}", parts.join(", "));
            i = j;
            continue;
        }

        match entity_field(name, *code) {
            Some(field) => emit_field(out, "  ", field, &field_value(field, value)),
            None => {
                let mut label = String::new();
                let _ = write!(label, "value [{code}]");
                emit_field(out, "  ", &label, value);
            }
        }
        i += 1;
    }
}

fn render_entry(out: &mut String, codes: &[(u16, String)]) {
    for (code, value) in codes {
        let field = match *code {
            2 => "name",
            5 => "handle",
            6 => "linetype",
            7 => "style",
            62 => "colour",
            70 => "flags",
            100 | 1001 => "subclass",
            _ => {
                let mut label = String::new();
                let _ = write!(label, "value [{code}]");
                emit_field(out, "    ", &label, value);
                continue;
            }
        };
        emit_field(out, "    ", field, value);
    }
}

fn render_block(out: &mut String, codes: &[(u16, String)]) {
    for (code, value) in codes {
        match entity_field("BLOCK", *code) {
            Some(field) => emit_field(out, "  ", field, &field_value(field, value)),
            None => {
                let mut label = String::new();
                let _ = write!(label, "value [{code}]");
                emit_field(out, "  ", &label, value);
            }
        }
    }
}

fn render_variable(out: &mut String, name: &str, codes: &[(u16, String)]) {
    let mut first = true;
    for (code, value) in codes {
        if first {
            emit_field(out, "  ", name, value);
            first = false;
            continue;
        }
        let mut label = String::new();
        let _ = write!(label, "value [{code}]");
        emit_field(out, "    ", &label, value);
    }
}

fn emit_field(out: &mut String, indent: &str, name: &str, value: &str) {
    if value.is_empty() {
        let _ = writeln!(out, "{indent}{name}:");
    } else {
        let _ = writeln!(out, "{indent}{name}: {value}");
    }
}

fn common_field(code: u16) -> Option<&'static str> {
    match code {
        1 => Some("text"),
        5 => Some("handle"),
        6 => Some("linetype"),
        7 => Some("style"),
        8 => Some("layer"),
        62 => Some("colour"),
        70 => Some("flags"),
        100 | 1000 | 1001 => Some("subclass"),
        _ => None,
    }
}

fn typed_field(kind: &str, code: u16) -> Option<&'static str> {
    match (kind, code) {
        ("CIRCLE" | "ARC", 40) => Some("radius"),
        ("ARC", 50) => Some("start angle"),
        ("ARC", 51) => Some("end angle"),
        ("TEXT" | "MTEXT" | "ATTDEF" | "ATTRIB", 40) => Some("height"),
        ("TEXT" | "MTEXT" | "ATTDEF" | "ATTRIB", 41) => Some("width factor"),
        ("TEXT" | "MTEXT", 50) => Some("rotation"),
        ("TEXT" | "MTEXT", 51) => Some("oblique"),
        ("MTEXT", 3) => Some("text"),
        ("INSERT", 41) => Some("x scale"),
        ("INSERT", 42) => Some("y scale"),
        ("INSERT", 43) => Some("z scale"),
        ("ELLIPSE", 40) => Some("ratio"),
        ("ELLIPSE", 41) => Some("start angle"),
        ("ELLIPSE", 42) => Some("end angle"),
        ("LWPOLYLINE", 40) => Some("width"),
        ("SPLINE", 40) => Some("knot"),
        _ => None,
    }
}

fn entity_field(kind: &str, code: u16) -> Option<&'static str> {
    match code {
        2 => Some(if kind == "INSERT" { "block" } else { "name" }),
        _ => common_field(code).or_else(|| typed_field(kind, code)),
    }
}

fn point_label(kind: &str, code: u16) -> &'static str {
    match code {
        10 => match kind {
            "LINE" => "start",
            "CIRCLE" | "ARC" | "ELLIPSE" => "centre",
            "TEXT" | "MTEXT" | "INSERT" | "POINT" | "ATTDEF" | "ATTRIB" => "at",
            "SOLID" | "3DFACE" => "corner 1",
            "LWPOLYLINE" | "POLYLINE" | "VERTEX" | "SPLINE" => "vertex",
            "BLOCK" => "base point",
            _ => "point",
        },
        11 => match kind {
            "LINE" => "end",
            "SOLID" | "3DFACE" => "corner 2",
            "ELLIPSE" => "major axis end",
            _ => "point 2",
        },
        12 => match kind {
            "SOLID" | "3DFACE" => "corner 3",
            _ => "point 3",
        },
        13 => match kind {
            "SOLID" | "3DFACE" => "corner 4",
            _ => "point 4",
        },
        _ => "point",
    }
}

fn field_value(field: &str, raw: &str) -> String {
    match field {
        "radius" | "start angle" | "end angle" | "height" | "width factor" | "rotation"
        | "oblique" | "ratio" | "x scale" | "y scale" | "z scale" | "knot" => real(raw),
        _ => raw.to_string(),
    }
}

fn real(token: &str) -> String {
    let t = token.trim();
    // Normalize `0.` / `.5` before RFC 8259 number parsing.
    let mut normalised = String::with_capacity(t.len() + 2);
    if let Some(rest) = t.strip_prefix('.') {
        normalised.push('0');
        normalised.push_str(rest);
    } else if let Some(rest) = t.strip_suffix('.') {
        normalised.push_str(rest);
        normalised.push_str(".0");
    } else {
        normalised.push_str(t);
    }
    let Ok(value) = f64::parse(&normalised) else {
        return t.to_string();
    };
    let mut out = String::new();
    let _ = write!(out, "{value}");
    if !out.contains('.')
        && !out.contains('e')
        && !out.contains('E')
        && !out.contains("inf")
        && !out.contains("NaN")
    {
        out.push_str(".0");
    }
    out
}

fn push_unique(names: &mut Vec<String>, name: &str) {
    if name.is_empty() {
        return;
    }
    if !names.iter().any(|n| n == name) {
        names.push(name.to_string());
    }
}

fn summary(stats: &Stats) -> String {
    let mut out = String::new();
    if stats.entities == 0 {
        let _ = write!(out, "dxf: no entities");
    } else {
        let kinds = if stats.kinds.len() > 6 {
            let mut s = stats.kinds[..6].join(", ");
            let _ = write!(s, ", +{} more", stats.kinds.len() - 6);
            s
        } else {
            stats.kinds.join(", ")
        };
        let _ = write!(out, "dxf: {} entities ({})", stats.entities, kinds);
    }
    if stats.layers.len() == 1 {
        let _ = write!(out, " on 1 layer");
    } else {
        let _ = write!(out, " on {} layers", stats.layers.len());
    }
    out
}

fn finish(summary: &str, body: &str) -> String {
    let mut out = String::with_capacity(body.len() + summary.len() + 64);
    let _ = writeln!(out, "{summary}");
    if body.len() <= MAX_RENDER {
        out.push_str(body);
        return out;
    }
    let bytes = body.as_bytes();
    let mut cut = MAX_RENDER.min(bytes.len());
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    let cut = body[..cut].rfind('\n').map(|i| i + 1).unwrap_or(cut);
    out.push_str(&body[..cut]);
    let _ = writeln!(
        out,
        "note: the rendering stopped at the {MAX_RENDER}-byte ceiling; the rest of the file is not shown"
    );
    out
}

#[cfg(test)]
mod tests {

    use super::*;

    const DXF: &[u8] = include_bytes!("../testdata/sample.dxf");

    #[test]
    fn a_dxf_renders_what_the_file_does_not() {
        let file = String::from_utf8_lossy(DXF);
        assert!(
            !file.contains("layer: LAYER1"),
            "the fixture is a code/value file"
        );
        assert!(
            !file.contains("entity: LINE"),
            "the fixture is a code/value file"
        );
        let out = render_dxf(DXF).expect("a dxf is ours");
        assert!(out.contains("layer: LAYER1"), "{out}");
        assert!(out.contains("entity: LINE on layer LAYER1"), "{out}");
    }

    #[test]
    fn a_dxf_renders_its_header_variables() {
        let out = render_dxf(DXF).expect("a dxf is ours");
        assert!(out.contains("$ACADVER: AC1015"), "{out}");
        assert!(out.contains("$INSUNITS: 4"), "{out}");
    }

    #[test]
    fn a_dxf_renders_its_entities() {
        let out = render_dxf(DXF).expect("a dxf is ours");
        assert!(out.contains("entity: LINE"), "{out}");
        assert!(out.contains("entity: TEXT"), "{out}");
        assert!(out.contains("entity: CIRCLE"), "{out}");
        assert!(out.contains("Contrato ACME"), "{out}");
        assert!(out.contains("start: 0.0, 0.0, 0.0"), "{out}");
        assert!(out.contains("end: 100.0, 50.0, 0.0"), "{out}");
        assert!(out.contains("centre: 50.0, 25.0, 0.0"), "{out}");
        assert!(out.contains("radius: 25.0"), "{out}");
        assert!(
            out.contains("dxf: 3 entities (line, text, circle)"),
            "{out}"
        );
    }

    #[test]
    fn a_dxf_renders_its_layer_table() {
        let out = render_dxf(DXF).expect("a dxf is ours");
        assert!(out.contains("table: LAYER"), "{out}");
        assert!(out.contains("name: LAYER1"), "{out}");
        assert!(out.contains("colour: 7"), "{out}");
        assert!(out.contains("flags: 0"), "{out}");
        assert!(out.contains("on 4 layers"), "{out}");
    }

    #[test]
    fn a_utf8_bom_is_skipped() {
        let mut with_bom = Vec::from(&b"\xef\xbb\xbf"[..]);
        with_bom.extend_from_slice(DXF);
        let out = render_dxf(&with_bom).expect("a dxf is ours");
        assert!(out.contains("entity: LINE on layer LAYER1"), "{out}");
    }

    #[test]
    fn a_file_that_is_not_a_dxf_is_declined() {
        let err = render_dxf(b"not a drawing at all").expect_err("not a dxf");
        assert!(err.is_decline(), "{err}");
        let err = render_dxf(b"999\na comment\n").expect_err("not a dxf");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn a_truncated_dxf_is_an_error_and_not_a_panic() {
        let cut = &DXF[..DXF.len() / 2];
        let err = render_dxf(cut).expect_err("truncated");
        assert!(!err.is_decline(), "{err}");
    }
}
