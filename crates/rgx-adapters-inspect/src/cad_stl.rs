// SPDX-License-Identifier: AGPL-3.0-only

//! ASCII and binary STL triangle-mesh (`Reach::Render`) adapter.
//!
//! Disambiguates keyword-structured ASCII STL from binary STL (`84 + 50 * count` bytes, even when the 80-byte header starts with `solid`)
//! and joins each facet's three vertices onto a single searchable line.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Outcome, Reach, Result, bail, decline};

/// Maximum rendered output size.
const MAX_RENDER: usize = 64 << 20;

/// Maximum solid name length.
const MAX_NAME: usize = 128;

/// ASCII and binary STL mesh renderer.
pub struct Stl;
impl Adapter for Stl {
    fn name(&self) -> &'static str {
        "stl"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["stl"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_stl(data)?.into_bytes()))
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

fn render_stl(data: &[u8]) -> Result<String> {
    match parse_ascii(data) {
        Ascii::Mesh(mesh) => Ok(render_mesh(&mesh, false)),
        Ascii::Broken(reason) => match parse_binary(data) {
            Some(mesh) => Ok(render_mesh(&mesh, true)),
            None => bail!("stl: {reason}"),
        },
        Ascii::NotOurs => match parse_binary(data) {
            Some(mesh) => Ok(render_mesh(&mesh, true)),
            None => decline!("stl: neither an ASCII nor a binary STL"),
        },
    }
}

fn render_mesh(mesh: &Mesh, binary: bool) -> String {
    let mut body = String::new();
    for (i, facet) in mesh.facets.iter().enumerate() {
        let _ = writeln!(
            body,
            "facet {}: normal {}, {}, {}",
            i + 1,
            facet.normal[0],
            facet.normal[1],
            facet.normal[2]
        );
        let _ = writeln!(
            body,
            "  vertices: {} | {} | {}",
            point(&facet.vertices[0]),
            point(&facet.vertices[1]),
            point(&facet.vertices[2])
        );
    }
    finish(&summary(mesh, binary), &body)
}

fn point(vertex: &[String; 3]) -> String {
    format!("{}, {}, {}", vertex[0], vertex[1], vertex[2])
}

fn summary(mesh: &Mesh, binary: bool) -> String {
    let facets = mesh.facets.len();
    if binary {
        return format!("stl: {facets} facets (binary STL)");
    }
    match mesh.solids.len() {
        0 => format!("stl: {facets} facets"),
        1 => format!(
            "stl: {facets} facets (solid {})",
            solid_name(&mesh.solids[0])
        ),
        k => {
            let names: Vec<&str> = mesh.solids.iter().map(|s| solid_name(s)).collect();
            format!("stl: {facets} facets ({k} solids: {})", names.join(", "))
        }
    }
}

fn solid_name(raw: &str) -> &str {
    if raw.is_empty() { "unnamed" } else { raw }
}

fn finish(summary: &str, body: &str) -> String {
    let mut out = String::with_capacity(body.len() + summary.len() + 64);
    let _ = writeln!(out, "{summary}");
    if body.len() <= MAX_RENDER {
        out.push_str(body);
        return out;
    }
    let mut cut = MAX_RENDER.min(body.len());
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

struct Facet {
    normal: [String; 3],
    vertices: [[String; 3]; 3],
}

#[derive(Default)]
struct Mesh {
    solids: Vec<String>,
    facets: Vec<Facet>,
}

enum Ascii {
    Mesh(Mesh),
    Broken(String),
    NotOurs,
}

fn parse_ascii(data: &[u8]) -> Ascii {
    let src = String::from_utf8_lossy(data);
    let mut mesh = Mesh::default();
    match parse_ascii_grammar(src.as_ref(), &mut mesh) {
        Ok(()) => Ascii::Mesh(mesh),
        Err(reason) => {
            if claims_ascii(src.as_ref()) {
                Ascii::Broken(reason)
            } else {
                Ascii::NotOurs
            }
        }
    }
}

/// Heuristic check for whether a malformed input actually intended to be ASCII STL.
fn claims_ascii(src: &str) -> bool {
    let mut first = true;
    let mut opens_solid = false;
    let mut all_known = true;
    let mut saw_marker = false;
    let mut saw_other = false;
    for line in src.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let word = line.split_whitespace().next().unwrap_or("");
        let keyword = keyword(word);
        if keyword == Keyword::Other {
            all_known = false;
        }
        if first {
            opens_solid = keyword == Keyword::Solid;
            first = false;
        }
        if keyword == Keyword::Facet || keyword == Keyword::EndSolid {
            saw_marker = true;
        }
        if keyword != Keyword::Other && keyword != Keyword::Solid {
            saw_other = true;
        }
    }
    (opens_solid && saw_other) || (all_known && saw_marker)
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    Outside,
    InSolid,
    InFacet,
    InLoop,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Keyword {
    Solid,
    EndSolid,
    Facet,
    EndFacet,
    Outer,
    EndLoop,
    Vertex,
    Other,
}

fn keyword(word: &str) -> Keyword {
    if word.eq_ignore_ascii_case("solid") {
        Keyword::Solid
    } else if word.eq_ignore_ascii_case("endsolid") {
        Keyword::EndSolid
    } else if word.eq_ignore_ascii_case("facet") {
        Keyword::Facet
    } else if word.eq_ignore_ascii_case("endfacet") {
        Keyword::EndFacet
    } else if word.eq_ignore_ascii_case("outer") {
        Keyword::Outer
    } else if word.eq_ignore_ascii_case("endloop") {
        Keyword::EndLoop
    } else if word.eq_ignore_ascii_case("vertex") {
        Keyword::Vertex
    } else {
        Keyword::Other
    }
}

fn parse_ascii_grammar(src: &str, mesh: &mut Mesh) -> Result<(), String> {
    let mut state = State::Outside;
    let mut normal = [String::new(), String::new(), String::new()];
    let mut vertices: Vec<[String; 3]> = Vec::new();
    let mut has_loop = false;

    for raw in src.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(first) = words.next() else {
            continue;
        };
        match keyword(first) {
            Keyword::Solid => {
                if state != State::Outside {
                    return Err("a solid inside a solid".into());
                }
                state = State::InSolid;
                mesh.solids.push(solid_label(words));
            }
            Keyword::EndSolid => {
                if state != State::InSolid {
                    return Err("an `endsolid` outside a solid".into());
                }
                state = State::Outside;
            }
            Keyword::Facet => {
                if state != State::InSolid {
                    return Err("a facet outside a solid".into());
                }
                match words.next() {
                    Some(word) if word.eq_ignore_ascii_case("normal") => {}
                    _ => return Err("a facet with no normal".into()),
                }
                let mut numbers = [String::new(), String::new(), String::new()];
                for slot in numbers.iter_mut() {
                    match words.next() {
                        Some(token) => *slot = number(token),
                        None => return Err("a facet normal with fewer than three numbers".into()),
                    }
                }
                if words.next().is_some() {
                    return Err("a facet normal with more than three numbers".into());
                }
                normal = numbers;
                vertices.clear();
                has_loop = false;
                state = State::InFacet;
            }
            Keyword::Outer => {
                if state != State::InFacet {
                    return Err("an `outer loop` outside a facet".into());
                }
                if has_loop {
                    return Err("a facet with two loops".into());
                }
                match words.next() {
                    Some(word) if word.eq_ignore_ascii_case("loop") => {}
                    _ => return Err("an `outer` with no `loop`".into()),
                }
                vertices.clear();
                state = State::InLoop;
            }
            Keyword::Vertex => {
                if state != State::InLoop {
                    return Err("a vertex outside a loop".into());
                }
                if vertices.len() == 3 {
                    return Err("a loop with more than three vertices".into());
                }
                let mut vertex = [String::new(), String::new(), String::new()];
                for slot in vertex.iter_mut() {
                    match words.next() {
                        Some(token) => *slot = number(token),
                        None => return Err("a vertex with fewer than three numbers".into()),
                    }
                }
                if words.next().is_some() {
                    return Err("a vertex with more than three numbers".into());
                }
                vertices.push(vertex);
            }
            Keyword::EndLoop => {
                if state != State::InLoop {
                    return Err("an `endloop` outside a loop".into());
                }
                if vertices.len() != 3 {
                    return Err(format!("a loop with {} vertices, not 3", vertices.len()));
                }
                has_loop = true;
                state = State::InFacet;
            }
            Keyword::EndFacet => {
                if state == State::InLoop {
                    return Err("a loop that was never closed".into());
                }
                if state != State::InFacet {
                    return Err("an `endfacet` outside a facet".into());
                }
                if !has_loop {
                    return Err("a facet with no loop".into());
                }
                mesh.facets.push(Facet {
                    normal: normal.clone(),
                    vertices: [
                        vertices[0].clone(),
                        vertices[1].clone(),
                        vertices[2].clone(),
                    ],
                });
                state = State::InSolid;
            }
            Keyword::Other => {
                return Err(format!(
                    "the line `{line}` is not a keyword of this grammar"
                ));
            }
        }
    }

    if state != State::Outside {
        let inside = match state {
            State::InSolid => "a solid",
            State::InFacet => "a facet",
            State::InLoop => "a loop",
            State::Outside => "nothing",
        };
        return Err(format!("the file ends inside {inside}"));
    }
    if mesh.facets.is_empty() {
        return Err("the file has no facet".into());
    }
    Ok(())
}

fn solid_label<'a>(words: impl Iterator<Item = &'a str>) -> String {
    let mut name = String::new();
    for word in words {
        if name.len() >= MAX_NAME {
            break;
        }
        if !name.is_empty() {
            name.push(' ');
        }
        let room = MAX_NAME - name.len();
        match word.get(..room.min(word.len())) {
            Some(part) => name.push_str(part),
            None => break,
        }
    }
    name
}

/// Parses binary STL when total byte length equals `84 + 50 * count`.
fn parse_binary(data: &[u8]) -> Option<Mesh> {
    const HEADER: usize = 80;
    const COUNT: usize = 4;
    const TRIANGLE: usize = 50;

    if data.len() < HEADER + COUNT {
        return None;
    }
    let count = u32::from_le_bytes([data[80], data[81], data[82], data[83]]) as usize;
    let expected = TRIANGLE.checked_mul(count)?.checked_add(HEADER + COUNT)?;
    if data.len() != expected {
        return None;
    }

    let mut mesh = Mesh::default();
    let mut at = HEADER + COUNT;
    for _ in 0..count {
        let triangle = &data[at..at + TRIANGLE];
        let mut normal = [String::new(), String::new(), String::new()];
        for (i, slot) in normal.iter_mut().enumerate() {
            *slot = float(f32le(&triangle[i * 4..i * 4 + 4]));
        }
        let mut vertices: [[String; 3]; 3] =
            core::array::from_fn(|_| [String::new(), String::new(), String::new()]);
        for (v, vertex) in vertices.iter_mut().enumerate() {
            for (i, slot) in vertex.iter_mut().enumerate() {
                let offset = 12 + v * 12 + i * 4;
                *slot = float(f32le(&triangle[offset..offset + 4]));
            }
        }
        mesh.facets.push(Facet { normal, vertices });
        at += TRIANGLE;
    }
    Some(mesh)
}

fn f32le(bytes: &[u8]) -> f32 {
    f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn number(token: &str) -> String {
    match parse_number(token) {
        Some(value) => float(value),
        None => token.to_string(),
    }
}

fn float<T: core::fmt::Display>(value: T) -> String {
    let mut out = String::new();
    let _ = write!(out, "{value}");
    if !out.contains('.') && !out.contains("inf") && !out.contains("NaN") {
        out.push_str(".0");
    }
    out
}

/// Parses an STL float in `no_std`, normalizing `+`, `1.`, and `.5`.
fn parse_number(token: &str) -> Option<f64> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    let body = token.strip_prefix('+').unwrap_or(token);
    let (sign, digits) = match body.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", body),
    };
    let mut normalised = String::with_capacity(body.len() + 2);
    normalised.push_str(sign);
    if digits.starts_with('.') {
        normalised.push('0');
    }
    normalised.push_str(digits);
    if normalised.ends_with('.') {
        normalised.push('0');
    }
    rgx_core::parse_decimal(&normalised).ok()
}

#[cfg(test)]
mod tests {

    use super::*;
    use alloc::vec::Vec;

    const STL: &[u8] = include_bytes!("../testdata/sample.stl");

    const JOINED: &str = "10.0, 0.0, 0.0 | 0.0, 10.0, 0.0";

    #[test]
    fn a_facets_vertices_are_joined_onto_one_line() {
        let text = String::from_utf8_lossy(STL);
        assert!(
            !text.contains(JOINED),
            "the fixture is supposed to hold the vertices on three lines"
        );
        let out = render_stl(STL).expect("an stl is ours");
        assert!(
            out.contains(JOINED),
            "the rendering has to carry the joined vertices:\n{out}"
        );
    }

    #[test]
    fn a_stl_says_how_many_facets_it_has_and_which_solid() {
        let out = render_stl(STL).expect("an stl is ours");
        assert!(out.contains("stl: 2 facets (solid caixa)"), "{out}");
        assert!(out.contains("facet 1: normal 0.0, 0.0, 1.0"), "{out}");
        assert!(out.contains("facet 2: normal 0.0, 0.0, 1.0"), "{out}");
        assert!(
            out.contains("vertices: 0.0, 0.0, 0.0 | 10.0, 0.0, 0.0 | 0.0, 10.0, 0.0"),
            "{out}"
        );
    }

    #[test]
    fn a_file_that_is_not_an_stl_is_declined() {
        let err = render_stl(b"a note about meshes, not a mesh\n").expect_err("not an stl");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn a_truncated_stl_is_a_failure_and_not_a_decline() {
        let mut broken = Vec::new();
        broken.extend_from_slice(b"solid caixa\r\n");
        broken.extend_from_slice(b"  facet normal 0.0 0.0 1.0\r\n");
        broken.extend_from_slice(b"    outer loop\r\n");
        broken.extend_from_slice(b"      vertex 0.0 0.0 0.0\r\n");
        broken.extend_from_slice(b"      vertex 10.0 0.0 0.0\r\n");
        let err = render_stl(&broken).expect_err("a truncated stl is not ours");
        assert!(!err.is_decline(), "{err}");
    }

    #[test]
    fn a_binary_stl_is_read() {
        let bytes = binary_stl();
        let out = render_stl(&bytes).expect("a binary stl is ours");
        assert!(out.contains("stl: 2 facets (binary STL)"), "{out}");
        assert!(out.contains("facet 1: normal 0.0, 0.0, 1.0"), "{out}");
        assert!(
            out.contains("vertices: 0.0, 0.0, 0.0 | 10.0, 0.0, 0.0 | 0.0, 10.0, 0.0"),
            "{out}"
        );
    }

    fn binary_stl() -> Vec<u8> {
        let mut out = Vec::new();
        let mut header = [0u8; 80];
        header[..12].copy_from_slice(b"solid binary");
        out.extend_from_slice(&header);
        out.extend_from_slice(&2u32.to_le_bytes());
        triangle(
            &mut out,
            [0.0, 0.0, 1.0],
            [[0.0, 0.0, 0.0], [10.0, 0.0, 0.0], [0.0, 10.0, 0.0]],
        );
        triangle(
            &mut out,
            [0.0, 0.0, 1.0],
            [[10.0, 0.0, 0.0], [10.0, 10.0, 0.0], [0.0, 10.0, 0.0]],
        );
        out
    }

    fn triangle(out: &mut Vec<u8>, normal: [f32; 3], vertices: [[f32; 3]; 3]) {
        for value in normal.iter().chain(vertices.iter().flatten()) {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
}
