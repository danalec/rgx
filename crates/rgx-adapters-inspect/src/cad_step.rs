// SPDX-License-Identifier: AGPL-3.0-only

//! ISO 10303-21 STEP / IFC physical file (`Reach::Render`) adapter.
//!
//! Tokenizes `/* ... */` comments and `'...'` strings (with `''` escapes) to format each `#id=ENTITY(...)` instance onto a clean line.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Outcome, Reach, Result, bail, decline};

/// Maximum rendered output size.
const MAX_RENDER: usize = 64 << 20;

const MAGIC: &[u8] = b"ISO-10303-21";

/// ISO 10303-21 STEP / IFC renderer.
pub struct Step;
impl Adapter for Step {
    fn name(&self) -> &'static str {
        "step"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["stp", "step", "ifc"]
    }
    fn reach(&self) -> Reach {
        Reach::Render
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_step(data)?.into_bytes()))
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

/// Renders STEP header metadata and `#id` instances (emitting one line per subtype for complex instances).
fn render_step(data: &[u8]) -> Result<String> {
    let head = trim(data);
    if !head.starts_with(MAGIC) {
        decline!("step: the file does not start with ISO-10303-21");
    }
    if !trim(&head[MAGIC.len()..]).starts_with(b";") {
        decline!("step: the file does not start with ISO-10303-21;");
    }

    let mut scanner = Scanner::new(data);
    let mut body = String::new();
    let mut instances = 0usize;
    let mut types: Vec<&[u8]> = Vec::new();
    let mut schema: Option<&[u8]> = None;
    let mut file_name: Option<&[u8]> = None;
    let mut ended = false;

    while let Some(statement) = scanner.statement()? {
        let statement = trim(statement);
        if statement.is_empty() {
            continue;
        }
        if statement == MAGIC {
            continue;
        }
        if statement == b"END-ISO-10303-21" {
            ended = true;
            break;
        }
        if statement == b"HEADER" || statement == b"DATA" || statement == b"ENDSEC" {
            continue;
        }
        if let Some(params) = entity_params(statement, b"FILE_SCHEMA")? {
            schema = first_value(&params);
            continue;
        }
        if let Some(params) = entity_params(statement, b"FILE_NAME")? {
            file_name = first_value(&params);
            continue;
        }
        if statement.starts_with(b"#") {
            let instance = parse_instance(statement)?;
            instances += 1;
            for subtype in &instance.subtypes {
                if !types.contains(&subtype.keyword) {
                    types.push(subtype.keyword);
                }
                let _ = write!(body, "#{}: ", instance.id);
                push_bytes(&mut body, subtype.keyword);
                body.push('(');
                for (i, param) in subtype.params.iter().enumerate() {
                    if i > 0 {
                        body.push_str(", ");
                    }
                    write_param(&mut body, param);
                }
                body.push_str(")\n");
            }
            continue;
        }
    }

    if !ended {
        bail!("step: the file ends without END-ISO-10303-21");
    }

    let mut summary = format!("instances: {instances}\ntypes: {}", types.len());
    if let Some(schema) = schema {
        let _ = write!(summary, "\nschema: {}", unquote(schema));
    }
    if let Some(file_name) = file_name {
        let _ = write!(summary, "\nfile: {}", unquote(file_name));
    }

    Ok(finish(&summary, &body))
}

struct Instance<'a> {
    id: u64,
    subtypes: Vec<Subtype<'a>>,
}

struct Subtype<'a> {
    keyword: &'a [u8],
    params: Vec<Param<'a>>,
}

enum Param<'a> {
    Raw(&'a [u8]),
    Derived,
    Redundant,
    List(Vec<Param<'a>>),
    Typed(&'a [u8], Vec<Param<'a>>),
}

/// Formats a positional parameter, spelling `$` as `derived` and `*` as `redundant`.
fn write_param(out: &mut String, param: &Param) {
    match param {
        Param::Raw(bytes) => push_bytes(out, bytes),
        Param::Derived => out.push_str("derived"),
        Param::Redundant => out.push_str("redundant"),
        Param::List(items) => {
            out.push('(');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_param(out, item);
            }
            out.push(')');
        }
        Param::Typed(keyword, params) => {
            push_bytes(out, keyword);
            out.push('(');
            for (i, item) in params.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_param(out, item);
            }
            out.push(')');
        }
    }
}

fn first_value<'a>(params: &[Param<'a>]) -> Option<&'a [u8]> {
    match params.first()? {
        Param::Raw(bytes) => Some(bytes),
        Param::List(items) => match items.first()? {
            Param::Raw(bytes) => Some(bytes),
            _ => None,
        },
        _ => None,
    }
}

fn unquote(bytes: &[u8]) -> String {
    let inner = if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        &bytes[1..bytes.len() - 1]
    } else {
        bytes
    };
    let mut out = String::new();
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == b'\'' && inner.get(i + 1) == Some(&b'\'') {
            out.push('\'');
            i += 2;
            continue;
        }
        let start = i;
        while i < inner.len() && !(inner[i] == b'\'' && inner.get(i + 1) == Some(&b'\'')) {
            i += 1;
        }
        push_bytes(&mut out, &inner[start..i]);
    }
    out
}

fn push_bytes(out: &mut String, bytes: &[u8]) {
    match core::str::from_utf8(bytes) {
        Ok(text) => out.push_str(text),
        Err(_) => out.push_str(&String::from_utf8_lossy(bytes)),
    }
}

fn trim(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

/// Byte scanner over ISO 10303-21 tokens, comments, and `''`-escaped strings.
struct Scanner<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn byte(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn at(&self, offset: usize) -> Option<u8> {
        self.data.get(self.pos + offset).copied()
    }

    fn skip_blank(&mut self) -> Result<()> {
        while let Some(b) = self.byte() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                b'/' if self.at(1) == Some(b'*') => {
                    let rest = &self.data[self.pos + 2..];
                    let end = match rgx_core::memchr::memmem::find(rest, b"*/") {
                        Some(end) => end,
                        None => bail!("step: an unterminated comment"),
                    };
                    self.pos += 2 + end + 2;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn skip_string(&mut self) -> Result<()> {
        self.pos += 1;
        loop {
            match self.byte() {
                None => bail!("step: an unterminated string"),
                Some(b'\'') => {
                    if self.at(1) == Some(b'\'') {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                        return Ok(());
                    }
                }
                Some(_) => self.pos += 1,
            }
        }
    }

    fn statement(&mut self) -> Result<Option<&'a [u8]>> {
        self.skip_blank()?;
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let start = self.pos;
        while let Some(b) = self.byte() {
            match b {
                b'\'' => self.skip_string()?,
                b'/' if self.at(1) == Some(b'*') => self.skip_blank()?,
                b';' => {
                    let statement = &self.data[start..self.pos];
                    self.pos += 1;
                    return Ok(Some(statement));
                }
                _ => self.pos += 1,
            }
        }
        bail!("step: the file ends inside a statement")
    }

    fn number(&mut self) -> Result<u64> {
        let start = self.pos;
        while let Some(b) = self.byte() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            bail!("step: expected a number");
        }
        let text = core::str::from_utf8(&self.data[start..self.pos]).unwrap_or("0");
        match text.parse::<u64>() {
            Ok(value) => Ok(value),
            Err(_) => bail!("step: an id is too large to read"),
        }
    }

    fn identifier(&mut self) -> Result<&'a [u8]> {
        let start = self.pos;
        while let Some(b) = self.byte() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            bail!("step: expected an entity name");
        }
        Ok(&self.data[start..self.pos])
    }

    fn params(&mut self) -> Result<Vec<Param<'a>>> {
        self.pos += 1;
        let mut out: Vec<Param<'a>> = Vec::new();
        self.skip_blank()?;
        if self.byte() == Some(b')') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            out.push(self.param()?);
            self.skip_blank()?;
            match self.byte() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(out);
                }
                None => bail!("step: an argument list is not closed"),
                _ => bail!("step: expected ',' or ')' in an argument list"),
            }
        }
    }

    fn param(&mut self) -> Result<Param<'a>> {
        self.skip_blank()?;
        let Some(b) = self.byte() else {
            bail!("step: an argument list ends early");
        };
        match b {
            b'\'' => {
                let start = self.pos;
                self.skip_string()?;
                Ok(Param::Raw(&self.data[start..self.pos]))
            }
            b'(' => {
                let items = self.params()?;
                Ok(Param::List(items))
            }
            b'$' => {
                self.pos += 1;
                Ok(Param::Derived)
            }
            b'*' => {
                self.pos += 1;
                Ok(Param::Redundant)
            }
            b'#' => {
                let start = self.pos;
                self.pos += 1;
                let _ = self.number()?;
                Ok(Param::Raw(&self.data[start..self.pos]))
            }
            b'.' => {
                let start = self.pos;
                self.pos += 1;
                let mut closed = false;
                while let Some(c) = self.byte() {
                    self.pos += 1;
                    if c == b'.' {
                        closed = true;
                        break;
                    }
                    if c == b',' || c == b')' {
                        bail!("step: an enumeration is not closed");
                    }
                }
                if !closed {
                    bail!("step: an enumeration is not closed");
                }
                Ok(Param::Raw(&self.data[start..self.pos]))
            }
            b'0'..=b'9' | b'+' | b'-' => {
                let start = self.pos;
                while let Some(c) = self.byte() {
                    if c == b',' || c == b')' || c.is_ascii_whitespace() {
                        break;
                    }
                    self.pos += 1;
                }
                Ok(Param::Raw(&self.data[start..self.pos]))
            }
            c if c == b'_' || c.is_ascii_alphabetic() => {
                let keyword = self.identifier()?;
                self.skip_blank()?;
                if self.byte() == Some(b'(') {
                    let params = self.params()?;
                    Ok(Param::Typed(keyword, params))
                } else {
                    Ok(Param::Raw(keyword))
                }
            }
            _ => bail!("step: an argument starts with a character no argument starts with"),
        }
    }
}

fn entity_params<'a>(statement: &'a [u8], keyword: &[u8]) -> Result<Option<Vec<Param<'a>>>> {
    let mut scanner = Scanner::new(statement);
    scanner.skip_blank()?;
    if scanner.data[scanner.pos..].strip_prefix(keyword).is_none() {
        return Ok(None);
    }
    scanner.pos += keyword.len();
    scanner.skip_blank()?;
    if scanner.byte() != Some(b'(') {
        return Ok(None);
    }
    let params = scanner.params()?;
    Ok(Some(params))
}

fn parse_instance(statement: &[u8]) -> Result<Instance<'_>> {
    let mut scanner = Scanner::new(statement);
    scanner.skip_blank()?;
    scanner.pos += 1;
    let id = scanner.number()?;
    scanner.skip_blank()?;
    if scanner.byte() != Some(b'=') {
        bail!("step: an instance has no '=' after its id");
    }
    scanner.pos += 1;
    scanner.skip_blank()?;

    let subtypes = if scanner.byte() == Some(b'(') {
        scanner.pos += 1;
        let mut out: Vec<Subtype<'_>> = Vec::new();
        loop {
            scanner.skip_blank()?;
            match scanner.byte() {
                Some(b')') => break,
                None => bail!("step: a complex instance is not closed"),
                _ => {
                    let keyword = scanner.identifier()?;
                    scanner.skip_blank()?;
                    if scanner.byte() != Some(b'(') {
                        bail!("step: a subtype of a complex instance has no arguments");
                    }
                    let params = scanner.params()?;
                    out.push(Subtype { keyword, params });
                }
            }
        }
        scanner.pos += 1;
        out
    } else {
        let keyword = scanner.identifier()?;
        scanner.skip_blank()?;
        if scanner.byte() != Some(b'(') {
            bail!("step: an instance has no arguments");
        }
        let params = scanner.params()?;
        vec![Subtype { keyword, params }]
    };

    scanner.skip_blank()?;
    if scanner.byte().is_some() {
        bail!("step: an instance has text after its arguments");
    }

    Ok(Instance { id, subtypes })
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

    const SAMPLE: &[u8] = include_bytes!("../testdata/sample.stp");

    #[test]
    fn the_rendering_shows_what_the_file_does_not() {
        let text = String::from_utf8_lossy(SAMPLE);
        assert!(
            !text.contains("#7: IFCWALL("),
            "the fixture is supposed to hold the unrendered form"
        );
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("#7: IFCWALL("), "{out}");
    }

    #[test]
    fn the_schema_is_rendered() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("schema: IFC4"), "{out}");
    }

    #[test]
    fn the_file_name_is_rendered() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("file: contrato.ifc"), "{out}");
    }

    #[test]
    fn the_arguments_are_separated() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("'Doe', 'Jane'"), "{out}");
    }

    #[test]
    fn a_list_keeps_its_parentheses() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("(0., 0., 0.)"), "{out}");
    }

    #[test]
    fn a_reference_keeps_its_hash() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("#6"), "{out}");
        assert!(out.contains("IFCWALL('3vB2YO$MX4xv5uQQUeJKF', #6"), "{out}");
    }

    #[test]
    fn the_summary_is_in_front() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        let first = out.lines().next().unwrap_or_default();
        assert!(first.contains("instances:"), "{out}");
        assert!(out.contains("types:"), "{out}");
    }

    #[test]
    fn a_derived_value_is_named_rather_than_printed() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("derived"), "{out}");
        assert!(out.contains("redundant"), "{out}");
        assert!(out.contains("IFCPERSON(derived, 'Doe', 'Jane'"), "{out}");
    }

    #[test]
    fn a_complex_instance_is_one_line_per_subtype() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(
            out.contains("#10: IFCGEOMETRICREPRESENTATIONCONTEXT("),
            "{out}"
        );
        assert!(out.contains("#10: IFCPROJECTIONUNIT("), "{out}");
    }

    #[test]
    fn the_front_block_is_the_counts_then_what_the_file_says_about_itself() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("instances:"), "{out}");
        assert!(lines[1].contains("types:"), "{out}");
        assert!(lines[2].contains("schema: IFC4"), "{out}");
        assert!(lines[3].contains("file: contrato.ifc"), "{out}");
        assert!(lines[4].starts_with("#1:"), "{out}");
    }

    #[test]
    fn a_semicolon_inside_a_string_does_not_end_the_statement() {
        let file = b"ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION(('x'),'2;1');\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nDATA;\n#1=IFCWALL('a;b',$,'Parede');\nENDSEC;\nEND-ISO-10303-21;\n";
        let out = render_step(file).expect("a part 21 file is ours");
        assert!(out.contains("schema: IFC4"), "{out}");
        assert!(out.contains("#1: IFCWALL('a;b'"), "{out}");
    }

    #[test]
    fn a_doubled_quote_is_one_quote() {
        let out = render_step(SAMPLE).expect("a part 21 file is ours");
        assert!(out.contains("'Terreno O''Brien'"), "{out}");
    }

    #[test]
    fn a_file_that_is_not_a_part_21_file_is_declined() {
        let err = render_step(b"not a step file").expect_err("not a part 21 file");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn a_truncated_file_is_an_error_not_a_panic() {
        let truncated = b"ISO-10303-21;\nHEADER;\nFILE_NAME('a.ifc','2026-10-19','x'";
        let err = render_step(truncated).expect_err("a string that is never closed");
        assert!(!err.is_decline(), "{err}");
    }

    #[test]
    fn an_instance_without_its_semicolon_is_an_error() {
        let broken = b"ISO-10303-21;\nDATA;\n#1=IFCWALL('x')\nENDSEC;\nEND-ISO-10303-21;\n";
        let err = render_step(broken).expect_err("no ';' after the instance");
        assert!(!err.is_decline(), "{err}");
    }
}
