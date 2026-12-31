// SPDX-License-Identifier: AGPL-3.0-only

//! Binary CGM (Computer Graphics Metafile, ISO 8632-3 / WebCGM) element and geometry adapter.
//!
//! Walks 16-bit big-endian element headers (4-bit class, 7-bit ID, 5-bit length or 31 for chunked long form),
//! enforcing 16-bit word-boundary padding on every short parameter list and long-form chunk.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Outcome, Reach, Result, bail, decline};

/// Maximum rendered output size.
const MAX_RENDER: usize = 64 << 20;

/// Computer Graphics Metafile (CGM) adapter.
pub struct Cgm;

impl Adapter for Cgm {
    fn name(&self) -> &'static str {
        "cgm"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cgm"]
    }

    fn reach(&self) -> Reach {
        Reach::Reveal
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_cgm(data)?.into_bytes()))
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

/// Walks and renders CGM elements in file order.
fn render_cgm(data: &[u8]) -> Result<String> {
    if data.len() < 2 {
        decline!("cgm: the file is too short to hold a metafile");
    }

    let mut body = String::new();
    let mut params: Vec<u8> = Vec::new();
    let mut state = State::default();
    let mut pos = 0usize;
    let mut first = true;

    while pos + 2 <= data.len() {
        let word = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let class = ((word >> 12) & 0x0F) as u8;
        let id = ((word >> 5) & 0x7F) as u8;
        let len = (word & 0x1F) as usize;

        params.clear();
        if len == 31 {
            // Long form (len == 31): 16-bit chunk headers (bit 15 = continuation).
            loop {
                if pos + 2 > data.len() {
                    bail!("cgm: the file ends inside a long-form element");
                }
                let chunk = u16::from_be_bytes([data[pos], data[pos + 1]]);
                pos += 2;
                let n = (chunk & 0x7FFF) as usize;
                if pos + n > data.len() {
                    bail!("cgm: the file ends inside a long-form element's parameter list");
                }
                params.extend_from_slice(&data[pos..pos + n]);
                pos += n;
                // Each chunk is padded to a 16-bit word boundary.
                if n % 2 == 1 {
                    if pos + 1 > data.len() {
                        bail!("cgm: the file ends inside a long-form element's padding");
                    }
                    pos += 1;
                }
                if chunk & 0x8000 == 0 {
                    break;
                }
            }
        } else {
            if pos + len > data.len() {
                bail!("cgm: the file ends inside an element's parameter list");
            }
            params.extend_from_slice(&data[pos..pos + len]);
            pos += len;
            // Short parameter lists are also padded to an even byte boundary; missing pad byte means truncation.
            if len % 2 == 1 {
                if pos + 1 > data.len() {
                    bail!("cgm: the file ends inside an element's padding");
                }
                pos += 1;
            }
        }

        if first {
            // Must open with BEGIN METAFILE (class 0, id 1).
            if class != 0 || id != 1 {
                decline!("cgm: the file does not open with a BEGIN METAFILE element");
            }
            first = false;
        }

        render_element(&mut body, &mut state, class, id, &params);
    }

    if pos != data.len() {
        bail!(
            "cgm: the file ends with {} bytes that are not an element",
            data.len() - pos
        );
    }

    Ok(finish(&body))
}

fn finish(body: &str) -> String {
    if body.len() <= MAX_RENDER {
        return body.to_string();
    }
    let bytes = body.as_bytes();
    let mut cut = MAX_RENDER.min(bytes.len());
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    let cut = body[..cut].rfind('\n').map(|i| i + 1).unwrap_or(cut);
    let mut out = String::with_capacity(cut + 128);
    out.push_str(&body[..cut]);
    let _ = writeln!(
        out,
        "note: the rendering stopped at the {MAX_RENDER}-byte ceiling; the rest of the file is not shown"
    );
    out
}

struct State {
    version: Option<u32>,
    vdc_real: bool,
    int_bytes: usize,
    real: Option<Coord>,
}

impl Default for State {
    fn default() -> Self {
        State {
            version: None,
            vdc_real: false,
            int_bytes: 2,
            real: None,
        }
    }
}

impl State {
    fn coord(&self) -> Coord {
        if self.vdc_real {
            self.real.unwrap_or(Coord::Ieee { bytes: 4 })
        } else {
            Coord::Int {
                bytes: self.int_bytes,
            }
        }
    }
}

fn render_element(out: &mut String, state: &mut State, class: u8, id: u8, params: &[u8]) {
    match (class, id) {
        (0, 1) => {
            let _ = writeln!(out, "metafile: {}", metafile_name(params));
        }
        (1, 1) => {
            let Some(version) = be_int(params) else {
                let _ = writeln!(out, "element: METAFILE VERSION");
                return;
            };
            state.version = Some(version as u32);
            let _ = writeln!(out, "version: {version}");
        }
        (1, 2) => {
            let _ = writeln!(out, "description: {}", description(params));
        }
        (1, 3) => {
            if let Some(vdc) = be_int(params) {
                state.vdc_real = vdc != 0;
            }
            let _ = writeln!(out, "element: VDC TYPE");
        }
        (1, 4) => {
            if let Some(value) = be_int(params)
                && let Some(bytes) = int_bytes(value as u32)
            {
                state.int_bytes = bytes;
            }
            let _ = writeln!(out, "element: INTEGER PRECISION");
        }
        (1, 5) => {
            if let Some(coord) = real_format(params) {
                state.real = Some(coord);
            }
            let _ = writeln!(out, "element: REAL PRECISION");
        }
        (3, 5) => {
            let coord = state.coord();
            let Some(corners) = points(params, 0, 2, &coord) else {
                let _ = writeln!(out, "element: CLIP RECTANGLE");
                return;
            };
            let _ = write!(out, "clip rectangle:");
            for corner in &corners {
                let _ = write!(out, " ({},{})", corner.0, corner.1);
            }
            let _ = writeln!(out);
        }
        (4, 1) | (4, 2) | (4, 3) | (4, 7) => {
            let name = match id {
                1 => "polyline",
                2 => "disjoint polyline",
                3 => "polymarker",
                _ => "polygon",
            };
            render_point_list(out, state, name, params, 0, 0);
        }
        (4, 8) => {
            // POLYGON SET: point + 2-byte edge visibility flag per vertex.
            render_point_list(out, state, "polygon set", params, 0, 2);
        }
        (4, 12) => {
            let coord = state.coord();
            let Some(values) = values(params, 0, 3, &coord) else {
                let _ = writeln!(out, "element: CIRCLE");
                return;
            };
            let _ = writeln!(
                out,
                "circle: centre ({},{}) radius {}",
                values[0], values[1], values[2]
            );
        }
        (4, 4) => {
            let coord = state.coord();
            let Some(text) = tail_text(params, 2 * coord.size()) else {
                let _ = writeln!(out, "element: TEXT (the string was not read)");
                return;
            };
            let position = values(params, 0, 2, &coord);
            match position {
                Some(p) => {
                    let _ = writeln!(out, "text: {text} at ({},{})", p[0], p[1]);
                }
                None => {
                    let _ = writeln!(out, "text: {text}");
                }
            }
        }
        (4, 5) => {
            let coord = state.coord();
            let Some(text) = tail_text(params, 4 * coord.size()) else {
                let _ = writeln!(out, "element: RESTRICTED TEXT (the string was not read)");
                return;
            };
            let position = values(params, 2 * coord.size(), 2, &coord);
            match position {
                Some(p) => {
                    let _ = writeln!(out, "restricted text: {text} at ({},{})", p[0], p[1]);
                }
                None => {
                    let _ = writeln!(out, "restricted text: {text}");
                }
            }
        }
        (4, 6) => {
            let Some(text) = tail_text(params, 0) else {
                let _ = writeln!(out, "element: APPEND TEXT (the string was not read)");
                return;
            };
            let _ = writeln!(out, "append text: {text}");
        }
        (6, _) => {
            let _ = writeln!(out, "element: ESCAPE {id}");
        }
        _ => match element_name(class, id, state.version) {
            Some(name) => {
                let _ = writeln!(out, "element: {name}");
            }
            None => {
                let _ = writeln!(out, "element: class {class} id {id}");
            }
        },
    }
}

/// Renders a coordinate pair list with `trailing` extra bytes per vertex.
fn render_point_list(
    out: &mut String,
    state: &State,
    name: &str,
    params: &[u8],
    offset: usize,
    trailing: usize,
) {
    let coord = state.coord();
    let stride = 2 * coord.size() + trailing;
    if stride == 0 {
        let _ = writeln!(out, "element: {name}");
        return;
    }
    let count = params.len().saturating_sub(offset) / stride;
    if count == 0 {
        let _ = writeln!(out, "element: {name}");
        return;
    }
    let _ = write!(out, "{name}:");
    let mut at = offset;
    for _ in 0..count {
        let Some(x) = coord.read(&params[at..]) else {
            break;
        };
        let Some(y) = coord.read(&params[at + coord.size()..]) else {
            break;
        };
        let _ = write!(out, " ({},{})", x, y);
        at += stride;
    }
    let left = params.len() - at;
    if left > 0 {
        let _ = write!(out, " [{left} bytes not read]");
    }
    let _ = writeln!(out);
}

#[derive(Clone, Copy)]
enum Coord {
    Int {
        bytes: usize,
    },
    Ieee {
        bytes: usize,
    },
    Fixed {
        bytes: usize,
        frac: u32,
    },
    /// ISO 8509-3 sign/exponent/mantissa real.
    Exp {
        bytes: usize,
        exp_bits: u32,
        mant_bits: u32,
        bias: i32,
    },
}

impl Coord {
    fn size(&self) -> usize {
        match *self {
            Coord::Int { bytes } | Coord::Ieee { bytes } | Coord::Fixed { bytes, .. } => bytes,
            Coord::Exp { bytes, .. } => bytes,
        }
    }

    fn read(&self, data: &[u8]) -> Option<Number> {
        match *self {
            Coord::Int { bytes } => read_int(data, bytes).map(Number::Int),
            Coord::Ieee { bytes } => match bytes {
                4 => Some(Number::Real(f64::from(f32::from_bits(u32::from_be_bytes(
                    four(data)?,
                ))))),
                8 => Some(Number::Real(f64::from_bits(u64::from_be_bytes(eight(
                    data,
                )?)))),
                _ => None,
            },
            Coord::Fixed { bytes, frac } => {
                read_int(data, bytes).map(|v| Number::Real(v as f64 / (1u64 << frac) as f64))
            }
            Coord::Exp {
                bytes,
                exp_bits,
                mant_bits,
                bias,
            } => read_exp(data, bytes, exp_bits, mant_bits, bias),
        }
    }
}

enum Number {
    Int(i64),
    Real(f64),
}

impl core::fmt::Display for Number {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Number::Int(v) => write!(f, "{v}"),
            Number::Real(v) => write!(f, "{}", real(*v)),
        }
    }
}

fn real(value: f64) -> String {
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

fn read_int(data: &[u8], bytes: usize) -> Option<i64> {
    if bytes == 0 || bytes > 8 || data.len() < bytes {
        return None;
    }
    let mut value: i64 = 0;
    for &byte in &data[..bytes] {
        value = (value << 8) | i64::from(byte);
    }
    let bits = 8 * bytes as u32;
    if bits < 64 {
        let sign = 1i64 << (bits - 1);
        if value & sign != 0 {
            value -= 1i64 << bits;
        }
    }
    Some(value)
}

fn be_int(params: &[u8]) -> Option<i64> {
    if params.is_empty() || params.len() > 8 {
        return None;
    }
    let mut value: i64 = 0;
    for &byte in params {
        value = (value << 8) | i64::from(byte);
    }
    Some(value)
}

fn be_u16(params: &[u8], offset: usize) -> Option<u16> {
    if params.len() < offset + 2 {
        return None;
    }
    Some(u16::from_be_bytes([params[offset], params[offset + 1]]))
}

fn four(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() < 4 {
        return None;
    }
    Some([data[0], data[1], data[2], data[3]])
}

fn eight(data: &[u8]) -> Option<[u8; 8]> {
    if data.len() < 8 {
        return None;
    }
    Some([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ])
}

fn read_exp(data: &[u8], bytes: usize, exp_bits: u32, mant_bits: u32, bias: i32) -> Option<Number> {
    if data.len() < bytes || bytes == 0 || bytes > 8 {
        return None;
    }
    let mut bits: u64 = 0;
    for &byte in &data[..bytes] {
        bits = (bits << 8) | u64::from(byte);
    }
    let total = 8 * bytes as u32;
    let sign = if total < 64 && bits >> (total - 1) & 1 == 1 {
        -1.0
    } else {
        1.0
    };
    let exp_mask = (1u64 << exp_bits) - 1;
    let mant_mask = (1u64 << mant_bits) - 1;
    let exponent = ((bits >> mant_bits) & exp_mask) as i32;
    let mantissa = (bits & mant_mask) as f64 / (1u64 << mant_bits) as f64;
    if exponent == 0 {
        return Some(Number::Real(0.0));
    }
    let scale = crate::pow2_i32(exponent - bias);
    Some(Number::Real(sign * (1.0 + mantissa) * scale))
}

/// Maps INTEGER PRECISION (8/16/32 bits or 1/2/4 bytes) to byte width.
fn int_bytes(value: u32) -> Option<usize> {
    match value {
        8 | 1 => Some(1),
        16 | 2 => Some(2),
        32 | 4 => Some(4),
        _ => None,
    }
}

/// Parses REAL PRECISION (`(form, exp_or_hi, mant_or_lo)` or ISO 8509-3 `(exp, mant, bias)`).
fn real_format(params: &[u8]) -> Option<Coord> {
    let form = be_u16(params, 0)? as u32;
    let first = be_u16(params, 2)? as u32;
    let second = be_u16(params, 4)? as u32;

    // (form, bits, bits)
    if form <= 1 && first >= 2 && second >= 1 {
        let total = first + second;
        if total == 32 || total == 64 {
            return Some(match form {
                0 => Coord::Ieee { bytes: 4 },
                _ => Coord::Fixed {
                    bytes: 4,
                    frac: second,
                },
            });
        }
        if total == 16 {
            return Some(match form {
                0 => Coord::Ieee { bytes: 2 },
                _ => Coord::Fixed {
                    bytes: 2,
                    frac: second,
                },
            });
        }
    }

    // (exponent size, mantissa size, bias)
    let total = 1 + first + second;
    if first >= 1 && second >= 1 && (total == 16 || total == 32 || total == 64) {
        return Some(Coord::Exp {
            bytes: (total / 8) as usize,
            exp_bits: first,
            mant_bits: second,
            bias: form as i32,
        });
    }
    None
}

fn points(
    params: &[u8],
    offset: usize,
    count: usize,
    coord: &Coord,
) -> Option<Vec<(Number, Number)>> {
    let size = coord.size();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = offset + i * 2 * size;
        let x = coord.read(params.get(at..)?)?;
        let y = coord.read(params.get(at + size..)?)?;
        out.push((x, y));
    }
    Some(out)
}

fn values(params: &[u8], offset: usize, count: usize, coord: &Coord) -> Option<Vec<Number>> {
    let size = coord.size();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = offset + i * size;
        out.push(coord.read(params.get(at..)?)?);
    }
    Some(out)
}

/// Decodes BEGIN METAFILE name (character-counted in 1-byte G0 or 2-byte UCS-2).
fn metafile_name(params: &[u8]) -> String {
    let Some(&count) = params.first() else {
        return String::new();
    };
    let body = &params[1..];
    let count = count as usize;
    if body.len() == 2 * count {
        return decode_ucs2(body);
    }
    trim_tail(&decode_g0(body))
}

/// Decodes METAFILE DESCRIPTION, stripping outer WebCGM profile quotes.
fn description(params: &[u8]) -> String {
    let Some(&count) = params.first() else {
        return String::new();
    };
    let body = &params[1..];
    let count = count as usize;
    let text = if body.len() == 2 * count {
        decode_ucs2(body)
    } else {
        trim_tail(&decode_g0(body))
    };
    let quoted = text.len() >= 2 && text.starts_with('"') && text.ends_with('"');
    if quoted {
        text[1..text.len() - 1].to_string()
    } else {
        text
    }
}

/// Extracts length-prefixed CGM text from `params[from..]` (1-byte length or 255 + 16-bit partitions).
fn tail_text(params: &[u8], from: usize) -> Option<String> {
    for p in from..params.len() {
        let n = params[p] as usize;
        if n == params.len() - p - 1 && is_text(&params[p + 1..]) {
            return Some(decode_g0(&params[p + 1..]));
        }
    }
    for p in from..params.len() {
        if params[p] != 255 {
            continue;
        }
        let mut total = 0usize;
        let mut q = p + 1;
        loop {
            let word = be_u16(params, q)?;
            total += (word & 0x7FFF) as usize;
            q += 2;
            if word & 0x8000 == 0 {
                break;
            }
        }
        let end = q + total;
        if end <= params.len() && is_text(&params[q..end]) {
            return Some(decode_g0(&params[q..end]));
        }
    }
    None
}

fn is_text(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, 0x09 | 0x0A | 0x0D | 0x20..=0x7E | 0x80..=0xFF))
}

/// Decodes G0 text as UTF-8 with ISO-8859-1 fallback.
fn decode_g0(bytes: &[u8]) -> String {
    match core::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|byte| *byte as char).collect(),
    }
}

fn decode_ucs2(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let unit = u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        i += 2;
        match char::from_u32(u32::from(unit)) {
            Some(c) => out.push(c),
            None => out.push('\u{fffd}'),
        }
    }
    out
}

fn trim_tail(text: &str) -> String {
    text.trim_end_matches([' ', '\0']).to_string()
}

/// Maps CGM `(class, id)` to standard element names (class 2 depends on v1 ISO 8509-3 vs v2+ ISO 8632-3).
fn element_name(class: u8, id: u8, version: Option<u32>) -> Option<&'static str> {
    match class {
        0 => match id {
            1 => Some("BEGIN METAFILE"),
            2 => Some("END METAFILE"),
            3 => Some("BEGIN PICTURE"),
            4 => Some("BEGIN PICTURE BODY"),
            5 => Some("END PICTURE"),
            6 => Some("BEGIN SEGMENT"),
            7 => Some("END SEGMENT"),
            8 => Some("BEGIN FIGURE"),
            9 => Some("END FIGURE"),
            13 => Some("BEGIN PROTECTION REGION"),
            14 => Some("END PROTECTION REGION"),
            15 => Some("BEGIN COMPOUND LINE"),
            16 => Some("END COMPOUND LINE"),
            17 => Some("BEGIN COMPOUND TEXT PATH"),
            18 => Some("END COMPOUND TEXT PATH"),
            19 => Some("BEGIN TILE ARRAY"),
            20 => Some("END TILE ARRAY"),
            21 => Some("BEGIN APPLICATION STRUCTURE"),
            22 => Some("BEGIN APPLICATION STRUCTURE BODY"),
            23 => Some("END APPLICATION STRUCTURE"),
            _ => None,
        },
        1 => match id {
            1 => Some("METAFILE VERSION"),
            2 => Some("METAFILE DESCRIPTION"),
            3 => Some("VDC TYPE"),
            4 => Some("INTEGER PRECISION"),
            5 => Some("REAL PRECISION"),
            6 => Some("INDEX PRECISION"),
            7 => Some("COLOUR PRECISION"),
            8 => Some("COLOUR INDEX PRECISION"),
            9 => Some("MAXIMUM COLOUR INDEX"),
            10 => Some("COLOUR VALUE EXTENT"),
            11 => Some("METAFILE ELEMENT LIST"),
            12 => Some("METAFILE DEFAULTS REPLACEMENT"),
            13 => Some("FONT LIST"),
            14 => Some("CHARACTER SET LIST"),
            15 => Some("CHARACTER CODING ANNOUNCER"),
            16 => Some("NAME PRECISION"),
            17 => Some("MAXIMUM VDC EXTENT"),
            18 => Some("SEGMENT PRIORITY EXTENT"),
            19 => Some("COLOUR MODEL"),
            20 => Some("COLOUR CALIBRATION"),
            21 => Some("FONT PROPERTIES"),
            22 => Some("GLYPH MAPPING"),
            23 => Some("SYMBOL LIBRARY LIST"),
            _ => None,
        },
        2 => picture_name(id, version),
        3 => match id {
            1 => Some("VDC INTEGER PRECISION"),
            2 => Some("VDC REAL PRECISION"),
            3 => Some("AUXILIARY COLOUR"),
            4 => Some("TRANSPARENCY"),
            5 => Some("CLIP RECTANGLE"),
            6 => Some("CLIP INDICATOR"),
            7 => Some("LINE CLIPPING MODE"),
            8 => Some("MARKER CLIPPING MODE"),
            9 => Some("EDGE CLIPPING MODE"),
            10 => Some("NEW REGION"),
            11 => Some("SAVE PRIMITIVE CONTEXT"),
            12 => Some("RESTORE PRIMITIVE CONTEXT"),
            17 => Some("PROTECTION REGION INDICATOR"),
            18 => Some("GENERALIZED TEXT PATH MODE"),
            19 => Some("MITRE LIMIT"),
            20 => Some("TRANSPARENT CELL COLOUR"),
            _ => None,
        },
        4 => match id {
            1 => Some("POLYLINE"),
            2 => Some("DISJOINT POLYLINE"),
            3 => Some("POLYMARKER"),
            4 => Some("TEXT"),
            5 => Some("RESTRICTED TEXT"),
            6 => Some("APPEND TEXT"),
            7 => Some("POLYGON"),
            8 => Some("POLYGON SET"),
            9 => Some("CELL ARRAY"),
            10 => Some("GENERALIZED DRAWING PRIMITIVE"),
            11 => Some("RECTANGLE"),
            12 => Some("CIRCLE"),
            13 => Some("CIRCULAR ARC 3 POINT"),
            14 => Some("CIRCULAR ARC 3 POINT CLOSE"),
            15 => Some("CIRCULAR ARC CENTRE"),
            16 => Some("CIRCULAR ARC CENTRE CLOSE"),
            17 => Some("ELLIPSE"),
            18 => Some("ELLIPTICAL ARC"),
            19 => Some("ELLIPTICAL ARC CLOSE"),
            20 => Some("CIRCULAR ARC CENTRE REVERSED"),
            21 => Some("CONNECTING EDGE"),
            22 => Some("HYPERBOLIC ARC"),
            23 => Some("PARABOLIC ARC"),
            24 => Some("NON-UNIFORM B-SPLINE"),
            25 => Some("NON-UNIFORM RATIONAL B-SPLINE"),
            26 => Some("POLYBEZIER"),
            27 => Some("POLYSYMBOL"),
            28 => Some("BITONAL TILE"),
            29 => Some("TILE"),
            _ => None,
        },
        5 => match id {
            1 => Some("LINE BUNDLE INDEX"),
            2 => Some("LINE TYPE"),
            3 => Some("LINE WIDTH"),
            4 => Some("LINE COLOUR"),
            5 => Some("MARKER BUNDLE INDEX"),
            6 => Some("MARKER TYPE"),
            7 => Some("MARKER SIZE"),
            8 => Some("MARKER COLOUR"),
            9 => Some("TEXT BUNDLE INDEX"),
            10 => Some("TEXT FONT INDEX"),
            11 => Some("TEXT PRECISION"),
            12 => Some("CHARACTER EXPANSION FACTOR"),
            13 => Some("CHARACTER SPACING"),
            14 => Some("TEXT COLOUR"),
            15 => Some("CHARACTER HEIGHT"),
            16 => Some("CHARACTER ORIENTATION"),
            17 => Some("TEXT PATH"),
            18 => Some("TEXT ALIGNMENT"),
            19 => Some("CHARACTER SET INDEX"),
            20 => Some("ALTERNATE CHARACTER SET INDEX"),
            21 => Some("INTERIOR STYLE"),
            22 => Some("FILL COLOUR"),
            23 => Some("HATCH INDEX"),
            24 => Some("PATTERN INDEX"),
            25 => Some("FILL BUNDLE INDEX"),
            26 => Some("EDGE BUNDLE INDEX"),
            27 => Some("EDGE TYPE"),
            28 => Some("EDGE WIDTH"),
            29 => Some("EDGE COLOUR"),
            30 => Some("EDGE VISIBILITY"),
            31 => Some("FILL REFERENCE POINT"),
            32 => Some("PATTERN TABLE"),
            33 => Some("PATTERN SIZE"),
            37 => Some("LINE CAP"),
            38 => Some("LINE JOIN"),
            39 => Some("LINE TYPE CONTINUATION"),
            40 => Some("LINE TYPE INITIAL OFFSET"),
            44 => Some("EDGE CAP"),
            45 => Some("EDGE JOIN"),
            46 => Some("EDGE TYPE CONTINUATION"),
            47 => Some("EDGE TYPE INITIAL OFFSET"),
            _ => None,
        },
        7 => match id {
            1 => Some("MESSAGE"),
            2 => Some("APPLICATION DATA"),
            _ => None,
        },
        8 => match id {
            1 => Some("COPY SEGMENT"),
            2 => Some("INHERITANCE FILTER"),
            3 => Some("CLIP INHERITANCE"),
            4 => Some("SEGMENT TRANSFORMATION"),
            5 => Some("SEGMENT HIGHLIGHTING"),
            6 => Some("SEGMENT DISPLAY PRIORITY"),
            7 => Some("SEGMENT PICK PRIORITY"),
            _ => None,
        },
        9 => match id {
            1 => Some("APPLICATION STRUCTURE ATTRIBUTE"),
            _ => None,
        },
        _ => None,
    }
}

fn picture_name(id: u8, version: Option<u32>) -> Option<&'static str> {
    match version {
        Some(1) => match id {
            1 => Some("PICTURE DESCRIPTOR"),
            2 => Some("PICTURE DATA"),
            3 => Some("PICTURE ASPECT RATIO"),
            4 => Some("PICTURE SCALING"),
            5 => Some("SCALING MODE"),
            6 => Some("PICTURE VISIBILITY"),
            7 => Some("PICTURE CLIP RECTANGLE"),
            8 => Some("BACKGROUND COLOUR"),
            _ => None,
        },
        Some(version) if version >= 2 => match id {
            1 => Some("SCALING MODE"),
            2 => Some("COLOUR SELECTION MODE"),
            3 => Some("LINE WIDTH SPECIFICATION MODE"),
            4 => Some("MARKER SIZE SPECIFICATION MODE"),
            5 => Some("EDGE WIDTH SPECIFICATION MODE"),
            6 => Some("VDC EXTENT"),
            7 => Some("BACKGROUND COLOUR"),
            8 => Some("DEVICE VIEWPORT"),
            9 => Some("DEVICE VIEWPORT SPECIFICATION MODE"),
            10 => Some("DEVICE VIEWPORT MAPPING"),
            11 => Some("LINE REPRESENTATION"),
            12 => Some("MARKER REPRESENTATION"),
            13 => Some("TEXT REPRESENTATION"),
            14 => Some("FILL REPRESENTATION"),
            15 => Some("EDGE REPRESENTATION"),
            20 => Some("APPLICATION STRUCTURE DIRECTORY"),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    const CGM: &[u8] = include_bytes!("../testdata/sample.cgm");

    fn element(class: u8, id: u8, params: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let word = (u16::from(class) << 12) | (u16::from(id) << 5) | params.len() as u16;
        out.extend_from_slice(&word.to_be_bytes());
        out.extend_from_slice(params);
        if params.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    #[test]
    fn a_cgm_renders_what_the_file_does_not() {
        assert!(
            !contains(CGM, b"polyline"),
            "the fixture is a binary metafile"
        );
        assert!(
            !contains(CGM, b"(100,100)"),
            "the fixture is a binary metafile"
        );
        assert!(
            contains(CGM, b"CONTRATO ACME"),
            "the text is a string in the file"
        );
        assert!(
            !contains(CGM, b"CONTRATO ACME at (10,20)"),
            "the pair is not"
        );
        let out = render_cgm(CGM).expect("a cgm is ours");
        assert!(
            out.contains("polyline: (100,100) (200,200) (300,50)"),
            "{out}"
        );
        assert!(out.contains("circle: centre (500,500) radius 100"), "{out}");
        assert!(out.contains("text: CONTRATO ACME at (10,20)"), "{out}");
    }

    #[test]
    fn a_cgm_renders_its_header() {
        let out = render_cgm(CGM).expect("a cgm is ours");
        assert!(out.contains("metafile: SAMPLE"), "{out}");
        assert!(out.contains("version: 1"), "{out}");
        assert!(out.contains("description: ProfileId:WebCGM"), "{out}");
    }

    #[test]
    fn a_cgm_renders_its_elements_in_order() {
        let out = render_cgm(CGM).expect("a cgm is ours");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines,
            vec![
                "metafile: SAMPLE",
                "version: 1",
                "description: ProfileId:WebCGM",
                "element: VDC TYPE",
                "element: INTEGER PRECISION",
                "element: BEGIN PICTURE",
                "element: BEGIN PICTURE BODY",
                "clip rectangle: (0,0) (4000,4000)",
                "polyline: (100,100) (200,200) (300,50)",
                "circle: centre (500,500) radius 100",
                "text: CONTRATO ACME at (10,20)",
                "element: END PICTURE",
                "element: END METAFILE",
            ],
            "{out}"
        );
    }

    #[test]
    fn a_well_formed_walk_yields_the_expected_names() {
        let mut file = Vec::new();
        file.extend_from_slice(&element(0, 1, b"\x03ABC"));
        file.extend_from_slice(&element(1, 1, &[0x00, 0x01]));
        file.extend_from_slice(&element(0, 3, &[0x00]));
        file.extend_from_slice(&element(0, 4, &[]));
        file.extend_from_slice(&element(4, 17, &[0, 0, 0, 0, 0, 0]));
        file.extend_from_slice(&element(0, 5, &[]));
        file.extend_from_slice(&element(0, 2, &[]));
        let out = render_cgm(&file).expect("a cgm is ours");
        assert!(out.contains("metafile: ABC"), "{out}");
        assert!(out.contains("version: 1"), "{out}");
        assert!(out.contains("element: BEGIN PICTURE"), "{out}");
        assert!(out.contains("element: BEGIN PICTURE BODY"), "{out}");
        assert!(out.contains("element: ELLIPSE"), "{out}");
        assert!(out.contains("element: END METAFILE"), "{out}");
    }

    #[test]
    fn the_padding_rule_is_exercised() {
        let mut file = Vec::new();
        file.extend_from_slice(&element(0, 1, b"\x03ABC"));
        file.extend_from_slice(&element(1, 1, &[0x00, 0x01]));
        file.extend_from_slice(&element(4, 1, &[0, 1, 0, 2]));
        file.extend_from_slice(&element(0, 2, &[]));
        assert_eq!(file.len() % 2, 0);
        let out = render_cgm(&file).expect("a cgm is ours");
        assert!(out.contains("polyline: (1,2)"), "{out}");
        assert!(out.contains("element: END METAFILE"), "{out}");
    }

    #[test]
    fn a_long_form_element_is_read() {
        let mut file = Vec::new();
        file.extend_from_slice(&element(0, 1, b"\x03ABC"));
        file.extend_from_slice(&element(1, 1, &[0x00, 0x01]));
        let word = (4u16 << 12) | (1u16 << 5) | 31;
        file.extend_from_slice(&word.to_be_bytes());
        file.extend_from_slice(&0x8004u16.to_be_bytes());
        file.extend_from_slice(&[0x00, 0x01, 0x00, 0x02]);
        file.extend_from_slice(&0x0004u16.to_be_bytes());
        file.extend_from_slice(&[0x00, 0x02, 0x00, 0x03]);
        file.extend_from_slice(&element(0, 2, &[]));
        let out = render_cgm(&file).expect("a cgm is ours");
        assert!(out.contains("polyline: (1,2) (2,3)"), "{out}");
    }

    #[test]
    fn a_file_that_is_not_a_cgm_is_declined() {
        let err = render_cgm(b"not a metafile at all").expect_err("not a cgm");
        assert!(err.is_decline(), "{err}");
        let err = render_cgm(b"\x00").expect_err("not a cgm");
        assert!(err.is_decline(), "{err}");
        let mut file = Vec::new();
        file.extend_from_slice(&element(1, 1, &[0x00, 0x01]));
        let err = render_cgm(&file).expect_err("not a cgm");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn a_truncated_cgm_is_an_error_and_not_a_panic() {
        let cut = &CGM[..CGM.len() / 2];
        let err = render_cgm(cut).expect_err("truncated");
        assert!(!err.is_decline(), "{err}");
    }

    #[test]
    fn a_trailing_byte_is_an_error() {
        let mut file = CGM.to_vec();
        file.push(0);
        let err = render_cgm(&file).expect_err("a trailing byte");
        assert!(!err.is_decline(), "{err}");
    }

    /// Regression fixture: odd-length parameter list missing its trailing pad byte at EOF.
    const CGM_WITHOUT_ITS_PAD: &[u8] = &[
        0x00, 0x31, 0x2e, 0x78, 0x30, 0x02, 0x01, 0x63, 0x2c, 0x2b, 0x0d, 0x15, 0x3d, 0xfe, 0xff,
        0x0a, 0x00, 0xff, 0x93,
    ];

    #[test]
    fn a_file_that_ends_inside_the_padding_is_an_error_and_not_a_panic() {
        assert_eq!(CGM_WITHOUT_ITS_PAD.len(), 19);
        let err = render_cgm(CGM_WITHOUT_ITS_PAD).expect_err("the file ends inside the padding");
        assert!(!err.is_decline(), "{err}");
        assert!(
            err.to_string().contains("padding"),
            "the refusal is about the padding: {err}"
        );
    }

    #[test]
    fn a_long_form_element_that_ends_inside_the_padding_is_an_error() {
        let mut file = Vec::new();
        let word = (1u16 << 5) | 31;
        file.extend_from_slice(&word.to_be_bytes());
        file.extend_from_slice(&1u16.to_be_bytes());
        file.push(0xaa);
        let err = render_cgm(&file).expect_err("the file ends inside the padding");
        assert!(!err.is_decline(), "{err}");
        assert!(
            err.to_string().contains("padding"),
            "the refusal is about the padding: {err}"
        );
    }

    #[test]
    fn the_pad_byte_is_read_when_it_is_there() {
        let mut file = CGM_WITHOUT_ITS_PAD.to_vec();
        file.push(0);
        let out = render_cgm(&file).expect("the pad byte is there");
        assert!(out.starts_with("metafile:"), "{out}");
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}
