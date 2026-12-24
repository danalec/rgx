// SPDX-License-Identifier: AGPL-3.0-only

//! FlatGeobuf (`.fgb`) geospatial streaming format adapter.
//!
//! Reads the 8-byte `"fgb\x03fgb*"` magic, size-prefixed FlatBuffers
//! `Header` (layer name, title, description, geometry type, CRS, column
//! definitions), skips any optional Hilbert R-tree spatial index in O(1), and
//! dumps feature attributes in grep-friendly TSV lines in `#![no_std]` +
//! `alloc`.

use alloc::borrow::Cow;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_COLUMNS: usize = 4096;
const MAX_FEATURES: usize = 10_000;
const MAX_OUT: usize = 2 * 1024 * 1024;
const R_TREE_NODE_BYTES: usize = 40;

#[inline]
fn push_u64(out: &mut String, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_i64(out: &mut String, n: i64) {
    if n < 0 {
        out.push('-');
    }
    push_u64(out, n.unsigned_abs());
}

#[inline]
fn push_lossy_utf8(out: &mut String, bytes: &[u8]) {
    if let Ok(txt) = core::str::from_utf8(bytes) {
        out.push_str(txt);
    } else {
        for chunk in bytes.utf8_chunks() {
            out.push_str(chunk.valid());
            if !chunk.invalid().is_empty() {
                out.push('\u{FFFD}');
            }
        }
    }
}

/// Dedicated FlatGeobuf (`.fgb`) geospatial reader.
pub struct FlatGeobuf;

impl Adapter for FlatGeobuf {
    fn name(&self) -> &'static str {
        "flatgeobuf"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["fgb"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(hdr) = parse_fgb_header(data) else {
            decline!("not a FlatGeobuf v3 file");
        };
        Ok(Outcome::Text(stream_fgb(data, &hdr).into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let Some(hdr) = parse_fgb_header(data) else {
            decline!("not a FlatGeobuf v3 file");
        };
        let s = stream_fgb(data, &hdr);
        crate::emit_text_chunks(&s, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(hdr) = parse_fgb_header(data) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(4 + hdr.columns.len());
        if !hdr.name.is_empty() {
            out.push(Field::new("fgb.name", &hdr.name));
        }
        if !hdr.crs.is_empty() {
            out.push(Field::new("fgb.crs", &hdr.crs));
        }
        out.push(Field::new("fgb.geometry_type", hdr.geometry_type));
        if let Some(cnt) = hdr.features_count {
            out.push(Field::new("fgb.features", &cnt.to_string()));
        }
        for c in &hdr.columns {
            if !c.name.is_empty() {
                out.push(Field::new("fgb.column", &c.name));
            }
        }
        out
    }
}

#[inline]
fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    let chunk = b.get(o..)?.first_chunk::<2>()?;
    Some(u16::from_le_bytes(*chunk))
}

#[inline]
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    let chunk = b.get(o..)?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*chunk))
}

#[inline]
fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    rd_u32(b, o).map(|v| v as i32)
}

#[inline]
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    let chunk = b.get(o..)?.first_chunk::<8>()?;
    Some(u64::from_le_bytes(*chunk))
}

#[derive(Clone, Copy)]
struct FbTable<'a> {
    buf: &'a [u8],
    pos: usize,
    vtable_pos: usize,
    vtable_len: usize,
}

impl<'a> FbTable<'a> {
    fn from_root(buf: &'a [u8]) -> Option<Self> {
        let root_off = rd_u32(buf, 0)? as usize;
        Self::from_offset(buf, root_off)
    }

    fn from_offset(buf: &'a [u8], pos: usize) -> Option<Self> {
        let voff = rd_i32(buf, pos)?;
        let vtable_pos = if voff >= 0 {
            pos.checked_sub(voff as usize)?
        } else {
            pos.checked_add(voff.unsigned_abs() as usize)?
        };
        let vtable_len = rd_u16(buf, vtable_pos)? as usize;
        if vtable_len < 4 || vtable_pos.checked_add(vtable_len)? > buf.len() {
            return None;
        }
        Some(Self {
            buf,
            pos,
            vtable_pos,
            vtable_len,
        })
    }

    fn field_pos(&self, slot: usize) -> Option<usize> {
        let vslot = 4usize.checked_add(slot.checked_mul(2)?)?;
        if vslot.checked_add(2)? > self.vtable_len {
            return None;
        }
        let foff = rd_u16(self.buf, self.vtable_pos + vslot)? as usize;
        if foff == 0 {
            return None;
        }
        let abs = self.pos.checked_add(foff)?;
        if abs >= self.buf.len() {
            return None;
        }
        Some(abs)
    }

    fn follow_rel(&self, field_pos: usize) -> Option<usize> {
        let rel = rd_u32(self.buf, field_pos)? as usize;
        let target = field_pos.checked_add(rel)?;
        if target >= self.buf.len() {
            return None;
        }
        Some(target)
    }

    fn get_u8(&self, slot: usize) -> Option<u8> {
        self.buf.get(self.field_pos(slot)?).copied()
    }

    fn get_u16(&self, slot: usize) -> Option<u16> {
        rd_u16(self.buf, self.field_pos(slot)?)
    }

    fn get_i32(&self, slot: usize) -> Option<i32> {
        rd_i32(self.buf, self.field_pos(slot)?)
    }

    fn get_u64(&self, slot: usize) -> Option<u64> {
        rd_u64(self.buf, self.field_pos(slot)?)
    }

    fn get_str_capped(&self, slot: usize, max: usize) -> Option<Cow<'a, str>> {
        let fpos = self.field_pos(slot)?;
        let spos = self.follow_rel(fpos)?;
        let slen = rd_u32(self.buf, spos)? as usize;
        let start = spos.checked_add(4)?;
        let end = start.checked_add(slen)?;
        if end > self.buf.len() {
            return None;
        }
        let raw = &self.buf[start..end];
        Some(match core::str::from_utf8(raw) {
            Ok(s) => {
                if s.len() > max {
                    Cow::Borrowed(&s[..s.floor_char_boundary(max)])
                } else {
                    Cow::Borrowed(s)
                }
            }
            Err(_) => {
                let mut s = String::from_utf8_lossy(raw).into_owned();
                if s.len() > max {
                    s.truncate(s.floor_char_boundary(max));
                }
                Cow::Owned(s)
            }
        })
    }

    fn get_table(&self, slot: usize) -> Option<FbTable<'a>> {
        let fpos = self.field_pos(slot)?;
        let tpos = self.follow_rel(fpos)?;
        FbTable::from_offset(self.buf, tpos)
    }

    fn get_bytes_slice(&self, slot: usize) -> Option<&'a [u8]> {
        let fpos = self.field_pos(slot)?;
        let vpos = self.follow_rel(fpos)?;
        let len = rd_u32(self.buf, vpos)? as usize;
        let start = vpos.checked_add(4)?;
        let end = start.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        Some(&self.buf[start..end])
    }

    fn get_f64_vec(&self, slot: usize, max_items: usize) -> Vec<f64> {
        let Some(fpos) = self.field_pos(slot) else {
            return Vec::new();
        };
        let Some(vpos) = self.follow_rel(fpos) else {
            return Vec::new();
        };
        let Some(len) = rd_u32(self.buf, vpos) else {
            return Vec::new();
        };
        let count = (len as usize).min(max_items);
        let Some(start) = vpos.checked_add(4) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count.min(16));
        for i in 0..count {
            let Some(off) = i.checked_mul(8).and_then(|d| start.checked_add(d)) else {
                break;
            };
            let Some(raw) = rd_u64(self.buf, off) else {
                break;
            };
            out.push(f64::from_bits(raw));
        }
        out
    }

    fn table_vec_meta(&self, slot: usize, max_items: usize) -> Option<(usize, usize)> {
        let fpos = self.field_pos(slot)?;
        let vpos = self.follow_rel(fpos)?;
        let len = rd_u32(self.buf, vpos)? as usize;
        let count = len.min(max_items);
        let start = vpos.checked_add(4)?;
        Some((start, count))
    }

    fn table_vec_at(&self, start: usize, idx: usize) -> Option<FbTable<'a>> {
        let epos = idx.checked_mul(4).and_then(|d| start.checked_add(d))?;
        let tpos = self.follow_rel(epos)?;
        FbTable::from_offset(self.buf, tpos)
    }
}

fn geometry_type_name(code: u8) -> &'static str {
    match code {
        0 => "Unknown",
        1 => "Point",
        2 => "LineString",
        3 => "Polygon",
        4 => "MultiPoint",
        5 => "MultiLineString",
        6 => "MultiPolygon",
        7 => "GeometryCollection",
        8 => "CircularString",
        9 => "CompoundCurve",
        10 => "CurvePolygon",
        11 => "MultiCurve",
        12 => "MultiSurface",
        13 => "Curve",
        14 => "Surface",
        15 => "PolyhedralSurface",
        16 => "TIN",
        17 => "Triangle",
        _ => "Unknown",
    }
}

#[derive(Clone, Copy)]
enum ColType {
    Byte,
    UByte,
    Bool,
    Short,
    UShort,
    Int,
    UInt,
    Long,
    ULong,
    Float,
    Double,
    String,
    Json,
    DateTime,
    Binary,
    Unknown,
}

impl ColType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Byte,
            1 => Self::UByte,
            2 => Self::Bool,
            3 => Self::Short,
            4 => Self::UShort,
            5 => Self::Int,
            6 => Self::UInt,
            7 => Self::Long,
            8 => Self::ULong,
            9 => Self::Float,
            10 => Self::Double,
            11 => Self::String,
            12 => Self::Json,
            13 => Self::DateTime,
            14 => Self::Binary,
            _ => Self::Unknown,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Byte => "Byte",
            Self::UByte => "UByte",
            Self::Bool => "Bool",
            Self::Short => "Short",
            Self::UShort => "UShort",
            Self::Int => "Int",
            Self::UInt => "UInt",
            Self::Long => "Long",
            Self::ULong => "ULong",
            Self::Float => "Float",
            Self::Double => "Double",
            Self::String => "String",
            Self::Json => "Json",
            Self::DateTime => "DateTime",
            Self::Binary => "Binary",
            Self::Unknown => "Unknown",
        }
    }
}

struct FgbCol<'a> {
    name: Cow<'a, str>,
    ctype: ColType,
}

struct FgbHeader<'a> {
    name: Cow<'a, str>,
    title: Cow<'a, str>,
    description: Cow<'a, str>,
    metadata: Cow<'a, str>,
    crs: Cow<'a, str>,
    envelope: Vec<f64>,
    geometry_type: &'static str,
    features_count: Option<u64>,
    columns: Vec<FgbCol<'a>>,
    features_offset: usize,
    stored_bytes: usize,
}

/// Compute total size in bytes of the packed Hilbert R-tree index.
fn rtree_byte_len(features_count: u64, node_size: u16) -> Option<usize> {
    if features_count == 0 || node_size == 0 {
        return Some(0);
    }
    let ns = (node_size as u64).max(2);
    let mut n = features_count;
    let mut total_nodes: u64 = n;
    while n > 1 {
        n = n.div_ceil(ns);
        total_nodes = total_nodes.checked_add(n)?;
        if total_nodes > 100_000_000 {
            return None;
        }
    }
    usize::try_from(total_nodes)
        .ok()?
        .checked_mul(R_TREE_NODE_BYTES)
}

/// Stream feature properties directly into `out`, returning whether any property was emitted
/// plus decoded byte contribution toward `max_stored`.
fn write_properties(props: &[u8], cols: &[FgbCol<'_>], out: &mut String) -> (bool, usize) {
    let mut wrote = false;
    let mut stored_inc = 0usize;
    let mut p = 0usize;
    while p + 2 <= props.len() {
        let col_idx = u16::from_le_bytes([props[p], props[p + 1]]) as usize;
        p += 2;
        let Some(col) = cols.get(col_idx) else {
            break;
        };
        if matches!(col.ctype, ColType::Unknown) {
            break;
        }
        let mark = out.len();
        out.push('\t');
        out.push_str(&col.name);
        out.push('=');
        let val_start = out.len();
        let ok = match col.ctype {
            ColType::Byte => {
                if p + 1 > props.len() {
                    false
                } else {
                    let v = props[p] as i8;
                    p += 1;
                    push_i64(out, v as i64);
                    true
                }
            }
            ColType::UByte => {
                if p + 1 > props.len() {
                    false
                } else {
                    let v = props[p];
                    p += 1;
                    push_u64(out, v as u64);
                    true
                }
            }
            ColType::Bool => {
                if p + 1 > props.len() {
                    false
                } else {
                    let v = props[p] != 0;
                    p += 1;
                    out.push_str(if v { "true" } else { "false" });
                    true
                }
            }
            ColType::Short => {
                if p + 2 > props.len() {
                    false
                } else {
                    let v = i16::from_le_bytes([props[p], props[p + 1]]);
                    p += 2;
                    push_i64(out, v as i64);
                    true
                }
            }
            ColType::UShort => {
                if p + 2 > props.len() {
                    false
                } else {
                    let v = u16::from_le_bytes([props[p], props[p + 1]]);
                    p += 2;
                    push_u64(out, v as u64);
                    true
                }
            }
            ColType::Int => {
                if p + 4 > props.len() {
                    false
                } else {
                    let v =
                        i32::from_le_bytes([props[p], props[p + 1], props[p + 2], props[p + 3]]);
                    p += 4;
                    push_i64(out, v as i64);
                    true
                }
            }
            ColType::UInt => {
                if p + 4 > props.len() {
                    false
                } else {
                    let v =
                        u32::from_le_bytes([props[p], props[p + 1], props[p + 2], props[p + 3]]);
                    p += 4;
                    push_u64(out, v as u64);
                    true
                }
            }
            ColType::Long => {
                if p + 8 > props.len() {
                    false
                } else {
                    let v = i64::from_le_bytes(props[p..p + 8].try_into().unwrap());
                    p += 8;
                    push_i64(out, v);
                    true
                }
            }
            ColType::ULong => {
                if p + 8 > props.len() {
                    false
                } else {
                    let v = u64::from_le_bytes(props[p..p + 8].try_into().unwrap());
                    p += 8;
                    push_u64(out, v);
                    true
                }
            }
            ColType::Float => {
                if p + 4 > props.len() {
                    false
                } else {
                    let v =
                        f32::from_le_bytes([props[p], props[p + 1], props[p + 2], props[p + 3]]);
                    p += 4;
                    let _ = write!(out, "{v}");
                    true
                }
            }
            ColType::Double => {
                if p + 8 > props.len() {
                    false
                } else {
                    let v = f64::from_le_bytes(props[p..p + 8].try_into().unwrap());
                    p += 8;
                    let _ = write!(out, "{v}");
                    true
                }
            }
            ColType::String | ColType::Json | ColType::DateTime => {
                if p + 4 > props.len() {
                    false
                } else {
                    let slen =
                        u32::from_le_bytes([props[p], props[p + 1], props[p + 2], props[p + 3]])
                            as usize;
                    p += 4;
                    if let Some(end) = p.checked_add(slen)
                        && end <= props.len()
                    {
                        push_lossy_utf8(out, &props[p..end]);
                        p = end;
                        true
                    } else {
                        false
                    }
                }
            }
            ColType::Binary => {
                if p + 4 > props.len() {
                    false
                } else {
                    let blen =
                        u32::from_le_bytes([props[p], props[p + 1], props[p + 2], props[p + 3]])
                            as usize;
                    p += 4;
                    if let Some(end) = p.checked_add(blen)
                        && end <= props.len()
                    {
                        p = end;
                        out.push_str("<binary len=");
                        push_u64(out, blen as u64);
                        out.push('>');
                        true
                    } else {
                        false
                    }
                }
            }
            ColType::Unknown => false,
        };
        if !ok {
            out.truncate(mark);
            break;
        }
        wrote = true;
        stored_inc += col.name.len() + (out.len() - val_start);
    }
    (wrote, stored_inc)
}

fn parse_fgb_header(data: &[u8]) -> Option<FgbHeader<'_>> {
    if data.len() < 16 || &data[0..7] != b"fgb\x03fgb" {
        return None;
    }
    let hdr_len = rd_u32(data, 8)? as usize;
    let hdr_start = 12usize;
    let hdr_end = hdr_start.checked_add(hdr_len)?;
    if hdr_end > data.len() {
        return None;
    }
    let hdr_tbl = FbTable::from_root(&data[hdr_start..hdr_end])?;

    // FlatGeobuf v3 header.fbs slots:
    // 0=name, 1=envelope, 2=geometry_type, 3=has_z, 4=has_m, 5=has_t, 6=has_tm,
    // 7=columns, 8=features_count, 9=index_node_size, 10=crs, 11=title, 12=description, 13=metadata
    let name = hdr_tbl.get_str_capped(0, 4096).unwrap_or(Cow::Borrowed(""));
    let envelope = hdr_tbl.get_f64_vec(1, 8);
    let geometry_type = geometry_type_name(hdr_tbl.get_u8(2).unwrap_or(0));
    let features_count = hdr_tbl.get_u64(8);
    let index_node_size = hdr_tbl.get_u16(9).unwrap_or(16);
    let title = hdr_tbl
        .get_str_capped(11, 4096)
        .unwrap_or(Cow::Borrowed(""));
    let description = hdr_tbl
        .get_str_capped(12, 4096)
        .unwrap_or(Cow::Borrowed(""));
    let metadata = hdr_tbl
        .get_str_capped(13, 4096)
        .unwrap_or(Cow::Borrowed(""));

    let mut crs: Cow<'_, str> = Cow::Borrowed("");
    if let Some(ctbl) = hdr_tbl.get_table(10) {
        let org = ctbl.get_str_capped(0, 4096).unwrap_or(Cow::Borrowed(""));
        let code = ctbl.get_i32(1).unwrap_or(0);
        let cname = ctbl.get_str_capped(2, 4096).unwrap_or(Cow::Borrowed(""));
        if !org.is_empty() && code > 0 {
            let mut s = String::new();
            let _ = write!(s, "{org}:{code}");
            if !cname.is_empty() {
                let _ = write!(s, " ({cname})");
            }
            crs = Cow::Owned(s);
        } else if !cname.is_empty() {
            crs = cname;
        }
    }

    let mut stored_bytes =
        name.len() + title.len() + description.len() + metadata.len() + crs.len();
    let max_stored = MAX_OUT * 2;
    let mut columns = Vec::new();
    if let Some((col_start, col_count)) = hdr_tbl.table_vec_meta(7, MAX_COLUMNS) {
        columns.reserve(col_count.min(64));
        for i in 0..col_count {
            if stored_bytes >= max_stored {
                break;
            }
            let Some(ct) = hdr_tbl.table_vec_at(col_start, i) else {
                break;
            };
            let cname = ct.get_str_capped(0, 4096).unwrap_or(Cow::Borrowed(""));
            let ctype = ColType::from_u8(ct.get_u8(1).unwrap_or(255));
            stored_bytes += cname.len();
            columns.push(FgbCol { name: cname, ctype });
        }
    }

    let mut p = hdr_end;
    if let Some(fc) = features_count
        && index_node_size > 0
        && let Some(idx_bytes) = rtree_byte_len(fc, index_node_size)
        && let Some(after_idx) = p.checked_add(idx_bytes)
        && after_idx <= data.len()
    {
        p = after_idx;
    }

    Some(FgbHeader {
        name,
        title,
        description,
        metadata,
        crs,
        envelope,
        geometry_type,
        features_count,
        columns,
        features_offset: p,
        stored_bytes,
    })
}

fn stream_fgb(data: &[u8], m: &FgbHeader<'_>) -> String {
    let mut out = String::with_capacity(data.len().min(64 * 1024));
    out.push_str("flatgeobuf geometry_type: ");
    out.push_str(m.geometry_type);
    out.push('\n');
    if !m.name.is_empty() {
        out.push_str("name: ");
        out.push_str(&m.name);
        out.push('\n');
    }
    if !m.title.is_empty() {
        out.push_str("title: ");
        out.push_str(&m.title);
        out.push('\n');
    }
    if !m.description.is_empty() {
        out.push_str("description: ");
        out.push_str(&m.description);
        out.push('\n');
    }
    if !m.crs.is_empty() {
        out.push_str("crs: ");
        out.push_str(&m.crs);
        out.push('\n');
    }
    if !m.envelope.is_empty() {
        out.push_str("envelope: [");
        for (i, v) in m.envelope.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{v}");
        }
        out.push_str("]\n");
    }
    if let Some(cnt) = m.features_count {
        out.push_str("features_count: ");
        push_u64(&mut out, cnt);
        out.push('\n');
    }
    if !m.metadata.is_empty() {
        out.push_str("metadata: ");
        out.push_str(&m.metadata);
        out.push('\n');
    }
    for c in &m.columns {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("column ");
        out.push_str(&c.name);
        out.push_str(": type=");
        out.push_str(c.ctype.name());
        out.push('\n');
    }

    let max_stored = MAX_OUT * 2;
    let mut stored_bytes = m.stored_bytes;
    let mut p = m.features_offset;
    let mut emitted = 0usize;
    while p + 4 <= data.len()
        && emitted < MAX_FEATURES
        && stored_bytes < max_stored
        && out.len() < MAX_OUT
    {
        let Some(flen) = rd_u32(data, p).map(|v| v as usize) else {
            break;
        };
        p += 4;
        if flen < 4 {
            break;
        }
        let Some(fend) = p.checked_add(flen) else {
            break;
        };
        if fend > data.len() {
            break;
        }
        if let Some(ftbl) = FbTable::from_root(&data[p..fend]) {
            let row_start = out.len();
            out.push_str("feature ");
            push_u64(&mut out, emitted as u64);
            out.push(':');

            let mut has_geom = false;
            if let Some(gtbl) = ftbl.get_table(0) {
                let gt = gtbl.get_u8(6).map(geometry_type_name);
                let xy_bytes = gtbl.field_pos(1).and_then(|fp| {
                    let vp = gtbl.follow_rel(fp)?;
                    rd_u32(gtbl.buf, vp).map(|n| n as usize)
                });
                let vertices = xy_bytes.map(|n| n / 2);
                if gt.is_some() || vertices.is_some() {
                    has_geom = true;
                    let gname = gt.unwrap_or(m.geometry_type);
                    out.push_str("\t[");
                    out.push_str(gname);
                    if let Some(n) = vertices {
                        out.push_str(" pts=");
                        push_u64(&mut out, n as u64);
                    }
                    out.push(']');
                }
            }
            let (has_props, inc) = if let Some(raw) = ftbl.get_bytes_slice(1) {
                write_properties(raw, &m.columns, &mut out)
            } else {
                (false, 0)
            };
            if has_geom || has_props {
                stored_bytes += inc;
                out.push('\n');
                emitted += 1;
            } else {
                out.truncate(row_start);
            }
        }
        p = fend;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FbBuilder {
        buf: Vec<u8>,
    }

    impl FbBuilder {
        fn new() -> Self {
            Self { buf: Vec::new() }
        }

        fn align4(&mut self) {
            while !self.buf.len().is_multiple_of(4) {
                self.buf.insert(0, 0);
            }
        }

        fn prepend(&mut self, bytes: &[u8]) -> usize {
            self.buf.splice(0..0, bytes.iter().copied());
            self.buf.len()
        }

        fn push_bytes(&mut self, bytes: &[u8]) -> usize {
            let mut item = Vec::with_capacity(4 + bytes.len() + 4);
            item.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            item.extend_from_slice(bytes);
            item.push(0);
            while !item.len().is_multiple_of(4) {
                item.push(0);
            }
            self.align4();
            self.prepend(&item)
        }

        fn push_rel_vec(&mut self, targets: &[usize]) -> usize {
            self.align4();
            for &t in targets.iter().rev() {
                let f = self.buf.len() + 4;
                let rel = (f - t) as u32;
                self.prepend(&rel.to_le_bytes());
            }
            self.prepend(&(targets.len() as u32).to_le_bytes())
        }

        fn push_table(&mut self, slots: &[(usize, u32, bool)]) -> usize {
            self.align4();
            let max_slot = slots.iter().map(|s| s.0).max().unwrap_or(0);
            let num_slots = max_slot + 1;
            let vtable_len = 4 + num_slots * 2;
            let obj_len = 4 + slots.len() * 4;
            let mut vt = Vec::with_capacity(vtable_len + 4);
            vt.extend_from_slice(&(vtable_len as u16).to_le_bytes());
            vt.extend_from_slice(&(obj_len as u16).to_le_bytes());
            let mut vslots = vec![0u16; num_slots];
            for (idx, &(slot, _, _)) in slots.iter().enumerate() {
                vslots[slot] = (4 + idx * 4) as u16;
            }
            for off in vslots {
                vt.extend_from_slice(&off.to_le_bytes());
            }
            while !vt.len().is_multiple_of(4) {
                vt.push(0);
            }
            let vt_dist = self.prepend(&vt);
            for &(_, val, is_rel) in slots.iter().rev() {
                let raw = if is_rel {
                    let f = self.buf.len() + 4;
                    (f - val as usize) as u32
                } else {
                    val
                };
                self.prepend(&raw.to_le_bytes());
            }
            let tdist = self.buf.len() + 4;
            let vrel = -((tdist - vt_dist) as i32);
            self.prepend(&vrel.to_le_bytes())
        }

        fn finish(mut self, root: usize) -> Vec<u8> {
            let total = self.buf.len() + 4;
            let roff = (total - root) as u32;
            self.prepend(&roff.to_le_bytes());
            self.buf
        }
    }

    fn sample_fgb_fixture() -> Vec<u8> {
        let mut out = b"fgb\x03fgb\x00".to_vec();
        let mut hb = FbBuilder::new();
        let c0_name = hb.push_bytes(b"city");
        let c0 = hb.push_table(&[(0, c0_name as u32, true), (1, 11, false)]);
        let c1_name = hb.push_bytes(b"pop");
        let c1 = hb.push_table(&[(0, c1_name as u32, true), (1, 5, false)]);
        let cols_vec = hb.push_rel_vec(&[c0, c1]);

        let org = hb.push_bytes(b"EPSG");
        let cname = hb.push_bytes(b"WGS 84");
        let crs = hb.push_table(&[
            (0, org as u32, true),
            (1, 4326, false),
            (2, cname as u32, true),
        ]);

        let lname = hb.push_bytes(b"cities");
        let hdr_root = hb.push_table(&[
            (0, lname as u32, true),
            (2, 1, false), // Point
            (7, cols_vec as u32, true),
            (8, 1, false),  // 1 feature (low u32)
            (15, 0, false), // high u32 of u64 features_count
            (9, 0, false),  // no index for simplicity
            (10, crs as u32, true),
        ]);
        let hdr_bytes = hb.finish(hdr_root);
        out.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&hdr_bytes);

        let mut props = Vec::new();
        props.extend_from_slice(&0u16.to_le_bytes());
        props.extend_from_slice(&(5u32.to_le_bytes()));
        props.extend_from_slice(b"Tokyo");
        props.extend_from_slice(&1u16.to_le_bytes());
        props.extend_from_slice(&14_000_000i32.to_le_bytes());

        let mut fb = FbBuilder::new();
        let ppos = fb.push_bytes(&props);
        let froot = fb.push_table(&[(1, ppos as u32, true)]);
        let fbytes = fb.finish(froot);
        out.extend_from_slice(&(fbytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&fbytes);
        out
    }

    #[test]
    fn extracts_fgb_header_crs_columns_and_features() {
        let data = sample_fgb_fixture();
        let Outcome::Text(bytes) = FlatGeobuf.extract(&data, "cities.fgb").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("flatgeobuf geometry_type: Point\n"), "{text}");
        assert!(text.contains("name: cities\n"), "{text}");
        assert!(text.contains("crs: EPSG:4326 (WGS 84)\n"), "{text}");
        assert!(text.contains("column city: type=String\n"), "{text}");
        assert!(text.contains("column pop: type=Int\n"), "{text}");
        assert!(
            text.contains("feature 0:\tcity=Tokyo\tpop=14000000\n"),
            "{text}"
        );
    }

    #[test]
    fn skips_hilbert_rtree_and_extracts_envelope_and_geometry() {
        let mut out = b"fgb\x03fgb\x00".to_vec();
        let mut hb = FbBuilder::new();
        let c0_name = hb.push_bytes(b"park");
        let c0 = hb.push_table(&[(0, c0_name as u32, true), (1, 11, false)]);
        let cols_vec = hb.push_rel_vec(&[c0]);

        let env_pos = {
            let mut ev = Vec::new();
            ev.extend_from_slice(&4u32.to_le_bytes());
            for v in [-10.0f64, -20.0, 10.0, 20.0] {
                ev.extend_from_slice(&v.to_le_bytes());
            }
            hb.align4();
            hb.prepend(&ev)
        };
        let lname = hb.push_bytes(b"parks");
        let hdr_root = hb.push_table(&[
            (0, lname as u32, true),
            (1, env_pos as u32, true),
            (2, 3, false), // Polygon
            (7, cols_vec as u32, true),
            (8, 1, false),  // 1 feature (low u32 of u64)
            (15, 0, false), // high u32 of u64 features_count
            (9, 16, false), // index_node_size = 16 -> 1 * 40 bytes R-tree
        ]);
        let hdr_bytes = hb.finish(hdr_root);
        out.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&hdr_bytes);

        // 1 node * 40 bytes R-tree index payload
        out.extend(core::iter::repeat_n(0x55u8, 40));

        let mut props = Vec::new();
        props.extend_from_slice(&0u16.to_le_bytes());
        props.extend_from_slice(&(11u32.to_le_bytes()));
        props.extend_from_slice(b"Yoyogi Park");

        let mut fb = FbBuilder::new();
        let xy_pos = {
            let mut xy = Vec::new();
            xy.extend_from_slice(&4u32.to_le_bytes());
            for v in [139.69f64, 35.67, 139.70, 35.68] {
                xy.extend_from_slice(&v.to_le_bytes());
            }
            fb.align4();
            fb.prepend(&xy)
        };
        let geom = fb.push_table(&[(1, xy_pos as u32, true), (6, 3, false)]);
        let ppos = fb.push_bytes(&props);
        let froot = fb.push_table(&[(0, geom as u32, true), (1, ppos as u32, true)]);
        let fbytes = fb.finish(froot);
        out.extend_from_slice(&(fbytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&fbytes);

        let Outcome::Text(bytes) = FlatGeobuf.extract(&out, "parks.fgb").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("envelope: [-10, -20, 10, 20]\n"), "{text}");
        assert!(
            text.contains("feature 0:\t[Polygon pts=2]\tpark=Yoyogi Park\n"),
            "{text}"
        );
    }

    #[test]
    fn reports_fgb_facts_and_declines_garbage() {
        let data = sample_fgb_fixture();
        let facts = FlatGeobuf.facts(&data, "cities.fgb");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "fgb.name" && f.value == "cities")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "fgb.crs" && f.value == "EPSG:4326 (WGS 84)")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "fgb.geometry_type" && f.value == "Point")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "fgb.column" && f.value == "city")
        );

        for bad in [b"".as_slice(), b"fgb\x02fgb\x00", b"random"] {
            match FlatGeobuf.extract(bad, "bad.fgb") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("fgb", data), ("empty", vec![])],
            1000,
            "flatgeobuf",
            |d| {
                let _ = FlatGeobuf.extract(d, "fuzz.fgb");
                let _ = FlatGeobuf.facts(d, "fuzz.fgb");
            },
        );
    }
}
