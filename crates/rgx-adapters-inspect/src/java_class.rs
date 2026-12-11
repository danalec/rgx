// SPDX-License-Identifier: Apache-2.0

//! Java `.class` bytecode metadata adapter.
//!
//! Validates `0xCAFEBABE` + `major_version >= 45` (cleanly declining Mach-O
//! universal binaries whose bytes `4..8` carry a small `nfat_arch`), decodes
//! Modified UTF-8 (including CESU-8 surrogate pairs), walks the JVM constant
//! pool (strings, numbers, modules, packages, `NameAndType`), class/superclass/
//! interface names, access flags, fields, methods, and JVM attributes
//! (`SourceFile`, `Signature`, `ConstantValue`, `Exceptions`,
//! `RuntimeVisibleAnnotations`/`RuntimeInvisibleAnnotations`, `Record`, and
//! `Module`) in `#![no_std]` + `alloc`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_OUT: usize = 2 * 1024 * 1024;
const MAX_CP: usize = 65_536;
const MAX_MEMBERS: usize = 16_384;
const MAX_ATTRS: usize = 512;
const MAX_ANNOS: usize = 256;

/// Dedicated JVM `.class` file reader.
pub struct JavaClass;

impl Adapter for JavaClass {
    fn name(&self) -> &'static str {
        "class"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["class"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(cls) = parse_class(data) else {
            decline!("not a Java .class file");
        };
        Ok(Outcome::Text(render_class(&cls).into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(cls) = parse_class(data) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        out.push(Field::new("java.major", &cls.major.to_string()));
        if !cls.this_name.is_empty() {
            out.push(Field::new("java.class", &cls.this_name));
        }
        if !cls.super_name.is_empty() {
            out.push(Field::new("java.super", &cls.super_name));
        }
        if !cls.source_file.is_empty() {
            out.push(Field::new("java.source", &cls.source_file));
        }
        if !cls.module_name.is_empty() {
            out.push(Field::new("java.module", &cls.module_name));
        }
        out
    }
}

fn rd_u8(b: &[u8], p: &mut usize) -> Option<u8> {
    let v = *b.get(*p)?;
    *p += 1;
    Some(v)
}

fn rd_u16(b: &[u8], p: &mut usize) -> Option<u16> {
    let end = p.checked_add(2)?;
    if end > b.len() {
        return None;
    }
    let v = u16::from_be_bytes([b[*p], b[*p + 1]]);
    *p = end;
    Some(v)
}

fn rd_u32(b: &[u8], p: &mut usize) -> Option<u32> {
    let end = p.checked_add(4)?;
    if end > b.len() {
        return None;
    }
    let v = u32::from_be_bytes([b[*p], b[*p + 1], b[*p + 2], b[*p + 3]]);
    *p = end;
    Some(v)
}

/// Decodes JVM Modified UTF-8 (§4.4.7), including `0xC0 0x80` -> U+0000 and
/// CESU-8 6-byte supplementary surrogate pairs (`0xED 0xA0..0xAF ...`).
fn decode_modified_utf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
        } else if (b0 & 0xe0) == 0xc0 && i + 1 < bytes.len() && (bytes[i + 1] & 0xc0) == 0x80 {
            let cp = (((b0 & 0x1f) as u32) << 6) | ((bytes[i + 1] & 0x3f) as u32);
            if cp == 0 {
                out.push('\0');
            } else if let Some(ch) = char::from_u32(cp) {
                out.push(ch);
            } else {
                out.push(char::REPLACEMENT_CHARACTER);
            }
            i += 2;
        } else if (b0 & 0xf0) == 0xe0
            && i + 2 < bytes.len()
            && (bytes[i + 1] & 0xc0) == 0x80
            && (bytes[i + 2] & 0xc0) == 0x80
        {
            let u = (((b0 & 0x0f) as u32) << 12)
                | (((bytes[i + 1] & 0x3f) as u32) << 6)
                | ((bytes[i + 2] & 0x3f) as u32);
            if (0xd800..=0xdbff).contains(&u)
                && i + 5 < bytes.len()
                && bytes[i + 3] == 0xed
                && (bytes[i + 4] & 0xf0) == 0xb0
                && (bytes[i + 5] & 0xc0) == 0x80
            {
                let lo = (((bytes[i + 3] & 0x0f) as u32) << 12)
                    | (((bytes[i + 4] & 0x3f) as u32) << 6)
                    | ((bytes[i + 5] & 0x3f) as u32);
                let combined = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                out.push(char::from_u32(combined).unwrap_or(char::REPLACEMENT_CHARACTER));
                i += 6;
            } else {
                out.push(char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER));
                i += 3;
            }
        } else if (b0 & 0xf8) == 0xf0
            && i + 3 < bytes.len()
            && (bytes[i + 1] & 0xc0) == 0x80
            && (bytes[i + 2] & 0xc0) == 0x80
            && (bytes[i + 3] & 0xc0) == 0x80
        {
            let cp = (((b0 & 0x07) as u32) << 18)
                | (((bytes[i + 1] & 0x3f) as u32) << 12)
                | (((bytes[i + 2] & 0x3f) as u32) << 6)
                | ((bytes[i + 3] & 0x3f) as u32);
            out.push(char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER));
            i += 4;
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
            i += 1;
        }
    }
    out
}

#[derive(Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    StringRef(u16),
    NameAndType(u16, u16),
    Module(u16),
    Package(u16),
}

struct MemberSig {
    flags: u16,
    name: String,
    desc: String,
    signature: String,
    constant: Option<String>,
    exceptions: Vec<String>,
    annotations: Vec<String>,
}

struct ParsedClass {
    minor: u16,
    major: u16,
    flags: u16,
    this_name: String,
    super_name: String,
    source_file: String,
    signature: String,
    module_name: String,
    module_version: String,
    module_lines: Vec<String>,
    record_components: Vec<String>,
    annotations: Vec<String>,
    interfaces: Vec<String>,
    fields: Vec<MemberSig>,
    methods: Vec<MemberSig>,
    strings: Vec<String>,
}

fn cp_utf8(cp: &[CpEntry], idx: u16) -> String {
    match cp.get(idx as usize) {
        Some(CpEntry::Utf8(s)) => s.clone(),
        _ => String::new(),
    }
}

fn cp_class_name(cp: &[CpEntry], idx: u16) -> String {
    if let Some(CpEntry::Class(name_idx)) = cp.get(idx as usize) {
        cp_utf8(cp, *name_idx).replace('/', ".")
    } else {
        String::new()
    }
}

fn cp_module_name(cp: &[CpEntry], idx: u16) -> String {
    if let Some(CpEntry::Module(name_idx)) = cp.get(idx as usize) {
        cp_utf8(cp, *name_idx)
    } else {
        String::new()
    }
}

fn cp_package_name(cp: &[CpEntry], idx: u16) -> String {
    if let Some(CpEntry::Package(name_idx)) = cp.get(idx as usize) {
        cp_utf8(cp, *name_idx).replace('/', ".")
    } else {
        String::new()
    }
}

fn cp_constant(cp: &[CpEntry], idx: u16) -> Option<String> {
    match cp.get(idx as usize)? {
        CpEntry::Int(v) => Some(v.to_string()),
        CpEntry::Float(v) => Some(format!("{v}")),
        CpEntry::Long(v) => Some(format!("{v}L")),
        CpEntry::Double(v) => Some(format!("{v}")),
        CpEntry::StringRef(uidx) => Some(format!("\"{}\"", cp_utf8(cp, *uidx))),
        CpEntry::Utf8(s) => Some(s.clone()),
        CpEntry::Class(_) => Some(cp_class_name(cp, idx)),
        _ => None,
    }
}

fn format_flags(flags: u16, table: &[(u16, &str)]) -> String {
    let mut parts = Vec::new();
    for &(mask, name) in table {
        if (flags & mask) != 0 {
            parts.push(name);
        }
    }
    parts.join(" ")
}

fn pretty_type_desc(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.replace('/', ".")
    } else {
        raw.to_string()
    }
}

fn parse_element_value(data: &[u8], p: &mut usize, cp: &[CpEntry], depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let tag = rd_u8(data, p)?;
    match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b's' => {
            let idx = rd_u16(data, p)?;
            match tag {
                b'C' => match cp.get(idx as usize) {
                    Some(CpEntry::Int(v)) => {
                        let ch = u32::try_from(*v)
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or(char::REPLACEMENT_CHARACTER);
                        Some(format!("'{ch}'"))
                    }
                    _ => cp_constant(cp, idx),
                },
                b's' => Some(format!("\"{}\"", cp_utf8(cp, idx))),
                _ => cp_constant(cp, idx),
            }
        }
        b'Z' => {
            let idx = rd_u16(data, p)?;
            match cp.get(idx as usize) {
                Some(CpEntry::Int(0)) => Some("false".to_string()),
                Some(CpEntry::Int(_)) => Some("true".to_string()),
                _ => cp_constant(cp, idx),
            }
        }
        b'e' => {
            let t_idx = rd_u16(data, p)?;
            let c_idx = rd_u16(data, p)?;
            let ty = pretty_type_desc(&cp_utf8(cp, t_idx));
            let val = cp_utf8(cp, c_idx);
            Some(format!("{ty}.{val}"))
        }
        b'c' => {
            let c_idx = rd_u16(data, p)?;
            Some(format!("{}.class", pretty_type_desc(&cp_utf8(cp, c_idx))))
        }
        b'@' => parse_annotation(data, p, cp, depth + 1),
        b'[' => {
            let count = rd_u16(data, p)? as usize;
            let mut items = Vec::with_capacity(count.min(32));
            for _ in 0..count {
                let v = parse_element_value(data, p, cp, depth + 1)?;
                if items.len() < 32 {
                    items.push(v);
                }
            }
            Some(format!("[{}]", items.join(", ")))
        }
        _ => None,
    }
}

fn parse_annotation(data: &[u8], p: &mut usize, cp: &[CpEntry], depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let type_idx = rd_u16(data, p)?;
    let num_pairs = rd_u16(data, p)? as usize;
    let ty = pretty_type_desc(&cp_utf8(cp, type_idx));
    let mut pairs = Vec::with_capacity(num_pairs.min(32));
    for _ in 0..num_pairs {
        let name_idx = rd_u16(data, p)?;
        let val = parse_element_value(data, p, cp, depth + 1)?;
        let key = cp_utf8(cp, name_idx);
        if !key.is_empty() && pairs.len() < 64 {
            pairs.push(format!("{key}={val}"));
        }
    }
    if pairs.is_empty() {
        Some(format!("@{ty}"))
    } else {
        Some(format!("@{ty}({})", pairs.join(", ")))
    }
}

fn parse_annotations_attr(slice: &[u8], cp: &[CpEntry], out: &mut Vec<String>) {
    let mut p = 0usize;
    let Some(count) = rd_u16(slice, &mut p) else {
        return;
    };
    for _ in 0..(count as usize).min(MAX_ANNOS) {
        let Some(anno) = parse_annotation(slice, &mut p, cp, 0) else {
            break;
        };
        if !anno.is_empty() {
            out.push(anno);
        }
    }
}

#[derive(Default)]
struct AttrCollector {
    source_file: String,
    signature: String,
    constant: Option<String>,
    exceptions: Vec<String>,
    annotations: Vec<String>,
    record_components: Vec<String>,
    module_name: String,
    module_version: String,
    module_lines: Vec<String>,
}

fn parse_record_attr(slice: &[u8], cp: &[CpEntry], out: &mut Vec<String>) {
    let mut p = 0usize;
    let Some(count) = rd_u16(slice, &mut p) else {
        return;
    };
    for _ in 0..(count as usize).min(256) {
        let Some(ni) = rd_u16(slice, &mut p) else {
            break;
        };
        let Some(di) = rd_u16(slice, &mut p) else {
            break;
        };
        let mut comp_attrs = AttrCollector::default();
        if parse_attributes(slice, &mut p, cp, &mut comp_attrs, false).is_none() {
            break;
        }
        let nm = cp_utf8(cp, ni);
        let desc = cp_utf8(cp, di);
        if !nm.is_empty() {
            if comp_attrs.signature.is_empty() {
                out.push(format!("{nm} {desc}"));
            } else {
                out.push(format!("{nm} {} ({})", desc, comp_attrs.signature));
            }
        }
    }
}

fn parse_module_attr(slice: &[u8], cp: &[CpEntry], out: &mut AttrCollector) {
    let mut p = 0usize;
    let Some(mod_idx) = rd_u16(slice, &mut p) else {
        return;
    };
    let Some(_mflags) = rd_u16(slice, &mut p) else {
        return;
    };
    let Some(ver_idx) = rd_u16(slice, &mut p) else {
        return;
    };
    out.module_name = cp_module_name(cp, mod_idx);
    if ver_idx != 0 {
        out.module_version = cp_utf8(cp, ver_idx);
    }

    if let Some(req_count) = rd_u16(slice, &mut p) {
        for _ in 0..req_count {
            let Some(ri) = rd_u16(slice, &mut p) else {
                return;
            };
            let Some(_rflags) = rd_u16(slice, &mut p) else {
                return;
            };
            let Some(rv) = rd_u16(slice, &mut p) else {
                return;
            };
            if out.module_lines.len() >= 256 {
                continue;
            }
            let rname = cp_module_name(cp, ri);
            let rver = if rv == 0 {
                String::new()
            } else {
                cp_utf8(cp, rv)
            };
            if !rname.is_empty() {
                if rver.is_empty() {
                    out.module_lines.push(format!("requires {rname}"));
                } else {
                    out.module_lines.push(format!("requires {rname}@{rver}"));
                }
            }
        }
    }

    for kind in ["exports", "opens"] {
        let Some(cnt) = rd_u16(slice, &mut p) else {
            return;
        };
        for _ in 0..cnt {
            let Some(pi) = rd_u16(slice, &mut p) else {
                return;
            };
            let Some(_pflags) = rd_u16(slice, &mut p) else {
                return;
            };
            let Some(to_cnt) = rd_u16(slice, &mut p) else {
                return;
            };
            let pkg = cp_package_name(cp, pi);
            let mut targets = Vec::new();
            for _ in 0..to_cnt {
                let Some(ti) = rd_u16(slice, &mut p) else {
                    return;
                };
                if targets.len() < 64 {
                    let t = cp_module_name(cp, ti);
                    if !t.is_empty() {
                        targets.push(t);
                    }
                }
            }
            if !pkg.is_empty() && out.module_lines.len() < 512 {
                if targets.is_empty() {
                    out.module_lines.push(format!("{kind} {pkg}"));
                } else {
                    out.module_lines
                        .push(format!("{kind} {pkg} to {}", targets.join(", ")));
                }
            }
        }
    }
}

fn parse_attributes(
    data: &[u8],
    p: &mut usize,
    cp: &[CpEntry],
    out: &mut AttrCollector,
    class_level: bool,
) -> Option<()> {
    let acount = rd_u16(data, p)? as usize;
    for idx in 0..acount {
        let name_idx = rd_u16(data, p)?;
        let alen = rd_u32(data, p)? as usize;
        let aend = p.checked_add(alen)?;
        if aend > data.len() {
            return None;
        }
        if idx >= MAX_ATTRS {
            *p = aend;
            continue;
        }
        let body = &data[*p..aend];
        let aname = cp_utf8(cp, name_idx);
        match aname.as_str() {
            "SourceFile" if class_level && body.len() == 2 => {
                let mut sp = 0usize;
                if let Some(sf_idx) = rd_u16(body, &mut sp) {
                    let s = cp_utf8(cp, sf_idx);
                    if !s.is_empty() {
                        out.source_file = s;
                    }
                }
            }
            "Signature" if body.len() == 2 => {
                let mut sp = 0usize;
                if let Some(sig_idx) = rd_u16(body, &mut sp) {
                    let s = cp_utf8(cp, sig_idx);
                    if !s.is_empty() {
                        out.signature = s;
                    }
                }
            }
            "ConstantValue" if body.len() == 2 => {
                let mut sp = 0usize;
                if let Some(cv_idx) = rd_u16(body, &mut sp) {
                    out.constant = cp_constant(cp, cv_idx);
                }
            }
            "Exceptions" => {
                let mut sp = 0usize;
                if let Some(ecount) = rd_u16(body, &mut sp) {
                    for _ in 0..(ecount as usize).min(128) {
                        if let Some(ci) = rd_u16(body, &mut sp) {
                            let ex = cp_class_name(cp, ci);
                            if !ex.is_empty() {
                                out.exceptions.push(ex);
                            }
                        }
                    }
                }
            }
            "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                parse_annotations_attr(body, cp, &mut out.annotations);
            }
            "Record" if class_level => {
                parse_record_attr(body, cp, &mut out.record_components);
            }
            "Module" if class_level => {
                parse_module_attr(body, cp, out);
            }
            _ => {}
        }
        *p = aend;
    }
    Some(())
}

fn parse_class(data: &[u8]) -> Option<ParsedClass> {
    if data.len() < 10 || data[0..4] != [0xca, 0xfe, 0xba, 0xbe] {
        return None;
    }
    let mut p = 4usize;
    let minor = rd_u16(data, &mut p)?;
    let major = rd_u16(data, &mut p)?;
    // Distinguish Java class files (JDK 1.1+ major >= 45) from Mach-O universal binaries.
    if !(45..=120).contains(&major) {
        return None;
    }

    let cp_count = (rd_u16(data, &mut p)? as usize).min(MAX_CP);
    if cp_count == 0 {
        return None;
    }
    let mut cp = alloc::vec![CpEntry::Empty; cp_count];
    let mut i = 1usize;
    while i < cp_count {
        let tag = *data.get(p)?;
        p += 1;
        match tag {
            1 => {
                let len = rd_u16(data, &mut p)? as usize;
                let end = p.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                cp[i] = CpEntry::Utf8(decode_modified_utf8(&data[p..end]));
                p = end;
            }
            3 => cp[i] = CpEntry::Int(rd_u32(data, &mut p)? as i32),
            4 => cp[i] = CpEntry::Float(f32::from_bits(rd_u32(data, &mut p)?)),
            5 => {
                let hi = rd_u32(data, &mut p)? as u64;
                let lo = rd_u32(data, &mut p)? as u64;
                cp[i] = CpEntry::Long(((hi << 32) | lo) as i64);
                i += 1; // Long & Double consume 2 CP slots
            }
            6 => {
                let hi = rd_u32(data, &mut p)? as u64;
                let lo = rd_u32(data, &mut p)? as u64;
                cp[i] = CpEntry::Double(f64::from_bits((hi << 32) | lo));
                i += 1;
            }
            7 => cp[i] = CpEntry::Class(rd_u16(data, &mut p)?),
            8 => cp[i] = CpEntry::StringRef(rd_u16(data, &mut p)?),
            9..=11 => p = p.checked_add(4)?,
            12 => {
                let ni = rd_u16(data, &mut p)?;
                let di = rd_u16(data, &mut p)?;
                cp[i] = CpEntry::NameAndType(ni, di);
            }
            15 => p = p.checked_add(3)?,
            16 => p = p.checked_add(2)?,
            17 | 18 => p = p.checked_add(4)?,
            19 => cp[i] = CpEntry::Module(rd_u16(data, &mut p)?),
            20 => cp[i] = CpEntry::Package(rd_u16(data, &mut p)?),
            _ => return None,
        }
        if p > data.len() {
            return None;
        }
        i += 1;
    }

    let flags = rd_u16(data, &mut p)?;
    let this_idx = rd_u16(data, &mut p)?;
    let super_idx = rd_u16(data, &mut p)?;
    let this_name = cp_class_name(&cp, this_idx);
    let super_name = cp_class_name(&cp, super_idx);

    let if_count = (rd_u16(data, &mut p)? as usize).min(MAX_MEMBERS);
    let mut interfaces = Vec::with_capacity(if_count.min(32));
    for _ in 0..if_count {
        let Some(idx) = rd_u16(data, &mut p) else {
            break;
        };
        let nm = cp_class_name(&cp, idx);
        if !nm.is_empty() {
            interfaces.push(nm);
        }
    }

    let mut fields = Vec::new();
    if let Some(fcount) = rd_u16(data, &mut p) {
        for _ in 0..(fcount as usize).min(MAX_MEMBERS) {
            let Some(mflags) = rd_u16(data, &mut p) else {
                break;
            };
            let Some(ni) = rd_u16(data, &mut p) else {
                break;
            };
            let Some(di) = rd_u16(data, &mut p) else {
                break;
            };
            let mut attrs = AttrCollector::default();
            let ok = parse_attributes(data, &mut p, &cp, &mut attrs, false).is_some();
            fields.push(MemberSig {
                flags: mflags,
                name: cp_utf8(&cp, ni),
                desc: cp_utf8(&cp, di),
                signature: attrs.signature,
                constant: attrs.constant,
                exceptions: Vec::new(),
                annotations: attrs.annotations,
            });
            if !ok {
                break;
            }
        }
    }

    let mut methods = Vec::new();
    if let Some(mcount) = rd_u16(data, &mut p) {
        for _ in 0..(mcount as usize).min(MAX_MEMBERS) {
            let Some(mflags) = rd_u16(data, &mut p) else {
                break;
            };
            let Some(ni) = rd_u16(data, &mut p) else {
                break;
            };
            let Some(di) = rd_u16(data, &mut p) else {
                break;
            };
            let mut attrs = AttrCollector::default();
            let ok = parse_attributes(data, &mut p, &cp, &mut attrs, false).is_some();
            methods.push(MemberSig {
                flags: mflags,
                name: cp_utf8(&cp, ni),
                desc: cp_utf8(&cp, di),
                signature: attrs.signature,
                constant: None,
                exceptions: attrs.exceptions,
                annotations: attrs.annotations,
            });
            if !ok {
                break;
            }
        }
    }

    let mut cls_attrs = AttrCollector::default();
    let _ = parse_attributes(data, &mut p, &cp, &mut cls_attrs, true);

    let mut strings = Vec::new();
    for entry in &cp {
        if strings.len() >= 4096 {
            break;
        }
        match entry {
            CpEntry::StringRef(uidx) => {
                let s = cp_utf8(&cp, *uidx);
                if !s.is_empty() {
                    strings.push(s);
                }
            }
            CpEntry::NameAndType(ni, di) => {
                let n = cp_utf8(&cp, *ni);
                let d = cp_utf8(&cp, *di);
                if !n.is_empty() && !d.is_empty() {
                    strings.push(format!("{n}:{d}"));
                }
            }
            _ => {}
        }
    }

    Some(ParsedClass {
        minor,
        major,
        flags,
        this_name,
        super_name,
        source_file: cls_attrs.source_file,
        signature: cls_attrs.signature,
        module_name: cls_attrs.module_name,
        module_version: cls_attrs.module_version,
        module_lines: cls_attrs.module_lines,
        record_components: cls_attrs.record_components,
        annotations: cls_attrs.annotations,
        interfaces,
        fields,
        methods,
        strings,
    })
}

const CLASS_FLAGS: &[(u16, &str)] = &[
    (0x0001, "public"),
    (0x0010, "final"),
    (0x0020, "super"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
    (0x8000, "module"),
];

const FIELD_FLAGS: &[(u16, &str)] = &[
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0040, "volatile"),
    (0x0080, "transient"),
    (0x1000, "synthetic"),
    (0x4000, "enum"),
];

const METHOD_FLAGS: &[(u16, &str)] = &[
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0040, "bridge"),
    (0x0080, "varargs"),
    (0x0100, "native"),
    (0x0400, "abstract"),
    (0x0800, "strict"),
    (0x1000, "synthetic"),
];

fn render_class(c: &ParsedClass) -> String {
    let mut out = format!("java class version: {}.{}\n", c.major, c.minor);
    if !c.this_name.is_empty() {
        let _ = writeln!(out, "class: {}", c.this_name);
    }
    let cflags = format_flags(c.flags, CLASS_FLAGS);
    if !cflags.is_empty() {
        let _ = writeln!(out, "flags: {cflags}");
    }
    if !c.super_name.is_empty() {
        let _ = writeln!(out, "super: {}", c.super_name);
    }
    if !c.source_file.is_empty() {
        let _ = writeln!(out, "source: {}", c.source_file);
    }
    if !c.signature.is_empty() {
        let _ = writeln!(out, "signature: {}", c.signature);
    }
    if !c.module_name.is_empty() {
        if c.module_version.is_empty() {
            let _ = writeln!(out, "module: {}", c.module_name);
        } else {
            let _ = writeln!(out, "module: {}@{}", c.module_name, c.module_version);
        }
        for line in &c.module_lines {
            if out.len() >= MAX_OUT {
                break;
            }
            let _ = writeln!(out, "module {line}");
        }
    }
    for iface in &c.interfaces {
        let _ = writeln!(out, "implements: {iface}");
    }
    for comp in &c.record_components {
        let _ = writeln!(out, "record component: {comp}");
    }
    for anno in &c.annotations {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "annotation: {anno}");
    }
    for f in &c.fields {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "field {} {}", f.name, f.desc);
        let mods = format_flags(f.flags, FIELD_FLAGS);
        if !mods.is_empty() {
            let _ = writeln!(out, "  modifiers: {mods}");
        }
        if let Some(cv) = &f.constant {
            let _ = writeln!(out, "  constant: {cv}");
        }
        if !f.signature.is_empty() {
            let _ = writeln!(out, "  signature: {}", f.signature);
        }
        for anno in &f.annotations {
            let _ = writeln!(out, "  annotation: {anno}");
        }
    }
    for m in &c.methods {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "method {} {}", m.name, m.desc);
        let mods = format_flags(m.flags, METHOD_FLAGS);
        if !mods.is_empty() {
            let _ = writeln!(out, "  modifiers: {mods}");
        }
        if !m.signature.is_empty() {
            let _ = writeln!(out, "  signature: {}", m.signature);
        }
        if !m.exceptions.is_empty() {
            let _ = writeln!(out, "  throws: {}", m.exceptions.join(", "));
        }
        for anno in &m.annotations {
            let _ = writeln!(out, "  annotation: {anno}");
        }
    }
    for s in &c.strings {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "const: {s}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_utf8(cp: &mut Vec<u8>, s: &str) {
        cp.push(1);
        cp.extend_from_slice(&(s.len() as u16).to_be_bytes());
        cp.extend_from_slice(s.as_bytes());
    }

    fn sample_java_class() -> Vec<u8> {
        let mut d = vec![0xca, 0xfe, 0xba, 0xbe];
        d.extend_from_slice(&0u16.to_be_bytes()); // minor
        d.extend_from_slice(&61u16.to_be_bytes()); // major (Java 17)
        // CP entries:
        // 1: Utf8 "com/example/Worker"
        // 2: Class 1
        // 3: Utf8 "java/lang/Object"
        // 4: Class 3
        // 5: Utf8 "run"
        // 6: Utf8 "()V"
        // 7: Utf8 "SourceFile"
        // 8: Utf8 "Worker.java"
        // 9: Utf8 "secret_token_needle"
        // 10: String 9
        d.extend_from_slice(&11u16.to_be_bytes());
        push_utf8(&mut d, "com/example/Worker");
        d.push(7);
        d.extend_from_slice(&1u16.to_be_bytes());
        push_utf8(&mut d, "java/lang/Object");
        d.push(7);
        d.extend_from_slice(&3u16.to_be_bytes());
        push_utf8(&mut d, "run");
        push_utf8(&mut d, "()V");
        push_utf8(&mut d, "SourceFile");
        push_utf8(&mut d, "Worker.java");
        push_utf8(&mut d, "secret_token_needle");
        d.push(8);
        d.extend_from_slice(&9u16.to_be_bytes());

        d.extend_from_slice(&0x0021u16.to_be_bytes()); // public super
        d.extend_from_slice(&2u16.to_be_bytes()); // this
        d.extend_from_slice(&4u16.to_be_bytes()); // super
        d.extend_from_slice(&0u16.to_be_bytes()); // interfaces
        d.extend_from_slice(&0u16.to_be_bytes()); // fields
        // 1 method: run ()V
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&0x0001u16.to_be_bytes());
        d.extend_from_slice(&5u16.to_be_bytes());
        d.extend_from_slice(&6u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes()); // method attrs
        // class attrs: SourceFile
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&7u16.to_be_bytes());
        d.extend_from_slice(&2u32.to_be_bytes());
        d.extend_from_slice(&8u16.to_be_bytes());
        d
    }

    #[test]
    fn extracts_java_class_metadata_methods_and_strings() {
        let data = sample_java_class();
        let Outcome::Text(bytes) = JavaClass.extract(&data, "Worker.class").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("java class version: 61.0\n"), "{text}");
        assert!(text.contains("class: com.example.Worker\n"), "{text}");
        assert!(text.contains("flags: public super\n"), "{text}");
        assert!(text.contains("super: java.lang.Object\n"), "{text}");
        assert!(text.contains("source: Worker.java\n"), "{text}");
        assert!(text.contains("method run ()V\n"), "{text}");
        assert!(text.contains("modifiers: public\n"), "{text}");
        assert!(text.contains("const: secret_token_needle\n"), "{text}");
    }

    #[test]
    fn decodes_modified_utf8_constants_annotations_and_record_attributes() {
        let s = decode_modified_utf8(&[
            b'a', 0xc0, 0x80, b'b', 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80, // NUL + 😀 (U+1F600)
        ]);
        assert_eq!(s, "a\0b😀");

        let mut d = vec![0xca, 0xfe, 0xba, 0xbe];
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&65u16.to_be_bytes()); // Java 21
        // 1: Utf8 "com/example/UserRec"
        // 2: Class 1
        // 3: Utf8 "java/lang/Record"
        // 4: Class 3
        // 5: Utf8 "VERSION"
        // 6: Utf8 "J"
        // 7: Utf8 "ConstantValue"
        // 8,9: Long 42
        // 10: Utf8 "RuntimeVisibleAnnotations"
        // 11: Utf8 "Lcom/example/Tag;"
        // 12: Utf8 "value"
        // 13: Utf8 "auth-v2"
        // 14: Utf8 "Record"
        // 15: Utf8 "id"
        d.extend_from_slice(&16u16.to_be_bytes());
        push_utf8(&mut d, "com/example/UserRec"); // 1
        d.push(7);
        d.extend_from_slice(&1u16.to_be_bytes()); // 2
        push_utf8(&mut d, "java/lang/Record"); // 3
        d.push(7);
        d.extend_from_slice(&3u16.to_be_bytes()); // 4
        push_utf8(&mut d, "VERSION"); // 5
        push_utf8(&mut d, "J"); // 6
        push_utf8(&mut d, "ConstantValue"); // 7
        d.push(5);
        d.extend_from_slice(&42i64.to_be_bytes()); // 8 (+ slot 9)
        push_utf8(&mut d, "RuntimeVisibleAnnotations"); // 10
        push_utf8(&mut d, "Lcom/example/Tag;"); // 11
        push_utf8(&mut d, "value"); // 12
        push_utf8(&mut d, "auth-v2"); // 13
        push_utf8(&mut d, "Record"); // 14
        push_utf8(&mut d, "id"); // 15

        d.extend_from_slice(&0x0031u16.to_be_bytes()); // public final super
        d.extend_from_slice(&2u16.to_be_bytes());
        d.extend_from_slice(&4u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes()); // interfaces
        // 1 field: public static final long VERSION = 42L
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&0x0019u16.to_be_bytes());
        d.extend_from_slice(&5u16.to_be_bytes());
        d.extend_from_slice(&6u16.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes()); // 1 attr
        d.extend_from_slice(&7u16.to_be_bytes());
        d.extend_from_slice(&2u32.to_be_bytes());
        d.extend_from_slice(&8u16.to_be_bytes());
        // 0 methods
        d.extend_from_slice(&0u16.to_be_bytes());
        // 2 class attrs: RuntimeVisibleAnnotations + Record
        d.extend_from_slice(&2u16.to_be_bytes());
        // attr 1: RuntimeVisibleAnnotations
        d.extend_from_slice(&10u16.to_be_bytes());
        d.extend_from_slice(&11u32.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes()); // 1 annotation
        d.extend_from_slice(&11u16.to_be_bytes()); // @com.example.Tag
        d.extend_from_slice(&1u16.to_be_bytes()); // 1 element pair
        d.extend_from_slice(&12u16.to_be_bytes()); // value
        d.push(b's');
        d.extend_from_slice(&13u16.to_be_bytes()); // "auth-v2"
        // attr 2: Record (1 component `id J`, 0 attrs)
        d.extend_from_slice(&14u16.to_be_bytes());
        d.extend_from_slice(&8u32.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&15u16.to_be_bytes());
        d.extend_from_slice(&6u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());

        let Outcome::Text(bytes) = JavaClass.extract(&d, "UserRec.class").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains("annotation: @com.example.Tag(value=\"auth-v2\")"),
            "{text}"
        );
        assert!(text.contains("record component: id J"), "{text}");
        assert!(text.contains("field VERSION J"), "{text}");
        assert!(text.contains("constant: 42L"), "{text}");
    }

    #[test]
    fn reports_facts_and_declines_macho_fat_binary() {
        let data = sample_java_class();
        let facts = JavaClass.facts(&data, "Worker.class");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "java.major" && f.value == "61")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "java.class" && f.value == "com.example.Worker")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "java.source" && f.value == "Worker.java")
        );

        // Mach-O universal binary shares 0xCAFEBABE magic but has small nfat_arch at bytes 4..8.
        let macho_fat = [
            0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x07,
        ];
        match JavaClass.extract(&macho_fat, "fat.class") {
            Err(e) => assert!(e.is_decline()),
            Ok(_) => panic!("Mach-O fat binary must decline"),
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("class", data), ("empty", vec![])],
            1000,
            "class",
            |d| {
                let _ = JavaClass.extract(d, "fuzz.class");
                let _ = JavaClass.facts(d, "fuzz.class");
            },
        );
    }
}
