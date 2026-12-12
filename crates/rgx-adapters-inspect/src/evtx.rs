// SPDX-License-Identifier: Apache-2.0

//! Windows Event Log (`.evtx`, `"ElfFile\0"`) metadata & XML event adapter.
//!
//! Walks 64 KiB `"ElfChnk\0"` chunks and `0x00002a2a` records, decoding the
//! BinXML token stream (elements, attributes, inline and chunk-table
//! `BinXmlName`s, inline and cached `TemplateInstanceToken` definitions,
//! nested BinXML values, value arrays, UTF-16LE / ANSI strings, integers,
//! floats, GUIDs, Windows SIDs, and ISO-8601 FILETIMEs) into grep-friendly
//! lines in `#![no_std]` + `alloc`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const CHUNK_SIZE: usize = 65_536;
const MAX_CHUNKS: usize = 4096;
const MAX_RECORDS: usize = 20_000;
const MAX_OUT: usize = 2 * 1024 * 1024;
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// Dedicated Windows Event Log (`.evtx`) reader.
pub struct Evtx;

impl Adapter for Evtx {
    fn name(&self) -> &'static str {
        "evtx"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["evtx"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(parsed) = parse_evtx(data) else {
            decline!("not an EVTX ElfFile");
        };
        Ok(Outcome::Text(render_evtx(&parsed).into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(parsed) = parse_evtx(data) else {
            return Vec::new();
        };
        vec![
            Field::new("evtx.chunks", &parsed.chunks.to_string()),
            Field::new("evtx.records", &parsed.records.len().to_string()),
        ]
    }
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    let end = o.checked_add(2)?;
    if end > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[o], b[o + 1]]))
}

fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    let end = o.checked_add(4)?;
    if end > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]))
}

fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    let end = o.checked_add(8)?;
    if end > b.len() {
        return None;
    }
    Some(u64::from_le_bytes(b[o..end].try_into().ok()?))
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]));
    char::decode_utf16(iter)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .take_while(|&c| c != '\0')
        .collect()
}

fn decode_utf16le_multi(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    units
        .split(|&u| u == 0)
        .filter(|s| !s.is_empty())
        .take(64)
        .map(|s| {
            char::decode_utf16(s.iter().copied())
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect()
        })
        .collect()
}

fn format_filetime(ft: u64) -> String {
    if ft < FILETIME_UNIX_EPOCH {
        return format!("filetime({ft})");
    }
    let secs = ((ft - FILETIME_UNIX_EPOCH) / 10_000_000) as i64;
    crate::format_unix_secs_iso8601(secs)
}

fn format_sid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let rev = bytes[0];
    let sub_count = bytes[1] as usize;
    if bytes.len() < 8 + sub_count * 4 {
        return None;
    }
    let auth = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut out = format!("S-{rev}-{auth}");
    for i in 0..sub_count.min(32) {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let _ = write!(out, "-{sub}");
    }
    Some(out)
}

/// Reads a `BinXmlName` at `offset` within `chunk`, returning `(name, byte_end)`.
fn read_binxml_name(chunk: &[u8], offset: u32) -> Option<(String, usize)> {
    let off = usize::try_from(offset).ok()?;
    let nchars = rd_u16(chunk, off.checked_add(6)?)? as usize;
    let start = off.checked_add(8)?;
    let byte_len = nchars.checked_mul(2)?;
    let str_end = start.checked_add(byte_len)?;
    if str_end > chunk.len() {
        return None;
    }
    let name = decode_utf16le(&chunk[start..str_end]);
    // Standard BinXmlName includes a trailing UTF-16LE NUL terminator.
    let end = if str_end + 2 <= chunk.len() && chunk[str_end..str_end + 2] == [0, 0] {
        str_end + 2
    } else {
        str_end
    };
    Some((name, end))
}

struct EvtxRecord {
    record_id: u64,
    fields: Vec<String>,
}

struct EvtxParsed {
    chunks: usize,
    records: Vec<EvtxRecord>,
}

fn decode_scalar_token(base_type: u8, bytes: &[u8]) -> String {
    match base_type {
        0 => String::from("null"),
        1 => decode_utf16le(bytes),
        2 => String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string(),
        3 if !bytes.is_empty() => (bytes[0] as i8).to_string(),
        4 if !bytes.is_empty() => bytes[0].to_string(),
        5 if bytes.len() >= 2 => i16::from_le_bytes([bytes[0], bytes[1]]).to_string(),
        6 if bytes.len() >= 2 => u16::from_le_bytes([bytes[0], bytes[1]]).to_string(),
        7 if bytes.len() >= 4 => {
            i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string()
        }
        8 | 16 if bytes.len() >= 4 => {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string()
        }
        9 if bytes.len() >= 8 => i64::from_le_bytes(bytes[..8].try_into().unwrap()).to_string(),
        10 | 21 if bytes.len() >= 8 => {
            u64::from_le_bytes(bytes[..8].try_into().unwrap()).to_string()
        }
        11 if bytes.len() >= 4 => {
            format!(
                "{}",
                f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            )
        }
        12 if bytes.len() >= 8 => {
            format!("{}", f64::from_le_bytes(bytes[..8].try_into().unwrap()))
        }
        13 if bytes.len() >= 4 => (rd_u32(bytes, 0).unwrap_or(0) != 0).to_string(),
        14 => format!("0x{}", hex_preview(bytes)),
        15 if bytes.len() >= 16 => format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            rd_u32(bytes, 0).unwrap_or(0),
            rd_u16(bytes, 4).unwrap_or(0),
            rd_u16(bytes, 6).unwrap_or(0),
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15]
        ),
        17 if bytes.len() >= 8 => {
            format_filetime(u64::from_le_bytes(bytes[..8].try_into().unwrap()))
        }
        19 => format_sid(bytes).unwrap_or_else(|| format!("<binxml sid len={}>", bytes.len())),
        _ => format!("<binxml type=0x{base_type:02x} len={}>", bytes.len()),
    }
}

fn hex_preview(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes.iter().take(16) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_value_token(vtype: u8, bytes: &[u8]) -> String {
    let base = vtype & 0x7f;
    if (vtype & 0x80) == 0 {
        return decode_scalar_token(base, bytes);
    }
    match base {
        1 => decode_utf16le_multi(bytes).join(", "),
        2 => bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .take(64)
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<_>>()
            .join(", "),
        3 | 4 => bytes
            .iter()
            .take(64)
            .map(|&b| decode_scalar_token(base, &[b]))
            .collect::<Vec<_>>()
            .join(", "),
        5 | 6 => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .take(64)
            .map(|c| decode_scalar_token(base, c))
            .collect::<Vec<_>>()
            .join(", "),
        7 | 8 | 11 | 13 | 16 => bytes
            .as_chunks::<4>()
            .0
            .iter()
            .take(64)
            .map(|c| decode_scalar_token(base, c))
            .collect::<Vec<_>>()
            .join(", "),
        9 | 10 | 12 | 17 | 21 => bytes
            .as_chunks::<8>()
            .0
            .iter()
            .take(64)
            .map(|c| decode_scalar_token(base, c))
            .collect::<Vec<_>>()
            .join(", "),
        _ => format!("<binxml array=0x{vtype:02x} len={}>", bytes.len()),
    }
}

fn value_byte_len(vtype: u8, buf: &[u8], p: usize) -> Option<(usize, usize)> {
    match vtype & 0x7f {
        0 => Some((p, p)),
        1 => {
            let n = rd_u16(buf, p)? as usize;
            let start = p + 2;
            let end = start.checked_add(n.checked_mul(2)?)?;
            Some((start, end))
        }
        2 => {
            let n = rd_u16(buf, p)? as usize;
            let start = p + 2;
            Some((start, start.checked_add(n)?))
        }
        3 | 4 => Some((p, p.checked_add(1)?)),
        5 | 6 => Some((p, p.checked_add(2)?)),
        7 | 8 | 11 | 13 | 16 => Some((p, p.checked_add(4)?)),
        9 | 10 | 12 | 17 | 21 => Some((p, p.checked_add(8)?)),
        15 => Some((p, p.checked_add(16)?)),
        19 => {
            let sub = *buf.get(p.checked_add(1)?)? as usize;
            let total = 8usize.checked_add(sub.checked_mul(4)?)?;
            Some((p, p.checked_add(total)?))
        }
        _ => None,
    }
}

fn scan_binxml(
    chunk: &[u8],
    start: usize,
    end: usize,
    templates: &mut BTreeMap<u32, (usize, usize)>,
    subs: &[String],
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth > 8 || end > chunk.len() || start >= end {
        return;
    }
    let mut p = start;
    while p < end && out.len() < 128 {
        let tok = chunk[p];
        p += 1;
        match tok {
            0x0f => {
                // Fragment header: 4 bytes total (already consumed 0x0f + 3 bytes)
                p = p.saturating_add(3);
            }
            0x01 | 0x41 => {
                // OpenStartElementToken: dep_id(2), data_size(4), name_offset(4)
                let Some(name_off) = rd_u32(chunk, p + 6) else {
                    break;
                };
                p += 10;
                if let Some((nm, name_end)) = read_binxml_name(chunk, name_off) {
                    if (name_off as usize) == p && name_end <= end {
                        p = name_end;
                    }
                    if !nm.is_empty() {
                        out.push(format!("<{nm}>"));
                    }
                }
                if tok == 0x41 {
                    let Some(attr_len) = rd_u32(chunk, p).map(|v| v as usize) else {
                        break;
                    };
                    p += 4;
                    let _ = attr_len;
                }
            }
            0x06 | 0x46 => {
                // AttributeToken: name_offset(4)
                let Some(name_off) = rd_u32(chunk, p) else {
                    break;
                };
                p += 4;
                if let Some((nm, name_end)) = read_binxml_name(chunk, name_off) {
                    if (name_off as usize) == p && name_end <= end {
                        p = name_end;
                    }
                    if !nm.is_empty() {
                        out.push(format!("@{nm}"));
                    }
                }
            }
            0x02..=0x04 => {}
            0x05 | 0x45 => {
                // ValueToken: vtype(1) + value
                let Some(&vtype) = chunk.get(p) else {
                    break;
                };
                p += 1;
                let Some((vs, ve)) = value_byte_len(vtype, chunk, p) else {
                    break;
                };
                if ve > end {
                    break;
                }
                let s = decode_value_token(vtype, &chunk[vs..ve]);
                if !s.is_empty() {
                    out.push(s);
                }
                p = ve;
            }
            0x0d | 0x0e => {
                // NormalSubstitution / OptionalSubstitution: sub_id(2), vtype(1)
                let Some(sid) = rd_u16(chunk, p).map(|v| v as usize) else {
                    break;
                };
                p += 3;
                if let Some(val) = subs.get(sid)
                    && !val.is_empty()
                {
                    out.push(val.clone());
                }
            }
            0x0c => {
                // TemplateInstanceToken: unknown(1), template_id(4), template_offset(4)
                let Some(tid) = rd_u32(chunk, p + 1) else {
                    break;
                };
                let Some(toff) = rd_u32(chunk, p + 5).map(|v| v as usize) else {
                    break;
                };
                p += 9;
                if let Some(tlen) = rd_u32(chunk, toff.saturating_add(20)).map(|v| v as usize)
                    && toff + 24 <= chunk.len()
                {
                    let tstart = toff + 24;
                    let tend = tstart.saturating_add(tlen).min(chunk.len());
                    templates.entry(tid).or_insert((tstart, tend));
                    if toff == p && tend <= end {
                        // Inline TemplateDefinition sits immediately before num_substitutions.
                        p = tend;
                    }
                }
                let mut tsubs = Vec::new();
                if let Some(num_subs) = rd_u32(chunk, p).map(|v| (v as usize).min(256)) {
                    p += 4;
                    let mut descs = Vec::with_capacity(num_subs);
                    for _ in 0..num_subs {
                        let Some(slen) = rd_u16(chunk, p).map(|v| v as usize) else {
                            break;
                        };
                        let Some(&stype) = chunk.get(p + 2) else {
                            break;
                        };
                        descs.push((slen, stype));
                        p += 4;
                    }
                    for (slen, stype) in descs {
                        let Some(ve) = p.checked_add(slen) else {
                            break;
                        };
                        if ve > end {
                            break;
                        }
                        if (stype & 0x7f) == 0x21 {
                            let mut nested = Vec::new();
                            scan_binxml(chunk, p, ve, templates, &[], &mut nested, depth + 1);
                            tsubs.push(nested.join(" "));
                        } else {
                            tsubs.push(decode_value_token(stype, &chunk[p..ve]));
                        }
                        p = ve;
                    }
                }
                if let Some(&(ts, te)) = templates.get(&tid) {
                    scan_binxml(chunk, ts, te, templates, &tsubs, out, depth + 1);
                }
            }
            0x00 => break,
            _ => break,
        }
    }
}

fn parse_evtx(data: &[u8]) -> Option<EvtxParsed> {
    if data.len() < 4096 || &data[0..8] != b"ElfFile\0" {
        return None;
    }
    let header_size = rd_u16(data, 40).unwrap_or(4096) as usize;
    let first_chunk = header_size.max(4096);
    let mut chunks = 0usize;
    let mut records = Vec::new();
    let mut off = first_chunk;

    while off + CHUNK_SIZE <= data.len() && chunks < MAX_CHUNKS && records.len() < MAX_RECORDS {
        let chunk = &data[off..off + CHUNK_SIZE];
        if &chunk[0..8] != b"ElfChnk\0" {
            off += CHUNK_SIZE;
            continue;
        }
        chunks += 1;
        let mut templates = BTreeMap::new();
        let free_off = (rd_u32(chunk, 48).unwrap_or(CHUNK_SIZE as u32) as usize).min(CHUNK_SIZE);
        let mut rp = 512usize;
        while rp + 24 <= free_off && records.len() < MAX_RECORDS {
            if rd_u32(chunk, rp) != Some(0x0000_2a2a) {
                break;
            }
            let Some(rsize) = rd_u32(chunk, rp + 4).map(|v| v as usize) else {
                break;
            };
            if rsize < 28 || rp.checked_add(rsize).is_none_or(|e| e > free_off) {
                break;
            }
            let record_id = rd_u64(chunk, rp + 8).unwrap_or(0);
            let written_time = rd_u64(chunk, rp + 16).unwrap_or(0);
            let mut fields = Vec::new();
            if written_time >= FILETIME_UNIX_EPOCH {
                fields.push(format!("@{}", format_filetime(written_time)));
            }
            scan_binxml(
                chunk,
                rp + 24,
                rp + rsize - 4,
                &mut templates,
                &[],
                &mut fields,
                0,
            );
            records.push(EvtxRecord { record_id, fields });
            rp += rsize;
        }
        off += CHUNK_SIZE;
    }

    if chunks == 0
        && data.len() > 4096
        && data[4096..].len() >= 8
        && &data[4096..4104] != b"ElfChnk\0"
    {
        return None;
    }
    Some(EvtxParsed { chunks, records })
}

fn render_evtx(p: &EvtxParsed) -> String {
    let mut out = format!("evtx chunks: {} records: {}\n", p.chunks, p.records.len());
    for rec in &p.records {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = write!(out, "record {}:", rec.record_id);
        for f in &rec.fields {
            let _ = write!(out, " {f}");
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le_bytes(s: &str) -> Vec<u8> {
        let mut b = Vec::new();
        for u in s.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    }

    fn sample_evtx_fixture() -> Vec<u8> {
        let mut data = vec![0u8; 4096 + CHUNK_SIZE];
        data[0..8].copy_from_slice(b"ElfFile\0");
        data[40..42].copy_from_slice(&4096u16.to_le_bytes());

        let chunk = &mut data[4096..4096 + CHUNK_SIZE];
        chunk[0..8].copy_from_slice(b"ElfChnk\0");

        // Place a BinXML Name node ("Event") at chunk offset 1024
        let name_off = 1024usize;
        chunk[name_off + 6..name_off + 8].copy_from_slice(&5u16.to_le_bytes());
        let name_u16 = utf16le_bytes("Event");
        chunk[name_off + 8..name_off + 8 + name_u16.len()].copy_from_slice(&name_u16);

        // Single record at offset 512
        let mut binxml = Vec::new();
        binxml.extend_from_slice(&[0x0f, 0x01, 0x01, 0x00]); // FragmentHeader
        binxml.push(0x01); // OpenStartElementToken
        binxml.extend_from_slice(&0u16.to_le_bytes());
        binxml.extend_from_slice(&20u32.to_le_bytes());
        binxml.extend_from_slice(&(name_off as u32).to_le_bytes());
        binxml.push(0x02); // CloseStartElementToken
        binxml.push(0x05); // ValueToken
        binxml.push(0x01); // UTF-16LE string
        let msg_u16 = utf16le_bytes("LogonSuccess_Audit4624");
        binxml.extend_from_slice(
            &("LogonSuccess_Audit4624".encode_utf16().count() as u16).to_le_bytes(),
        );
        binxml.extend_from_slice(&msg_u16);
        binxml.push(0x04); // CloseElementToken
        binxml.push(0x00); // EOF

        let rsize = 24 + binxml.len() + 4;
        chunk[48..52].copy_from_slice(&((512 + rsize) as u32).to_le_bytes());
        chunk[512..516].copy_from_slice(&0x0000_2a2au32.to_le_bytes());
        chunk[516..520].copy_from_slice(&(rsize as u32).to_le_bytes());
        chunk[520..528].copy_from_slice(&77u64.to_le_bytes());
        chunk[536..536 + binxml.len()].copy_from_slice(&binxml);
        data
    }

    #[test]
    fn extracts_evtx_chunk_and_binxml_record() {
        let data = sample_evtx_fixture();
        let Outcome::Text(bytes) = Evtx.extract(&data, "Security.evtx").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("evtx chunks: 1 records: 1\n"), "{text}");
        assert!(
            text.contains("record 77: <Event> LogonSuccess_Audit4624\n"),
            "{text}"
        );

        let facts = Evtx.facts(&data, "Security.evtx");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "evtx.chunks" && f.value == "1")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "evtx.records" && f.value == "1")
        );
    }

    #[test]
    fn decodes_inline_names_templates_sid_filetime_and_arrays() {
        let mut data = vec![0u8; 4096 + CHUNK_SIZE];
        data[0..8].copy_from_slice(b"ElfFile\0");
        data[40..42].copy_from_slice(&4096u16.to_le_bytes());

        let chunk = &mut data[4096..4096 + CHUNK_SIZE];
        chunk[0..8].copy_from_slice(b"ElfChnk\0");

        // Record starts at chunk offset 512, BinXML payload starts at chunk offset 536.
        let base = 536usize;
        let mut bx = Vec::new();
        bx.extend_from_slice(&[0x0f, 0x01, 0x01, 0x00]); // FragmentHeader
        bx.push(0x0c); // TemplateInstanceToken
        bx.push(0x00); // unknown
        bx.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // template_id
        let tpl_off = (base + bx.len() + 4) as u32; // inline right after template_offset
        bx.extend_from_slice(&tpl_off.to_le_bytes());

        // Build inline TemplateDefinition body first (with inline BinXmlName inside)
        let mut tpl_body = Vec::new();
        let tpl_body_base = (tpl_off as usize) + 24;
        tpl_body.extend_from_slice(&[0x0f, 0x01, 0x01, 0x00]);
        tpl_body.push(0x01); // OpenStartElementToken
        tpl_body.extend_from_slice(&0u16.to_le_bytes()); // dep_id
        tpl_body.extend_from_slice(&32u32.to_le_bytes()); // data_size
        let inline_name_off = (tpl_body_base + tpl_body.len() + 4) as u32;
        tpl_body.extend_from_slice(&inline_name_off.to_le_bytes());
        // Inline BinXmlName for "SecurityAlert"
        tpl_body.extend_from_slice(&0u32.to_le_bytes());
        tpl_body.extend_from_slice(&0u16.to_le_bytes());
        tpl_body.extend_from_slice(&("SecurityAlert".len() as u16).to_le_bytes());
        tpl_body.extend_from_slice(&utf16le_bytes("SecurityAlert"));
        tpl_body.extend_from_slice(&0u16.to_le_bytes()); // NUL
        tpl_body.push(0x02); // CloseStartElementToken
        // 3 substitutions: sub 0 (SID 0x13), sub 1 (FILETIME 0x11), sub 2 (UTF-16 array 0x81)
        for sid_idx in 0u16..3 {
            tpl_body.push(0x0d);
            tpl_body.extend_from_slice(&sid_idx.to_le_bytes());
            tpl_body.push(0x00);
        }
        tpl_body.push(0x04); // CloseElementToken
        tpl_body.push(0x00); // EOF

        // TemplateDefinition header (24 bytes)
        bx.extend_from_slice(&0u32.to_le_bytes()); // next_offset
        bx.extend_from_slice(&[0xaa; 16]); // template GUID
        bx.extend_from_slice(&(tpl_body.len() as u32).to_le_bytes()); // data_size
        bx.extend_from_slice(&tpl_body);

        // Substitution table right after inline template body
        let sid_bytes: Vec<u8> = vec![
            1, 2, 0, 0, 0, 0, 0, 5, // S-1-5 (2 subauths)
            21, 0, 0, 0, // -21
            18, 0, 0, 0, // -18 (LocalSystem-style)
        ];
        // 2024-01-01T00:00:00Z -> unix 1704067200 -> filetime = (1704067200 * 10_000_000) + FILETIME_UNIX_EPOCH
        let ft = 1_704_067_200u64 * 10_000_000 + FILETIME_UNIX_EPOCH;
        let arr_bytes = [
            utf16le_bytes("alpha"),
            vec![0, 0],
            utf16le_bytes("beta"),
            vec![0, 0],
        ]
        .concat();

        bx.extend_from_slice(&3u32.to_le_bytes()); // num_subs
        bx.extend_from_slice(&(sid_bytes.len() as u16).to_le_bytes());
        bx.push(0x13); // SID
        bx.push(0x00);
        bx.extend_from_slice(&8u16.to_le_bytes());
        bx.push(0x11); // FILETIME
        bx.push(0x00);
        bx.extend_from_slice(&(arr_bytes.len() as u16).to_le_bytes());
        bx.push(0x81); // UTF-16LE array
        bx.push(0x00);
        bx.extend_from_slice(&sid_bytes);
        bx.extend_from_slice(&ft.to_le_bytes());
        bx.extend_from_slice(&arr_bytes);
        bx.push(0x00);

        let rsize = 24 + bx.len() + 4;
        chunk[48..52].copy_from_slice(&((512 + rsize) as u32).to_le_bytes());
        chunk[512..516].copy_from_slice(&0x0000_2a2au32.to_le_bytes());
        chunk[516..520].copy_from_slice(&(rsize as u32).to_le_bytes());
        chunk[520..528].copy_from_slice(&99u64.to_le_bytes());
        chunk[528..536].copy_from_slice(&ft.to_le_bytes());
        chunk[536..536 + bx.len()].copy_from_slice(&bx);

        let Outcome::Text(bytes) = Evtx.extract(&data, "Security.evtx").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("@2024-01-01T00:00:00Z"), "{text}");
        assert!(text.contains("<SecurityAlert>"), "{text}");
        assert!(text.contains("S-1-5-21-18"), "{text}");
        assert!(text.contains("alpha, beta"), "{text}");
    }

    #[test]
    fn declines_non_evtx_and_fuzz() {
        for bad in [b"".as_slice(), b"not-evtx", &[0u8; 4096]] {
            match Evtx.extract(bad, "bad.evtx") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("evtx", sample_evtx_fixture()), ("empty", vec![])],
            500,
            "evtx",
            |d| {
                let _ = Evtx.extract(d, "fuzz.evtx");
                let _ = Evtx.facts(d, "fuzz.evtx");
            },
        );
    }
}
