// SPDX-License-Identifier: AGPL-3.0-only

//! Windows Event Log (`.evtx`, `"ElfFile\0"`) metadata & XML event adapter.
//!
//! Walks 64 KiB `"ElfChnk\0"` chunks and `0x00002a2a` records, decoding the
//! BinXML token stream (elements, attributes, inline and chunk-table
//! `BinXmlName`s, inline and cached `TemplateInstanceToken` definitions,
//! nested BinXML values, value arrays, UTF-16LE / ANSI strings, integers,
//! floats, GUIDs, Windows SIDs, and ISO-8601 FILETIMEs) into grep-friendly
//! lines in `#![no_std]` + `alloc`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const CHUNK_SIZE: usize = 65_536;
const MAX_CHUNKS: usize = 4096;
const MAX_RECORDS: usize = 20_000;
const MAX_OUT: usize = 2 * 1024 * 1024;
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn push_u64(out: &mut String, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(s) = core::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_i64(out: &mut String, v: i64) {
    let neg = v < 0;
    let mut n = v.unsigned_abs();
    let mut buf = [0u8; 21];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    if let Ok(s) = core::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_u8_hex2(out: &mut String, b: u8) {
    out.push(HEX_LOWER[(b >> 4) as usize] as char);
    out.push(HEX_LOWER[(b & 0xf) as usize] as char);
}

#[inline]
fn push_u16_hex4(out: &mut String, v: u16) {
    push_u8_hex2(out, (v >> 8) as u8);
    push_u8_hex2(out, v as u8);
}

#[inline]
fn push_u32_hex8(out: &mut String, v: u32) {
    push_u16_hex4(out, (v >> 16) as u16);
    push_u16_hex4(out, v as u16);
}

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
        let Some(text) = extract_evtx(data) else {
            decline!("not an EVTX ElfFile");
        };
        Ok(Outcome::Text(text.into_bytes()))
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
        let Some((chunks, records)) = count_evtx_chunks_and_records(data) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(2);
        let mut buf = String::with_capacity(20);
        push_u64(&mut buf, chunks as u64);
        out.push(Field::new("evtx.chunks", &buf));
        buf.clear();
        push_u64(&mut buf, records as u64);
        out.push(Field::new("evtx.records", &buf));
        out
    }
}

#[inline]
fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..)?
        .first_chunk::<2>()
        .copied()
        .map(u16::from_le_bytes)
}

#[inline]
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..)?
        .first_chunk::<4>()
        .copied()
        .map(u32::from_le_bytes)
}

#[inline]
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..)?
        .first_chunk::<8>()
        .copied()
        .map(u64::from_le_bytes)
}

fn decode_utf16le_into(bytes: &[u8], out: &mut String) {
    let pairs = bytes.as_chunks::<2>().0;
    let mut idx = 0usize;
    while idx < pairs.len() {
        let [lo, hi] = pairs[idx];
        if hi == 0 {
            if lo == 0 {
                return;
            }
            if lo < 0x80 {
                out.push(lo as char);
                idx += 1;
                continue;
            }
        }
        for r in char::decode_utf16(
            pairs[idx..]
                .iter()
                .map(|&[l, h]| u16::from_le_bytes([l, h])),
        ) {
            let ch = r.unwrap_or('\u{FFFD}');
            if ch == '\0' {
                return;
            }
            out.push(ch);
        }
        return;
    }
}

fn decode_utf16le_multi_into(bytes: &[u8], out: &mut String) {
    let pairs = bytes.as_chunks::<2>().0;
    let mut i = 0usize;
    let mut emitted = 0usize;
    while i < pairs.len() && emitted < 64 {
        while i < pairs.len() && pairs[i] == [0, 0] {
            i += 1;
        }
        if i >= pairs.len() {
            break;
        }
        let start = i;
        while i < pairs.len() && pairs[i] != [0, 0] {
            i += 1;
        }
        if emitted > 0 {
            out.push_str(", ");
        }
        decode_utf16le_into(&bytes[start * 2..i * 2], out);
        emitted += 1;
    }
}

#[inline]
fn write_filetime_into(ft: u64, out: &mut String) {
    if ft < FILETIME_UNIX_EPOCH {
        out.push_str("filetime(");
        push_u64(out, ft);
        out.push(')');
        return;
    }
    let secs = ((ft - FILETIME_UNIX_EPOCH) / 10_000_000) as i64;
    crate::write_unix_secs_iso8601(secs, out);
}

fn write_sid_into(bytes: &[u8], out: &mut String) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let rev = bytes[0];
    let sub_count = bytes[1] as usize;
    if bytes.len() < 8 + sub_count * 4 {
        return false;
    }
    let auth = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    out.push_str("S-");
    push_u64(out, rev as u64);
    out.push('-');
    push_u64(out, auth);
    for i in 0..sub_count.min(32) {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        out.push('-');
        push_u64(out, sub as u64);
    }
    true
}

/// Reads a `BinXmlName` at `offset` within `chunk`, appending to `name_out` and returning `byte_end`.
#[inline]
fn read_binxml_name_into(chunk: &[u8], offset: u32, name_out: &mut String) -> Option<usize> {
    name_out.clear();
    let off = usize::try_from(offset).ok()?;
    let nchars = rd_u16(chunk, off.checked_add(6)?)? as usize;
    let start = off.checked_add(8)?;
    let byte_len = nchars.checked_mul(2)?;
    let str_end = start.checked_add(byte_len)?;
    if str_end > chunk.len() {
        return None;
    }
    decode_utf16le_into(&chunk[start..str_end], name_out);
    // Standard BinXmlName includes a trailing UTF-16LE NUL terminator.
    let end = if str_end + 2 <= chunk.len() && chunk[str_end..str_end + 2] == [0, 0] {
        str_end + 2
    } else {
        str_end
    };
    Some(end)
}

#[inline]
fn write_hex_preview_into(bytes: &[u8], out: &mut String) {
    for &b in bytes.iter().take(16) {
        push_u8_hex2(out, b);
    }
}

fn decode_scalar_into(base_type: u8, bytes: &[u8], out: &mut String) {
    match base_type {
        0 => out.push_str("null"),
        1 => decode_utf16le_into(bytes, out),
        2 => match core::str::from_utf8(bytes) {
            Ok(s) => out.push_str(s.trim_end_matches('\0')),
            Err(_) => {
                let s = String::from_utf8_lossy(bytes);
                out.push_str(s.trim_end_matches('\0'));
            }
        },
        3 if !bytes.is_empty() => push_i64(out, (bytes[0] as i8) as i64),
        4 if !bytes.is_empty() => push_u64(out, bytes[0] as u64),
        5 if bytes.len() >= 2 => push_i64(out, i16::from_le_bytes([bytes[0], bytes[1]]) as i64),
        6 if bytes.len() >= 2 => push_u64(out, u16::from_le_bytes([bytes[0], bytes[1]]) as u64),
        7 if bytes.len() >= 4 => push_i64(
            out,
            i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64,
        ),
        8 | 16 if bytes.len() >= 4 => push_u64(
            out,
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64,
        ),
        9 if bytes.len() >= 8 => {
            if let Some(c) = bytes.first_chunk::<8>() {
                push_i64(out, i64::from_le_bytes(*c));
            }
        }
        10 | 21 if bytes.len() >= 8 => {
            if let Some(c) = bytes.first_chunk::<8>() {
                push_u64(out, u64::from_le_bytes(*c));
            }
        }
        11 if bytes.len() >= 4 => {
            let _ = write!(
                out,
                "{}",
                f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            );
        }
        12 if bytes.len() >= 8 => {
            if let Some(c) = bytes.first_chunk::<8>() {
                let _ = write!(out, "{}", f64::from_le_bytes(*c));
            }
        }
        13 if bytes.len() >= 4 => {
            out.push_str(if rd_u32(bytes, 0).unwrap_or(0) != 0 {
                "true"
            } else {
                "false"
            });
        }
        14 => {
            out.push_str("0x");
            write_hex_preview_into(bytes, out);
        }
        15 if bytes.len() >= 16 => {
            push_u32_hex8(out, rd_u32(bytes, 0).unwrap_or(0));
            out.push('-');
            push_u16_hex4(out, rd_u16(bytes, 4).unwrap_or(0));
            out.push('-');
            push_u16_hex4(out, rd_u16(bytes, 6).unwrap_or(0));
            out.push('-');
            push_u8_hex2(out, bytes[8]);
            push_u8_hex2(out, bytes[9]);
            out.push('-');
            for &b in &bytes[10..16] {
                push_u8_hex2(out, b);
            }
        }
        17 if bytes.len() >= 8 => {
            if let Some(c) = bytes.first_chunk::<8>() {
                write_filetime_into(u64::from_le_bytes(*c), out);
            }
        }
        19 => {
            if !write_sid_into(bytes, out) {
                out.push_str("<binxml sid len=");
                push_u64(out, bytes.len() as u64);
                out.push('>');
            }
        }
        _ => {
            out.push_str("<binxml type=0x");
            push_u8_hex2(out, base_type);
            out.push_str(" len=");
            push_u64(out, bytes.len() as u64);
            out.push('>');
        }
    }
}

fn decode_value_token_into(vtype: u8, bytes: &[u8], out: &mut String) {
    let base = vtype & 0x7f;
    if (vtype & 0x80) == 0 {
        decode_scalar_into(base, bytes, out);
        return;
    }
    match base {
        1 => decode_utf16le_multi_into(bytes, out),
        2 => {
            let mut first = true;
            for slice in bytes.split(|&b| b == 0).filter(|s| !s.is_empty()).take(64) {
                if !first {
                    out.push_str(", ");
                }
                match core::str::from_utf8(slice) {
                    Ok(s) => out.push_str(s),
                    Err(_) => out.push_str(&String::from_utf8_lossy(slice)),
                }
                first = false;
            }
        }
        3 | 4 => {
            for (i, &b) in bytes.iter().take(64).enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                decode_scalar_into(base, &[b], out);
            }
        }
        5 | 6 => {
            for (i, c) in bytes.as_chunks::<2>().0.iter().take(64).enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                decode_scalar_into(base, c, out);
            }
        }
        7 | 8 | 11 | 13 | 16 => {
            for (i, c) in bytes.as_chunks::<4>().0.iter().take(64).enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                decode_scalar_into(base, c, out);
            }
        }
        9 | 10 | 12 | 17 | 21 => {
            for (i, c) in bytes.as_chunks::<8>().0.iter().take(64).enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                decode_scalar_into(base, c, out);
            }
        }
        _ => {
            out.push_str("<binxml array=0x");
            push_u8_hex2(out, vtype);
            out.push_str(" len=");
            push_u64(out, bytes.len() as u64);
            out.push('>');
        }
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

struct SubArena {
    buf: String,
    spans: Vec<(usize, usize)>,
    descs: Vec<(usize, u8)>,
}

impl SubArena {
    fn new() -> Self {
        Self {
            buf: String::with_capacity(256),
            spans: Vec::with_capacity(32),
            descs: Vec::with_capacity(32),
        }
    }

    #[inline]
    fn get(&self, sid: usize) -> Option<&str> {
        let &(start, end) = self.spans.get(sid)?;
        Some(&self.buf[start..end])
    }
}

#[inline]
fn find_template(templates: &[(u32, usize, usize)], tid: u32) -> Option<(usize, usize)> {
    templates
        .iter()
        .find(|&&(id, _, _)| id == tid)
        .map(|&(_, s, e)| (s, e))
}

#[allow(clippy::too_many_arguments)]
fn scan_binxml(
    chunk: &[u8],
    start: usize,
    end: usize,
    templates: &mut Vec<(u32, usize, usize)>,
    parent_subs: Option<&SubArena>,
    arenas: &mut [SubArena],
    scratch_name: &mut String,
    out: &mut String,
    field_count: &mut usize,
    omit_first_space: bool,
    depth: usize,
) {
    if depth > 8 || end > chunk.len() || start >= end {
        return;
    }
    let mut p = start;
    while p < end && *field_count < 128 {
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
                if let Some(name_end) = read_binxml_name_into(chunk, name_off, scratch_name) {
                    if (name_off as usize) == p && name_end <= end {
                        p = name_end;
                    }
                    if !scratch_name.is_empty() {
                        if *field_count > 0 || !omit_first_space {
                            out.push(' ');
                        }
                        out.push('<');
                        out.push_str(scratch_name);
                        out.push('>');
                        *field_count += 1;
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
                if let Some(name_end) = read_binxml_name_into(chunk, name_off, scratch_name) {
                    if (name_off as usize) == p && name_end <= end {
                        p = name_end;
                    }
                    if !scratch_name.is_empty() {
                        if *field_count > 0 || !omit_first_space {
                            out.push(' ');
                        }
                        out.push('@');
                        out.push_str(scratch_name);
                        *field_count += 1;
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
                let need_space = *field_count > 0 || !omit_first_space;
                let before = out.len();
                if need_space {
                    out.push(' ');
                }
                let val_start = out.len();
                decode_value_token_into(vtype, &chunk[vs..ve], out);
                if out.len() > val_start {
                    *field_count += 1;
                } else {
                    out.truncate(before);
                }
                p = ve;
            }
            0x0d | 0x0e => {
                // NormalSubstitution / OptionalSubstitution: sub_id(2), vtype(1)
                let Some(sid) = rd_u16(chunk, p).map(|v| v as usize) else {
                    break;
                };
                p += 3;
                if let Some(subs) = parent_subs
                    && let Some(val) = subs.get(sid)
                    && !val.is_empty()
                {
                    if *field_count > 0 || !omit_first_space {
                        out.push(' ');
                    }
                    out.push_str(val);
                    *field_count += 1;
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
                    if find_template(templates, tid).is_none() {
                        templates.push((tid, tstart, tend));
                    }
                    if toff == p && tend <= end {
                        // Inline TemplateDefinition sits immediately before num_substitutions.
                        p = tend;
                    }
                }
                if let Some((cur_arena, rest_arenas)) = arenas.split_first_mut() {
                    cur_arena.buf.clear();
                    cur_arena.spans.clear();
                    cur_arena.descs.clear();
                    if let Some(num_subs) = rd_u32(chunk, p).map(|v| (v as usize).min(256)) {
                        p += 4;
                        for _ in 0..num_subs {
                            let Some(slen) = rd_u16(chunk, p).map(|v| v as usize) else {
                                break;
                            };
                            let Some(&stype) = chunk.get(p + 2) else {
                                break;
                            };
                            cur_arena.descs.push((slen, stype));
                            p += 4;
                        }
                        for idx in 0..cur_arena.descs.len() {
                            let (slen, stype) = cur_arena.descs[idx];
                            let Some(ve) = p.checked_add(slen) else {
                                break;
                            };
                            if ve > end {
                                break;
                            }
                            let span_start = cur_arena.buf.len();
                            if (stype & 0x7f) == 0x21 {
                                let mut nested_fields = 0usize;
                                scan_binxml(
                                    chunk,
                                    p,
                                    ve,
                                    templates,
                                    None,
                                    rest_arenas,
                                    scratch_name,
                                    &mut cur_arena.buf,
                                    &mut nested_fields,
                                    true,
                                    depth + 1,
                                );
                            } else {
                                decode_value_token_into(stype, &chunk[p..ve], &mut cur_arena.buf);
                            }
                            let span_end = cur_arena.buf.len();
                            cur_arena.spans.push((span_start, span_end));
                            p = ve;
                        }
                    }
                    if let Some((ts, te)) = find_template(templates, tid) {
                        scan_binxml(
                            chunk,
                            ts,
                            te,
                            templates,
                            Some(cur_arena),
                            rest_arenas,
                            scratch_name,
                            out,
                            field_count,
                            omit_first_space,
                            depth + 1,
                        );
                    }
                }
            }
            0x00 => break,
            _ => break,
        }
    }
}

fn count_evtx_chunks_and_records(data: &[u8]) -> Option<(usize, usize)> {
    if data.len() < 4096 || &data[0..8] != b"ElfFile\0" {
        return None;
    }
    let header_size = rd_u16(data, 40).unwrap_or(4096) as usize;
    let first_chunk = header_size.max(4096);
    let mut chunks = 0usize;
    let mut total_records = 0usize;
    let mut off = first_chunk;

    while off + CHUNK_SIZE <= data.len() && chunks < MAX_CHUNKS && total_records < MAX_RECORDS {
        let chunk = &data[off..off + CHUNK_SIZE];
        if &chunk[0..8] != b"ElfChnk\0" {
            off += CHUNK_SIZE;
            continue;
        }
        chunks += 1;
        let free_off = (rd_u32(chunk, 48).unwrap_or(CHUNK_SIZE as u32) as usize).min(CHUNK_SIZE);
        let mut rp = 512usize;
        while rp + 24 <= free_off && total_records < MAX_RECORDS {
            if rd_u32(chunk, rp) != Some(0x0000_2a2a) {
                break;
            }
            let Some(rsize) = rd_u32(chunk, rp + 4).map(|v| v as usize) else {
                break;
            };
            if rsize < 28 || rp.checked_add(rsize).is_none_or(|e| e > free_off) {
                break;
            }
            total_records += 1;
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
    Some((chunks, total_records))
}

fn extract_evtx(data: &[u8]) -> Option<String> {
    let (total_chunks, total_records) = count_evtx_chunks_and_records(data)?;
    let header_size = rd_u16(data, 40).unwrap_or(4096) as usize;
    let first_chunk = header_size.max(4096);

    let est = (total_records * 128 + 64).min(MAX_OUT);
    let mut out = String::with_capacity(est);
    out.push_str("evtx chunks: ");
    push_u64(&mut out, total_chunks as u64);
    out.push_str(" records: ");
    push_u64(&mut out, total_records as u64);
    out.push('\n');

    let mut chunks = 0usize;
    let mut records = 0usize;
    let mut off = first_chunk;
    let mut templates: Vec<(u32, usize, usize)> = Vec::with_capacity(32);
    let mut arenas: Vec<SubArena> = (0..10).map(|_| SubArena::new()).collect();
    let mut scratch_name = String::with_capacity(64);

    while off + CHUNK_SIZE <= data.len()
        && chunks < MAX_CHUNKS
        && records < MAX_RECORDS
        && out.len() < MAX_OUT
    {
        let chunk = &data[off..off + CHUNK_SIZE];
        if &chunk[0..8] != b"ElfChnk\0" {
            off += CHUNK_SIZE;
            continue;
        }
        chunks += 1;
        templates.clear();
        let free_off = (rd_u32(chunk, 48).unwrap_or(CHUNK_SIZE as u32) as usize).min(CHUNK_SIZE);
        let mut rp = 512usize;
        while rp + 24 <= free_off && records < MAX_RECORDS && out.len() < MAX_OUT {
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
            out.push_str("record ");
            push_u64(&mut out, record_id);
            out.push(':');
            let mut field_count = 0usize;
            if written_time >= FILETIME_UNIX_EPOCH {
                out.push_str(" @");
                write_filetime_into(written_time, &mut out);
                field_count = 1;
            }
            scan_binxml(
                chunk,
                rp + 24,
                rp + rsize - 4,
                &mut templates,
                None,
                &mut arenas,
                &mut scratch_name,
                &mut out,
                &mut field_count,
                false,
                0,
            );
            out.push('\n');
            records += 1;
            rp += rsize;
        }
        off += CHUNK_SIZE;
    }

    Some(out)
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
