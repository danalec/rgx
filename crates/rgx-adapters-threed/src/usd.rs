// SPDX-License-Identifier: Apache-2.0

//! Pixar Universal Scene Description binary Crate (`.usdc`) and packaged
//! USDZ (`.usdz`) adapter.
//!
//! - `.usdz` is a ZIP container (typically stored uncompressed): extracted via
//!   `rgx_core::zip::ZipReader` into `Outcome::Members` so internal `.usdc`,
//!   `.usda` and asset files recurse through the `rgx` adapter pipeline.
//! - `.usdc` (`"PXR-USDC"`) decodes the version, section TOC (`TOKENS`,
//!   `STRINGS`, `FIELDS`, `FIELDSETS`, `PATHS`, `SPECS`) and decompresses the
//!   `TOKENS` table (both pre-0.4.0 raw and `>= 0.4.0` Pixar LZ4 chunks) in
//!   `#![no_std]` + `alloc` with zero external crates.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::compress::lz4::Lz4Decoder;
use rgx_core::zip::ZipReader;
use rgx_core::{Adapter, Field, Outcome, Result, bail, decline};

const MAX_SECTIONS: usize = 64;
const MAX_TOKENS: usize = 65_536;
const MAX_TOKEN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 256;
const MAX_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_USDZ_BUDGET: u64 = 64 * 1024 * 1024;
const MAX_OUT: usize = 2 * 1024 * 1024;

/// Dedicated USD binary Crate (`.usdc`) and `.usdz` archive reader.
pub struct Usd;

impl Adapter for Usd {
    fn name(&self) -> &'static str {
        "usd"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["usdc", "usdz"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        if data.len() >= 4 && &data[0..4] == b"PK\x03\x04" {
            return extract_usdz(data);
        }
        let Some(parsed) = parse_usdc(data) else {
            decline!("not a PXR-USDC or USDZ file");
        };
        Ok(Outcome::Text(render_usdc(&parsed).into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(parsed) = parse_usdc(data) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(parsed.sections.len() + 2);
        out.push(Field::new("usd.version", &parsed.version_str()));
        for s in &parsed.sections {
            out.push(Field::new("usd.section", &s.name));
        }
        if let Some(cnt) = parsed.num_tokens {
            out.push(Field::new("usd.tokens", &cnt.to_string()));
        }
        out
    }
}

fn extract_usdz(data: &[u8]) -> Result<Outcome> {
    let reader = ZipReader::with_limit(data, MAX_USDZ_BUDGET)
        .map_err(|e| rgx_core::Error::msg(format!("usdz zip: {e}")))?;
    let mut members = Vec::new();
    let list = reader.list();
    for (idx, entry) in list.iter().enumerate() {
        if members.len() >= MAX_MEMBERS {
            break;
        }
        if entry.name.ends_with('/') || u64::from(entry.size) > MAX_MEMBER_BYTES {
            continue;
        }
        if let Ok(bytes) = reader.extract_index(idx) {
            members.push((entry.name.clone(), bytes));
        }
    }
    if members.is_empty() {
        bail!("usdz archive had no readable members");
    }
    Ok(Outcome::Members(members))
}

fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    let end = o.checked_add(8)?;
    if end > b.len() {
        return None;
    }
    Some(u64::from_le_bytes(b[o..end].try_into().ok()?))
}

fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    let end = o.checked_add(4)?;
    if end > b.len() {
        return None;
    }
    Some(i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]))
}

struct UsdSection {
    name: String,
    start: u64,
    size: u64,
}

struct UsdcParsed {
    major: u8,
    minor: u8,
    patch: u8,
    sections: Vec<UsdSection>,
    num_tokens: Option<u64>,
    tokens: Vec<String>,
    strings: Vec<String>,
    paths: Vec<String>,
    fields: Vec<(String, String)>,
}

impl UsdcParsed {
    fn version_str(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }

    fn at_least(&self, maj: u8, min: u8, pat: u8) -> bool {
        (self.major, self.minor, self.patch) >= (maj, min, pat)
    }
}

/// Decode Pixar `TfFastCompression` compressed buffer.
///
/// Format: 1-byte chunk count `n = comp[0]`. When `n == 0`, `&comp[1..]` is
/// a single raw LZ4 block; otherwise `n` chunks follow, each prefixed with an
/// `i32` little-endian compressed byte length.
fn decompress_pxr_lz4(comp: &[u8], uncompressed_limit: u64) -> Option<Vec<u8>> {
    if comp.is_empty() || uncompressed_limit > MAX_TOKEN_BYTES {
        return None;
    }
    let dec = Lz4Decoder::new();
    let nchunks = comp[0] as usize;
    if nchunks == 0 {
        return dec
            .decode_bounded(&comp[1..], uncompressed_limit)
            .ok()
            .map(|b| b.bytes);
    }
    let mut p = 1usize;
    let mut out = Vec::with_capacity((uncompressed_limit as usize).min(256 * 1024));
    for _ in 0..nchunks {
        let csize = rd_i32(comp, p)?;
        p += 4;
        if csize <= 0 {
            return None;
        }
        let end = p.checked_add(csize as usize)?;
        if end > comp.len() {
            return None;
        }
        let rem = uncompressed_limit.saturating_sub(out.len() as u64);
        if rem == 0 {
            break;
        }
        let bounded = dec.decode_bounded(&comp[p..end], rem).ok()?;
        out.extend_from_slice(&bounded.bytes);
        p = end;
    }
    Some(out)
}

fn section_slice<'a>(parsed: &UsdcParsed, data: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let sec = parsed.sections.iter().find(|s| s.name == name)?;
    let start = usize::try_from(sec.start).ok()?;
    let size = usize::try_from(sec.size).ok()?;
    let end = start.checked_add(size)?;
    if end > data.len() {
        return None;
    }
    Some(&data[start..end])
}

/// Decode Pixar `Usd_IntegerCompression` stream (`common_value: i32`, 2-bit
/// codes `num_ints.div_ceil(4)` bytes, variable delta bytes).
fn decode_usd_compressed_ints(buf: &[u8], count: usize) -> Option<Vec<i32>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let common = rd_i32(buf, 0)?;
    let codes_len = count.div_ceil(4);
    let codes_start = 4usize;
    let codes_end = codes_start.checked_add(codes_len)?;
    if codes_end > buf.len() {
        return None;
    }
    let codes = &buf[codes_start..codes_end];
    let mut vp = codes_end;
    let mut prev: i32 = 0;
    let mut out = Vec::with_capacity(count.min(MAX_TOKENS));
    for i in 0..count {
        let code = (codes[i / 4] >> (2 * (i % 4))) & 0x03;
        let cur = match code {
            0 => prev.wrapping_add(common),
            1 => {
                let d = *buf.get(vp)? as i8;
                vp += 1;
                prev.wrapping_add(i32::from(d))
            }
            2 => {
                let end = vp.checked_add(2)?;
                if end > buf.len() {
                    return None;
                }
                let d = i16::from_le_bytes([buf[vp], buf[vp + 1]]);
                vp = end;
                prev.wrapping_add(i32::from(d))
            }
            _ => {
                let d = rd_i32(buf, vp)?;
                vp += 4;
                prev.wrapping_add(d)
            }
        };
        prev = cur;
        out.push(cur);
    }
    Some(out)
}

fn read_compressed_ints(
    buf: &[u8],
    p: &mut usize,
    count: usize,
    compressed: bool,
) -> Option<Vec<i32>> {
    if !compressed {
        let mut out = Vec::with_capacity(count.min(MAX_TOKENS));
        for _ in 0..count {
            let v = rd_i32(buf, *p)?;
            *p += 4;
            out.push(v);
        }
        return Some(out);
    }
    let comp_len = usize::try_from(rd_u64(buf, *p)?).ok()?;
    *p += 8;
    let end = p.checked_add(comp_len)?;
    if end > buf.len() {
        return None;
    }
    let max_unc = (count as u64).saturating_mul(5).saturating_add(1024);
    let raw = decompress_pxr_lz4(&buf[*p..end], max_unc)?;
    *p = end;
    decode_usd_compressed_ints(&raw, count)
}

#[allow(clippy::too_many_arguments)]
fn build_usd_paths_dfs(
    idx: usize,
    parent: &str,
    path_idxs: &[i32],
    elem_toks: &[i32],
    jumps: &[i32],
    tokens: &[String],
    out: &mut Vec<(usize, String)>,
    depth: usize,
) {
    if depth > 64 || idx >= elem_toks.len() || out.len() >= MAX_TOKENS {
        return;
    }
    let mut cur_idx = idx;
    for _ in 0..MAX_TOKENS {
        if cur_idx >= elem_toks.len() || out.len() >= MAX_TOKENS {
            break;
        }
        let etok = elem_toks[cur_idx];
        let seg = if etok == 0 {
            String::new()
        } else {
            tokens
                .get(etok.unsigned_abs() as usize)
                .cloned()
                .unwrap_or_default()
        };
        let full = if seg.is_empty() && parent.is_empty() {
            String::from("/")
        } else if etok < 0 {
            if parent == "/" || parent.is_empty() {
                format!("/{seg}")
            } else {
                format!("{parent}.{seg}")
            }
        } else if parent == "/" || parent.is_empty() {
            format!("/{seg}")
        } else {
            format!("{parent}/{seg}")
        };

        let p_slot = path_idxs.get(cur_idx).copied().unwrap_or(-1);
        if p_slot >= 0 {
            out.push((p_slot as usize, full.clone()));
        }

        let jump = jumps.get(cur_idx).copied().unwrap_or(0);
        if jump == -2 || jump > 0 {
            build_usd_paths_dfs(
                cur_idx + 1,
                &full,
                path_idxs,
                elem_toks,
                jumps,
                tokens,
                out,
                depth + 1,
            );
        }
        if jump == -1 {
            cur_idx += 1;
        } else if jump > 0 {
            cur_idx = cur_idx.saturating_add(jump as usize);
        } else {
            break;
        }
    }
}

fn decode_inline_value_rep(rep: u64, tokens: &[String], strings: &[String]) -> Option<String> {
    let is_array = (rep >> 63) != 0;
    let is_inlined = ((rep >> 62) & 1) != 0;
    if is_array || !is_inlined {
        return None;
    }
    let type_id = ((rep >> 48) & 0xff) as u8;
    let payload = rep & 0x0000_ffff_ffff_ffff;
    match type_id {
        1 => Some((payload != 0).to_string()),
        3 | 4 => Some((payload as i32).to_string()),
        5 => Some(((payload as i64) << 16 >> 16).to_string()),
        6 => Some(payload.to_string()),
        14 => tokens.get(payload as usize).cloned(),
        15 => strings
            .get(payload as usize)
            .cloned()
            .or_else(|| tokens.get(payload as usize).cloned()),
        16 => tokens.get(payload as usize).map(|s| format!("@{s}@")),
        _ => None,
    }
}

fn parse_usdc(data: &[u8]) -> Option<UsdcParsed> {
    if data.len() < 88 || &data[0..8] != b"PXR-USDC" {
        return None;
    }
    let major = data[8];
    let minor = data[9];
    let patch = data[10];
    let toc_offset = usize::try_from(rd_u64(data, 16)?).ok()?;
    let num_sections_raw = rd_u64(data, toc_offset)?;
    let num_sections = usize::try_from(num_sections_raw).ok()?.min(MAX_SECTIONS);
    let mut p = toc_offset.checked_add(8)?;
    let mut sections = Vec::with_capacity(num_sections);
    for _ in 0..num_sections {
        let end = p.checked_add(32)?;
        if end > data.len() {
            break;
        }
        let raw_name = &data[p..p + 16];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let start = rd_u64(data, p + 16)?;
        let size = rd_u64(data, p + 24)?;
        sections.push(UsdSection { name, start, size });
        p = end;
    }

    let mut parsed = UsdcParsed {
        major,
        minor,
        patch,
        sections,
        num_tokens: None,
        tokens: Vec::new(),
        strings: Vec::new(),
        paths: Vec::new(),
        fields: Vec::new(),
    };

    let compressed = parsed.at_least(0, 4, 0);

    if let Some(buf) = section_slice(&parsed, data, "TOKENS")
        && let Some(num_tokens) = rd_u64(buf, 0)
    {
        parsed.num_tokens = Some(num_tokens);
        let token_bytes: Option<Vec<u8>> = if compressed {
            if let (Some(uncomp), Some(comp)) = (rd_u64(buf, 8), rd_u64(buf, 16))
                && let Ok(comp_len) = usize::try_from(comp)
                && let Some(cend) = 24usize.checked_add(comp_len)
                && cend <= buf.len()
            {
                decompress_pxr_lz4(&buf[24..cend], uncomp)
            } else {
                None
            }
        } else if let Some(raw_len) = rd_u64(buf, 8)
            && let Ok(rlen) = usize::try_from(raw_len)
            && raw_len <= MAX_TOKEN_BYTES
            && let Some(rend) = 16usize.checked_add(rlen)
            && rend <= buf.len()
        {
            Some(buf[16..rend].to_vec())
        } else {
            None
        };
        if let Some(raw_toks) = token_bytes {
            let cap = (num_tokens as usize).min(MAX_TOKENS);
            for slice in raw_toks.split(|&b| b == 0).take(cap) {
                parsed
                    .tokens
                    .push(String::from_utf8_lossy(slice).into_owned());
            }
        }
    }

    if let Some(buf) = section_slice(&parsed, data, "STRINGS")
        && let Some(num_str) = rd_u64(buf, 0).and_then(|v| usize::try_from(v).ok())
    {
        let cap = num_str.min(MAX_TOKENS);
        let mut sp = 8usize;
        for _ in 0..cap {
            let Some(end) = sp.checked_add(4) else {
                break;
            };
            if end > buf.len() {
                break;
            }
            let tidx =
                u32::from_le_bytes([buf[sp], buf[sp + 1], buf[sp + 2], buf[sp + 3]]) as usize;
            parsed
                .strings
                .push(parsed.tokens.get(tidx).cloned().unwrap_or_default());
            sp = end;
        }
    }

    if let Some(buf) = section_slice(&parsed, data, "PATHS")
        && let Some(num_paths) = rd_u64(buf, 0).and_then(|v| usize::try_from(v).ok())
        && let Some((cap, mut pp)) = if compressed {
            rd_u64(buf, 8)
                .and_then(|v| usize::try_from(v).ok())
                .map(|enc| (enc.min(MAX_TOKENS), 16usize))
        } else {
            Some((num_paths.min(MAX_TOKENS), 8usize))
        }
        && let (Some(p_idxs), Some(elem_toks), Some(jumps)) = (
            read_compressed_ints(buf, &mut pp, cap, compressed),
            read_compressed_ints(buf, &mut pp, cap, compressed),
            read_compressed_ints(buf, &mut pp, cap, compressed),
        )
    {
        let mut indexed = Vec::new();
        build_usd_paths_dfs(
            0,
            "",
            &p_idxs,
            &elem_toks,
            &jumps,
            &parsed.tokens,
            &mut indexed,
            0,
        );
        indexed.sort_by_key(|(i, _)| *i);
        parsed.paths = indexed.into_iter().map(|(_, s)| s).collect();
    }

    if let Some(buf) = section_slice(&parsed, data, "FIELDS")
        && let Some(num_fields) = rd_u64(buf, 0).and_then(|v| usize::try_from(v).ok())
    {
        let cap = num_fields.min(MAX_TOKENS);
        let mut fp = 8usize;
        if let Some(tok_idxs) = read_compressed_ints(buf, &mut fp, cap, compressed) {
            let reps_raw: Option<Vec<u8>> = if compressed {
                if let Some(clen) = rd_u64(buf, fp).and_then(|v| usize::try_from(v).ok())
                    && let Some(rend) = fp.checked_add(8).and_then(|s| s.checked_add(clen))
                    && rend <= buf.len()
                {
                    decompress_pxr_lz4(
                        &buf[fp + 8..rend],
                        (cap as u64).saturating_mul(8).saturating_add(1024),
                    )
                } else {
                    None
                }
            } else {
                let need = cap.checked_mul(8);
                if let Some(n) = need
                    && let Some(end) = fp.checked_add(n)
                    && end <= buf.len()
                {
                    Some(buf[fp..end].to_vec())
                } else {
                    None
                }
            };
            if let Some(rbytes) = reps_raw {
                let (chunks, _) = rbytes.as_chunks::<8>();
                for (i, &c) in chunks.iter().take(cap).enumerate() {
                    let rep = u64::from_le_bytes(c);
                    let ftok = tok_idxs
                        .get(i)
                        .and_then(|&ti| parsed.tokens.get(ti as usize))
                        .cloned()
                        .unwrap_or_default();
                    if ftok.is_empty() {
                        continue;
                    }
                    if let Some(val) = decode_inline_value_rep(rep, &parsed.tokens, &parsed.strings)
                    {
                        parsed.fields.push((ftok, val));
                    }
                }
            }
        }
    }

    Some(parsed)
}

fn render_usdc(m: &UsdcParsed) -> String {
    let mut out = format!("usd crate version: {}\n", m.version_str());
    for s in &m.sections {
        let _ = writeln!(out, "section {}: start={} size={}", s.name, s.start, s.size);
    }
    if let Some(cnt) = m.num_tokens {
        let _ = writeln!(out, "tokens: {cnt}");
    }
    for tok in &m.tokens {
        if out.len() >= MAX_OUT {
            break;
        }
        if !tok.is_empty() {
            let _ = writeln!(out, "token: {tok}");
        }
    }
    for s in &m.strings {
        if out.len() >= MAX_OUT {
            break;
        }
        if !s.is_empty() {
            let _ = writeln!(out, "string: {s}");
        }
    }
    for path in &m.paths {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "path: {path}");
    }
    for (k, v) in &m.fields {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "field {k} = {v}");
    }
    if let Some(cnt) = m.num_tokens
        && (cnt as usize) > m.tokens.len()
        && out.len() < MAX_OUT
    {
        let _ = writeln!(
            out,
            "... ({} more tokens omitted)",
            (cnt as usize) - m.tokens.len()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_usdc(version: [u8; 3], raw_tokens_section: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 88];
        out[0..8].copy_from_slice(b"PXR-USDC");
        out[8..11].copy_from_slice(&version);

        let tok_start = out.len() as u64;
        out.extend_from_slice(raw_tokens_section);
        let tok_size = raw_tokens_section.len() as u64;

        let toc_offset = out.len() as u64;
        out[16..24].copy_from_slice(&toc_offset.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        let mut name = [0u8; 16];
        name[..6].copy_from_slice(b"TOKENS");
        out.extend_from_slice(&name);
        out.extend_from_slice(&tok_start.to_le_bytes());
        out.extend_from_slice(&tok_size.to_le_bytes());
        out
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let lhdr_off = out.len() as u32;
            let nbytes = name.as_bytes();
            let dlen = data.len() as u32;
            let crc = crc32_ieee(data);
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // store
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&dlen.to_le_bytes());
            out.extend_from_slice(&dlen.to_le_bytes());
            out.extend_from_slice(&(nbytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nbytes);
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&dlen.to_le_bytes());
            central.extend_from_slice(&dlen.to_le_bytes());
            central.extend_from_slice(&(nbytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&lhdr_off.to_le_bytes());
            central.extend_from_slice(nbytes);
        }
        let cd_off = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn extracts_uncompressed_and_lz4_usdc_tokens() {
        let raw_tokens = b"World\x00RobotArm\x00xformOp:translate\x00";
        let mut sec_v0 = Vec::new();
        sec_v0.extend_from_slice(&3u64.to_le_bytes());
        sec_v0.extend_from_slice(&(raw_tokens.len() as u64).to_le_bytes());
        sec_v0.extend_from_slice(raw_tokens);
        let d0 = build_usdc([0, 3, 0], &sec_v0);
        let Outcome::Text(b0) = Usd.extract(&d0, "scene.usdc").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let t0 = core::str::from_utf8(&b0).unwrap();
        assert!(t0.contains("usd crate version: 0.3.0\n"), "{t0}");
        assert!(t0.contains("token: RobotArm\n"), "{t0}");

        // Compressed v0.8.0 TOKENS: 1-byte TfFastCompression header (0 = single block)
        let mut pxr_lz4 = [
            vec![0u8],
            vec![0xf0, raw_tokens.len() as u8 - 15],
            raw_tokens.to_vec(),
        ]
        .concat();
        let mut sec_v8 = Vec::new();
        sec_v8.extend_from_slice(&3u64.to_le_bytes());
        sec_v8.extend_from_slice(&(raw_tokens.len() as u64).to_le_bytes());
        sec_v8.extend_from_slice(&(pxr_lz4.len() as u64).to_le_bytes());
        sec_v8.append(&mut pxr_lz4);
        let d8 = build_usdc([0, 8, 0], &sec_v8);
        let Outcome::Text(b8) = Usd.extract(&d8, "scene8.usdc").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let t8 = core::str::from_utf8(&b8).unwrap();
        assert!(t8.contains("usd crate version: 0.8.0\n"), "{t8}");
        assert!(t8.contains("token: xformOp:translate\n"), "{t8}");

        let facts = Usd.facts(&d8, "scene8.usdc");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "usd.version" && f.value == "0.8.0")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "usd.section" && f.value == "TOKENS")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "usd.tokens" && f.value == "3")
        );
    }

    fn wrap_pxr_lz4_uncompressed(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8]; // 1-byte TfFastCompression header: nchunks = 0 -> single raw LZ4 block
        // Pure-literal LZ4 block encoding: supports arbitrary length cleanly
        let mut rem = raw.len();
        let mut off = 0usize;
        if rem < 15 {
            out.push((rem as u8) << 4);
            out.extend_from_slice(raw);
        } else {
            out.push(0xf0);
            rem -= 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
            out.extend_from_slice(&raw[off..]);
            off = raw.len();
            let _ = off;
        }
        out
    }

    fn encode_usd_ints_literal(vals: &[i32]) -> Vec<u8> {
        // Compress with common=0, 2-bit codes all=3 (int32 delta)
        let mut raw = Vec::new();
        raw.extend_from_slice(&0i32.to_le_bytes());
        let codes_bytes = vals.len().div_ceil(4);
        for i in 0..codes_bytes {
            let mut byte = 0u8;
            for sub in 0..4 {
                if i * 4 + sub < vals.len() {
                    byte |= 3u8 << (2 * sub);
                }
            }
            raw.push(byte);
        }
        let mut prev = 0i32;
        for &v in vals {
            let delta = v.wrapping_sub(prev);
            raw.extend_from_slice(&delta.to_le_bytes());
            prev = v;
        }
        let lz4 = wrap_pxr_lz4_uncompressed(&raw);
        let mut sec = Vec::new();
        sec.extend_from_slice(&(lz4.len() as u64).to_le_bytes());
        sec.extend_from_slice(&lz4);
        sec
    }

    fn build_usdc_sections(version: [u8; 3], secs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0u8; 88];
        out[0..8].copy_from_slice(b"PXR-USDC");
        out[8..11].copy_from_slice(&version);

        let mut toc_entries = Vec::new();
        for (name, body) in secs {
            let start = out.len() as u64;
            out.extend_from_slice(body);
            toc_entries.push((*name, start, body.len() as u64));
        }

        let toc_offset = out.len() as u64;
        out[16..24].copy_from_slice(&toc_offset.to_le_bytes());
        out.extend_from_slice(&(toc_entries.len() as u64).to_le_bytes());
        for (name, start, size) in toc_entries {
            let mut n = [0u8; 16];
            let nb = name.as_bytes();
            n[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
            out.extend_from_slice(&n);
            out.extend_from_slice(&start.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
        }
        out
    }

    #[test]
    fn extracts_strings_paths_tree_and_fields_from_usdc() {
        // Tokens: [0]="", [1]="World", [2]="RobotArm", [3]="xformOp:translate", [4]="doc", [5]="Arm unit"
        let raw_tokens = b"\x00World\x00RobotArm\x00xformOp:translate\x00doc\x00Arm unit\x00";
        let lz4_tok = wrap_pxr_lz4_uncompressed(raw_tokens);
        let mut sec_tok = Vec::new();
        sec_tok.extend_from_slice(&6u64.to_le_bytes());
        sec_tok.extend_from_slice(&(raw_tokens.len() as u64).to_le_bytes());
        sec_tok.extend_from_slice(&(lz4_tok.len() as u64).to_le_bytes());
        sec_tok.extend_from_slice(&lz4_tok);

        let mut sec_str = Vec::new();
        sec_str.extend_from_slice(&1u64.to_le_bytes());
        sec_str.extend_from_slice(&5u32.to_le_bytes()); // "Arm unit"

        // Paths tree: 0:"/", 1:"/World", 2:"/World/RobotArm", 3:"/World/RobotArm.xformOp:translate"
        let mut sec_paths = Vec::new();
        sec_paths.extend_from_slice(&4u64.to_le_bytes()); // numPaths
        sec_paths.extend_from_slice(&4u64.to_le_bytes()); // numEncodedPaths (>= 0.4.0 compressed)
        sec_paths.extend_from_slice(&encode_usd_ints_literal(&[0, 1, 2, 3]));
        sec_paths.extend_from_slice(&encode_usd_ints_literal(&[0, 1, 2, -3]));
        sec_paths.extend_from_slice(&encode_usd_ints_literal(&[-2, -2, -2, 0]));

        // Test multi-chunk TfFastCompression (nchunks = 2) on string table tokens
        let raw_ch1 = b"\x00World\x00RobotArm\x00";
        let raw_ch2 = b"xformOp:translate\x00doc\x00Arm unit\x00";
        let blk1 = wrap_pxr_lz4_uncompressed(raw_ch1)[1..].to_vec();
        let blk2 = wrap_pxr_lz4_uncompressed(raw_ch2)[1..].to_vec();
        let mut multi_lz4 = vec![2u8];
        multi_lz4.extend_from_slice(&(blk1.len() as i32).to_le_bytes());
        multi_lz4.extend_from_slice(&blk1);
        multi_lz4.extend_from_slice(&(blk2.len() as i32).to_le_bytes());
        multi_lz4.extend_from_slice(&blk2);
        let dec_multi = decompress_pxr_lz4(&multi_lz4, 1024).unwrap();
        assert_eq!(dec_multi, raw_tokens);

        // Fields: 1 field (`doc` tok 4) -> inlined String index 0 ("Arm unit")
        let mut sec_fields = Vec::new();
        sec_fields.extend_from_slice(&1u64.to_le_bytes());
        sec_fields.extend_from_slice(&encode_usd_ints_literal(&[4]));
        let rep: u64 = (1u64 << 62) | (15u64 << 48); // isInlined, Type::String, payload=0
        let lz4_reps = wrap_pxr_lz4_uncompressed(&rep.to_le_bytes());
        sec_fields.extend_from_slice(&(lz4_reps.len() as u64).to_le_bytes());
        sec_fields.extend_from_slice(&lz4_reps);

        let data = build_usdc_sections(
            [0, 8, 0],
            &[
                ("TOKENS", sec_tok),
                ("STRINGS", sec_str),
                ("PATHS", sec_paths),
                ("FIELDS", sec_fields),
            ],
        );
        let Outcome::Text(bytes) = Usd.extract(&data, "robot.usdc").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("string: Arm unit\n"), "{text}");
        assert!(text.contains("path: /World/RobotArm\n"), "{text}");
        assert!(
            text.contains("path: /World/RobotArm.xformOp:translate\n"),
            "{text}"
        );
        assert!(text.contains("field doc = Arm unit\n"), "{text}");
    }

    #[test]
    fn extracts_usdz_archive_members_and_declines_garbage() {
        let usda = b"#usda 1.0\ndef Xform \"Chair\" {}\n";
        let usdz = build_stored_zip(&[("chair.usda", usda)]);
        let Outcome::Members(ms) = Usd.extract(&usdz, "chair.usdz").unwrap() else {
            panic!("expected Outcome::Members");
        };
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].0, "chair.usda");
        assert_eq!(ms[0].1, usda);

        for bad in [b"".as_slice(), b"not-usd"] {
            match Usd.extract(bad, "bad.usdc") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("usdz", usdz), ("empty", vec![])],
            1000,
            "usd",
            |d| {
                let _ = Usd.extract(d, "fuzz.usdc");
                let _ = Usd.facts(d, "fuzz.usdc");
            },
        );
    }
}
