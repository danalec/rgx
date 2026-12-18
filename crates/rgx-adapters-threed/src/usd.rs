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

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rgx_core::compress::cap::OutputCap;
use rgx_core::compress::lz4::Lz4Decoder;
use rgx_core::memchr::memchr_iter;
use rgx_core::text_util::push_lossy_utf8;
use rgx_core::zip::ZipReader;
use rgx_core::{Adapter, Field, Outcome, Result, bail, decline};

const MAX_SECTIONS: usize = 64;
const MAX_TOKENS: usize = 65_536;
const MAX_TOKEN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 256;
const MAX_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_USDZ_BUDGET: u64 = 64 * 1024 * 1024;
const MAX_OUT: usize = 2 * 1024 * 1024;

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
        let Some(text) = extract_usdc(data) else {
            decline!("not a PXR-USDC or USDZ file");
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
        let Some(hdr) = parse_usdc_header(data) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(hdr.sections.len() + 2);
        let mut ver = String::with_capacity(12);
        push_u64(&mut ver, hdr.major as u64);
        ver.push('.');
        push_u64(&mut ver, hdr.minor as u64);
        ver.push('.');
        push_u64(&mut ver, hdr.patch as u64);
        out.push(Field::new("usd.version", &ver));
        for s in &hdr.sections {
            out.push(Field::new("usd.section", &s.name));
        }
        if let Some(cnt) = hdr.num_tokens {
            let mut cnt_buf = String::with_capacity(20);
            push_u64(&mut cnt_buf, cnt);
            out.push(Field::new("usd.tokens", &cnt_buf));
        }
        out
    }
}

fn extract_usdz(data: &[u8]) -> Result<Outcome> {
    let reader = ZipReader::with_limit(data, MAX_USDZ_BUDGET)
        .map_err(|e| rgx_core::Error::msg(format!("usdz zip: {e}")))?;
    let list = reader.list();
    let mut members = Vec::with_capacity(list.len().min(MAX_MEMBERS));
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

#[inline]
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..)?
        .first_chunk::<8>()
        .copied()
        .map(u64::from_le_bytes)
}

#[inline]
fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    b.get(o..)?
        .first_chunk::<4>()
        .copied()
        .map(i32::from_le_bytes)
}

struct UsdSection<'a> {
    name: Cow<'a, str>,
    start: u64,
    size: u64,
}

struct UsdcHeader<'a> {
    major: u8,
    minor: u8,
    patch: u8,
    sections: Vec<UsdSection<'a>>,
    num_tokens: Option<u64>,
}

impl<'a> UsdcHeader<'a> {
    #[inline]
    fn at_least(&self, maj: u8, min: u8, pat: u8) -> bool {
        (self.major, self.minor, self.patch) >= (maj, min, pat)
    }

    #[inline]
    fn section_slice<'b>(&self, data: &'b [u8], name: &str) -> Option<&'b [u8]> {
        let sec = self.sections.iter().find(|s| s.name == name)?;
        let start = usize::try_from(sec.start).ok()?;
        let size = usize::try_from(sec.size).ok()?;
        let end = start.checked_add(size)?;
        if end > data.len() {
            return None;
        }
        Some(&data[start..end])
    }
}

/// Decode Pixar `TfFastCompression` compressed buffer into `out` (cleared first).
///
/// Format: 1-byte chunk count `n = comp[0]`. When `n == 0`, `&comp[1..]` is
/// a single raw LZ4 block; otherwise `n` chunks follow, each prefixed with an
/// `i32` little-endian compressed byte length.
fn decompress_pxr_lz4_into(comp: &[u8], uncompressed_limit: u64, out: &mut Vec<u8>) -> Option<()> {
    out.clear();
    if comp.is_empty() || uncompressed_limit > MAX_TOKEN_BYTES {
        return None;
    }
    let dec = Lz4Decoder::new();
    let mut cap = OutputCap::new(uncompressed_limit);
    let nchunks = comp[0] as usize;
    if nchunks == 0 {
        dec.decompress_into(&comp[1..], out, &mut cap).ok()?;
        return Some(());
    }
    let want = (uncompressed_limit as usize).min(256 * 1024);
    if out.capacity() < want {
        out.reserve(want - out.capacity());
    }
    let mut p = 1usize;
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
        if cap.used() >= uncompressed_limit {
            break;
        }
        dec.decompress_into(&comp[p..end], out, &mut cap).ok()?;
        p = end;
    }
    Some(())
}

#[cfg(test)]
fn decompress_pxr_lz4(comp: &[u8], uncompressed_limit: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    decompress_pxr_lz4_into(comp, uncompressed_limit, &mut out)?;
    Some(out)
}

/// Decode Pixar `Usd_IntegerCompression` stream (`common_value: i32`, 2-bit
/// codes `num_ints.div_ceil(4)` bytes, variable delta bytes).
fn decode_usd_compressed_ints_into(buf: &[u8], count: usize, out: &mut Vec<i32>) -> Option<()> {
    out.clear();
    if count == 0 {
        return Some(());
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
    let target = count.min(MAX_TOKENS);
    if out.capacity() < target {
        out.reserve(target - out.capacity());
    }

    let full_bytes = count / 4;
    for &code_byte in &codes[..full_bytes] {
        if code_byte == 0 {
            for _ in 0..4 {
                prev = prev.wrapping_add(common);
                out.push(prev);
            }
            continue;
        }
        let mut cb = code_byte;
        for _ in 0..4 {
            let cur = match cb & 0x03 {
                0 => prev.wrapping_add(common),
                1 => {
                    let d = *buf.get(vp)? as i8;
                    vp += 1;
                    prev.wrapping_add(i32::from(d))
                }
                2 => {
                    let pair = *buf.get(vp..)?.first_chunk::<2>()?;
                    vp += 2;
                    prev.wrapping_add(i32::from(i16::from_le_bytes(pair)))
                }
                _ => {
                    let d = rd_i32(buf, vp)?;
                    vp += 4;
                    prev.wrapping_add(d)
                }
            };
            prev = cur;
            out.push(cur);
            cb >>= 2;
        }
    }

    let rem = count & 3;
    if rem != 0 {
        let mut cb = codes[full_bytes];
        for _ in 0..rem {
            let cur = match cb & 0x03 {
                0 => prev.wrapping_add(common),
                1 => {
                    let d = *buf.get(vp)? as i8;
                    vp += 1;
                    prev.wrapping_add(i32::from(d))
                }
                2 => {
                    let pair = *buf.get(vp..)?.first_chunk::<2>()?;
                    vp += 2;
                    prev.wrapping_add(i32::from(i16::from_le_bytes(pair)))
                }
                _ => {
                    let d = rd_i32(buf, vp)?;
                    vp += 4;
                    prev.wrapping_add(d)
                }
            };
            prev = cur;
            out.push(cur);
            cb >>= 2;
        }
    }
    Some(())
}

fn read_compressed_ints_into(
    buf: &[u8],
    p: &mut usize,
    count: usize,
    compressed: bool,
    scratch: &mut Vec<u8>,
    out: &mut Vec<i32>,
) -> Option<()> {
    if !compressed {
        out.clear();
        let need = count.checked_mul(4)?;
        let end = p.checked_add(need)?;
        if end > buf.len() {
            return None;
        }
        let target = count.min(MAX_TOKENS);
        if out.capacity() < target {
            out.reserve(target - out.capacity());
        }
        for &c in buf[*p..end].as_chunks::<4>().0 {
            out.push(i32::from_le_bytes(c));
        }
        *p = end;
        return Some(());
    }
    let comp_len = usize::try_from(rd_u64(buf, *p)?).ok()?;
    *p += 8;
    let end = p.checked_add(comp_len)?;
    if end > buf.len() {
        return None;
    }
    let max_unc = (count as u64).saturating_mul(5).saturating_add(1024);
    decompress_pxr_lz4_into(&buf[*p..end], max_unc, scratch)?;
    *p = end;
    decode_usd_compressed_ints_into(scratch, count, out)
}

#[derive(Default)]
struct TokenTable<'a> {
    raw: Cow<'a, [u8]>,
    spans: Vec<(u32, u32)>,
}

impl<'a> TokenTable<'a> {
    #[inline]
    fn get_bytes(&self, idx: usize) -> Option<&[u8]> {
        let &(start, end) = self.spans.get(idx)?;
        Some(&self.raw[start as usize..end as usize])
    }
}

#[allow(clippy::too_many_arguments)]
fn build_usd_paths_dfs(
    idx: usize,
    path_idxs: &[i32],
    elem_toks: &[i32],
    jumps: &[i32],
    tokens: &TokenTable<'_>,
    cur_path: &mut String,
    path_arena: &mut String,
    spans: &mut Vec<(usize, u32, u32)>,
    depth: usize,
) {
    if depth > 64 || idx >= elem_toks.len() || spans.len() >= MAX_TOKENS {
        return;
    }
    let mut cur_idx = idx;
    for _ in 0..MAX_TOKENS {
        if cur_idx >= elem_toks.len() || spans.len() >= MAX_TOKENS {
            break;
        }
        let saved_len = cur_path.len();
        let etok = elem_toks[cur_idx];
        let seg_bytes = if etok == 0 {
            &[][..]
        } else {
            tokens
                .get_bytes(etok.unsigned_abs() as usize)
                .unwrap_or(&[])
        };
        if saved_len == 0 {
            cur_path.push('/');
            push_lossy_utf8(cur_path, seg_bytes);
        } else if saved_len == 1 && cur_path.as_bytes()[0] == b'/' {
            push_lossy_utf8(cur_path, seg_bytes);
        } else {
            cur_path.push(if etok < 0 { '.' } else { '/' });
            push_lossy_utf8(cur_path, seg_bytes);
        }

        let p_slot = path_idxs.get(cur_idx).copied().unwrap_or(-1);
        if p_slot >= 0 && path_arena.len().saturating_add(cur_path.len()) <= (8 << 20) {
            let start = path_arena.len() as u32;
            path_arena.push_str(cur_path);
            let end = path_arena.len() as u32;
            spans.push((p_slot as usize, start, end));
        }

        let jump = jumps.get(cur_idx).copied().unwrap_or(0);
        if jump == -2 || jump > 0 {
            build_usd_paths_dfs(
                cur_idx + 1,
                path_idxs,
                elem_toks,
                jumps,
                tokens,
                cur_path,
                path_arena,
                spans,
                depth + 1,
            );
        }
        cur_path.truncate(saved_len);
        if jump == -1 {
            cur_idx += 1;
        } else if jump > 0 {
            cur_idx = cur_idx.saturating_add(jump as usize);
        } else {
            break;
        }
    }
}

#[inline]
fn string_tok_bytes<'a>(
    str_sec: Option<&[u8]>,
    num_str_cap: usize,
    tokens: &'a TokenTable<'a>,
    idx: usize,
) -> Option<&'a [u8]> {
    if idx >= num_str_cap {
        return None;
    }
    let buf = str_sec?;
    let off = 8usize.checked_add(idx.checked_mul(4)?)?;
    let tidx = rd_i32(buf, off)? as u32 as usize;
    Some(tokens.get_bytes(tidx).unwrap_or(&[]))
}

#[inline]
fn write_inline_value_rep(
    rep: u64,
    tokens: &TokenTable<'_>,
    str_sec: Option<&[u8]>,
    num_str_cap: usize,
    out: &mut String,
) -> bool {
    let type_id = ((rep >> 48) & 0xff) as u8;
    let payload = rep & 0x0000_ffff_ffff_ffff;
    match type_id {
        1 => {
            out.push_str(if payload != 0 { "true" } else { "false" });
            true
        }
        3 | 4 => {
            push_i64(out, (payload as i32) as i64);
            true
        }
        5 => {
            push_i64(out, (payload as i64) << 16 >> 16);
            true
        }
        6 => {
            push_u64(out, payload);
            true
        }
        14 => {
            let Some(tok) = tokens.get_bytes(payload as usize) else {
                return false;
            };
            push_lossy_utf8(out, tok);
            true
        }
        15 => {
            if let Some(s) = string_tok_bytes(str_sec, num_str_cap, tokens, payload as usize) {
                push_lossy_utf8(out, s);
                true
            } else if let Some(tok) = tokens.get_bytes(payload as usize) {
                push_lossy_utf8(out, tok);
                true
            } else {
                false
            }
        }
        16 => {
            let Some(tok) = tokens.get_bytes(payload as usize) else {
                return false;
            };
            out.push('@');
            push_lossy_utf8(out, tok);
            out.push('@');
            true
        }
        _ => false,
    }
}

fn parse_usdc_header(data: &[u8]) -> Option<UsdcHeader<'_>> {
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
        let name = String::from_utf8_lossy(&raw_name[..name_end]);
        let start = rd_u64(data, p + 16)?;
        let size = rd_u64(data, p + 24)?;
        sections.push(UsdSection { name, start, size });
        p = end;
    }

    let mut hdr = UsdcHeader {
        major,
        minor,
        patch,
        sections,
        num_tokens: None,
    };
    if let Some(buf) = hdr.section_slice(data, "TOKENS") {
        hdr.num_tokens = rd_u64(buf, 0);
    }
    Some(hdr)
}

fn extract_usdc(data: &[u8]) -> Option<String> {
    let hdr = parse_usdc_header(data)?;
    let compressed = hdr.at_least(0, 4, 0);

    let mut out = String::with_capacity(4096);
    out.push_str("usd crate version: ");
    push_u64(&mut out, hdr.major as u64);
    out.push('.');
    push_u64(&mut out, hdr.minor as u64);
    out.push('.');
    push_u64(&mut out, hdr.patch as u64);
    out.push('\n');
    for s in &hdr.sections {
        out.push_str("section ");
        out.push_str(&s.name);
        out.push_str(": start=");
        push_u64(&mut out, s.start);
        out.push_str(" size=");
        push_u64(&mut out, s.size);
        out.push('\n');
    }
    if let Some(cnt) = hdr.num_tokens {
        out.push_str("tokens: ");
        push_u64(&mut out, cnt);
        out.push('\n');
    }

    let mut tokens = TokenTable::default();
    if let Some(buf) = hdr.section_slice(data, "TOKENS")
        && let Some(num_tokens) = hdr.num_tokens
    {
        let token_raw: Option<Cow<'_, [u8]>> = if compressed {
            if let (Some(uncomp), Some(comp)) = (rd_u64(buf, 8), rd_u64(buf, 16))
                && let Ok(comp_len) = usize::try_from(comp)
                && let Some(cend) = 24usize.checked_add(comp_len)
                && cend <= buf.len()
            {
                let mut raw = Vec::new();
                if decompress_pxr_lz4_into(&buf[24..cend], uncomp, &mut raw).is_some() {
                    Some(Cow::Owned(raw))
                } else {
                    None
                }
            } else {
                None
            }
        } else if let Some(raw_len) = rd_u64(buf, 8)
            && let Ok(rlen) = usize::try_from(raw_len)
            && raw_len <= MAX_TOKEN_BYTES
            && let Some(rend) = 16usize.checked_add(rlen)
            && rend <= buf.len()
        {
            Some(Cow::Borrowed(&buf[16..rend]))
        } else {
            None
        };
        if let Some(raw_toks) = token_raw {
            let cap = (num_tokens as usize).min(MAX_TOKENS);
            let mut spans = Vec::with_capacity(cap.min(4096));
            let mut prev = 0usize;
            for nul in memchr_iter(0, &raw_toks) {
                if spans.len() >= cap {
                    break;
                }
                spans.push((prev as u32, nul as u32));
                prev = nul + 1;
            }
            if spans.len() < cap {
                spans.push((prev as u32, raw_toks.len() as u32));
            }
            tokens = TokenTable {
                raw: raw_toks,
                spans,
            };
        }
    }

    for &(start, end) in &tokens.spans {
        if out.len() >= MAX_OUT {
            break;
        }
        let slice = &tokens.raw[start as usize..end as usize];
        if !slice.is_empty() {
            out.push_str("token: ");
            push_lossy_utf8(&mut out, slice);
            out.push('\n');
        }
    }

    let str_sec = hdr.section_slice(data, "STRINGS");
    let num_str_cap = str_sec
        .and_then(|buf| rd_u64(buf, 0).and_then(|v| usize::try_from(v).ok()))
        .unwrap_or(0)
        .min(MAX_TOKENS);
    if out.len() < MAX_OUT
        && let Some(buf) = str_sec
        && buf.len() > 8
    {
        for &chunk in buf[8..].as_chunks::<4>().0.iter().take(num_str_cap) {
            if out.len() >= MAX_OUT {
                break;
            }
            let tidx = u32::from_le_bytes(chunk) as usize;
            if let Some(tok) = tokens.get_bytes(tidx)
                && !tok.is_empty()
            {
                out.push_str("string: ");
                push_lossy_utf8(&mut out, tok);
                out.push('\n');
            }
        }
    }

    let mut lz4_scratch = Vec::new();
    let mut p_idxs = Vec::new();
    let mut elem_toks = Vec::new();
    let mut jumps = Vec::new();

    if out.len() < MAX_OUT
        && let Some(buf) = hdr.section_slice(data, "PATHS")
        && let Some(num_paths) = rd_u64(buf, 0).and_then(|v| usize::try_from(v).ok())
        && let Some((cap, mut pp)) = if compressed {
            rd_u64(buf, 8)
                .and_then(|v| usize::try_from(v).ok())
                .map(|enc| (enc.min(MAX_TOKENS), 16usize))
        } else {
            Some((num_paths.min(MAX_TOKENS), 8usize))
        }
        && read_compressed_ints_into(buf, &mut pp, cap, compressed, &mut lz4_scratch, &mut p_idxs)
            .is_some()
        && read_compressed_ints_into(
            buf,
            &mut pp,
            cap,
            compressed,
            &mut lz4_scratch,
            &mut elem_toks,
        )
        .is_some()
        && read_compressed_ints_into(buf, &mut pp, cap, compressed, &mut lz4_scratch, &mut jumps)
            .is_some()
    {
        let mut cur_path = String::with_capacity(128);
        let mut path_arena = String::with_capacity(cap.min(4096) * 24);
        let mut spans: Vec<(usize, u32, u32)> = Vec::with_capacity(cap.min(4096));
        build_usd_paths_dfs(
            0,
            &p_idxs,
            &elem_toks,
            &jumps,
            &tokens,
            &mut cur_path,
            &mut path_arena,
            &mut spans,
            0,
        );
        spans.sort_by_key(|&(slot, _, _)| slot);
        for (_, start, end) in spans {
            if out.len() >= MAX_OUT {
                break;
            }
            out.push_str("path: ");
            out.push_str(&path_arena[start as usize..end as usize]);
            out.push('\n');
        }
    }

    if out.len() < MAX_OUT
        && let Some(buf) = hdr.section_slice(data, "FIELDS")
        && let Some(num_fields) = rd_u64(buf, 0).and_then(|v| usize::try_from(v).ok())
    {
        let cap = num_fields.min(MAX_TOKENS);
        let mut fp = 8usize;
        let tok_idxs = &mut p_idxs;
        if read_compressed_ints_into(buf, &mut fp, cap, compressed, &mut lz4_scratch, tok_idxs)
            .is_some()
        {
            let reps_raw: Option<&[u8]> = if compressed {
                if let Some(clen) = rd_u64(buf, fp).and_then(|v| usize::try_from(v).ok())
                    && let Some(rend) = fp.checked_add(8).and_then(|s| s.checked_add(clen))
                    && rend <= buf.len()
                    && decompress_pxr_lz4_into(
                        &buf[fp + 8..rend],
                        (cap as u64).saturating_mul(8).saturating_add(1024),
                        &mut lz4_scratch,
                    )
                    .is_some()
                {
                    Some(lz4_scratch.as_slice())
                } else {
                    None
                }
            } else {
                let need = cap.checked_mul(8);
                if let Some(n) = need
                    && let Some(end) = fp.checked_add(n)
                    && end <= buf.len()
                {
                    Some(&buf[fp..end])
                } else {
                    None
                }
            };
            if let Some(rbytes) = reps_raw {
                let (chunks, _) = rbytes.as_chunks::<8>();
                for (i, &c) in chunks.iter().take(cap).enumerate() {
                    if out.len() >= MAX_OUT {
                        break;
                    }
                    let rep = u64::from_le_bytes(c);
                    if (rep >> 63) != 0 || ((rep >> 62) & 1) == 0 {
                        continue;
                    }
                    let Some(ftok) = tok_idxs
                        .get(i)
                        .and_then(|&ti| tokens.get_bytes(ti as usize))
                    else {
                        continue;
                    };
                    if ftok.is_empty() {
                        continue;
                    }
                    let before = out.len();
                    out.push_str("field ");
                    push_lossy_utf8(&mut out, ftok);
                    out.push_str(" = ");
                    if write_inline_value_rep(rep, &tokens, str_sec, num_str_cap, &mut out) {
                        out.push('\n');
                    } else {
                        out.truncate(before);
                    }
                }
            }
        }
    }

    if let Some(cnt) = hdr.num_tokens
        && (cnt as usize) > tokens.spans.len()
        && out.len() < MAX_OUT
    {
        out.push_str("... (");
        push_u64(&mut out, (cnt as usize - tokens.spans.len()) as u64);
        out.push_str(" more tokens omitted)\n");
    }
    Some(out)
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
