// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 8949 CBOR (Concise Binary Object Representation, `.cbor`) adapter.
//!
//! Decodes CBOR values recursively in `#![no_std]` + `alloc` with zero
//! external dependencies, rendering maps, arrays, tags, scalars and UTF-8 /
//! binary strings as grep-friendly lines.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 100_000;
const MAX_OUT: usize = 2 * 1024 * 1024;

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
fn push_cbor_neg(out: &mut String, n: u64) {
    out.push('-');
    if n < u64::MAX {
        push_u64(out, n + 1);
    } else {
        out.push_str("18446744073709551616");
    }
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

/// Dedicated RFC 8949 CBOR reader.
pub struct Cbor;

impl Adapter for Cbor {
    fn name(&self) -> &'static str {
        "cbor"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cbor"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(ctx) = parse_cbor(data, false) else {
            decline!("not a valid CBOR document");
        };
        Ok(Outcome::Text(ctx.out.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let Some(ctx) = parse_cbor(data, false) else {
            decline!("not a valid CBOR document");
        };
        crate::emit_text_chunks(&ctx.out, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(ctx) = parse_cbor(data, true) else {
            return Vec::new();
        };
        let mut out = vec![Field::new("cbor.items", &ctx.root_items.to_string())];
        for k in ctx.top_keys.iter().take(256) {
            out.push(Field::new("cbor.key", k));
        }
        out
    }
}

fn parse_cbor(data: &[u8], collect_facts: bool) -> Option<CborCtx<'_>> {
    if data.is_empty() {
        return None;
    }
    let mut ctx = CborCtx {
        data,
        pos: 0,
        items: 0,
        root_items: 0,
        collect_facts,
        top_keys: BTreeSet::new(),
        path_buf: String::with_capacity(128),
        scratch: Vec::new(),
        out: String::with_capacity(data.len().min(64 * 1024)),
    };
    while ctx.pos < data.len() && ctx.items < MAX_ITEMS && ctx.out.len() < MAX_OUT {
        if ctx.decode_value(0).is_err() {
            return None;
        }
        ctx.root_items += 1;
    }
    if ctx.out.is_empty() {
        return None;
    }
    Some(ctx)
}

struct CborCtx<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
    root_items: usize,
    collect_facts: bool,
    top_keys: BTreeSet<String>,
    path_buf: String,
    scratch: Vec<u8>,
    out: String,
}

enum CborLen {
    Definite(u64),
    Indefinite,
}

#[allow(clippy::large_enum_variant)]
enum BytePreview<'a> {
    Slice(&'a [u8]),
    Small([u8; 256], usize),
    TooLong(usize),
}

impl<'a> CborCtx<'a> {
    #[inline]
    fn next_byte(&mut self) -> core::result::Result<u8, ()> {
        let &b = self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn take_slice(&mut self, len: usize) -> core::result::Result<&'a [u8], ()> {
        let end = self.pos.checked_add(len).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    #[inline]
    fn read_arg(&mut self, ai: u8) -> core::result::Result<CborLen, ()> {
        match ai {
            0..=23 => Ok(CborLen::Definite(ai as u64)),
            24 => Ok(CborLen::Definite(self.next_byte()? as u64)),
            25 => {
                let s = self.take_slice(2)?;
                Ok(CborLen::Definite(u16::from_be_bytes([s[0], s[1]]) as u64))
            }
            26 => {
                let s = self.take_slice(4)?;
                Ok(CborLen::Definite(
                    u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64,
                ))
            }
            27 => {
                let s = self.take_slice(8)?;
                Ok(CborLen::Definite(u64::from_be_bytes(
                    s.try_into().map_err(|_| ())?,
                )))
            }
            31 => Ok(CborLen::Indefinite),
            _ => Err(()),
        }
    }

    fn read_byte_string_len(&mut self, ai: u8) -> core::result::Result<usize, ()> {
        match self.read_arg(ai)? {
            CborLen::Definite(raw) => {
                let len = usize::try_from(raw).map_err(|_| ())?;
                let _ = self.take_slice(len)?;
                Ok(len)
            }
            CborLen::Indefinite => {
                let mut acc_len = 0usize;
                loop {
                    let b = *self.data.get(self.pos).ok_or(())?;
                    if b == 0xff {
                        self.pos += 1;
                        break;
                    }
                    self.pos += 1;
                    if (b >> 5) != 2 {
                        return Err(());
                    }
                    let CborLen::Definite(raw) = self.read_arg(b & 0x1f)? else {
                        return Err(());
                    };
                    let len = usize::try_from(raw).map_err(|_| ())?;
                    let chunk = self.take_slice(len)?;
                    if acc_len.saturating_add(chunk.len()) <= 64 * 1024 {
                        acc_len += chunk.len();
                    }
                }
                Ok(acc_len)
            }
        }
    }

    fn read_byte_preview(&mut self, ai: u8) -> core::result::Result<BytePreview<'a>, ()> {
        match self.read_arg(ai)? {
            CborLen::Definite(raw) => {
                let len = usize::try_from(raw).map_err(|_| ())?;
                Ok(BytePreview::Slice(self.take_slice(len)?))
            }
            CborLen::Indefinite => {
                let mut small = [0u8; 256];
                let mut acc_len = 0usize;
                let mut overflowed = false;
                loop {
                    let b = *self.data.get(self.pos).ok_or(())?;
                    if b == 0xff {
                        self.pos += 1;
                        break;
                    }
                    self.pos += 1;
                    if (b >> 5) != 2 {
                        return Err(());
                    }
                    let CborLen::Definite(raw) = self.read_arg(b & 0x1f)? else {
                        return Err(());
                    };
                    let len = usize::try_from(raw).map_err(|_| ())?;
                    let chunk = self.take_slice(len)?;
                    if let Some(next_len) = acc_len.checked_add(chunk.len())
                        && next_len <= 64 * 1024
                    {
                        if !overflowed && next_len <= 256 {
                            small[acc_len..next_len].copy_from_slice(chunk);
                        } else {
                            overflowed = true;
                        }
                        acc_len = next_len;
                    }
                }
                if !overflowed && acc_len <= 256 {
                    Ok(BytePreview::Small(small, acc_len))
                } else {
                    Ok(BytePreview::TooLong(acc_len))
                }
            }
        }
    }

    fn read_text_into(
        &mut self,
        ai: u8,
        dest: &mut String,
        emit_str: bool,
    ) -> core::result::Result<(), ()> {
        match self.read_arg(ai)? {
            CborLen::Definite(raw) => {
                let len = usize::try_from(raw).map_err(|_| ())?;
                let s = self.take_slice(len)?;
                if emit_str {
                    push_lossy_utf8(dest, s);
                }
                Ok(())
            }
            CborLen::Indefinite => {
                self.scratch.clear();
                loop {
                    let b = *self.data.get(self.pos).ok_or(())?;
                    if b == 0xff {
                        self.pos += 1;
                        break;
                    }
                    self.pos += 1;
                    if (b >> 5) != 3 {
                        return Err(());
                    }
                    let CborLen::Definite(raw) = self.read_arg(b & 0x1f)? else {
                        return Err(());
                    };
                    let len = usize::try_from(raw).map_err(|_| ())?;
                    let chunk = self.take_slice(len)?;
                    if self.scratch.len().saturating_add(chunk.len()) <= 64 * 1024 {
                        self.scratch.extend_from_slice(chunk);
                    }
                }
                if emit_str {
                    push_lossy_utf8(dest, &self.scratch);
                }
                Ok(())
            }
        }
    }

    fn push_key_segment(&mut self) -> core::result::Result<usize, ()> {
        if !self.path_buf.is_empty() {
            self.path_buf.push('.');
        }
        let key_start = self.path_buf.len();
        let hdr = self.next_byte()?;
        let major = hdr >> 5;
        let ai = hdr & 0x1f;
        match major {
            0 => match self.read_arg(ai)? {
                CborLen::Definite(n) => push_u64(&mut self.path_buf, n),
                CborLen::Indefinite => return Err(()),
            },
            1 => match self.read_arg(ai)? {
                CborLen::Definite(n) => push_cbor_neg(&mut self.path_buf, n),
                CborLen::Indefinite => return Err(()),
            },
            3 => {
                let mut text = String::new();
                // Fast path: most keys are definite UTF-8, avoid temporary allocation.
                if ai <= 27 {
                    let CborLen::Definite(raw) = self.read_arg(ai)? else {
                        return Err(());
                    };
                    let len = usize::try_from(raw).map_err(|_| ())?;
                    let s = self.take_slice(len)?;
                    push_lossy_utf8(&mut self.path_buf, s);
                } else {
                    self.read_text_into(ai, &mut text, true)?;
                    self.path_buf.push_str(&text);
                }
            }
            2 => {
                let n = self.read_byte_string_len(ai)?;
                self.path_buf.push_str("<bytes len=");
                push_u64(&mut self.path_buf, n as u64);
                self.path_buf.push('>');
            }
            7 => {
                match ai {
                    0..=23 => {}
                    24 => {
                        let _ = self.next_byte()?;
                    }
                    25 => {
                        let _ = self.take_slice(2)?;
                    }
                    26 => {
                        let _ = self.take_slice(4)?;
                    }
                    27 => {
                        let _ = self.take_slice(8)?;
                    }
                    _ => return Err(()),
                }
                self.path_buf.push_str("<simple>");
            }
            _ => return Err(()),
        }
        Ok(key_start)
    }

    #[inline]
    fn begin_line(&mut self) -> bool {
        if self.out.len() >= MAX_OUT {
            return false;
        }
        if !self.path_buf.is_empty() {
            self.out.push_str(&self.path_buf);
            self.out.push_str(": ");
        }
        true
    }

    fn emit_simple_or_float(&mut self, ai: u8) -> core::result::Result<(), ()> {
        let emit = self.out.len() < MAX_OUT;
        match ai {
            0..=19 => {
                if emit && self.begin_line() {
                    self.out.push_str("simple(");
                    push_u64(&mut self.out, ai as u64);
                    self.out.push_str(")\n");
                }
            }
            20 => {
                if emit && self.begin_line() {
                    self.out.push_str("false\n");
                }
            }
            21 => {
                if emit && self.begin_line() {
                    self.out.push_str("true\n");
                }
            }
            22 => {
                if emit && self.begin_line() {
                    self.out.push_str("null\n");
                }
            }
            23 => {
                if emit && self.begin_line() {
                    self.out.push_str("undefined\n");
                }
            }
            24 => {
                let v = self.next_byte()?;
                if emit && self.begin_line() {
                    self.out.push_str("simple(");
                    push_u64(&mut self.out, v as u64);
                    self.out.push_str(")\n");
                }
            }
            25 => {
                let s = self.take_slice(2)?;
                if emit && self.begin_line() {
                    let bits = u16::from_be_bytes([s[0], s[1]]);
                    let _ = writeln!(self.out, "{}", decode_f16(bits));
                }
            }
            26 => {
                let s = self.take_slice(4)?;
                if emit && self.begin_line() {
                    let f = f32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                    let _ = writeln!(self.out, "{f}");
                }
            }
            27 => {
                let s = self.take_slice(8)?;
                let arr: [u8; 8] = s.try_into().map_err(|_| ())?;
                if emit && self.begin_line() {
                    let f = f64::from_be_bytes(arr);
                    let _ = writeln!(self.out, "{f}");
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }

    fn decode_value(&mut self, depth: usize) -> core::result::Result<(), ()> {
        if depth > MAX_DEPTH || self.items >= MAX_ITEMS {
            return Ok(());
        }
        self.items += 1;
        let hdr = self.next_byte()?;
        let major = hdr >> 5;
        let ai = hdr & 0x1f;
        match major {
            0 => {
                let CborLen::Definite(n) = self.read_arg(ai)? else {
                    return Err(());
                };
                if self.begin_line() {
                    push_u64(&mut self.out, n);
                    self.out.push('\n');
                }
            }
            1 => {
                let CborLen::Definite(n) = self.read_arg(ai)? else {
                    return Err(());
                };
                if self.begin_line() {
                    push_cbor_neg(&mut self.out, n);
                    self.out.push('\n');
                }
            }
            2 => {
                let preview = self.read_byte_preview(ai)?;
                if self.begin_line() {
                    match preview {
                        BytePreview::Slice(bytes) => {
                            if bytes.len() <= 256
                                && bytes
                                    .iter()
                                    .all(|&c| (0x20..0x7f).contains(&c) || c == b'\t')
                                && let Ok(txt) = core::str::from_utf8(bytes)
                            {
                                self.out.push_str("b\"");
                                self.out.push_str(txt);
                                self.out.push_str("\" (len=");
                                push_u64(&mut self.out, bytes.len() as u64);
                                self.out.push_str(")\n");
                            } else {
                                self.out.push_str("<bytes len=");
                                push_u64(&mut self.out, bytes.len() as u64);
                                self.out.push_str(">\n");
                            }
                        }
                        BytePreview::Small(buf, len) => {
                            let bytes = &buf[..len];
                            if bytes
                                .iter()
                                .all(|&c| (0x20..0x7f).contains(&c) || c == b'\t')
                                && let Ok(txt) = core::str::from_utf8(bytes)
                            {
                                self.out.push_str("b\"");
                                self.out.push_str(txt);
                                self.out.push_str("\" (len=");
                                push_u64(&mut self.out, len as u64);
                                self.out.push_str(")\n");
                            } else {
                                self.out.push_str("<bytes len=");
                                push_u64(&mut self.out, len as u64);
                                self.out.push_str(">\n");
                            }
                        }
                        BytePreview::TooLong(len) => {
                            self.out.push_str("<bytes len=");
                            push_u64(&mut self.out, len as u64);
                            self.out.push_str(">\n");
                        }
                    }
                }
            }
            3 => {
                let emit = self.begin_line();
                // Read text directly; if indefinite and emit=true we need scratch since &mut self.out and &mut self.scratch are disjoint.
                match self.read_arg(ai)? {
                    CborLen::Definite(raw) => {
                        let len = usize::try_from(raw).map_err(|_| ())?;
                        let s = self.take_slice(len)?;
                        if emit {
                            push_lossy_utf8(&mut self.out, s);
                            self.out.push('\n');
                        }
                    }
                    CborLen::Indefinite => {
                        self.scratch.clear();
                        loop {
                            let b = *self.data.get(self.pos).ok_or(())?;
                            if b == 0xff {
                                self.pos += 1;
                                break;
                            }
                            self.pos += 1;
                            if (b >> 5) != 3 {
                                return Err(());
                            }
                            let CborLen::Definite(raw) = self.read_arg(b & 0x1f)? else {
                                return Err(());
                            };
                            let len = usize::try_from(raw).map_err(|_| ())?;
                            let chunk = self.take_slice(len)?;
                            if self.scratch.len().saturating_add(chunk.len()) <= 64 * 1024 {
                                self.scratch.extend_from_slice(chunk);
                            }
                        }
                        if emit {
                            push_lossy_utf8(&mut self.out, &self.scratch);
                            self.out.push('\n');
                        }
                    }
                }
            }
            4 => match self.read_arg(ai)? {
                CborLen::Definite(raw) => {
                    let count = usize::try_from(raw).map_err(|_| ())?;
                    for i in 0..count {
                        if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                            break;
                        }
                        let saved = self.path_buf.len();
                        self.path_buf.push('[');
                        push_u64(&mut self.path_buf, i as u64);
                        self.path_buf.push(']');
                        let res = self.decode_value(depth + 1);
                        self.path_buf.truncate(saved);
                        res?;
                    }
                }
                CborLen::Indefinite => {
                    let mut i = 0usize;
                    loop {
                        let b = *self.data.get(self.pos).ok_or(())?;
                        if b == 0xff {
                            self.pos += 1;
                            break;
                        }
                        if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                            break;
                        }
                        let saved = self.path_buf.len();
                        self.path_buf.push('[');
                        push_u64(&mut self.path_buf, i as u64);
                        self.path_buf.push(']');
                        let res = self.decode_value(depth + 1);
                        self.path_buf.truncate(saved);
                        res?;
                        i += 1;
                    }
                }
            },
            5 => match self.read_arg(ai)? {
                CborLen::Definite(raw) => {
                    let count = usize::try_from(raw).map_err(|_| ())?;
                    for _ in 0..count {
                        if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                            break;
                        }
                        let saved = self.path_buf.len();
                        let key_start = self.push_key_segment()?;
                        if self.collect_facts && depth == 0 && self.top_keys.len() < 512 {
                            let k = &self.path_buf[key_start..];
                            if !self.top_keys.contains(k) {
                                self.top_keys.insert(String::from(k));
                            }
                        }
                        let res = self.decode_value(depth + 1);
                        self.path_buf.truncate(saved);
                        res?;
                    }
                }
                CborLen::Indefinite => loop {
                    let b = *self.data.get(self.pos).ok_or(())?;
                    if b == 0xff {
                        self.pos += 1;
                        break;
                    }
                    if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                        break;
                    }
                    let saved = self.path_buf.len();
                    let key_start = self.push_key_segment()?;
                    if self.collect_facts && depth == 0 && self.top_keys.len() < 512 {
                        let k = &self.path_buf[key_start..];
                        if !self.top_keys.contains(k) {
                            self.top_keys.insert(String::from(k));
                        }
                    }
                    let res = self.decode_value(depth + 1);
                    self.path_buf.truncate(saved);
                    res?;
                },
            },
            6 => {
                let CborLen::Definite(tag) = self.read_arg(ai)? else {
                    return Err(());
                };
                if !self.path_buf.is_empty() {
                    self.out.push_str(&self.path_buf);
                    self.out.push_str(".@tag: ");
                    push_u64(&mut self.out, tag);
                    self.out.push('\n');
                }
                self.decode_value(depth + 1)?;
            }
            7 => {
                self.emit_simple_or_float(ai)?;
            }
            _ => return Err(()),
        }
        Ok(())
    }
}

fn decode_f16(bits: u16) -> f32 {
    let sign = ((bits >> 15) & 1) as u32;
    let exp = ((bits >> 10) & 0x1f) as i32;
    let mant = (bits & 0x03ff) as u32;
    let f32_bits = if exp == 0 {
        if mant == 0 {
            sign << 31
        } else {
            let mut m = mant;
            let mut e = -14i32;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03ff;
            (sign << 31) | (((e + 127) as u32) << 23) | (m << 13)
        }
    } else if exp == 31 {
        (sign << 31) | (0xff << 23) | (mant << 13)
    } else {
        (sign << 31) | (((exp - 15 + 127) as u32) << 23) | (mant << 13)
    };
    f32::from_bits(f32_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor_str(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let len = s.len();
        if len < 24 {
            out.push((3 << 5) | (len as u8));
        } else {
            out.push((3 << 5) | 24);
            out.push(len as u8);
        }
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn decodes_nested_cbor_map_arrays_tags_and_indefinite_strings() {
        let mut doc = Vec::new();
        doc.push((5 << 5) | 3); // 3-entry map
        doc.extend_from_slice(&cbor_str("service"));
        doc.extend_from_slice(&cbor_str("auth-gateway"));
        doc.extend_from_slice(&cbor_str("ports"));
        doc.push((4 << 5) | 2);
        doc.push(24);
        doc.push(80);
        doc.push(25);
        doc.extend_from_slice(&443u16.to_be_bytes());
        doc.extend_from_slice(&cbor_str("meta"));
        doc.push((5 << 5) | 31); // indefinite map
        doc.extend_from_slice(&cbor_str("created"));
        doc.push((6 << 5) | 1); // tag 1 epoch
        doc.push(26);
        doc.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        doc.extend_from_slice(&cbor_str("note"));
        doc.push((3 << 5) | 31); // indefinite string
        doc.extend_from_slice(&cbor_str("hello "));
        doc.extend_from_slice(&cbor_str("world"));
        doc.push(0xff);
        doc.push(0xff);

        let Outcome::Text(bytes) = Cbor.extract(&doc, "cfg.cbor").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("service: auth-gateway\n"), "{text}");
        assert!(text.contains("ports[0]: 80\n"), "{text}");
        assert!(text.contains("ports[1]: 443\n"), "{text}");
        assert!(text.contains("meta.created.@tag: 1\n"), "{text}");
        assert!(text.contains("meta.created: 1700000000\n"), "{text}");
        assert!(text.contains("meta.note: hello world\n"), "{text}");
    }

    #[test]
    fn decodes_cbor_sequences_f16_negatives_and_facts() {
        let mut seq = Vec::new();
        // Item 0: {"temp_f16": 1.5, "neg": -5}
        seq.push((5 << 5) | 2);
        seq.extend_from_slice(&cbor_str("temp_f16"));
        seq.push((7 << 5) | 25);
        seq.extend_from_slice(&0x3e00u16.to_be_bytes()); // f16 1.5
        seq.extend_from_slice(&cbor_str("neg"));
        seq.push((1 << 5) | 4); // -1 - 4 = -5
        // Item 1: {"status": "ok"}
        seq.push((5 << 5) | 1);
        seq.extend_from_slice(&cbor_str("status"));
        seq.extend_from_slice(&cbor_str("ok"));

        let Outcome::Text(bytes) = Cbor.extract(&seq, "seq.cbor").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("temp_f16: 1.5\n"), "{text}");
        assert!(text.contains("neg: -5\n"), "{text}");
        assert!(text.contains("status: ok\n"), "{text}");

        let facts = Cbor.facts(&seq, "seq.cbor");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "cbor.items" && f.value == "2")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "cbor.key" && f.value == "temp_f16")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "cbor.key" && f.value == "status")
        );
    }

    #[test]
    fn truncates_cleanly_at_max_items_including_tagged_boundary() {
        let count = 100_050u32;
        let mut d = vec![(4 << 5) | 26]; // array(u32 len)
        d.extend_from_slice(&count.to_be_bytes());
        for i in 0..count {
            if i == MAX_ITEMS as u32 - 2 {
                // Tag boundary right near MAX_ITEMS should truncate cleanly, not decline
                d.push((6 << 5) | 1);
            }
            d.push(1);
        }
        let Outcome::Text(bytes) = Cbor.extract(&d, "large.cbor").unwrap() else {
            panic!("large valid CBOR array must truncate cleanly, not decline");
        };
        assert!(!bytes.is_empty());
    }

    #[test]
    fn declines_invalid_cbor_and_fuzz() {
        for bad in [b"".as_slice(), b"\x1c", b"\xff", b"\x65ab"] {
            match Cbor.extract(bad, "bad.cbor") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("cbor", cbor_str("hello")), ("empty", vec![])],
            1000,
            "cbor",
            |d| {
                let _ = Cbor.extract(d, "fuzz.cbor");
            },
        );
    }
}
