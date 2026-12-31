// SPDX-License-Identifier: AGPL-3.0-only

//! MessagePack (`.msgpack` / `.mpk`) adapter.
//!
//! Full `#![no_std]` + `alloc` recursive decoder for MessagePack maps, arrays,
//! fixints, strings, integers, floats, binary slices and extension frames,
//! rendering grep-friendly `path: value` lines.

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

/// Dedicated MessagePack binary reader.
pub struct Msgpack;

impl Adapter for Msgpack {
    fn name(&self) -> &'static str {
        "msgpack"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["msgpack", "mpk"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(ctx) = parse_msgpack(data, false) else {
            decline!("not a valid MessagePack payload");
        };
        Ok(Outcome::Text(ctx.out.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let Some(ctx) = parse_msgpack(data, false) else {
            decline!("not a valid MessagePack payload");
        };
        crate::emit_text_chunks(&ctx.out, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(ctx) = parse_msgpack(data, true) else {
            return Vec::new();
        };
        let mut out = vec![Field::new("msgpack.items", &ctx.root_items.to_string())];
        for k in ctx.top_keys.iter().take(256) {
            out.push(Field::new("msgpack.key", k));
        }
        out
    }
}

fn parse_msgpack(data: &[u8], collect_facts: bool) -> Option<MpCtx<'_>> {
    if data.is_empty() {
        return None;
    }
    let mut ctx = MpCtx {
        data,
        pos: 0,
        items: 0,
        root_items: 0,
        collect_facts,
        top_keys: BTreeSet::new(),
        path_buf: String::with_capacity(128),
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

struct MpCtx<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
    root_items: usize,
    collect_facts: bool,
    top_keys: BTreeSet<String>,
    path_buf: String,
    out: String,
}

impl<'a> MpCtx<'a> {
    #[inline]
    fn next_u8(&mut self) -> core::result::Result<u8, ()> {
        let &b = self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn take(&mut self, n: usize) -> core::result::Result<&'a [u8], ()> {
        let end = self.pos.checked_add(n).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    #[inline]
    fn rd_u16(&mut self) -> core::result::Result<u16, ()> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    #[inline]
    fn rd_u32(&mut self) -> core::result::Result<u32, ()> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn rd_u64(&mut self) -> core::result::Result<u64, ()> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes(s.try_into().map_err(|_| ())?))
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

    #[inline]
    fn emit_u64(&mut self, v: u64) {
        if self.begin_line() {
            push_u64(&mut self.out, v);
            self.out.push('\n');
        }
    }

    #[inline]
    fn emit_i64(&mut self, v: i64) {
        if self.begin_line() {
            push_i64(&mut self.out, v);
            self.out.push('\n');
        }
    }

    #[inline]
    fn emit_bytes_str(&mut self, len: usize) -> core::result::Result<(), ()> {
        let s = self.take(len)?;
        if self.begin_line() {
            push_lossy_utf8(&mut self.out, s);
            self.out.push('\n');
        }
        Ok(())
    }

    fn push_key_segment(&mut self, depth: usize) -> core::result::Result<Option<usize>, ()> {
        if depth > MAX_DEPTH || self.items >= MAX_ITEMS {
            return Ok(None);
        }
        self.items += 1;
        let b = self.next_u8()?;
        if !self.path_buf.is_empty() {
            self.path_buf.push('.');
        }
        let key_start = self.path_buf.len();
        match b {
            0x00..=0x7f => push_u64(&mut self.path_buf, b as u64),
            0xa0..=0xbf => {
                let s = self.take((b & 0x1f) as usize)?;
                push_lossy_utf8(&mut self.path_buf, s);
            }
            0xd9 => {
                let n = self.next_u8()? as usize;
                let s = self.take(n)?;
                push_lossy_utf8(&mut self.path_buf, s);
            }
            0xda => {
                let n = self.rd_u16()? as usize;
                let s = self.take(n)?;
                push_lossy_utf8(&mut self.path_buf, s);
            }
            0xdb => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                let s = self.take(n)?;
                push_lossy_utf8(&mut self.path_buf, s);
            }
            0xcc => {
                let v = self.next_u8()?;
                push_u64(&mut self.path_buf, v as u64);
            }
            0xcd => {
                let v = self.rd_u16()?;
                push_u64(&mut self.path_buf, v as u64);
            }
            0xce => {
                let v = self.rd_u32()?;
                push_u64(&mut self.path_buf, v as u64);
            }
            0xcf => {
                let v = self.rd_u64()?;
                push_u64(&mut self.path_buf, v);
            }
            0xd0 => {
                let v = self.next_u8()? as i8;
                push_i64(&mut self.path_buf, v as i64);
            }
            0xd1 => {
                let v = self.rd_u16()? as i16;
                push_i64(&mut self.path_buf, v as i64);
            }
            0xd2 => {
                let v = self.rd_u32()? as i32;
                push_i64(&mut self.path_buf, v as i64);
            }
            0xd3 => {
                let v = self.rd_u64()? as i64;
                push_i64(&mut self.path_buf, v);
            }
            0xe0..=0xff => push_i64(&mut self.path_buf, (b as i8) as i64),
            0xc0 => self.path_buf.push_str("null"),
            0xc2 => self.path_buf.push_str("false"),
            0xc3 => self.path_buf.push_str("true"),
            _ => return Err(()),
        }
        Ok(Some(key_start))
    }

    fn decode_array(&mut self, count: usize, depth: usize) -> core::result::Result<(), ()> {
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
        Ok(())
    }

    fn decode_map(&mut self, count: usize, depth: usize) -> core::result::Result<(), ()> {
        for _ in 0..count {
            if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                break;
            }
            let saved = self.path_buf.len();
            let Some(key_start) = self.push_key_segment(depth + 1)? else {
                self.path_buf.truncate(saved);
                break;
            };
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
        Ok(())
    }

    #[inline]
    fn decode_bin(&mut self, len: usize) -> core::result::Result<(), ()> {
        let bytes = self.take(len)?;
        if self.begin_line() {
            self.out.push_str("<bin len=");
            push_u64(&mut self.out, bytes.len() as u64);
            self.out.push_str(">\n");
        }
        Ok(())
    }

    #[inline]
    fn decode_ext(&mut self, len: usize) -> core::result::Result<(), ()> {
        let etype = self.next_u8()? as i8;
        let payload = self.take(len)?;
        if self.begin_line() {
            self.out.push_str("<ext type=");
            push_i64(&mut self.out, etype as i64);
            self.out.push_str(" len=");
            push_u64(&mut self.out, payload.len() as u64);
            self.out.push_str(">\n");
        }
        Ok(())
    }

    fn decode_value(&mut self, depth: usize) -> core::result::Result<(), ()> {
        if depth > MAX_DEPTH || self.items >= MAX_ITEMS {
            return Ok(());
        }
        self.items += 1;
        let b = self.next_u8()?;
        match b {
            0x00..=0x7f => self.emit_u64(b as u64),
            0x80..=0x8f => self.decode_map((b & 0x0f) as usize, depth)?,
            0x90..=0x9f => self.decode_array((b & 0x0f) as usize, depth)?,
            0xa0..=0xbf => self.emit_bytes_str((b & 0x1f) as usize)?,
            0xc0 => {
                if self.begin_line() {
                    self.out.push_str("null\n");
                }
            }
            0xc1 => return Err(()),
            0xc2 => {
                if self.begin_line() {
                    self.out.push_str("false\n");
                }
            }
            0xc3 => {
                if self.begin_line() {
                    self.out.push_str("true\n");
                }
            }
            0xc4 => {
                let n = self.next_u8()? as usize;
                self.decode_bin(n)?;
            }
            0xc5 => {
                let n = self.rd_u16()? as usize;
                self.decode_bin(n)?;
            }
            0xc6 => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_bin(n)?;
            }
            0xc7 => {
                let n = self.next_u8()? as usize;
                self.decode_ext(n)?;
            }
            0xc8 => {
                let n = self.rd_u16()? as usize;
                self.decode_ext(n)?;
            }
            0xc9 => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_ext(n)?;
            }
            0xca => {
                let bits = self.rd_u32()?;
                if self.begin_line() {
                    let _ = writeln!(self.out, "{}", f32::from_bits(bits));
                }
            }
            0xcb => {
                let bits = self.rd_u64()?;
                if self.begin_line() {
                    let _ = writeln!(self.out, "{}", f64::from_bits(bits));
                }
            }
            0xcc => {
                let v = self.next_u8()?;
                self.emit_u64(v as u64);
            }
            0xcd => {
                let v = self.rd_u16()?;
                self.emit_u64(v as u64);
            }
            0xce => {
                let v = self.rd_u32()?;
                self.emit_u64(v as u64);
            }
            0xcf => {
                let v = self.rd_u64()?;
                self.emit_u64(v);
            }
            0xd0 => {
                let v = self.next_u8()? as i8;
                self.emit_i64(v as i64);
            }
            0xd1 => {
                let v = self.rd_u16()? as i16;
                self.emit_i64(v as i64);
            }
            0xd2 => {
                let v = self.rd_u32()? as i32;
                self.emit_i64(v as i64);
            }
            0xd3 => {
                let v = self.rd_u64()? as i64;
                self.emit_i64(v);
            }
            0xd4 => self.decode_ext(1)?,
            0xd5 => self.decode_ext(2)?,
            0xd6 => self.decode_ext(4)?,
            0xd7 => self.decode_ext(8)?,
            0xd8 => self.decode_ext(16)?,
            0xd9 => {
                let n = self.next_u8()? as usize;
                self.emit_bytes_str(n)?;
            }
            0xda => {
                let n = self.rd_u16()? as usize;
                self.emit_bytes_str(n)?;
            }
            0xdb => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.emit_bytes_str(n)?;
            }
            0xdc => {
                let n = self.rd_u16()? as usize;
                self.decode_array(n, depth)?;
            }
            0xdd => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_array(n, depth)?;
            }
            0xde => {
                let n = self.rd_u16()? as usize;
                self.decode_map(n, depth)?;
            }
            0xdf => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_map(n, depth)?;
            }
            0xe0..=0xff => self.emit_i64((b as i8) as i64),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixstr(s: &str) -> Vec<u8> {
        let mut out = vec![0xa0 | (s.len() as u8)];
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn decodes_msgpack_maps_arrays_scalars_and_ext() {
        let mut d = vec![0x83]; // 3-key fixmap
        d.extend_from_slice(&fixstr("model"));
        d.extend_from_slice(&fixstr("llama-3"));
        d.extend_from_slice(&fixstr("shards"));
        d.extend_from_slice(&[0x92, 0x01, 0x02]); // [1, 2]
        d.extend_from_slice(&fixstr("extra"));
        d.extend_from_slice(&[0xd4, 0x05, 0x99]); // fixext1 type=5

        let Outcome::Text(bytes) = Msgpack.extract(&d, "cfg.msgpack").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("model: llama-3\n"), "{text}");
        assert!(text.contains("shards[0]: 1\n"), "{text}");
        assert!(text.contains("shards[1]: 2\n"), "{text}");
        assert!(text.contains("extra: <ext type=5 len=1>\n"), "{text}");
    }

    #[test]
    fn decodes_msgpack_streams_and_facts() {
        let mut stream = vec![0x81];
        stream.extend_from_slice(&fixstr("event"));
        stream.extend_from_slice(&fixstr("login"));
        stream.extend_from_slice(&[0x81]);
        stream.extend_from_slice(&fixstr("latency_ms"));
        stream.extend_from_slice(&[0xca]);
        stream.extend_from_slice(&12.5f32.to_be_bytes());

        let Outcome::Text(bytes) = Msgpack.extract(&stream, "stream.mpk").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("event: login\n"), "{text}");
        assert!(text.contains("latency_ms: 12.5\n"), "{text}");

        let facts = Msgpack.facts(&stream, "stream.mpk");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "msgpack.items" && f.value == "2")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "msgpack.key" && f.value == "event")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "msgpack.key" && f.value == "latency_ms")
        );
    }

    #[test]
    fn truncates_cleanly_at_max_items_instead_of_declining() {
        // Map with 55,000 tiny int entries (> MAX_ITEMS across keys + values)
        let count = 55_000u32;
        let mut d = vec![0xde];
        d.extend_from_slice(&(count as u16).to_be_bytes());
        for i in 0..count {
            d.push((i % 120) as u8);
            d.push(1);
        }
        let Outcome::Text(bytes) = Msgpack.extract(&d, "large.msgpack").unwrap() else {
            panic!("large valid map must truncate cleanly, not decline");
        };
        assert!(!bytes.is_empty());
    }

    #[test]
    fn declines_invalid_msgpack_and_fuzz() {
        for bad in [b"".as_slice(), b"\xc1", b"\xda\x00\x05ab"] {
            match Msgpack.extract(bad, "bad.msgpack") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("mp", fixstr("needle")), ("empty", vec![])],
            1000,
            "msgpack",
            |d| {
                let _ = Msgpack.extract(d, "fuzz.msgpack");
            },
        );
    }
}
