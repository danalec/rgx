// SPDX-License-Identifier: Apache-2.0

//! MessagePack (`.msgpack` / `.mpk`) adapter.
//!
//! Full `#![no_std]` + `alloc` recursive decoder for MessagePack maps, arrays,
//! fixints, strings, integers, floats, binary slices and extension frames,
//! rendering grep-friendly `path: value` lines.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 100_000;
const MAX_OUT: usize = 2 * 1024 * 1024;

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
        let Some(ctx) = parse_msgpack(data) else {
            decline!("not a valid MessagePack payload");
        };
        Ok(Outcome::Text(ctx.out.into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(ctx) = parse_msgpack(data) else {
            return Vec::new();
        };
        let mut out = vec![Field::new("msgpack.items", &ctx.root_items.to_string())];
        for k in ctx.top_keys.iter().take(256) {
            out.push(Field::new("msgpack.key", k));
        }
        out
    }
}

fn parse_msgpack(data: &[u8]) -> Option<MpCtx<'_>> {
    if data.is_empty() {
        return None;
    }
    let mut ctx = MpCtx {
        data,
        pos: 0,
        items: 0,
        root_items: 0,
        top_keys: BTreeSet::new(),
        out: String::new(),
    };
    while ctx.pos < data.len() && ctx.items < MAX_ITEMS && ctx.out.len() < MAX_OUT {
        if ctx.decode_value("", 0).is_err() {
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
    top_keys: BTreeSet<String>,
    out: String,
}

impl<'a> MpCtx<'a> {
    fn next_u8(&mut self) -> core::result::Result<u8, ()> {
        let &b = self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> core::result::Result<&'a [u8], ()> {
        let end = self.pos.checked_add(n).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn rd_u16(&mut self) -> core::result::Result<u16, ()> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn rd_u32(&mut self) -> core::result::Result<u32, ()> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn rd_u64(&mut self) -> core::result::Result<u64, ()> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes(s.try_into().map_err(|_| ())?))
    }

    fn read_str(&mut self, len: usize) -> core::result::Result<String, ()> {
        let s = self.take(len)?;
        Ok(match core::str::from_utf8(s) {
            Ok(txt) => String::from(txt),
            Err(_) => String::from_utf8_lossy(s).into_owned(),
        })
    }

    fn emit(&mut self, path: &str, val: &str) {
        if self.out.len() >= MAX_OUT {
            return;
        }
        if path.is_empty() {
            let _ = writeln!(self.out, "{val}");
        } else {
            let _ = writeln!(self.out, "{path}: {val}");
        }
    }

    fn decode_key(&mut self, depth: usize) -> core::result::Result<Option<String>, ()> {
        if depth > MAX_DEPTH || self.items >= MAX_ITEMS {
            return Ok(None);
        }
        self.items += 1;
        let b = self.next_u8()?;
        let s = match b {
            0x00..=0x7f => b.to_string(),
            0xa0..=0xbf => self.read_str((b & 0x1f) as usize)?,
            0xd9 => {
                let n = self.next_u8()? as usize;
                self.read_str(n)?
            }
            0xda => {
                let n = self.rd_u16()? as usize;
                self.read_str(n)?
            }
            0xdb => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.read_str(n)?
            }
            0xcc => self.next_u8()?.to_string(),
            0xcd => self.rd_u16()?.to_string(),
            0xce => self.rd_u32()?.to_string(),
            0xcf => self.rd_u64()?.to_string(),
            0xd0 => (self.next_u8()? as i8).to_string(),
            0xd1 => (self.rd_u16()? as i16).to_string(),
            0xd2 => (self.rd_u32()? as i32).to_string(),
            0xd3 => (self.rd_u64()? as i64).to_string(),
            0xe0..=0xff => (b as i8).to_string(),
            0xc0 => String::from("null"),
            0xc2 => String::from("false"),
            0xc3 => String::from("true"),
            _ => return Err(()),
        };
        Ok(Some(s))
    }

    fn decode_array(
        &mut self,
        path: &str,
        count: usize,
        depth: usize,
    ) -> core::result::Result<(), ()> {
        for i in 0..count {
            if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                break;
            }
            let child = if path.is_empty() {
                format!("[{i}]")
            } else {
                format!("{path}[{i}]")
            };
            self.decode_value(&child, depth + 1)?;
        }
        Ok(())
    }

    fn decode_map(
        &mut self,
        path: &str,
        count: usize,
        depth: usize,
    ) -> core::result::Result<(), ()> {
        for _ in 0..count {
            if self.out.len() >= MAX_OUT || self.items >= MAX_ITEMS {
                break;
            }
            let Some(k) = self.decode_key(depth + 1)? else {
                break;
            };
            if depth == 0 && self.top_keys.len() < 512 {
                self.top_keys.insert(k.clone());
            }
            let child = if path.is_empty() {
                k
            } else {
                format!("{path}.{k}")
            };
            self.decode_value(&child, depth + 1)?;
        }
        Ok(())
    }

    fn decode_bin(&mut self, path: &str, len: usize) -> core::result::Result<(), ()> {
        let bytes = self.take(len)?;
        self.emit(path, &format!("<bin len={}>", bytes.len()));
        Ok(())
    }

    fn decode_ext(&mut self, path: &str, len: usize) -> core::result::Result<(), ()> {
        let etype = self.next_u8()? as i8;
        let payload = self.take(len)?;
        self.emit(path, &format!("<ext type={etype} len={}>", payload.len()));
        Ok(())
    }

    fn decode_value(&mut self, path: &str, depth: usize) -> core::result::Result<(), ()> {
        if depth > MAX_DEPTH || self.items >= MAX_ITEMS {
            return Ok(());
        }
        self.items += 1;
        let b = self.next_u8()?;
        match b {
            0x00..=0x7f => self.emit(path, &b.to_string()),
            0x80..=0x8f => self.decode_map(path, (b & 0x0f) as usize, depth)?,
            0x90..=0x9f => self.decode_array(path, (b & 0x0f) as usize, depth)?,
            0xa0..=0xbf => {
                let s = self.read_str((b & 0x1f) as usize)?;
                self.emit(path, &s);
            }
            0xc0 => self.emit(path, "null"),
            0xc1 => return Err(()),
            0xc2 => self.emit(path, "false"),
            0xc3 => self.emit(path, "true"),
            0xc4 => {
                let n = self.next_u8()? as usize;
                self.decode_bin(path, n)?;
            }
            0xc5 => {
                let n = self.rd_u16()? as usize;
                self.decode_bin(path, n)?;
            }
            0xc6 => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_bin(path, n)?;
            }
            0xc7 => {
                let n = self.next_u8()? as usize;
                self.decode_ext(path, n)?;
            }
            0xc8 => {
                let n = self.rd_u16()? as usize;
                self.decode_ext(path, n)?;
            }
            0xc9 => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_ext(path, n)?;
            }
            0xca => {
                let bits = self.rd_u32()?;
                self.emit(path, &format!("{}", f32::from_bits(bits)));
            }
            0xcb => {
                let bits = self.rd_u64()?;
                self.emit(path, &format!("{}", f64::from_bits(bits)));
            }
            0xcc => {
                let v = self.next_u8()?;
                self.emit(path, &v.to_string());
            }
            0xcd => {
                let v = self.rd_u16()?;
                self.emit(path, &v.to_string());
            }
            0xce => {
                let v = self.rd_u32()?;
                self.emit(path, &v.to_string());
            }
            0xcf => {
                let v = self.rd_u64()?;
                self.emit(path, &v.to_string());
            }
            0xd0 => {
                let v = self.next_u8()? as i8;
                self.emit(path, &v.to_string());
            }
            0xd1 => {
                let v = self.rd_u16()? as i16;
                self.emit(path, &v.to_string());
            }
            0xd2 => {
                let v = self.rd_u32()? as i32;
                self.emit(path, &v.to_string());
            }
            0xd3 => {
                let v = self.rd_u64()? as i64;
                self.emit(path, &v.to_string());
            }
            0xd4 => self.decode_ext(path, 1)?,
            0xd5 => self.decode_ext(path, 2)?,
            0xd6 => self.decode_ext(path, 4)?,
            0xd7 => self.decode_ext(path, 8)?,
            0xd8 => self.decode_ext(path, 16)?,
            0xd9 => {
                let n = self.next_u8()? as usize;
                let s = self.read_str(n)?;
                self.emit(path, &s);
            }
            0xda => {
                let n = self.rd_u16()? as usize;
                let s = self.read_str(n)?;
                self.emit(path, &s);
            }
            0xdb => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                let s = self.read_str(n)?;
                self.emit(path, &s);
            }
            0xdc => {
                let n = self.rd_u16()? as usize;
                self.decode_array(path, n, depth)?;
            }
            0xdd => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_array(path, n, depth)?;
            }
            0xde => {
                let n = self.rd_u16()? as usize;
                self.decode_map(path, n, depth)?;
            }
            0xdf => {
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                self.decode_map(path, n, depth)?;
            }
            0xe0..=0xff => self.emit(path, &(b as i8).to_string()),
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
