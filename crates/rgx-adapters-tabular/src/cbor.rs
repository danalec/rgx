// SPDX-License-Identifier: Apache-2.0

//! RFC 8949 CBOR (Concise Binary Object Representation, `.cbor`) adapter.
//!
//! Decodes CBOR values recursively in `#![no_std]` + `alloc` with zero
//! external dependencies, rendering maps, arrays, tags, scalars and UTF-8 /
//! binary strings as grep-friendly lines.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 100_000;
const MAX_OUT: usize = 2 * 1024 * 1024;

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
        let Some(ctx) = parse_cbor(data) else {
            decline!("not a valid CBOR document");
        };
        Ok(Outcome::Text(ctx.out.into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(ctx) = parse_cbor(data) else {
            return Vec::new();
        };
        let mut out = vec![Field::new("cbor.items", &ctx.root_items.to_string())];
        for k in ctx.top_keys.iter().take(256) {
            out.push(Field::new("cbor.key", k));
        }
        out
    }
}

fn parse_cbor(data: &[u8]) -> Option<CborCtx<'_>> {
    if data.is_empty() {
        return None;
    }
    let mut ctx = CborCtx {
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

struct CborCtx<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
    root_items: usize,
    top_keys: BTreeSet<String>,
    out: String,
}

enum CborLen {
    Definite(u64),
    Indefinite,
}

impl<'a> CborCtx<'a> {
    fn next_byte(&mut self) -> core::result::Result<u8, ()> {
        let &b = self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    fn take_slice(&mut self, len: usize) -> core::result::Result<&'a [u8], ()> {
        let end = self.pos.checked_add(len).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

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

    fn read_key_string(&mut self, depth: usize) -> core::result::Result<String, ()> {
        let hdr = self.next_byte()?;
        let major = hdr >> 5;
        let ai = hdr & 0x1f;
        match major {
            0 => match self.read_arg(ai)? {
                CborLen::Definite(n) => Ok(n.to_string()),
                CborLen::Indefinite => Err(()),
            },
            1 => match self.read_arg(ai)? {
                CborLen::Definite(n) => Ok(format!("{}", -1i128 - (n as i128))),
                CborLen::Indefinite => Err(()),
            },
            3 => self.read_text_string(ai, depth),
            2 => {
                let bytes = self.read_byte_string(ai)?;
                Ok(format!("<bytes len={}>", bytes.len()))
            }
            7 => {
                let _ = self.read_simple_or_float(ai)?;
                Ok(String::from("<simple>"))
            }
            _ => Err(()),
        }
    }

    fn read_byte_string(&mut self, ai: u8) -> core::result::Result<Vec<u8>, ()> {
        match self.read_arg(ai)? {
            CborLen::Definite(raw) => {
                let len = usize::try_from(raw).map_err(|_| ())?;
                Ok(self.take_slice(len)?.to_vec())
            }
            CborLen::Indefinite => {
                let mut acc = Vec::new();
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
                    if acc.len().saturating_add(chunk.len()) <= 64 * 1024 {
                        acc.extend_from_slice(chunk);
                    }
                }
                Ok(acc)
            }
        }
    }

    fn read_text_string(&mut self, ai: u8, _depth: usize) -> core::result::Result<String, ()> {
        match self.read_arg(ai)? {
            CborLen::Definite(raw) => {
                let len = usize::try_from(raw).map_err(|_| ())?;
                let s = self.take_slice(len)?;
                Ok(match core::str::from_utf8(s) {
                    Ok(txt) => String::from(txt),
                    Err(_) => String::from_utf8_lossy(s).into_owned(),
                })
            }
            CborLen::Indefinite => {
                let mut acc = Vec::new();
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
                    if acc.len().saturating_add(chunk.len()) <= 64 * 1024 {
                        acc.extend_from_slice(chunk);
                    }
                }
                Ok(match core::str::from_utf8(&acc) {
                    Ok(txt) => String::from(txt),
                    Err(_) => String::from_utf8_lossy(&acc).into_owned(),
                })
            }
        }
    }

    fn read_simple_or_float(&mut self, ai: u8) -> core::result::Result<String, ()> {
        match ai {
            0..=19 => Ok(format!("simple({ai})")),
            20 => Ok(String::from("false")),
            21 => Ok(String::from("true")),
            22 => Ok(String::from("null")),
            23 => Ok(String::from("undefined")),
            24 => {
                let v = self.next_byte()?;
                Ok(format!("simple({v})"))
            }
            25 => {
                let s = self.take_slice(2)?;
                let bits = u16::from_be_bytes([s[0], s[1]]);
                Ok(format!("{}", decode_f16(bits)))
            }
            26 => {
                let s = self.take_slice(4)?;
                let f = f32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                Ok(format!("{f}"))
            }
            27 => {
                let s = self.take_slice(8)?;
                let f = f64::from_be_bytes(s.try_into().map_err(|_| ())?);
                Ok(format!("{f}"))
            }
            _ => Err(()),
        }
    }

    fn emit_kv(&mut self, path: &str, val: &str) {
        if self.out.len() >= MAX_OUT {
            return;
        }
        if path.is_empty() {
            let _ = writeln!(self.out, "{val}");
        } else {
            let _ = writeln!(self.out, "{path}: {val}");
        }
    }

    fn decode_value(&mut self, path: &str, depth: usize) -> core::result::Result<(), ()> {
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
                self.emit_kv(path, &n.to_string());
            }
            1 => {
                let CborLen::Definite(n) = self.read_arg(ai)? else {
                    return Err(());
                };
                self.emit_kv(path, &format!("{}", -1i128 - (n as i128)));
            }
            2 => {
                let bytes = self.read_byte_string(ai)?;
                if let Ok(txt) = core::str::from_utf8(&bytes)
                    && bytes.len() <= 256
                    && bytes
                        .iter()
                        .all(|&c| (0x20..0x7f).contains(&c) || c == b'\t')
                {
                    self.emit_kv(path, &format!("b\"{txt}\" (len={})", bytes.len()));
                } else {
                    self.emit_kv(path, &format!("<bytes len={}>", bytes.len()));
                }
            }
            3 => {
                let s = self.read_text_string(ai, depth)?;
                self.emit_kv(path, &s);
            }
            4 => match self.read_arg(ai)? {
                CborLen::Definite(raw) => {
                    let count = usize::try_from(raw).map_err(|_| ())?;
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
                        let child = if path.is_empty() {
                            format!("[{i}]")
                        } else {
                            format!("{path}[{i}]")
                        };
                        self.decode_value(&child, depth + 1)?;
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
                        let k = self.read_key_string(depth + 1)?;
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
                    let k = self.read_key_string(depth + 1)?;
                    if depth == 0 && self.top_keys.len() < 512 {
                        self.top_keys.insert(k.clone());
                    }
                    let child = if path.is_empty() {
                        k
                    } else {
                        format!("{path}.{k}")
                    };
                    self.decode_value(&child, depth + 1)?;
                },
            },
            6 => {
                let CborLen::Definite(tag) = self.read_arg(ai)? else {
                    return Err(());
                };
                if !path.is_empty() {
                    let _ = writeln!(self.out, "{path}.@tag: {tag}");
                }
                self.decode_value(path, depth + 1)?;
            }
            7 => {
                let val = self.read_simple_or_float(ai)?;
                self.emit_kv(path, &val);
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
