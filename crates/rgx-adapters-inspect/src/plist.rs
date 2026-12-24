// SPDX-License-Identifier: AGPL-3.0-only

//! Binary property list (`bplist00`) adapter (`.icloud`, preferences, `.mobileconfig`, `.strings`).
//!
//! Reads the 32-byte trailer at EOF to locate the offset table and root object, then renders the object graph.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::{Adapter, Outcome, Result, bail, decline};

const MAGIC: &[u8; 8] = b"bplist00";
const TRAILER: usize = 32;

/// Binary property list (`bplist00`) reader.
pub struct BinaryPlist;
impl Adapter for BinaryPlist {
    fn name(&self) -> &'static str {
        "bplist"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["icloud", "bplist", "pref", "plist", "mobileconfig"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(p) = BPlist::parse(data) else {
            decline!("not a binary plist (bad magic)");
        };
        if p.count == 0 {
            bail!("binary plist holds no objects");
        }
        let mut out = String::new();
        let _ = writeln!(
            out,
            "binary plist: {count} objects, {ref_size}-byte refs, {int_size}-byte offsets",
            count = p.count,
            ref_size = p.ref_size,
            int_size = p.offset_size
        );
        let mut nodes = 0usize;
        p.render(p.top, 0, &mut nodes, &mut out);
        Ok(Outcome::Text(out.into_bytes()))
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
}

struct BPlist<'a> {
    d: &'a [u8],
    offsets: Vec<usize>,
    offset_size: usize,
    ref_size: usize,
    count: usize,
    top: usize,
}

/// Maximum container nesting depth.
const MAX_DEPTH: usize = 24;
/// Total visited objects per plist.
const MAX_NODES: usize = 16_384;
/// Maximum rendered bytes per plist.
const MAX_OUT: usize = 4 << 20;
/// Values printed per container.
const MAX_ITEMS: usize = 512;

impl<'a> BPlist<'a> {
    fn parse(d: &'a [u8]) -> Option<Self> {
        if d.len() < MAGIC.len() + TRAILER || &d[..8] != MAGIC {
            return None;
        }
        // 32-byte trailer at EOF.
        let t = d.len() - TRAILER;
        let offset_size = *d.get(t + 6)? as usize;
        let ref_size = *d.get(t + 7)? as usize;
        let count = be64(d.get(t + 8..t + 16)?)? as usize;
        let top = be64(d.get(t + 16..t + 24)?)? as usize;
        let table_at = be64(d.get(t + 24..t + 32)?)? as usize;

        if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
            return None;
        }
        let table_end = table_at.checked_add(count.checked_mul(offset_size)?)?;
        if table_end > d.len() {
            return None;
        }
        let mut offsets = Vec::with_capacity(count.min(1 << 20));
        for i in 0..count {
            offsets.push(read_uint(d, table_at + i * offset_size, offset_size)? as usize);
        }
        Some(BPlist {
            d,
            offsets,
            offset_size,
            ref_size,
            count,
            top,
        })
    }

    fn obj(&self, index: usize) -> Option<&'a [u8]> {
        let at = *self.offsets.get(index)?;
        self.d.get(at..)
    }

    /// Renders object `index` at `depth`, returning `None` on out-of-bounds offsets.
    fn render(
        &self,
        index: usize,
        depth: usize,
        nodes: &mut usize,
        out: &mut String,
    ) -> Option<()> {
        if depth > MAX_DEPTH || *nodes >= MAX_NODES || out.len() >= MAX_OUT {
            return Some(());
        }
        *nodes += 1;
        let obj = self.obj(index)?;
        // `get(at..)` returns `Some(&[])` at EOF; `first()` rejects empty slices.
        let marker = *obj.first()?;
        let kind = marker >> 4;
        let nib = (marker & 0x0F) as usize;
        let inline = 0xF == nib;
        let mut rest = obj.get(1..)?;

        // Low nibble 0xF means an inline `0x1n` integer marker and length follow.
        let mut len = nib;
        if inline && kind != 0x0 {
            let (n, after) = inline_int(rest)?;
            len = n;
            rest = after;
        }

        match kind {
            0x0 => {
                let name = match nib {
                    0x0 => "null",
                    0x8 => "false",
                    0x9 => "true",
                    _ => "fill",
                };
                let _ = writeln!(out, "{name}");
            }
            0x1 => {
                let width = if nib <= 4 { 1usize << nib } else { len.min(16) };
                let (v, _) = int_from_bytes(rest, width)?;
                let _ = writeln!(out, "int {v}");
            }
            0x2 => match len {
                4 => {
                    let b = rest.get(..4)?;
                    let _ = writeln!(out, "real {}", f32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                }
                8 => {
                    let b = rest.get(..8)?;
                    let _ = writeln!(
                        out,
                        "real {}",
                        f64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                    );
                }
                _ => {
                    let _ = writeln!(out, "real ({} bytes)", rest.len());
                }
            },
            0x3 => {
                // Seconds since 2001-01-01, as a big-endian IEEE 754 double.
                let b = rest.get(..8)?;
                let secs = f64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let _ = writeln!(out, "date {secs} (2001 epoch seconds)");
            }
            0x4 => {
                let body = rest.get(..len.min(rest.len()))?;
                let _ = writeln!(out, "data {} bytes{}", body.len(), text_prefix(body));
            }
            0x5 => {
                let body = rest.get(..len.min(rest.len()))?;
                let _ = writeln!(out, "{}", String::from_utf8_lossy(body));
            }
            0x6 => {
                // UTF-16BE: `len` is code units, so `len * 2` bytes.
                let byte_len = len.checked_mul(2)?;
                let body = rest.get(..byte_len.min(rest.len()))?;
                let units = body
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes([c[0], c[1]]));
                for ch in core::char::decode_utf16(units) {
                    out.push(ch.unwrap_or('\u{FFFD}'));
                }
                out.push('\n');
            }
            0x8 => {
                let v = read_uint(rest, 0, (nib + 1).min(8))?;
                let _ = writeln!(out, "uid {v}");
            }
            0xA | 0xC => {
                let label = if kind == 0xC { "set" } else { "array" };
                let _ = writeln!(out, "{label} ({len} items)");
                self.children_array(rest, len, depth, nodes, out)?;
            }
            0xD => {
                let _ = writeln!(out, "dict ({len} entries)");
                self.children_dict(rest, len, depth, nodes, out)?;
            }
            _ => {
                let _ = writeln!(out, "unknown marker {marker:#04x}");
            }
        }
        Some(())
    }

    /// Array/Set body: `len` object references.
    fn children_array(
        &self,
        rest: &'a [u8],
        len: usize,
        depth: usize,
        nodes: &mut usize,
        out: &mut String,
    ) -> Option<()> {
        if self.ref_size == 0 || len > self.count || len > 1 << 20 {
            return Some(());
        }
        let items_end = len.checked_mul(self.ref_size)?;
        let items = rest.get(..items_end)?;
        let pad = "  ".repeat(depth + 1);
        for i in 0..len.min(MAX_ITEMS) {
            if *nodes >= MAX_NODES || out.len() >= MAX_OUT {
                break;
            }
            let vid = read_uint(items, i * self.ref_size, self.ref_size)? as usize;
            let mut val = String::new();
            self.render(vid, depth + 1, nodes, &mut val);
            for line in val.lines() {
                let _ = writeln!(out, "{pad}{line}");
            }
        }
        Some(())
    }

    /// A dict's body is `len` key refs then `len` value refs.
    fn children_dict(
        &self,
        rest: &'a [u8],
        len: usize,
        depth: usize,
        nodes: &mut usize,
        out: &mut String,
    ) -> Option<()> {
        if self.ref_size == 0 || len > self.count || len > 1 << 20 {
            return Some(());
        }
        let keys_end = len.checked_mul(self.ref_size)?;
        let keys = rest.get(..keys_end)?;
        let values = rest.get(keys_end..keys_end.checked_add(keys_end)?)?;
        let pad = "  ".repeat(depth + 1);
        for i in 0..len.min(MAX_ITEMS) {
            if *nodes >= MAX_NODES || out.len() >= MAX_OUT {
                break;
            }
            let kid = read_uint(keys, i * self.ref_size, self.ref_size)? as usize;
            let mut key_line = String::new();
            self.render(kid, depth + 1, nodes, &mut key_line);
            let key = key_line.trim_end().to_string();
            let vid = read_uint(values, i * self.ref_size, self.ref_size)? as usize;
            let mut val = String::new();
            self.render(vid, depth + 1, nodes, &mut val);
            for line in val.lines() {
                let _ = writeln!(out, "{pad}{key}: {line}");
            }
        }
        Some(())
    }
}

/// Reads an inline `0x1n` integer marker (`1 << (marker & 0x0F)` bytes) following a `0xF` length nibble.
fn inline_int(b: &[u8]) -> Option<(usize, &[u8])> {
    let marker = *b.first()?;
    if marker >> 4 != 0x1 {
        return None;
    }
    let width = 1usize << (marker & 0x0F);
    let (v, _) = int_from_bytes(b.get(1..)?, width)?;
    let n = usize::try_from(v).ok()?;
    Some((n, b.get(1 + width..)?))
}

fn be64(b: &[u8]) -> Option<u64> {
    let s = b.get(..8)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Big-endian unsigned integer of `width` bytes.
fn read_uint(d: &[u8], at: usize, width: usize) -> Option<u64> {
    let b = d.get(at..at.checked_add(width)?)?;
    let mut v = 0u64;
    for byte in b {
        v = (v << 8) | *byte as u64;
    }
    Some(v)
}

/// Decodes an integer object payload of `width` bytes.
fn int_from_bytes(b: &[u8], width: usize) -> Option<(i64, ())> {
    let s = b.get(..width)?;
    if width < 8 {
        let mut v: u64 = 0;
        for &byte in s {
            v = (v << 8) | byte as u64;
        }
        return Some((v as i64, ()));
    }
    let tail = &s[width.saturating_sub(8)..];
    let mut v: i64 = if tail.first().copied().unwrap_or(0) & 0x80 != 0 {
        -1
    } else {
        0
    };
    for &byte in tail {
        v = (v << 8) | byte as i64;
    }
    Some((v, ()))
}

/// Short printable ASCII prefix of a binary data blob, if any.
fn text_prefix(b: &[u8]) -> String {
    let printable = b
        .iter()
        .filter(|x| (**x as i32) >= 0x20 && (**x as i32) < 0x7f)
        .count();
    if printable * 2 < b.len() {
        return String::new();
    }
    let head = &b[..b.len().min(96)];
    let s = String::from_utf8_lossy(head);
    if s.contains('\n') {
        return String::new();
    }
    alloc::format!(": {s}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Minimal `bplist00` test builder.
    struct W {
        objects: Vec<Vec<u8>>,
    }

    impl W {
        fn new() -> Self {
            W {
                objects: Vec::new(),
            }
        }
        fn push(&mut self, o: Vec<u8>) -> usize {
            self.objects.push(o);
            self.objects.len() - 1
        }
        fn ascii(&mut self, s: &str) -> usize {
            let mut o = vec![0x50 | (s.len().min(0xF) as u8)];
            o.extend_from_slice(s.as_bytes());
            self.push(o)
        }
        fn long_ascii(&mut self, s: &str) -> usize {
            // 0x5F: inline `0x10` length marker plus object slot.
            self.push(vec![0x10u8, s.len() as u8]);
            let mut o = vec![0x5F, 0x10u8];
            o.push(s.len() as u8);
            o.extend_from_slice(s.as_bytes());
            self.push(o)
        }
        fn finish(&self, top: usize) -> Vec<u8> {
            let count = self.objects.len();
            let mut body: Vec<u8> = MAGIC.to_vec();
            let mut table = Vec::new();
            for o in self.objects.iter() {
                let at = body.len();
                table.push(at as u8);
                body.extend_from_slice(o);
            }
            let table_at = body.len();
            body.extend_from_slice(&table);
            // 32-byte trailer: 5 unused, sortVersion, offsetSize, refSize, and 3 BE u64 counts.
            let mut t = vec![0u8; 5];
            t.push(0); // sortVersion
            t.push(1); // offsetSize
            t.push(1); // refSize
            t.extend_from_slice(&(count as u64).to_be_bytes());
            t.extend_from_slice(&(top as u64).to_be_bytes());
            t.extend_from_slice(&(table_at as u64).to_be_bytes());
            body.extend_from_slice(&t);
            body
        }
    }

    #[test]
    fn an_icloud_placeholder_renders_as_key_value_lines() {
        let mut w = W::new();
        let k1 = w.ascii("BRWS-Size");
        let v1 = w.ascii("48213");
        let k2 = w.ascii("BRWS-Signature");
        let v2 = w.ascii("9a1f");
        let mut dict = vec![0xD2u8, k1 as u8, k2 as u8, v1 as u8, v2 as u8];
        dict[0] = 0xD2;
        let d = w.push(dict);
        let data = w.finish(d);
        let out = String::from_utf8_lossy(&match BinaryPlist
            .extract(&data, "x.icloud")
            .expect("plist")
        {
            Outcome::Text(t) => t,
            _ => panic!("expected Text"),
        })
        .into_owned();
        assert!(out.contains("BRWS-Size: 48213"), "{out}");
        assert!(out.contains("BRWS-Signature: 9a1f"), "{out}");
    }

    #[test]
    fn a_string_longer_than_fourteen_bytes_follows_its_integer_length() {
        let mut w = W::new();
        let long = "a-very-long-key-that-overflows-the-nibble";
        let k = w.long_ascii(long);
        let v = w.ascii("v");
        let d = w.push(vec![0xD1, k as u8, v as u8]);
        let data = w.finish(d);
        let out = String::from_utf8_lossy(&match BinaryPlist
            .extract(&data, "x.icloud")
            .expect("plist")
        {
            Outcome::Text(t) => t,
            _ => panic!("expected Text"),
        })
        .into_owned();
        assert!(out.contains(long), "{out}");
    }

    #[test]
    fn a_file_that_is_not_a_plist_is_declined() {
        assert!(
            BinaryPlist
                .extract(b"<?xml version=\"1.0\"?><plist/>", "x.icloud")
                .is_err()
        );
        assert!(BinaryPlist.extract(b"bplist00", "x.icloud").is_err());
    }

    #[test]
    fn an_object_count_that_does_not_fit_the_table_is_refused() {
        let mut w = W::new();
        let k = w.ascii("a");
        let v = w.ascii("b");
        let d = w.push(vec![0xD1, k as u8, v as u8]);
        let mut data = w.finish(d);
        let t = data.len() - TRAILER;
        data[t + 8..t + 16].copy_from_slice(&1_000_000_000u64.to_be_bytes());
        assert!(BinaryPlist.extract(&data, "x.icloud").is_err());
    }
}
