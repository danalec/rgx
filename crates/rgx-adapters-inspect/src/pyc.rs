// SPDX-License-Identifier: Apache-2.0

//! Python compiled bytecode (`.pyc`) metadata adapter.
//!
//! Validates the Python 3.x header (magic + `\r\n`, 12 bytes for 3.6 or 16
//! bytes for 3.7+) and decodes the `marshal` object graph (`TYPE_CODE` across
//! Python 3.6–3.14, `FLAG_REF`, ASCII/binary floats & complex numbers, arbitrary
//! precision `TYPE_LONG` ints, strings, printable bytes, and containers)
//! directly in `#![no_std]` + `alloc`, emitting `filename`, function
//! names/qualnames, local variable names, referenced symbols, and constants.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_DEPTH: usize = 32;
const MAX_REFS: usize = 32_768;
const MAX_ITEMS: usize = 100_000;
const MAX_OUT: usize = 2 * 1024 * 1024;

/// Dedicated Python `.pyc` bytecode reader.
pub struct Pyc;

impl Adapter for Pyc {
    fn name(&self) -> &'static str {
        "pyc"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["pyc"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(p) = parse_pyc(data) else {
            decline!("not a Python 3.x .pyc file");
        };
        Ok(Outcome::Text(render_pyc(&p).into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(p) = parse_pyc(data) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        out.push(Field::new("pyc.magic", &p.magic.to_string()));
        for f in &p.filenames {
            out.push(Field::new("pyc.filename", f));
        }
        for s in p.symbols.iter().take(256) {
            out.push(Field::new("pyc.symbol", s));
        }
        out
    }
}

struct ParsedPyc {
    magic: u16,
    filenames: Vec<String>,
    symbols: Vec<String>,
    lines: Vec<String>,
}

#[derive(Clone)]
enum MVal {
    Scalar,
    Str(String),
    Const(String),
    Bytes(String),
}

struct MarshalDec<'a> {
    data: &'a [u8],
    pos: usize,
    magic: u16,
    items: usize,
    refs: Vec<MVal>,
    filenames: Vec<String>,
    symbols: Vec<String>,
    lines: Vec<String>,
}

impl<'a> MarshalDec<'a> {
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

    fn rd_u32(&mut self) -> core::result::Result<u32, ()> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn rd_i32(&mut self) -> core::result::Result<i32, ()> {
        self.rd_u32().map(|v| v as i32)
    }

    fn rd_i64(&mut self) -> core::result::Result<i64, ()> {
        let s = self.take(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn rd_f64(&mut self) -> core::result::Result<f64, ()> {
        let s = self.take(8)?;
        Ok(f64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn record_line(&mut self, line: String) {
        if self.lines.len() < 32_768 {
            self.lines.push(line);
        }
    }

    fn record_symbol(&mut self, sym: String) {
        if !sym.is_empty() && self.symbols.len() < 8192 {
            self.symbols.push(sym);
        }
    }

    fn emit_val(&mut self, v: &MVal) {
        match v {
            MVal::Str(s) if !s.is_empty() => self.record_line(format!("str: {s}")),
            MVal::Const(c) if !c.is_empty() => self.record_line(format!("const: {c}")),
            MVal::Bytes(b) if !b.is_empty() => self.record_line(format!("bytes: {b}")),
            _ => {}
        }
    }

    fn reserve_ref(&mut self, flag_ref: bool) -> Option<usize> {
        if flag_ref && self.refs.len() < MAX_REFS {
            let idx = self.refs.len();
            self.refs.push(MVal::Scalar);
            Some(idx)
        } else {
            None
        }
    }

    fn set_ref(&mut self, slot: Option<usize>, val: MVal) {
        if let Some(i) = slot
            && let Some(entry) = self.refs.get_mut(i)
        {
            *entry = val;
        }
    }

    fn decode_str_bytes(
        &mut self,
        n: usize,
        slot: Option<usize>,
    ) -> core::result::Result<MVal, ()> {
        let s = self.take(n)?;
        let txt = match core::str::from_utf8(s) {
            Ok(v) => String::from(v),
            Err(_) => String::from_utf8_lossy(s).into_owned(),
        };
        let m = MVal::Str(txt);
        self.set_ref(slot, m.clone());
        Ok(m)
    }

    fn decode_long(&mut self) -> core::result::Result<MVal, ()> {
        let n = self.rd_i32()?;
        if n == 0 {
            return Ok(MVal::Const("0".to_string()));
        }
        let neg = n < 0;
        let limbs = n.unsigned_abs() as usize;
        if limbs > 65_536 {
            return Err(());
        }
        let raw = self.take(limbs.checked_mul(2).ok_or(())?)?;
        if limbs <= 8 {
            let mut acc: u128 = 0;
            for (i, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
                let d = (u16::from_le_bytes(*pair) & 0x7fff) as u128;
                acc |= d << (15 * i);
            }
            let s = if neg {
                format!("-{acc}")
            } else {
                acc.to_string()
            };
            Ok(MVal::Const(s))
        } else {
            Ok(MVal::Const(format!("int({}b)", limbs * 15)))
        }
    }

    fn decode_obj(&mut self, depth: usize, emit_consts: bool) -> core::result::Result<MVal, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        if self.items >= MAX_ITEMS {
            return Ok(MVal::Scalar);
        }
        self.items += 1;
        let raw = self.next_u8()?;
        let flag_ref = (raw & 0x80) != 0;
        let kind = raw & 0x7f;

        match kind {
            b'0' | b'N' | b'S' => Ok(MVal::Scalar),
            b'F' => {
                let v = MVal::Const("False".to_string());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'T' => {
                let v = MVal::Const("True".to_string());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'.' => Ok(MVal::Const("Ellipsis".to_string())),
            b'i' => {
                let val = self.rd_i32()?;
                let slot = self.reserve_ref(flag_ref);
                let v = MVal::Const(val.to_string());
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'I' => {
                let val = self.rd_i64()?;
                let slot = self.reserve_ref(flag_ref);
                let v = MVal::Const(val.to_string());
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'f' => {
                // TYPE_FLOAT: 1-byte unsigned length + ASCII float string (legacy marshal).
                let slot = self.reserve_ref(flag_ref);
                let n = self.next_u8()? as usize;
                let bytes = self.take(n)?;
                let txt = String::from_utf8_lossy(bytes).into_owned();
                let v = MVal::Const(txt);
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'g' => {
                // TYPE_BINARY_FLOAT: 8-byte little-endian IEEE 754 binary64.
                let slot = self.reserve_ref(flag_ref);
                let val = self.rd_f64()?;
                let v = MVal::Const(format!("{val}"));
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'x' => {
                // TYPE_COMPLEX: two 1-byte-length ASCII float strings.
                let slot = self.reserve_ref(flag_ref);
                let rlen = self.next_u8()? as usize;
                let rbytes = self.take(rlen)?;
                let re = String::from_utf8_lossy(rbytes).into_owned();
                let ilen = self.next_u8()? as usize;
                let ibytes = self.take(ilen)?;
                let im = String::from_utf8_lossy(ibytes).into_owned();
                let v = MVal::Const(format!("{re}+{im}j"));
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'y' => {
                // TYPE_BINARY_COMPLEX: two 8-byte LE binary64 values.
                let slot = self.reserve_ref(flag_ref);
                let re = self.rd_f64()?;
                let im = self.rd_f64()?;
                let v = MVal::Const(format!("{re}+{im}j"));
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'l' => {
                let slot = self.reserve_ref(flag_ref);
                let v = self.decode_long()?;
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'r' => {
                let idx = self.rd_u32()? as usize;
                let v = self.refs.get(idx).cloned().unwrap_or(MVal::Scalar);
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b's' => {
                let slot = self.reserve_ref(flag_ref);
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                let bytes = self.take(n)?;
                let v = if emit_consts && (2..=256).contains(&bytes.len()) {
                    let ascii_count = bytes
                        .iter()
                        .filter(|b| b.is_ascii_graphic() || **b == b' ')
                        .count();
                    if ascii_count * 4 >= bytes.len() * 3 {
                        MVal::Bytes(String::from_utf8_lossy(bytes).into_owned())
                    } else {
                        MVal::Scalar
                    }
                } else {
                    MVal::Scalar
                };
                self.set_ref(slot, v.clone());
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b't' | b'u' | b'a' | b'A' => {
                let slot = self.reserve_ref(flag_ref);
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                let v = self.decode_str_bytes(n, slot)?;
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b'z' | b'Z' => {
                let slot = self.reserve_ref(flag_ref);
                let n = self.next_u8()? as usize;
                let v = self.decode_str_bytes(n, slot)?;
                if emit_consts {
                    self.emit_val(&v);
                }
                Ok(v)
            }
            b')' => {
                let slot = self.reserve_ref(flag_ref);
                let n = self.next_u8()? as usize;
                for _ in 0..n {
                    self.decode_obj(depth + 1, emit_consts)?;
                }
                self.set_ref(slot, MVal::Scalar);
                Ok(MVal::Scalar)
            }
            b'(' | b'[' | b'<' | b'>' => {
                let slot = self.reserve_ref(flag_ref);
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                for _ in 0..n.min(65_536) {
                    self.decode_obj(depth + 1, emit_consts)?;
                }
                self.set_ref(slot, MVal::Scalar);
                Ok(MVal::Scalar)
            }
            b'{' => {
                let slot = self.reserve_ref(flag_ref);
                loop {
                    let next = *self.data.get(self.pos).ok_or(())?;
                    if (next & 0x7f) == b'0' {
                        self.pos += 1;
                        break;
                    }
                    self.decode_obj(depth + 1, emit_consts)?;
                    self.decode_obj(depth + 1, emit_consts)?;
                }
                self.set_ref(slot, MVal::Scalar);
                Ok(MVal::Scalar)
            }
            b'c' => {
                let slot = self.reserve_ref(flag_ref);
                self.decode_code_object(depth + 1)?;
                self.set_ref(slot, MVal::Scalar);
                Ok(MVal::Scalar)
            }
            _ => Err(()),
        }
    }

    fn decode_str_or_tuple(
        &mut self,
        depth: usize,
        prefix: &str,
        promote_symbol: bool,
    ) -> core::result::Result<(), ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        if self.items >= MAX_ITEMS {
            return Ok(());
        }
        let next = *self.data.get(self.pos).ok_or(())?;
        let kind = next & 0x7f;
        match kind {
            b')' => {
                let _ = self.next_u8()?;
                let flag_ref = (next & 0x80) != 0;
                let slot = self.reserve_ref(flag_ref);
                let n = self.next_u8()? as usize;
                for _ in 0..n {
                    if self.items >= MAX_ITEMS {
                        break;
                    }
                    let v = self.decode_obj(depth + 1, false)?;
                    if let MVal::Str(s) = v
                        && !s.is_empty()
                    {
                        self.record_line(format!("{prefix}: {s}"));
                        if promote_symbol {
                            self.record_symbol(s);
                        }
                    }
                }
                self.set_ref(slot, MVal::Scalar);
                Ok(())
            }
            b'(' => {
                let _ = self.next_u8()?;
                let flag_ref = (next & 0x80) != 0;
                let slot = self.reserve_ref(flag_ref);
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                for _ in 0..n.min(65_536) {
                    if self.items >= MAX_ITEMS {
                        break;
                    }
                    let v = self.decode_obj(depth + 1, false)?;
                    if let MVal::Str(s) = v
                        && !s.is_empty()
                    {
                        self.record_line(format!("{prefix}: {s}"));
                        if promote_symbol {
                            self.record_symbol(s);
                        }
                    }
                }
                self.set_ref(slot, MVal::Scalar);
                Ok(())
            }
            _ => {
                self.decode_obj(depth + 1, false)?;
                Ok(())
            }
        }
    }

    fn decode_code_object(&mut self, depth: usize) -> core::result::Result<(), ()> {
        // CPython 3.8..=3.13 header layout differences:
        // >= 3413 (3.8): posonlyargcount present
        // >= 3450 (3.11+): nlocals & freevars/cellvars folded into localsplusnames, qualname & exceptiontable added
        let _argcount = self.rd_i32()?;
        if self.magic >= 3410 {
            let _posonlyargcount = self.rd_i32()?;
        }
        let _kwonlyargcount = self.rd_i32()?;
        if self.magic < 3450 {
            let _nlocals = self.rd_i32()?;
        }
        let _stacksize = self.rd_i32()?;
        let _flags = self.rd_i32()?;

        // co_code
        self.decode_obj(depth, false)?;
        // co_consts
        self.decode_obj(depth, true)?;
        // co_names
        self.decode_str_or_tuple(depth, "name", true)?;
        // co_localsplusnames (>=3.11) or co_varnames (<3.11)
        self.decode_str_or_tuple(depth, "var", true)?;
        if self.magic >= 3450 {
            // co_localspluskinds
            self.decode_obj(depth, false)?;
        } else {
            // co_freevars, co_cellvars
            self.decode_str_or_tuple(depth, "freevar", true)?;
            self.decode_str_or_tuple(depth, "cellvar", true)?;
        }
        // co_filename
        if let MVal::Str(fname) = self.decode_obj(depth, false)?
            && !fname.is_empty()
        {
            self.record_line(format!("filename: {fname}"));
            if !self.filenames.contains(&fname) && self.filenames.len() < 128 {
                self.filenames.push(fname);
            }
        }
        // co_name
        if let MVal::Str(cname) = self.decode_obj(depth, false)?
            && !cname.is_empty()
        {
            self.record_line(format!("code: {cname}"));
            self.record_symbol(cname);
        }
        if self.magic >= 3450 {
            // co_qualname
            if let MVal::Str(qname) = self.decode_obj(depth, false)?
                && !qname.is_empty()
            {
                self.record_line(format!("qualname: {qname}"));
                self.record_symbol(qname);
            }
        }
        let _firstlineno = self.rd_i32()?;
        // co_linetable / co_lnotab
        self.decode_obj(depth, false)?;
        if self.magic >= 3450 {
            // co_exceptiontable
            self.decode_obj(depth, false)?;
        }
        Ok(())
    }
}

fn parse_pyc(data: &[u8]) -> Option<ParsedPyc> {
    if data.len() < 16 || data[2] != b'\r' || data[3] != b'\n' {
        return None;
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    // Python 3.6..=3.14 magic range
    if !(3370..=3700).contains(&magic) {
        return None;
    }
    let hdr_len = if magic >= 3390 { 16 } else { 12 };
    if data.len() <= hdr_len {
        return None;
    }
    let mut dec = MarshalDec {
        data,
        pos: hdr_len,
        magic,
        items: 0,
        refs: Vec::new(),
        filenames: Vec::new(),
        symbols: Vec::new(),
        lines: Vec::new(),
    };
    dec.decode_obj(0, true).ok()?;
    Some(ParsedPyc {
        magic,
        filenames: dec.filenames,
        symbols: dec.symbols,
        lines: dec.lines,
    })
}

fn render_pyc(p: &ParsedPyc) -> String {
    let mut out = format!("pyc magic: {}\n", p.magic);
    for line in &p.lines {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "{line}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_short_ascii_ref(buf: &mut Vec<u8>, s: &str) {
        buf.push(b'Z' | 0x80);
        buf.push(s.len() as u8);
        buf.extend_from_slice(s.as_bytes());
    }

    fn sample_pyc_311() -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&3495u16.to_le_bytes()); // Python 3.11
        d.extend_from_slice(b"\r\n");
        d.extend_from_slice(&[0u8; 12]); // flags/mtime/size

        d.push(b'c' | 0x80); // code object
        d.extend_from_slice(&0i32.to_le_bytes()); // argcount
        d.extend_from_slice(&0i32.to_le_bytes()); // posonly
        d.extend_from_slice(&0i32.to_le_bytes()); // kwonly
        d.extend_from_slice(&0i32.to_le_bytes()); // stacksize
        d.extend_from_slice(&0i32.to_le_bytes()); // flags
        d.extend_from_slice(&[b's', 2, 0, 0, 0, 0x64, 0x00]); // co_code
        d.extend_from_slice(&[b')', 4]); // co_consts
        push_short_ascii_ref(&mut d, "secret_api_banner");
        d.push(b'f');
        d.push(4);
        d.extend_from_slice(b"3.25"); // TYPE_FLOAT (1-byte ASCII float)
        d.push(b'i');
        d.extend_from_slice(&42i32.to_le_bytes()); // TYPE_INT
        d.push(b'T'); // TYPE_TRUE
        d.extend_from_slice(&[b')', 1]); // co_names
        push_short_ascii_ref(&mut d, "fetch_records");
        d.extend_from_slice(&[b')', 1]); // co_localsplusnames
        push_short_ascii_ref(&mut d, "ctx_arg");
        d.extend_from_slice(&[b's', 1, 0, 0, 0, 0x00]); // co_localspluskinds
        push_short_ascii_ref(&mut d, "app/worker.py"); // filename
        d.extend_from_slice(&[b'r', 1, 0, 0, 0]); // TYPE_REF to ref #1? Wait: code slot=0, so strings are 1..
        push_short_ascii_ref(&mut d, "Worker.run"); // qualname
        d.extend_from_slice(&12i32.to_le_bytes()); // firstlineno
        d.extend_from_slice(&[b's', 0, 0, 0, 0]); // linetable
        d.extend_from_slice(&[b's', 0, 0, 0, 0]); // exceptiontable
        d
    }

    #[test]
    fn extracts_pyc_code_names_consts_and_filename() {
        let data = sample_pyc_311();
        let Outcome::Text(bytes) = Pyc.extract(&data, "worker.cpython-311.pyc").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("pyc magic: 3495\n"), "{text}");
        assert!(text.contains("filename: app/worker.py\n"), "{text}");
        assert!(text.contains("name: fetch_records\n"), "{text}");
        assert!(text.contains("var: ctx_arg\n"), "{text}");
        assert!(text.contains("qualname: Worker.run\n"), "{text}");
        assert!(text.contains("str: secret_api_banner\n"), "{text}");
        assert!(text.contains("const: 3.25\n"), "{text}");
        assert!(text.contains("const: 42\n"), "{text}");
        assert!(text.contains("const: True\n"), "{text}");

        let facts = Pyc.facts(&data, "w.pyc");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "pyc.magic" && f.value == "3495")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "pyc.filename" && f.value == "app/worker.py")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "pyc.symbol" && f.value == "fetch_records")
        );
    }

    #[test]
    fn declines_non_pyc_and_fuzz() {
        for bad in [b"".as_slice(), b"not-a-pyc", b"\x00\x00\x00\x00"] {
            match Pyc.extract(bad, "bad.pyc") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("pyc", sample_pyc_311()), ("empty", vec![])],
            1000,
            "pyc",
            |d| {
                let _ = Pyc.extract(d, "fuzz.pyc");
                let _ = Pyc.facts(d, "fuzz.pyc");
            },
        );
    }
}
