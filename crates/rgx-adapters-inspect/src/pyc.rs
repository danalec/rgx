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
const MAX_LINES: usize = 32_768;
const MAX_OUT: usize = 2 * 1024 * 1024;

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
fn push_lossy_utf8(out: &mut String, bytes: &[u8]) {
    match core::str::from_utf8(bytes) {
        Ok(s) => out.push_str(s),
        Err(_) => out.push_str(&String::from_utf8_lossy(bytes)),
    }
}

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
        let Some(text) = parse_pyc_extract(data) else {
            decline!("not a Python 3.x .pyc file");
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
        let Some(p) = parse_pyc_facts(data) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(1 + p.filenames.len() + p.symbols.len().min(256));
        let mut magic_buf = String::with_capacity(6);
        push_u64(&mut magic_buf, p.magic as u64);
        out.push(Field::new("pyc.magic", &magic_buf));
        for f in &p.filenames {
            out.push(Field::new("pyc.filename", f));
        }
        for s in p.symbols.iter().take(256) {
            out.push(Field::new("pyc.symbol", s));
        }
        out
    }
}

struct ParsedPycFacts {
    magic: u16,
    filenames: Vec<String>,
    symbols: Vec<String>,
}

#[derive(Clone, Copy)]
enum MVal<'a> {
    Scalar,
    Str(&'a str),
    PooledStr(u32),
    StaticConst(&'static str),
    I32Const(i32),
    I64Const(i64),
    F64Const(f64),
    LossyConst(&'a [u8]),
    PooledConst(u32),
    Bytes(&'a [u8]),
}

struct MarshalDec<'a> {
    data: &'a [u8],
    pos: usize,
    magic: u16,
    items: usize,
    refs: Vec<MVal<'a>>,
    owned_pool: Vec<String>,
    filenames: Vec<String>,
    symbols: Vec<String>,
    out: String,
    line_count: usize,
    emit_lines: bool,
    collect_facts: bool,
}

impl<'a> MarshalDec<'a> {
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
    fn rd_u32(&mut self) -> core::result::Result<u32, ()> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    fn rd_i32(&mut self) -> core::result::Result<i32, ()> {
        self.rd_u32().map(|v| v as i32)
    }

    #[inline]
    fn rd_i64(&mut self) -> core::result::Result<i64, ()> {
        let s = self.take(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    fn rd_f64(&mut self) -> core::result::Result<f64, ()> {
        let s = self.take(8)?;
        Ok(f64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    fn can_emit_line(&self) -> bool {
        self.emit_lines && self.line_count < MAX_LINES && self.out.len() < MAX_OUT
    }

    #[inline]
    fn alloc_pool(&mut self, s: String) -> u32 {
        let idx = self.owned_pool.len() as u32;
        self.owned_pool.push(s);
        idx
    }

    fn record_symbol_str(&mut self, sym: &str) {
        if self.collect_facts && !sym.is_empty() && self.symbols.len() < 8192 {
            self.symbols.push(String::from(sym));
        }
    }

    fn record_filename_str(&mut self, fname: &str) {
        if self.collect_facts
            && !fname.is_empty()
            && self.filenames.len() < 128
            && !self.filenames.iter().any(|existing| existing == fname)
        {
            self.filenames.push(String::from(fname));
        }
    }

    fn handle_named_str(&mut self, prefix: &str, v: MVal<'a>, promote_symbol: bool, as_file: bool) {
        match v {
            MVal::Str(s) if !s.is_empty() => {
                if self.can_emit_line() {
                    self.out.push_str(prefix);
                    self.out.push_str(": ");
                    self.out.push_str(s);
                    self.out.push('\n');
                    self.line_count += 1;
                }
                if promote_symbol {
                    self.record_symbol_str(s);
                }
                if as_file {
                    self.record_filename_str(s);
                }
            }
            MVal::PooledStr(idx) => {
                let s = self.owned_pool[idx as usize].as_str();
                if !s.is_empty() {
                    if self.can_emit_line() {
                        self.out.push_str(prefix);
                        self.out.push_str(": ");
                        self.out.push_str(s);
                        self.out.push('\n');
                        self.line_count += 1;
                    }
                    if self.collect_facts {
                        let cloned = String::from(s);
                        if promote_symbol && self.symbols.len() < 8192 {
                            self.symbols.push(cloned.clone());
                        }
                        if as_file
                            && self.filenames.len() < 128
                            && !self.filenames.iter().any(|existing| existing == &cloned)
                        {
                            self.filenames.push(cloned);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    #[inline]
    fn emit_val(&mut self, v: MVal<'a>) {
        if !self.can_emit_line() {
            return;
        }
        match v {
            MVal::Scalar => {}
            MVal::Str(s) if !s.is_empty() => {
                self.out.push_str("str: ");
                self.out.push_str(s);
                self.out.push('\n');
                self.line_count += 1;
            }
            MVal::PooledStr(idx) => {
                let s = self.owned_pool[idx as usize].as_str();
                if !s.is_empty() {
                    self.out.push_str("str: ");
                    self.out.push_str(s);
                    self.out.push('\n');
                    self.line_count += 1;
                }
            }
            MVal::StaticConst(c) if !c.is_empty() => {
                self.out.push_str("const: ");
                self.out.push_str(c);
                self.out.push('\n');
                self.line_count += 1;
            }
            MVal::I32Const(val) => {
                self.out.push_str("const: ");
                push_i64(&mut self.out, val as i64);
                self.out.push('\n');
                self.line_count += 1;
            }
            MVal::I64Const(val) => {
                self.out.push_str("const: ");
                push_i64(&mut self.out, val);
                self.out.push('\n');
                self.line_count += 1;
            }
            MVal::F64Const(val) => {
                let _ = writeln!(self.out, "const: {val}");
                self.line_count += 1;
            }
            MVal::LossyConst(bytes) if !bytes.is_empty() => {
                self.out.push_str("const: ");
                push_lossy_utf8(&mut self.out, bytes);
                self.out.push('\n');
                self.line_count += 1;
            }
            MVal::PooledConst(idx) => {
                let c = self.owned_pool[idx as usize].as_str();
                if !c.is_empty() {
                    self.out.push_str("const: ");
                    self.out.push_str(c);
                    self.out.push('\n');
                    self.line_count += 1;
                }
            }
            MVal::Bytes(b) if !b.is_empty() => {
                self.out.push_str("bytes: ");
                push_lossy_utf8(&mut self.out, b);
                self.out.push('\n');
                self.line_count += 1;
            }
            _ => {}
        }
    }

    #[inline]
    fn reserve_ref(&mut self, flag_ref: bool) -> Option<usize> {
        if flag_ref && self.refs.len() < MAX_REFS {
            let idx = self.refs.len();
            self.refs.push(MVal::Scalar);
            Some(idx)
        } else {
            None
        }
    }

    #[inline]
    fn set_ref(&mut self, slot: Option<usize>, val: MVal<'a>) {
        if let Some(i) = slot
            && let Some(entry) = self.refs.get_mut(i)
        {
            *entry = val;
        }
    }

    #[inline]
    fn decode_str_bytes(
        &mut self,
        n: usize,
        slot: Option<usize>,
    ) -> core::result::Result<MVal<'a>, ()> {
        let s = self.take(n)?;
        let m = match core::str::from_utf8(s) {
            Ok(v) => MVal::Str(v),
            Err(_) => {
                let idx = self.alloc_pool(String::from_utf8_lossy(s).into_owned());
                MVal::PooledStr(idx)
            }
        };
        self.set_ref(slot, m);
        Ok(m)
    }

    fn decode_long(&mut self) -> core::result::Result<MVal<'a>, ()> {
        let n = self.rd_i32()?;
        if n == 0 {
            return Ok(MVal::StaticConst("0"));
        }
        let neg = n < 0;
        let limbs = n.unsigned_abs() as usize;
        if limbs > 65_536 {
            return Err(());
        }
        let raw = self.take(limbs.checked_mul(2).ok_or(())?)?;
        if !self.emit_lines {
            return Ok(MVal::Scalar);
        }
        let s = if limbs <= 8 {
            let mut acc: u128 = 0;
            for (i, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
                let d = (u16::from_le_bytes(*pair) & 0x7fff) as u128;
                acc |= d << (15 * i);
            }
            if neg {
                format!("-{acc}")
            } else {
                acc.to_string()
            }
        } else {
            format!("int({}b)", limbs * 15)
        };
        Ok(MVal::PooledConst(self.alloc_pool(s)))
    }

    fn decode_obj(
        &mut self,
        depth: usize,
        emit_consts: bool,
    ) -> core::result::Result<MVal<'a>, ()> {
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
                let v = MVal::StaticConst("False");
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'T' => {
                let v = MVal::StaticConst("True");
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'.' => Ok(MVal::StaticConst("Ellipsis")),
            b'i' => {
                let val = self.rd_i32()?;
                let slot = self.reserve_ref(flag_ref);
                let v = MVal::I32Const(val);
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'I' => {
                let val = self.rd_i64()?;
                let slot = self.reserve_ref(flag_ref);
                let v = MVal::I64Const(val);
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'f' => {
                // TYPE_FLOAT: 1-byte unsigned length + ASCII float string (legacy marshal).
                let slot = self.reserve_ref(flag_ref);
                let n = self.next_u8()? as usize;
                let bytes = self.take(n)?;
                let v = MVal::LossyConst(bytes);
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'g' => {
                // TYPE_BINARY_FLOAT: 8-byte little-endian IEEE 754 binary64.
                let slot = self.reserve_ref(flag_ref);
                let val = self.rd_f64()?;
                let v = MVal::F64Const(val);
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'x' => {
                // TYPE_COMPLEX: two 1-byte-length ASCII float strings.
                let slot = self.reserve_ref(flag_ref);
                let rlen = self.next_u8()? as usize;
                let rbytes = self.take(rlen)?;
                let ilen = self.next_u8()? as usize;
                let ibytes = self.take(ilen)?;
                let v = if self.emit_lines && (emit_consts || slot.is_some()) {
                    let re = String::from_utf8_lossy(rbytes);
                    let im = String::from_utf8_lossy(ibytes);
                    MVal::PooledConst(self.alloc_pool(format!("{re}+{im}j")))
                } else {
                    MVal::Scalar
                };
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'y' => {
                // TYPE_BINARY_COMPLEX: two 8-byte LE binary64 values.
                let slot = self.reserve_ref(flag_ref);
                let re = self.rd_f64()?;
                let im = self.rd_f64()?;
                let v = if self.emit_lines && (emit_consts || slot.is_some()) {
                    MVal::PooledConst(self.alloc_pool(format!("{re}+{im}j")))
                } else {
                    MVal::Scalar
                };
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'l' => {
                let slot = self.reserve_ref(flag_ref);
                let v = self.decode_long()?;
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'r' => {
                let idx = self.rd_u32()? as usize;
                let v = self.refs.get(idx).copied().unwrap_or(MVal::Scalar);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b's' => {
                let slot = self.reserve_ref(flag_ref);
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                let bytes = self.take(n)?;
                let v = if emit_consts && self.emit_lines && (2..=256).contains(&bytes.len()) {
                    let ascii_count = bytes
                        .iter()
                        .filter(|b| b.is_ascii_graphic() || **b == b' ')
                        .count();
                    if ascii_count * 4 >= bytes.len() * 3 {
                        MVal::Bytes(bytes)
                    } else {
                        MVal::Scalar
                    }
                } else {
                    MVal::Scalar
                };
                self.set_ref(slot, v);
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b't' | b'u' | b'a' | b'A' => {
                let slot = self.reserve_ref(flag_ref);
                let n = usize::try_from(self.rd_u32()?).map_err(|_| ())?;
                let v = self.decode_str_bytes(n, slot)?;
                if emit_consts {
                    self.emit_val(v);
                }
                Ok(v)
            }
            b'z' | b'Z' => {
                let slot = self.reserve_ref(flag_ref);
                let n = self.next_u8()? as usize;
                let v = self.decode_str_bytes(n, slot)?;
                if emit_consts {
                    self.emit_val(v);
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
                    self.handle_named_str(prefix, v, promote_symbol, false);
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
                    self.handle_named_str(prefix, v, promote_symbol, false);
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
        let fname = self.decode_obj(depth, false)?;
        self.handle_named_str("filename", fname, false, true);
        // co_name
        let cname = self.decode_obj(depth, false)?;
        self.handle_named_str("code", cname, true, false);
        if self.magic >= 3450 {
            // co_qualname
            let qname = self.decode_obj(depth, false)?;
            self.handle_named_str("qualname", qname, true, false);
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

fn validate_pyc_header(data: &[u8]) -> Option<(u16, usize)> {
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
    Some((magic, hdr_len))
}

fn parse_pyc_extract(data: &[u8]) -> Option<String> {
    let (magic, hdr_len) = validate_pyc_header(data)?;
    let mut out = String::with_capacity((data.len() * 2).clamp(256, MAX_OUT));
    out.push_str("pyc magic: ");
    push_u64(&mut out, magic as u64);
    out.push('\n');
    let mut dec = MarshalDec {
        data,
        pos: hdr_len,
        magic,
        items: 0,
        refs: Vec::with_capacity(512),
        owned_pool: Vec::new(),
        filenames: Vec::new(),
        symbols: Vec::new(),
        out,
        line_count: 0,
        emit_lines: true,
        collect_facts: false,
    };
    dec.decode_obj(0, true).ok()?;
    Some(dec.out)
}

fn parse_pyc_facts(data: &[u8]) -> Option<ParsedPycFacts> {
    let (magic, hdr_len) = validate_pyc_header(data)?;
    let mut dec = MarshalDec {
        data,
        pos: hdr_len,
        magic,
        items: 0,
        refs: Vec::with_capacity(512),
        owned_pool: Vec::new(),
        filenames: Vec::new(),
        symbols: Vec::new(),
        out: String::new(),
        line_count: 0,
        emit_lines: false,
        collect_facts: true,
    };
    dec.decode_obj(0, true).ok()?;
    Some(ParsedPycFacts {
        magic,
        filenames: dec.filenames,
        symbols: dec.symbols,
    })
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
