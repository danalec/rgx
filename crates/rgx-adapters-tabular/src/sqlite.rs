// SPDX-License-Identifier: AGPL-3.0-only

//! Clean-room read-only SQLite 3 B-tree reader (`#![no_std]` + `alloc`, zero `unsafe`).
//!
//! Reads an in-memory SQLite 3 database file directly from its `&[u8]` buffer
//! according to the SQLite 3 database file format specification:
//! - 100-byte database header (magic, page size, reserved space, text encoding)
//! - Table B-trees (`0x05` interior / `0x0D` leaf) and Index B-trees (`0x02` / `0x0A`,
//!   used by `WITHOUT ROWID` tables)
//! - Overflow payload chains with cycle detection and allocation caps
//! - Varint and serial-type record decoding (integers 8/16/24/32/48/64-bit, IEEE-754
//!   `f64`, constants `0`/`1`, UTF-8 and UTF-16LE/BE text, blobs)
//! - `CREATE TABLE` DDL parsing for column names, `INTEGER PRIMARY KEY` rowid aliases,
//!   and `WITHOUT ROWID` column reordering.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::{Error, Field, Outcome, Result, decline};

const MAGIC: &[u8; 16] = b"SQLite format 3\0";
const MAX_TREE_DEPTH: usize = 64;
const MAX_ROWS_PER_TABLE: usize = 1_000_000;
const MAX_PAYLOAD_BYTES: usize = 16 << 20;
const MAX_OUTPUT_BYTES: usize = 64 << 20;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[cfg(test)]
#[allow(dead_code)]
#[derive(Clone)]
enum SqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(usize),
}

#[derive(Clone, Copy)]
enum RawSqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(usize, usize),
    Blob(usize),
}

#[derive(Default)]
struct PageBitset {
    bits: Vec<u64>,
    touched: Vec<usize>,
    count: usize,
}

impl PageBitset {
    #[inline]
    fn clear(&mut self) {
        for &w in &self.touched {
            if let Some(slot) = self.bits.get_mut(w) {
                *slot = 0;
            }
        }
        self.touched.clear();
        self.count = 0;
    }

    #[inline]
    fn test_and_set(&mut self, page_no: u32) -> bool {
        let idx = page_no.saturating_sub(1) as usize;
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        if word >= self.bits.len() {
            self.bits.resize(word + 1, 0);
        }
        if (self.bits[word] & mask) != 0 {
            return false;
        }
        if self.bits[word] == 0 {
            self.touched.push(word);
        }
        self.bits[word] |= mask;
        self.count += 1;
        true
    }
}

#[derive(Default)]
struct WalkScratch {
    serials: Vec<u64>,
    vals: Vec<RawSqlValue>,
    overflow_buf: Vec<u8>,
    page_visited: PageBitset,
    overflow_visited: PageBitset,
}

struct Db<'a> {
    data: &'a [u8],
    page_size: usize,
    usable_size: usize,
    encoding: TextEncoding,
}

impl<'a> Db<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 100 || &data[0..16] != MAGIC {
            decline!("not a SQLite database (bad header)");
        }
        let raw_ps = u16::from_be_bytes([data[16], data[17]]) as usize;
        let page_size = if raw_ps == 1 { 65_536 } else { raw_ps };
        if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(Error::msg("sqlite: invalid page size"));
        }
        if data.len() < page_size {
            decline!("not a complete SQLite database (truncated first page)");
        }
        let reserved = data[20] as usize;
        let usable_size = page_size.saturating_sub(reserved);
        if usable_size < 480 {
            return Err(Error::msg("sqlite: usable page size below 480"));
        }
        let encoding = match u32::from_be_bytes([data[56], data[57], data[58], data[59]]) {
            0 | 1 => TextEncoding::Utf8,
            2 => TextEncoding::Utf16Le,
            3 => TextEncoding::Utf16Be,
            other => {
                return Err(Error::msg(format!(
                    "sqlite: unsupported text encoding {other}"
                )));
            }
        };
        Ok(Self {
            data,
            page_size,
            usable_size,
            encoding,
        })
    }

    fn page(&self, page_no: u32) -> Result<&'a [u8]> {
        let idx = page_no
            .checked_sub(1)
            .ok_or_else(|| Error::msg("sqlite: page 0 reference"))? as usize;
        let start = idx
            .checked_mul(self.page_size)
            .ok_or_else(|| Error::msg("sqlite: page offset overflow"))?;
        let end = start
            .checked_add(self.page_size)
            .ok_or_else(|| Error::msg("sqlite: page end overflow"))?;
        self.data
            .get(start..end)
            .ok_or_else(|| Error::msg(format!("sqlite: truncated page {page_no}")))
    }

    fn read_payload<'b>(
        &self,
        page: &'a [u8],
        local_off: usize,
        payload_len: usize,
        table_leaf: bool,
        scratch: &'b mut Vec<u8>,
        overflow_visited: &mut PageBitset,
    ) -> Result<&'b [u8]>
    where
        'a: 'b,
    {
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(Error::msg("sqlite: record payload exceeds cap"));
        }
        let u = self.usable_size;
        let x = if table_leaf {
            u.saturating_sub(35)
        } else {
            ((u.saturating_sub(12)) * 64 / 255).saturating_sub(23)
        };
        let m = ((u.saturating_sub(12)) * 32 / 255).saturating_sub(23);
        let local = if payload_len <= x {
            payload_len
        } else {
            let k = m + ((payload_len - m) % u.saturating_sub(4).max(1));
            if k <= x { k } else { m }
        };

        let local_end = local_off
            .checked_add(local)
            .ok_or_else(|| Error::msg("sqlite: payload offset overflow"))?;
        if local_end > u || local_end > page.len() {
            return Err(Error::msg("sqlite: cell payload extends past usable page"));
        }

        if local == payload_len {
            return Ok(&page[local_off..local_end]);
        }

        let ov_ptr_end = local_end
            .checked_add(4)
            .ok_or_else(|| Error::msg("sqlite: overflow pointer offset overflow"))?;
        if ov_ptr_end > u || ov_ptr_end > page.len() {
            return Err(Error::msg("sqlite: overflow pointer extends past page"));
        }
        let mut next_page = u32::from_be_bytes([
            page[local_end],
            page[local_end + 1],
            page[local_end + 2],
            page[local_end + 3],
        ]);
        scratch.clear();
        scratch.reserve(payload_len);
        scratch.extend_from_slice(&page[local_off..local_end]);
        overflow_visited.clear();
        let data_per_ov = u.saturating_sub(4);
        while next_page != 0 && scratch.len() < payload_len {
            let opage = self.page(next_page)?;
            if !overflow_visited.test_and_set(next_page) {
                return Err(Error::msg("sqlite: cyclic overflow chain"));
            }
            if overflow_visited.count > 65_536 {
                return Err(Error::msg("sqlite: overflow chain exceeds limit"));
            }
            let next = u32::from_be_bytes([opage[0], opage[1], opage[2], opage[3]]);
            let take = (payload_len - scratch.len()).min(data_per_ov);
            let end = 4 + take;
            if end > opage.len() {
                return Err(Error::msg("sqlite: overflow chunk past page end"));
            }
            scratch.extend_from_slice(&opage[4..end]);
            next_page = next;
        }
        if scratch.len() < payload_len {
            return Err(Error::msg("sqlite: truncated overflow chain"));
        }
        Ok(scratch.as_slice())
    }

    fn walk_btree<F>(&self, root_page: u32, ws: &mut WalkScratch, mut on_row: F) -> Result<()>
    where
        F: FnMut(Option<i64>, &[u8], &[RawSqlValue]) -> Result<()>,
    {
        ws.page_visited.clear();
        let mut rows_seen = 0usize;
        self.walk_page(root_page, 0, ws, &mut rows_seen, &mut on_row)
    }

    fn walk_page<F>(
        &self,
        page_no: u32,
        depth: usize,
        ws: &mut WalkScratch,
        rows_seen: &mut usize,
        on_row: &mut F,
    ) -> Result<()>
    where
        F: FnMut(Option<i64>, &[u8], &[RawSqlValue]) -> Result<()>,
    {
        if depth > MAX_TREE_DEPTH {
            return Err(Error::msg("sqlite: B-tree depth exceeds limit"));
        }
        let page = self.page(page_no)?;
        if !ws.page_visited.test_and_set(page_no) {
            return Err(Error::msg("sqlite: cyclic B-tree page reference"));
        }
        let bh = if page_no == 1 { 100 } else { 0 };
        if bh + 8 > self.usable_size || bh + 8 > page.len() {
            return Err(Error::msg("sqlite: B-tree header past page end"));
        }
        let page_type = page[bh];
        let (is_interior, is_table) = match page_type {
            0x05 => (true, true),
            0x0D => (false, true),
            0x02 => (true, false),
            0x0A => (false, false),
            other => {
                return Err(Error::msg(format!(
                    "sqlite: unexpected B-tree page type 0x{other:02x} on page {page_no}"
                )));
            }
        };
        let hdr_len = if is_interior { 12 } else { 8 };
        if bh + hdr_len > self.usable_size || bh + hdr_len > page.len() {
            return Err(Error::msg("sqlite: interior B-tree header past page end"));
        }
        let num_cells = u16::from_be_bytes([page[bh + 3], page[bh + 4]]) as usize;
        let ptr_start = bh + hdr_len;
        let ptr_end = ptr_start
            .checked_add(num_cells * 2)
            .ok_or_else(|| Error::msg("sqlite: cell pointer array overflow"))?;
        if ptr_end > self.usable_size || ptr_end > page.len() {
            return Err(Error::msg("sqlite: cell pointers extend past page"));
        }

        for i in 0..num_cells {
            let p = ptr_start + i * 2;
            let cell_off = u16::from_be_bytes([page[p], page[p + 1]]) as usize;
            if cell_off < ptr_end || cell_off >= self.usable_size || cell_off >= page.len() {
                return Err(Error::msg("sqlite: cell offset out of bounds"));
            }
            match (is_interior, is_table) {
                (true, true) => {
                    if cell_off + 4 > page.len() {
                        return Err(Error::msg("sqlite: truncated table interior cell"));
                    }
                    let child = u32::from_be_bytes([
                        page[cell_off],
                        page[cell_off + 1],
                        page[cell_off + 2],
                        page[cell_off + 3],
                    ]);
                    self.walk_page(child, depth + 1, ws, rows_seen, on_row)?;
                }
                (false, true) => {
                    if *rows_seen >= MAX_ROWS_PER_TABLE {
                        return Err(Error::msg("sqlite: table row count exceeds cap"));
                    }
                    let (payload_u64, n1) = read_varint(&page[cell_off..])
                        .ok_or_else(|| Error::msg("sqlite: bad cell payload varint"))?;
                    let (rowid_u64, n2) = read_varint(&page[cell_off + n1..])
                        .ok_or_else(|| Error::msg("sqlite: bad cell rowid varint"))?;
                    let payload_len = usize::try_from(payload_u64)
                        .map_err(|_| Error::msg("sqlite: payload size overflow"))?;
                    {
                        let raw = self.read_payload(
                            page,
                            cell_off + n1 + n2,
                            payload_len,
                            true,
                            &mut ws.overflow_buf,
                            &mut ws.overflow_visited,
                        )?;
                        decode_record_into(raw, &mut ws.serials, &mut ws.vals)?;
                        *rows_seen += 1;
                        on_row(Some(rowid_u64 as i64), raw, &ws.vals)?;
                    }
                    if ws.overflow_buf.capacity() > 64 * 1024 {
                        ws.overflow_buf = Vec::new();
                    }
                }
                (true, false) => {
                    if cell_off + 4 > page.len() {
                        return Err(Error::msg("sqlite: truncated index interior cell"));
                    }
                    let child = u32::from_be_bytes([
                        page[cell_off],
                        page[cell_off + 1],
                        page[cell_off + 2],
                        page[cell_off + 3],
                    ]);
                    self.walk_page(child, depth + 1, ws, rows_seen, on_row)?;
                    if *rows_seen >= MAX_ROWS_PER_TABLE {
                        return Err(Error::msg("sqlite: table row count exceeds cap"));
                    }
                    let (payload_u64, n1) = read_varint(&page[cell_off + 4..])
                        .ok_or_else(|| Error::msg("sqlite: bad index payload varint"))?;
                    let payload_len = usize::try_from(payload_u64)
                        .map_err(|_| Error::msg("sqlite: payload size overflow"))?;
                    {
                        let raw = self.read_payload(
                            page,
                            cell_off + 4 + n1,
                            payload_len,
                            false,
                            &mut ws.overflow_buf,
                            &mut ws.overflow_visited,
                        )?;
                        decode_record_into(raw, &mut ws.serials, &mut ws.vals)?;
                        *rows_seen += 1;
                        on_row(None, raw, &ws.vals)?;
                    }
                    if ws.overflow_buf.capacity() > 64 * 1024 {
                        ws.overflow_buf = Vec::new();
                    }
                }
                (false, false) => {
                    if *rows_seen >= MAX_ROWS_PER_TABLE {
                        return Err(Error::msg("sqlite: table row count exceeds cap"));
                    }
                    let (payload_u64, n1) = read_varint(&page[cell_off..])
                        .ok_or_else(|| Error::msg("sqlite: bad index payload varint"))?;
                    let payload_len = usize::try_from(payload_u64)
                        .map_err(|_| Error::msg("sqlite: payload size overflow"))?;
                    {
                        let raw = self.read_payload(
                            page,
                            cell_off + n1,
                            payload_len,
                            false,
                            &mut ws.overflow_buf,
                            &mut ws.overflow_visited,
                        )?;
                        decode_record_into(raw, &mut ws.serials, &mut ws.vals)?;
                        *rows_seen += 1;
                        on_row(None, raw, &ws.vals)?;
                    }
                    if ws.overflow_buf.capacity() > 64 * 1024 {
                        ws.overflow_buf = Vec::new();
                    }
                }
            }
        }

        if is_interior {
            let right_child =
                u32::from_be_bytes([page[bh + 8], page[bh + 9], page[bh + 10], page[bh + 11]]);
            self.walk_page(right_child, depth + 1, ws, rows_seen, on_row)?;
        }
        Ok(())
    }
}

#[inline]
fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let &b0 = b.first()?;
    if b0 < 0x80 {
        return Some((u64::from(b0), 1));
    }
    let mut val = u64::from(b0 & 0x7F);
    for (idx, &byte) in b[1..].iter().take(8).enumerate() {
        let i = idx + 1;
        if i == 8 {
            val = (val << 8) | u64::from(byte);
            return Some((val, 9));
        }
        val = (val << 7) | u64::from(byte & 0x7F);
        if (byte & 0x80) == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

#[inline]
fn decode_text_into(out: &mut String, bytes: &[u8], enc: TextEncoding) {
    match enc {
        TextEncoding::Utf8 => push_lossy_utf8(out, bytes),
        TextEncoding::Utf16Le => {
            for ch in core::char::decode_utf16(
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c)),
            ) {
                out.push(ch.unwrap_or('\u{FFFD}'));
            }
        }
        TextEncoding::Utf16Be => {
            for ch in core::char::decode_utf16(
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c)),
            ) {
                out.push(ch.unwrap_or('\u{FFFD}'));
            }
        }
    }
}

fn decode_record_into(
    raw: &[u8],
    serials: &mut Vec<u64>,
    out: &mut Vec<RawSqlValue>,
) -> Result<()> {
    let (hdr_len_u64, mut pos) =
        read_varint(raw).ok_or_else(|| Error::msg("sqlite: missing record header length"))?;
    let hdr_len =
        usize::try_from(hdr_len_u64).map_err(|_| Error::msg("sqlite: record header too large"))?;
    if hdr_len < pos || hdr_len > raw.len() {
        return Err(Error::msg("sqlite: truncated record header"));
    }
    serials.clear();
    while pos < hdr_len {
        let (st, n) = read_varint(&raw[pos..hdr_len])
            .ok_or_else(|| Error::msg("sqlite: truncated serial type"))?;
        serials.push(st);
        pos += n;
    }

    let mut body = hdr_len;
    out.clear();
    out.reserve(serials.len());
    for &st in serials.iter() {
        let val = match st {
            0 | 10 | 11 => RawSqlValue::Null,
            1 => {
                let b = *raw
                    .get(body)
                    .ok_or_else(|| Error::msg("sqlite: truncated i8"))?;
                body += 1;
                RawSqlValue::Integer(i64::from(b as i8))
            }
            2 => {
                let s = raw
                    .get(body..body + 2)
                    .ok_or_else(|| Error::msg("sqlite: truncated i16"))?;
                body += 2;
                RawSqlValue::Integer(i64::from(i16::from_be_bytes([s[0], s[1]])))
            }
            3 => {
                let s = raw
                    .get(body..body + 3)
                    .ok_or_else(|| Error::msg("sqlite: truncated i24"))?;
                body += 3;
                let v = ((i32::from_be_bytes([0, s[0], s[1], s[2]]) << 8) >> 8) as i64;
                RawSqlValue::Integer(v)
            }
            4 => {
                let s = raw
                    .get(body..body + 4)
                    .ok_or_else(|| Error::msg("sqlite: truncated i32"))?;
                body += 4;
                RawSqlValue::Integer(i64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])))
            }
            5 => {
                let s = raw
                    .get(body..body + 6)
                    .ok_or_else(|| Error::msg("sqlite: truncated i48"))?;
                body += 6;
                let v =
                    (i64::from_be_bytes([0, 0, s[0], s[1], s[2], s[3], s[4], s[5]]) << 16) >> 16;
                RawSqlValue::Integer(v)
            }
            6 => {
                let s = raw
                    .get(body..body + 8)
                    .ok_or_else(|| Error::msg("sqlite: truncated i64"))?;
                body += 8;
                RawSqlValue::Integer(i64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            7 => {
                let s = raw
                    .get(body..body + 8)
                    .ok_or_else(|| Error::msg("sqlite: truncated f64"))?;
                body += 8;
                RawSqlValue::Real(f64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            8 => RawSqlValue::Integer(0),
            9 => RawSqlValue::Integer(1),
            n if n >= 12 => {
                let len = usize::try_from((n - 12) / 2)
                    .map_err(|_| Error::msg("sqlite: field size overflow"))?;
                let end = body
                    .checked_add(len)
                    .filter(|&e| e <= raw.len())
                    .ok_or_else(|| Error::msg("sqlite: truncated text/blob field"))?;
                let start = body;
                body = end;
                if (n & 1) == 0 {
                    RawSqlValue::Blob(len)
                } else {
                    RawSqlValue::Text(start, end)
                }
            }
            _ => RawSqlValue::Null,
        };
        out.push(val);
    }
    Ok(())
}

#[derive(Default)]
struct TableSchema {
    columns: Vec<String>,
    rowid_alias: Option<usize>,
    without_rowid: bool,
    pk_columns: Vec<String>,
}

impl TableSchema {
    /// For a `WITHOUT ROWID` table, SQLite stores the PK columns first in the
    /// index B-tree record followed by the remaining non-PK columns. This maps
    /// each DDL column index to its position in the index record.
    fn record_map(&self) -> Option<Vec<usize>> {
        if !self.without_rowid || self.pk_columns.is_empty() || self.columns.is_empty() {
            return None;
        }
        let n = self.columns.len();
        let mut seen = alloc::vec![false; n];
        let mut record_cols: Vec<usize> = Vec::with_capacity(n);
        for pk in &self.pk_columns {
            if let Some(idx) = self.columns.iter().position(|c| c.eq_ignore_ascii_case(pk))
                && !seen[idx]
            {
                seen[idx] = true;
                record_cols.push(idx);
            }
        }
        for (i, &was_seen) in seen.iter().enumerate() {
            if !was_seen {
                record_cols.push(i);
            }
        }
        let mut ddl_to_rec = alloc::vec![0usize; n];
        for (rec_pos, &ddl_idx) in record_cols.iter().enumerate() {
            ddl_to_rec[ddl_idx] = rec_pos;
        }
        Some(ddl_to_rec)
    }
}

fn unquote_ident(tok: &str) -> String {
    let t = tok.trim();
    if t.len() >= 2 {
        let bytes = t.as_bytes();
        let (first, last) = (bytes[0], bytes[bytes.len() - 1]);
        if (first == b'"' && last == b'"')
            || (first == b'`' && last == b'`')
            || (first == b'\'' && last == b'\'')
        {
            let inner = &t[1..t.len() - 1];
            let q = first as char;
            let mut doubled = String::new();
            doubled.push(q);
            doubled.push(q);
            let mut single = String::new();
            single.push(q);
            return inner.replace(&doubled, &single);
        }
        if first == b'[' && last == b']' {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

fn split_sql_items(inner: &str) -> Vec<&str> {
    let b = inner.as_bytes();
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == q {
                        if i + 1 < b.len() && b[i + 1] == q {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'[' => {
                i += 1;
                while i < b.len() && b[i] != b']' {
                    i += 1;
                }
                i += 1;
            }
            b'-' if i + 1 < b.len() && b[i + 1] == b'-' => {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b',' if depth == 0 => {
                items.push(&inner[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start <= inner.len() {
        items.push(&inner[start..]);
    }
    items
}

fn tokenize_top_level(item: &str) -> Vec<String> {
    let b = item.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i] == b'-' && i + 1 < b.len() && b[i + 1] == b'-' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let q = b[i];
            let start = i;
            i += 1;
            while i < b.len() {
                if b[i] == q {
                    if i + 1 < b.len() && b[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(item[start..i].to_string());
            continue;
        }
        if b[i] == b'[' {
            let start = i;
            i += 1;
            while i < b.len() && b[i] != b']' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
            tokens.push(item[start..i].to_string());
            continue;
        }
        if b[i] == b'(' {
            let start = i;
            let mut depth = 1usize;
            i += 1;
            while i < b.len() && depth > 0 {
                match b[i] {
                    b'\'' | b'"' | b'`' => {
                        let q = b[i];
                        i += 1;
                        while i < b.len() {
                            if b[i] == q {
                                if i + 1 < b.len() && b[i + 1] == q {
                                    i += 2;
                                    continue;
                                }
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                    }
                    b'(' => {
                        depth += 1;
                        i += 1;
                    }
                    b')' => {
                        depth -= 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            tokens.push(item[start..i].to_string());
            continue;
        }
        if b[i] == b',' || b[i] == b';' {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len()
            && !b[i].is_ascii_whitespace()
            && !matches!(b[i], b'(' | b')' | b',' | b';' | b'"' | b'\'' | b'`' | b'[')
        {
            i += 1;
        }
        tokens.push(item[start..i].to_string());
    }
    tokens
}

fn find_outer_parens(sql: &str) -> Option<(usize, usize)> {
    let b = sql.as_bytes();
    let mut i = 0usize;
    let mut open = None;
    let mut depth = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == q {
                        if i + 1 < b.len() && b[i + 1] == q {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'[' => {
                i += 1;
                while i < b.len() && b[i] != b']' {
                    i += 1;
                }
                i += 1;
            }
            b'-' if i + 1 < b.len() && b[i + 1] == b'-' => {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            b'(' => {
                if open.is_none() {
                    open = Some(i);
                }
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0
                        && let Some(o) = open
                    {
                        return Some((o, i));
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn is_table_constraint(first: &str) -> bool {
    first.eq_ignore_ascii_case("CONSTRAINT")
        || first.eq_ignore_ascii_case("PRIMARY")
        || first.eq_ignore_ascii_case("UNIQUE")
        || first.eq_ignore_ascii_case("CHECK")
        || first.eq_ignore_ascii_case("FOREIGN")
}

fn parse_create_table(sql: &str) -> TableSchema {
    let mut schema = TableSchema::default();
    let Some((open, close)) = find_outer_parens(sql) else {
        return schema;
    };
    let tail = &sql[close + 1..];
    let tail_tokens = tokenize_top_level(tail);
    schema.without_rowid = tail_tokens
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("WITHOUT") && w[1].eq_ignore_ascii_case("ROWID"));

    let inner = &sql[open + 1..close];
    for item in split_sql_items(inner) {
        let toks = tokenize_top_level(item);
        let Some(first) = toks.first() else {
            continue;
        };
        if is_table_constraint(first) {
            if let Some(pk_pos) = toks.windows(2).position(|w| {
                w[0].eq_ignore_ascii_case("PRIMARY") && w[1].eq_ignore_ascii_case("KEY")
            }) && let Some(paren) = toks.get(pk_pos + 2)
                && paren.starts_with('(')
                && paren.ends_with(')')
            {
                let cols_inner = &paren[1..paren.len() - 1];
                for part in split_sql_items(cols_inner) {
                    if let Some(cname) = tokenize_top_level(part).first() {
                        schema.pk_columns.push(unquote_ident(cname));
                    }
                }
            }
            continue;
        }
        let col_idx = schema.columns.len();
        let col_name = unquote_ident(first);
        schema.columns.push(col_name.clone());

        let has_inline_pk = toks
            .windows(2)
            .any(|w| w[0].eq_ignore_ascii_case("PRIMARY") && w[1].eq_ignore_ascii_case("KEY"));
        if has_inline_pk {
            schema.pk_columns.push(col_name);
            let is_integer_type = toks
                .get(1)
                .is_some_and(|t| t.eq_ignore_ascii_case("INTEGER"));
            let has_desc = toks.iter().any(|t| t.eq_ignore_ascii_case("DESC"));
            if is_integer_type && !has_desc {
                schema.rowid_alias = Some(col_idx);
            }
        }
    }
    if schema.without_rowid {
        schema.rowid_alias = None;
    }
    schema
}

struct MasterEntry {
    kind: String,
    name: String,
    tbl_name: String,
    rootpage: u32,
    sql: String,
}

fn value_as_string(v: Option<&RawSqlValue>, raw: &[u8], enc: TextEncoding) -> String {
    match v {
        Some(&RawSqlValue::Text(s, e)) => {
            let mut out = String::new();
            decode_text_into(&mut out, &raw[s..e], enc);
            out
        }
        Some(RawSqlValue::Integer(n)) => format!("{n}"),
        Some(RawSqlValue::Real(f)) => format!("{f}"),
        _ => String::new(),
    }
}

fn value_as_u32(v: Option<&RawSqlValue>) -> u32 {
    match v {
        Some(RawSqlValue::Integer(n)) if *n > 0 => u32::try_from(*n).unwrap_or(0),
        _ => 0,
    }
}

fn read_master(db: &Db<'_>, ws: &mut WalkScratch) -> Result<Vec<MasterEntry>> {
    let mut entries = Vec::new();
    let enc = db.encoding;
    db.walk_btree(1, ws, |_rowid, raw, vals| {
        if vals.len() < 5 {
            return Ok(());
        }
        entries.push(MasterEntry {
            kind: value_as_string(vals.first(), raw, enc),
            name: value_as_string(vals.get(1), raw, enc),
            tbl_name: value_as_string(vals.get(2), raw, enc),
            rootpage: value_as_u32(vals.get(3)),
            sql: value_as_string(vals.get(4), raw, enc),
        });
        Ok(())
    })?;
    Ok(entries)
}

#[inline]
fn push_raw_value(
    out: &mut String,
    val: &RawSqlValue,
    raw: &[u8],
    enc: TextEncoding,
    rowid_override: Option<i64>,
) {
    match *val {
        RawSqlValue::Null => {
            if let Some(id) = rowid_override {
                push_i64(out, id);
            }
        }
        RawSqlValue::Integer(n) => push_i64(out, n),
        RawSqlValue::Real(f) => {
            let _ = write!(out, "{f}");
        }
        RawSqlValue::Text(s, e) => {
            decode_text_into(out, &raw[s..e], enc);
        }
        RawSqlValue::Blob(len) => {
            out.push('<');
            push_u64(out, len as u64);
            out.push_str(" bytes>");
        }
    }
}

/// Dump `sqlite_master` and every user table in `data` as grep-friendly TSV.
pub(crate) fn dump_sqlite_in_memory(data: &[u8]) -> Result<Outcome> {
    let mut out = String::with_capacity(data.len().min(64 * 1024));
    dump_sqlite_stream(data, &mut |chunk| {
        if out.len() + chunk.len() > MAX_OUTPUT_BYTES {
            return Err(Error::msg("sqlite: rendered output exceeds cap"));
        }
        out.push_str(chunk);
        Ok(true)
    })?;
    Ok(Outcome::Text(out.into_bytes()))
}

/// Stream `sqlite_master` and each user table in `data`, invoking `on_chunk`
/// per table and halting before remaining B-trees when `on_chunk` returns `false`.
pub(crate) fn dump_sqlite_stream<F: FnMut(&str) -> Result<bool>>(
    data: &[u8],
    on_chunk: &mut F,
) -> Result<()> {
    let db = Db::parse(data)?;
    let mut ws = WalkScratch::default();
    let master = read_master(&db, &mut ws)?;

    let mut hdr = String::from("-- sqlite_master --\n");
    for m in &master {
        hdr.push_str(&m.kind);
        hdr.push('\t');
        hdr.push_str(&m.name);
        hdr.push('\t');
        hdr.push_str(&m.tbl_name);
        hdr.push('\t');
        hdr.push_str(&m.sql);
        hdr.push('\n');
    }
    hdr.push_str("-- tables --\n");
    let mut total_bytes = hdr.len();
    if !on_chunk(&hdr)? {
        return Ok(());
    }

    let enc = db.encoding;
    let mut tbl = String::new();
    for m in &master {
        if m.kind != "table" || m.name.starts_with("sqlite_") || m.rootpage == 0 {
            continue;
        }
        tbl.clear();
        tbl.push_str("-- table: ");
        tbl.push_str(&m.name);
        tbl.push_str(" --\n");
        let schema = parse_create_table(&m.sql);
        if !schema.columns.is_empty() {
            for (i, col) in schema.columns.iter().enumerate() {
                if i > 0 {
                    tbl.push('\t');
                }
                tbl.push_str(col);
            }
            tbl.push('\n');
        }
        let col_map = schema.record_map();
        let mut stopped = false;
        let mut flush_err: Option<Error> = None;
        db.walk_btree(m.rootpage, &mut ws, |rowid, raw, vals| {
            if stopped {
                return Ok(());
            }
            if total_bytes + tbl.len() >= MAX_OUTPUT_BYTES {
                return Err(Error::msg("sqlite: rendered output exceeds cap"));
            }
            let ncol = if !schema.columns.is_empty() {
                schema.columns.len()
            } else {
                vals.len()
            };
            for i in 0..ncol {
                if i > 0 {
                    tbl.push('\t');
                }
                let rec_idx = col_map
                    .as_ref()
                    .and_then(|map| map.get(i).copied())
                    .unwrap_or(i);
                let val = vals.get(rec_idx).unwrap_or(&RawSqlValue::Null);
                let override_id = if schema.rowid_alias == Some(i) {
                    rowid
                } else {
                    None
                };
                push_raw_value(&mut tbl, val, raw, enc, override_id);
            }
            tbl.push('\n');
            if tbl.len() >= 64 * 1024 {
                let chunk = core::mem::take(&mut tbl);
                total_bytes += chunk.len();
                match on_chunk(&chunk) {
                    Ok(true) => {}
                    Ok(false) => stopped = true,
                    Err(e) => {
                        flush_err = Some(e);
                        stopped = true;
                    }
                }
            }
            Ok(())
        })?;
        if let Some(e) = flush_err {
            return Err(e);
        }
        if stopped {
            return Ok(());
        }
        if !tbl.is_empty() {
            total_bytes += tbl.len();
            if !on_chunk(&tbl)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Extract `table.name` and `table.column` facts from `sqlite_master` DDL.
pub(crate) fn sqlite_facts(data: &[u8]) -> Vec<Field> {
    let mut facts = Vec::new();
    let Ok(db) = Db::parse(data) else {
        return facts;
    };
    let mut ws = WalkScratch::default();
    let Ok(master) = read_master(&db, &mut ws) else {
        return facts;
    };
    for m in &master {
        if m.kind != "table" || m.name.starts_with("sqlite_") || m.rootpage == 0 {
            continue;
        }
        facts.push(Field::new("table.name", &m.name));
        let schema = parse_create_table(&m.sql);
        for col in &schema.columns {
            if !col.is_empty() {
                facts.push(Field::new("table.column", col));
            }
        }
    }
    facts
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn put_varint(buf: &mut Vec<u8>, v: u64) {
        if v <= 0x7F {
            buf.push(v as u8);
            return;
        }
        let mut tmp = [0u8; 9];
        let mut x = v;
        let mut count = 0usize;
        if x > (1u64 << 56) - 1 {
            tmp[8] = (x & 0xFF) as u8;
            x >>= 8;
            for i in (0..8).rev() {
                tmp[i] = ((x & 0x7F) as u8) | 0x80;
                x >>= 7;
            }
            buf.extend_from_slice(&tmp);
            return;
        }
        while x > 0 || count == 0 {
            tmp[count] = (x & 0x7F) as u8;
            x >>= 7;
            count += 1;
        }
        for i in (0..count).rev() {
            let b = if i == 0 { tmp[i] } else { tmp[i] | 0x80 };
            buf.push(b);
        }
    }

    fn encode_record(fields: &[SqlValue]) -> Vec<u8> {
        let mut serials = Vec::new();
        let mut body = Vec::new();
        for f in fields {
            match f {
                SqlValue::Null => put_varint(&mut serials, 0),
                SqlValue::Integer(0) => put_varint(&mut serials, 8),
                SqlValue::Integer(1) => put_varint(&mut serials, 9),
                SqlValue::Integer(n) => {
                    put_varint(&mut serials, 6);
                    body.extend_from_slice(&n.to_be_bytes());
                }
                SqlValue::Real(r) => {
                    put_varint(&mut serials, 7);
                    body.extend_from_slice(&r.to_be_bytes());
                }
                SqlValue::Text(s) => {
                    put_varint(&mut serials, (s.len() as u64) * 2 + 13);
                    body.extend_from_slice(s.as_bytes());
                }
                SqlValue::Blob(len) => {
                    put_varint(&mut serials, (*len as u64) * 2 + 12);
                    body.resize(body.len() + len, 0xAB);
                }
            }
        }
        // Compute header length including its own varint.
        let mut hdr_len = serials.len() + 1;
        if hdr_len > 127 {
            hdr_len = serials.len() + 2;
        }
        let mut rec = Vec::new();
        put_varint(&mut rec, hdr_len as u64);
        rec.extend_from_slice(&serials);
        rec.extend_from_slice(&body);
        rec
    }

    fn make_table_leaf_page(
        page_size: usize,
        is_page1: bool,
        rows: &[(i64, Vec<SqlValue>)],
    ) -> Vec<u8> {
        let mut page = alloc::vec![0u8; page_size];
        if is_page1 {
            page[0..16].copy_from_slice(MAGIC);
            page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            page[18] = 1;
            page[19] = 1;
            page[20] = 0; // reserved
            page[21] = 64;
            page[22] = 32;
            page[23] = 32;
            page[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
        }
        let bh = if is_page1 { 100 } else { 0 };
        page[bh] = 0x0D; // leaf table
        page[bh + 3..bh + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());

        let mut cursor = page_size;
        for (idx, (rowid, fields)) in rows.iter().enumerate() {
            let rec = encode_record(fields);
            let mut cell = Vec::new();
            put_varint(&mut cell, rec.len() as u64);
            put_varint(&mut cell, *rowid as u64);
            cell.extend_from_slice(&rec);
            cursor -= cell.len();
            page[cursor..cursor + cell.len()].copy_from_slice(&cell);
            let ptr_off = bh + 8 + idx * 2;
            page[ptr_off..ptr_off + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        }
        page[bh + 5..bh + 7].copy_from_slice(&(cursor as u16).to_be_bytes());
        page
    }

    pub(crate) fn build_sample_db() -> Vec<u8> {
        let ps = 4096usize;
        let p1 = make_table_leaf_page(
            ps,
            true,
            &[(
                1,
                vec![
                    SqlValue::Text("table".into()),
                    SqlValue::Text("t".into()),
                    SqlValue::Text("t".into()),
                    SqlValue::Integer(2),
                    SqlValue::Text("CREATE TABLE t(id INTEGER, name TEXT)".into()),
                ],
            )],
        );
        let p2 = make_table_leaf_page(
            ps,
            false,
            &[(
                1,
                vec![SqlValue::Integer(1), SqlValue::Text("ZIRCALOY".into())],
            )],
        );
        let mut db = p1;
        db.extend_from_slice(&p2);
        db
    }

    #[test]
    fn parse_ddl_extracts_columns_and_rowid_alias() {
        let s = parse_create_table(
            "CREATE TABLE \"users\" (\"id\" INTEGER PRIMARY KEY, note TEXT DEFAULT 'a,b', payload BLOB, CHECK(id > 0))",
        );
        assert_eq!(s.columns, vec!["id", "note", "payload"]);
        assert_eq!(s.rowid_alias, Some(0));
        assert!(!s.without_rowid);
    }

    #[test]
    fn cyclic_overflow_is_rejected_cleanly() {
        let ps = 512usize;
        let mut p1 = make_table_leaf_page(
            ps,
            true,
            &[(
                1,
                vec![
                    SqlValue::Text("table".into()),
                    SqlValue::Text("big".into()),
                    SqlValue::Text("big".into()),
                    SqlValue::Integer(2),
                    SqlValue::Text("CREATE TABLE big(x TEXT)".into()),
                ],
            )],
        );
        // Build page 2 with a table leaf cell claiming 600 bytes overflowing to page 3,
        // and page 3 pointing back to page 3 (cycle).
        let mut p2 = alloc::vec![0u8; ps];
        p2[0] = 0x0D;
        p2[3..5].copy_from_slice(&1u16.to_be_bytes());
        let m = ((ps - 12) * 32 / 255) - 23;
        let k = m + ((1200 - m) % (ps - 4));
        let local = if k <= ps - 35 { k } else { m };
        let mut cell = Vec::new();
        put_varint(&mut cell, 1200);
        put_varint(&mut cell, 1);
        cell.extend(core::iter::repeat_n(b'a', local));
        cell.extend_from_slice(&3u32.to_be_bytes());
        let off = ps - cell.len();
        p2[off..ps].copy_from_slice(&cell);
        p2[8..10].copy_from_slice(&(off as u16).to_be_bytes());

        let mut p3 = alloc::vec![0u8; ps];
        p3[0..4].copy_from_slice(&3u32.to_be_bytes()); // self-cycle

        p1.extend_from_slice(&p2);
        p1.extend_from_slice(&p3);
        let Err(err) = dump_sqlite_in_memory(&p1) else {
            panic!("expected cyclic overflow error");
        };
        assert!(format!("{err}").contains("cyclic overflow"), "{err}");
    }

    #[test]
    fn sqlite_stream_halts_before_walking_tables() {
        let ps = 512usize;
        let mut p1 = make_table_leaf_page(
            ps,
            true,
            &[(
                1,
                vec![
                    SqlValue::Text("table".into()),
                    SqlValue::Text("big".into()),
                    SqlValue::Text("big".into()),
                    SqlValue::Integer(2),
                    SqlValue::Text("CREATE TABLE big(x TEXT)".into()),
                ],
            )],
        );
        // Append corrupt page 2; stopping on sqlite_master avoids walking table `big`.
        p1.extend(core::iter::repeat_n(0xFFu8, ps));
        let mut chunks = Vec::new();
        dump_sqlite_stream(&p1, &mut |chunk| {
            chunks.push(chunk.to_string());
            Ok(false)
        })
        .expect("halts before walking page 2");
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].contains("sqlite_master"), "{}", chunks[0]);
    }
}
