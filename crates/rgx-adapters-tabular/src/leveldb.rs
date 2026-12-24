// SPDX-License-Identifier: AGPL-3.0-only

//! LevelDB and RocksDB write-ahead logs (`.log`) and sorted tables (`.ldb`, `.sst`).
//! Verifies masked CRC-32C checksums on 32 KiB log record fragments and Snappy/raw table blocks,
//! routing by structural framing/footer magic rather than file extension.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::compress::snappy::SnappyDecoder;
use rgx_core::text_util::crc32c_parts;
use rgx_core::{Adapter, Outcome, Result, bail, decline};

/// 8-byte EOF footer magic shared by LevelDB and RocksDB `.ldb`/`.sst` tables.
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;

/// The log's physical block size, from `leveldb/log_format.h`.
const LOG_BLOCK: usize = 32768;

/// Bytes a log record header occupies before its payload.
const LOG_HEADER: usize = 7;

/// Maximum records emitted per file.
const MAX_RECORDS: usize = 200_000;

/// Ceiling on one value's printed length.
const MAX_VALUE: usize = 4096;

pub struct LevelDb;
impl Adapter for LevelDb {
    fn name(&self) -> &'static str {
        "leveldb"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["ldb", "log", "sst"]
    }
    fn has_head_filter(&self) -> bool {
        true
    }
    fn claims_head(&self, path: &str, head: &[u8]) -> bool {
        // `.ldb`/`.sst` tables carry their magic in the 8-byte EOF footer, so
        // only `.log` files can be declined from the 64 KiB head window.
        let is_log = path
            .rsplit('.')
            .next()
            .is_some_and(|e| e.eq_ignore_ascii_case("log"));
        if !is_log {
            return true;
        }
        looks_like_log(head) || looks_like_table(head)
    }
    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome> {
        if looks_like_table(data) {
            return read_table(data);
        }
        if looks_like_log(data) {
            return read_log(data);
        }
        let _ = path;
        decline!("not a LevelDB or RocksDB file (neither a table footer nor a framed log)");
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        if let Outcome::Text(bytes) = self.extract(data, path)? {
            let s = core::str::from_utf8(&bytes).unwrap_or("");
            crate::emit_text_chunks(s, on_outcome);
        }
        Ok(())
    }
}

/// A sorted table ends in the footer magic.
fn looks_like_table(d: &[u8]) -> bool {
    d.len() >= 8 && rd_u64le(d, d.len() - 8) == TABLE_MAGIC
}

/// True when `d` begins with a valid CRC-verified WAL record.
fn looks_like_log(d: &[u8]) -> bool {
    log_record(d, 0).is_some()
}

struct Rec {
    at: usize,
    kind: u8,
    end: usize,
}

/// Parse and CRC-check one WAL record at `at`.
fn log_record(d: &[u8], at: usize) -> Option<Rec> {
    let len = u16::from_le_bytes([*d.get(at + 4)?, *d.get(at + 5)?]) as usize;
    let kind = *d.get(at + 6)?;
    let payload = at + LOG_HEADER;
    let end = payload.checked_add(len)?;
    let body = d.get(payload..end)?;
    let stored = u32::from_le_bytes([
        *d.get(at)?,
        *d.get(at + 1)?,
        *d.get(at + 2)?,
        *d.get(at + 3)?,
    ]);
    if unmask_crc(stored) != crc32c_parts(&[&[kind], body]) {
        return None;
    }
    Some(Rec {
        at: payload,
        kind,
        end,
    })
}

/// Reassemble `FULL`/`FIRST`/`MIDDLE`/`LAST` WAL fragments and dump write batches.
fn read_log(data: &[u8]) -> Result<Outcome> {
    let mut out = String::new();
    let _ = writeln!(out, "-- leveldb write-ahead log --");
    let mut records = 0usize;
    let mut reported = false;
    let mut pending: Vec<u8> = Vec::new();
    let mut p = 0usize;
    let mut stopped: Option<&str> = None;

    'outer: while p < data.len() && records < MAX_RECORDS {
        // A block too short to hold a header is zero-filled and skipped.
        let in_block = p % LOG_BLOCK;
        if LOG_BLOCK - in_block < LOG_HEADER {
            p += LOG_BLOCK - in_block;
            continue;
        }
        let Some(rec) = log_record(data, p) else {
            stopped = if p + LOG_HEADER >= data.len() {
                None
            } else {
                Some("checksum or framing failed")
            };
            break 'outer;
        };
        p = rec.end;
        match rec.kind {
            1 => {
                if !pending.is_empty() {
                    let _ = writeln!(
                        out,
                        "[log: {} bytes of a write with no closing record were dropped]",
                        pending.len()
                    );
                    reported = true;
                }
                flush_batch(&mut out, &data[rec.at..rec.end], &mut records);
                reported |= records > 0;
                pending.clear();
            }
            2 => {
                pending.clear();
                pending.extend_from_slice(&data[rec.at..rec.end]);
            }
            3 => pending.extend_from_slice(&data[rec.at..rec.end]),
            4 => {
                pending.extend_from_slice(&data[rec.at..rec.end]);
                flush_batch(&mut out, &pending, &mut records);
                reported |= records > 0;
                pending.clear();
            }
            _ => {
                stopped = Some("unknown record type");
                break 'outer;
            }
        }
    }

    if !pending.is_empty() {
        let _ = writeln!(
            out,
            "[log: {} bytes belong to a write with no closing record]",
            pending.len()
        );
        reported = true;
    }
    if records == 0 && !reported {
        bail!("log holds no records");
    }
    if let Some(why) = stopped {
        let _ = writeln!(out, "[log: stopped at offset {p}: {why}]");
    } else if records >= MAX_RECORDS {
        let _ = writeln!(out, "[log: stopped at {MAX_RECORDS} records]");
    }
    Ok(Outcome::Text(out.into_bytes()))
}

/// Decode a LevelDB write batch (`[seq: u64 LE][count: u32 LE][entries...]`).
fn flush_batch(out: &mut String, batch: &[u8], records: &mut usize) {
    if batch.len() < 12 {
        return;
    }
    let seq = u64::from_le_bytes(batch[..8].try_into().unwrap_or([0; 8]));
    let count = u32::from_le_bytes(batch[8..12].try_into().unwrap_or([0; 4])) as usize;
    let mut p = 12usize;
    let _ = writeln!(out, "batch seq {seq} ({count} records)");
    for _ in 0..count {
        if p >= batch.len() {
            let _ = writeln!(out, "[batch: truncated at offset {p}]");
            return;
        }
        let kind = batch[p];
        p += 1;
        let Some((klen, after_len)) = varint32(batch, p) else {
            let _ = writeln!(out, "[batch: key length unreadable at {p}]");
            return;
        };
        p = after_len;
        let Some(kend) = p.checked_add(klen) else {
            let _ = writeln!(out, "[batch: key length overflows]");
            return;
        };
        let Some(key_bytes) = batch.get(p..kend) else {
            let _ = writeln!(out, "[batch: key runs past the record]");
            return;
        };
        p = kend;
        let verb = match kind {
            // Delete entry carries key only (no value length).
            0 => {
                let _ = writeln!(out, "delete {}", quoted(key_bytes));
                *records += 1;
                continue;
            }
            1 => "put",
            _ => {
                let _ = writeln!(out, "op {kind} {} (payload not decoded)", quoted(key_bytes));
                *records += 1;
                continue;
            }
        };
        let Some((vlen, after_vlen)) = varint32(batch, p) else {
            let _ = writeln!(out, "[batch: value length unreadable at {p}]");
            return;
        };
        let Some(vend) = after_vlen.checked_add(vlen) else {
            let _ = writeln!(out, "[batch: value length overflows]");
            return;
        };
        let Some(val) = batch.get(after_vlen..vend) else {
            let _ = writeln!(out, "[batch: value runs past the record]");
            return;
        };
        p = vend;
        let _ = writeln!(out, "{verb} {} {}", quoted(key_bytes), quoted(val));
        *records += 1;
    }
}

// Sorted tables (`.ldb` / `.sst`)

fn read_table(data: &[u8]) -> Result<Outcome> {
    if data.len() < 48 + 2 {
        decline!("too small for a table footer");
    }
    let footer = &data[data.len() - 48..];
    let mut p = 0usize;
    let Some((_metaindex, _)) = block_handle(footer, &mut p) else {
        bail!("table footer names no metaindex block");
    };
    let Some((index, _)) = block_handle(footer, &mut p) else {
        bail!("table footer names no index block");
    };
    if p > 40 {
        bail!("table footer runs past its own 40 bytes");
    }

    let mut out = String::new();
    let _ = writeln!(out, "-- leveldb sorted table --");
    let mut keys = 0usize;
    let mut halted: Option<&str> = None;

    match read_block_body(data, index, &mut out, &mut keys) {
        Ok(()) => {}
        Err(why) => halted = Some(why),
    }
    if keys == 0 && halted.is_none() {
        bail!("table holds no keys");
    }
    if let Some(why) = halted {
        let _ = writeln!(out, "[table: {why}]");
    }
    Ok(Outcome::Text(out.into_bytes()))
}

/// A `BlockHandle`: a varint offset and a varint size.
fn block_handle(d: &[u8], p: &mut usize) -> Option<(Handle, usize)> {
    let (offset, n1) = varint64(d, *p)?;
    let (size, n2) = varint64(d, n1)?;
    *p = n2;
    Some((
        Handle {
            offset: offset as usize,
            size: size as usize,
        },
        n2,
    ))
}

type Rows = core::result::Result<Vec<(Vec<u8>, Vec<u8>)>, &'static str>;

#[derive(Clone, Copy)]
struct Handle {
    offset: usize,
    size: usize,
}

/// Read the index block and, for each entry it names, the data block.
fn read_block_body(
    data: &[u8],
    index: Handle,
    out: &mut String,
    keys: &mut usize,
) -> core::result::Result<(), &'static str> {
    let index_entries = decode_block(data, index)?;
    for (last_key, handle_bytes) in index_entries {
        // Index entry values encode the target data block's `BlockHandle`.
        let mut q = 0usize;
        let Some((h, _)) = block_handle(&handle_bytes, &mut q) else {
            return Err("index entry carries no block handle");
        };
        for (key, value) in decode_block(data, h)? {
            let _ = writeln!(out, "{} {}", quoted(&key), quoted(&value));
            *keys += 1;
            if *keys >= MAX_RECORDS {
                return Ok(());
            }
        }
        let _ = last_key;
    }
    Ok(())
}

/// One block: its key/value entries, with the Snappy trailer handled.
fn decode_block(data: &[u8], h: Handle) -> Rows {
    let body_end = h
        .offset
        .checked_add(h.size)
        .ok_or("block handle overflows")?;
    let body = data
        .get(h.offset..body_end)
        .ok_or("block handle points past the file")?;
    // In SSTables, BlockHandle.size covers only the block body; the 5-byte
    // trailer (compression type + masked CRC-32C) follows immediately after.
    let trailer = data
        .get(body_end..body_end.checked_add(5).ok_or("block trailer overflows")?)
        .ok_or("block trailer points past the file")?;
    let comp = trailer[0];
    let stored = u32::from_le_bytes(trailer[1..5].try_into().unwrap());
    if unmask_crc(stored) != crc32c_parts(&[body, &[comp]]) {
        return Err("the block's checksum does not match its data");
    }
    let plain: Cow<'_, [u8]> = match comp {
        0 => Cow::Borrowed(body),
        1 => {
            let d = SnappyDecoder::new()
                .decode_bounded(body, 16 << 20)
                .map_err(|_| "block is Snappy and did not decode")?;
            if d.capped {
                return Err("block decode stopped at the ceiling");
            }
            Cow::Owned(d.bytes)
        }
        _ => return Err("unknown block compression"),
    };
    parse_block_entries(&plain)
}

/// The block body proper: delta-encoded entries, then a restart array, then
/// the restart count.
fn parse_block_entries(b: &[u8]) -> Rows {
    if b.len() < 4 {
        return Err("block has no restart count");
    }
    let nrestarts = u32::from_le_bytes(b[b.len() - 4..].try_into().unwrap()) as usize;
    let array = 4usize
        .checked_add(nrestarts.checked_mul(4).ok_or("restart array overflows")?)
        .ok_or("restart array overflows")?;
    if array > b.len() {
        return Err("restart array runs past the block");
    }
    let end = b.len() - array;
    let mut p = 0usize;
    let mut prev: Vec<u8> = Vec::new();
    let mut out = Vec::new();
    while p < end {
        let (shared, n1) = varint32(b, p).ok_or("entry header unreadable")?;
        let (non_shared, n2) = varint32(b, n1).ok_or("entry header unreadable")?;
        let (vlen, n3) = varint32(b, n2).ok_or("entry header unreadable")?;
        // A shared prefix longer than the previous key is a block that says
        // something about bytes it does not hold.
        if shared > prev.len() {
            return Err("entry shares more prefix than the previous key has");
        }
        let kend = n3.checked_add(non_shared).ok_or("entry key overflows")?;
        let Some(delta) = b.get(n3..kend) else {
            return Err("entry key runs past the block");
        };
        let Some(vend) = kend.checked_add(vlen) else {
            return Err("entry value overflows");
        };
        let Some(value) = b.get(kend..vend) else {
            return Err("entry value runs past the block");
        };
        prev.truncate(shared);
        prev.extend_from_slice(delta);
        out.push((prev.clone(), value.to_vec()));
        p = vend;
    }
    Ok(out)
}

/// A varint as LevelDB writes them: seven bits per byte, low group first.
fn varint32(d: &[u8], mut p: usize) -> Option<(usize, usize)> {
    let mut v = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *d.get(p)?;
        p += 1;
        if shift >= 35 {
            return None;
        }
        v |= usize::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((v, p));
        }
        shift += 7;
    }
}

fn varint64(d: &[u8], mut p: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *d.get(p)?;
        p += 1;
        if shift >= 64 {
            return None;
        }
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((v, p));
        }
        shift += 7;
    }
}

/// Unmask LevelDB CRC-32C (`((crc >> 15) | (crc << 17)) + kMaskDelta`): subtract delta, then rotate left 15.
fn unmask_crc(masked: u32) -> u32 {
    masked.wrapping_sub(0xa282_ead8).rotate_left(15)
}

/// Format key/value as quoted UTF-8 or `<binary N bytes>`.
fn quoted(b: &[u8]) -> String {
    let take = b.len().min(MAX_VALUE);
    let head = b.get(..take).unwrap_or_default();
    let mut s = String::with_capacity(head.len() + 16);
    s.push('"');
    for &c in head {
        match c {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(c as char),
            _ => {
                let _ = write!(s, "\\x{c:02x}");
            }
        }
    }
    if b.len() > MAX_VALUE {
        let _ = write!(s, "…(+{} bytes)", b.len() - MAX_VALUE);
    }
    s.push('"');
    s
}

fn rd_u64le(d: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = d.get(at + i).copied().unwrap_or(0);
    }
    u64::from_le_bytes(b)
}

#[cfg(test)]
mod tests {

    use super::*;
    use rgx_core::Outcome;

    #[test]
    fn crc32c_matches_the_published_check_values() {
        assert_eq!(crc32c_parts(&[b""]), 0);
        assert_eq!(crc32c_parts(&[b"a"]), 0xc1d0_4330);
        assert_eq!(crc32c_parts(&[b"123456789"]), 0xe306_9283);
        assert_eq!(
            crc32c_parts(&[b"1", b"23456789"]),
            crc32c_parts(&[b"123456789"]),
            "chunking must not change the result"
        );
    }

    #[test]
    fn the_masked_crc_is_the_one_the_store_writes() {
        let body = b"payload";
        let stored = mask_crc(crc32c_parts(&[&[1u8], body]));
        assert_eq!(unmask_crc(stored), crc32c_parts(&[&[1u8], body]));
        assert_ne!(stored, crc32c_parts(&[&[1u8], body]));
    }

    fn mask_crc(crc: u32) -> u32 {
        crc.rotate_right(15).wrapping_add(0xa282_ead8)
    }

    fn batch(seq: u64, puts: &[(&[u8], &[u8])], dels: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&seq.to_le_bytes());
        b.extend_from_slice(&((puts.len() + dels.len()) as u32).to_le_bytes());
        for (k, v) in puts {
            b.push(1);
            varint(&mut b, k.len() as u32);
            b.extend_from_slice(k);
            varint(&mut b, v.len() as u32);
            b.extend_from_slice(v);
        }
        for k in dels {
            b.push(0);
            varint(&mut b, k.len() as u32);
            b.extend_from_slice(k);
        }
        b
    }

    fn varint(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            out.push(b | if v != 0 { 0x80 } else { 0 });
            if v == 0 {
                return;
            }
        }
    }

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&mask_crc(crc32c_parts(&[&[kind], payload])).to_le_bytes());
        r.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        r.push(kind);
        r.extend_from_slice(payload);
        r
    }

    fn text_of(data: &[u8]) -> String {
        match LevelDb.extract(data, "000003.log").expect("extracted") {
            Outcome::Text(t) => String::from_utf8(t).expect("utf-8"),
            Outcome::Members(_) => panic!("expected text"),
            Outcome::Bail(_) => panic!("expected text"),
        }
    }

    #[test]
    fn a_log_reads_back_every_put_and_delete_in_order() {
        let mut log = record(
            1,
            &batch(
                100,
                &[(b"user:1", b"RGX-ALADDIN"), (b"user:2", b"sin senha")],
                &[b"user:0"],
            ),
        );
        log.extend(record(1, &batch(200, &[], &[b"user:1"])));
        let out = text_of(&log);
        assert!(out.contains("batch seq 100"), "{out}");
        assert!(out.contains("put \"user:1\" \"RGX-ALADDIN\""), "{out}");
        assert!(out.contains("put \"user:2\" \"sin senha\""), "{out}");
        assert!(out.contains("delete \"user:0\""), "{out}");
        assert!(out.contains("batch seq 200"), "{out}");
        assert!(out.contains("delete \"user:1\""), "{out}");
    }

    #[test]
    fn a_split_write_is_reassembled_from_its_fragments() {
        let payload = batch(7, &[(&b"big-key"[..], &vec![b'v'; 9000])], &[]);
        let (head, tail) = payload.split_at(payload.len() / 2);
        let mut log = record(2, head);
        log.extend(record(3, tail));
        log.extend(record(4, &[]));
        log.extend(record(1, &batch(8, &[], &[])));
        let out = text_of(&log);
        assert!(out.contains("put \"big-key\""), "{out}");
        assert!(out.contains("…(+"), "a capped value must say so: {out}");
    }

    #[test]
    fn a_write_with_no_closing_record_is_reported_not_guessed() {
        let payload = batch(7, &[(&b"k"[..], &vec![b'v'; 400])], &[]);
        let mut log = record(2, &payload[..payload.len() / 2]);
        log.extend(record(1, &batch(9, &[], &[])));
        let out = text_of(&log);
        assert!(out.contains("no closing record"), "{out}");
        assert!(
            !out.contains("put \"k\""),
            "an unclosed write is not a fact: {out}"
        );
    }

    #[test]
    fn a_record_that_does_not_check_ends_the_walk_and_says_so() {
        let mut log = record(1, &batch(1, &[(&b"good"[..], b"1")], &[]));
        let mut bad = record(1, &batch(2, &[(&b"bad"[..], b"2")], &[]));
        bad[0] ^= 0xff; // break the stored checksum
        log.extend(bad);
        let out = text_of(&log);
        assert!(out.contains("put \"good\""), "{out}");
        assert!(
            !out.contains("put \"bad\""),
            "a record that fails its CRC is not read: {out}"
        );
        assert!(out.contains("stopped at offset"), "{out}");
    }

    #[test]
    fn a_text_file_named_like_a_log_is_declined_not_claimed() {
        let Err(err) = LevelDb.extract(b"just some ordinary log lines\n", "LOG") else {
            panic!("a text file must be left to the raw path");
        };
        assert!(err.is_decline(), "expected a decline, got: {err}");
    }

    /// A block: delta-encoded entries, then the restart array and its count.
    fn block(entries: &[(&[u8], &[u8])], compress: bool) -> Vec<u8> {
        let mut body = Vec::new();
        let mut prev: &[u8] = b"";
        let mut restarts = Vec::new();
        for (i, (k, v)) in entries.iter().enumerate() {
            if i == 0 {
                restarts.push(body.len() as u32);
                varint(&mut body, 0);
                varint(&mut body, k.len() as u32);
                varint(&mut body, v.len() as u32);
                body.extend_from_slice(k);
            } else {
                let shared = k.iter().zip(prev).take_while(|(a, b)| a == b).count();
                varint(&mut body, shared as u32);
                varint(&mut body, (k.len() - shared) as u32);
                varint(&mut body, v.len() as u32);
                body.extend_from_slice(&k[shared..]);
            }
            body.extend_from_slice(v);
            prev = k;
        }
        for r in &restarts {
            body.extend_from_slice(&r.to_le_bytes());
        }
        body.extend_from_slice(&(restarts.len() as u32).to_le_bytes());
        if compress {
            let mut s = Vec::new();
            let n = body.len();
            let mut v = n as u32;
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                s.push(b | if v != 0 { 0x80 } else { 0 });
                if v == 0 {
                    break;
                }
            }
            if n - 1 < 60 {
                s.push(((n - 1) as u8) << 2);
            } else {
                s.push(60 << 2);
                s.push((n - 1) as u8);
            }
            s.extend_from_slice(&body);
            body = s;
        }
        body.push(u8::from(compress));
        let split = body.len() - 1;
        let crc = mask_crc(crc32c_parts(&[&body[..split], &body[split..]]));
        body.extend_from_slice(&crc.to_le_bytes());
        body
    }

    fn table(data_block: Vec<u8>, compress: bool) -> Vec<u8> {
        let mut file = data_block.clone();
        // `BlockHandle.size` excludes the 5-byte external trailer.
        let mut handle_bytes = Vec::new();
        varint64(&mut handle_bytes, 0);
        varint64(&mut handle_bytes, (data_block.len() - 5) as u64);
        let index_off = file.len();
        file.extend(block(&[(b"user:3", &handle_bytes)], compress));
        let index_size = (file.len() - 5) - index_off;

        let mut footer = Vec::new();
        varint64(&mut footer, 0); // metaindex offset
        varint64(&mut footer, 0); // metaindex size
        varint64(&mut footer, index_off as u64);
        varint64(&mut footer, index_size as u64);
        while footer.len() < 40 {
            footer.push(0);
        }
        footer.extend_from_slice(&TABLE_MAGIC.to_le_bytes());
        file.extend_from_slice(&footer);
        file
    }

    fn varint64(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            out.push(b | if v != 0 { 0x80 } else { 0 });
            if v == 0 {
                return;
            }
        }
    }

    #[test]
    fn a_table_reads_back_its_keys_and_values() {
        let rows: Vec<(&[u8], &[u8])> = vec![
            (b"user:1", b"RGX-TABLE-1"),
            (b"user:2", b"senha-secreta"),
            (b"user:3", b"terceiro"),
        ];
        let file = table(block(&rows, false), false);
        let out = text_of(&file);
        assert!(out.contains("\"user:1\" \"RGX-TABLE-1\""), "{out}");
        assert!(out.contains("\"user:2\" \"senha-secreta\""), "{out}");
        assert!(out.contains("\"user:3\" \"terceiro\""), "{out}");
    }

    #[test]
    fn a_table_block_with_a_bad_checksum_is_refused() {
        let rows: Vec<(&[u8], &[u8])> = vec![(b"user:1", b"RGX-SNAPPY-TABLE")];
        let mut data = block(&rows, true);
        let n = data.len();
        data[n - 4] ^= 0xff; // the checksum
        let file = table(data, true);
        let out = text_of(&file);
        assert!(out.contains("checksum"), "{out}");
    }

    #[test]
    fn a_snappy_compressed_table_block_is_read() {
        let rows: Vec<(&[u8], &[u8])> = vec![
            (b"user:1", b"RGX-SNAPPY-TABLE"),
            (b"user:2", b"outro valor"),
        ];
        let file = table(block(&rows, true), true);
        let out = text_of(&file);
        assert!(out.contains("RGX-SNAPPY-TABLE"), "{out}");
        assert!(out.contains("outro valor"), "{out}");
    }

    #[test]
    fn table_footer_reads_index_after_nonempty_metaindex() {
        let data_block = block(&[(b"meta-k", b"VAL-AFTER-META")], false);
        let data_size = data_block.len() - 5;
        let meta_block = block(&[(b"filter.bloom", b"ignored")], false);
        let meta_off = data_block.len();
        let meta_size = meta_block.len() - 5;

        let mut file = data_block;
        file.extend_from_slice(&meta_block);

        let mut handle_bytes = Vec::new();
        varint64(&mut handle_bytes, 0);
        varint64(&mut handle_bytes, data_size as u64);
        let index_off = file.len();
        file.extend(block(&[(b"meta-k", &handle_bytes)], false));
        let index_size = (file.len() - 5) - index_off;

        let mut footer = Vec::new();
        varint64(&mut footer, meta_off as u64);
        varint64(&mut footer, meta_size as u64);
        varint64(&mut footer, index_off as u64);
        varint64(&mut footer, index_size as u64);
        while footer.len() < 40 {
            footer.push(0);
        }
        footer.extend_from_slice(&TABLE_MAGIC.to_le_bytes());
        file.extend_from_slice(&footer);

        let out = text_of(&file);
        assert!(out.contains("VAL-AFTER-META"), "{out}");
    }

    #[test]
    fn a_file_that_is_neither_shape_is_declined() {
        let Err(err) = LevelDb.extract(b"random bytes that are not a store", "x.ldb") else {
            panic!("expected a decline");
        };
        assert!(err.is_decline(), "got: {err}");
    }

    mod fuzz {
        use super::*;

        #[test]
        fn never_panics_on_arbitrary_bytes() {
            let rows: Vec<(&[u8], &[u8])> = vec![(b"k", b"v"), (b"kk", b"vv")];
            let corpus = vec![
                ("log", record(1, &batch(1, &rows, &[b"gone"]))),
                ("table", table(block(&rows, false), false)),
                ("table-snappy", table(block(&rows, true), true)),
                ("empty", Vec::new()),
                ("magic-only", TABLE_MAGIC.to_le_bytes().to_vec()),
            ];
            rgx_core::fuzzkit::assert_never_panics(corpus, 2000, "leveldb", |data| {
                let _ = LevelDb.extract(data, "fuzz.ldb");
            });
        }
    }
}
