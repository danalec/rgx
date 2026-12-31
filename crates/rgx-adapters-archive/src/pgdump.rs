// SPDX-License-Identifier: AGPL-3.0-only
//
// The framing and the metadata below were learned from PostgreSQL's own
// `pg_dump` implementation, which is the description of the format that
// exists; the code here is rgx's own. The provenance is recorded in
// `NOTICE`.

//! PostgreSQL custom dump (`pg_dump -Fc`, magic `PGDMP`, `FORMAT_CUSTOM = 1`) reader.
//!
//! Follows `pg_backup_archiver.c` / `pg_backup_custom.c`: sign-magnitude LE integers,
//! version-gated TOC entries (`1.0`..=`1.16`), and zero-terminated length-prefixed data chunks.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::compress::{ZlibDecoder, ZstdDecoder};
use rgx_core::{Adapter, Outcome, Result, bail, decline};

use crate::lz4::Lz4Decoder;

const MAGIC: &[u8; 5] = b"PGDMP";

/// `ArchiveFormat::archCustom` (`1`); directory (`5`) and tar (`3`) share `PGDMP` magic.
const FORMAT_CUSTOM: u8 = 1;

/// Block types, from `pg_backup_archiver.h`.
const BLK_DATA: u8 = 1;
const BLK_BLOBS: u8 = 3;

const COMPRESSION_NONE: u8 = 0;
const COMPRESSION_GZIP: u8 = 1;
const COMPRESSION_LZ4: u8 = 2;
const COMPRESSION_ZSTD: u8 = 3;

/// Per-table decompressed byte ceiling (256 MiB).
const MAX_BLOCK_BYTES: u64 = 256 << 20;

/// How many bytes the whole listing may emit.
const MAX_TOTAL_BYTES: u64 = 512 << 20;

/// `MAKE_ARCHIVE_VERSION(major, minor, 0)`.
const fn version(major: u32, minor: u32) -> u32 {
    (major * 256 + minor) * 256
}

const V1_0: u32 = version(1, 0);
const V1_2: u32 = version(1, 2);
const V1_3: u32 = version(1, 3);
const V1_4: u32 = version(1, 4);
const V1_5: u32 = version(1, 5);
const V1_6: u32 = version(1, 6);
const V1_7: u32 = version(1, 7);
const V1_8: u32 = version(1, 8);
const V1_9: u32 = version(1, 9);
const V1_10: u32 = version(1, 10);
const V1_11: u32 = version(1, 11);
const V1_14: u32 = version(1, 14);
const V1_15: u32 = version(1, 15);
const V1_16: u32 = version(1, 16);

/// The newest archive this reader accepts: PostgreSQL's own `K_VERS_MAX`,
/// which is 1.16 with any revision.
const V_MAX: u32 = V1_16 + 255;

/// Read a PostgreSQL sign-magnitude integer (`sign: u8`, then `int_size` LE magnitude bytes).
fn int_at(d: &[u8], p: &mut usize, int_size: usize) -> Result<i64> {
    let sign = *d
        .get(*p)
        .ok_or_else(|| rgx_core::anyhow!("pgdump: the archive ends inside a field"))?;
    *p += 1;
    let mut v: i64 = 0;
    for b in 0..int_size {
        let byte = *d
            .get(*p)
            .ok_or_else(|| rgx_core::anyhow!("pgdump: the archive ends inside a field"))?;
        *p += 1;
        v |= (byte as i64) << (b * 8);
    }
    Ok(if sign != 0 { v.wrapping_neg() } else { v })
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
    int_size: usize,
    off_size: usize,
}

impl<'a> Reader<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self {
            d,
            p: 0,
            int_size: 4,
            off_size: 8,
        }
    }

    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .d
            .get(self.p)
            .ok_or_else(|| rgx_core::anyhow!("pgdump: the archive ends inside a field"))?;
        self.p += 1;
        Ok(b)
    }

    fn int(&mut self) -> Result<i64> {
        int_at(self.d, &mut self.p, self.int_size)
    }

    /// A string: its length as an integer, then the bytes. A negative
    /// length is a null string, which is how the dependency list ends.
    fn string(&mut self) -> Result<Option<&'a [u8]>> {
        let n = self.int()?;
        if n < 0 {
            return Ok(None);
        }
        let n = n as usize;
        let end = self
            .p
            .checked_add(n)
            .ok_or_else(|| rgx_core::anyhow!("pgdump: a string length overflows the archive"))?;
        if end > self.d.len() {
            bail!("pgdump: a string runs past the end of the archive");
        }
        let s = &self.d[self.p..end];
        self.p = end;
        Ok(Some(s))
    }

    /// A file offset: a state byte, then `off_size` little-endian bytes.
    fn offset(&mut self) -> Result<(u8, u64)> {
        let state = self.byte()?;
        let mut v: u64 = 0;
        for b in 0..self.off_size {
            let byte = self.byte()?;
            if b < 8 {
                v |= (byte as u64) << (b * 8);
            } else if byte != 0 {
                bail!("pgdump: a file offset in the archive is too large");
            }
        }
        Ok((state, v))
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

struct Header {
    version: u32,
    compression: u8,
    dbname: Option<String>,
    server: Option<String>,
    dumper: Option<String>,
}

fn read_header(r: &mut Reader) -> Result<Header> {
    if r.d.len() < MAGIC.len() || &r.d[..MAGIC.len()] != MAGIC {
        decline!("not a pg_dump archive (no PGDMP magic)");
    }
    r.p = MAGIC.len();
    let major = r.byte()? as u32;
    let minor = r.byte()? as u32;
    // The revision byte only exists from 1.1 on; before that it was implied.
    let revision = if major > 1 || (major == 1 && minor > 0) {
        r.byte()? as u32
    } else {
        0
    };
    let version = version(major, minor) + revision;
    if !(V1_0..=V_MAX).contains(&version) {
        bail!("pgdump: archive version {major}.{minor}.{revision} is not one this reader knows");
    }
    r.int_size = r.byte()? as usize;
    if r.int_size == 0 || r.int_size > 8 {
        bail!(
            "pgdump: an integer width of {} bytes is not representable",
            r.int_size
        );
    }
    // The offset width arrived in 1.7; before that an offset was an
    // integer, so the two widths were the same number.
    r.off_size = if version >= V1_7 {
        r.byte()? as usize
    } else {
        r.int_size
    };
    if r.off_size == 0 {
        bail!("pgdump: the archive declares a zero-byte file offset");
    }
    let format = r.byte()?;
    if format != FORMAT_CUSTOM {
        decline!("pgdump: the archive names format {format}, not the custom format");
    }
    // From 1.15 the header names the compression algorithm; before that it
    // carried a level, and a non-zero level meant gzip.
    let compression = if version >= V1_15 {
        r.byte()?
    } else if version >= V1_2 {
        let level = if version < V1_4 {
            r.byte()? as i64
        } else {
            r.int()?
        };
        if level != 0 {
            COMPRESSION_GZIP
        } else {
            COMPRESSION_NONE
        }
    } else {
        COMPRESSION_GZIP
    };
    if version >= V1_4 {
        // Skip 7-integer creation timestamp.
        for _ in 0..7 {
            r.int()?;
        }
    }
    let dbname = if version >= V1_4 {
        r.string()?.map(text)
    } else {
        None
    };
    let (server, dumper) = if version >= V1_10 {
        (r.string()?.map(text), r.string()?.map(text))
    } else {
        (None, None)
    };
    Ok(Header {
        version,
        compression,
        dbname,
        server,
        dumper,
    })
}

struct Toc {
    dump_id: i64,
    tag: String,
    desc: String,
    defn: Option<String>,
    copy_stmt: Option<String>,
    namespace: Option<String>,
}

fn read_toc(r: &mut Reader, version: u32) -> Result<Vec<Toc>> {
    let count = r.int()?;
    if !(0..=1_000_000).contains(&count) {
        bail!("pgdump: the table of contents claims {count} entries");
    }
    let mut out = Vec::new();
    for _ in 0..count {
        let dump_id = r.int()?;
        let _had_dumper = r.int()?;
        if version >= V1_8 {
            r.string()?; // the catalog's table oid
        }
        r.string()?; // the object's oid
        let tag = r.string()?.map(text).unwrap_or_default();
        let desc = r.string()?.map(text).unwrap_or_default();
        if version >= V1_11 {
            r.int()?; // the section
        }
        let defn = r.string()?.map(text);
        r.string()?; // the drop statement
        let copy_stmt = if version >= V1_3 {
            r.string()?.map(text)
        } else {
            None
        };
        let namespace = if version >= V1_6 {
            r.string()?.map(text)
        } else {
            None
        };
        if version >= V1_10 {
            r.string()?; // the tablespace
        }
        if version >= V1_14 {
            r.string()?; // the table access method
        }
        if version >= V1_16 {
            r.int()?; // the relation kind
        }
        r.string()?; // the owner
        if version >= V1_9 {
            r.string()?; // the with-oids marker
        }
        if version >= V1_5 {
            // The dependency list, terminated by a null string.
            while r.string()?.is_some() {}
        }
        r.offset()?; // where the data block is
        if version < V1_7 {
            r.int()?; // the data size, before the offsets existed
        }
        out.push(Toc {
            dump_id,
            tag,
            desc,
            defn,
            copy_stmt,
            namespace,
        });
    }
    Ok(out)
}

struct Block {
    kind: u8,
    dump_id: i64,
    chunks: Vec<(usize, usize)>,
    blobs: Vec<(i64, Vec<(usize, usize)>)>,
}

/// Read length-prefixed compressed chunks until a zero-length terminator.
fn read_chunks(d: &[u8], p: &mut usize, int_size: usize) -> Result<Vec<(usize, usize)>> {
    let mut chunks = Vec::new();
    loop {
        let len = int_at(d, p, int_size)?;
        if len == 0 {
            return Ok(chunks);
        }
        if len < 0 {
            bail!("pgdump: a chunk claims a negative length");
        }
        let len = len as usize;
        let end = p
            .checked_add(len)
            .ok_or_else(|| rgx_core::anyhow!("pgdump: a chunk length overflows the archive"))?;
        if end > d.len() {
            bail!("pgdump: a chunk runs past the end of the archive");
        }
        chunks.push((*p, end));
        *p = end;
    }
}

fn read_blocks(d: &[u8], mut p: usize, int_size: usize) -> Result<Vec<Block>> {
    let mut blocks = Vec::new();
    while p < d.len() {
        let kind = d[p];
        p += 1;
        let dump_id = int_at(d, &mut p, int_size)?;
        match kind {
            BLK_DATA => {
                let chunks = read_chunks(d, &mut p, int_size)?;
                blocks.push(Block {
                    kind,
                    dump_id,
                    chunks,
                    blobs: Vec::new(),
                });
            }
            BLK_BLOBS => {
                // A blob block is a run of large objects, each with its own
                // compressed payload, and a zero oid ends the run.
                let mut blobs = Vec::new();
                loop {
                    let oid = int_at(d, &mut p, int_size)?;
                    if oid == 0 {
                        break;
                    }
                    let chunks = read_chunks(d, &mut p, int_size)?;
                    blobs.push((oid, chunks));
                }
                blocks.push(Block {
                    kind,
                    dump_id,
                    chunks: Vec::new(),
                    blobs,
                });
            }
            other => bail!("pgdump: unknown data block type {other}"),
        }
    }
    Ok(blocks)
}

/// Decompress a block payload (none, RFC 1950 zlib, LZ4, or Zstd), returning `(bytes, capped)`.
fn decompress(header: &Header, comp: &[u8], block_cap: u64) -> Result<(Vec<u8>, bool)> {
    match header.compression {
        COMPRESSION_NONE => Ok((comp.to_vec(), false)),
        COMPRESSION_GZIP => {
            // PostgreSQL `compress_gzip.c` uses RFC 1950 zlib framing inside custom dumps.
            let (bounded, _consumed) = ZlibDecoder::new()
                .decode_bounded_with_consumed(comp, block_cap)
                .map_err(|e| rgx_core::anyhow!("pgdump: the zlib stream does not decode: {e}"))?;
            Ok((bounded.bytes, bounded.capped))
        }
        COMPRESSION_LZ4 => {
            let bounded = Lz4Decoder::new()
                .decode_bounded(comp, block_cap)
                .map_err(|e| rgx_core::anyhow!("pgdump: the lz4 frame does not decode: {e}"))?;
            Ok((bounded.bytes, bounded.capped))
        }
        COMPRESSION_ZSTD => {
            let bounded = ZstdDecoder::new()
                .decode_bounded(comp, block_cap)
                .map_err(|e| rgx_core::anyhow!("pgdump: the zstd frame does not decode: {e}"))?;
            Ok((bounded.bytes, bounded.capped))
        }
        other => bail!("pgdump: compression algorithm {other} is not one this reader has"),
    }
}

fn count_rows(payload: &[u8]) -> usize {
    let mut rows = 0usize;
    for line in payload.split(|b| *b == b'\n') {
        if line.is_empty() || line == b"\\." {
            continue;
        }
        rows += 1;
    }
    rows
}

/// Emit large-object text lines, or a byte-size summary when binary.
fn emit_blob(out: &mut String, oid: i64, payload: &[u8]) {
    let is_text = payload
        .iter()
        .all(|b| *b == b'\n' || *b == b'\t' || (*b >= 0x20 && *b < 0x7f));
    if is_text {
        let _ = writeln!(out, "large object {oid}");
        let text = String::from_utf8_lossy(payload);
        for line in text.lines() {
            let _ = writeln!(out, "{line}");
        }
    } else {
        let _ = writeln!(out, "large object {oid}: {} bytes", payload.len());
    }
}

pub struct PgDump;
impl Adapter for PgDump {
    fn name(&self) -> &'static str {
        "pgdump"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["dump", "pgdump"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut collected = String::new();
        pgdump_extract_with(data, false, &mut |out| {
            if let Outcome::Text(bytes) = out {
                collected.push_str(&String::from_utf8_lossy(&bytes));
            }
            true
        })?;
        Ok(Outcome::Text(collected.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        pgdump_extract_with(data, true, on_outcome)
    }
}

fn pgdump_extract_with(
    data: &[u8],
    stream_mode: bool,
    on_outcome: &mut dyn FnMut(Outcome) -> bool,
) -> Result<()> {
    let mut r = Reader::new(data);
    let header = read_header(&mut r)?;
    let toc = read_toc(&mut r, header.version)?;
    let blocks = read_blocks(data, r.p, r.int_size)?;

    let depth_cap = crate::budget::budget_for_depth(rgx_core::current_depth()).bytes;
    let total_cap = MAX_TOTAL_BYTES.min(depth_cap.saturating_mul(8).max(depth_cap));
    let block_cap = MAX_BLOCK_BYTES.min(total_cap);

    let mut head = String::new();
    let _ = writeln!(
        head,
        "pgdump custom archive {}.{}",
        header.version >> 16,
        header.version >> 8 & 255
    );
    if let Some(db) = &header.dbname {
        let _ = writeln!(head, "database: {db}");
    }
    if let Some(server) = &header.server {
        let _ = writeln!(head, "server: {server}");
    }
    if let Some(dumper) = &header.dumper {
        let _ = writeln!(head, "dumper: {dumper}");
    }
    let _ = writeln!(
        head,
        "compression: {}",
        match header.compression {
            COMPRESSION_NONE => "none",
            COMPRESSION_GZIP => "gzip",
            COMPRESSION_LZ4 => "lz4",
            COMPRESSION_ZSTD => "zstd",
            other => {
                let _ = writeln!(
                    head,
                    "compression algorithm {other} is not one this reader has"
                );
                let _ = on_outcome(Outcome::Text(head.into_bytes()));
                return Ok(());
            }
        }
    );
    let _ = writeln!(head, "entries: {}", toc.len());
    if stream_mode && !on_outcome(Outcome::Text(core::mem::take(&mut head).into_bytes())) {
        return Ok(());
    }

    let mut blocks_by_id: BTreeMap<i64, Vec<&Block>> = BTreeMap::new();
    for b in &blocks {
        blocks_by_id.entry(b.dump_id).or_default().push(b);
    }

    let mut tables = 0usize;
    let mut rows = 0usize;
    let mut body = String::new();
    let mut emitted_bytes = 0usize;

    'entries: for entry in &toc {
        let cur_len = if stream_mode {
            emitted_bytes
        } else {
            body.len()
        };
        if cur_len > total_cap as usize {
            break;
        }
        let mut chunk = if stream_mode {
            String::new()
        } else {
            core::mem::take(&mut body)
        };
        let name = match &entry.namespace {
            Some(ns) if !ns.is_empty() => format!("{ns}.{}", entry.tag),
            _ => entry.tag.clone(),
        };
        let block = blocks_by_id
            .get(&entry.dump_id)
            .and_then(|same| same.first().copied());
        if let Some(defn) = &entry.defn {
            let defn = defn.trim_end_matches('\n');
            if !defn.trim().is_empty() {
                let _ = writeln!(chunk, "-- {name} ({})", entry.desc);
                let _ = writeln!(chunk, "{defn}");
                let _ = writeln!(chunk);
            }
        }
        if let Some(block) = block {
            if block.kind == BLK_BLOBS {
                let _ = writeln!(chunk, "-- {name} ({})", entry.desc);
                for (oid, chunks) in &block.blobs {
                    let mut comp = Vec::new();
                    for (s, e) in chunks {
                        comp.extend_from_slice(&data[*s..*e]);
                    }
                    let (payload, _capped) = decompress(&header, &comp, block_cap)?;
                    emit_blob(&mut chunk, *oid, &payload);
                    let total_so_far = if stream_mode {
                        emitted_bytes + chunk.len()
                    } else {
                        chunk.len()
                    };
                    if total_so_far > total_cap as usize {
                        if !stream_mode {
                            body = chunk;
                        }
                        break 'entries;
                    }
                }
                let _ = writeln!(chunk);
            } else if block.kind == BLK_DATA {
                tables += 1;
                let mut comp = Vec::new();
                for (s, e) in &block.chunks {
                    comp.extend_from_slice(&data[*s..*e]);
                }
                let (payload, capped) = decompress(&header, &comp, block_cap)?;
                if !stream_mode {
                    rows += count_rows(&payload);
                }
                let _ = writeln!(chunk, "-- {name} ({})", entry.desc);
                if let Some(copy) = &entry.copy_stmt {
                    let copy = copy.trim_end_matches('\n');
                    if !copy.trim().is_empty() {
                        let _ = writeln!(chunk, "{copy}");
                    }
                }
                if capped {
                    let _ = writeln!(chunk, "-- (truncated at {block_cap} bytes)");
                }
                let text = String::from_utf8_lossy(&payload);
                for line in text.lines() {
                    let _ = writeln!(chunk, "{line}");
                }
                let _ = writeln!(chunk);
            }
        }
        if stream_mode {
            if !chunk.is_empty() {
                emitted_bytes += chunk.len();
                if !on_outcome(Outcome::Text(chunk.into_bytes())) {
                    return Ok(());
                }
            }
        } else {
            body = chunk;
        }
    }

    if !stream_mode {
        let _ = writeln!(head, "tables: {tables}");
        let _ = writeln!(head, "rows: {rows}");
        let _ = writeln!(head);
        head.push_str(&body);
        if head.len() > total_cap as usize {
            head.truncate(head.floor_char_boundary(total_cap as usize));
            let _ = writeln!(head, "-- (listing truncated at {total_cap} bytes)");
        }
        let _ = on_outcome(Outcome::Text(head.into_bytes()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn text_of(out: Outcome) -> String {
        match out {
            Outcome::Text(t) => String::from_utf8_lossy(&t).into_owned(),
            _ => panic!("expected Text"),
        }
    }

    fn hand_made(entries: &[(&str, &str)], rows: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(MAGIC);
        d.push(1); // major
        d.push(15); // minor
        d.push(0); // revision
        d.push(4); // int size
        d.push(8); // offset size
        d.push(FORMAT_CUSTOM);
        d.push(COMPRESSION_NONE);
        for v in [0i64, 0, 0, 1, 9, 126, 0] {
            d.push(0); // sign
            d.extend_from_slice(&(v as u32).to_le_bytes());
        }
        for s in ["db", "16.15", "16.15"] {
            d.push(0);
            d.extend_from_slice(&(s.len() as u32).to_le_bytes());
            d.extend_from_slice(s.as_bytes());
        }
        d.push(0);
        d.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (i, (tag, _)) in entries.iter().enumerate() {
            d.push(0);
            d.extend_from_slice(&((i as u32) + 1).to_le_bytes()); // dump id
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // had dumper
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // table oid
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // oid
            d.push(0);
            d.extend_from_slice(&(tag.len() as u32).to_le_bytes());
            d.extend_from_slice(tag.as_bytes());
            d.push(0);
            d.extend_from_slice(&8u32.to_le_bytes()); // desc
            d.extend_from_slice(b"TABLE   ");
            d.push(0);
            d.extend_from_slice(&1u32.to_le_bytes()); // section
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // defn
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // drop stmt
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // copy stmt
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // namespace
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // tablespace
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // tableam
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // owner
            d.push(0);
            d.extend_from_slice(&0u32.to_le_bytes()); // with oids
            d.push(1); // a null string ends the dependency list
            d.extend_from_slice(&1u32.to_le_bytes());
            d.push(3); // offset state: no data
            d.extend_from_slice(&0u64.to_le_bytes());
        }
        d.push(BLK_DATA);
        d.push(0);
        d.extend_from_slice(&1u32.to_le_bytes()); // dump id
        d.push(0);
        d.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        d.extend_from_slice(rows);
        d.push(0);
        d.extend_from_slice(&0u32.to_le_bytes());
        d
    }

    #[test]
    fn a_file_without_the_magic_is_declined() {
        let e = PgDump.extract(b"SQLite format 3\0", "x.dump");
        assert!(e.is_err(), "a file that is not a dump must be declined");
    }

    #[test]
    fn the_directory_formats_toc_is_declined_by_name() {
        let mut d = Vec::new();
        d.extend_from_slice(MAGIC);
        d.extend_from_slice(&[1, 15, 0, 4, 8, 3]);
        let e = PgDump.extract(&d, "toc.dat");
        assert!(e.is_err(), "the directory format must be declined");
    }

    #[test]
    fn a_hand_made_archive_is_walked() {
        crate::budget::testing::locked(|| {
            let d = hand_made(&[("clientes", "")], b"1\tAna\n2\tBruno\n");
            let out = text_of(PgDump.extract(&d, "x.dump").expect("dump"));
            assert!(out.contains("pgdump custom archive 1.15"), "{out}");
            assert!(out.contains("database: db"), "{out}");
            assert!(out.contains("1\tAna"), "{out}");
            assert!(out.contains("tables: 1"), "{out}");
            assert!(out.contains("rows: 2"), "{out}");
        })
    }

    const FIXTURES: &[(&str, &[u8])] = &[
        (
            "pgdump_gzip.dump",
            include_bytes!("../testdata/pgdump_gzip.dump"),
        ),
        (
            "pgdump_gzip9.dump",
            include_bytes!("../testdata/pgdump_gzip9.dump"),
        ),
        (
            "pgdump_lz4.dump",
            include_bytes!("../testdata/pgdump_lz4.dump"),
        ),
        (
            "pgdump_zstd.dump",
            include_bytes!("../testdata/pgdump_zstd.dump"),
        ),
        (
            "pgdump_none.dump",
            include_bytes!("../testdata/pgdump_none.dump"),
        ),
    ];

    #[test]
    fn every_compression_algorithm_decodes_to_the_rows_pg_restore_prints() {
        crate::budget::testing::locked(|| {
            let expected = include_bytes!("../testdata/pgdump_expected.txt");
            // The expected file is two COPY blocks separated by a blank line.
            let expected = String::from_utf8_lossy(expected);
            let blocks: Vec<&str> = expected
                .split("\n\n")
                .map(|b| b.trim_end_matches('\n'))
                .filter(|b| !b.is_empty())
                .collect();
            assert_eq!(blocks.len(), 2, "the oracle holds two COPY blocks");

            for (name, dump) in FIXTURES {
                let out = text_of(PgDump.extract(dump, name).expect("dump"));
                for block in &blocks {
                    assert!(
                        out.contains(block),
                        "{name} did not carry the rows pg_restore prints:\n{out}"
                    );
                }
                assert!(out.contains("tables: 2"), "{name}: {out}");
                assert!(out.contains("rows: 5"), "{name}: {out}");
                assert!(out.contains("database: rgxtest"), "{name}: {out}");
                assert!(out.contains("server: 16.15"), "{name}: {out}");
            }
        })
    }

    #[test]
    fn the_schema_of_the_archive_comes_through() {
        crate::budget::testing::locked(|| {
            let dump = include_bytes!("../testdata/pgdump_gzip.dump");
            let out = text_of(PgDump.extract(dump, "x.dump").expect("dump"));
            assert!(out.contains("CREATE TABLE public.clientes"), "{out}");
            assert!(out.contains("CREATE INDEX clientes_nome"), "{out}");
            assert!(out.contains("ALTER TABLE ONLY public.clientes"), "{out}");
        })
    }

    #[test]
    fn a_truncated_archive_is_refused_rather_than_half_read() {
        let dump = include_bytes!("../testdata/pgdump_gzip.dump");
        for cut in [5usize, 20, 100, 2000, 4000] {
            let e = PgDump.extract(&dump[..cut.min(dump.len())], "x.dump");
            assert!(e.is_err(), "a cut archive at {cut} must not decode");
        }
    }

    #[test]
    fn the_reader_never_panics_on_a_mutated_archive() {
        rgx_core::fuzzkit::assert_never_panics(
            vec![
                (
                    "gzip",
                    include_bytes!("../testdata/pgdump_gzip.dump").to_vec(),
                ),
                (
                    "lz4",
                    include_bytes!("../testdata/pgdump_lz4.dump").to_vec(),
                ),
                (
                    "zstd",
                    include_bytes!("../testdata/pgdump_zstd.dump").to_vec(),
                ),
            ],
            200,
            "pgdump",
            |d| {
                // The closure runs on fuzzkit's worker thread, so the lock is taken here.
                crate::budget::testing::locked(|| {
                    let _ = PgDump.extract(d, "x.dump");
                });
            },
        );
    }

    #[test]
    fn extract_stream_halts_after_first_chunk() {
        crate::budget::testing::locked(|| {
            let dump = include_bytes!("../testdata/pgdump_gzip.dump");
            let mut all_chunks = 0usize;
            PgDump
                .extract_stream(dump, "x.dump", &mut |_| {
                    all_chunks += 1;
                    true
                })
                .expect("full stream");
            assert!(all_chunks > 1);

            let mut early_chunks = 0usize;
            PgDump
                .extract_stream(dump, "x.dump", &mut |_| {
                    early_chunks += 1;
                    false
                })
                .expect("early stream");
            assert_eq!(early_chunks, 1);
        })
    }
}
