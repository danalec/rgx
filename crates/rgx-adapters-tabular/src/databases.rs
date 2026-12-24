// SPDX-License-Identifier: AGPL-3.0-only
//
// The RDB constants and the LZF decompressor below were learned from Redis's
// and liblzf's own implementations, which are the descriptions of those
// formats that exist; the code here is rgx's own. The provenance is recorded
// in `NOTICE`.

//! Binary database adapters: MongoDB BSON, Redis RDB, dBase/DBF, and Visual FoxPro.

#[cfg(any(
    feature = "bson",
    feature = "dbf",
    feature = "foxpro",
    feature = "redis-rdb"
))]
use alloc::string::String;
#[cfg(any(feature = "dbf", feature = "foxpro", feature = "redis-rdb"))]
use alloc::string::ToString;
#[cfg(any(feature = "dbf", feature = "foxpro", feature = "redis-rdb"))]
use alloc::vec::Vec;
#[cfg(any(
    feature = "bson",
    feature = "dbf",
    feature = "foxpro",
    feature = "redis-rdb"
))]
use core::fmt::Write as _;

#[cfg(any(feature = "bson", feature = "foxpro", feature = "redis-rdb"))]
use rgx_core::Adapter;
#[cfg(any(feature = "dbf", feature = "foxpro"))]
use rgx_core::Field;
#[cfg(any(feature = "bson", feature = "foxpro", feature = "redis-rdb"))]
use rgx_core::Outcome;
#[cfg(any(
    feature = "bson",
    feature = "dbf",
    feature = "foxpro",
    feature = "redis-rdb"
))]
use rgx_core::Result;
#[cfg(any(feature = "dbf", feature = "foxpro", feature = "redis-rdb"))]
use rgx_core::bail;
#[cfg(any(
    feature = "bson",
    feature = "dbf",
    feature = "foxpro",
    feature = "redis-rdb"
))]
use rgx_core::decline;

// MongoDB BSON

#[cfg(feature = "bson")]
const BSON_DOUBLE: u8 = 0x01;
#[cfg(feature = "bson")]
const BSON_STRING: u8 = 0x02;
#[cfg(feature = "bson")]
const BSON_DOC: u8 = 0x03;
#[cfg(feature = "bson")]
const BSON_ARRAY: u8 = 0x04;
#[cfg(feature = "bson")]
const BSON_BINARY: u8 = 0x05;
#[cfg(feature = "bson")]
const BSON_UNDEFINED: u8 = 0x06;
#[cfg(feature = "bson")]
const BSON_OBJECTID: u8 = 0x07;
#[cfg(feature = "bson")]
const BSON_BOOL: u8 = 0x08;
#[cfg(feature = "bson")]
const BSON_DATETIME: u8 = 0x09;
#[cfg(feature = "bson")]
const BSON_NULL: u8 = 0x0A;
#[cfg(feature = "bson")]
const BSON_REGEX: u8 = 0x0B;
#[cfg(feature = "bson")]
const BSON_DBPOINTER: u8 = 0x0C;
#[cfg(feature = "bson")]
const BSON_JAVASCRIPT: u8 = 0x0D;
#[cfg(feature = "bson")]
const BSON_SYMBOL: u8 = 0x0E;
#[cfg(feature = "bson")]
const BSON_SCOPE: u8 = 0x0F;
#[cfg(feature = "bson")]
const BSON_INT32: u8 = 0x10;
#[cfg(feature = "bson")]
const BSON_TIMESTAMP: u8 = 0x11;
#[cfg(feature = "bson")]
const BSON_INT64: u8 = 0x12;
#[cfg(feature = "bson")]
const BSON_DECIMAL128: u8 = 0x13;
#[cfg(feature = "bson")]
const BSON_MIN_KEY: u8 = 0xFF;
#[cfg(feature = "bson")]
const BSON_MAX_KEY: u8 = 0x7F;

#[cfg(feature = "bson")]
fn bson_kind(t: u8) -> &'static str {
    match t {
        BSON_DOUBLE => "double",
        BSON_STRING => "string",
        BSON_DOC => "document",
        BSON_ARRAY => "array",
        BSON_BINARY => "binary",
        BSON_UNDEFINED => "undefined",
        BSON_OBJECTID => "objectid",
        BSON_BOOL => "bool",
        BSON_DATETIME => "date",
        BSON_NULL => "null",
        BSON_REGEX => "regex",
        BSON_DBPOINTER => "dbpointer",
        BSON_JAVASCRIPT => "javascript",
        BSON_SYMBOL => "symbol",
        BSON_SCOPE => "code-with-scope",
        BSON_INT32 => "int32",
        BSON_TIMESTAMP => "timestamp",
        BSON_INT64 => "int64",
        BSON_DECIMAL128 => "decimal128",
        BSON_MIN_KEY => "minkey",
        BSON_MAX_KEY => "maxkey",
        _ => "unknown",
    }
}

#[cfg(feature = "bson")]
use rgx_core::text_util::le32;

#[cfg(feature = "bson")]
fn cstring(d: &[u8], p: usize) -> Option<(String, usize)> {
    let end = p + d[p..].iter().position(|b| *b == 0)?;
    Some((String::from_utf8_lossy(&d[p..end]).into_owned(), end + 1))
}

/// Format a value as a single escaped, length-capped printable line.
#[cfg(any(feature = "bson", feature = "redis-rdb"))]
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(160) + 4);
    for (i, c) in s.chars().enumerate() {
        if i >= 160 {
            out.push_str("...");
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(feature = "bson")]
pub struct Bson;
#[cfg(feature = "bson")]
impl Adapter for Bson {
    fn name(&self) -> &'static str {
        "bson"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["bson"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut out = String::new();
        let mut p = 0usize;
        let mut docs = 0usize;
        while p + 5 <= data.len() {
            let size = le32(data, p).unwrap_or(0) as usize;
            if size < 5 || p + size > data.len() {
                break;
            }
            docs += 1;
            let end = p + size - 1;
            document(data, p + 4, end, "", 0, &mut out)?;
            p += size;
        }
        if docs == 0 {
            decline!("no BSON document (every candidate length runs past the file)");
        }
        let _ = writeln!(out, "documents: {docs}");
        Ok(Outcome::Text(out.into_bytes()))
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

#[cfg(feature = "bson")]
const MAX_BSON_OUT: usize = 64 << 20;

/// Walk one BSON document's elements up to `end`.
#[cfg(feature = "bson")]
fn document(
    d: &[u8],
    mut p: usize,
    end: usize,
    prefix: &str,
    depth: usize,
    out: &mut String,
) -> Result<()> {
    if depth > 24 || out.len() >= MAX_BSON_OUT {
        return Ok(());
    }
    while p < end {
        let ty = d[p];
        if ty == 0 {
            return Ok(());
        }
        p += 1;
        let Some((name, next)) = cstring(d, p) else {
            return Ok(());
        };
        p = next;
        let path = if prefix.is_empty() {
            name
        } else {
            alloc::format!("{prefix}.{name}")
        };
        match ty {
            BSON_STRING | BSON_SYMBOL | BSON_JAVASCRIPT => {
                let Some(len) = le32(d, p) else { return Ok(()) };
                let start = p + 4;
                let stop = (start + len as usize).min(d.len());
                let text = String::from_utf8_lossy(d.get(start..stop).unwrap_or_default());
                // Declared BSON string length includes its trailing NUL.
                let _ = writeln!(
                    out,
                    "{path}: {} {}",
                    bson_kind(ty),
                    quote(text.trim_end_matches('\0'))
                );
                p = stop;
            }
            BSON_DOC => {
                let Some(len) = le32(d, p) else { return Ok(()) };
                if len < 5 || p + len as usize > d.len() {
                    return Ok(());
                }
                let _ = writeln!(out, "{path}: document");
                document(d, p + 4, p + len as usize - 1, &path, depth + 1, out)?;
                p += len as usize;
            }
            BSON_ARRAY => {
                let Some(len) = le32(d, p) else { return Ok(()) };
                if len < 5 || p + len as usize > d.len() {
                    return Ok(());
                }
                let _ = writeln!(out, "{path}: array");
                document(d, p + 4, p + len as usize - 1, &path, depth + 1, out)?;
                p += len as usize;
            }
            BSON_BINARY => {
                let Some(len) = le32(d, p) else { return Ok(()) };
                let subtype = d.get(p + 4).copied().unwrap_or(0);
                let stop = (p + 5 + len as usize).min(d.len());
                // 0x02 is the only subtype whose bytes are guaranteed text.
                if subtype == 0x02 {
                    let text = String::from_utf8_lossy(d.get(p + 5..stop).unwrap_or_default());
                    let _ = write!(out, "{path}: binary/utf8 {text}");
                } else {
                    let _ = writeln!(out, "{path}: binary/{len} bytes");
                }
                p = stop;
            }
            BSON_OBJECTID => {
                if let Some(bytes) = d.get(p..p + 12) {
                    let mut hex = String::with_capacity(24);
                    for b in bytes {
                        let _ = write!(hex, "{b:02x}");
                    }
                    let _ = writeln!(out, "{path}: objectid {hex}");
                }
                p += 12;
            }
            BSON_REGEX => {
                let Some((pattern, q)) = cstring(d, p) else {
                    return Ok(());
                };
                let Some((flags, _)) = cstring(d, q) else {
                    return Ok(());
                };
                let _ = writeln!(out, "{path}: regex /{pattern}/{flags}");
                p = q;
                if d[p - 1..].is_empty() {
                    return Ok(());
                }
                while p < d.len() && d[p] != 0 {
                    p += 1;
                }
                p += 1;
            }
            BSON_DBPOINTER => {
                let len = le32(d, p).unwrap_or(0) as usize;
                let start = p + 4;
                let Some(stop) = start.checked_add(len) else {
                    return Ok(());
                };
                let text = String::from_utf8_lossy(d.get(start..stop).unwrap_or_default());
                let _ = writeln!(out, "{path}: dbpointer {text}");
                p = match stop.checked_add(12) {
                    Some(next) => next,
                    None => return Ok(()),
                };
            }
            BSON_BOOL | BSON_NULL | BSON_UNDEFINED | BSON_MIN_KEY | BSON_MAX_KEY => {
                let v = if ty == BSON_BOOL {
                    d.get(p).map(|b| if *b == 0 { "false" } else { "true" })
                } else {
                    Some("null")
                };
                let _ = writeln!(out, "{path}: {}", v.unwrap_or("null"));
                p += 1;
            }
            BSON_INT32 => {
                let v = le32(d, p).map(|x| x as i64).unwrap_or(0);
                let _ = writeln!(out, "{path}: {} {v}", bson_kind(BSON_INT32));
                p += 4;
            }
            BSON_INT64 | BSON_DATETIME | BSON_TIMESTAMP => {
                let v = d
                    .get(p..p + 8)
                    .map(|b| i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
                let raw = d
                    .get(p..p + 8)
                    .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));
                match ty {
                    BSON_DATETIME => {
                        let ms = v.unwrap_or(0);
                        let _ = writeln!(out, "{path}: date {ms} ms since the epoch");
                    }
                    BSON_TIMESTAMP => {
                        let secs = (raw.unwrap_or(0) >> 32) as u32;
                        let inc = (raw.unwrap_or(0) & 0xFFFF_FFFF) as u32;
                        let _ = writeln!(out, "{path}: timestamp {inc}/{secs}");
                    }
                    _ => {
                        let _ = writeln!(out, "{path}: {} {}", bson_kind(ty), v.unwrap_or(0));
                    }
                }
                p += 8;
            }
            BSON_DOUBLE => {
                let bits = d
                    .get(p..p + 8)
                    .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
                    .unwrap_or(0);
                let _ = writeln!(out, "{path}: double {}", f64::from_bits(bits));
                p += 8;
            }
            BSON_DECIMAL128 => {
                // Decimal128: 16 bytes (sign/exponent + BCD significand).
                let bytes = d.get(p..p + 16).unwrap_or(&[0u8; 16]);
                let mut hex = String::with_capacity(32);
                for b in bytes {
                    let _ = write!(hex, "{b:02x}");
                }
                let _ = writeln!(out, "{path}: decimal128 {hex}");
                p += 16;
            }
            BSON_SCOPE => {
                let len = le32(d, p).unwrap_or(0);
                let _ = writeln!(out, "{path}: scope {len} bytes");
                p += len as usize;
            }
            _ => return Ok(()),
        }
        if p > d.len() {
            return Ok(());
        }
    }
    Ok(())
}

// Redis RDB (type constants and opcodes per Redis `src/rdb.h`).

#[cfg(feature = "redis-rdb")]
const RDB_STRING: u8 = 0;
#[cfg(feature = "redis-rdb")]
const RDB_LIST: u8 = 1;
#[cfg(feature = "redis-rdb")]
const RDB_SET: u8 = 2;
#[cfg(feature = "redis-rdb")]
const RDB_ZSET: u8 = 3;
#[cfg(feature = "redis-rdb")]
const RDB_HASH: u8 = 4;
#[cfg(feature = "redis-rdb")]
const RDB_ZSET_2: u8 = 5;
#[cfg(feature = "redis-rdb")]
const RDB_MODULE_PRE_GA: u8 = 6;
#[cfg(feature = "redis-rdb")]
const RDB_MODULE_2: u8 = 7;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_ZIPMAP: u8 = 9;
#[cfg(feature = "redis-rdb")]
const RDB_LIST_ZIPLIST: u8 = 10;
#[cfg(feature = "redis-rdb")]
const RDB_SET_INTSET: u8 = 11;
#[cfg(feature = "redis-rdb")]
const RDB_ZSET_ZIPLIST: u8 = 12;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_ZIPLIST: u8 = 13;
#[cfg(feature = "redis-rdb")]
const RDB_LIST_QUICKLIST: u8 = 14;
#[cfg(feature = "redis-rdb")]
const RDB_STREAM_LISTPACKS: u8 = 15;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_LISTPACK: u8 = 16;
#[cfg(feature = "redis-rdb")]
const RDB_ZSET_LISTPACK: u8 = 17;
#[cfg(feature = "redis-rdb")]
const RDB_LIST_QUICKLIST_2: u8 = 18;
#[cfg(feature = "redis-rdb")]
const RDB_STREAM_LISTPACKS_2: u8 = 19;
#[cfg(feature = "redis-rdb")]
const RDB_SET_LISTPACK: u8 = 20;
#[cfg(feature = "redis-rdb")]
const RDB_STREAM_LISTPACKS_3: u8 = 21;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_METADATA_PRE_GA: u8 = 22;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_LISTPACK_EX_PRE_GA: u8 = 23;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_METADATA: u8 = 24;
#[cfg(feature = "redis-rdb")]
const RDB_HASH_LISTPACK_EX: u8 = 25;
#[cfg(feature = "redis-rdb")]
const RDB_STREAM_LISTPACKS_4: u8 = 26;
#[cfg(feature = "redis-rdb")]
const RDB_ARRAY: u8 = 28;
#[cfg(feature = "redis-rdb")]
const RDB_BITMAP: u8 = 33;

/// `rdbIsObjectType`: the dense range 0..=7, a hole at 8, then 9 upward.
#[cfg(feature = "redis-rdb")]
fn rdb_is_object_type(t: u8) -> bool {
    t <= 7 || (9..=33).contains(&t)
}

// Opcodes. Everything at or above 241 is a per-key or per-file attribute
// rather than an object type.
#[cfg(feature = "redis-rdb")]
const OP_FUNCTION2: u8 = 245;
#[cfg(feature = "redis-rdb")]
const OP_FUNCTION_PRE_GA: u8 = 246;
#[cfg(feature = "redis-rdb")]
const OP_MODULE_AUX: u8 = 247;
#[cfg(feature = "redis-rdb")]
const OP_IDLE: u8 = 248;
#[cfg(feature = "redis-rdb")]
const OP_FREQ: u8 = 249;
#[cfg(feature = "redis-rdb")]
const OP_AUX: u8 = 250;
#[cfg(feature = "redis-rdb")]
const OP_RESIZEDB: u8 = 251;
#[cfg(feature = "redis-rdb")]
const OP_EXPIRETIME_MS: u8 = 252;
#[cfg(feature = "redis-rdb")]
const OP_EXPIRETIME: u8 = 253;
#[cfg(feature = "redis-rdb")]
const OP_SELECTDB: u8 = 254;
#[cfg(feature = "redis-rdb")]
const OP_EOF: u8 = 255;

/// Quicklist node containers (`quicklist.h`).
#[cfg(feature = "redis-rdb")]
const QL_NODE_NONE: u64 = 1;
#[cfg(feature = "redis-rdb")]
const QL_NODE_PLAIN: u64 = 2;
#[cfg(feature = "redis-rdb")]
const QL_NODE_PACKED: u64 = 3;
#[cfg(feature = "redis-rdb")]
const QL_NODE_COMPRESSED: u64 = 4;

/// Special string encodings (`RDB_ENC_*`, top two length bits = `11`).
#[cfg(feature = "redis-rdb")]
const RDB_ENC_INT8: u8 = 0;
#[cfg(feature = "redis-rdb")]
const RDB_ENC_INT16: u8 = 1;
#[cfg(feature = "redis-rdb")]
const RDB_ENC_INT32: u8 = 2;
#[cfg(feature = "redis-rdb")]
const RDB_ENC_LZF: u8 = 3;

/// Whole-byte length prefixes (matched by exact byte equality).
#[cfg(feature = "redis-rdb")]
const RDB_32BITLEN: u8 = 0x80;
#[cfg(feature = "redis-rdb")]
const RDB_64BITLEN: u8 = 0x81;

/// The highest RDB version this reader claims. `RDB_VERSION` is 16 upstream.
#[cfg(feature = "redis-rdb")]
const RDB_MAX_VERSION: u32 = 16;

#[cfg(feature = "redis-rdb")]
fn rdb_kind(t: u8) -> &'static str {
    match t {
        RDB_STRING => "string",
        RDB_LIST | RDB_LIST_ZIPLIST | RDB_LIST_QUICKLIST | RDB_LIST_QUICKLIST_2 => "list",
        RDB_SET | RDB_SET_INTSET | RDB_SET_LISTPACK => "set",
        RDB_ZSET | RDB_ZSET_2 | RDB_ZSET_ZIPLIST | RDB_ZSET_LISTPACK => "zset",
        RDB_ARRAY => "array",
        RDB_BITMAP => "bitmap",
        RDB_HASH | RDB_HASH_ZIPMAP | RDB_HASH_ZIPLIST | RDB_HASH_LISTPACK
        | RDB_HASH_LISTPACK_EX => "hash",
        RDB_HASH_METADATA | RDB_HASH_METADATA_PRE_GA | RDB_HASH_LISTPACK_EX_PRE_GA => {
            "hash-with-ttl"
        }
        RDB_MODULE_PRE_GA | RDB_MODULE_2 => "module",
        RDB_STREAM_LISTPACKS
        | RDB_STREAM_LISTPACKS_2
        | RDB_STREAM_LISTPACKS_3
        | RDB_STREAM_LISTPACKS_4 => "stream",
        _ => "unknown",
    }
}

/// Decode an RDB length or `RDB_ENC_*` tag (`0x80` = 32-bit, `0x81` = 64-bit; other `10xxxxxx` bytes are invalid).
#[cfg(feature = "redis-rdb")]
fn rdb_len(d: &[u8], p: usize) -> Option<RdbLen> {
    let first = *d.get(p)?;
    match first >> 6 {
        0 => Some(RdbLen::Len((first & 0x3F) as u64, p + 1)),
        1 => {
            let b = *d.get(p + 1)?;
            Some(RdbLen::Len(
                (((first as u64) & 0x3F) << 8) | b as u64,
                p + 2,
            ))
        }
        _ => {
            if first == RDB_32BITLEN {
                let b = d.get(p + 1..p + 5)?;
                Some(RdbLen::Len(
                    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64,
                    p + 5,
                ))
            } else if first == RDB_64BITLEN {
                let b = d.get(p + 1..p + 9)?;
                Some(RdbLen::Len(
                    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                    p + 9,
                ))
            } else if first & 0xC0 == 0xC0 {
                Some(RdbLen::Encoded(first & 0x3F, p + 1))
            } else {
                // `10|xxxxxx` other than 0x80/0x81: Redis calls this corrupt.
                None
            }
        }
    }
}

/// Decoded RDB plain byte count or special-encoding kind.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg(feature = "redis-rdb")]
enum RdbLen {
    Len(u64, usize),
    Encoded(u8, usize),
}

#[cfg(feature = "redis-rdb")]
impl RdbLen {
    fn value(self) -> u64 {
        match self {
            RdbLen::Len(v, _) => v,
            RdbLen::Encoded(k, _) => k as u64,
        }
    }
    fn next(self) -> usize {
        match self {
            RdbLen::Len(_, n) | RdbLen::Encoded(_, n) => n,
        }
    }
    fn is_encoded(self) -> bool {
        matches!(self, RdbLen::Encoded(..))
    }
}

#[cfg(feature = "redis-rdb")]
pub struct RedisRdb;
#[cfg(feature = "redis-rdb")]
impl Adapter for RedisRdb {
    fn name(&self) -> &'static str {
        "redis-rdb"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["rdb"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        if data.len() < 9 || &data[..5] != b"REDIS" {
            decline!("not a Redis RDB file (bad magic)");
        }
        let w = walk_rdb(data)?;
        if w.keys == 0 && !w.text.contains("select db") {
            bail!("RDB file holds no keyspace");
        }
        Ok(Outcome::Text(w.text.into_bytes()))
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

#[cfg(feature = "redis-rdb")]
pub(crate) struct RdbWalk {
    pub text: String,
    pub keys: usize,
    /// Offset immediately past the RDB `EOF` opcode when reached.
    #[cfg(feature = "redis-aof")]
    pub eof_at: Option<usize>,
}

/// Validate RDB version and render keyspace records.
#[cfg(feature = "redis-rdb")]
pub(crate) fn walk_rdb(data: &[u8]) -> Result<RdbWalk> {
    let version: u32 = String::from_utf8_lossy(data.get(5..9).unwrap_or_default())
        .trim()
        .parse()
        .unwrap_or(0);
    if version == 0 || version > RDB_MAX_VERSION {
        bail!("unsupported RDB version {version}");
    }
    let mut r = Rdb {
        d: data,
        ver: version,
        p: 9,
        out: String::new(),
        db: 0,
        keys: 0,
        done: false,
        #[cfg(feature = "redis-aof")]
        eof_at: None,
    };
    r.run();
    Ok(RdbWalk {
        text: r.out,
        keys: r.keys,
        #[cfg(feature = "redis-aof")]
        eof_at: r.eof_at,
    })
}

#[cfg(feature = "redis-rdb")]
struct Rdb<'a> {
    d: &'a [u8],
    ver: u32,
    p: usize,
    out: String,
    db: usize,
    keys: usize,
    done: bool,
    #[cfg(feature = "redis-aof")]
    eof_at: Option<usize>,
}

#[cfg(feature = "redis-rdb")]
impl<'a> Rdb<'a> {
    fn note(&mut self, s: &str) {
        let _ = writeln!(self.out, "{s}");
    }

    fn bail_at(&mut self, why: &str) {
        let at = self.p;
        self.done = true;
        let _ = writeln!(self.out, "stopped at offset {at}: {why}");
    }

    fn run(&mut self) {
        let _ = writeln!(self.out, "REDIS rdb version {}", self.ver);
        let mut guard = 0usize;
        while self.p < self.d.len() {
            guard += 1;
            if guard > 2_000_000 {
                self.note("stopped: record limit reached");
                return;
            }
            let Some(op) = self.byte() else { return };
            match op {
                OP_EOF => {
                    let _ = writeln!(self.out, "eof after {} keys", self.keys);
                    #[cfg(feature = "redis-aof")]
                    {
                        self.eof_at = Some(self.p);
                    }
                    return;
                }
                OP_SELECTDB => {
                    let Some(n) = self.count() else { return };
                    self.db = n as usize;
                    let _ = writeln!(self.out, "select db {}", self.db);
                }
                OP_RESIZEDB => {
                    let Some(size) = self.count() else { return };
                    let Some(_expires) = self.count() else { return };
                    let _ = writeln!(self.out, "resize db {} to {size}", self.db);
                }
                OP_AUX => {
                    let Some((k, q)) = self.string() else { return };
                    let Some((v, r)) = self.string_at(q) else {
                        return;
                    };
                    self.p = r;
                    let _ = writeln!(self.out, "aux {k}: {}", quote(&v));
                }
                OP_IDLE => {
                    let Some(n) = self.count() else { return };
                    let _ = writeln!(self.out, "idle {n}");
                }
                OP_FREQ => {
                    let Some(f) = self.byte() else { return };
                    let _ = writeln!(self.out, "freq {f}");
                }
                OP_EXPIRETIME => {
                    let Some(b) = self.d.get(self.p..self.p + 4) else {
                        self.bail_at("truncated expire time");
                        return;
                    };
                    let secs = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    self.p += 4;
                    let _ = writeln!(self.out, "expires in {secs}s");
                }
                OP_EXPIRETIME_MS => {
                    let Some(b) = self.d.get(self.p..self.p + 8) else {
                        self.bail_at("truncated expire time");
                        return;
                    };
                    let ms = i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    self.p += 8;
                    let _ = writeln!(self.out, "expires at {ms} ms");
                }
                OP_MODULE_AUX => {
                    let Some(id) = self.count() else { return };
                    let Some(_when) = self.count() else { return };
                    let _ = writeln!(self.out, "module aux id {id}");
                    // Module aux payloads use module-specific framing.
                    self.bail_at("module aux payload is owned by the module that wrote it");
                    return;
                }
                OP_FUNCTION2 => {
                    if let Some((name, _)) = self.string() {
                        let _ = writeln!(self.out, "function library: {}", quote(&name));
                    } else {
                        return;
                    }
                    self.bail_at("function library body follows its name");
                    return;
                }
                OP_FUNCTION_PRE_GA => {
                    self.bail_at("pre-release function format");
                    return;
                }
                op if !rdb_is_object_type(op) => {
                    self.bail_at("not an object type");
                    return;
                }
                op => self.key_value(op),
            }
            if self.done {
                return;
            }
        }
    }

    fn byte(&mut self) -> Option<u8> {
        let b = self.d.get(self.p).copied();
        if b.is_some() {
            self.p += 1;
        }
        b
    }

    fn len(&mut self) -> Option<RdbLen> {
        let l = rdb_len(self.d, self.p)?;
        self.p = l.next();
        Some(l)
    }

    /// Read a plain count (rejecting `RDB_ENC_*` special encodings).
    fn count(&mut self) -> Option<u64> {
        let l = self.len()?;
        if l.is_encoded() {
            self.bail_at("an encoded length where a count is required");
            return None;
        }
        Some(l.value())
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let s = self.d.get(self.p..end)?;
        self.p = end;
        Some(s)
    }

    /// `rdbGenericLoadStringObject`: a length, and then either the bytes or
    /// one of the four special encodings.
    fn string(&mut self) -> Option<(String, usize)> {
        let at = self.p;
        let (text, next) = self.string_at(at)?;
        self.p = next;
        Some((text, next))
    }

    fn string_at(&mut self, at: usize) -> Option<(String, usize)> {
        let mut p = at;
        let l = rdb_len(self.d, p)?;
        p = l.next();
        if let RdbLen::Encoded(kind, _) = l {
            match kind {
                RDB_ENC_INT8 => {
                    let b = *self.d.get(p)?;
                    p += 1;
                    return Some(((b as i8).to_string(), p));
                }
                RDB_ENC_INT16 => {
                    let b = self.d.get(p..p + 2)?;
                    p += 2;
                    return Some((i16::from_le_bytes([b[0], b[1]]).to_string(), p));
                }
                RDB_ENC_INT32 => {
                    let b = self.d.get(p..p + 4)?;
                    p += 4;
                    return Some((i32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string(), p));
                }
                RDB_ENC_LZF => {
                    // rdbSaveLzfBlob: clen, ulen, then the payload.
                    let cl = rdb_len(self.d, p)?;
                    if cl.is_encoded() {
                        return None;
                    }
                    p = cl.next();
                    let ul = rdb_len(self.d, p)?;
                    if ul.is_encoded() {
                        return None;
                    }
                    p = ul.next();
                    let clen = cl.value() as usize;
                    let ulen = ul.value() as usize;
                    let body = self.d.get(p..p.checked_add(clen)?)?;
                    p += clen;
                    return Some((lzf_to_string(body, ulen), p));
                }
                _ => return None,
            }
        }
        let n = l.value() as usize;
        let body = self.d.get(p..p.checked_add(n)?)?;
        p += n;
        Some((String::from_utf8_lossy(body).into_owned(), p))
    }

    /// Read ZSET score (raw LE f64 in `ZSET_2`, or length-prefixed string / 253..=255 special in `ZSET`).
    fn score(&mut self) -> Option<f64> {
        if self.ver >= 8 {
            let b = self.d.get(self.p..self.p + 8)?;
            self.p += 8;
            return Some(f64::from_bits(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])));
        }
        let len = *self.d.get(self.p)?;
        self.p += 1;
        match len {
            253 => return Some(f64::NAN),
            254 => return Some(f64::INFINITY),
            255 => return Some(f64::NEG_INFINITY),
            _ => {}
        }
        let body = self.d.get(self.p..self.p.checked_add(len as usize)?)?;
        self.p += len as usize;
        core::str::from_utf8(body)
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
    }

    fn key_value(&mut self, ty: u8) {
        let Some((key, after_key)) = self.string() else {
            return;
        };
        self.keys += 1;
        let db = self.db;
        let kind = rdb_kind(ty);
        match ty {
            RDB_STRING => {
                let Some((v, _)) = self.string() else {
                    self.bail_at("string value did not decode");
                    return;
                };
                let _ = writeln!(self.out, "key[{db}] {key}: string {}", quote(&v));
            }
            RDB_LIST | RDB_SET | RDB_ARRAY => {
                let Some(count) = self.count() else { return };
                let _ = writeln!(self.out, "key[{db}] {key}: {kind} ({count} entries)");
                for i in 0..count {
                    let Some((v, _)) = self.string() else {
                        self.bail_at("entry did not decode");
                        return;
                    };
                    let _ = writeln!(self.out, "  [{}] {}", i, quote(&v));
                }
            }
            RDB_ZSET | RDB_ZSET_2 => {
                let Some(count) = self.count() else { return };
                let _ = writeln!(self.out, "key[{db}] {key}: {kind} ({count} entries)");
                for _ in 0..count {
                    let Some((member, _)) = self.string() else {
                        self.bail_at("member did not decode");
                        return;
                    };
                    let Some(score) = self.score() else {
                        self.bail_at("score did not decode");
                        return;
                    };
                    let _ = writeln!(self.out, "  {member} -> {score}");
                }
            }
            RDB_HASH | RDB_HASH_ZIPMAP => {
                let Some(count) = self.count() else { return };
                let _ = writeln!(self.out, "key[{db}] {key}: {kind} ({count} entries)");
                for _ in 0..count {
                    let Some((field, _)) = self.string() else {
                        self.bail_at("field did not decode");
                        return;
                    };
                    let Some((v, _)) = self.string() else {
                        self.bail_at("value did not decode");
                        return;
                    };
                    let _ = writeln!(self.out, "  {field}: {}", quote(&v));
                }
            }
            // Compact container encodings are stored as a single opaque string blob.
            RDB_LIST_ZIPLIST | RDB_SET_INTSET | RDB_ZSET_ZIPLIST | RDB_HASH_ZIPLIST
            | RDB_HASH_LISTPACK | RDB_ZSET_LISTPACK | RDB_SET_LISTPACK => {
                let Some((v, _)) = self.string() else {
                    self.bail_at("packed blob did not decode");
                    return;
                };
                let _ = writeln!(
                    self.out,
                    "key[{db}] {key}: {kind} ({}-packed)",
                    quote(&printable_share(&v))
                );
                let _ = writeln!(self.out, "  {}", quote(&v));
            }
            RDB_LIST_QUICKLIST => {
                let Some(nodes) = self.count() else { return };
                let _ = writeln!(self.out, "key[{db}] {key}: list ({nodes} nodes)");
                for n in 0..nodes {
                    let Some((v, _)) = self.string() else {
                        self.bail_at("quicklist node did not decode");
                        return;
                    };
                    let _ = writeln!(self.out, "  node {n}: {}", quote(&v));
                }
            }
            RDB_LIST_QUICKLIST_2 => {
                let Some(nodes) = self.count() else { return };
                let _ = writeln!(self.out, "key[{db}] {key}: list ({nodes} nodes)");
                for n in 0..nodes {
                    let Some(container) = self.count() else {
                        return;
                    };
                    match container {
                        QL_NODE_PLAIN | QL_NODE_PACKED | QL_NODE_NONE => {
                            let Some((v, _)) = self.string() else {
                                self.bail_at("quicklist node did not decode");
                                return;
                            };
                            let _ = writeln!(self.out, "  node {n}: {}", quote(&v));
                        }
                        QL_NODE_COMPRESSED => {
                            let Some((v, _)) = self.lzf_blob() else {
                                self.bail_at("compressed quicklist node did not decode");
                                return;
                            };
                            let _ = writeln!(self.out, "  node {n} (lzf): {}", quote(&v));
                        }
                        other => {
                            self.bail_at(&alloc::format!("unknown quicklist container {other}"));
                            return;
                        }
                    }
                }
            }
            RDB_HASH_METADATA
            | RDB_HASH_METADATA_PRE_GA
            | RDB_HASH_LISTPACK_EX
            | RDB_HASH_LISTPACK_EX_PRE_GA => {
                // A minimum TTL precedes the field count, and a per-field TTL
                // follows every field. Both are plain lengths.
                if (ty == RDB_HASH_METADATA || ty == RDB_HASH_LISTPACK_EX) && self.count().is_none()
                {
                    return;
                }
                let Some(count) = self.count() else { return };
                let _ = writeln!(self.out, "key[{db}] {key}: {kind} ({count} entries)");
                for _ in 0..count {
                    let Some((field, _)) = self.string() else {
                        self.bail_at("field did not decode");
                        return;
                    };
                    let Some((v, _)) = self.string() else {
                        self.bail_at("value did not decode");
                        return;
                    };
                    let _ = writeln!(self.out, "  {field}: {}", quote(&v));
                }
            }
            other => {
                let _ = writeln!(
                    self.out,
                    "key[{db}] {key}: {} (record not decoded by this build)",
                    rdb_kind(other)
                );
                let how = match other {
                    RDB_MODULE_PRE_GA | RDB_MODULE_2 => {
                        "a module payload is opaque to a reader that does not know the module"
                    }
                    RDB_STREAM_LISTPACKS
                    | RDB_STREAM_LISTPACKS_2
                    | RDB_STREAM_LISTPACKS_3
                    | RDB_STREAM_LISTPACKS_4 => "a stream carries a radix tree and a PEL",
                    RDB_BITMAP => "a bitmap is a roaring64 blob",
                    _ => "the layout is newer than this reader",
                };
                self.bail_at(how);
                return;
            }
        }
        let _ = after_key;
    }

    /// `rdbSaveLzfBlob` outside a string: compressed length, uncompressed
    /// length, payload.
    fn lzf_blob(&mut self) -> Option<(String, usize)> {
        let cl = self.count()?;
        let ul = self.count()?;
        let body = self.bytes(cl as usize)?;
        Some((lzf_to_string(body, ul as usize), self.p))
    }
}

/// Decompress a Redis LZF block (`lzfP.h`).
#[cfg(feature = "redis-rdb")]
fn lzf_decompress(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut ip = 0usize;
    let mut op = 0usize;
    while ip < input.len() {
        let ctrl = input[ip] as usize;
        ip += 1;
        if ctrl < (1 << 5) {
            let n = ctrl + 1;
            let body = input.get(ip..ip.checked_add(n)?)?;
            let dst = out.get_mut(op..op.checked_add(n)?)?;
            dst.copy_from_slice(body);
            ip += n;
            op += n;
        } else {
            let mut len = ctrl >> 5;
            let off = ((ctrl & 0x1f) << 8) + (*input.get(ip)? as usize) + 1;
            ip += 1;
            len += 2;
            if len == 7 {
                len += *input.get(ip)? as usize;
                ip += 1;
            }
            if off == 0 || off > op {
                return None;
            }
            let end = op.checked_add(len)?;
            if end > out.len() {
                return None;
            }
            // Copy byte-by-byte to support overlapping back-references.
            for i in 0..len {
                out[op + i] = out[op + i - off];
            }
            op = end;
        }
    }
    Some(op)
}

#[cfg(feature = "redis-rdb")]
fn lzf_to_string(body: &[u8], ulen: usize) -> String {
    let want = ulen.min(1 << 22);
    let mut out: Vec<u8> = vec![0; want];
    match lzf_decompress(body, &mut out) {
        Some(n) => {
            out.truncate(n);
            String::from_utf8_lossy(&out).into_owned()
        }
        None => {
            format!("[lzf payload of {ulen} bytes did not decompress]")
        }
    }
}

/// Summarise printable runs within a packed container blob.
#[cfg(feature = "redis-rdb")]
fn printable_share(v: &str) -> String {
    let printable = v.bytes().filter(|b| (0x20..0x7f).contains(b)).count();
    let total = v.len().max(1);
    alloc::format!("{}% text", printable * 100 / total)
}

// dBase and Visual FoxPro

/// One column of a dBase table.
#[cfg(any(feature = "dbf", feature = "foxpro"))]
pub(crate) struct DbfField {
    pub name: String,
    /// Field type code (`M` = 4-byte memo block number).
    pub kind: u8,
    pub len: usize,
    pub offset: usize,
}

/// Parse 32-byte DBF field descriptors up to the `0x0D` header terminator.
#[cfg(any(feature = "dbf", feature = "foxpro"))]
pub(crate) fn dbf_fields(data: &[u8], header_size: usize) -> Vec<DbfField> {
    let mut fields = Vec::new();
    let mut p = 32usize;
    let mut offset = 1usize; // a record starts with its delete flag
    while p + 32 <= header_size && data[p] != 0x0d {
        let name = String::from_utf8_lossy(&data[p..p + 11])
            .trim_matches(char::from(0))
            .to_string();
        let len = data[p + 16] as usize;
        fields.push(DbfField {
            name,
            kind: data[p + 11],
            len,
            offset,
        });
        offset += len;
        p += 32;
    }
    fields
}

/// Render a dBase/FoxPro table as TSV, resolving memo blocks when `memo` is supplied.
#[cfg(any(feature = "dbf", feature = "foxpro"))]
pub(crate) fn dbf_dump(data: &[u8], memo: Option<&MemoFile>) -> Result<String> {
    if data.len() < 32 {
        decline!("too small for DBF");
    }
    let version = data[0];
    // Accept any non-zero DBF/FoxPro version byte and rely on structural header checks below.
    if version == 0x00 {
        decline!("not a DBF file (version byte is zero)");
    }
    let n_records = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let header_size = u16::from_le_bytes([data[8], data[9]]) as usize;
    let record_size = u16::from_le_bytes([data[10], data[11]]) as usize;
    if header_size < 33 || header_size > data.len() || record_size < 1 {
        bail!("bad DBF header sizes");
    }
    let fields = dbf_fields(data, header_size);
    let mut out = String::new();
    // Byte 28 table flags: 0x01 structural .cdx, 0x02 .fpt memo, 0x04 .dbc database container.
    let table_flags = data[28];
    if table_flags & 0x04 != 0 {
        out.push_str("visual foxpro database container (header byte 28, bit 3)\n");
    }
    match memo {
        Some(file) => {
            let _ = writeln!(out, "{}", file.headline());
        }
        None if table_flags & 0x02 != 0 => {
            out.push_str("has an associated .fpt memo file; memo fields are block numbers here\n");
        }
        None => {}
    }
    out.push_str(
        &fields
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>()
            .join("\t"),
    );
    out.push('\n');
    let mut rec = header_size;
    let mut emitted = 0usize;
    let mut line = String::new();
    while emitted < n_records.min(1_000_000) && rec + record_size <= data.len() {
        if data[rec] == 0x1a {
            break;
        } // EOF marker
        if data[rec] != b'*' {
            line.clear();
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    line.push('\t');
                }
                // Clamp both slice bounds against malformed descriptors exceeding `rec_size`.
                let start = rec + f.offset;
                let limit = rec + record_size;
                let end = start.saturating_add(f.len).min(limit);
                if start >= end {
                    continue;
                }
                let field = &data[start..end];
                // VFP 4-byte LE memo block pointer (0 = empty).
                if f.kind == b'M' && f.len == 4 {
                    let block = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                    match memo {
                        Some(file) if block != 0 => match file.block(block) {
                            Some(text) => line.push_str(&memo_text(text)),
                            None => {
                                let _ = write!(line, "block {block}");
                            }
                        },
                        _ => {
                            let field = String::from_utf8_lossy(field);
                            line.push_str(field.trim_matches(char::from(0)).trim_end());
                        }
                    }
                    continue;
                }
                let field = String::from_utf8_lossy(field);
                line.push_str(field.trim_matches(char::from(0)).trim_end());
            }
            out.push_str(&line);
            out.push('\n');
            emitted += 1;
        }
        rec += record_size;
    }
    if emitted == 0 {
        bail!("DBF contains no records");
    }
    Ok(out)
}

/// Extract DBF column names as `table.column` facts.
#[cfg(any(feature = "dbf", feature = "foxpro"))]
pub(crate) fn dbf_facts(data: &[u8]) -> Vec<Field> {
    let mut facts = Vec::new();
    if data.len() < 32 || data[0] == 0x00 {
        return facts;
    }
    let header_size = u16::from_le_bytes([data[8], data[9]]) as usize;
    if header_size < 33 || header_size > data.len() {
        return facts;
    }
    for f in dbf_fields(data, header_size) {
        if !f.name.is_empty() {
            facts.push(Field::new("table.column", &f.name));
        }
    }
    facts
}

/// Visual FoxPro memo file (`.fpt` / `.dct`): 512-byte header followed by fixed-size blocks (`[type: u32 BE][len: u32 BE][payload]`).
#[cfg(any(feature = "dbf", feature = "foxpro"))]
pub(crate) struct MemoFile<'a> {
    pub name: String,
    data: &'a [u8],
    block_size: usize,
    next_free: u32,
}

#[cfg(any(feature = "dbf", feature = "foxpro"))]
impl<'a> MemoFile<'a> {
    #[cfg(feature = "foxpro")]
    pub(crate) fn open(name: &str, data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 {
            return None;
        }
        let next_free = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let block_size = u16::from_be_bytes([data[6], data[7]]) as usize;
        if block_size < 8 || 512 % block_size != 0 {
            return None;
        }
        if next_free == 0 {
            return None;
        }
        Some(MemoFile {
            name: name.to_string(),
            data,
            block_size,
            next_free,
        })
    }

    /// Index of the first data block past the 512-byte header.
    pub(crate) fn first_block(&self) -> u32 {
        (512 / self.block_size) as u32
    }

    /// Return payload slice for memo block `n` (signatures `0` picture, `1` text).
    pub(crate) fn block(&self, n: u32) -> Option<&'a [u8]> {
        if n < self.first_block() {
            return None;
        }
        let off = n as usize * self.block_size;
        let head = self.data.get(off..off + 8)?;
        let signature = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        if signature > 1 {
            return None;
        }
        let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let start = off + 8;
        let end = start.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        Some(&self.data[start..end])
    }

    #[cfg(feature = "foxpro")]
    pub(crate) fn blocks(&self) -> impl Iterator<Item = (u32, &'a [u8])> + '_ {
        let last = (self.data.len() / self.block_size) as u32;
        let last = self.next_free.min(last);
        (self.first_block()..last).filter_map(move |n| self.block(n).map(|b| (n, b)))
    }

    pub(crate) fn headline(&self) -> String {
        let mut s = String::new();
        let _ = write!(
            s,
            "memo file {}: {}-byte blocks, {} blocks allocated",
            self.name, self.block_size, self.next_free
        );
        s
    }
}

/// Format a memo block as single-line UTF-8 text, falling back to >=4-byte printable runs for binary property blobs.
#[cfg(any(feature = "dbf", feature = "foxpro"))]
fn memo_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text
        .chars()
        .all(|c| !c.is_control() || c == '\t' || c == '\n' || c == '\r')
    {
        return text.replace(['\t', '\n', '\r'], " ").trim().to_string();
    }
    printable_runs(bytes)
}

#[cfg(any(feature = "dbf", feature = "foxpro"))]
fn printable_runs(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut run: Vec<u8> = Vec::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) {
            run.push(b);
        } else {
            push_run(&mut out, &run);
            run.clear();
        }
    }
    push_run(&mut out, &run);
    out
}

#[cfg(any(feature = "dbf", feature = "foxpro"))]
fn push_run(out: &mut String, run: &[u8]) {
    if run.len() < 4 {
        return;
    }
    let text = String::from_utf8_lossy(run);
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(text);
}

/// Render all blocks of a standalone memo file.
#[cfg(feature = "foxpro")]
fn memo_dump(file: &MemoFile) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", file.headline());
    for (n, text) in file.blocks() {
        let _ = writeln!(out, "block {n}: {}", memo_text(text));
    }
    out
}

// Visual FoxPro compound index (`.dcx` / `.cdx`):
// - 1024-byte root header (tag directory B-tree root, tag name length, compound flag)
// - 1024-byte per-tag headers (key B-tree root, key length, NUL-terminated key & FOR expressions)
// - 512-byte B-tree nodes (12-byte common header; leaves add 12-byte bit-packing header,
//   upward bit-packed `[record, dup_prefix, trail_pad]` table, and downward suffix key heap).

#[cfg(feature = "foxpro")]
const CDX_BLOCK: usize = 512;

#[cfg(feature = "foxpro")]
const CDX_HEADER: usize = 1024;

#[cfg(feature = "foxpro")]
const CDX_NO_NODE: u32 = 0xffff_ffff;

#[cfg(feature = "foxpro")]
const CDX_COMPOUND: u8 = 0x40;

#[cfg(feature = "foxpro")]
const CDX_LEAF: u16 = 0x02;

#[cfg(feature = "foxpro")]
const CDX_LEAF_HEADER: usize = 24;

#[cfg(feature = "foxpro")]
fn cdx_u16(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[cfg(feature = "foxpro")]
fn cdx_u32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(feature = "foxpro")]
struct CdxNode {
    offset: usize,
    /// Node attribute bits (1 = root, 2 = leaf).
    attribute: u16,
    keys: u16,
    leaf: Option<CdxLeaf>,
}

#[cfg(feature = "foxpro")]
struct CdxLeaf {
    free_space: u16,
    record_mask: u32,
    record_bits: u32,
    dup_bits: u32,
    trail_bits: u32,
    info_len: usize,
}

#[cfg(feature = "foxpro")]
impl CdxNode {
    fn read(data: &[u8], offset: usize) -> Option<Self> {
        if offset.checked_add(CDX_BLOCK)? > data.len() {
            return None;
        }
        let attribute = cdx_u16(data, offset)?;
        let keys = cdx_u16(data, offset + 2)?;
        let leaf = if attribute & CDX_LEAF != 0 {
            Some(CdxLeaf {
                free_space: cdx_u16(data, offset + 0x0c)?,
                record_mask: cdx_u32(data, offset + 0x0e)?,
                record_bits: *data.get(offset + 0x14)? as u32,
                dup_bits: *data.get(offset + 0x15)? as u32,
                trail_bits: *data.get(offset + 0x16)? as u32,
                info_len: *data.get(offset + 0x17)? as usize,
            })
        } else {
            None
        };
        Some(CdxNode {
            offset,
            attribute,
            keys,
            leaf,
        })
    }
}

#[cfg(feature = "foxpro")]
struct CdxKey {
    record: u32,
    bytes: Vec<u8>,
}

#[cfg(feature = "foxpro")]
struct CdxEntry {
    record: u32,
    dup: u32,
    trail: u32,
}

/// Unpack bit-packed `[record, dup, trail]` entry `index` from a CDX leaf.
#[cfg(feature = "foxpro")]
fn cdx_entry(data: &[u8], node: &CdxNode, leaf: &CdxLeaf, index: usize) -> Option<CdxEntry> {
    if leaf.info_len == 0
        || leaf.info_len > 8
        || leaf.record_bits > 32
        || leaf.dup_bits > 32
        || leaf.trail_bits > 32
        || leaf.record_bits + leaf.dup_bits + leaf.trail_bits > 64
    {
        return None;
    }
    let at = node.offset + CDX_LEAF_HEADER + index * leaf.info_len;
    let mut packed: u64 = 0;
    for byte in 0..leaf.info_len {
        packed |= (*data.get(at + byte)? as u64) << (8 * byte);
    }
    let record = (packed & leaf.record_mask as u64) as u32;
    let dup = (packed >> leaf.record_bits) & ((1u64 << leaf.dup_bits) - 1);
    // Shift in two steps so `record_bits + dup_bits == 64` cannot overflow a single shift.
    let trail = (packed >> leaf.record_bits >> leaf.dup_bits) & ((1u64 << leaf.trail_bits) - 1);
    Some(CdxEntry {
        record,
        dup: dup as u32,
        trail: trail as u32,
    })
}

#[cfg(feature = "foxpro")]
fn cdx_leaf_keys(
    data: &[u8],
    node: &CdxNode,
    leaf: &CdxLeaf,
    key_len: usize,
) -> Option<Vec<CdxKey>> {
    let mut out = Vec::with_capacity(node.keys as usize);
    let mut previous: Vec<u8> = Vec::new();
    let heap_start = node.offset + leaf.free_space.min(CDX_BLOCK as u16) as usize;
    let mut at = node.offset.checked_add(CDX_BLOCK)?;
    for index in 0..node.keys as usize {
        let entry = cdx_entry(data, node, leaf, index)?;
        let dup = entry.dup as usize;
        let trail = entry.trail as usize;
        let len = key_len.checked_sub(dup.checked_add(trail)?)?;
        at = at.checked_sub(len)?;
        if at < heap_start || dup > previous.len() {
            return None;
        }
        let mut bytes = Vec::with_capacity(dup + len);
        bytes.extend_from_slice(&previous[..dup]);
        bytes.extend_from_slice(data.get(at..at + len)?);
        out.push(CdxKey {
            record: entry.record,
            bytes,
        });
        previous = out[index].bytes.clone();
    }
    Some(out)
}

#[cfg(feature = "foxpro")]
fn cdx_tree(data: &[u8], root: u32, key_len: usize) -> Option<Vec<CdxKey>> {
    let mut out = Vec::new();
    cdx_walk(data, root, key_len, 0, &mut out)?;
    Some(out)
}

#[cfg(feature = "foxpro")]
fn cdx_walk(
    data: &[u8],
    node: u32,
    key_len: usize,
    depth: usize,
    out: &mut Vec<CdxKey>,
) -> Option<()> {
    if depth > 16 || node == CDX_NO_NODE {
        return None;
    }
    let offset = node as usize;
    let head = CdxNode::read(data, offset)?;
    if head.attribute & CDX_LEAF != 0 {
        let leaf = head.leaf.as_ref()?;
        out.extend(cdx_leaf_keys(data, &head, leaf, key_len)?);
        return Some(());
    }
    let step = key_len.checked_add(8)?;
    for index in 0..head.keys as usize {
        let at = offset
            .checked_add(12)?
            .checked_add(index.checked_mul(step)?)?;
        let child = u32::from_be_bytes([
            *data.get(at + key_len + 4)?,
            *data.get(at + key_len + 5)?,
            *data.get(at + key_len + 6)?,
            *data.get(at + key_len + 7)?,
        ]);
        cdx_walk(data, child, key_len, depth + 1, out)?;
    }
    Some(())
}

#[cfg(feature = "foxpro")]
struct CdxTag {
    name: String,
    root: u32,
    key_len: usize,
    expression: String,
    filter: String,
}

#[cfg(feature = "foxpro")]
fn cdx_tag(data: &[u8], header: usize, name: String) -> Option<CdxTag> {
    if header.checked_add(CDX_HEADER)? > data.len() {
        return None;
    }
    let root = cdx_u32(data, header)?;
    let key_len = cdx_u16(data, header + 0x0c)? as usize;
    // 512-byte expression pool: NUL-terminated key expression followed by FOR filter.
    let expression_len = cdx_u16(data, header + 0x1fe)? as usize;
    let filter_len = cdx_u16(data, header + 0x1fa)? as usize;
    let expression_at = cdx_u16(data, header + 0x1fc)? as usize;
    let filter_at = cdx_u16(data, header + 0x1f8)? as usize;
    let area =
        data.get(header.checked_add(0x200)?..header.checked_add(0x200)?.checked_add(CDX_BLOCK)?)?;
    let expression = cdx_text(area.get(expression_at..expression_at + expression_len)?);
    let filter = cdx_text(area.get(filter_at..filter_at + filter_len)?);
    Some(CdxTag {
        name,
        root,
        key_len,
        expression,
        filter,
    })
}

#[cfg(feature = "foxpro")]
fn cdx_text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Visual FoxPro compound index (`.dcx` / `.cdx`).
#[cfg(feature = "foxpro")]
struct CompoundIndex<'a> {
    data: &'a [u8],
    root: u32,
    name_len: usize,
}

#[cfg(feature = "foxpro")]
impl<'a> CompoundIndex<'a> {
    fn open(data: &'a [u8]) -> Option<Self> {
        if data.len() < CDX_HEADER {
            return None;
        }
        if *data.get(0x0e)? & CDX_COMPOUND == 0 {
            return None;
        }
        let root = cdx_u32(data, 0)?;
        if root == CDX_NO_NODE || root < CDX_HEADER as u32 {
            return None;
        }
        let name_len = cdx_u16(data, 0x0c)? as usize;
        if name_len == 0 || name_len > 64 {
            return None;
        }
        Some(CompoundIndex {
            data,
            root,
            name_len,
        })
    }

    fn tags(&self) -> Option<Vec<CdxTag>> {
        let entries = cdx_tree(self.data, self.root, self.name_len)?;
        let mut tags = Vec::with_capacity(entries.len());
        for entry in entries {
            let name = String::from_utf8_lossy(&entry.bytes)
                .trim_end_matches(' ')
                .to_string();
            tags.push(cdx_tag(self.data, entry.record as usize, name)?);
        }
        Some(tags)
    }
}

#[cfg(feature = "foxpro")]
fn cdx_key_text(key: &[u8]) -> String {
    let mut out = String::new();
    if key.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        let _ = write!(out, "\"{}\"", String::from_utf8_lossy(key));
    } else {
        out.push_str("0x");
        for byte in key {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

#[cfg(feature = "foxpro")]
fn cdx_dump(data: &[u8], path: &str) -> Result<String> {
    let Some(index) = CompoundIndex::open(data) else {
        decline!("not a Visual FoxPro compound index");
    };
    let Some(tags) = index.tags() else {
        bail!("the compound index's tag directory could not be read");
    };
    let mut out = String::new();
    let _ = writeln!(out, "compound index {path}: {} tags", tags.len());
    for (n, tag) in tags.iter().enumerate() {
        let _ = writeln!(out, "tag {}: {}", n + 1, tag.name);
        let _ = writeln!(out, "  key expression: {}", tag.expression);
        if !tag.filter.is_empty() {
            let _ = writeln!(out, "  for expression: {}", tag.filter);
        }
        let _ = writeln!(out, "  key length: {} bytes", tag.key_len);
        let Some(keys) = cdx_tree(data, tag.root, tag.key_len) else {
            bail!("the tree of the tag {} could not be read", tag.name);
        };
        let _ = writeln!(out, "  rows: {}", keys.len());
        for key in &keys {
            let _ = writeln!(out, "  row {}: {}", key.record, cdx_key_text(&key.bytes));
        }
    }
    Ok(out)
}

#[cfg(feature = "foxpro")]
fn cdx_facts(data: &[u8]) -> Vec<Field> {
    let mut facts = Vec::new();
    if let Some(index) = CompoundIndex::open(data)
        && let Some(tags) = index.tags()
    {
        for tag in tags {
            facts.push(Field::new("index.tag", &tag.name));
        }
    }
    facts
}

/// Visual FoxPro adapter: `.dbc` containers (with sibling `.dct` memos), `.dct`/`.fpt` memos, and `.dcx`/`.cdx` compound indexes.
#[cfg(feature = "foxpro")]
pub(crate) struct Foxpro;

#[cfg(feature = "foxpro")]
impl Adapter for Foxpro {
    fn name(&self) -> &'static str {
        "foxpro"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["dbc", "dct", "fpt", "dcx", "cdx"]
    }

    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome> {
        match extension(path).as_str() {
            "dct" | "fpt" => {
                let Some(file) = MemoFile::open(path, data) else {
                    decline!("not a Visual FoxPro memo file");
                };
                Ok(Outcome::Text(memo_dump(&file).into_bytes()))
            }
            "dbc" => {
                let Some((name, bytes)) = companion(path) else {
                    decline!("no memo file beside the container");
                };
                let Some(file) = MemoFile::open(&name, &bytes) else {
                    decline!("the file beside the container is not a memo file");
                };
                Ok(Outcome::Text(dbf_dump(data, Some(&file))?.into_bytes()))
            }
            "dcx" | "cdx" => Ok(Outcome::Text(cdx_dump(data, path)?.into_bytes())),
            _ => decline!("not a Visual FoxPro file"),
        }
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

    fn facts(&self, data: &[u8], path: &str) -> Vec<Field> {
        match extension(path).as_str() {
            "dcx" | "cdx" => cdx_facts(data),
            _ => dbf_facts(data),
        }
    }
}

#[cfg(feature = "foxpro")]
fn extension(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((_, ext)) => ext.to_ascii_lowercase(),
        None => String::new(),
    }
}

/// Locate sibling `.dct` / `.DCT` memo file beside a `.dbc` container.
#[cfg(feature = "std")]
#[cfg(feature = "foxpro")]
fn companion(path: &str) -> Option<(String, Vec<u8>)> {
    let base = std::path::Path::new(path);
    for ext in ["DCT", "dct"] {
        let candidate = base.with_extension(ext);
        if let Ok(bytes) = std::fs::read(&candidate) {
            return Some((candidate.to_string_lossy().into_owned(), bytes));
        }
    }
    None
}

#[cfg(not(feature = "std"))]
#[cfg(feature = "foxpro")]
fn companion(_path: &str) -> Option<(String, Vec<u8>)> {
    None
}

#[cfg(test)]
#[cfg(any(feature = "bson", feature = "foxpro", feature = "redis-rdb"))]
mod tests {
    use super::*;
    use alloc::string::String;
    #[cfg(any(feature = "foxpro", feature = "redis-rdb"))]
    use alloc::vec;
    use alloc::vec::Vec;

    #[cfg(any(feature = "bson", feature = "redis-rdb"))]
    fn text(out: Outcome) -> String {
        match out {
            Outcome::Text(t) => String::from_utf8_lossy(&t).into_owned(),
            _ => panic!("expected Text"),
        }
    }

    #[cfg(feature = "bson")]
    struct Doc(Vec<u8>);
    #[cfg(feature = "bson")]
    impl Doc {
        fn new() -> Self {
            Doc(Vec::new())
        }
        fn str(mut self, k: &str, v: &str) -> Self {
            self.0.push(BSON_STRING);
            self.0.extend_from_slice(k.as_bytes());
            self.0.push(0);
            self.0
                .extend_from_slice(&((v.len() + 1) as u32).to_le_bytes());
            self.0.extend_from_slice(v.as_bytes());
            self.0.push(0);
            self
        }
        fn i32(mut self, k: &str, v: i32) -> Self {
            self.0.push(BSON_INT32);
            self.0.extend_from_slice(k.as_bytes());
            self.0.push(0);
            self.0.extend_from_slice(&v.to_le_bytes());
            self
        }
        fn sub(mut self, k: &str, d: Doc) -> Self {
            let body = d.finish();
            self.0.push(BSON_DOC);
            self.0.extend_from_slice(k.as_bytes());
            self.0.push(0);
            self.0.extend_from_slice(&body);
            self
        }
        fn objectid(mut self, k: &str, bytes: [u8; 12]) -> Self {
            self.0.push(BSON_OBJECTID);
            self.0.extend_from_slice(k.as_bytes());
            self.0.push(0);
            self.0.extend_from_slice(&bytes);
            self
        }
        fn finish(self) -> Vec<u8> {
            let mut out = ((self.0.len() + 5) as u32).to_le_bytes().to_vec();
            out.extend_from_slice(&self.0);
            out.push(0);
            out
        }
    }

    #[test]
    #[cfg(feature = "bson")]
    fn bson_fields_and_nested_documents_are_read() {
        let d = Doc::new()
            .str("name", "invoice")
            .i32("total", 42)
            .sub(
                "customer",
                Doc::new().str("city", "Curitiba").i32("since", 2019),
            )
            .objectid("id", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
            .finish();
        let out = text(Bson.extract(&d, "x.bson").expect("bson"));
        assert!(out.contains("name: string invoice"), "{out}");
        assert!(out.contains("total: int32 42"), "{out}");
        assert!(out.contains("customer.city: string Curitiba"), "{out}");
        assert!(out.contains("customer.since: int32 2019"), "{out}");
        assert!(
            out.contains("id: objectid 0102030405060708090a0b0c"),
            "{out}"
        );
        assert!(out.contains("documents: 1"), "{out}");
    }

    #[test]
    #[cfg(feature = "bson")]
    fn bson_reads_a_stream_of_documents() {
        let a = Doc::new().str("k", "one").finish();
        let b = Doc::new().str("k", "two").finish();
        let mut d = a;
        d.extend_from_slice(&b);
        let out = text(Bson.extract(&d, "stream.bson").expect("bson"));
        assert!(out.contains("k: string one"), "{out}");
        assert!(out.contains("k: string two"), "{out}");
        assert!(out.contains("documents: 2"), "{out}");
    }

    #[test]
    #[cfg(feature = "bson")]
    fn bson_declines_a_length_that_runs_past_the_file() {
        let mut d = Doc::new().str("a", "b").finish();
        d[0..4].copy_from_slice(&9999u32.to_le_bytes());
        assert!(Bson.extract(&d, "x.bson").is_err());
        assert!(Bson.extract(b"not bson at all", "x.bson").is_err());
    }

    #[cfg(feature = "redis-rdb")]
    fn len(v: u64, out: &mut Vec<u8>) {
        if v < (1 << 6) {
            out.push(v as u8);
        } else if v < (1 << 14) {
            out.push(((v >> 8) as u8) | 0x40);
            out.push(v as u8);
        } else {
            out.push(RDB_32BITLEN);
            out.extend_from_slice(&(v as u32).to_be_bytes());
        }
    }

    #[cfg(feature = "redis-rdb")]
    fn str_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        len(s.len() as u64, &mut out);
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[cfg(feature = "redis-rdb")]
    fn raw_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        len(b.len() as u64, &mut out);
        out.extend_from_slice(b);
        out
    }

    #[cfg(feature = "redis-rdb")]
    fn lzf_compress(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // Literal runs of at most 32 bytes.
        for chunk in src.chunks(32) {
            out.push((chunk.len() - 1) as u8);
            out.extend_from_slice(chunk);
        }
        out
    }

    #[cfg(feature = "redis-rdb")]
    fn rdb_blob(compressed: &[u8], ulen: usize) -> Vec<u8> {
        let mut out = vec![(0xC0u8 | RDB_ENC_LZF)];
        len(compressed.len() as u64, &mut out);
        len(ulen as u64, &mut out);
        out.extend_from_slice(compressed);
        out
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_keys_types_and_values_are_read() {
        let mut d = b"REDIS0009".to_vec();
        d.push(OP_AUX);
        d.extend_from_slice(&str_bytes("redis-ver"));
        d.extend_from_slice(&str_bytes("7.2.4"));
        d.push(OP_SELECTDB);
        d.push(0x00);
        d.push(RDB_STRING);
        d.extend_from_slice(&str_bytes("session:42"));
        d.extend_from_slice(&str_bytes("abc123"));
        d.push(RDB_HASH);
        d.extend_from_slice(&str_bytes("user:1"));
        d.push(2);
        d.extend_from_slice(&str_bytes("name"));
        d.extend_from_slice(&str_bytes("dana"));
        d.extend_from_slice(&str_bytes("city"));
        d.extend_from_slice(&str_bytes("curitiba"));
        d.push(OP_EOF);
        d.extend_from_slice(&[0u8; 8]);

        let out = text(RedisRdb.extract(&d, "dump.rdb").expect("rdb"));
        assert!(out.contains("rdb version 9"), "{out}");
        assert!(out.contains("aux redis-ver: 7.2.4"), "{out}");
        assert!(out.contains("select db 0"), "{out}");
        assert!(out.contains("session:42: string abc123"), "{out}");
        assert!(out.contains("user:1: hash (2 entries)"), "{out}");
        assert!(out.contains("name: dana"), "{out}");
        assert!(out.contains("eof after 2 keys"), "{out}");
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_an_integer_encoded_string_is_a_number_not_a_length() {
        let mut d = b"REDIS0009".to_vec();
        for (enc, raw, name) in [
            (0xC0u8, 100i8.to_le_bytes().to_vec(), "100"),
            (0xC1, 1000i16.to_le_bytes().to_vec(), "1000"),
            (0xC2, (-70000i32).to_le_bytes().to_vec(), "-70000"),
        ] {
            d.push(RDB_STRING);
            d.push(enc);
            d.extend_from_slice(&raw);
            d.extend_from_slice(&str_bytes(&format!("value-of-{name}")));
        }
        d.push(OP_EOF);
        d.extend_from_slice(&[0u8; 8]);

        let out = text(RedisRdb.extract(&d, "dump.rdb").expect("rdb"));
        assert!(out.contains("key[0] 100: string value-of-100"), "{out}");
        assert!(out.contains("key[0] 1000: string value-of-1000"), "{out}");
        assert!(
            out.contains("key[0] -70000: string value-of--70000"),
            "{out}"
        );
        assert!(out.contains("eof after 3 keys"), "{out}");
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_an_lzf_string_decompresses_to_its_value() {
        let plain = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbb".to_vec();
        let packed = lzf_compress(&plain);
        let mut d = b"REDIS0011".to_vec();
        d.push(RDB_STRING);
        d.extend_from_slice(&str_bytes("blob"));
        d.extend_from_slice(&rdb_blob(&packed, plain.len()));
        d.push(OP_EOF);
        d.extend_from_slice(&[0u8; 8]);

        let out = text(RedisRdb.extract(&d, "dump.rdb").expect("rdb"));
        assert!(out.contains("bbbb"), "{out}");
        assert!(!out.contains("did not decompress"), "{out}");
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn lzf_back_references_copy_from_the_window_already_written() {
        let mut s = vec![3u8];
        s.extend_from_slice(b"abcd");
        for _ in 0..3 {
            s.push(6 << 5);
            s.push(3);
        }
        let mut out = vec![0u8; 32];
        let n = lzf_decompress(&s, &mut out).expect("decompresses");
        assert_eq!(&out[..n], b"abcdabcdabcdabcdabcdabcdabcd");
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_a_packed_list_is_one_blob_not_a_count() {
        let mut d = b"REDIS0011".to_vec();
        d.push(RDB_SET_LISTPACK);
        d.extend_from_slice(&str_bytes("tags"));
        d.extend_from_slice(&raw_bytes(b"a\xc5red\xc4blue\xc4zset"));
        d.push(RDB_STRING);
        d.extend_from_slice(&str_bytes("after"));
        d.extend_from_slice(&str_bytes("still-here"));
        d.push(OP_EOF);
        d.extend_from_slice(&[0u8; 8]);

        let out = text(RedisRdb.extract(&d, "dump.rdb").expect("rdb"));
        assert!(out.contains("tags: set ("), "{out}");
        assert!(out.contains("after: string still-here"), "{out}");
        assert!(out.contains("eof after 2 keys"), "{out}");
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_length_rejects_a_32_bit_prefix_that_is_not_one() {
        // 0x80 is the 32-bit length; 0x82 shares its top bits and is corrupt.
        let d = [0x80u8, 0, 0, 1, 0];
        assert!(matches!(rdb_len(&d, 0), Some(RdbLen::Len(256, 5))));
        let d = [0x82u8, 0, 0, 1, 0];
        assert!(rdb_len(&d, 0).is_none(), "0x82 is not a length prefix");
        // 0xC3 is LZF, not the length 3.
        let d = [0xC3u8];
        assert_eq!(rdb_len(&d, 0), Some(RdbLen::Encoded(RDB_ENC_LZF, 1)));
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_length_decodes_every_width() {
        assert_eq!(rdb_len(&[0x3Fu8, 0x00], 0), Some(RdbLen::Len(63, 1)));
        assert_eq!(rdb_len(&[0x41u8, 0x00, 0x00], 0), Some(RdbLen::Len(256, 2)));
        assert_eq!(rdb_len(&[0x80u8, 0, 0, 1, 0], 0), Some(RdbLen::Len(256, 5)));
        let mut d = vec![RDB_64BITLEN];
        d.extend_from_slice(&(1u64 << 32).to_be_bytes());
        assert_eq!(rdb_len(&d, 0), Some(RdbLen::Len(1 << 32, 9)));
    }

    #[test]
    #[cfg(feature = "redis-rdb")]
    fn rdb_declines_a_file_that_is_not_one() {
        assert!(RedisRdb.extract(b"SQLite format 3\0", "x.rdb").is_err());
        assert!(RedisRdb.extract(b"REDIS9999", "x.rdb").is_err());
    }

    #[cfg(feature = "foxpro")]
    fn foxpro_path(name: &str) -> String {
        format!(
            "{}{}",
            concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/foxpro/"),
            name
        )
    }

    #[cfg(feature = "foxpro")]
    fn foxpro_fixture(name: &str) -> Vec<u8> {
        std::fs::read(foxpro_path(name)).expect("the fixture")
    }

    #[cfg(feature = "foxpro")]
    fn dbf_cell(dbf: &[u8], row: usize, name: &str) -> Vec<u8> {
        let header_size = u16::from_le_bytes([dbf[8], dbf[9]]) as usize;
        let record_size = u16::from_le_bytes([dbf[10], dbf[11]]) as usize;
        let fields = dbf_fields(dbf, header_size);
        let f = fields.iter().find(|f| f.name == name).expect("the column");
        let start = header_size + row * record_size + f.offset;
        dbf[start..start + f.len].to_vec()
    }

    #[cfg(feature = "foxpro")]
    fn container_rows(dbc: &[u8]) -> Vec<(String, String, u32)> {
        let n = u32::from_le_bytes([dbc[4], dbc[5], dbc[6], dbc[7]]) as usize;
        let mut rows = Vec::new();
        for row in 0..n {
            let kind = dbf_cell(dbc, row, "OBJECTTYPE");
            let name = dbf_cell(dbc, row, "OBJECTNAME");
            let prop = dbf_cell(dbc, row, "PROPERTY");
            rows.push((
                String::from_utf8_lossy(&kind).trim().to_string(),
                String::from_utf8_lossy(&name).trim().to_string(),
                u32::from_le_bytes([prop[0], prop[1], prop[2], prop[3]]),
            ));
        }
        rows
    }

    #[cfg(feature = "foxpro")]
    fn letters(name: &str) -> String {
        name.chars()
            .filter(|c| c.is_ascii_alphabetic())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }

    #[cfg(feature = "foxpro")]
    fn letters_in_order(short: &str, long: &str) -> bool {
        let mut rest = long.chars();
        short.chars().all(|c| rest.any(|r| r == c))
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn a_memo_field_points_at_the_block_that_holds_its_text() {
        let dbf = foxpro_fixture("employees.dbf");
        let fpt = foxpro_fixture("employees.FPT");
        let memo = MemoFile::open("employees.FPT", &fpt).expect("a memo file");
        assert_eq!(memo.block_size, 64);
        assert_eq!(memo.first_block(), 8);

        let n = u32::from_le_bytes([dbf[4], dbf[5], dbf[6], dbf[7]]) as usize;
        let mut last = 0;
        for row in 0..n {
            let cell = dbf_cell(&dbf, row, "ADDRESS");
            let block = u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]);
            assert!(block >= memo.first_block(), "row {row} names block {block}");
            let text = memo_text(memo.block(block).expect("the block the row names"));
            assert!(!text.is_empty(), "row {row} names an empty block");
            last = last.max(block);
        }
        assert_eq!(
            last + 1,
            memo.next_free,
            "the file's own count of its blocks"
        );

        let cell = dbf_cell(&dbf, 0, "ADDRESS");
        let block = u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]);
        assert_eq!(memo_text(memo.block(block).unwrap()), "908 W. Capital Way");
        assert_eq!(
            String::from_utf8_lossy(&dbf_cell(&dbf, 0, "CITY")).trim(),
            "Tacoma"
        );
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_field_a_container_names_is_the_field_its_memo_holds() {
        let dbc = foxpro_fixture("EXPENSES.DBC");
        let dct = foxpro_fixture("EXPENSES.DCT");
        let memo = MemoFile::open("EXPENSES.DCT", &dct).expect("a memo file");
        let mut checked = 0;
        for (kind, name, block) in container_rows(&dbc) {
            if kind != "Field" {
                continue;
            }
            let text = memo_text(memo.block(block).expect("the block the row names"));
            assert!(
                letters_in_order(&letters(&text), &letters(&name)),
                "the memo block {block} of {name} holds {text}"
            );
            checked += 1;
        }
        assert!(checked >= 16, "the container names {checked} fields");
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_table_a_container_binds_is_the_file_its_memo_names() {
        let dbc = foxpro_fixture("EXPENSES.DBC");
        let dct = foxpro_fixture("EXPENSES.DCT");
        let memo = MemoFile::open("EXPENSES.DCT", &dct).expect("a memo file");
        let mut checked = 0;
        for (kind, name, block) in container_rows(&dbc) {
            if kind != "Table" {
                continue;
            }
            let text = memo_text(memo.block(block).expect("the block the row names"));
            assert!(
                text.contains(&format!("{}.dbf", name.replace('_', " "))),
                "the memo block {block} of {name} holds {text}"
            );
            checked += 1;
        }
        assert_eq!(checked, 4, "the container binds four tables");
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_container_reports_the_text_of_its_memo_fields() {
        let path = foxpro_path("EXPENSES.DBC");
        let data = foxpro_fixture("EXPENSES.DBC");
        let out = match Foxpro
            .extract(&data, &path)
            .expect("a container with its memo file beside it")
        {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("text"),
        };
        assert!(out.contains("memo file"), "{out}");
        assert!(
            out.contains("Employee ID"),
            "the text of a memo field: {out}"
        );
        assert!(out.contains("expense details.dbf"), "{out}");
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn a_memo_file_is_read_as_the_blocks_it_holds() {
        let path = foxpro_path("employees.FPT");
        let data = foxpro_fixture("employees.FPT");
        let out = match Foxpro.extract(&data, &path).expect("a memo file") {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("text"),
        };
        assert!(out.contains("64-byte blocks"), "{out}");
        assert!(out.contains("908 W. Capital Way"), "{out}");
        assert!(out.contains("722 Moss Bay Blvd."), "{out}");
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn a_file_that_is_not_a_memo_file_is_declined() {
        assert!(Foxpro.extract(&vec![0u8; 1024], "x.dct").is_err());
        assert!(Foxpro.extract(&vec![0u8; 1024], "x.fpt").is_err());
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_compound_index_names_its_tags_and_the_rows_they_point_at() {
        let path = foxpro_path("EXPENSES.DCX");
        let data = foxpro_fixture("EXPENSES.DCX");
        let out = match Foxpro.extract(&data, &path).expect("a compound index") {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("text"),
        };
        assert!(out.contains("tag 1: OBJECTNAME"), "{out}");
        assert!(out.contains("tag 2: OBJECTTYPE"), "{out}");
        assert!(
            out.contains("key expression: STR(parentid)+objecttype+LOWER(objectname)\n"),
            "{out}"
        );
        assert!(
            out.contains("key expression: STR(parentid)+objecttype\n"),
            "{out}"
        );
        assert!(out.contains("for expression: .NOT.DELETED()"), "{out}");
        assert!(out.contains("key length: 148 bytes"), "{out}");
        assert!(out.contains("key length: 20 bytes"), "{out}");
        assert!(
            out.contains("row 1: \"         1Database  database\""),
            "{out}"
        );
        assert!(out.contains("row 1: \"         1Database\""), "{out}");
        assert!(
            out.contains("row 57: \"        34Relation  relation 1\""),
            "{out}"
        );
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_rows_the_index_points_at_are_the_rows_the_container_keeps() {
        let dbc = foxpro_fixture("EXPENSES.DBC");
        let data = foxpro_fixture("EXPENSES.DCX");
        let header_size = u16::from_le_bytes([dbc[8], dbc[9]]) as usize;
        let record_size = u16::from_le_bytes([dbc[10], dbc[11]]) as usize;
        let rows = u32::from_le_bytes([dbc[4], dbc[5], dbc[6], dbc[7]]) as usize;

        let mut kept: Vec<u32> = Vec::new();
        for row in 0..rows {
            if dbc[header_size + row * record_size] != b'*' {
                kept.push(row as u32 + 1);
            }
        }
        assert_eq!(kept.len(), 57, "57 of the container's 59 rows are kept");

        let index = CompoundIndex::open(&data).expect("a compound index");
        let tags = index.tags().expect("its tags");
        assert_eq!(tags.len(), 2);
        for tag in &tags {
            let keys = cdx_tree(&data, tag.root, tag.key_len).expect("the tree of the tag");
            let mut pointed: Vec<u32> = keys.iter().map(|k| k.record).collect();
            pointed.sort_unstable();
            pointed.dedup();
            assert_eq!(pointed, kept, "the rows of the tag {}", tag.name);
            for key in &keys {
                let row = key.record as usize - 1;
                let parent = dbf_cell(&dbc, row, "PARENTID");
                let parent = u32::from_le_bytes([parent[0], parent[1], parent[2], parent[3]]);
                let kind = String::from_utf8_lossy(&dbf_cell(&dbc, row, "OBJECTTYPE")).into_owned();
                let name = String::from_utf8_lossy(&dbf_cell(&dbc, row, "OBJECTNAME")).into_owned();
                let want = match tag.name.as_str() {
                    "OBJECTNAME" => format!("{parent:>10}{kind}{}", name.to_lowercase()),
                    "OBJECTTYPE" => format!("{parent:>10}{kind}"),
                    other => panic!("an unexpected tag: {other}"),
                };
                let got = String::from_utf8_lossy(&key.bytes).into_owned();
                assert_eq!(got, want.trim_end(), "the key of row {}", key.record);
            }
        }
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_header_of_the_compound_index_says_what_the_format_says() {
        let data = foxpro_fixture("EXPENSES.DCX");
        assert_eq!(
            u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
            1024
        );
        assert_eq!(u16::from_le_bytes([data[0x0c], data[0x0d]]), 10);
        assert_eq!(data[0x0e], 0xe0);
        assert_eq!(
            u16::from_le_bytes([data[1536 + 0x0c], data[1536 + 0x0d]]),
            148
        );
        assert_eq!(data[1536 + 0x0e], 0x68);
        assert_eq!(
            u16::from_le_bytes([data[3072 + 0x0c], data[3072 + 0x0d]]),
            20
        );
        assert_eq!(data[3072 + 0x0e], 0x68);
        let siblings = |at: usize| {
            (
                u32::from_le_bytes([data[at + 4], data[at + 5], data[at + 6], data[at + 7]]),
                u32::from_le_bytes([data[at + 8], data[at + 9], data[at + 10], data[at + 11]]),
            )
        };
        assert_eq!(siblings(4608), (5120, 5632));
        assert_eq!(siblings(5120), (0xffff_ffff, 4608));
        assert_eq!(siblings(5632), (4608, 0xffff_ffff));
        for (offset, keys, key_len) in [
            (1024usize, 2u16, 10usize),
            (4096, 57, 20),
            (4608, 18, 148),
            (5120, 22, 148),
            (5632, 17, 148),
        ] {
            let node = CdxNode::read(&data, offset).expect("a node");
            let leaf = node.leaf.as_ref().expect("a leaf");
            assert_eq!(node.keys, keys, "the number of keys of the leaf");
            assert_eq!(
                leaf.info_len * 8,
                (leaf.record_bits + leaf.dup_bits + leaf.trail_bits) as usize,
                "the widths of the fields of an entry"
            );
            assert_eq!(leaf.record_mask, (1u32 << leaf.record_bits) - 1);
            let read = cdx_leaf_keys(&data, &node, leaf, key_len).expect("the keys of the leaf");
            assert_eq!(read.len(), node.keys as usize);
            let mut stored = 0usize;
            for index in 0..node.keys as usize {
                let entry = cdx_entry(&data, &node, leaf, index).expect("an entry");
                stored += key_len - entry.dup as usize - entry.trail as usize;
            }
            assert_eq!(
                leaf.free_space as usize,
                CDX_BLOCK - CDX_LEAF_HEADER - keys as usize * leaf.info_len - stored,
                "the free space of the leaf"
            );
        }
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn every_compound_index_of_the_corpus_is_read() {
        for (name, tags, rows) in [
            ("expense categories.CDX", 1, 5),
            ("expense details.CDX", 3, 6),
            ("expense reports.CDX", 3, 3),
        ] {
            let path = foxpro_path(name);
            let data = foxpro_fixture(name);
            let out = match Foxpro.extract(&data, &path).expect("a compound index") {
                Outcome::Text(t) => String::from_utf8(t).unwrap(),
                _ => panic!("text"),
            };
            let counted = out.matches("\ntag ").count();
            assert_eq!(counted, tags, "{name} holds {counted} tags:\n{out}");
            for line in out.lines().filter(|l| l.starts_with("  rows: ")) {
                let n: usize = line
                    .trim_start_matches("  rows: ")
                    .parse()
                    .unwrap_or_else(|_| panic!("{name}: {line}"));
                assert_eq!(n, rows, "{name} says {n} rows:\n{out}");
            }
            assert!(out.contains("row 1:"), "{name} names no row:\n{out}");
        }
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn a_compound_index_of_a_table_holds_every_tag() {
        let path = foxpro_path("employees.CDX");
        let data = foxpro_fixture("employees.CDX");
        let out = match Foxpro.extract(&data, &path).expect("a compound index") {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("text"),
        };
        for name in [
            "DEPARTMENT",
            "EMAILNAME",
            "LASTNAME",
            "POSTALCODE",
            "PRIMARYKEY",
        ] {
            assert!(out.contains(&format!(": {name}\n")), "{out}");
        }
        assert!(out.contains("key expression: departmentname\n"), "{out}");
        assert!(out.contains("key expression: employeeid\n"), "{out}");
        assert!(out.contains("key length: 50 bytes"), "{out}");
        assert!(out.contains("key length: 4 bytes"), "{out}");
        assert!(out.contains("row 3: \"Marketing\""), "{out}");
        assert!(out.contains("row 1: \"Sales\""), "{out}");
        assert!(out.contains("row 1: 0x80000001"), "{out}");
        assert!(out.contains("rows: 3"), "{out}");
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn a_file_that_is_not_a_compound_index_is_declined() {
        assert!(Foxpro.extract(&vec![0u8; 1024], "x.dcx").is_err());
        assert!(Foxpro.extract(&vec![0u8; 1024], "x.cdx").is_err());
        let dbc = foxpro_fixture("EXPENSES.DBC");
        assert!(Foxpro.extract(&dbc, "x.dcx").is_err());
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn the_container_goes_to_the_reader_that_has_its_memo_file() {
        // `foxpro` must precede `dbf` so `.dbc` files resolve sibling `.dct` memos.
        let reg = rgx_core::Registry::new(crate::adapters());
        let names: Vec<&str> = reg
            .candidates_for_path("sales.dbc")
            .map(|a| a.name())
            .collect();
        assert_eq!(names.first(), Some(&"foxpro"), "{names:?}");
        assert!(names.contains(&"dbf"), "{names:?}");
    }

    #[test]
    #[cfg(feature = "foxpro")]
    fn foxpro_never_panics_on_arbitrary_bytes() {
        rgx_core::fuzzkit::assert_never_panics(
            vec![
                ("container", foxpro_fixture("EXPENSES.DBC")),
                ("memo", foxpro_fixture("EXPENSES.DCT")),
                ("index", foxpro_fixture("EXPENSES.DCX")),
                ("empty", vec![]),
                ("zeros", vec![0u8; 1024]),
            ],
            200,
            "foxpro",
            |data| {
                let _ = Foxpro.extract(data, "nowhere/x.dbc");
                let _ = Foxpro.extract(data, "nowhere/x.dct");
                let _ = Foxpro.extract(data, "nowhere/x.dcx");
            },
        );
    }
}
