// SPDX-License-Identifier: Apache-2.0

//! The persistent index of a file's facts.
//!
//! **What this is.** A file's facts are the names and values the pipeline
//! knows about it: the path, the extension, the format, the MIME type, the
//! language, and whatever the adapter that answered for it reported —
//! `mail.from`, `exif.gps`, `table.column`. Today they are assembled,
//! tested against `--filter`, and thrown away: the next run assembles them
//! again. That is the filter's own bargain — it is applied per file, the
//! way the pattern is — and it is why a question about a corpus that
//! changes once costs a full extraction pass every time it is asked.
//!
//! **What this changes.** The facts are kept on disk, keyed by the file
//! they belong to, so that a second question about the same corpus is
//! answered from the index instead of from the adapters.
//!
//! **The unit of the index is the path, not the file.** A member of an
//! archive inherits the container's facts, and the container's facts are
//! about the container. The index stores what the pipeline computed for a
//! *path*, and a path is either a real path or a logical member path
//! (`archive.zip!inner.txt`). Both go in, because a query about a member
//! is a query a user can ask and an answer that dropped it would be a
//! silent loss.
//!
//! **What identifies a path here.** The size and the modification time —
//! the same pair the extraction cache keys on (`src/cache.rs`). It is a
//! weaker identity than the cache's content hash, and deliberately so:
//! hashing the content of every file to decide whether the index is stale
//! would cost a full read of the corpus, which is the thing the index
//! exists to avoid. The trade is stated rather than hidden: a file
//! rewritten with the same length and the same modification time keeps its
//! old facts.
//!
//! # The on-disk format
//!
//! **JSON Lines.** One JSON object per line, one line per path:
//!
//! ```text
//! {"path":"a.pdf","size":1024,"mtime":1700000000,"facts":{"mime":"application/pdf"}}
//! ```
//!
//! **Why JSON and not a binary format.** The token index (`.ugi`) is
//! binary because it holds postings, and postings are counted. This one
//! holds names and values that a human reads: `rgx --facts-index` on a
//! directory is supposed to be answerable with `grep`, and an index that
//! cannot be read with the tool the project exists to replace is an
//! index nobody will inspect. The facts are also the export format, so
//! there is one shape rather than two.
//!
//! The `facts` object maps a fact's name to its value. A name that
//! appears twice — two facts with the same name are two chances to match
//! in the filter — cannot be written at all: JSON holds one value per
//! name, and an index that silently kept the last would answer a
//! `--filter` the live walk answers differently. [`FactsIndex::to_jsonl`]
//! refuses the record and names it, so the loss is a refusal rather than
//! a wrong answer.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::filter::{Expr, Field, Filter, Op};
use crate::tanukijson;
use crate::tanukijson::tesla::{JsonMask, build_query512};
use crate::tanukijson::venturi::{
    ShredConfig, VenturiQuery, VenturiQueryStats, VenturiStore, ZoneMap,
};

/// One path's facts, as the index stores them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The path the facts belong to: a real path, or a logical member path
    /// with `!` between the container and the member.
    pub path: String,
    /// The size of the file in bytes, as it was when the facts were taken.
    pub size: u64,
    /// The modification time of the file, in seconds since the epoch.
    pub mtime: i64,
    /// The facts themselves.
    pub facts: Vec<Field>,
}

impl Record {
    /// A record for `path` with the given facts and no file stamp.
    ///
    /// The stamp is zeroed rather than absent: the index's contract is
    /// that a record says when it was taken, and a caller that has no
    /// stamp to give is saying "at the epoch", which is falsifiable in
    /// the same way any other wrong stamp is.
    pub fn new(path: &str, facts: Vec<Field>) -> Self {
        Record {
            path: path.to_string(),
            size: 0,
            mtime: 0,
            facts,
        }
    }

    /// Whether the file this record describes still looks the same.
    ///
    /// The stamp is the pair the extraction cache keys on: the size and
    /// the modification time. A record whose file no longer matches is
    /// stale, and the caller must not answer from it as if it were
    /// current.
    pub fn is_fresh(&self, size: u64, mtime: i64) -> bool {
        self.size == size && self.mtime == mtime
    }
}

/// The persistent index of a corpus's facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactsIndex {
    /// The records, in the order they were read.
    pub records: Vec<Record>,
}

impl FactsIndex {
    /// An empty index.
    pub fn new() -> Self {
        FactsIndex {
            records: Vec::new(),
        }
    }

    /// The record for `path`, when the index has one.
    pub fn get(&self, path: &str) -> Option<&Record> {
        self.records.iter().find(|r| r.path == path)
    }

    /// Whether the index holds a record for `path` that is still fresh.
    ///
    /// Both halves matter: the record has to exist, and the file it
    /// describes has to still be the file it was taken from.
    pub fn is_fresh(&self, path: &str, size: u64, mtime: i64) -> bool {
        self.get(path)
            .map(|r| r.is_fresh(size, mtime))
            .unwrap_or(false)
    }

    /// The index as JSON Lines: one object per line, one line per record.
    ///
    /// The order is the order of the records, so a query that reads the
    /// file back gets the same order it was written in.
    ///
    /// A record holding the same fact name twice is refused: the JSON
    /// object holds one value per name, and the reader would keep the
    /// last — an index that answers a `--filter` differently from the
    /// live walk is worse than one that says it cannot be written.
    pub fn to_jsonl(&self) -> Result<String, String> {
        let mut out = String::new();
        for rec in &self.records {
            out.push_str("{\"path\":");
            out.push_str(&quote(&rec.path));
            out.push_str(",\"size\":");
            out.push_str(&rec.size.to_string());
            out.push_str(",\"mtime\":");
            out.push_str(&rec.mtime.to_string());
            out.push_str(",\"facts\":{");
            let mut first = true;
            let mut seen: Vec<&str> = Vec::new();
            for fact in &rec.facts {
                if seen.contains(&fact.name.as_str()) {
                    return Err(alloc::format!(
                        "record {} holds the fact {:?} twice, and one JSON \
                         object cannot hold two values for one name",
                        rec.path,
                        fact.name
                    ));
                }
                seen.push(&fact.name);
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&quote(&fact.name));
                out.push(':');
                out.push_str(&quote(&fact.value));
            }
            out.push_str("}}\n");
        }
        Ok(out)
    }

    /// Read an index back from JSON Lines.
    ///
    /// Returns the line number and the reason for the first line that
    /// does not parse. A line that is not an object, or that is missing
    /// `path`, is an error rather than a skipped line: a truncated index
    /// that answers for the lines it could read is an index that lies
    /// about the corpus.
    pub fn from_jsonl(text: &str) -> Result<FactsIndex, String> {
        let mut records = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let lineno = n + 1;
            if line.trim().is_empty() {
                continue;
            }
            let tape = tanukijson::parse_tape(line)
                .map_err(|e| alloc::format!("line {lineno}: invalid JSON: {e}"))?;
            let root = tape.root();
            let path = match root.get("path").and_then(|v| v.as_str()) {
                Some(p) => p.to_string(),
                None => return Err(alloc::format!("line {lineno}: no \"path\"")),
            };
            let size = match root.get("size").and_then(|v| v.as_u64()) {
                Some(s) => s,
                None => return Err(alloc::format!("line {lineno}: no \"size\"")),
            };
            let mtime = match root.get("mtime").and_then(|v| v.as_i64()) {
                Some(m) => m,
                None => return Err(alloc::format!("line {lineno}: no \"mtime\"")),
            };
            let facts_value = root
                .get("facts")
                .ok_or_else(|| alloc::format!("line {lineno}: no \"facts\""))?;
            if !facts_value.is_object() {
                return Err(alloc::format!("line {lineno}: \"facts\" is not an object"));
            }
            let mut facts = Vec::new();
            for (key, value) in facts_value.object_iter() {
                let text = match value.as_str() {
                    Some(t) => t.to_string(),
                    None => {
                        return Err(alloc::format!(
                            "line {lineno}: fact {key:?} is not a string"
                        ));
                    }
                };
                facts.push(Field {
                    name: key.to_string(),
                    value: text,
                });
            }
            records.push(Record {
                path,
                size,
                mtime,
                facts,
            });
        }
        Ok(FactsIndex { records })
    }
}

/// A JSON string, quoted and escaped.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str("\\u");
                let code = c as u32;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push(HEX[((code >> 12) & 0xf) as usize] as char);
                out.push(HEX[((code >> 8) & 0xf) as usize] as char);
                out.push(HEX[((code >> 4) & 0xf) as usize] as char);
                out.push(HEX[(code & 0xf) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The facts of one record, as the filter's predicates see them.
///
/// A convenience for the query path: the index holds them in the order
/// they were read, and a predicate does not care about the order, but
/// the order is kept anyway because a fact's name is what a predicate
/// names and a file that has two of the same name is a file with two
/// chances to match.
pub fn facts_of(record: &Record) -> &[Field] {
    &record.facts
}

// ---------------------------------------------------------------------------
// Venturi Tier 2 shredded-stripe accelerator sidecar
// ---------------------------------------------------------------------------

const VENTURI_STAMP_VERSION: u32 = 1;
const VENTURI_STRIPE_ROWS: usize = 4_096;

/// Summary counters returned when querying `.rgx-facts` through Venturi Tier 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VenturiFactsStats {
    pub total_rows: usize,
    pub candidate_rows: usize,
    pub total_stripes: usize,
    pub pruned_stripes: usize,
    pub bytes_read: u64,
    pub used_venturi: bool,
}

/// Companion Venturi Tier 2 store directory for a `.rgx-facts.jsonl` index file.
pub fn venturi_sidecar_path(jsonl_path: &Path) -> PathBuf {
    let mut os = jsonl_path.as_os_str().to_os_string();
    os.push(".venturi");
    PathBuf::from(os)
}

fn jsonl_stamp(jsonl_path: &Path) -> Result<String, String> {
    let md = fs::metadata(jsonl_path)
        .map_err(|e| alloc::format!("cannot stat {}: {e}", jsonl_path.display()))?;
    let mtime_nanos = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(alloc::format!(
        "v{VENTURI_STAMP_VERSION}:{}:{mtime_nanos}",
        md.len()
    ))
}

fn sidecar_is_fresh(sidecar_dir: &Path, expected_stamp: &str) -> bool {
    if !sidecar_dir.join("catalog.tvc").is_file() {
        return false;
    }
    match fs::read_to_string(sidecar_dir.join(".stamp")) {
        Ok(s) => s.trim() == expected_stamp,
        Err(_) => false,
    }
}

fn encode_venturi_ingest_ndjson(index: &FactsIndex) -> Result<String, String> {
    let mut out = String::with_capacity(index.records.len().saturating_mul(192));
    for rec in &index.records {
        let mut seen: Vec<&str> = Vec::new();
        let mut ext_lc: Option<String> = None;
        let mut format_lc: Option<String> = None;
        let mut mime_lc: Option<String> = None;
        let mut lang_lc: Option<String> = None;
        let mut n_lines: Option<u64> = None;
        let mut n_words: Option<u64> = None;
        let mut n_pages: Option<u64> = None;
        let mut n_size: Option<u64> = None;

        for f in &rec.facts {
            if seen.contains(&f.name.as_str()) {
                return Err(alloc::format!(
                    "record {} holds the fact {:?} twice, and one JSON \
                     object cannot hold two values for one name",
                    rec.path,
                    f.name
                ));
            }
            seen.push(&f.name);
            match f.name.as_str() {
                "ext" if ext_lc.is_none() => ext_lc = Some(f.value.to_ascii_lowercase()),
                "format" if format_lc.is_none() => format_lc = Some(f.value.to_ascii_lowercase()),
                "mime" if mime_lc.is_none() => mime_lc = Some(f.value.to_ascii_lowercase()),
                "lang" if lang_lc.is_none() => lang_lc = Some(f.value.to_ascii_lowercase()),
                "lines" if n_lines.is_none() => n_lines = f.value.trim().parse::<u64>().ok(),
                "words" if n_words.is_none() => n_words = f.value.trim().parse::<u64>().ok(),
                "pages" | "pdf.pages" if n_pages.is_none() => {
                    n_pages = f.value.trim().parse::<u64>().ok();
                }
                "size" if n_size.is_none() => n_size = f.value.trim().parse::<u64>().ok(),
                _ => {}
            }
        }

        out.push_str("{\"path\":");
        out.push_str(&quote(&rec.path));
        out.push_str(",\"size\":");
        out.push_str(&rec.size.to_string());
        out.push_str(",\"mtime\":");
        out.push_str(&rec.mtime.to_string());
        if let Some(ref v) = ext_lc {
            out.push_str(",\"_ext_lc\":");
            out.push_str(&quote(v));
        }
        if let Some(ref v) = format_lc {
            out.push_str(",\"_format_lc\":");
            out.push_str(&quote(v));
        }
        if let Some(ref v) = mime_lc {
            out.push_str(",\"_mime_lc\":");
            out.push_str(&quote(v));
        }
        if let Some(ref v) = lang_lc {
            out.push_str(",\"_lang_lc\":");
            out.push_str(&quote(v));
        }
        if let Some(v) = n_lines {
            out.push_str(",\"_n_lines\":");
            out.push_str(&v.to_string());
        }
        if let Some(v) = n_words {
            out.push_str(",\"_n_words\":");
            out.push_str(&v.to_string());
        }
        if let Some(v) = n_pages {
            out.push_str(",\"_n_pages\":");
            out.push_str(&v.to_string());
        }
        if let Some(v) = n_size {
            out.push_str(",\"_n_size\":");
            out.push_str(&v.to_string());
        }
        out.push_str(",\"facts\":{");
        for (i, fact) in rec.facts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&quote(&fact.name));
            out.push(':');
            out.push_str(&quote(&fact.value));
        }
        out.push_str("}}\n");
    }
    Ok(out)
}

/// Builds or rebuilds the Venturi Tier 2 shredded-stripe sidecar beside `jsonl_path`
/// from an already-materialized [`FactsIndex`].
pub fn build_venturi_sidecar_for_index(
    jsonl_path: &Path,
    index: &FactsIndex,
) -> Result<PathBuf, String> {
    let stamp = jsonl_stamp(jsonl_path)?;
    let sidecar_dir = venturi_sidecar_path(jsonl_path);
    let tmp_dir = {
        let mut os = sidecar_dir.as_os_str().to_os_string();
        os.push(".tmp");
        PathBuf::from(os)
    };
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    let cfg = ShredConfig {
        max_columns: 64,
        min_freq_pct: 1,
        dict_cardinality_limit: 4096,
        build_raw_sig512: true,
        max_shred_depth: 2,
    };
    let mut store = VenturiStore::create(&tmp_dir, None, cfg)
        .map_err(|e| alloc::format!("venturi create {}: {e}", tmp_dir.display()))?;
    store.set_stripe_rows(VENTURI_STRIPE_ROWS);
    if !index.records.is_empty() {
        let ndjson = encode_venturi_ingest_ndjson(index)?;
        store
            .ingest_ndjson(&ndjson)
            .map_err(|e| alloc::format!("venturi ingest {}: {e}", tmp_dir.display()))?;
    }
    fs::write(tmp_dir.join(".stamp"), stamp.as_bytes())
        .map_err(|e| alloc::format!("venturi stamp {}: {e}", tmp_dir.display()))?;

    if sidecar_dir.exists() {
        fs::remove_dir_all(&sidecar_dir)
            .map_err(|e| alloc::format!("venturi replace {}: {e}", sidecar_dir.display()))?;
    }
    fs::rename(&tmp_dir, &sidecar_dir)
        .map_err(|e| alloc::format!("venturi publish {}: {e}", sidecar_dir.display()))?;
    Ok(sidecar_dir)
}

/// Builds or rebuilds the Venturi Tier 2 shredded-stripe sidecar beside `jsonl_path`.
pub fn build_venturi_sidecar(jsonl_path: &Path) -> Result<PathBuf, String> {
    let text = fs::read_to_string(jsonl_path)
        .map_err(|e| alloc::format!("cannot read {}: {e}", jsonl_path.display()))?;
    let index = FactsIndex::from_jsonl(&text)?;
    build_venturi_sidecar_for_index(jsonl_path, &index)
}

fn collect_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::And(a, b) => {
            collect_conjuncts(a, out);
            collect_conjuncts(b, out);
        }
        other => out.push(other),
    }
}

fn catalog_has_dict_col(store: &VenturiStore, pointer: &str) -> bool {
    let stripes = &store.catalog().stripes;
    !stripes.is_empty()
        && stripes.iter().all(|s| {
            s.columns
                .iter()
                .find(|c| c.pointer == pointer)
                .is_some_and(|c| matches!(c.zone_map, ZoneMap::DictStr { .. }))
        })
}

fn catalog_has_str_col(store: &VenturiStore, pointer: &str) -> bool {
    let stripes = &store.catalog().stripes;
    !stripes.is_empty()
        && stripes.iter().all(|s| {
            s.columns
                .iter()
                .find(|c| c.pointer == pointer)
                .is_some_and(|c| {
                    matches!(c.zone_map, ZoneMap::RawStr { .. } | ZoneMap::DictStr { .. })
                })
        })
}

fn catalog_has_u64_col(store: &VenturiStore, pointer: &str) -> bool {
    let stripes = &store.catalog().stripes;
    !stripes.is_empty()
        && stripes.iter().all(|s| {
            s.columns
                .iter()
                .find(|c| c.pointer == pointer)
                .is_some_and(|c| matches!(c.zone_map, ZoneMap::U64 { .. }))
        })
}

fn push_filter_predicates<'a>(
    store: &'a VenturiStore,
    mut query: VenturiQuery<'a>,
    expr: &Expr,
) -> (VenturiQuery<'a>, bool) {
    let mut clauses = Vec::new();
    collect_conjuncts(expr, &mut clauses);
    let mut pushed_any = false;

    for clause in clauses {
        let Expr::Predicate { path, op, value } = clause else {
            continue;
        };
        let lc_col = match path.as_str() {
            "ext" => Some("/_ext_lc"),
            "format" => Some("/_format_lc"),
            "mime" => Some("/_mime_lc"),
            "lang" => Some("/_lang_lc"),
            _ => None,
        };
        if let Some(col) = lc_col {
            match op {
                Op::Equals if catalog_has_dict_col(store, col) => {
                    query = query.where_dict_eq(col, &value.to_ascii_lowercase());
                    pushed_any = true;
                }
                Op::Contains
                    if !value.is_empty() && value.is_ascii() && catalog_has_str_col(store, col) =>
                {
                    let needle = value.to_ascii_lowercase();
                    if let Some(mask) = JsonMask::literal(needle.as_bytes()) {
                        let sigs = build_query512(&needle).into_iter().collect();
                        query = query.where_raw_contains(col, sigs, Some(mask));
                        pushed_any = true;
                    }
                }
                _ => {}
            }
            continue;
        }

        let u64_col = match path.as_str() {
            "lines" => Some("/_n_lines"),
            "words" => Some("/_n_words"),
            "pages" | "pdf.pages" => Some("/_n_pages"),
            "size" => Some("/_n_size"),
            _ => None,
        };
        if let (Some(col), Ok(target)) = (u64_col, value.trim().parse::<u64>())
            && catalog_has_u64_col(store, col)
        {
            match op {
                Op::Equals => {
                    query = query.where_u64_eq(col, target);
                    pushed_any = true;
                }
                Op::Greater => {
                    query = query.where_u64_gt(col, target);
                    pushed_any = true;
                }
                Op::GreaterEq => {
                    query = query.where_u64_between(col, target, u64::MAX);
                    pushed_any = true;
                }
                Op::LessEq => {
                    query = query.where_u64_between(col, 0, target);
                    pushed_any = true;
                }
                Op::Less if target > 0 => {
                    query = query.where_u64_between(col, 0, target - 1);
                    pushed_any = true;
                }
                Op::Less => {
                    query = query.where_u64_eq(col, 0).where_u64_gt(col, 0);
                    pushed_any = true;
                }
                _ => {}
            }
        }
    }
    (query, pushed_any)
}

fn parse_reconstructed_record(line: &str) -> Result<Record, String> {
    let tape = tanukijson::parse_tape(line)
        .map_err(|e| alloc::format!("venturi reconstructed invalid JSON: {e}"))?;
    let root = tape.root();
    let path = root
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "venturi record missing path".to_string())?
        .to_string();
    let size = root
        .get("size")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "venturi record missing size".to_string())?;
    let mtime = root
        .get("mtime")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "venturi record missing mtime".to_string())?;
    let facts_val = root
        .get("facts")
        .ok_or_else(|| "venturi record missing facts".to_string())?;
    if !facts_val.is_object() {
        return Err("venturi record facts is not an object".to_string());
    }
    let mut facts = Vec::new();
    for (k, v) in facts_val.object_iter() {
        let val = v
            .as_str()
            .ok_or_else(|| alloc::format!("venturi fact {k:?} is not a string"))?;
        facts.push(Field {
            name: k.to_string(),
            value: val.to_string(),
        });
    }
    Ok(Record {
        path,
        size,
        mtime,
        facts,
    })
}

/// Queries `.rgx-facts` using its Venturi Tier 2 shredded-stripe sidecar when possible.
///
/// - If the sidecar is missing or stale vs `.rgx-facts.jsonl`, builds/cracks it lazily.
/// - Returns `Ok(None)` if the sidecar cannot be opened or built (e.g., read-only directory),
///   allowing the caller to fall back transparently to scanning the JSONL file directly.
/// - Runs exact [`crate::filter::matches`] verification over the candidate rows so results are
///   guaranteed identical to a full JSONL scan even for `OR`, `NOT`, case-sensitive `=`,
///   and dynamic `_residual` adapter fields.
pub fn query_venturi_sidecar(
    jsonl_path: &Path,
    filter: Option<&Filter>,
    verify_crc: bool,
) -> Result<Option<(Vec<Record>, VenturiFactsStats)>, String> {
    let Ok(stamp) = jsonl_stamp(jsonl_path) else {
        return Ok(None);
    };
    let sidecar_dir = venturi_sidecar_path(jsonl_path);
    if !sidecar_is_fresh(&sidecar_dir, &stamp) && build_venturi_sidecar(jsonl_path).is_err() {
        return Ok(None);
    }

    let Ok(store) = VenturiStore::open(&sidecar_dir) else {
        return Ok(None);
    };
    let store = store.with_verify_crc(verify_crc);
    let total_rows = store.total_rows() as usize;
    if total_rows == 0 {
        return Ok(Some((
            Vec::new(),
            VenturiFactsStats {
                total_rows: 0,
                candidate_rows: 0,
                total_stripes: store.catalog().stripes.len(),
                pruned_stripes: 0,
                bytes_read: 0,
                used_venturi: true,
            },
        )));
    }

    let query = store.query();
    let (query, _pushed) = match filter {
        Some(f) => push_filter_predicates(&store, query, &f.expr),
        None => (query, false),
    };
    let (rows_json, vstats): (Vec<String>, VenturiQueryStats) = query
        .reconstruct_rows()
        .map_err(|e| alloc::format!("venturi query failed: {e}"))?;

    let mut out = Vec::with_capacity(rows_json.len());
    for line in &rows_json {
        let rec = parse_reconstructed_record(line)?;
        let keep = match filter {
            Some(f) => f.matches(&rec.facts),
            None => true,
        };
        if keep {
            out.push(rec);
        }
    }

    let stats = VenturiFactsStats {
        total_rows,
        candidate_rows: rows_json.len(),
        total_stripes: vstats.total_stripes,
        pruned_stripes: vstats.pruned_stripes,
        bytes_read: vstats.bytes_read,
        used_venturi: true,
    };
    Ok(Some((out, stats)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn record(path: &str, size: u64) -> Record {
        let mut r = Record::new(
            path,
            vec![
                Field::new("format", "pdf"),
                Field::new("mime", "application/pdf"),
            ],
        );
        r.size = size;
        r.mtime = 1_700_000_000;
        r
    }

    #[test]
    fn round_trip_keeps_the_records() {
        let mut idx = FactsIndex::new();
        idx.records.push(record("a.pdf", 10));
        idx.records.push(record("dir/b.zip!inner.txt", 20));
        let text = idx.to_jsonl().expect("writes");
        let back = FactsIndex::from_jsonl(&text).expect("round-trip");
        assert_eq!(back, idx);
    }

    #[test]
    fn an_empty_index_round_trips() {
        let idx = FactsIndex::new();
        assert_eq!(idx.to_jsonl().expect("writes"), "");
        let back = FactsIndex::from_jsonl(&idx.to_jsonl().expect("writes")).expect("round-trip");
        assert!(back.records.is_empty());
    }

    #[test]
    fn a_value_with_a_quote_survives_the_round_trip() {
        let mut r = Record::new("a.txt", vec![Field::new("note", "he said \"hi\"")]);
        r.size = 1;
        r.mtime = 2;
        let mut idx = FactsIndex::new();
        idx.records.push(r);
        let back = FactsIndex::from_jsonl(&idx.to_jsonl().expect("writes")).expect("round-trip");
        assert_eq!(back.records[0].facts[0].value, "he said \"hi\"");
    }

    #[test]
    fn a_value_with_a_newline_survives_the_round_trip() {
        let mut r = Record::new("a.txt", vec![Field::new("note", "one\ntwo")]);
        r.size = 1;
        r.mtime = 2;
        let mut idx = FactsIndex::new();
        idx.records.push(r);
        let text = idx.to_jsonl().expect("writes");
        assert_eq!(text.lines().count(), 1);
        let back = FactsIndex::from_jsonl(&text).expect("round-trip");
        assert_eq!(back.records[0].facts[0].value, "one\ntwo");
    }

    #[test]
    fn a_record_with_one_fact_name_twice_is_refused() {
        // Two facts with the same name are two chances to match in the
        // live filter, and one JSON object holds one value per name: the
        // writer refuses the record rather than keeping the last value
        // and answering a filter the walk answers differently.
        let mut r = Record::new(
            "a.pdf",
            vec![Field::new("author", "ana"), Field::new("author", "bo")],
        );
        r.size = 1;
        r.mtime = 2;
        let mut idx = FactsIndex::new();
        idx.records.push(r);
        let err = idx.to_jsonl().expect_err("the duplicate must be refused");
        assert!(err.contains("a.pdf"), "{err}");
        assert!(err.contains("author"), "{err}");
    }

    #[test]
    fn a_line_that_is_not_an_object_is_an_error() {
        let err = FactsIndex::from_jsonl("[1,2,3]").expect_err("must fail");
        assert!(err.contains("path"), "{err}");
    }

    #[test]
    fn a_line_without_a_path_is_an_error() {
        let err = FactsIndex::from_jsonl("{\"size\":1}").expect_err("must fail");
        assert!(err.contains("path"), "{err}");
    }

    #[test]
    fn a_line_that_is_not_json_names_the_line() {
        let good = "{\"path\":\"a\",\"size\":1,\"mtime\":0,\"facts\":{}}";
        let err = FactsIndex::from_jsonl(&format!("{good}\nnot json")).expect_err("must fail");
        assert!(err.contains("line 2"), "{err}");
    }

    #[test]
    fn a_stamp_that_moved_is_not_fresh() {
        let r = record("a.pdf", 10);
        assert!(r.is_fresh(10, 1_700_000_000));
        assert!(!r.is_fresh(11, 1_700_000_000));
        assert!(!r.is_fresh(10, 1_700_000_001));
    }

    #[test]
    fn a_record_with_no_stamp_matches_only_a_file_from_the_epoch() {
        // A record built without a stamp says "at the epoch", and that is
        // falsifiable in the same way any other stamp is. It matches a
        // file whose own stamp is the epoch -- a file that was never
        // really written -- and nothing else.
        let r = Record::new("a.pdf", vec![]);
        assert!(r.is_fresh(0, 0));
        assert!(!r.is_fresh(100, 1_700_000_000));
        assert!(!r.is_fresh(0, 1_700_000_000));
    }

    #[test]
    fn venturi_sidecar_prunes_stripes_and_matches_jsonl_losslessly() {
        let mut idx = FactsIndex::new();
        for i in 0..9_000usize {
            let (ext, format, mime, lines) = if i == 123 || i == 7_777 {
                ("pdf", "pdf", "application/pdf", "420")
            } else if i % 2 == 0 {
                ("txt", "raw", "text/plain", "12")
            } else {
                ("rs", "raw", "text/rust", "80")
            };
            let mut r = Record::new(
                &format!("dir/file_{i}.{ext}"),
                vec![
                    Field::new("format", format),
                    Field::new("ext", ext),
                    Field::new("mime", mime),
                    Field::new("lines", lines),
                    Field::new("custom.tag", if i == 7_777 { "gold" } else { "silver" }),
                ],
            );
            r.size = (i as u64) * 10;
            r.mtime = 1_700_000_000;
            idx.records.push(r);
        }

        let dir =
            std::env::temp_dir().join(format!("rgx-venturi-facts-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let jsonl = dir.join(".rgx-facts.jsonl");
        fs::write(&jsonl, idx.to_jsonl().unwrap()).unwrap();

        let sidecar = build_venturi_sidecar_for_index(&jsonl, &idx).expect("build sidecar");
        assert!(sidecar.join("catalog.tvc").is_file());

        // Selective query should prune non-matching stripes via ZoneMaps.
        let filter = Filter::parse("ext:=pdf AND lines:>100").unwrap();
        let (hits, stats) = query_venturi_sidecar(&jsonl, Some(&filter), true)
            .expect("query succeeds")
            .expect("venturi active");
        assert!(stats.used_venturi);
        assert!(stats.total_stripes >= 2);
        assert!(
            stats.candidate_rows < stats.total_rows,
            "expected Venturi pruning: candidates={} total={}",
            stats.candidate_rows,
            stats.total_rows
        );
        let paths: Vec<&str> = hits.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, vec!["dir/file_123.pdf", "dir/file_7777.pdf"]);

        // Residual / OR / NOT / dynamic field parity against full JSONL scan.
        let dyn_filter = Filter::parse("(ext:=pdf AND custom.tag:=gold) OR ext:rs").unwrap();
        let (dyn_hits, _) = query_venturi_sidecar(&jsonl, Some(&dyn_filter), true)
            .unwrap()
            .unwrap();
        let expected: Vec<String> = idx
            .records
            .iter()
            .filter(|r| dyn_filter.matches(&r.facts))
            .map(|r| r.path.clone())
            .collect();
        let got: Vec<String> = dyn_hits.into_iter().map(|r| r.path).collect();
        assert_eq!(got, expected);

        let _ = fs::remove_dir_all(&dir);
    }
}
