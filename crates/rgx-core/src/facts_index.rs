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
        let mut buf = Vec::with_capacity(self.records.len().saturating_mul(128));
        let mut dedup = crate::bpath_prim::GenPosTable::default();
        let mut w = tanukijson::JsonWriter::new(&mut buf);
        for rec in &self.records {
            ensure_unique_fact_names(&rec.path, &rec.facts, &mut dedup)?;
            w.object(|w| {
                w.field_str("path", &rec.path)
                    .field_u64("size", rec.size)
                    .field_i64("mtime", rec.mtime)
                    .field_object("facts", |w| {
                        for fact in &rec.facts {
                            w.field_str(&fact.name, &fact.value);
                        }
                    });
            })
            .finish_line();
        }
        // SAFETY: `JsonWriter` only emits valid UTF-8 bytes into a fresh `Vec<u8>`.
        Ok(unsafe { String::from_utf8_unchecked(buf) })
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
        let mut scratch = tanukijson::ParserScratch::new();
        let mut key_buf = Vec::new();
        let mut val_buf = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let lineno = n + 1;
            if line.trim().is_empty() {
                continue;
            }
            let rec = parse_record_ondemand(
                line,
                &mut scratch,
                &mut key_buf,
                &mut val_buf,
                Some(lineno),
                false,
            )?;
            records.push(rec);
        }
        Ok(FactsIndex { records })
    }
}

fn parse_record_ondemand(
    line: &str,
    scratch: &mut tanukijson::ParserScratch,
    key_buf: &mut Vec<u8>,
    val_buf: &mut Vec<u8>,
    lineno: Option<usize>,
    ensure_path_fact: bool,
) -> Result<Record, String> {
    tanukijson::TokenOndemand::with_scratch(line, scratch, |od| {
        let root = od.root()?;
        if root.peek_byte()? != b'{' {
            root.skip();
            od.finish()?;
            return Ok(Err(match lineno {
                Some(n) => alloc::format!("line {n}: no \"path\""),
                None => "venturi record missing path".to_string(),
            }));
        }
        let mut obj = root.object()?;
        let mut path: Option<String> = None;
        let mut size: Option<u64> = None;
        let mut mtime: Option<i64> = None;
        let mut facts: Option<Vec<Field>> = None;
        let mut has_path_fact = false;
        while let Some((key, val)) = obj.next_field_in(key_buf)? {
            match key {
                "path" => {
                    path = val.as_str_in(val_buf)?.map(|s| s.to_string());
                }
                "size" => {
                    size = val.as_u64()?;
                }
                "mtime" => {
                    mtime = val.as_i64()?;
                }
                "facts" => {
                    if val.peek_byte()? != b'{' {
                        val.skip();
                        return Ok(Err(match lineno {
                            Some(n) => alloc::format!("line {n}: \"facts\" is not an object"),
                            None => "venturi record facts is not an object".to_string(),
                        }));
                    }
                    let mut fobj = val.object()?;
                    let mut fvec = Vec::new();
                    let mut saw_path = false;
                    let mut fkey_buf = Vec::new();
                    while let Some((fk, fv)) = fobj.next_field_in(&mut fkey_buf)? {
                        let Some(ftext) = fv.as_str_in(val_buf)? else {
                            return Ok(Err(match lineno {
                                Some(n) => {
                                    alloc::format!("line {n}: fact {fk:?} is not a string")
                                }
                                None => alloc::format!("venturi fact {fk:?} is not a string"),
                            }));
                        };
                        if fk == "path" {
                            saw_path = true;
                        }
                        fvec.push(Field {
                            name: fk.to_string(),
                            value: ftext.to_string(),
                        });
                    }
                    has_path_fact = saw_path;
                    facts = Some(fvec);
                }
                _ => val.skip(),
            }
        }
        drop(obj);
        od.finish()?;
        let Some(path) = path else {
            return Ok(Err(match lineno {
                Some(n) => alloc::format!("line {n}: no \"path\""),
                None => "venturi record missing path".to_string(),
            }));
        };
        let Some(size) = size else {
            return Ok(Err(match lineno {
                Some(n) => alloc::format!("line {n}: no \"size\""),
                None => "venturi record missing size".to_string(),
            }));
        };
        let Some(mtime) = mtime else {
            return Ok(Err(match lineno {
                Some(n) => alloc::format!("line {n}: no \"mtime\""),
                None => "venturi record missing mtime".to_string(),
            }));
        };
        let Some(mut facts) = facts else {
            return Ok(Err(match lineno {
                Some(n) => alloc::format!("line {n}: no \"facts\""),
                None => "venturi record missing facts".to_string(),
            }));
        };
        if ensure_path_fact && !has_path_fact {
            facts.push(Field::new("path", &path));
        }
        Ok(Ok(Record {
            path,
            size,
            mtime,
            facts,
        }))
    })
    .map_err(|e| match lineno {
        Some(n) => alloc::format!("line {n}: invalid JSON: {e}"),
        None => alloc::format!("venturi reconstructed invalid JSON: {e}"),
    })?
}

/// Verify in $O(F)$ time (with zero per-record allocation or `memset` via [`GenPosTable`])
/// that no fact name appears twice on `rec_path`.
fn ensure_unique_fact_names(
    rec_path: &str,
    facts: &[Field],
    dedup: &mut crate::bpath_prim::GenPosTable,
) -> Result<(), String> {
    if facts.len() <= 8 {
        for i in 1..facts.len() {
            let name = facts[i].name.as_str();
            for prev in &facts[..i] {
                if prev.name == name {
                    return Err(alloc::format!(
                        "record {} holds the fact {:?} twice, and one JSON \
                         object cannot hold two values for one name",
                        rec_path,
                        name
                    ));
                }
            }
        }
        return Ok(());
    }
    let (epoch, table) = dedup.begin(facts.len().saturating_mul(2));
    let mask = table.len() - 1;
    for (idx, fact) in facts.iter().enumerate() {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in fact.name.as_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut slot = ((h ^ (h >> 32)) as usize) & mask;
        loop {
            let cur = table[slot];
            if (cur & 0xFFFF_FFFF_0000_0000) != epoch {
                table[slot] = epoch | (idx as u64);
                break;
            }
            let prev_idx = (cur as u32) as usize;
            if facts[prev_idx].name == fact.name {
                return Err(alloc::format!(
                    "record {} holds the fact {:?} twice, and one JSON \
                     object cannot hold two values for one name",
                    rec_path,
                    fact.name
                ));
            }
            slot = (slot + 1) & mask;
        }
    }
    Ok(())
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

const VENTURI_STAMP_VERSION: u32 = 3;
const VENTURI_STRIPE_ROWS: usize = 16_384;

/// Compact file identity returned by zero-reconstruction Tier 2 queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
}

impl RecordHeader {
    /// Whether the file this record describes still has the recorded size and mtime.
    pub fn is_fresh(&self, size: u64, mtime: i64) -> bool {
        self.size == size && self.mtime == mtime
    }
}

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
    let mut buf = Vec::with_capacity(index.records.len().saturating_mul(192));
    let mut dedup = crate::bpath_prim::GenPosTable::default();
    let mut w = tanukijson::JsonWriter::new(&mut buf);
    for rec in &index.records {
        ensure_unique_fact_names(&rec.path, &rec.facts, &mut dedup)?;
        let mut ext_lc: Option<String> = None;
        let mut format_lc: Option<String> = None;
        let mut mime_lc: Option<String> = None;
        let mut lang_lc: Option<String> = None;
        let mut n_lines: Option<u64> = None;
        let mut n_words: Option<u64> = None;
        let mut n_pages: Option<u64> = None;
        let mut n_pdf_pages: Option<u64> = None;
        let mut n_size: Option<u64> = None;

        for f in &rec.facts {
            match f.name.as_str() {
                "ext" if ext_lc.is_none() => ext_lc = Some(f.value.to_ascii_lowercase()),
                "format" if format_lc.is_none() => format_lc = Some(f.value.to_ascii_lowercase()),
                "mime" if mime_lc.is_none() => mime_lc = Some(f.value.to_ascii_lowercase()),
                "lang" if lang_lc.is_none() => lang_lc = Some(f.value.to_ascii_lowercase()),
                "lines" if n_lines.is_none() => n_lines = f.value.trim().parse::<u64>().ok(),
                "words" if n_words.is_none() => n_words = f.value.trim().parse::<u64>().ok(),
                "pages" if n_pages.is_none() => n_pages = f.value.trim().parse::<u64>().ok(),
                "pdf.pages" if n_pdf_pages.is_none() => {
                    n_pdf_pages = f.value.trim().parse::<u64>().ok();
                }
                "size" if n_size.is_none() => n_size = f.value.trim().parse::<u64>().ok(),
                _ => {}
            }
        }

        w.object(|w| {
            w.field_str("path", &rec.path)
                .field_u64("size", rec.size)
                .field_i64("mtime", rec.mtime);
            if let Some(ref v) = ext_lc {
                w.field_str("_ext_lc", v);
            }
            if let Some(ref v) = format_lc {
                w.field_str("_format_lc", v);
            }
            if let Some(ref v) = mime_lc {
                w.field_str("_mime_lc", v);
            }
            if let Some(ref v) = lang_lc {
                w.field_str("_lang_lc", v);
            }
            if let Some(v) = n_lines {
                w.field_u64("_n_lines", v);
            }
            if let Some(v) = n_words {
                w.field_u64("_n_words", v);
            }
            if let Some(v) = n_pages {
                w.field_u64("_n_pages", v);
            }
            if let Some(v) = n_pdf_pages {
                w.field_u64("_n_pdf_pages", v);
            }
            if let Some(v) = n_size {
                w.field_u64("_n_size", v);
            }
            w.field_object("facts", |w| {
                for fact in &rec.facts {
                    if fact.name == "path" && fact.value == rec.path {
                        continue;
                    }
                    w.field_str(&fact.name, &fact.value);
                }
            });
        })
        .finish_line();
    }
    // SAFETY: `JsonWriter` only emits valid UTF-8 bytes into a fresh `Vec<u8>`.
    Ok(unsafe { String::from_utf8_unchecked(buf) })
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
        dict_cardinality_limit: 256,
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

fn catalog_has_non_null_dict_col(store: &VenturiStore, pointer: &str) -> bool {
    let stripes = &store.catalog().stripes;
    !stripes.is_empty()
        && stripes.iter().all(|s| {
            s.columns
                .iter()
                .find(|c| c.pointer == pointer)
                .is_some_and(|c| matches!(c.zone_map, ZoneMap::DictStr { null_count: 0, .. }))
        })
}

fn catalog_has_non_null_u64_col(store: &VenturiStore, pointer: &str) -> bool {
    let stripes = &store.catalog().stripes;
    !stripes.is_empty()
        && stripes.iter().all(|s| {
            s.columns
                .iter()
                .find(|c| c.pointer == pointer)
                .is_some_and(|c| matches!(c.zone_map, ZoneMap::U64 { null_count: 0, .. }))
        })
}

fn catalog_has_namespace_child(store: &VenturiStore, path: &str) -> bool {
    let prefix = alloc::format!("/facts/{path}.");
    store
        .catalog()
        .stripes
        .iter()
        .any(|s| s.columns.iter().any(|c| c.pointer.starts_with(&prefix)))
}

fn numeric_u64_pointer(path: &str) -> Option<&'static str> {
    match path {
        "lines" => Some("/_n_lines"),
        "words" => Some("/_n_words"),
        "pages" => Some("/_n_pages"),
        "pdf.pages" => Some("/_n_pdf_pages"),
        "size" => Some("/_n_size"),
        _ => None,
    }
}

fn lc_col_pointer(path: &str) -> Option<&'static str> {
    match path {
        "ext" => Some("/_ext_lc"),
        "format" => Some("/_format_lc"),
        "mime" => Some("/_mime_lc"),
        "lang" => Some("/_lang_lc"),
        _ => None,
    }
}

/// Smith's-rule priority rank for Venturi predicate pushdown: 1-cycle integer / exact
/// dictionary equality checks run ahead of inequalities, negated predicates, and raw
/// substring scans so stripes and rows short-circuit at minimal byte cost.
fn clause_smith_rank(clause: &Expr) -> u8 {
    match clause {
        Expr::Predicate { op, path, .. } => match op {
            Op::Equals if numeric_u64_pointer(path).is_some() => 0,
            Op::Equals => 1,
            Op::Greater | Op::GreaterEq | Op::Less | Op::LessEq => 2,
            Op::NotEquals => 3,
            Op::Contains => 5,
        },
        Expr::Not(inner) => match inner.as_ref() {
            Expr::Predicate { op, .. } => match op {
                Op::Equals | Op::Greater | Op::GreaterEq | Op::Less | Op::LessEq => 4,
                _ => 6,
            },
            _ => 7,
        },
        _ => 7,
    }
}

fn push_filter_predicates<'a>(
    store: &'a VenturiStore,
    mut query: VenturiQuery<'a>,
    expr: &Expr,
) -> (VenturiQuery<'a>, bool) {
    let mut clauses = Vec::new();
    collect_conjuncts(expr, &mut clauses);
    clauses.sort_by_key(|c| clause_smith_rank(c));
    let mut exact_pushdown = true;

    for clause in clauses {
        if let Expr::Not(inner) = clause {
            if let Expr::Predicate { path, op, value } = inner.as_ref() {
                match op {
                    Op::Equals => {
                        let col = alloc::format!("/facts/{path}");
                        if catalog_has_non_null_dict_col(store, &col)
                            && !catalog_has_namespace_child(store, path.as_str())
                        {
                            query = query.where_dict_ne(&col, value);
                        } else {
                            exact_pushdown = false;
                        }
                    }
                    Op::Greater | Op::GreaterEq | Op::Less | Op::LessEq => {
                        if let (Some(col), Ok(target)) = (
                            numeric_u64_pointer(path.as_str()),
                            value.trim().parse::<u64>(),
                        ) && catalog_has_non_null_u64_col(store, col)
                            && !catalog_has_namespace_child(store, path.as_str())
                        {
                            match op {
                                Op::Greater => {
                                    query = query.where_u64_between(col, 0, target);
                                }
                                Op::GreaterEq if target > 0 => {
                                    query = query.where_u64_between(col, 0, target - 1);
                                }
                                Op::GreaterEq => {
                                    query = query.where_u64_eq(col, 0).where_u64_gt(col, 0);
                                }
                                Op::Less => {
                                    query = query.where_u64_between(col, target, u64::MAX);
                                }
                                Op::LessEq => {
                                    query = query.where_u64_gt(col, target);
                                }
                                _ => unreachable!(),
                            }
                        } else {
                            exact_pushdown = false;
                        }
                    }
                    _ => exact_pushdown = false,
                }
            } else {
                exact_pushdown = false;
            }
            continue;
        }
        let Expr::Predicate { path, op, value } = clause else {
            exact_pushdown = false;
            continue;
        };

        let has_ns_child = catalog_has_namespace_child(store, path.as_str());
        if matches!(op, Op::Equals | Op::NotEquals) {
            let col = alloc::format!("/facts/{path}");
            match op {
                Op::Equals if !has_ns_child && catalog_has_dict_col(store, &col) => {
                    query = query.where_dict_eq(&col, value);
                    continue;
                }
                Op::NotEquals if !has_ns_child && catalog_has_non_null_dict_col(store, &col) => {
                    query = query.where_dict_ne(&col, value);
                    continue;
                }
                _ => {}
            }
        }

        if let Some(lc) = lc_col_pointer(path.as_str()) {
            match op {
                Op::Equals if catalog_has_dict_col(store, lc) => {
                    query = query.where_dict_eq(lc, &value.to_ascii_lowercase());
                }
                Op::Contains
                    if !value.is_empty() && value.is_ascii() && catalog_has_str_col(store, lc) =>
                {
                    let needle = value.to_ascii_lowercase();
                    if let Some(mask) = JsonMask::literal(needle.as_bytes()) {
                        let sigs = build_query512(&needle).into_iter().collect();
                        query = query.where_raw_contains(lc, sigs, Some(mask));
                    }
                }
                _ => {}
            }
            exact_pushdown = false;
            continue;
        }

        if let (Some(col), Ok(target)) = (
            numeric_u64_pointer(path.as_str()),
            value.trim().parse::<u64>(),
        ) && !has_ns_child
            && catalog_has_u64_col(store, col)
        {
            let non_null = catalog_has_non_null_u64_col(store, col);
            match op {
                Op::Equals => {
                    query = query.where_u64_eq(col, target);
                    exact_pushdown = false;
                }
                Op::Greater => {
                    query = query.where_u64_gt(col, target);
                    if !non_null {
                        exact_pushdown = false;
                    }
                }
                Op::GreaterEq => {
                    query = query.where_u64_between(col, target, u64::MAX);
                    if !non_null {
                        exact_pushdown = false;
                    }
                }
                Op::LessEq => {
                    query = query.where_u64_between(col, 0, target);
                    if !non_null {
                        exact_pushdown = false;
                    }
                }
                Op::Less if target > 0 => {
                    query = query.where_u64_between(col, 0, target - 1);
                    if !non_null {
                        exact_pushdown = false;
                    }
                }
                Op::Less => {
                    query = query.where_u64_eq(col, 0).where_u64_gt(col, 0);
                    if !non_null {
                        exact_pushdown = false;
                    }
                }
                Op::Contains | Op::NotEquals => exact_pushdown = false,
            }
        } else {
            exact_pushdown = false;
        }
    }
    (query, exact_pushdown)
}

fn parse_reconstructed_record(
    line: &str,
    scratch: &mut tanukijson::ParserScratch,
    key_buf: &mut Vec<u8>,
    val_buf: &mut Vec<u8>,
) -> Result<Record, String> {
    parse_record_ondemand(line, scratch, key_buf, val_buf, None, true)
}

fn open_venturi_store(sidecar_dir: &Path, verify_crc: bool) -> Option<VenturiStore> {
    #[cfg(unix)]
    let res = unsafe { VenturiStore::open_mmap(sidecar_dir) }
        .or_else(|_| VenturiStore::open(sidecar_dir));
    #[cfg(not(unix))]
    let res = VenturiStore::open(sidecar_dir);
    res.ok().map(|s| s.with_verify_crc(verify_crc))
}

fn prepare_venturi_store(jsonl_path: &Path, verify_crc: bool) -> Option<VenturiStore> {
    let stamp = jsonl_stamp(jsonl_path).ok()?;
    let sidecar_dir = venturi_sidecar_path(jsonl_path);
    if !sidecar_is_fresh(&sidecar_dir, &stamp) && build_venturi_sidecar(jsonl_path).is_err() {
        return None;
    }
    open_venturi_store(&sidecar_dir, verify_crc)
}

fn reconstruct_sidecar_records(
    store: &VenturiStore,
    filter: Option<&Filter>,
    exact_pushdown: bool,
) -> Result<(Vec<Record>, VenturiFactsStats), String> {
    let total_rows = store.total_rows() as usize;
    let query = store.query();
    let (query, _) = match filter {
        Some(f) => push_filter_predicates(store, query, &f.expr),
        None => (query, true),
    };
    let (rows_json, vstats): (Vec<String>, VenturiQueryStats) = query
        .reconstruct_rows()
        .map_err(|e| alloc::format!("venturi query failed: {e}"))?;

    let mut scratch = tanukijson::ParserScratch::new();
    let mut key_buf = Vec::new();
    let mut val_buf = Vec::new();
    let mut out = Vec::with_capacity(rows_json.len());
    for line in &rows_json {
        let rec = parse_reconstructed_record(line, &mut scratch, &mut key_buf, &mut val_buf)?;
        let keep = if exact_pushdown {
            true
        } else {
            match filter {
                Some(f) => f.matches(&rec.facts),
                None => true,
            }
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
    Ok((out, stats))
}

/// Queries `.rgx-facts` using its Venturi Tier 2 shredded-stripe sidecar when possible.
///
/// - If the sidecar is missing or stale vs `.rgx-facts.jsonl`, builds/cracks it lazily.
/// - Returns `Ok(None)` if the sidecar cannot be opened or built (e.g., read-only directory),
///   allowing the caller to fall back transparently to scanning the JSONL file directly.
/// - Runs exact [`crate::filter::matches`] verification over the candidate rows whenever predicates
///   cannot be pushed cleanly, guaranteeing identical results to a full JSONL scan.
pub fn query_venturi_sidecar(
    jsonl_path: &Path,
    filter: Option<&Filter>,
    verify_crc: bool,
) -> Result<Option<(Vec<Record>, VenturiFactsStats)>, String> {
    let Some(store) = prepare_venturi_store(jsonl_path, verify_crc) else {
        return Ok(None);
    };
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
    let (_, exact_pushdown) = match filter {
        Some(f) => push_filter_predicates(&store, store.query(), &f.expr),
        None => (store.query(), true),
    };
    let res = reconstruct_sidecar_records(&store, filter, exact_pushdown)?;
    Ok(Some(res))
}

/// Fast path for callers that only need `(path, size, mtime)` headers (such as
/// `rgx --facts-index`): when all filter conjuncts push down cleanly onto Venturi
/// columns (`exact_pushdown == true`), reads ONLY `/path`, `/size`, and `/mtime` via
/// `collect_*` and skips `/facts/*`, `_residual`, and JSON reconstruction completely.
pub fn query_venturi_sidecar_headers(
    jsonl_path: &Path,
    filter: Option<&Filter>,
    verify_crc: bool,
) -> Result<Option<(Vec<RecordHeader>, VenturiFactsStats)>, String> {
    let Some(store) = prepare_venturi_store(jsonl_path, verify_crc) else {
        return Ok(None);
    };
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
    let (query, exact_pushdown) = match filter {
        Some(f) => push_filter_predicates(&store, store.query(), &f.expr),
        None => (store.query(), true),
    };

    if exact_pushdown {
        let (paths, stats_p) = query
            .collect_str("/path")
            .map_err(|e| alloc::format!("venturi collect /path failed: {e}"))?;
        let (sizes, stats_s) = query
            .collect_u64("/size")
            .map_err(|e| alloc::format!("venturi collect /size failed: {e}"))?;
        let (mtimes, stats_m) = query
            .collect_i64("/mtime")
            .map_err(|e| alloc::format!("venturi collect /mtime failed: {e}"))?;
        if paths.len() == sizes.len() && sizes.len() == mtimes.len() {
            let n = paths.len();
            let mut out = Vec::with_capacity(n);
            for ((path, size), mtime) in paths.into_iter().zip(sizes).zip(mtimes) {
                out.push(RecordHeader { path, size, mtime });
            }
            let stats = VenturiFactsStats {
                total_rows,
                candidate_rows: n,
                total_stripes: stats_p.total_stripes,
                pruned_stripes: stats_p.pruned_stripes,
                bytes_read: stats_p.bytes_read + stats_s.bytes_read + stats_m.bytes_read,
                used_venturi: true,
            };
            return Ok(Some((out, stats)));
        }
    }

    let (records, stats) = reconstruct_sidecar_records(&store, filter, exact_pushdown)?;
    let headers = records
        .into_iter()
        .map(|r| RecordHeader {
            path: r.path,
            size: r.size,
            mtime: r.mtime,
        })
        .collect();
    Ok(Some((headers, stats)))
}

/// Top-$K$ numeric fact query (`"size"`, `"lines"`, `"words"`, `"pages"`, `"pdf.pages"`)
/// backed by `tanukijson::venturi::VenturiQuery::top_k_u64` (best-bound-first `ZoneMap`
/// stripe pruning + `bpath` SoA 4-ary `Heap4`).
pub fn query_venturi_sidecar_top_k_u64(
    jsonl_path: &Path,
    field: &str,
    k: usize,
    descending: bool,
    filter: Option<&Filter>,
    verify_crc: bool,
) -> Result<Option<(Vec<u64>, VenturiFactsStats)>, String> {
    let col = match field {
        "file.size" | "record.size" => "/size",
        other => match numeric_u64_pointer(other) {
            Some(c) => c,
            None => {
                return Err(alloc::format!(
                    "unsupported numeric top-k fact field {field:?}"
                ));
            }
        },
    };
    let Some(store) = prepare_venturi_store(jsonl_path, verify_crc) else {
        return Ok(None);
    };
    let total_rows = store.total_rows() as usize;
    if total_rows == 0 || k == 0 {
        return Ok(Some((
            Vec::new(),
            VenturiFactsStats {
                total_rows,
                candidate_rows: 0,
                total_stripes: store.catalog().stripes.len(),
                pruned_stripes: 0,
                bytes_read: 0,
                used_venturi: true,
            },
        )));
    }
    let (query, exact_pushdown) = match filter {
        Some(f) => push_filter_predicates(&store, store.query(), &f.expr),
        None => (store.query(), true),
    };
    if exact_pushdown && catalog_has_u64_col(&store, col) {
        let (vals, st) = query
            .top_k_u64(col, k, descending)
            .map_err(|e| alloc::format!("venturi top_k_u64 {col} failed: {e}"))?;
        let stats = VenturiFactsStats {
            total_rows,
            candidate_rows: st.rows_matched,
            total_stripes: st.total_stripes,
            pruned_stripes: st.pruned_stripes,
            bytes_read: st.bytes_read,
            used_venturi: true,
        };
        return Ok(Some((vals, stats)));
    }

    let (records, stats) = reconstruct_sidecar_records(&store, filter, exact_pushdown)?;
    let mut vals: Vec<u64> = records
        .iter()
        .filter_map(|r| {
            if col == "/size" {
                Some(r.size)
            } else {
                r.facts
                    .iter()
                    .find(|f| f.name == field)
                    .and_then(|f| f.value.trim().parse::<u64>().ok())
            }
        })
        .collect();
    if descending {
        vals.sort_unstable_by(|a, b| b.cmp(a));
    } else {
        vals.sort_unstable();
    }
    vals.truncate(k);
    Ok(Some((vals, stats)))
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
        for i in 0..34_000usize {
            let (ext, format, mime, lines) = if i == 123 || i == 33_777 {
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
                    Field::new("custom.tag", if i == 33_777 { "gold" } else { "silver" }),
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

        // Selective query should prune non-matching 16K-row stripes via ZoneMaps.
        let filter = Filter::parse("ext:=pdf AND lines:>100").unwrap();
        let (hits, stats) = query_venturi_sidecar(&jsonl, Some(&filter), false)
            .expect("query succeeds")
            .expect("venturi active");
        assert!(stats.used_venturi);
        assert!(stats.total_stripes >= 3);
        assert!(
            stats.pruned_stripes >= 1,
            "expected stripe pruning: pruned={} total={}",
            stats.pruned_stripes,
            stats.total_stripes
        );
        assert!(
            stats.candidate_rows < stats.total_rows,
            "expected Venturi pruning: candidates={} total={}",
            stats.candidate_rows,
            stats.total_rows
        );
        let paths: Vec<&str> = hits.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, vec!["dir/file_123.pdf", "dir/file_33777.pdf"]);

        // Residual / OR / NOT / dynamic field parity against full JSONL scan.
        let dyn_filter = Filter::parse("(ext:=pdf AND custom.tag:=gold) OR ext:rs").unwrap();
        let (dyn_hits, _) = query_venturi_sidecar(&jsonl, Some(&dyn_filter), false)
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

    #[test]
    fn venturi_sidecar_not_and_ne_pushdown_and_crc_parity() {
        let mut idx = FactsIndex::new();
        for i in 0..200usize {
            let ext = match i % 4 {
                0 => "txt",
                1 => "rs",
                2 => "pdf",
                _ => "PDF",
            };
            let lines = match i % 3 {
                0 => "10",
                1 => "60",
                _ => "120",
            };
            let mut facts = vec![
                Field::new("ext", ext),
                Field::new("format", "raw"),
                Field::new("lines", lines),
            ];
            if i % 5 == 0 {
                facts.push(Field::new("lang", "rust"));
            }
            let mut r = Record::new(&format!("f_{i}.{ext}"), facts);
            r.size = (i as u64) * 100;
            r.mtime = 1_700_000_000;
            idx.records.push(r);
        }

        let dir =
            std::env::temp_dir().join(format!("rgx-venturi-not-ne-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let jsonl = dir.join(".rgx-facts.jsonl");
        fs::write(&jsonl, idx.to_jsonl().unwrap()).unwrap();

        let _sidecar = build_venturi_sidecar_for_index(&jsonl, &idx).expect("build sidecar");

        let queries = [
            "ext:!=txt",
            "NOT ext:=txt",
            "ext:!=pdf",
            "NOT lines:>50",
            "lang:!=rust",
            "NOT lang:=rust",
            "ext:!=txt AND NOT lines:>50",
        ];
        for q in queries {
            let filter = Filter::parse(q).unwrap();
            let expected: Vec<String> = idx
                .records
                .iter()
                .filter(|r| filter.matches(&r.facts))
                .map(|r| r.path.clone())
                .collect();
            let (no_crc_hits, _) = query_venturi_sidecar(&jsonl, Some(&filter), false)
                .expect("query no crc")
                .expect("venturi active");
            let (crc_hits, _) = query_venturi_sidecar(&jsonl, Some(&filter), true)
                .expect("query with crc")
                .expect("venturi active");
            let no_crc_paths: Vec<String> = no_crc_hits.into_iter().map(|r| r.path).collect();
            let crc_paths: Vec<String> = crc_hits.into_iter().map(|r| r.path).collect();
            assert_eq!(no_crc_paths, expected, "query={q} verify_crc=false");
            assert_eq!(crc_paths, expected, "query={q} verify_crc=true");

            let (hdr_hits, _) = query_venturi_sidecar_headers(&jsonl, Some(&filter), false)
                .expect("header query")
                .expect("venturi active");
            let hdr_paths: Vec<String> = hdr_hits.into_iter().map(|h| h.path).collect();
            assert_eq!(hdr_paths, expected, "header query={q}");
        }

        // Verify exact pushdown header-only collect skips /facts/* and JSON reconstruction.
        let exact_filter = Filter::parse("ext:=pdf AND lines:>100").unwrap();
        let (full_hits, full_stats) = query_venturi_sidecar(&jsonl, Some(&exact_filter), false)
            .unwrap()
            .unwrap();
        let (hdr_hits, hdr_stats) =
            query_venturi_sidecar_headers(&jsonl, Some(&exact_filter), false)
                .unwrap()
                .unwrap();
        assert_eq!(
            hdr_hits.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(),
            full_hits
                .iter()
                .map(|r| r.path.as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            hdr_stats.bytes_read <= full_stats.bytes_read,
            "expected header collect bytes_read ({}) <= full reconstruction ({})",
            hdr_stats.bytes_read,
            full_stats.bytes_read
        );

        // Verify Top-K u64 over Venturi Tier 2 sidecar with ZoneMap bound pruning.
        let (top3_lines, top_stats) = query_venturi_sidecar_top_k_u64(
            &jsonl,
            "lines",
            3,
            true,
            Some(&Filter::parse("ext:=pdf").unwrap()),
            false,
        )
        .unwrap()
        .unwrap();
        assert!(top_stats.used_venturi);
        assert_eq!(top3_lines, vec![120, 120, 120]);

        let (top4_sizes, _) =
            query_venturi_sidecar_top_k_u64(&jsonl, "file.size", 4, true, None, false)
                .unwrap()
                .unwrap();
        assert_eq!(top4_sizes, vec![19_900, 19_800, 19_700, 19_600]);

        let _ = fs::remove_dir_all(&dir);
    }
}
