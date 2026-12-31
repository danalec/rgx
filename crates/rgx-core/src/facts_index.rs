// SPDX-License-Identifier: AGPL-3.0-only

//! Persistent JSON Lines file-facts index (`.rgx-facts.jsonl`) and companion Venturi Tier 2
//! shredded-stripe sidecar (`.rgx-facts.jsonl.venturi`), keyed by real or logical archive member
//! path (`container!member`) and validated by `(size, mtime)`.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::filter::{Expr, Field, Filter, Op};
use crate::tanukijson;
use crate::tanukijson::bitmask_tape::{BitmaskPredicateTape, IteDag, KleeneBool, TermId};
use crate::tanukijson::tesla::{JsonMask, build_query512};
use crate::tanukijson::venturi::{
    ShredConfig, VenturiQuery, VenturiQueryStats, VenturiStore, ZoneMap,
};

/// Indexed metadata and facts for a real path or logical archive member path (`container!member`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
    pub facts: Vec<Field>,
}

impl Record {
    /// Create a record for `path` with zeroed `(size, mtime)` stamp.
    pub fn new(path: &str, facts: Vec<Field>) -> Self {
        Record {
            path: path.to_string(),
            size: 0,
            mtime: 0,
            facts,
        }
    }

    /// Whether `(size, mtime)` matches this record's recorded stamp.
    pub fn is_fresh(&self, size: u64, mtime: i64) -> bool {
        self.size == size && self.mtime == mtime
    }
}

/// Persistent collection of per-path fact records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactsIndex {
    pub records: Vec<Record>,
}

impl FactsIndex {
    pub fn new() -> Self {
        FactsIndex {
            records: Vec::new(),
        }
    }

    pub fn get(&self, path: &str) -> Option<&Record> {
        self.records.iter().find(|r| r.path == path)
    }

    /// Whether `path` is present in the index with matching `(size, mtime)`.
    pub fn is_fresh(&self, path: &str, size: u64, mtime: i64) -> bool {
        self.get(path)
            .map(|r| r.is_fresh(size, mtime))
            .unwrap_or(false)
    }

    /// Serialize records as JSON Lines, rejecting records with duplicate fact names.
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

    /// Parse a `FactsIndex` from JSON Lines, failing with the 1-based line number on any malformed record.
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

    /// Evaluate a compiled [`crate::bitmask_tape::CompiledFilterTape`] across `self.records` in
    /// 512-record `[u64; 8]` passes, writing the packed `u64` result bitmask into `out_words`
    /// and returning the number of matching records.
    pub fn filter_mask_tape(
        &self,
        tape: &crate::bitmask_tape::CompiledFilterTape,
        out_words: &mut Vec<u64>,
    ) -> usize {
        tape.filter_with_into(&self.records, |r: &Record| r.facts.as_slice(), out_words)
    }

    /// Return all records satisfying `filter` using 512-way [`crate::bitmask_tape::CompiledFilterTape`] evaluation.
    #[must_use]
    pub fn matching_records_tape<'a>(&'a self, filter: &Filter) -> Vec<&'a Record> {
        let tape = filter.compile_bitmask_tape();
        let mut mask = Vec::new();
        let hits = self.filter_mask_tape(&tape, &mut mask);
        let mut out = Vec::with_capacity(hits);
        for (w_idx, &word) in mask.iter().enumerate() {
            let mut m = word;
            while m != 0 {
                let b = m.trailing_zeros() as usize;
                m &= m - 1;
                out.push(&self.records[w_idx * 64 + b]);
            }
        }
        out
    }

    /// Evaluate a compiled [`crate::filter::FilterTape`] across all records in 512-record
    /// (`[u64; 8]`) and 64-record (`u64`) branchless register-tape passes, returning a packed
    /// `u64` selection bitmask (`1` bit per record in `self.records`).
    #[must_use]
    pub fn eval_filter_tape_mask(&self, tape: &crate::filter::FilterTape) -> Vec<u64> {
        let n = self.records.len();
        let n_words = n.div_ceil(64);
        let mut out = alloc::vec![0u64; n_words];
        if n == 0 {
            return out;
        }
        let mut slice_buf: Vec<&[Field]> = Vec::with_capacity(512.min(n));
        let mut rec_idx = 0usize;
        while rec_idx + 512 <= n {
            slice_buf.clear();
            for r in &self.records[rec_idx..rec_idx + 512] {
                slice_buf.push(&r.facts);
            }
            let words = tape.eval_facts_512(&slice_buf);
            let w_base = rec_idx >> 6;
            out[w_base..w_base + 8].copy_from_slice(&words);
            rec_idx += 512;
        }
        while rec_idx < n {
            let end = (rec_idx + 64).min(n);
            slice_buf.clear();
            for r in &self.records[rec_idx..end] {
                slice_buf.push(&r.facts);
            }
            out[rec_idx >> 6] = tape.eval_facts_64(&slice_buf);
            rec_idx = end;
        }
        out
    }

    /// Filter `self.records` using a compiled [`crate::filter::FilterTape`] evaluated in
    /// 512-record and 64-record bit-sliced batches.
    #[must_use]
    pub fn filter_records_with_tape<'a>(
        &'a self,
        tape: &crate::filter::FilterTape,
    ) -> Vec<&'a Record> {
        let mask = self.eval_filter_tape_mask(tape);
        let mut hits = Vec::new();
        for (w_idx, &word) in mask.iter().enumerate() {
            let mut m = word;
            while m != 0 {
                let b = m.trailing_zeros() as usize;
                m &= m - 1;
                hits.push(&self.records[w_idx * 64 + b]);
            }
        }
        hits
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

/// Borrow `record`'s fact fields for filter evaluation.
pub fn facts_of(record: &Record) -> &[Field] {
    &record.facts
}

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

struct KleeneAtom {
    op: Op,
    value: String,
    num_u64: Option<u64>,
    lc_sig: Option<crate::tanukijson::tesla::JsonSig512>,
    has_ns_child: bool,
    fact_ptr: String,
    lc_ptr: Option<&'static str>,
    num_ptr: Option<&'static str>,
}

impl KleeneAtom {
    fn new(store: &VenturiStore, path: String, op: Op, value: String) -> Self {
        let num_u64 = value.trim().parse::<u64>().ok();
        let lc_sig = (op == Op::Contains && value.is_ascii() && value.len() >= 4)
            .then(|| build_query512(&value.to_ascii_lowercase()))
            .flatten();
        let has_ns_child = catalog_has_namespace_child(store, &path);
        let fact_ptr = alloc::format!("/facts/{path}");
        let lc_ptr = lc_col_pointer(path.as_str());
        let num_ptr = numeric_u64_pointer(path.as_str());
        Self {
            op,
            value,
            num_u64,
            lc_sig,
            has_ns_child,
            fact_ptr,
            lc_ptr,
            num_ptr,
        }
    }

    fn eval_stripe(&self, entry: &crate::tanukijson::venturi::StripeCatalogEntry) -> KleeneBool {
        // Namespace child columns (`path.*`) can satisfy `Contains`/`Equals`/`NotEquals`
        // independently of `/facts/{path}`, so fall back conservatively when any exists.
        if self.has_ns_child {
            return KleeneBool::UNKNOWN;
        }
        let rc = entry.row_count;
        // Exact string `=` / `!=` matches `filter::Op::compare` directly on `/facts/{path}`
        // (avoids `"042"` vs `"42"` integer-normalization mismatches).
        if matches!(self.op, Op::Equals | Op::NotEquals)
            && let Some(desc) = entry.columns.iter().find(|c| c.pointer == self.fact_ptr)
            && matches!(desc.zone_map, ZoneMap::DictStr { .. })
        {
            let eq = desc.zone_map.kleene_dict_eq(&self.value, rc);
            return match self.op {
                Op::Equals => eq,
                Op::NotEquals => eq.inv(),
                _ => unreachable!(),
            };
        }
        // Only trust `/_n_*` U64 order comparisons when `null_count == 0`, because non-u64 values
        // (e.g., floats `"999.5"` or signed strings) are encoded as nulls in `/_n_*`.
        if matches!(self.op, Op::Greater | Op::GreaterEq | Op::Less | Op::LessEq)
            && let (Some(col), Some(t)) = (self.num_ptr, self.num_u64)
            && let Some(desc) = entry.columns.iter().find(|c| c.pointer == col)
            && matches!(desc.zone_map, ZoneMap::U64 { null_count: 0, .. })
        {
            let zm = &desc.zone_map;
            return match self.op {
                Op::Greater => zm.kleene_u64_gt(t, rc),
                Op::GreaterEq => zm.kleene_u64_between(t, u64::MAX, rc),
                Op::LessEq => zm.kleene_u64_between(0, t, rc),
                Op::Less if t > 0 => zm.kleene_u64_between(0, t - 1, rc),
                Op::Less => KleeneBool::ALWAYS_FALSE,
                _ => unreachable!(),
            };
        }
        if self.op == Op::Contains
            && let (Some(lc), Some(sig)) = (self.lc_ptr, self.lc_sig.as_ref())
            && let Some(desc) = entry.columns.iter().find(|c| c.pointer == lc)
        {
            return desc
                .zone_map
                .kleene_raw_sigs(core::slice::from_ref(sig), rc);
        }
        KleeneBool::UNKNOWN
    }
}

/// Evaluates `filter` against every stripe's `ZoneMap` using `tanukijson 0.10.0`'s 3-valued
/// Kleene dual-rail `BitmaskPredicateTape` (`(may_true, may_false)`).
///
/// Returns `true` iff it is **soundly proved** that zero records in `store` can satisfy `filter`
/// (either via structural `PROVEN UNSAT` or because zero sealed stripes remain and no hot tail
/// exists), allowing callers to short-circuit with `0` bytes read.
fn sidecar_kleene_pruned_all(store: &VenturiStore, filter: &Filter) -> bool {
    let mut dag = IteDag::new();
    let mut atom_idx: alloc::collections::BTreeMap<(String, Op, String), u32> =
        alloc::collections::BTreeMap::new();
    let mut atoms: Vec<KleeneAtom> = Vec::new();

    fn lower(
        store: &VenturiStore,
        e: &Expr,
        dag: &mut IteDag,
        atom_idx: &mut alloc::collections::BTreeMap<(String, Op, String), u32>,
        atoms: &mut Vec<KleeneAtom>,
    ) -> TermId {
        match e {
            Expr::And(a, b) => {
                let la = lower(store, a, dag, atom_idx, atoms);
                let lb = lower(store, b, dag, atom_idx, atoms);
                dag.and(la, lb)
            }
            Expr::Or(a, b) => {
                let la = lower(store, a, dag, atom_idx, atoms);
                let lb = lower(store, b, dag, atom_idx, atoms);
                dag.or(la, lb)
            }
            Expr::Xor(a, b) => {
                let la = lower(store, a, dag, atom_idx, atoms);
                let lb = lower(store, b, dag, atom_idx, atoms);
                dag.xor(la, lb)
            }
            Expr::Not(inner) => {
                let li = lower(store, inner, dag, atom_idx, atoms);
                dag.not(li)
            }
            Expr::Ite(c, t, f) => {
                let lc = lower(store, c, dag, atom_idx, atoms);
                let lt = lower(store, t, dag, atom_idx, atoms);
                let lf = lower(store, f, dag, atom_idx, atoms);
                dag.ite(lc, lt, lf)
            }
            Expr::Predicate { path, op, value } => {
                let key = (path.clone(), *op, value.clone());
                let slot = if let Some(&idx) = atom_idx.get(&key) {
                    idx
                } else {
                    let idx = atoms.len() as u32;
                    atoms.push(KleeneAtom::new(store, path.clone(), *op, value.clone()));
                    atom_idx.insert(key, idx);
                    idx
                };
                dag.var(slot)
            }
        }
    }

    let root = lower(store, &filter.expr, &mut dag, &mut atom_idx, &mut atoms);
    let tape = BitmaskPredicateTape::from_ite_dag(&dag, root, atoms.len() as u32);
    if tape.is_unsatisfiable() {
        return true;
    }
    let sealed_rows: u64 = store
        .catalog()
        .stripes
        .iter()
        .map(|s| u64::from(s.row_count))
        .sum();
    if store.total_rows() > sealed_rows {
        return false;
    }
    let mask = store
        .catalog()
        .eval_zone_map_kleene_tape(&tape, None, |slot, entry| {
            atoms[slot as usize].eval_stripe(entry)
        });
    mask.iter().all(|&w| w == 0)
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
    let total_stripes = store.catalog().stripes.len();
    if filter.is_some_and(|f| sidecar_kleene_pruned_all(store, f)) {
        return Ok((
            Vec::new(),
            VenturiFactsStats {
                total_rows,
                candidate_rows: 0,
                total_stripes,
                pruned_stripes: total_stripes,
                bytes_read: 0,
                used_venturi: true,
            },
        ));
    }
    let compiled_tape = filter.map(Filter::compile_bitmask_tape);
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
    let verify_tape = (!exact_pushdown)
        .then_some(compiled_tape.as_ref())
        .flatten();
    for line in &rows_json {
        let rec = parse_reconstructed_record(line, &mut scratch, &mut key_buf, &mut val_buf)?;
        let keep = verify_tape.is_none_or(|t| t.matches(&rec.facts));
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

    #[test]
    fn facts_index_filter_tape_512_and_64_batches_match_ast_evaluation() {
        let mut idx = FactsIndex::new();
        for i in 0..610usize {
            let ext = ["pdf", "rs", "txt", "md"][i % 4];
            let lines = ((i * 17) % 300).to_string();
            let tag = if i % 3 == 0 { "alpha" } else { "beta" };
            let mut r = Record::new(
                &format!("doc_{i}.{ext}"),
                vec![
                    Field::new("ext", ext),
                    Field::new("lines", &lines),
                    Field::new("tag", tag),
                ],
            );
            r.size = (i as u64) * 64;
            r.mtime = 1_700_000_000;
            idx.records.push(r);
        }
        let filter = Filter::parse(
            "ITE(ext:=pdf OR ext:=rs, lines:>=100 XOR tag:=alpha, NOT (tag:=beta AND lines:<50))",
        )
        .unwrap();
        let tape = filter.compile_tape();
        let got_paths: Vec<&str> = idx
            .filter_records_with_tape(&tape)
            .into_iter()
            .map(|r| r.path.as_str())
            .collect();
        let want_paths: Vec<&str> = idx
            .records
            .iter()
            .filter(|r| filter.matches(&r.facts))
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(got_paths, want_paths);

        let bitmask_paths: Vec<&str> = idx
            .matching_records_tape(&filter)
            .into_iter()
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(bitmask_paths, want_paths);
    }

    #[test]
    fn venturi_sidecar_short_circuits_unsatisfiable_filter_zero_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "rgx_venturi_unsat_test_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let jsonl = dir.join("facts.jsonl");
        let mut idx = FactsIndex::new();
        for i in 0..8usize {
            let mut r = Record::new(
                &format!("f{i}.pdf"),
                vec![Field::new("ext", "pdf"), Field::new("lines", "42")],
            );
            r.size = 100;
            r.mtime = 1_700_000_000;
            idx.records.push(r);
        }
        fs::write(&jsonl, idx.to_jsonl().unwrap()).unwrap();
        build_venturi_sidecar(&jsonl).unwrap();

        let unsat = Filter::parse("(ext:=pdf AND lines:>10) XOR (ext:=pdf AND lines:>10)").unwrap();
        let (rows, stats) = query_venturi_sidecar(&jsonl, Some(&unsat), false)
            .unwrap()
            .unwrap();
        assert!(rows.is_empty());
        assert_eq!(stats.bytes_read, 0);
        assert_eq!(stats.pruned_stripes, stats.total_stripes);

        // Kleene 3-valued dual-rail ZoneMap pruning on OR/ITE/NOT queries that cannot be pushed
        // down as top-level AND conjuncts: lines are always 42 and ext is always "pdf".
        let kleene_unsat =
            Filter::parse("(ext:=pdf AND lines:>500) OR (ext:=rs AND lines:>10)").unwrap();
        let (krows, kstats) = query_venturi_sidecar(&jsonl, Some(&kleene_unsat), false)
            .unwrap()
            .unwrap();
        assert!(krows.is_empty());
        assert_eq!(kstats.bytes_read, 0);
        assert_eq!(kstats.pruned_stripes, kstats.total_stripes);

        let kleene_ite = Filter::parse("ITE(ext:=pdf, lines:>100, ext:=txt)").unwrap();
        let (irows, istats) = query_venturi_sidecar(&jsonl, Some(&kleene_ite), false)
            .unwrap()
            .unwrap();
        assert!(irows.is_empty());
        assert_eq!(istats.bytes_read, 0);
        assert_eq!(istats.pruned_stripes, istats.total_stripes);

        // Positive soundness check: matching XOR/ITE query must never be pruned away.
        let kleene_hit = Filter::parse("ITE(ext:=pdf, lines:=42, lines:>999)").unwrap();
        let (hrows, _) = query_venturi_sidecar(&jsonl, Some(&kleene_hit), false)
            .unwrap()
            .unwrap();
        assert_eq!(hrows.len(), 8);

        let _ = fs::remove_dir_all(&dir);
    }
}
