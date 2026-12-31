// SPDX-License-Identifier: AGPL-3.0-only

//! Parallel search engine over aggregated `.tvp` packs.
//!
//! Each file record is searched over its isolated `&pack[offset..offset + length]`
//! slice so matches, line numbers, anchors, and context never cross file boundaries,
//! and worker result buckets are merged in deterministic claim order.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::collections::HashMap;
use std::eprintln;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::hybrid::{HybridMatcher, UnicodeMatcher};
use crate::memmap2::Mmap;
use crate::ngram::NgramSig512;
use crate::regex::{ByteRegex, Matcher as _};
use crate::searcher as rgxsearcher;
use crate::tv::plan::{PackPlan, kept, merge_buckets, narrow};
use crate::tv::query::{EngineMode, ReadMode, SearchConfig, SearchMatch, Unmap};

use super::format::{FileLoc, FileRecord, Manifest, PackHeader, PackRecord, RawManifest};
use super::store::MappedStore;
use super::subsig::{SubsigView, query_subsig_clauses};

/// Compiled byte regex and pre-plan signature filters for a TV pack query.
pub enum Engine {
    Hybrid {
        byte: Arc<ByteRegex>,
        start_inhouse: bool,
        delegate: Arc<ByteRegex>,
        ngram_query: Option<NgramSig512>,
        ngram_queries: Option<Vec<NgramSig512>>,
        subsig_clauses: Option<Vec<Vec<crate::tanukijson::tesla::JsonSig512>>>,
    },
}

impl Engine {
    /// Compiles `pattern` with the byte regex engine and extracts n-gram / `subsig` query filters.
    pub fn new(pattern: &str, mode: EngineMode) -> io::Result<Engine> {
        let _ = mode;
        let compile = || -> io::Result<ByteRegex> {
            ByteRegex::new(pattern.as_bytes()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "rgx-tv: pattern is outside the in-house engine's subset; \
                         the in-house byte regex supports literals, alternation, \
                         character classes, anchors, bounded repetitions and capture \
                         groups, and refuses backreferences, look-around, Unicode \
                         property classes and the in-pattern `(?-u)` flag ({e})"
                    ),
                )
            })
        };
        let byte = Arc::new(compile()?);
        let delegate = Arc::clone(&byte);
        let (ngram_queries, subsig_clauses) = if crate::ablate_ngram() {
            (None, None)
        } else {
            (
                crate::ngram::query_sigs512(pattern, false),
                query_subsig_clauses(pattern, false),
            )
        };
        let ngram_query = ngram_queries
            .as_ref()
            .and_then(|qs| (qs.len() == 1).then_some(qs[0]));
        Ok(Engine::Hybrid {
            start_inhouse: true,
            byte,
            delegate,
            ngram_query,
            ngram_queries,
            subsig_clauses,
        })
    }

    #[inline]
    pub(crate) fn ngram_query(&self) -> Option<NgramSig512> {
        match self {
            Engine::Hybrid { ngram_query, .. } => *ngram_query,
        }
    }

    #[inline]
    pub(crate) fn ngram_queries(&self) -> Option<&[NgramSig512]> {
        match self {
            Engine::Hybrid { ngram_queries, .. } => ngram_queries.as_deref(),
        }
    }

    #[inline]
    pub(crate) fn subsig_clauses(&self) -> Option<&[Vec<crate::tanukijson::tesla::JsonSig512>]> {
        match self {
            Engine::Hybrid { subsig_clauses, .. } => subsig_clauses.as_deref(),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn grep(&self) -> &ByteRegex {
        match self {
            Engine::Hybrid { byte, .. } => byte,
        }
    }

    #[doc(hidden)]
    pub fn new_for_test(pattern: &str) -> Engine {
        Engine::new(pattern, EngineMode::Auto).expect("the pattern compiles")
    }

    #[doc(hidden)]
    pub fn new_for_test_mode(pattern: &str, mode: EngineMode) -> Engine {
        Engine::new(pattern, mode).expect("the pattern compiles")
    }

    #[doc(hidden)]
    pub fn starts_inhouse(&self) -> bool {
        matches!(
            self,
            Engine::Hybrid {
                start_inhouse: true,
                ..
            }
        )
    }

    fn may_pick(&self) -> bool {
        false
    }

    fn has_single_byte_prefilter(&self) -> bool {
        match self {
            Engine::Hybrid { byte, .. } => byte.has_single_byte_prefilter(),
        }
    }
}

struct Engines<'e> {
    inhouse: &'e rgxsearcher::Searcher<'e>,
    scratch: rgxsearcher::Scratch,
    offsets: Vec<usize>,
}

struct ByteDelegate<'a>(&'a ByteRegex);

impl UnicodeMatcher for ByteDelegate<'_> {
    fn find_span(&self, line: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        self.0.find_at(line, at).map(|i| i..i)
    }
}

fn inhouse_config_for(config: &SearchConfig) -> rgxsearcher::Config {
    rgxsearcher::Config {
        before: config.before_context,
        after: config.after_context,
        line_numbers: config.line_numbers,
        // Binary classification is already recorded in the manifest at build time.
        binary: rgxsearcher::BinaryDetection::None,
        buffer_capacity: inhouse_buffer_for(config),
        ..Default::default()
    }
}

fn inhouse_buffer_for(config: &SearchConfig) -> usize {
    config.buffer_capacity.unwrap_or(8 * 1024)
}

impl<'e> Engines<'e> {
    fn new(inhouse: &'e rgxsearcher::Searcher<'e>) -> Engines<'e> {
        Engines {
            inhouse,
            scratch: rgxsearcher::Scratch::new(),
            offsets: Vec::new(),
        }
    }

    /// Searches one file's slice and returns how many matching lines it saw.
    fn search(&mut self, hay: &[u8], sink: &mut MatchCollector<'_>) -> Result<usize, io::Error> {
        let before = *sink.count;
        self.inhouse
            .search_slice_with_scratch(hay, sink, &mut self.scratch, &mut self.offsets)
            .map_err(io::Error::other)?;
        Ok(*sink.count - before)
    }
}

/// Default initial worker count (`3/4` of estimated physical cores, minimum 1).
pub fn default_threads() -> usize {
    let logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    threads_for(logical, logical_per_core())
}

#[doc(hidden)]
pub fn threads_for(logical: usize, per_core: Option<usize>) -> usize {
    let physical = match per_core {
        Some(n) if n > 1 => logical / n,
        _ => logical,
    };
    (physical * 3 / 4).max(1)
}

/// Queries logical processors per physical core via `x86_64` CPUID leaf `0x0B` subleaf `0`.
#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
fn logical_per_core() -> Option<usize> {
    let max_leaf = unsafe { core::arch::x86_64::__cpuid(0) }.eax;
    if max_leaf < 0x0B {
        return None;
    }
    let leaf = unsafe { core::arch::x86_64::__cpuid_count(0x0B, 0) };
    smt_level(leaf.ecx, leaf.ebx)
}

/// Extracts logical threads per core from CPUID `0x0B` (`ECX[15:8] == 1` indicates SMT level).
#[doc(hidden)]
pub fn smt_level(ecx: u32, ebx: u32) -> Option<usize> {
    if (ecx >> 8) & 0xFF != 1 {
        return None;
    }
    let per_core = (ebx & 0xFFFF) as usize;
    (per_core > 0).then_some(per_core)
}

#[cfg(not(target_arch = "x86_64"))]
fn logical_per_core() -> Option<usize> {
    None
}

/// Dynamic worker-widening controller: starts at `started` threads and spawns up to `cap`
/// workers once a sufficiently large unit observes scan CPU exceeding `SCAN_MARGIN * read_ns`.
#[doc(hidden)]
pub struct Crew {
    decided: AtomicBool,
    extra: Mutex<Vec<std::thread::JoinHandle<io::Result<WorkerOut>>>>,
    started: usize,
    cap: usize,
    inhouse_on: Arc<AtomicBool>,
    engine_decided: AtomicBool,
}

const EVIDENCE_BYTES: usize = 256 * 1024;
const SCAN_MARGIN: u128 = 2;
const DENSITY_PER_KB: u64 = 6;

impl Crew {
    #[doc(hidden)]
    pub fn new(started: usize, cap: usize, inhouse_on: Arc<AtomicBool>) -> Crew {
        Crew {
            decided: AtomicBool::new(false),
            extra: Mutex::new(Vec::new()),
            started,
            cap,
            inhouse_on,
            engine_decided: AtomicBool::new(false),
        }
    }

    #[doc(hidden)]
    pub fn maybe_pick_engine(
        &self,
        engine: &Engine,
        matched_lines: usize,
        claim_bytes: usize,
    ) -> bool {
        if !engine.may_pick() || !engine.has_single_byte_prefilter() {
            return false;
        }
        if self.engine_decided.load(Ordering::Relaxed) {
            return false;
        }
        let per_kb = matched_lines as u64 * 1024 / claim_bytes.max(1) as u64;
        if per_kb < DENSITY_PER_KB {
            return false;
        }
        if self.engine_decided.swap(true, Ordering::Relaxed) {
            return false;
        }
        self.inhouse_on.store(true, Ordering::Relaxed);
        true
    }

    #[doc(hidden)]
    pub fn maybe_widen(
        &self,
        pack_bytes: usize,
        read_ns: u128,
        scan_ns: u128,
        unclaimed: usize,
        spawn: impl Fn() -> std::thread::JoinHandle<io::Result<WorkerOut>>,
    ) -> bool {
        if self.decided.load(Ordering::Relaxed) {
            return false;
        }
        if pack_bytes < EVIDENCE_BYTES {
            return false;
        }
        if scan_ns <= read_ns.saturating_mul(SCAN_MARGIN) {
            return false;
        }
        let room = self.cap.saturating_sub(self.started);
        let n = room.min(unclaimed);
        if n == 0 || self.decided.swap(true, Ordering::Relaxed) {
            return false;
        }
        let mut extra = self.extra.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..n {
            extra.push((spawn)());
        }
        true
    }

    #[doc(hidden)]
    pub fn take_extra(&self) -> Vec<std::thread::JoinHandle<io::Result<WorkerOut>>> {
        std::mem::take(&mut *self.extra.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Per-stage wall-clock and summed worker CPU timings (in milliseconds) for a query.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct StageTimes {
    pub manifest_ms: f64,
    pub filter_ms: f64,
    pub map_ms: f64,
    pub work_ms: f64,
    pub read_cpu_ms: f64,
    pub scan_cpu_ms: f64,
    pub teardown_ms: f64,
    pub in_process_ms: f64,
    pub pack_service_p50_ms: f64,
    pub pack_service_p99_ms: f64,
    pub pack_service_max_ms: f64,
    /// Ratio of summed unit service time to `workers * work_ms`.
    pub balance: f64,
}

/// Summary statistics for a completed TV pack search.
#[derive(Debug, Clone)]
pub struct SearchStats {
    pub total_packs_scanned: usize,
    pub total_files_searched: usize,
    pub total_files_pruned: usize,
    pub total_files_matched: usize,
    pub total_lines_matched: usize,
    pub elapsed_ms: f64,
    pub pooled: bool,
    pub workers: usize,
    /// `(checked, stale)` counts when [`SearchConfig::validate_freshness`] is enabled.
    pub stale_files: Option<(usize, usize)>,
    pub engine: &'static str,
    pub stages: StageTimes,
}

struct MatchCollector<'a> {
    name: Name<'a>,
    path: Option<String>,
    matches: &'a mut Vec<SearchMatch>,
    count: &'a mut usize,
    count_only: bool,
}

enum Name<'a> {
    Undecoded { raw: &'a RawManifest, loc: FileLoc },
    Borrowed(&'a str),
}

impl<'a> MatchCollector<'a> {
    fn path(&mut self) -> &str {
        match self.name {
            Name::Borrowed(p) => p,
            Name::Undecoded { raw, loc } => {
                if self.path.is_none() {
                    self.path = Some(match raw.path_of(&loc) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("rgx-tv: warning: unreadable path in manifest: {}", e);
                            String::new()
                        }
                    });
                }
                self.path.as_deref().unwrap_or_default()
            }
        }
    }
}

impl<'a> rgxsearcher::Sink for MatchCollector<'a> {
    type Error = io::Error;

    fn matched(&mut self, mat: &rgxsearcher::SinkMatch<'_>) -> Result<bool, Self::Error> {
        *self.count += 1;
        if !self.count_only {
            let path = self.path().to_string();
            self.matches.push(SearchMatch {
                path,
                line_number: mat.line_number,
                line: mat.bytes.to_vec(),
            });
        }
        Ok(true)
    }

    fn context(&mut self, ctx: &rgxsearcher::SinkContext<'_>) -> Result<bool, Self::Error> {
        if !self.count_only {
            let path = self.path().to_string();
            self.matches.push(SearchMatch {
                path,
                line_number: ctx.line_number,
                line: ctx.bytes.to_vec(),
            });
        }
        Ok(true)
    }

    fn finish(&mut self, _fin: &rgxsearcher::SinkFinish<'_>) -> Result<(), Self::Error> {
        Ok(())
    }
}

enum PackStorage {
    Mmap(Arc<Mmap>),
    Buffered(Arc<Vec<u8>>),
}

impl PackStorage {
    fn payload(&self) -> &[u8] {
        match self {
            PackStorage::Mmap(m) => &m[PackHeader::SIZE..],
            PackStorage::Buffered(b) => b.as_slice(),
        }
    }
}

type OwnedPackMap = HashMap<u32, PackStorage>;

enum PackIndex {
    Owned(OwnedPackMap),
    Pooled(Arc<Vec<Option<Arc<Mmap>>>>),
    Hybrid {
        warm: Arc<Vec<Option<Arc<Mmap>>>>,
        cold: OwnedPackMap,
    },
}

impl PackIndex {
    #[inline]
    fn payload(&self, pack_id: u32) -> Option<&[u8]> {
        match self {
            PackIndex::Owned(m) => m.get(&pack_id).map(|s| s.payload()),
            PackIndex::Pooled(v) => v
                .get(pack_id as usize)?
                .as_deref()
                .map(|m| &m[PackHeader::SIZE..]),
            PackIndex::Hybrid { warm, cold } => match warm.get(pack_id as usize) {
                Some(Some(m)) => Some(&m[PackHeader::SIZE..]),
                _ => cold.get(&pack_id).map(|s| s.payload()),
            },
        }
    }
}

trait FileSource: Send + Sync {
    fn len(&self) -> usize;
    fn get(&self, i: usize) -> &FileRecord;
}

struct OwnedFiles(Vec<FileRecord>);

impl FileSource for OwnedFiles {
    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
    #[inline]
    fn get(&self, i: usize) -> &FileRecord {
        &self.0[i]
    }
}

struct IndexedFiles {
    manifest: Arc<Manifest>,
    idx: Arc<Vec<u32>>,
}

impl FileSource for IndexedFiles {
    #[inline]
    fn len(&self) -> usize {
        self.idx.len()
    }
    #[inline]
    fn get(&self, i: usize) -> &FileRecord {
        &self.manifest.files[self.idx[i] as usize]
    }
}

fn split_owned_indexed(
    files: Vec<FileRecord>,
    config: &SearchConfig,
) -> (Vec<(u32, FileRecord)>, Vec<FileRecord>) {
    let mut active = Vec::new();
    let mut empty = Vec::new();
    for (idx, f) in files.into_iter().enumerate() {
        if !kept(&f, config) {
            continue;
        }
        if f.is_empty {
            empty.push(f);
        } else {
            active.push((idx as u32, f));
        }
    }
    (active, empty)
}

#[inline]
fn record_rejected_by_sigs(
    orig_idx: usize,
    ngram: &[u64; 8],
    sig_covers_adapter: bool,
    rollup_ok: bool,
    subsig: Option<&SubsigView>,
    subsig_clauses: Option<&[Vec<crate::tanukijson::tesla::JsonSig512>]>,
    ngram_qs: Option<&[NgramSig512]>,
) -> bool {
    let covered = crate::ngram::covered_raw_bytes(sig_covers_adapter, rollup_ok);
    if let (Some(sv), Some(cls)) = (subsig, subsig_clauses) {
        return sv.may_reject(orig_idx, covered, false, cls);
    }
    if let Some(qs) = ngram_qs
        && !qs.is_empty()
    {
        return qs
            .iter()
            .all(|q| crate::ngram::may_reject(ngram, covered, q));
    }
    false
}

type Bucket = ((u32, u64), Vec<SearchMatch>);

struct ChunkOut {
    buckets: Vec<(u32, Vec<SearchMatch>)>,
}

#[allow(clippy::too_many_arguments)]
fn run_search<F: FileSource + 'static>(
    total_packs: usize,
    packs: PackIndex,
    files: F,
    empty_files: F,
    pre_pruned: usize,
    total_active_bytes: u64,
    engine: Arc<Engine>,
    config: &SearchConfig,
    t0: Instant,
    stages: &mut StageTimes,
) -> io::Result<(Vec<SearchMatch>, SearchStats, Arc<PackIndex>)> {
    let shared_storage = Arc::new(packs);
    let shared_files = Arc::new(files);
    let shared_empty = Arc::new(empty_files);
    let next_file_idx = Arc::new(AtomicUsize::new(0));

    let total_matched_files = Arc::new(AtomicUsize::new(0));
    let total_matched_lines = Arc::new(AtomicUsize::new(0));
    let total_files_searched = Arc::new(AtomicUsize::new(0));
    let total_files_pruned = Arc::new(AtomicUsize::new(pre_pruned));

    let requested_threads = config.threads.max(1);
    let run_inline =
        shared_files.len() <= 1 || requested_threads == 1 || total_active_bytes <= 2 * 1024 * 1024;
    let num_threads = if shared_files.len() == 0 {
        0
    } else if run_inline {
        1
    } else {
        let byte_cap = (total_active_bytes as usize).div_ceil(1024 * 1024).max(1);
        requested_threads.min(shared_files.len()).min(byte_cap)
    };
    let chunk_size = if shared_files.len() == 0 {
        64
    } else if run_inline {
        shared_files.len()
    } else {
        (shared_files.len() / (num_threads * 4)).clamp(1, 512)
    };

    let t_work = Instant::now();
    let run_chunk_worker = move |storage_map: &PackIndex,
                                 files: &F,
                                 next_idx: &AtomicUsize,
                                 matched_files: &AtomicUsize,
                                 matched_lines: &AtomicUsize,
                                 searched_files: &AtomicUsize,
                                 cfg: &SearchConfig,
                                 e_ref: &Engine|
          -> io::Result<ChunkOut> {
        let hybrid = match e_ref {
            Engine::Hybrid { byte, delegate, .. } => {
                HybridMatcher::byte_only(byte.as_ref(), ByteDelegate(delegate.as_ref()))
            }
        };
        let inhouse =
            rgxsearcher::Searcher::with_candidates(&hybrid, &hybrid, inhouse_config_for(cfg));
        let mut engines = Engines::new(&inhouse);

        let mut thread_matches: Vec<(u32, Vec<SearchMatch>)> = Vec::new();
        let mut cur: Vec<SearchMatch> = Vec::new();
        let mut thread_searched_files = 0usize;
        let mut thread_file_matches = 0usize;
        let mut thread_line_matches = 0usize;

        loop {
            let start_idx = next_idx.fetch_add(chunk_size, Ordering::Relaxed);
            if start_idx >= files.len() {
                break;
            }
            let end_idx = (start_idx + chunk_size).min(files.len());
            cur.clear();

            for i in start_idx..end_idx {
                let f = files.get(i);
                thread_searched_files += 1;

                let pack_bytes = match storage_map.payload(f.pack_id) {
                    Some(b) => b,
                    None => continue,
                };

                // STRICT FILE BOUNDARY: isolated slice of the pack
                let start = f.offset as usize;
                let Some(end) = start.checked_add(f.length as usize) else {
                    eprintln!(
                        "rgx-tv: warning: file {} slice out of bounds in pack {}",
                        f.rel_path, f.pack_id
                    );
                    continue;
                };
                if end > pack_bytes.len() {
                    eprintln!(
                        "rgx-tv: warning: file {} slice out of bounds in pack {}",
                        f.rel_path, f.pack_id
                    );
                    continue;
                };

                let file_slice = &pack_bytes[start..end];
                let mut file_count = 0usize;

                let mut collector = MatchCollector {
                    name: Name::Borrowed(&f.rel_path),
                    path: None,
                    matches: &mut cur,
                    count: &mut file_count,
                    count_only: cfg.count_only,
                };

                let res = engines.search(file_slice, &mut collector);
                if let Err(e) = res {
                    eprintln!("rgx-tv: search error on {}: {}", f.rel_path, e);
                }

                if file_count > 0 {
                    thread_file_matches += 1;
                    thread_line_matches += file_count;
                }
            }

            if !cur.is_empty() {
                thread_matches.push((start_idx as u32, std::mem::take(&mut cur)));
            }
        }

        searched_files.fetch_add(thread_searched_files, Ordering::Relaxed);
        matched_files.fetch_add(thread_file_matches, Ordering::Relaxed);
        matched_lines.fetch_add(thread_line_matches, Ordering::Relaxed);
        Ok(ChunkOut {
            buckets: thread_matches,
        })
    };

    let mut buckets = Vec::new();
    if num_threads == 0 {
        // Zero surviving non-empty files after diodic signature pruning.
    } else if run_inline {
        let mut out = run_chunk_worker(
            &shared_storage,
            &shared_files,
            &next_file_idx,
            &total_matched_files,
            &total_matched_lines,
            &total_files_searched,
            config,
            &engine,
        )?;
        buckets.append(&mut out.buckets);
    } else {
        let mut handles = Vec::with_capacity(num_threads);
        for _ in 0..num_threads {
            let storage_map = Arc::clone(&shared_storage);
            let files = Arc::clone(&shared_files);
            let next_idx = Arc::clone(&next_file_idx);
            let matched_files = Arc::clone(&total_matched_files);
            let matched_lines = Arc::clone(&total_matched_lines);
            let searched_files = Arc::clone(&total_files_searched);
            let cfg = config.clone();
            let e_clone = Arc::clone(&engine);
            handles.push(std::thread::spawn(move || {
                run_chunk_worker(
                    &storage_map,
                    &files,
                    &next_idx,
                    &matched_files,
                    &matched_lines,
                    &searched_files,
                    &cfg,
                    &e_clone,
                )
            }));
        }

        let mut first_err: Option<io::Error> = None;
        for h in handles {
            match h.join() {
                Ok(Ok(mut out)) => buckets.append(&mut out.buckets),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(io::Error::other("a search worker thread panicked"));
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
    }
    stages.work_ms = t_work.elapsed().as_secs_f64() * 1000.0;

    let total_lines = total_matched_lines.load(Ordering::Relaxed);
    let mut final_matches = merge_buckets(buckets, total_lines);

    // Handle empty files if pattern matches empty slice
    let mut empty_matches: Vec<(u32, Vec<SearchMatch>)> = Vec::new();
    if shared_empty.len() > 0 {
        let hybrid = match &*engine {
            Engine::Hybrid { byte, delegate, .. } => {
                HybridMatcher::byte_only(byte.as_ref(), ByteDelegate(delegate.as_ref()))
            }
        };
        let s =
            rgxsearcher::Searcher::with_candidates(&hybrid, &hybrid, inhouse_config_for(config));
        for i in 0..shared_empty.len() {
            let f = shared_empty.get(i);
            total_files_searched.fetch_add(1, Ordering::Relaxed);
            let mut count = 0usize;
            let mut dummy = Vec::new();
            let mut collector = MatchCollector {
                name: Name::Borrowed(&f.rel_path),
                path: None,
                matches: &mut dummy,
                count: &mut count,
                count_only: config.count_only,
            };
            let _ = s.search_slice(&[], &mut collector);
            if count > 0 {
                total_matched_files.fetch_add(1, Ordering::Relaxed);
                total_matched_lines.fetch_add(count, Ordering::Relaxed);
                if !dummy.is_empty() {
                    empty_matches.push((i as u32, dummy));
                }
            }
        }
    }
    for (_, v) in empty_matches {
        final_matches.extend(v);
    }

    let elapsed = t0.elapsed().as_secs_f64() * 1000.0;

    Ok((
        final_matches,
        SearchStats {
            total_packs_scanned: total_packs,
            total_files_searched: total_files_searched.load(Ordering::Relaxed),
            total_files_pruned: total_files_pruned.load(Ordering::Relaxed),
            total_files_matched: total_matched_files.load(Ordering::Relaxed),
            total_lines_matched: total_lines,
            elapsed_ms: elapsed,
            pooled: false,
            workers: num_threads.max(1),
            stale_files: None,
            engine: "rgx",
            stages: *stages,
        },
        shared_storage,
    ))
}

#[cfg(unix)]
const PACK_LRU_NIL: u32 = u32::MAX;

#[cfg(unix)]
struct LruPackNode {
    pack_idx: usize,
    file: Arc<File>,
    prev: u32,
    next: u32,
}

#[cfg(unix)]
struct BoundedPackPoolInner {
    max_open: usize,
    slot_of_pack: Vec<u32>,
    nodes: Vec<LruPackNode>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
    live: usize,
}

#[cfg(unix)]
impl BoundedPackPoolInner {
    #[inline]
    fn detach(&mut self, idx: u32) {
        let (p, n) = {
            let node = &self.nodes[idx as usize];
            (node.prev, node.next)
        };
        if p != PACK_LRU_NIL {
            self.nodes[p as usize].next = n;
        } else {
            self.head = n;
        }
        if n != PACK_LRU_NIL {
            self.nodes[n as usize].prev = p;
        } else {
            self.tail = p;
        }
        self.nodes[idx as usize].prev = PACK_LRU_NIL;
        self.nodes[idx as usize].next = PACK_LRU_NIL;
    }

    #[inline]
    fn push_tail(&mut self, idx: u32) {
        let old_tail = self.tail;
        self.nodes[idx as usize].prev = old_tail;
        self.nodes[idx as usize].next = PACK_LRU_NIL;
        if old_tail != PACK_LRU_NIL {
            self.nodes[old_tail as usize].next = idx;
        } else {
            self.head = idx;
        }
        self.tail = idx;
    }

    #[inline]
    fn touch(&mut self, idx: u32) {
        if self.tail != idx {
            self.detach(idx);
            self.push_tail(idx);
        }
    }
}

/// Shared $O(1)$ array-indexed intrusive-LRU pool of read-only pack descriptors for Unix
/// positional `pread` (`FileExt::read_at`), avoiding both `lseek` syscalls and per-worker
/// duplicate `open`/`close` churn.
#[cfg(unix)]
struct BoundedPackPool {
    inner: Mutex<BoundedPackPoolInner>,
}

#[cfg(unix)]
impl BoundedPackPool {
    fn new(num_packs: usize, max_open: usize) -> Self {
        Self {
            inner: Mutex::new(BoundedPackPoolInner {
                max_open: max_open.max(1),
                slot_of_pack: alloc::vec![PACK_LRU_NIL; num_packs],
                nodes: Vec::with_capacity(max_open.min(num_packs)),
                free: Vec::new(),
                head: PACK_LRU_NIL,
                tail: PACK_LRU_NIL,
                live: 0,
            }),
        }
    }

    fn get_or_open(&self, pack_idx: usize, path: &Path) -> io::Result<Arc<File>> {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let slot = g
                .slot_of_pack
                .get(pack_idx)
                .copied()
                .unwrap_or(PACK_LRU_NIL);
            if slot != PACK_LRU_NIL {
                let f = Arc::clone(&g.nodes[slot as usize].file);
                g.touch(slot);
                return Ok(f);
            }
        }
        let opened = Arc::new(File::open(path)?);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if pack_idx >= g.slot_of_pack.len() {
            g.slot_of_pack.resize(pack_idx + 1, PACK_LRU_NIL);
        }
        let existing = g.slot_of_pack[pack_idx];
        if existing != PACK_LRU_NIL {
            let f = Arc::clone(&g.nodes[existing as usize].file);
            g.touch(existing);
            return Ok(f);
        }
        while g.live >= g.max_open {
            let evict = g.head;
            if evict == PACK_LRU_NIL {
                break;
            }
            g.detach(evict);
            let old_pack = g.nodes[evict as usize].pack_idx;
            g.slot_of_pack[old_pack] = PACK_LRU_NIL;
            g.free.push(evict);
            g.live -= 1;
        }
        let node = LruPackNode {
            pack_idx,
            file: Arc::clone(&opened),
            prev: PACK_LRU_NIL,
            next: PACK_LRU_NIL,
        };
        let slot = if let Some(s) = g.free.pop() {
            g.nodes[s as usize] = node;
            s
        } else {
            let s = g.nodes.len() as u32;
            g.nodes.push(node);
            s
        };
        g.push_tail(slot);
        g.slot_of_pack[pack_idx] = slot;
        g.live += 1;
        Ok(opened)
    }
}

#[cfg(unix)]
fn pread_exact(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole pack unit buffer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Clone)]
struct PackTable {
    path: Arc<Vec<PathBuf>>,
    len: Arc<Vec<usize>>,
    #[cfg(unix)]
    pool: Arc<BoundedPackPool>,
}

impl PackTable {
    fn new(store_dir: &Path, packs: &[PackRecord]) -> PackTable {
        PackTable {
            path: Arc::new(packs.iter().map(|p| store_dir.join(&p.filename)).collect()),
            len: Arc::new(packs.iter().map(|p| p.content_len as usize).collect()),
            #[cfg(unix)]
            pool: Arc::new(BoundedPackPool::new(packs.len(), 128)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pack_worker(
    table: PackTable,
    plan: Arc<PackPlan>,
    next: Arc<AtomicUsize>,
    engine: Arc<Engine>,
    subsig: Option<Arc<SubsigView>>,
    use_subsig: bool,
    config: Arc<SearchConfig>,
    crew: Arc<Crew>,
    inhouse_on: Arc<AtomicBool>,
    head_extract_fp: u64,
) -> io::Result<WorkerOut> {
    let batch = config.packs_per_thread.max(1);
    let hybrid = match &*engine {
        Engine::Hybrid { byte, delegate, .. } => {
            HybridMatcher::byte_only(byte.as_ref(), ByteDelegate(delegate.as_ref()))
        }
    };
    let inhouse =
        rgxsearcher::Searcher::with_candidates(&hybrid, &hybrid, inhouse_config_for(&config));
    let mut engines = Engines::new(&inhouse);
    let single_cfg_sig;
    let ngram_qs: Option<&[NgramSig512]> = if let Some(qs) = config.ngram_queries.as_deref() {
        Some(qs)
    } else if let Some(q) = config.ngram_query.as_ref() {
        single_cfg_sig = [*q];
        Some(&single_cfg_sig)
    } else {
        engine.ngram_queries()
    };
    let subsig_clauses = use_subsig.then(|| engine.subsig_clauses()).flatten();
    let rollup_ok = config.extract_fp == Some(head_extract_fp);

    // Warm matcher tables once before timing the first claimed unit.
    {
        let mut count = 0usize;
        let mut lines = Vec::new();
        let mut warm = MatchCollector {
            name: Name::Borrowed(""),
            path: None,
            matches: &mut lines,
            count: &mut count,
            count_only: true,
        };
        let _ = engines.search(b"\n", &mut warm);
    }

    #[cfg(not(unix))]
    const PACK_FD_CACHE: usize = 16;
    let ablate_extents = crate::ablate_extents();
    let mut buf: Vec<u8> = Vec::new();
    #[cfg(not(unix))]
    let mut open_packs: Vec<(usize, File)> = Vec::with_capacity(PACK_FD_CACHE);
    let mut buckets: Vec<Bucket> = Vec::new();
    let mut searched = 0usize;
    let mut pruned = 0usize;
    let mut matched = 0usize;
    let mut lines = 0usize;
    let mut read_ns: u128 = 0;
    let mut scan_ns: u128 = 0;
    let mut bytes_read = 0u64;
    let mut units_read = 0u64;
    let mut service_ns: Vec<u64> = Vec::new();

    let n_units = plan.units.len();
    let mut may_widen = true;
    let mut may_pick_engine = true;

    loop {
        let claim = next.fetch_add(batch, Ordering::Relaxed);
        if claim >= n_units {
            break;
        }
        let claim_end = (claim + batch).min(n_units);

        for ui in claim..claim_end {
            let unit = plan.units[ui];
            let p = unit.pack as usize;
            let Ok(len) = usize::try_from(unit.len) else {
                eprintln!(
                    "rgx-tv: warning: unit of {} bytes does not fit this platform",
                    unit.len
                );
                continue;
            };
            if buf.len() < len {
                buf.resize(len, 0);
            }

            let t_pack = Instant::now();
            let t = Instant::now();
            #[cfg(unix)]
            {
                let file = table.pool.get_or_open(p, &table.path[p])?;
                pread_exact(&file, &mut buf[..len], PackHeader::SIZE as u64 + unit.start)?;
            }
            #[cfg(not(unix))]
            {
                let pos = if let Some(idx) = open_packs.iter().position(|(cur_p, _)| *cur_p == p) {
                    idx
                } else {
                    #[cfg(windows)]
                    let f = {
                        use std::os::windows::fs::OpenOptionsExt;
                        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x08000000;
                        std::fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
                            .open(&table.path[p])?
                    };
                    #[cfg(not(windows))]
                    let f = File::open(&table.path[p])?;
                    if open_packs.len() >= PACK_FD_CACHE {
                        open_packs.remove(0);
                    }
                    open_packs.push((p, f));
                    open_packs.len() - 1
                };
                // Move most-recently-used handle to the back cleanly on hit.
                let last = open_packs.len() - 1;
                if pos != last {
                    open_packs[pos..].rotate_left(1);
                }
                let file = &mut open_packs[last].1;
                file.seek(SeekFrom::Start(PackHeader::SIZE as u64 + unit.start))?;
                file.read_exact(&mut buf[..len])?;
            }
            let read_pack_ns = t.elapsed().as_nanos();
            read_ns += read_pack_ns;
            bytes_read += len as u64;
            units_read += 1;

            let pack_bytes = &buf[..len];
            let mut mine: Vec<SearchMatch> = Vec::new();
            let lines_before = lines;
            let t = Instant::now();
            for k in unit.first..unit.last {
                let dense = plan.files[k as usize] as usize;
                let f = plan.locs[dense];

                // When `!ablate_extents`, `raw_decode` already filtered every
                // active record through `subsig` / `prune_by_ngram_any_soa` with
                // the same clauses and `rollup_ok`, so skipping the re-check here
                // avoids touching signature memory per file.
                if ablate_extents
                    && record_rejected_by_sigs(
                        plan.orig_indices[dense] as usize,
                        &f.ngram,
                        f.sig_covers_adapter(),
                        rollup_ok,
                        subsig.as_deref(),
                        subsig_clauses,
                        ngram_qs,
                    )
                {
                    pruned += 1;
                    continue;
                }
                searched += 1;

                let start = f.offset.saturating_sub(unit.start) as usize;
                let Some(end) = start.checked_add(f.length as usize) else {
                    eprintln!(
                        "rgx-tv: warning: file #{} slice out of bounds in pack {}",
                        f.file_id, f.pack_id
                    );
                    continue;
                };
                if end > pack_bytes.len() {
                    eprintln!(
                        "rgx-tv: warning: file #{} slice out of bounds in pack {}",
                        f.file_id, f.pack_id
                    );
                    continue;
                }

                let mut file_count = 0usize;
                let mut collector = MatchCollector {
                    name: Name::Undecoded {
                        raw: &plan.raw,
                        loc: f,
                    },
                    path: None,
                    matches: &mut mine,
                    count: &mut file_count,
                    count_only: config.count_only,
                };
                if let Err(e) = engines.search(&pack_bytes[start..end], &mut collector) {
                    eprintln!("rgx-tv: search error on file #{}: {}", f.file_id, e);
                }

                if file_count > 0 {
                    matched += 1;
                    lines += file_count;
                }
            }
            let scan_pack_ns = t.elapsed().as_nanos();
            scan_ns += scan_pack_ns;
            service_ns.push(t_pack.elapsed().as_nanos() as u64);

            if may_pick_engine && len >= EVIDENCE_BYTES {
                may_pick_engine = false;
                crew.maybe_pick_engine(&engine, lines - lines_before, len);
            }

            if may_widen && len >= EVIDENCE_BYTES {
                may_widen = false;
                let unclaimed = n_units.saturating_sub(next.load(Ordering::Relaxed));
                crew.maybe_widen(len, read_pack_ns, scan_pack_ns, unclaimed, || {
                    std::thread::spawn({
                        let table = table.clone();
                        let plan = Arc::clone(&plan);
                        let next = Arc::clone(&next);
                        let engine = Arc::clone(&engine);
                        let subsig = subsig.clone();
                        let config = Arc::clone(&config);
                        let crew = Arc::clone(&crew);
                        let inhouse_on = Arc::clone(&inhouse_on);
                        move || {
                            pack_worker(
                                table,
                                plan,
                                next,
                                engine,
                                subsig,
                                use_subsig,
                                config,
                                crew,
                                inhouse_on,
                                head_extract_fp,
                            )
                        }
                    })
                });
            }

            if !mine.is_empty() {
                buckets.push(((unit.pack, unit.start), mine));
            }
        }
    }

    Ok(WorkerOut {
        buckets,
        searched,
        pruned,
        matched,
        lines,
        read_ns,
        scan_ns,
        bytes_read,
        units_read,
        service_ns,
    })
}

pub struct WorkerOut {
    buckets: Vec<Bucket>,
    searched: usize,
    pruned: usize,
    matched: usize,
    lines: usize,
    read_ns: u128,
    scan_ns: u128,
    bytes_read: u64,
    units_read: u64,
    service_ns: Vec<u64>,
}

impl WorkerOut {
    #[doc(hidden)]
    pub fn empty() -> WorkerOut {
        WorkerOut {
            buckets: Vec::new(),
            searched: 0,
            pruned: 0,
            matched: 0,
            lines: 0,
            read_ns: 0,
            scan_ns: 0,
            bytes_read: 0,
            units_read: 0,
            service_ns: Vec::new(),
        }
    }
}

/// Returns `(checked, stale)` file counts for `store_dir` against live disk metadata.
pub fn stale_files(store_dir: &Path) -> io::Result<(usize, usize)> {
    let m = super::format::load_manifest(store_dir)?;
    Ok(stale_in(&m))
}

/// Returns `(checked, stale)` file counts for an already-loaded `Manifest`.
pub fn stale_in(m: &super::format::Manifest) -> (usize, usize) {
    let (checked, stale) = stale_list_in(m);
    (checked, stale.len())
}

fn stale_list_chunk(
    root: &Path,
    files: &[super::format::FileRecord],
    base_idx: usize,
) -> (usize, Vec<usize>) {
    let mut p = root.to_path_buf();
    let mut checked = 0usize;
    let mut stale = Vec::new();
    let mut owner_cache: std::collections::HashMap<String, Option<std::fs::Metadata>> =
        std::collections::HashMap::new();
    for (off, f) in files.iter().enumerate() {
        if f.is_deleted {
            continue;
        }
        let i = base_idx + off;
        checked += 1;
        p.clear();
        p.push(root);
        p.push(&f.rel_path);
        match std::fs::metadata(&p) {
            Ok(md) => {
                if (!f.is_pre_extracted && md.len() != f.length) || !mtime_matches(&md, f) {
                    stale.push(i);
                }
            }
            Err(_) => {
                let owner_md =
                    if let Some(last_sep) = f.rel_path.rfind(super::builder::MEMBER_SEPARATORS) {
                        let key = &f.rel_path[..last_sep];
                        if let Some(cached) = owner_cache.get(key) {
                            cached.as_ref()
                        } else {
                            let resolved = owner_rel(root, &f.rel_path).and_then(|o| {
                                p.clear();
                                p.push(root);
                                p.push(o);
                                std::fs::metadata(&p).ok()
                            });
                            owner_cache
                                .entry(key.to_string())
                                .or_insert(resolved)
                                .as_ref()
                        }
                    } else {
                        None
                    };
                match owner_md {
                    Some(md) => {
                        if !mtime_matches(md, f) {
                            stale.push(i);
                        }
                    }
                    None => stale.push(i),
                }
            }
        }
    }
    (checked, stale)
}

pub fn stale_list_in(m: &super::format::Manifest) -> (usize, Vec<usize>) {
    let root = Path::new(&m.root_path);
    let n = m.files.len();
    if n <= 512 {
        return stale_list_chunk(root, &m.files, 0);
    }
    let workers = default_threads().clamp(1, 4).min(n.div_ceil(256));
    if workers <= 1 {
        return stale_list_chunk(root, &m.files, 0);
    }
    let chunk_size = n.div_ceil(workers);
    let parts: Vec<(usize, Vec<usize>)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        let mut start = 0usize;
        while start < n {
            let end = (start + chunk_size).min(n);
            let slice = &m.files[start..end];
            let base = start;
            handles.push(s.spawn(move || stale_list_chunk(root, slice, base)));
            start = end;
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut checked = 0usize;
    let mut stale = Vec::new();
    for (c, mut s) in parts {
        checked += c;
        stale.append(&mut s);
    }
    (checked, stale)
}

fn mtime_matches(md: &std::fs::Metadata, f: &super::format::FileRecord) -> bool {
    match md.modified() {
        Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs() == f.mtime_secs && d.subsec_nanos() == f.mtime_nanos,
            Err(_) => true,
        },
        Err(_) => true,
    }
}

/// Resolves the longest existing on-disk container prefix owning `rel_path` (`a.zip!b` -> `a.zip`).
pub fn owner_rel(root: &Path, rel_path: &str) -> Option<String> {
    let mut owner = None;
    for (p, _) in rel_path.match_indices(super::builder::MEMBER_SEPARATORS) {
        if p == 0 {
            continue;
        }
        if std::fs::metadata(root.join(&rel_path[..p])).is_ok() {
            owner = Some(rel_path[..p].to_string());
        }
    }
    owner
}

type RawDecodePlan = (PackPlan, Vec<FileLoc>, usize, Option<Arc<SubsigView>>);

fn raw_decode(
    store_dir: &Path,
    raw: &Arc<RawManifest>,
    config: &SearchConfig,
    subsig_clauses: Option<&[Vec<crate::tanukijson::tesla::JsonSig512>]>,
) -> io::Result<RawDecodePlan> {
    let (head, soa) = raw.scan_soa().map_err(super::format::to_io)?;
    let (active, empty) = crate::tv::plan::split_soa(&soa, config);
    let empty_locs: Vec<FileLoc> = empty.into_iter().map(|ei| soa.loc(ei as usize)).collect();
    let subsig = if subsig_clauses.is_some() {
        SubsigView::open_for_generation(store_dir, head.generation, soa.len()).map(Arc::new)
    } else {
        None
    };
    let rollup_ok = config.extract_fp == Some(head.extract_fp);
    let (active, pruned) = if crate::ablate_extents() {
        (active, 0)
    } else if let (Some(sv), Some(cls)) = (subsig.as_deref(), subsig_clauses) {
        let mut pruned = 0usize;
        let mut kept_active = Vec::with_capacity(active.len());
        for i in active {
            let idx = i as usize;
            let sig_covers_adapter = soa.flags[idx] & FileLoc::SIG_COVERS_ADAPTER != 0;
            let covered = crate::ngram::covered_raw_bytes(sig_covers_adapter, rollup_ok);
            if sv.may_reject(idx, covered, false, cls) {
                pruned += 1;
            } else {
                kept_active.push(i);
            }
        }
        (kept_active, pruned)
    } else {
        let single_owned;
        let sigs: Option<&[NgramSig512]> = if let Some(qs) = config.ngram_queries.as_deref() {
            Some(qs)
        } else if let Some(q) = config.ngram_query.as_ref() {
            single_owned = [*q];
            Some(&single_owned)
        } else {
            None
        };
        crate::tv::plan::prune_by_ngram_any_soa(active, &soa, sigs, rollup_ok)
    };
    Ok((
        PackPlan::build_from_soa_with_gap(
            Arc::clone(raw),
            &head,
            &soa,
            &active,
            crate::tv::plan::extent_gap_for_mode(config.read_mode),
        ),
        empty_locs,
        pruned,
        subsig,
    ))
}

pub(crate) fn search_parallel_buffered(
    store_dir: &Path,
    pattern: &str,
    config: &SearchConfig,
    t0: Instant,
) -> io::Result<(Vec<SearchMatch>, SearchStats)> {
    let engine = Arc::new(Engine::new(pattern, config.engine)?);
    let custom_ngram = config.ngram_query.is_some() || config.ngram_queries.is_some();
    let use_subsig = !custom_ngram && !crate::ablate_ngram();
    let mut config = config.clone();
    if !custom_ngram {
        config.ngram_query = engine.ngram_query();
        config.ngram_queries = engine.ngram_queries().map(<[NgramSig512]>::to_vec);
    }
    let inhouse_on = Arc::new(AtomicBool::new(engine.starts_inhouse()));

    let t_manifest = Instant::now();
    let raw = super::format::load_raw_manifest(store_dir)?.with_verify_crc(config.verify_crc);
    let head = raw.head().map_err(super::format::to_io)?;
    let head_extract_fp = head.extract_fp;
    let table = PackTable::new(store_dir, &head.packs);
    let manifest_ms = t_manifest.elapsed().as_secs_f64() * 1000.0;
    let mut stages = StageTimes {
        manifest_ms,
        ..Default::default()
    };

    let t_decode = Instant::now();
    let raw = Arc::new(raw);
    let (plan, empty_locs, plan_pruned, subsig) = raw_decode(
        store_dir,
        &raw,
        &config,
        use_subsig.then(|| engine.subsig_clauses()).flatten(),
    )
    .map(|(p, e, n, s)| (Arc::new(p), e, n, s))?;
    stages.filter_ms = t_decode.elapsed().as_secs_f64() * 1000.0;

    let n_units = plan.units.len();
    let freshness = if config.validate_freshness {
        Some(stale_files(store_dir)?)
    } else {
        None
    };
    let next_unit = Arc::new(AtomicUsize::new(0));
    let cap = config.threads.max(1).min(n_units.max(1));
    let start = if n_units == 0 {
        0
    } else {
        config
            .start_threads
            .unwrap_or_else(default_threads)
            .max(1)
            .min(cap)
    };
    let mut num_threads = start;

    let crew = Arc::new(Crew::new(
        num_threads.max(1),
        if config.widen {
            cap
        } else {
            num_threads.max(1)
        },
        Arc::clone(&inhouse_on),
    ));
    let cfg = Arc::new(config.clone());
    let mut handles: Vec<std::thread::JoinHandle<io::Result<WorkerOut>>> = Vec::new();
    let t_work = Instant::now();
    for _ in 0..num_threads {
        handles.push(std::thread::spawn({
            let table = table.clone();
            let plan = Arc::clone(&plan);
            let next = Arc::clone(&next_unit);
            let e_clone = Arc::clone(&engine);
            let subsig = subsig.clone();
            let cfg = Arc::clone(&cfg);
            let crew = Arc::clone(&crew);
            let inhouse_on = Arc::clone(&inhouse_on);
            move || {
                pack_worker(
                    table,
                    plan,
                    next,
                    e_clone,
                    subsig,
                    use_subsig,
                    cfg,
                    crew,
                    inhouse_on,
                    head_extract_fp,
                )
            }
        }));
    }

    let total_packs = plan.bounds.len().saturating_sub(1);
    debug_assert_eq!(plan.bounds.len(), table.len.len() + 1);
    let mut buckets = Vec::with_capacity(n_units);
    let mut read_ns = 0u128;
    let mut scan_ns = 0u128;
    let mut bytes_read = 0u64;
    let mut units_read = 0u64;
    let mut n_searched = 0usize;
    let mut n_pruned = plan_pruned;
    let mut n_matched = 0usize;
    let mut n_lines = 0usize;
    let mut service_ns: Vec<u64> = Vec::with_capacity(n_units);
    let mut first_err: Option<io::Error> = None;
    let mut reaped = |h: std::thread::JoinHandle<io::Result<WorkerOut>>| match h.join() {
        Ok(Ok(mut out)) => {
            buckets.append(&mut out.buckets);
            read_ns += out.read_ns;
            scan_ns += out.scan_ns;
            bytes_read += out.bytes_read;
            units_read += out.units_read;
            n_searched += out.searched;
            n_pruned += out.pruned;
            n_matched += out.matched;
            n_lines += out.lines;
            service_ns.extend_from_slice(&out.service_ns);
        }
        Ok(Err(e)) => {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        Err(_) => {
            if first_err.is_none() {
                first_err = Some(io::Error::other("a pack reader thread panicked"));
            }
        }
    };
    for h in handles {
        reaped(h);
    }
    for h in crew.take_extra() {
        num_threads += 1;
        reaped(h);
    }
    if let Some(e) = first_err {
        return Err(e);
    }

    let total_lines = n_lines;
    let mut final_matches = merge_buckets(buckets, total_lines);

    // 0-byte files never reach a pack read; the matcher sees an empty slice.
    if !empty_locs.is_empty() {
        let hybrid = match &*engine {
            Engine::Hybrid { byte, delegate, .. } => {
                HybridMatcher::byte_only(byte.as_ref(), ByteDelegate(delegate.as_ref()))
            }
        };
        let s =
            rgxsearcher::Searcher::with_candidates(&hybrid, &hybrid, inhouse_config_for(&config));
        for &f in &empty_locs {
            n_searched += 1;
            let mut count = 0usize;
            let mut mine = Vec::new();
            let mut collector = MatchCollector {
                name: Name::Undecoded {
                    raw: &plan.raw,
                    loc: f,
                },
                path: None,
                matches: &mut mine,
                count: &mut count,
                count_only: config.count_only,
            };
            let _ = s.search_slice(&[], &mut collector);
            if count > 0 {
                n_matched += 1;
                n_lines += count;
                final_matches.append(&mut mine);
            }
        }
    }

    stages.work_ms = t_work.elapsed().as_secs_f64() * 1000.0;
    stages.read_cpu_ms = read_ns as f64 / 1e6;
    stages.scan_cpu_ms = scan_ns as f64 / 1e6;
    stages.in_process_ms = t0.elapsed().as_secs_f64() * 1000.0;

    service_ns.sort_unstable();
    let at = |q: f64| -> f64 {
        if service_ns.is_empty() {
            return 0.0;
        }
        let i = ((service_ns.len() - 1) as f64 * q).round() as usize;
        service_ns[i] as f64 / 1e6
    };
    let total_service_ms: f64 = service_ns.iter().sum::<u64>() as f64 / 1e6;
    stages.pack_service_p50_ms = at(0.50);
    stages.pack_service_p99_ms = at(0.99);
    stages.pack_service_max_ms = at(1.0);
    stages.balance = if stages.work_ms > 0.0 && num_threads > 0 {
        total_service_ms / (num_threads as f64 * stages.work_ms)
    } else {
        0.0
    };

    if std::env::var_os("RGX_EXTENT_STATS").is_some() {
        let payload: u64 = head.packs.iter().map(|p| p.content_len).sum();
        eprintln!(
            "rgx-extents: read {} bytes in {} units (store payload {} bytes, {} packs)",
            bytes_read, units_read, payload, total_packs
        );
    }

    Ok((
        final_matches,
        SearchStats {
            total_packs_scanned: total_packs,
            total_files_searched: n_searched,
            total_files_pruned: n_pruned,
            total_files_matched: n_matched,
            total_lines_matched: n_lines,
            elapsed_ms: stages.work_ms,
            pooled: false,
            workers: num_threads.max(1),
            stale_files: freshness,
            engine: "rgx",
            stages,
        },
    ))
}

/// Executes `pattern` across all packs in `store_dir` according to `config`.
pub fn search_store(
    store_dir: &Path,
    pattern: &str,
    config: &SearchConfig,
) -> io::Result<(Vec<SearchMatch>, SearchStats)> {
    let t0 = Instant::now();

    if config.read_mode == ReadMode::ParallelBuffered {
        return search_parallel_buffered(store_dir, pattern, config, t0);
    }

    let t_manifest = Instant::now();
    let manifest = super::format::load_manifest(store_dir)?;
    let manifest_ms = t_manifest.elapsed().as_secs_f64() * 1000.0;

    let engine = Arc::new(Engine::new(pattern, config.engine)?);
    let custom_ngram = config.ngram_query.is_some() || config.ngram_queries.is_some();
    let single_cfg_sig;
    let ngram_qs: Option<&[NgramSig512]> = if let Some(qs) = config.ngram_queries.as_deref() {
        Some(qs)
    } else if let Some(q) = config.ngram_query.as_ref() {
        single_cfg_sig = [*q];
        Some(&single_cfg_sig)
    } else {
        engine.ngram_queries()
    };
    let subsig_clauses = (!custom_ngram && !crate::ablate_ngram())
        .then(|| engine.subsig_clauses())
        .flatten();

    let total_packs = manifest.packs.len();
    let head_extract_fp = manifest.extract_fp;
    let rollup_ok = config.extract_fp == Some(head_extract_fp);

    let t_filter = Instant::now();
    let subsig = if subsig_clauses.is_some() {
        SubsigView::open_for_manifest(store_dir, &manifest)
    } else {
        None
    };
    let packs_meta = manifest.packs;
    let (raw_active, empty) = split_owned_indexed(manifest.files, config);
    let mut active = Vec::with_capacity(raw_active.len());
    let mut pre_pruned = 0usize;
    let mut total_active_bytes: u64 = 0;
    let mut needed_packs: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for (orig_idx, f) in raw_active {
        if record_rejected_by_sigs(
            orig_idx as usize,
            &f.ngram,
            f.sig_covers_adapter,
            rollup_ok,
            subsig.as_ref(),
            subsig_clauses,
            ngram_qs,
        ) {
            pre_pruned += 1;
        } else {
            needed_packs.insert(f.pack_id);
            total_active_bytes = total_active_bytes.saturating_add(f.length);
            active.push(f);
        }
    }
    let (active_files, empty_files) = (OwnedFiles(active), OwnedFiles(empty));
    let filter_ms = t_filter.elapsed().as_secs_f64() * 1000.0;

    // Map or read only packs holding at least one unpruned surviving file.
    let t_map = Instant::now();
    let mut pack_storage_map: OwnedPackMap = HashMap::with_capacity(needed_packs.len());
    for pack_rec in &packs_meta {
        if !needed_packs.contains(&pack_rec.pack_id) {
            continue;
        }
        let pack_path = store_dir.join(&pack_rec.filename);
        if config.read_mode == ReadMode::Mmap {
            let f = File::open(&pack_path)?;
            let m = unsafe { Mmap::map(&f)? };
            pack_storage_map.insert(pack_rec.pack_id, PackStorage::Mmap(Arc::new(m)));
        } else {
            let mut f = File::open(&pack_path)?;
            f.seek(SeekFrom::Start(PackHeader::SIZE as u64))?;
            let mut buf = vec![0u8; pack_rec.content_len as usize];
            f.read_exact(&mut buf)?;
            pack_storage_map.insert(pack_rec.pack_id, PackStorage::Buffered(Arc::new(buf)));
        }
    }
    let map_ms = t_map.elapsed().as_secs_f64() * 1000.0;

    let mut stages = StageTimes {
        manifest_ms,
        filter_ms,
        map_ms,
        ..Default::default()
    };

    let (matches, mut stats, packs) = run_search::<OwnedFiles>(
        total_packs,
        PackIndex::Owned(pack_storage_map),
        active_files,
        empty_files,
        pre_pruned,
        total_active_bytes,
        Arc::clone(&engine),
        config,
        t0,
        &mut stages,
    )?;
    stats.pooled = false;

    let t_unmap = Instant::now();
    match config.unmap {
        Unmap::Explicit => drop(packs),
        Unmap::Leak => std::mem::forget(packs),
    }
    stages.teardown_ms = t_unmap.elapsed().as_secs_f64() * 1000.0;
    stats.stages = stages;
    stats.stages.in_process_ms = t0.elapsed().as_secs_f64() * 1000.0;

    Ok((matches, stats))
}

/// Executes `pattern` using cached pack mappings and snapshots from `store` (or falls back to
/// [`search_store`] when pooling is disabled or `config.read_mode != ReadMode::Mmap`).
pub fn search_store_pooled(
    store: &MappedStore,
    pattern: &str,
    config: &SearchConfig,
) -> io::Result<(Vec<SearchMatch>, SearchStats)> {
    if !store.enabled() {
        return search_store(store.dir(), pattern, config);
    }

    let t0 = Instant::now();
    let t_snap = Instant::now();
    let snap = store.snapshot()?;
    let manifest_ms = t_snap.elapsed().as_secs_f64() * 1000.0;

    if config.read_mode != ReadMode::Mmap {
        return search_store(store.dir(), pattern, config);
    }

    let engine = Arc::new(Engine::new(pattern, config.engine)?);
    let custom_ngram = config.ngram_query.is_some() || config.ngram_queries.is_some();
    let single_cfg_sig;
    let ngram_qs: Option<&[NgramSig512]> = if let Some(qs) = config.ngram_queries.as_deref() {
        Some(qs)
    } else if let Some(q) = config.ngram_query.as_ref() {
        single_cfg_sig = [*q];
        Some(&single_cfg_sig)
    } else {
        engine.ngram_queries()
    };
    let subsig_clauses = (!custom_ngram && !crate::ablate_ngram())
        .then(|| engine.subsig_clauses())
        .flatten();
    let rollup_ok = config.extract_fp == Some(snap.manifest.extract_fp);

    let t_filter = Instant::now();
    let raw_active = narrow(&snap.active, &snap.manifest, config);
    let empty = narrow(&snap.empty, &snap.manifest, config);
    let mut active = Vec::with_capacity(raw_active.len());
    let mut pre_pruned = 0usize;
    let mut total_active_bytes: u64 = 0;
    let mut needed_cold: Option<std::collections::HashSet<u32>> =
        (!snap.complete).then(std::collections::HashSet::new);
    for idx in raw_active {
        let f = &snap.manifest.files[idx as usize];
        if record_rejected_by_sigs(
            idx as usize,
            &f.ngram,
            f.sig_covers_adapter,
            rollup_ok,
            snap.subsig.as_deref(),
            subsig_clauses,
            ngram_qs,
        ) {
            pre_pruned += 1;
        } else {
            if let Some(ref mut cold_ids) = needed_cold
                && snap
                    .packs
                    .get(f.pack_id as usize)
                    .and_then(Option::as_ref)
                    .is_none()
            {
                cold_ids.insert(f.pack_id);
            }
            total_active_bytes = total_active_bytes.saturating_add(f.length);
            active.push(idx);
        }
    }
    let filter_ms = t_filter.elapsed().as_secs_f64() * 1000.0;

    // A pack store is searched whole or not at all: if the pool's byte ceiling
    // left packs unmapped, open only those cold packs needed by surviving files.
    let t_map = Instant::now();
    let packs = match needed_cold {
        None => PackIndex::Pooled(Arc::clone(&snap.packs)),
        Some(cold_ids) if cold_ids.is_empty() => PackIndex::Pooled(Arc::clone(&snap.packs)),
        Some(cold_ids) => {
            let mut cold: OwnedPackMap = HashMap::with_capacity(cold_ids.len());
            for id in cold_ids {
                let Some(rec) = snap.manifest.packs.iter().find(|p| p.pack_id == id) else {
                    continue;
                };
                let f = File::open(store.dir().join(&rec.filename))?;
                cold.insert(id, PackStorage::Mmap(Arc::new(unsafe { Mmap::map(&f)? })));
            }
            PackIndex::Hybrid {
                warm: Arc::clone(&snap.packs),
                cold,
            }
        }
    };
    let map_ms = t_map.elapsed().as_secs_f64() * 1000.0;

    let total_packs = snap.manifest.packs.len();
    let mut stages = StageTimes {
        manifest_ms,
        filter_ms,
        map_ms,
        ..Default::default()
    };
    let (matches, mut stats, _packs) = run_search::<IndexedFiles>(
        total_packs,
        packs,
        IndexedFiles {
            manifest: Arc::clone(&snap.manifest),
            idx: Arc::new(active),
        },
        IndexedFiles {
            manifest: Arc::clone(&snap.manifest),
            idx: Arc::new(empty),
        },
        pre_pruned,
        total_active_bytes,
        Arc::clone(&engine),
        config,
        t0,
        &mut stages,
    )?;
    stats.pooled = true;
    stats.stages.in_process_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((matches, stats))
}

#[cfg(test)]
mod sparse_tests {
    use super::*;
    use crate::tv_runtime::builder::{BuildConfig, build_store};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rgx-sparse-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_extent_ablation_changes_the_plan_and_never_the_answer() {
        let root = scratch("ablate");
        let store = root.join("store");
        std::fs::write(root.join("a.txt"), b"needle one\n").unwrap();
        std::fs::write(root.join("b.txt"), b"nothing to see here\n").unwrap();
        std::fs::write(root.join("c.txt"), b"needle two\n").unwrap();
        build_store(&root, &store, &BuildConfig::default()).unwrap();

        let cfg = SearchConfig::default();
        let (m1, s1) = search_store(&store, "needle", &cfg).unwrap();
        assert!(
            s1.total_files_pruned >= 1,
            "the fixture must give the filter something to prune or the \
             comparison means nothing (pruned {})",
            s1.total_files_pruned
        );

        let _guard = crate::ABLATE_EXTENTS_LOCK.lock().unwrap();
        crate::set_ablate_extents(true);
        let (m2, s2) = search_store(&store, "needle", &cfg).unwrap();
        crate::set_ablate_extents(false);

        assert_eq!(m1, m2, "the ablation may change cost, never answers");
        assert_eq!(
            s1.total_files_pruned, s2.total_files_pruned,
            "the same files are answered without reading either way"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn single_unit_pre_extracted_record_uses_mtime_not_extracted_length_for_staleness() {
        let root = scratch("pre-stale");
        let store = root.join("store");
        let disk_path = root.join("model.unit");
        std::fs::write(&disk_path, b"raw bytes").unwrap();

        let ext = |rel: &str, _data: &[u8]| -> Option<Vec<(String, Vec<u8>)>> {
            Some(vec![(
                rel.to_string(),
                b"extracted text longer than raw disk bytes".to_vec(),
            )])
        };
        crate::tv_runtime::builder::build_store_with_extractor(
            &root,
            &store,
            &BuildConfig::default(),
            Some(&ext),
            None,
            0x44,
        )
        .unwrap();

        let manifest = crate::tv_runtime::format::load_manifest(&store).unwrap();
        assert!(manifest.files[0].is_pre_extracted);
        assert_ne!(manifest.files[0].length, 9);

        let (checked, stale) = stale_list_in(&manifest);
        assert_eq!(checked, 1);
        assert!(
            stale.is_empty(),
            "unchanged single-unit pre-extracted record must not look stale: {stale:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn subsig_sidecar_prunes_digit_saturated_64kb_files_across_all_library_search_modes() {
        let root = scratch("subsig-lib");
        let store = root.join("store");
        // Build four 72 KiB JSON-like files saturated with numeric IDs `0..2500`
        // (which saturate unpartitioned file-level NgramSig512 bits) plus distinct
        // prose blocks across 18 x 4 KiB windows; only file #2 contains the needle.
        for file_idx in 0..4 {
            let mut body = String::with_capacity(80 * 1024);
            body.push_str("{\n  \"records\": [\n");
            for row in 0..1400 {
                let id = file_idx * 10_000 + row;
                let tag = if file_idx == 2 && row == 911 {
                    "RARE_TESLA_VENTURI_SUBSIG_TARGET"
                } else {
                    "ordinary_telemetry_payload_entry"
                };
                body.push_str(&format!(
                    "    {{\"id\": {id}, \"seq\": {}, \"code\": \"E{:04}\", \"msg\": \"{tag}\"}},\n",
                    row * 37 + 13,
                    (row * 73) % 9973
                ));
            }
            body.push_str("    {\"id\": 999999, \"done\": true}\n  ]\n}\n");
            assert!(body.len() >= 65_536);
            std::fs::write(root.join(format!("doc_{file_idx}.json")), body.as_bytes()).unwrap();
        }
        build_store(&root, &store, &BuildConfig::default()).unwrap();

        for mode in [
            ReadMode::ParallelBuffered,
            ReadMode::Mmap,
            ReadMode::Buffered,
        ] {
            let cfg = SearchConfig {
                read_mode: mode,
                ..SearchConfig::default()
            };
            let (matches, stats) =
                search_store(&store, "RARE_TESLA_VENTURI_SUBSIG_TARGET", &cfg).unwrap();
            assert_eq!(matches.len(), 1, "mode {mode:?} must find the single hit");
            assert_eq!(
                stats.total_files_pruned, 3,
                "mode {mode:?} must prune all 3 non-matching 72 KiB digit-heavy files via subsig.tvs"
            );
            assert_eq!(stats.total_files_searched, 1);
        }

        let pool = MappedStore::open(&store, super::super::store::PoolLimits::default()).unwrap();
        let mmap_cfg = SearchConfig {
            read_mode: ReadMode::Mmap,
            ..SearchConfig::default()
        };
        let (matches_p, stats_p) =
            search_store_pooled(&pool, "RARE_TESLA_VENTURI_SUBSIG_TARGET", &mmap_cfg).unwrap();
        assert!(stats_p.pooled);
        assert_eq!(matches_p.len(), 1);
        assert_eq!(
            stats_p.total_files_pruned, 3,
            "pooled MappedStore search must prune via cached StoreSnapshot::subsig"
        );
        assert_eq!(stats_p.total_files_searched, 1);

        let (miss_p, miss_stats) =
            search_store_pooled(&pool, "NONEXISTENT_SUBSIG_SENTINEL_XYZ", &mmap_cfg).unwrap();
        assert!(miss_p.is_empty());
        assert_eq!(miss_stats.total_files_pruned, 4);
        assert_eq!(miss_stats.total_files_searched, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
