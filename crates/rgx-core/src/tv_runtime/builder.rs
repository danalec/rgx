// SPDX-License-Identifier: Apache-2.0

//! Aggregated pack builder and ingestion engine.
//!
//! Converts raw directory trees into contiguous, verified `.tvp` packs and
//! an atomically published `manifest.tvm`.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{Instant, UNIX_EPOCH};

use crate::walk::{OverrideBuilder, Walk, WalkBuilder};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::eprintln;

use crate::compress::crc32::crc32;

use super::format::{DEFAULT_PACK_SIZE, FileRecord, Manifest, PackHeader, PackRecord};

/// Configuration options for building aggregated packs.
#[derive(Debug, Clone)]
pub struct BuildConfig {
    pub target_pack_size: u64,
    pub follow_symlinks: bool,
    /// Search hidden files, which is what rgx's `--hidden` means. The
    /// opposite of `crate::walk::WalkBuilder::hidden`, which reads `true` as
    /// "skip them" -- the walkers translate.
    pub hidden: bool,
    pub gitignore: bool,
    /// `--no-ignore` reaches the ignore files of the directories ABOVE the
    /// search root, which `ignore` honours by default. rgx's direct walker
    /// binds both to the same flag, so the store has to as well.
    pub parents: bool,
    /// `--max-depth`. The direct walker applies it; a build that did not
    /// would ingest the whole tree under a flag that says otherwise.
    pub max_depth: Option<usize>,
    /// `-g` globs, gitignore-style: a pattern that does not start with `!`
    /// excludes, and one that does is a whitelist.
    pub globs: Vec<String>,
    /// Compact the store after a successful update, reclaiming the payloads
    /// that append-only updates supersede.
    ///
    /// Off by default: compaction rewrites every live payload, which is real
    /// work, and a store that is updated rarely does not need it on every pass.
    /// Like `target_pack_size` this is maintenance policy, not a statement
    /// about which files belong to the corpus, so it is deliberately **not**
    /// part of [`fingerprint`](Self::fingerprint).
    pub compact_after_update: bool,
    /// Ceiling on pre-extracted expansion ratio relative to the raw file's
    /// byte length (`0` disables the ratio check). Tiny files below
    /// `max_pre_extract_bytes` still keep a 1 MiB floor so small archives
    /// or manifests remain eligible.
    pub max_pre_extract_ratio: u64,
    /// Hard ceiling on total extracted bytes kept per source file during
    /// `--tv-pre-extract` (`0` disables the byte cap; default 32 MiB).
    /// Files whose extraction exceeds the effective budget fall back to
    /// raw-file storage instead of amplifying the store on disk.
    pub max_pre_extract_bytes: u64,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            target_pack_size: DEFAULT_PACK_SIZE,
            follow_symlinks: false,
            hidden: false,
            gitignore: true,
            parents: true,
            max_depth: None,
            globs: Vec::new(),
            compact_after_update: false,
            max_pre_extract_ratio: 16,
            max_pre_extract_bytes: 32 * 1024 * 1024,
        }
    }
}

impl BuildConfig {
    /// A hash of everything that decides *which files belong to this corpus*,
    /// and deliberately not of `target_pack_size`, which decides only how they
    /// are cut up.
    ///
    /// It is written into the manifest so an update cannot quietly answer a
    /// different question than the build did. A store built with `-g '*.rs'`
    /// and updated without the glob walks a wider tree, does not see the
    /// `.md` files, and concludes they were deleted — tombstones the whole
    /// filtered corpus in one pass.
    pub fn fingerprint(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut eat = |b: &[u8]| {
            for &x in b {
                h ^= x as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        for f in [
            self.hidden,
            self.gitignore,
            self.parents,
            self.follow_symlinks,
        ] {
            eat(&[f as u8]);
        }
        match self.max_depth {
            None => eat(&[0]),
            Some(d) => {
                eat(&[1]);
                eat(&d.to_le_bytes());
            }
        }
        eat(&(self.globs.len() as u32).to_le_bytes());
        for g in &self.globs {
            eat(g.as_bytes());
            eat(&[0xff]);
        }
        h
    }
}

/// Statistics reported after building a corpus pack store.
#[derive(Debug, Clone)]
pub struct BuildStats {
    pub total_files: usize,
    pub total_packs: usize,
    pub total_bytes_ingested: u64,
    pub total_pack_bytes: u64,
    pub elapsed_ms: f64,
}

/// Builds the one walker both the initial build and the incremental update
/// walk with.
///
/// `hidden` is translated rather than passed: `BuildConfig::hidden` means
/// *search* hidden files, `WalkBuilder::hidden` means *skip* them.
pub fn walk_root(root: &Path, store: &Path, config: &BuildConfig) -> io::Result<Walk> {
    let mut builder = WalkBuilder::new(root);
    builder
        .follow_links(config.follow_symlinks)
        .hidden(!config.hidden)
        .git_ignore(config.gitignore)
        .git_global(config.gitignore)
        .git_exclude(config.gitignore)
        .parents(config.parents)
        .max_depth(config.max_depth);

    // Never descend into the store. The walker starts at the canonicalised
    // root, so the store's canonical path is exactly what it would yield for
    // that directory.
    //
    // The repository's own state is skipped here too, and for the same
    // reason the direct walker skips it: it is metadata about the corpus,
    // not the corpus. A `.gitignore` is a file and is still read.
    let store_dir_to_prune = store.to_path_buf();
    builder.filter_entry(move |e| {
        if e.path() == store_dir_to_prune {
            return false;
        }
        let is_vcs = e.file_type().is_some_and(|t| t.is_dir())
            && e.file_name()
                .to_str()
                .is_some_and(crate::walk_policy::is_vcs_dir);
        !is_vcs
    });

    if !config.globs.is_empty() {
        let mut ob = OverrideBuilder::new(".");
        for g in &config.globs {
            ob.add(g).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("rgx-tv: invalid glob '{}': {}", g, e),
                )
            })?;
        }
        builder.overrides(ob.build().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("rgx-tv: invalid glob set: {}", e),
            )
        })?);
    }

    Ok(builder.build())
}

pub type PreExtractor = dyn Fn(&str, &[u8]) -> Option<Vec<(String, Vec<u8>)>> + Send + Sync;

/// The texts a searcher may see for a record *in addition to* the record's
/// own bytes: every unit and `[rgx: ...]` note [`crate::process`] hands the
/// search after the adapter pipeline runs. The stored signature is rolled up
/// over these so a filter may reject an adapter-claimed file before its bytes
/// are read. Returning too little loses matches, returning more (the raw
/// bytes included) only costs prunes, so the hook mirrors the extraction
/// hook's answer -- `Some(units)` when the pipeline answers for the file,
/// flattened to bytes -- and one closure can serve both roles without the
/// two disagreeing about what a file contains.
pub type UnitSigner = dyn Fn(&str, &[u8]) -> Vec<Vec<u8>> + Send + Sync;

/// The separators a member record's name can carry.
///
/// `!` is the separator the runtime path uses between a container and its
/// member (`a.zip!member.txt`); `#` is the shape [`member_rel`] falls back
/// to when a member's name does not already start with its container's;
/// `/` is the path separator, which a member's own name can hold
/// (`a.zip!docs/report.pdf`).
///
/// Every place that reads a record name back has to know all three: a
/// prefix cut at the wrong separator names a path that does not exist, and
/// a member whose owner cannot be found is a record whose answer is
/// thrown away.
pub const MEMBER_SEPARATORS: [char; 3] = ['/', '#', '!'];

/// A member record's catalog name: the container's path with the member's
/// appended, or `container#member` when the member name does not already
/// start with the container's. The update path splits a record name on these
/// prefixes to find the records one container owns; keep the two in step.
pub fn member_rel(rel_path: &str, member_name: &str) -> String {
    if member_name.is_empty() {
        rel_path.to_string()
    } else if member_name.starts_with(rel_path) {
        member_name.to_string()
    } else {
        format!("{}#{}", rel_path, member_name)
    }
}

/// Returns `true` when the pre-extracted units fit within the configured
/// expansion budget for a file of `file_len` bytes on disk.
pub(crate) fn pre_extract_within_budget(
    file_len: u64,
    members: &[(String, Vec<u8>)],
    config: &BuildConfig,
) -> bool {
    if config.max_pre_extract_ratio == 0 && config.max_pre_extract_bytes == 0 {
        return true;
    }
    let total: u64 = members.iter().map(|(_, b)| b.len() as u64).sum();
    let ratio_cap = if config.max_pre_extract_ratio > 0 {
        Some(
            file_len
                .saturating_mul(config.max_pre_extract_ratio)
                .max(1024 * 1024),
        )
    } else {
        None
    };
    let byte_cap = (config.max_pre_extract_bytes > 0).then_some(config.max_pre_extract_bytes);
    let cap = match (ratio_cap, byte_cap) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return true,
    };
    total <= cap
}

/// The signature stored on one record and whether it is the adapter rollup.
///
/// [`crate::ngram::build_stored_sig512`] over the record's own bytes, OR'd
/// with the same over every extra unit the signer names. The OR is what
/// [`crate::tv::format::FileLoc::SIG_COVERS_ADAPTER`] promises: any single
/// text holding the needle carries all the pattern's bits in its own
/// signature, so the union carries them too and only a file no text holds
/// the needle in is pruned. With no signer the signature covers the bytes
/// alone and the flag stays clear, which is the signal for a search that
/// runs the adapter pipeline to stand its filter down on the record.
pub(crate) fn record_sig(signer: Option<&UnitSigner>, rel: &str, bytes: &[u8]) -> ([u64; 8], bool) {
    let mut words = crate::ngram::build_stored_sig512(bytes).into_words();
    if let Some(signer) = signer {
        for unit in signer(rel, bytes) {
            let unit_words = crate::ngram::build_stored_sig512(&unit).into_words();
            for (w, uw) in words.iter_mut().zip(unit_words.iter()) {
                *w |= uw;
            }
        }
    }
    (words, signer.is_some())
}

/// Builds aggregated packs from `root_dir` into `store_dir`.
pub fn build_store(
    root_dir: &Path,
    store_dir: &Path,
    config: &BuildConfig,
) -> io::Result<BuildStats> {
    build_store_with_extractor(root_dir, store_dir, config, None, None, 0)
}

struct WalkedFile {
    path: PathBuf,
    rel_path: String,
    file_len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

struct PreparedUnit {
    rel_path: String,
    bytes: Vec<u8>,
    crc32: u32,
    is_binary: bool,
    ngram: [u64; 8],
}

enum PreparedFile {
    Empty {
        rel_path: String,
        mtime_secs: u64,
        mtime_nanos: u32,
    },
    PreExtracted {
        mtime_secs: u64,
        mtime_nanos: u32,
        units: Vec<PreparedUnit>,
    },
    Raw {
        rel_path: String,
        mtime_secs: u64,
        mtime_nanos: u32,
        bytes: Vec<u8>,
        crc32: u32,
        is_binary: bool,
        ngram: [u64; 8],
        rollup: bool,
    },
}

fn prepare_walked_file(
    item: WalkedFile,
    config: &BuildConfig,
    extractor: Option<&PreExtractor>,
    signer: Option<&UnitSigner>,
) -> Option<PreparedFile> {
    if item.file_len == 0 {
        return Some(PreparedFile::Empty {
            rel_path: item.rel_path,
            mtime_secs: item.mtime_secs,
            mtime_nanos: item.mtime_nanos,
        });
    }
    let content = match fs::read(&item.path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "rgx-tv: warning: cannot read {}: {}",
                item.path.display(),
                e
            );
            return None;
        }
    };
    let file_crc = crc32(&content);
    let is_binary = crate::encoding::is_binary(&content);

    if let Some(ext) = extractor
        && let Some(members) = ext(&item.rel_path, &content)
        && pre_extract_within_budget(item.file_len, &members, config)
    {
        let mut units = Vec::with_capacity(members.len());
        for (member_name, member_bytes) in members {
            if member_bytes.is_empty() {
                continue;
            }
            let m_crc = crc32(&member_bytes);
            let m_binary = crate::encoding::is_binary(&member_bytes);
            let m_rel = member_rel(&item.rel_path, &member_name);
            let m_ngram = crate::ngram::build_stored_sig512(&member_bytes).into_words();
            units.push(PreparedUnit {
                rel_path: m_rel,
                bytes: member_bytes,
                crc32: m_crc,
                is_binary: m_binary,
                ngram: m_ngram,
            });
        }
        return Some(PreparedFile::PreExtracted {
            mtime_secs: item.mtime_secs,
            mtime_nanos: item.mtime_nanos,
            units,
        });
    }

    let (ngram, rollup) = record_sig(signer, &item.rel_path, &content);
    Some(PreparedFile::Raw {
        rel_path: item.rel_path,
        mtime_secs: item.mtime_secs,
        mtime_nanos: item.mtime_nanos,
        bytes: content,
        crc32: file_crc,
        is_binary,
        ngram,
        rollup,
    })
}

struct BatchState {
    epoch: usize,
    shutdown: bool,
    input_len: usize,
    results: Vec<(usize, Option<PreparedFile>)>,
    busy: usize,
}

struct BatchPool {
    threads: usize,
    next: AtomicUsize,
    slots: RwLock<Vec<Mutex<Option<WalkedFile>>>>,
    state: Mutex<BatchState>,
    start_cv: Condvar,
    done_cv: Condvar,
}

struct ShutdownGuard<'a>(&'a BatchPool);

impl Drop for ShutdownGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.state.lock().unwrap();
        st.shutdown = true;
        self.0.start_cv.notify_all();
    }
}

impl BatchPool {
    fn new(threads: usize) -> Self {
        Self {
            threads,
            next: AtomicUsize::new(0),
            slots: RwLock::new(Vec::new()),
            state: Mutex::new(BatchState {
                epoch: 0,
                shutdown: false,
                input_len: 0,
                results: Vec::new(),
                busy: 0,
            }),
            start_cv: Condvar::new(),
            done_cv: Condvar::new(),
        }
    }

    fn worker_loop(
        &self,
        config: &BuildConfig,
        extractor: Option<&PreExtractor>,
        signer: Option<&UnitSigner>,
    ) {
        let mut my_epoch = 0usize;
        let mut local: Vec<(usize, Option<PreparedFile>)> = Vec::new();
        loop {
            let len = {
                let mut st = self.state.lock().unwrap();
                st = self
                    .start_cv
                    .wait_while(st, |s| s.epoch == my_epoch && !s.shutdown)
                    .unwrap();
                if st.shutdown {
                    return;
                }
                my_epoch = st.epoch;
                st.input_len
            };
            local.clear();
            {
                let slots = self.slots.read().unwrap();
                loop {
                    let idx = self.next.fetch_add(1, Ordering::Relaxed);
                    if idx >= len {
                        break;
                    }
                    if let Some(w) = slots[idx].lock().unwrap().take() {
                        local.push((idx, prepare_walked_file(w, config, extractor, signer)));
                    }
                }
            }
            let mut st = self.state.lock().unwrap();
            st.results.append(&mut local);
            st.busy -= 1;
            if st.busy == 0 {
                self.done_cv.notify_one();
            }
        }
    }

    fn run(
        &self,
        batch: Vec<WalkedFile>,
        config: &BuildConfig,
        extractor: Option<&PreExtractor>,
        signer: Option<&UnitSigner>,
    ) -> Vec<Option<PreparedFile>> {
        let n = batch.len();
        if n < 4 || self.threads <= 1 {
            return batch
                .into_iter()
                .map(|w| prepare_walked_file(w, config, extractor, signer))
                .collect();
        }
        {
            let mut slots = self.slots.write().unwrap();
            *slots = batch.into_iter().map(|w| Mutex::new(Some(w))).collect();
        }
        self.next.store(0, Ordering::Release);
        {
            let mut st = self.state.lock().unwrap();
            st.input_len = n;
            st.results.clear();
            st.results.reserve(n);
            st.busy = self.threads;
            st.epoch += 1;
            self.start_cv.notify_all();
        }
        let mut ordered: Vec<Option<PreparedFile>> = (0..n).map(|_| None).collect();
        let mut st = self.state.lock().unwrap();
        st = self.done_cv.wait_while(st, |s| s.busy > 0).unwrap();
        for (idx, item) in st.results.drain(..) {
            ordered[idx] = item;
        }
        self.slots.write().unwrap().clear();
        ordered
    }
}

/// Builds aggregated packs with optional prepare-stage adapter extraction
/// and adapter rollup signing.
///
/// `extractor` stores a claimed file's units as records of their own;
/// `signer` names the units every record's `ngram` must additionally cover
/// (a signer-only build keeps one record per file and still signs for the
/// pipeline its queries will run). `extract_fp` is the fingerprint of the
/// extraction context both hooks ran under, stamped into the manifest head
/// so a query can tell whether the rollups describe *its* pipeline.
pub fn build_store_with_extractor(
    root_dir: &Path,
    store_dir: &Path,
    config: &BuildConfig,
    extractor: Option<&PreExtractor>,
    signer: Option<&UnitSigner>,
    extract_fp: u64,
) -> io::Result<BuildStats> {
    let t0 = Instant::now();
    fs::create_dir_all(store_dir)?;

    let canon_root = root_dir.canonicalize()?;
    let canon_store = store_dir.canonicalize()?;

    let mut manifest = Manifest::with_corpus_at(
        canon_root.to_string_lossy().to_string(),
        1,
        config.fingerprint(),
        super::format::now_secs(),
    );
    manifest.extract_fp = extract_fp;

    let walker = walk_root(&canon_root, &canon_store, config)?;

    let mut current_pack_id: u32 = 1;
    let mut current_pack_files: Vec<FileRecord> = Vec::new();
    let mut current_pack_payload: Vec<u8> = Vec::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    let flush_pack = |pack_id: u32,
                      payload: &mut Vec<u8>,
                      files: &mut Vec<FileRecord>,
                      manifest: &mut Manifest,
                      store_dir: &Path|
     -> io::Result<()> {
        if files.is_empty() && payload.is_empty() {
            return Ok(());
        }
        let filename = format!("pack_{:05}.tvp", pack_id);
        let pack_path = store_dir.join(&filename);

        let content_len = payload.len() as u64;
        let content_crc = crc32(payload);

        let header = PackHeader::new(pack_id, files.len() as u32, content_len, content_crc);

        let mut head = Vec::with_capacity(PackHeader::SIZE);
        header.extend(&mut head);
        let mut file = File::create(&pack_path)?;
        file.write_all(&head)?;
        file.write_all(payload)?;
        file.sync_all()?;

        manifest.packs.push(PackRecord {
            pack_id,
            filename,
            file_count: files.len() as u32,
            content_len,
            content_crc32: content_crc,
        });

        manifest.files.append(files);
        payload.clear();
        Ok(())
    };

    let mut file_id_counter: u64 = 1;
    const BATCH_FILES: usize = 256;
    const BATCH_BYTES: u64 = 32 * 1024 * 1024;
    let mut pending: Vec<WalkedFile> = Vec::with_capacity(BATCH_FILES);
    let mut pending_bytes: u64 = 0;

    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let pool = BatchPool::new(worker_threads);
    std::thread::scope(|scope| -> io::Result<()> {
        let _shutdown = ShutdownGuard(&pool);
        for _ in 0..worker_threads {
            scope.spawn(|| pool.worker_loop(config, extractor, signer));
        }

        let mut drain_batch = |batch: &mut Vec<WalkedFile>, bytes: &mut u64| -> io::Result<()> {
            if batch.is_empty() {
                return Ok(());
            }
            let taken = core::mem::take(batch);
            *bytes = 0;
            let mut append_payload = |rel_path: String,
                                      payload: Option<(Vec<u8>, u32, bool)>,
                                      mtime_secs: u64,
                                      mtime_nanos: u32,
                                      sig_covers_adapter: bool,
                                      is_pre_extracted: bool,
                                      ngram: [u64; 8]|
             -> io::Result<()> {
                let Some((payload, crc32, is_binary)) = payload else {
                    manifest.files.push(FileRecord {
                        file_id: file_id_counter,
                        rel_path,
                        pack_id: 0,
                        offset: 0,
                        length: 0,
                        mtime_secs,
                        mtime_nanos,
                        crc32: 0,
                        is_empty: true,
                        is_deleted: false,
                        is_binary: false,
                        // No bytes to sign. Zero is "unknown", not "empty", and
                        // unknown never rejects -- an empty file still matches a
                        // pattern that can match nothing (`x*`). An empty record
                        // never reaches a searcher's n-gram filter either (it is
                        // searched as empty text), so it does not claim a rollup.
                        sig_covers_adapter: false,
                        is_pre_extracted: false,
                        ngram: [0; 8],
                    });
                    file_id_counter += 1;
                    total_files += 1;
                    return Ok(());
                };
                let len = payload.len() as u64;
                if !current_pack_payload.is_empty()
                    && (current_pack_payload.len() as u64 + len > config.target_pack_size)
                {
                    flush_pack(
                        current_pack_id,
                        &mut current_pack_payload,
                        &mut current_pack_files,
                        &mut manifest,
                        store_dir,
                    )?;
                    current_pack_id += 1;
                }
                let offset = current_pack_payload.len() as u64;
                current_pack_payload.extend_from_slice(&payload);
                current_pack_files.push(FileRecord {
                    file_id: file_id_counter,
                    rel_path,
                    pack_id: current_pack_id,
                    offset,
                    length: len,
                    mtime_secs,
                    mtime_nanos,
                    crc32,
                    is_empty: false,
                    is_deleted: false,
                    is_binary,
                    sig_covers_adapter,
                    is_pre_extracted,
                    ngram,
                });
                file_id_counter += 1;
                total_files += 1;
                total_bytes += len;
                if len >= config.target_pack_size {
                    flush_pack(
                        current_pack_id,
                        &mut current_pack_payload,
                        &mut current_pack_files,
                        &mut manifest,
                        store_dir,
                    )?;
                    current_pack_id += 1;
                }
                Ok(())
            };
            struct StagedUnit {
                rel_path: String,
                payload: Option<(Vec<u8>, u32, bool)>,
                mtime_secs: u64,
                mtime_nanos: u32,
                sig_covers_adapter: bool,
                is_pre_extracted: bool,
                ngram: [u64; 8],
            }
            let mut staged: Vec<StagedUnit> = Vec::new();
            for prepared in pool
                .run(taken, config, extractor, signer)
                .into_iter()
                .flatten()
            {
                match prepared {
                    PreparedFile::Empty {
                        rel_path,
                        mtime_secs,
                        mtime_nanos,
                    } => {
                        staged.push(StagedUnit {
                            rel_path,
                            payload: None,
                            mtime_secs,
                            mtime_nanos,
                            sig_covers_adapter: false,
                            is_pre_extracted: false,
                            ngram: [0; 8],
                        });
                    }
                    PreparedFile::PreExtracted {
                        mtime_secs,
                        mtime_nanos,
                        units,
                    } => {
                        for u in units {
                            staged.push(StagedUnit {
                                rel_path: u.rel_path,
                                payload: Some((u.bytes, u.crc32, u.is_binary)),
                                mtime_secs,
                                mtime_nanos,
                                sig_covers_adapter: true,
                                is_pre_extracted: true,
                                ngram: u.ngram,
                            });
                        }
                    }
                    PreparedFile::Raw {
                        rel_path,
                        mtime_secs,
                        mtime_nanos,
                        bytes,
                        crc32: file_crc,
                        is_binary,
                        ngram,
                        rollup,
                    } => {
                        staged.push(StagedUnit {
                            rel_path,
                            payload: Some((bytes, file_crc, is_binary)),
                            mtime_secs,
                            mtime_nanos,
                            sig_covers_adapter: rollup,
                            is_pre_extracted: false,
                            ngram,
                        });
                    }
                }
            }
            // Cluster vocabulary-similar records together via `bpath` Voronoi + Dial2
            // (`voronoi_order_sig512`) so rejected signature families form wide contiguous
            // holes in `.tvp` packs that `coalesce_extents_dag` skips without I/O.
            let sigs: Vec<[u64; 8]> = staged.iter().map(|s| s.ngram).collect();
            let order = crate::bpath_prim::voronoi_order_sig512(&sigs);
            let mut slots: Vec<Option<StagedUnit>> = staged.into_iter().map(Some).collect();
            for idx in order {
                if let Some(u) = slots[idx].take() {
                    append_payload(
                        u.rel_path,
                        u.payload,
                        u.mtime_secs,
                        u.mtime_nanos,
                        u.sig_covers_adapter,
                        u.is_pre_extracted,
                        u.ngram,
                    )?;
                }
            }
            Ok(())
        };

        for result in walker {
            let entry = match result {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("rgx-tv: warning: {}", err);
                    continue;
                }
            };

            let path = entry.path();
            let metadata = match entry.metadata() {
                Ok(m) if m.is_file() => m,
                _ => continue,
            };

            let file_len = metadata.len();
            let (mtime_secs, mtime_nanos) = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs(), d.subsec_nanos()))
                .unwrap_or((0, 0));

            let rel_path = match path.strip_prefix(&canon_root) {
                Ok(p) => p.to_string_lossy().to_string(),
                Err(_) => path.to_string_lossy().to_string(),
            };

            pending_bytes = pending_bytes.saturating_add(file_len);
            pending.push(WalkedFile {
                path: path.to_path_buf(),
                rel_path,
                file_len,
                mtime_secs,
                mtime_nanos,
            });
            if pending.len() >= BATCH_FILES || pending_bytes >= BATCH_BYTES {
                drain_batch(&mut pending, &mut pending_bytes)?;
            }
        }
        drain_batch(&mut pending, &mut pending_bytes)?;
        Ok(())
    })?;

    // Flush any remaining files
    flush_pack(
        current_pack_id,
        &mut current_pack_payload,
        &mut current_pack_files,
        &mut manifest,
        store_dir,
    )?;

    // Publish manifest atomically
    super::format::publish_atomic(&manifest, store_dir)?;

    let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
    let total_pack_bytes: u64 = manifest
        .packs
        .iter()
        .map(|p| p.content_len + PackHeader::SIZE as u64)
        .sum();

    Ok(BuildStats {
        total_files,
        total_packs: manifest.packs.len(),
        total_bytes_ingested: total_bytes,
        total_pack_bytes,
        elapsed_ms: elapsed,
    })
}

/// What the build/update operation did.
///
/// `Built` for a fresh store, `Updated` when the store already had a
/// manifest and the new generation was republished with the diff. A
/// caller that wants to print both legs (build counters plus update
/// counters) keys the match arm on this, not on which branch ran.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreAction {
    Built,
    Updated,
}

/// Build a fresh store or update an existing one, depending on whether
/// `store_dir/manifest.tvm` already exists.
///
/// The extractor and signer (if any) are forwarded to both the build and
/// the update paths -- an update that re-extracted through a different hook
/// than the build signed through would roll its changed files up over units
/// the catalog's `extract_fp` does not describe -- and `build_store` calls
/// `build_store_with_extractor` with `None, None, 0` when neither was given.
pub fn build_or_update_store_with_extractor(
    root_dir: &Path,
    store_dir: &Path,
    config: &BuildConfig,
    extractor: Option<&PreExtractor>,
    signer: Option<&UnitSigner>,
    extract_fp: u64,
) -> io::Result<(
    StoreAction,
    BuildStats,
    Option<crate::tv_runtime::update::UpdateStats>,
)> {
    use crate::tv_runtime::update::update_store_with;
    if store_dir.join("manifest.tvm").exists() {
        let u = update_store_with(root_dir, store_dir, config, extractor, signer, extract_fp)?;
        // The update path does not re-run the build counters. Zero the
        // unused fields so a downstream that prints one struct per
        // action sees the same shape.
        let b = BuildStats {
            total_files: 0,
            total_packs: 0,
            total_bytes_ingested: 0,
            total_pack_bytes: 0,
            elapsed_ms: 0.0,
        };
        Ok((StoreAction::Updated, b, Some(u)))
    } else {
        let b =
            build_store_with_extractor(root_dir, store_dir, config, extractor, signer, extract_fp)?;
        Ok((StoreAction::Built, b, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_extract_expansion_cap_falls_back_to_raw_storage() {
        let dir = std::env::temp_dir().join(format!(
            "rgx-precap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = dir.join("root");
        let store = dir.join("store");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("small.unit"), b"raw").unwrap();
        fs::write(root.join("huge.unit"), vec![b'x'; 80 * 1024]).unwrap();

        let ext = |rel: &str, _data: &[u8]| -> Option<Vec<(String, Vec<u8>)>> {
            if rel.ends_with("small.unit") {
                Some(vec![(rel.to_string(), b"extracted small text".to_vec())])
            } else {
                Some(vec![(rel.to_string(), vec![b'0'; 2 * 1024 * 1024])])
            }
        };
        let cfg = BuildConfig {
            max_pre_extract_ratio: 16,
            max_pre_extract_bytes: 32 * 1024 * 1024,
            ..Default::default()
        };
        build_store_with_extractor(&root, &store, &cfg, Some(&ext), None, 0x77).unwrap();

        let m = super::super::format::load_manifest(&store).unwrap();
        let small = m
            .files
            .iter()
            .find(|f| f.rel_path == "small.unit")
            .expect("small record");
        let huge = m
            .files
            .iter()
            .find(|f| f.rel_path == "huge.unit")
            .expect("huge record");
        assert!(small.is_pre_extracted);
        assert!(!huge.is_pre_extracted);
        assert_eq!(huge.length, 80 * 1024);

        let _ = fs::remove_dir_all(&dir);
    }
}
