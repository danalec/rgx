// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use rgx_core::regex::ByteRegex;
use rgx_core::{Ctx, Result};

use crate::adapters::registry;
use crate::cli_args::{Args, build_type_filter, filter_of, parse_size};
use crate::search::{MAX_ARCHIVE_MEMBERS, escape_literal};
use crate::walk::{Builder as WalkBuilder, WalkState};

/// Builds a `.ugi` inverted token index over raw on-disk files under `--index-build`.
pub(crate) fn build_token_index(args: &Args) -> Result<()> {
    let target = args.index_build.as_deref().unwrap_or(".");
    let store_path = match &args.index_store {
        Some(s) => std::path::PathBuf::from(s),
        None => match &args.index_dir {
            Some(d) => std::path::PathBuf::from(d).join(".rgx-idx.ugi"),
            None => std::path::Path::new(target).join(".rgx-idx.ugi"),
        },
    };
    let case_insensitive = args.ignore_case
        || (args.smart_case
            && !args
                .pattern
                .as_deref()
                .unwrap_or("")
                .chars()
                .any(char::is_uppercase));
    let mut builder = WalkBuilder::new(target);
    for p in args.paths.iter().skip(1) {
        builder.add(p);
    }
    builder
        .hidden(args.no_hidden)
        .parents(!args.no_ignore)
        .git_ignore(!args.no_ignore)
        .git_global(!args.no_ignore)
        .git_exclude(!args.no_ignore)
        .follow_links(args.follow)
        .max_depth(args.max_depth);
    for g in &args.glob {
        builder.add_glob(g);
    }
    if let Some(tf) = build_type_filter(args) {
        builder.type_filter(tf);
    }
    let target_owned = target.to_string();
    let max = parse_size(&args.max_filesize)?;
    let walker = builder.build_parallel();
    let shards = std::sync::Arc::new(std::sync::Mutex::new(
        Vec::<rgx_core::index::TokenIndex>::new(),
    ));
    let shards_w = std::sync::Arc::clone(&shards);
    let walked_w = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let walked_w_c = std::sync::Arc::clone(&walked_w);
    let bytes_w = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let bytes_w_c = std::sync::Arc::clone(&bytes_w);
    struct WorkerIndexGuard {
        local: rgx_core::index::TokenIndex,
        out: std::sync::Arc<std::sync::Mutex<Vec<rgx_core::index::TokenIndex>>>,
    }
    impl Drop for WorkerIndexGuard {
        fn drop(&mut self) {
            if self.local.file_count() > 0 {
                let finished = std::mem::take(&mut self.local);
                self.out.lock().expect("index shards").push(finished);
            }
        }
    }
    walker.run(move || {
        let mut guard = WorkerIndexGuard {
            local: rgx_core::index::TokenIndex::new(),
            out: std::sync::Arc::clone(&shards_w),
        };
        let mut read_buf = Vec::new();
        let walked = std::sync::Arc::clone(&walked_w_c);
        let bytes = std::sync::Arc::clone(&bytes_w_c);
        Box::new(move |entry| {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                return WalkState::Continue;
            }
            let Ok(meta) = entry.metadata() else {
                return WalkState::Continue;
            };
            let len = meta.len();
            if len > max {
                return WalkState::Continue;
            }
            let Ok(file) = std::fs::File::open(entry.path()) else {
                return WalkState::Continue;
            };
            let mut mapped = if crate::engine::mmap::should_map(len) {
                crate::engine::mmap::map_open_file(&file).ok()
            } else {
                None
            };
            let data: &[u8] = if let Some(ref mut mf) = mapped {
                mf.as_live_slice()
            } else {
                use std::io::Read as _;
                read_buf.clear();
                if file
                    .take(max.saturating_add(1))
                    .read_to_end(&mut read_buf)
                    .is_err()
                    || read_buf.len() as u64 > max
                {
                    return WalkState::Continue;
                }
                &read_buf
            };
            let path = entry.path().to_string_lossy();
            let file_id = guard.local.intern_path(&path);
            guard.local.add_text(file_id, data, case_insensitive);
            walked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            bytes.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
            WalkState::Continue
        })
    });
    let mut shards = std::sync::Arc::try_unwrap(shards)
        .map_err(|_| rgx_core::Error::msg("rgx: index Arc not uniquely owned after walk"))?
        .into_inner()
        .map_err(|_| rgx_core::Error::msg("rgx: index Mutex poisoned after walk"))?;
    let mut index = if let Some((best_i, _)) = shards
        .iter()
        .enumerate()
        .max_by_key(|(_, s)| s.token_count())
    {
        shards.swap_remove(best_i)
    } else {
        rgx_core::index::TokenIndex::new()
    };
    for shard in shards {
        index.merge(shard);
    }
    let walked = walked_w.load(std::sync::atomic::Ordering::Relaxed);
    let _bytes_indexed = bytes_w.load(std::sync::atomic::Ordering::Relaxed);
    let mut buf = Vec::new();
    rgx_core::index_io::save(&index, case_insensitive, &mut buf);
    if let Some(parent) = store_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            rgx_core::Error::msg(format!(
                "rgx: cannot create {} for the index file: {e}",
                parent.display()
            ))
        })?;
    }
    static IDX_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = IDX_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path =
        store_path.with_file_name(format!(".rgx-idx.{}.{}.tmp", std::process::id(), seq));
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp_path).map_err(|e| {
            rgx_core::Error::msg(format!("rgx: cannot create {}: {e}", tmp_path.display()))
        })?;
        if let Err(e) = f.write_all(&buf) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(rgx_core::Error::msg(format!(
                "rgx: cannot write {}: {e}",
                store_path.display()
            )));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, &store_path) {
        #[cfg(windows)]
        let retried = if store_path.exists() {
            let _ = std::fs::remove_file(&store_path);
            std::fs::rename(&tmp_path, &store_path)
        } else {
            Err(e)
        };
        #[cfg(not(windows))]
        let retried: std::io::Result<()> = Err(e);
        if let Err(e2) = retried {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(rgx_core::Error::msg(format!(
                "rgx: cannot write {}: {e2}",
                store_path.display()
            )));
        }
    }
    eprintln!(
        "rgx: wrote {} bytes of index ({} files, {} tokens, {} postings, case_insensitive={}) to {}",
        buf.len(),
        walked,
        index.token_count(),
        index.posting_count(),
        case_insensitive,
        store_path.display()
    );
    let _ = target_owned;
    Ok(())
}

/// Thread-safe collector of per-file facts emitted during a parallel walk.
pub(crate) struct FactsCollector {
    pub(crate) records: Mutex<Vec<rgx_core::facts_index::Record>>,
}

impl FactsCollector {
    pub(crate) fn new() -> Self {
        FactsCollector {
            records: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn take(&self) -> Vec<rgx_core::facts_index::Record> {
        let mut records = self.records.lock().expect("facts");
        records.sort_by(|a, b| a.path.cmp(&b.path));
        std::mem::take(&mut *records)
    }
}

impl rgx_core::FactsSink for FactsCollector {
    fn record(&self, path: &str, facts: Vec<rgx_core::Field>) {
        self.records
            .lock()
            .expect("facts")
            .push(rgx_core::facts_index::Record::new(path, facts));
    }
}

/// Resolves the facts index path (`store` override or `<root>/.rgx-facts.jsonl`).
pub(crate) fn facts_store_path(root: &str, store: Option<&str>) -> std::path::PathBuf {
    match store {
        Some(s) => std::path::PathBuf::from(s),
        None => std::path::Path::new(root).join(".rgx-facts.jsonl"),
    }
}

/// Walks a directory, collects per-file and archive-member adapter facts stamped
/// with on-disk size and mtime, and writes the `.rgx-facts.jsonl` index and sidecar.
pub(crate) fn build_facts_index(args: &Args) -> Result<()> {
    let target = args.facts_build.as_deref().unwrap_or(".");
    let store_path = facts_store_path(target, args.facts_store.as_deref());
    let max = parse_size(&args.max_filesize)?;
    let registry = Arc::new(registry());
    let collector = Arc::new(FactsCollector::new());

    let ctx = Arc::new(Ctx {
        max_depth: args.max_adapter_depth,
        max_members: MAX_ARCHIVE_MEMBERS,
        max_file_size: max as usize,
        filter: None,
        facts_sink: Some(Arc::clone(&collector) as Arc<dyn rgx_core::FactsSink>),
    });

    let mut builder = WalkBuilder::new(target);
    for p in args.paths.iter().skip(1) {
        builder.add(p);
    }
    builder
        .hidden(args.no_hidden)
        .parents(!args.no_ignore)
        .git_ignore(!args.no_ignore)
        .git_global(!args.no_ignore)
        .git_exclude(!args.no_ignore)
        .follow_links(args.follow)
        .max_depth(args.max_depth);
    for g in &args.glob {
        builder.add_glob(g);
    }
    if let Some(tf) = build_type_filter(args) {
        builder.type_filter(tf);
    }

    let stamps: Arc<Mutex<std::collections::HashMap<String, (u64, i64)>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let stamps_w = Arc::clone(&stamps);
    let registry_w = Arc::clone(&registry);
    let ctx_w = Arc::clone(&ctx);
    let walker = builder.build_parallel();
    let walked = Arc::new(Mutex::new(0u64));
    let walked_w = Arc::clone(&walked);
    walker.run(move || {
        let registry = Arc::clone(&registry_w);
        let ctx = Arc::clone(&ctx_w);
        let stamps = Arc::clone(&stamps_w);
        let walked = Arc::clone(&walked_w);
        Box::new(move |entry| {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                return WalkState::Continue;
            }
            let path = entry.path().to_string_lossy().into_owned();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => return WalkState::Continue,
            };
            if meta.len() > max {
                return WalkState::Continue;
            }
            let data = match std::fs::read(entry.path()) {
                Ok(d) if d.len() as u64 <= max => d,
                _ => return WalkState::Continue,
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            stamps
                .lock()
                .expect("stamps")
                .insert(path.clone(), (meta.len(), mtime));
            let mut out = Vec::new();
            rgx_core::process(&registry, &path, &data, 0, &ctx, &mut out);
            *walked.lock().expect("walked") += 1;
            WalkState::Continue
        })
    });

    let mut index = rgx_core::facts_index::FactsIndex::new();
    let mut records = collector.take();
    let stamps = stamps.lock().expect("stamps");
    for record in records.iter_mut() {
        // Archive members (`container!member`) inherit their container's on-disk stamp.
        let file = match record.path.find('!') {
            Some(i) => &record.path[..i],
            None => record.path.as_str(),
        };
        if let Some((size, mtime)) = stamps.get(file) {
            record.size = *size;
            record.mtime = *mtime;
        }
    }
    drop(stamps);
    index.records = records;

    let text = index.to_jsonl().map_err(|e| {
        rgx_core::Error::msg(format!("rgx: the facts index cannot be written: {e}"))
    })?;
    if let Some(parent) = store_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            rgx_core::Error::msg(format!(
                "rgx: cannot create {} for the facts index: {e}",
                parent.display()
            ))
        })?;
    }
    std::fs::write(&store_path, text.as_bytes()).map_err(|e| {
        rgx_core::Error::msg(format!("rgx: cannot write {}: {e}", store_path.display()))
    })?;
    if let Err(e) = rgx_core::facts_index::build_venturi_sidecar_for_index(&store_path, &index) {
        eprintln!("rgx: note: could not write Venturi facts sidecar: {e}");
    }
    eprintln!(
        "rgx: wrote {} records ({} files walked) to {}",
        index.records.len(),
        *walked.lock().expect("walked"),
        store_path.display()
    );
    Ok(())
}

/// Evaluates `--filter` against the persistent facts index, skipping records
/// whose on-disk size or mtime has changed since indexing.
pub(crate) fn query_facts_index(args: &Args, index_dir: &str) -> Result<()> {
    let store_path = facts_store_path(index_dir, args.facts_store.as_deref());
    if let Err(e) = std::fs::metadata(&store_path) {
        return Err(rgx_core::Error::msg(format!(
            "rgx: cannot read the facts index {}: {e}",
            store_path.display()
        )));
    }
    let filter = filter_of(args)?;

    let verify_crc = std::env::var_os("RGX_VERIFY_CRC").is_some_and(|v| !v.is_empty() && v != "0");
    let venturi_result = rgx_core::facts_index::query_venturi_sidecar_headers(
        &store_path,
        filter.as_ref(),
        verify_crc,
    )
    .map_err(|e| {
        rgx_core::Error::msg(format!(
            "rgx: {} is not a readable facts index: {e}",
            store_path.display()
        ))
    })?;

    let (records, total_records) = match venturi_result {
        Some((recs, vstats)) => {
            if args.explain_engine {
                eprintln!(
                    "[rgx detector] selected engine: tesla-venturi [venturi-t2] (Venturi Tier 2 shredded stripes: candidates={}/{}, pruned_stripes={}/{}, bytes_read={}, verify_crc={})",
                    vstats.candidate_rows,
                    vstats.total_rows,
                    vstats.pruned_stripes,
                    vstats.total_stripes,
                    vstats.bytes_read,
                    verify_crc
                );
            }
            (recs, vstats.total_rows)
        }
        None => {
            let text = std::fs::read_to_string(&store_path).map_err(|e| {
                rgx_core::Error::msg(format!(
                    "rgx: cannot read the facts index {}: {e}",
                    store_path.display()
                ))
            })?;
            let index = rgx_core::facts_index::FactsIndex::from_jsonl(&text).map_err(|e| {
                rgx_core::Error::msg(format!(
                    "rgx: {} is not a readable facts index: {e}",
                    store_path.display()
                ))
            })?;
            let total = index.records.len();
            let recs: Vec<_> = match &filter {
                None => index
                    .records
                    .into_iter()
                    .map(|r| rgx_core::facts_index::RecordHeader {
                        path: r.path,
                        size: r.size,
                        mtime: r.mtime,
                    })
                    .collect(),
                Some(f) => {
                    let tape = f.compile_bitmask_tape();
                    let mut mask = Vec::new();
                    let hits = index.filter_mask_tape(&tape, &mut mask);
                    let mut out = Vec::with_capacity(hits);
                    for (idx, r) in index.records.into_iter().enumerate() {
                        if ((mask[idx >> 6] >> (idx & 63)) & 1) != 0 {
                            out.push(rgx_core::facts_index::RecordHeader {
                                path: r.path,
                                size: r.size,
                                mtime: r.mtime,
                            });
                        }
                    }
                    out
                }
            };
            (recs, total)
        }
    };

    let out = std::io::stdout();
    let mut out = out.lock();
    let mut matched = 0usize;
    let mut stale = 0usize;
    for record in &records {
        let file = match record.path.find('!') {
            Some(i) => &record.path[..i],
            None => record.path.as_str(),
        };
        if let Ok(meta) = std::fs::metadata(file) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if !record.is_fresh(meta.len(), mtime) {
                stale += 1;
                continue;
            }
        }
        let _ = writeln!(out, "{}", record.path);
        matched += 1;
    }
    let _ = out.flush();
    if stale > 0 {
        eprintln!(
            "rgx: {} of {} records are stale and were not answered",
            stale, total_records
        );
    }
    std::process::exit(if matched > 0 { 0 } else { 1 });
}

/// Validates and copies the facts index to `--facts-export` as JSON Lines.
pub(crate) fn export_facts_index(args: &Args) -> Result<()> {
    let source = match (&args.facts_index, &args.facts_build) {
        (Some(dir), _) => facts_store_path(dir, args.facts_store.as_deref()),
        (None, Some(dir)) => facts_store_path(dir, args.facts_store.as_deref()),
        (None, None) => {
            rgx_core::bail!("--facts-export needs --facts-index (the directory holding the index)")
        }
    };
    let destination = args.facts_export.as_deref().unwrap_or("");
    let text = std::fs::read_to_string(&source).map_err(|e| {
        rgx_core::Error::msg(format!(
            "rgx: cannot read the facts index {}: {e}",
            source.display()
        ))
    })?;
    rgx_core::facts_index::FactsIndex::from_jsonl(&text).map_err(|e| {
        rgx_core::Error::msg(format!(
            "rgx: {} is not a readable facts index: {e}",
            source.display()
        ))
    })?;
    std::fs::write(destination, text.as_bytes())
        .map_err(|e| rgx_core::Error::msg(format!("rgx: cannot write {destination}: {e}")))?;
    Ok(())
}

/// Intersects `.ugi` posting lists for `args.pattern` and confirms candidate
/// lines against `ByteRegex`.
pub(crate) fn query_with_index(args: &Args, index_dir: &str) -> Result<()> {
    let pattern = args.pattern.as_deref().unwrap_or("");
    let ugi_path = match &args.index_store {
        Some(s) => std::path::PathBuf::from(s),
        None => std::path::Path::new(index_dir).join(".rgx-idx.ugi"),
    };
    let ugi_file = std::fs::File::open(&ugi_path).map_err(|e| {
        rgx_core::Error::msg(format!("rgx: cannot read {}: {e}", ugi_path.display()))
    })?;
    let ugi_len = ugi_file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut mapped_ugi = if crate::engine::mmap::should_map(ugi_len) {
        crate::engine::mmap::map_open_file(&ugi_file).ok()
    } else {
        None
    };
    let owned_ugi = if mapped_ugi.is_none() {
        Some(std::fs::read(&ugi_path).map_err(|e| {
            rgx_core::Error::msg(format!("rgx: cannot read {}: {e}", ugi_path.display()))
        })?)
    } else {
        None
    };
    let bytes: &[u8] = if let Some(ref mut mf) = mapped_ugi {
        mf.as_live_slice()
    } else {
        owned_ugi.as_deref().unwrap_or(&[])
    };
    let case_insensitive =
        args.ignore_case || (args.smart_case && !pattern.chars().any(char::is_uppercase));
    let (work, cand_count) =
        rgx_core::index_io::query_bytes(bytes, pattern.as_bytes(), case_insensitive).map_err(
            |e| {
                rgx_core::Error::msg(format!(
                    "rgx: cannot load index {}: {e}",
                    ugi_path.display()
                ))
            },
        )?;
    eprintln!(
        "rgx: index query: pattern={pattern:?} ci={case_insensitive} candidates={cand_count}"
    );
    if work.is_empty() {
        std::process::exit(1);
    }
    let pattern_bytes = if args.fixed_strings {
        escape_literal(pattern).into_bytes()
    } else {
        pattern.as_bytes().to_vec()
    };
    let Ok(byte) = rgx_core::regex::ByteRegex::new_flags(&pattern_bytes, case_insensitive) else {
        std::process::exit(1);
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut matched = false;
    if work.len() <= 4 {
        let mut read_buf = Vec::new();
        for (_file_id, path, lines) in &work {
            let hits = confirm_candidate_file(&byte, path, lines, &mut read_buf);
            for line in hits {
                let _ = writeln!(out, "{path}:{line}:");
                matched = true;
            }
        }
    } else {
        let job_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(work.len())
            .max(1);
        let (tx, rx) = std::sync::mpsc::channel::<(usize, Vec<u32>)>();
        let byte_ref = &byte;
        std::thread::scope(|s| {
            let chunk = work.len().div_ceil(job_count);
            for slice in work.chunks(chunk.max(1)) {
                let tx = tx.clone();
                let work_base = slice.as_ptr() as usize - work.as_ptr() as usize;
                let base_idx = work_base / std::mem::size_of::<(u32, String, Vec<u32>)>();
                s.spawn(move || {
                    let mut read_buf = Vec::new();
                    for (offset, (_file_id, path, lines)) in slice.iter().enumerate() {
                        let hits = confirm_candidate_file(byte_ref, path, lines, &mut read_buf);
                        if !hits.is_empty() {
                            let _ = tx.send((base_idx + offset, hits));
                        }
                    }
                });
            }
        });
        drop(tx);
        let mut collected: std::collections::BTreeMap<usize, Vec<u32>> =
            std::collections::BTreeMap::new();
        while let Ok((work_idx, hits)) = rx.recv() {
            collected.insert(work_idx, hits);
        }
        for (work_idx, hits) in &collected {
            let path = &work[*work_idx].1;
            for line in hits {
                let _ = writeln!(out, "{path}:{line}:");
                matched = true;
            }
        }
    }
    let _ = out.flush();
    std::process::exit(if matched { 0 } else { 1 });
}

fn confirm_candidate_file(
    byte_ref: &ByteRegex,
    path: &str,
    lines: &[u32],
    read_buf: &mut Vec<u8>,
) -> Vec<u32> {
    use rgx_core::regex::Matcher as _;

    if lines.is_empty() {
        return Vec::new();
    }
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut mapped = if crate::engine::mmap::should_map(len) {
        crate::engine::mmap::map_open_file(&file).ok()
    } else {
        None
    };
    let data: &[u8] = if let Some(ref mut mf) = mapped {
        mf.as_live_slice()
    } else {
        use std::io::Read as _;
        const MAX_CONFIRM_FALLBACK: u64 = 256 << 20;
        read_buf.clear();
        if file
            .take(MAX_CONFIRM_FALLBACK + 1)
            .read_to_end(read_buf)
            .is_err()
            || read_buf.len() as u64 > MAX_CONFIRM_FALLBACK
        {
            return Vec::new();
        }
        read_buf
    };
    let mut current_line: u32 = 1;
    let mut line_start: usize = 0;
    let mut want_idx: usize = 0;
    let max_wanted = *lines.last().unwrap_or(&0);
    let mut hits: Vec<u32> = Vec::new();
    for nl in rgx_core::memchr::memchr_iter(b'\n', data) {
        if current_line == lines[want_idx] {
            if byte_ref.find_span_at(&data[line_start..nl], 0).is_some() {
                hits.push(current_line);
            }
            want_idx += 1;
            if want_idx == lines.len() {
                break;
            }
        }
        current_line += 1;
        if current_line > max_wanted {
            break;
        }
        line_start = nl + 1;
    }
    if want_idx < lines.len()
        && line_start < data.len()
        && current_line == lines[want_idx]
        && byte_ref.find_span_at(&data[line_start..], 0).is_some()
    {
        hits.push(current_line);
    }
    hits
}
