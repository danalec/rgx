// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

use rgx_core::searcher::Config as RgxConfig;
use rgx_core::{Registry, Result};

use crate::adapters::extra_claims;
use crate::cli_args::{Args, filter_of, parse_size};
use crate::detector;
use crate::engine::{self, Searcher as CompatSearcher};
use crate::search::{
    MAX_ARCHIVE_MEMBERS, SNIFF, binary_cut, build_replace_regex, build_walk_overrides,
    byte_pattern, forced_bom_of, make_searcher, needs_line_numbers,
};
use crate::sinks::{
    FileHit, HitSink, LineFmt, Msg, RebaseSink, color_resolved, json_msg, print_messages,
    slash_path, text_msg,
};

/// Computes a 64-bit FNV-1a fingerprint of the extraction configuration
/// (manifest version, `Ctx`, archive member budgets, adapter policy, and
/// registered adapter versions/extensions) to validate rollup signatures.
pub(crate) fn extract_fingerprint(ctx: &rgx_core::Ctx, registry: &rgx_core::Registry) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for &x in b {
            h ^= x as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    eat(b"rgx-extract-fp-1");
    eat(&rgx_core::tv_runtime::MANIFEST_VERSION.to_le_bytes());
    eat(&ctx.max_depth.to_le_bytes());
    eat(&ctx.max_members.to_le_bytes());
    eat(&ctx.max_file_size.to_le_bytes());
    if let Some(f) = &ctx.filter {
        eat(f.text.as_bytes());
        eat(&[0xff]);
    }
    #[cfg(feature = "adapters-archive")]
    {
        let b = rgx_adapters_archive::budget::budget();
        eat(&b.members.to_le_bytes());
        eat(&b.bytes.to_le_bytes());
    }
    #[cfg(not(feature = "adapters-archive"))]
    {
        eat(&0u64.to_le_bytes());
        eat(&0u64.to_le_bytes());
    }
    eat(&[rgx_core::policy() as u8]);
    for a in registry.chain() {
        eat(a.name().as_bytes());
        eat(&[0xff]);
        eat(&crate::cache::version_of(a.name())
            .map(u64::from)
            .unwrap_or(u64::MAX)
            .to_le_bytes());
        eat(&[a.available() as u8]);
        for ext in a.extensions() {
            eat(ext.as_bytes());
            eat(&[0xff]);
        }
    }
    for (adapter, ext) in extra_claims() {
        eat(adapter.as_bytes());
        eat(&[0xfe]);
        eat(ext.as_bytes());
        eat(&[0xff]);
    }
    h
}

/// Builds the adapter extraction closure shared by pre-extraction storage
/// and rollup unit signing (`None` when the file stays raw).
pub(crate) fn pipeline_units(
    registry: Arc<rgx_core::Registry>,
    ctx: Arc<rgx_core::Ctx>,
) -> Box<rgx_core::tv_runtime::PreExtractor> {
    Box::new(move |rel: &str, data: &[u8]| {
        if !registry.may_claim_for_path(rel) {
            return None;
        }
        let mut found = Vec::new();
        let is_raw = rgx_core::process(&registry, rel, data, 0, &ctx, &mut found);
        if is_raw || found.is_empty() {
            return None;
        }
        Some(found.into_iter().map(|f| (f.path, f.bytes)).collect())
    })
}

pub(crate) type OwnerUnits = Arc<std::collections::HashMap<String, Arc<Vec<u8>>>>;

/// Re-extracts a modified container's member units on disk, keyed by
/// `member_rel` so dirty-file overlays resolve pre-extracted member records.
pub(crate) fn extract_owner_units(
    registry: &Arc<rgx_core::Registry>,
    ctx: &Arc<rgx_core::Ctx>,
    owner: &str,
    root_dir: &std::path::Path,
) -> OwnerUnits {
    let mut map = std::collections::HashMap::new();
    if let Ok(bytes) = std::fs::read(root_dir.join(owner)) {
        let extract = pipeline_units(Arc::clone(registry), Arc::clone(ctx));
        if let Some(members) = extract(owner, &bytes) {
            for (name, b) in members {
                map.insert(rgx_core::tv_runtime::member_rel(owner, &name), Arc::new(b));
            }
        }
    }
    Arc::new(map)
}

/// Build or incrementally update a `.rgx-tv` pack store at `store_dir`.
pub(crate) fn build_pack_store(
    args: &Args,
    registry: &Arc<Registry>,
    target: &str,
    store_dir: &Path,
) -> Result<()> {
    let cfg = rgx_core::tv_runtime::BuildConfig {
        follow_symlinks: args.follow,
        hidden: !args.no_hidden,
        gitignore: !args.no_ignore,
        parents: !args.no_ignore,
        max_depth: args.max_depth,
        globs: args.glob.clone(),
        ..Default::default()
    };
    let reg_for_ext = Arc::clone(registry);
    let ctx_for_ext = Arc::new(rgx_core::Ctx::default());
    let units = pipeline_units(Arc::clone(&reg_for_ext), Arc::clone(&ctx_for_ext));
    let units_for_sign = pipeline_units(Arc::clone(&reg_for_ext), Arc::clone(&ctx_for_ext));
    let signer = move |rel: &str, data: &[u8]| -> Vec<Vec<u8>> {
        units_for_sign(rel, data)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, b)| b)
            .collect()
    };
    let ext_ref: Option<&rgx_core::tv_runtime::PreExtractor> = if args.tv_pre_extract {
        Some(&units)
    } else {
        None
    };
    let sign_ref: Option<&rgx_core::tv_runtime::UnitSigner> = Some(&signer);
    let extract_fp = extract_fingerprint(&ctx_for_ext, &reg_for_ext);
    let (act, b, u) = rgx_core::tv_runtime::build_or_update_store_with_extractor(
        Path::new(target),
        store_dir,
        &cfg,
        ext_ref,
        sign_ref,
        extract_fp,
    )?;
    invalidate_resident_tv_store(store_dir);
    report_store(act, &b, u.as_ref());
    Ok(())
}

const MAX_RESIDENT_STORES: usize = 16;
const MAX_RESIDENT_PACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

static RESIDENT_TV_ENABLED: AtomicBool = AtomicBool::new(false);
static RESIDENT_TV_CLOCK: AtomicU64 = AtomicU64::new(1);
static RESIDENT_TV_STORES: OnceLock<Mutex<Vec<Arc<ResidentTvStore>>>> = OnceLock::new();

struct ResidentPackEntry {
    filename: String,
    content_len: u64,
    content_crc32: u32,
    used_tick: u64,
    mmap: Arc<rgx_core::memmap2::Mmap>,
}

#[derive(Default)]
struct ResidentPackPool {
    mapped_bytes: u64,
    entries: std::collections::HashMap<u32, ResidentPackEntry>,
}

pub(crate) struct ResidentTvStore {
    dir: PathBuf,
    key: rgx_core::tv_runtime::store::ManifestKey,
    pub manifest: Arc<rgx_core::tv_runtime::Manifest>,
    pub subsig: Option<Arc<rgx_core::tv_runtime::subsig::SubsigView>>,
    packs: Mutex<ResidentPackPool>,
}

pub(crate) struct LoadedTvStore {
    pub manifest: Arc<rgx_core::tv_runtime::Manifest>,
    pub subsig: Option<Arc<rgx_core::tv_runtime::subsig::SubsigView>>,
    pub resident: Option<Arc<ResidentTvStore>>,
}

/// Enables or disables resident `.rgx-tv` manifest/subsig/pack-mmap caching
/// for long-lived `--serve` sessions. Clearing drops any held mappings immediately.
pub(crate) fn set_resident_tv_cache_enabled(enabled: bool) {
    RESIDENT_TV_ENABLED.store(enabled, Ordering::Release);
    if !enabled && let Some(cache) = RESIDENT_TV_STORES.get() {
        cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

pub(crate) fn invalidate_resident_tv_store(store_dir: &Path) {
    let Some(cache) = RESIDENT_TV_STORES.get() else {
        return;
    };
    let canon = std::fs::canonicalize(store_dir).unwrap_or_else(|_| store_dir.to_path_buf());
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|entry| entry.dir != canon && entry.dir != store_dir);
}

impl ResidentTvStore {
    fn map_needed_packs(
        &self,
        store_dir: &Path,
        packs: &[rgx_core::tv_runtime::PackRecord],
        needed_ids: Option<&std::collections::HashSet<u32>>,
    ) -> Result<std::collections::HashMap<u32, Arc<rgx_core::memmap2::Mmap>>> {
        let now = RESIDENT_TV_CLOCK.fetch_add(1, Ordering::Relaxed);
        let mut out = std::collections::HashMap::new();
        let mut missing = Vec::new();
        {
            let mut pool = self.packs.lock().unwrap_or_else(|e| e.into_inner());
            for rec in packs {
                if let Some(need) = needed_ids
                    && !need.contains(&rec.pack_id)
                {
                    continue;
                }
                if let Some(hit) = pool.entries.get_mut(&rec.pack_id)
                    && hit.filename == rec.filename
                    && hit.content_len == rec.content_len
                    && hit.content_crc32 == rec.content_crc32
                {
                    hit.used_tick = now;
                    out.insert(rec.pack_id, Arc::clone(&hit.mmap));
                } else {
                    missing.push(rec);
                }
            }
        }
        if missing.is_empty() {
            return Ok(out);
        }
        let mut newly_mapped = Vec::with_capacity(missing.len());
        for rec in missing {
            let pack_path = store_dir.join(&rec.filename);
            let f = std::fs::File::open(&pack_path).map_err(|e| {
                rgx_core::anyhow!("cannot open pack file '{}': {}", pack_path.display(), e)
            })?;
            let m = unsafe { rgx_core::memmap2::Mmap::map(&f)? };
            if m.len() < rgx_core::tv_runtime::PackHeader::SIZE {
                rgx_core::bail!(
                    "corrupt pack file '{}': shorter than {}-byte header",
                    pack_path.display(),
                    rgx_core::tv_runtime::PackHeader::SIZE
                );
            }
            let arc_m = Arc::new(m);
            out.insert(rec.pack_id, Arc::clone(&arc_m));
            newly_mapped.push((rec, arc_m));
        }
        {
            let mut pool = self.packs.lock().unwrap_or_else(|e| e.into_inner());
            for (rec, arc_m) in newly_mapped {
                let bytes = arc_m.len() as u64;
                if bytes > MAX_RESIDENT_PACK_BYTES {
                    continue;
                }
                if let Some(old) = pool.entries.remove(&rec.pack_id) {
                    pool.mapped_bytes = pool.mapped_bytes.saturating_sub(old.mmap.len() as u64);
                }
                while pool.mapped_bytes + bytes > MAX_RESIDENT_PACK_BYTES
                    && !pool.entries.is_empty()
                {
                    let Some((&lru_id, _)) = pool.entries.iter().min_by_key(|(_, e)| e.used_tick)
                    else {
                        break;
                    };
                    if let Some(evicted) = pool.entries.remove(&lru_id) {
                        pool.mapped_bytes =
                            pool.mapped_bytes.saturating_sub(evicted.mmap.len() as u64);
                    }
                }
                pool.mapped_bytes += bytes;
                pool.entries.insert(
                    rec.pack_id,
                    ResidentPackEntry {
                        filename: rec.filename.clone(),
                        content_len: rec.content_len,
                        content_crc32: rec.content_crc32,
                        used_tick: now,
                        mmap: arc_m,
                    },
                );
            }
        }
        Ok(out)
    }
}

pub(crate) fn load_tv_store_view(store_dir: &Path) -> Result<LoadedTvStore> {
    if !RESIDENT_TV_ENABLED.load(Ordering::Acquire) {
        let manifest = rgx_core::tv_runtime::format::load_manifest(store_dir).map_err(|e| {
            rgx_core::anyhow!(
                "failed to load pack store at '{}': {}",
                store_dir.display(),
                e
            )
        })?;
        return Ok(LoadedTvStore {
            manifest: Arc::new(manifest),
            subsig: None,
            resident: None,
        });
    }

    let key = rgx_core::tv_runtime::MappedStore::key_for_dir(store_dir).map_err(|e| {
        rgx_core::anyhow!(
            "failed to load pack store at '{}': {}",
            store_dir.display(),
            e
        )
    })?;
    let canon = std::fs::canonicalize(store_dir).unwrap_or_else(|_| store_dir.to_path_buf());
    let cache = RESIDENT_TV_STORES.get_or_init(|| Mutex::new(Vec::new()));

    let mut prior_store: Option<Arc<ResidentTvStore>> = None;
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|s| s.dir == canon) {
            if guard[pos].key == key {
                let hit = guard.remove(pos);
                let ret = Arc::clone(&hit);
                guard.push(hit);
                return Ok(LoadedTvStore {
                    manifest: Arc::clone(&ret.manifest),
                    subsig: ret.subsig.clone(),
                    resident: Some(ret),
                });
            }
            prior_store = Some(guard.remove(pos));
        }
    }

    let manifest = Arc::new(
        rgx_core::tv_runtime::format::load_manifest(store_dir).map_err(|e| {
            rgx_core::anyhow!(
                "failed to load pack store at '{}': {}",
                store_dir.display(),
                e
            )
        })?,
    );
    let subsig = rgx_core::tv_runtime::subsig::SubsigView::open_for_manifest(store_dir, &manifest)
        .map(Arc::new);

    // Carry forward any immutable `.tvp` pack mappings from the previous generation.
    let mut carried = ResidentPackPool::default();
    if let Some(prev) = prior_store {
        let mut old_pool = prev.packs.lock().unwrap_or_else(|e| e.into_inner());
        let mut by_name: std::collections::HashMap<String, ResidentPackEntry> =
            std::collections::HashMap::with_capacity(old_pool.entries.len());
        for (_, entry) in old_pool.entries.drain() {
            by_name.insert(entry.filename.clone(), entry);
        }
        for rec in &manifest.packs {
            if let Some(entry) = by_name.remove(&rec.filename)
                && entry.content_len == rec.content_len
                && entry.content_crc32 == rec.content_crc32
                && carried.mapped_bytes + (entry.mmap.len() as u64) <= MAX_RESIDENT_PACK_BYTES
            {
                carried.mapped_bytes += entry.mmap.len() as u64;
                carried.entries.insert(rec.pack_id, entry);
            }
        }
    }

    let store = Arc::new(ResidentTvStore {
        dir: canon.clone(),
        key,
        manifest: Arc::clone(&manifest),
        subsig: subsig.clone(),
        packs: Mutex::new(carried),
    });
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|s| s.dir != canon);
        if guard.len() >= MAX_RESIDENT_STORES {
            guard.remove(0);
        }
        guard.push(Arc::clone(&store));
    }

    Ok(LoadedTvStore {
        manifest,
        subsig,
        resident: Some(store),
    })
}

fn format_display_path(base: Option<&str>, rel_path: &str) -> String {
    let rel = slash_path(rel_path);
    match base {
        Some("/") => format!("/{}", rel.trim_start_matches('/')),
        Some(b) => format!("{b}/{rel}"),
        None => rel,
    }
}

fn map_packs_for(
    store_dir: &Path,
    packs: &[rgx_core::tv_runtime::PackRecord],
    needed_ids: Option<&std::collections::HashSet<u32>>,
) -> Result<std::collections::HashMap<u32, Arc<rgx_core::memmap2::Mmap>>> {
    let mut map = std::collections::HashMap::new();
    for pack_rec in packs {
        if let Some(need) = needed_ids
            && !need.contains(&pack_rec.pack_id)
        {
            continue;
        }
        let pack_path = store_dir.join(&pack_rec.filename);
        let f = std::fs::File::open(&pack_path).map_err(|e| {
            rgx_core::anyhow!("cannot open pack file '{}': {}", pack_path.display(), e)
        })?;
        let m = unsafe { rgx_core::memmap2::Mmap::map(&f)? };
        if m.len() < rgx_core::tv_runtime::PackHeader::SIZE {
            rgx_core::bail!(
                "corrupt pack file '{}': shorter than {}-byte header",
                pack_path.display(),
                rgx_core::tv_runtime::PackHeader::SIZE
            );
        }
        map.insert(pack_rec.pack_id, Arc::new(m));
    }
    Ok(map)
}

fn build_hit_msg(
    args: &Args,
    line_fmt: LineFmt,
    quiet: bool,
    hit: FileHit,
    elapsed_ns: u64,
) -> Msg {
    if args.json {
        json_msg(hit, elapsed_ns)
    } else if !args.only_matching
        && args.replace.is_none()
        && !args.count
        && !args.files_with_matches
        && !quiet
        && !(hit.binary && !args.text)
    {
        Msg::Text(text_msg(line_fmt, &hit))
    } else {
        Msg::Hit(hit)
    }
}

#[derive(Clone, Copy)]
struct KeptRef {
    idx: u32,
    is_empty: bool,
    is_binary: bool,
}

/// Executes a search query over a pack store.
pub(crate) fn run_tv_query(
    args: &Args,
    store_dir: &Path,
    registry: &Arc<Registry>,
    preloaded: Option<detector::PreloadedStore>,
    out: &mut (dyn std::io::Write + Send),
) -> Result<bool> {
    let t_stage = std::time::Instant::now();
    let (loaded, preloaded_stale) = match preloaded {
        Some(p) => (p.loaded, p.stale),
        None => (load_tv_store_view(store_dir)?, None),
    };
    let manifest = loaded.manifest;
    let resident_store = loaded.resident;

    // Re-read files modified since the store was built via a dirty-file overlay.
    let (fresh_checked, fresh_stale) = if args.tv_assume_fresh {
        (manifest.files.len(), Vec::new())
    } else if let Some(stale) = preloaded_stale {
        stale
    } else {
        rgx_core::tv_runtime::stale_list_in(&manifest)
    };
    if !fresh_stale.is_empty() {
        eprintln!(
            "rgx: warning: {} of {} files changed since this store was built; those are answered from the disk as it is now, the rest from the store. `--tv-build` refreshes it.",
            fresh_stale.len(),
            fresh_checked
        );
    }
    let dirty_idx: std::collections::HashSet<usize> = fresh_stale.into_iter().collect();
    let mut dirty_files: std::collections::HashMap<String, Arc<Vec<u8>>> =
        std::collections::HashMap::new();
    let root_dir = std::path::PathBuf::from(&manifest.root_path);
    let live_names: Option<std::collections::HashSet<&str>> = (!dirty_idx.is_empty()).then(|| {
        manifest
            .files
            .iter()
            .filter(|f| !f.is_deleted)
            .map(|f| f.rel_path.as_str())
            .collect()
    });
    let mut owner_units: std::collections::HashMap<String, OwnerUnits> =
        std::collections::HashMap::new();

    let overrides = build_walk_overrides(args, false)?;
    let type_filter = crate::cli_args::build_type_filter(args).map(Arc::new);
    let mut needs_magic_type_check = false;

    let display_base = args
        .paths
        .first()
        .map(|p| {
            let s = slash_path(p);
            let trimmed = s.trim_end_matches('/');
            if trimmed.is_empty() && s.starts_with('/') {
                "/".to_string()
            } else {
                trimmed.to_string()
            }
        })
        .filter(|p| !p.is_empty() && p != ".");

    let t_manifest_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
    let t_stage = std::time::Instant::now();
    let subsig_view = match loaded.subsig {
        Some(sv) => Some(sv),
        None => rgx_core::tv_runtime::subsig::SubsigView::open_for_manifest(store_dir, &manifest)
            .map(Arc::new),
    };
    let mut kept: Vec<KeptRef> = Vec::with_capacity(manifest.files.len());

    let ctx = Arc::new(rgx_core::Ctx {
        max_depth: args.max_adapter_depth,
        max_members: MAX_ARCHIVE_MEMBERS,
        max_file_size: parse_size(&args.max_filesize)? as usize,
        filter: filter_of(args)?,
        facts_sink: None,
    });
    let forced = forced_bom_of(args);

    for (idx, f) in manifest.files.iter().enumerate() {
        if f.is_deleted {
            continue;
        }
        let mut is_empty = f.is_empty;
        let mut is_binary = f.is_binary;
        if dirty_idx.contains(&idx) {
            match std::fs::read(root_dir.join(&f.rel_path)) {
                Ok(bytes) => {
                    is_empty = bytes.is_empty();
                    is_binary = rgx_core::encoding::is_binary(&bytes);
                    dirty_files.insert(f.rel_path.clone(), Arc::new(bytes));
                }
                Err(_) => {
                    let Some(owner) = rgx_core::tv_runtime::owner_rel(&root_dir, &f.rel_path)
                    else {
                        continue;
                    };
                    if live_names
                        .as_ref()
                        .is_some_and(|names| names.contains(owner.as_str()))
                    {
                        continue;
                    }
                    let units = match owner_units.get(&owner) {
                        Some(u) => Arc::clone(u),
                        None => {
                            let u = extract_owner_units(registry, &ctx, &owner, &root_dir);
                            owner_units.insert(owner, Arc::clone(&u));
                            u
                        }
                    };
                    match units.get(&f.rel_path) {
                        Some(bytes) => {
                            is_empty = bytes.is_empty();
                            is_binary = rgx_core::encoding::is_binary(bytes);
                            dirty_files.insert(f.rel_path.clone(), Arc::clone(bytes));
                        }
                        None => continue,
                    }
                }
            }
        }
        if !args.text && is_binary && forced.is_none() {
            let claimed = registry.may_claim_for_path(&f.rel_path);
            if !claimed {
                continue;
            }
        }
        if !overrides.is_empty() {
            let match_res = overrides.matched(Path::new(&f.rel_path), false);
            if match_res.is_ignore() {
                continue;
            }
        }
        if let Some(ref tf) = type_filter {
            match tf.classify_verdict(Path::new(&f.rel_path)) {
                Some(true) => {}
                Some(false) => continue,
                None => needs_magic_type_check = true,
            }
        }
        kept.push(KeptRef {
            idx: idx as u32,
            is_empty,
            is_binary,
        });
    }

    if args.sort.is_some() {
        kept.sort_by(|a, b| {
            let fa = &manifest.files[a.idx as usize];
            let fb = &manifest.files[b.idx as usize];
            let ord = slash_path(&fa.rel_path).cmp(&slash_path(&fb.rel_path));
            if args.sort_reversed {
                ord.reverse()
            } else {
                ord
            }
        });
    }

    let multi = !args.no_filename
        && (args.paths.len() > 1
            || args.paths.is_empty()
            || args.paths.iter().any(|p| std::path::Path::new(p).is_dir()));
    let heading = args
        .heading
        .unwrap_or_else(|| std::io::stdout().is_terminal());

    // Fast `--files` path when neither fact filtering nor magic-byte probing is needed.
    if args.list_files && !ctx.wants_filter() && !needs_magic_type_check {
        let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
        let sep = if args.null_data { "\0" } else { "\n" };
        for kr in kept.iter() {
            let f = &manifest.files[kr.idx as usize];
            let disp = format_display_path(display_base.as_deref(), &f.rel_path);
            write!(buffered, "{disp}{sep}").ok();
        }
        buffered.flush()?;
        return Ok(!kept.is_empty());
    }

    if args.list_files {
        let mut needed_packs = std::collections::HashSet::new();
        for kr in &kept {
            let f = &manifest.files[kr.idx as usize];
            if !dirty_files.contains_key(&f.rel_path) && !f.is_pre_extracted {
                needed_packs.insert(f.pack_id);
            }
        }
        let pack_storage_map = match resident_store.as_deref() {
            Some(rs) => rs.map_needed_packs(store_dir, &manifest.packs, Some(&needed_packs))?,
            None => map_packs_for(store_dir, &manifest.packs, Some(&needed_packs))?,
        };

        let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
        let sep = if args.null_data { "\0" } else { "\n" };
        let mut listed_any = false;
        let mut founds = Vec::new();
        for kr in &kept {
            let f = &manifest.files[kr.idx as usize];
            let rel = slash_path(&f.rel_path);
            let display_path = format_display_path(display_base.as_deref(), &rel);
            let clean_pre = f.is_pre_extracted && !dirty_files.contains_key(&f.rel_path);
            let need_magic_here = needs_magic_type_check
                && type_filter
                    .as_ref()
                    .is_some_and(|tf| tf.classify_verdict(Path::new(&f.rel_path)).is_none());
            if !need_magic_here && (clean_pre || !registry.may_claim_for_path(&rel)) {
                let facts = rgx_core::filter::file_facts(
                    &rel,
                    if clean_pre { "pre-extract" } else { "raw" },
                );
                if ctx.passes(&facts) {
                    write!(buffered, "{display_path}{sep}").ok();
                    listed_any = true;
                }
                continue;
            }
            let file_slice: &[u8] = if kr.is_empty {
                &[]
            } else {
                match dirty_files.get(&f.rel_path) {
                    Some(b) => b.as_slice(),
                    None => {
                        let Some(mmap) = pack_storage_map.get(&f.pack_id) else {
                            continue;
                        };
                        let pack_bytes = &mmap[rgx_core::tv_runtime::PackHeader::SIZE..];
                        let f_start = f.offset as usize;
                        let f_end = f_start + f.length as usize;
                        if f_end > pack_bytes.len() {
                            continue;
                        }
                        &pack_bytes[f_start..f_end]
                    }
                }
            };
            if need_magic_here
                && let Some(ref tf) = type_filter
                && !tf.accepts_with_bytes(
                    Path::new(&f.rel_path),
                    &file_slice[..crate::search::MAGIC_PROBE.min(file_slice.len())],
                )
            {
                continue;
            }
            if clean_pre || !registry.may_claim_for_path(&rel) {
                let facts = rgx_core::filter::file_facts(
                    &rel,
                    if clean_pre { "pre-extract" } else { "raw" },
                );
                if ctx.passes(&facts) {
                    write!(buffered, "{display_path}{sep}").ok();
                    listed_any = true;
                }
                continue;
            }
            founds.clear();
            let passthrough = rgx_core::process(registry, &rel, file_slice, 0, &ctx, &mut founds);
            if passthrough {
                let facts = rgx_core::filter::file_facts(&rel, "raw");
                if ctx.passes(&facts) {
                    write!(buffered, "{display_path}{sep}").ok();
                    listed_any = true;
                }
            } else {
                let mut prev_path: Option<&str> = None;
                for found in &founds {
                    if prev_path == Some(found.path.as_str()) {
                        continue;
                    }
                    prev_path = Some(found.path.as_str());
                    let unit_path = format_display_path(display_base.as_deref(), &found.path);
                    write!(buffered, "{unit_path}{sep}").ok();
                    listed_any = true;
                }
            }
        }
        buffered.flush()?;
        return Ok(listed_any);
    }

    let t_filter_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
    let t_stage = std::time::Instant::now();
    let keep_sorted = args.sort.is_some();
    let mut active_indexed: Vec<KeptRef> = Vec::with_capacity(kept.len());
    let mut empty_files: Vec<KeptRef> = Vec::new();
    for kr in kept {
        if kr.is_empty && !keep_sorted {
            empty_files.push(kr);
        } else {
            active_indexed.push(kr);
        }
    }

    let replace_re = build_replace_regex(args);
    let quiet = args.quiet;

    let context = args.before() > 0 || args.after() > 0;
    let lines = if args.no_line_number {
        false
    } else {
        args.line_number || args.column || std::io::stdout().is_terminal()
    };

    let json_projection: Option<Arc<rgx_core::json_venturi::JsonProjection>> =
        if !args.json_path.is_empty() {
            Some(Arc::new(
                rgx_core::json_venturi::JsonProjection::new(&args.json_path)
                    .map_err(rgx_core::Error::msg)?,
            ))
        } else {
            None
        };
    let ndjson_prefilter: Option<Arc<rgx_core::json_venturi::NdjsonPrefilter>> = if !args.json
        && args.encoding.is_none()
        && !args.null_data
        && args.patterns.len() <= 8
        && !args.invert_match
        && !args.multiline
        && !args.multiline_dotall
        && args.before_context == 0
        && args.after_context == 0
    {
        let pat_refs: Vec<&str> = if !args.patterns.is_empty() {
            args.patterns.iter().map(String::as_str).collect()
        } else if let Some(pat) = args.pattern.as_deref() {
            vec![pat]
        } else {
            Vec::new()
        };
        rgx_core::json_venturi::compile_ndjson_prefilter_patterns(
            &pat_refs,
            args.fixed_strings,
            args.word_regexp,
            false,
            args.ignore_case,
            args.smart_case,
        )
        .map(Arc::new)
    } else {
        None
    };

    let json_proj_can_prune = match (&json_projection, &ndjson_prefilter) {
        (Some(proj), Some(pf)) => proj.can_prefilter_document_with(pf),
        (Some(_), None) => false,
        (None, _) => true,
    };

    let query_fp_cell = std::sync::OnceLock::<u64>::new();
    let manifest_fp = manifest.extract_fp;

    let can_sig_prune = !args.invert_match
        && !args.files_without_match
        && forced.is_none()
        && !rgx_core::ablate_ngram();

    let subsig_clauses: Option<Vec<Vec<rgx_core::tanukijson::tesla::JsonSig512>>> =
        if can_sig_prune && subsig_view.is_some() {
            if args.patterns.len() > 1 {
                rgx_core::tv_runtime::subsig::query_subsig_clauses_multi(
                    &args.patterns,
                    args.fixed_strings,
                    args.ignore_case,
                    args.smart_case,
                )
            } else {
                byte_pattern(args).as_deref().and_then(|pat| {
                    let ci = args.ignore_case
                        || (args.smart_case && !pat.chars().any(char::is_uppercase));
                    rgx_core::tv_runtime::subsig::query_subsig_clauses(pat, ci)
                })
            }
        } else {
            None
        };

    let ngram_q: Option<Arc<[rgx_core::ngram::NgramSig512]>> = if can_sig_prune {
        byte_pattern(args).as_deref().and_then(|pat| {
            let ci = args.ignore_case || (args.smart_case && !pat.chars().any(char::is_uppercase));
            rgx_core::ngram::query_sigs512(pat, ci).map(Arc::from)
        })
    } else {
        None
    };

    let ngram_total = active_indexed.len();
    let mut ngram_pruned = 0usize;
    let mut needed_packs = std::collections::HashSet::new();
    let mut total_active_bytes: u64 = 0;
    let mut any_adapter_claimed = false;
    let mut active_files: Vec<KeptRef> = Vec::with_capacity(active_indexed.len());

    if subsig_clauses.is_some() || ngram_q.is_some() {
        for kr in active_indexed {
            let orig_idx = kr.idx as usize;
            let f = &manifest.files[orig_idx];
            if kr.is_empty || dirty_files.contains_key(&f.rel_path) {
                if !kr.is_empty
                    && !f.is_pre_extracted
                    && registry.may_claim_for_path(&f.rel_path)
                    && !registry.can_decline_by_head(&f.rel_path)
                {
                    any_adapter_claimed = true;
                }
                total_active_bytes = total_active_bytes.saturating_add(f.length);
                active_files.push(kr);
                continue;
            }
            let is_json_target = json_projection.is_some()
                && rgx_core::json_venturi::is_json_or_ndjson_path(Path::new(&f.rel_path));
            let clean_pre = f.is_pre_extracted;
            let claimed = !clean_pre && registry.may_claim_for_path(&f.rel_path);
            let heavy_claimed = claimed && !registry.can_decline_by_head(&f.rel_path);
            if is_json_target && !json_proj_can_prune {
                any_adapter_claimed |= heavy_claimed;
                needed_packs.insert(f.pack_id);
                total_active_bytes = total_active_bytes.saturating_add(f.length);
                active_files.push(kr);
                continue;
            }
            let covered = if clean_pre {
                true
            } else {
                let fp_ok = if claimed && f.sig_covers_adapter {
                    *query_fp_cell.get_or_init(|| extract_fingerprint(&ctx, registry))
                        == manifest_fp
                } else {
                    false
                };
                rgx_core::ngram::covered_pipeline_units(claimed, f.sig_covers_adapter, fp_ok)
            };
            let rejected = if let (Some(sv), Some(cls)) = (subsig_view.as_deref(), &subsig_clauses)
            {
                sv.may_reject(orig_idx, covered, is_json_target, cls)
            } else if !is_json_target && let Some(ref qs) = ngram_q {
                rgx_core::ngram::may_reject_any(&f.ngram, covered, qs)
            } else {
                false
            };
            if rejected {
                ngram_pruned += 1;
            } else {
                any_adapter_claimed |= heavy_claimed;
                needed_packs.insert(f.pack_id);
                total_active_bytes = total_active_bytes.saturating_add(f.length);
                active_files.push(kr);
            }
        }
    } else {
        for kr in active_indexed {
            let f = &manifest.files[kr.idx as usize];
            if !kr.is_empty && !dirty_files.contains_key(&f.rel_path) {
                needed_packs.insert(f.pack_id);
            }
            if !kr.is_empty
                && !f.is_pre_extracted
                && registry.may_claim_for_path(&f.rel_path)
                && !registry.can_decline_by_head(&f.rel_path)
            {
                any_adapter_claimed = true;
            }
            total_active_bytes = total_active_bytes.saturating_add(f.length);
            active_files.push(kr);
        }
    }

    // Skip mmapping packs and spawning threads when signature pruning eliminates all files.
    if active_files.is_empty() && empty_files.is_empty() {
        if std::env::var_os("RGX_NGRAM_STATS").is_some() {
            eprintln!(
                "rgx-ngram: pruned {} of {} files before search",
                ngram_pruned, ngram_total
            );
        }
        if args.stats {
            let t_map_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
            let t_in = t_manifest_ms + t_filter_ms + t_map_ms;
            eprintln!(
                "rgx-tv: in-process {:.1} ms = manifest {:.1} + filter {:.1} + map {:.1} + work 0.0 + teardown 0.0",
                t_in, t_manifest_ms, t_filter_ms, t_map_ms,
            );
        }
        return Ok(false);
    }

    let pack_storage_map = match resident_store.as_deref() {
        Some(rs) => rs.map_needed_packs(store_dir, &manifest.packs, Some(&needed_packs))?,
        None => map_packs_for(store_dir, &manifest.packs, Some(&needed_packs))?,
    };
    let pack_storage = Arc::new(pack_storage_map);

    let t_map_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
    let t_stage = std::time::Instant::now();
    let (tx, rx) = mpsc::channel::<Option<Msg>>();
    let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
    let out_ref = &mut buffered;

    let quit_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let requested_threads = if args.sort.is_some() {
        1
    } else {
        args.threads
            .unwrap_or_else(rgx_core::tv_runtime::default_threads)
            .max(1)
    };
    let run_inline = empty_files.is_empty()
        && (requested_threads == 1
            || active_files.len() <= 1
            || (!any_adapter_claimed && !keep_sorted && total_active_bytes <= 2 * 1024 * 1024));
    let byte_cap = if any_adapter_claimed {
        requested_threads
    } else {
        (total_active_bytes as usize).div_ceil(1024 * 1024).max(1)
    };
    let num_threads = if run_inline {
        1
    } else {
        requested_threads
            .min(active_files.len().max(1))
            .min(byte_cap)
    };

    let shared_files = Arc::new(active_files);
    let dirty_map = Arc::new(dirty_files);
    let magic_tf = needs_magic_type_check
        .then(|| type_filter.clone())
        .flatten();
    let next_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let chunk_size = if shared_files.is_empty() {
        64
    } else if run_inline {
        shared_files.len()
    } else {
        (shared_files.len() / (num_threads * 4)).clamp(1, 512)
    };

    let line_fmt = LineFmt {
        multi,
        lines,
        context,
        heading,
        color: color_resolved(args.color.as_deref()),
        column: args.column,
        max_columns: args.max_columns,
    };

    let run_worker = |storage: Arc<
        std::collections::HashMap<u32, Arc<rgx_core::memmap2::Mmap>>,
    >,
                      manifest_w: Arc<rgx_core::tv_runtime::Manifest>,
                      files: Arc<Vec<KeptRef>>,
                      next: Arc<std::sync::atomic::AtomicUsize>,
                      quit: Arc<std::sync::atomic::AtomicBool>,
                      tx_w: mpsc::Sender<Option<Msg>>,
                      args_w: Args,
                      base_opt: Option<String>,
                      reg_w: Arc<Registry>,
                      ctx_w: Arc<rgx_core::Ctx>,
                      dirty_w: Arc<std::collections::HashMap<String, Arc<Vec<u8>>>>,
                      json_proj_w: Option<Arc<rgx_core::json_venturi::JsonProjection>>,
                      ndjson_pf_w: Option<Arc<rgx_core::json_venturi::NdjsonPrefilter>>,
                      magic_tf_w: Option<Arc<crate::walk::TypeFilter>>| {
        let mut searcher: Option<CompatSearcher> = None;
        let forced_w = forced_bom_of(&args_w);
        let unit_config = RgxConfig {
            binary: engine::RgxBinaryDetection::None,
            before: args_w.before(),
            after: args_w.after(),
            invert: args_w.invert_match,
            multi_line: args_w.multiline || args_w.multiline_dotall,
            line_numbers: needs_line_numbers(&args_w),
            quit_after: args_w.max_count.map(|n| n as u64),
            ..RgxConfig::default()
        };
        let unit_byte = HitSink::build_byte(&args_w);
        let mut unit_searcher =
            CompatSearcher::new(unit_config, unit_byte.clone(), engine::Mode::from_env());
        let mut sink = HitSink::new(&args_w, unit_byte);
        let mut founds = Vec::new();
        let mut venturi_scratch = rgx_core::json_venturi::JsonProjectionScratch::new();
        let make_display_path = |rel_path: &str| format_display_path(base_opt.as_deref(), rel_path);

        loop {
            if quit.load(Ordering::Relaxed) {
                break;
            }
            let start = next.fetch_add(chunk_size, Ordering::Relaxed);
            if start >= files.len() {
                break;
            }
            let end = (start + chunk_size).min(files.len());

            for kr in &files[start..end] {
                if quit.load(Ordering::Relaxed) {
                    break;
                }
                let f = &manifest_w.files[kr.idx as usize];
                if kr.is_empty {
                    if let Some(ref tf) = magic_tf_w
                        && tf.classify_verdict(Path::new(&f.rel_path)).is_none()
                        && !tf.accepts_with_bytes(Path::new(&f.rel_path), &[])
                    {
                        continue;
                    }
                    let rel = slash_path(&f.rel_path);
                    if ctx_w.wants_filter()
                        && !ctx_w.passes(&rgx_core::filter::file_facts(&rel, "raw"))
                    {
                        continue;
                    }
                    sink.reset();
                    sink.binary = false;
                    let file_started = args_w.json.then(std::time::Instant::now);
                    let s_ref = searcher.get_or_insert_with(|| make_searcher(&args_w));
                    let _ = s_ref.search_slice(&[], &mut sink);
                    let file_elapsed = file_started.map_or(0, |t| t.elapsed().as_nanos() as u64);
                    if let Some(hit) = sink.take_hit(|| make_display_path(&f.rel_path), "raw") {
                        let msg = build_hit_msg(&args_w, line_fmt, quiet, hit, file_elapsed);
                        if tx_w.send(Some(msg)).is_err() || quiet {
                            quit.store(true, Ordering::Relaxed);
                            break;
                        }
                    } else if args_w.files_without_match
                        && tx_w
                            .send(Some(Msg::Listed(make_display_path(&f.rel_path))))
                            .is_err()
                    {
                        quit.store(true, Ordering::Relaxed);
                        break;
                    }
                    continue;
                }
                let dirty_now = dirty_w.get(&f.rel_path);
                let clean_pre = f.is_pre_extracted && dirty_now.is_none();
                let file_slice: &[u8] = match dirty_now {
                    Some(b) => b.as_slice(),
                    None => {
                        let mmap = match storage.get(&f.pack_id) {
                            Some(m) => m,
                            None => continue,
                        };
                        let pack_bytes = &mmap[rgx_core::tv_runtime::PackHeader::SIZE..];
                        let f_start = f.offset as usize;
                        let f_end = f_start + f.length as usize;
                        if f_end > pack_bytes.len() {
                            continue;
                        }
                        &pack_bytes[f_start..f_end]
                    }
                };

                if let Some(ref tf) = magic_tf_w
                    && tf.classify_verdict(Path::new(&f.rel_path)).is_none()
                    && !tf.accepts_with_bytes(
                        Path::new(&f.rel_path),
                        &file_slice[..crate::search::MAGIC_PROBE.min(file_slice.len())],
                    )
                {
                    continue;
                }

                // Normalize Windows separators to `/` so adapter member names split cleanly.
                let rel: std::borrow::Cow<'_, str> = if f.rel_path.contains('\\') {
                    std::borrow::Cow::Owned(slash_path(&f.rel_path))
                } else {
                    std::borrow::Cow::Borrowed(f.rel_path.as_str())
                };
                if clean_pre {
                    if ctx_w.wants_filter()
                        && !ctx_w.passes(&rgx_core::filter::file_facts(&rel, "pre-extract"))
                    {
                        continue;
                    }
                    let mut any_hit = false;
                    let mut stop = false;
                    search_tv_unit(
                        &mut unit_searcher,
                        &mut sink,
                        &args_w,
                        &tx_w,
                        &make_display_path,
                        &f.rel_path,
                        "pre-extract",
                        file_slice,
                        quiet,
                        line_fmt,
                        &mut any_hit,
                        &mut stop,
                    );
                    if args_w.files_without_match
                        && !any_hit
                        && !stop
                        && tx_w
                            .send(Some(Msg::Listed(make_display_path(&f.rel_path))))
                            .is_err()
                    {
                        stop = true;
                    }
                    if stop {
                        quit.store(true, Ordering::Relaxed);
                        break;
                    }
                    continue;
                }
                if reg_w.may_claim_for_path_head(&rel, &file_slice[..SNIFF.min(file_slice.len())]) {
                    founds.clear();
                    let passthrough =
                        rgx_core::process(&reg_w, &rel, file_slice, 0, &ctx_w, &mut founds);
                    if !passthrough {
                        let mut stop = false;
                        let mut any_hit = false;
                        for found in &founds {
                            search_tv_unit(
                                &mut unit_searcher,
                                &mut sink,
                                &args_w,
                                &tx_w,
                                &make_display_path,
                                &found.path,
                                found.via,
                                &found.bytes,
                                quiet,
                                line_fmt,
                                &mut any_hit,
                                &mut stop,
                            );
                            if stop {
                                break;
                            }
                        }
                        if args_w.files_without_match
                            && !any_hit
                            && !stop
                            && tx_w
                                .send(Some(Msg::Listed(make_display_path(&f.rel_path))))
                                .is_err()
                        {
                            stop = true;
                        }
                        if stop {
                            quit.store(true, Ordering::Relaxed);
                            break;
                        }
                        continue;
                    }
                    // When all adapters decline, drop binary files unless `-a` or `-E` is active.
                    if passthrough && !args_w.text && kr.is_binary && forced_w.is_none() {
                        continue;
                    }
                }

                // Under `-E`, probe binary status on the decoded head rather than raw manifest bytes.
                let is_bin = match forced_w {
                    Some(bom) => {
                        binary_cut(&file_slice[..SNIFF.min(file_slice.len())], Some(bom)).is_some()
                    }
                    None => kr.is_binary,
                };
                if is_bin && !args_w.text {
                    continue;
                }
                if ctx_w.wants_filter() && !ctx_w.passes(&rgx_core::filter::file_facts(&rel, "raw"))
                {
                    continue;
                }
                sink.reset();
                sink.binary = is_bin;

                let file_started = args_w.json.then(std::time::Instant::now);
                let rel_path_obj = Path::new(rel.as_ref());
                let mut via_label: &'static str = "raw";
                let mut handled_venturi = false;

                if !is_bin
                    && forced_w.is_none()
                    && !args_w.null_data
                    && (json_proj_w.is_some()
                        && rgx_core::json_venturi::is_json_or_ndjson_path(rel_path_obj)
                        || (json_proj_w.is_none()
                            && ndjson_pf_w.is_some()
                            && file_slice.len() >= 4096
                            && rgx_core::json_venturi::is_ndjson_path(rel_path_obj)))
                {
                    let stop_after_one = args_w.quiet || args_w.files_with_matches;
                    let max_c = sink.max_count.map(|m| m as u64);
                    let count_lines = (line_fmt.lines || args_w.json)
                        && !args_w.quiet
                        && !args_w.files_with_matches
                        && !args_w.count;
                    if json_proj_w.is_none()
                        && let Some(pf) = ndjson_pf_w.as_deref()
                        && !args_w.only_matching
                        && !args_w.json
                        && args_w.max_count.is_none()
                    {
                        if (args_w.quiet || args_w.files_with_matches || args_w.files_without_match)
                            && !args_w.count
                            && let Some(matched) = pf.try_matches_exact(file_slice)
                        {
                            if matched {
                                sink.count = 1;
                            }
                            via_label = "venturi-t1";
                            handled_venturi = true;
                        } else if args_w.count
                            && !args_w.quiet
                            && !args_w.files_with_matches
                            && let Some(cnt) = pf.try_count_exact(file_slice)
                        {
                            sink.count = cnt as u64;
                            via_label = "venturi-t1";
                            handled_venturi = true;
                        }
                    }
                    if !handled_venturi {
                        let mut handle_line = |line_no: usize, line_bytes: &[u8]| -> bool {
                            let mut rebased = RebaseSink {
                                inner: &mut sink,
                                line_no: line_no as u64,
                            };
                            let _ = unit_searcher.search_slice(line_bytes, &mut rebased);
                            let hit_limit = max_c.is_some_and(|m| sink.count >= m)
                                || (stop_after_one && sink.count > 0);
                            !hit_limit
                        };
                        if let Some(proj) = json_proj_w.as_deref() {
                            let res = if rgx_core::json_venturi::is_jsonc_path(rel_path_obj) {
                                proj.project_jsonc_bytes_each_with_scratch(
                                    file_slice,
                                    ndjson_pf_w.as_deref(),
                                    &mut venturi_scratch,
                                    &mut handle_line,
                                )
                            } else {
                                proj.project_bytes_each_with_scratch(
                                    file_slice,
                                    rgx_core::json_venturi::is_ndjson_path(rel_path_obj),
                                    ndjson_pf_w.as_deref(),
                                    count_lines,
                                    false,
                                    &mut venturi_scratch,
                                    &mut handle_line,
                                )
                            };
                            if res.is_ok() {
                                via_label = "venturi-t1";
                                handled_venturi = true;
                            } else {
                                sink.reset();
                                sink.binary = is_bin;
                            }
                        } else if let Some(pf) = ndjson_pf_w.as_deref() {
                            if !stop_after_one && max_c.is_none() {
                                pf.scan_each_all(file_slice, count_lines, &mut handle_line);
                            } else {
                                pf.scan_each(file_slice, count_lines, &mut handle_line);
                            }
                            via_label = "venturi-t1";
                            handled_venturi = true;
                        }
                    }
                }

                if !handled_venturi {
                    // Non-binary packed files were NUL-checked at build time, so
                    // `unit_searcher` (`BinaryDetection::None`) avoids re-scanning.
                    let active_searcher = if forced_w.is_none() && !is_bin {
                        &mut unit_searcher
                    } else {
                        searcher.get_or_insert_with(|| make_searcher(&args_w))
                    };
                    if file_slice.len() > SNIFF
                        && !args_w.multiline
                        && !args_w.multiline_dotall
                        && args_w.before() == 0
                        && args_w.after() == 0
                    {
                        let _ = active_searcher.search_windows_slice(file_slice, &mut sink);
                    } else {
                        let _ = active_searcher.search_slice(file_slice, &mut sink);
                    }
                }
                let file_elapsed = file_started.map_or(0, |t| t.elapsed().as_nanos() as u64);

                let hit_opt = sink.take_hit(|| make_display_path(&f.rel_path), via_label);
                if let Some(hit) = hit_opt {
                    let msg = build_hit_msg(&args_w, line_fmt, quiet, hit, file_elapsed);
                    if tx_w.send(Some(msg)).is_err() {
                        quit.store(true, Ordering::Relaxed);
                        break;
                    }
                    if quiet {
                        quit.store(true, Ordering::Relaxed);
                        break;
                    }
                } else if args_w.files_without_match
                    && tx_w
                        .send(Some(Msg::Listed(make_display_path(&f.rel_path))))
                        .is_err()
                {
                    quit.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    };

    // Run inline on the coordinator thread for small workloads to avoid thread-spawn overhead.
    let any = if run_inline {
        run_worker(
            Arc::clone(&pack_storage),
            Arc::clone(&manifest),
            Arc::clone(&shared_files),
            Arc::clone(&next_idx),
            Arc::clone(&quit_flag),
            tx,
            args.clone(),
            display_base,
            Arc::clone(registry),
            Arc::clone(&ctx),
            Arc::clone(&dirty_map),
            json_projection,
            ndjson_prefilter,
            magic_tf,
        );
        print_messages(
            rx,
            out_ref,
            args,
            replace_re.as_ref(),
            multi,
            lines,
            context,
            heading,
            quiet,
        )
    } else {
        std::thread::scope(|s| {
            let printer = s.spawn({
                let args = args.clone();
                move || {
                    print_messages(
                        rx,
                        out_ref,
                        &args,
                        replace_re.as_ref(),
                        multi,
                        lines,
                        context,
                        heading,
                        quiet,
                    )
                }
            });

            let mut workers = Vec::with_capacity(num_threads);
            for _ in 0..num_threads {
                let storage = Arc::clone(&pack_storage);
                let manifest_w = Arc::clone(&manifest);
                let files = Arc::clone(&shared_files);
                let next = Arc::clone(&next_idx);
                let quit = Arc::clone(&quit_flag);
                let tx_w = tx.clone();
                let args_w = args.clone();
                let base_opt = display_base.clone();
                let reg_w = Arc::clone(registry);
                let ctx_w = Arc::clone(&ctx);
                let dirty_w = Arc::clone(&dirty_map);
                let json_proj_w = json_projection.clone();
                let ndjson_pf_w = ndjson_prefilter.clone();
                let magic_tf_c = magic_tf.clone();
                let run_ref = &run_worker;
                workers.push(s.spawn(move || {
                    run_ref(
                        storage,
                        manifest_w,
                        files,
                        next,
                        quit,
                        tx_w,
                        args_w,
                        base_opt,
                        reg_w,
                        ctx_w,
                        dirty_w,
                        json_proj_w,
                        ndjson_pf_w,
                        magic_tf_c,
                    )
                }));
            }

            if !empty_files.is_empty() && !quit_flag.load(Ordering::Relaxed) {
                let mut sink = HitSink::new(args, HitSink::build_byte(args));
                let mut searcher = make_searcher(args);
                let make_display_path =
                    |rel_path: &str| format_display_path(display_base.as_deref(), rel_path);
                for kr in &empty_files {
                    if quit_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let f = &manifest.files[kr.idx as usize];
                    if let Some(ref tf) = magic_tf
                        && tf.classify_verdict(Path::new(&f.rel_path)).is_none()
                        && !tf.accepts_with_bytes(Path::new(&f.rel_path), &[])
                    {
                        continue;
                    }
                    let rel = slash_path(&f.rel_path);
                    if ctx.wants_filter() && !ctx.passes(&rgx_core::filter::file_facts(&rel, "raw"))
                    {
                        continue;
                    }
                    sink.reset();
                    let file_started = args.json.then(std::time::Instant::now);
                    let _ = searcher.search_slice(&[], &mut sink);
                    let file_elapsed = file_started.map_or(0, |t| t.elapsed().as_nanos() as u64);
                    if let Some(hit) = sink.take_hit(|| make_display_path(&f.rel_path), "raw") {
                        let msg = build_hit_msg(args, line_fmt, quiet, hit, file_elapsed);
                        if tx.send(Some(msg)).is_err() || quiet {
                            quit_flag.store(true, Ordering::Relaxed);
                            break;
                        }
                    } else if args.files_without_match
                        && tx
                            .send(Some(Msg::Listed(make_display_path(&f.rel_path))))
                            .is_err()
                    {
                        quit_flag.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }

            for w in workers {
                let _ = w.join();
            }
            drop(tx);
            printer.join().unwrap()
        })
    };

    buffered.flush()?;
    if std::env::var_os("RGX_NGRAM_STATS").is_some() {
        eprintln!(
            "rgx-ngram: pruned {} of {} files before search",
            ngram_pruned, ngram_total
        );
    }
    let t_work_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
    if args.stats {
        let t_in = t_manifest_ms + t_filter_ms + t_map_ms + t_work_ms;
        // Format parsed by `scripts/tv-matrix.sh` -- keep fields in sync.
        eprintln!(
            "rgx-tv: in-process {:.1} ms = manifest {:.1} + filter {:.1} + map {:.1} + work {:.1} + teardown {:.1}",
            t_in, t_manifest_ms, t_filter_ms, t_map_ms, t_work_ms, 0.0,
        );
    }
    Ok(any)
}

/// Search a single extracted unit slice in `run_tv_query` and push any hit
/// onto `tx_w`, setting `any_hit` / `stop` as appropriate.
#[allow(clippy::too_many_arguments)]
pub(crate) fn search_tv_unit(
    unit_searcher: &mut CompatSearcher,
    sink: &mut HitSink,
    args_w: &Args,
    tx_w: &mpsc::Sender<Option<Msg>>,
    make_display_path: &dyn Fn(&str) -> String,
    unit_path: &str,
    via: &'static str,
    bytes: &[u8],
    quiet: bool,
    line_fmt: LineFmt,
    any_hit: &mut bool,
    stop: &mut bool,
) {
    sink.reset();
    let unit_started = args_w.json.then(std::time::Instant::now);
    if unit_searcher.search_slice(bytes, sink).is_err() {
        return;
    }
    let unit_elapsed = unit_started.map_or(0, |t| t.elapsed().as_nanos() as u64);
    if let Some(hit) = sink.take_hit(|| make_display_path(unit_path), via) {
        *any_hit = true;
        let msg = build_hit_msg(args_w, line_fmt, quiet, hit, unit_elapsed);
        if tx_w.send(Some(msg)).is_err() || quiet {
            *stop = true;
        }
    }
}

/// Returns the single target directory eligible for a `--tv-build` hint on
/// interactive stderr, or `None` when the invocation should stay silent.
pub(crate) fn tv_hint_eligible(
    args: &Args,
    stderr_is_tty: bool,
    real_paths: &[String],
) -> Option<String> {
    if !stderr_is_tty
        || std::env::var_os("RGX_NO_HINTS").is_some()
        || args.quiet
        || args.json
        || args.list_files
        || args.files_with_matches
        || args.files_without_match
        || args.tv
        || args.tv_store.is_some()
        || args.engine.is_some()
        || real_paths.len() != 1
    {
        return None;
    }
    if !args.types.is_empty()
        || args.max_filesize != "1G"
        || args.chunk.is_some()
        || args.max_depth.is_some()
        || args.no_hidden
        || args.no_ignore
        || args.filter.is_some()
    {
        return None;
    }
    let root = Path::new(&real_paths[0]);
    if !root.is_dir() || root.join(".rgx-tv").join("manifest.tvm").exists() {
        return None;
    }
    Some(real_paths[0].clone())
}

/// Formats a single-line `--tv-build` tip when direct search spent significant
/// wall time decoding structured files through adapters.
pub(crate) fn format_tv_hint(
    target: &str,
    wall_ms: u64,
    adapter_files: usize,
    adapter_ms: u64,
    by_adapter: &[(&str, u64)],
) -> Option<String> {
    if wall_ms < 800 || adapter_files == 0 || adapter_ms < 400 {
        return None;
    }
    let mut ranked: Vec<(&str, u64)> = by_adapter
        .iter()
        .copied()
        .filter(|(name, _)| !name.is_empty())
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let top: Vec<&str> = ranked.into_iter().take(3).map(|(n, _)| n).collect();
    let formats = if top.is_empty() {
        "structured".to_string()
    } else {
        top.join(", ")
    };
    Some(format!(
        "rgx: tip: {:.2}s decoding {} structured file(s) ({formats}); for repeated searches here, run: rgx --tv-build {}",
        wall_ms as f64 / 1000.0,
        adapter_files,
        target,
    ))
}

/// Print what a store write did, in the shape each one reports it.
pub(crate) fn report_store(
    action: rgx_core::tv_runtime::StoreAction,
    b: &rgx_core::tv_runtime::BuildStats,
    u: Option<&rgx_core::tv_runtime::UpdateStats>,
) {
    match (action, u) {
        (rgx_core::tv_runtime::StoreAction::Updated, Some(u)) => eprintln!(
            "rgx-tv: updated: {} added, {} modified, {} deleted, {} packs written ({} bytes) in {:.2}ms (generation {})",
            u.files_added,
            u.files_modified,
            u.files_deleted,
            u.new_packs_written,
            u.new_bytes_written,
            u.elapsed_ms,
            u.new_generation
        ),
        _ => eprintln!(
            "rgx-tv: built {} packs with {} files ({} bytes) in {:.2}ms",
            b.total_packs, b.total_files, b.total_bytes_ingested, b.elapsed_ms
        ),
    }
}

/// Rejects removed `--tv-verify` invocations with an actionable diagnostic.
pub(crate) fn verify_and_report(_store_dir: &Path, _pattern: &str, _args: &Args) -> Result<()> {
    rgx_core::bail!(
        "--tv-verify is gone: the in-house engine is the only path, and there is no \
         second engine to compare against. Run a normal query on the store instead."
    )
}
