// SPDX-License-Identifier: Apache-2.0

use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};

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
    FileHit, HitSink, LineFmt, Msg, color_resolved, json_msg, print_messages, slash_path, text_msg,
};

/// The extraction context, hashed: what the adapter pipeline is and how it
/// will run, which is what decides the units a stored rollup signature had
/// to cover.
///
/// FNV-1a over 64 bits, not SHA-256: this value is compared for equality,
/// never preimage-resisted, and it is folded at query start next to a
/// pattern compile. What it folds, in order -- a format tag, the manifest
/// version (a signature-layout change retires every fingerprint with it),
/// the `Ctx` the pipeline recurses under, the archive producers' member
/// budget (`RGX_MAX_MEMBERS`/`RGX_MAX_MEMBER_BYTES` move the units without
/// moving the `Ctx`), the active adapter policy (`RGX_ADAPTER_VIEW` adds or
/// removes renderings from the haystack), and the adapter chain in
/// registration order: each adapter's name, its declared extraction version
/// (or `u64::MAX` for one whose output is not a function of the input bytes
/// -- an external tool, whose binary version this cannot see), whether it
/// is available here at all, and the extensions it claims, extras included.
/// Two runs that fold equal values produce the same units for the same
/// bytes; where they could still differ -- a soffice that changed on PATH
/// between build and query -- the fingerprint's boundary is that tool, and
/// the rollup is trusted only as far as the fold goes.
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
    // The filter is part of what the pipeline produced: the units it kept
    // are the ones the signature covers, so a signature that ignored it
    // would let one filter's units answer another filter's question.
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

/// The extraction hook both build paths sign rollups through: every text
/// and `[rgx: ...]` note `process` hands a search for these bytes when the
/// adapter pipeline answers for the file, and `None` when it leaves the
/// file raw (the query side then searches the file's own bytes, which the
/// base signature already covers). One closure answers both the storage
/// question and the signing question so the two cannot drift apart, and
/// both build paths construct it over the same registry and `Ctx` the
/// fingerprint names.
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

/// One dirty owner's extracted units, keyed by the member record names the
/// build wrote for them.
pub(crate) type OwnerUnits = Arc<std::collections::HashMap<String, Arc<Vec<u8>>>>;

/// The units one owner container extracts to now, keyed by the member
/// record names a `--tv-pre-extract` build wrote for them. `member_rel` is
/// the naming rule and is used at both ends, so the keys agree by
/// construction. This is the dirty-file overlay's read side for member
/// records: their bytes live in the pack as of the build, and when the
/// container has moved only its current extraction answers for them.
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
        // Same three as the direct walker so globs, hidden rules, and `--max-depth`
        // ingest the exact same corpus the direct path sees.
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
    report_store(act, &b, u.as_ref());
    Ok(())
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

/// Executes a search query over a pack store.
pub(crate) fn run_tv_query(
    args: &Args,
    store_dir: &Path,
    registry: &Arc<Registry>,
    preloaded: Option<detector::PreloadedStore>,
    out: &mut (dyn std::io::Write + Send),
) -> Result<bool> {
    let t_stage = std::time::Instant::now();
    let (manifest, preloaded_stale) = match preloaded {
        Some(p) => (p.manifest, p.stale),
        None => (
            rgx_core::tv_runtime::format::load_manifest(store_dir).map_err(|e| {
                rgx_core::anyhow!(
                    "failed to load pack store at '{}': {}",
                    store_dir.display(),
                    e
                )
            })?,
            None,
        ),
    };

    // The store answers the corpus as of its build. When the filesystem has
    // moved since, the changed files are re-read off disk and answered from
    // the bytes there -- the dirty-file overlay -- so drift costs reads and
    // never correctness. Say so aloud anyway: `--tv` is the user's trade to
    // make, and a trade is honoured and warned, never silent. A file added
    // since the build is the boundary neither this nor the detector's
    // freshness gate sees without the walk the store exists to avoid.
    let (fresh_checked, fresh_stale) = if args.tv_assume_fresh {
        // The caller's word, and nothing is guessed behind it: no walk means
        // no dirty overlay, which is exactly what "assumed fresh" asserts.
        // What it buys is the walk itself -- 20,000 `stat` calls and about
        // 40 ms of every query on a store this size
        // (`benchmark/ladder-findings.md` 25).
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
    // The overlay's bytes, read once on this thread and shared read-only
    // with the workers. Keyed by the record's own rel_path, which is the
    // one name both sides carry.
    let mut dirty_files: std::collections::HashMap<String, Arc<Vec<u8>>> =
        std::collections::HashMap::new();
    let root_dir = std::path::PathBuf::from(&manifest.root_path);
    let live_names: Option<std::collections::HashSet<String>> =
        (!dirty_idx.is_empty()).then(|| {
            manifest
                .files
                .iter()
                .filter(|f| !f.is_deleted)
                .map(|f| f.rel_path.clone())
                .collect()
        });
    // One lazy extraction per dirty owner, shared by its member records.
    let mut owner_units: std::collections::HashMap<String, OwnerUnits> =
        std::collections::HashMap::new();

    // Glob filter
    let overrides = build_walk_overrides(args, false)?;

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
    let mut kept: Vec<_> = Vec::new();

    // The adapter pipeline a pack query used to be unable to run. The store
    // holds the corpus verbatim, so the slice a worker searches *is* the file
    // the direct path would have read -- which means `process` can run on it
    // and produce the same units from the same bytes, and a pack answer and
    // a direct answer agree by construction rather than by coordination.
    // The extension check is a string comparison against an in-memory index
    // and is paid per file; the pipeline itself only runs on a claim.
    // The extraction context: what the adapter pipeline runs under, and
    // one input of the fingerprint the rollups were signed under. Built
    // before the kept loop because the dirty-file overlay extracts a
    // changed container's units through the same pipeline the workers use.
    let ctx = Arc::new(rgx_core::Ctx {
        max_depth: args.max_adapter_depth,
        max_members: MAX_ARCHIVE_MEMBERS,
        max_file_size: parse_size(&args.max_filesize)? as usize,
        filter: filter_of(args)?,
        facts_sink: None,
    });
    // The query's declared `-E` encoding, asked once. It decides two things
    // below: whether the binary bit the manifest carries describes the bytes
    // the query will search (it does not, under a decode), and whether the
    // n-gram filter may run at all.
    let forced = forced_bom_of(args);

    for (idx, mut f) in manifest.files.into_iter().enumerate() {
        if f.is_deleted {
            continue;
        }
        // The dirty-file overlay's read side: a record the filesystem
        // disagrees with is re-read here and searched from these bytes
        // instead of its pack slice, so the answer covers the corpus as it
        // is now. A file gone from disk contributes nothing, exactly as the
        // direct walk would never have seen it. `is_empty` and `is_binary`
        // are re-derived over the current bytes with the same rules the
        // build applies (`encoding::is_binary`), so a changed file is
        // classified exactly as a rebuild would classify it -- the record's
        // build-time verdicts describe bytes that no longer exist.
        if dirty_idx.contains(&idx) {
            match std::fs::read(root_dir.join(&f.rel_path)) {
                Ok(bytes) => {
                    f.is_empty = bytes.is_empty();
                    f.is_binary = rgx_core::encoding::is_binary(&bytes);
                    dirty_files.insert(f.rel_path.clone(), Arc::new(bytes));
                }
                Err(_) => {
                    // A member record's name is no path on disk: it hangs
                    // off its owner container, and its answer is the unit
                    // the owner's CURRENT bytes extract to. The owner is
                    // extracted once per query and every dirty member of
                    // it finds its bytes here; a unit the fresh extraction
                    // no longer produces contributes nothing, exactly as a
                    // rebuild would drop the record. The downstream search
                    // is the one the pack slice would have gone through --
                    // only the bytes' origin differs.
                    let Some(owner) = rgx_core::tv_runtime::owner_rel(&root_dir, &f.rel_path)
                    else {
                        continue;
                    };
                    if live_names
                        .as_ref()
                        .is_some_and(|names| names.contains(&owner))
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
                            f.is_empty = bytes.is_empty();
                            f.is_binary = rgx_core::encoding::is_binary(bytes);
                            dirty_files.insert(f.rel_path.clone(), Arc::clone(bytes));
                        }
                        None => continue,
                    }
                }
            }
        }
        // A binary file is not searched *raw* -- but an adapter may turn it
        // into text, and the direct path searches exactly that text, so a
        // blanket skip here took every `.gz`, `.docx` and PDF out of a pack
        // answer while the direct path still had them. Binary is a property
        // of the raw bytes; the raw branch below skips on it, the adapter
        // branch does not.
        //
        // Under a declared `-E` encoding the bit is about the WRONG bytes:
        // it was decided on the raw content at build time and the query
        // searches the decoded text (NUL-dense UTF-16 is text after the
        // decode). The raw branch asks the decoded view instead, exactly as
        // the direct path's `binary_cut` does, so nothing is dropped here
        // on a stale verdict.
        if !args.text && f.is_binary && forced.is_none() {
            let claimed = registry.may_claim_for_path(&f.rel_path);
            if !claimed {
                continue;
            }
        }
        if !args.glob.is_empty() {
            let match_res = overrides.matched(Path::new(&f.rel_path), false);
            if match_res.is_ignore() {
                continue;
            }
        }
        kept.push(f);
    }

    // `--sort path` is the walker's job on the direct path and the record
    // list's job here: the manifest is in ingest order, which is neither
    // path order nor obliged to match the walk's order. The key is the
    // walker's `ordered()` key -- byte-wise rel_path -- and `--sortr`
    // reverses it. Without the flag the manifest order stands, which is
    // what the store has always answered in.
    if args.sort.is_some() {
        kept.sort_by(|a, b| {
            let ord = slash_path(&a.rel_path).cmp(&slash_path(&b.rel_path));
            if args.sort_reversed {
                ord.reverse()
            } else {
                ord
            }
        });
    }

    // The direct path's rule, the same question asked the same way: a
    // search over a directory (or over the implicit one, when no path was
    // typed) prints every hit with its path; a single named file does not.
    // The store's own file count is NOT the question -- a corpus the binary
    // rule thinned to one file is still a directory search, and printing
    // that one hit bare gave two answers to one question.
    let multi = !args.no_filename
        && (args.paths.len() > 1
            || args.paths.is_empty()
            || args.paths.iter().any(|p| std::path::Path::new(p).is_dir()));
    // `--heading` is meaningful only when multiple files are in play. If
    // the user picked `None` on the CLI, fall back to ripgrep's default:
    // group matches under a single path header when stdout is a TTY, and
    // prefix every line otherwise. The TTY check is cheap and bounded
    // to a single fcntl/ioctl call.
    let heading = args
        .heading
        .unwrap_or_else(|| std::io::stdout().is_terminal());

    // `--files` short-circuit: the manifest already carries the file paths
    // the list mode prints, so mmapping the packs to answer a question the
    // manifest already answered is ~30 ms of open/pt/vm-flags paid to no
    // purpose. Compiling the matcher is skipped for the same reason -- list
    // mode is pattern-free by definition. The `Ctx` is built above, where
    // the dirty-file overlay's extraction can reach it too.
    if args.list_files && !ctx.wants_filter() {
        let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
        // `-0` / `--null` makes the list machine-readable for xargs;
        // the default newline is what humans and existing scripts
        // expect.
        let sep = if args.null_data { "\0" } else { "\n" };
        for f in kept.iter() {
            let disp = format_display_path(display_base.as_deref(), &f.rel_path);
            write!(buffered, "{disp}{sep}").ok();
        }
        buffered.flush()?;
        return Ok(!kept.is_empty());
    }

    if args.list_files {
        let mut needed_packs = std::collections::HashSet::new();
        for f in &kept {
            if !dirty_files.contains_key(&f.rel_path) && !f.is_pre_extracted {
                needed_packs.insert(f.pack_id);
            }
        }
        let pack_storage_map = map_packs_for(store_dir, &manifest.packs, Some(&needed_packs))?;

        let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
        let sep = if args.null_data { "\0" } else { "\n" };
        let mut listed_any = false;
        let mut founds = Vec::new();
        for f in &kept {
            let rel = slash_path(&f.rel_path);
            let display_path = format_display_path(display_base.as_deref(), &rel);
            let clean_pre = f.is_pre_extracted && !dirty_files.contains_key(&f.rel_path);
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
            let file_slice: &[u8] = match dirty_files.get(&f.rel_path) {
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
            };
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
    let (mut active_files, mut empty_files): (Vec<_>, Vec<_>) = (Vec::new(), Vec::new());
    for f in kept {
        if f.is_empty && !keep_sorted {
            empty_files.push(f);
        } else {
            active_files.push(f);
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

    let query_fp_cell = std::sync::OnceLock::<u64>::new();
    let manifest_fp = manifest.extract_fp;

    let ngram_q: Option<Arc<[rgx_core::ngram::NgramSig512]>> = if !args.invert_match
        && !args.files_without_match
        && forced.is_none()
        && !rgx_core::ablate_ngram()
    {
        byte_pattern(args).as_deref().and_then(|pat| {
            let ci = args.ignore_case || (args.smart_case && !pat.chars().any(char::is_uppercase));
            rgx_core::ngram::query_sigs512(pat, ci).map(Arc::from)
        })
    } else {
        None
    };
    let ngram_total = active_files.len();
    let mut ngram_pruned = 0usize;
    let mut needed_packs = std::collections::HashSet::new();
    if let Some(ref qs) = ngram_q {
        active_files.retain(|f| {
            if f.is_empty {
                return true;
            }
            if dirty_files.contains_key(&f.rel_path) {
                return true;
            }
            let clean_pre = f.is_pre_extracted;
            let covered = if clean_pre {
                true
            } else {
                let claimed = registry.may_claim_for_path(&f.rel_path);
                let fp_ok = if claimed && f.sig_covers_adapter {
                    *query_fp_cell.get_or_init(|| extract_fingerprint(&ctx, registry))
                        == manifest_fp
                } else {
                    false
                };
                rgx_core::ngram::covered_pipeline_units(claimed, f.sig_covers_adapter, fp_ok)
            };
            if rgx_core::ngram::may_reject_any(&f.ngram, covered, qs) {
                ngram_pruned += 1;
                false
            } else {
                needed_packs.insert(f.pack_id);
                true
            }
        });
    } else {
        for f in &active_files {
            if !f.is_empty && !dirty_files.contains_key(&f.rel_path) {
                needed_packs.insert(f.pack_id);
            }
        }
    }

    let pack_storage_map = map_packs_for(store_dir, &manifest.packs, Some(&needed_packs))?;
    let pack_storage = Arc::new(pack_storage_map);

    let t_map_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
    let t_stage = std::time::Instant::now();
    let (tx, rx) = mpsc::channel::<Option<Msg>>();
    let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
    let out_ref = &mut buffered;

    let any = std::thread::scope(|s| {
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

        let quit_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let num_threads = if args.sort.is_some() {
            1
        } else {
            args.threads
                .unwrap_or_else(rgx_core::tv_runtime::default_threads)
                .max(1)
        };

        let shared_files = Arc::new(active_files);
        let dirty_map = Arc::new(dirty_files);
        let next_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let chunk_size = if shared_files.is_empty() {
            64
        } else {
            (shared_files.len() / (num_threads * 4)).clamp(16, 512)
        };

        let mut workers = Vec::new();
        let line_fmt = LineFmt {
            multi,
            lines,
            context,
            heading,
            color: color_resolved(args.color.as_deref()),
            column: args.column,
            max_columns: args.max_columns,
        };

        for _ in 0..num_threads {
            let storage = Arc::clone(&pack_storage);
            let files = Arc::clone(&shared_files);
            let next = Arc::clone(&next_idx);
            let quit = Arc::clone(&quit_flag);
            let tx_w = tx.clone();
            let args_w = args.clone();
            let base_opt = display_base.clone();
            let reg_w = Arc::clone(registry);
            let ctx_w = Arc::clone(&ctx);
            let dirty_w = Arc::clone(&dirty_map);

            let worker = s.spawn(move || {
                let mut searcher = make_searcher(&args_w);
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
                let make_display_path =
                    |rel_path: &str| format_display_path(base_opt.as_deref(), rel_path);

                loop {
                    if quit.load(Ordering::Relaxed) {
                        break;
                    }
                    let start = next.fetch_add(chunk_size, Ordering::Relaxed);
                    if start >= files.len() {
                        break;
                    }
                    let end = (start + chunk_size).min(files.len());

                    for f in &files[start..end] {
                        if quit.load(Ordering::Relaxed) {
                            break;
                        }
                        if f.is_empty {
                            let rel = slash_path(&f.rel_path);
                            if ctx_w.wants_filter()
                                && !ctx_w.passes(&rgx_core::filter::file_facts(&rel, "raw"))
                            {
                                continue;
                            }
                            sink.reset();
                            sink.binary = false;
                            let file_started = args_w.json.then(std::time::Instant::now);
                            let _ = searcher.search_slice(&[], &mut sink);
                            let file_elapsed =
                                file_started.map_or(0, |t| t.elapsed().as_nanos() as u64);
                            if let Some(hit) =
                                sink.take_hit(|| make_display_path(&f.rel_path), "raw")
                            {
                                let msg =
                                    build_hit_msg(&args_w, line_fmt, quiet, hit, file_elapsed);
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

                        // A file an adapter claims is answered by the pipeline on this
                        // slice — the same `process` the direct path
                        // runs on the same bytes. A total bail falls
                        // through to the raw search below rather than
                        // being treated as an answer (direct path's
                        // rule too). `slash_path` because the manifest
                        // stores the platform's separator and the
                        // adapters name members off this string:
                        // `strip_suffix` takes a basename by splitting
                        // on '/', so a backslashed path would name the
                        // member after the whole path. The direct path
                        // does the same conversion before `process`.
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
                        if reg_w.may_claim_for_path(&rel) {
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
                                // `--files-without-match` lists the files that
                                // produced nothing, and a claimed file is
                                // answered here: it never falls through to the
                                // raw branch's own `Listed`. A file whose units
                                // all missed has to be listed here or it
                                // vanishes from the answer while the direct
                                // path lists it. A hit the printer suppressed
                                // (`any_hit`) is still a hit -- rg does not
                                // list a file it never looked at as text.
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
                            // `passthrough`: the adapters declined and the units `process`
                            // copied are the input bytes, so the raw
                            // search below is both the honest and the
                            // cheaper answer — unless the file is binary,
                            // in which case it reached this branch only
                            // because an adapter might have claimed it,
                            // none did, and there is nothing left to
                            // search.
                            // Under `-E` the decoded view decides
                            // binary-ness, and the raw branch below asks it
                            // of the decoded head; dropping here on the
                            // manifest's raw-bytes verdict would repeat the
                            // skip this branch exists to avoid.
                            if passthrough && !args_w.text && f.is_binary && forced_w.is_none() {
                                continue;
                            }
                        }

                        // The binary rule for the raw slice. Without a
                        // declared encoding the manifest's `is_binary` is
                        // the answer -- the same rule, marks and all, over
                        // the whole file at build time. Under `-E` the
                        // searcher decodes first, so the question is asked
                        // here of the decoded head: the same question
                        // `binary_cut` asks on the direct path, and a walked
                        // file that is binary is dropped whole, as there.
                        let is_bin = match forced_w {
                            Some(bom) => {
                                binary_cut(&file_slice[..SNIFF.min(file_slice.len())], Some(bom))
                                    .is_some()
                            }
                            None => f.is_binary,
                        };
                        if is_bin && !args_w.text {
                            continue;
                        }
                        if ctx_w.wants_filter()
                            && !ctx_w.passes(&rgx_core::filter::file_facts(&rel, "raw"))
                        {
                            continue;
                        }
                        // As above: the submatch regex, not `None`, or the
                        // pack engine's raw records answer without columns.
                        sink.reset();
                        sink.binary = is_bin;

                        let file_started = args_w.json.then(std::time::Instant::now);
                        let _ = searcher.search_slice(file_slice, &mut sink);
                        let file_elapsed =
                            file_started.map_or(0, |t| t.elapsed().as_nanos() as u64);

                        // `"raw"`: no adapter produced the bytes. The
                        // storage engine is `--explain-engine`'s to say;
                        // a JSON reader comparing a pack answer with a
                        // direct one should see the same object.
                        let hit_opt = sink.take_hit(|| make_display_path(&f.rel_path), "raw");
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
            });
            workers.push(worker);
        }

        if !empty_files.is_empty() && !quit_flag.load(Ordering::Relaxed) {
            let mut sink = HitSink::new(args, HitSink::build_byte(args));
            let mut searcher = make_searcher(args);
            let make_display_path =
                |rel_path: &str| format_display_path(display_base.as_deref(), rel_path);
            for f in &empty_files {
                if quit_flag.load(Ordering::Relaxed) {
                    break;
                }
                let rel = slash_path(&f.rel_path);
                if ctx.wants_filter() && !ctx.passes(&rgx_core::filter::file_facts(&rel, "raw")) {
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
    });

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
        // Same shape as the legacy `rgx-tv --stats` (crates/rgx-core/src/bin/
        // rgx-tv.rs print_stages): one line, five fields plus teardown, on
        // stderr so it never joins the answer. `scripts/tv-matrix.sh` parses
        // this exact line -- change both together. These are `Instant`
        // readings inside the process, so they cannot decide a single-shot
        // question, which is what the harness says about them too.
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

/// `--tv-verify` was a pack-store side-by-side measurement of the
/// in-house and `grep-regex` engines. The grep crates are gone and
/// the in-house engine is the only path, so the comparison has
/// nothing on the other side. The flag is kept as an error rather
/// than deleted so an old script that names it learns from the
/// diagnostic, the same way `--engine grep` and `--engine both`
/// route to the in-house engine with a warning.
pub(crate) fn verify_and_report(_store_dir: &Path, _pattern: &str, _args: &Args) -> Result<()> {
    rgx_core::bail!(
        "--tv-verify is gone: the in-house engine is the only path, and there is no \
         second engine to compare against. Run a normal query on the store instead."
    )
}
