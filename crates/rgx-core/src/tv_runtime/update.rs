// SPDX-License-Identifier: AGPL-3.0-only

//! Incremental update and generation publishing engine for rgx-tv.
//!
//! Compares the live filesystem state against the stored generation, appending
//! modified/added files into new packs and publishing an updated generation atomically.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Instant, UNIX_EPOCH};

use crate::compress::crc32::crc32;

use super::builder::BuildConfig;
use super::format::{FileRecord, Manifest, PackHeader, PackRecord};

/// Statistics reported after an incremental update.
#[derive(Debug, Clone)]
pub struct UpdateStats {
    pub files_added: usize,
    pub files_modified: usize,
    pub files_deleted: usize,
    pub new_packs_written: usize,
    pub new_bytes_written: u64,
    pub new_generation: u64,
    pub elapsed_ms: f64,
}

/// Incrementally updates `store_dir` against `root_dir` without pre-extraction or adapter signing.
pub fn update_store(
    root_dir: &Path,
    store_dir: &Path,
    config: &BuildConfig,
) -> io::Result<UpdateStats> {
    update_store_with(root_dir, store_dir, config, None, None, 0)
}

/// Incrementally updates `store_dir` against `root_dir`, verifying `corpus` and `extract_fp`
/// consistency before appending modified/added files and tombstoning removed ones.
pub fn update_store_with(
    root_dir: &Path,
    store_dir: &Path,
    config: &BuildConfig,
    extractor: Option<&super::builder::PreExtractor>,
    signer: Option<&super::builder::UnitSigner>,
    extract_fp: u64,
) -> io::Result<UpdateStats> {
    let _ = seal_hot_tail(store_dir)?;
    let t0 = Instant::now();

    let mut manifest = super::format::load_manifest(store_dir)?;
    let prev_subsigs = super::subsig::capture_reusable_subsigs(store_dir, &manifest);
    let canon_root = root_dir.canonicalize()?;
    let canon_store = store_dir.canonicalize()?;

    let want = config.fingerprint();
    if manifest.corpus != want {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rgx-tv update: this store was built with a different file selection \
                 (store corpus {:#018x}, this invocation {:#018x}). An update must walk \
                 the same tree the build walked; pass the same --hidden/--no-ignore/\
                 --max-depth/-g/--follow, or rebuild the store from scratch.",
                manifest.corpus, want
            ),
        ));
    }

    if signer.is_some() && manifest.extract_fp != 0 && manifest.extract_fp != extract_fp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rgx-tv update: this store's signatures were rolled up under a different \
                 extraction context (store extract_fp {:#018x}, this invocation {:#018x}). \
                 An update re-signs only the files that changed, so the unchanged ones would \
                 keep rollups this head no longer describes; pass the same \
                 --max-filesize/--max-adapter-depth and member-budget environment, or \
                 rebuild the store from scratch.",
                manifest.extract_fp, extract_fp
            ),
        ));
    }
    if signer.is_some() {
        manifest.extract_fp = extract_fp;
    }

    // Index live records by exact path and container prefixes so pre-extracted
    // members stay tied to their owning source file.
    let mut owned: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in manifest.files.iter().enumerate() {
        if f.is_deleted {
            continue;
        }
        owned.entry(f.rel_path.clone()).or_default().push(i);
        for (p, _) in f.rel_path.match_indices(super::builder::MEMBER_SEPARATORS) {
            owned
                .entry(f.rel_path[..p].to_string())
                .or_default()
                .push(i);
        }
    }

    let mut seen_paths: HashSet<String> = HashSet::new();

    let walker = super::builder::walk_root(&canon_root, &canon_store, config)?;

    let mut next_pack_id = manifest.packs.iter().map(|p| p.pack_id).max().unwrap_or(0) + 1;

    let mut new_pack_files: Vec<FileRecord> = Vec::new();
    let mut new_pack_payload: Vec<u8> = Vec::new();

    let mut files_added = 0usize;
    let mut files_modified = 0usize;
    let mut files_deleted = 0usize;
    let mut new_bytes = 0u64;
    let mut file_id_counter = manifest.files.iter().map(|f| f.file_id).max().unwrap_or(0) + 1;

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

    for result in walker {
        let entry = match result {
            Ok(e) => e,
            Err(_) => continue,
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

        seen_paths.insert(rel_path.clone());
        let old: Vec<usize> = owned.get(&rel_path).cloned().unwrap_or_default();

        let mut unchanged = false;
        let mut has_exact = false;
        let mut all_mtime = true;
        for &i in &old {
            let r = &manifest.files[i];
            if r.rel_path == rel_path && !r.is_pre_extracted {
                has_exact = true;
                if r.length == file_len
                    && r.mtime_secs == mtime_secs
                    && r.mtime_nanos == mtime_nanos
                {
                    unchanged = true;
                }
            }
            if r.mtime_secs != mtime_secs || r.mtime_nanos != mtime_nanos {
                all_mtime = false;
            }
        }
        // Pre-extracted records store extracted length rather than disk size, so validate by `mtime`.
        if !has_exact && !old.is_empty() && all_mtime {
            unchanged = true;
        }

        if unchanged {
            continue;
        }
        for &i in &old {
            manifest.files[i].is_deleted = true;
        }
        if old.is_empty() {
            files_added += 1;
        } else {
            files_modified += 1;
        }

        if file_len == 0 {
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
                sig_covers_adapter: false,
                is_pre_extracted: false,
                ngram: [0; 8],
            });
            file_id_counter += 1;
            continue;
        }

        let content = match fs::read(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let file_crc = crc32(&content);
        let is_binary = crate::encoding::is_binary(&content);
        let members = extractor.and_then(|ext| ext(&rel_path, &content));
        let mut placed = false;
        if let Some(members) = members
            && super::builder::pre_extract_within_budget(file_len, &members, config)
        {
            for (member_name, member_bytes) in members {
                if member_bytes.is_empty() {
                    continue;
                }
                let m_len = member_bytes.len() as u64;
                let m_crc = crc32(&member_bytes);
                let m_binary = crate::encoding::is_binary(&member_bytes);
                let m_rel = super::builder::member_rel(&rel_path, &member_name);
                if !new_pack_payload.is_empty()
                    && (new_pack_payload.len() as u64 + m_len > config.target_pack_size)
                {
                    flush_pack(
                        next_pack_id,
                        &mut new_pack_payload,
                        &mut new_pack_files,
                        &mut manifest,
                        store_dir,
                    )?;
                    next_pack_id += 1;
                }
                let offset = new_pack_payload.len() as u64;
                new_pack_payload.extend_from_slice(&member_bytes);
                let m_ngram = crate::ngram::build_stored_sig512(&member_bytes).into_words();
                new_pack_files.push(FileRecord {
                    file_id: file_id_counter,
                    rel_path: m_rel,
                    pack_id: next_pack_id,
                    offset,
                    length: m_len,
                    mtime_secs,
                    mtime_nanos,
                    crc32: m_crc,
                    is_empty: false,
                    is_deleted: false,
                    is_binary: m_binary,
                    sig_covers_adapter: true,
                    is_pre_extracted: true,
                    ngram: m_ngram,
                });
                file_id_counter += 1;
                new_bytes += m_len;
                if m_len >= config.target_pack_size {
                    flush_pack(
                        next_pack_id,
                        &mut new_pack_payload,
                        &mut new_pack_files,
                        &mut manifest,
                        store_dir,
                    )?;
                    next_pack_id += 1;
                }
            }
            placed = true;
        }

        if !placed {
            if !new_pack_payload.is_empty()
                && (new_pack_payload.len() as u64 + file_len > config.target_pack_size)
            {
                flush_pack(
                    next_pack_id,
                    &mut new_pack_payload,
                    &mut new_pack_files,
                    &mut manifest,
                    store_dir,
                )?;
                next_pack_id += 1;
            }

            let offset = new_pack_payload.len() as u64;
            new_pack_payload.extend_from_slice(&content);

            let (ngram, rollup) = super::builder::record_sig(signer, &rel_path, &content);
            new_pack_files.push(FileRecord {
                file_id: file_id_counter,
                rel_path,
                pack_id: next_pack_id,
                offset,
                length: file_len,
                mtime_secs,
                mtime_nanos,
                crc32: file_crc,
                is_empty: false,
                is_deleted: false,
                is_binary,
                sig_covers_adapter: rollup,
                is_pre_extracted: false,
                ngram,
            });

            file_id_counter += 1;
            new_bytes += file_len;
        }
    }

    // Tombstone records whose direct path and owning container prefixes are absent from disk.
    let mut orphans: Vec<usize> = Vec::new();
    for (i, f) in manifest.files.iter().enumerate() {
        if f.is_deleted || seen_paths.contains(&f.rel_path) {
            continue;
        }
        let owned_by_live = f
            .rel_path
            .match_indices(super::builder::MEMBER_SEPARATORS)
            .any(|(p, _)| seen_paths.contains(&f.rel_path[..p]));
        if !owned_by_live {
            orphans.push(i);
        }
    }
    for i in orphans {
        manifest.files[i].is_deleted = true;
        files_deleted += 1;
    }

    let packs_before = manifest.packs.len();
    flush_pack(
        next_pack_id,
        &mut new_pack_payload,
        &mut new_pack_files,
        &mut manifest,
        store_dir,
    )?;
    let new_packs_written = manifest.packs.len() - packs_before;

    manifest.generation += 1;
    manifest.timestamp_secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    super::format::publish_atomic(&manifest, store_dir)?;
    let _ = super::subsig::sync_subsig_for_manifest_with_prev(
        store_dir,
        &manifest,
        signer,
        prev_subsigs.as_ref(),
    );

    if config.compact_after_update {
        let _ = super::compact::compact_store_if_worth_it(store_dir);
    }

    let elapsed = t0.elapsed().as_secs_f64() * 1000.0;

    Ok(UpdateStats {
        files_added,
        files_modified,
        files_deleted,
        new_packs_written,
        new_bytes_written: new_bytes,
        new_generation: manifest.generation,
        elapsed_ms: elapsed,
    })
}

/// Appends one file (`rel_path`, `content`) into a fresh delta pack and logs a
/// CRC32-framed update in `hot_tail.tvl` without rewriting `manifest.tvm`.
///
/// Subsequent [`super::format::load_manifest`] / [`super::searcher::search_store`] calls
/// replay `hot_tail.tvl` transparently, superseding any prior record for `rel_path`.
pub fn append_hot_tail(
    store_dir: &Path,
    rel_path: &str,
    content: &[u8],
    mtime_secs: u64,
    mtime_nanos: u32,
) -> io::Result<u64> {
    let manifest = super::format::load_manifest(store_dir)?;
    let pack_id = manifest
        .packs
        .iter()
        .map(|p| p.pack_id)
        .max()
        .map_or(0, |m| m + 1);
    let file_id = manifest
        .files
        .iter()
        .map(|f| f.file_id)
        .max()
        .map_or(0, |m| m + 1);

    let filename = format!("pack_{:05}.tvp", pack_id);
    let pack_path = store_dir.join(&filename);
    let content_len = content.len() as u64;
    let content_crc = crc32(content);
    let file_count = 1u32;

    let header = PackHeader::new(pack_id, file_count, content_len, content_crc);
    let mut head = Vec::with_capacity(PackHeader::SIZE);
    header.extend(&mut head);
    {
        let mut f = File::create(&pack_path)?;
        f.write_all(&head)?;
        f.write_all(content)?;
        f.sync_all()?;
    }

    let pack_rec = PackRecord {
        pack_id,
        filename,
        file_count,
        content_len,
        content_crc32: content_crc,
    };
    let is_empty = content.is_empty();
    let is_binary = !is_empty && crate::encoding::is_binary(content);
    let ngram = if is_empty {
        [0; 8]
    } else {
        crate::ngram::build_stored_sig512(content).into_words()
    };
    let file_rec = FileRecord {
        file_id,
        rel_path: rel_path.to_string(),
        pack_id,
        offset: 0,
        length: content_len,
        mtime_secs,
        mtime_nanos,
        crc32: content_crc,
        is_empty,
        is_deleted: false,
        is_binary,
        sig_covers_adapter: false,
        is_pre_extracted: false,
        ngram,
    };

    let tombstones = vec![rel_path.to_string()];
    let frame = super::format::encode_hot_tail_frame(&pack_rec, &[file_rec], &tombstones);
    let tail_path = store_dir.join(super::format::HOT_TAIL_FILENAME);
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&tail_path)?;
    f.write_all(&frame)?;
    f.sync_all()?;
    Ok(file_id)
}

/// Seals any pending `hot_tail.tvl` frames atomically into `manifest.tvm` and
/// removes `hot_tail.tvl`. Returns `true` when frames were sealed.
pub fn seal_hot_tail(store_dir: &Path) -> io::Result<bool> {
    let tail_path = store_dir.join(super::format::HOT_TAIL_FILENAME);
    if !tail_path.is_file() {
        return Ok(false);
    }
    let mut manifest = super::format::load_manifest(store_dir)?;
    let prev_subsigs = super::subsig::capture_reusable_subsigs(store_dir, &manifest);
    manifest.generation += 1;
    manifest.timestamp_secs = super::format::now_secs();
    super::format::publish_atomic(&manifest, store_dir)?;
    fs::remove_file(&tail_path)?;
    let _ = super::subsig::sync_subsig_for_manifest_with_prev(
        store_dir,
        &manifest,
        None,
        prev_subsigs.as_ref(),
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tv_runtime::builder::build_store_with_extractor;
    use std::fs;

    /// Synthetic `.box` container (`name<TAB>hex` lines) whose hex-encoded raw bytes
    /// never match member plaintext directly.
    fn box_units(rel: &str, data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
        if !rel.ends_with(".box") {
            return None;
        }
        let text = String::from_utf8_lossy(data).into_owned();
        let members: Vec<(String, Vec<u8>)> = text
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .map(|(name, body)| (format!("{rel}/{name}"), unhex(body)))
            .collect();
        if members.is_empty() {
            None
        } else {
            Some(members)
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex(s: &str) -> String {
        s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn box_signer(rel: &str, data: &[u8]) -> Vec<Vec<u8>> {
        box_units(rel, data)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, b)| b)
            .collect()
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rgx_update_sigroll_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn live_records(store: &std::path::Path) -> Vec<String> {
        let m = super::super::format::load_manifest(store).unwrap();
        m.files
            .iter()
            .filter(|f| !f.is_deleted)
            .map(|f| f.rel_path.clone())
            .collect()
    }

    #[test]
    fn a_signed_record_covers_the_units_the_pipeline_produces() {
        let root = scratch("sign");
        let store = root.join("store");
        fs::write(
            root.join("a.box"),
            format!("inner\t{}\n", hex("hidden rollup text")),
        )
        .unwrap();
        let cfg = BuildConfig::default();

        build_store_with_extractor(&root, &store, &cfg, None, Some(&box_signer), 0x51).unwrap();
        let m = super::super::format::load_manifest(&store).unwrap();
        assert_eq!(m.extract_fp, 0x51);
        let rec = m.files.iter().find(|f| f.rel_path == "a.box").unwrap();
        assert!(rec.sig_covers_adapter, "a signed record claims the rollup");
        let q = crate::ngram::query_sig512("hidden rollup text", false).expect("literal run");
        assert!(
            crate::ngram::NgramSig512::from_words(rec.ngram).contains_query(&q),
            "the rollup must cover the unit text the pipeline produces"
        );

        let root2 = scratch("sign2");
        fs::write(
            root2.join("a.box"),
            format!("inner\t{}\n", hex("hidden rollup text")),
        )
        .unwrap();
        let store2 = root2.join("store");
        build_store_with_extractor(&root2, &store2, &cfg, None, None, 0).unwrap();
        let m2 = super::super::format::load_manifest(&store2).unwrap();
        let rec2 = m2.files.iter().find(|f| f.rel_path == "a.box").unwrap();
        assert!(!rec2.sig_covers_adapter);
        assert!(
            !crate::ngram::NgramSig512::from_words(rec2.ngram).contains_query(&q),
            "the raw signature must not claim the unit text"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn an_update_re_derives_a_changed_containers_members() {
        let root = scratch("changed");
        let store = root.join("store");
        fs::write(
            root.join("a.box"),
            format!("x\t{}\n", hex("first member text")),
        )
        .unwrap();
        let cfg = BuildConfig::default();
        build_store_with_extractor(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x77,
        )
        .unwrap();
        assert_eq!(live_records(&store), vec!["a.box/x".to_string()]);

        // Use a different byte length so coarse filesystem mtime granularity still triggers modification.
        fs::write(
            root.join("a.box"),
            format!("y\t{}\n", hex("the second member text")),
        )
        .unwrap();
        let stats = update_store_with(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x77,
        )
        .unwrap();
        assert_eq!(stats.files_modified, 1);
        assert_eq!(stats.files_added, 0);

        let m = super::super::format::load_manifest(&store).unwrap();
        assert_eq!(
            m.extract_fp, 0x77,
            "the update keeps the head's fingerprint"
        );
        let live: Vec<&str> = m
            .files
            .iter()
            .filter(|f| !f.is_deleted)
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(live, vec!["a.box/y"]);
        let rec = m.files.iter().find(|f| f.rel_path == "a.box/y").unwrap();
        assert!(rec.sig_covers_adapter);
        let q = crate::ngram::query_sig512("the second member text", false).expect("literal run");
        assert!(
            crate::ngram::NgramSig512::from_words(rec.ngram).contains_query(&q),
            "the update re-signs through the same signer as the build"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_keeps_an_untouched_containers_members() {
        let root = scratch("keep");
        let store = root.join("store");
        fs::write(root.join("a.box"), format!("x\t{}\n", hex("member text"))).unwrap();
        fs::write(root.join("b.txt"), "plain\n").unwrap();
        let cfg = BuildConfig::default();
        build_store_with_extractor(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x99,
        )
        .unwrap();
        let before = live_records(&store);
        assert_eq!(before.len(), 2);

        let stats = update_store_with(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x99,
        )
        .unwrap();
        assert_eq!(
            stats.files_added + stats.files_modified + stats.files_deleted,
            0
        );
        assert_eq!(
            live_records(&store),
            before,
            "nothing changed, nothing lost"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_deleted_container_takes_its_members() {
        let root = scratch("deleted");
        let store = root.join("store");
        fs::write(root.join("a.box"), format!("x\t{}\n", hex("member text"))).unwrap();
        fs::write(root.join("b.txt"), "plain\n").unwrap();
        let cfg = BuildConfig::default();
        build_store_with_extractor(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x99,
        )
        .unwrap();

        fs::remove_file(root.join("a.box")).unwrap();
        let stats = update_store_with(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x99,
        )
        .unwrap();
        assert_eq!(stats.files_deleted, 1, "the container, counted once");
        assert_eq!(live_records(&store), vec!["b.txt".to_string()]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_under_a_different_extraction_fingerprint_is_refused() {
        let root = scratch("fingerprint");
        let store = root.join("store");
        fs::write(root.join("a.box"), format!("x\t{}\n", hex("member text"))).unwrap();
        let cfg = BuildConfig::default();
        build_store_with_extractor(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x11,
        )
        .unwrap();

        let err = update_store_with(
            &root,
            &store,
            &cfg,
            Some(&box_units),
            Some(&box_signer),
            0x22,
        )
        .expect_err("a differing fingerprint must refuse");
        assert!(
            err.to_string().contains("extraction context"),
            "the refusal names the mismatch, got: {err}"
        );
        assert_eq!(
            m_generation(&store),
            1,
            "a refused update publishes nothing"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_unchanged_single_unit_pre_extracted_file_is_not_re_extracted_on_update() {
        let root = scratch("pre-single-noop");
        let store = root.join("store");
        fs::write(root.join("model.unit"), b"raw bytes").unwrap();

        let unit_ext = |rel: &str, _data: &[u8]| -> Option<Vec<(String, Vec<u8>)>> {
            Some(vec![(
                rel.to_string(),
                b"extracted model representation with different length".to_vec(),
            )])
        };
        let cfg = BuildConfig::default();
        build_store_with_extractor(&root, &store, &cfg, Some(&unit_ext), None, 0x33).unwrap();

        let stats = update_store_with(&root, &store, &cfg, Some(&unit_ext), None, 0x33).unwrap();
        assert_eq!(stats.files_added, 0);
        assert_eq!(stats.files_modified, 0);
        assert_eq!(stats.files_deleted, 0);

        let _ = fs::remove_dir_all(&root);
    }

    fn m_generation(store: &std::path::Path) -> u64 {
        super::super::format::load_manifest(store)
            .unwrap()
            .generation
    }

    #[test]
    fn append_hot_tail_updates_search_answers_and_seal_merges_into_manifest() {
        let root = std::env::temp_dir().join(format!("rgx-hot-tail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let corpus = root.join("corpus");
        let store = root.join("store");
        fs::create_dir_all(&corpus).unwrap();
        fs::write(corpus.join("a.txt"), "old alpha needle\n").unwrap();

        let cfg = BuildConfig::default();
        crate::tv_runtime::build_store(&corpus, &store, &cfg).unwrap();
        let gen_before = m_generation(&store);

        // Append replacement for `a.txt` and new `b.txt` into hot tail (manifest.tvm untouched).
        append_hot_tail(&store, "a.txt", b"replaced alpha\n", 1_700_000_010, 0).unwrap();
        append_hot_tail(&store, "b.txt", b"fresh needle in tail\n", 1_700_000_011, 0).unwrap();
        assert!(
            store
                .join(super::super::format::HOT_TAIL_FILENAME)
                .is_file()
        );

        let scfg = crate::tv::query::SearchConfig::default();
        let (hits, _) = crate::tv_runtime::searcher::search_store(&store, "needle", &scfg).unwrap();
        let paths: Vec<&str> = hits.iter().map(|h| h.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["b.txt"],
            "superseded a.txt must be hidden; b.txt visible"
        );

        assert!(seal_hot_tail(&store).unwrap());
        assert!(
            !store
                .join(super::super::format::HOT_TAIL_FILENAME)
                .is_file()
        );
        assert_eq!(m_generation(&store), gen_before + 1);

        let (hits_after, _) =
            crate::tv_runtime::searcher::search_store(&store, "needle", &scfg).unwrap();
        let paths_after: Vec<&str> = hits_after.iter().map(|h| h.path.as_str()).collect();
        assert_eq!(paths_after, vec!["b.txt"]);

        let _ = fs::remove_dir_all(&root);
    }
}
