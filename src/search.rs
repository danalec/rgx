// SPDX-License-Identifier: AGPL-3.0-only

//! Direct search pipeline, raw/chunk searchers, and parallel walk driver.

use std::borrow::Cow;
use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};

use rgx_core::searcher::Config as RgxConfig;
use rgx_core::{Context, Ctx, Registry, Result};

use crate::cache;
use crate::cli_args::{Args, build_type_filter, filter_of, parse_size, readable_stdin};
use crate::detector;
use crate::engine::{self, Searcher as CompatSearcher};
use crate::sinks::{
    ChannelBatcher, Chunk, ChunkHit, DirectBatcher, FileHit, HitSink, JsonMissBatcher, JsonStats,
    LineFmt, ListedSink, Msg, RangeSink, RebaseSink, SortKey, SortedSink, TextBatcher,
    clean_explicit_path, color_resolved, compile_byte_arc_checked, compiled_byte_arc,
    describe_query_shape, is_explicit_path, json_msg, keeps_binary_walk_hits, path_for_hit,
    print_messages, slash_path, text_msg, text_msg_into,
};
use crate::tv_cmd::{format_tv_hint, run_tv_query, tv_hint_eligible};
use crate::walk::{Builder as WalkBuilder, Override, OverrideBuilder, WalkParallel, WalkState};

pub(crate) fn pattern_has_uppercase(args: &Args) -> bool {
    if !args.patterns.is_empty() {
        args.patterns
            .iter()
            .any(|p| p.chars().any(char::is_uppercase))
    } else {
        args.pattern
            .as_deref()
            .is_some_and(|p| p.chars().any(char::is_uppercase))
    }
}

pub(crate) fn check_pattern(args: &Args) -> std::result::Result<(), String> {
    compile_byte_arc_checked(args).map(|_| ())
}

pub(crate) fn reject_uncompilable_pattern(args: &Args) {
    if let Err(e) = check_pattern(args) {
        eprintln!("error: {e}");
        eprintln!();
        eprintln!("For more information, try '--help'.");
        std::process::exit(2);
    }
}

pub(crate) fn escape_literal(raw: &str) -> String {
    core::str::from_utf8(&rgx_core::regex::escape(raw.as_bytes()))
        .map(Cow::Borrowed)
        .unwrap_or_else(|_| {
            Cow::Owned(
                String::from_utf8_lossy(&rgx_core::regex::escape(raw.as_bytes())).into_owned(),
            )
        })
        .into_owned()
}

pub(crate) fn byte_pattern(args: &Args) -> Option<String> {
    let mut pat = if !args.patterns.is_empty() {
        if args.fixed_strings {
            let escaped: Vec<String> = args.patterns.iter().map(|p| escape_literal(p)).collect();
            if escaped.len() == 1 {
                escaped.into_iter().next()?
            } else {
                escaped
                    .into_iter()
                    .map(|p| format!("(?:{p})"))
                    .collect::<Vec<_>>()
                    .join("|")
            }
        } else {
            args.pattern.clone()?
        }
    } else {
        let p = args.pattern.clone()?;
        if args.fixed_strings {
            escape_literal(&p)
        } else {
            p
        }
    };
    if args.word_regexp {
        pat = format!(r"\b(?:{pat})\b");
    }
    Some(pat)
}

pub(crate) fn needs_line_numbers(args: &Args) -> bool {
    if args.count
        || args.quiet
        || args.files_with_matches
        || args.files_without_match
        || args.no_line_number
    {
        false
    } else {
        args.line_number || args.column || args.json || std::io::stdout().is_terminal()
    }
}

pub(crate) fn make_searcher(args: &Args) -> CompatSearcher {
    let _ = args.engine.as_deref();
    let mode = engine::Mode::from_env();
    let config = RgxConfig {
        before: args.before(),
        after: args.after(),
        invert: args.invert_match,
        multi_line: args.multiline || args.multiline_dotall,
        quit_after: args.max_count.map(|n| n as u64),
        line_numbers: needs_line_numbers(args),
        forced_bom: forced_bom_of(args),
        binary: if args.text {
            engine::RgxBinaryDetection::None
        } else {
            engine::RgxBinaryDetection::Quit(0)
        },
        ..RgxConfig::default()
    };
    let byte = HitSink::build_byte(args);
    CompatSearcher::new(config, byte, mode)
}

/// Per-worker reusable searchers, sink, and scratch buffers for raw file searches.
pub(crate) struct RawState {
    pub(crate) last_len: u64,
    pub(crate) searcher: CompatSearcher,
    /// Searcher with binary detection disabled (for adapter text and already-sniffed text buffers).
    pub(crate) text_searcher: CompatSearcher,
    /// Searcher with `BinaryDetection::Convert(0)` for explicitly named CLI files.
    pub(crate) convert_searcher: CompatSearcher,
    pub(crate) sink: HitSink,
    pub(crate) head: Vec<u8>,
    pub(crate) venturi_buf: Vec<u8>,
    pub(crate) venturi_scratch: rgx_core::json_venturi::JsonProjectionScratch,
}

impl RawState {
    pub(crate) fn new(args: &Args) -> Self {
        let convert = RgxConfig {
            before: args.before(),
            after: args.after(),
            invert: args.invert_match,
            multi_line: args.multiline || args.multiline_dotall,
            quit_after: args.max_count.map(|n| n as u64),
            line_numbers: needs_line_numbers(args),
            forced_bom: forced_bom_of(args),
            binary: engine::RgxBinaryDetection::Convert(0),
            ..RgxConfig::default()
        };
        let no_binary = RgxConfig {
            before: args.before(),
            after: args.after(),
            invert: args.invert_match,
            multi_line: args.multiline || args.multiline_dotall,
            quit_after: args.max_count.map(|n| n as u64),
            line_numbers: needs_line_numbers(args),
            forced_bom: forced_bom_of(args),
            binary: engine::RgxBinaryDetection::None,
            ..RgxConfig::default()
        };
        let _ = args.engine.as_deref();
        let mode = engine::Mode::from_env();
        let byte = HitSink::build_byte(args);
        Self {
            last_len: 0,
            searcher: make_searcher(args),
            text_searcher: CompatSearcher::new(no_binary, byte.clone(), mode),
            convert_searcher: CompatSearcher::new(convert, byte, mode),
            sink: HitSink::new(args, HitSink::build_byte(args)),
            head: vec![0u8; SNIFF],
            venturi_buf: Vec::new(),
            venturi_scratch: rgx_core::json_venturi::JsonProjectionScratch::new(),
        }
    }
}

pub(crate) const SNIFF: usize = 64 * 1024;

/// Maximum per-worker read buffer capacity retained across files before shrinking.
#[allow(dead_code)]
pub(crate) const HEAD_KEEP_MAX: usize = 4 * 1024 * 1024;

/// Select the searcher for an adapter unit: apply file binary detection only when
/// `found` represents the walked file's own raw bytes (`found.path == path_str && found.via == "raw"`).
pub(crate) fn unit_searcher<'a>(
    raw: &'a mut RawState,
    found: &rgx_core::Found,
    path_str: &str,
    named_binary: bool,
) -> &'a mut CompatSearcher {
    if found.path == path_str && found.via == "raw" {
        if named_binary {
            &mut raw.convert_searcher
        } else {
            &mut raw.searcher
        }
    } else {
        &mut raw.text_searcher
    }
}

/// Sniff the first `SNIFF` bytes of a raw passthrough unit for NUL bytes.
pub(crate) fn unit_is_binary(args: &Args, bytes: &[u8]) -> bool {
    if args.text {
        return false;
    }
    let head = &bytes[..SNIFF.min(bytes.len())];
    binary_cut(head, forced_bom_of(args)).is_some()
}

#[allow(dead_code)]
pub(crate) const BUFFER_PATH_MAX: u64 = 16 * 1024 * 1024;

/// Check `head` for a NUL byte after decoding any forced encoding or UTF-8/UTF-16 BOM.
pub(crate) fn binary_cut(head: &[u8], forced: Option<rgx_core::encoding::Bom>) -> Option<usize> {
    if let Some(bom) = forced {
        let decoded = rgx_core::encoding::force_decode(bom, head);
        return rgx_core::memchr::memchr(b'\x00', &decoded).map(|_| head.len());
    }
    let Some(bom) = rgx_core::encoding::sniff(head) else {
        return rgx_core::memchr::memchr(b'\x00', head);
    };
    let to_scan: Cow<[u8]> = if bom == rgx_core::encoding::Bom::Utf8 {
        Cow::Borrowed(rgx_core::encoding::strip_bom(bom, head))
    } else {
        Cow::Owned(rgx_core::encoding::decode(bom, head))
    };
    if rgx_core::memchr::memchr(b'\x00', to_scan.as_ref()).is_some() {
        Some(head.len())
    } else {
        None
    }
}

#[cfg(windows)]
#[inline]
pub(crate) fn open_file_for_search(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x08000000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
}

#[cfg(not(windows))]
#[inline]
pub(crate) fn open_file_for_search(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

pub(crate) const MAGIC_PROBE: usize = 16;

/// Probe the first [`MAGIC_PROBE`] bytes of `path` against magic-based adapters.
pub(crate) fn claims_magic(path: &std::path::Path, reg: &Registry) -> bool {
    use std::io::Read as _;
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buf = [0u8; MAGIC_PROBE];
    let mut got = 0usize;
    while got < buf.len() {
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    reg.claims_magic(&buf[..got])
}

/// Read up to `buf.len()` bytes without an extra 0-byte EOF read when `buf` fills.
pub(crate) fn read_exact_or_all(
    file: &mut std::fs::File,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    use std::io::Read;
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[allow(clippy::too_many_arguments)]
/// Search an unclaimed file directly on disk and stamp `bytes_searched` on any hit.
pub(crate) fn raw_search(
    st: &mut RawState,
    path: &std::path::Path,
    args: &Args,
    keep_binary: bool,
    is_binary: &mut bool,
    max_file_size: u64,
    explicit_paths: &std::collections::HashSet<String>,
    prefetched: Option<(std::fs::File, usize)>,
) -> Result<Option<FileHit>> {
    let mut hit = raw_search_inner(
        st,
        path,
        args,
        keep_binary,
        is_binary,
        max_file_size,
        explicit_paths,
        prefetched,
    )?;
    if let Some(h) = &mut hit {
        h.bytes_searched = Some(st.last_len);
    }
    Ok(hit)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn raw_search_inner(
    st: &mut RawState,
    path: &std::path::Path,
    args: &Args,
    keep_binary: bool,
    is_binary: &mut bool,
    max_file_size: u64,
    explicit_paths: &std::collections::HashSet<String>,
    prefetched: Option<(std::fs::File, usize)>,
) -> Result<Option<FileHit>> {
    // A short initial read (< SNIFF) proves EOF without calling `fstat`.
    let (file, n) = match prefetched {
        Some(p) => p,
        None => {
            let mut file = open_file_for_search(path)?;
            if st.head.len() < SNIFF {
                st.head.resize(SNIFF, 0);
            }
            let n = {
                use std::io::Read as _;
                file.read(&mut st.head[..SNIFF])?
            };
            (file, n)
        }
    };
    let len = if (n as u64) < SNIFF as u64 {
        n as u64
    } else {
        crate::engine::mmap::file_len(&file)?
    };
    st.last_len = len;
    if len > max_file_size && !is_explicit_path(explicit_paths, path) {
        st.sink.end_file();
        return Ok(None);
    }
    let use_mmap_override = (crate::engine::mmap::enabled_by_env()
        || is_explicit_path(explicit_paths, path))
        && crate::engine::mmap::should_map(len);
    let in_head_only = len <= SNIFF as u64;
    if !args.text && keep_binary {
        st.sink.reset();
        if in_head_only {
            st.convert_searcher
                .search_slice(&st.head[..n], &mut st.sink)?;
        } else if use_mmap_override {
            let _ = st.convert_searcher.search_path(file, len, &mut st.sink);
        } else {
            let _ = st.convert_searcher.search_reader_with_prefix(
                &st.head[..n],
                file,
                len,
                &mut st.sink,
            );
        }
        *is_binary = false;
        return Ok(st.sink.take_hit(
            || path_for_hit(args.no_filename, &path.to_string_lossy()),
            "raw",
        ));
    }
    if !args.text {
        if in_head_only
            && !keep_binary
            && forced_bom_of(args).is_none()
            && <crate::sinks::HitSink as rgx_core::searcher::Sink>::supports_bulk_count(&st.sink)
        {
            st.sink.reset();
            st.searcher.search_slice(&st.head[..n], &mut st.sink)?;
            *is_binary = st.sink.binary;
            if *is_binary {
                st.sink.end_file();
                return Ok(None);
            }
            return Ok(st.sink.take_hit(
                || path_for_hit(args.no_filename, &path.to_string_lossy()),
                "raw",
            ));
        }
        // Fused fast-skip + NUL probe for walked files <= SNIFF.
        if in_head_only
            && !keep_binary
            && forced_bom_of(args).is_none()
            && let Some(probe) = st.searcher.fast_skip_find_or_byte(&st.head[..n], 0)
        {
            match probe {
                rgx_core::scan::PairOrByte::Neither => {
                    *is_binary = false;
                    st.sink.end_file();
                    return Ok(None);
                }
                rgx_core::scan::PairOrByte::Byte(_) => {
                    *is_binary = true;
                    st.sink.end_file();
                    return Ok(None);
                }
                rgx_core::scan::PairOrByte::Needle(n_pos) => {
                    if rgx_core::memchr::memchr(0, &st.head[n_pos..n]).is_some() {
                        *is_binary = true;
                        st.sink.end_file();
                        return Ok(None);
                    }
                    st.sink.reset();
                    st.text_searcher.search_slice(&st.head[..n], &mut st.sink)?;
                    *is_binary = false;
                    return Ok(st.sink.take_hit(
                        || path_for_hit(args.no_filename, &path.to_string_lossy()),
                        "raw",
                    ));
                }
            }
        }
        if binary_cut(&st.head[..n], forced_bom_of(args)).is_some() {
            *is_binary = true;
            if !keep_binary {
                st.sink.end_file();
                return Ok(None);
            }
            st.sink.reset();
            st.sink.binary = true;
            if in_head_only {
                st.text_searcher.search_slice(&st.head[..n], &mut st.sink)?;
            } else if use_mmap_override {
                let _ = st.text_searcher.search_path(file, len, &mut st.sink);
            } else {
                let _ = st.text_searcher.search_reader_with_prefix(
                    &st.head[..n],
                    file,
                    len,
                    &mut st.sink,
                );
            }
            return Ok(st.sink.take_hit(
                || path_for_hit(args.no_filename, &path.to_string_lossy()),
                "raw",
            ));
        }
        if in_head_only {
            st.sink.reset();
            // `binary_cut` above already proved `&st.head[..n]` NUL-free, so
            // `text_searcher` avoids a redundant full-slice `memchr(0)` pass.
            st.text_searcher.search_slice(&st.head[..n], &mut st.sink)?;
            *is_binary = false;
            return Ok(st.sink.take_hit(
                || path_for_hit(args.no_filename, &path.to_string_lossy()),
                "raw",
            ));
        }
        st.sink.reset();
        if use_mmap_override {
            let _ = st.searcher.search_path(file, len, &mut st.sink);
        } else {
            let _ = st
                .searcher
                .search_reader_with_prefix(&st.head[..n], file, len, &mut st.sink);
        }
        *is_binary = st.sink.binary;
        return Ok(st.sink.take_hit(
            || path_for_hit(args.no_filename, &path.to_string_lossy()),
            "raw",
        ));
    }
    st.sink.reset();
    if in_head_only {
        st.searcher.search_slice(&st.head[..n], &mut st.sink)?;
    } else if use_mmap_override {
        let _ = st.searcher.search_path(file, len, &mut st.sink);
    } else {
        let _ = st
            .searcher
            .search_reader_with_prefix(&st.head[..n], file, len, &mut st.sink);
    }
    *is_binary = st.sink.binary;
    Ok(st.sink.take_hit(
        || path_for_hit(args.no_filename, &path.to_string_lossy()),
        "raw",
    ))
}

/// Minimum file size to engage parallel intra-file `\n`-sharded search.
const PARALLEL_FILE_MIN: u64 = 4 * 1024 * 1024;

/// Search a single large explicit raw file (`>= 4 MiB`) in parallel across
/// `threads` cores by splitting its zero-copy `mmap` slice on `\n` boundaries.
///
/// Returns `true` if the file was handled (emitting exact `Msg::Hit` if
/// matched), or `false` to fall back seamlessly to the standard walker path.
fn try_parallel_large_file_search(
    path: &std::path::Path,
    args: &Args,
    registry: &Registry,
    ctx: &Ctx,
    tx: &mpsc::Sender<Option<Msg>>,
    threads: usize,
) -> bool {
    if threads <= 1
        || args.list_files
        || args.multiline
        || args.multiline_dotall
        || args.null_data
        || args.before() > 0
        || args.after() > 0
        || args.max_count.is_some()
        || args.chunk.is_some()
        || args.encoding.is_some()
        || args.json
        || args.only_matching
        || args.replace.is_some()
        || args.files_without_match
        || !args.glob.is_empty()
        || !args.iglob.is_empty()
        || !args.glob_specs.is_empty()
        || build_type_filter(args).is_some()
        || ctx.wants_filter()
        || ctx.wants_facts()
    {
        return false;
    }

    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() < PARALLEL_FILE_MIN {
        return false;
    }
    let len = meta.len();
    if !args.count && !args.files_with_matches && !args.quiet && len > 512 * 1024 * 1024 {
        return false;
    }
    if !cfg!(unix) && !crate::engine::mmap::should_map(len) {
        return false;
    }
    let path_lossy = path.to_string_lossy();
    let need_head_confirm = if registry.may_claim_for_path(&path_lossy) {
        if registry.can_decline_by_head(&path_lossy) {
            true
        } else {
            return false;
        }
    } else {
        false
    };

    let byte = HitSink::build_byte(args);
    if byte.is_none() {
        return false;
    }

    let Ok(file) = open_file_for_search(path) else {
        return false;
    };

    // On Unix, prefer parallel `pread64` (`read_at`) into per-thread buffers over shared `mmap`.
    #[cfg(unix)]
    if !crate::engine::mmap::enabled_by_env() {
        use std::os::unix::fs::FileExt as _;

        if need_head_confirm {
            let mut head_buf = vec![0u8; SNIFF];
            let Ok(hn) = file.read_at(&mut head_buf, 0) else {
                return false;
            };
            if registry.may_claim_for_path_head(&path_lossy, &head_buf[..hn]) {
                return false;
            }
            if hn >= 2 && (head_buf[..2] == [0xFF, 0xFE] || head_buf[..2] == [0xFE, 0xFF]) {
                return false;
            }
            if registry.has_magic_claimants()
                && registry.claims_magic(&head_buf[..hn.min(MAGIC_PROBE)])
            {
                return false;
            }
        } else {
            let mut head = [0u8; MAGIC_PROBE];
            let Ok(hn) = file.read_at(&mut head, 0) else {
                return false;
            };
            if hn >= 2 && (head[..2] == [0xFF, 0xFE] || head[..2] == [0xFE, 0xFF]) {
                return false;
            }
            if registry.has_magic_claimants() && registry.claims_magic(&head[..hn]) {
                return false;
            }
        }

        let parts = threads.min(((len / (2 * 1024 * 1024)) as usize).max(1));
        if parts <= 1 {
            return false;
        }
        let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(parts);
        let mut cur = 0u64;
        let mut probe = [0u8; 4096];
        for k in 1..parts {
            let mut target = ((k as u64) * len) / (parts as u64);
            if target <= cur {
                continue;
            }
            let mut found_split = None;
            let mut scanned = 0u64;
            while target < len && scanned < 256 * 1024 {
                let want = ((len - target) as usize).min(probe.len());
                let Ok(n) = file.read_at(&mut probe[..want], target) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let rel_opt = if args.text {
                    rgx_core::memchr::memchr(b'\n', &probe[..n])
                } else {
                    rgx_core::memchr::memchr2(b'\n', 0, &probe[..n])
                };
                if let Some(rel) = rel_opt {
                    let split = target + rel as u64 + 1;
                    if split < len {
                        found_split = Some(split);
                    }
                    break;
                }
                target += n as u64;
                scanned += n as u64;
            }
            if let Some(split) = found_split {
                ranges.push((cur, split));
                cur = split;
            }
        }
        if cur < len {
            ranges.push((cur, len));
        }
        if ranges.len() <= 1 {
            return false;
        }

        let early_stop = args.quiet || (args.files_with_matches && !args.count);
        let want_lines =
            needs_line_numbers(args) && !args.count && !args.files_with_matches && !args.quiet;
        let base_config = RgxConfig {
            before: 0,
            after: 0,
            invert: args.invert_match,
            multi_line: false,
            quit_after: if early_stop { Some(1) } else { None },
            line_numbers: want_lines,
            forced_bom: None,
            binary: if args.text {
                engine::RgxBinaryDetection::None
            } else {
                engine::RgxBinaryDetection::Convert(0)
            },
            ..RgxConfig::default()
        };
        let mode = engine::Mode::from_env();
        let found_any = std::sync::atomic::AtomicBool::new(false);
        let num_ranges = ranges.len();
        let file_ref = &file;

        let run_chunk = |idx: usize, start: u64, end: u64| -> (u64, u64, HitSink) {
            let mut sink = HitSink::new(args, byte.clone());
            sink.stream = None;
            if early_stop && found_any.load(std::sync::atomic::Ordering::Relaxed) {
                return (start, 0u64, sink);
            }
            let mut cfg = base_config.clone();
            // Only chunk 0 may carry a file-leading UTF-8 BOM.
            cfg.bom_sniffing = idx == 0;
            let mut searcher = CompatSearcher::new(cfg, byte.clone(), mode);
            let mut pos = start;
            let mut rdr = |dst: &mut [u8]| -> Result<usize, std::fmt::Error> {
                if pos >= end {
                    return Ok(0);
                }
                let want = ((end - pos) as usize).min(dst.len());
                match file_ref.read_at(&mut dst[..want], pos) {
                    Ok(n) => {
                        pos += n as u64;
                        Ok(n)
                    }
                    Err(_) => Err(std::fmt::Error),
                }
            };
            let chunk_lines = match searcher.search_reader_fn(&mut rdr, end - start, &mut sink) {
                Ok((_, lines)) if want_lines && idx + 1 < num_ranges => lines,
                _ => 0,
            };
            if early_stop && sink.count > 0 {
                found_any.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            (start, chunk_lines, sink)
        };

        let results: Vec<(u64, u64, HitSink)> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(num_ranges - 1);
            for (idx, &(start, end)) in ranges.iter().enumerate().skip(1) {
                let run_ref = &run_chunk;
                handles.push(s.spawn(move || run_ref(idx, start, end)));
            }
            let first = run_chunk(0, ranges[0].0, ranges[0].1);
            let mut out = Vec::with_capacity(num_ranges);
            out.push(first);
            for h in handles {
                out.push(h.join().expect("parallel file chunk worker"));
            }
            out
        });

        let mut total_count = 0u64;
        let mut binary = false;
        let mut binary_offset: Option<u64> = None;
        let mut merged_bytes: Vec<u8> = Vec::new();
        let mut merged_lines: Vec<crate::sinks::Line> = Vec::new();
        let mut line_base = 0u64;

        for (start, chunk_lines, sink) in results {
            total_count += sink.count;
            if let Some(off) = sink.binary_offset {
                let abs_off = off + start;
                binary_offset = Some(binary_offset.map_or(abs_off, |prev| prev.min(abs_off)));
                binary = true;
            } else if sink.binary {
                binary = true;
            }
            if !sink.lines.is_empty() {
                let byte_base = merged_bytes.len() as u32;
                merged_bytes.extend_from_slice(&sink.bytes);
                merged_lines.reserve(sink.lines.len());
                for mut line in sink.lines {
                    line.line_number += line_base;
                    line.offset += start;
                    line.bytes = (line.bytes.start + byte_base)..(line.bytes.end + byte_base);
                    merged_lines.push(line);
                }
            }
            line_base += chunk_lines;
        }

        if total_count > 0 {
            let hit = FileHit {
                path: path_for_hit(args.no_filename, &path_lossy),
                via: "raw",
                bytes: merged_bytes,
                lines: merged_lines,
                count: total_count,
                binary,
                binary_offset,
                bytes_searched: Some(len),
                formatted: None,
            };
            let _ = tx.send(Some(Msg::Hit(hit)));
        }
        return true;
    }

    let Ok(mut mapped) = crate::engine::mmap::map_owned_file_len(file, len) else {
        return false;
    };
    let hay = mapped.as_live_slice();
    if (hay.len() as u64) < PARALLEL_FILE_MIN {
        return false;
    }
    // UTF-16 streams need whole-file BOM decoding; let the single-threaded path handle them.
    if hay.starts_with(&[0xFF, 0xFE]) || hay.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    if need_head_confirm
        && registry.may_claim_for_path_head(&path_lossy, &hay[..hay.len().min(SNIFF)])
    {
        return false;
    }
    if registry.has_magic_claimants() && registry.claims_magic(&hay[..hay.len().min(MAGIC_PROBE)]) {
        return false;
    }

    // Partition `hay` into up to `threads` line-aligned slices (>= 2 MiB each).
    let parts = threads.min((hay.len() / (2 * 1024 * 1024)).max(1));
    if parts <= 1 {
        return false;
    }
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(parts);
    let mut cur = 0usize;
    for k in 1..parts {
        let target = (k * hay.len()) / parts;
        if target <= cur {
            continue;
        }
        let rel_opt = if args.text {
            rgx_core::memchr::memchr(b'\n', &hay[target..])
        } else {
            rgx_core::memchr::memchr2(b'\n', 0, &hay[target..])
        };
        if let Some(rel) = rel_opt {
            let split = target + rel + 1;
            if split < hay.len() {
                ranges.push((cur, split));
                cur = split;
            }
        }
    }
    if cur < hay.len() {
        ranges.push((cur, hay.len()));
    }
    if ranges.len() <= 1 {
        return false;
    }

    let early_stop = args.quiet || (args.files_with_matches && !args.count);
    let want_lines =
        needs_line_numbers(args) && !args.count && !args.files_with_matches && !args.quiet;
    let config = RgxConfig {
        before: 0,
        after: 0,
        invert: args.invert_match,
        multi_line: false,
        quit_after: if early_stop { Some(1) } else { None },
        line_numbers: want_lines,
        forced_bom: None,
        // Explicit named file on CLI: matches `raw_search_inner`'s `keep_binary` rule.
        binary: if args.text {
            engine::RgxBinaryDetection::None
        } else {
            engine::RgxBinaryDetection::Convert(0)
        },
        ..RgxConfig::default()
    };
    let mode = engine::Mode::from_env();
    let found_any = std::sync::atomic::AtomicBool::new(false);
    let num_ranges = ranges.len();

    let run_chunk = |idx: usize, start: usize, end: usize| -> (usize, u64, HitSink) {
        let slice = &hay[start..end];
        let mut sink = HitSink::new(args, byte.clone());
        // Collect into `sink.lines`/`sink.bytes` so chunks merge in exact file
        // order with rebased line numbers and byte offsets.
        sink.stream = None;
        if early_stop && found_any.load(std::sync::atomic::Ordering::Relaxed) {
            return (start, 0u64, sink);
        }
        let mut searcher = CompatSearcher::new(config.clone(), byte.clone(), mode);
        let _ = searcher.search_windows_slice(slice, &mut sink);
        if early_stop && sink.count > 0 {
            found_any.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let chunk_lines = if want_lines && idx + 1 < num_ranges {
            let mut n = rgx_core::scan::count_byte(b'\n', slice);
            if !args.text && sink.binary {
                n += rgx_core::scan::count_byte(0, slice);
            }
            n
        } else {
            0
        };
        (start, chunk_lines, sink)
    };

    // Execute chunks 1..N on worker threads while running chunk 0 inline on
    // the current thread to avoid one thread spawn/wake-up.
    let results: Vec<(usize, u64, HitSink)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_ranges - 1);
        for (idx, &(start, end)) in ranges.iter().enumerate().skip(1) {
            let run_ref = &run_chunk;
            handles.push(s.spawn(move || run_ref(idx, start, end)));
        }
        let first = run_chunk(0, ranges[0].0, ranges[0].1);
        let mut out = Vec::with_capacity(num_ranges);
        out.push(first);
        for h in handles {
            out.push(h.join().expect("parallel file chunk worker"));
        }
        out
    });

    let mut total_count = 0u64;
    let mut binary = false;
    let mut binary_offset: Option<u64> = None;
    let mut merged_bytes: Vec<u8> = Vec::new();
    let mut merged_lines: Vec<crate::sinks::Line> = Vec::new();
    let mut line_base = 0u64;

    for (start, chunk_lines, sink) in results {
        total_count += sink.count;
        if let Some(off) = sink.binary_offset {
            let abs_off = off + start as u64;
            binary_offset = Some(binary_offset.map_or(abs_off, |prev| prev.min(abs_off)));
            binary = true;
        } else if sink.binary {
            binary = true;
        }
        if !sink.lines.is_empty() {
            let byte_base = merged_bytes.len() as u32;
            merged_bytes.extend_from_slice(&sink.bytes);
            merged_lines.reserve(sink.lines.len());
            for mut line in sink.lines {
                line.line_number += line_base;
                line.offset += start as u64;
                line.bytes = (line.bytes.start + byte_base)..(line.bytes.end + byte_base);
                merged_lines.push(line);
            }
        }
        line_base += chunk_lines;
    }

    if total_count > 0 {
        let hit = FileHit {
            path: path_for_hit(args.no_filename, &path_lossy),
            via: "raw",
            bytes: merged_bytes,
            lines: merged_lines,
            count: total_count,
            binary,
            binary_offset,
            bytes_searched: Some(len),
            formatted: None,
        };
        let _ = tx.send(Some(Msg::Hit(hit)));
    }
    true
}

/// Last paragraph break (a `\n`, optional horizontal whitespace, `\n`) at
/// or before `at`, searched back at most `tol` bytes; returns the index
/// just past the break. `None` = no blank line within tolerance.
pub(crate) fn last_para_break(data: &[u8], at: usize, tol: usize) -> Option<usize> {
    let at = at.min(data.len());
    let lo = at.saturating_sub(tol);
    let mut found = None;
    for i in rgx_core::memchr::memchr_iter(b'\n', &data[lo..at]) {
        let mut j = lo + i + 1;
        while j < data.len() && matches!(data[j], b' ' | b'\t' | b'\r') {
            j += 1;
        }
        if j < data.len() && data[j] == b'\n' {
            found = Some(j + 1);
        }
    }
    found
}

/// Symmetric forward version of last_para_break: first paragraph break at
/// or after `at`, within `tol` bytes.
pub(crate) fn next_para_break(data: &[u8], at: usize, tol: usize) -> Option<usize> {
    let at = at.min(data.len());
    let hi = at.saturating_add(tol).min(data.len());
    for i in rgx_core::memchr::memchr_iter(b'\n', &data[at..hi]) {
        let mut j = at + i + 1;
        while j < data.len() && matches!(data[j], b' ' | b'\t' | b'\r') {
            j += 1;
        }
        if j < hi && data[j] == b'\n' {
            return Some(j + 1);
        }
    }
    None
}

/// Build section-aware context chunks around sorted, non-overlapping match
/// byte ranges, snapping to paragraph or line breaks within `budget` without
/// crossing `rgx_core::semantic::find_sections` boundaries.
pub(crate) fn build_chunks(
    via: &str,
    data: &[u8],
    ranges: &[std::ops::Range<usize>],
    budget: usize,
) -> Vec<Chunk> {
    struct ChunkWin {
        start: usize,
        end: usize,
        sec_idx: Option<usize>,
        match_count: usize,
    }
    let sections = rgx_core::semantic::find_sections(via, data);
    let half = budget / 2;
    let tol = budget / 4;
    let mut wins: Vec<ChunkWin> = Vec::with_capacity(ranges.len());
    for r in ranges {
        let sec_idx = if sections.is_empty() {
            None
        } else {
            let idx = sections.partition_point(|s| s.start <= r.start);
            (idx > 0)
                .then_some(idx - 1)
                .filter(|&i| r.start >= sections[i].start && r.start < sections[i].end)
        };
        let (sec_start, sec_end) = sec_idx
            .map(|i| (sections[i].start, sections[i].end))
            .unwrap_or((0, data.len()));
        let raw_s = r.start.saturating_sub(half).max(sec_start);
        let raw_e = r.end.saturating_add(half).min(sec_end);
        let s = last_para_break(data, r.start, half + tol)
            .filter(|&p| p >= sec_start)
            .or_else(|| {
                let ls = rgx_core::memchr::memrchr(b'\n', &data[sec_start..r.start.min(sec_end)])
                    .map(|p| sec_start + p + 1)
                    .unwrap_or(sec_start);
                (r.start - ls <= tol).then_some(ls)
            })
            .unwrap_or(raw_s)
            .max(sec_start);
        let e = next_para_break(data, r.end, half + tol)
            .filter(|&p| p <= sec_end)
            .or_else(|| {
                rgx_core::memchr::memchr(b'\n', &data[r.end.min(sec_end)..sec_end]).and_then(|p| {
                    let le = r.end + p + 1;
                    (le - r.end <= tol && le <= sec_end).then_some(le)
                })
            })
            .unwrap_or(raw_e)
            .min(sec_end);
        if let Some(last) = wins.last_mut()
            && last.sec_idx == sec_idx
            && s <= last.end
        {
            last.end = last.end.max(e);
            last.match_count += 1;
            continue;
        }
        wins.push(ChunkWin {
            start: s,
            end: e,
            sec_idx,
            match_count: 1,
        });
    }
    let mut chunks = Vec::with_capacity(wins.len());
    let mut line: u64 = 1;
    let mut pos = 0usize;
    for w in wins {
        line += rgx_core::memchr::memchr_iter(b'\n', &data[pos..w.start.min(data.len())]).count()
            as u64;
        pos = w.start;
        let mut s = w.start.min(data.len());
        let mut e = w.end.min(data.len());
        // UTF-8 char boundary = not a continuation byte (10xxxxxx)
        while s < e && s > 0 && (data[s] & 0xC0) == 0x80 {
            s += 1;
        }
        while e > s && e < data.len() && (data[e] & 0xC0) == 0x80 {
            e -= 1;
        }
        let text = {
            let mut end = e;
            while end > s && data[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            data[s..end].to_vec()
        };
        chunks.push(Chunk {
            line_number: line,
            section: w.sec_idx.map(|i| sections[i].label.clone()),
            match_count: w.match_count,
            bytes: text,
        });
    }
    chunks
}

/// Chunk mode for the raw path: mmap the file (no heap copy even for
/// multi-GB inputs), collect match ranges with the same searcher the line
/// mode uses, cut chunks. Deliberately opt-in — harness use buffers the
/// address space, not the heap.
pub(crate) fn chunk_search(
    path: &Path,
    path_str: &str,
    args: &Args,
    budget: usize,
    explicit_paths: &std::collections::HashSet<String>,
) -> Result<Option<ChunkHit>> {
    use std::io::Read as _;
    let mut file = open_file_for_search(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    let explicit = is_explicit_path(explicit_paths, path);
    let max = parse_size(&args.max_filesize)? as u64;
    if len > max && !explicit {
        return Ok(None);
    }
    let mut mapped = if crate::engine::mmap::should_map(len) {
        crate::engine::mmap::map_open_file(&file).ok()
    } else {
        None
    };
    let mut owned = Vec::new();
    let data: &[u8] = if let Some(ref mut mf) = mapped {
        mf.as_live_slice()
    } else {
        owned.reserve((len.min(max)) as usize);
        if explicit {
            file.read_to_end(&mut owned)?;
        } else {
            (&mut file)
                .take(max.saturating_add(1))
                .read_to_end(&mut owned)?;
            if owned.len() as u64 > max {
                return Ok(None);
            }
        }
        &owned
    };
    let mut searcher = make_searcher(args);
    let mut sink = RangeSink::new(args.quiet, args.max_count, compiled_byte_arc(args));
    let _ = searcher.search_slice(data, &mut sink);
    if sink.count == 0 {
        return Ok(None);
    }
    let chunks = build_chunks("raw", data, &sink.ranges, budget);
    if chunks.is_empty() {
        return Ok(None);
    }
    Ok(Some(ChunkHit {
        path: path_str.to_string(),
        via: "raw",
        count: sink.count,
        binary: sink.binary,
        chunks,
    }))
}

/// Resolve `-E/--encoding` (`utf-16le`/`utf-16be`, defaulting to UTF-8 BOM sniffing).
pub(crate) fn resolve_forced_bom(name: Option<&str>) -> rgx_core::encoding::Bom {
    match name.map(str::to_ascii_lowercase).as_deref() {
        Some("utf-16le") | Some("utf16le") => rgx_core::encoding::Bom::Utf16Le,
        Some("utf-16be") | Some("utf16be") => rgx_core::encoding::Bom::Utf16Be,
        _ => rgx_core::encoding::Bom::Utf8,
    }
}

pub(crate) fn forced_bom_of(args: &Args) -> Option<rgx_core::encoding::Bom> {
    let bom = resolve_forced_bom(args.encoding.as_deref());
    (bom != rgx_core::encoding::Bom::Utf8).then_some(bom)
}

/// In-memory counterpart of `raw_search` for buffers already read when all adapters bailed.
pub(crate) fn raw_search_buf(
    st: &mut RawState,
    data: &[u8],
    path_str: &str,
    args: &Args,
    keep_binary: bool,
    is_binary: &mut bool,
) -> Result<Option<FileHit>> {
    raw_search_buf_inner(st, data, path_str, args, keep_binary, is_binary)
}

pub(crate) fn raw_search_buf_inner(
    st: &mut RawState,
    data: &[u8],
    path_str: &str,
    args: &Args,
    keep_binary: bool,
    is_binary: &mut bool,
) -> Result<Option<FileHit>> {
    if !args.text && keep_binary {
        st.sink.reset();
        st.convert_searcher.search_slice(data, &mut st.sink)?;
        *is_binary = false;
        return Ok(st.sink.take_hit(|| path_str.to_string(), "raw"));
    }
    if !args.text {
        let head = &data[..SNIFF.min(data.len())];
        if binary_cut(head, forced_bom_of(args)).is_some() {
            *is_binary = true;
            if !keep_binary {
                st.sink.end_file();
                return Ok(None);
            }
            st.sink.reset();
            st.sink.binary = true;
            st.text_searcher.search_slice(data, &mut st.sink)?;
            return Ok(st.sink.take_hit(|| path_str.to_string(), "raw"));
        }
    }
    st.sink.reset();
    st.searcher.search_slice(data, &mut st.sink)?;
    *is_binary = st.sink.binary;
    Ok(st.sink.take_hit(|| path_str.to_string(), "raw"))
}

/// In-memory twin of `chunk_search` for already-read buffers.
pub(crate) fn chunk_search_buf(
    data: &[u8],
    path_str: &str,
    args: &Args,
    budget: usize,
) -> Result<Option<ChunkHit>> {
    if data.is_empty() {
        return Ok(None);
    }
    let mut searcher = make_searcher(args);
    let mut sink = RangeSink::new(args.quiet, args.max_count, compiled_byte_arc(args));
    let _ = searcher.search_slice(data, &mut sink);
    if sink.count == 0 {
        return Ok(None);
    }
    let chunks = build_chunks("raw", data, &sink.ranges, budget);
    if chunks.is_empty() {
        return Ok(None);
    }
    Ok(Some(ChunkHit {
        path: path_str.to_string(),
        via: "raw",
        count: sink.count,
        binary: sink.binary,
        chunks,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_venturi_json_search(
    st: &mut RawState,
    path: &Path,
    path_raw: &str,
    read_data: &mut Option<Vec<u8>>,
    prefetched: &mut Option<(std::fs::File, usize)>,
    max_file_size: u64,
    explicit_paths: &std::collections::HashSet<String>,
    args: &Args,
    json_projection: Option<&rgx_core::json_venturi::JsonProjection>,
    ndjson_prefilter: Option<&rgx_core::json_venturi::NdjsonPrefilter>,
    keep_binary: bool,
    raw_is_binary: &mut bool,
    known_len: &mut Option<u64>,
    fmt: LineFmt,
) -> Result<Option<Option<FileHit>>> {
    if args.encoding.is_some() || args.null_data {
        return Ok(None);
    }
    if json_projection.is_none() && !rgx_core::json_venturi::is_ndjson_path(path) {
        return Ok(None);
    }
    if json_projection.is_none()
        && (ndjson_prefilter.is_none()
            || args.patterns.len() > 8
            || args.invert_match
            || args.multiline
            || args.multiline_dotall
            || args.before_context > 0
            || args.after_context > 0)
    {
        return Ok(None);
    }

    const VENTURI_FIRST_READ: usize = 256 * 1024;
    enum SliceSrc {
        ReadData,
        Head(usize),
        VenturiBuf(usize),
        Mapped(crate::engine::mmap::MappedFile),
    }

    let mut fallback_file: Option<(std::fs::File, usize)> = None;
    let mut fallback_rewind_file: Option<std::fs::File> = None;
    let mut src = if read_data.is_some() {
        let _ = prefetched.take();
        SliceSrc::ReadData
    } else if let Some((mut file, prefetched_n)) = prefetched.take() {
        let len = if prefetched_n < SNIFF {
            prefetched_n as u64
        } else {
            match crate::engine::mmap::file_len(&file) {
                Ok(l) => l,
                Err(_) => return Ok(Some(None)),
            }
        };
        if len > max_file_size && !is_explicit_path(explicit_paths, path) {
            return Ok(Some(None));
        }
        if len <= prefetched_n as u64 {
            let n = len as usize;
            fallback_file = Some((file, n));
            SliceSrc::Head(n)
        } else if len <= HEAD_KEEP_MAX as u64 {
            let full_len = len as usize;
            if st.venturi_buf.len() < full_len {
                st.venturi_buf.resize(full_len, 0);
            }
            st.venturi_buf[..prefetched_n].copy_from_slice(&st.head[..prefetched_n]);
            let rest = read_exact_or_all(&mut file, &mut st.venturi_buf[prefetched_n..full_len])
                .unwrap_or(0);
            SliceSrc::VenturiBuf(prefetched_n + rest)
        } else if crate::engine::mmap::should_map(len)
            && let Ok(mf) = crate::engine::mmap::map_open_file(&file)
        {
            fallback_file = Some((file, prefetched_n));
            SliceSrc::Mapped(mf)
        } else {
            let full_len = len as usize;
            if st.venturi_buf.len() < full_len {
                st.venturi_buf.resize(full_len, 0);
            }
            st.venturi_buf[..prefetched_n].copy_from_slice(&st.head[..prefetched_n]);
            let rest = read_exact_or_all(&mut file, &mut st.venturi_buf[prefetched_n..full_len])
                .unwrap_or(0);
            SliceSrc::VenturiBuf(prefetched_n + rest)
        }
    } else {
        let Some(mut f) = open_file_for_search(path).ok() else {
            return Ok(Some(None));
        };
        let is_exp = is_explicit_path(explicit_paths, path);
        if is_exp {
            let Ok(len) = crate::engine::mmap::file_len(&f) else {
                return Ok(Some(None));
            };
            if len > HEAD_KEEP_MAX as u64
                && crate::engine::mmap::should_map(len)
                && let Ok(mf) = crate::engine::mmap::map_open_file(&f)
            {
                fallback_rewind_file = Some(f);
                SliceSrc::Mapped(mf)
            } else {
                let full_len = len as usize;
                if st.venturi_buf.len() < full_len {
                    st.venturi_buf.resize(full_len, 0);
                }
                let got = read_exact_or_all(&mut f, &mut st.venturi_buf[..full_len]).unwrap_or(0);
                SliceSrc::VenturiBuf(got)
            }
        } else {
            if st.venturi_buf.len() < VENTURI_FIRST_READ {
                st.venturi_buf.resize(VENTURI_FIRST_READ, 0);
            }
            let Ok(n) = read_exact_or_all(&mut f, &mut st.venturi_buf[..VENTURI_FIRST_READ]) else {
                return Ok(Some(None));
            };
            if n < VENTURI_FIRST_READ {
                if (n as u64) > max_file_size {
                    return Ok(Some(None));
                }
                SliceSrc::VenturiBuf(n)
            } else {
                let Ok(len) = crate::engine::mmap::file_len(&f) else {
                    return Ok(Some(None));
                };
                if len > max_file_size {
                    return Ok(Some(None));
                }
                if len <= n as u64 {
                    SliceSrc::VenturiBuf(len as usize)
                } else if len <= HEAD_KEEP_MAX as u64 {
                    let full_len = len as usize;
                    if st.venturi_buf.len() < full_len {
                        st.venturi_buf.resize(full_len, 0);
                    }
                    let rest =
                        read_exact_or_all(&mut f, &mut st.venturi_buf[n..full_len]).unwrap_or(0);
                    SliceSrc::VenturiBuf(n + rest)
                } else if crate::engine::mmap::should_map(len)
                    && let Ok(mf) = crate::engine::mmap::map_open_file(&f)
                {
                    fallback_rewind_file = Some(f);
                    SliceSrc::Mapped(mf)
                } else {
                    let full_len = len as usize;
                    if st.venturi_buf.len() < full_len {
                        st.venturi_buf.resize(full_len, 0);
                    }
                    let rest =
                        read_exact_or_all(&mut f, &mut st.venturi_buf[n..full_len]).unwrap_or(0);
                    SliceSrc::VenturiBuf(n + rest)
                }
            }
        }
    };

    let data_ptr_len: (*const u8, usize) = match &mut src {
        SliceSrc::ReadData => {
            let s = read_data.as_deref().unwrap_or(&[]);
            (s.as_ptr(), s.len())
        }
        SliceSrc::Head(n) => (st.head.as_ptr(), *n),
        SliceSrc::VenturiBuf(n) => (st.venturi_buf.as_ptr(), *n),
        SliceSrc::Mapped(mf) => {
            let s = mf.as_live_slice();
            (s.as_ptr(), s.len())
        }
    };
    // SAFETY: The backing buffer (`read_data`, `st.head`, `st.venturi_buf`, or `MappedFile` in `src`)
    // is never mutated or reallocated until `src` goes out of scope or `fallback_none!` runs on return.
    let data: &[u8] = unsafe { core::slice::from_raw_parts(data_ptr_len.0, data_ptr_len.1) };
    *known_len = Some(data.len() as u64);

    let trim_venturi_buf = |buf: &mut Vec<u8>| {
        if buf.len() > HEAD_KEEP_MAX || buf.capacity() > HEAD_KEEP_MAX * 2 {
            buf.truncate(VENTURI_FIRST_READ);
            buf.shrink_to(VENTURI_FIRST_READ);
        }
    };
    macro_rules! fallback_none {
        () => {{
            if let SliceSrc::VenturiBuf(n) = &src {
                let n = *n;
                *read_data = Some(st.venturi_buf[..n].to_vec());
            } else if let Some(fb) = fallback_file.take() {
                *prefetched = Some(fb);
            } else if let Some(mut f) = fallback_rewind_file.take() {
                use std::io::Seek as _;
                let _ = f.seek(std::io::SeekFrom::Start(0));
                *prefetched = Some((f, 0));
            }
            trim_venturi_buf(&mut st.venturi_buf);
            return Ok(None);
        }};
    }

    // Stand-down rule for tiny NDJSON without `--json-path`: `raw_search_buf` handles
    // `< 4 KiB` buffers directly with zero setup overhead.
    if json_projection.is_none() && data.len() < 4096 {
        fallback_none!();
    }

    if matches!(
        rgx_core::encoding::sniff(data),
        Some(rgx_core::encoding::Bom::Utf16Le | rgx_core::encoding::Bom::Utf16Be)
    ) {
        fallback_none!();
    }

    if !args.text && binary_cut(&data[..SNIFF.min(data.len())], forced_bom_of(args)).is_some() {
        *raw_is_binary = true;
        if !keep_binary {
            st.sink.end_file();
            trim_venturi_buf(&mut st.venturi_buf);
            return Ok(Some(None));
        }
        fallback_none!();
    }

    if st.sink.stream.is_some() {
        let p = path_for_hit(args.no_filename, path_raw);
        st.sink.begin_file(args.no_filename, &p, fmt);
    } else {
        st.sink.begin_file(args.no_filename, path_raw, fmt);
    }
    st.sink.reset();
    st.sink.binary = *raw_is_binary;

    if json_projection.is_none()
        && let Some(pf) = ndjson_prefilter
        && !args.only_matching
        && !args.json
        && args.max_count.is_none()
    {
        if (args.quiet || args.files_with_matches || args.files_without_match)
            && !args.count
            && let Some(matched) = pf.try_matches_exact(data)
        {
            if !matched {
                st.sink.end_file();
                trim_venturi_buf(&mut st.venturi_buf);
                return Ok(Some(None));
            }
            if !args.text
                && data.len() > SNIFF
                && rgx_core::memchr::memchr(0, &data[SNIFF..]).is_some()
            {
                fallback_none!();
            }
            st.sink.count = 1;
            let hit = st
                .sink
                .take_hit(|| path_for_hit(args.no_filename, path_raw), "venturi-t1");
            trim_venturi_buf(&mut st.venturi_buf);
            return Ok(Some(hit));
        }
        if args.count
            && !args.quiet
            && !args.files_with_matches
            && let Some(cnt) = pf.try_count_exact(data)
        {
            if cnt == 0 {
                st.sink.end_file();
                trim_venturi_buf(&mut st.venturi_buf);
                return Ok(Some(None));
            }
            if !args.text
                && data.len() > SNIFF
                && rgx_core::memchr::memchr(0, &data[SNIFF..]).is_some()
            {
                fallback_none!();
            }
            st.sink.count = cnt as u64;
            let hit = st
                .sink
                .take_hit(|| path_for_hit(args.no_filename, path_raw), "venturi-t1");
            trim_venturi_buf(&mut st.venturi_buf);
            return Ok(Some(hit));
        }
    }

    let stop_after_one = args.quiet || args.files_with_matches;
    let max_c = st.sink.max_count.map(|m| m as u64);
    let mut io_err: Option<std::io::Error> = None;
    let sink_ref = &mut st.sink;
    let text_searcher_ref = &mut st.text_searcher;
    let proj_scratch_ref = &mut st.venturi_scratch;
    let mut handle_line = |line_no: usize, line_bytes: &[u8]| -> bool {
        let mut rebased = RebaseSink {
            inner: sink_ref,
            line_no: line_no as u64,
        };
        if let Err(e) = text_searcher_ref.search_slice(line_bytes, &mut rebased) {
            io_err = Some(e);
            return false;
        }
        let hit_limit = max_c.is_some_and(|m| rebased.inner.count >= m)
            || (stop_after_one && rebased.inner.count > 0);
        !hit_limit
    };

    let count_lines =
        (fmt.lines || args.json) && !args.quiet && !args.files_with_matches && !args.count;

    if let Some(proj) = json_projection {
        let res = if rgx_core::json_venturi::is_jsonc_path(path) {
            proj.project_jsonc_bytes_each_with_scratch(
                data,
                ndjson_prefilter,
                proj_scratch_ref,
                &mut handle_line,
            )
        } else {
            let is_ndjson = rgx_core::json_venturi::is_ndjson_path(path);
            let eager_parallel = !stop_after_one && max_c.is_none();
            proj.project_bytes_each_with_scratch(
                data,
                is_ndjson,
                ndjson_prefilter,
                count_lines,
                eager_parallel,
                proj_scratch_ref,
                &mut handle_line,
            )
        };
        drop(handle_line);
        match res {
            Ok(()) => {
                if let Some(e) = io_err {
                    trim_venturi_buf(&mut st.venturi_buf);
                    return Err(e.into());
                }
                if st.sink.count > 0
                    && !args.text
                    && data.len() > SNIFF
                    && rgx_core::memchr::memchr(0, &data[SNIFF..]).is_some()
                {
                    st.sink.end_file();
                    fallback_none!();
                }
                let hit = st
                    .sink
                    .take_hit(|| path_for_hit(args.no_filename, path_raw), "venturi-t1");
                trim_venturi_buf(&mut st.venturi_buf);
                return Ok(Some(hit));
            }
            Err(_) => {
                if let Some(e) = io_err {
                    trim_venturi_buf(&mut st.venturi_buf);
                    return Err(e.into());
                }
                fallback_none!();
            }
        }
    }

    let Some(pf) = ndjson_prefilter else {
        drop(handle_line);
        fallback_none!();
    };
    // Defer full-file NUL check past `SNIFF`: if Tesla scanning finds zero
    // candidate lines, NUL bytes past `SNIFF` cannot create a match.
    let mut saw_candidate = false;
    let mut checked_tail_nul = false;
    let mut tail_has_nul = false;
    {
        let mut on_candidate = |ln: usize, line_bytes: &[u8]| -> bool {
            saw_candidate = true;
            if !args.text && data.len() > SNIFF && !checked_tail_nul {
                checked_tail_nul = true;
                if rgx_core::memchr::memchr(0, &data[SNIFF..]).is_some() {
                    tail_has_nul = true;
                    return false;
                }
            }
            handle_line(ln, line_bytes)
        };
        if !stop_after_one
            && max_c.is_none()
            && args.threads != Some(1)
            && data.len() >= rgx_core::json_venturi::DEFAULT_PAR_CHUNK_BYTES * 2
        {
            pf.scan_each_par(data, count_lines, &mut on_candidate);
        } else if !stop_after_one && max_c.is_none() {
            pf.scan_each_all(data, count_lines, &mut on_candidate);
        } else {
            pf.scan_each(data, count_lines, &mut on_candidate);
        }
    }
    if tail_has_nul {
        st.sink.end_file();
        fallback_none!();
    }
    if !saw_candidate {
        st.sink.end_file();
        trim_venturi_buf(&mut st.venturi_buf);
        return Ok(Some(None));
    }
    if let Some(e) = io_err {
        trim_venturi_buf(&mut st.venturi_buf);
        return Err(e.into());
    }
    let hit = st
        .sink
        .take_hit(|| path_for_hit(args.no_filename, path_raw), "venturi-t1");
    trim_venturi_buf(&mut st.venturi_buf);
    Ok(Some(hit))
}

/// Compile the `ByteRegex` used for `-r/--replace` capture expansion.
pub(crate) fn build_replace_regex(args: &Args) -> Option<rgx_core::regex::ByteRegex> {
    args.replace.as_ref()?;
    let pat = byte_pattern(args)?;
    let smart_ci = args.smart_case && !pattern_has_uppercase(args);
    rgx_core::regex::ByteRegex::new_multiline(
        pat.as_bytes(),
        args.ignore_case || smart_ci,
        args.multiline_dotall,
    )
    .ok()
}

pub(crate) fn build_walk_overrides(args: &Args, skip_office_locks: bool) -> Result<Override> {
    if !skip_office_locks
        && args.glob_specs.is_empty()
        && args.glob.is_empty()
        && args.iglob.is_empty()
    {
        return Ok(Override::empty());
    }
    let mut ob = OverrideBuilder::new(".");
    if skip_office_locks {
        let _ = ob.add("!~$*");
    }
    if !args.glob_specs.is_empty() {
        for (g, ci) in &args.glob_specs {
            if *ci {
                ob.add_case_insensitive(g).context("invalid glob")?;
            } else {
                ob.add(g).context("invalid glob")?;
            }
        }
    } else {
        for g in &args.glob {
            ob.add(g).context("invalid glob")?;
        }
        for g in &args.iglob {
            ob.add_case_insensitive(g).context("invalid glob")?;
        }
    }
    ob.build().map_err(Into::into)
}

/// Execute a single search or `--files` query and write results to `out`.
/// Returns `true` if at least one match (or listed file) was emitted.
pub(crate) fn run_query(
    args: &Args,
    registry: &Arc<Registry>,
    out: &mut (dyn std::io::Write + Send),
    allow_stdin: bool,
) -> Result<bool> {
    if args.empty_pattern_file {
        return Ok(false);
    }
    let (detection, preloaded) = detector::AutoDetector::detect_for_query(args);
    if args.explain_engine && !detection.engine.is_pack_store() {
        eprintln!(
            "[rgx detector] selected engine: {} ({})",
            detection.engine.display_label(),
            detection.reason
        );
    }
    if detection.engine.is_pack_store() {
        let (store_dir, preloaded) = match detection.store_path.clone() {
            Some(p) => (p, preloaded),
            None => {
                let target = args.paths.first().map(|s| s.as_str()).unwrap_or(".");
                let s_path = match &args.tv_store {
                    Some(s) => std::path::PathBuf::from(s),
                    None => std::path::Path::new(target).join(".rgx-tv"),
                };
                eprintln!(
                    "rgx: auto-building pack store for '{}' -> '{}'...",
                    target,
                    s_path.display()
                );
                crate::tv_cmd::build_pack_store(args, registry, target, &s_path)?;
                (s_path, None)
            }
        };
        if args.explain_engine {
            eprintln!(
                "[rgx detector] selected engine: {} ({})",
                detection.engine.display_label(),
                detection.reason
            );
        }
        return run_tv_query(args, &store_dir, registry, preloaded, out);
    }
    let args = Arc::new(args.clone());
    let max_filesize = parse_size(&args.max_filesize)?;
    let ctx = Arc::new(Ctx {
        max_depth: args.max_adapter_depth,
        max_members: MAX_ARCHIVE_MEMBERS,
        max_file_size: max_filesize as usize,
        filter: filter_of(&args)?,
        facts_sink: None,
    });
    // Override archive budget only when `-M` differs from the default (and is non-zero),
    // preserving RGX_MAX_MEMBERS / RGX_MAX_MEMBER_BYTES env overrides otherwise.
    #[cfg(feature = "adapters-archive")]
    if ctx.max_file_size != rgx_core::Ctx::default().max_file_size && ctx.max_file_size >= 1 {
        rgx_adapters_archive::budget::set_budget(rgx_adapters_archive::budget::Budget {
            members: ctx.max_members,
            bytes: ctx.max_file_size as u64,
        });
    }

    let use_stdin =
        args.paths.iter().any(|p| p == "-") || (args.paths.is_empty() && readable_stdin());
    if use_stdin && !allow_stdin {
        rgx_core::bail!(
            "stdin search is unavailable in --serve mode (the query stream owns stdin); pass explicit paths"
        );
    }
    let real_paths: Vec<String> = if args.paths.is_empty() && !use_stdin {
        vec![".".into()]
    } else {
        args.paths.iter().filter(|p| *p != "-").cloned().collect()
    };
    let explicit_paths: Arc<std::collections::HashSet<String>> = Arc::new(
        real_paths
            .iter()
            .filter(|p| !Path::new(p).is_dir())
            .map(|p| clean_explicit_path(Path::new(p)))
            .collect(),
    );
    let multi = !args.no_filename
        && (real_paths.len() + usize::from(use_stdin) > 1
            || real_paths.iter().any(|p| Path::new(p).is_dir()));
    let heading = args
        .heading
        .unwrap_or_else(|| std::io::stdout().is_terminal());

    let context = args.before() > 0 || args.after() > 0;
    let lines = if args.no_line_number {
        false
    } else {
        args.line_number || args.column || std::io::stdout().is_terminal()
    };

    if std::env::var_os("RGX_PROFILE").is_some() {
        rgx_core::profile_init();
    }
    let query_t0 = std::time::Instant::now();
    let tv_hint_target = tv_hint_eligible(&args, std::io::stderr().is_terminal(), &real_paths);
    let tv_hint_active = tv_hint_target.is_some();
    let hint_adapter_files = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hint_adapter_ns = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let hint_by_adapter: Arc<Mutex<std::collections::HashMap<&'static str, u64>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    rgx_core::maskstats::enable(std::env::var_os("RGX_MASK_STATS").is_some());

    let json_projection: Option<Arc<rgx_core::json_venturi::JsonProjection>> =
        if !args.json_path.is_empty() {
            Some(Arc::new(
                rgx_core::json_venturi::JsonProjection::new(&args.json_path)
                    .map_err(rgx_core::Error::msg)?,
            ))
        } else {
            None
        };
    let explicit_rgx_baseline =
        detection.explicit && detection.engine == detector::EngineChoice::RgxDirect;
    let ndjson_prefilter: Option<Arc<rgx_core::json_venturi::NdjsonPrefilter>> =
        if !explicit_rgx_baseline
            && !args.json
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
    let walk_overrides = build_walk_overrides(&args, true)?;

    let (tx, rx) = mpsc::channel::<Option<Msg>>();
    let cache = match &args.cache {
        Some(dir) => Some(Arc::new(cache::Cache::open(cache::locate(Some(dir))?))),
        None => None,
    };
    let build_stamp = cache.as_ref().and_then(|_| cache::build_stamp());
    let quiet = args.quiet;
    let mut buffered = std::io::BufWriter::with_capacity(256 * 1024, out);
    let out_ref = &mut buffered;
    let any = std::thread::scope(|s| {
        let printer = s.spawn({
            let args = args.clone();
            let replace_re = build_replace_regex(&args);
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

        if use_stdin {
            use std::io::Read;
            let mut buf = Vec::new();
            if std::io::stdin().lock().read_to_end(&mut buf).is_err() {
                drop(tx);
                let _ = printer.join();
                return false;
            }
            let mut raw = RawState::new(&args);
            let stdin_searcher = &mut raw.text_searcher;
            let send_err = if let Some(budget) = args.chunk {
                let mut sink = RangeSink::new(args.quiet, args.max_count, compiled_byte_arc(&args));
                let _ = stdin_searcher.search_slice(&buf, &mut sink);
                let chunks =
                    (sink.count > 0).then(|| build_chunks("raw", &buf, &sink.ranges, budget));
                match chunks.filter(|c| !c.is_empty()) {
                    Some(chunks) => tx
                        .send(Some(Msg::Chunks(ChunkHit {
                            path: "<stdin>".into(),
                            via: "raw",
                            count: sink.count,
                            binary: sink.binary,
                            chunks,
                        })))
                        .is_err(),
                    None => false,
                }
            } else {
                let mut sink = HitSink::new(&args, HitSink::build_byte(&args));
                let _ = stdin_searcher.search_slice(&buf, &mut sink);
                match sink.into_hit(|| "<stdin>".to_string(), "raw") {
                    Some(hit) => tx.send(Some(Msg::Hit(hit))).is_err(),
                    None => false,
                }
            };
            if send_err {
                drop(tx);
                let _ = printer.join();
                return false;
            }
        }

        let listed_any = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let handled_single_large = if real_paths.len() == 1 {
            static PAR_THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            let hw = *PAR_THREADS.get_or_init(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
            });
            let par_threads = match args.threads {
                Some(n) if n > 0 => n,
                _ => hw,
            };
            if par_threads > 1 {
                try_parallel_large_file_search(
                    std::path::Path::new(&real_paths[0]),
                    &args,
                    registry.as_ref(),
                    &ctx,
                    &tx,
                    par_threads,
                )
            } else {
                false
            }
        } else {
            false
        };

        if !real_paths.is_empty() && !handled_single_large {
            let registry = Arc::clone(registry);
            let ctx = Arc::clone(&ctx);
            let args = Arc::clone(&args);
            let explicit_paths = Arc::clone(&explicit_paths);
            let mut builder = WalkBuilder::new(&real_paths[0]);
            for p in &real_paths[1..] {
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
            let sort_search = args.sort.is_some() && !args.list_files && !args.quiet;
            if sort_search {
                builder.ordered(args.sort_reversed);
            }
            if let Some(tf) = build_type_filter(&args) {
                builder.type_filter(tf);
            }
            builder.overrides(walk_overrides);
            static WALK_THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            let requested = args.threads.unwrap_or(0);
            const LISTING_DEFAULT_WIDTH: usize = 8;
            let default_width = if args.list_files {
                LISTING_DEFAULT_WIDTH
            } else {
                let hw = *WALK_THREADS.get_or_init(|| {
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4)
                });
                if !real_paths.is_empty()
                    && real_paths.iter().all(|p| std::path::Path::new(p).is_file())
                {
                    hw.min(real_paths.len().max(1))
                } else {
                    hw
                }
            };
            let walk: WalkParallel = builder
                .threads(if requested > 0 {
                    requested
                } else {
                    default_width
                })
                .build_parallel();

            let txw = tx.clone();
            let sorted_sink: Option<Arc<SortedSink>> = if args.sort.is_some() {
                Some(Arc::new(SortedSink::new(
                    if args.null_data { b'\0' } else { b'\n' },
                    args.sort_reversed,
                    SortKey::from_arg(args.sort.as_deref()),
                )))
            } else {
                None
            };
            let sorted_sink_for_workers = sorted_sink.as_ref().map(Arc::clone);
            let direct_shared: Option<Arc<Mutex<std::io::BufWriter<std::io::Stdout>>>> =
                (args.list_files && sorted_sink.is_none() && !args.pick).then(|| {
                    Arc::new(Mutex::new(std::io::BufWriter::with_capacity(
                        256 * 1024,
                        std::io::stdout(),
                    )))
                });
            let direct_for_workers = direct_shared.as_ref().map(Arc::clone);
            let listed_any_for_workers = Arc::clone(&listed_any);
            let hint_files_walk = Arc::clone(&hint_adapter_files);
            let hint_ns_walk = Arc::clone(&hint_adapter_ns);
            let hint_map_walk = Arc::clone(&hint_by_adapter);
            walk.run(move || {
                let txw = txw.clone();
                let registry = registry.clone();
                let ctx = ctx.clone();
                let args = args.clone();
                let cache = cache.clone();
                let json_projection = json_projection.clone();
                let ndjson_prefilter = ndjson_prefilter.clone();
                let explicit_paths = Arc::clone(&explicit_paths);
                let profile = std::env::var_os("RGX_PROFILE").is_some();
                let hint_files_w = Arc::clone(&hint_files_walk);
                let hint_ns_w = Arc::clone(&hint_ns_walk);
                let hint_map_w = Arc::clone(&hint_map_walk);
                let mut raw: Option<RawState> = None;
                let mut sink: Option<HitSink> = None;
                let mut founds: Vec<rgx_core::Found> = Vec::new();
                let mut hits: Vec<FileHit> = Vec::new();
                let mut chunk_hits: Vec<ChunkHit> = Vec::new();
                let mut listed_batcher = if args.list_files {
                    Some(if let Some(s) = sorted_sink_for_workers.as_ref() {
                        ListedSink::Sorted(Arc::clone(s))
                    } else if let Some(ds) = direct_for_workers.as_ref() {
                        ListedSink::Direct(DirectBatcher::new(
                            Arc::clone(ds),
                            if args.null_data { b'\0' } else { b'\n' },
                            Arc::clone(&listed_any_for_workers),
                        ))
                    } else {
                        ListedSink::Channel(ChannelBatcher::new(
                            txw.clone(),
                            if args.null_data { b'\0' } else { b'\n' },
                            Arc::clone(&listed_any_for_workers),
                        ))
                    })
                } else {
                    None
                };
                let mut text_batcher = TextBatcher::new(txw.clone());
                let mut json_miss_batcher = JsonMissBatcher::new(txw.clone());
                let mut text_scratch: Vec<u8> = Vec::with_capacity(1024);
                Box::new(move |entry| {
                    if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                        return WalkState::Continue;
                    }
                    let path = entry.path();
                    let file_started = if args.json {
                        Some(std::time::Instant::now())
                    } else {
                        None
                    };
                    if let Some(lb) = listed_batcher.as_mut()
                        && !ctx.wants_filter()
                    {
                        return lb.push(path);
                    }
                    let keep_binary = keeps_binary_walk_hits(&args, &explicit_paths, path);
                    hits.clear();
                    chunk_hits.clear();
                    let mut read_data: Option<Vec<u8>> = None;
                    let mut known_len: Option<u64> = None;
                    let mut raw_is_binary = false;
                    let path_lossy = path.to_string_lossy();
                    let mut do_raw = !registry.may_claim_for_path(&path_lossy);
                    let mut prefetched: Option<(std::fs::File, usize)> = None;
                    if !do_raw
                        && !args.list_files
                        && args.chunk.is_none()
                        && registry.can_decline_by_head(&path_lossy)
                    {
                        let raw_state = raw.get_or_insert_with(|| RawState::new(&args));
                        if raw_state.head.len() < SNIFF {
                            raw_state.head.resize(SNIFF, 0);
                        }
                        if let Ok(mut file) = open_file_for_search(path)
                            && let Ok(n) =
                                read_exact_or_all(&mut file, &mut raw_state.head[..SNIFF])
                            && !registry.may_claim_for_path_head(&path_lossy, &raw_state.head[..n])
                        {
                            do_raw = true;
                            prefetched = Some((file, n));
                        }
                    }
                    if do_raw && registry.has_magic_claimants() {
                        if args.list_files || args.chunk.is_some() {
                            do_raw = !claims_magic(path, registry.as_ref());
                        } else if let Some((_, n)) = prefetched {
                            let raw_state = raw.get_or_insert_with(|| RawState::new(&args));
                            if registry.claims_magic(&raw_state.head[..n.min(MAGIC_PROBE)]) {
                                do_raw = false;
                                prefetched = None;
                            }
                        } else {
                            // Open once into `raw.head` so the magic probe and
                            // `raw_search` share the same handle and head read.
                            let raw_state = raw.get_or_insert_with(|| RawState::new(&args));
                            if raw_state.head.len() < SNIFF {
                                raw_state.head.resize(SNIFF, 0);
                            }
                            if let Ok(mut file) = open_file_for_search(path)
                                && let Ok(n) =
                                    read_exact_or_all(&mut file, &mut raw_state.head[..SNIFF])
                            {
                                if registry.claims_magic(&raw_state.head[..n.min(MAGIC_PROBE)]) {
                                    do_raw = false;
                                } else {
                                    prefetched = Some((file, n));
                                }
                            }
                        }
                    }
                    // Evaluate `--filter` against file-level facts before reading raw files.
                    if do_raw && ctx.wants_filter() {
                        let path_str = slash_path(&path_lossy);
                        let facts = rgx_core::filter::file_facts(&path_str, "raw");
                        if !ctx.passes(&facts) {
                            return WalkState::Continue;
                        }
                        if let Some(lb) = listed_batcher.as_mut() {
                            return lb.push(path);
                        }
                    }

                    if !do_raw {
                        let meta = match entry.metadata() {
                            Ok(m) => m,
                            Err(_) => return WalkState::Continue,
                        };
                        known_len = Some(meta.len());
                        let explicit = is_explicit_path(&explicit_paths, path);
                        if meta.len() > ctx.max_file_size as u64 && !explicit {
                            return WalkState::Continue;
                        }
                        let path_str = slash_path(&path_lossy);
                        let t1 = (profile || tv_hint_active).then(std::time::Instant::now);
                        founds.clear();
                        let mut streamed_early = false;
                        let mut stream_via: Option<&'static str> = None;
                        let chain = cache
                            .as_ref()
                            .and_then(|_| cache::chain_for(&registry, &path_str));
                        let memo = match (&cache, &chain) {
                            (Some(_), Some(chain)) => Some(cache::Key {
                                path: &path_str,
                                size: meta.len(),
                                mtime: meta.modified().ok(),
                                chain: chain.as_slice(),
                                ctx: &ctx,
                                build: build_stamp,
                                policy: cache::policy_code(),
                            }),
                            _ => None,
                        };
                        let key = memo.as_ref().and_then(|k| k.derive());
                        let aliased = match (&cache, &key) {
                            (Some(c), Some(k)) => c.alias(k).and_then(|ck| c.content(&ck)),
                            _ => None,
                        };
                        let passthrough = if let Some(hit) = aliased {
                            for mut f in hit {
                                f.path = cache::restamp(&f.path, &path_str);
                                founds.push(f);
                            }
                            if let Some(c) = &cache {
                                c.note_alias_hit();
                            }
                            false
                        } else {
                            let t0 = profile.then(std::time::Instant::now);
                            enum AdapterBuf {
                                Mapped(crate::engine::mmap::MappedFile),
                                Owned(Vec<u8>),
                            }
                            let Ok(mut file) = open_file_for_search(path) else {
                                return WalkState::Continue;
                            };
                            let mut buf = if crate::engine::mmap::should_map(meta.len())
                                && let Ok(mf) = crate::engine::mmap::map_open_file(&file)
                            {
                                AdapterBuf::Mapped(mf)
                            } else {
                                use std::io::Read as _;
                                let cap = if explicit {
                                    meta.len() as usize
                                } else {
                                    (meta.len().min(ctx.max_file_size as u64)) as usize
                                };
                                let mut bytes = Vec::with_capacity(cap);
                                if explicit {
                                    if file.read_to_end(&mut bytes).is_err() {
                                        return WalkState::Continue;
                                    }
                                } else {
                                    let max = ctx.max_file_size as u64;
                                    if (&mut file)
                                        .take(max.saturating_add(1))
                                        .read_to_end(&mut bytes)
                                        .is_err()
                                        || bytes.len() as u64 > max
                                    {
                                        return WalkState::Continue;
                                    }
                                }
                                AdapterBuf::Owned(bytes)
                            };
                            let d: &[u8] = match &mut buf {
                                AdapterBuf::Mapped(mf) => mf.as_live_slice(),
                                AdapterBuf::Owned(bytes) => bytes,
                            };
                            if let Some(t0) = t0 {
                                READ_NS
                                    .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                            }
                            let can_stream_early = cache.is_none()
                                && !args.list_files
                                && !ctx.wants_facts()
                                && !args.count
                                && !args.invert_match
                                && !args.files_without_match
                                && !args.json
                                && args.chunk.is_none()
                                && (args.quiet || args.files_with_matches);
                            if can_stream_early {
                                stream_via = None;
                                streamed_early = true;
                                let sink_ref = sink.get_or_insert_with(|| {
                                    HitSink::new(&args, HitSink::build_byte(&args))
                                });
                                rgx_core::process_each(
                                    &registry,
                                    &path_str,
                                    d,
                                    0,
                                    &ctx,
                                    &mut |found| {
                                        let t3 = profile.then(std::time::Instant::now);
                                        if stream_via.is_none() && found.via != "raw" {
                                            stream_via = Some(found.via);
                                        }
                                        if found.path == path_str
                                            && found.via == "raw"
                                            && !keep_binary
                                            && unit_is_binary(&args, &found.bytes)
                                        {
                                            raw_is_binary = true;
                                            return true;
                                        }
                                        let hit = if unit_searcher(
                                            raw.get_or_insert_with(|| RawState::new(&args)),
                                            &found,
                                            &path_str,
                                            keep_binary && !args.text,
                                        )
                                        .search_slice(&found.bytes, sink_ref)
                                        .is_ok()
                                        {
                                            sink_ref.take_hit(
                                                || path_for_hit(args.no_filename, &found.path),
                                                found.via,
                                            )
                                        } else {
                                            None
                                        };
                                        if let Some(t3) = t3 {
                                            SEARCH_NS.fetch_add(
                                                t3.elapsed().as_nanos() as u64,
                                                Ordering::Relaxed,
                                            );
                                        }
                                        if let Some(hit) = hit {
                                            let real_hit = keep_binary || !hit.binary;
                                            let same_file = found.path == path_str;
                                            hits.push(hit);
                                            if real_hit
                                                && (args.quiet
                                                    || (args.files_with_matches && same_file))
                                            {
                                                return false;
                                            }
                                        }
                                        true
                                    },
                                )
                            } else {
                                let content_key = memo
                                    .as_ref()
                                    .and_then(|k| k.derive_content(&cache::content_hash(d)));
                                let units = match (&cache, &content_key) {
                                    (Some(c), Some(ck)) => c.extract_once(ck, &path_str, || {
                                        let mut fresh = Vec::new();
                                        let fell = rgx_core::process(
                                            &registry, &path_str, d, 0, &ctx, &mut fresh,
                                        );
                                        if fell { None } else { Some(fresh) }
                                    }),
                                    _ => {
                                        let mut fresh = Vec::new();
                                        let fell = rgx_core::process(
                                            &registry, &path_str, d, 0, &ctx, &mut fresh,
                                        );
                                        if fell { None } else { Some(fresh) }
                                    }
                                };
                                match units {
                                    Some(units) => {
                                        for mut f in units {
                                            f.path = cache::restamp(&f.path, &path_str);
                                            founds.push(f);
                                        }
                                        if let (Some(c), Some(k), Some(ck)) =
                                            (&cache, &key, &content_key)
                                        {
                                            c.put_alias(k, ck);
                                        }
                                        false
                                    }
                                    None => {
                                        let raw_bytes = match buf {
                                            AdapterBuf::Mapped(ref mut mf) => {
                                                mf.as_live_slice().to_vec()
                                            }
                                            AdapterBuf::Owned(bytes) => bytes,
                                        };
                                        read_data = Some(raw_bytes);
                                        true
                                    }
                                }
                            }
                        };
                        if let Some(t1) = t1 {
                            let elapsed_ns = t1.elapsed().as_nanos() as u64;
                            if profile {
                                PROC_NS.fetch_add(elapsed_ns, Ordering::Relaxed);
                            }
                            if tv_hint_active && !passthrough {
                                hint_files_w.fetch_add(1, Ordering::Relaxed);
                                hint_ns_w.fetch_add(elapsed_ns, Ordering::Relaxed);
                                let via = founds
                                    .first()
                                    .map(|f| f.via)
                                    .or(stream_via)
                                    .unwrap_or("adapter");
                                if let Ok(mut map) = hint_map_w.lock() {
                                    *map.entry(via).or_insert(0) += elapsed_ns;
                                }
                            }
                        }
                        if let Some(lb) = listed_batcher.as_mut() {
                            if passthrough {
                                return lb.push(path);
                            }
                            let mut prev_path: Option<&str> = None;
                            for found in &founds {
                                if prev_path == Some(found.path.as_str()) {
                                    continue;
                                }
                                prev_path = Some(found.path.as_str());
                                if lb.push_str(&found.path, path) == WalkState::Quit {
                                    return WalkState::Quit;
                                }
                            }
                            return WalkState::Continue;
                        }
                        if passthrough && !streamed_early {
                            do_raw = true;
                        } else if streamed_early {
                            // Hits were already collected incrementally via `process_each`.
                        } else if let Some(budget) = args.chunk {
                            for found in &founds {
                                let t3 = profile.then(std::time::Instant::now);
                                if found.path == path_str
                                    && found.via == "raw"
                                    && !keep_binary
                                    && unit_is_binary(&args, &found.bytes)
                                {
                                    raw_is_binary = true;
                                    continue;
                                }
                                let mut sink = RangeSink::new(
                                    args.quiet,
                                    args.max_count,
                                    compiled_byte_arc(&args),
                                );
                                if unit_searcher(
                                    raw.get_or_insert_with(|| RawState::new(&args)),
                                    found,
                                    &path_str,
                                    keep_binary && !args.text,
                                )
                                .search_slice(&found.bytes, &mut sink)
                                .is_ok()
                                    && sink.count > 0
                                {
                                    let chunks =
                                        build_chunks(found.via, &found.bytes, &sink.ranges, budget);
                                    if !chunks.is_empty() {
                                        chunk_hits.push(ChunkHit {
                                            path: found.path.clone(),
                                            via: found.via,
                                            count: sink.count,
                                            binary: sink.binary,
                                            chunks,
                                        });
                                    }
                                }
                                if let Some(t3) = t3 {
                                    SEARCH_NS.fetch_add(
                                        t3.elapsed().as_nanos() as u64,
                                        Ordering::Relaxed,
                                    );
                                }
                            }
                        } else {
                            let sink_ref = sink.get_or_insert_with(|| {
                                HitSink::new(&args, HitSink::build_byte(&args))
                            });
                            for found in &founds {
                                let t3 = profile.then(std::time::Instant::now);
                                if found.path == path_str
                                    && found.via == "raw"
                                    && !keep_binary
                                    && unit_is_binary(&args, &found.bytes)
                                {
                                    raw_is_binary = true;
                                    continue;
                                }
                                if unit_searcher(
                                    raw.get_or_insert_with(|| RawState::new(&args)),
                                    found,
                                    &path_str,
                                    keep_binary && !args.text,
                                )
                                .search_slice(&found.bytes, sink_ref)
                                .is_ok()
                                    && let Some(hit) = sink_ref.take_hit(
                                        || path_for_hit(args.no_filename, &found.path),
                                        found.via,
                                    )
                                {
                                    hits.push(hit);
                                }
                                if let Some(t3) = t3 {
                                    SEARCH_NS.fetch_add(
                                        t3.elapsed().as_nanos() as u64,
                                        Ordering::Relaxed,
                                    );
                                }
                            }
                        }
                    }
                    if do_raw {
                        let t3 = profile.then(std::time::Instant::now);
                        let mut venturi_done = false;
                        if args.chunk.is_none()
                            && rgx_core::json_venturi::is_json_or_ndjson_path(path)
                            && (json_projection.is_some()
                                || (ndjson_prefilter.is_some()
                                    && rgx_core::json_venturi::is_ndjson_path(path)))
                        {
                            let raw_state = raw.get_or_insert_with(|| RawState::new(&args));
                            let fmt = LineFmt {
                                multi,
                                lines,
                                context,
                                heading,
                                color: color_resolved(args.color.as_deref()),
                                column: args.column,
                                max_columns: args.max_columns,
                            };
                            if let Ok(Some(maybe_hit)) = try_venturi_json_search(
                                raw_state,
                                path,
                                &path_lossy,
                                &mut read_data,
                                &mut prefetched,
                                ctx.max_file_size as u64,
                                &explicit_paths,
                                &args,
                                json_projection.as_deref(),
                                ndjson_prefilter.as_deref(),
                                keep_binary,
                                &mut raw_is_binary,
                                &mut known_len,
                                fmt,
                            ) {
                                if let Some(hit) = maybe_hit {
                                    hits.push(hit);
                                }
                                venturi_done = true;
                            }
                        }
                        let path_str;
                        if venturi_done {
                        } else if let Some(budget) = args.chunk {
                            path_str = if args.no_filename {
                                String::new()
                            } else {
                                slash_path(&path_lossy)
                            };
                            let ch = match &read_data {
                                Some(data) => chunk_search_buf(data, &path_str, &args, budget),
                                None => {
                                    chunk_search(path, &path_str, &args, budget, &explicit_paths)
                                }
                            };
                            if let Ok(Some(ch)) = ch {
                                chunk_hits.push(ch);
                            }
                        } else if let Some(data) = &read_data {
                            path_str = if args.no_filename {
                                String::new()
                            } else {
                                slash_path(&path_lossy)
                            };
                            let raw = raw.get_or_insert_with(|| RawState::new(&args));
                            raw.sink.begin_file(
                                args.no_filename,
                                &path_str,
                                LineFmt {
                                    multi,
                                    lines,
                                    context,
                                    heading,
                                    color: color_resolved(args.color.as_deref()),
                                    column: args.column,
                                    max_columns: args.max_columns,
                                },
                            );
                            if let Ok(Some(hit)) = raw_search_buf(
                                raw,
                                data,
                                &path_str,
                                &args,
                                keep_binary,
                                &mut raw_is_binary,
                            ) {
                                hits.push(hit);
                            }
                        } else {
                            let raw = raw.get_or_insert_with(|| RawState::new(&args));
                            raw.sink.begin_file(
                                args.no_filename,
                                &path_lossy,
                                LineFmt {
                                    multi,
                                    lines,
                                    context,
                                    heading,
                                    color: color_resolved(args.color.as_deref()),
                                    column: args.column,
                                    max_columns: args.max_columns,
                                },
                            );
                            if let Ok(Some(hit)) = raw_search(
                                raw,
                                path,
                                &args,
                                keep_binary,
                                &mut raw_is_binary,
                                ctx.max_file_size as u64,
                                &explicit_paths,
                                prefetched,
                            ) {
                                hits.push(hit);
                            }
                            known_len = Some(raw.last_len);
                        }
                        if let Some(t3) = t3 {
                            SEARCH_NS.fetch_add(t3.elapsed().as_nanos() as u64, Ordering::Relaxed);
                        }
                    }
                    let before = hits.len() + chunk_hits.len();
                    if !keep_binary {
                        hits.retain(|h| !h.binary);
                        chunk_hits.retain(|c| !c.binary);
                    }
                    // Binary files dropped by walk provenance do not count as `-L` misses.
                    let suppressed = raw_is_binary || before > hits.len() + chunk_hits.len();
                    let had_no_hit = !suppressed && hits.is_empty() && chunk_hits.is_empty();
                    if args.json && hits.is_empty() && chunk_hits.is_empty() {
                        let bytes_searched = if suppressed {
                            0
                        } else {
                            known_len
                                .or_else(|| read_data.as_ref().map(|d| d.len() as u64))
                                .unwrap_or_else(|| {
                                    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
                                })
                        };
                        let elapsed_ns = file_started
                            .map(|s| s.elapsed().as_nanos() as u64)
                            .unwrap_or(0);
                        let st = JsonStats {
                            searches: 1,
                            searches_with_match: u64::from(before > 0),
                            bytes_searched,
                            elapsed_ns,
                            ..JsonStats::default()
                        };
                        if json_miss_batcher.push(st) == WalkState::Quit {
                            return WalkState::Quit;
                        }
                    }
                    if !args.files_without_match {
                        for mut hit in hits.drain(..) {
                            if args.json {
                                let elapsed = file_started
                                    .map(|s| s.elapsed().as_nanos() as u64)
                                    .unwrap_or(0);
                                if txw.send(Some(json_msg(hit, elapsed))).is_err() {
                                    return WalkState::Quit;
                                }
                            } else if !args.only_matching
                                && args.replace.is_none()
                                && !args.count
                                && !args.files_with_matches
                                && !quiet
                                && !(hit.binary && !args.text)
                            {
                                // Keep per-file messages separate when sorting or inserting cross-file `--` context breaks.
                                if args.sort.is_some() || context {
                                    let bytes = text_msg(
                                        LineFmt {
                                            multi,
                                            lines,
                                            context,
                                            heading,
                                            color: color_resolved(args.color.as_deref()),
                                            column: args.column,
                                            max_columns: args.max_columns,
                                        },
                                        &hit,
                                    );
                                    if txw.send(Some(Msg::Text(bytes))).is_err() {
                                        return WalkState::Quit;
                                    }
                                } else {
                                    match hit.formatted.take() {
                                        Some(bytes) => {
                                            if text_batcher.push_bytes(&bytes) == WalkState::Quit {
                                                return WalkState::Quit;
                                            }
                                        }
                                        None => {
                                            text_msg_into(
                                                &mut text_scratch,
                                                LineFmt {
                                                    multi,
                                                    lines,
                                                    context,
                                                    heading,
                                                    color: color_resolved(args.color.as_deref()),
                                                    column: args.column,
                                                    max_columns: args.max_columns,
                                                },
                                                &hit,
                                            );
                                            if text_batcher.push_bytes(&text_scratch)
                                                == WalkState::Quit
                                            {
                                                return WalkState::Quit;
                                            }
                                        }
                                    }
                                }
                            } else if txw.send(Some(Msg::Hit(hit))).is_err() {
                                return WalkState::Quit;
                            }
                        }
                        for ch in chunk_hits.drain(..) {
                            if txw.send(Some(Msg::Chunks(ch))).is_err() {
                                return WalkState::Quit;
                            }
                        }
                    }
                    if had_no_hit
                        && args.files_without_match
                        && txw
                            .send(Some(Msg::Listed(slash_path(&path_lossy))))
                            .is_err()
                    {
                        return WalkState::Quit;
                    }
                    WalkState::Continue
                })
            });
            if let Some(sink) = sorted_sink {
                let sorted = match Arc::try_unwrap(sink) {
                    Ok(s) => s.finalize(),
                    Err(arc) => SortedSink::finalize_shared(&arc),
                };
                if !sorted.is_empty() {
                    let _ = tx.send(Some(Msg::ListedBatch(sorted)));
                }
            }
            if let Some(ref ds) = direct_shared
                && let Ok(mut g) = ds.lock()
            {
                let _ = g.flush();
            };
        }
        drop(tx);
        printer.join().unwrap_or(false) || listed_any.load(Ordering::Relaxed)
    });
    buffered.flush().ok();

    if let Some(target) = tv_hint_target {
        let wall_ms = query_t0.elapsed().as_millis() as u64;
        let files = hint_adapter_files.load(Ordering::Relaxed);
        let adapter_ms = hint_adapter_ns.load(Ordering::Relaxed) / 1_000_000;
        let by_adapter: Vec<(&'static str, u64)> = hint_by_adapter
            .lock()
            .map(|m| m.iter().map(|(&k, &ns)| (k, ns / 1_000_000)).collect())
            .unwrap_or_default();
        if let Some(tip) = format_tv_hint(&target, wall_ms, files, adapter_ms, &by_adapter) {
            eprintln!("{tip}");
        }
    }

    if std::env::var_os("RGX_PROFILE").is_some() {
        let mut rows = rgx_core::profile_dump();
        rows.sort_by_key(|&(_, _, t)| std::cmp::Reverse(t));
        for (name, calls, ns) in rows {
            eprintln!(
                "adapter {name}: {calls} calls, {:?}",
                std::time::Duration::from_nanos(ns)
            );
        }
        eprintln!(
            "profile: read={:?} process={:?} search={:?}",
            std::time::Duration::from_nanos(READ_NS.load(Ordering::Relaxed)),
            std::time::Duration::from_nanos(PROC_NS.load(Ordering::Relaxed)),
            std::time::Duration::from_nanos(SEARCH_NS.load(Ordering::Relaxed)),
        );
        let shape = describe_query_shape(&args);
        eprintln!("query: {shape}");
    }
    Ok(any)
}

pub(crate) const MAX_ARCHIVE_MEMBERS: usize = 4096;

pub(crate) static READ_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) static PROC_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) static SEARCH_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sinks::{json_end, print_json};
    use rgx_core::regex::ByteRegex;

    fn found(path: &str, via: &'static str) -> rgx_core::Found {
        rgx_core::Found {
            path: path.into(),
            bytes: b"line
"
            .to_vec(),
            via,
        }
    }

    fn args_of(argv: &[&str]) -> Args {
        Args::parse_from(argv).expect("args")
    }

    const FILE: &str = "dir/report.pdf";

    #[test]
    fn adapter_text_is_searched_without_binary_detection() {
        let mut raw = RawState::new(&args_of(&["rgx", "needle"]));
        for (unit, want) in [
            (
                found("dir/report.crt", "x509"),
                engine::RgxBinaryDetection::None,
            ),
            (
                found("dir/page.html", "html"),
                engine::RgxBinaryDetection::None,
            ),
            (
                found("dir/deck.pptx", "office"),
                engine::RgxBinaryDetection::None,
            ),
            // Decompressed single-file member (`via == "raw"`, distinct inner path).
            (
                found("dir/big.br/big", "raw"),
                engine::RgxBinaryDetection::None,
            ),
            // Raw passthrough of the file's own bytes.
            (found(FILE, "raw"), engine::RgxBinaryDetection::Quit(0)),
        ] {
            assert_eq!(
                unit_searcher(&mut raw, &unit, FILE, false).binary_detection(),
                want,
                "path={}: the wrong searcher, so the wrong binary rule",
                unit.path
            );
        }
    }

    #[test]
    fn a_nul_in_adapter_text_still_counts() {
        let args = args_of(&["rgx", "-c", "needle"]);
        let bytes = b"head needle\n\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\ntail needle\n";
        let byte = Arc::new(ByteRegex::new(b"needle").unwrap());
        let mut raw = RawState::new(&args);

        let mut sink = HitSink::new(&args, Some(byte.clone()));
        unit_searcher(&mut raw, &found("dir/report.crt", "x509"), FILE, false)
            .search_slice(bytes, &mut sink)
            .unwrap();
        assert_eq!(sink.count, 2, "the NUL ate the file");
        assert!(!sink.binary, "adapter text is not the container");

        let mut sink = HitSink::new(&args, Some(byte));
        unit_searcher(&mut raw, &found(FILE, "raw"), FILE, false)
            .search_slice(bytes, &mut sink)
            .unwrap();
        assert_eq!(sink.count, 0, "the file's own bytes keep the NUL rule");
    }

    #[test]
    fn a_named_binary_file_is_searched_as_text() {
        let args = args_of(&["rgx", "needle"]);
        let bytes = b"head needle\n\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\ntail needle\n";
        let byte = Arc::new(ByteRegex::new(b"needle").unwrap());
        let mut raw = RawState::new(&args);

        let mut sink = HitSink::new(&args, Some(byte));
        unit_searcher(&mut raw, &found(FILE, "raw"), FILE, true)
            .search_slice(bytes, &mut sink)
            .unwrap();
        assert_eq!(sink.count, 2, "a named binary file is searched as text");
        assert!(sink.binary, "and the NUL is reported, not obeyed");
    }

    #[test]
    fn json_end_stats_belong_to_the_file_they_close() {
        let args = args_of(&["rgx", "needle", "--json"]);
        let mut out: Vec<u8> = Vec::new();
        let mut open = String::new();
        let mut st = JsonStats::default();
        let mut bin: Option<u64> = None;
        let mut total = JsonStats::default();

        for (path, len) in [("a.txt", 11u64), ("b.txt", 22u64)] {
            let mut sink = HitSink::new(&args, HitSink::build_byte(&args));
            let mut searcher = make_searcher(&args);
            searcher.search_slice(b"needle one\n", &mut sink).unwrap();
            let mut hit = sink.take_hit(|| path.to_string(), "raw").expect("a hit");
            hit.bytes_searched = Some(len);
            print_json(&mut out, &hit, &mut open, &mut st, &mut bin, &mut total, 0);
        }
        json_end(&mut out, &open, bin, &st);
        total.merge(&st);

        let text = String::from_utf8_lossy(&out);
        let ends: Vec<_> = text
            .lines()
            .filter_map(|l| rgx_core::tanukijson::parse(l).ok())
            .filter(|a| {
                let v = a.root();
                v.get(a, "type").and_then(|t| t.as_str(a)) == Some("end")
            })
            .collect();
        assert_eq!(ends.len(), 2, "one end per file: {text}");
        for (arena, (want_path, want_len)) in ends.iter().zip([("a.txt", 11u64), ("b.txt", 22u64)])
        {
            let v = arena.root();
            let d = v.get(arena, "data").expect("end has data");
            let p = d.get(arena, "path").expect("data.path");
            assert_eq!(
                p.get(arena, "text").and_then(|t| t.as_str(arena)),
                Some(want_path),
                "end record order: {text}"
            );
            let s = d.get(arena, "stats").expect("end has stats");
            assert_eq!(
                s.get(arena, "searches").and_then(|n| n.as_u64()),
                Some(1),
                "{want_path} searches: {text}"
            );
            assert_eq!(
                s.get(arena, "searches_with_match").and_then(|n| n.as_u64()),
                Some(1),
                "{want_path} searches_with_match: {text}"
            );
            assert_eq!(
                s.get(arena, "bytes_searched").and_then(|n| n.as_u64()),
                Some(want_len),
                "{want_path} bytes_searched: {text}"
            );
        }
        // The summary is the sum of both files, never one file counted twice.
        assert_eq!(total.searches, 2, "{text}");
        assert_eq!(total.bytes_searched, 33, "{text}");
    }

    #[test]
    fn tv_hint_eligibility_respects_tty_flags_and_existing_store() {
        let dir = std::env::temp_dir().join(format!("rgx-hint-elig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.to_string_lossy().into_owned();
        let paths = vec![target.clone()];

        let base = args_of(&["rgx", "needle", &target]);
        assert_eq!(tv_hint_eligible(&base, true, &paths), Some(target.clone()));
        assert_eq!(tv_hint_eligible(&base, false, &paths), None);

        for silenced in [
            args_of(&["rgx", "--quiet", "needle", &target]),
            args_of(&["rgx", "--json", "needle", &target]),
            args_of(&["rgx", "--files", &target]),
            args_of(&["rgx", "--engine", "rgx", "needle", &target]),
            args_of(&["rgx", "--no-ignore", "needle", &target]),
            args_of(&["rgx", "-t", "pdf", "needle", &target]),
        ] {
            assert_eq!(tv_hint_eligible(&silenced, true, &paths), None);
        }

        std::fs::create_dir_all(dir.join(".rgx-tv")).unwrap();
        std::fs::write(dir.join(".rgx-tv").join("manifest.tvm"), b"stub").unwrap();
        assert_eq!(tv_hint_eligible(&base, true, &paths), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_tv_hint_filters_fast_runs_and_ranks_top_adapters() {
        assert_eq!(
            format_tv_hint("corpus", 500, 10, 450, &[("safetensors", 450)]),
            None
        );
        assert_eq!(
            format_tv_hint("corpus", 1200, 10, 200, &[("safetensors", 200)]),
            None
        );
        assert_eq!(format_tv_hint("corpus", 1200, 0, 900, &[]), None);

        let tip = format_tv_hint(
            "corpus",
            1150,
            7,
            980,
            &[
                ("sqlite", 120),
                ("safetensors", 510),
                ("glb", 300),
                ("zip", 50),
            ],
        )
        .expect("slow adapter-heavy run emits tip");
        assert!(tip.contains("1.15s decoding 7 structured file(s)"), "{tip}");
        assert!(tip.contains("(safetensors, glb, sqlite)"), "{tip}");
        assert!(tip.contains("rgx --tv-build corpus"), "{tip}");
    }
}
