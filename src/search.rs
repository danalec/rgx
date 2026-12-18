// SPDX-License-Identifier: Apache-2.0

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

/// The pattern the in-house engine should compile, as text.
///
/// `-F` escapes and `-w` wraps, the same way `build_replace_regex` does, so the
/// in-house engine sees the same pattern `grep-regex` was handed. `-S` resolves
/// to plain case-insensitive when the pattern has no upper-case character,
/// which is rg's own rule.
/// Refuse a pattern the in-house engine cannot compile, the way rg does.
///
/// `build_byte` answers `None` for a pattern outside the byte-mode subset, and
/// every caller reads that as "no matcher" and searches nothing: exit 1, no
/// output, no explanation. rg exits 2 with a parse error. On a terminal the two
/// are indistinguishable — "no match" and "I could not read your question" look
/// identical — and the second is the wrong answer to give.
///
/// Compiled once, here, with the same three flags `compiled_byte_arc` uses, so
/// the check and the search cannot disagree about what compiles.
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
        // `--column`/`--vimgrep` prints `{path}:{line}:{col}:{text}`, so the
        // line number is in every output line whether or not `-n` was given.
        args.line_number || args.column || args.json || std::io::stdout().is_terminal()
    }
}

/// Build the searcher the binary drives.
///
/// The engine is chosen by `RGX_ENGINE`; see [`engine::Mode`]. The in-house
/// matcher is built only when the mode can use it, so the default path does no
/// extra work.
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
        // The library default 64 KiB stands: raising it to 256 KiB to cut
        // ReadFile syscalls measured *slower* (50 ms against 43 on the
        // 246 MB corpus for an absent literal) — the two bit maps grow
        // with the fill and evict the haystack from L2. Filed as a negative.
        ..RgxConfig::default()
    };
    // The pattern comes from the process-wide memo rather than a compile of its
    // own; `build_byte` resolves the same `(pattern, ignore_case)` key the
    // `ignore_case` arithmetic above used to build.
    let byte = HitSink::build_byte(args);
    CompatSearcher::new(config, byte, mode)
}

/// Per-worker reusable state for the raw path. Building a `Searcher`
/// allocates internal line buffers; creating one per file (thousands of
/// times per corpus walk) is pure overhead. Same for the head-sniff
/// scratch buffer.
pub(crate) struct RawState {
    /// The length `raw_search_inner` derived for the file it just searched
    /// (the fill-derived length). It lives here rather than in an
    /// out-parameter so the call stays within the argument count the lint
    /// allows -- the state is per worker, so there is nothing to race.
    pub(crate) last_len: u64,
    pub(crate) searcher: CompatSearcher,
    /// Binary detection off, for the two places where the bytes handed to the
    /// searcher are not the file's own: the binary-prefix path, where the
    /// caller already cut the buffer at the NUL and `grep-searcher` would
    /// stop again inside it; and the adapter path, where the unit is text an
    /// adapter produced. The NUL heuristic describes the *container* — a DER
    /// certificate is binary whatever its description says — and applying it
    /// to the description loses the file: `BinaryDetection::Quit` reports
    /// nothing at all once a NUL sits in the first 64 KiB, so a single stray
    /// NUL in a rendered field took the whole `.crt` out of `-c`, out of `-l`
    /// and out of the exit status, where `rg` had counted it. See
    /// `x509`'s `iPAddress`, which is how that NUL got there.
    pub(crate) text_searcher: CompatSearcher,
    /// ripgrep's rule for a path the user NAMED, which is not the rule for a
    /// path the walk turned up. See `raw_search`.
    pub(crate) convert_searcher: CompatSearcher,
    pub(crate) sink: HitSink,
    pub(crate) head: Vec<u8>,
}

impl RawState {
    pub(crate) fn new(args: &Args) -> Self {
        // See `text_searcher`: this one never treats a NUL as binary, for
        // either of the two callers that need bytes the file's own binary
        //-ness says nothing about.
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
        // All three searchers this worker builds share ONE compiled pattern,
        // from the process-wide memo `HitSink::build_byte` reads. They used to
        // each call `engine::build_byte_regex`, which is a full NFA->DFA build
        // plus its VM tables, so a `-j32` run compiled one pattern 96 times
        // (3 searchers x 32 workers) before searching a byte.
        let byte = HitSink::build_byte(args);
        Self {
            last_len: 0,
            searcher: make_searcher(args),
            text_searcher: CompatSearcher::new(no_binary, byte.clone(), mode),
            convert_searcher: CompatSearcher::new(convert, byte, mode),
            sink: HitSink::new(args, HitSink::build_byte(args)),
            head: vec![0u8; SNIFF],
        }
    }
}

pub(crate) const SNIFF: usize = 64 * 1024;

/// How large the per-worker read buffer may grow before it is given back.
///
/// Grown, never shrunk. `raw_search` grows `st.head` to the file's length and
/// reads into it; past this threshold it `truncate`s back to `SNIFF` and
/// `shrink_to`s the allocation away, and the next medium file grows it again —
/// `Vec::resize(n, 0)` zero-fills every byte from `SNIFF` to `n` immediately
/// before the read overwrites all of it. A corpus of larger files therefore
/// pays a full memset of every file on top of the read, plus a malloc/free
/// pair each.
///
/// Measured on 12 x 4 MiB files (48 MiB), `-c 'pub fn'`, best of 5 after a
/// warmup:
///
/// ```text
///   threshold   1 MiB (was)   56.0 ms
///   threshold   4 MiB (now)   50.4 ms    -10%
///   threshold   8 MiB (tried) 49.6 ms    -11.4%, and 8x the retained memory
/// ```
///
/// 4 MiB is the setting because it captures the whole win on this corpus — a
/// 4 MiB file is not `>` 4 MiB, so it is never given back — at half the
/// retention of the 8 MiB that measured 0.8 ms better still.
///
/// **What this costs.** Retention is the largest file a worker saw, capped by
/// this, times the worker count: at `-j32` a corpus of 4 MiB files retains
/// ~128 MiB instead of ~32 MiB. That is a deliberate memory-for-time trade and
/// it is the only reason the number is 4 and not 1. A worker that never sees a
/// file this size is unaffected, so a source tree of normal files pays nothing
/// either way.
pub(crate) const HEAD_KEEP_MAX: usize = 4 * 1024 * 1024;

/// Which searcher reads a unit an adapter chain produced.
///
/// The NUL heuristic describes the *file on disk*, and a unit is not always the
/// file on disk. Anything a container produced must be read without it: the
/// container's binary-ness says nothing about the bytes the adapter rendered.
///
/// **Neither field on `Found` carries that alone, so the test is the pair.**
/// `path` alone cannot: an adapter's `Outcome::Text` keeps the container's own
/// path, so every rendering adapter looked like a plain file and the container's
/// NULs decided its fate. `fbx` copied 287,991 of them out of `duck.fbx` and
/// `Quit` reported nothing at all, on a file whose 1,987 node names `rg` counts.
/// `via` alone cannot either: it says `"raw"` both for the passthrough and for
/// the extensionless member a single-file decompressor leaves behind, and that
/// member's bytes are the container's, not the file's. `brotli_big.plain` has a
/// 40 KB random section whose first NUL is at offset 305, so `rgx -c hello
/// crates/rgx-adapters-archive/testdata/brotli_big_q0.br` reported nothing while
/// the same file uncompressed reported 20: the decoder produced all 120,552
/// bytes and the budget was not close — the searcher quit at a NUL the payload
/// legitimately contains.
///
/// The conjunction separates all three cases. A unit is the file's own bytes
/// only when the path is the walked file's AND no adapter produced it:
/// passthrough passes both, a rendered unit fails `via`, and a decompressed
/// member fails `path`.
///
/// This is not cosmetic. `BinaryDetection::Quit` reports **nothing at all**
/// once a NUL sits in the first 64 KiB — not the lines before it — so one
/// stray NUL in a rendered field dropped the whole file from `-c`, from `-l`
/// and from the exit status, on a file `rg` had counted. The x509 adapter's
/// `iPAddress` is the concrete case: tag `0x87` is an OCTET STRING,
/// `str::from_utf8` accepts it, and a zero-address SAN printed twenty NULs
/// into a text description of a certificate `rg` reads perfectly well.
///
/// `raw.searcher` is untouched, so a real binary file that no adapter claims
/// keeps `rg`'s behaviour byte for byte. That is the whole point of asking the
/// pair and not the union.
pub(crate) fn unit_searcher<'a>(
    raw: &'a mut RawState,
    found: &rgx_core::Found,
    path_str: &str,
    named_binary: bool,
) -> &'a mut CompatSearcher {
    if found.path == path_str && found.via == "raw" {
        // The unit IS the file's own bytes, so it carries the file's binary
        // rule -- and the rule is about where the path came from. rg sets
        // `convert` for a path the user NAMED: the whole buffer is searched
        // and the NUL is reported. A path the walk turned up keeps `quit`,
        // which drops the file whole. The raw path draws the same line, and
        // a unit that is the file's own bytes has to draw it too: a file
        // that carries a note beside its bytes is searched here, and a
        // binary one that `rg` counts must be counted here as well.
        if named_binary {
            &mut raw.convert_searcher
        } else {
            &mut raw.searcher
        }
    } else {
        &mut raw.text_searcher
    }
}

/// The file's own binary rule, for a unit that IS the file's own bytes.
///
/// The raw path sniffs the head and drops the whole file when it finds a
/// NUL, and `rg` does not count a binary file it never looked at as a file
/// without a match. The unit path had no such rule: a file that carries a
/// note beside its bytes was searched as a unit, so a binary one was
/// counted as a miss in `--files-without-match` -- and `rg` does not list
/// the binary files it never looked at.
///
/// The sniff is the file's, so it runs on the unit that IS the file's bytes.
/// A note is text by construction, and the rule below does not fire on it.
pub(crate) fn unit_is_binary(args: &Args, bytes: &[u8]) -> bool {
    if args.text {
        return false;
    }
    let head = &bytes[..SNIFF.min(bytes.len())];
    binary_cut(head, forced_bom_of(args)).is_some()
}

/// Files at or below this are slurped into the reusable scratch buffer
/// instead of being mmap'd: mmap page faults lose to a single read() for
/// small files (this is also rg's own conclusion — see the ripgrep FAQ on
/// why directory search avoids mmap). Large files keep the mmap path.
pub(crate) const BUFFER_PATH_MAX: u64 = 16 * 1024 * 1024;

/// Where to cut `head` for the binary branch, or `None` when the NUL
/// heuristic does not fire at all.
///
/// The index is a raw offset into `head` only when there is no mark. With a
/// mark the heuristic runs on the DECODED head, so the NUL that decided it is
/// a byte of the text and not an offset into the file, and the answer is
/// `Some(head.len())` — no cut, because no prefix of the raw file separates
/// the text before that NUL from the text after it.
///
/// `rg`'s binary detection lives inside its searcher, so it runs on what the
/// searcher hands the matcher, and a byte-order mark has already been decoded
/// by that point: `Searcher::search_slice` settles the mark and switches to
/// the decoding reader *before* it looks for the binary byte. This head sniff
/// runs earlier and outside the searcher, so on a marked buffer it was
/// reading a different stream than the reference was.
///
/// That is the whole of the PowerShell `.psd1` divergence. UTF-16LE
/// interleaves `00` after every ASCII character, so a data file holding an
/// ordinary `@{ ... }` hashtable is `00`-dense from its first byte; sniffing
/// the raw file called every one of them binary, line output was suppressed,
/// and `rgx` printed nothing at all where ripgrep printed the line. Decoding
/// the head first is what makes the two agree, and it is the same order the
/// searcher uses (`searcher.rs`, `bom_sniffing`).
///
/// The unmarked arm is the whole corpus and stays a single `memchr`, which is
/// why the decode sits behind the mark: only a file opening with `ef bb bf`,
/// `ff fe` or `fe ff` pays for it, and that is a handful of files in any tree.
pub(crate) fn binary_cut(head: &[u8], forced: Option<rgx_core::encoding::Bom>) -> Option<usize> {
    // A declared `-E` encoding: the heuristic runs on the decoded head,
    // exactly as it does behind a mark. NUL-dense UTF-16 is binary before
    // that decode and text after it, and the decode is what the matcher
    // will see, so asking the raw bytes is asking a different question.
    if let Some(bom) = forced {
        let decoded = rgx_core::encoding::force_decode(bom, head);
        return rgx_core::memchr::memchr(b'\x00', &decoded).map(|_| head.len());
    }
    let Some(bom) = rgx_core::encoding::sniff(head) else {
        return rgx_core::memchr::memchr(b'\x00', head);
    };
    // UTF-8 (with or without BOM) is a no-op copy past the BOM, so a
    // borrowed slice is enough. UTF-16/UTF-16BE has to be expanded into a
    // fresh buffer first; the head may end mid-code-unit, so the
    // decoder emits a replacement character (which is never NUL) and
    // a truncated head can neither invent nor hide one.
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

/// Search a file that no adapter claims. Files ≤16 MB are read once into a
/// reusable buffer; bigger files are searched through the mmap path and
/// never slurped into heap memory.
///
/// rg semantics for binary data: matches *before* the first NUL byte count
/// for the exit code, `-l` and `-c`, but line output is suppressed unless
/// `-a` is given. `BinaryDetection::quit` alone cannot deliver that — when
/// the NUL shares the first buffer with a match it reports nothing — so the
/// head sniff finds an early NUL and we search only the prefix before it.
///
/// `keep_binary` is [`keeps_binary_walk_hits`] for this path, and it decides
/// whether a binary file is searched past the NUL at all. See the branch
/// below; the short version is that a walked binary file is dropped whole by
/// the caller, so searching the rest of it cannot reach any output.
/// Read whatever the head read did not already take, if anything.
///
/// The head read is `take(SNIFF)`, so a file under the sniff window arrives
/// whole and the second read is a syscall that returns zero. That is not a
/// detail: measured over the same 4,000 files with no rgx code in the loop,
/// `open` plus two reads costs 38.0 us a file and `open` plus `close` costs
/// 26.6 us, so the wasted call is a quarter of what it takes to open the
/// file at all. On the 56,407-file registry walk it is 56,407 wasted
/// syscalls, and the per-file search cost is 36.8 us in total -- this is
/// five of those.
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

/// How many bytes the magic probe reads.
///
/// The longest magic in the registry is eight bytes (`BORG_SEG`) and the
/// probe reads a window rather than exactly the magic, so a longer prefix
/// added later still fits without touching this. Sixteen bytes is one read.
pub(crate) const MAGIC_PROBE: usize = 16;

/// true if the file's first bytes claim an adapter that its name does not.
///
/// **This is the one read the raw path does not need, and it buys the reach
/// of the formats that do not name themselves.** A file no adapter claims by
/// extension is searched raw, and the raw path opens the file anyway; this
/// is the second open, and it is paid only for the files that reach it. It
/// reads a window, not the file: the answer needs the head, and the head is
/// the whole of the claim.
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

/// Reads up to `buf.len()` bytes into `buf`.
///
/// Unlike `read_to_end`, this completes as soon as `buf.len()` bytes are read,
/// avoiding the redundant 0-byte EOF syscall for files whose size is known from
/// directory enumeration metadata.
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
/// Search one file that no adapter claims, and stamp the size we already had
/// onto the hit so `--json` does not have to `stat` it again.
///
/// `len` is this file's OWN length -- the caller's `meta.len()`, already
/// compared against `-M` a few lines earlier -- so this is the same number
/// `std::fs::metadata(&hit.path)` would have re-derived, minus a syscall per
/// matched file. It is set here rather than at the walk's call site because
/// this is the only producer whose hit is unambiguously the file itself: the
/// walk closure also builds hits for adapter units, and those must not
/// inherit the container's size.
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
    // Fill-derived length. The sniff window is read before anything asks
    // how big the file is, and a SHORT read is the answer: it means EOF
    // was reached inside the window, so what was read is the whole file
    // and its length. Every file under SNIFF -- the many-small-files
    // shape, 20k of them on the bench tree -- therefore pays no size
    // syscall at all, where the walk used to answer with a path `stat`
    // per file. Only a file that FILLS the window asks the handle
    // (`file_len`, one fstat) and only it continues the old reads from
    // the offset the window left off at.
    // ONE read, not `read_exact_or_all`: the probe must not discover EOF
    // with a second call, or the small file trades its stat for a read and
    // gains nothing. A short read from a regular file IS EOF -- `File::read`
    // retries `Interrupted` internally, so the only short read left is the
    // end of the file -- and the raw path only ever sees regular files.
    let (mut file, n) = match prefetched {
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
    // `--max-filesize` caps what gets searched. rg does not apply it to a
    // path named on the command line, and neither does this: naming a file
    // is an instruction to search it. The explicit-path test stays behind
    // the size comparison's short circuit -- it runs only for the rare
    // file that is over the cap, which is exactly what the walk's filter
    // did before the length moved here.
    if len > max_file_size && !is_explicit_path(explicit_paths, path) {
        st.sink.end_file();
        return Ok(None);
    }
    // `--json` reports each line's byte offset in the file. Both sink faces
    // hand a sink that offset directly -- `SinkMatch::absolute_byte_offset`
    // and `SinkContext::absolute_byte_offset`, names and semantics kept from
    // `grep-searcher` -- and both define it as relative to the start of the
    // searched input rather than to the rolling buffer, which is why the
    // mmap branch below needs no special case.
    let buffered = len <= BUFFER_PATH_MAX;
    if !args.text && keep_binary {
        // A path the user NAMED. ripgrep does not use `quit` here, and this is
        // the whole of the difference: `BinaryDetection::from_low_args` in
        // ripgrep 15.0.0 gives `convert` for an explicit path and `quit` for
        // one the walk turned up. `convert` replaces every NUL with the line
        // terminator and keeps going, so the count covers the whole file
        // while the sink still learns where the binary data started and the
        // printer suppresses the line output -- which is what rg does with a
        // binary file it was handed on the command line.
        //
        // The head sniff is not consulted on this path and does not need to
        // be: the searcher reports the offset itself. It used to be the whole
        // of the binary decision, over a 64 KiB window, so a NUL at byte
        // 100,000 read as "not binary", the file went to the ordinary `quit`
        // searcher, and every match after the NUL was dropped. Concatenating
        // the 56,408-file registry into one 1.24 GB file, ripgrep counted
        // 17,654,305 lines and rgx counted 6,782,043 -- a strict subset, on
        // the shape the harness gates on, from a file the user named.
        st.sink.reset();
        if buffered {
            // The sniff window at the top already holds the whole file
            // when `len <= SNIFF`; only a longer one reads the rest, and
            // it continues from where the window stopped.
            if len > SNIFF as u64 {
                let full_len = len as usize;
                if st.head.len() < full_len {
                    st.head.resize(full_len, 0);
                }
                let rest = read_exact_or_all(&mut file, &mut st.head[n..full_len])?;
                let total = n + rest;
                st.convert_searcher
                    .search_slice(&st.head[..total], &mut st.sink)?;
            } else {
                st.convert_searcher
                    .search_slice(&st.head[..n], &mut st.sink)?;
            }
            if st.head.len() > HEAD_KEEP_MAX {
                st.head.truncate(SNIFF);
                st.head.shrink_to(SNIFF);
            }
        } else {
            // The handle opened at the top of this function, still unread on this
            // branch and carrying FILE_FLAG_SEQUENTIAL_SCAN. Handing it over
            // is the point: search_path used to re-stat the path and open
            // it a second time without the hint.
            let _ = st.convert_searcher.search_path(file, len, &mut st.sink);
        }
        // The file was searched as text -- rg's rule for a path the user
        // NAMED -- so it was looked at, and a file that was looked at and
        // did not match is a miss. `is_binary` here is the FILE's verdict
        // ("rg would never have looked at this"), and rg did look: it
        // listed the named binary file in `--files-without-match` while
        // rgx kept it out, because the convert rule reports the NUL and
        // the report was read as "never looked at". The hit keeps its own
        // binary flag, so the line output is still suppressed.
        *is_binary = false;
        return Ok(st.sink.take_hit(
            || path_for_hit(args.no_filename, &path.to_string_lossy()),
            "raw",
        ));
    }
    if !args.text {
        // The sniff window was already read at the top as the fill-derived
        // length probe: `n` is its fill, and for files <= SNIFF it is the
        // entire file content, read in a single syscall with zero extra
        // EOF reads -- the property this branch always wanted. The binary
        // classification runs on it.
        // The head sniff runs on every file walked, so a byte-at-a-time
        // scan of 64 KiB per file is a cost on the whole corpus, not on
        // the binaries. `memchr` is the word-at-a-time scan the rest of
        // this file already uses; only this one call was still a loop.
        if binary_cut(&st.head[..n], forced_bom_of(args)).is_some() {
            // Binary by the NUL heuristic. Whether the file is searched past
            // the NUL depends on where the path came from.
            //
            // A walked file is dropped whole by the caller -- out of
            // `-c`, out of `-l`, out of the exit status, with only
            // `is_binary` surviving to keep it out of
            // `--files-without-match`. No hit past the NUL can change
            // any of that, so there is nothing to search for and no
            // reason to read the rest. This is the cut ripgrep makes
            // without meaning to: `grep-searcher`'s `LineBuffer::fill`
            // truncates at the first binary byte and reports EOF
            // (`line_buffer.rs`, the `BinaryDetection::Quit` arm).
            //
            // A file named on the command line is different: it keeps
            // its hit, so matches after the NUL are the answer. rg
            // counts them, so must we, or `-c` and `-l` report nothing
            // for every binary file whose match is not in the first few
            // kilobytes. What the NUL suppresses is line output, and the
            // printer already drops that on `hit.binary` unless `-a`.
            *is_binary = true;
            if !keep_binary {
                st.sink.end_file();
                return Ok(None);
            }
            st.sink.reset();
            st.sink.binary = true;
            if buffered {
                if len > SNIFF as u64 {
                    let full_len = len as usize;
                    if st.head.len() < full_len {
                        st.head.resize(full_len, 0);
                    }
                    let rest = read_exact_or_all(&mut file, &mut st.head[n..full_len])?;
                    let total = n + rest;
                    st.text_searcher
                        .search_slice(&st.head[..total], &mut st.sink)?;
                    if st.head.len() > HEAD_KEEP_MAX {
                        st.head.truncate(SNIFF);
                        st.head.shrink_to(SNIFF);
                    }
                } else {
                    st.text_searcher.search_slice(&st.head[..n], &mut st.sink)?;
                }
            } else {
                let _ = st.text_searcher.search_path(file, len, &mut st.sink);
            }
            return Ok(st.sink.take_hit(
                || path_for_hit(args.no_filename, &path.to_string_lossy()),
                "raw",
            ));
        }
        if buffered {
            // small file: append the rest to the bytes already sniffed —
            // no seek, no rereading the head
            if len > SNIFF as u64 {
                let full_len = len as usize;
                if st.head.len() < full_len {
                    st.head.resize(full_len, 0);
                }
                let rest = read_exact_or_all(&mut file, &mut st.head[n..full_len])?;
                let total = n + rest;
                st.sink.reset();
                st.searcher.search_slice(&st.head[..total], &mut st.sink)?;
                *is_binary = st.sink.binary;
                if st.head.len() > HEAD_KEEP_MAX {
                    st.head.truncate(SNIFF);
                    st.head.shrink_to(SNIFF);
                }
                return Ok(st.sink.take_hit(
                    || path_for_hit(args.no_filename, &path.to_string_lossy()),
                    "raw",
                ));
            } else {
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
        }
        // large file: mmap search on disk
        st.sink.reset();
        let _ = st.searcher.search_path(file, len, &mut st.sink);
        *is_binary = st.sink.binary;
        return Ok(st.sink.take_hit(
            || path_for_hit(args.no_filename, &path.to_string_lossy()),
            "raw",
        ));
    }
    if buffered {
        // Same fill-derived shape as the named branch: the sniff window
        // at the top is the whole file when `len <= SNIFF`.
        let n = if len > SNIFF as u64 {
            let full_len = len as usize;
            if st.head.len() < full_len {
                st.head.resize(full_len, 0);
            }
            let rest = read_exact_or_all(&mut file, &mut st.head[n..full_len])?;
            n + rest
        } else {
            n
        };
        st.sink.reset();
        st.searcher.search_slice(&st.head[..n], &mut st.sink)?;
        *is_binary = st.sink.binary;
        if st.head.len() > HEAD_KEEP_MAX {
            st.head.truncate(SNIFF);
            st.head.shrink_to(SNIFF);
        }
        Ok(st.sink.take_hit(
            || path_for_hit(args.no_filename, &path.to_string_lossy()),
            "raw",
        ))
    } else {
        st.sink.reset();
        let _ = st.searcher.search_path(file, len, &mut st.sink);
        *is_binary = st.sink.binary;
        Ok(st.sink.take_hit(
            || path_for_hit(args.no_filename, &path.to_string_lossy()),
            "raw",
        ))
    }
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

/// Build paragraph-aware context chunks around sorted, non-overlapping
/// match ranges: each window is `budget` bytes centered on its match. The
/// cut snaps to the paragraph containing the match (a blank line within
/// half+quarter budget of the match edge), then to a plain line boundary
/// if one is within a quarter budget, and finally hard-cuts at the budget
/// edge — so a match in a one-line-megabyte file cannot drag the whole
/// file into the chunk. Overlapping windows merge, cuts land on UTF-8
/// char boundaries, and line numbers are counted incrementally in one
/// pass regardless of chunk count.
/// Build semantic, section-aware context chunks around sorted,
/// non-overlapping match byte `ranges`. Each window grows out to paragraph (or
/// line) breaks within `budget`, clamped strictly inside the enclosing
/// semantic section (`rgx_core::semantic::find_sections`) so chunks never
/// bleed across headings, PDF pages, Office sheets, mail messages, or tables.
/// Overlapping windows in the same section merge, cuts land on UTF-8 char
/// boundaries, and line numbers are counted incrementally in one pass.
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

/// Resolve `-E/--encoding` to a forced [`rgx_core::encoding::Bom`].
///
/// Only UTF-8, UTF-16LE and UTF-16BE are wired up; any other name
/// falls through to `Utf8` (the BOM detection path) so the searcher
/// keeps working and the user gets a sensible default rather than an
/// error. The CLI parser accepts any value to keep the surface stable
/// for future encodings.
pub(crate) fn resolve_forced_bom(name: Option<&str>) -> rgx_core::encoding::Bom {
    match name.map(str::to_ascii_lowercase).as_deref() {
        Some("utf-16le") | Some("utf16le") => rgx_core::encoding::Bom::Utf16Le,
        Some("utf-16be") | Some("utf16be") => rgx_core::encoding::Bom::Utf16Be,
        // utf-8, ascii, latin-1, and any unknown name fall through to
        // the BOM-detection path; the user can still discover the
        // active encoding via `rg --help` once we wire those tables.
        _ => rgx_core::encoding::Bom::Utf8,
    }
}

/// The encoding `-E` forces onto the searchers, or `None` when the flag
/// leaves them to sniff the mark as usual.
///
/// `-E utf-8` is `None` on purpose: the bytes pass through either way and
/// a mark is still the better answer for a marked file. `None` is also the
/// no-flag case, so this is one `Option` where `None` means "sniff" and
/// `Some` means "the caller said" -- `searcher::Config::forced_bom`'s rule.
pub(crate) fn forced_bom_of(args: &Args) -> Option<rgx_core::encoding::Bom> {
    let bom = resolve_forced_bom(args.encoding.as_deref());
    (bom != rgx_core::encoding::Bom::Utf8).then_some(bom)
}

/// In-memory twin of `raw_search` for files the walker already read (the
/// adapter path that ended in a total bail): same NUL-prefix binary
/// semantics, but no second open+read of the file.
pub(crate) fn raw_search_buf(
    st: &mut RawState,
    data: &[u8],
    path_str: &str,
    args: &Args,
    keep_binary: bool,
    is_binary: &mut bool,
) -> Result<Option<FileHit>> {
    // `-E` / `--encoding` reaches the searcher as `Config::forced_bom`,
    // which decodes before any line is looked for -- one rule for every
    // raw-input surface (this buffer, a file's reads, a map, stdin). The
    // binary heuristic below asks the same question of the same decoded
    // view; see `binary_cut`.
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
        // The in-memory twin of the explicit branch in `raw_search`, and the
        // same ripgrep rule: `convert`, the whole buffer, and the offset left
        // for the sink to report.
        st.sink.reset();
        st.convert_searcher.search_slice(data, &mut st.sink)?;
        // The file was searched as text -- rg's rule for a path the user
        // NAMED -- so it was looked at, and a file that was looked at and
        // did not match is a miss. See the same line in `raw_search`.
        *is_binary = false;
        return Ok(st.sink.take_hit(|| path_str.to_string(), "raw"));
    }
    if !args.text {
        let head = &data[..SNIFF.min(data.len())];
        if binary_cut(head, forced_bom_of(args)).is_some() {
            // The whole buffer, not the prefix before the NUL, when the path
            // was named on the command line -- rg counts the matches that sit
            // after the NUL, and an explicit file is searched as text -- but
            // the cut is free for a walked one, which the caller drops whole
            // anyway. See `raw_search`.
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
    path_str: &str,
    read_data: &mut Option<Vec<u8>>,
    prefetched: Option<(std::fs::File, usize)>,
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

    // Drop guard keeping `MappedFile` alive while `data` borrows its slice.
    let mut mapped_file: crate::engine::mmap::MappedFile;
    let data: &[u8] = if let Some(bytes) = read_data.as_deref() {
        drop(prefetched);
        bytes
    } else {
        let (file, prefetched_n) = match prefetched {
            Some(p) => (Some(p.0), p.1),
            None => (open_file_for_search(path).ok(), 0),
        };
        let Some(mut file) = file else {
            return Ok(Some(None));
        };
        let len = if prefetched_n > 0 && prefetched_n < SNIFF {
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
        if crate::engine::mmap::should_map(len)
            && let Ok(mf) = crate::engine::mmap::map_open_file(&file)
        {
            mapped_file = mf;
            mapped_file.as_live_slice()
        } else {
            let full_len = len as usize;
            let mut bytes = Vec::with_capacity(full_len);
            if prefetched_n > 0 {
                bytes.extend_from_slice(&st.head[..prefetched_n]);
            }
            if full_len > prefetched_n {
                let tail_start = bytes.len();
                bytes.resize(full_len, 0);
                let rest = read_exact_or_all(&mut file, &mut bytes[tail_start..]).unwrap_or(0);
                bytes.truncate(tail_start + rest);
            }
            *read_data = Some(bytes);
            read_data.as_deref().unwrap_or(&[])
        }
    };
    *known_len = Some(data.len() as u64);

    // Stand-down rule for tiny NDJSON without `--json-path`: `raw_search_buf` handles
    // `< 4 KiB` buffers directly with zero setup overhead.
    if json_projection.is_none() && data.len() < 4096 {
        return Ok(None);
    }

    if matches!(
        rgx_core::encoding::sniff(data),
        Some(rgx_core::encoding::Bom::Utf16Le | rgx_core::encoding::Bom::Utf16Be)
    ) {
        return Ok(None);
    }

    if !args.text && binary_cut(&data[..SNIFF.min(data.len())], forced_bom_of(args)).is_some() {
        *raw_is_binary = true;
        if !keep_binary {
            st.sink.end_file();
            return Ok(Some(None));
        }
        return Ok(None);
    }
    if !args.text && data.len() > SNIFF && rgx_core::memchr::memchr(0, &data[SNIFF..]).is_some() {
        return Ok(None);
    }

    st.sink.begin_file(args.no_filename, path_str, fmt);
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
            if matched {
                st.sink.count = 1;
                return Ok(Some(st.sink.take_hit(
                    || path_for_hit(args.no_filename, path_str),
                    "venturi-t1",
                )));
            }
            st.sink.end_file();
            return Ok(Some(None));
        }
        if args.count
            && !args.quiet
            && !args.files_with_matches
            && let Some(cnt) = pf.try_count_exact(data)
        {
            if cnt > 0 {
                st.sink.count = cnt as u64;
                return Ok(Some(st.sink.take_hit(
                    || path_for_hit(args.no_filename, path_str),
                    "venturi-t1",
                )));
            }
            st.sink.end_file();
            return Ok(Some(None));
        }
    }

    let stop_after_one = args.quiet || args.files_with_matches;
    let max_c = st.sink.max_count.map(|m| m as u64);
    let mut io_err: Option<std::io::Error> = None;
    let mut handle_line = |line_no: usize, line_bytes: &[u8]| -> bool {
        let mut rebased = RebaseSink {
            inner: &mut st.sink,
            line_no: line_no as u64,
        };
        if let Err(e) = st.text_searcher.search_slice(line_bytes, &mut rebased) {
            io_err = Some(e);
            return false;
        }
        let hit_limit =
            max_c.is_some_and(|m| st.sink.count >= m) || (stop_after_one && st.sink.count > 0);
        !hit_limit
    };

    let count_lines =
        (fmt.lines || args.json) && !args.quiet && !args.files_with_matches && !args.count;

    if let Some(proj) = json_projection {
        let res = if rgx_core::json_venturi::is_jsonc_path(path) {
            proj.project_jsonc_bytes_each(data, &mut handle_line)
        } else {
            let is_ndjson = rgx_core::json_venturi::is_ndjson_path(path);
            let eager_parallel = !stop_after_one && max_c.is_none();
            proj.project_bytes_each_with_prefilter(
                data,
                is_ndjson,
                ndjson_prefilter,
                count_lines,
                eager_parallel,
                &mut handle_line,
            )
        };
        match res {
            Ok(()) => {
                if let Some(e) = io_err {
                    return Err(e.into());
                }
                return Ok(Some(st.sink.take_hit(
                    || path_for_hit(args.no_filename, path_str),
                    "venturi-t1",
                )));
            }
            Err(_) => {
                if let Some(e) = io_err {
                    return Err(e.into());
                }
                return Ok(None);
            }
        }
    }

    let Some(pf) = ndjson_prefilter else {
        return Ok(None);
    };
    pf.scan_each(data, count_lines, &mut handle_line);
    if let Some(e) = io_err {
        return Err(e.into());
    }
    Ok(Some(st.sink.take_hit(
        || path_for_hit(args.no_filename, path_str),
        "venturi-t1",
    )))
}

/// The compiled pattern `-r` replacement output runs against, on the
/// in-house byte engine. Mirrors `byte_pattern`'s flag semantics
/// (fixed-strings escape, word wrap, smart case) so the replacement sees
/// exactly the matches the searcher found; capture references ($1,
/// ${name}) expand against the same engine's groups.
///
/// This used to be a `regex::bytes::Regex`, which was the last runtime
/// dependency the binary linked. The engine answers the two questions it
/// asks -- find the leftmost match, expand a `$`-template against its
/// groups -- and the template language is differential against that
/// crate's `expand` in `replacement_templates_expand_like_the_oracle`.
/// The flags line up: the crate's `multi_line(true)` over a single LINE
/// is what this engine's default anchors already mean, and its
/// `dot_matches_new_line(false)` is the default on both sides.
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

/// The body of a search: build matcher/ctx from the args, walk, print to
/// `out`. Shared by one-shot mode and --serve (one call per query).
/// Returns whether anything matched (the exit-code bit).
/// `out` must be Send: the printer thread writes through it (a `Stdout`
/// handle qualifies; a `StdoutLock` does not).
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
    // `--explain-engine` prints the *effective* engine, so it is
    // emitted after the pack-store admission check below rather than
    // before. Printing the detector's raw verdict first and any
    // correction afterwards reads as two answers, and the correction
    // is the one that is true.
    if args.explain_engine && !detection.engine.is_pack_store() {
        eprintln!(
            "[rgx detector] selected engine: {} ({})",
            detection.engine.display_label(),
            detection.reason
        );
    }
    if detection.engine.is_pack_store() {
        // A pack store indexes the corpus bytes verbatim and the pack
        // searcher runs the adapter pipeline on the slice it holds —
        // the same `process`, the same bytes, so a `.gz` member, a
        // `.docx` paragraph and a PDF page are all present in a pack
        // answer. A pack answer is no longer a subset of a direct
        // one, so neither branch below has a wrong answer to decline.
        let (store_dir, preloaded) = match detection.store_path.clone() {
            Some(p) => (p, preloaded),
            None => {
                // Unreachable unless the engine was named explicitly: the
                // automatic branch only selects the pack engine after
                // `find_store` has already located one.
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
    // The archive producers enforce this same budget before they enumerate,
    // and the pipeline enforces it again when it recurses. The two caps have
    // to come from one value or the truncation note would misreport what was
    // dropped.
    //
    // `-M` wins over the environment, so this is only called when the flag
    // resolved to something other than its default; otherwise RGX_MAX_MEMBERS
    // and RGX_MAX_MEMBER_BYTES would be unreachable from the command line.
    // Presence is not the test: applying a default calls `insert_value`, which
    // bumps `occurrences`, so `is_present` is true either way.
    //
    // `-M 0` is a legal limit -- rg answers it by skipping every non-empty
    // file -- and it does all of that work in the walk, where
    // `Ctx::max_file_size` is compared against the file length. Nothing
    // reaches an adapter, so this budget is not what enforces it, and
    // `set_budget` asserts `bytes >= 1` because a zero-byte budget cannot
    // hold the truncation note. Leaving the budget alone keeps both
    // contracts: the limit is 0, and the note keeps its room.
    #[cfg(feature = "adapters-archive")]
    if ctx.max_file_size != rgx_core::Ctx::default().max_file_size && ctx.max_file_size >= 1 {
        rgx_adapters_archive::budget::set_budget(rgx_adapters_archive::budget::Budget {
            members: ctx.max_members,
            bytes: ctx.max_file_size as u64,
        });
    }

    // stdin: explicit `-`, or no paths with input that is genuinely piped
    // (rg semantics: with no pipe and no paths, search the current
    // directory). `readable_stdin` is the test -- `!is_terminal()` also
    // answers "yes" for NUL and for an inherited console handle, and
    // searching those is how `rgx PATTERN` came back empty under CI.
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
    // Paths the user named as files, as opposed to the roots the walker
    // will descend from. rg turns binary detection off for these and
    // leaves it on everywhere else; the whole of the binary policy
    // hangs off that one distinction — see `drops_binary_walk_hits`.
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
    // See the other `let heading` site for the rationale. The
    // path-stdin walker also formats hits with this resolved value.
    let heading = args
        .heading
        .unwrap_or_else(|| std::io::stdout().is_terminal());

    // rg's rule for `-n`: the number appears when stdout is a
    // terminal, and for nothing else on its own (several files do
    // not turn it on — the path prefix disambiguates). An explicit
    // flag always wins; `--no-line-number` wins over `--line-number`.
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
    // The packed-mask counters are off unless a run asks for them;
    // asking for them is what makes the candidate-rate question
    // answerable on a real corpus instead of a guess.
    rgx_core::maskstats::enable(std::env::var_os("RGX_MASK_STATS").is_some());

    // rg-compatible globs: gitignore-style, leading `!` excludes.
    // Validated here and handed to the walker below (`!~$*` skips
    // transient MS Office owner-lock scratch files). Building the
    // `Override` once here avoids compiling every glob regex twice.
    // Fixed-height context lines + optional Venturi Tier 1 JSON projection.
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
    // Absent unless --cache was given: the flag is the only thing that can
    // turn a memo into stale bytes for a user who never asked for one.
    let cache = match &args.cache {
        Some(dir) => Some(Arc::new(cache::Cache::open(cache::locate(Some(dir))?))),
        None => None,
    };
    let build_stamp = cache.as_ref().and_then(|_| cache::build_stamp());
    let quiet = args.quiet;
    // Stdout is line-buffered: without this wrapper every printed
    // line is its own write syscall. The flush after the scope keeps
    // ordering intact for `--serve` sentinels and the one-shot exit
    // code path.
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

        // stdin is searched as a single unlabeled unit, before the walk.
        // Harness use is `rgx pattern < file`, where ordering is trivial.
        if use_stdin {
            use std::io::Read;
            let mut buf = Vec::new();
            if std::io::stdin().lock().read_to_end(&mut buf).is_err() {
                // printer is gone or stdin broke; stop the query
                drop(tx);
                let _ = printer.join();
                return false;
            }
            let mut raw = RawState::new(&args);
            // `-` is a path the user named, so it gets the explicit half
            // of rg's binary rule: searched as text, counted, listed,
            // exit status set, only line output suppressed. That is
            // exactly what `raw.text_searcher` is — the same searcher
            // with binary detection off that the walker's binary branch
            // uses. rg agrees (`rg -c 'fn ' < blob.rs` prints the count).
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
                // The submatch regex, so `-o`/`--column`/`--json` answer
                // from stdin exactly as they answer from a named file.
                let mut sink = HitSink::new(&args, HitSink::build_byte(&args));
                let _ = stdin_searcher.search_slice(&buf, &mut sink);
                match sink.into_hit(|| "<stdin>".to_string(), "raw") {
                    Some(hit) => tx.send(Some(Msg::Hit(hit))).is_err(),
                    None => false,
                }
            };
            if send_err {
                // printer is gone (panic or early break); stop the query
                drop(tx);
                let _ = printer.join();
                return false;
            }
        }

        let listed_any = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // walker: same traversal semantics as rg
        if !real_paths.is_empty() {
            // owned clones so the walker's 'static boxed closures can move them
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
            // `--sort path` on a search: walk single-threaded in
            // sorted order so the printer needs no buffer at all. The
            // listing path keeps its parallel walk and `SortedSink`;
            // `quiet` breaks out after the first message and has
            // nothing to order. Same three conditions `print_messages`
            // reads, so the two cannot disagree about whether a run is
            // sorted.
            let sort_search = args.sort.is_some() && !args.list_files && !args.quiet;
            if sort_search {
                builder.ordered(args.sort_reversed);
            }
            // The `-t`/`-T` filter installs into the walker so the
            // per-entry check runs at the traversal site, not after
            // the file has already been stat'ed and pushed onto the
            // work queue. The helper is called here even when no
            // type flags were passed: it returns `None` cheaply and
            // the walker short-circuits.
            if let Some(tf) = build_type_filter(&args) {
                builder.type_filter(tf);
            }
            // MS Office owner-lock files (~$budget.xlsx) and the user's
            // `-g` globs were validated and compiled into `walk_overrides`
            // before spawning the printer thread; install them into the
            // walker here without recompiling the regexes.
            builder.overrides(walk_overrides);
            // thread count is asked of the OS on every walker build —
            // cache it process-wide (matters in --serve, where a
            // walker is built per query). `-j` overrides; `0` means
            // "ask the OS" (ripgrep's behaviour).
            static WALK_THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            let requested = args.threads.unwrap_or(0);
            // Listing default width is not the search default width:
            // asking for the machine's width on a listing measured 39%
            // slower than asking for eight over a 20,000-file tree.
            // An explicit `-j` is left alone: a person who typed a
            // number meant it.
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
            // `--sort path` / `--sortr path`: every worker pushes into
            // a shared vec that the main thread sorts and ships at end
            // of walk. `--sort modified` is the same buffer keyed by
            // mtime instead, and only reachable on `--files` — the
            // search route is ordered by the walk and has no buffer.
            // Held outside the closure so the post-walk
            // `finalize` step can reach it after `walk.run` returns.
            let sorted_sink: Option<Arc<SortedSink>> = if args.sort.is_some() {
                Some(Arc::new(SortedSink::new(
                    if args.null_data { b'\0' } else { b'\n' },
                    args.sort_reversed,
                    SortKey::from_arg(args.sort.as_deref()),
                )))
            } else {
                None
            };
            // `move ||` would consume `sorted_sink`; clone the Arc so the
            // outer post-walk finalize step still has a handle.
            let sorted_sink_for_workers = sorted_sink.as_ref().map(Arc::clone);
            // Direct-shared stdout used by every worker when the
            // listing mode does not need sorting. Channels are
            // bypassed entirely; the only contention is the per-flush
            // mutex on the shared `BufWriter`. Held outside the
            // `walk.run` closure so the post-walk flush step can reach
            // the same `Arc` after every worker drops its clone.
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
                // Lazily allocated HitSink per worker so `--files` and raw-only walks
                // avoid regex compilation and 8 KiB pre-allocation.
                let mut sink: Option<HitSink> = None;
                // Adapter-output buffers, reused across files.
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
                // Per-worker formatting scratch, cleared by
                // `text_msg_into` on every use. One Vec reused across
                // every file the worker formats, instead of a fresh
                // `Vec::with_capacity(1024)` per hit.
                let mut text_scratch: Vec<u8> = Vec::with_capacity(1024);
                Box::new(move |entry| {
                    if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                        return WalkState::Continue;
                    }
                    let path = entry.path();
                    // The clock is read once per file, and only in
                    // `--json` mode: rg reports an `elapsed` beside
                    // every file's counters, and the number is a
                    // measurement of the search this worker did.
                    let file_started = if args.json {
                        Some(std::time::Instant::now())
                    } else {
                        None
                    };
                    // --files without --filter: list what would be searched, never open the file
                    if let Some(lb) = listed_batcher.as_mut()
                        && !ctx.wants_filter()
                    {
                        return lb.push(path);
                    }
                    // The size is not asked of the walk any more:
                    // `entry.metadata()` is a path-based stat per searched
                    // file, and on the 20k-file tree that is one whole
                    // syscall of the four each file pays. The raw path
                    // derives the length from its own first read (a short
                    // read into the sniff window is EOF and its length is
                    // the file's -- see `raw_search_inner`) and enforces
                    // `--max-filesize` there; the adapter path still asks,
                    // because its cache key is size + mtime before the
                    // read. rg does not apply `--max-filesize` to a path
                    // named on the command line, and neither does this --
                    // and the explicit-path test stays behind the size
                    // comparison's short circuit, where it only runs for
                    // the rare file over the cap.
                    // Whether a binary file keeps its hits, and so
                    // whether it has to be searched past the NUL.
                    let keep_binary = keeps_binary_walk_hits(&args, &explicit_paths, path);
                    // An extension with claiming adapters goes through
                    // the adapter pipeline; extensions nobody claims are
                    // searched raw (mmap). When every claimed adapter
                    // bails, the pipeline emits the original bytes as a
                    // single raw passthrough — the file is raw after
                    // all and must get the raw treatment.
                    // `hits`/`chunk_hits`/`read_data` are owned by the
                    // closure factory; clearing them between files reuses
                    // the heap allocations instead of freeing +
                    // reallocating per walk entry.
                    hits.clear();
                    chunk_hits.clear();
                    let mut read_data: Option<Vec<u8>> = None;
                    let mut known_len: Option<u64> = None;
                    // Whether the raw bytes are binary, recorded
                    // whether or not anything matched: `-L` has to tell
                    // "did not match" from "rg would never have looked",
                    // and a file with no match leaves no `FileHit` to
                    // carry the flag.
                    let mut raw_is_binary = false;
                    let path_lossy = path.to_string_lossy();
                    let mut do_raw = !registry.may_claim_for_path(&path_lossy);
                    let mut prefetched: Option<(std::fs::File, usize)> = None;
                    if do_raw && registry.has_magic_claimants() {
                        if args.list_files || args.chunk.is_some() {
                            do_raw = !claims_magic(path, registry.as_ref());
                        } else {
                            // Open once into `raw.head` so the magic probe and
                            // `raw_search` share the same handle and head read.
                            let raw_state = raw.get_or_insert_with(|| RawState::new(&args));
                            if raw_state.head.len() < SNIFF {
                                raw_state.head.resize(SNIFF, 0);
                            }
                            if let Ok(mut file) = open_file_for_search(path) {
                                use std::io::Read as _;
                                if let Ok(n) = file.read(&mut raw_state.head[..SNIFF]) {
                                    if registry.claims_magic(&raw_state.head[..n.min(MAGIC_PROBE)])
                                    {
                                        do_raw = false;
                                    } else {
                                        prefetched = Some((file, n));
                                    }
                                }
                            }
                        }
                    }
                    // A file no adapter claims is searched raw, and the raw
                    // path never goes through `rgx_core::process` -- so the
                    // filter has to be asked HERE, before the file is read.
                    // The facts are complete at this point: the path, the
                    // extension and the format, which is "raw" because
                    // nothing claimed the file. There is no fact left to
                    // learn from the bytes, because no adapter will read
                    // them.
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
                        // The adapter path keeps the walk's stat: its cache
                        // key wants size + mtime before anything is read,
                        // and adapters are the rare extensions -- this is
                        // not the many-small-files hot path.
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
                        // `founds` is owned by the closure factory and
                        // cleared between files; reused instead of
                        // freed + reallocated per walk entry.
                        founds.clear();
                        let mut streamed_early = false;
                        let mut stream_via: Option<&'static str> = None;
                        // The memo has two layers. The alias — the path
                        // with the size and the mtime the walk already
                        // has, plus what decides the answer — is derived
                        // without reading the file, so a repeated run
                        // costs a stat and a directory read. The content
                        // key — the bytes plus the same — is derived only
                        // when the alias misses, and it is what lets two
                        // copies of a file, or a file that moved, share one
                        // extraction.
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
                        // The fast path: the alias says "this is the file I
                        // saw last time", and the content entry it points
                        // at holds the units. The file is not read.
                        let aliased = match (&cache, &key) {
                            (Some(c), Some(k)) => c.alias(k).and_then(|ck| c.content(&ck)),
                            _ => None,
                        };
                        let passthrough = if let Some(hit) = aliased {
                            // Move each cached unit into `founds` without cloning its
                            // extracted byte buffer.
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
                                // The content key: this file's bytes, plus what
                                // decides the answer. The same bytes under the
                                // same name are the same extraction, wherever
                                // they live.
                                let content_key = memo
                                    .as_ref()
                                    .and_then(|k| k.derive_content(&cache::content_hash(d)));
                                // The extraction is coordinated by the content
                                // key: the walk is parallel, and two copies of
                                // the same content can reach this at the same
                                // time. The second one waits for the first and
                                // finds what it stored, so the content is
                                // extracted once.
                                let units = match (&cache, &content_key) {
                                    (Some(c), Some(ck)) => c.extract_once(ck, &path_str, || {
                                        let mut fresh = Vec::new();
                                        let fell = rgx_core::process(
                                            &registry, &path_str, d, 0, &ctx, &mut fresh,
                                        );
                                        // A file that fell through to the raw
                                        // path is not stored: its units are a
                                        // copy of the input and would cost the
                                        // cache more than the walk does.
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
                                        // The alias is written now, so the next
                                        // run does not even read the file.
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
                        // total bail: every adapter declined — this file is raw.
                        // `process` says so explicitly; the bytes it copied into
                        // `founds` are dead weight now, the raw search below reuses
                        // the already-read `data` instead of a second disk read
                        if passthrough && !streamed_early {
                            do_raw = true;
                        } else if streamed_early {
                            // Hits were already collected and searched incrementally via `process_each`.
                        } else if let Some(budget) = args.chunk {
                            // chunk mode: paragraph windows per produced unit
                            for found in &founds {
                                let t3 = profile.then(std::time::Instant::now);
                                // A unit that is the file's own bytes carries
                                // the file's binary rule: a walked binary
                                // file is dropped whole, exactly as the raw
                                // path drops it, and it is not a miss.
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
                                // The same file's binary rule as the chunk
                                // arm above: a unit that is the file's own
                                // bytes is dropped whole when the file is
                                // binary, and a file `rg` never looked at is
                                // not a file without a match.
                                if found.path == path_str
                                    && found.via == "raw"
                                    && !keep_binary
                                    && unit_is_binary(&args, &found.bytes)
                                {
                                    raw_is_binary = true;
                                    continue;
                                }
                                // Per-worker HitSink, reset between files
                                // by `take_hit` below. The sink carries
                                // the compiled byte regex so `-o`/`--json`
                                // can capture submatches.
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
                        // raw path: small files are read once into a
                        // reusable buffer; large files keep the mmap
                        // path (never slurped). Chunk mode always
                        // mmaps unless the bytes are already in hand.
                        let t3 = profile.then(std::time::Instant::now);
                        let mut venturi_done = false;
                        if args.chunk.is_none()
                            && rgx_core::json_venturi::is_json_or_ndjson_path(path)
                            && (json_projection.is_some()
                                || (ndjson_prefilter.is_some()
                                    && rgx_core::json_venturi::is_ndjson_path(path)))
                        {
                            let v_path = path_for_hit(args.no_filename, &path_lossy);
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
                                &v_path,
                                &mut read_data,
                                prefetched.take(),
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
                        // `path_str` is needed by `chunk_search`/
                        // `raw_search_buf` to populate the `FileHit.path`;
                        // under `--no-filename` the path is never read,
                        // so skip the allocation entirely. The main
                        // `raw_search` arm takes `path: &Path` and builds
                        // its own path string lazily inside `take_hit`,
                        // so for the walked-file majority (no `--chunk`,
                        // no adapter bail) the `slash_path` `String` here
                        // was allocated and never read — one wasted heap
                        // alloc per file. It is now computed only in the
                        // two arms that consume it.
                        let path_str;
                        if venturi_done {
                            // Handled by Venturi Tier 1 structural projection / Tesla NDJSON prefilter.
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
                            // This route has its own `begin_file`: the
                            // display path is `path_str`, exactly what
                            // `raw_search_buf`'s `take_hit` closure hands
                            // the collected fallback, so the streamed and
                            // collected bytes name the same file. Arming
                            // here also means no call site depends on a
                            // previous file having disarmed.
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
                    // rg's binary rule is about where the path came from, not
                    // about the file: a path the user named is searched
                    // as text (`-c` counts it, `-l` lists it, exit
                    // status is set, only line output is suppressed);
                    // a file the walk turned up is dropped whole. rgx
                    // used to apply the second half to both, which
                    // made `rgx -c PATTERN dir` and `rg -c PATTERN dir`
                    // disagree on every binary file in the tree.
                    let before = hits.len() + chunk_hits.len();
                    if !keep_binary {
                        hits.retain(|h| !h.binary);
                        chunk_hits.retain(|c| !c.binary);
                    }
                    // A file rg suppressed is skipped, not a miss:
                    // `--files-without-match` lists the files that do
                    // not match, and rg does not list the binary ones
                    // it never looked at. Counting them as misses is
                    // what turned `rgx --files-without-match` into
                    // "every binary file in the tree" on a pattern
                    // that matches nothing anywhere.
                    let suppressed = raw_is_binary || before > hits.len() + chunk_hits.len();
                    let had_no_hit = !suppressed && hits.is_empty() && chunk_hits.is_empty();
                    // `--json` reports rg's counters, and rg counts every
                    // file it searched -- the ones that matched and the
                    // ones that did not. A file that matched and kept its
                    // records is counted by the records' own counters; the
                    // rest -- a file with no match, and a binary file
                    // whose lines rg suppresses -- is counted here.
                    if args.json && hits.is_empty() && chunk_hits.is_empty() {
                        // A file rg never searched as text -- a binary
                        // one -- contributes no bytes: rg stops at the
                        // NUL, and so does rgx.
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
                        // A binary file that matched still counts as a
                        // file with a match: rg found the pattern in it
                        // and said so.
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
                    // `--files-without-match`: only the misses are
                    // reported; sending hits would make `any` true
                    // even when every file matched.
                    if !args.files_without_match {
                        for mut hit in hits.drain(..) {
                            // The walk's own visit callback: this is
                            // where the common path's hits are born.
                            // `context` is part of text mode now:
                            // `text_msg` emits the `--` separators
                            // itself, and the central thread no longer
                            // has the per-line `writeln!` for a
                            // default-text hit. The remaining `Msg::Hit`
                            // arms are the smaller modes (`-o`, `-r`,
                            // `-c`, `-l`, binary note) the central
                            // thread handles unchanged.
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
                                // `--sort path` cannot batch: a batch
                                // concatenates several files into one
                                // buffer, and the per-file order has to
                                // survive to the printer. One message per
                                // file carries the path; batching stays the
                                // unsorted hot path. `context` is the same
                                // reason one level up: a batch concatenates
                                // files and the `--` a new context group
                                // needs would have to live inside it.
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
                                    // The streaming sink formatted these
                                    // bytes as the lines matched -- the
                                    // line text goes into the batch once,
                                    // where the collect-then-format path
                                    // copied it three times. A sink that
                                    // was not armed carries `None` and
                                    // falls back to the hit formatter.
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
            // The walk is over. With `--sort path` we pull every path out,
            // sort, and ship one ListedBatch to the printer; without
            // it the per-worker streaming batcher already shipped its
            // bytes during the walk.
            // `Arc::try_unwrap` succeeds because every worker dropped
            // its `ListedSink` when `walk.run()` returned; the `else`
            // branch is a paranoia fallback.
            if let Some(sink) = sorted_sink {
                let sorted = match Arc::try_unwrap(sink) {
                    Ok(s) => s.finalize(),
                    Err(arc) => SortedSink::finalize_shared(&arc),
                };
                if !sorted.is_empty() {
                    let _ = tx.send(Some(Msg::ListedBatch(sorted)));
                }
            }
            // Drain whatever the direct-shared BufWriter is still
            // holding. Each worker took the lock on its 8 KiB flush,
            // but a tree whose last batch sat below that threshold
            // would otherwise leave the trailing bytes in the kernel
            // buffer when the test harness captured stdout.
            if let Some(ref ds) = direct_shared
                && let Ok(mut g) = ds.lock()
            {
                let _ = g.flush();
            };
        } // if !real_paths.is_empty()
        drop(tx);
        printer.join().unwrap_or(false) || listed_any.load(Ordering::Relaxed)
    }); // std::thread::scope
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
        // Query shape, not timing. A plain literal is already at the
        // memory-system limit (29.4 GB/s against 32.0 for the best
        // engine in existence), so only a caseless pattern or one
        // with no usable literal is worth prefilling. This reports
        // the three shapes so a session's worth of `RGX_PROFILE=1
        // rgx ...` runs answers it with data.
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

    /// The rule `unit_searcher` encodes, as the invariant it is: a unit the
    /// adapter chain produced is searched without binary detection, and the
    /// file's own bytes are searched with it.
    ///
    /// It is the loss of a whole file that this exists to prevent. `Quit`
    /// reports *nothing* once a NUL sits in the first 64 KiB -- not the lines
    /// before it -- so a single NUL in a rendered field removed a `.crt` from
    /// `-c`, from `-l` and from the exit status on a file `rg` had counted.
    /// The container being binary says nothing about the text describing it.
    ///
    /// The discriminator is the path, not `via`, and the last row is why.
    /// `brotli_big_q0.br` decompresses to 120,552 bytes with its first NUL at
    /// offset 305, and `process` hands those bytes back labelled `"raw"`
    /// because no adapter claims an extensionless member name. Judged by `via`
    /// they were the file's own bytes; judged by path they are what came out
    /// of the container, which is the whole distinction.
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
            // what a single-file decompressor produces: `via` says "raw",
            // the path says otherwise, and the path is right
            (
                found("dir/big.br/big", "raw"),
                engine::RgxBinaryDetection::None,
            ),
            // the file's own bytes, either as the passthrough or as the
            // original beside an adapter-failure note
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

    /// A NUL anywhere in adapter text is exactly the case the rule is for,
    /// and the count has to survive it. `rg -c` on a certificate carrying a
    /// zero-address SAN printed a number; rgx printed nothing.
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

        // the same bytes as the file's own are still binary, and still cut
        let mut sink = HitSink::new(&args, Some(byte));
        unit_searcher(&mut raw, &found(FILE, "raw"), FILE, false)
            .search_slice(bytes, &mut sink)
            .unwrap();
        assert_eq!(sink.count, 0, "the file's own bytes keep the NUL rule");
    }

    /// A path the user NAMED is searched as text, and rg's rule for it is
    /// `convert`: the whole buffer, the NUL reported instead of ending the
    /// search. The unit path has to draw the same line as the raw path,
    /// because a file that carries a note beside its bytes is searched
    /// there -- and `rg -c` on a named binary file counts it, so rgx that
    /// dropped it would answer differently from rg on the same file.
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

    /// `--json` per-file `end` stats belong to the file they close, and
    /// `bytes_searched` is the size the producer stamped -- not a stat the
    /// printer re-derives per matched file.
    ///
    /// The printer's `Msg::Hit` arm used to add a hit's counters BEFORE
    /// `print_json`, which resets them whenever the path changes: file A's
    /// `end` carried A's numbers plus B's, and the last file's `end` carried
    /// an empty `stats`. `tests/cli.rs` asserted only that the `stats` KEY
    /// was present, so the shift was invisible to the suite.
    #[test]
    fn json_end_stats_belong_to_the_file_they_close() {
        let args = args_of(&["rgx", "needle", "--json"]);
        let mut out: Vec<u8> = Vec::new();
        let mut open = String::new();
        let mut st = JsonStats::default();
        let mut bin: Option<u64> = None;
        let mut total = JsonStats::default();

        // Two files of DIFFERENT sizes so a shift shows up in the numbers,
        // each stamped the way `raw_search` stamps the walk's `meta.len()`.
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
