// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};

use rgx_core::Result;
use rgx_core::regex::ByteRegex;
use rgx_core::searcher::{
    ContextKind as RgxContextKind, Sink as RgxSink, SinkContext as RgxSinkContext,
    SinkFinish as RgxSinkFinish, SinkMatch as RgxSinkMatch,
};

use crate::cli_args::Args;
use crate::search::byte_pattern;
use crate::walk::WalkState;

/// An inline string that holds up to `N` bytes on the stack and spills to
/// a heap `String` past that. The interface is a strict subset of
/// `std::string::String` -- `write!`, `len`, `as_str`, `Into<String>` --
/// which is everything the prefix formatter needs and nothing more.
///
/// Sized to fit the typical `{path}:{line}:` prefix (`Cargo.toml:42:` is
/// 14 bytes) on the stack and only spill when the path or the line
/// number column is genuinely wider than the inline capacity.
#[derive(Clone)]
pub(crate) struct Inline<const N: usize> {
    pub(crate) buf: [u8; N],
    pub(crate) len: u16,
    /// `Some` once the prefix has spilled past `N`; `None` while the
    /// bytes are still in `buf`.
    pub(crate) spill: Option<String>,
}

impl<const N: usize> Inline<N> {
    pub(crate) fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
            spill: None,
        }
    }
    pub(crate) fn as_str(&self) -> &str {
        match &self.spill {
            Some(s) => s.as_str(),
            None => unsafe { core::str::from_utf8_unchecked(&self.buf[..self.len as usize]) },
        }
    }
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match &self.spill {
            Some(s) => s.as_bytes(),
            None => &self.buf[..self.len as usize],
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub(crate) fn len(&self) -> usize {
        self.spill
            .as_ref()
            .map(String::len)
            .unwrap_or(self.len as usize)
    }
    pub(crate) fn push_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        if let Some(spill) = self.spill.as_mut() {
            spill.push_str(s);
            return;
        }
        if self.len as usize + bytes.len() <= N {
            let dst = &mut self.buf[self.len as usize..self.len as usize + bytes.len()];
            dst.copy_from_slice(bytes);
            self.len += bytes.len() as u16;
        } else {
            let mut heap = String::with_capacity(self.len as usize + bytes.len());
            heap.push_str(self.as_str());
            heap.push_str(s);
            self.spill = Some(heap);
        }
    }
}

impl<const N: usize> core::fmt::Display for Inline<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> core::fmt::Write for Inline<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl<const N: usize> From<Inline<N>> for String {
    fn from(s: Inline<N>) -> String {
        s.spill.unwrap_or_else(|| unsafe {
            String::from_utf8_unchecked(s.buf[..s.len as usize].to_vec())
        })
    }
}

/// Resolves `--color <when>` to a single bool. `None` falls back to
/// "TTY only", `always`/`ansi` force on, `never` forces off. Anything
/// else is left as "off" so a typo at least stays quiet.
///
/// **Both costs here were paid per matched file**, from inside the
/// formatting loop on all three output paths, and neither can vary over the
/// life of a run:
///
/// - `spec.map(str::to_ascii_lowercase)` allocated a `String` per call. The
///   comparison is case-insensitive by intent, so `eq_ignore_ascii_case`
///   answers it without the copy and takes the same branches.
/// - the `auto` arm called `stdout().is_terminal()`, which on Windows is
///   `GetStdHandle` plus `GetConsoleMode` — two API calls per matched file.
///   `heading` and `lines` already resolve the identical predicate once,
///   outside their loops; this was the one call site not hoisted with them.
pub(crate) fn color_resolved(spec: Option<&str>) -> bool {
    if let Some(s) = spec {
        if s.eq_ignore_ascii_case("always") || s.eq_ignore_ascii_case("ansi") {
            return true;
        }
        if s.eq_ignore_ascii_case("never") {
            return false;
        }
    }
    // `None` (auto): a TTY gets colour, a pipe does not. rg
    // also gates colour on `is_terminal(stdout)` in its auto
    // arm; the same call here lets piped output stay clean.
    static IS_TTY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS_TTY.get_or_init(|| std::io::stdout().is_terminal())
}

/// ANSI SGR sequences rgx emits when `--color` resolves to true. The
/// codes match ripgrep's choice (bold red for the match, green for
/// line numbers, magenta for the path, dim cyan for columns) and are
/// inline `&'static [u8]` so the per-match wrap costs no allocation.
/// `LINE_GREEN` / `PATH_MAGENTA` / `COL_DIM_CYAN` are surfaced for the
/// `--vimgrep` / `-b` paths and future expansion; clippy flags them
/// as unused today and the `#[allow]` keeps the surface intact.
#[allow(dead_code)]
pub(crate) mod sgr {
    pub const RESET: &[u8] = b"\x1b[0m";
    /// Every style carries ripgrep's leading reset: a styled segment is
    /// `\x1b[0m\x1b[<attrs>m` + text + `\x1b[0m`, with the separators left
    /// plain. The byte layout is copied from `rg --color=always`'s output
    /// (od -c of a multi-file `-n` run) so a colored rgx line and a colored
    /// ripgrep line are the same bytes.
    pub const MATCH_BOLD_RED: &[u8] = b"\x1b[0m\x1b[1m\x1b[31m";
    pub const LINE_GREEN: &[u8] = b"\x1b[0m\x1b[32m";
    pub const PATH_MAGENTA: &[u8] = b"\x1b[0m\x1b[35m";
    pub const COL_DIM_CYAN: &[u8] = b"\x1b[2;36m";
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineKind {
    Match,
    Before,
    After,
}

/// The streaming text mode of [`HitSink`].
///
/// For the batched text route a `FileHit` is only ever a transport: its
/// lines are formatted into a scratch buffer and the hit is dropped. This
/// mode skips the transport -- `matched`/`context` write the formatted
/// bytes as they arrive, so the line text is copied once (into the output)
/// instead of three times (hit buffer, scratch, batch) and no `Line` or
/// `FileHit` content is built at all. The format is [`push_fmt_line`]'s,
/// shared with the hit formatter, so the bytes are identical by
/// construction.
pub(crate) struct TextStream {
    pub(crate) out: Vec<u8>,
    pub(crate) last_printed: Option<u64>,
    pub(crate) path_printed: bool,
    /// Lines formatted so far; the same budget the collecting path puts on
    /// `self.lines.len()`.
    pub(crate) formatted: usize,
    pub(crate) path: String,
    pub(crate) fmt: LineFmt,
    /// Set by `begin_file`. An unarmed stream falls back to the collecting
    /// path, so a call site that forgot to arm degrades to today's
    /// behaviour instead of printing a prefixless line.
    pub(crate) armed: bool,
}

impl TextStream {
    /// One formatted match line -- or one line of a multi-line match, which
    /// the caller splits and numbers before calling.
    pub(crate) fn push_line(&mut self, number: u64, raw: &[u8], sub: &[Submatch], budget: usize) {
        if self.formatted >= budget {
            return;
        }
        push_fmt_line(
            &mut self.out,
            self.fmt,
            &self.path,
            &mut self.last_printed,
            &mut self.path_printed,
            LineIn {
                number,
                is_match: true,
                raw,
                sub,
            },
        );
        self.formatted += 1;
    }

    /// One formatted context line.
    pub(crate) fn push_ctx(&mut self, number: u64, raw: &[u8], budget: usize) {
        if self.formatted >= budget {
            return;
        }
        push_fmt_line(
            &mut self.out,
            self.fmt,
            &self.path,
            &mut self.last_printed,
            &mut self.path_printed,
            LineIn {
                number,
                is_match: false,
                raw,
                sub: &[],
            },
        );
        self.formatted += 1;
    }
}

/// One submatch span within a [`Line`], captured at search time.
///
/// Offsets are relative to the line's stored bytes (the terminator-stripped
/// slice, i.e. `line.as_bytes(&hit.bytes)`), NOT to the file. The sink
/// captures them at match time by calling `matcher.find_iter(trimmed, ...)`
/// where `trimmed` is the line with the trailing `\n` already stripped, so
/// the `(start, end)` it returns are already relative to what
/// `line.as_bytes(&hit.bytes)` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submatch {
    pub start: u32,
    pub end: u32,
}

/// The submatches of a `-U` match, rebased onto one of its physical lines.
///
/// A submatch is a span of the whole multi-line match, and one physical
/// line of it holds only `at..at + len` of those bytes. Each span is moved
/// onto that window and clipped at its end: a span that does not reach the
/// window is dropped, and one that runs past the newline is cut at it,
/// because a span over two lines belongs to no single line whole. The
/// spans used to be cloned un-rebased, and every printer that sliced a
/// one-line buffer with whole-match offsets panicked.
pub(crate) fn rebase_submatches(sub: &[Submatch], at: u32, len: u32) -> Vec<Submatch> {
    let end = at + len;
    sub.iter()
        .filter_map(|s| {
            (s.start < end && s.end > at).then_some(Submatch {
                start: s.start.max(at) - at,
                end: s.end.min(end) - at,
            })
        })
        .collect()
}

pub(crate) struct Line {
    pub(crate) kind: LineKind,
    pub(crate) line_number: u64,
    /// Byte offset of this line's first byte in the searched buffer, which for
    /// the raw path is the file. `--json` reports it as `absolute_offset`.
    pub(crate) offset: u64,
    /// Whether the line ended with the `\n` that `without_newline` took off.
    ///
    /// Every printer here adds its own terminator, so the stored bytes never
    /// carry one. `--json` is the exception: rg reports the line exactly as it
    /// sits in the file, and a last line with no terminator -- or a file whose
    /// lines end in a bare `\r` -- must not be given a `\n` it never had.
    pub(crate) terminated: bool,
    /// Byte range into [`FileHit::bytes`]. `start` is the offset of the first
    /// byte in the per-file buffer; `end` is one past the last. The
    /// terminator (`\n`, if any) was stripped by the sink, so the slice does
    /// NOT include it.
    ///
    /// `u32` because every line fits in 4 GiB in any rgx corpus: the per-file
    /// buffer is bounded by `-M/--max-filesize` (default 1 GiB) and the
    /// conformance suite tops out at 128-deep recursion, so a single line
    /// cannot exceed the file's own ceiling. A search whose per-file buffer
    /// grows past `u32::MAX` would need `u64` start/end and is not one rgx
    /// ships.
    pub(crate) bytes: std::ops::Range<u32>,
    /// All submatch spans for this line, captured at search time.
    ///
    /// `None` for context lines (Before/After) and for match lines in modes
    /// that do not read spans (text mode — anything other than `--json` or
    /// `--only-matching`). `Some(empty Vec)` is reserved for a match line
    /// whose pattern matched zero spans: the searcher still called
    /// `matched`, the read site gates on `kind == Match` and then reads
    /// `submatches().len()`, so it matters the empty `Some` arms exist
    /// independently of the `None` ones. The 24-byte size is unchanged —
    /// `None` and `Some(Vec::new())` are the same inline layout — but the
    /// `None` arm lets the sink skip both the `Vec::new()` (context lines,
    /// today) and the `find_iter` that fills it (text mode, today) at the
    /// point the searcher reports the line. `print_json` and `count_matches`
    /// never re-run the matcher regardless.
    pub(crate) submatches: Option<Vec<Submatch>>,
}

impl Line {
    /// Resolve the `bytes` range against the per-file buffer the [`FileHit`]
    /// owns. Every reader of the line text goes through this so the
    /// `Vec<u8>` lives in exactly one place regardless of how many lines
    /// the file matched.
    #[inline]
    pub(crate) fn as_bytes<'a>(&self, buffer: &'a [u8]) -> &'a [u8] {
        &buffer[self.bytes.start as usize..self.bytes.end as usize]
    }

    /// Submatch spans captured at search time, relative to the line's bytes.
    /// Empty for context lines and for match lines in text mode (the two
    /// empty cases are indistinguishable here, and the readers do not need
    /// to tell them apart).
    #[inline]
    pub(crate) fn submatches(&self) -> &[Submatch] {
        self.submatches.as_deref().unwrap_or(&[])
    }
}

pub(crate) struct FileHit {
    pub(crate) path: String,
    /// adapter that produced the hit ("raw" = straight off disk)
    pub(crate) via: &'static str,
    /// Per-file buffer the [`Line::bytes`] ranges reference. Owned here so
    /// the ranges stay valid for the lifetime of the `FileHit` (and through
    /// the printer's `for line in &hit.lines` iteration). The sink grows
    /// one of these per file and moves it into the produced `FileHit` in
    /// `into_hit`.
    pub(crate) bytes: Vec<u8>,
    pub(crate) lines: Vec<Line>,
    /// matching lines (even those beyond the printed cap)
    pub(crate) count: u64,
    /// rg semantics: the file contains NUL bytes; matches were counted but
    /// line output is suppressed
    pub(crate) binary: bool,
    /// Where the NUL was, when one was found. rg prints this in place of the
    /// lines it will not print; without it a binary file that matched and a
    /// binary file that did not are the same silence.
    pub(crate) binary_offset: Option<u64>,
    /// Bytes this unit came from, when the producer already knew them.
    ///
    /// `--json` reports `bytes_searched`, and the obvious way to get it is
    /// `std::fs::metadata(&hit.path)` inside the printer -- which is one
    /// syscall per MATCHED FILE, re-deriving a number the walker already had.
    ///
    /// **It cannot be inferred from `via`.** A member carved out of an archive
    /// is tagged by its adapter, but an `.a`'s object members come back tagged
    /// `"raw"` while the size the walker holds is the CONTAINER's, and
    /// `metadata()` on the member's virtual path (`lib.a/inner.txt`) fails and
    /// answers 0. So `via` distinguishes nothing useful here.
    ///
    /// Carrying the value instead fixes it without guessing: each producer
    /// sets the size it actually had, and the printer falls back to the stat
    /// only where nobody knew one -- which is exactly where the stat was the
    /// only source before.
    pub(crate) bytes_searched: Option<u64>,
    /// The formatted text output of the streaming mode (see
    /// [`TextStream`]); `None` when the sink collected lines instead. The
    /// batched text route pushes these bytes and drops the hit; every
    /// other route ignores them.
    pub(crate) formatted: Option<Vec<u8>>,
}

/// One context chunk: a semantic, section-aware window of bytes around one
/// or more matches, ready to be dropped into a model's context window.
pub(crate) struct Chunk {
    pub(crate) line_number: u64,
    pub(crate) section: Option<String>,
    pub(crate) match_count: usize,
    pub(crate) bytes: Vec<u8>,
}

/// Chunk-mode counterpart of FileHit: instead of individual lines, the
/// worker ships whole windows of surrounding text.
pub(crate) struct ChunkHit {
    pub(crate) path: String,
    pub(crate) via: &'static str,
    pub(crate) count: u64,
    pub(crate) binary: bool,
    pub(crate) chunks: Vec<Chunk>,
}

/// Walk the line's submatches with the in-house byte regex, returning
/// `Some(Vec<Submatch>)` for a reader that wants them and `None` when
/// the byte regex was refused or the line held nothing to iterate. The
/// `grep-searcher` API used to do this through `matcher.find_iter` with
/// a callback; here it is a manual loop on `ByteRegex::search`, which
/// hands back the leftmost `(start, end)` pair at or after `at` and lets
/// the caller skip past it. An empty match advances one byte (the loop
/// only stops when `search` returns `None` or the cursor reaches the
/// line's end), so a pattern that matches the empty string at every
/// position still terminates.
pub(crate) fn collect_submatches(
    byte: Option<&ByteRegex>,
    trimmed: &[u8],
) -> Option<Vec<Submatch>> {
    let byte = byte?;
    // `captures_iter` walks the line in a single Pike VM pass, advancing
    // past each match and stopping at the line's end (an empty match
    // advances by one byte, the same convention the `regex` crate uses).
    // The previous shape looped on `byte.search(trimmed, at)`, returning
    // one span per call and paying a fresh Rust function-call frame per
    // span: ~13 M calls on the `-o` corpus where the regex fires often.
    // The same VM work, less Rust overhead, no behavior change.
    let mut subs = Vec::new();
    for caps in byte.captures_iter(trimmed) {
        subs.push(Submatch {
            start: caps.start as u32,
            end: caps.end as u32,
        });
    }
    Some(subs)
}

/// Collects search results: exact line numbers, context lines, binary
/// detection and early quit for `-q`.
///
/// `byte` is the in-house compiled pattern, held as an `Arc` so the searcher
/// and the sink can both own it. When it is `None` the engine refused the
/// pattern (outside the byte-regex subset); the sink still records lines for
/// the binary and count paths, but stores `submatches = None` because there
/// is no matcher to walk.
///
/// Submatch capture at search time is what lets `print_json` and
/// `count_matches` skip their own `find_iter` re-runs.
pub(crate) struct HitSink {
    pub(crate) max_lines: usize,
    pub(crate) quiet: bool,
    /// -m NUM: stop the searcher after this many matching lines
    pub(crate) max_count: Option<usize>,
    pub(crate) count: u64,
    /// The compiled pattern. `None` when the in-house engine refused the
    /// pattern (outside its byte-mode subset). The sink walks submatches
    /// through this handle when `need_submatches` is true; when it is
    /// false the field is unused.
    pub(crate) byte: Option<Arc<ByteRegex>>,
    /// The streaming text mode, `Some` only for a run whose output is the
    /// batched text route (see [`TextStream`]). Lines are formatted as
    /// they arrive and carried out on the `FileHit` in `formatted`.
    pub(crate) stream: Option<TextStream>,
    /// Whether the sink has to populate `Line::submatches` at search time.
    /// True for `--json` and `--only-matching` (both read the spans —
    /// `print_json` writes the `submatches` array and the `-o` printer
    /// iterates them), false for everything else. When false the `matched`
    /// callback skips the match walk entirely and stores `None`, which is
    /// the bigger of the two wins this struct was restructured for: text
    /// mode is the common path, and walking submatches over the line bytes
    /// was paid per match even when no reader was going to look.
    pub(crate) need_submatches: bool,
    /// Per-file buffer the [`Line::bytes`] ranges reference. Grows as
    /// `matched` and `context` are called; `into_hit` moves it into the
    /// produced [`FileHit`]. A file with N matching lines goes from N
    /// `Vec<u8>` allocations to 1, the per-file buffer.
    pub(crate) bytes: Vec<u8>,
    pub(crate) lines: Vec<Line>,
    pub(crate) binary: bool,
    pub(crate) binary_offset: Option<u64>,
    pub(crate) keep_unsplit_multiline: bool,
}

/// The line's text without the newline that `writeln!` is about to add.
///
/// The searcher face hands the newline back as part of the line (the
/// `grep-searcher` contract it keeps), and every printer here adds its
/// own, so left in place each line of output
/// carried two: a blank line between every result, and a doubled
/// newline inside the JSON `text` field, which appends one of its own.
/// rg strips it in its printer for the same reason.
///
/// Only the `\n` goes. A CRLF file keeps its `\r`, so the line still
/// ends CRLF exactly as it does on disk and as rg prints it -- stripping
/// the carriage return too would silently rewrite the caller's bytes.
pub(crate) fn without_newline(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

/// A path with the separators rg prints, whatever the platform handed us.
///
/// The walker builds its paths one way and the command line spells them
/// another, so anything that compares the two (the explicit-path set in
/// `run_query`) has to put both in the same shape first.
pub(crate) fn slash_path(p: &str) -> String {
    if p.contains('\\') {
        p.replace('\\', "/")
    } else {
        p.to_string()
    }
}

/// Normalize a path like `walk::clean` so `./foo` and `foo` match the same
/// key when checking explicit file paths for binary and size rules.
pub(crate) fn clean_explicit_path(p: &Path) -> String {
    let mut norm = String::new();
    let mut any = false;
    for c in p.components() {
        match c {
            std::path::Component::Normal(s) => {
                any = true;
                if !norm.is_empty() && !norm.ends_with('/') {
                    norm.push('/');
                }
                norm.push_str(&s.to_string_lossy());
            }
            std::path::Component::RootDir => {
                any = true;
                norm.push('/');
            }
            std::path::Component::Prefix(pre) => {
                any = true;
                norm.push_str(&pre.as_os_str().to_string_lossy().replace('\\', "/"));
            }
            std::path::Component::ParentDir => {
                any = true;
                if !norm.is_empty() && !norm.ends_with('/') {
                    norm.push('/');
                }
                norm.push_str("..");
            }
            std::path::Component::CurDir => {}
        }
    }
    if !any { ".".to_string() } else { norm }
}

/// The path that goes on a `FileHit` (and therefore into the printer).
///
/// When `--no-filename` is set the path is never read; an empty `String`
/// saves the `slash_path` allocation on every hit. The closure passed to
/// `sink::into_hit` / `take_hit` is its own file's worth, and a tree-mode
/// bench hit rate is in the millions, so the saving is the same shape as
/// Phase 1.3's HitSink reuse.
#[inline]
pub(crate) fn path_for_hit(no_filename: bool, path_str: &str) -> String {
    if no_filename {
        String::new()
    } else {
        slash_path(path_str)
    }
}

/// Whether a walked file keeps its binary hits instead of being dropped whole.
///
/// This is rg's rule, and it is a rule about *provenance*: rg sets
/// `BinaryDetection::none` for a path the user named, so a binary file given
/// explicitly is searched as text and reported (`-c` counts it, `-l` lists
/// it, the exit status is set) with only the line output suppressed. A binary
/// file found by traversal keeps `BinaryDetection::quit`, which drops it
/// before it is ever reported -- out of `-c`, out of `-l`, out of `-L`'s list
/// of the misses, and out of the exit status.
///
/// Measured against ripgrep 15.0.0 before writing it, over a directory
/// holding one NUL-bearing `.rs` and two ordinary `.txt`:
///
/// ```text
/// $ rg -c 'fn ' dir/        # 307.rs is absent
/// dir/ok.txt:1
/// dir/sub/other.txt:1
/// $ rgx -c 'fn ' dir/       # before: 307.rs counted, and exit 0 where rg exits 1
/// dir/ok.txt:1
/// dir/sub/307.rs:5
/// dir/sub/other.txt:1
/// ```
///
/// `-a` clears it, which is rg's `--text` doing the same thing.
pub(crate) fn keeps_binary_walk_hits(
    args: &Args,
    explicit: &std::collections::HashSet<String>,
    path: &Path,
) -> bool {
    args.text || is_explicit_path(explicit, path)
}

/// True when the user named this exact path on the command line, as opposed
/// to the walker discovering it.
///
/// rg treats the two differently in more than one place --- binary detection
/// is off for a named file, and `--max-filesize` does not apply to one ---
/// and this is the question both of those ask. Naming a file is an
/// instruction to search it; the caps exist to keep the walk from opening
/// things nobody asked for.
pub(crate) fn is_explicit_path(explicit: &std::collections::HashSet<String>, path: &Path) -> bool {
    !explicit.is_empty() && explicit.contains(&clean_explicit_path(path))
}

// rgx_core::extension_candidates borrows straight from the path it is
// given, so the walk hands it the slash-normalised string it already built
// rather than paying a second lowercase allocation per file. The helper
// that used to do that (`lowercased_ext`) existed only to feed two
// extension-only lookups; both are path-based now.

/// How many lines per file a [`HitSink`] buffers, from the output mode.
///
/// A buffered line is one slot in `lines: Vec<Line>`, the `Line` carrying
/// only a `(start, len)` range into the per-file `bytes` buffer, so the text
/// is not copied twice — the printer resolves it against `FileHit::bytes` via
/// `Line::as_bytes`. In the modes below nothing downstream reads
/// `hit.lines`: the printer takes `hit.count` for `-c`, the path for `-l`,
/// and `-q` stops at the first match — so each `Line` is allocated and
/// discarded on a walk that already spends ~5 µs per file.
///
/// `-o -c` is deliberately NOT in the list: there the unit is the match, and
/// `count_matches` reads the per-line `submatches` the sink captured at
/// search time, so the buffer is the input rather than dead weight.
///
/// Everywhere else the answer is "all of them", and that is ripgrep's answer.
/// The 1000-line ceiling this used to carry was a local invention that
/// truncated ordinary output: `-n`, `-o` and `--json` all stopped at 1000
/// matching lines per file too, and a truncation visible only on big files is
/// indistinguishable from a searcher bug.
///
/// Memory is bounded by the walk rather than by this function: the walker
/// refuses files over `--max-filesize` (1G default) and the printer drains
/// each `Msg::Hit` off the channel as it arrives, so only one file's matching
/// lines are ever resident.
pub(crate) fn line_budget(args: &Args) -> usize {
    const NONE: usize = 0;
    if args.files_with_matches || args.quiet || (args.count && !args.only_matching) {
        NONE
    } else {
        usize::MAX
    }
}

/// One compiled `Arc<ByteRegex>` per (pattern, ignore_case) pair, looked up
/// across every walk, every serve-mode query and every unit the adapters
/// produced. The pattern is fixed for the lifetime of the process between two
/// different queries, and recompiling it on every file is pure overhead —
/// over the 20,027-file tree benchmark, each `HitSink::new` triggered a
/// `build_byte_regex` that parsed the pattern, built NFA→DFA tables and
/// allocated the VM, and a 20k-file walk spent the better part of its 7 µs/file
/// budget on that. The `OnceLock` is process-global so a `--serve` query and
/// the next one share the same compiled regex.
///
/// A `Mutex` (not a `RwLock`) because the hot path is read-dominant and the
/// lock is only taken on a miss — every miss is a single regex build, which
/// is the same cost as a `build_byte_regex` call today, so a miss is no
/// worse than the uncached path and every hit is a hash lookup.
///
/// `dot_all` is part of the key: `-U` reaches the compiled pattern, not just
/// the searcher, so a `-U` query and an ordinary one sharing one `ByteRegex`
/// would get each other's semantics with nothing saying so.
pub(crate) type CompiledRegexCache =
    std::sync::Mutex<HashMap<(String, bool, bool), Arc<ByteRegex>>>;

const MAX_COMPILED_REGEX_CACHE: usize = 64;

pub(crate) fn compiled_byte_arc(args: &Args) -> Option<Arc<ByteRegex>> {
    compile_byte_arc_checked(args).ok().flatten()
}

pub(crate) fn compile_byte_arc_checked(
    args: &Args,
) -> std::result::Result<Option<Arc<ByteRegex>>, String> {
    let Some(pattern) = byte_pattern(args) else {
        return Ok(None);
    };
    let ignore_case =
        args.ignore_case || (args.smart_case && !pattern.chars().any(char::is_uppercase));
    let dot_all = args.multiline_dotall;
    static CACHE: std::sync::OnceLock<CompiledRegexCache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let key = (pattern, ignore_case, dot_all);
    if let Some(arc) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Ok(Some(arc));
    }
    let compiled = if key.1 || key.2 {
        ByteRegex::new_multiline(key.0.as_bytes(), key.1, key.2)
    } else {
        ByteRegex::new(key.0.as_bytes())
    }
    .map_err(|e| e.to_string())?;
    let arc = Arc::new(compiled);
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_COMPILED_REGEX_CACHE {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&arc));
    }
    Ok(Some(arc))
}

impl HitSink {
    /// Build the in-house byte regex the sink will use to capture
    /// submatches when `-o` or `--json` is set. Centralised so every
    /// call site that builds a `HitSink` agrees on the same regex
    /// (the previous versions all passed `None`, which left
    /// `line.submatches()` empty for every match and broke `-o`).
    pub(crate) fn build_byte(args: &Args) -> Option<Arc<ByteRegex>> {
        // The pattern+ignore_case pair is constant for the whole query, and
        // `build_byte_regex` does a full NFA→DFA build + VM-table alloc every
        // time. A 20k-file walk therefore paid 20k regex compiles for one
        // pattern; the cache fixes that without touching the call sites.
        compiled_byte_arc(args)
    }

    pub(crate) fn new(args: &Args, byte: Option<Arc<ByteRegex>>) -> Self {
        HitSink {
            max_lines: line_budget(args),
            quiet: args.quiet,
            max_count: args.max_count,
            count: 0,
            byte,
            need_submatches: args.json
                || args.only_matching
                || args.column
                || color_resolved(args.color.as_deref()),
            // The streaming mode replaces the collect-then-format pair for
            // exactly the route `text_msg_into` serves: the batched text
            // output. Every other mode (`--json`, `-o`, `-r`, `-c`, `-l`,
            // `--sort`, `--context`, quiet) keeps the collecting sink --
            // the printer's arms read `Line`s or the runs produce no text
            // lines at all. The condition mirrors the worker's dispatch;
            // a mismatch only costs the streaming win, never correctness
            // (`FileHit::formatted` is optional and the fallback formats
            // from the hit).
            stream: if !args.json
                && !args.only_matching
                && args.replace.is_none()
                && !args.count
                && !args.files_with_matches
                && !args.quiet
                && args.sort.is_none()
                && !(args.before() > 0 || args.after() > 0)
            {
                Some(TextStream {
                    out: Vec::with_capacity(8192),
                    last_printed: None,
                    path_printed: false,
                    formatted: 0,
                    path: String::new(),
                    armed: false,
                    fmt: LineFmt {
                        multi: false,
                        lines: false,
                        context: false,
                        heading: false,
                        color: false,
                        column: false,
                        max_columns: None,
                    },
                })
            } else {
                None
            },
            // Pre-sized at 8 KiB: an average line is ~30 bytes, so this is
            // ~270 lines of headroom before the first reallocation. A file
            // with N matching lines goes from N `Vec<u8>` allocations to
            // at most `ceil(total_bytes / 8KiB)` for this one.
            bytes: Vec::with_capacity(8192),
            // `lines` is only read when the user wants line output; `-c`,
            // `-l` and `-q` skip it. Allocating nothing in those modes
            // saves an empty `Vec` per file -- 20k of them on the bench's
            // tree corpus.
            lines: if line_budget(args) == 0 {
                Vec::new()
            } else {
                Vec::with_capacity(64)
            },
            binary: false,
            binary_offset: None,
            keep_unsplit_multiline: (args.multiline || args.multiline_dotall)
                && args.replace.is_some()
                && !args.only_matching,
        }
    }

    /// Reset a sink to a per-file start state without dropping the backing
    /// `Vec` capacities. Used by the walker closure, which owns one sink per
    /// worker and resets it between files; 20k fresh `Vec<u8>` allocations
    /// collapse to zero. `bytes` is also cleared but its capacity is kept
    /// because the per-line bytes grow into it across matches.
    pub(crate) fn reset(&mut self) {
        self.count = 0;
        self.binary = false;
        self.binary_offset = None;
        self.bytes.clear();
        self.lines.clear();
        if let Some(ts) = self.stream.as_mut() {
            // Deliberately NOT disarming and NOT clearing `path`/`fmt`:
            // `begin_file` arms and fills them before the search, and the
            // searcher resets the sink at its entry points -- a reset that
            // disarmed would undo the arming, and one that cleared the
            // path would forget the file mid-search. `take_hit` disarms at
            // the end of a file instead.
            ts.out.clear();
            ts.last_printed = None;
            ts.path_printed = false;
            ts.formatted = 0;
        }
    }

    /// Tell the streaming mode which file the next lines belong to and how
    /// to format them. One call per file, before the search; the path is
    /// the display form the prefix prints. No-op outside streaming mode,
    /// and reuses `ts.path`'s backing buffer across files so the walk pays
    /// zero per-file `String` allocations.
    pub(crate) fn begin_file(&mut self, no_filename: bool, path: &str, fmt: LineFmt) {
        if let Some(ts) = self.stream.as_mut() {
            ts.path.clear();
            if !no_filename {
                if path.contains('\\') {
                    ts.path.reserve(path.len());
                    for (i, seg) in path.split('\\').enumerate() {
                        if i > 0 {
                            ts.path.push('/');
                        }
                        ts.path.push_str(seg);
                    }
                } else {
                    ts.path.push_str(path);
                }
            }
            ts.fmt = fmt;
            ts.armed = true;
        }
    }

    /// End of file for a search that produced no hit to carry one: the
    /// size-cap and binary-cut skips. Disarms the stream exactly as
    /// `take_hit` does -- end of file is the only thing that may disarm --
    /// so the next file cannot inherit this one's path through a call
    /// site that has no `begin_file`.
    pub(crate) fn end_file(&mut self) {
        if let Some(ts) = self.stream.as_mut() {
            ts.armed = false;
        }
        self.reset();
    }
    pub(crate) fn into_hit(
        self,
        path: impl FnOnce() -> String,
        via: &'static str,
    ) -> Option<FileHit> {
        (self.count > 0).then(|| FileHit {
            path: path(),
            via,
            bytes: self.bytes,
            lines: self.lines,
            count: self.count,
            binary: self.binary,
            binary_offset: self.binary_offset,
            bytes_searched: None,
            formatted: self.stream.map(|ts| ts.out),
        })
    }

    /// Same as `into_hit`, but reuses the sink's backing buffers: the
    /// `bytes` and `lines` `Vec`s are swapped out for fresh ones, and the
    /// caller can call `reset()` and reuse the sink for the next file. The
    /// 8 KiB pre-allocation in `bytes` therefore survives across files --
    /// 20k fresh allocations collapse to one per worker.
    pub(crate) fn take_hit(
        &mut self,
        path: impl FnOnce() -> String,
        via: &'static str,
    ) -> Option<FileHit> {
        // End of file, on EVERY path through here: the hit branch and the
        // no-hit one. A take_hit that disarmed only when a hit existed
        // left the stream armed with this file's path after a search that
        // matched nothing, and the next file through the pre-read route --
        // which has no `begin_file` of its own -- streamed its hit under
        // this file's name. The `-i` battery caught exactly that
        // (`zstd_noise.bin`'s hit printed as `zstd_longrange.plain`).
        let streamed = match self.stream.as_mut() {
            Some(ts) if ts.armed => {
                ts.armed = false;
                Some(std::mem::take(&mut ts.out))
            }
            _ => None,
        };
        if self.count == 0 {
            self.reset();
            return None;
        }
        let count = self.count;
        let binary = self.binary;
        let binary_offset = self.binary_offset;
        let path = path();
        // Move the populated buffers out. If no lines or bytes were captured
        // (such as under -c, -l, or -q), avoid allocating 8 KiB + 64 slots per hit.
        let (bytes, lines) = if self.bytes.is_empty() && self.lines.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            (
                std::mem::replace(&mut self.bytes, Vec::with_capacity(8192)),
                std::mem::replace(&mut self.lines, Vec::with_capacity(64)),
            )
        };
        let formatted = streamed;
        self.reset();
        Some(FileHit {
            path,
            via,
            bytes,
            lines,
            count,
            binary,
            binary_offset,
            bytes_searched: None,
            formatted,
        })
    }
}

/// Chunk-mode sink: records the byte range of every match (relative to the
/// searched buffer) instead of whole lines, so the chunk builder can cut
/// paragraph-aware windows around them. Same early-stop contract as
/// HitSink for -q and -m.
///
/// **The range is the MATCH's, not the line's.** `SinkMatch::bytes_range_in_buffer`
/// is the line, and recording that made `--chunk` centre its window on the
/// line: a match in a one-line multi-megabyte file dragged the whole file
/// into the chunk, which is the exact case `build_chunks`'s hard cut exists
/// for. The match span is found the same way [`HitSink`] finds it -- the
/// in-house sink does not carry submatches, so the sink asks the matcher.
pub(crate) struct RangeSink {
    pub(crate) quiet: bool,
    pub(crate) max_count: Option<usize>,
    pub(crate) count: u64,
    pub(crate) ranges: Vec<std::ops::Range<usize>>,
    pub(crate) binary: bool,
    pub(crate) byte: Option<Arc<ByteRegex>>,
}

impl RangeSink {
    pub(crate) fn new(quiet: bool, max_count: Option<usize>, byte: Option<Arc<ByteRegex>>) -> Self {
        RangeSink {
            quiet,
            max_count,
            count: 0,
            ranges: Vec::new(),
            binary: false,
            byte,
        }
    }
}

/// The in-house engine's sink face for [`HitSink`].
///
/// The body keeps the shape the removed `grep-searcher` impl had, with the
/// searcher argument gone (the in-house trait does not pass it) and the
/// context kind mapped across. There is no second body to stay parallel to
/// any more -- the crate and the `rgx-core` differential tests that held the
/// two to the same answers are both deleted -- so what holds the engine's
/// answers now is `crates/rgx-core/src/searcher/oracle.rs` against the
/// `regex` crate.
///
/// **Submatches on the in-house path.** `RgxSinkMatch` does not expose
/// submatches directly -- the in-house searcher only tells the sink "this
/// line matched" -- so this impl calls `matcher.find_iter` on the line
/// bytes. That is still one walk per match (this is the only `find_iter`
/// the buffered line sees), and what the printer used to do was the
/// same walk *twice* -- once in `print_json`, once in `count_matches`.
impl RgxSink for HitSink {
    type Error = std::io::Error;

    fn matched(&mut self, mat: &RgxSinkMatch<'_>) -> Result<bool, std::io::Error> {
        if self.max_count == Some(0) {
            return Ok(false);
        }
        self.count += 1;
        if let Some(ts) = self.stream.as_mut().filter(|ts| ts.armed) {
            let raw = mat.bytes;
            let trimmed = without_newline(raw);
            let sub_owned = if self.need_submatches {
                collect_submatches(self.byte.as_deref(), trimmed)
            } else {
                None
            };
            let sub: &[Submatch] = sub_owned.as_deref().unwrap_or(&[]);
            let budget = self.max_lines;
            // A `-U` match can hold several physical lines; rg prints each
            // with its own number counting up from the start line, so the
            // split mirrors the collecting arm.
            if !self.keep_unsplit_multiline && rgx_core::memchr::memchr(b'\n', trimmed).is_some() {
                let base = mat.line_number.unwrap_or(0);
                let mut rest = trimmed;
                let mut n = 0u64;
                let mut at = 0usize;
                while let Some(i) = rgx_core::memchr::memchr(b'\n', rest) {
                    let line_sub = rebase_submatches(sub, at as u32, i as u32);
                    ts.push_line(base + n, &rest[..i], &line_sub, budget);
                    at += i + 1;
                    rest = &rest[i + 1..];
                    n += 1;
                }
                let line_sub = rebase_submatches(sub, at as u32, rest.len() as u32);
                ts.push_line(base + n, rest, &line_sub, budget);
            } else {
                ts.push_line(mat.line_number.unwrap_or(0), trimmed, sub, budget);
            }
            return Ok(!self.quiet);
        }
        if self.lines.len() < self.max_lines {
            let raw = mat.bytes;
            let trimmed = without_newline(raw);
            let terminated = trimmed.len() < raw.len();
            // The in-house `RgxSinkMatch` carries no submatches, so the
            // sink asks the byte regex for them itself when a reader is
            // waiting. `self.byte` is the same matcher the hybrid delegate
            // handed the line to, and the in-house engine's differential
            // tests hold it to the same matches as the byte regex on ASCII
            // lines. The submatches' `(start, end)` are relative to
            // `trimmed` (the line with its terminator stripped), which is
            // exactly what `line.as_bytes(&hit.bytes)` returns -- no
            // translation needed. Text mode skips the walk entirely and
            // stores `None`; see the grep-searcher `Sink::matched` for
            // the structural argument.
            let submatches = if self.need_submatches {
                collect_submatches(self.byte.as_deref(), trimmed)
            } else {
                None
            };
            // `-U` hands the whole match here, so it can hold several physical
            // lines. rg prints each of them with its own number, counting up
            // from where the match began -- `3:THREE` / `4:four` for a match
            // over lines 3-4 -- so one event becomes several `Line`s. Without
            // this the sink emitted one line carrying only the first number,
            // and rgx printed `4:four` where rg prints both.
            let mut push = |bytes: &[u8], number: u64, terminated: bool, at: u32| {
                let from = self.bytes.len() as u32;
                self.bytes.extend_from_slice(bytes);
                let to = self.bytes.len() as u32;
                // The spans are of the whole `-U` match; this line holds
                // only its own window of it, so each span is rebased and
                // clipped before it is stored against this line's bytes.
                let line_sub = submatches
                    .as_deref()
                    .map(|sub| rebase_submatches(sub, at, bytes.len() as u32));
                self.lines.push(Line {
                    kind: LineKind::Match,
                    line_number: number,
                    offset: mat.absolute_byte_offset + u64::from(at),
                    terminated,
                    bytes: from..to,
                    submatches: line_sub,
                });
            };
            if !self.keep_unsplit_multiline && rgx_core::memchr::memchr(b'\n', trimmed).is_some() {
                let base = mat.line_number.unwrap_or(0);
                let mut rest = trimmed;
                let mut n = 0u64;
                let mut at = 0u32;
                while let Some(i) = rgx_core::memchr::memchr(b'\n', rest) {
                    push(&rest[..i], base + n, true, at);
                    at += i as u32 + 1;
                    rest = &rest[i + 1..];
                    n += 1;
                }
                push(rest, base + n, terminated, at);
            } else {
                push(trimmed, mat.line_number.unwrap_or(0), terminated, 0);
            }
        }
        Ok(!self.quiet)
    }

    fn context(&mut self, ctx: &RgxSinkContext<'_>) -> Result<bool, std::io::Error> {
        let kind = match ctx.kind {
            RgxContextKind::Before => LineKind::Before,
            RgxContextKind::After => LineKind::After,
            RgxContextKind::Other => return Ok(true),
        };
        if let Some(ts) = self.stream.as_mut().filter(|ts| ts.armed) {
            // Streaming runs have no `--context` (the mode's condition
            // excludes it); this arm exists so the two sinks cannot
            // diverge if that ever changes.
            let trimmed = without_newline(ctx.bytes);
            let budget = self.max_lines;
            ts.push_ctx(ctx.line_number.unwrap_or(0), trimmed, budget);
            return Ok(true);
        }
        if self.lines.len() < self.max_lines {
            let raw = ctx.bytes;
            let trimmed = without_newline(raw);
            let terminated = trimmed.len() < raw.len();
            let start = self.bytes.len() as u32;
            self.bytes.extend_from_slice(trimmed);
            let end = self.bytes.len() as u32;
            self.lines.push(Line {
                kind,
                line_number: ctx.line_number.unwrap_or(0),
                offset: ctx.absolute_byte_offset,
                terminated,
                bytes: start..end,
                submatches: None,
            });
        }
        Ok(true)
    }

    fn finish(&mut self, finish: &RgxSinkFinish) -> Result<(), std::io::Error> {
        // `binary` may already be true because the caller searched a prefix it
        // knows is binary; never downgrade it, and never downgrade the offset
        // either -- the in-house engine knows WHERE the NUL was, and that is
        // the number rg prints. Without this line a named binary file matched,
        // counted and listed correctly, and then printed nothing at all.
        self.binary_offset = self.binary_offset.or(finish.binary_byte_offset);
        self.binary = self.binary || self.binary_offset.is_some();
        Ok(())
    }
}

/// The in-house engine's sink face for [`RangeSink`], keeping the shape the
/// removed `grep-searcher` impl had.
impl RgxSink for RangeSink {
    type Error = std::io::Error;

    /// Kept do-nothing, as the `grep-searcher` face defaulted it: `RangeSink`
    /// never used `context`, so it records nothing here either. It is only
    /// ever used without context flags.
    fn context(&mut self, _ctx: &RgxSinkContext<'_>) -> Result<bool, std::io::Error> {
        Ok(true)
    }

    fn matched(&mut self, mat: &RgxSinkMatch<'_>) -> Result<bool, std::io::Error> {
        if self.max_count == Some(0) {
            return Ok(false);
        }
        self.count += 1;
        if self.ranges.len() < 4096 {
            // The MATCH's range, not the line's. `bytes_range_in_buffer` is
            // the line; the chunk window is centred on the match, so the
            // first submatch's span is what the budget cuts around. Offsets
            // from `collect_submatches` are relative to the line with its
            // terminator stripped, and the line starts at
            // `bytes_range_in_buffer.start`, so the two add.
            let line_start = mat.bytes_range_in_buffer.start;
            let trimmed = without_newline(mat.bytes);
            let span = collect_submatches(self.byte.as_deref(), trimmed)
                .and_then(|subs| subs.first().map(|s| (s.start as usize, s.end as usize)))
                .map(|(s, e)| (line_start + s)..(line_start + e));
            self.ranges
                .push(span.unwrap_or_else(|| mat.bytes_range_in_buffer.clone()));
        }
        Ok(!(self.quiet || self.max_count.is_some_and(|m| self.count >= m as u64)))
    }

    fn finish(&mut self, finish: &RgxSinkFinish) -> Result<(), std::io::Error> {
        self.binary = finish.binary_byte_offset.is_some();
        Ok(())
    }
}

/// Sink adapter that preserves an external 1-based line number (from Venturi
/// projection or Tesla NDJSON prefiltering) while delegating everything else
/// (`max_count`, submatches, streaming formatting) to `HitSink`.
pub(crate) struct RebaseSink<'a> {
    pub(crate) inner: &'a mut HitSink,
    pub(crate) line_no: u64,
}

impl<'a> RgxSink for RebaseSink<'a> {
    type Error = std::io::Error;

    fn matched(&mut self, mat: &RgxSinkMatch<'_>) -> std::result::Result<bool, Self::Error> {
        let rebased = RgxSinkMatch {
            bytes: mat.bytes,
            line_number: Some(self.line_no),
            absolute_byte_offset: mat.absolute_byte_offset,
            bytes_range_in_buffer: mat.bytes_range_in_buffer.clone(),
        };
        self.inner.matched(&rebased)
    }

    fn context(&mut self, ctx: &RgxSinkContext<'_>) -> std::result::Result<bool, Self::Error> {
        self.inner.context(ctx)
    }

    fn finish(&mut self, _fin: &RgxSinkFinish<'_>) -> std::result::Result<(), Self::Error> {
        Ok(())
    }
}

/// What flows from the workers to the printer: real hits, chunk-mode hits,
/// plus plain path listings (`--files` and `-L`) that never carry data.
pub(crate) enum Msg {
    Hit(FileHit),
    Chunks(ChunkHit),
    Listed(String),
    ListedBatch(Vec<u8>),
    /// One file's `--json` records, already formatted, plus the counters rg
    /// reports for that file. Formatted where the file was searched: the
    /// printer used to do it, one thread formatting every record of every
    /// file while the rest waited on it, and `rg` formats in its search
    /// threads -- on a flat 20,000-file tree at `-j32` that was `fn main` in
    /// 1531 ms against rg's 134, and `pub fn` over the tree 1358 against 149.
    Json(Vec<u8>, JsonStats),
    /// One searched file that left no record of its own: it did not
    /// match, or it was binary and its lines were suppressed. `rg`
    /// counts it in `searches` and `bytes_searched` anyway, so the
    /// summary's counters are the ones rg reports.
    JsonMiss(JsonStats),
    /// One file's plain-text output, formatted where the file was searched.
    /// Same reason as `Json`: the printer formatted every line of every file
    /// on one thread, and printing lines cost rgx 189 ms over its own `-c`
    /// where it costs rg 5.
    Text(Vec<u8>),
    /// Several files' plain-text records concatenated into one buffer, so
    /// the worker sends one MPSC message per ~8 KiB of output instead of
    /// one per file. Same batching win as `ListedBatch`: a 20,000-file
    /// tree at `-j32` with a dense pattern was 20,000 single-message sends,
    /// and each one is a mutex acquisition on the channel. Batching is the
    /// same fix that took `walk --files` from 31 ms (one message per path,
    /// rgx 1.41x slower than rg) to 15 ms (8 KiB blocks, rgx 1.46x faster).
    TextBatch(Vec<u8>),
}

/// Output sink shared by every walker thread. Workers format each
/// listing into their own [`Vec<u8>`] scratch and hand the full
/// scratch to a single `BufWriter<Stdout>` under a `Mutex` only when
/// the scratch fills. Compared to streaming each path through an
/// `mpsc::Sender` (the previous design) this collapses 20 000 channel
/// sends on a 20 000-file tree into ~50 lock acquisitions, the same
/// number the `BufWriter` would issue anyway on a single writer.
pub(crate) struct DirectBatcher {
    /// Per-worker scratch; one Vec reused across all paths the worker
    /// pushes, flushed to the shared writer at 8 KiB or on drop.
    pub(crate) scratch: Vec<u8>,
    /// `Arc` shared with every other worker; `BufWriter` keeps the
    /// 256 KiB kernel-buffer hint that the previous stream also used.
    pub(crate) shared: Arc<Mutex<std::io::BufWriter<std::io::Stdout>>>,
    /// Path separator: `\n` by default, `\0` under `-0` / `--null`.
    pub(crate) sep: u8,
    /// Shared flag set once any worker emits at least one listed path.
    pub(crate) any: Arc<std::sync::atomic::AtomicBool>,
    /// Per-worker cache so `any` is written at most once per worker.
    pub(crate) saw_any: bool,
}

impl DirectBatcher {
    pub(crate) const FLUSH_AT: usize = 8 * 1024;

    pub(crate) fn new(
        shared: Arc<Mutex<std::io::BufWriter<std::io::Stdout>>>,
        sep: u8,
        any: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            scratch: Vec::with_capacity(Self::FLUSH_AT),
            shared,
            sep,
            any,
            saw_any: false,
        }
    }

    pub(crate) fn note_any(&mut self) {
        if !self.saw_any {
            self.saw_any = true;
            self.any.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn push(&mut self, path: &std::path::Path) -> WalkState {
        self.note_any();
        let bytes = path.as_os_str().as_encoded_bytes();
        if bytes.contains(&b'\\') {
            for &b in bytes {
                self.scratch.push(if b == b'\\' { b'/' } else { b });
            }
        } else {
            self.scratch.extend_from_slice(bytes);
        }
        self.scratch.push(self.sep);
        if self.scratch.len() >= Self::FLUSH_AT {
            self.flush()
        } else {
            WalkState::Continue
        }
    }

    pub(crate) fn push_str(&mut self, display: &str) -> WalkState {
        self.note_any();
        let bytes = display.as_bytes();
        if bytes.contains(&b'\\') {
            for &b in bytes {
                self.scratch.push(if b == b'\\' { b'/' } else { b });
            }
        } else {
            self.scratch.extend_from_slice(bytes);
        }
        self.scratch.push(self.sep);
        if self.scratch.len() >= Self::FLUSH_AT {
            self.flush()
        } else {
            WalkState::Continue
        }
    }

    pub(crate) fn flush(&mut self) -> WalkState {
        if self.scratch.is_empty() {
            return WalkState::Continue;
        }
        let mut g = self.shared.lock().unwrap();
        let res = g.write_all(&self.scratch);
        drop(g);
        self.scratch.clear();
        if res.is_err() {
            return WalkState::Quit;
        }
        WalkState::Continue
    }
}

impl Drop for DirectBatcher {
    fn drop(&mut self) {
        self.flush();
        // A small enough tree to fit entirely in the per-worker
        // scratch never trips the 8 KiB flush threshold; without this
        // final drain the trailing batch sits in the shared
        // BufWriter until the test reads /dev/null.
        if let Ok(mut g) = self.shared.lock() {
            let _ = g.flush();
        }
    }
}

/// Which key the buffered listing is ordered by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortKey {
    /// `--sort path` / `--sortr path`: lexicographic path order.
    Path,
    /// `--sort modified` / `--sortr modified`: file modification time,
    /// oldest first — the order ripgrep's `--sort=modified` gives.
    Modified,
}

impl SortKey {
    /// The key the user asked for; `path` is the answer when `--sort` was
    /// not given at all.
    pub(crate) fn from_arg(sort: Option<&str>) -> Self {
        match sort {
            Some("modified") => SortKey::Modified,
            _ => SortKey::Path,
        }
    }
}

/// One buffered listing entry: the path bytes the printer emits, and — only
/// for `--sort modified` — the modification time the key needs. The stat is
/// paid only when the key asks for it: a path sort never touches the
/// filesystem a second time.
#[derive(Clone)]
pub(crate) struct SortedEntry {
    pub(crate) bytes: Vec<u8>,
    pub(crate) modified: Option<std::time::SystemTime>,
}

/// Variant of `DirectBatcher` that buffers every path across all
/// workers in a shared `Arc<Mutex<Vec<SortedEntry>>>` and emits them
/// sorted at end of run. Used when the user passes `--sort` on
/// `--files`. The buffering cost is paid once per run; the per-file push
/// is identical to the streaming variant.
pub(crate) struct SortedSink {
    pub(crate) entries: Arc<std::sync::Mutex<Vec<SortedEntry>>>,
    pub(crate) sep: u8,
    /// `false` ⇒ ascending (rg's `--sort`); `true` ⇒ reverse (`--sortr`).
    pub(crate) reverse: bool,
    pub(crate) key: SortKey,
}

impl SortedSink {
    pub(crate) fn new(sep: u8, reverse: bool, key: SortKey) -> Self {
        Self {
            entries: Arc::new(std::sync::Mutex::new(Vec::with_capacity(2048))),
            sep,
            reverse,
            key,
        }
    }

    pub(crate) fn push(&self, path: &std::path::Path) -> WalkState {
        let bytes = path.as_os_str().as_encoded_bytes();
        let mut owned = Vec::with_capacity(bytes.len() + 1);
        if bytes.contains(&b'\\') {
            for &b in bytes {
                owned.push(if b == b'\\' { b'/' } else { b });
            }
        } else {
            owned.extend_from_slice(bytes);
        }
        let modified = match self.key {
            SortKey::Path => None,
            SortKey::Modified => std::fs::metadata(path).and_then(|m| m.modified()).ok(),
        };
        // Push straight into the shared vec; the lock is per-push
        // (cheap, no contention between workers on the hot path of
        // a 20k-file tree measured against the cost of the rest of
        // the worker), and the whole vec is taken out at the end
        // for the sort.
        self.entries.lock().unwrap().push(SortedEntry {
            bytes: owned,
            modified,
        });
        WalkState::Continue
    }

    pub(crate) fn push_str(&self, display: &str, fs_path: &std::path::Path) -> WalkState {
        let bytes = display.as_bytes();
        let mut owned = Vec::with_capacity(bytes.len() + 1);
        if bytes.contains(&b'\\') {
            for &b in bytes {
                owned.push(if b == b'\\' { b'/' } else { b });
            }
        } else {
            owned.extend_from_slice(bytes);
        }
        let modified = match self.key {
            SortKey::Path => None,
            SortKey::Modified => std::fs::metadata(fs_path).and_then(|m| m.modified()).ok(),
        };
        self.entries.lock().unwrap().push(SortedEntry {
            bytes: owned,
            modified,
        });
        WalkState::Continue
    }

    pub(crate) fn finalize(self) -> Vec<u8> {
        let SortedSink {
            entries,
            sep,
            reverse,
            key,
        } = self;
        // Take the inner vec out of the Arc; if any worker is still
        // holding its clone (the strong_count is > 1) we fall back to
        // locking the mutex and cloning the contents out. Either way,
        // every byte that was pushed ends up in the rendered output.
        let sorted = match Arc::try_unwrap(entries) {
            Ok(mutex) => mutex.into_inner().unwrap(),
            Err(arc) => arc.lock().unwrap().clone(),
        };
        Self::render(sorted, sep, reverse, key)
    }

    /// The same output from a handle another owner still holds — the
    /// paranoia path, when a worker outlived the walk.
    pub(crate) fn finalize_shared(sink: &Self) -> Vec<u8> {
        let sorted = match sink.entries.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        Self::render(sorted, sink.sep, sink.reverse, sink.key)
    }

    pub(crate) fn render(
        mut sorted: Vec<SortedEntry>,
        sep: u8,
        reverse: bool,
        key: SortKey,
    ) -> Vec<u8> {
        sorted.sort_by(|a, b| {
            let order = compare_entries(key, a, b);
            if reverse { order.reverse() } else { order }
        });
        let mut out = Vec::with_capacity(sorted.iter().map(|e| e.bytes.len() + 1).sum());
        for entry in &sorted {
            out.extend_from_slice(&entry.bytes);
            out.push(sep);
        }
        out
    }
}

/// The ascending order of one listing entry against another.
///
/// A modification time the filesystem would not give sorts after every time
/// it would: the alternative is inventing one, and an entry that cannot
/// answer the key has not earned a place ahead of the ones that can. The path
/// is the tie-break, so two files written in the same timestamp tick keep one
/// order between runs instead of following whichever worker finished first.
pub(crate) fn compare_entries(
    key: SortKey,
    a: &SortedEntry,
    b: &SortedEntry,
) -> std::cmp::Ordering {
    match (key, a.modified, b.modified) {
        (SortKey::Modified, Some(x), Some(y)) => x.cmp(&y).then_with(|| a.bytes.cmp(&b.bytes)),
        (SortKey::Modified, Some(_), None) => std::cmp::Ordering::Less,
        (SortKey::Modified, None, Some(_)) => std::cmp::Ordering::Greater,
        _ => a.bytes.cmp(&b.bytes),
    }
}

/// Wrapper that selects between the direct-shared [`DirectBatcher`]
/// and the buffering [`SortedSink`] for a single worker. The first
/// produces bytes that arrive at the printer without going through
/// the mpsc channel; only the sort path needs an extra hop. The
/// single dispatch keeps the rest of the pipeline agnostic to which
/// sink is in use.
pub(crate) enum ListedSink {
    Direct(DirectBatcher),
    Channel(ChannelBatcher),
    Sorted(Arc<SortedSink>),
}

/// Variant of `DirectBatcher` that sends listing batches through the printer
/// channel (`Msg::ListedBatch`) so callers like `--pick --files` capture output.
pub(crate) struct ChannelBatcher {
    pub(crate) txw: mpsc::Sender<Option<Msg>>,
    pub(crate) sep: u8,
    pub(crate) any: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) scratch: Vec<u8>,
}

impl ChannelBatcher {
    pub(crate) const FLUSH_AT: usize = 8192;

    pub(crate) fn new(
        txw: mpsc::Sender<Option<Msg>>,
        sep: u8,
        any: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            txw,
            sep,
            any,
            scratch: Vec::with_capacity(Self::FLUSH_AT),
        }
    }

    pub(crate) fn note_any(&self) {
        self.any.store(true, Ordering::Relaxed);
    }

    pub(crate) fn push_bytes(&mut self, bytes: &[u8]) -> WalkState {
        self.note_any();
        if bytes.contains(&b'\\') {
            for &b in bytes {
                self.scratch.push(if b == b'\\' { b'/' } else { b });
            }
        } else {
            self.scratch.extend_from_slice(bytes);
        }
        self.scratch.push(self.sep);
        if self.scratch.len() >= Self::FLUSH_AT {
            self.flush()
        } else {
            WalkState::Continue
        }
    }

    pub(crate) fn push(&mut self, path: &std::path::Path) -> WalkState {
        self.push_bytes(path.as_os_str().as_encoded_bytes())
    }

    pub(crate) fn push_str(&mut self, display: &str) -> WalkState {
        self.push_bytes(display.as_bytes())
    }

    pub(crate) fn flush(&mut self) -> WalkState {
        if self.scratch.is_empty() {
            return WalkState::Continue;
        }
        let buf = std::mem::take(&mut self.scratch);
        let mut next = Vec::with_capacity(Self::FLUSH_AT);
        std::mem::swap(&mut self.scratch, &mut next);
        if self.txw.send(Some(Msg::ListedBatch(buf))).is_err() {
            WalkState::Quit
        } else {
            WalkState::Continue
        }
    }
}

impl Drop for ChannelBatcher {
    fn drop(&mut self) {
        self.flush();
    }
}

impl ListedSink {
    pub(crate) fn push(&mut self, path: &std::path::Path) -> WalkState {
        match self {
            ListedSink::Direct(b) => b.push(path),
            ListedSink::Channel(b) => b.push(path),
            ListedSink::Sorted(b) => b.push(path),
        }
    }

    pub(crate) fn push_str(&mut self, display: &str, fs_path: &std::path::Path) -> WalkState {
        match self {
            ListedSink::Direct(b) => b.push_str(display),
            ListedSink::Channel(b) => b.push_str(display),
            ListedSink::Sorted(b) => b.push_str(display, fs_path),
        }
    }
}

/// Batches plain-text output per worker, mirroring `DirectBatcher` for
/// the `--files` path. Each `text_msg(...)` produces a `Vec<u8>` of
/// pre-formatted lines; the batcher concatenates them into one buffer and
/// sends a single `Msg::TextBatch` per ~8 KiB. On a dense pattern over a
/// 20,000-file tree this collapses 20,000 single-message sends into ~2,500
/// batched sends -- the difference between 20,000 and 2,500 mutex
/// acquisitions on the MPSC channel.
///
/// Buffer recycling: the worker keeps a small ring of pre-sized buffers
/// so a `flush` is `mem::take` + `swap`, not a fresh allocation. The
/// printer does not need to return anything; the ring's second slot is
/// already warmed with an 8 KiB capacity by the time the next file's
/// text arrives, so the worker thread pays one `Vec::with_capacity(8192)`
/// per worker per run, not one per batch.
pub(crate) struct TextBatcher {
    /// The buffer we are filling right now. `flush()` hands this to the
    /// printer and replaces it with a fresh 8 KiB buffer.
    pub(crate) buf: Vec<u8>,
    pub(crate) txw: std::sync::mpsc::Sender<Option<Msg>>,
}

impl TextBatcher {
    pub(crate) fn new(txw: std::sync::mpsc::Sender<Option<Msg>>) -> Self {
        Self {
            buf: Vec::with_capacity(8192),
            txw,
        }
    }

    /// The borrowing form of `Self::push_bytes`: the caller owns the scratch
    /// the text was formatted into, so no `Vec<u8>` allocation happens
    /// per file. The `>= 8192` direct-send shortcut is gone because a
    /// borrow cannot be sent; the bytes are always copied into the
    /// batch, which for the common ~100-500 byte file is a memcpy the
    /// allocator would have charged more for than the copy itself.
    pub(crate) fn push_bytes(&mut self, text: &[u8]) -> WalkState {
        if self.buf.len() + text.len() > 8192 && !self.buf.is_empty() {
            let ret = self.flush();
            if ret == WalkState::Quit {
                return WalkState::Quit;
            }
        }
        self.buf.extend_from_slice(text);
        if self.buf.len() >= 8192 {
            self.flush()
        } else {
            WalkState::Continue
        }
    }

    pub(crate) fn flush(&mut self) -> WalkState {
        if self.buf.is_empty() {
            return WalkState::Continue;
        }
        let bytes = std::mem::replace(&mut self.buf, Vec::with_capacity(8192));
        if self.txw.send(Some(Msg::TextBatch(bytes))).is_err() {
            WalkState::Quit
        } else {
            WalkState::Continue
        }
    }
}

pub(crate) struct JsonMissBatcher {
    pub(crate) acc: JsonStats,
    pub(crate) txw: std::sync::mpsc::Sender<Option<Msg>>,
}

impl JsonMissBatcher {
    pub(crate) fn new(txw: std::sync::mpsc::Sender<Option<Msg>>) -> Self {
        Self {
            acc: JsonStats::default(),
            txw,
        }
    }

    pub(crate) fn push(&mut self, st: JsonStats) -> WalkState {
        self.acc.merge(&st);
        WalkState::Continue
    }

    pub(crate) fn flush(&mut self) {
        if self.acc.searches > 0 {
            let st = std::mem::take(&mut self.acc);
            let _ = self.txw.send(Some(Msg::JsonMiss(st)));
        }
    }
}

impl Drop for JsonMissBatcher {
    fn drop(&mut self) {
        self.flush();
    }
}

impl Drop for TextBatcher {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Format one file's plain lines -- prefix and bytes and newline -- on the
/// caller's thread. The whole text-mode record is built here so the central
/// thread has nothing to do but `write_all` the bytes. The path the printer
/// used to take is gone, which is the structural win `rg` already has and
/// rgx is now catching up on: a single printer thread was every line of
/// every file on one core while the rest of the core watched.
///
/// Context separators (`--` between non-contiguous groups) are emitted here
/// when `context` is true. The worker formats one file at a time, so
/// `last_printed` only has to track within this file's lines -- the
/// printer's cross-file path check (`p != path`) collapses to nothing
/// because no second path can ever arrive mid-file.
///
/// `--only-matching`, `-r`, binary and the `--json`/`-c`/`-l` modes stay
/// on the central thread: they are smaller and the gates that pick them
/// in the worker fall through to `Msg::Hit` for them.
/// How one line is formatted into the text output: which parts of the
/// `{path}:{line}[:{col}]:` prefix this run prints, and in which style.
/// One value per run (the flags cannot change mid-walk), so the worker
/// resolves it once instead of per line.
#[derive(Clone, Copy)]
pub(crate) struct LineFmt {
    pub(crate) multi: bool,
    pub(crate) lines: bool,
    pub(crate) context: bool,
    pub(crate) heading: bool,
    pub(crate) color: bool,
    pub(crate) column: bool,
    pub(crate) max_columns: Option<usize>,
}

pub(crate) fn text_msg(fmt: LineFmt, hit: &FileHit) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    text_msg_into(&mut buf, fmt, hit);
    buf
}

/// The body of [`text_msg`] writing into a caller-owned scratch buffer,
/// so the walker formats a hit without allocating a fresh `Vec<u8>` per
/// file. The scratch is cleared here; the caller reuses it across files.
pub(crate) fn text_msg_into(buf: &mut Vec<u8>, fmt: LineFmt, hit: &FileHit) {
    buf.clear();
    let mut last_printed: Option<u64> = None;
    let mut path_printed = false;
    for line in &hit.lines {
        push_fmt_line(
            buf,
            fmt,
            &hit.path,
            &mut last_printed,
            &mut path_printed,
            LineIn {
                number: line.line_number,
                is_match: line.kind == LineKind::Match,
                raw: line.as_bytes(&hit.bytes),
                sub: line.submatches(),
            },
        );
    }
}

/// What [`push_fmt_line`] needs about one line: its number, whether it is
/// a match line, its bytes and its submatch spans.
pub(crate) struct LineIn<'a> {
    pub(crate) number: u64,
    pub(crate) is_match: bool,
    pub(crate) raw: &'a [u8],
    pub(crate) sub: &'a [Submatch],
}

/// Format ONE line -- match or context -- exactly as the text output owes
/// it: the `--` gap under `--context`, the `{path}:{line}[:{col}]:` prefix
/// (styled under `--color`), the line text (match spans bold-red under
/// `--color`, plain otherwise so a downstream `less -R` keeps the
/// highlight), and the terminator. Both the hit formatter and the
/// streaming sink call this, so the two can never drift.
///
/// `--heading` prints the path only on the first line of a file and drops
/// it for the rest; with heading off (or single-file) the path stays on
/// every line. The `--` gap rule mirrors the printer's `needs_separator`
/// arm: a line number exactly one past the previous one keeps the groups
/// contiguous; any other gap prints `--`.
pub(crate) fn push_fmt_line(
    buf: &mut Vec<u8>,
    fmt: LineFmt,
    path: &str,
    last_printed: &mut Option<u64>,
    path_printed: &mut bool,
    line: LineIn<'_>,
) {
    let LineIn {
        number,
        is_match,
        raw,
        sub,
    } = line;
    if fmt.context {
        match *last_printed {
            Some(n) if n + 1 == number => {}
            Some(_) => buf.extend_from_slice(b"--\n"),
            None => {}
        }
    }
    let print_path = !fmt.heading || !*path_printed;
    // The column is the 1-based byte offset of the leftmost submatch.
    // Context lines and inverted matches have no submatches, so the column
    // is left out for them -- the same rule the printer's arms apply.
    let col = if is_match && fmt.column {
        sub.first().map(|sm| sm.start as u64 + 1)
    } else {
        None
    };
    push_prefix(
        buf, path, fmt.multi, print_path, number, fmt.lines, is_match, col, fmt.color,
    );
    if let Some(limit) = fmt.max_columns
        && limit > 0
        && raw.len() > limit
    {
        let label = if is_match { "matching" } else { "context" };
        let _ = std::io::Write::write_fmt(
            buf,
            format_args!("[Omitted long {label} line ({} bytes)]", raw.len()),
        );
    } else if fmt.color && is_match && !sub.is_empty() {
        write_colored_match(buf, raw, sub);
    } else {
        buf.extend_from_slice(raw);
    }
    buf.push(b'\n');
    *last_printed = Some(number);
    *path_printed = true;
}

/// Emit `<bold-red>match</reset>` for every submatch byte range in
/// `raw`. `out` already holds the prefix; the function only writes the
/// line text and the SGR escapes interleaved with the original bytes.
/// Outside-match bytes pass through verbatim so line context (tabs,
/// trailing whitespace) is preserved.
pub(crate) fn write_colored_match(out: &mut Vec<u8>, raw: &[u8], submatches: &[Submatch]) {
    let mut cursor = 0usize;
    for sm in submatches {
        let s = sm.start as usize;
        let e = sm.end as usize;
        if s > cursor {
            out.extend_from_slice(&raw[cursor..s]);
        }
        out.extend_from_slice(sgr::MATCH_BOLD_RED);
        out.extend_from_slice(&raw[s..e]);
        out.extend_from_slice(sgr::RESET);
        cursor = e;
    }
    if cursor < raw.len() {
        out.extend_from_slice(&raw[cursor..]);
    }
}

/// Format one file's whole record set -- `begin`, its lines, `end` -- into a
/// `String` ready to write, on the caller's thread.
///
/// `elapsed_ns` is the time the search of this file took, which rg reports
/// beside the file's counters. The caller measures it: the search happens
/// in the worker, and the clock is read there, where the work was done.
pub(crate) fn json_msg(hit: FileHit, elapsed_ns: u64) -> Msg {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    // The per-file state `print_json` tracks across files collapses here: one
    // call is one file, so its `end` is emitted the moment its lines are done.
    let mut open = String::new();
    let mut st = JsonStats::default();
    let mut bin: Option<u64> = None;
    let mut total = JsonStats::default();
    // `print_json` owns the per-file counters -- `searches`,
    // `searches_with_match` and `bytes_searched` with its stat fallback --
    // so that both call sites apply one rule in one place.
    print_json(
        &mut buf, &hit, &mut open, &mut st, &mut bin, &mut total, elapsed_ns,
    );
    json_end(&mut buf, &open, bin, &st);
    // The buffer IS the message: converting it to a String was a second
    // copy of every record, and for a dense pattern that is gigabytes across
    // a run -- the whole margin the parallelisation was supposed to buy.
    Msg::Json(buf, st)
}

/// Everything on a line before the text itself: the path, the line
/// number, and the separators that join them.
///
/// Six shapes, because three things are decided independently: whether
/// the path is printed, whether the number is, and whether this is a
/// match or a context line. That last one is not decoration -- rg turns
/// the path's colon into a dash on a context line (`b.txt-3-after`),
/// and a printer that keeps the colon and drops the context marker
/// produces output no rg user can read.
/// Every match in a file's lines, which is what `-o -c` counts.
///
/// The sink captured the spans at search time, so this is a sum over the
/// per-line `submatches`, not another walk of the matcher over the
/// buffered lines. `print_json` reads the same field for the same
/// reason; both used to be their own `find_iter` pass.
pub(crate) fn count_matches(hit: &FileHit) -> u64 {
    let mut n = 0u64;
    for line in &hit.lines {
        if line.kind != LineKind::Match {
            continue;
        }
        n += line.submatches().len() as u64;
    }
    n
}

/// True when rg's `--` belongs between the last printed line and this one.
///
/// One goes between context groups that are not contiguous, and one
/// between files whenever context is in play. None goes for a gap that no
/// context flag asked about: `-A 1` over lines 1 and 9 is two groups, but
/// the same search without context is just two matches.
pub(crate) fn needs_separator(
    last: &Option<(String, u64)>,
    path: &str,
    line: u64,
    context: bool,
) -> bool {
    if !context {
        return false;
    }
    match last {
        None => false,
        Some((p, n)) => p != path || *n + 1 != line,
    }
}

/// Build the per-line prefix (`path:line:`, `path-line-`, `path:`, `path-`,
/// `line:`, `line-`, or empty) without allocating.
///
/// In text mode this runs once per matched line — for a multi-million-line
/// corpus the count of allocations matters. `SmallString<[u8; 24]>` keeps
/// the typical `{path}:{line}:` (e.g. `Cargo.toml:42:`) inline on the stack,
/// spilling to `String` only when the path or line number is genuinely
/// longer than the inline capacity. Replaces the previous `Cow<'_, str>`
/// return, which always held an owned `String`.
///
/// `print_path` lets the caller decide per-line whether to include the
/// path component. It is independent of `multi`: `multi` is about
/// whether the search spans multiple files (it never changes per-line);
/// `print_path` is about whether this specific line carries the path
/// header. `--heading` is implemented by passing `print_path=true` on
/// the first line of a file and `false` on the rest.
// The eight parameters are the eight degrees of freedom of one line
// formatter (which parts of a `{path}:{line}:` prefix this line carries,
// and in which style). Bundling them into a spec struct would move the
// same eight switches one call site outward without removing any.
#[allow(clippy::too_many_arguments)]
pub(crate) fn push_prefix(
    buf: &mut Vec<u8>,
    path: &str,
    multi: bool,
    print_path: bool,
    line: u64,
    lines: bool,
    match_line: bool,
    col: Option<u64>,
    color: bool,
) {
    let include_path = multi && print_path;
    let sep = if match_line { b':' } else { b'-' };
    if include_path {
        if color {
            buf.extend_from_slice(sgr::PATH_MAGENTA);
            buf.extend_from_slice(path.as_bytes());
            buf.extend_from_slice(sgr::RESET);
        } else {
            buf.extend_from_slice(path.as_bytes());
        }
        buf.push(sep);
    }
    if lines {
        if color {
            buf.extend_from_slice(sgr::LINE_GREEN);
            push_num_bytes(buf, line);
            buf.extend_from_slice(sgr::RESET);
        } else {
            push_num_bytes(buf, line);
        }
        if match_line {
            if let Some(c) = col {
                buf.push(b':');
                if color {
                    buf.extend_from_slice(sgr::RESET);
                    push_num_bytes(buf, c);
                    buf.extend_from_slice(sgr::RESET);
                } else {
                    push_num_bytes(buf, c);
                }
            }
            buf.push(b':');
        } else {
            buf.push(b'-');
        }
    }
}

/// Decimal digits of `n` written straight into `buf`.
#[inline]
pub(crate) fn push_num_bytes(buf: &mut Vec<u8>, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut i = 20;
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[i..]);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prefix(
    path: &str,
    multi: bool,
    print_path: bool,
    line: u64,
    lines: bool,
    match_line: bool,
    col: Option<u64>,
    color: bool,
) -> Inline<24> {
    let mut s: Inline<24> = Inline::new();
    // `--column` / `--vimgrep` adds a 1-based byte column from the
    // leftmost submatch of the line. The 24-byte inline is the
    // upper bound for the common short-path case; a longer prefix
    // spills to `String` via the `Inline` field, so no path is
    // truncated, only delayed.
    //
    // The bytes are pushed, not `write!`-formatted: this runs once per
    // matched line, and the `fmt` machinery was 20-30 ns of every one of
    // 6.9 million lines on the dense single-file rows. The eight shapes
    // are exactly the old match's -- `{path}{sep}{line}{sep}[{c}:]` with
    // `sep` a colon on a match line and a dash on a context one -- and
    // every branch is a prefix of that one spelling.
    //
    // With colour on, the path and the line number are styled segments
    // and the separators stay plain -- ripgrep's layout exactly: a
    // segment is `sgr::X` (leading reset included) + text + `sgr::RESET`.
    let include_path = multi && print_path;
    let sep = if match_line { ":" } else { "-" };
    if include_path {
        if color {
            s.push_str(unsafe { core::str::from_utf8_unchecked(sgr::PATH_MAGENTA) });
            s.push_str(path);
            s.push_str(unsafe { core::str::from_utf8_unchecked(sgr::RESET) });
        } else {
            s.push_str(path);
        }
        s.push_str(sep);
    }
    if lines {
        if color {
            s.push_str(unsafe { core::str::from_utf8_unchecked(sgr::LINE_GREEN) });
            push_num(&mut s, line);
            s.push_str(unsafe { core::str::from_utf8_unchecked(sgr::RESET) });
        } else {
            push_num(&mut s, line);
        }
        if match_line {
            if let Some(c) = col {
                s.push_str(":");
                if color {
                    // ripgrep styles the column as a reset-wrapped
                    // segment: `ESC[0m` digits `ESC[0m`, a segment with no
                    // attributes of its own. Byte parity, not taste.
                    s.push_str(unsafe { core::str::from_utf8_unchecked(sgr::RESET) });
                    push_num(&mut s, c);
                    s.push_str(unsafe { core::str::from_utf8_unchecked(sgr::RESET) });
                } else {
                    push_num(&mut s, c);
                }
            }
            s.push_str(":");
        } else {
            s.push_str("-");
        }
    }
    s
}

/// Decimal digits of `n` into an [`Inline`], without the `fmt` machinery.
#[inline]
pub(crate) fn push_num(s: &mut Inline<24>, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut i = 20;
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // ASCII digits are always valid UTF-8.
    s.push_str(unsafe { core::str::from_utf8_unchecked(&tmp[i..]) });
}

/// Escape a string for a JSON string literal, the way `rg --json` does.
///
/// `\\` and `"` are the obvious two. The other half is the part that was
/// missing: a JSON string may not contain a raw control character below
/// `0x20`, and a searched line routinely has one. A tab in a source file, and
/// a CR in every CRLF file on Windows, were both being written through
/// verbatim, so `rgx --json` emitted a byte stream no JSON parser accepts --
/// the line simply ends mid-token at the CR. Escapes match `serde_json`'s,
/// which is what `rg --json` is serialised by: the five short forms where
/// they exist and `\u00XX` for the rest, and nothing else. Non-ASCII passes
/// through as UTF-8, also as `rg` does it.
pub(crate) fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    json_esc_into(&mut out, s);
    out
}

/// The appending form of [`json_esc`], so a caller with one value per printed
/// line reuses a single buffer instead of allocating a `String` per value.
///
/// `--json` writes one record per MATCHED LINE, and each record used to
/// allocate for the path, the adapter tag, the line text, its terminator and
/// every submatch text -- about six `String`s per line. On a dense pattern
/// that allocation count, not the escaping, was the cost.
pub(crate) fn json_esc_into(out: &mut String, s: &str) {
    // A byte loop, not `char_indices`: only ASCII bytes are ever escaped and
    // every UTF-8 continuation byte is >= 0x80, so runs sliced at the bytes
    // this loop notices are always char boundaries and a multi-byte
    // character is copied through whole. It also skips the per-char UTF-8
    // decode, which on a dense `--json` run is one pass per matched line.
    let b = s.as_bytes();
    let mut run = 0;
    let mut i = 0;
    while i < b.len() {
        let esc: &str = match b[i] {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            0x08 => "\\b",
            0x0c => "\\f",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            c if c < 0x20 => {
                out.push_str(&s[run..i]);
                // Six bytes is the upper bound for `\uXXXX`; formatting a
                // single char through `format!` allocates one String per
                // control char, which a CRLF-heavy file pays once per line.
                use std::fmt::Write as _;
                let mut buf = Inline::<6>::new();
                let _ = write!(buf, "\\u{:04x}", c);
                out.push_str(buf.as_str());
                i += 1;
                run = i;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        };
        out.push_str(&s[run..i]);
        out.push_str(esc);
        i += 1;
        run = i;
    }
    out.push_str(&s[run..]);
}

/// Append `n` in decimal without going through `fmt`.
///
/// Four integers are formatted per match record -- the line number, the
/// absolute offset, and the submatch span pair -- and `Display`'s
/// `write_str` per integer is a measurable share of what is left of a
/// record once its allocations are gone.
pub(crate) fn push_u64(out: &mut String, mut n: u64) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    for &c in &buf[i..] {
        out.push(c as char);
    }
}

/// Classify a query into the three shapes the prefilter programme cares about.
///
/// The classification is deliberately the same one `literal::extract` uses to
/// decide whether it can build a mask at all, so the two cannot disagree: a
/// pattern with a metacharacter is `no-literal` here for exactly the reason it
/// yields `LiteralKind::None` there.
///
/// The point of reporting it is that it is the one input the whole prefilter
/// programme was missing. A single plain literal is already matched at the
/// memory-system limit by `memmem` -- 29.4 GB/s against 32.0 GB/s for the
/// best engine in existence -- so prefilling it cannot win. What prefilling can
/// win is a *caseless* pattern, because a matcher without case folding in the
/// mask has to expand `(?i)` into `2^k` literals and then cannot pack them.
/// That is the whole 2.6-2.8x in `docs/research/BEYOND-SOTA.md`, and whether it is worth
/// building is a question about query mix, not about code.
///
/// Cheap by construction: one pass over the pattern's bytes, only on the
/// `RGX_PROFILE` path.
pub(crate) fn describe_query_shape(args: &Args) -> String {
    let pattern = args.pattern.clone().unwrap_or_default();
    let bytes = pattern.as_bytes();
    // `fixed_strings` (`-F`) is the user saying "this is a literal", so a
    // metacharacter in the text is not one. Word-boundary wrapping (`-w`)
    // adds `\b`, which is why a wrapped pattern is not counted as a literal
    // here even though its body is.
    let metachar = !args.fixed_strings
        && bytes.iter().any(|&b| {
            matches!(
                b,
                b'\\'
                    | b'.'
                    | b'^'
                    | b'$'
                    | b'*'
                    | b'+'
                    | b'?'
                    | b'|'
                    | b'('
                    | b')'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
            )
        });
    let word = args.word_regexp;

    let shape = if metachar {
        "regex-with-metachar"
    } else if bytes.len() < 2 {
        "too-short"
    } else {
        "literal"
    };
    let mut s = format!("{shape} ({} bytes", bytes.len());
    if args.ignore_case {
        s.push_str(", -i");
    }
    if args.fixed_strings {
        s.push_str(", -F");
    }
    if word {
        s.push_str(", -w");
    }
    // The actionable summary: a prefilter can only help the caseless shapes,
    // and a `-w` pattern is out of reach for the current extractor.
    let prefilterable = shape == "literal" && (args.ignore_case || !word);
    s.push_str(if prefilterable {
        ", prefilterable"
    } else {
        ", not prefilterable"
    });
    s
}

/// The counters `rg --json` carries in `end` and in `summary`.
///
/// `bytes_searched` is the file's size rather than the number of bytes the
/// searcher happened to look at: rgx reads the whole file unless it is
/// mapped, and the distinction is not observable from here, so the honest
/// number is the one a reader can check with `ls`. The cost is one
/// `metadata` per file, in a mode that already writes a line per match.
#[derive(Default, Clone, Copy)]
pub(crate) struct JsonStats {
    pub(crate) searches: u64,
    pub(crate) searches_with_match: u64,
    pub(crate) bytes_searched: u64,
    pub(crate) bytes_printed: u64,
    pub(crate) matched_lines: u64,
    pub(crate) matches: u64,
    /// Nanoseconds spent on the files these counters cover.
    ///
    /// `rg` reports an `elapsed` beside every set of counters, and the
    /// summary's is the sum of the per-file ones. The number is a
    /// measurement, so two runs never agree on it -- but the SHAPE of it
    /// is part of the format, and a consumer that reads `elapsed.human`
    /// has to find it there.
    pub(crate) elapsed_ns: u64,
}

/// The seconds an `elapsed` object reports, in the spelling rg uses:
/// `"0.000412s"` -- six places, with the sub-second remainder, not a
/// `Duration` Display, which is not implemented.
pub(crate) fn human_seconds(ns: u64) -> String {
    format!("{:.6}s", ns as f64 / 1e9)
}

impl JsonStats {
    /// The `stats` object of an `end` record.
    ///
    /// rg's field order is the order of its own struct, and it is NOT the
    /// alphabetical order the `summary` record uses: `elapsed` comes
    /// first here and in the middle there. Both are reproduced, because a
    /// byte-for-byte comparison against rg is the contract this mode has
    /// to keep.
    pub(crate) fn render_end(&self) -> String {
        format!(
            "{{\"elapsed\":{{\"secs\":{secs},\"nanos\":{nanos},\"human\":\"{h}\"}},\"searches\":{searches},\"searches_with_match\":{with_match},\"bytes_searched\":{searched},\"bytes_printed\":{printed},\"matched_lines\":{lines},\"matches\":{matches}}}",
            h = human_seconds(self.elapsed_ns),
            secs = self.elapsed_ns / 1_000_000_000,
            nanos = self.elapsed_ns % 1_000_000_000,
            searches = self.searches,
            with_match = self.searches_with_match,
            searched = self.bytes_searched,
            printed = self.bytes_printed,
            lines = self.matched_lines,
            matches = self.matches,
        )
    }

    /// The `stats` object of the `summary` record: the same fields as the
    /// `end` record's, in the alphabetical order rg's summary carries
    /// them in, and with the `elapsed` object in the other order too.
    pub(crate) fn render_summary(&self) -> String {
        format!(
            "{{\"bytes_printed\":{printed},\"bytes_searched\":{searched},\"elapsed\":{{\"human\":\"{h}\",\"nanos\":{nanos},\"secs\":{secs}}},\"matched_lines\":{lines},\"matches\":{matches},\"searches\":{searches},\"searches_with_match\":{with_match}}}",
            printed = self.bytes_printed,
            searched = self.bytes_searched,
            h = human_seconds(self.elapsed_ns),
            nanos = self.elapsed_ns % 1_000_000_000,
            secs = self.elapsed_ns / 1_000_000_000,
            lines = self.matched_lines,
            matches = self.matches,
            searches = self.searches,
            with_match = self.searches_with_match,
        )
    }

    pub(crate) fn merge(&mut self, o: &JsonStats) {
        self.searches += o.searches;
        self.searches_with_match += o.searches_with_match;
        self.bytes_searched += o.bytes_searched;
        self.bytes_printed += o.bytes_printed;
        self.matched_lines += o.matched_lines;
        self.matches += o.matches;
        self.elapsed_ns += o.elapsed_ns;
    }
}

/// `{"type":"end", ...}` with rg's `binary_offset` and `stats`.
pub(crate) fn json_end(
    out: &mut (impl std::io::Write + ?Sized),
    path: &str,
    binary_offset: Option<u64>,
    st: &JsonStats,
) {
    let bo = match binary_offset {
        Some(o) => o.to_string(),
        None => "null".to_string(),
    };
    writeln!(
        out,
        "{{\"type\":\"end\",\"data\":{{\"path\":{{\"text\":\"{p}\"}},\"binary_offset\":{bo},\"stats\":{st}}}}}",
        p = json_esc(path),
        bo = bo,
        st = st.render_end(),
    )
    .ok();
}

/// `{"type":"summary", ...}`, once, after the last file.
pub(crate) fn json_summary(
    out: &mut (impl std::io::Write + ?Sized),
    st: &JsonStats,
    started: std::time::Instant,
) {
    let el = started.elapsed();
    let nanos = el.as_nanos() as u64;
    let secs = nanos / 1_000_000_000;
    // rg's summary record puts `data` before `type` -- the only record of
    // the five that does -- and its `elapsed_total` is alphabetical. Both
    // are reproduced here, because the byte-for-byte comparison against rg
    // is what this mode promises.
    let human = human_seconds(nanos);
    writeln!(
        out,
        "{{\"data\":{{\"elapsed_total\":{{\"human\":\"{h}\",\"nanos\":{n},\"secs\":{s}}},\"stats\":{st}}},\"type\":\"summary\"}}",
        h = human,
        n = nanos % 1_000_000_000,
        s = secs,
        st = st.render_summary(),
    )
    .ok();
}

pub(crate) fn print_json(
    out: &mut (impl std::io::Write + ?Sized),
    hit: &FileHit,
    open_path: &mut String,
    last_stats: &mut JsonStats,
    last_bin_offset: &mut Option<u64>,
    total: &mut JsonStats,
    elapsed_ns: u64,
) {
    // NOT gated on `multi`. A single named file is the case a human or an
    // agent runs most often, and it used to get no `begin` and no `end` at
    // all, which is not "a subset of rg's format", it is a different format.
    // The record scratch: every record is built here and written whole, so
    // the number of bytes printed for the file is the record's own length.
    let mut rec: Vec<u8> = Vec::with_capacity(256);
    if *open_path != hit.path {
        if !open_path.is_empty() {
            json_end(out, open_path, last_bin_offset.take(), last_stats);
            total.merge(last_stats);
            *last_stats = JsonStats::default();
        }
        // The `begin` record belongs to the file's `bytes_printed`: rg
        // counts the bytes it printed for that file, and the record is
        // one of them. The record is built in a scratch and written
        // whole, because `writeln!` says whether the write worked and
        // not how many bytes it wrote -- and the number of bytes is
        // what `bytes_printed` is.
        rec.clear();
        write!(
            rec,
            "{{\"type\":\"begin\",\"data\":{{\"path\":{{\"text\":\"{}\"}}}}}}",
            json_esc(&hit.path)
        )
        .ok();
        rec.push(b'\n');
        last_stats.bytes_printed += rec.len() as u64;
        out.write_all(&rec).ok();
        *open_path = hit.path.clone();
        *last_bin_offset = hit.binary_offset;
    }
    // Per-file counters `end` and `summary` report. They are applied HERE,
    // after the path-change block above: applied before it, one file's
    // numbers land in the previous file's `end` record, which `json_end`
    // renders on the next path change -- and the last file's `end` renders
    // an empty `stats`. Both call sites (`json_msg` and the printer's
    // `Msg::Hit` arm) reach this point, so the rule lives in one place.
    last_stats.searches += 1;
    last_stats.searches_with_match += 1;
    // The time this file took, as rg reports it beside the counters.
    last_stats.elapsed_ns = elapsed_ns;
    // The size the producer already had, falling back to a stat only where
    // nobody knew one -- which is exactly the set of cases where the stat was
    // the only source before, including a pack member's virtual path where it
    // fails and answers 0, unchanged.
    last_stats.bytes_searched += hit
        .bytes_searched
        .unwrap_or_else(|| std::fs::metadata(&hit.path).map(|m| m.len()).unwrap_or(0));
    if hit.binary {
        return; // rg --json emits nothing for binary files
    }
    // Loop-invariant escapes: the path and the adapter tag are identical on
    // every record of this file, so they are escaped once per FILE here, not
    // once per printed line below. A dense pattern writes one record per
    // matched line, and re-escaping them per line paid two allocations and
    // two scans per line for bytes that never changed.
    let path_esc = json_esc(&hit.path);
    // The `adapter` tag is rgx's own field, and it is emitted only when
    // an adapter actually claimed the file. A file searched raw carries
    // rg's record exactly -- same fields, same order, same bytes -- and
    // a consumer that reads rg's documented shape meets a field it does
    // not know only where rg has nothing to say at all.
    let via_field = if hit.via == "raw" {
        String::new()
    } else {
        format!(",\"adapter\":\"{}\"", json_esc(hit.via))
    };
    // Two scratches reused across lines: the escaped line text (with its
    // terminator appended) and the `submatches` array body. Clearing them is
    // a length reset, against a `String::new()` + `format!` pair per line.
    let mut t_scratch = String::new();
    let mut subs = String::new();
    for line in &hit.lines {
        let line_bytes = line.as_bytes(&hit.bytes);
        let text = core::str::from_utf8(line_bytes)
            .map(Cow::Borrowed)
            .unwrap_or_else(|_| Cow::Owned(String::from_utf8_lossy(line_bytes).into_owned()));
        let type_ = match line.kind {
            LineKind::Match => "match",
            LineKind::Before | LineKind::After => "context",
        };
        // The matcher walked every line at search time and the sink stashed
        // the spans here -- so this loop is the one that reads them back,
        // not the one that runs the matcher again. That is the structural
        // win: `count_matches` and `print_json` used to do their own
        // `find_iter` over the buffered lines (two passes for the
        // `-o -c --json` combination), and now they do zero.
        subs.clear();
        let mut n_matches = 0u64;
        if line.kind == LineKind::Match {
            let spans = line.submatches();
            n_matches = spans.len() as u64;
            for (i, sm) in spans.iter().enumerate() {
                if i > 0 {
                    subs.push(',');
                }
                let mtext = core::str::from_utf8(&line_bytes[sm.start as usize..sm.end as usize])
                    .map(Cow::Borrowed)
                    .unwrap_or_else(|_| {
                        Cow::Owned(
                            String::from_utf8_lossy(
                                &line_bytes[sm.start as usize..sm.end as usize],
                            )
                            .into_owned(),
                        )
                    });
                // Escaped straight into the reused `subs` scratch. The
                // `format!` this replaces built a fresh `String` per submatch
                // and then copied it in here.
                subs.push_str("{\"match\":{\"text\":\"");
                json_esc_into(&mut subs, &mtext);
                subs.push_str("\"},\"start\":");
                push_u64(&mut subs, u64::from(sm.start));
                subs.push_str(",\"end\":");
                push_u64(&mut subs, u64::from(sm.end));
                subs.push('}');
            }
        }
        // rg reports the line as it sits in the file, terminator included and
        // escaped. `line_bytes` has the `\n` stripped (every printer here adds
        // its own), so it goes back on only when the line really had one: a
        // last line with no terminator, and a file whose lines end in a bare
        // `\r`, are reported by rg without one and must not grow one here.
        t_scratch.clear();
        json_esc_into(&mut t_scratch, &text);
        if line.terminated {
            t_scratch.push_str("\\n");
        }
        let t = t_scratch.as_str();
        // `adapter` sits beside `type`, not inside `data`. A consumer that
        // reads rg's documented shape now sees exactly rg's fields, and one
        // that wants to know which adapter produced a match reads a sibling.
        // Inside `data` it was a field rg does not have, on every record.
        rec.clear();
        write!(
            rec,
            "{{\"type\":\"{type_}\"{via},\"data\":{{\"path\":{{\"text\":\"{p}\"}},\"lines\":{{\"text\":\"{t}\"}},\"line_number\":{ln},\"absolute_offset\":{ao},\"submatches\":[{subs}]}}}}",
            p = path_esc, t = t, ln = line.line_number,
            ao = line.offset,
            via = via_field,
            type_ = type_,
        )
        .ok();
        rec.push(b'\n');
        // `bytes_printed` is the number of bytes printed for this file:
        // rg counts the record it wrote, and the count is the record's
        // own length, so the two agree without either guessing at the
        // shape of the formatted record.
        last_stats.bytes_printed += rec.len() as u64;
        out.write_all(&rec).ok();

        // Counters rg reports per file and in `summary`.
        if line.kind == LineKind::Match {
            last_stats.matched_lines += 1;
            last_stats.matches += n_matches;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn print_messages(
    rx: mpsc::Receiver<Option<Msg>>,
    out: &mut dyn std::io::Write,
    args: &Args,
    replace_re: Option<&rgx_core::regex::ByteRegex>,
    multi: bool,
    lines: bool,
    context: bool,
    heading: bool,
    quiet: bool,
) -> bool {
    let mut any = false;
    let mut open_path = String::new();
    let mut last_printed: Option<(String, u64)> = None;
    // Whether any per-file text block has been written, so the next one can
    // be preceded by the `--` a new context group needs. Only meaningful
    // under `-A`/`-B`/`-C`.
    let mut text_seen = false;
    // JSON-only state, all four declared unconditionally because the printer
    // is chosen per message and threading a branch through it costs more than
    // the initialisation.
    let started = std::time::Instant::now();
    let mut last_stats = JsonStats::default();
    let mut last_bin_offset: Option<u64> = None;
    let mut total_stats = JsonStats::default();
    // `--sort path` is the walker's job, not this one's: the builder
    // sets `ordered` and the walk emits in path order (backwards under
    // `--sortr`), so the printer streams and holds one message at a
    // time. Buffering here until the walk ended -- what this used to do
    // -- cost one formatted block per matched file, which is unbounded
    // on a pattern that matches a whole tree. `--files` never reaches
    // this loop's ordering question (`SortedSink` sorts that route) and
    // `quiet` breaks out after the first message.
    let mut color_buf: Vec<u8> = Vec::new();
    let resolve_color = color_resolved(args.color.as_deref());
    let mut ranked_chunks: Vec<RankedCliChunk> = Vec::new();
    for msg in rx.iter().flatten() {
        if !matches!(msg, Msg::JsonMiss(..))
            && (!args.files_without_match
                || matches!(msg, Msg::Listed(_) | Msg::ListedBatch(_) | Msg::Json(..)))
        {
            any = true;
        }
        if quiet && any {
            break;
        }
        let hit = match msg {
            Msg::Listed(path) => {
                // `-0` / `--null` flips the file-list separator for
                // this path too; the default keeps the newline so
                // shell pipelines keep working.
                let sep = if args.null_data { "\0" } else { "\n" };
                write!(out, "{path}{sep}").ok();
                continue;
            }
            Msg::ListedBatch(bytes) => {
                out.write_all(&bytes).ok();
                continue;
            }
            Msg::Chunks(ch) => {
                if args.files_without_match {
                    continue;
                }
                if args.files_with_matches {
                    writeln!(out, "{}", ch.path).ok();
                    continue;
                }
                if args.count {
                    writeln!(
                        out,
                        "{}{}",
                        prefix(&ch.path, multi, true, 0, false, true, None, false),
                        ch.count
                    )
                    .ok();
                    continue;
                }
                if !(ch.binary && !args.text) {
                    if args.max_tokens.is_some() {
                        for chunk in ch.chunks {
                            let tokens = rgx_core::semantic::estimate_tokens(&chunk.bytes);
                            let score = rgx_core::semantic::score_chunk(
                                chunk.match_count,
                                chunk.bytes.len(),
                                chunk.section.is_some(),
                            );
                            ranked_chunks.push(RankedCliChunk {
                                path: ch.path.clone(),
                                via: ch.via,
                                line_number: chunk.line_number,
                                section: chunk.section,
                                match_count: chunk.match_count,
                                tokens,
                                score,
                                bytes: chunk.bytes,
                            });
                        }
                    } else {
                        for chunk in &ch.chunks {
                            let c = RankedCliChunk {
                                path: ch.path.clone(),
                                via: ch.via,
                                line_number: chunk.line_number,
                                section: chunk.section.clone(),
                                match_count: chunk.match_count,
                                tokens: rgx_core::semantic::estimate_tokens(&chunk.bytes),
                                score: rgx_core::semantic::score_chunk(
                                    chunk.match_count,
                                    chunk.bytes.len(),
                                    chunk.section.is_some(),
                                ),
                                bytes: chunk.bytes.clone(),
                            };
                            write_chunk(&mut *out, &c, args.json);
                        }
                    }
                }
                continue;
            }
            Msg::Json(text, st) => {
                out.write_all(&text).ok();
                total_stats.merge(&st);
                continue;
            }
            Msg::JsonMiss(st) => {
                // A file that was searched and left no record: rg counts
                // it in `searches` and `bytes_searched` anyway, and the
                // counters are the ones the summary reports. The record
                // itself is nothing -- there is no line to print.
                total_stats.merge(&st);
                continue;
            }
            Msg::Text(text) => {
                // `--files-without-match` prints the misses only; a hit,
                // however it reached this thread, is a file the mode must
                // not print. The `Msg::Hit` and `Msg::Chunks` arms carry
                // the same guard, and a pack query's worker renders its
                // text here rather than sending a `Msg::Hit`, so a filter
                // on only one arm left that path printing both lists.
                if args.files_without_match {
                    continue;
                }
                // A new file is always a new context group, so under
                // `-A`/`-B`/`-C` it is preceded by `--` unless it is the
                // first. `text_msg_into` cannot do this: it formats one
                // file and cannot know whether anything came before. The
                // batcher is disabled when `context` is on for the same
                // reason -- a batch concatenates files and the separator
                // would have to live inside it.
                if context && text_seen {
                    out.write_all(b"--\n").ok();
                }
                out.write_all(&text).ok();
                text_seen = true;
                continue;
            }
            Msg::TextBatch(text) => {
                // The TextBatcher concatenates formatted text from several
                // files into one buffer so the worker sends one MPSC
                // message per ~8 KiB instead of one per file. The printer
                // just writes the buffer verbatim -- the worker has already
                // produced the exact byte sequence the user sees.
                out.write_all(&text).ok();
                continue;
            }
            Msg::Hit(hit) => {
                // With text-mode formatting in the per-file worker, the
                // walker and the pack-store
                // searcher both send pre-formatted bytes through
                // `Msg::Text`; the `Msg::Hit` arm is left in place because
                // two paths still produce a `FileHit` for the printer to
                // render itself: the stdin search (see `use_stdin` in
                // `run_query` -- the stdin branch of the chunked vs.
                // non-chunked path sends `Msg::Hit` when `--chunk` is not
                // in play) and the empty-file list (the walker hands
                // every empty file to a one-shot `Searcher::search_slice`
                // because nothing else would match it). The two are the
                // only `Msg::Hit` senders left; remove this arm and one
                // of them stops printing.
                if args.files_without_match {
                    continue;
                }
                hit
            }
        };
        if args.files_with_matches {
            // `-0` / `--null` swaps the trailing newline for a NUL; the
            // default stays a newline so any existing script that
            // consumes the output keeps working.
            let sep = if args.null_data { "\0" } else { "\n" };
            write!(out, "{}{}", hit.path, sep).ok();
        } else if args.count {
            let n = if args.only_matching {
                count_matches(&hit)
            } else {
                hit.count
            };
            writeln!(
                out,
                "{}{}",
                prefix(&hit.path, multi, true, 0, false, true, None, false),
                n
            )
            .ok();
        } else if args.json {
            // The per-file counters are `print_json`'s job now. Adding them
            // here ran BEFORE its path-change reset, so this file's numbers
            // were rendered in the previous file's `end` record.
            print_json(
                &mut *out,
                &hit,
                &mut open_path,
                &mut last_stats,
                &mut last_bin_offset,
                &mut total_stats,
                0,
            );
        } else if hit.binary && !args.text {
            // Binary matches count for the exit code and for `-l`, but rg does
            // not print the lines -- it prints one line saying the file is
            // binary and where the NUL was. Printing nothing at all is not the
            // same answer: `rgx PATTERN some.dat` and `rgx PATTERN some.txt`
            // were both silent, and only one of them had nothing to say.
            //
            // `write_binary_message` in ripgrep's
            // `printer/src/standard.rs`, and the wording is its. The `quit`
            // arm is a different sentence, and rgx does not take that arm for
            // a file the user named.
            if let Some(offset) = hit.binary_offset {
                // rg writes the path, then `": "`, then the sentence -- with
                // a space, which the line prefix does not carry because a
                // line prefix is followed by the line, not by prose.
                let p = prefix(&hit.path, multi, true, 0, false, true, None, false);
                let gap = if p.is_empty() { "" } else { " " };
                writeln!(
                    out,
                    "{p}{gap}binary file matches (found \"\\0\" byte around offset {offset})"
                )
                .ok();
            }
        } else if args.only_matching {
            let mut path_printed = false;
            for line in &hit.lines {
                let is_match = line.kind == LineKind::Match;
                if needs_separator(&last_printed, &hit.path, line.line_number, context) {
                    writeln!(out, "--").ok();
                }
                if context {
                    last_printed = Some((hit.path.clone(), line.line_number));
                }
                let line_bytes = line.as_bytes(&hit.bytes);
                if !is_match || args.invert_match {
                    let print_path = !heading || !path_printed;
                    path_printed = true;
                    let p = prefix(
                        &hit.path,
                        multi,
                        print_path,
                        line.line_number,
                        lines,
                        is_match,
                        None,
                        false,
                    );
                    writeln!(
                        out,
                        "{}{}",
                        p,
                        core::str::from_utf8(line_bytes)
                            .map(Cow::Borrowed)
                            .unwrap_or_else(|_| {
                                Cow::Owned(String::from_utf8_lossy(line_bytes).into_owned())
                            })
                    )
                    .ok();
                    continue;
                }
                if let (Some(re), Some(repl)) = (replace_re, &args.replace) {
                    let mut w = Vec::new();
                    for m in re.captures_iter(line_bytes) {
                        let print_path = !heading || !path_printed;
                        path_printed = true;
                        let p = prefix(
                            &hit.path,
                            multi,
                            print_path,
                            line.line_number,
                            lines,
                            true,
                            if args.column {
                                Some(m.start as u64 + 1)
                            } else {
                                None
                            },
                            false,
                        );
                        re.expand(&m, repl.as_bytes(), line_bytes, &mut w);
                        writeln!(
                            out,
                            "{}{}",
                            p,
                            core::str::from_utf8(&w)
                                .map(Cow::Borrowed)
                                .unwrap_or_else(|_| {
                                    Cow::Owned(String::from_utf8_lossy(&w).into_owned())
                                })
                        )
                        .ok();
                        w.clear();
                    }
                } else {
                    for sm in line.submatches().iter() {
                        let print_path = !heading || !path_printed;
                        path_printed = true;
                        let p = prefix(
                            &hit.path,
                            multi,
                            print_path,
                            line.line_number,
                            lines,
                            true,
                            if args.column {
                                Some(sm.start as u64 + 1)
                            } else {
                                None
                            },
                            false,
                        );
                        writeln!(
                            out,
                            "{}{}",
                            p,
                            core::str::from_utf8(&line_bytes[sm.start as usize..sm.end as usize],)
                                .map(Cow::Borrowed)
                                .unwrap_or_else(|_| {
                                    Cow::Owned(
                                        String::from_utf8_lossy(
                                            &line_bytes[sm.start as usize..sm.end as usize],
                                        )
                                        .into_owned(),
                                    )
                                })
                        )
                        .ok();
                    }
                }
            }
        } else if let (Some(re), Some(repl)) = (replace_re, &args.replace) {
            let mut path_printed = false;
            for line in &hit.lines {
                if needs_separator(&last_printed, &hit.path, line.line_number, context) {
                    writeln!(out, "--").ok();
                }
                let is_match = line.kind == LineKind::Match;
                let print_path = !heading || !path_printed;
                path_printed = true;
                let p = prefix(
                    &hit.path,
                    multi,
                    print_path,
                    line.line_number,
                    lines,
                    is_match,
                    if is_match && args.column {
                        line.submatches().first().map(|sm| sm.start as u64 + 1)
                    } else {
                        None
                    },
                    false,
                );
                let line_bytes = line.as_bytes(&hit.bytes);
                if let Some(limit) = args.max_columns
                    && limit > 0
                    && line_bytes.len() > limit
                {
                    let label = if is_match { "matching" } else { "context" };
                    writeln!(
                        out,
                        "{p}[Omitted long {label} line ({} bytes)]",
                        line_bytes.len()
                    )
                    .ok();
                } else if !is_match {
                    writeln!(
                        out,
                        "{}{}",
                        p,
                        core::str::from_utf8(line_bytes)
                            .map(Cow::Borrowed)
                            .unwrap_or_else(|_| {
                                Cow::Owned(String::from_utf8_lossy(line_bytes).into_owned())
                            })
                    )
                    .ok();
                } else {
                    let replaced = re.replace(line_bytes, repl.as_bytes(), 0);
                    writeln!(
                        out,
                        "{}{}",
                        p,
                        core::str::from_utf8(&replaced)
                            .map(Cow::Borrowed)
                            .unwrap_or_else(|_| {
                                Cow::Owned(String::from_utf8_lossy(&replaced).into_owned())
                            })
                    )
                    .ok();
                }
                if context {
                    last_printed = Some((hit.path.clone(), line.line_number));
                }
            }
        } else {
            let mut path_printed = false;
            for line in &hit.lines {
                if needs_separator(&last_printed, &hit.path, line.line_number, context) {
                    writeln!(out, "--").ok();
                }
                let is_match = line.kind == LineKind::Match;
                let print_path = !heading || !path_printed;
                path_printed = true;
                let p = prefix(
                    &hit.path,
                    multi,
                    print_path,
                    line.line_number,
                    lines,
                    is_match,
                    if is_match && args.column {
                        line.submatches().first().map(|sm| sm.start as u64 + 1)
                    } else {
                        None
                    },
                    resolve_color,
                );
                let line_bytes = line.as_bytes(&hit.bytes);
                if let Some(limit) = args.max_columns
                    && limit > 0
                    && line_bytes.len() > limit
                {
                    let label = if is_match { "matching" } else { "context" };
                    writeln!(
                        out,
                        "{p}[Omitted long {label} line ({} bytes)]",
                        line_bytes.len()
                    )
                    .ok();
                } else if resolve_color && is_match && !line.submatches().is_empty() {
                    color_buf.clear();
                    color_buf.extend_from_slice(p.as_bytes());
                    write_colored_match(&mut color_buf, line_bytes, line.submatches());
                    color_buf.push(b'\n');
                    out.write_all(&color_buf).ok();
                } else {
                    writeln!(
                        out,
                        "{}{}",
                        p,
                        core::str::from_utf8(line_bytes)
                            .map(Cow::Borrowed)
                            .unwrap_or_else(|_| {
                                Cow::Owned(String::from_utf8_lossy(line_bytes).into_owned())
                            })
                    )
                    .ok();
                }
                if context {
                    last_printed = Some((hit.path.clone(), line.line_number));
                }
            }
        }
    }
    if let Some(token_budget) = args.max_tokens
        && !quiet
        && !ranked_chunks.is_empty()
    {
        // Stream highest-scored chunks lazily via `bpath` 4-ary `Heap4` (keyed by `!ord64(score)`
        // so `pop_with_tie` yields descending scores and ascending `(path, line_number)` ties),
        // stopping as soon as the token budget cannot admit any further positive-token chunk.
        let tie_less = |ia: usize, ib: usize| {
            let a = &ranked_chunks[ia];
            let b = &ranked_chunks[ib];
            a.path
                .cmp(&b.path)
                .then_with(|| a.line_number.cmp(&b.line_number))
                .then_with(|| ia.cmp(&ib))
                .is_lt()
        };
        let mut heap = rgx_core::bpath_prim::Heap4::with_capacity(ranked_chunks.len());
        let mut min_tokens = usize::MAX;
        for (i, c) in ranked_chunks.iter().enumerate() {
            min_tokens = min_tokens.min(c.tokens);
            heap.push_with_tie(!rgx_core::bpath_prim::f64_to_ord64(c.score), i, tie_less);
        }
        let total_candidates = ranked_chunks.len();
        let mut used_tokens = 0usize;
        let mut emitted = 0usize;
        while let Some((_, idx)) = heap.pop_with_tie(tie_less) {
            if token_budget == 0 {
                break;
            }
            if emitted > 0
                && min_tokens > 0
                && used_tokens.saturating_add(min_tokens) > token_budget
            {
                break;
            }
            let c = &ranked_chunks[idx];
            if emitted > 0 && used_tokens.saturating_add(c.tokens) > token_budget {
                continue;
            }
            used_tokens = used_tokens.saturating_add(c.tokens);
            emitted += 1;
            write_chunk(&mut *out, c, args.json);
        }
        if args.json {
            writeln!(
                out,
                "{{\"type\":\"chunk_summary\",\"chunks\":{emitted},\"total_candidates\":{total_candidates},\"tokens\":{used_tokens},\"max_tokens\":{token_budget}}}"
            )
            .ok();
        }
    }
    if args.json && !quiet && !open_path.is_empty() {
        json_end(&mut *out, &open_path, last_bin_offset, &last_stats);
        total_stats.merge(&last_stats);
    }
    if args.json && !quiet && args.chunk.is_none() {
        json_summary(&mut *out, &total_stats, started);
    }
    any
}

pub(crate) struct RankedCliChunk {
    pub(crate) path: String,
    pub(crate) via: &'static str,
    pub(crate) line_number: u64,
    pub(crate) section: Option<String>,
    pub(crate) match_count: usize,
    pub(crate) tokens: usize,
    pub(crate) score: f64,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) fn write_chunk(out: &mut dyn std::io::Write, c: &RankedCliChunk, json: bool) {
    if json {
        let sec_json = match &c.section {
            Some(s) => format!("\"{}\"", json_esc(s)),
            None => "null".to_string(),
        };
        let text_str = String::from_utf8_lossy(&c.bytes);
        writeln!(
            out,
            "{{\"type\":\"chunk\",\"path\":\"{}\",\"adapter\":\"{}\",\"line_number\":{},\"section\":{},\"match_count\":{},\"tokens\":{},\"score\":{:.3},\"text\":\"{}\"}}",
            json_esc(&c.path),
            json_esc(c.via),
            c.line_number,
            sec_json,
            c.match_count,
            c.tokens,
            c.score,
            json_esc(&text_str),
        )
        .ok();
    } else {
        let via = if c.via == "raw" {
            String::new()
        } else {
            format!(" (via {})", c.via)
        };
        let sec = match &c.section {
            Some(s) => format!(" [{}]", s),
            None => String::new(),
        };
        writeln!(out, "=== {}:{}{}{} ===", c.path, c.line_number, via, sec).ok();
        let _ = out.write_all(&c.bytes);
        writeln!(out, "\n").ok();
    }
}
