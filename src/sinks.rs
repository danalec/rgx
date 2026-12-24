// SPDX-License-Identifier: AGPL-3.0-only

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

/// Stack-backed UTF-8 string up to `N` bytes that spills to `String` on overflow.
#[derive(Clone)]
pub(crate) struct Inline<const N: usize> {
    pub(crate) buf: [u8; N],
    pub(crate) len: u16,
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

/// Resolve `--color <when>` (`always`/`ansi`, `never`, or auto TTY detection).
pub(crate) fn color_resolved(spec: Option<&str>) -> bool {
    if let Some(s) = spec {
        if s.eq_ignore_ascii_case("always") || s.eq_ignore_ascii_case("ansi") {
            return true;
        }
        if s.eq_ignore_ascii_case("never") {
            return false;
        }
    }
    static IS_TTY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS_TTY.get_or_init(|| std::io::stdout().is_terminal())
}

/// ANSI SGR escape sequences matching `rg --color=always`.
#[allow(dead_code)]
pub(crate) mod sgr {
    pub const RESET: &[u8] = b"\x1b[0m";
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

/// Streaming text formatter used by [`HitSink`] on the batched text path to
/// format matched lines directly without building intermediate `Line` entries.
pub(crate) struct TextStream {
    pub(crate) out: Vec<u8>,
    pub(crate) last_printed: Option<u64>,
    pub(crate) path_printed: bool,
    pub(crate) formatted: usize,
    pub(crate) path: String,
    pub(crate) fmt: LineFmt,
    /// Set by `begin_file`; when false, [`HitSink`] falls back to collecting `Line`s.
    pub(crate) armed: bool,
}

impl TextStream {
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

/// Submatch byte span relative to a line's terminator-stripped slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submatch {
    pub start: u32,
    pub end: u32,
}

/// Clip and rebase multi-line match spans onto a single physical line window `at..at + len`.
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
    /// Byte offset of this line's start in the searched buffer (`absolute_offset` in `--json`).
    pub(crate) offset: u64,
    /// True if the original line ended with `\n` (restored in `--json` output).
    pub(crate) terminated: bool,
    /// Terminator-stripped byte range inside [`FileHit::bytes`].
    pub(crate) bytes: std::ops::Range<u32>,
    /// Submatch spans relative to `bytes`, or `None` when not captured.
    pub(crate) submatches: Option<Vec<Submatch>>,
}

impl Line {
    #[inline]
    pub(crate) fn as_bytes<'a>(&self, buffer: &'a [u8]) -> &'a [u8] {
        &buffer[self.bytes.start as usize..self.bytes.end as usize]
    }

    #[inline]
    pub(crate) fn submatches(&self) -> &[Submatch] {
        self.submatches.as_deref().unwrap_or(&[])
    }
}

pub(crate) struct FileHit {
    pub(crate) path: String,
    /// Adapter name that decoded this unit (`"raw"` for direct disk bytes).
    pub(crate) via: &'static str,
    pub(crate) bytes: Vec<u8>,
    pub(crate) lines: Vec<Line>,
    pub(crate) count: u64,
    /// NUL byte detected; matches are counted/listed while line output is suppressed.
    pub(crate) binary: bool,
    pub(crate) binary_offset: Option<u64>,
    /// Searched byte count reported by `--json` when known by the producer.
    pub(crate) bytes_searched: Option<u64>,
    /// Pre-formatted text output when [`TextStream`] was active.
    pub(crate) formatted: Option<Vec<u8>>,
}

/// Section-aware byte window around one or more matches for `--chunk`.
pub(crate) struct Chunk {
    pub(crate) line_number: u64,
    pub(crate) section: Option<String>,
    pub(crate) match_count: usize,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) struct ChunkHit {
    pub(crate) path: String,
    pub(crate) via: &'static str,
    pub(crate) count: u64,
    pub(crate) binary: bool,
    pub(crate) chunks: Vec<Chunk>,
}

/// Collect non-overlapping submatch spans across `trimmed`.
pub(crate) fn collect_submatches(
    byte: Option<&ByteRegex>,
    trimmed: &[u8],
) -> Option<Vec<Submatch>> {
    let byte = byte?;
    let mut subs = Vec::new();
    for caps in byte.captures_iter(trimmed) {
        subs.push(Submatch {
            start: caps.start as u32,
            end: caps.end as u32,
        });
    }
    Some(subs)
}

/// Search sink collecting line numbers, context lines, submatches, binary
/// offsets, and optional streaming text output.
pub(crate) struct HitSink {
    pub(crate) max_lines: usize,
    pub(crate) quiet: bool,
    pub(crate) max_count: Option<usize>,
    pub(crate) count: u64,
    pub(crate) byte: Option<Arc<ByteRegex>>,
    pub(crate) stream: Option<TextStream>,
    pub(crate) need_submatches: bool,
    pub(crate) bytes: Vec<u8>,
    pub(crate) lines: Vec<Line>,
    pub(crate) binary: bool,
    pub(crate) binary_offset: Option<u64>,
    pub(crate) keep_unsplit_multiline: bool,
}

/// Strip a single trailing `\n`, preserving any preceding `\r` on CRLF inputs.
pub(crate) fn without_newline(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

/// Normalize backslashes to `/` for display and path comparisons.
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

#[inline]
pub(crate) fn path_for_hit(no_filename: bool, path_str: &str) -> String {
    if no_filename {
        String::new()
    } else {
        slash_path(path_str)
    }
}

/// Return true when binary file matches should be retained (`-a` or an
/// explicitly named CLI path, matching ripgrep's binary provenance rule).
pub(crate) fn keeps_binary_walk_hits(
    args: &Args,
    explicit: &std::collections::HashSet<String>,
    path: &Path,
) -> bool {
    args.text || is_explicit_path(explicit, path)
}

/// Return true if `path` was passed explicitly on the command line rather than discovered by traversal.
pub(crate) fn is_explicit_path(explicit: &std::collections::HashSet<String>, path: &Path) -> bool {
    !explicit.is_empty() && explicit.contains(&clean_explicit_path(path))
}

/// Per-file buffered line limit (`0` when `-l`, `-q`, or non-`-o` `-c` needs no line text).
pub(crate) fn line_budget(args: &Args) -> usize {
    const NONE: usize = 0;
    if args.files_with_matches || args.quiet || (args.count && !args.only_matching) {
        NONE
    } else {
        usize::MAX
    }
}

/// Process-wide cache of compiled `ByteRegex` instances keyed by `(pattern, ignore_case, dot_all)`.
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
    pub(crate) fn build_byte(args: &Args) -> Option<Arc<ByteRegex>> {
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
            // Enable direct streaming formatting on the plain batched text route.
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
            bytes: Vec::with_capacity(8192),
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

    /// Clear per-file state while retaining allocated buffer capacities.
    pub(crate) fn reset(&mut self) {
        self.count = 0;
        self.binary = false;
        self.binary_offset = None;
        self.bytes.clear();
        self.lines.clear();
        if let Some(ts) = self.stream.as_mut() {
            // Keep `armed`, `path`, and `fmt` intact because the searcher may call `reset` after `begin_file`.
            ts.out.clear();
            ts.last_printed = None;
            ts.path_printed = false;
            ts.formatted = 0;
        }
    }

    /// Arm streaming text output for `path` before searching a file.
    pub(crate) fn begin_file(&mut self, no_filename: bool, path: &str, fmt: LineFmt) {
        if let Some(ts) = self.stream.as_mut() {
            ts.path.clear();
            if !no_filename {
                #[cfg(windows)]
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
                #[cfg(not(windows))]
                ts.path.push_str(path);
            }
            ts.fmt = fmt;
            ts.armed = true;
        }
    }

    /// Disarm streaming state and reset when a file is skipped without calling `take_hit`.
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

    /// Extract a [`FileHit`] if any matches occurred and reset the sink for reuse.
    pub(crate) fn take_hit(
        &mut self,
        path: impl FnOnce() -> String,
        via: &'static str,
    ) -> Option<FileHit> {
        // Always disarm at end-of-file so subsequent searches never inherit this file's path.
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

/// Chunk-mode sink recording match byte ranges relative to the searched buffer.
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

impl RgxSink for HitSink {
    type Error = std::io::Error;

    #[inline]
    fn supports_bulk_count(&self) -> bool {
        self.max_lines == 0
            && !self.quiet
            && self.max_count.is_none()
            && !self.need_submatches
            && self.stream.is_none()
    }

    #[inline]
    fn add_match_count(&mut self, count: u64) {
        self.count += count;
    }

    #[inline]
    fn needs_binary_offset_on_miss(&self) -> bool {
        false
    }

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
            // Split multi-line (`-U`) matches across physical lines with incrementing line numbers.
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
            let submatches = if self.need_submatches {
                collect_submatches(self.byte.as_deref(), trimmed)
            } else {
                None
            };
            let mut push = |bytes: &[u8], number: u64, terminated: bool, at: u32| {
                let from = self.bytes.len() as u32;
                self.bytes.extend_from_slice(bytes);
                let to = self.bytes.len() as u32;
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
        // Preserve any pre-detected binary flag or offset recorded before this pass.
        self.binary_offset = self.binary_offset.or(finish.binary_byte_offset);
        self.binary = self.binary || self.binary_offset.is_some();
        Ok(())
    }
}

impl RgxSink for RangeSink {
    type Error = std::io::Error;

    fn context(&mut self, _ctx: &RgxSinkContext<'_>) -> Result<bool, std::io::Error> {
        Ok(true)
    }

    fn matched(&mut self, mat: &RgxSinkMatch<'_>) -> Result<bool, std::io::Error> {
        if self.max_count == Some(0) {
            return Ok(false);
        }
        self.count += 1;
        if self.ranges.len() < 4096 {
            // Center chunk windows on the first submatch span rather than the enclosing line.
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

/// Messages sent from search workers to the central printer.
pub(crate) enum Msg {
    Hit(FileHit),
    Chunks(ChunkHit),
    Listed(String),
    ListedBatch(Vec<u8>),
    /// Pre-formatted `--json` records and per-file counters for a matched file.
    Json(Vec<u8>, JsonStats),
    /// Accumulated counters for searched files that emitted no `--json` records.
    JsonMiss(JsonStats),
    /// Pre-formatted plain-text output for a single matched file.
    Text(Vec<u8>),
    /// Batched plain-text output across multiple files (~8 KiB blocks).
    TextBatch(Vec<u8>),
}

/// Per-worker 8 KiB listing batcher writing directly to a shared `BufWriter<Stdout>`.
pub(crate) struct DirectBatcher {
    pub(crate) scratch: Vec<u8>,
    pub(crate) shared: Arc<Mutex<std::io::BufWriter<std::io::Stdout>>>,
    pub(crate) sep: u8,
    pub(crate) any: Arc<std::sync::atomic::AtomicBool>,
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
        if let Ok(mut g) = self.shared.lock() {
            let _ = g.flush();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortKey {
    Path,
    /// Modification time, oldest first (matching `rg --sort=modified`).
    Modified,
}

impl SortKey {
    pub(crate) fn from_arg(sort: Option<&str>) -> Self {
        match sort {
            Some("modified") => SortKey::Modified,
            _ => SortKey::Path,
        }
    }
}

#[derive(Clone)]
pub(crate) struct SortedEntry {
    pub(crate) bytes: Vec<u8>,
    pub(crate) modified: Option<std::time::SystemTime>,
}

/// Listing collector that buffers paths across workers and sorts them at end of run.
pub(crate) struct SortedSink {
    pub(crate) entries: Arc<std::sync::Mutex<Vec<SortedEntry>>>,
    pub(crate) sep: u8,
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
        let sorted = match Arc::try_unwrap(entries) {
            Ok(mutex) => mutex.into_inner().unwrap(),
            Err(arc) => arc.lock().unwrap().clone(),
        };
        Self::render(sorted, sep, reverse, key)
    }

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

/// Compare listing entries, sorting missing modification times last and breaking ties by path.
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

pub(crate) enum ListedSink {
    Direct(DirectBatcher),
    Channel(ChannelBatcher),
    Sorted(Arc<SortedSink>),
}

/// Listing batcher that forwards 8 KiB chunks over MPSC (`Msg::ListedBatch`).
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

/// Per-worker plain-text batcher sending `Msg::TextBatch` in ~8 KiB chunks.
pub(crate) struct TextBatcher {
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

/// Per-run line prefix and highlighting options for plain-text output.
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

pub(crate) struct LineIn<'a> {
    pub(crate) number: u64,
    pub(crate) is_match: bool,
    pub(crate) raw: &'a [u8],
    pub(crate) sub: &'a [Submatch],
}

/// Format a match or context line into `buf`, including `--` context separators,
/// `{path}:{line}[:{col}]:` prefix, `--max-columns` omission, and ANSI highlights.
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

/// Write `raw` into `out` with each submatch wrapped in bold-red SGR escapes.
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

/// Format a file's `--json` `begin`, match/context, and `end` records on the worker thread.
pub(crate) fn json_msg(hit: FileHit, elapsed_ns: u64) -> Msg {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut open = String::new();
    let mut st = JsonStats::default();
    let mut bin: Option<u64> = None;
    let mut total = JsonStats::default();
    print_json(
        &mut buf, &hit, &mut open, &mut st, &mut bin, &mut total, elapsed_ns,
    );
    json_end(&mut buf, &open, bin, &st);
    Msg::Json(buf, st)
}

/// Sum total submatch spans across all matching lines in `hit` (used for `-o -c`).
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

/// Return true if a `--` context separator is needed before `(path, line)`.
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

/// Append the `{path}{sep}{line}[{sep}{col}]{sep}` prefix directly into `buf`
/// (`:` for matches, `-` for context lines).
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
                    // Match `rg --color=always`, which wraps column numbers in plain RESET pairs.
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
    s.push_str(unsafe { core::str::from_utf8_unchecked(&tmp[i..]) });
}

/// Escape `s` for a JSON string literal (`"`, `\`, and ASCII control bytes `< 0x20`).
pub(crate) fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    json_esc_into(&mut out, s);
    out
}

pub(crate) fn json_esc_into(out: &mut String, s: &str) {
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

/// Summarize pattern literal/metacharacter shape for `RGX_PROFILE` diagnostics.
pub(crate) fn describe_query_shape(args: &Args) -> String {
    let pattern = args.pattern.clone().unwrap_or_default();
    let bytes = pattern.as_bytes();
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
    let prefilterable = shape == "literal" && (args.ignore_case || !word);
    s.push_str(if prefilterable {
        ", prefilterable"
    } else {
        ", not prefilterable"
    });
    s
}

/// Per-file and summary counters for `--json` output.
#[derive(Default, Clone, Copy)]
pub(crate) struct JsonStats {
    pub(crate) searches: u64,
    pub(crate) searches_with_match: u64,
    pub(crate) bytes_searched: u64,
    pub(crate) bytes_printed: u64,
    pub(crate) matched_lines: u64,
    pub(crate) matches: u64,
    pub(crate) elapsed_ns: u64,
}

pub(crate) fn human_seconds(ns: u64) -> String {
    format!("{:.6}s", ns as f64 / 1e9)
}

impl JsonStats {
    /// Format `stats` in `rg --json`'s `end` record field order.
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

    /// Format `stats` in `rg --json`'s alphabetical `summary` record field order.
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
    // Match `rg --json`'s summary layout (`data` precedes `type`, alphabetical `elapsed_total`).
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
    let mut rec: Vec<u8> = Vec::with_capacity(256);
    if *open_path != hit.path {
        if !open_path.is_empty() {
            json_end(out, open_path, last_bin_offset.take(), last_stats);
            total.merge(last_stats);
            *last_stats = JsonStats::default();
        }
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
    // Update counters after closing any previous file so stats stay paired with `hit.path`.
    last_stats.searches += 1;
    last_stats.searches_with_match += 1;
    last_stats.elapsed_ns = elapsed_ns;
    last_stats.bytes_searched += hit
        .bytes_searched
        .unwrap_or_else(|| std::fs::metadata(&hit.path).map(|m| m.len()).unwrap_or(0));
    if hit.binary {
        return;
    }
    let path_esc = json_esc(&hit.path);
    // Omit `"adapter"` on raw files to stay byte-identical with `rg --json`.
    let via_field = if hit.via == "raw" {
        String::new()
    } else {
        format!(",\"adapter\":\"{}\"", json_esc(hit.via))
    };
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
                subs.push_str("{\"match\":{\"text\":\"");
                json_esc_into(&mut subs, &mtext);
                subs.push_str("\"},\"start\":");
                push_u64(&mut subs, u64::from(sm.start));
                subs.push_str(",\"end\":");
                push_u64(&mut subs, u64::from(sm.end));
                subs.push('}');
            }
        }
        t_scratch.clear();
        json_esc_into(&mut t_scratch, &text);
        if line.terminated {
            t_scratch.push_str("\\n");
        }
        let t = t_scratch.as_str();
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
        last_stats.bytes_printed += rec.len() as u64;
        out.write_all(&rec).ok();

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
    let mut text_seen = false;
    let started = std::time::Instant::now();
    let mut last_stats = JsonStats::default();
    let mut last_bin_offset: Option<u64> = None;
    let mut total_stats = JsonStats::default();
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
                total_stats.merge(&st);
                continue;
            }
            Msg::Text(text) => {
                if args.files_without_match {
                    continue;
                }
                if context && text_seen {
                    out.write_all(b"--\n").ok();
                }
                out.write_all(&text).ok();
                text_seen = true;
                continue;
            }
            Msg::TextBatch(text) => {
                out.write_all(&text).ok();
                continue;
            }
            Msg::Hit(hit) => {
                if args.files_without_match {
                    continue;
                }
                hit
            }
        };
        if args.files_with_matches {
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
            // Emit ripgrep's binary match notice for explicitly searched binary files.
            if let Some(offset) = hit.binary_offset {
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
