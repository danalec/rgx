// SPDX-License-Identifier: AGPL-3.0-only

//! TV pack query configuration and match record types.

use alloc::string::String;
use alloc::vec::Vec;

/// Teardown policy for pack memory mappings when a search finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Unmap {
    /// Unmap every pack before returning.
    #[default]
    Explicit,
    /// Skip explicit unmap and let process exit reclaim mappings (one-shot CLIs only).
    Leak,
}

/// Strategy used to read pack payloads during a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadMode {
    /// Coordinator maps packs via `mmap`; workers search mapped slices.
    Mmap,
    /// Coordinator reads packs serially into RAM; workers search buffers.
    Buffered,
    /// Workers claim and read pack extents in parallel into reusable thread-local buffers.
    #[default]
    ParallelBuffered,
}

/// Regex engine selection for pack queries (both variants resolve to the in-house `rgx` engine).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineMode {
    #[default]
    Auto,
    Rgx,
}

impl EngineMode {
    pub fn pick(_pattern: &str) -> EngineMode {
        EngineMode::Rgx
    }
}

/// Returns true if `pattern` has an unescaped leading `^` or trailing `$` outside `[...]`.
pub fn line_anchored(pattern: &str) -> bool {
    const BACKSLASH: u8 = b'\\';
    let b = pattern.as_bytes();
    if b.first() == Some(&b'^') {
        return true;
    }
    if b.last() != Some(&b'$') || b.len() < 2 {
        return false;
    }
    // Count trailing backslashes before `$` so `\\$` is recognized as an unescaped `$`.
    let mut run = 0;
    let mut i = b.len() - 1;
    while i > 0 && b[i - 1] == BACKSLASH {
        run += 1;
        i -= 1;
    }
    if run % 2 == 1 {
        return false;
    }
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() - 1 {
        match b[i] {
            BACKSLASH => i += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            _ => {}
        }
        i += 1;
    }
    !in_class
}

#[derive(Debug, Clone)]
pub struct SearchConfig {
    /// Maximum worker thread count.
    pub threads: usize,
    /// Initial worker count (`None` picks the bandwidth-tuned default).
    pub start_threads: Option<usize>,
    /// Allow widening from `start_threads` up to `threads` when scan CPU dominates read I/O.
    pub widen: bool,
    pub read_mode: ReadMode,
    /// Units claimed per worker batch in [`ReadMode::ParallelBuffered`].
    pub packs_per_thread: usize,
    pub line_numbers: bool,
    pub count_only: bool,
    pub before_context: usize,
    pub after_context: usize,
    pub engine: EngineMode,
    pub buffer_capacity: Option<usize>,
    /// Stat each file on disk to report stale manifest entries.
    pub validate_freshness: bool,
    pub search_binary: bool,
    /// Maximum file size in bytes (`-M` / `--max-filesize`).
    pub max_file_size: Option<u64>,
    pub unmap: Unmap,
    /// Expected [`ManifestHead::extract_fp`](crate::tv::format::ManifestHead::extract_fp) required to n-gram prune [`FileLoc::SIG_COVERS_ADAPTER`](crate::tv::format::FileLoc::SIG_COVERS_ADAPTER) records.
    pub extract_fp: Option<u64>,
    /// Single-pattern 512-bit n-gram query signature for pre-plan record pruning.
    pub ngram_query: Option<crate::ngram::NgramSig512>,
    /// Multi-branch n-gram query signatures (takes precedence over `ngram_query`).
    pub ngram_queries: Option<alloc::vec::Vec<crate::ngram::NgramSig512>>,
    /// Verify whole-manifest CRC32 before planning (`true` by default).
    pub verify_crc: bool,
}

impl SearchConfig {
    /// Toggles whole-manifest CRC32 verification before query planning.
    pub fn with_verify_crc(mut self, verify: bool) -> Self {
        self.verify_crc = verify;
        self
    }
}

/// Matched line returned from a TV pack search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchMatch {
    pub path: String,
    pub line_number: Option<u64>,
    pub line: Vec<u8>,
}

#[cfg(feature = "std")]
impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4),
            start_threads: None,
            widen: true,
            read_mode: ReadMode::default(),
            packs_per_thread: 1,
            line_numbers: true,
            count_only: false,
            before_context: 0,
            after_context: 0,
            engine: EngineMode::default(),
            buffer_capacity: None,
            validate_freshness: false,
            search_binary: false,
            max_file_size: None,
            unmap: Unmap::Explicit,
            extract_fp: None,
            ngram_query: None,
            ngram_queries: None,
            verify_crc: true,
        }
    }
}
