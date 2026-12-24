// SPDX-License-Identifier: AGPL-3.0-only

//! Searcher adapter driving `rgx_core::searcher::Searcher` over in-memory slices,
//! streaming readers, and memory-mapped files.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use rgx_core::hybrid::{HybridMatcher, UnicodeMatcher};
use rgx_core::regex::ByteRegex;
use rgx_core::searcher::{Config, LineBuffer, Searcher as RgxSearcher, Sink as RgxSink};

#[path = "mmap.rs"]
pub(crate) mod mmap;

enum FileSource {
    Mapped(mmap::MappedFile),
    Read(std::fs::File),
}

impl FileSource {
    /// Map `file` if eligible, falling back to rewinding and reading the open handle.
    fn new(file: std::fs::File, len: u64) -> Self {
        let mut file = if mmap::should_map(len) {
            match mmap::map_owned_file_len(file, len) {
                Ok(m) => return FileSource::Mapped(m),
                Err((f, _)) => f,
            }
        } else {
            file
        };
        // Rewind in case the caller already sniffed a prefix from `file`.
        use std::io::Seek;
        let _ = file.seek(std::io::SeekFrom::Start(0));
        FileSource::Read(file)
    }
}

pub use rgx_core::searcher::BinaryDetection as RgxBinaryDetection;

struct ByteDelegate<'a>(&'a ByteRegex);

impl UnicodeMatcher for ByteDelegate<'_> {
    fn find_span(&self, line: &[u8], at: usize) -> Option<std::ops::Range<usize>> {
        use rgx_core::regex::Matcher as _;
        self.0.find_span_at(line, at)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Rgx,
}

impl Mode {
    /// Inspect `RGX_ENGINE` to enable opt-in run stats or warn once on retired engine names.
    pub fn from_env() -> Mode {
        let var = std::env::var("RGX_ENGINE");
        if matches!(var.as_deref(), Ok("rgx")) {
            stats::EXPLICIT.store(true, Ordering::Relaxed);
        }
        match var.as_deref() {
            Ok("grep") | Ok("both") => {
                static SAID: AtomicBool = AtomicBool::new(false);
                if !SAID.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "rgx: RGX_ENGINE={} names an engine that no longer exists; \
                         the in-house engine is the only one. \
                         Use --engine tv for the pack store.",
                        var.as_deref().unwrap_or_default()
                    );
                }
            }
            _ => {}
        }
        Mode::Rgx
    }
}

/// Process-wide search counters printed when `RGX_ENGINE=rgx` is set explicitly.
pub mod stats {
    use super::{AtomicBool, Ordering};
    use std::sync::atomic::AtomicU64;

    pub static RGX_RUNS: AtomicU64 = AtomicU64::new(0);
    pub static FALLBACKS: AtomicU64 = AtomicU64::new(0);
    #[allow(dead_code)]
    pub static DIVERGENCES: AtomicU64 = AtomicU64::new(0);
    pub static EXPLICIT: AtomicBool = AtomicBool::new(false);

    pub fn report() {
        if !EXPLICIT.load(Ordering::Relaxed) {
            return;
        }
        let runs = RGX_RUNS.load(Ordering::Relaxed);
        let fallbacks = FALLBACKS.load(Ordering::Relaxed);
        if runs == 0 && fallbacks == 0 {
            return;
        }
        eprintln!(
            "rgx engine: {runs} in-house searches, {fallbacks} pattern(s) the in-house refused",
        );
    }
}

pub struct Searcher {
    config: Config,
    // Field order matters: `searcher` and `hybrid` borrow from `byte` and must drop before it.
    searcher: Option<RgxSearcher<'static>>,
    hybrid: Option<std::ptr::NonNull<HybridMatcher<'static, ByteDelegate<'static>>>>,
    #[allow(dead_code)]
    byte: Option<std::sync::Arc<ByteRegex>>,
    scratch: rgx_core::searcher::Scratch,
    offsets: Vec<usize>,
    line_buf: Option<LineBuffer>,
}

// SAFETY: `RgxSearcher<'static>`, `HybridMatcher<'static, _>`, and `Arc<ByteRegex>`
// are all `Send`; `hybrid` owns a unique heap allocation accessed only via `&*ptr`
// while alive and freed exclusively in `Drop`.
unsafe impl Send for Searcher {}

impl Drop for Searcher {
    fn drop(&mut self) {
        // Drop `searcher` before freeing `hybrid` so its `&dyn Matcher` /
        // `&dyn CandidateSource` borrows never dangle.
        self.searcher = None;
        if let Some(ptr) = self.hybrid.take() {
            // SAFETY: `ptr` was created with `Box::into_raw` in `Searcher::new`.
            unsafe {
                drop(Box::from_raw(ptr.as_ptr()));
            }
        }
    }
}

impl Searcher {
    pub fn new(config: Config, byte: Option<std::sync::Arc<ByteRegex>>, _mode: Mode) -> Searcher {
        let (searcher, hybrid) = match byte.as_ref() {
            Some(re) => {
                // SAFETY: `hybrid` and `searcher` borrow `re` and are dropped before `byte` in `Drop`.
                let re_static: &'static ByteRegex = unsafe { std::mem::transmute(re.as_ref()) };
                let ptr = Box::into_raw(Box::new(HybridMatcher::byte_only(
                    re_static,
                    ByteDelegate(re_static),
                )));
                // SAFETY: `ptr` is owned by `Searcher` until `Drop` clears `searcher` and frees `ptr`.
                let hybrid_static: &'static HybridMatcher<'static, ByteDelegate<'static>> =
                    unsafe { &*ptr };
                let searcher =
                    RgxSearcher::with_candidates(hybrid_static, hybrid_static, config.clone());
                (Some(searcher), std::ptr::NonNull::new(ptr))
            }
            None => (None, None),
        };
        Searcher {
            config,
            searcher,
            hybrid,
            byte,
            scratch: rgx_core::searcher::Scratch::new(),
            offsets: Vec::new(),
            line_buf: None,
        }
    }

    #[cfg(test)]
    pub fn binary_detection(&self) -> RgxBinaryDetection {
        self.config.binary
    }

    pub fn search_slice<S>(&mut self, hay: &[u8], sink: &mut S) -> Result<bool, io::Error>
    where
        S: RgxSink<Error = io::Error>,
    {
        let Some(engine) = self.searcher.as_mut() else {
            return self.fallback();
        };
        if stats::EXPLICIT.load(Ordering::Relaxed) {
            stats::RGX_RUNS.fetch_add(1, Ordering::Relaxed);
        }
        engine.search_slice_with_scratch(hay, sink, &mut self.scratch, &mut self.offsets)
    }

    /// Fused single-pass fast-skip and binary sentinel probe for small buffers (`<= 64 KiB`).
    #[inline]
    pub fn fast_skip_find_or_byte(
        &self,
        hay: &[u8],
        stop: u8,
    ) -> Option<rgx_core::scan::PairOrByte> {
        let engine = self.searcher.as_ref()?;
        let res = engine.fast_skip_find_or_byte(hay, stop);
        if matches!(
            res,
            Some(rgx_core::scan::PairOrByte::Neither | rgx_core::scan::PairOrByte::Byte(_))
        ) && stats::EXPLICIT.load(Ordering::Relaxed)
        {
            stats::RGX_RUNS.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    /// Search an in-memory slice in 64 KiB line-aligned windows.
    pub fn search_windows_slice<S>(&mut self, hay: &[u8], sink: &mut S) -> Result<bool, io::Error>
    where
        S: RgxSink<Error = io::Error>,
    {
        let Some(engine) = self.searcher.as_mut() else {
            return self.fallback();
        };
        if stats::EXPLICIT.load(Ordering::Relaxed) {
            stats::RGX_RUNS.fetch_add(1, Ordering::Relaxed);
        }
        engine.search_windows(hay, sink, &mut self.scratch, &mut self.offsets)
    }

    /// Stream an already-read `prefix` followed by the remainder of `file` through `LineBuffer`.
    pub fn search_reader_with_prefix<S>(
        &mut self,
        prefix: &[u8],
        mut file: std::fs::File,
        len: u64,
        sink: &mut S,
    ) -> Result<bool, io::Error>
    where
        S: RgxSink<Error = io::Error>,
    {
        let Some(engine) = self.searcher.as_mut() else {
            return self.fallback();
        };
        if stats::EXPLICIT.load(Ordering::Relaxed) {
            stats::RGX_RUNS.fetch_add(1, Ordering::Relaxed);
        }
        let buf = self
            .line_buf
            .get_or_insert_with(|| LineBuffer::new_sized(&self.config, len));
        buf.reset();
        let mut p_off = 0usize;
        let mut read = |dst: &mut [u8]| -> Result<usize, std::fmt::Error> {
            if p_off < prefix.len() {
                let take = (prefix.len() - p_off).min(dst.len());
                dst[..take].copy_from_slice(&prefix[p_off..p_off + take]);
                p_off += take;
                return Ok(take);
            }
            use std::io::Read as _;
            file.read(dst).map_err(|_| std::fmt::Error)
        };
        engine.search_reader(&mut read, sink, buf)
    }

    /// Stream `LineBuffer` over a custom reader closure, returning `(keep_going, lines_seen)`.
    #[cfg(unix)]
    pub fn search_reader_fn<S, R>(
        &mut self,
        rdr: &mut R,
        len: u64,
        sink: &mut S,
    ) -> Result<(bool, u64), io::Error>
    where
        S: RgxSink<Error = io::Error>,
        R: FnMut(&mut [u8]) -> Result<usize, std::fmt::Error>,
    {
        let Some(engine) = self.searcher.as_mut() else {
            return self.fallback().map(|k| (k, 0));
        };
        if stats::EXPLICIT.load(Ordering::Relaxed) {
            stats::RGX_RUNS.fetch_add(1, Ordering::Relaxed);
        }
        let buf = self
            .line_buf
            .get_or_insert_with(|| LineBuffer::new_sized(&self.config, len));
        buf.reset();
        engine.search_reader_counting(rdr, sink, buf)
    }

    /// Search an open `file` of `len` bytes via zero-copy `mmap` windows or `LineBuffer` reads.
    pub fn search_path<S>(
        &mut self,
        file: std::fs::File,
        len: u64,
        sink: &mut S,
    ) -> Result<bool, io::Error>
    where
        S: RgxSink<Error = io::Error>,
    {
        let Some(engine) = self.searcher.as_mut() else {
            return self.fallback();
        };
        let mut source = FileSource::new(file, len);
        if stats::EXPLICIT.load(Ordering::Relaxed) {
            stats::RGX_RUNS.fetch_add(1, Ordering::Relaxed);
        }
        if let FileSource::Mapped(m) = &mut source {
            let hay = m.as_live_slice();
            if !self.config.multi_line && self.config.before == 0 && self.config.after == 0 {
                return engine.search_windows(hay, sink, &mut self.scratch, &mut self.offsets);
            }
        }
        let buf = self
            .line_buf
            .get_or_insert_with(|| LineBuffer::new_sized(&self.config, len));
        buf.reset();
        let mut read = |b: &mut [u8]| -> Result<usize, std::fmt::Error> {
            use std::io::Read as _;
            match &mut source {
                FileSource::Mapped(m) => m.read(b).map_err(|_| std::fmt::Error),
                FileSource::Read(f) => f.read(b).map_err(|_| std::fmt::Error),
            }
        };
        engine.search_reader(&mut read, sink, buf)
    }

    fn fallback<T>(&mut self) -> Result<T, io::Error> {
        stats::FALLBACKS.fetch_add(1, Ordering::Relaxed);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "rgx: pattern is outside the in-house engine's subset; \
             the in-house byte regex supports literals, alternation, \
             character classes, anchors, bounded repetitions and capture \
             groups, and refuses backreferences, look-around, Unicode \
             property classes and the in-pattern `(?-u)` flag",
        ))
    }
}

#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Match(Option<u64>, Vec<u8>),
    Context(Option<u64>, Vec<u8>),
    Other(Option<u64>, Vec<u8>),
    Finish(Option<u64>),
}

#[allow(dead_code)]
pub fn build_byte_regex_flags(
    pattern: Option<&str>,
    ignore_case: bool,
    dot_all: bool,
) -> Option<ByteRegex> {
    let pat = pattern?;
    if ignore_case || dot_all {
        ByteRegex::new_multiline(pat.as_bytes(), ignore_case, dot_all).ok()
    } else {
        ByteRegex::new(pat.as_bytes()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgx_core::searcher::{SinkContext as RgxCtx, SinkFinish as RgxFin, SinkMatch as RgxMat};

    #[derive(Default, Debug)]
    struct Recorded {
        matched: Vec<String>,
        binary_offset: Option<u64>,
    }

    impl RgxSink for Recorded {
        type Error = io::Error;
        fn matched(&mut self, m: &RgxMat<'_>) -> Result<bool, io::Error> {
            self.matched
                .push(String::from_utf8_lossy(m.bytes).into_owned());
            Ok(true)
        }
        fn context(&mut self, _c: &RgxCtx<'_>) -> Result<bool, io::Error> {
            Ok(true)
        }
        fn finish(&mut self, f: &RgxFin<'_>) -> Result<(), io::Error> {
            self.binary_offset = f.binary_byte_offset;
            Ok(())
        }
    }

    #[test]
    fn convert_hands_the_sink_the_nul_offset() {
        let hay = b"before needle\0\nafter needle\n";
        let config = Config {
            binary: rgx_core::searcher::BinaryDetection::Convert(0),
            line_numbers: true,
            ..Config::default()
        };

        let mut s = Searcher::new(
            config,
            Some(std::sync::Arc::new(ByteRegex::new(b"needle").unwrap())),
            Mode::Rgx,
        );
        let mut r = Recorded::default();
        s.search_slice(hay, &mut r).unwrap();
        assert_eq!(r.matched.len(), 2, "both lines match");
        assert_eq!(
            r.binary_offset,
            Some(13),
            "the NUL's offset reaches the sink"
        );
    }

    #[test]
    fn multiline_delegated_line_preserves_non_empty_match_span() {
        let hay = "café alpha\nbeta\n".as_bytes();
        let config = Config {
            multi_line: true,
            ..Config::default()
        };
        let re = build_byte_regex_flags(Some(r"(?i)café alpha\nbeta"), true, true).unwrap();
        let mut s = Searcher::new(config, Some(std::sync::Arc::new(re)), Mode::Rgx);
        let mut r = Recorded::default();
        s.search_slice(hay, &mut r).unwrap();
        assert_eq!(r.matched, vec!["café alpha\nbeta"]);
    }
}
