// SPDX-License-Identifier: AGPL-3.0-only

//! rgx-core: the adapter contract and the extraction pipeline.
//!
//! `no_std` + `alloc`. The `std` feature gates what genuinely needs it; see
//! `Cargo.toml` for what that costs on the way off.
//!
//! Design decisions:
//! - Adapters are **sync and work on byte slices** — no async, no streams,
//!   no subprocess in the core model. Heavy externals live in
//!   `rgx-adapters-docs` and spawn only when their binary is installed.
//! - Adapters never recurse themselves: archives return
//!   [`Outcome::Members`] and the pipeline recurses uniformly (depth limits,
//!   member caps, bail semantics all live in one place).
//! - `Outcome::Bail` mirrors rga's bail-out semantics: the file falls back
//!   to the next adapter and finally to raw-text search — an adapter
//!   declining a file is never an error.
//! - `pub mod memchr` provides in-house runtime-dispatched AVX-512/AVX2/SSE2/NEON/SWAR
//!   byte and substring search.

#![no_std]
// SIMD kernels use `#[target_feature]` behind runtime CPU detection (`detect.rs`),
// which is safe on soft-float targets such as `x86_64-unknown-none`.
#![allow(unknown_lints)]
#![allow(x86_softfloat_sse)]

#[macro_use]
extern crate alloc;

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod base64;
pub mod bitmask_tape;
pub mod bpath_prim;
pub mod byteclass;
pub mod cfb;
#[cfg(feature = "charset")]
pub mod charset;
#[cfg(feature = "charset")]
mod charset_mb_table;
#[cfg(feature = "charset")]
mod charset_state_table;
#[cfg(feature = "charset")]
mod charset_table;
pub mod compress;
pub mod crypt;
pub mod detect;
pub mod encoding;
pub mod error;
pub mod filetype;
pub mod filter;
pub mod fixed;
pub mod frequency;
pub mod memchr;
#[cfg(feature = "std")]
pub mod memmap2;

pub mod casefold_table;
#[cfg(feature = "std")]
pub mod facts_index;
pub mod fuzzkit;
pub mod fuzzy;
pub mod hybrid;
pub mod index;
pub mod index_io;
#[cfg(feature = "std")]
pub mod json_venturi;
pub use bpath_simd;
pub use tanukijson;
pub mod literal;
pub mod maskstats;
pub mod matcher;
#[cfg(feature = "std")]
pub mod mcp;
pub mod nfa;
pub mod ngram;
pub mod numparse;
pub mod png;
pub mod prefilter;
pub mod regex;
pub mod required;
pub mod rulebank;
pub mod scan;
pub mod searcher;
pub mod semantic;
pub mod sha256;
pub mod sha256_hw;
#[cfg(any(test, doc))]
pub mod sha256_ref;
pub mod syntax;
pub mod text_util;
pub mod tokenize;

#[cfg(feature = "tv")]
pub mod tv;
#[cfg(feature = "tv-runtime")]
pub mod tv_runtime;
pub mod unicode_case;
pub mod vm;
#[cfg(feature = "std")]
pub mod walk;
pub mod walk_policy;
#[cfg(feature = "zip")]
pub mod zip;

pub use bitmask_tape::{
    BitmaskOp, BitmaskVal, CompiledFilterTape, FactBitmaskTape, FactBoolExpr, FilterAtom, IteDag,
    IteNode, TermId,
};
pub use error::{Context, Error, Result};

/// Structured metadata fact about a file, consumed by `--filter` predicates.
pub use filter::Field;

#[doc(hidden)]
pub use alloc::format;

/// JSON float parsing abstraction across `std` and `no_std` (`alloc`-only RFC 8259 decimal parser).
pub trait NoStdFloat: Sized {
    #[allow(clippy::result_unit_err)]
    fn parse(s: &str) -> Result<Self, ()>;
}

#[cfg(feature = "std")]
impl NoStdFloat for f64 {
    fn parse(s: &str) -> Result<Self, ()> {
        use core::str::FromStr;
        f64::from_str(s).map_err(|_| ())
    }
}

/// RFC 8259 JSON decimal parser used by `no_std` builds (always compiled so tests can verify parity with `std`).
#[allow(clippy::result_unit_err)]
pub fn parse_decimal(s: &str) -> Result<f64, ()> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut neg = false;
    // RFC 8259 numbers forbid a leading '+'.
    if i < b.len() && b[i] == b'-' {
        neg = true;
        i += 1;
    }

    let mut mant = numparse::Mantissa::new();
    let mut scale: i32 = 0;

    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        if !mant.push(b[i] - b'0') {
            scale += 1;
        }
        i += 1;
    }
    if i == int_start {
        return Err(());
    }
    if b[int_start] == b'0' && i - int_start > 1 {
        return Err(());
    }

    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            if mant.push(b[i] - b'0') {
                scale -= 1;
            }
            i += 1;
        }
        if i == frac_start {
            return Err(());
        }
    }

    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        let mut eneg = false;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            eneg = b[i] == b'-';
            i += 1;
        }
        let exp_start = i;
        let mut exp: i32 = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            // saturating: an exponent this large is infinity or zero anyway
            exp = exp
                .saturating_mul(10)
                .saturating_add(i32::from(b[i] - b'0'));
            i += 1;
        }
        if i == exp_start {
            return Err(());
        }
        scale = scale.saturating_add(if eneg { -exp } else { exp });
    }
    if i != b.len() {
        return Err(());
    }

    let value = numparse::scale_decimal(mant.value(), scale, mant.dropped_nonzero());
    Ok(if neg { -value } else { value })
}

#[cfg(not(feature = "std"))]
impl NoStdFloat for f64 {
    fn parse(s: &str) -> Result<Self, ()> {
        parse_decimal(s)
    }
}

/// Result of running an [`Adapter`] on a file.
pub enum Outcome {
    /// Searchable plain text (encoding-normalized by the adapter).
    Text(Vec<u8>),
    /// Archive members `(virtual_inner_path, raw_bytes)` for recursive extraction.
    Members(Vec<(String, Vec<u8>)>),
    /// Cleanly declines the file so the next candidate adapter (or raw search) runs without emitting a failure note.
    Bail(String),
}

/// Extraction pipeline configuration.
pub struct Ctx {
    /// Maximum archive nesting depth (default: 4).
    pub max_depth: usize,
    /// Maximum members expanded per archive level.
    pub max_members: usize,
    /// Maximum bytes read from a physical file before adapters inspect it.
    pub max_file_size: usize,
    /// Optional structured metadata filter (part of the extraction cache key).
    pub filter: Option<filter::Filter>,
    /// Optional sink collecting per-file metadata facts during indexing (excluded from cache key).
    pub facts_sink: Option<Arc<dyn FactsSink>>,
}

/// Thread-safe sink receiving extracted per-file metadata facts.
pub trait FactsSink: Send + Sync {
    /// Records `facts` for `path` (using logical archive paths like `archive.zip!inner.txt`).
    fn record(&self, path: &str, facts: Vec<Field>);
}

impl Default for Ctx {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_members: 4096,
            max_file_size: 1 << 30,
            filter: None,
            facts_sink: None,
        }
    }
}

impl Ctx {
    /// Returns `true` if `facts` satisfy the active structured filter (or if none is set).
    pub fn passes(&self, facts: &[Field]) -> bool {
        match &self.filter {
            None => true,
            Some(f) => filter::matches(&f.expr, facts),
        }
    }

    /// Returns `true` when a structured filter is configured.
    pub fn wants_filter(&self) -> bool {
        self.filter.is_some()
    }

    /// Returns `true` when file metadata facts must be assembled (for filtering or indexing).
    pub fn wants_facts(&self) -> bool {
        self.filter.is_some() || self.facts_sink.is_some()
    }
}

/// A searchable unit produced by the pipeline.
#[derive(Debug)]
pub struct Found {
    /// Logical path (e.g. `bundle.zip!inner/record.txt`).
    pub path: String,
    pub bytes: Vec<u8>,
    /// Adapter name that produced this unit (`"raw"` if unclaimed).
    pub via: &'static str,
}

/// Relationship between an adapter's extracted output and the raw bytes on disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    /// Binary or compressed input whose raw bytes are not directly searchable text.
    Reveal,
    /// Already-searchable text format (e.g. `.html`, `.md`) where adapter output is a lossy rendering.
    Render,
}

/// Controls which view of [`Reach::Render`] files is searched.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    /// Search raw bytes on disk; skip `Render` adapters so no source matches are lost (default).
    Source,
    /// Search the adapter's rendered output instead of raw source bytes.
    Render,
    /// Search both raw source bytes and the adapter's rendered view.
    Both,
}

// 0 = unresolved; 1..=3 encode `Policy`.
static POLICY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static ABLATE_MASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static ABLATE_EXTENTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

const POLICY_SOURCE: u8 = 1;
const POLICY_RENDER: u8 = 2;
const POLICY_BOTH: u8 = 3;

fn policy_code(p: Policy) -> u8 {
    match p {
        Policy::Source => POLICY_SOURCE,
        Policy::Render => POLICY_RENDER,
        Policy::Both => POLICY_BOTH,
    }
}

fn policy_from_code(c: u8) -> Policy {
    match c {
        POLICY_RENDER => Policy::Render,
        POLICY_BOTH => Policy::Both,
        _ => Policy::Source,
    }
}

/// Environment variable controlling [`Policy`] (`source` | `render` | `both`).
pub const POLICY_ENV: &str = "RGX_ADAPTER_VIEW";

/// Active adapter view [`Policy`], resolved once from [`POLICY_ENV`] (defaults to [`Policy::Source`]).
pub fn policy() -> Policy {
    let cached = POLICY.load(core::sync::atomic::Ordering::Relaxed);
    if cached != 0 {
        return policy_from_code(cached);
    }
    let resolved = policy_from_env();
    POLICY.store(policy_code(resolved), core::sync::atomic::Ordering::Relaxed);
    resolved
}

#[cfg(feature = "std")]
fn policy_from_env() -> Policy {
    match std::env::var(POLICY_ENV).ok().as_deref().map(str::trim) {
        Some("render") | Some("rendered") | Some("adapter") => Policy::Render,
        Some("both") | Some("union") => Policy::Both,
        _ => Policy::Source,
    }
}

#[cfg(not(feature = "std"))]
fn policy_from_env() -> Policy {
    Policy::Source
}

/// Override the active [`Policy`] programmatically.
pub fn set_policy(p: Policy) {
    POLICY.store(policy_code(p), core::sync::atomic::Ordering::Relaxed);
}

/// Returns `true` when compiled-mask prefiltering is disabled (`RGX_ABLATE_MASK` or [`set_ablate_mask`]).
#[cfg(feature = "std")]
pub fn ablate_mask() -> bool {
    ABLATE_MASK.load(core::sync::atomic::Ordering::Relaxed)
        || std::env::var_os("RGX_ABLATE_MASK").is_some()
}

#[cfg(not(feature = "std"))]
pub fn ablate_mask() -> bool {
    ABLATE_MASK.load(core::sync::atomic::Ordering::Relaxed)
}

/// Programmatically enable or disable [`ablate_mask`].
pub fn set_ablate_mask(on: bool) {
    ABLATE_MASK.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Returns `true` when per-file n-gram pruning is disabled (`RGX_ABLATE_NGRAM`).
#[cfg(feature = "std")]
pub fn ablate_ngram() -> bool {
    std::env::var_os("RGX_ABLATE_NGRAM").is_some()
}

#[cfg(not(feature = "std"))]
pub fn ablate_ngram() -> bool {
    false
}

/// Returns `true` when sparse extent planning is disabled (`RGX_ABLATE_EXTENTS` or [`set_ablate_extents`]).
#[cfg(feature = "std")]
pub fn ablate_extents() -> bool {
    static ENV_ABLATE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    ABLATE_EXTENTS.load(core::sync::atomic::Ordering::Relaxed)
        || *ENV_ABLATE.get_or_init(|| std::env::var_os("RGX_ABLATE_EXTENTS").is_some())
}

#[cfg(not(feature = "std"))]
pub fn ablate_extents() -> bool {
    ABLATE_EXTENTS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Programmatically enable or disable [`ablate_extents`].
pub fn set_ablate_extents(on: bool) {
    ABLATE_EXTENTS.store(on, core::sync::atomic::Ordering::Relaxed);
}

#[cfg(all(test, feature = "tv"))]
pub(crate) static ABLATE_EXTENTS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// In-process or external-tool file content extractor.
pub trait Adapter: Send + Sync {
    fn name(&self) -> &'static str;
    /// Lowercased extensions claimed by this adapter (e.g. `&["zip", "jar"]`).
    fn extensions(&self) -> &'static [&'static str];
    /// Returns `false` when a required external binary is missing.
    fn available(&self) -> bool {
        true
    }
    /// Static [`Reach`] classification for this adapter.
    fn reach(&self) -> Reach {
        Reach::Reveal
    }

    /// Returns `true` if [`Self::reach_for`] must inspect the file's bytes (e.g. text PEM vs binary DER).
    fn reach_needs_bytes(&self) -> bool {
        false
    }

    /// Dynamic [`Reach`] classification given the file's bytes.
    fn reach_for(&self, _data: &[u8]) -> Reach {
        self.reach()
    }

    /// Optional magic byte prefix for extensionless formats, consulted only when no extension matches.
    fn magic(&self) -> Option<&'static [u8]> {
        None
    }

    /// Returns `true` if [`Self::claims_head`] can reject extension collisions from the first 64 KiB.
    fn has_head_filter(&self) -> bool {
        false
    }

    /// Fast prefix check on the first up-to-64 KiB of a file before reading it whole.
    fn claims_head(&self, _path: &str, _head: &[u8]) -> bool {
        true
    }

    /// Extracts structured metadata [`Field`]s for `--filter` and indexing.
    fn facts(&self, _data: &[u8], _path: &str) -> Vec<Field> {
        Vec::new()
    }

    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome>;

    /// True if output depends solely on `(data, path)` and is safe to memoize in `--cache`.
    fn is_deterministic(&self) -> bool {
        true
    }

    /// Streams [`Outcome`] chunks to `on_outcome`, stopping early when `on_outcome` returns `false`.
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let outcome = self.extract(data, path)?;
        let _ = on_outcome(outcome);
        Ok(())
    }
}

/// Ordered adapter registry indexed by file extension and magic byte prefix.
/// First matching available adapter wins; [`Outcome::Bail`] falls through to the next candidate.
pub struct Registry {
    adapters: Vec<Box<dyn Adapter>>,
    by_ext: alloc::collections::BTreeMap<String, Vec<usize>>,
    by_magic: Vec<(usize, &'static [u8])>,
}

fn dedup_exts(exts: &[&'static str]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::with_capacity(exts.len());
    for e in exts {
        if !out.contains(e) {
            out.push(e);
        }
    }
    out
}

impl Registry {
    /// Build a registry indexed by each adapter's deduplicated extensions and magic prefix.
    pub fn new(adapters: Vec<Box<dyn Adapter>>) -> Self {
        Self::with_extra_claims(adapters, &[])
    }

    /// Build a registry with additional `(adapter_name, extension)` claims appended after built-in claims.
    pub fn with_extra_claims(
        adapters: Vec<Box<dyn Adapter>>,
        extra_claims: &[(&str, &str)],
    ) -> Self {
        let mut by_ext: alloc::collections::BTreeMap<String, Vec<usize>> =
            alloc::collections::BTreeMap::new();
        let mut by_magic: Vec<(usize, &'static [u8])> = Vec::new();
        for (i, a) in adapters.iter().enumerate() {
            for ext in dedup_exts(a.extensions()) {
                by_ext.entry(ext.to_string()).or_default().push(i);
            }
            if let Some(magic) = a.magic() {
                by_magic.push((i, magic));
            }
        }
        for (name, ext) in extra_claims {
            let Some(i) = adapters.iter().position(|a| a.name() == *name) else {
                continue;
            };
            let slot = by_ext.entry((*ext).to_string()).or_default();
            if !slot.contains(&i) {
                slot.push(i);
            }
        }
        Self {
            adapters,
            by_ext,
            by_magic,
        }
    }

    /// All registered adapters in registration order.
    pub fn chain(&self) -> impl Iterator<Item = &dyn Adapter> + '_ {
        self.adapters.iter().map(|a| &**a)
    }

    /// Available adapters claiming `ext` (before [`Policy`] filtering).
    pub fn candidates<'a>(&'a self, ext: &str) -> impl Iterator<Item = &'a dyn Adapter> + 'a {
        self.by_ext
            .get(ext)
            .into_iter()
            .flatten()
            .map(move |&i| &*self.adapters[i])
            .filter(|a| a.available())
    }

    /// Returns `true` if any available adapter may claim `ext` under the active [`Policy`].
    /// When `false`, callers can skip reading the file into memory and search it directly via mmap.
    pub fn may_claim(&self, ext: &str) -> bool {
        let pol = policy();
        self.candidates(ext)
            .any(|a| a.reach_needs_bytes() || pol != Policy::Source || a.reach() == Reach::Reveal)
    }

    /// Names of adapters claiming `ext` whose required external binary is unavailable.
    #[must_use]
    pub fn unavailable_claimants(&self, ext: &str) -> Vec<&'static str> {
        self.by_ext
            .get(ext)
            .into_iter()
            .flatten()
            .map(move |&i| &*self.adapters[i])
            .filter(|a| !a.available())
            .map(|a| a.name())
            .collect()
    }

    /// Available adapters matching `path`'s dotted extension suffixes (most specific first).
    pub fn candidates_for_path<'a>(&'a self, path: &'a str) -> PathCandidates<'a> {
        self.path_candidates(path, true)
    }

    /// Like [`Self::candidates_for_path`], falling back to magic-prefix claimants on `head` when no extension matches.
    pub fn candidates_for_path_bytes<'a>(
        &'a self,
        path: &'a str,
        head: &'a [u8],
    ) -> PathCandidates<'a> {
        let mut c = self.path_candidates(path, true);
        c.head = Some(head);
        c
    }

    /// Returns `true` if any registered adapter declares a magic byte prefix.
    pub fn has_magic_claimants(&self) -> bool {
        !self.by_magic.is_empty()
    }

    /// Returns `true` if any available magic-prefix adapter matches `head`.
    pub fn claims_magic(&self, head: &[u8]) -> bool {
        self.by_magic
            .iter()
            .any(|(i, magic)| head.starts_with(magic) && self.adapters[*i].available())
    }

    fn path_candidates<'a>(&'a self, path: &'a str, only_available: bool) -> PathCandidates<'a> {
        PathCandidates {
            reg: self,
            keys: extension_candidates(path),
            seen: Vec::new(),
            pending: None,
            only_available,
            head: None,
            magic_at: 0,
        }
    }

    /// [`Self::may_claim`] across all dotted extension suffixes of `path`.
    pub fn may_claim_for_path(&self, path: &str) -> bool {
        let pol = policy();
        self.candidates_for_path(path)
            .any(|a| a.reach_needs_bytes() || pol != Policy::Source || a.reach() == Reach::Reveal)
    }

    /// Returns `true` if at least one adapter may claim `path` and all such adapters implement [`Adapter::has_head_filter`].
    pub fn can_decline_by_head(&self, path: &str) -> bool {
        let pol = policy();
        let mut any = false;
        for a in self.candidates_for_path(path) {
            if a.reach_needs_bytes() || pol != Policy::Source || a.reach() == Reach::Reveal {
                any = true;
                if !a.has_head_filter() {
                    return false;
                }
            }
        }
        any
    }

    /// Like [`Self::may_claim_for_path`], also checking [`Adapter::claims_head`] on `head`.
    pub fn may_claim_for_path_head(&self, path: &str, head: &[u8]) -> bool {
        let pol = policy();
        self.candidates_for_path(path).any(|a| {
            (a.reach_needs_bytes() || pol != Policy::Source || a.reach() == Reach::Reveal)
                && a.claims_head(path, head)
        })
    }

    /// [`Self::unavailable_claimants`] across all dotted extension suffixes of `path`.
    #[must_use]
    pub fn unavailable_claimants_for_path(&self, path: &str) -> Vec<&'static str> {
        self.path_candidates(path, false)
            .filter(|a| !a.available())
            .map(|a| a.name())
            .collect()
    }
}

/// Deduplicated iterator over adapters matching a path's dotted extensions and optional magic prefix.
pub struct PathCandidates<'a> {
    reg: &'a Registry,
    keys: ExtensionCandidates<'a>,
    seen: Vec<usize>,
    pending: Option<core::slice::Iter<'a, usize>>,
    only_available: bool,
    head: Option<&'a [u8]>,
    magic_at: usize,
}

impl<'a> Iterator for PathCandidates<'a> {
    type Item = &'a dyn Adapter;

    fn next(&mut self) -> Option<&'a dyn Adapter> {
        loop {
            if let Some(list) = &mut self.pending {
                if let Some(&i) = list.next() {
                    if !self.seen.contains(&i) {
                        self.seen.push(i);
                        let a = &*self.reg.adapters[i];
                        if !self.only_available || a.available() {
                            return Some(a);
                        }
                    }
                    continue;
                }
                self.pending = None;
            }
            if let Some(key) = self.keys.next() {
                let Some(list) = self.reg.by_ext.get(key.as_ref()) else {
                    continue;
                };
                self.pending = Some(list.iter());
                continue;
            }
            let head = self.head?;
            while self.magic_at < self.reg.by_magic.len() {
                let (i, magic) = self.reg.by_magic[self.magic_at];
                self.magic_at += 1;
                if !head.starts_with(magic) || self.seen.contains(&i) {
                    continue;
                }
                self.seen.push(i);
                let a = &*self.reg.adapters[i];
                if !self.only_available || a.available() {
                    return Some(a);
                }
            }
            return None;
        }
    }
}

/// Basename of `path` after the last `/`, `\`, or archive member separator `!`.
fn basename_of(path: &str) -> &str {
    let mut start = path.len();
    for (i, b) in path.bytes().enumerate().rev() {
        if b == b'/' || b == b'\\' || b == b'!' {
            break;
        }
        start = i;
    }
    &path[start..]
}

/// Lowercases `ext`, borrowing without allocation when already lowercase ASCII.
fn fold_ext(ext: &str) -> Cow<'_, str> {
    if ext
        .bytes()
        .all(|b| b.is_ascii_lowercase() || !b.is_ascii_alphabetic())
    {
        Cow::Borrowed(ext)
    } else {
        Cow::Owned(ext.to_lowercase())
    }
}

/// Yields lowercased extension suffixes of `path` from longest to shortest
/// (e.g. `scan.ocr.jpg` -> `"ocr.jpg"`, `"jpg"`).
pub fn extension_candidates(path: &str) -> ExtensionCandidates<'_> {
    ExtensionCandidates {
        basename: basename_of(path),
        scanned: 0,
    }
}

/// Iterator over a path's dotted extension suffixes; see [`extension_candidates`].
pub struct ExtensionCandidates<'a> {
    basename: &'a str,
    scanned: usize,
}

impl<'a> Iterator for ExtensionCandidates<'a> {
    type Item = Cow<'a, str>;

    fn next(&mut self) -> Option<Cow<'a, str>> {
        let rest = &self.basename[self.scanned..];
        let dot = rest.find('.')?;
        self.scanned += dot + 1;
        Some(fold_ext(&self.basename[self.scanned..]))
    }
}

/// Final lowercased file extension of `path` (empty string if none).
pub fn extension_of(path: &str) -> Cow<'_, str> {
    extension_candidates(path)
        .last()
        .unwrap_or(Cow::Borrowed(""))
}

// Opt-in per-adapter profiling (`RGX_PROFILE=1`).
static PROFILE_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn profile_enabled() -> bool {
    PROFILE_ON.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn profile_init() {
    PROFILE_ON.store(true, core::sync::atomic::Ordering::Relaxed);
}

#[cfg(feature = "std")]
static PROFILE_MAP: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<&'static str, (u64, u64)>>,
> = std::sync::OnceLock::new();

#[cfg(feature = "std")]
std::thread_local! {
    static DEPTH: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Archive nesting depth of the unit currently being extracted on this thread (`0` at top level or without `std`).
#[cfg(feature = "std")]
pub fn current_depth() -> usize {
    DEPTH.try_with(|d| d.get()).unwrap_or(0)
}

/// Returns `0` when compiled without `std`.
#[cfg(not(feature = "std"))]
pub fn current_depth() -> usize {
    0
}

/// RAII guard restoring the thread-local archive nesting depth on drop.
#[cfg(feature = "std")]
pub struct DepthGuard {
    #[cfg(feature = "std")]
    previous: usize,
}

#[cfg(feature = "std")]
impl DepthGuard {
    pub fn enter(depth: usize) -> Self {
        let previous = DEPTH.try_with(|d| d.replace(depth)).unwrap_or(0);
        Self { previous }
    }
}

#[cfg(feature = "std")]
impl Drop for DepthGuard {
    fn drop(&mut self) {
        let _ = DEPTH.try_with(|d| d.set(self.previous));
    }
}

#[cfg(feature = "std")]
pub fn profile_add(name: &'static str, ns: u64) {
    if !profile_enabled() {
        return;
    }
    let map = PROFILE_MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut m = map.lock().unwrap();
    let e = m.entry(name).or_insert((0, 0));
    e.0 += 1;
    e.1 += ns;
}

#[cfg(feature = "std")]
pub fn profile_dump() -> Vec<(&'static str, u64, u64)> {
    let map = PROFILE_MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let m = map.lock().unwrap();
    m.iter().map(|(&k, &(c, t))| (k, c, t)).collect()
}

/// Run `(path, data)` through `reg` at archive nesting `depth`, appending searchable units to `out`.
///
/// Returns `true` only when no adapter produced output or diagnostic notes and the sole
/// emitted unit is the file's raw bytes (allowing callers to take the direct on-disk search path).
pub fn process(
    reg: &Registry,
    path: &str,
    data: &[u8],
    depth: usize,
    ctx: &Ctx,
    out: &mut Vec<Found>,
) -> bool {
    let mut sink = StreamSink {
        inner: &mut |f| {
            out.push(f);
            true
        },
        stopped: false,
        stream: false,
    };
    process_scoped_stream(
        reg,
        path,
        alloc::borrow::Cow::Borrowed(data),
        depth,
        ctx,
        &mut sink,
        &[],
    )
}

/// Streaming variant of [`process`] that passes each produced [`Found`] unit
/// immediately to `on_found` and halts adapter extraction as soon as `on_found`
/// returns `false`.
///
/// Preserves the same return contract as [`process`]: returns `true` only when
/// no adapter answered (or returned notes/skips) and the sole emitted unit is
/// the file's own raw bytes.
pub fn process_each<F: FnMut(Found) -> bool>(
    reg: &Registry,
    path: &str,
    data: &[u8],
    depth: usize,
    ctx: &Ctx,
    on_found: &mut F,
) -> bool {
    let mut sink = StreamSink {
        inner: on_found,
        stopped: false,
        stream: true,
    };
    process_scoped_stream(
        reg,
        path,
        alloc::borrow::Cow::Borrowed(data),
        depth,
        ctx,
        &mut sink,
        &[],
    )
}

struct StreamSink<'a> {
    inner: &'a mut dyn FnMut(Found) -> bool,
    stopped: bool,
    stream: bool,
}

impl StreamSink<'_> {
    #[inline]
    fn emit(&mut self, found: Found) -> bool {
        if self.stopped {
            return false;
        }
        if !(self.inner)(found) {
            self.stopped = true;
            return false;
        }
        true
    }
}

fn scoped_facts(path: &str, format: &str, reported: Vec<Field>, inherited: &[Field]) -> Vec<Field> {
    let mut facts = filter::file_facts(path, format);
    facts.extend(reported);
    facts.extend(inherited.iter().cloned());
    facts
}

fn process_scoped_stream(
    reg: &Registry,
    path: &str,
    data: alloc::borrow::Cow<'_, [u8]>,
    depth: usize,
    ctx: &Ctx,
    sink: &mut StreamSink<'_>,
    inherited: &[Field],
) -> bool {
    if sink.stopped {
        return false;
    }
    #[cfg(feature = "std")]
    let _depth_guard = DepthGuard::enter(depth);
    let mut bailed: Vec<&str> = Vec::new();
    let mut notes: Vec<(&'static str, String)> = Vec::new();
    let pol = policy();

    for adapter in reg.candidates_for_path_bytes(path, &data) {
        if sink.stopped {
            return false;
        }
        if pol == Policy::Source
            && adapter.reach_for(&data) == Reach::Render
            && !adapter.reach_needs_bytes()
        {
            bailed.push(adapter.name());
            continue;
        }

        // Fast streaming path when neither `--filter` nor `--facts-sink` asks for full container counts.
        let mut answered = false;
        let mut filter_rejected = false;
        let mut bailed_reason: Option<String> = None;
        let mut members_seen = 0usize;
        let container_facts: Vec<Field> = Vec::new();

        #[cfg(feature = "std")]
        let profile_t0 = profile_enabled().then(std::time::Instant::now);

        let wants_facts = ctx.wants_facts();
        let stream_res = if wants_facts || !sink.stream {
            match adapter.extract(&data, path) {
                Ok(outcome) => {
                    match outcome {
                        Outcome::Text(text) => {
                            answered = true;
                            if wants_facts {
                                let facts = scoped_facts(
                                    path,
                                    adapter.name(),
                                    adapter.facts(&data, path),
                                    inherited,
                                );
                                if let Some(fsink) = ctx.facts_sink.as_ref() {
                                    fsink.record(path, facts.clone());
                                }
                                if ctx.wants_filter() && !ctx.passes(&facts) {
                                    filter_rejected = true;
                                }
                            }
                            if !filter_rejected {
                                if pol == Policy::Both && adapter.reach_for(&data) == Reach::Render
                                    || (pol == Policy::Source
                                        && adapter.reach_needs_bytes()
                                        && adapter.reach_for(&data) == Reach::Render)
                                {
                                    let _ = sink.emit(Found {
                                        path: path.to_string(),
                                        bytes: normalize_encoding(data.to_vec()),
                                        via: "raw",
                                    });
                                }
                                if !sink.stopped {
                                    let _ = sink.emit(Found {
                                        path: path.to_string(),
                                        bytes: normalize_encoding(text),
                                        via: adapter.name(),
                                    });
                                }
                            }
                        }
                        Outcome::Members(members) => {
                            answered = true;
                            if depth >= ctx.max_depth {
                                let _ = sink.emit(Found {
                                    path: path.to_string(),
                                    bytes: format!(
                                        "[rgx: max archive depth reached ({})]\n",
                                        depth
                                    )
                                    .into_bytes(),
                                    via: adapter.name(),
                                });
                            } else {
                                let mut cfacts = if wants_facts {
                                    let mut cf = adapter.facts(&data, path);
                                    cf.push(Field::new("container", adapter.name()));
                                    cf.push(Field::new(
                                        "archive.entry",
                                        &members.len().to_string(),
                                    ));
                                    cf
                                } else {
                                    Vec::new()
                                };
                                let _ = &mut cfacts;
                                for (inner, bytes) in members.into_iter().take(ctx.max_members) {
                                    let inner_path = format!("{path}!{inner}");
                                    process_scoped_stream(
                                        reg,
                                        &inner_path,
                                        alloc::borrow::Cow::Owned(bytes),
                                        depth + 1,
                                        ctx,
                                        sink,
                                        &cfacts,
                                    );
                                    if sink.stopped {
                                        break;
                                    }
                                }
                            }
                        }
                        Outcome::Bail(r) => bailed_reason = Some(r),
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        } else {
            adapter.extract_stream(&data, path, &mut |outcome| match outcome {
                Outcome::Text(text) => {
                    if !answered {
                        answered = true;
                        if ((pol == Policy::Both && adapter.reach_for(&data) == Reach::Render)
                            || (pol == Policy::Source
                                && adapter.reach_needs_bytes()
                                && adapter.reach_for(&data) == Reach::Render))
                            && !sink.emit(Found {
                                path: path.to_string(),
                                bytes: normalize_encoding(data.to_vec()),
                                via: "raw",
                            })
                        {
                            return false;
                        }
                    }
                    sink.emit(Found {
                        path: path.to_string(),
                        bytes: normalize_encoding(text),
                        via: adapter.name(),
                    })
                }
                Outcome::Members(members) => {
                    if !answered {
                        answered = true;
                        if depth >= ctx.max_depth {
                            let _ = sink.emit(Found {
                                path: path.to_string(),
                                bytes: format!("[rgx: max archive depth reached ({})]\n", depth)
                                    .into_bytes(),
                                via: adapter.name(),
                            });
                            return false;
                        }
                    }
                    for (inner, bytes) in members {
                        if members_seen >= ctx.max_members || sink.stopped {
                            return false;
                        }
                        members_seen += 1;
                        let inner_path = format!("{path}!{inner}");
                        process_scoped_stream(
                            reg,
                            &inner_path,
                            alloc::borrow::Cow::Owned(bytes),
                            depth + 1,
                            ctx,
                            sink,
                            &container_facts,
                        );
                        if sink.stopped {
                            return false;
                        }
                    }
                    members_seen < ctx.max_members
                }
                Outcome::Bail(r) => {
                    if !answered {
                        bailed_reason = Some(r);
                    }
                    false
                }
            })
        };

        #[cfg(feature = "std")]
        if let Some(t0) = profile_t0 {
            profile_add(adapter.name(), t0.elapsed().as_nanos() as u64);
        }

        if filter_rejected {
            return false;
        }
        if answered || sink.stopped {
            return false;
        }
        if let Some(_reason) = bailed_reason {
            bailed.push(adapter.name());
            continue;
        }
        if let Err(e) = stream_res {
            if e.is_decline() {
                bailed.push(adapter.name());
                continue;
            }
            notes.push((
                adapter.name(),
                format!(
                    "[rgx: adapter '{}' failed: {}]\n",
                    adapter.name(),
                    format!("{e:#}").lines().next().unwrap_or("")
                ),
            ));
        }
    }

    if ctx.wants_facts() {
        let mut facts = filter::file_facts(path, "raw");
        facts.extend(inherited.iter().cloned());
        if let Some(fsink) = ctx.facts_sink.as_ref() {
            fsink.record(path, facts.clone());
        }
        if ctx.wants_filter() && !ctx.passes(&facts) {
            return false;
        }
    }
    let missing = reg.unavailable_claimants_for_path(path);
    if !missing.is_empty() {
        let _ = sink.emit(Found {
            path: path.to_string(),
            bytes: format!(
                "[rgx: adapter '{}' skipped: its external tool is not on PATH]\n",
                missing.join("', '")
            )
            .into_bytes(),
            via: "raw",
        });
    }
    let raw_only = notes.is_empty() && missing.is_empty();
    for (via, note) in notes {
        if sink.stopped {
            break;
        }
        let _ = sink.emit(Found {
            path: path.to_string(),
            bytes: note.into_bytes(),
            via,
        });
    }
    if !sink.stopped {
        let _ = sink.emit(Found {
            path: path.to_string(),
            bytes: normalize_encoding(data.into_owned()),
            via: "raw",
        });
    }
    let _ = bailed;
    raw_only
}

/// Encoding post-processing (rga `postproc_encoding` parity): UTF-16 content
/// (BOM `FF FE` LE / `FE FF` BE) is transcoded to UTF-8 so plain-text search
/// actually matches it. Everything else passes through untouched.
pub fn normalize_encoding(bytes: Vec<u8>) -> Vec<u8> {
    let (le, rest) = match bytes.get(0..2) {
        Some([0xFF, 0xFE]) => (true, &bytes[2..]),
        Some([0xFE, 0xFF]) => (false, &bytes[2..]),
        _ => return bytes,
    };
    let units: Vec<u16> = rest
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Upper;
    impl Adapter for Upper {
        fn name(&self) -> &'static str {
            "upper"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["up"]
        }
        fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
            Ok(Outcome::Text(
                String::from_utf8_lossy(data).to_uppercase().into_bytes(),
            ))
        }
    }

    struct ByBytes;
    impl Adapter for ByBytes {
        fn name(&self) -> &'static str {
            "bybytes"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["bb"]
        }
        fn reach_needs_bytes(&self) -> bool {
            true
        }
        fn reach_for(&self, data: &[u8]) -> Reach {
            if data.contains(&0) {
                Reach::Reveal
            } else {
                Reach::Render
            }
        }
        fn extract(&self, _data: &[u8], _path: &str) -> Result<Outcome> {
            Ok(Outcome::Text(
                b"RENDERED
"
                .to_vec(),
            ))
        }
    }

    #[test]
    fn reach_is_a_property_of_the_file_and_not_of_the_extension() {
        for (bytes, want) in [
            (
                b"plain text
"
                .as_slice(),
                "RENDERED
",
            ),
            (
                b"bin\0ary".as_slice(),
                "RENDERED
",
            ),
        ] {
            under_policy(Policy::Source, || {
                let reg = Registry::new(vec![Box::new(ByBytes)]);
                assert!(reg.may_claim("bb"), "the file was never read");
                let mut out = Vec::new();
                process(&reg, "a.bb", bytes, 0, &Ctx::default(), &mut out);
                let binary = bytes.contains(&0);
                let expect = if binary { 1 } else { 2 };
                assert_eq!(out.len(), expect, "{want}");
                assert_eq!(&*out[out.len() - 1].bytes, want.as_bytes(), "{want}");
                if binary {
                    assert_eq!(out[0].via, "bybytes");
                } else {
                    assert_eq!(out[0].via, "raw");
                    assert_eq!(&*out[0].bytes, bytes);
                    assert_eq!(out[1].via, "bybytes");
                }
            });
        }
    }

    #[test]
    fn the_rendering_is_still_asked_for_on_request() {
        for bytes in [
            b"plain text
"
            .as_slice(),
            b"bin\0ary".as_slice(),
        ] {
            under_policy(Policy::Render, || {
                let reg = Registry::new(vec![Box::new(ByBytes)]);
                let mut out = Vec::new();
                process(&reg, "a.bb", bytes, 0, &Ctx::default(), &mut out);
                assert_eq!(out.len(), 1);
                assert_eq!(out[0].via, "bybytes");
            });
        }
    }

    #[test]
    fn an_adapter_that_does_not_ask_is_still_answered_without_the_bytes() {
        struct Plain;
        impl Adapter for Plain {
            fn name(&self) -> &'static str {
                "plain"
            }
            fn extensions(&self) -> &'static [&'static str] {
                &["pl"]
            }
            fn reach(&self) -> Reach {
                Reach::Render
            }
            fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
                Ok(Outcome::Text(
                    b"RENDERED
"
                    .to_vec(),
                ))
            }
        }
        under_policy(Policy::Source, || {
            let reg = Registry::new(vec![Box::new(Plain)]);
            assert!(!reg.may_claim("pl"), "a Render file is not read at all");
        });
    }

    #[test]
    fn may_claim_looks_past_a_render_adapter_at_a_reveal_one() {
        under_policy(Policy::Source, || {
            let reg = Registry::new(vec![Box::new(ByBytes), Box::new(Upper)]);
            assert!(
                reg.may_claim("up"),
                "the Reveal adapter behind it was missed"
            );
        });
    }

    struct Bailer;
    impl Adapter for Bailer {
        fn name(&self) -> &'static str {
            "bailer"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["up"]
        }
        fn extract(&self, _data: &[u8], _path: &str) -> Result<Outcome> {
            Ok(Outcome::Bail("not mine".into()))
        }
    }

    #[test]
    fn bail_falls_through_to_next_adapter() {
        let reg = Registry::new(vec![Box::new(Bailer), Box::new(Upper)]);
        let mut out = Vec::new();
        process(&reg, "a.up", b"hi", 0, &Ctx::default(), &mut out);
        assert_eq!(out[0].bytes, b"HI");
    }

    #[test]
    fn unclaimed_file_is_raw_passthrough() {
        let reg = Registry::new(vec![Box::new(Upper)]);
        let mut out = Vec::new();
        process(&reg, "a.txt", b"hello", 0, &Ctx::default(), &mut out);
        assert_eq!(out[0].via, "raw");
        assert_eq!(out[0].bytes, b"hello");
    }

    struct Unavailable;
    impl Adapter for Unavailable {
        fn name(&self) -> &'static str {
            "unavailable"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["gone"]
        }
        fn available(&self) -> bool {
            false
        }
        fn extract(&self, _data: &[u8], _path: &str) -> Result<Outcome> {
            unreachable!("a filtered-out adapter is never asked to extract")
        }
    }

    #[test]
    fn a_claimed_extension_with_no_available_adapter_says_so() {
        let reg = Registry::new(vec![Box::new(Unavailable), Box::new(Upper)]);
        assert!(
            !reg.may_claim("gone"),
            "an unavailable claimant must not make may_claim true"
        );
        assert_eq!(
            reg.unavailable_claimants("gone"),
            vec!["unavailable"],
            "the name of the skipped adapter must be recoverable"
        );
        assert!(reg.unavailable_claimants("txt").is_empty());

        let mut out = Vec::new();
        let raw = process(&reg, "a.gone", b"payload", 0, &Ctx::default(), &mut out);
        assert_eq!(out.len(), 2, "note plus the file's own bytes, got {out:?}");
        assert!(
            !raw,
            "a file with a note beside it is not the raw passthrough: the caller \
             reads `true` as 'the units are the file's own bytes' and drops the \
             note, and the note is the only thing that says the tool is missing"
        );
        assert!(
            out[0]
                .bytes
                .starts_with(b"[rgx: adapter 'unavailable' skipped:"),
            "the note must name the skipped adapter, got {:?}",
            String::from_utf8_lossy(&out[0].bytes)
        );
        assert_eq!(out[1].bytes, b"payload", "the bytes must still be searched");
    }

    struct Renderer;
    impl Adapter for Renderer {
        fn name(&self) -> &'static str {
            "renderer"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["ren"]
        }
        fn reach(&self) -> Reach {
            Reach::Render
        }
        fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
            let src = String::from_utf8_lossy(data);
            let kept: String = src
                .lines()
                .filter(|l| !l.contains("hidden"))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(Outcome::Text(kept.into_bytes()))
        }
    }

    static POLICY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn under_policy<R>(p: Policy, f: impl FnOnce() -> R) -> R {
        struct Reset(Policy);
        impl Drop for Reset {
            fn drop(&mut self) {
                set_policy(self.0);
            }
        }
        let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let was = policy();
        set_policy(p);
        let _reset = Reset(was);
        f()
    }

    #[test]
    fn a_render_adapter_does_not_get_a_file_ripgrep_already_reads() {
        let reg = Registry::new(vec![Box::new(Renderer)]);
        under_policy(Policy::Source, || {
            assert!(!reg.may_claim("ren"), "the walk must take the raw path");
            let mut out = Vec::new();
            assert!(process(
                &reg,
                "a.ren",
                b"visible\nhidden\n",
                0,
                &Ctx::default(),
                &mut out
            ));
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].via, "raw");
            assert_eq!(out[0].bytes, b"visible\nhidden\n");
        });
    }

    #[test]
    fn the_render_policy_keeps_the_adapter_view() {
        let reg = Registry::new(vec![Box::new(Renderer)]);
        under_policy(Policy::Render, || {
            assert!(reg.may_claim("ren"));
            let mut out = Vec::new();
            assert!(!process(
                &reg,
                "a.ren",
                b"visible\nhidden\n",
                0,
                &Ctx::default(),
                &mut out
            ));
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].via, "renderer");
            assert_eq!(out[0].bytes, b"visible");
        });
    }

    #[test]
    fn the_both_policy_reports_the_source_and_the_rendering() {
        let reg = Registry::new(vec![Box::new(Renderer)]);
        under_policy(Policy::Both, || {
            let mut out = Vec::new();
            process(
                &reg,
                "a.ren",
                b"visible\nhidden\n",
                0,
                &Ctx::default(),
                &mut out,
            );
            assert_eq!(out.len(), 2);
            assert_eq!(out[0].via, "raw");
            assert_eq!(out[0].bytes, b"visible\nhidden\n");
            assert_eq!(out[1].via, "renderer");
            assert_eq!(out[1].bytes, b"visible");
        });
    }

    #[test]
    fn a_reveal_adapter_keeps_the_file_in_every_policy() {
        for p in [Policy::Source, Policy::Render, Policy::Both] {
            under_policy(p, || {
                let reg = Registry::new(vec![Box::new(Upper)]);
                assert!(reg.may_claim("up"), "{p:?} took the file off the adapter");
                let mut out = Vec::new();
                process(&reg, "a.up", b"hi", 0, &Ctx::default(), &mut out);
                assert_eq!(out.len(), 1, "{p:?}");
                assert_eq!(out[0].via, "upper", "{p:?}");
            });
        }
    }

    struct Nothing;
    impl Adapter for Nothing {
        fn name(&self) -> &'static str {
            "nothing"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["nul"]
        }
        fn extract(&self, _data: &[u8], _path: &str) -> Result<Outcome> {
            bail!("no readable text")
        }
    }

    #[test]
    fn a_failed_adapter_leaves_the_file_searchable() {
        let reg = Registry::new(vec![Box::new(Nothing)]);
        let mut out = Vec::new();
        assert!(!process(
            &reg,
            "a.nul",
            b"ripgrep reads all of this\n",
            0,
            &Ctx::default(),
            &mut out
        ));
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(
            out[0].via, "nothing",
            "the note records the failure: {out:?}"
        );
        assert!(
            out[0]
                .bytes
                .starts_with(b"[rgx: adapter 'nothing' failed: "),
            "{out:?}"
        );
        assert_eq!(out[1].via, "raw");
        assert_eq!(
            out[1].bytes, b"ripgrep reads all of this\n",
            "the file, byte for byte"
        );
        assert_eq!(out[0].path, out[1].path, "one file, two views: {out:?}");
    }

    #[test]
    fn a_bailed_adapter_falls_through_to_the_file() {
        let reg = Registry::new(vec![Box::new(Bailer)]);
        let mut out = Vec::new();
        assert!(process(&reg, "a.up", b"hi", 0, &Ctx::default(), &mut out));
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].via, "raw");
        assert_eq!(out[0].bytes, b"hi");
    }

    #[test]
    fn utf16_bom_is_transcoded() {
        let mut utf16le = vec![0xFF, 0xFE];
        utf16le.extend_from_slice(
            &"ZIRCALOY"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        let mut out = Vec::new();
        let reg = Registry::new(vec![]);
        process(&reg, "a.txt", &utf16le, 0, &Ctx::default(), &mut out);
        assert_eq!(out[0].bytes, b"ZIRCALOY");

        let mut utf16be = vec![0xFE, 0xFF];
        utf16be.extend_from_slice(
            &"rod"
                .encode_utf16()
                .flat_map(|u| u.to_be_bytes())
                .collect::<Vec<u8>>(),
        );
        let mut out = Vec::new();
        process(&reg, "b.txt", &utf16be, 0, &Ctx::default(), &mut out);
        assert_eq!(out[0].bytes, b"rod");
    }

    struct Container;
    impl Adapter for Container {
        fn name(&self) -> &'static str {
            "box"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["box"]
        }
        fn facts(&self, _data: &[u8], _path: &str) -> Vec<Field> {
            vec![Field::new("box.kind", "crate")]
        }
        fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
            Ok(Outcome::Members(vec![(
                "inner.txt".to_string(),
                data.to_vec(),
            )]))
        }
    }

    struct Tagger;
    impl Adapter for Tagger {
        fn name(&self) -> &'static str {
            "tagger"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["tag"]
        }
        fn facts(&self, _data: &[u8], _path: &str) -> Vec<Field> {
            vec![Field::new("author", "Jane Doe")]
        }
        fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
            Ok(Outcome::Text(data.to_vec()))
        }
    }

    fn ctx_with(filter_text: &str) -> Ctx {
        Ctx {
            filter: Some(filter::Filter::parse(filter_text).expect("the filter parses")),
            ..Ctx::default()
        }
    }

    #[test]
    fn a_file_the_filter_rejects_produces_no_unit() {
        let reg = Registry::new(vec![Box::new(Tagger)]);
        let mut out = Vec::new();
        let ctx = ctx_with("author:\"John Doe\"");
        assert!(!process(&reg, "a.tag", b"hello", 0, &ctx, &mut out));
        assert!(out.is_empty(), "a rejected file leaves no unit: {out:?}");
    }

    #[test]
    fn a_file_the_filter_keeps_produces_its_unit() {
        let reg = Registry::new(vec![Box::new(Tagger)]);
        let mut out = Vec::new();
        let ctx = ctx_with("author:\"Jane Doe\"");
        assert!(!process(&reg, "a.tag", b"hello", 0, &ctx, &mut out));
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].bytes, b"hello");
    }

    #[test]
    fn a_member_inherits_the_facts_of_its_container() {
        let reg = Registry::new(vec![Box::new(Container)]);
        let mut out = Vec::new();
        // The member's own facts do not mention the container; the
        // container's do, and they travel down to the member.
        let ctx = ctx_with("box:kind");
        process(&reg, "a.box", b"hello", 0, &ctx, &mut out);
        assert_eq!(out.len(), 1, "the member survived the filter: {out:?}");
        assert_eq!(out[0].path, "a.box!inner.txt");
    }

    #[test]
    fn a_member_is_filtered_by_its_own_facts_too() {
        let reg = Registry::new(vec![Box::new(Container)]);
        let mut out = Vec::new();
        // The member's extension is `txt`, and the container's are not
        // inherited: the archive is a `.box`, the member is a `.txt`.
        let ctx = ctx_with("ext:box");
        process(&reg, "a.box", b"hello", 0, &ctx, &mut out);
        assert!(
            out.is_empty(),
            "the member's own extension is `txt`: {out:?}"
        );
    }

    #[test]
    fn a_container_reports_its_kind_and_its_entry_count() {
        let reg = Registry::new(vec![Box::new(Container)]);
        let mut out = Vec::new();
        let ctx = ctx_with("container:box AND archive:entry");
        process(&reg, "a.box", b"hello", 0, &ctx, &mut out);
        assert_eq!(out.len(), 1, "the member kept both facts: {out:?}");
    }

    #[test]
    fn a_raw_file_is_filtered_by_its_path_and_extension() {
        // No adapter claims `.txt`, so the file is raw, and the raw path
        // in the pipeline is the one that answers for it.
        let reg = Registry::new(vec![]);
        let mut out = Vec::new();
        let ctx = ctx_with("ext:txt");
        assert!(process(&reg, "a.txt", b"hello", 0, &ctx, &mut out));
        assert_eq!(out.len(), 1, "{out:?}");

        let mut out = Vec::new();
        let ctx = ctx_with("ext:zip");
        process(&reg, "a.txt", b"hello", 0, &ctx, &mut out);
        assert!(out.is_empty(), "the raw file was filtered out: {out:?}");
    }

    #[test]
    fn no_filter_means_no_facts_are_assembled() {
        // The adapter's `facts` is not called when there is no filter, so
        // an adapter that would fail on the question is never asked it.
        struct Grumpy;
        impl Adapter for Grumpy {
            fn name(&self) -> &'static str {
                "grumpy"
            }
            fn extensions(&self) -> &'static [&'static str] {
                &["gmp"]
            }
            fn facts(&self, _data: &[u8], _path: &str) -> Vec<Field> {
                panic!("the facts are only asked when a filter is in play");
            }
            fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
                Ok(Outcome::Text(data.to_vec()))
            }
        }
        let reg = Registry::new(vec![Box::new(Grumpy)]);
        let mut out = Vec::new();
        process(&reg, "a.gmp", b"hello", 0, &Ctx::default(), &mut out);
        assert_eq!(out.len(), 1);
    }
}

#[cfg(test)]
mod no_std_float_tests {
    use super::*;

    #[test]
    fn parse_decimal_agrees_with_std() {
        let ok = [
            "0",
            "-0",
            "1",
            "-1",
            "3.14159",
            "-3.14159",
            "0.5",
            "1e3",
            "1E3",
            "1e+3",
            "1e-3",
            "-2.5e10",
            "0.0",
            "123456789.123456789",
            "0.1",
            "0.2",
            "0.3",
            "1.5e-7",
            "9.999999999999999e22",
        ];
        for s in ok {
            let want: f64 = s.parse().expect("std should accept");
            let got = parse_decimal(s).unwrap_or_else(|_| panic!("rejected {s}"));
            assert_eq!(
                got.to_bits(),
                want.to_bits(),
                "{s}: no_std {got} vs std {want}"
            );
        }

        for s in [
            "1e308",
            "1e-308",
            "2.2250738585072014e-308",
            "1e300",
            "5e-324",
            "4.9e-324",
            "1e-324",
            "2.5e-324",
            "1.7976931348623157e308",
            "1e23",
            "1e-23",
            "9.999999999999999e22",
        ] {
            let want: f64 = s.parse().expect("std should accept");
            let got = parse_decimal(s).unwrap_or_else(|_| panic!("rejected {s}"));
            assert_eq!(
                got.to_bits(),
                want.to_bits(),
                "{s}: no_std {got:?} vs std {want:?}"
            );
        }

        // Inputs forbidden by RFC 8259 (even where `f64::from_str` is more permissive).
        for s in [
            "", ".", "-", "+1", ".5", "5.", "1e", "1e+", "01", "-01", "00", "1.2.3", "abc", "1 2",
            "--1", "1e1e1", "0x10", "inf", "NaN", "infinity", "1,5",
        ] {
            assert!(
                parse_decimal(s).is_err(),
                "{s:?}: a JSON number parser must refuse this"
            );
        }
    }
}

#[cfg(test)]
mod extension_of_tests {
    use super::{
        Adapter, Ctx, Outcome, Registry, Result, bail, extension_candidates, extension_of, process,
    };
    use alloc::borrow::Cow;
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn lowercases_uppercase_extension() {
        assert_eq!(extension_of("foo.RS").as_ref(), "rs");
        assert_eq!(extension_of("a/b/c.Py").as_ref(), "py");
    }

    #[test]
    fn handles_backslash_windows_paths() {
        assert_eq!(extension_of(r"a\b\c.rs").as_ref(), "rs");
    }

    #[test]
    fn returns_empty_for_no_extension() {
        assert_eq!(extension_of("Makefile").as_ref(), "");
        assert_eq!(extension_of("a/b/c").as_ref(), "");
    }

    #[test]
    fn empty_path_returns_empty() {
        assert_eq!(extension_of("").as_ref(), "");
    }

    #[test]
    fn ascii_lowercase_path_returns_borrowed() {
        let path = "a/b/c.rs";
        let ext = extension_of(path);
        assert!(matches!(ext, Cow::Borrowed(_)));
        assert_eq!(ext.as_ref(), "rs");
    }

    struct Ocr;
    impl Adapter for Ocr {
        fn name(&self) -> &'static str {
            "ocr"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["ocr.jpg"]
        }
        fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
            Ok(Outcome::Text(b"ocr text".to_vec()))
        }
    }

    fn names<'a>(reg: &'a Registry, path: &str) -> Vec<&'a str> {
        reg.candidates_for_path(path).map(|a| a.name()).collect()
    }

    struct Jpeg;
    impl Adapter for Jpeg {
        fn name(&self) -> &'static str {
            "jpeg"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["jpg"]
        }
        fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
            Ok(Outcome::Text(b"jpeg meta".to_vec()))
        }
    }

    #[test]
    fn candidates_are_offered_longest_suffix_first() {
        let got: Vec<String> = extension_candidates("scan.ocr.jpg")
            .map(|c| c.into_owned())
            .collect();
        assert_eq!(got, vec![String::from("ocr.jpg"), String::from("jpg")]);
    }

    #[test]
    fn a_single_dot_yields_exactly_one_candidate() {
        let got: Vec<String> = extension_candidates("main.rs")
            .map(|c| c.into_owned())
            .collect();
        assert_eq!(got, vec![String::from("rs")]);
        assert!(
            matches!(
                extension_candidates("main.rs").next(),
                Some(Cow::Borrowed(_))
            ),
            "the common case must borrow, not allocate"
        );
    }

    #[test]
    fn extension_of_is_unchanged_by_the_candidate_iterator() {
        assert_eq!(extension_of("scan.ocr.jpg").as_ref(), "jpg");
        assert_eq!(extension_of(".gitignore").as_ref(), "gitignore");
        assert_eq!(extension_of("Makefile").as_ref(), "");
        assert_eq!(extension_of(r"a\b\c.rs").as_ref(), "rs");
        assert_eq!(extension_of("").as_ref(), "");
    }

    #[test]
    fn a_dotted_declaration_is_reachable_from_a_double_extension() {
        let reg = Registry::new(vec![Box::new(Ocr)]);
        assert_eq!(names(&reg, "scan.ocr.jpg"), vec!["ocr"]);
        // ...and the plain name it shadows does not reach it.
        assert!(names(&reg, "scan.jpg").is_empty());
    }

    #[test]
    fn the_dotted_claim_runs_before_the_plain_one_and_bail_falls_through() {
        struct Bailer;
        impl Adapter for Bailer {
            fn name(&self) -> &'static str {
                "ocr"
            }
            fn extensions(&self) -> &'static [&'static str] {
                &["ocr.jpg"]
            }
            fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
                Ok(Outcome::Bail("no text in this image".into()))
            }
        }
        let reg = Registry::new(vec![Box::new(Bailer), Box::new(Jpeg)]);
        assert_eq!(names(&reg, "scan.ocr.jpg"), vec!["ocr", "jpeg"]);
        let mut out = Vec::new();
        let passthrough = process(
            &reg,
            "scan.ocr.jpg",
            b"raw bytes",
            0,
            &Ctx::default(),
            &mut out,
        );
        assert!(!passthrough, "the plain adapter answered after the bail");
        assert_eq!(out[0].via, "jpeg");
    }

    #[test]
    fn an_adapter_declaring_both_keys_runs_once() {
        struct Both;
        impl Adapter for Both {
            fn name(&self) -> &'static str {
                "both"
            }
            fn extensions(&self) -> &'static [&'static str] {
                &["ocr.jpg", "jpg"]
            }
            fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
                Ok(Outcome::Text(b"x".to_vec()))
            }
        }
        let reg = Registry::new(vec![Box::new(Both), Box::new(Jpeg)]);
        assert_eq!(
            names(&reg, "scan.ocr.jpg"),
            vec!["both", "jpeg"],
            "running the dotted and the plain claim of one adapter twice is \
             the cost `dedup_exts` exists to avoid"
        );
    }

    #[test]
    fn an_unavailable_dotted_claimant_is_named_by_path() {
        struct Absent;
        impl Adapter for Absent {
            fn name(&self) -> &'static str {
                "absent"
            }
            fn extensions(&self) -> &'static [&'static str] {
                &["ocr.jpg"]
            }
            fn available(&self) -> bool {
                false
            }
            fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
                bail!("never runs")
            }
        }
        let reg = Registry::new(vec![Box::new(Absent)]);
        assert_eq!(
            reg.unavailable_claimants_for_path("a.ocr.jpg"),
            vec!["absent"]
        );
    }

    #[test]
    fn process_each_stops_streaming_on_false() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static EXTRACT_CALLS: AtomicUsize = AtomicUsize::new(0);
        static STREAM_UNITS: AtomicUsize = AtomicUsize::new(0);

        struct StreamStub;
        impl Adapter for StreamStub {
            fn name(&self) -> &'static str {
                "stream-stub"
            }
            fn extensions(&self) -> &'static [&'static str] {
                &["st"]
            }
            fn extract(&self, _d: &[u8], _p: &str) -> Result<Outcome> {
                EXTRACT_CALLS.fetch_add(1, Ordering::Relaxed);
                Ok(Outcome::Text(b"full extract\n".to_vec()))
            }
            fn extract_stream(
                &self,
                _d: &[u8],
                _p: &str,
                on_outcome: &mut dyn FnMut(Outcome) -> bool,
            ) -> Result<()> {
                STREAM_UNITS.fetch_add(1, Ordering::Relaxed);
                if !on_outcome(Outcome::Text(b"unit 1\n".to_vec())) {
                    return Ok(());
                }
                STREAM_UNITS.fetch_add(1, Ordering::Relaxed);
                let _ = on_outcome(Outcome::Text(b"unit 2\n".to_vec()));
                Ok(())
            }
        }

        EXTRACT_CALLS.store(0, Ordering::Relaxed);
        STREAM_UNITS.store(0, Ordering::Relaxed);
        let reg = Registry::new(vec![Box::new(StreamStub)]);
        let mut seen = Vec::new();
        let raw = crate::process_each(&reg, "a.st", b"x", 0, &Ctx::default(), &mut |f| {
            seen.push(f.bytes);
            false
        });
        assert!(!raw);
        assert_eq!(seen, vec![b"unit 1\n".to_vec()]);
        assert_eq!(STREAM_UNITS.load(Ordering::Relaxed), 1);
        assert_eq!(EXTRACT_CALLS.load(Ordering::Relaxed), 0);

        // `process` must keep using `extract` rather than streaming chunks.
        let mut collected = Vec::new();
        let raw2 = process(&reg, "a.st", b"x", 0, &Ctx::default(), &mut collected);
        assert!(!raw2);
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].bytes, b"full extract\n");
        assert_eq!(EXTRACT_CALLS.load(Ordering::Relaxed), 1);
    }
}
