// SPDX-License-Identifier: AGPL-3.0-only

//! Persistent two-layer extraction cache (`--cache`).
//!
//! An alias layer (`a/<xx>/<hash>.alias`), keyed by path, size, mtime, build
//! stamp, policy, extraction settings, and adapter chain versions, resolves
//! unchanged files without reading their bytes. On alias misses, a content
//! layer (`c/<xx>/<hash>.ext`), keyed by the SHA-256 of the file bytes plus the
//! filename and extraction parameters, deduplicates identical files across paths.
//! Only pure in-process adapters listed in [`MEMOISABLE`] are cached.

use rgx_core::{Context, Ctx, Found, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"RGXEXT03";
const VERSION: u32 = 4;
const ALIAS_MAGIC: &[u8; 8] = b"RGXAL003";

/// Default cache size budget (256 MiB).
pub const MAX_BYTES: u64 = 256 << 20;

/// Pure deterministic adapters eligible for extraction memoization and their schema versions.
static MEMOISABLE: &[(&str, u32)] = &[
    ("3ds", 1),
    ("7z", 1),
    ("arrow", 1),
    ("asf", 1),
    ("audiotags", 1),
    ("avi", 1),
    ("blend", 1),
    ("bmp", 1),
    ("cbor", 1),
    ("class", 1),
    ("coreml", 1),
    ("cpio", 1),
    ("dbf", 1),
    ("decompress", 1),
    ("dicom", 1),
    ("doc", 1),
    ("eml", 1),
    ("emlx", 1),
    ("evtx", 1),
    ("exif", 1),
    ("fbx", 1),
    ("fits", 1),
    ("flatgeobuf", 1),
    ("flv", 1),
    ("font", 1),
    ("gguf", 1),
    ("gif", 1),
    ("glb", 1),
    ("hdf5", 1),
    ("journal", 1),
    ("keras", 1),
    ("las", 1),
    ("lnk", 1),
    ("markup", 1),
    ("mat", 1),
    ("mbox", 1),
    ("mobi", 1),
    ("mpeg", 1),
    ("msg", 1),
    ("msgpack", 1),
    ("netcdf", 1),
    ("nifti", 1),
    ("npy", 1),
    ("office", 1),
    ("onnx", 1),
    ("parquet", 1),
    ("pcap", 1),
    ("pcd", 1),
    ("pdf", 1),
    ("pickle", 1),
    ("ply", 1),
    ("ppt", 1),
    ("protobuf", 1),
    ("pst", 1),
    ("pyc", 1),
    ("rar", 1),
    ("rtf", 1),
    ("safetensors", 1),
    ("sentencepiece", 1),
    ("shp", 1),
    ("sqlite", 1),
    ("stl", 1),
    ("tar", 1),
    ("tex", 1),
    ("tflite", 1),
    ("tiff", 1),
    ("tiktoken", 1),
    ("torch", 1),
    ("usd", 1),
    ("videotags", 1),
    ("visio", 1),
    ("vtk", 1),
    ("wasm", 1),
    ("woff", 1),
    ("x509", 1),
    ("xls", 1),
    ("zip", 1),
];

pub fn version_of(adapter: &str) -> Option<u32> {
    MEMOISABLE
        .iter()
        .find(|(name, _)| *name == adapter)
        .map(|(_, v)| *v)
}

/// Return the ordered `(adapter, version)` chain for `path`, or `None` if any
/// candidate adapter is non-deterministic or unmemoizable.
pub fn chain_for<'a>(reg: &'a rgx_core::Registry, path: &str) -> Option<Vec<(&'a str, u32)>> {
    let mut chain = Vec::new();
    for a in reg.candidates_for_path(path) {
        if !a.is_deterministic() {
            return None;
        }
        chain.push((a.name(), version_of(a.name())?));
    }
    if chain.is_empty() { None } else { Some(chain) }
}

pub struct Key<'a> {
    pub path: &'a str,
    pub size: u64,
    pub mtime: Option<SystemTime>,
    pub chain: &'a [(&'a str, u32)],
    pub ctx: &'a Ctx,
    pub build: Option<BuildStamp>,
    pub policy: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BuildStamp {
    len: u64,
    mtime_nanos: u128,
}

/// Build identity `(len, mtime)` of the running executable so rebuilds invalidate stale entries.
pub fn build_stamp() -> Option<BuildStamp> {
    let exe = std::env::current_exe().ok()?;
    let meta = exe.metadata().ok()?;
    Some(BuildStamp {
        len: meta.len(),
        mtime_nanos: nanos(meta.modified().ok()?),
    })
}

fn nanos(t: SystemTime) -> u128 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

impl<'a> Key<'a> {
    /// Derive the path/size/mtime alias key without reading the file's bytes.
    pub fn derive(&self) -> Option<String> {
        let build = self.build?;
        let mut h = rgx_core::sha256::Sha256::new();
        h.update(MAGIC);
        h.update(&VERSION.to_le_bytes());
        h.update(&build.len.to_le_bytes());
        h.update(&build.mtime_nanos.to_le_bytes());
        h.update(self.path.as_bytes());
        h.update(&self.size.to_le_bytes());
        h.update(&self.mtime.map(nanos).unwrap_or(u128::MAX).to_le_bytes());
        self.answer_into(&mut h);
        Some(hex(h.finalize()))
    }

    /// Derive the path-independent content key from `content` SHA-256 and extraction settings.
    pub fn derive_content(&self, content: &[u8; 32]) -> Option<String> {
        let build = self.build?;
        let mut h = rgx_core::sha256::Sha256::new();
        h.update(MAGIC);
        h.update(&VERSION.to_le_bytes());
        h.update(&build.len.to_le_bytes());
        h.update(&build.mtime_nanos.to_le_bytes());
        h.update(content);
        self.answer_into(&mut h);
        Some(hex(h.finalize()))
    }

    fn answer_into(&self, h: &mut rgx_core::sha256::Sha256) {
        h.update(self.name().as_bytes());
        h.update(&self.ctx.max_depth.to_le_bytes());
        h.update(&self.ctx.max_members.to_le_bytes());
        h.update(&self.ctx.max_file_size.to_le_bytes());
        #[cfg(feature = "adapters-archive")]
        {
            let b = rgx_adapters_archive::budget::budget();
            h.update(&b.members.to_le_bytes());
            h.update(&b.bytes.to_le_bytes());
        }
        if let Some(f) = &self.ctx.filter {
            h.update(f.text.as_bytes());
        }
        h.update(&[self.policy]);
        for (name, version) in self.chain {
            h.update(name.as_bytes());
            h.update(&version.to_le_bytes());
        }
    }

    pub fn name(&self) -> &str {
        Path::new(self.path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(self.path)
    }
}

fn hex(hash: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(hash.len() * 2);
    for &b in &hash {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    hex
}

pub fn policy_code() -> u8 {
    match rgx_core::policy() {
        rgx_core::Policy::Source => 1,
        rgx_core::Policy::Render => 2,
        rgx_core::Policy::Both => 3,
    }
}

/// Resolve the cache directory from `--cache=DIR`, `$RGX_CACHE_DIR`, or `~/.rgx/cache`.
pub fn locate(flag: Option<&str>) -> Result<PathBuf> {
    if let Some(dir) = flag.filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("RGX_CACHE_DIR").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| rgx_core::anyhow!("no home directory; pass --cache=DIR"))?;
    Ok(Path::new(&home).join(".rgx").join("cache"))
}

/// Best-effort on-disk extraction cache with single-flight deduplication across worker threads.
pub struct Cache {
    dir: PathBuf,
    max_bytes: u64,
    inflight: Mutex<HashMap<String, Arc<Inflight>>>,
    approx_bytes: AtomicU64,
}

struct Inflight {
    done: Mutex<bool>,
    cv: Condvar,
}

impl Inflight {
    fn new() -> Self {
        Inflight {
            done: Mutex::new(false),
            cv: Condvar::new(),
        }
    }
}

static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static STORED: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
static ALIAS_HITS: AtomicU64 = AtomicU64::new(0);
static CONTENT_HITS: AtomicU64 = AtomicU64::new(0);
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl Cache {
    pub fn open(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(dir.join("tmp"));
        Self {
            dir,
            max_bytes: MAX_BYTES,
            inflight: Mutex::new(HashMap::new()),
            approx_bytes: AtomicU64::new(u64::MAX),
        }
    }

    #[cfg(test)]
    fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Return cached units for `key`, running `extract` at most once across concurrent workers.
    pub fn extract_once<F>(&self, key: &str, file_path: &str, extract: F) -> Option<Vec<Found>>
    where
        F: FnOnce() -> Option<Vec<Found>>,
    {
        if let Some(units) = self.content(key) {
            self.note_content_hit();
            return Some(units);
        }
        let mut map = self
            .inflight
            .lock()
            .expect("the cache's inflight lock is not poisoned");
        if let Some(waiter) = map.get(key).cloned() {
            drop(map);
            let mut done = waiter
                .done
                .lock()
                .expect("the cache's lock is not poisoned");
            while !*done {
                done = waiter
                    .cv
                    .wait(done)
                    .expect("the cache's lock is not poisoned");
            }
            if let Some(units) = self.content(key) {
                self.note_content_hit();
                return Some(units);
            }
            let units = extract();
            if let Some(units) = &units {
                self.put_content(key, file_path, units);
            }
            self.note_miss();
            return units;
        }
        let me = Arc::new(Inflight::new());
        map.insert(key.to_string(), me.clone());
        drop(map);
        struct InflightGuard<'a> {
            cache: &'a Cache,
            me: &'a Arc<Inflight>,
            key: &'a str,
        }
        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                self.cache.release(self.me, self.key);
            }
        }
        let guard = InflightGuard {
            cache: self,
            me: &me,
            key,
        };
        if let Some(units) = self.content(key) {
            drop(guard);
            self.note_content_hit();
            return Some(units);
        }
        let units = extract();
        if let Some(units) = &units {
            self.put_content(key, file_path, units);
        }
        drop(guard);
        self.note_miss();
        units
    }

    fn release(&self, me: &Arc<Inflight>, key: &str) {
        {
            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(current) = map.get(key)
                && Arc::ptr_eq(current, me)
            {
                map.remove(key);
            }
        }
        {
            let mut done = me.done.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
        }
        me.cv.notify_all();
    }

    fn content_path(&self, key: &str) -> PathBuf {
        self.dir
            .join("c")
            .join(&key[..key.len().min(2)])
            .join(format!("{key}.ext"))
    }

    fn alias_path(&self, key: &str) -> PathBuf {
        self.dir
            .join("a")
            .join(&key[..key.len().min(2)])
            .join(format!("{key}.alias"))
    }

    /// Read and decode cached units for `key`, removing any corrupt or truncated entry.
    pub fn content(&self, key: &str) -> Option<Vec<Found>> {
        const MAX_CONTENT_BYTES: u64 = 128 << 20;
        let path = self.content_path(key);
        let raw = read_capped(&path, MAX_CONTENT_BYTES);
        match raw.as_deref().and_then(decode) {
            Some(founds) => Some(founds),
            None => {
                if path.exists() {
                    ERRORS.fetch_add(1, Ordering::Relaxed);
                    let _ = std::fs::remove_file(&path);
                }
                None
            }
        }
    }

    /// Resolve an alias key to its 64-hex content key, removing damaged alias files.
    pub fn alias(&self, key: &str) -> Option<String> {
        const MAX_ALIAS_BYTES: u64 = 4096;
        let path = self.alias_path(key);
        let raw = read_capped(&path, MAX_ALIAS_BYTES);
        match raw.as_deref().and_then(decode_alias) {
            Some(key) => Some(key),
            None => {
                if path.exists() {
                    ERRORS.fetch_add(1, Ordering::Relaxed);
                    let _ = std::fs::remove_file(&path);
                }
                None
            }
        }
    }

    pub fn note_alias_hit(&self) {
        HITS.fetch_add(1, Ordering::Relaxed);
        ALIAS_HITS.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_content_hit(&self) {
        HITS.fetch_add(1, Ordering::Relaxed);
        CONTENT_HITS.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_miss(&self) {
        MISSES.fetch_add(1, Ordering::Relaxed);
    }

    /// Store extracted units under `key` with paths relativized against `file_path`.
    pub fn put_content(&self, key: &str, file_path: &str, founds: &[Found]) {
        let paths: Option<Vec<String>> = founds
            .iter()
            .map(|f| relative_of(&f.path, file_path))
            .collect();
        let Some(paths) = paths else {
            return;
        };
        let dest = self.content_path(key);
        if dest.exists() {
            return;
        }
        match self.write(&dest, &encode_at(founds, now_secs(), Some(&paths))) {
            Ok(()) => {
                STORED.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                ERRORS.fetch_add(1, Ordering::Relaxed);
                eprintln!("rgx: cache write failed: {e:#}");
            }
        }
    }

    pub fn put_alias(&self, key: &str, content_key: &str) {
        if let Err(e) = self.write(&self.alias_path(key), &encode_alias(content_key)) {
            ERRORS.fetch_add(1, Ordering::Relaxed);
            eprintln!("rgx: cache write failed: {e:#}");
        }
    }

    /// Atomically stage `payload` via `tmp/` and rename into `dest`, evicting old entries if needed.
    fn write(&self, dest: &Path, payload: &[u8]) -> Result<()> {
        use std::io::Write as _;
        if dest.exists() {
            return Ok(());
        }
        let _ = self.ensure_room(payload.len() as u64);
        let tmp_dir = self.dir.join("tmp");
        std::fs::create_dir_all(&tmp_dir)?;
        std::fs::create_dir_all(dest.parent().expect("key has a parent"))?;
        let tmp = tmp_dir.join(format!(
            "{}.{}.{}",
            dest.file_name()
                .expect("entry has a name")
                .to_string_lossy(),
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(payload)?;
        drop(f);
        match std::fs::rename(&tmp, dest) {
            Ok(()) => {
                let mut cur = self.approx_bytes.load(Ordering::Relaxed);
                while cur != u64::MAX {
                    match self.approx_bytes.compare_exchange_weak(
                        cur,
                        cur.saturating_add(payload.len() as u64),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(next) => cur = next,
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                if dest.exists() {
                    Ok(())
                } else {
                    Err(e).context("rename into the cache failed")
                }
            }
        }
    }

    pub fn summary() -> String {
        format!(
            "cache: {} hits, {} misses, {} stored, {} errors, {} alias hits, {} content hits",
            HITS.load(Ordering::Relaxed),
            MISSES.load(Ordering::Relaxed),
            STORED.load(Ordering::Relaxed),
            ERRORS.load(Ordering::Relaxed),
            ALIAS_HITS.load(Ordering::Relaxed),
            CONTENT_HITS.load(Ordering::Relaxed),
        )
    }

    fn ensure_room(&self, needed: u64) -> Result<()> {
        let cur = self.approx_bytes.load(Ordering::Relaxed);
        if cur != u64::MAX && cur.saturating_add(needed) <= self.max_bytes {
            return Ok(());
        }
        let mut total = 0u64;
        let mut files = Vec::new();
        entries(&self.dir, &mut files, &mut total);
        if total.saturating_add(needed) <= self.max_bytes {
            self.approx_bytes.store(total, Ordering::Relaxed);
            return Ok(());
        }
        match prune(
            &self.dir,
            std::time::Duration::from_secs(u64::MAX / 4),
            self.max_bytes.saturating_sub(needed),
        ) {
            Ok((_, freed)) => {
                self.approx_bytes
                    .store(total.saturating_sub(freed), Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.approx_bytes.store(u64::MAX, Ordering::Relaxed);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
fn encode(founds: &[Found]) -> Vec<u8> {
    encode_at(founds, now_secs(), None)
}

fn encode_at(founds: &[Found], written: u64, paths: Option<&[String]>) -> Vec<u8> {
    let mut body = Vec::with_capacity(64 + founds.iter().map(|f| f.bytes.len()).sum::<usize>());
    body.extend_from_slice(&(founds.len() as u32).to_le_bytes());
    for (i, f) in founds.iter().enumerate() {
        let path = match paths {
            Some(p) => &p[i],
            None => &f.path,
        };
        body.extend_from_slice(&(path.len() as u32).to_le_bytes());
        body.extend_from_slice(path.as_bytes());
        body.extend_from_slice(&(f.via.len() as u32).to_le_bytes());
        body.extend_from_slice(f.via.as_bytes());
        body.extend_from_slice(&(f.bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&f.bytes);
    }
    let compressed = rgx_core::compress::lz4::compress_prepend_size(&body);

    let mut out = Vec::with_capacity(20 + compressed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&written.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&compressed);
    out
}

fn read_capped(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .ok()?;
    (raw.len() as u64 <= max_bytes).then_some(raw)
}

fn decode(raw: &[u8]) -> Option<Vec<Found>> {
    const MAX_UNCOMPRESSED_LEN: u32 = 256 << 20;
    let mut r = Reader { raw, at: 0 };
    if r.take(8)? != MAGIC {
        return None;
    }
    if r.u32()? != VERSION {
        return None;
    }
    r.u64()?;
    // The uncompressed body length is recorded so corrupt or forged payloads
    // fail before huge allocations.
    let uncompressed_len = r.u32()?;
    if uncompressed_len > MAX_UNCOMPRESSED_LEN {
        return None;
    }
    let compressed = r.take_to_end();
    let body = rgx_core::compress::lz4::decompress_size_prepended(compressed).ok()?;
    if body.len() != uncompressed_len as usize {
        return None;
    }

    let mut br = Reader { raw: &body, at: 0 };
    let count = br.u32()?;
    // Each Found takes at least 3 * 4 = 12 bytes for its length prefixes.
    if (count as usize) > body.len().saturating_sub(4) / 12 {
        return None;
    }
    let mut founds = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let n = br.u32()? as usize;
        let path = String::from_utf8(br.take(n)?.to_vec()).ok()?;
        let n = br.u32()? as usize;
        let via = String::from_utf8(br.take(n)?.to_vec()).ok()?;
        let n = br.u32()? as usize;
        let bytes = br.take(n)?.to_vec();
        founds.push(Found {
            path,
            bytes,
            via: intern(&via),
        });
    }
    (br.at == br.raw.len()).then_some(founds)
}

struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.raw.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn take_to_end(&mut self) -> &'a [u8] {
        let s = &self.raw[self.at..];
        self.at = self.raw.len();
        s
    }
}

/// Intern an adapter name into `&'static str`, looking up [`MEMOISABLE`] before leaking unknowns.
fn intern(name: &str) -> &'static str {
    if name == "raw" {
        return "raw";
    }
    for &(known, _) in MEMOISABLE {
        if name == known {
            return known;
        }
    }
    static EXTRA: std::sync::OnceLock<Mutex<Vec<&'static str>>> = std::sync::OnceLock::new();
    let mut extras = EXTRA
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = extras.iter().find(|&&s| s == name) {
        return existing;
    }
    if extras.len() >= 256 {
        return "unknown";
    }
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    extras.push(leaked);
    leaked
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Convert `unit_path` to a path relative to `file_path` (`""` for the file itself, `"!member"` for archive members).
pub fn relative_of(unit_path: &str, file_path: &str) -> Option<String> {
    if unit_path == file_path {
        return Some(String::new());
    }
    let rest = unit_path.strip_prefix(file_path)?;
    let member = rest.strip_prefix('!')?;
    Some(format!("!{member}"))
}

/// Re-prefix a stored relative unit path (`""` or `"!member"`) onto `file_path`.
pub fn restamp(unit_path: &str, file_path: &str) -> String {
    if unit_path.is_empty() {
        return file_path.to_string();
    }
    if unit_path.len() > file_path.len()
        && unit_path.as_bytes().starts_with(file_path.as_bytes())
        && unit_path.as_bytes()[file_path.len()] == b'!'
    {
        return unit_path.to_string();
    }
    match unit_path.strip_prefix('!') {
        Some(member) => format!("{file_path}!{member}"),
        None => unit_path.to_string(),
    }
}

pub fn content_hash(data: &[u8]) -> [u8; 32] {
    let mut h = rgx_core::sha256::Sha256::new();
    h.update(data);
    h.finalize()
}

fn encode_alias(content_key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + content_key.len());
    out.extend_from_slice(ALIAS_MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&now_secs().to_le_bytes());
    out.extend_from_slice(&(content_key.len() as u32).to_le_bytes());
    out.extend_from_slice(content_key.as_bytes());
    out
}

fn decode_alias(raw: &[u8]) -> Option<String> {
    let mut r = Reader { raw, at: 0 };
    if r.take(8)? != ALIAS_MAGIC {
        return None;
    }
    if r.u32()? != VERSION {
        return None;
    }
    r.u64()?;
    let n = r.u32()? as usize;
    let key = std::str::from_utf8(r.take(n)?).ok()?;
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(key.to_string())
}

fn stamp_of(path: &Path) -> Option<u64> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let mut hdr = [0u8; 20];
    f.read_exact(&mut hdr).ok()?;
    let mut r = Reader { raw: &hdr, at: 0 };
    let magic = r.take(8)?;
    if magic != MAGIC && magic != ALIAS_MAGIC {
        return None;
    }
    if r.u32()? != VERSION {
        return None;
    }
    r.u64()
}

fn entries(dir: &Path, out: &mut Vec<PathBuf>, acc: &mut u64) {
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    for e in read.flatten() {
        let path = e.path();
        let Ok(meta) = e.metadata() else { continue };
        if meta.is_dir() {
            entries(&path, out, acc);
        } else {
            *acc += meta.len();
            out.push(path);
        }
    }
}

/// Removes every entry, returning `(entries removed, bytes freed)`.
pub fn clear(dir: &Path) -> Result<(usize, u64)> {
    let mut files = Vec::new();
    let mut bytes = 0;
    entries(dir, &mut files, &mut bytes);
    let mut removed = 0usize;
    for f in &files {
        if std::fs::remove_file(f).is_ok() {
            removed += 1;
        }
    }
    {
        let sub = "tmp";
        let _ = std::fs::remove_dir_all(dir.join(sub));
    }
    let _ = std::fs::create_dir_all(dir.join("tmp"));
    Ok((removed, bytes))
}

/// Drops entries older than `max_age`, then the oldest until what is left
/// fits `max_bytes`. A file with no readable stamp — a temporary from a
/// killed run, an entry from a build that cannot parse it — is aged by its
/// own mtime, so a write in flight is never mistaken for an old one.
pub fn prune(dir: &Path, max_age: Duration, max_bytes: u64) -> Result<(usize, u64)> {
    let mut files = Vec::new();
    entries(dir, &mut files, &mut 0);
    let cutoff = now_secs().saturating_sub(max_age.as_secs());

    let mut survivors: Vec<(u64, u64, PathBuf)> = Vec::new();
    let mut removed = 0usize;
    let mut freed = 0u64;
    for path in files {
        let meta = std::fs::metadata(&path).ok();
        let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let written = stamp_of(&path)
            .or_else(|| {
                meta.and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
            })
            .unwrap_or(0);
        if written < cutoff {
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
                freed += len;
            }
            continue;
        }
        survivors.push((written, len, path));
    }
    survivors.sort_by_key(|(written, _, _)| *written);
    let mut live: u64 = survivors.iter().map(|(_, len, _)| *len).sum();
    for (_, len, path) in survivors {
        if live <= max_bytes {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            live -= len;
            removed += 1;
            freed += len;
        }
    }
    Ok((removed, freed))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &[(&str, u32)] = &[("zip", 1), ("office", 3)];

    fn stamp(secs: u64) -> Option<SystemTime> {
        Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000 + secs))
    }

    fn key(path: &str, size: u64, mtime_secs: u64, chain: &[(&str, u32)], ctx: &Ctx) -> String {
        memo(path, size, mtime_secs, chain, ctx, 1)
            .derive()
            .expect("a build stamp is present")
    }

    /// The memo key for a file, with the policy in force.
    fn memo<'a>(
        path: &'a str,
        size: u64,
        mtime_secs: u64,
        chain: &'a [(&'a str, u32)],
        ctx: &'a Ctx,
        policy: u8,
    ) -> Key<'a> {
        Key {
            path,
            size,
            mtime: stamp(mtime_secs),
            chain,
            ctx,
            build: Some(BuildStamp {
                len: 900,
                mtime_nanos: 42,
            }),
            policy,
        }
    }

    /// The content key for a file with the given bytes.
    fn content_key(path: &str, chain: &[(&str, u32)], ctx: &Ctx, bytes: &[u8]) -> String {
        memo(path, bytes.len() as u64, 5, chain, ctx, 1)
            .derive_content(&content_hash(bytes))
            .expect("a build stamp is present")
    }

    #[test]
    fn identical_inputs_give_the_same_key() {
        let ctx = Ctx::default();
        assert_eq!(
            key("a.zip", 10, 5, CHAIN, &ctx),
            key("a.zip", 10, 5, CHAIN, &ctx)
        );
    }

    #[test]
    fn a_touch_misses() {
        let ctx = Ctx::default();
        assert_ne!(
            key("a.zip", 10, 5, CHAIN, &ctx),
            key("a.zip", 10, 6, CHAIN, &ctx)
        );
    }

    #[test]
    fn a_size_change_misses() {
        let ctx = Ctx::default();
        assert_ne!(
            key("a.zip", 10, 5, CHAIN, &ctx),
            key("a.zip", 11, 5, CHAIN, &ctx)
        );
    }

    #[test]
    fn a_path_change_misses() {
        let ctx = Ctx::default();
        assert_ne!(
            key("a.zip", 10, 5, CHAIN, &ctx),
            key("b.zip", 10, 5, CHAIN, &ctx)
        );
        // the path is a length-prefixed field, so moving text across the
        // boundary cannot produce the same preimage
        assert_ne!(
            key("a.zip\nsize", 10, 5, CHAIN, &ctx),
            key("a.zip", 10, 5, CHAIN, &ctx)
        );
    }

    #[test]
    fn the_content_key_ignores_the_path() {
        let ctx = Ctx::default();
        let bytes = b"the same bytes";
        assert_eq!(
            content_key("a/pack.zip", CHAIN, &ctx, bytes),
            content_key("b/pack.zip", CHAIN, &ctx, bytes)
        );
    }

    #[test]
    fn the_content_key_carries_the_name() {
        let ctx = Ctx::default();
        let bytes = b"the same bytes";
        assert_ne!(
            content_key("a/pack.zip", CHAIN, &ctx, bytes),
            content_key("a/pack.txt", CHAIN, &ctx, bytes)
        );
    }

    #[test]
    fn the_content_key_carries_the_bytes() {
        let ctx = Ctx::default();
        assert_ne!(
            content_key("a/pack.zip", CHAIN, &ctx, b"one"),
            content_key("a/pack.zip", CHAIN, &ctx, b"two")
        );
    }

    #[test]
    fn a_policy_change_misses() {
        let ctx = Ctx::default();
        let source = memo("a.zip", 10, 5, CHAIN, &ctx, 1)
            .derive()
            .expect("a build stamp is present");
        let render = memo("a.zip", 10, 5, CHAIN, &ctx, 2)
            .derive()
            .expect("a build stamp is present");
        assert_ne!(source, render);
    }

    #[test]
    fn a_relative_path_round_trips() {
        assert_eq!(relative_of("/x/y/a.zip", "/x/y/a.zip").as_deref(), Some(""));
        assert_eq!(
            relative_of("/x/y/a.zip!inner/m.txt", "/x/y/a.zip").as_deref(),
            Some("!inner/m.txt")
        );
        assert_eq!(relative_of("/x/y/other.zip", "/x/y/a.zip"), None);
        assert_eq!(
            relative_of("/x/y/a.zippy", "/x/y/a.zip"),
            None,
            "a path that merely starts with the file's path is not under it"
        );
        assert_eq!(restamp("", "/x/y/a.zip"), "/x/y/a.zip");
        assert_eq!(
            restamp("!inner/m.txt", "/x/y/a.zip"),
            "/x/y/a.zip!inner/m.txt"
        );
    }

    #[test]
    fn a_fresh_unit_is_not_stamped_twice() {
        assert_eq!(
            restamp("/x/y/a.zip!inner/m.txt", "/x/y/a.zip"),
            "/x/y/a.zip!inner/m.txt"
        );
        assert_eq!(restamp("/x/y/a.zip", "/x/y/a.zip"), "/x/y/a.zip");
        // A file whose own name carries the `!` the separator reserves.
        assert_eq!(restamp("!x.zip!m.txt", "!x.zip"), "!x.zip!m.txt");
        assert_eq!(restamp("!m.txt", "!x.zip"), "!x.zip!m.txt");
    }

    #[test]
    fn an_adapter_version_bump_misses() {
        let ctx = Ctx::default();
        let bumped: &[(&str, u32)] = &[("zip", 1), ("office", 4)];
        assert_ne!(
            key("a.zip", 10, 5, CHAIN, &ctx),
            key("a.zip", 10, 5, bumped, &ctx)
        );
    }

    #[test]
    fn an_added_or_reordered_adapter_misses() {
        let ctx = Ctx::default();
        let longer: &[(&str, u32)] = &[("zip", 1), ("office", 3), ("inspect", 1)];
        let swapped: &[(&str, u32)] = &[("office", 3), ("zip", 1)];
        let base = key("a.zip", 10, 5, CHAIN, &ctx);
        assert_ne!(base, key("a.zip", 10, 5, longer, &ctx));
        assert_ne!(base, key("a.zip", 10, 5, swapped, &ctx));
    }

    #[test]
    fn every_extraction_flag_misses() {
        let base = Ctx::default();
        let b = key("a.zip", 10, 5, CHAIN, &base);
        for ctx in [
            Ctx {
                max_depth: 1,
                ..Ctx::default()
            },
            Ctx {
                max_members: 8,
                ..Ctx::default()
            },
            Ctx {
                max_file_size: 42,
                ..Ctx::default()
            },
        ] {
            assert_ne!(b, key("a.zip", 10, 5, CHAIN, &ctx));
        }
    }

    #[test]
    fn a_new_build_misses() {
        let ctx = Ctx::default();
        let mut k = Key {
            path: "a.zip",
            size: 10,
            mtime: stamp(5),
            chain: CHAIN,
            ctx: &ctx,
            build: Some(BuildStamp {
                len: 900,
                mtime_nanos: 42,
            }),
            policy: 1,
        };
        let first = k.derive().unwrap();
        k.build = Some(BuildStamp {
            len: 901,
            mtime_nanos: 42,
        });
        assert_ne!(first, k.derive().unwrap());
        k.build = Some(BuildStamp {
            len: 900,
            mtime_nanos: 43,
        });
        assert_ne!(first, k.derive().unwrap());
        k.build = None;
        assert!(k.derive().is_none(), "no build identity, no key, no cache");
    }

    #[test]
    fn an_unmemoisable_adapter_stops_the_chain() {
        // soffice and the OCR reader consult a binary and a model file; the
        // key cannot see either change, so they are never memoised
        assert_eq!(None, version_of("soffice"));
        assert_eq!(None, version_of("ocr"));
        assert_eq!(None, version_of("ocrs"));
        assert!(version_of("zip").is_some());
        assert!(version_of("pdf").is_some());
    }

    #[test]
    fn entries_round_trip() {
        let founds = vec![
            Found {
                path: "a.zip!inner.txt".into(),
                bytes: b"one\ntwo\n".to_vec(),
                via: "zip",
            },
            Found {
                path: "b.pdf".into(),
                bytes: vec![0u8, 1, 2, 255],
                via: "pdf",
            },
        ];
        let back = decode(&encode(&founds)).expect("round trip");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].path, "a.zip!inner.txt");
        assert_eq!(back[0].bytes, b"one\ntwo\n".to_vec());
        assert_eq!(back[0].via, "zip");
        assert_eq!(back[1].bytes, vec![0u8, 1, 2, 255]);
    }

    #[test]
    fn a_damaged_entry_is_a_miss_not_a_wrong_answer() {
        let raw = encode(&[Found {
            path: "a".into(),
            bytes: b"payload".to_vec(),
            via: "zip",
        }]);
        for cut in [0, 4, 12, 20, raw.len() - 1] {
            assert!(decode(&raw[..cut]).is_none(), "truncated at {cut}");
        }
        assert!(decode(&[b'X'; 64]).is_none(), "not an entry at all");
        let mut retagged = raw.clone();
        retagged[0] = b'Z';
        assert!(
            decode(&retagged).is_none(),
            "a different tag is not this format"
        );
        let mut bumped = raw;
        bumped[8] = 9; // a format version this build does not know
        assert!(
            decode(&bumped).is_none(),
            "an unknown format version is not read"
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rgx-cache-test-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        // a directory left by a run that panicked would otherwise answer
        // this one's assertions
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Deterministic incompressible byte stream for testing on-disk eviction caps.
    fn pseudo_random_bytes(n: usize) -> Vec<u8> {
        let mut state: u32 = 0x9e37_79b9;
        (0..n)
            .map(|i| {
                state ^= (i as u32).wrapping_mul(0x85eb_ca6b);
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    fn store(dir: &Path, key: &str, founds: &[Found]) {
        let c = Cache::open(dir.to_path_buf());
        c.write(&c.content_path(key), &encode(founds)).unwrap();
    }

    fn present(dir: &Path) -> usize {
        let mut files = Vec::new();
        entries(dir, &mut files, &mut 0);
        files.len()
    }

    #[test]
    fn a_write_leaves_no_temporary_behind() {
        let dir = temp_dir("write");
        let founds = vec![Found {
            path: "a".into(),
            bytes: b"x".to_vec(),
            via: "zip",
        }];
        store(&dir, &"a".repeat(64), &founds);
        assert!(dir.join("tmp").read_dir().unwrap().next().is_none());
        // and a second write of the same key is a no-op, not a duplicate
        store(&dir, &"a".repeat(64), &founds);
        assert_eq!(1, present(&dir));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn prune_keeps_fresh_entries_and_drops_old_ones() {
        let dir = temp_dir("age");
        let founds = vec![Found {
            path: "a".into(),
            bytes: vec![b'x'; 512],
            via: "zip",
        }];
        let day = 86_400u64;
        for (i, age) in [(0, 0), (1, 5), (2, 90)] {
            let path = dir.join(format!("{i:02}")).join("e.ext");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, encode_at(&founds, now_secs() - age * day, None)).unwrap();
        }
        let (removed, freed) = prune(&dir, Duration::from_secs(30 * day), MAX_BYTES).unwrap();
        assert_eq!(1, removed, "only the 90-day-old entry goes");
        assert!(freed > 0);
        assert_eq!(2, present(&dir));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn prune_drops_the_oldest_first_when_over_budget() {
        let dir = temp_dir("budget");
        let founds = vec![Found {
            path: "a".into(),
            bytes: vec![b'x'; 1024],
            via: "zip",
        }];
        let mut entry_size = 0;
        let t0 = now_secs();
        // the four entries are an hour apart, oldest first
        for (i, age) in [(0, 600u64), (1, 540), (2, 480), (3, 420)] {
            let path = dir.join(format!("{i:02}")).join("e.ext");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, encode_at(&founds, t0 - age, None)).unwrap();
            entry_size = std::fs::metadata(&path).unwrap().len();
        }
        let (removed, _) = prune(&dir, Duration::from_secs(86_400), entry_size * 2).unwrap();
        assert_eq!(2, removed, "the two oldest go to fit the budget");
        let mut files = Vec::new();
        entries(&dir, &mut files, &mut 0);
        let mut left: Vec<_> = files.iter().map(|p| stamp_of(p).unwrap()).collect();
        left.sort_unstable();
        let mut expected = vec![t0 - 480, t0 - 420];
        expected.sort_unstable();
        assert_eq!(expected, left, "the newest survive");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_live_temporary_is_not_mistaken_for_an_old_entry() {
        let dir = temp_dir("temp");
        let path = dir.join("tmp").join("half-written");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // a temporary never gets the header, so its age is its mtime: now
        std::fs::write(&path, b"half").unwrap();
        let (removed, _) = prune(&dir, Duration::from_secs(86_400), MAX_BYTES).unwrap();
        assert_eq!(0, removed);
        assert!(path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_put_evicts_the_oldest_when_it_would_overshoot_the_cap() {
        let dir = temp_dir("evict");
        // Random bytes do not compress (LZ4 falls back to roughly
        // input-size + overhead), so the on-disk footprint of each
        // entry matches the uncompressed size plus a few bytes. A cap
        // sized just under two entries forces the second to evict the
        // first. Plain `vec![b'x'; 64]` collapses to ~20 bytes under
        // LZ4 and would defeat this test.
        let founds = vec![Found {
            path: "a".into(),
            bytes: pseudo_random_bytes(64),
            via: "zip",
        }];
        let cap = 110u64;
        let c = Cache::open(dir.clone()).with_max_bytes(cap);
        c.write(&c.content_path(&"k1".repeat(32)), &encode(&founds))
            .unwrap();
        let after_first = present(&dir);
        assert_eq!(1, after_first);
        // a second write would push the cache past `cap`
        c.write(&c.content_path(&"k2".repeat(32)), &encode(&founds))
            .unwrap();
        assert_eq!(
            1,
            present(&dir),
            "the oldest entry must be evicted to make room"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_put_under_the_cap_does_not_evict() {
        let dir = temp_dir("noevict");
        let founds = vec![Found {
            path: "a".into(),
            bytes: vec![b'x'; 32],
            via: "zip",
        }];
        let cap = 8 * 1024u64;
        let c = Cache::open(dir.clone()).with_max_bytes(cap);
        for i in 0..4 {
            c.write(
                &c.content_path(&format!("k{i}").repeat(32)),
                &encode(&founds),
            )
            .unwrap();
        }
        assert_eq!(4, present(&dir));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clear_empties_the_directory() {
        let dir = temp_dir("clear");
        // Random bytes: LZ4 can't shrink them, so the freed total is
        // strictly the sum of the file sizes. A highly-compressible
        // payload (e.g. `vec![b'x'; 64]`) compresses to ~20 bytes under
        // LZ4 and would not satisfy a `>= 3 * 64` assertion.
        let founds = vec![Found {
            path: "a".into(),
            bytes: pseudo_random_bytes(64),
            via: "zip",
        }];
        for i in 0..3 {
            store(&dir, &format!("{i}").repeat(64), &founds);
        }
        let (removed, freed) = clear(&dir).unwrap();
        assert_eq!(3, removed);
        assert!(freed >= 3 * 64);
        assert_eq!(0, present(&dir));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_compressible_payload_round_trips_and_shrinks_on_disk() {
        let dir = temp_dir("compress");
        // A body of repeated text compresses ~10x under LZ4. The cache
        // file on disk should therefore be much smaller than the
        // uncompressed equivalent, and decoding must return the same
        // bytes that were stored.
        let big = vec![b'a'; 16 * 1024];
        let founds = vec![Found {
            path: "doc.txt".into(),
            bytes: big.clone(),
            via: "pdf",
        }];
        let key = "k".repeat(64);
        let c = Cache::open(dir.clone());
        c.write(&c.content_path(&key), &encode(&founds)).unwrap();
        let on_disk = std::fs::metadata(c.content_path(&key)).unwrap().len();
        assert!(
            on_disk < (big.len() as u64) / 4,
            "expected LZ4 to shrink a 16 KiB body to < 4 KiB, got {on_disk}"
        );
        let got = c.content(&key).expect("round-trip read should hit");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path, "doc.txt");
        assert_eq!(got[0].bytes, big);
        assert_eq!(got[0].via, "pdf");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_reader_never_sees_a_half_written_entry() {
        let dir = temp_dir("atomic");
        let key = "d".repeat(64);
        // large enough that the write is a sequence of syscalls a reader can
        // land inside
        let founds: Vec<Found> = (0..4)
            .map(|i| Found {
                path: format!("big{i}"),
                bytes: vec![b'x'; 8 << 20],
                via: "zip",
            })
            .collect();
        let whole = encode(&founds).len();
        let writer = std::thread::spawn({
            let dir = dir.clone();
            let key = key.clone();
            move || {
                let c = Cache::open(dir);
                c.write(&c.content_path(&key), &encode(&founds)).unwrap();
            }
        });
        let mut shortest = usize::MAX;
        while !writer.is_finished() {
            if let Ok(meta) = std::fs::metadata(Cache::open(dir.clone()).content_path(&key)) {
                shortest = shortest.min(meta.len() as usize);
            }
            std::thread::yield_now();
        }
        writer.join().unwrap();
        assert_eq!(
            whole,
            std::fs::metadata(Cache::open(dir.clone()).content_path(&key))
                .unwrap()
                .len() as usize
        );
        assert!(
            shortest == usize::MAX || shortest == whole,
            "a reader saw a partial entry"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_hit_returns_exactly_what_was_stored() {
        let dir = temp_dir("hit");
        let key = "b".repeat(64);
        let founds = vec![Found {
            path: "a.zip!m.txt".into(),
            bytes: b"needle here\n".to_vec(),
            via: "zip",
        }];
        store(&dir, &key, &founds);
        let c = Cache::open(dir);
        let back = c.content(&key).expect("stored entry is readable");
        assert_eq!(back[0].path, "a.zip!m.txt");
        assert_eq!(back[0].bytes, b"needle here\n".to_vec());
        assert_eq!(back[0].via, "zip");
        assert!(c.content(&"c".repeat(64)).is_none(), "an absent key misses");
        std::fs::remove_dir_all(&c.dir).ok();
    }

    /// An alias points at a content entry, and an alias that points at
    /// nothing is a miss rather than a pointer to nowhere.
    #[test]
    fn an_alias_round_trips_and_a_damaged_one_misses() {
        let dir = temp_dir("alias");
        let c = Cache::open(dir);
        let key = "e".repeat(64);
        let content = "f".repeat(64);
        assert!(c.alias(&key).is_none(), "an absent alias misses");
        c.put_alias(&key, &content);
        assert_eq!(c.alias(&key).as_deref(), Some(content.as_str()));
        // a damaged alias is a miss, not a wrong answer
        std::fs::write(c.alias_path(&key), b"not an alias").unwrap();
        assert!(c.alias(&key).is_none());
        std::fs::remove_dir_all(&c.dir).ok();
    }

    #[test]
    fn prune_expires_corrupt_entries_using_seconds_not_nanoseconds() {
        let dir = temp_dir("prune_secs");
        let stale_tmp = dir.join("tmp").join("stale.tmp");
        std::fs::create_dir_all(stale_tmp.parent().unwrap()).unwrap();
        std::fs::write(&stale_tmp, b"partial").unwrap();

        let valid = dir.join("ab").join("valid_entry");
        std::fs::create_dir_all(valid.parent().unwrap()).unwrap();
        let founds = vec![Found {
            path: "a.txt".into(),
            bytes: b"hello\n".to_vec(),
            via: "pdf",
        }];
        let payload = encode_at(&founds, now_secs(), None);
        std::fs::write(&valid, &payload).unwrap();

        // Keep only enough room for `valid`, so `stale.tmp` (which has no
        // header stamp and must be ordered by its mtime in seconds, not ~1e18
        // nanoseconds) must be evicted when over max_bytes.
        let (removed, _) = prune(&dir, Duration::from_secs(3600), payload.len() as u64).unwrap();
        assert!(removed >= 1);
        assert!(
            !stale_tmp.exists() || !valid.exists(),
            "budget must evict at least one entry when over max_bytes"
        );
        // Set `valid` written timestamp 10s ahead of `stale_tmp`'s mtime so
        // `stale_tmp` is strictly older in seconds and evicted first.
        std::fs::write(&stale_tmp, vec![b'x'; 64]).unwrap();
        let newer_payload = encode_at(&founds, now_secs() + 60, None);
        std::fs::write(&valid, &newer_payload).unwrap();
        let (removed2, _) =
            prune(&dir, Duration::from_secs(3600), newer_payload.len() as u64).unwrap();
        assert_eq!(removed2, 1);
        assert!(
            !stale_tmp.exists(),
            "corrupt/tmp entry must be evicted first"
        );
        assert!(valid.exists(), "newer valid entry must survive");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn decode_rejects_forged_entry_count_without_oom() {
        let mut body = Vec::new();
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        body.extend_from_slice(&[0u8; 16]);
        let compressed = rgx_core::compress::lz4::compress_prepend_size(&body);
        let mut raw = Vec::new();
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&VERSION.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&(body.len() as u32).to_le_bytes());
        raw.extend_from_slice(&compressed);
        assert!(decode(&raw).is_none());
    }
}
