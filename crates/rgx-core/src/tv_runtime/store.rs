// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded LRU pool of `mmap`ped `.tvp` packs and parsed manifest snapshots for
//! multi-query processes, invalidated automatically on `manifest.tvm` / sidecar changes.

use alloc::string::String;
use alloc::vec::Vec;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::UNIX_EPOCH;

use crate::memmap2::Mmap;

use super::format::{Manifest, PackHeader};
use super::subsig::{SUBSIG_FILENAME, SubsigView};

/// Default maximum mapped payload (4 GiB).
pub const DEFAULT_MAX_MAPPED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Configuration bounds for a [`MappedStore`].
#[derive(Debug, Clone)]
pub struct PoolLimits {
    /// Hard ceiling on total mapped payload bytes kept alive.
    pub max_mapped_bytes: u64,
    /// When false, disables pack `mmap` caching.
    pub use_mmap: bool,
    /// Whether cached active-file indices include binary records.
    pub search_binary: bool,
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            max_mapped_bytes: DEFAULT_MAX_MAPPED_BYTES,
            use_mmap: true,
            search_binary: false,
        }
    }
}

/// Freshness fingerprint for `manifest.tvm` and its sidecars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ManifestKey {
    pub mtime_nanos: u64,
    pub len: u64,
}

/// Immutable store view holding a parsed manifest, pack mappings, and pre-filtered file indices.
pub struct StoreSnapshot {
    pub manifest: Arc<Manifest>,
    /// Optional generation-pinned `subsig.tvs` view (`None` when absent or while `hot_tail.tvl` is active).
    pub subsig: Option<Arc<SubsigView>>,
    /// Mapped packs indexed by `pack_id` (`None` if excluded by `max_mapped_bytes`).
    pub packs: Arc<Vec<Option<Arc<Mmap>>>>,
    pub active: Arc<Vec<u32>>,
    pub empty: Arc<Vec<u32>>,
    pub mapped_bytes: u64,
    /// True when every pack listed in `manifest` is mapped in `packs`.
    pub complete: bool,
    pub key: ManifestKey,
    used: Arc<Mutex<Vec<u64>>>,
    clock: Arc<AtomicU64>,
}

impl StoreSnapshot {
    /// Updates LRU timestamps for all currently mapped packs.
    pub fn touch(&self) {
        let now = self.clock.fetch_add(1, Ordering::Relaxed);
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        for (i, p) in self.packs.iter().enumerate() {
            if p.is_some() {
                used[i] = now;
            }
        }
    }

    /// The packs the pool is not holding, by id.
    pub fn cold_packs(&self) -> Vec<u32> {
        self.packs
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_none())
            .map(|(i, _)| i as u32)
            .collect()
    }
}

/// Cache hit/miss and refresh telemetry for [`MappedStore`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PoolCounters {
    pub manifest_hits: u64,
    pub manifest_misses: u64,
    pub map_hits: u64,
    pub map_misses: u64,
    pub refreshes: u64,
    pub unmapped: u64,
    pub unmapped_bytes: u64,
}

/// Current state and counters of a [`MappedStore`].
#[derive(Debug, Clone)]
pub struct PoolStats {
    pub generation: u64,
    pub mapped_packs: usize,
    pub total_packs: usize,
    pub mapped_bytes: u64,
    pub max_mapped_bytes: u64,
    pub complete: bool,
    pub warm: bool,
    pub active_files: usize,
    pub empty_files: usize,
    pub counters: PoolCounters,
}

/// Reusable pool of pack memory mappings and parsed manifest snapshots for one store directory.
pub struct MappedStore {
    dir: PathBuf,
    limits: PoolLimits,
    snap: RwLock<Option<Arc<StoreSnapshot>>>,
    names: RwLock<Arc<Vec<String>>>,
    clock: Arc<AtomicU64>,
    counters: Mutex<PoolCounters>,
}

impl MappedStore {
    /// Creates an uninitialized pool handle without performing disk I/O.
    pub fn open(dir: &Path, limits: PoolLimits) -> io::Result<Self> {
        Ok(Self {
            dir: dir.to_path_buf(),
            limits,
            snap: RwLock::new(None),
            names: RwLock::new(Arc::new(Vec::new())),
            clock: Arc::new(AtomicU64::new(0)),
            counters: Mutex::new(PoolCounters::default()),
        })
    }

    pub fn limits(&self) -> &PoolLimits {
        &self.limits
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn enabled(&self) -> bool {
        self.limits.use_mmap
    }

    /// Loads the manifest and maps packs up to `max_mapped_bytes`.
    pub fn warm(&self) -> io::Result<Arc<StoreSnapshot>> {
        self.refresh(None)
    }

    /// Returns the cached [`StoreSnapshot`] if `manifest.tvm` and sidecars are unchanged, or refreshes it.
    pub fn snapshot(&self) -> io::Result<Arc<StoreSnapshot>> {
        let key = self.manifest_key()?;
        {
            let guard = self.snap.read().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = guard.as_ref()
                && s.key == key
            {
                s.touch();
                self.counters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .manifest_hits += 1;
                return Ok(Arc::clone(s));
            }
        }
        self.refresh(Some(key))
    }

    pub fn stats(&self) -> PoolStats {
        let counters = *self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let guard = self.snap.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => PoolStats {
                generation: s.manifest.generation,
                mapped_packs: s.packs.iter().filter(|p| p.is_some()).count(),
                total_packs: s.manifest.packs.len(),
                mapped_bytes: s.mapped_bytes,
                max_mapped_bytes: self.limits.max_mapped_bytes,
                complete: s.complete,
                warm: true,
                active_files: s.active.len(),
                empty_files: s.empty.len(),
                counters,
            },
            None => PoolStats {
                generation: 0,
                mapped_packs: 0,
                total_packs: 0,
                mapped_bytes: 0,
                max_mapped_bytes: self.limits.max_mapped_bytes,
                complete: false,
                warm: false,
                active_files: 0,
                empty_files: 0,
                counters,
            },
        }
    }

    /// Computes a collision-resistant freshness key over `dir/manifest.tvm`
    /// (including its embedded generation and trailing CRC32), `hot_tail.tvl`,
    /// and `subsig.tvs`.
    pub fn key_for_dir(dir: &Path) -> io::Result<ManifestKey> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let mut f = File::open(dir.join("manifest.tvm"))?;
        let md = f.metadata()?;
        let mut mtime_nanos = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut len = md.len();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            mtime_nanos ^= md.ino().rotate_left(23) ^ (md.ctime_nsec() as u64).rotate_left(11);
            len ^= md.dev().rotate_left(19);
        }
        if md.len() >= 28 {
            let mut head_buf = [0u8; 20];
            let mut crc_buf = [0u8; 4];
            if f.read_exact(&mut head_buf).is_ok()
                && f.seek(SeekFrom::End(-4)).is_ok()
                && f.read_exact(&mut crc_buf).is_ok()
            {
                let generation = u64::from_le_bytes(head_buf[12..20].try_into().unwrap());
                let expected_crc = u32::from_le_bytes(crc_buf);
                mtime_nanos ^= generation.rotate_left(31) ^ u64::from(expected_crc).rotate_left(41);
                len ^= u64::from(expected_crc).rotate_left(13);
            }
        }
        if let Ok(ht) = std::fs::metadata(dir.join(super::format::HOT_TAIL_FILENAME)) {
            let ht_mtime = ht
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            mtime_nanos ^= ht_mtime.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
            len ^= ht.len().rotate_left(7);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                mtime_nanos ^= ht.ino().rotate_left(29);
            }
        }
        if let Ok(ss) = std::fs::metadata(dir.join(SUBSIG_FILENAME)) {
            let ss_mtime = ss
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            mtime_nanos ^= ss_mtime.rotate_left(37) ^ 0x517c_c1b7_2722_0a95;
            len ^= ss.len().rotate_left(15);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                mtime_nanos ^= ss.ino().rotate_left(43);
            }
        }
        Ok(ManifestKey { mtime_nanos, len })
    }

    fn manifest_key(&self) -> io::Result<ManifestKey> {
        Self::key_for_dir(&self.dir)
    }

    fn refresh(&self, want_key: Option<ManifestKey>) -> io::Result<Arc<StoreSnapshot>> {
        let key = match want_key {
            Some(k) => k,
            None => self.manifest_key()?,
        };

        let (old_packs, old_used, old_names) = {
            let guard = self.snap.read().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(s) => (
                    Arc::clone(&s.packs),
                    s.used.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                    Arc::clone(&self.names.read().unwrap_or_else(|e| e.into_inner())),
                ),
                None => (Arc::new(Vec::new()), Vec::new(), Arc::new(Vec::new())),
            }
        };

        // Reuse immutable pack mappings whose filename and payload length still match.
        let mut prior: HashMap<&str, (u32, u64)> = HashMap::new();
        for (id, m) in old_packs.iter().enumerate() {
            if let Some(m) = m
                && let Some(name) = old_names.get(id)
            {
                let payload = m.len().saturating_sub(PackHeader::SIZE) as u64;
                prior.insert(name.as_str(), (id as u32, payload));
            }
        }

        let manifest = Arc::new(super::format::load_manifest(&self.dir)?);

        const MAX_PACK_SLOTS: usize = 1 << 20;
        let max_id = manifest.packs.iter().map(|p| p.pack_id).max().unwrap_or(0);
        let slots = (max_id as usize)
            .checked_add(1)
            .filter(|&n| n <= MAX_PACK_SLOTS)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "manifest pack_id exceeds slot limit",
                )
            })?;
        let mut packs: Vec<Option<Arc<Mmap>>> = vec![None; slots];
        let mut used: Vec<u64> = vec![0; slots];
        let mut names: Vec<String> = vec![String::new(); slots];

        let mut order: Vec<u32> = (0..slots as u32).collect();
        order.sort_by_key(|&i| {
            (
                core::cmp::Reverse(old_used.get(i as usize).copied().unwrap_or(0)),
                i,
            )
        });

        let mut mapped_bytes: u64 = 0;
        let mut hits = 0u64;
        let mut misses = 0u64;
        for id in order {
            let Some(rec) = manifest.packs.iter().find(|p| p.pack_id == id) else {
                continue;
            };
            names[id as usize] = rec.filename.clone();
            if !self.limits.use_mmap {
                continue;
            }
            if mapped_bytes + rec.content_len > self.limits.max_mapped_bytes {
                continue;
            }
            if let Some(&(old_id, old_len)) = prior.get(rec.filename.as_str())
                && old_len == rec.content_len
                && let Some(m) = old_packs[old_id as usize].clone()
            {
                mapped_bytes += rec.content_len;
                packs[id as usize] = Some(m);
                used[id as usize] = u64::MAX;
                hits += 1;
                continue;
            }
            let path = self.dir.join(&rec.filename);
            let f = File::open(&path)?;
            let m = unsafe { Mmap::map(&f)? };
            mapped_bytes += rec.content_len;
            packs[id as usize] = Some(Arc::new(m));
            used[id as usize] = 0;
            misses += 1;
        }

        // Reused entries inherit the previous snapshot's tick so a generation
        // change does not reset the LRU order.
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        for (i, u) in used.iter_mut().enumerate() {
            if *u == u64::MAX {
                *u = old_used.get(i).copied().unwrap_or(tick);
            }
        }

        let mut active = Vec::new();
        let mut empty = Vec::new();
        for (i, f) in manifest.files.iter().enumerate() {
            if f.is_deleted {
                continue;
            }
            if !self.limits.search_binary && f.is_binary {
                continue;
            }
            if f.is_empty {
                empty.push(i as u32);
            } else {
                active.push(i as u32);
            }
        }

        let mapped: usize = packs.iter().filter(|p| p.is_some()).count();
        let complete = mapped == manifest.packs.len();

        let subsig = SubsigView::open_for_manifest(&self.dir, &manifest).map(Arc::new);

        let snap = Arc::new(StoreSnapshot {
            manifest: Arc::clone(&manifest),
            subsig,
            packs: Arc::new(packs),
            active: Arc::new(active),
            empty: Arc::new(empty),
            mapped_bytes,
            complete,
            key,
            used: Arc::new(Mutex::new(used)),
            clock: Arc::clone(&self.clock),
        });

        let previous = {
            let mut g = self.snap.write().unwrap_or_else(|e| e.into_inner());
            g.replace(Arc::clone(&snap))
        };
        {
            let mut g = self.names.write().unwrap_or_else(|e| e.into_inner());
            *g = Arc::new(names);
        }
        let (unmapped, unmapped_bytes) = match previous {
            Some(p) => {
                let n = p.packs.iter().flatten().count() as u64;
                let b: u64 = p.packs.iter().flatten().map(|m| m.len() as u64).sum();
                (n, b)
            }
            None => (0, 0),
        };

        let mut c = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.map_hits += hits;
        c.map_misses += misses;
        c.refreshes += 1;
        c.unmapped += unmapped;
        c.unmapped_bytes += unmapped_bytes;
        c.manifest_misses += 1;

        Ok(snap)
    }
}
