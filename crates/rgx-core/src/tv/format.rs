// SPDX-License-Identifier: AGPL-3.0-only

//! Binary codecs for `.tvp` aggregate packs and `manifest.tvm` catalogs.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::Error;
use crate::error::Result;

/// Magic bytes for pack files.
pub const PACK_MAGIC: &[u8; 8] = b"RGXTVP01";
/// Magic bytes for manifest file.
pub const MANIFEST_MAGIC: &[u8; 8] = b"RGXTVM01";
/// Format version of a pack.
pub const FORMAT_VERSION: u32 = 1;
/// Manifest format version (v5: whole-file `is_binary`, `extract_fp` header, and adapter n-gram rollups).
pub const MANIFEST_VERSION: u32 = 5;
/// Default target pack size (16 MiB).
pub const DEFAULT_PACK_SIZE: u64 = 16 * 1024 * 1024;

/// Pack header written at the start of each `.tvp` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub pack_id: u32,
    pub file_count: u32,
    pub content_len: u64,
    pub content_crc32: u32,
}

impl PackHeader {
    pub const SIZE: usize = 32;

    pub fn new(pack_id: u32, file_count: u32, content_len: u64, content_crc32: u32) -> Self {
        Self {
            magic: *PACK_MAGIC,
            version: FORMAT_VERSION,
            pack_id,
            file_count,
            content_len,
            content_crc32,
        }
    }

    /// Appends the 32-byte little-endian header to `buf`.
    pub fn extend(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.magic);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.pack_id.to_le_bytes());
        buf.extend_from_slice(&self.file_count.to_le_bytes());
        buf.extend_from_slice(&self.content_len.to_le_bytes());
        buf.extend_from_slice(&self.content_crc32.to_le_bytes());
    }

    /// Decodes the 32-byte pack header from the start of `b`.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < Self::SIZE {
            return Err(Error::msg("pack header truncated"));
        }
        let mut c = Cursor::new(b);
        let magic = c.magic()?;
        if &magic != PACK_MAGIC {
            return Err(Error::msg("invalid pack magic"));
        }
        let version = c.u32()?;
        if version != FORMAT_VERSION {
            return Err(Error::msg(format!(
                "unsupported pack version {version} (this build reads {FORMAT_VERSION})"
            )));
        }
        let pack_id = c.u32()?;
        let file_count = c.u32()?;
        let content_len = c.u64()?;
        let content_crc32 = c.u32()?;

        Ok(Self {
            magic,
            version,
            pack_id,
            file_count,
            content_len,
            content_crc32,
        })
    }
}

/// Metadata describing one pack inside the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackRecord {
    pub pack_id: u32,
    pub filename: String,
    pub file_count: u32,
    pub content_len: u64,
    pub content_crc32: u32,
}

/// Fixed-size file locator with deferred path decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileLoc {
    pub file_id: u64,
    pub pack_id: u32,
    pub offset: u64,
    pub length: u64,
    /// Byte offset of the UTF-8 path inside the manifest payload.
    pub path_at: u32,
    pub path_len: u32,
    /// 512-bit n-gram signature (all-zero = unknown; covers adapter output iff [`Self::SIG_COVERS_ADAPTER`] is set).
    pub ngram: [u64; 8],
    flags: u8,
}

impl FileLoc {
    /// Zero-byte file record.
    pub const FLAG_EMPTY: u8 = 1;
    /// Record tombstoned by a newer generation.
    pub const FLAG_DELETED: u8 = 2;
    /// Payload classified as binary (`encoding::is_binary`).
    pub const FLAG_BINARY: u8 = 4;
    /// `ngram` is the OR rollup over raw text and all adapter-extracted units under [`ManifestHead::extract_fp`].
    pub const SIG_COVERS_ADAPTER: u8 = 8;
    /// Payload holds pre-extracted adapter text (`length` is extracted length, so freshness checks use `mtime` only).
    pub const FLAG_PRE_EXTRACTED: u8 = 16;

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.flags & Self::FLAG_EMPTY != 0
    }
    #[inline]
    pub fn is_deleted(&self) -> bool {
        self.flags & Self::FLAG_DELETED != 0
    }
    #[inline]
    pub fn is_binary(&self) -> bool {
        self.flags & Self::FLAG_BINARY != 0
    }
    #[inline]
    pub fn sig_covers_adapter(&self) -> bool {
        self.flags & Self::SIG_COVERS_ADAPTER != 0
    }
    #[inline]
    pub fn is_pre_extracted(&self) -> bool {
        self.flags & Self::FLAG_PRE_EXTRACTED != 0
    }
}

/// Metadata describing one file inside the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub file_id: u64,
    pub rel_path: String,
    pub pack_id: u32,
    pub offset: u64,
    pub length: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub crc32: u32,
    pub is_empty: bool,
    pub is_deleted: bool,
    pub is_binary: bool,
    /// Whether the stored `ngram` is the adapter rollup; see
    /// [`FileLoc::SIG_COVERS_ADAPTER`].
    pub sig_covers_adapter: bool,
    /// Whether the stored payload is pre-extracted adapter text; see
    /// [`FileLoc::FLAG_PRE_EXTRACTED`].
    pub is_pre_extracted: bool,
    /// The file's 512-bit n-gram signature; see [`FileLoc::ngram`].
    pub ngram: [u64; 8],
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    (b[0] as u64)
        | ((b[1] as u64) << 8)
        | ((b[2] as u64) << 16)
        | ((b[3] as u64) << 24)
        | ((b[4] as u64) << 32)
        | ((b[5] as u64) << 40)
        | ((b[6] as u64) << 48)
        | ((b[7] as u64) << 56)
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | ((b[3] as u32) << 24)
}

/// Unparsed manifest buffer supporting lazy CRC verification and header/column projection.
pub struct RawManifest {
    bytes: Vec<u8>,
    payload_len: usize,
    expected_crc: u32,
    verify_crc: bool,
    verified: core::sync::atomic::AtomicBool,
}

/// Structure-of-Arrays column projection of [`FileLoc`] for cache-local
/// filtering and n-gram pruning (Venturi vertical layout).
#[derive(Debug, Clone)]
pub struct ManifestSoA {
    pub file_ids: Vec<u64>,
    pub pack_ids: Vec<u32>,
    pub offsets: Vec<u64>,
    pub lengths: Vec<u64>,
    pub path_at: Vec<u32>,
    pub path_len: Vec<u32>,
    pub ngrams: Vec<[u64; 8]>,
    pub flags: Vec<u8>,
}

impl ManifestSoA {
    pub fn len(&self) -> usize {
        self.flags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flags.is_empty()
    }

    /// Reconstructs the AoS [`FileLoc`] at `idx`.
    #[inline]
    pub fn loc(&self, idx: usize) -> FileLoc {
        FileLoc {
            file_id: self.file_ids[idx],
            pack_id: self.pack_ids[idx],
            offset: self.offsets[idx],
            length: self.lengths[idx],
            path_at: self.path_at[idx],
            path_len: self.path_len[idx],
            ngram: self.ngrams[idx],
            flags: self.flags[idx],
        }
    }

    /// Converts these column arrays into AoS [`FileLoc`] records.
    pub fn into_locs(self) -> Vec<FileLoc> {
        let n = self.flags.len();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(FileLoc {
                file_id: self.file_ids[i],
                pack_id: self.pack_ids[i],
                offset: self.offsets[i],
                length: self.lengths[i],
                path_at: self.path_at[i],
                path_len: self.path_len[i],
                ngram: self.ngrams[i],
                flags: self.flags[i],
            });
        }
        out
    }
}

/// Manifest header preceding file records (generation, fingerprints, root path, and pack table).
#[derive(Debug, Clone)]
pub struct ManifestHead {
    pub generation: u64,
    pub timestamp_secs: u64,
    /// Walk-filter fingerprint identifying which files belong to this store.
    pub corpus: u64,
    /// Adapter extraction context fingerprint (`0` = unstated; must match query's to prune [`FileLoc::SIG_COVERS_ADAPTER`] records).
    pub extract_fp: u64,
    pub root_path: String,
    pub packs: Vec<PackRecord>,
    /// Byte offset where file records begin.
    pub files_at: usize,
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, at: 0 }
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = match self.at.checked_add(n) {
            Some(e) if e <= self.buf.len() => e,
            _ => return Err(eof()),
        };
        let s = &self.buf[self.at..end];
        self.at = end;
        Ok(s)
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    #[inline]
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    #[inline]
    fn string(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        let s = self.take(n)?;
        String::from_utf8(s.to_vec()).map_err(Error::msg)
    }

    #[inline]
    fn magic(&mut self) -> Result<[u8; 8]> {
        Ok(self.take(8)?.try_into().unwrap())
    }

    #[inline]
    fn seek(&mut self, at: usize) -> Result<()> {
        if at > self.buf.len() {
            return Err(eof());
        }
        self.at = at;
        Ok(())
    }

    #[inline]
    fn position(&self) -> usize {
        self.at
    }
}

fn eof() -> Error {
    Error::msg("manifest truncated")
}

impl RawManifest {
    /// Wraps an in-memory `manifest.tvm` buffer; CRC32 is verified lazily on decode.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < MIN_MANIFEST_LEN {
            return Err(Error::msg("manifest file too small"));
        }
        let payload_len = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes(bytes[payload_len..].try_into().unwrap());
        Ok(RawManifest {
            bytes,
            payload_len,
            expected_crc,
            verify_crc: true,
            verified: core::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Enables or disables whole-buffer CRC32 verification on [`verify`](Self::verify).
    ///
    /// Magic, version, and bounds checks still execute unconditionally.
    pub fn with_verify_crc(mut self, verify: bool) -> Self {
        self.verify_crc = verify;
        self
    }

    /// Returns whether CRC32 verification is enabled for [`verify`](Self::verify).
    pub fn verify_crc(&self) -> bool {
        self.verify_crc
    }

    /// Decodes the header and the pack table, skipping every file record.
    pub fn head(&self) -> Result<ManifestHead> {
        self.verify()?;
        self.head_unchecked()
    }

    fn head_unchecked(&self) -> Result<ManifestHead> {
        let mut c = Cursor::new(&self.bytes[..self.payload_len]);

        if &c.magic()? != MANIFEST_MAGIC {
            return Err(Error::msg("invalid manifest magic"));
        }

        let version = c.u32()?;
        if version != MANIFEST_VERSION {
            return Err(Error::msg(format!(
                "unsupported manifest version {version} (this build reads {MANIFEST_VERSION})"
            )));
        }

        let generation = c.u64()?;
        let timestamp_secs = c.u64()?;
        let corpus = c.u64()?;
        let extract_fp = c.u64()?;
        let root_path = c.string()?;

        let pack_count = c.u32()? as usize;
        // Clamp preallocation to remaining payload bytes (min 24 B per pack record).
        let max_packs = (self.payload_len - c.position()) / 24 + 1;
        let mut packs = Vec::with_capacity(pack_count.min(max_packs));
        for _ in 0..pack_count {
            let pack_id = c.u32()?;
            let filename = c.string()?;
            let file_count = c.u32()?;
            let content_len = c.u64()?;
            let content_crc32 = c.u32()?;
            packs.push(PackRecord {
                pack_id,
                filename,
                file_count,
                content_len,
                content_crc32,
            });
        }

        Ok(ManifestHead {
            generation,
            timestamp_secs,
            corpus,
            extract_fp,
            root_path,
            packs,
            files_at: c.position(),
        })
    }

    /// Decodes the header and fixed-size [`FileLoc`] records without allocating path strings.
    pub fn scan(&self) -> Result<(ManifestHead, Vec<FileLoc>)> {
        self.verify()?;
        let head = self.head_unchecked()?;

        let mut c = Cursor::new(&self.bytes[..self.payload_len]);
        c.seek(head.files_at)?;

        let file_count = c.u64()? as usize;
        if self.payload_len > u32::MAX as usize {
            return Err(Error::msg(
                "manifest larger than 4 GiB: a file record's path offset would not fit",
            ));
        }
        let mut locs =
            Vec::with_capacity(file_count.min((self.payload_len - c.position()) / 113 + 1));
        for _ in 0..file_count {
            let hdr = c.take(12)?;
            let file_id = u64_le(&hdr[0..8]);
            let path_len = u32_le(&hdr[8..12]) as usize;
            let path_at = c.position();
            c.take(path_len)?;
            let t = c.take(101)?;
            let pack_id = u32_le(&t[0..4]);
            let offset = u64_le(&t[4..12]);
            let length = u64_le(&t[12..20]);
            let mut ngram = [0u64; 8];
            for (i, w) in ngram.iter_mut().enumerate() {
                let s = 36 + i * 8;
                *w = u64_le(&t[s..s + 8]);
            }
            let flags = t[100];
            locs.push(FileLoc {
                file_id,
                pack_id,
                offset,
                length,
                path_at: path_at as u32,
                path_len: path_len as u32,
                ngram,
                flags,
            });
        }
        Ok((head, locs))
    }

    /// Decodes the header plus every file's fixed fields into [`ManifestSoA`] columns
    /// for cache-friendly filtering and n-gram pruning, with no paths decoded.
    pub fn scan_soa(&self) -> Result<(ManifestHead, ManifestSoA)> {
        self.verify()?;
        let head = self.head_unchecked()?;

        let mut c = Cursor::new(&self.bytes[..self.payload_len]);
        c.seek(head.files_at)?;

        let file_count = c.u64()? as usize;
        if self.payload_len > u32::MAX as usize {
            return Err(Error::msg(
                "manifest larger than 4 GiB: a file record's path offset would not fit",
            ));
        }
        let cap = file_count.min((self.payload_len - c.position()) / 113 + 1);
        let mut soa = ManifestSoA {
            file_ids: Vec::with_capacity(cap),
            pack_ids: Vec::with_capacity(cap),
            offsets: Vec::with_capacity(cap),
            lengths: Vec::with_capacity(cap),
            path_at: Vec::with_capacity(cap),
            path_len: Vec::with_capacity(cap),
            ngrams: Vec::with_capacity(cap),
            flags: Vec::with_capacity(cap),
        };
        for _ in 0..file_count {
            let hdr = c.take(12)?;
            let file_id = u64_le(&hdr[0..8]);
            let path_len = u32_le(&hdr[8..12]) as usize;
            let path_at = c.position();
            c.take(path_len)?;
            let t = c.take(101)?;
            let pack_id = u32_le(&t[0..4]);
            let offset = u64_le(&t[4..12]);
            let length = u64_le(&t[12..20]);
            let mut ngram = [0u64; 8];
            for (i, w) in ngram.iter_mut().enumerate() {
                let s = 36 + i * 8;
                *w = u64_le(&t[s..s + 8]);
            }
            let flags = t[100];
            soa.file_ids.push(file_id);
            soa.pack_ids.push(pack_id);
            soa.offsets.push(offset);
            soa.lengths.push(length);
            soa.path_at.push(path_at as u32);
            soa.path_len.push(path_len as u32);
            soa.ngrams.push(ngram);
            soa.flags.push(flags);
        }
        Ok((head, soa))
    }

    /// Decodes `loc`'s UTF-8 path from the raw manifest buffer on demand.
    pub fn path_of(&self, loc: &FileLoc) -> Result<String> {
        let at = loc.path_at as usize;
        let end = at + loc.path_len as usize;
        if end > self.payload_len {
            return Err(Error::msg("manifest truncated"));
        }
        String::from_utf8(self.bytes[at..end].to_vec()).map_err(Error::msg)
    }

    /// Verifies the manifest payload CRC32 once (if enabled).
    pub fn verify(&self) -> Result<()> {
        if !self.verify_crc || self.verified.load(core::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let computed_crc = crate::compress::crc32::crc32(&self.bytes[..self.payload_len]);
        if self.expected_crc != computed_crc {
            return Err(Error::msg(format!(
                "manifest crc mismatch: expected {:#x}, found {:#x}",
                self.expected_crc, computed_crc
            )));
        }
        self.verified
            .store(true, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    pub fn decode(&self) -> Result<Manifest> {
        self.verify()?;

        let mut c = Cursor::new(&self.bytes[..self.payload_len]);

        if &c.magic()? != MANIFEST_MAGIC {
            return Err(Error::msg("invalid manifest magic"));
        }

        let version = c.u32()?;
        if version != MANIFEST_VERSION {
            return Err(Error::msg(format!(
                "unsupported manifest version {version} (this build reads {MANIFEST_VERSION})"
            )));
        }

        let generation = c.u64()?;
        let timestamp_secs = c.u64()?;
        let corpus = c.u64()?;
        let extract_fp = c.u64()?;
        let root_path = c.string()?;

        let pack_count = c.u32()? as usize;
        let max_packs = (self.payload_len - c.position()) / 24 + 1;
        let mut packs = Vec::with_capacity(pack_count.min(max_packs));
        for _ in 0..pack_count {
            let pack_id = c.u32()?;
            let filename = c.string()?;
            let file_count = c.u32()?;
            let content_len = c.u64()?;
            let content_crc32 = c.u32()?;
            packs.push(PackRecord {
                pack_id,
                filename,
                file_count,
                content_len,
                content_crc32,
            });
        }

        let file_count = c.u64()? as usize;
        let mut files =
            Vec::with_capacity(file_count.min((self.payload_len - c.position()) / 113 + 1));
        for _ in 0..file_count {
            let file_id = c.u64()?;
            let rel_path = c.string()?;
            let pack_id = c.u32()?;
            let offset = c.u64()?;
            let length = c.u64()?;
            let mtime_secs = c.u64()?;
            let mtime_nanos = c.u32()?;
            let crc32 = c.u32()?;
            let mut ngram = [0u64; 8];
            for w in ngram.iter_mut() {
                *w = c.u64()?;
            }
            let flags = c.take(1)?[0];

            files.push(FileRecord {
                file_id,
                rel_path,
                pack_id,
                offset,
                length,
                mtime_secs,
                mtime_nanos,
                crc32,
                is_empty: flags & FileLoc::FLAG_EMPTY != 0,
                is_deleted: flags & FileLoc::FLAG_DELETED != 0,
                is_binary: flags & FileLoc::FLAG_BINARY != 0,
                sig_covers_adapter: flags & FileLoc::SIG_COVERS_ADAPTER != 0,
                is_pre_extracted: flags & FileLoc::FLAG_PRE_EXTRACTED != 0,
                ngram,
            });
        }

        Ok(Manifest {
            generation,
            timestamp_secs,
            corpus,
            extract_fp,
            root_path,
            packs,
            files,
        })
    }
}

/// Smallest byte count that can hold a header, a pack table and a checksum.
const MIN_MANIFEST_LEN: usize = 8 + 4 + 8 + 8 + 8 + 8 + 4 + 4 + 8 + 4;

/// The corpus manifest versioned catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub generation: u64,
    pub timestamp_secs: u64,
    /// Fingerprint of the walk configuration that decided which files belong to
    /// this store. An update carrying a different one is refused.
    pub corpus: u64,
    /// Fingerprint of the extraction context the rollup signatures were
    /// computed under; see [`ManifestHead::extract_fp`].
    pub extract_fp: u64,
    pub root_path: String,
    pub packs: Vec<PackRecord>,
    pub files: Vec<FileRecord>,
}

impl Manifest {
    pub fn new_at(root_path: String, generation: u64, timestamp_secs: u64) -> Self {
        Self::with_corpus_at(root_path, generation, 0, timestamp_secs)
    }

    pub fn with_corpus_at(
        root_path: String,
        generation: u64,
        corpus: u64,
        timestamp_secs: u64,
    ) -> Self {
        Self {
            generation,
            timestamp_secs,
            corpus,
            extract_fp: 0,
            root_path,
            packs: Vec::new(),
            files: Vec::new(),
        }
    }

    /// Serializes the manifest with a trailing CRC32 checksum.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();

        buf.extend_from_slice(MANIFEST_MAGIC);
        buf.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.generation.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_secs.to_le_bytes());
        buf.extend_from_slice(&self.corpus.to_le_bytes());
        buf.extend_from_slice(&self.extract_fp.to_le_bytes());

        let root_bytes = self.root_path.as_bytes();
        buf.extend_from_slice(&(root_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(root_bytes);

        buf.extend_from_slice(&(self.packs.len() as u32).to_le_bytes());
        for p in &self.packs {
            buf.extend_from_slice(&p.pack_id.to_le_bytes());
            let fn_bytes = p.filename.as_bytes();
            buf.extend_from_slice(&(fn_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(fn_bytes);
            buf.extend_from_slice(&p.file_count.to_le_bytes());
            buf.extend_from_slice(&p.content_len.to_le_bytes());
            buf.extend_from_slice(&p.content_crc32.to_le_bytes());
        }

        buf.extend_from_slice(&(self.files.len() as u64).to_le_bytes());
        for f in &self.files {
            buf.extend_from_slice(&f.file_id.to_le_bytes());
            let path_bytes = f.rel_path.as_bytes();
            buf.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(path_bytes);
            buf.extend_from_slice(&f.pack_id.to_le_bytes());
            buf.extend_from_slice(&f.offset.to_le_bytes());
            buf.extend_from_slice(&f.length.to_le_bytes());
            buf.extend_from_slice(&f.mtime_secs.to_le_bytes());
            buf.extend_from_slice(&f.mtime_nanos.to_le_bytes());
            buf.extend_from_slice(&f.crc32.to_le_bytes());
            for w in f.ngram {
                buf.extend_from_slice(&w.to_le_bytes());
            }
            let flags: u8 = (if f.is_empty { FileLoc::FLAG_EMPTY } else { 0 })
                | (if f.is_deleted {
                    FileLoc::FLAG_DELETED
                } else {
                    0
                })
                | (if f.is_binary { FileLoc::FLAG_BINARY } else { 0 })
                | (if f.sig_covers_adapter {
                    FileLoc::SIG_COVERS_ADAPTER
                } else {
                    0
                })
                | (if f.is_pre_extracted {
                    FileLoc::FLAG_PRE_EXTRACTED
                } else {
                    0
                });
            buf.extend_from_slice(&[flags]);
        }

        let checksum = crate::compress::crc32::crc32(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());

        buf
    }
}

#[cfg(test)]
impl FileLoc {
    pub(crate) fn test_loc(
        file_id: u64,
        pack_id: u32,
        offset: u64,
        length: u64,
        flags: u8,
    ) -> FileLoc {
        FileLoc {
            file_id,
            pack_id,
            offset,
            length,
            path_at: 0,
            path_len: 0,
            ngram: [0; 8],
            flags,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn record(id: u64, path: &str, rollup: bool, ngram: [u64; 8]) -> FileRecord {
        FileRecord {
            file_id: id,
            rel_path: path.to_string(),
            pack_id: 0,
            offset: id * 10,
            length: 10,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 5,
            crc32: 7,
            is_empty: false,
            is_deleted: id == 9,
            is_binary: id == 1,
            sig_covers_adapter: rollup,
            is_pre_extracted: id == 0 && rollup,
            ngram,
        }
    }

    fn sample() -> Manifest {
        let mut m =
            Manifest::with_corpus_at("/srv/corpus".to_string(), 3, 0xdead_beef, 1_700_000_001);
        m.extract_fp = 0x0123_4567_89ab_cdef;
        m.packs.push(PackRecord {
            pack_id: 0,
            filename: "p00000.tvp".to_string(),
            file_count: 2,
            content_len: 123,
            content_crc32: 456,
        });
        let mut sig = [0u64; 8];
        sig[0] = 1;
        sig[7] = u64::MAX;
        m.files.push(record(0, "a.txt", true, sig));
        m.files.push(record(1, "b.bin", true, [9; 8]));
        m.files.push(record(2, "c.txt", false, [3; 8]));
        m
    }

    #[test]
    fn a_v5_manifest_round_trips_the_extraction_fingerprint_and_the_rollup_flag() {
        let m = sample();
        let bytes = m.encode();
        let raw = RawManifest::from_bytes(bytes).expect("the encoded bytes parse");
        assert_eq!(raw.head().expect("head").extract_fp, 0x0123_4567_89ab_cdef);

        let decoded = raw.decode().expect("decode");
        assert_eq!(decoded, m);
        assert_eq!(decoded.extract_fp, m.extract_fp);
        assert!(decoded.files[0].sig_covers_adapter);
        assert!(decoded.files[0].is_pre_extracted);
        assert!(decoded.files[1].sig_covers_adapter);
        assert!(!decoded.files[1].is_pre_extracted);
        assert!(!decoded.files[2].sig_covers_adapter);

        let (head, locs) = raw.scan().expect("scan");
        assert_eq!(head.extract_fp, 0x0123_4567_89ab_cdef);
        assert!(locs[0].sig_covers_adapter());
        assert!(locs[0].is_pre_extracted());
        assert!(locs[1].sig_covers_adapter());
        assert!(!locs[1].is_pre_extracted());
        assert!(!locs[2].sig_covers_adapter());
        assert_eq!(
            locs[0].flags,
            FileLoc::SIG_COVERS_ADAPTER | FileLoc::FLAG_PRE_EXTRACTED
        );
        assert_eq!(locs[2].flags, 0);
    }

    #[test]
    fn a_v4_store_is_refused_with_its_version_named() {
        let bytes = sample().encode();
        let mut v4 = bytes;
        v4[8..12].copy_from_slice(&4u32.to_le_bytes());
        let payload_len = v4.len() - 4;
        let crc = crate::compress::crc32::crc32(&v4[..payload_len]);
        v4[payload_len..].copy_from_slice(&crc.to_le_bytes());

        let raw = RawManifest::from_bytes(v4).expect("the patched bytes still parse");
        for err in [
            raw.head().expect_err("head refuses").to_string(),
            raw.scan().expect_err("scan refuses").to_string(),
            raw.decode().expect_err("decode refuses").to_string(),
        ] {
            assert!(
                err.contains("unsupported manifest version 4"),
                "the refusal must name version 4, got: {err}"
            );
            assert!(
                err.contains("reads 5"),
                "the refusal names this build, got: {err}"
            );
        }
    }

    #[test]
    fn with_verify_crc_and_scan_soa_parity() {
        let m = sample();
        let bytes = m.encode();
        let raw_verified = RawManifest::from_bytes(bytes.clone()).unwrap();
        let (head_aos, locs) = raw_verified.scan().unwrap();
        let (head_soa, soa) = raw_verified.scan_soa().unwrap();
        assert_eq!(head_aos.generation, head_soa.generation);
        assert_eq!(soa.into_locs(), locs);

        // Corrupting the payload triggers a CRC error when verify_crc=true,
        // whereas with_verify_crc(false) still parses the header/columns.
        let mut corrupt = bytes;
        corrupt[4] ^= 0xFF;
        // Corrupt a byte inside the trailing CRC checksum so header magic stays valid.
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        corrupt[4] ^= 0xFF;

        let raw_strict = RawManifest::from_bytes(corrupt.clone()).unwrap();
        assert!(raw_strict.scan_soa().is_err());

        let raw_fast = RawManifest::from_bytes(corrupt)
            .unwrap()
            .with_verify_crc(false);
        assert!(!raw_fast.verify_crc());
        let (_, soa_fast) = raw_fast.scan_soa().unwrap();
        assert_eq!(soa_fast.len(), 3);
    }
}
