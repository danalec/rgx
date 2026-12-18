// SPDX-License-Identifier: Apache-2.0

//! The `std` shell over [`super::format`]: everything there, plus the
//! filesystem.
//!
//! The codec is `no_std` and lives in [`super::format`] (the `tv` module),
//! so that a process can read a pack store without linking the rest of the
//! runtime. What only a `std` process can do -- open a file, rename over
//! one, ask what time it is -- is here, as free functions, because an
//! inherent method cannot be added to a type this crate already exports.
//!
//! `load_raw_manifest` reads the bytes and hands them to
//! `RawManifest::from_bytes`, so there is exactly one parser, and
//! `publish_atomic` encodes once and writes the result twice -- to the
//! temp file and, on success, over the old manifest by rename.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::collections::HashSet;
use std::fs;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::tv::format::{
    DEFAULT_PACK_SIZE, FORMAT_VERSION, FileLoc, FileRecord, MANIFEST_MAGIC, MANIFEST_VERSION,
    Manifest, ManifestHead, ManifestSoA, PACK_MAGIC, PackHeader, PackRecord, RawManifest,
};

pub(crate) const HOT_TAIL_FILENAME: &str = "hot_tail.tvl";
const HOT_TAIL_MAGIC: &[u8; 8] = b"RGXTVHT1";

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

fn read_u32(slice: &[u8], pos: &mut usize) -> io::Result<u32> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= slice.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "hot_tail truncated u32"))?;
    let v = u32::from_le_bytes(slice[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn read_u64(slice: &[u8], pos: &mut usize) -> io::Result<u64> {
    let end = pos
        .checked_add(8)
        .filter(|&e| e <= slice.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "hot_tail truncated u64"))?;
    let v = u64::from_le_bytes(slice[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn read_str(slice: &[u8], pos: &mut usize) -> io::Result<String> {
    let len = read_u32(slice, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= slice.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "hot_tail truncated string"))?;
    let s = String::from_utf8(slice[*pos..end].to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    *pos = end;
    Ok(s)
}

/// Encodes one CRC32-framed record for `hot_tail.tvl`.
pub(crate) fn encode_hot_tail_frame(
    pack: &PackRecord,
    files: &[FileRecord],
    tombstones: &[String],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&pack.pack_id.to_le_bytes());
    push_str(&mut body, &pack.filename);
    body.extend_from_slice(&pack.file_count.to_le_bytes());
    body.extend_from_slice(&pack.content_len.to_le_bytes());
    body.extend_from_slice(&pack.content_crc32.to_le_bytes());

    body.extend_from_slice(&(tombstones.len() as u32).to_le_bytes());
    for t in tombstones {
        push_str(&mut body, t);
    }

    body.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for f in files {
        body.extend_from_slice(&f.file_id.to_le_bytes());
        push_str(&mut body, &f.rel_path);
        body.extend_from_slice(&f.pack_id.to_le_bytes());
        body.extend_from_slice(&f.offset.to_le_bytes());
        body.extend_from_slice(&f.length.to_le_bytes());
        body.extend_from_slice(&f.mtime_secs.to_le_bytes());
        body.extend_from_slice(&f.mtime_nanos.to_le_bytes());
        body.extend_from_slice(&f.crc32.to_le_bytes());
        for w in f.ngram {
            body.extend_from_slice(&w.to_le_bytes());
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
        body.push(flags);
    }

    let mut frame = Vec::with_capacity(8 + 8 + body.len() + 4);
    frame.extend_from_slice(HOT_TAIL_MAGIC);
    frame.extend_from_slice(&(body.len() as u64).to_le_bytes());
    frame.extend_from_slice(&body);
    let crc = crate::compress::crc32::crc32(&frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame
}

/// Replays any valid `hot_tail.tvl` frames onto `manifest`.
pub(crate) fn apply_hot_tail(manifest: &mut Manifest, store_dir: &Path) -> io::Result<bool> {
    let tail_path = store_dir.join(HOT_TAIL_FILENAME);
    let data = match fs::read(&tail_path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if data.is_empty() {
        return Ok(false);
    }

    let mut pos = 0usize;
    let mut applied = false;
    let mut tombstoned: HashSet<String> = HashSet::new();
    while pos < data.len() {
        if pos.checked_add(16).is_none_or(|e| e > data.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated hot_tail frame",
            ));
        }
        if &data[pos..pos + 8] != HOT_TAIL_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid hot_tail magic",
            ));
        }
        let body_len_u64 = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
        let body_len = usize::try_from(body_len_u64).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "hot_tail body_len overflow")
        })?;
        let body_end = pos
            .checked_add(16)
            .and_then(|x| x.checked_add(body_len))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "hot_tail offset overflow")
            })?;
        let frame_end = body_end.checked_add(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "hot_tail offset overflow")
        })?;
        if frame_end > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated hot_tail body",
            ));
        }
        let expected_crc = u32::from_le_bytes(data[frame_end - 4..frame_end].try_into().unwrap());
        let got_crc = crate::compress::crc32::crc32(&data[pos..frame_end - 4]);
        if expected_crc != got_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hot_tail crc32 mismatch",
            ));
        }

        let body = &data[pos + 16..pos + 16 + body_len];
        let mut bp = 0usize;
        let pack_id = read_u32(body, &mut bp)?;
        let filename = read_str(body, &mut bp)?;
        let file_count = read_u32(body, &mut bp)?;
        let content_len = read_u64(body, &mut bp)?;
        let content_crc32 = read_u32(body, &mut bp)?;
        manifest.packs.push(PackRecord {
            pack_id,
            filename,
            file_count,
            content_len,
            content_crc32,
        });

        let tomb_n = read_u32(body, &mut bp)? as usize;
        tombstoned.clear();
        for _ in 0..tomb_n {
            tombstoned.insert(read_str(body, &mut bp)?);
        }
        if !tombstoned.is_empty() {
            for f in &mut manifest.files {
                if !f.is_deleted && tombstoned.contains(&f.rel_path) {
                    f.is_deleted = true;
                }
            }
        }

        let files_n = read_u32(body, &mut bp)? as usize;
        for _ in 0..files_n {
            let file_id = read_u64(body, &mut bp)?;
            let rel_path = read_str(body, &mut bp)?;
            let f_pack_id = read_u32(body, &mut bp)?;
            let offset = read_u64(body, &mut bp)?;
            let length = read_u64(body, &mut bp)?;
            let mtime_secs = read_u64(body, &mut bp)?;
            let mtime_nanos = read_u32(body, &mut bp)?;
            let crc32 = read_u32(body, &mut bp)?;
            let mut ngram = [0u64; 8];
            for w in &mut ngram {
                *w = read_u64(body, &mut bp)?;
            }
            if bp >= body.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "hot_tail missing flags",
                ));
            }
            let flags = body[bp];
            bp += 1;
            manifest.files.push(FileRecord {
                file_id,
                rel_path,
                pack_id: f_pack_id,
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
        applied = true;
        pos = frame_end;
    }
    Ok(applied)
}

/// Seconds since the epoch, or `0` before it. The manifest's timestamp field
/// is a `u64` of these, and `SystemTime` is the one thing in the format that
/// genuinely needs an operating system.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_base_raw_manifest(store_dir: &Path) -> io::Result<RawManifest> {
    let mut f = File::open(store_dir.join("manifest.tvm"))?;
    let len = f.metadata()?.len() as usize;
    let mut bytes = vec![0u8; len];
    f.read_exact(&mut bytes)?;
    RawManifest::from_bytes(bytes).map_err(to_io)
}

/// Reads and verifies `store_dir/manifest.tvm` (plus any pending `hot_tail.tvl`).
pub fn load_manifest(store_dir: &Path) -> io::Result<Manifest> {
    let mut m = read_base_raw_manifest(store_dir)?.decode().map_err(to_io)?;
    let _ = apply_hot_tail(&mut m, store_dir)?;
    Ok(m)
}

/// Reads `store_dir/manifest.tvm` without decoding it (unless `hot_tail.tvl`
/// has unsealed frames to overlay), so pack reads can start while the coordinator
/// is still turning file records into a plan.
pub fn load_raw_manifest(store_dir: &Path) -> io::Result<RawManifest> {
    if store_dir.join(HOT_TAIL_FILENAME).is_file() {
        let mut m = read_base_raw_manifest(store_dir)?.decode().map_err(to_io)?;
        if apply_hot_tail(&mut m, store_dir)? {
            return RawManifest::from_bytes(m.encode()).map_err(to_io);
        }
    }
    read_base_raw_manifest(store_dir)
}

/// Atomically publishes a manifest into `store_dir/manifest.tvm`, by
/// write-and-rename: a reader either sees the whole old catalog or the whole
/// new one, never half of either.
pub fn publish_atomic(manifest: &Manifest, store_dir: &Path) -> io::Result<()> {
    let manifest_path = store_dir.join("manifest.tvm");
    let tmp_path = store_dir.join("manifest.tvm.tmp");

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&manifest.encode())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &manifest_path)?;
    Ok(())
}

/// The 32-byte header at the front of a pack file.
pub fn read_pack_header(f: &mut File) -> io::Result<PackHeader> {
    let mut buf = [0u8; PackHeader::SIZE];
    f.read_exact(&mut buf)?;
    PackHeader::decode(&buf).map_err(to_io)
}

/// The store's own error type carries no I/O kind -- `core::io::Error` is
/// unstable, so a `no_std` codec cannot construct one. Everything that
/// crosses this boundary is bytes that do not parse: a bad magic, a wrong
/// version, a truncated record, a CRC mismatch, a path that is not UTF-8.
/// That is `InvalidData` by definition, and the equivalence test says so
/// on purpose, because a caller deciding whether to rebuild a store wants
/// "this store is corrupt" and not "this store failed".
pub fn to_io(e: crate::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}
