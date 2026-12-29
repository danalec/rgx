// SPDX-License-Identifier: AGPL-3.0-only

//! ZIP container reader (PKWARE APPNOTE §4.3.7, §4.3.12, §4.3.14–4.3.16, §4.5.3).
//!
//! Supports store (0), deflate (8), bzip2 (12), LZMA (14), zstd (93), and XZ (95)
//! under a per-archive decoded byte budget; unsupported methods return an error.

use crate::compress::bzip2::Bzip2Decoder;
use crate::compress::cap::Bounded;
use crate::compress::crc32::{crc32, crc32_update};
use crate::compress::deflate::DeflateDecoder;
use crate::compress::error::{CompressError, CompressResult};
use crate::compress::lzma::{LzmaDecoder, LzmaProps};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::{Cell, OnceCell};

/// Default decoded-byte ceiling per archive (`Ctx::default().max_file_size`).
pub fn default_byte_limit() -> u64 {
    crate::Ctx::default().max_file_size as u64
}

// Record signatures (APPNOTE §4.3.1).
const LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const CENTRAL_SIG: &[u8; 4] = b"PK\x01\x02";
const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";
const ZIP64_LOCATOR_SIG: &[u8; 4] = b"PK\x06\x07";

const LOCAL_HEADER_LEN: usize = 30;
const CENTRAL_HEADER_LEN: usize = 46;
const EOCD_LEN: usize = 22;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_LEN: usize = 56;

// Zip64 saturation markers (APPNOTE §4.4.1.4 / §4.5.3).
const SAT_U16: u16 = 0xFFFF;
const SAT_U32: u32 = 0xFFFF_FFFF;

fn u16le(data: &[u8], at: usize) -> CompressResult<u16> {
    let s = data
        .get(at..at + 2)
        .ok_or(CompressError::InvalidFormat("truncated record"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(data: &[u8], at: usize) -> CompressResult<u32> {
    let s = data
        .get(at..at + 4)
        .ok_or(CompressError::InvalidFormat("truncated record"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(data: &[u8], at: usize) -> CompressResult<u64> {
    let s = data
        .get(at..at + 8)
        .ok_or(CompressError::InvalidFormat("truncated record"))?;
    let mut v = [0u8; 8];
    v.copy_from_slice(s);
    Ok(u64::from_le_bytes(v))
}

/// Compression method (APPNOTE §4.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionMethod {
    /// Stored without compression (method 0).
    Store,
    /// DEFLATE compression (method 8).
    #[default]
    Deflate,
    /// BZIP2 compression (method 12).
    Bzip2,
    /// LZMA compression (method 14, APPNOTE §4.5.3 LZMA header).
    Lzma,
    /// XZ compression (method 95).
    Xz,
    /// Zstd compression (method 93).
    Zstd,
    /// Unimplemented compression method.
    Unsupported(u16),
}

impl From<u16> for CompressionMethod {
    fn from(method: u16) -> Self {
        match method {
            0 => Self::Store,
            8 => Self::Deflate,
            12 => Self::Bzip2,
            14 => Self::Lzma,
            93 => Self::Zstd,
            95 => Self::Xz,
            other => Self::Unsupported(other),
        }
    }
}

impl From<CompressionMethod> for u16 {
    fn from(method: CompressionMethod) -> Self {
        match method {
            CompressionMethod::Store => 0,
            CompressionMethod::Deflate => 8,
            CompressionMethod::Bzip2 => 12,
            CompressionMethod::Lzma => 14,
            CompressionMethod::Zstd => 93,
            CompressionMethod::Xz => 95,
            CompressionMethod::Unsupported(m) => m,
        }
    }
}

/// Central-directory metadata for a ZIP entry.
#[derive(Debug, Clone)]
pub struct ZipEntryMetadata {
    pub name: String,
    pub size: u32,
    pub compressed_size: u32,
    pub crc32: u32,
    pub method: CompressionMethod,
    pub modified_time: u16,
    pub modified_date: u16,
    pub local_header_offset: u32,
}

/// Bounded ZIP archive reader.
#[derive(Debug)]
pub struct ZipReader<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryMetadata>,
    // Lazily populated name -> entry index map for repeated `extract(name)` calls.
    by_name: OnceCell<BTreeMap<String, usize>>,
    limit: u64,
    spent: Cell<u64>,
}

impl<'a> ZipReader<'a> {
    /// Open a ZIP archive bounded by [`default_byte_limit`].
    pub fn new(data: &'a [u8]) -> CompressResult<Self> {
        Self::with_limit(data, default_byte_limit())
    }

    /// Open a ZIP archive with an explicit total decoded-byte limit across all extracts.
    pub fn with_limit(data: &'a [u8], limit: u64) -> CompressResult<Self> {
        let entries = Self::parse_central_directory(data)?;
        Ok(Self {
            data,
            entries,
            by_name: OnceCell::new(),
            limit,
            spent: Cell::new(0),
        })
    }

    /// Return `(limit, spent)` in decoded bytes.
    pub fn budget(&self) -> (u64, u64) {
        (self.limit, self.spent.get())
    }

    fn over_budget(entry: &ZipEntryMetadata, spent: u64, limit: u64) -> CompressError {
        CompressError::DecompressionFailed(format!(
            "zip entry `{}` stopped at the {limit}-byte archive budget ({spent} bytes already \
             decoded, {} declared): the entry expands further than the budget allows",
            entry.name, entry.size
        ))
    }

    // Parse one zip64 extra-field slot (APPNOTE §4.5.3) when `saturated == 0xFFFF_FFFF`.
    fn zip64_field(body: &[u8], at: &mut usize, saturated: u32) -> CompressResult<u32> {
        if saturated != SAT_U32 {
            return Ok(saturated);
        }
        let v = u64le(body, *at)?;
        *at += 8;
        u32::try_from(v).map_err(|_| {
            CompressError::InvalidFormat("zip64 entry larger than 4 GiB is out of range")
        })
    }

    // Scan the final 65 557 bytes backwards for an EOCD whose declared comment reaches EOF.
    fn find_eocd(data: &[u8]) -> CompressResult<usize> {
        const EOCD_MAX_COMMENT: usize = u16::MAX as usize;
        let floor = data.len().saturating_sub(EOCD_LEN + EOCD_MAX_COMMENT);
        let tail = &data[floor..];

        let mut from = tail.len();
        while let Some(hit) = crate::memchr::memmem::rfind(&tail[..from], EOCD_SIG) {
            let start = floor + hit;
            if start + EOCD_LEN <= data.len() {
                let comment_len = u16le(data, start + 20)? as usize;
                if start + EOCD_LEN + comment_len == data.len() {
                    return Ok(start);
                }
            }
            from = hit;
        }
        Err(CompressError::InvalidFormat("EOCD not found"))
    }

    fn parse_central_directory(data: &[u8]) -> CompressResult<Vec<ZipEntryMetadata>> {
        let eocd_start = Self::find_eocd(data)?;

        let mut num_entries = u16le(data, eocd_start + 10)? as usize;
        let mut central_dir_offset = u32le(data, eocd_start + 16)? as usize;

        // Resolve saturated counts/offset via the zip64 EOCD locator (APPNOTE §4.3.14–4.3.15).
        if num_entries == SAT_U16 as usize || central_dir_offset == SAT_U32 as usize {
            let loc = eocd_start
                .checked_sub(ZIP64_LOCATOR_LEN)
                .ok_or(CompressError::InvalidFormat("zip64 locator missing"))?;
            if data.get(loc..loc + 4) != Some(&ZIP64_LOCATOR_SIG[..]) {
                return Err(CompressError::InvalidFormat("zip64 locator not found"));
            }
            let eocd64_off = usize::try_from(u64le(data, loc + 8)?)
                .map_err(|_| CompressError::InvalidFormat("zip64 EOCD offset overflow"))?;
            let sig_end = eocd64_off
                .checked_add(4)
                .ok_or(CompressError::InvalidFormat("zip64 EOCD offset overflow"))?;
            if data.get(eocd64_off..sig_end) != Some(&ZIP64_EOCD_SIG[..]) {
                return Err(CompressError::InvalidFormat("zip64 EOCD not found"));
            }
            let rec_end = eocd64_off
                .checked_add(ZIP64_EOCD_LEN)
                .ok_or(CompressError::InvalidFormat("truncated zip64 EOCD"))?;
            if rec_end > data.len() {
                return Err(CompressError::InvalidFormat("truncated zip64 EOCD"));
            }
            num_entries = usize::try_from(u64le(data, eocd64_off + 32)?)
                .map_err(|_| CompressError::InvalidFormat("zip64 entry count overflow"))?;
            central_dir_offset = usize::try_from(u64le(data, eocd64_off + 48)?)
                .map_err(|_| CompressError::InvalidFormat("zip64 directory offset overflow"))?;
        }

        let mut entries = Vec::with_capacity(num_entries.min(1024));
        let mut pos = central_dir_offset;

        for _ in 0..num_entries {
            let sig_end = pos.checked_add(4).ok_or(CompressError::InvalidFormat(
                "central directory offset overflow",
            ))?;
            if data.get(pos..sig_end) != Some(&CENTRAL_SIG[..]) {
                return Err(CompressError::InvalidFormat(
                    "invalid central directory signature",
                ));
            }

            let method = u16le(data, pos + 10)?;
            let modified_time = u16le(data, pos + 12)?;
            let modified_date = u16le(data, pos + 14)?;
            let crc = u32le(data, pos + 16)?;
            let compressed_size = u32le(data, pos + 20)?;
            let uncompressed_size = u32le(data, pos + 24)?;
            let name_len = u16le(data, pos + 28)? as usize;
            let extra_len = u16le(data, pos + 30)? as usize;
            let comment_len = u16le(data, pos + 32)? as usize;
            let local_header_offset = u32le(data, pos + 42)?;

            let name_end = pos
                .checked_add(CENTRAL_HEADER_LEN)
                .and_then(|base| base.checked_add(name_len))
                .ok_or(CompressError::InvalidFormat("entry name length overflows"))?;
            let name = data
                .get(pos + CENTRAL_HEADER_LEN..name_end)
                .ok_or(CompressError::InvalidFormat("entry name out of bounds"))?;
            let name = String::from_utf8_lossy(name).into_owned();

            // Zip64 extra field (0x0001, APPNOTE §4.5.3): uncompressed, compressed, local offset
            // appear in order, only for saturated 32-bit slots.
            let (mut size, mut csize, mut lho) =
                (uncompressed_size, compressed_size, local_header_offset);
            if size == SAT_U32 || csize == SAT_U32 || lho == SAT_U32 {
                let extra = data
                    .get(name_end..name_end + extra_len)
                    .ok_or(CompressError::InvalidFormat("extra field out of bounds"))?;
                let mut cur = 0usize;
                let mut found = false;
                while cur + 4 <= extra.len() {
                    let id = u16::from_le_bytes([extra[cur], extra[cur + 1]]);
                    let len = u16::from_le_bytes([extra[cur + 2], extra[cur + 3]]) as usize;
                    let body = extra
                        .get(cur + 4..cur + 4 + len)
                        .ok_or(CompressError::InvalidFormat("zip64 extra truncated"))?;
                    if id == 0x0001 {
                        let mut b = 0usize;
                        size = Self::zip64_field(body, &mut b, size)?;
                        csize = Self::zip64_field(body, &mut b, csize)?;
                        lho = Self::zip64_field(body, &mut b, lho)?;
                        found = true;
                        break;
                    }
                    cur += 4 + len;
                }
                if !found {
                    return Err(CompressError::InvalidFormat(
                        "zip64 entry without a 0x0001 extra field",
                    ));
                }
            }

            entries.push(ZipEntryMetadata {
                name,
                size,
                compressed_size: csize,
                crc32: crc,
                method: CompressionMethod::from(method),
                modified_time,
                modified_date,
                local_header_offset: lho,
            });

            pos = name_end + extra_len + comment_len;
        }

        Ok(entries)
    }

    /// List entries in the archive.
    pub fn list(&self) -> &[ZipEntryMetadata] {
        &self.entries
    }

    /// Extract an entry by name under the archive's remaining byte budget.
    pub fn extract(&self, name: &str) -> CompressResult<Vec<u8>> {
        let map = self.by_name.get_or_init(|| {
            let mut m = BTreeMap::new();
            for (i, e) in self.entries.iter().enumerate() {
                m.insert(e.name.to_string(), i);
            }
            m
        });
        let &idx = map
            .get(name)
            .ok_or(CompressError::InvalidFormat("file not found"))?;
        self.extract_entry(&self.entries[idx])
    }

    /// Extract a specific entry by its index in [`Self::list`], under the
    /// archive's remaining byte budget.
    pub fn extract_index(&self, idx: usize) -> CompressResult<Vec<u8>> {
        let entry = self
            .entries
            .get(idx)
            .ok_or(CompressError::InvalidFormat("entry index out of range"))?;
        self.extract_entry(entry)
    }

    /// Stream an entry by its index in [`Self::list`] through `on_chunk`,
    /// bounded by the archive's remaining byte budget. Returns `true` if
    /// `on_chunk` stopped the stream early (before CRC verification).
    pub fn extract_index_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        idx: usize,
        on_chunk: F,
    ) -> CompressResult<bool> {
        let entry = self
            .entries
            .get(idx)
            .ok_or(CompressError::InvalidFormat("entry index out of range"))?;
        self.extract_entry_stream(entry, on_chunk)
    }

    fn entry_payload_slice(&self, entry: &ZipEntryMetadata) -> CompressResult<&[u8]> {
        let pos = usize::try_from(entry.local_header_offset)
            .map_err(|_| CompressError::InvalidFormat("local header offset overflows"))?;
        let sig_end = pos.checked_add(4).ok_or(CompressError::InvalidFormat(
            "local header offset overflows",
        ))?;
        if self.data.get(pos..sig_end) != Some(&LOCAL_SIG[..]) {
            return Err(CompressError::InvalidFormat(
                "invalid local header signature",
            ));
        }

        let name_off = pos.checked_add(26).ok_or(CompressError::InvalidFormat(
            "local header offset overflows",
        ))?;
        let extra_off = pos.checked_add(28).ok_or(CompressError::InvalidFormat(
            "local header offset overflows",
        ))?;
        let name_len = u16le(self.data, name_off)? as usize;
        let extra_len = u16le(self.data, extra_off)? as usize;
        let data_start = pos
            .checked_add(LOCAL_HEADER_LEN)
            .and_then(|s| s.checked_add(name_len))
            .and_then(|s| s.checked_add(extra_len))
            .ok_or(CompressError::InvalidFormat(
                "local header length overflows",
            ))?;

        let end = data_start
            .checked_add(entry.compressed_size as usize)
            .ok_or(CompressError::InvalidFormat("compressed size overflows"))?;
        self.data
            .get(data_start..end)
            .ok_or(CompressError::InvalidFormat(
                "compressed data range out of bounds",
            ))
    }

    /// Stream an entry through `on_chunk`, bounded by the remaining budget.
    pub fn extract_entry_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        entry: &ZipEntryMetadata,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        let limit = self.limit;
        let spent = self.spent.get();
        let remaining = limit.saturating_sub(spent);

        if entry.size as u64 > remaining {
            return Err(Self::over_budget(entry, spent, limit));
        }

        let compressed_data = self.entry_payload_slice(entry)?;
        let mut computed_crc = 0xFFFF_FFFFu32;
        let mut emitted = 0u64;
        let mut callback_stopped = false;
        let mut over_cap = false;

        let mut handle_chunk = |chunk: &[u8]| -> bool {
            let next = emitted.saturating_add(chunk.len() as u64);
            if next > remaining {
                over_cap = true;
                return false;
            }
            emitted = next;
            computed_crc = crc32_update(computed_crc, chunk);
            if !on_chunk(chunk) {
                callback_stopped = true;
                return false;
            }
            true
        };

        let stopped = match entry.method {
            CompressionMethod::Store => {
                for chunk in compressed_data.chunks(64 * 1024) {
                    if !handle_chunk(chunk) {
                        break;
                    }
                }
                callback_stopped || over_cap
            }
            CompressionMethod::Deflate => {
                let (s, _) = DeflateDecoder::new().decode_stream(
                    compressed_data,
                    remaining,
                    &mut handle_chunk,
                )?;
                s
            }
            CompressionMethod::Bzip2 => {
                Bzip2Decoder::new().decode_stream(compressed_data, remaining, &mut handle_chunk)?
            }
            CompressionMethod::Lzma => {
                if compressed_data.len() < 9 {
                    return Err(CompressError::InvalidFormat("truncated LZMA header"));
                }
                let props_size = u16le(compressed_data, 2)? as usize;
                if props_size != 5 {
                    return Err(CompressError::Unsupported(
                        "unsupported LZMA property block",
                    ));
                }
                let props = LzmaProps::from_byte(compressed_data[4])?;
                let dict_size = u32le(compressed_data, 5)?;
                LzmaDecoder::new().decode_raw_stream(
                    &compressed_data[9..],
                    props,
                    dict_size,
                    Some(entry.size as u64),
                    remaining,
                    handle_chunk,
                )?
            }
            CompressionMethod::Xz => crate::compress::xz::XzReader::decompress_stream(
                compressed_data,
                remaining,
                handle_chunk,
            )?,
            CompressionMethod::Zstd => crate::compress::zstd::ZstdDecoder::new().decode_stream(
                compressed_data,
                remaining,
                handle_chunk,
            )?,
            CompressionMethod::Unsupported(m) => {
                return Err(CompressError::InvalidFormat(match m {
                    9 => "deflate64 zip entry (method 9) not supported",
                    98 => "ppmd-compressed zip entry (method 98) not supported",
                    _ => "unsupported zip compression method",
                }));
            }
        };

        if over_cap || (!callback_stopped && stopped) || emitted > remaining {
            return Err(Self::over_budget(entry, spent, limit));
        }

        if callback_stopped {
            self.spent.set(spent + emitted);
            return Ok(true);
        }

        let actual_crc = computed_crc ^ 0xFFFF_FFFF;
        if actual_crc != entry.crc32 {
            return Err(CompressError::CrcMismatch {
                expected: entry.crc32,
                actual: actual_crc,
            });
        }

        self.spent.set(spent + emitted);
        Ok(false)
    }

    fn extract_entry(&self, entry: &ZipEntryMetadata) -> CompressResult<Vec<u8>> {
        let limit = self.limit;
        let spent = self.spent.get();
        let remaining = limit.saturating_sub(spent);

        if entry.size as u64 > remaining {
            return Err(Self::over_budget(entry, spent, limit));
        }

        let compressed_data = self.entry_payload_slice(entry)?;

        if compressed_data.len() as u64 > remaining {
            return Err(Self::over_budget(entry, spent, limit));
        }

        let decoded = match entry.method {
            CompressionMethod::Store => {
                Bounded::complete(compressed_data.to_vec(), Some(entry.size as u64), remaining)
            }
            CompressionMethod::Deflate => {
                DeflateDecoder::new().decode_bounded(compressed_data, remaining)?
            }
            CompressionMethod::Bzip2 => {
                Bzip2Decoder::new().decode_bounded(compressed_data, remaining)?
            }
            CompressionMethod::Lzma => {
                Self::decode_lzma(compressed_data, entry.size as u64, remaining)?
            }
            CompressionMethod::Xz => {
                crate::compress::xz::XzReader::decompress_bounded(compressed_data, remaining)?
            }
            CompressionMethod::Zstd => crate::compress::zstd::ZstdDecoder::new()
                .decode_bounded(compressed_data, remaining)?,
            CompressionMethod::Unsupported(m) => {
                return Err(CompressError::InvalidFormat(match m {
                    9 => "deflate64 zip entry (method 9) not supported",
                    98 => "ppmd-compressed zip entry (method 98) not supported",
                    _ => "unsupported zip compression method",
                }));
            }
        };

        if decoded.capped || decoded.bytes.len() as u64 > remaining {
            return Err(Self::over_budget(entry, spent, limit));
        }

        let computed_crc = crc32(&decoded.bytes);
        if computed_crc != entry.crc32 {
            return Err(CompressError::CrcMismatch {
                expected: entry.crc32,
                actual: computed_crc,
            });
        }

        self.spent.set(spent + decoded.bytes.len() as u64);
        Ok(decoded.bytes)
    }

    // Method 14 uses APPNOTE §4.5.3's 9-byte ZIP LZMA header (2B version + 2B props len +
    // 1B lc/lp/pb + 4B dict size) rather than the 13-byte standalone `.lzma` header.
    fn decode_lzma(data: &[u8], uncompressed_size: u64, limit: u64) -> CompressResult<Bounded> {
        if data.len() < 9 {
            return Err(CompressError::InvalidFormat("truncated LZMA header"));
        }
        let props_size = u16le(data, 2)? as usize;
        if props_size != 5 {
            return Err(CompressError::Unsupported(
                "unsupported LZMA property block",
            ));
        }

        let props = LzmaProps::from_byte(data[4])?;
        let dict_size = u32le(data, 5)?;

        LzmaDecoder::new().decode_raw_bounded(
            &data[9..],
            props,
            dict_size,
            Some(uncompressed_size),
            limit,
        )
    }

    /// Extract all files.
    pub fn extract_all(&self) -> CompressResult<BTreeMap<String, Vec<u8>>> {
        let mut result = BTreeMap::new();

        for entry in &self.entries {
            let data = self.extract_entry(entry)?;
            result.insert(entry.name.clone(), data);
        }

        Ok(result)
    }
}

/// ZIP error type (alias for CompressError with ZIP-specific messages).
pub type ZipError = CompressError;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compress::huffman::BitWriter;

    // `(name, method, payload, declared_size, declared_crc)` builder for synthetic ZIPs.
    type RawZipEntry<'a> = (&'a str, u16, &'a [u8], Option<u32>, Option<u32>);

    fn zip_entry(entries: &[RawZipEntry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, method, payload, declared_size, declared_crc) in entries {
            let size = declared_size.unwrap_or(payload.len() as u32);
            let crc = declared_crc.unwrap_or_else(|| crc32(payload));
            let offset = out.len() as u32;

            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0u8; 4]); // time, date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(payload);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0u8; 4]); // time, date
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0u8; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    // Raw dynamic-Huffman DEFLATE stream expanding at ~258:1 into repeated `'A'` bytes.
    fn deflate_bomb(target: usize) -> Vec<u8> {
        let mut w = BitWriter::new();
        w.write_bits(1, 1); // BFINAL
        w.write_bits(2, 2); // BTYPE = dynamic Huffman
        w.write_bits(29, 5); // HLIT = 286
        w.write_bits(0, 5); // HDIST = 1
        w.write_bits(14, 4); // HCLEN = 18

        // Complete length-2 code over code-length symbols {0, 1, 2, 18} (RFC 1951 §3.2.7).
        const CL_ORDER: [u16; 18] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1];
        for &sym in &CL_ORDER {
            w.write_bits(
                match sym {
                    0 | 1 | 2 | 18 => 2u32,
                    _ => 0,
                },
                3,
            );
        }

        // Canonical codes over {0, 1, 2, 18} at length 2, in symbol order.
        const CL_ZERO_RUN: u64 = 0b11; // symbol 18: repeat a zero 11..138 times
        const CL_TWO: u64 = 0b10; // symbol 2: a literal code length

        let zeros = |w: &mut BitWriter, n: usize| {
            let mut left = n;
            while left > 0 {
                let take = left.min(138);
                w.write_bits_msb(CL_ZERO_RUN, 2);
                w.write_bits((take - 11) as u32, 7);
                left -= take;
            }
        };

        // Literal/length lengths: 'A' at 65, end-of-block at 256, the
        // length-258 code at 285. The one distance code is length 2 too.
        for run in [65usize, 190, 28] {
            zeros(&mut w, run);
            w.write_bits_msb(CL_TWO, 2);
        }
        w.write_bits_msb(CL_TWO, 2); // the distance code's length

        const LIT_A: u64 = 0b00; // 65
        const EOB: u64 = 0b01; // 256
        const LEN_258: u64 = 0b10; // 285
        const DIST_1: u64 = 0b00; // 0
        for _ in 0..target / 258 {
            w.write_bits_msb(LIT_A, 2);
            w.write_bits_msb(LEN_258, 2);
            w.write_bits_msb(DIST_1, 2);
        }
        w.write_bits_msb(EOB, 2);
        w.finish()
    }

    fn lying_zip(target: usize) -> Vec<u8> {
        let bomb = deflate_bomb(target);
        let prefix_crc = crc32(&vec![b'A'; 1024]);
        zip_entry(&[("bomb.txt", 8, &bomb, Some(1024), Some(prefix_crc))])
    }

    fn bomb_expansion(target: usize) -> usize {
        (target / 258) * 259
    }

    #[test]
    fn the_deflate_bomb_fixture_is_a_bomb() {
        let small = deflate_bomb(1 << 20);
        let whole = DeflateDecoder::new().decode(&small).expect("bomb decodes");
        assert_eq!(whole.len(), bomb_expansion(1 << 20));
        assert!(
            whole.iter().all(|&b| b == b'A'),
            "the expansion is not what was encoded"
        );
        assert!(
            small.len() * 300 < whole.len(),
            "{} bytes expanded to {} — that is not a bomb",
            small.len(),
            whole.len()
        );
        let big = deflate_bomb(10 << 30);
        assert!(
            big.len() * 300 < 10 << 30,
            "10 GB costs {} bytes on disk",
            big.len()
        );
    }

    #[test]
    fn a_zip_declaring_1kb_and_expanding_to_64mb_is_stopped() {
        let z = lying_zip(64 << 20);
        let r = ZipReader::with_limit(&z, 1 << 20).expect("parse");
        assert_eq!(
            r.list()[0].size,
            1024,
            "the header must be lying for this test to mean anything"
        );

        let err = r.extract("bomb.txt").expect_err("must stop at the budget");
        let CompressError::DecompressionFailed(msg) = &err else {
            panic!("expected a budget refusal, got {err:?}")
        };
        assert!(
            msg.contains("1048576"),
            "the limit must be in the message: {msg}"
        );
        assert!(
            msg.contains("1024 declared"),
            "the lie must be in the message: {msg}"
        );
        assert_eq!(r.budget().1, 0, "a refused entry must not spend the budget");
        assert!(z.len() < 1 << 20, "fixture is {} bytes", z.len());
    }

    #[test]
    fn the_budget_is_shared_across_the_whole_archive() {
        let bomb = deflate_bomb(1 << 20);
        let one = bomb_expansion(1 << 20);
        let limit = one as u64 + one as u64 / 2;
        let crc = crc32(&vec![b'A'; one]);
        let z = zip_entry(&[
            ("a.txt", 8, &bomb, Some(one as u32), Some(crc)),
            ("b.txt", 8, &bomb, Some(one as u32), Some(crc)),
        ]);

        let r = ZipReader::with_limit(&z, limit).expect("parse");
        let first = r.extract("a.txt").expect("first entry fits");
        assert_eq!(first.len(), one);
        assert!(first.iter().all(|&b| b == b'A'));
        assert_eq!(r.budget(), (limit, one as u64));

        let err = r.extract("b.txt").expect_err("the archive budget is spent");
        let CompressError::DecompressionFailed(msg) = &err else {
            panic!("{err:?}")
        };
        assert!(
            msg.contains(&format!("{one} bytes already decoded")),
            "{msg}"
        );
    }

    #[test]
    fn a_declared_size_over_the_budget_is_refused_before_decoding() {
        let bomb = deflate_bomb(1 << 20);
        let z = zip_entry(&[("huge.txt", 8, &bomb, Some(1 << 30), None)]);
        let r = ZipReader::with_limit(&z, 1 << 20).expect("parse");
        let err = r
            .extract("huge.txt")
            .expect_err("must refuse the declaration");
        let CompressError::DecompressionFailed(msg) = &err else {
            panic!("{err:?}")
        };
        assert!(msg.contains("1073741824 declared"), "{msg}");
        assert_eq!(
            r.budget().1,
            0,
            "nothing may be decoded to refuse a declaration"
        );
    }

    #[test]
    fn a_stored_entry_lying_about_its_size_is_stopped() {
        let payload = vec![b'Z'; 1 << 20];
        let z = zip_entry(&[("flat.bin", 0, &payload, Some(1024), None)]);
        let r = ZipReader::with_limit(&z, 1 << 16).expect("parse");
        let err = r.extract("flat.bin").expect_err("must stop at the budget");
        let CompressError::DecompressionFailed(msg) = &err else {
            panic!("{err:?}")
        };
        assert!(msg.contains("1024 declared"), "{msg}");
        assert!(msg.contains("65536"), "{msg}");
    }

    #[test]
    fn five_thousand_entries_still_extract_whole() {
        let body = vec![b'q'; 256];
        let entries: Vec<(String, Vec<u8>)> = (0..5000)
            .map(|i| (format!("dir/f{i:05}.txt"), body.clone()))
            .collect();
        let entries: Vec<RawZipEntry<'_>> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), 0u16, &d[..], None, None))
            .collect();
        let z = zip_entry(&entries);

        let r = ZipReader::new(&z).expect("parse");
        assert_eq!(r.list().len(), 5000);
        let all = r
            .extract_all()
            .expect("every entry fits under the default budget");
        assert_eq!(all.len(), 5000);
        for (i, (name, _, bytes, _, _)) in entries.iter().enumerate() {
            assert_eq!(
                all.get(*name).map(Vec::as_slice),
                Some(&bytes[..]),
                "entry {i}"
            );
        }
        assert_eq!(r.budget(), (default_byte_limit(), 5000 * 256));
    }

    #[test]
    fn the_default_limit_is_the_context_default() {
        assert_eq!(
            default_byte_limit(),
            crate::Ctx::default().max_file_size as u64
        );
    }

    #[test]
    fn every_supported_method_still_decodes_under_a_tight_cap() {
        macro_rules! case {
            ($name:literal) => {{
                let z = include_bytes!(concat!("../testdata/zip_", $name, ".zip"));
                let expected = include_bytes!(concat!("../testdata/zip_", $name, ".expected"));
                let r = ZipReader::with_limit(z, 4096)
                    .unwrap_or_else(|e| panic!("{}/{}: {e}", $name, $name));
                let got = r
                    .extract("readme.txt")
                    .unwrap_or_else(|e| panic!("{}/{}: {e}", $name, $name));
                assert_eq!(got, &expected[..], "{}/{}/readme", $name, $name);
                assert_eq!(
                    r.budget().1,
                    expected.len() as u64,
                    "{}/{} spend",
                    $name,
                    $name
                );
            }};
        }
        case!("text_store");
        case!("text_deflate");
        case!("text_bzip2");
        case!("text_lzma");
        case!("binary_deflate");
        case!("binary_bzip2");
        case!("binary_lzma");
        case!("empty_store");
        case!("empty_bzip2");
        case!("empty_lzma");
        case!("zip64");
        case!("text_m95");
    }

    #[test]
    #[ignore = "10 GB of allocation; run with --release --ignored"]
    fn ten_gigabytes_from_a_1kb_declaration() {
        let target: usize = std::env::var("RGX_ZIP_BOMB_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10 << 30);
        let bomb = deflate_bomb(target);
        let expansion = bomb_expansion(target);
        let z = zip_entry(&[(
            "bomb.txt",
            8,
            &bomb,
            Some(1024),
            Some(crc32(&vec![b'A'; 1024])),
        )]);
        let r = ZipReader::new(&z).expect("parse");
        std::eprintln!(
            "zip on disk {} B, header declares {} B, real expansion {} B, budget {} B",
            z.len(),
            r.list()[0].size,
            expansion,
            r.budget().0
        );

        let t = std::time::Instant::now();
        let err = r.extract("bomb.txt").expect_err("stopped");
        let bounded = t.elapsed();
        assert!(matches!(err, CompressError::DecompressionFailed(_)));
        std::eprintln!("capped at default: {bounded:?}");

        for limit in [64 << 20, 8 << 20] {
            let t = std::time::Instant::now();
            let err = ZipReader::with_limit(&z, limit)
                .expect("parse")
                .extract("bomb.txt");
            std::eprintln!(
                "capped at {limit:>12}: {:?} ({})",
                t.elapsed(),
                err.err().map(|_| "refused").unwrap_or("extracted")
            );
        }

        let t = std::time::Instant::now();
        let whole = DeflateDecoder::new()
            .decode(&bomb)
            .map(|v| v.len())
            .unwrap_or(0);
        std::eprintln!("uncapped:          {:?} -> {whole} B", t.elapsed());
        assert_eq!(whole, expansion);
    }

    #[test]
    fn test_zip_third_party_vectors() {
        macro_rules! case {
            ($name:literal) => {{
                let data = include_bytes!(concat!("../testdata/zip_", $name, ".zip"));
                let expected = include_bytes!(concat!("../testdata/zip_", $name, ".expected"));
                let r = ZipReader::new(data).unwrap_or_else(|e| panic!("zip_{}: {e}", $name));
                assert_eq!(r.list().len(), 2, "zip_{} entries", $name);
                assert_eq!(
                    r.extract("readme.txt")
                        .unwrap_or_else(|e| panic!("zip_{}: {e}", $name)),
                    expected,
                    "zip_{} readme",
                    $name
                );
                let mut rev: Vec<u8> = expected.to_vec();
                rev.reverse();
                assert_eq!(
                    r.extract("nested/inner.bin")
                        .unwrap_or_else(|e| panic!("zip_{}: {e}", $name)),
                    rev,
                    "zip_{} nested",
                    $name
                );
            }};
        }
        case!("empty_store");
        case!("empty_deflate");
        case!("text_store");
        case!("text_deflate");
        case!("text_bzip2");
        case!("text_lzma");
        case!("binary_store");
        case!("binary_deflate");
        case!("binary_bzip2");
        case!("binary_lzma");
        case!("zip64");
    }

    #[test]
    fn test_unknown_method_is_refused() {
        let raw = zip_entry(&[("readme.txt", 98, b"data", Some(4), Some(crc32(b"data")))]);
        let r = ZipReader::new(&raw).expect("parse");
        let err = r.extract("readme.txt").expect_err("must refuse ppmd");
        assert!(matches!(err, CompressError::InvalidFormat(_)));
    }

    #[test]
    fn test_method_93_zstd_decodes() {
        let frame = b"\x28\xb5\x2f\xfd\x04\x58\x61\x00\x00hello zstd\\n\xca\xfb\x72\x73";
        let original = b"hello zstd\\n";
        let raw = zip_entry(&[(
            "readme.txt",
            93,
            frame,
            Some(original.len() as u32),
            Some(crc32(original)),
        )]);
        let r = ZipReader::new(&raw).expect("parse");
        assert_eq!(r.extract("readme.txt").expect("extract zstd"), original);
    }

    #[test]
    fn test_method_95_decodes() {
        let data = include_bytes!("../testdata/zip_text_m95.zip");
        let expected = include_bytes!("../testdata/zip_text_m95.expected");
        let r = ZipReader::new(data).expect("parse");
        assert_eq!(r.extract("readme.txt").expect("extract"), &expected[..]);
    }

    #[test]
    fn test_rejects_non_zip() {
        assert!(ZipReader::new(b"not a zip at all").is_err());
    }

    #[test]
    fn test_truncated_never_panics() {
        let data = include_bytes!("../testdata/zip_text_deflate.zip");
        for cut in (0..data.len()).step_by(97) {
            let _ = ZipReader::new(&data[..cut]);
        }
    }

    struct RawSpec<'a> {
        name: &'a str,
        flags: u16,
        payload: &'a [u8],
        local_csize: u32,
        local_size: u32,
        central_csize: u32,
        central_size: u32,
        extra: &'a [u8],
    }

    fn zip_entry_raw(s: RawSpec<'_>) -> Vec<u8> {
        let RawSpec {
            name,
            flags,
            payload,
            local_csize,
            local_size,
            central_csize,
            central_size,
            extra,
        } = s;
        let crc = crc32(payload);
        let mut out = Vec::new();
        let offset = 0u32;

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // store
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&local_csize.to_le_bytes());
        out.extend_from_slice(&local_size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(extra);
        out.extend_from_slice(payload);

        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&[0u8; 4]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&central_csize.to_le_bytes());
        central.extend_from_slice(&central_size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        // comment len (2), disk number (2), internal (2), external (4)
        central.extend_from_slice(&[0u8; 10]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
        central.extend_from_slice(extra);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn zip64_extra(values: &[u64]) -> Vec<u8> {
        let mut body = Vec::new();
        for v in values {
            body.extend_from_slice(&v.to_le_bytes());
        }
        let mut out = Vec::new();
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn a_zip64_extra_field_supplies_the_saturated_sizes() {
        let payload = b"data";
        let extra = zip64_extra(&[payload.len() as u64, payload.len() as u64]);
        let z = zip_entry_raw(RawSpec {
            name: "z64.txt",
            flags: 0,
            payload,
            local_csize: payload.len() as u32,
            local_size: payload.len() as u32,
            central_csize: SAT_U32,
            central_size: SAT_U32, // both central sizes saturated
            extra: &extra,
        });

        let r = ZipReader::new(&z).expect("parse");
        assert_eq!(r.list().len(), 1);
        assert_eq!(r.list()[0].size, 4, "the 32-bit slot is saturated");
        assert_eq!(r.list()[0].compressed_size, 4);
        assert_eq!(r.extract("z64.txt").expect("extract"), payload);
    }

    #[test]
    fn a_zip64_size_past_4gib_is_refused() {
        let payload = b"tiny";
        let too_big = u32::MAX as u64 + 1;
        let extra = zip64_extra(&[too_big, payload.len() as u64]);
        let z = zip_entry_raw(RawSpec {
            name: "big.txt",
            flags: 0,
            payload,
            local_csize: payload.len() as u32,
            local_size: payload.len() as u32,
            central_csize: SAT_U32,
            central_size: SAT_U32,
            extra: &extra,
        });
        let err = ZipReader::new(&z).expect_err("must refuse");
        assert!(matches!(err, CompressError::InvalidFormat(_)), "{err:?}");
    }

    #[test]
    fn an_entry_with_a_data_descriptor_extracts_from_the_central_directory() {
        let payload = b"streamed payload";
        let mut z = zip_entry_raw(RawSpec {
            name: "dd.txt",
            flags: 0x0008, // bit 3: trailing data descriptor
            payload,
            local_csize: 0,
            local_size: 0,
            central_csize: payload.len() as u32,
            central_size: payload.len() as u32,
            extra: &[],
        });
        let cd_start = z
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory");
        let mut descriptor = Vec::new();
        descriptor.extend_from_slice(b"PK\x07\x08");
        descriptor.extend_from_slice(&crc32(payload).to_le_bytes());
        descriptor.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        descriptor.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.splice(cd_start..cd_start, descriptor);
        let eocd = z.len() - 22;
        let old = u32::from_le_bytes([z[eocd + 16], z[eocd + 17], z[eocd + 18], z[eocd + 19]]);
        let new = old + 16;
        z[eocd + 16..eocd + 20].copy_from_slice(&new.to_le_bytes());

        let r = ZipReader::new(&z).expect("parse");
        let e = &r.list()[0];
        assert_eq!(e.size, payload.len() as u32);
        assert_eq!(
            r.extract("dd.txt").expect("extract"),
            payload,
            "central directory sizes win over the zero local header"
        );
    }

    #[test]
    fn the_zip64_eocd_is_read_through_its_locator() {
        let payload = b"zip64 counts";
        let mut z = zip_entry(&[("c.txt", 0, payload, None, None)]);
        z.truncate(z.len() - 22);
        let cd_offset = z
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory");
        let eocd64_off = z.len() as u64;
        let cd_size = eocd64_off - cd_offset as u64;

        z.extend_from_slice(b"PK\x06\x06"); // zip64 EOCD
        z.extend_from_slice(&44u64.to_le_bytes()); // record size after these 12 bytes
        z.extend_from_slice(&45u16.to_le_bytes()); // version made by
        z.extend_from_slice(&45u16.to_le_bytes()); // version needed
        z.extend_from_slice(&0u32.to_le_bytes()); // disk
        z.extend_from_slice(&0u32.to_le_bytes()); // disk with CD
        z.extend_from_slice(&1u64.to_le_bytes()); // entries on this disk
        z.extend_from_slice(&1u64.to_le_bytes()); // total entries
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&(cd_offset as u64).to_le_bytes());

        z.extend_from_slice(b"PK\x06\x07"); // zip64 locator
        z.extend_from_slice(&0u32.to_le_bytes()); // disk with zip64 EOCD
        z.extend_from_slice(&eocd64_off.to_le_bytes());
        z.extend_from_slice(&1u32.to_le_bytes()); // total disks

        z.extend_from_slice(b"PK\x05\x06"); // EOCD, fields saturated
        z.extend_from_slice(&[0u8; 4]);
        z.extend_from_slice(&0xFFFFu16.to_le_bytes());
        z.extend_from_slice(&0xFFFFu16.to_le_bytes());
        z.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        z.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());

        let r = ZipReader::new(&z).expect("parse through the zip64 records");
        assert_eq!(r.list().len(), 1);
        assert_eq!(r.extract("c.txt").expect("extract"), payload);
    }

    #[test]
    fn an_eocd_signature_inside_the_comment_is_not_the_record() {
        let mut z = zip_entry(&[("c.txt", 0, b"x", None, None)]);
        z.truncate(z.len() - 2);
        let mut comment = b"PK\x05\x06".to_vec();
        comment.extend_from_slice(&[0u8; 30]);
        z.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        z.extend_from_slice(&comment);

        let r = ZipReader::new(&z).expect("the real EOCD wins");
        assert_eq!(r.list().len(), 1);
        assert_eq!(r.extract("c.txt").expect("extract"), b"x");
    }

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: Vec<(&'static str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("zeros", vec![0u8; 256]),
            ("zip", zip_entry(&[("a.txt", 0, b"hi", None, None)])),
            ("sig", b"PK\x05\x06".to_vec()),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 200, "zip", |data| {
            let _ = ZipReader::new(data);
        });
    }

    #[test]
    fn extract_index_stream_matches_extract_and_stops_early() {
        let z = zip_entry(&[("a.txt", 0, b"hello stream zip", None, None)]);
        let r = ZipReader::new(&z).expect("valid zip");
        let mut got = Vec::new();
        let stopped = r
            .extract_index_stream(0, |c| {
                got.extend_from_slice(c);
                true
            })
            .expect("stream extract");
        assert!(!stopped);
        assert_eq!(got, b"hello stream zip");

        let r2 = ZipReader::new(&z).expect("valid zip");
        let early = r2.extract_index_stream(0, |_| false).expect("early");
        assert!(early);
    }
}
