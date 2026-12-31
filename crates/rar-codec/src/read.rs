// SPDX-License-Identifier: AGPL-3.0-only

//! RAR 4.x and RAR 5.0 container parser, solid-group cache, and multivolume assembler.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::crc32::crc32;
use crate::vint;
use crate::{Error, Result};

const MAGIC4: &[u8; 7] = b"Rar!\x1a\x07\x00";
const MAGIC5: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

/// RAR 4.x store compression method (`0x30`; RAR 5.0 uses `0`).
pub const METHOD_STORE: u8 = 0x30;

// RAR 5.0 common header flags (technote: "General archive block format").
const H_EXTRA: u64 = 0x0001;
const H_DATA: u64 = 0x0002;
const H_SPLIT_BEFORE: u64 = 0x0008;
const H_SPLIT_AFTER: u64 = 0x0010;

// RAR 5.0 header types.
const T_MAIN: u64 = 1;
const T_FILE: u64 = 2;
const T_SERVICE: u64 = 3;
const T_END: u64 = 5;

// RAR 5.0 file flags.
const F_DIRECTORY: u64 = 0x0001;
const F_HAS_MTIME: u64 = 0x0002;
const F_HAS_CRC: u64 = 0x0004;
const F_SIZE_UNKNOWN: u64 = 0x0008;

// RAR 5.0 main archive flags.
const A_VOLUME: u64 = 0x0001;
const A_HAS_VOLNUM: u64 = 0x0002;

// RAR 5.0 extra-area record types (file and service headers).
const X_ENCRYPTION: u64 = 0x01;
const X_REDIRECTION: u64 = 0x05;

// RAR 4.x header types.
const R4_MAIN: u8 = 0x73;
const R4_FILE: u8 = 0x74;
const R4_END: u8 = 0x7b;

// RAR 4.x main header flags.
const R4_MHD_VOLUME: u16 = 0x0001;

// RAR 4.x file header flags.
const R4_LHD_SPLIT_BEFORE: u16 = 0x0001;
const R4_LHD_SPLIT_AFTER: u16 = 0x0002;
const R4_LHD_DIRECTORY: u16 = 0x00E0;
const R4_LHD_PASSWORD: u16 = 0x0004;
const R4_LHD_LARGE: u16 = 0x0100;
const R4_LHD_UNICODE: u16 = 0x0200;

/// Which RAR family an archive belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `Rar!\x1a\x07\x00` — the "RAR4"/RAR 2.9-4.x family.
    Rar4,
    /// `Rar!\x1a\x07\x01\x00` — RAR 5.x.
    Rar5,
}

/// Archive entry type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    /// Symbolic link (RAR5 redirection types `1..=3`); payload holds target.
    Symlink,
    /// Hard link (RAR5 redirection type `4`).
    Hardlink,
    /// RAR5 service block (e.g. archive comment).
    Service,
}

/// One archive member, borrowed from the input buffer.
#[derive(Debug, Clone)]
pub struct Entry<'a> {
    /// Member name (UTF-8, lossy-decoded).
    pub name: Cow<'a, str>,
    pub kind: EntryKind,
    /// Uncompressed size in bytes (ignored when [`Entry::size_unknown`] is set).
    pub unpacked_size: u64,
    /// Extraction runs until end of packed data area.
    pub size_unknown: bool,
    /// Size of the packed data area in the archive.
    pub packed_size: u64,
    /// Compression method (`0` in RAR5, `0x30` in RAR4 for stored entries).
    pub method: u8,
    /// RAR5 compression version (`0` = classic, `1` = RAR 7.x).
    pub compression_version: u8,
    /// Required dictionary size in bytes (RAR5: 128 KB << N).
    pub dictionary_size: u64,
    /// Solid flag: dictionary persists from the previous file.
    pub solid: bool,
    /// Host OS: 0 = Windows, 1 = Unix.
    pub host_os: u8,
    /// CRC-32 of the *unpacked* data, when recorded.
    pub crc32: Option<u32>,
    /// Raw mtime (Unix time when host is Unix), when recorded.
    pub mtime: Option<u32>,
    /// True when the payload is encrypted.
    pub encrypted: bool,
    /// True when the packed data started in a previous volume.
    pub split_before: bool,
    /// True when the packed data continues in the next volume.
    pub split_after: bool,
    /// Payload byte offset in the archive, if present.
    pub data_offset: Option<usize>,
}

/// Contiguous slice of an entry's packed payload within one volume.
#[derive(Debug, Clone, Copy)]
struct Chunk {
    volume: usize,
    offset: usize,
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Extra {
    None,
    Redirect { kind: u64 },
    Encrypted,
}

/// Cached solid-group decoder state across `extract` calls.
#[allow(clippy::large_enum_variant)]
enum SolidCache {
    Empty,
    Decoded {
        start: usize,
        through: usize,
        decoder: SolidDecoder,
        outputs: BTreeMap<usize, Vec<u8>>,
    },
}

#[allow(clippy::large_enum_variant)]
enum SolidDecoder {
    Rar5(crate::unpack::Unpacker),
    Rar4(crate::unpack3::Unpacker3),
}

impl core::fmt::Debug for SolidCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SolidCache::Empty => f.write_str("SolidCache::Empty"),
            SolidCache::Decoded {
                start,
                through,
                outputs,
                ..
            } => f
                .debug_struct("SolidCache::Decoded")
                .field("start", start)
                .field("through", through)
                .field("outputs", outputs)
                .finish(),
        }
    }
}

/// Parsed RAR archive view.
pub struct Archive<'a> {
    pub format: Format,
    /// True if headers are encrypted (RAR5 archive encryption block).
    pub encrypted: bool,
    /// True when the main header declares a multivolume set.
    pub multivolume: bool,
    /// Volume number for a non-first volume (1 = second volume, ...).
    pub volume_number: Option<u64>,
    entries: Vec<Entry<'a>>,
    chunks: Vec<Chunk>,
    entry_chunks: Vec<Vec<usize>>,
    volumes: Vec<&'a [u8]>,
    solid: RefCell<SolidCache>,
}

impl core::fmt::Debug for Archive<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Archive")
            .field("format", &self.format)
            .field("encrypted", &self.encrypted)
            .field("multivolume", &self.multivolume)
            .field("volume_number", &self.volume_number)
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl<'a> Archive<'a> {
    /// Open a single RAR4/RAR5 volume, verifying RAR5 header CRCs.
    pub fn open(data: &'a [u8]) -> Result<Self> {
        Self::parse(data, true)
    }

    /// Open a single volume without enforcing RAR5 header CRCs.
    pub fn open_lenient(data: &'a [u8]) -> Result<Self> {
        Self::parse(data, false)
    }

    /// Open an ordered multivolume set and reassemble split entries.
    pub fn open_multi(volumes: &[&'a [u8]]) -> Result<Self> {
        if volumes.is_empty() {
            return Err(Error::Malformed("open_multi needs at least one volume"));
        }
        let mut arc = Self::parse(volumes[0], true)?;
        arc.multivolume = true;
        arc.volumes = volumes.to_vec();
        for (vi, vol) in volumes.iter().enumerate().skip(1) {
            let mut next = Self::parse(vol, true)?;
            if next.format != arc.format {
                return Err(Error::Malformed("volumes are of different RAR formats"));
            }
            if next.volume_number != Some(vi as u64) {
                return Err(Error::Malformed("volumes are out of order"));
            }
            arc.append_volume(vi, &mut next)?;
        }
        arc.reject_incomplete()?;
        Ok(arc)
    }

    /// Archive entries in header order.
    pub fn entries(&self) -> &[Entry<'a>] {
        &self.entries
    }

    /// Extract an entry's uncompressed payload.
    pub fn extract(&self, entry: &Entry<'a>) -> Result<Vec<u8>> {
        let idx = self
            .entries
            .iter()
            .position(|e| {
                core::ptr::eq(e, entry)
                    || (e.name == entry.name && e.data_offset == entry.data_offset)
            })
            .ok_or(Error::Malformed("entry does not belong to this archive"))?;
        self.extract_index(idx)
    }

    /// Extract the member at `idx` in [`Archive::entries`].
    pub fn extract_index(&self, idx: usize) -> Result<Vec<u8>> {
        self.extract_index_with(idx, false)
    }

    /// Extract member `idx`, taking ownership from the solid cache when possible.
    pub fn extract_index_taking(&self, idx: usize) -> Result<Vec<u8>> {
        self.extract_index_with(idx, true)
    }

    /// Stream every `File` member in archive order without retaining decoded
    /// solid-group outputs in memory. Stops early if `on_member` returns `false`.
    pub fn extract_all_stream<F: FnMut(usize, Vec<u8>) -> bool>(
        &self,
        mut on_member: F,
    ) -> Result<()> {
        for idx in 0..self.entries.len() {
            let out = self.extract_index_taking(idx)?;
            if !on_member(idx, out) {
                break;
            }
        }
        Ok(())
    }

    fn extract_index_with(&self, idx: usize, take_out: bool) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get(idx)
            .ok_or(Error::Malformed("entry index out of range"))?;
        if entry.encrypted {
            return Err(Error::Unsupported("encrypted payload"));
        }
        if entry.split_before || entry.split_after {
            let have = self.entry_chunks[idx]
                .iter()
                .map(|&ci| self.chunks[ci].len)
                .sum::<usize>();
            if entry.split_after || have as u64 != entry.packed_size {
                return Err(Error::Unsupported("member spans volumes"));
            }
        }
        // Route solid members (and group heads) through the shared solid cache.
        let starts_solid = self.entries.get(idx + 1).is_some_and(|next| next.solid);
        if entry.solid || starts_solid {
            return self.extract_solid_with(idx, take_out);
        }
        let packed = self.packed_bytes_for(idx)?;
        let out = if entry.method == 0 || entry.method == METHOD_STORE {
            packed.into_owned()
        } else if self.format == Format::Rar5 {
            let (unp, dict) = if entry.size_unknown {
                (None, entry.dictionary_size)
            } else {
                let capped = entry.dictionary_size.min(
                    entry
                        .unpacked_size
                        .saturating_mul(2)
                        .max(64 * 1024)
                        .next_power_of_two(),
                );
                (Some(entry.unpacked_size), capped)
            };
            crate::unpack::unpack(&packed, unp, dict)?
        } else {
            crate::unpack3::unpack(&packed, entry.unpacked_size)?
        };
        if let Some(want) = entry.crc32
            && !entry.split_after
            && !entry.split_before
        {
            let got = crc32(&out);
            if got != want {
                return Err(Error::BadCrc("file data"));
            }
        }
        Ok(out)
    }

    fn packed_bytes_for(&self, idx: usize) -> Result<Cow<'a, [u8]>> {
        let indices = &self.entry_chunks[idx];
        if indices.is_empty() {
            return Ok(Cow::Borrowed(&[]));
        }
        if indices.len() == 1 {
            let c = self.chunks[indices[0]];
            let vol = self
                .volumes
                .get(c.volume)
                .copied()
                .ok_or(Error::Truncated)?;
            let end = c.offset.checked_add(c.len).ok_or(Error::Truncated)?;
            let s = vol.get(c.offset..end).ok_or(Error::Truncated)?;
            return Ok(Cow::Borrowed(s));
        }
        let mut out = Vec::new();
        for &ci in indices {
            let c = self.chunks[ci];
            let vol = self
                .volumes
                .get(c.volume)
                .copied()
                .ok_or(Error::Truncated)?;
            let end = c.offset.checked_add(c.len).ok_or(Error::Truncated)?;
            out.extend_from_slice(vol.get(c.offset..end).ok_or(Error::Truncated)?);
        }
        Ok(Cow::Owned(out))
    }

    /// True if entry `idx` carries packed payload bytes.
    fn has_data(&self, idx: usize) -> bool {
        !self.entry_chunks[idx].is_empty()
    }

    /// Decode the solid group up through `idx` and return `idx`'s payload.
    fn extract_solid_with(&self, idx: usize, take_out: bool) -> Result<Vec<u8>> {
        const MAX_SOLID_UNKNOWN_OUT: u64 = 512 << 20;
        let mut start = idx;
        while start > 0 && (self.entries[start].solid || !self.has_data(start)) {
            start -= 1;
        }
        let mut end = idx + 1;
        while end < self.entries.len() && (self.entries[end].solid || !self.has_data(end)) {
            end += 1;
        }
        if self.entries[start..end].iter().enumerate().any(|(off, e)| {
            self.has_data(start + off)
                && e.size_unknown
                && e.method != 0
                && e.method != METHOD_STORE
        }) {
            return Err(Error::Malformed(
                "solid group contains member with unknown size",
            ));
        }

        let mut cache = self.solid.borrow_mut();
        let same_group = matches!(&*cache, SolidCache::Decoded { start: s, .. } if *s == start);
        if !same_group {
            let decoder = match self.format {
                Format::Rar5 => {
                    let dict = self.entries[start..end]
                        .iter()
                        .map(|e| e.dictionary_size)
                        .max()
                        .unwrap_or(0);
                    SolidDecoder::Rar5(crate::unpack::Unpacker::new(dict))
                }
                Format::Rar4 => {
                    const RAR4_MAX_WINDOW: u64 = 0x40000 * 16;
                    let total: u64 = self.entries[start..end]
                        .iter()
                        .map(|e| e.unpacked_size)
                        .fold(0u64, u64::saturating_add)
                        .min(RAR4_MAX_WINDOW);
                    let window = if total >= RAR4_MAX_WINDOW {
                        RAR4_MAX_WINDOW as usize
                    } else {
                        1usize << (64 - (total | 1).leading_zeros())
                    };
                    SolidDecoder::Rar4(crate::unpack3::Unpacker3::new(window))
                }
            };
            *cache = SolidCache::Decoded {
                start,
                through: start,
                decoder,
                outputs: BTreeMap::new(),
            };
        }
        if let SolidCache::Decoded { outputs, .. } = &mut *cache {
            if take_out {
                if let Some(v) = outputs.remove(&idx) {
                    return Ok(v);
                }
            } else if let Some(v) = outputs.get(&idx) {
                return Ok(v.clone());
            }
        }
        let mut group_bytes = 0u64;
        loop {
            let (through, decoder, outputs) = match &mut *cache {
                SolidCache::Decoded {
                    through,
                    decoder,
                    outputs,
                    ..
                } => (through, decoder, outputs),
                SolidCache::Empty => unreachable!(),
            };
            if *through > idx {
                break;
            }
            let i = *through;
            if !self.has_data(i) {
                *through = i + 1;
                if i == idx {
                    return Ok(Vec::new());
                }
                continue;
            }
            let e = &self.entries[i];
            let decoded = match decoder {
                SolidDecoder::Rar5(unpacker) => {
                    let target = if e.size_unknown {
                        None
                    } else {
                        Some(e.unpacked_size)
                    };
                    let packed = self.packed_bytes_for(i)?;
                    if e.method == 0 {
                        unpacker.write_stored(&packed);
                        Ok(packed.into_owned())
                    } else {
                        unpacker.begin_member(target);
                        unpacker.run(&packed).and_then(|()| unpacker.finish())
                    }
                }
                SolidDecoder::Rar4(unpacker) => {
                    let packed = self.packed_bytes_for(i)?;
                    if e.method == METHOD_STORE {
                        unpacker.write_stored(&packed)?;
                        Ok(packed.into_owned())
                    } else if !(0x31..=0x35).contains(&e.method) {
                        Err(Error::Unsupported("unknown RAR4 compression method"))
                    } else {
                        unpacker.run_member(&packed, e.unpacked_size)
                    }
                }
            };
            let out = match decoded {
                Ok(out) => out,
                Err(err) => {
                    *cache = SolidCache::Empty;
                    return Err(err);
                }
            };
            group_bytes = group_bytes.saturating_add(out.len() as u64);
            if group_bytes > MAX_SOLID_UNKNOWN_OUT {
                *cache = SolidCache::Empty;
                return Err(Error::Malformed("solid group exceeds byte cap"));
            }
            if let Some(want) = e.crc32
                && crc32(&out) != want
            {
                *cache = SolidCache::Empty;
                return Err(Error::BadCrc("file data"));
            }
            *through = i + 1;
            if i == idx {
                if take_out {
                    return Ok(out);
                }
                outputs.insert(i, out.clone());
                return Ok(out);
            }
            if !take_out {
                outputs.insert(i, out);
            }
        }
        match &mut *cache {
            SolidCache::Decoded { outputs, .. } => {
                if take_out {
                    outputs
                        .remove(&idx)
                        .ok_or(Error::Malformed("solid member was not decoded"))
                } else {
                    outputs
                        .get(&idx)
                        .cloned()
                        .ok_or(Error::Malformed("solid member was not decoded"))
                }
            }
            SolidCache::Empty => unreachable!(),
        }
    }

    /// Merge entries and split chunks from volume `vi`.
    fn append_volume(&mut self, vi: usize, next: &mut Archive<'a>) -> Result<()> {
        for (i, e) in next.entries.iter().enumerate() {
            let mut appended = Vec::with_capacity(next.entry_chunks[i].len());
            for &ci in &next.entry_chunks[i] {
                let c = next.chunks[ci];
                let idx = self.chunks.len();
                self.chunks.push(Chunk {
                    volume: vi,
                    offset: c.offset,
                    len: c.len,
                });
                appended.push(idx);
            }
            if e.split_before {
                let pos = self
                    .entries
                    .iter()
                    .rposition(|prev| prev.name == e.name && prev.unpacked_size == e.unpacked_size);
                match pos {
                    Some(p) => {
                        self.entry_chunks[p].extend(appended);
                        {
                            let incoming_after = e.split_after;
                            let merged = &mut self.entries[p];
                            // Clear `split_before`; clear `split_after` only on the final chunk.
                            merged.split_before = false;
                            if !incoming_after {
                                merged.split_after = false;
                            }
                            merged.packed_size = self.entry_chunks[p]
                                .iter()
                                .map(|&ci| self.chunks[ci].len as u64)
                                .sum();
                            // Only the closing volume carries the unpacked-data CRC.
                            merged.crc32 = e.crc32;
                        }
                        continue;
                    }
                    None => return Err(Error::Malformed("split member with no start")),
                }
            }
            self.entries.push(e.clone());
            self.entry_chunks.push(appended);
        }
        Ok(())
    }

    fn reject_incomplete(&self) -> Result<()> {
        for e in &self.entries {
            if e.split_after {
                return Err(Error::Truncated);
            }
        }
        Ok(())
    }

    fn parse(data: &'a [u8], verify_crc: bool) -> Result<Self> {
        let mut arc = Archive {
            format: Format::Rar5,
            encrypted: false,
            multivolume: false,
            volume_number: None,
            entries: Vec::new(),
            chunks: Vec::new(),
            entry_chunks: Vec::new(),
            volumes: vec![data],
            solid: RefCell::new(SolidCache::Empty),
        };
        let start = find_signature(data)?;
        let mut off = start;
        if data[off..].starts_with(MAGIC5) {
            arc.format = Format::Rar5;
            off += MAGIC5.len();
            arc.parse_rar5(data, off, verify_crc)?;
        } else {
            arc.format = Format::Rar4;
            off += MAGIC4.len();
            arc.parse_rar4(data, off, verify_crc)?;
        }
        Ok(arc)
    }

    fn parse_rar5(&mut self, data: &'a [u8], mut pos: usize, verify_crc: bool) -> Result<()> {
        loop {
            if pos + 4 > data.len() {
                return Err(Error::Truncated);
            }
            let want = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            let mut q = pos + 4;
            let hsize = vint::read_r(data, &mut q)? as usize;
            let body_start = q;
            let body_end = body_start.checked_add(hsize).ok_or(Error::Truncated)?;
            if body_end > data.len() {
                return Err(Error::Truncated);
            }
            let body = &data[body_start..body_end];
            if verify_crc && crc32(&data[pos + 4..body_end]) != want {
                return Err(Error::BadCrc("rar5 header"));
            }

            let mut b = 0usize;
            let htype = vint::read_r(body, &mut b)?;
            let hflags = vint::read_r(body, &mut b)?;
            let _extra_size = if hflags & H_EXTRA != 0 {
                Some(vint::read_r(body, &mut b)? as usize)
            } else {
                None
            };
            let data_size = if hflags & H_DATA != 0 {
                vint::read_r(body, &mut b)? as u64
            } else {
                0
            };

            let mut after = body_end;
            match htype {
                T_MAIN => {
                    let aflags = vint::read_r(body, &mut b)?;
                    self.multivolume = aflags & A_VOLUME != 0;
                    self.volume_number = if aflags & A_HAS_VOLNUM != 0 {
                        Some(vint::read_r(body, &mut b)?)
                    } else {
                        None
                    };
                }
                T_FILE | T_SERVICE => {
                    let data_start = after;
                    let data_end = data_start
                        .checked_add(data_size as usize)
                        .ok_or(Error::Truncated)?;
                    if data_end > data.len() {
                        // Truncated payload: keep the header listing and fail on extract.
                        self.parse_rar5_file(body, &mut b, htype, hflags, data_size, data_start)?;
                        break;
                    }
                    self.parse_rar5_file(body, &mut b, htype, hflags, data_size, data_start)?;
                    after = data_end;
                }
                T_END => {
                    break;
                }
                _ => {}
            }
            pos = after;
        }
        Ok(())
    }

    fn parse_rar5_file(
        &mut self,
        body: &[u8],
        b: &mut usize,
        htype: u64,
        hflags: u64,
        data_size: u64,
        data_start: usize,
    ) -> Result<()> {
        let fflags = vint::read_r(body, b)?;
        let unpacked_size = vint::read_r(body, b)?;
        let _attrs = vint::read_r(body, b)?;
        let mtime = if fflags & F_HAS_MTIME != 0 {
            let t = u32::from_le_bytes(
                body.get(*b..*b + 4)
                    .ok_or(Error::Truncated)?
                    .try_into()
                    .unwrap(),
            );
            *b += 4;
            Some(t)
        } else {
            None
        };
        let file_crc = if fflags & F_HAS_CRC != 0 {
            let c = u32::from_le_bytes(
                body.get(*b..*b + 4)
                    .ok_or(Error::Truncated)?
                    .try_into()
                    .unwrap(),
            );
            *b += 4;
            Some(c)
        } else {
            None
        };
        let cinfo = vint::read_r(body, b)?;
        let host_os = vint::read_r(body, b)? as u8;
        let name_len = usize::try_from(vint::read_r(body, b)?).map_err(|_| Error::Truncated)?;
        let name_end = b.checked_add(name_len).ok_or(Error::Truncated)?;
        let name_bytes = body.get(*b..name_end).ok_or(Error::Truncated)?;
        *b = name_end;

        let mut extra = Extra::None;
        if hflags & H_EXTRA != 0 {
            while *b < body.len() {
                // Extra-area record `Size` counts bytes starting at `Type`.
                let rec_size = vint::read_r(body, b)? as usize;
                let rec_end = (*b)
                    .checked_add(rec_size)
                    .filter(|&e| e <= body.len())
                    .ok_or(Error::Malformed("extra record size out of range"))?;
                let rec_type = vint::read_r(body, b)?;
                match rec_type {
                    X_ENCRYPTION => extra = Extra::Encrypted,
                    X_REDIRECTION => {
                        let kind = vint::read_r(body, b)?;
                        extra = Extra::Redirect { kind };
                    }
                    _ => {}
                }
                *b = rec_end;
            }
        }

        // RAR5 cinfo masks: 0x003f=version, 0x0040=solid, 0x0380=method (>>7), 0x7c00=dict_exp (>>10).
        let method = ((cinfo >> 7) & 0x7) as u8;
        let version = (cinfo & 0x3f) as u8;
        let solid = cinfo & 0x40 != 0;
        let dict_exp = ((cinfo >> 10) & 0x1f) as u32;
        // Reject dictionaries above 1 GiB (exponent > 13) to bound window allocations.
        if dict_exp > 13 {
            return Err(Error::Malformed(
                "dictionary larger than this reader supports (max 1 GiB)",
            ));
        }
        let dictionary_size = 128 * 1024u64 * (1u64 << dict_exp);

        let kind = match extra {
            Extra::Redirect { kind: k } => match k {
                1..=3 => EntryKind::Symlink,
                4 => EntryKind::Hardlink,
                _ => EntryKind::File,
            },
            _ => {
                if htype == T_SERVICE {
                    EntryKind::Service
                } else if fflags & F_DIRECTORY != 0 {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                }
            }
        };

        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let split_before = hflags & H_SPLIT_BEFORE != 0;
        let split_after = hflags & H_SPLIT_AFTER != 0;
        let has_payload = data_size > 0 && kind != EntryKind::Directory;

        self.entries.push(Entry {
            name: Cow::Owned(name),
            kind,
            unpacked_size,
            size_unknown: fflags & F_SIZE_UNKNOWN != 0,
            packed_size: data_size,
            method,
            compression_version: version,
            dictionary_size,
            solid,
            host_os,
            crc32: file_crc,
            mtime,
            encrypted: extra == Extra::Encrypted,
            split_before,
            split_after,
            data_offset: if has_payload { Some(data_start) } else { None },
        });
        let mut entry_chunks = Vec::new();
        if has_payload {
            let ci = self.chunks.len();
            self.chunks.push(Chunk {
                volume: 0,
                offset: data_start,
                len: data_size as usize,
            });
            entry_chunks.push(ci);
        }
        self.entry_chunks.push(entry_chunks);
        Ok(())
    }

    fn parse_rar4(&mut self, data: &'a [u8], mut pos: usize, _verify_crc: bool) -> Result<()> {
        loop {
            if pos + 7 > data.len() {
                return Err(Error::Truncated);
            }
            let _want = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap());
            let btype = data[pos + 2];
            let flags = u16::from_le_bytes(data[pos + 3..pos + 5].try_into().unwrap());
            let hsize = u16::from_le_bytes(data[pos + 5..pos + 7].try_into().unwrap()) as usize;
            if hsize < 7 || pos + hsize > data.len() {
                return Err(Error::Truncated);
            }
            // RAR4 16-bit header CRC is not enforced; data CRC is checked on extract.
            let body = &data[pos + 7..pos + hsize];
            let mut after = pos + hsize;

            match btype {
                R4_MAIN => {
                    self.multivolume = flags & R4_MHD_VOLUME != 0;
                }
                R4_FILE => {
                    self.parse_rar4_file(data, body, flags, after)?;
                    let packed = self.entries.last().map(|e| e.packed_size).unwrap_or(0) as usize;
                    after = after.checked_add(packed).ok_or(Error::Truncated)?;
                    if after > data.len() {
                        // Truncated payload: retain entry listing and fail on extract.
                        break;
                    }
                }
                R4_END => break,
                _ => {
                    // Non-file blocks omit data-area size here; advance to `after`.
                }
            }
            pos = after;
        }
        Ok(())
    }

    fn parse_rar4_file(
        &mut self,
        _data: &'a [u8],
        body: &[u8],
        flags: u16,
        data_start: usize,
    ) -> Result<()> {
        if body.len() < 25 {
            return Err(Error::Malformed("rar4 file header too short"));
        }
        let mut p = 0usize;
        let mut packed = u32::from_le_bytes(body[p..p + 4].try_into().unwrap()) as u64;
        p += 4;
        let unpacked = u32::from_le_bytes(body[p..p + 4].try_into().unwrap()) as u64;
        p += 4;
        let host_os = body[p];
        p += 1;
        let file_crc = u32::from_le_bytes(body[p..p + 4].try_into().unwrap());
        p += 4;
        let mtime = u32::from_le_bytes(body[p..p + 4].try_into().unwrap());
        p += 4;
        let _unpack_ver = body[p];
        p += 1;
        let method = body[p];
        p += 1;
        let name_len = u16::from_le_bytes(body[p..p + 2].try_into().unwrap()) as usize;
        p += 2;
        if flags & R4_LHD_LARGE != 0 {
            // Keep low 32-bit size halves (large-file high words follow the filename).
            packed &= 0xFFFF_FFFF;
        }
        let _attrs = u32::from_le_bytes(body[p..p + 4].try_into().unwrap());
        p += 4;
        let name_end = p.checked_add(name_len).ok_or(Error::Truncated)?;
        let name_bytes = body.get(p..name_end).ok_or(Error::Truncated)?;

        let is_dir = (flags & R4_LHD_DIRECTORY) == R4_LHD_DIRECTORY;
        let name = if flags & R4_LHD_UNICODE != 0 {
            // Unicode names append an encoded suffix after NUL; fall back to ANSI prefix.
            String::from_utf8_lossy(name_bytes).into_owned()
        } else {
            String::from_utf8_lossy(name_bytes).into_owned()
        };

        self.entries.push(Entry {
            name: Cow::Owned(name),
            kind: if is_dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            unpacked_size: unpacked,
            size_unknown: false,
            packed_size: packed,
            method,
            compression_version: 0,
            dictionary_size: 0,
            solid: flags & 0x0010 != 0, // LHD_SOLID
            host_os,
            crc32: Some(file_crc),
            mtime: Some(mtime),
            encrypted: flags & R4_LHD_PASSWORD != 0 && !is_dir,
            split_before: flags & R4_LHD_SPLIT_BEFORE != 0,
            split_after: flags & R4_LHD_SPLIT_AFTER != 0,
            data_offset: if packed > 0 { Some(data_start) } else { None },
        });
        let mut entry_chunks = Vec::new();
        if packed > 0 {
            let ci = self.chunks.len();
            self.chunks.push(Chunk {
                volume: 0,
                offset: data_start,
                len: packed as usize,
            });
            entry_chunks.push(ci);
        }
        self.entry_chunks.push(entry_chunks);
        Ok(())
    }
}

/// Locate the RAR4/RAR5 signature (allowing a leading SFX stub).
fn find_signature(data: &[u8]) -> Result<usize> {
    if data.starts_with(MAGIC5) || data.starts_with(MAGIC4) {
        return Ok(0);
    }
    const PREFIX: &[u8; 6] = b"Rar!\x1a\x07";
    let limit = data.len().min(1 << 20);
    let window = &data[..limit];
    let mut off = 0usize;
    while let Some(rel) = find_sub(&window[off..], PREFIX) {
        let pos = off + rel;
        let tail = &window[pos..];
        if tail.starts_with(MAGIC5) || tail.starts_with(MAGIC4) {
            return Ok(pos);
        }
        off = pos + 1;
    }
    if data.starts_with(&MAGIC5[..data.len().min(MAGIC5.len())]) && data.len() < MAGIC5.len() {
        return Err(Error::Truncated);
    }
    if data.starts_with(b"Rar!") && data.len() < MAGIC4.len() {
        return Err(Error::Truncated);
    }
    Err(Error::BadMagic)
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
