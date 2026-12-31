// SPDX-License-Identifier: AGPL-3.0-only
//
// The framing and the metadata below were learned from borg 1.2's own
// implementation, which is the description of the format that exists; the
// code here is rgx's own. The provenance is recorded in `NOTICE`.

//! Borg 1.2 repository segment (`BORG_SEG`) reader.
//!
//! Entries are `crc32(4) | size(4) | tag(1) [| id(32) | payload]` where `size` includes
//! the 4-byte CRC itself and `crc32` covers `size..end`. Unencrypted/authenticated envelopes
//! (`type(1) | compressor(2) | body`) are decompressed and their MessagePack item sequences
//! matched to chunk IDs within the segment; encrypted envelopes report metadata structure only.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::compress::crc32::crc32_update;
use rgx_core::compress::lzma::LzmaDecoder;
use rgx_core::compress::{ZlibDecoder, ZstdDecoder};
use rgx_core::{Adapter, Outcome, Result, bail, decline};

use crate::budget;
use crate::lz4::Lz4Decoder;
use crate::msgpack::{Decoder as Msgpack, Value};

const MAGIC: &[u8; 8] = b"BORG_SEG";

/// The entry tags, from `borg/repository.py`.
const TAG_PUT: u8 = 0;
const TAG_DELETE: u8 = 1;
const TAG_COMMIT: u8 = 2;

/// Borg key-envelope types (`repository.py` / `crypto/key.py`).
const TYPE_PLAINTEXT: u8 = 0x02;
const TYPE_AUTHENTICATED_BLAKE2: u8 = 0x06;
const TYPE_AUTHENTICATED: u8 = 0x07;

/// The compressor tags, from `borg/compress.pyx`.
const COMP_NONE: [u8; 2] = [0x00, 0x00];
const COMP_LZ4: [u8; 2] = [0x01, 0x00];
const COMP_LZMA: [u8; 2] = [0x02, 0x00];
const COMP_ZSTD: [u8; 2] = [0x03, 0x00];
const COMP_ZLIB: [u8; 2] = [0x08, 0x00];

/// Per-entry decompression cap (64 MiB).
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

const STRUCTURE_MEMBER: &str = "borg.txt";

pub struct Borg;

impl Adapter for Borg {
    fn name(&self) -> &'static str {
        "borg"
    }

    /// Segments carry no extension (`data/0/N`); matched by `BORG_SEG` magic.
    fn extensions(&self) -> &'static [&'static str] {
        &[]
    }

    fn magic(&self) -> Option<&'static [u8]> {
        Some(MAGIC)
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut text_out = None;
        let mut members = Vec::new();
        borg_extract_with(data, &mut |out| match out {
            Outcome::Text(_) => {
                text_out = Some(out);
                false
            }
            Outcome::Members(m) => {
                members.extend(m);
                true
            }
            Outcome::Bail(_) => {
                text_out = Some(out);
                false
            }
        })?;
        Ok(text_out.unwrap_or(Outcome::Members(members)))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        borg_extract_with(data, on_outcome)
    }
}

#[inline]
fn starts_with_msgpack_map(payload: &[u8]) -> bool {
    matches!(payload.first().copied(), Some(0x80..=0x8F | 0xDE | 0xDF))
}

fn borg_extract_with(data: &[u8], on_outcome: &mut dyn FnMut(Outcome) -> bool) -> Result<()> {
    if !data.starts_with(MAGIC) {
        decline!("borg: not a segment");
    }
    let entries = parse_entries(data)?;
    if entries.is_empty() {
        bail!("borg: the segment holds no entries");
    }

    let mut puts = 0usize;
    let mut deletes = 0usize;
    let mut commits = 0usize;
    let mut payload_bytes = 0usize;
    for e in &entries {
        match e.tag {
            TAG_PUT => puts += 1,
            TAG_DELETE => deletes += 1,
            TAG_COMMIT => commits += 1,
            _ => {}
        }
        payload_bytes += e.payload.len();
    }

    let mut payloads: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let mut encrypted = false;
    let cap = budget::budget_for_depth(rgx_core::current_depth()).bytes;
    let mut spent: u64 = 0;
    let mut skipped_puts = 0usize;
    for e in &entries {
        if e.tag != TAG_PUT {
            continue;
        }
        match envelope(e.payload)? {
            Envelope::Encrypted => encrypted = true,
            Envelope::Compressed { compressor, body } => {
                if spent >= cap {
                    skipped_puts += 1;
                    continue;
                }
                let payload = decompress(compressor, body)?;
                spent = spent.saturating_add(payload.len() as u64);
                if spent > cap {
                    skipped_puts += 1;
                    continue;
                }
                payloads.insert(e.id, payload);
            }
        }
    }

    let mut text = String::new();
    let _ = writeln!(
        text,
        "borg segment: {} entries ({} put, {} delete, {} commit), {} bytes of payload",
        entries.len(),
        puts,
        deletes,
        commits,
        payload_bytes
    );
    if skipped_puts > 0 {
        let _ = writeln!(
            text,
            "[rgx: borg: {skipped_puts} put entries were not decoded; {cap} bytes of \
             payload is the budget; raise RGX_MAX_MEMBER_BYTES to read them]"
        );
    }

    if encrypted {
        let _ = writeln!(
            text,
            "[rgx: borg: the payload of this segment is encrypted, so its contents are not here; the repository key is the one thing a search tool may not ask for]"
        );
        let _ = on_outcome(Outcome::Text(text.into_bytes()));
        return Ok(());
    }

    let mut archive = Archive::default();
    let mut manifest: Option<Manifest> = None;
    let mut sequences: Vec<([u8; 32], Vec<Value>)> = Vec::new();
    let mut chunk_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut item_ids_set: BTreeSet<[u8; 32]> = BTreeSet::new();

    for (&id, payload) in &payloads {
        if !starts_with_msgpack_map(payload) {
            chunk_ids.insert(id);
            continue;
        }
        let sequence = decode_sequence(payload);
        let Some(first) = sequence.first() else {
            chunk_ids.insert(id);
            continue;
        };
        if first.get("archives").is_some()
            && first.get("item_keys").is_some()
            && first.get("version").is_some()
        {
            manifest = Some(Manifest::from_value(first));
            continue;
        }
        if first.get("name").is_some()
            && first.get("items").is_some()
            && first.get("hostname").is_some()
        {
            archive.name = first
                .get("name")
                .and_then(Value::as_bytes)
                .map(|b| b.to_vec());
            archive.hostname = first
                .get("hostname")
                .and_then(Value::as_bytes)
                .map(|b| b.to_vec());
            archive.username = first
                .get("username")
                .and_then(Value::as_bytes)
                .map(|b| b.to_vec());
            archive.time = first
                .get("time")
                .and_then(Value::as_bytes)
                .map(|b| b.to_vec());
            archive.nfiles = first.get("nfiles").and_then(Value::as_i64);
            archive.size = first.get("size").and_then(Value::as_i64);
            archive.csize = first.get("csize").and_then(Value::as_i64);
            if let Some(items) = first.get("items").and_then(Value::as_array) {
                for item in items {
                    if let Some(bytes) = item.as_bytes()
                        && let Some(item_id) = id_of(bytes)
                    {
                        item_ids_set.insert(item_id);
                    }
                }
            }
            continue;
        }
        sequences.push((id, sequence));
    }

    if let Some(manifest) = &manifest {
        let _ = writeln!(
            text,
            "repository manifest: {} archive(s)",
            manifest.archives.len()
        );
        for (name, time) in &manifest.archives {
            let _ = write!(text, "  {name}");
            if let Some(time) = time {
                let _ = write!(text, "  {}", String::from_utf8_lossy(time));
            }
            let _ = writeln!(text);
        }
        if let Some(timestamp) = manifest.timestamp.as_deref() {
            let _ = writeln!(text, "  updated: {}", String::from_utf8_lossy(timestamp));
        }
    }

    if let Some(name) = archive.name.as_deref() {
        let _ = writeln!(text, "archive: {}", String::from_utf8_lossy(name));
    }
    if let Some(host) = archive.hostname.as_deref() {
        let _ = writeln!(text, "  host: {}", String::from_utf8_lossy(host));
    }
    if let Some(user) = archive.username.as_deref() {
        let _ = writeln!(text, "  user: {}", String::from_utf8_lossy(user));
    }
    if let Some(time) = archive.time.as_deref() {
        let _ = writeln!(text, "  created: {}", String::from_utf8_lossy(time));
    }
    if let Some(n) = archive.nfiles {
        let _ = write!(text, "  files: {n}");
        if let Some(size) = archive.size {
            let _ = write!(text, ", {size} bytes");
        }
        if let Some(csize) = archive.csize {
            let _ = write!(text, " ({csize} compressed)");
        }
        let _ = writeln!(text);
    }

    let mut items: Vec<Item> = Vec::new();
    for (id, sequence) in sequences {
        let known = item_ids_set.contains(&id);
        let shaped = sequence.len() >= 2
            && sequence.iter().all(|v| v.get("path").is_some())
            && sequence.iter().any(|v| v.get("chunks").is_some());
        if known || shaped {
            for value in &sequence {
                if let Some(item) = Item::from_value(value) {
                    items.push(item);
                }
            }
        } else {
            chunk_ids.insert(id);
        }
    }

    let _ = writeln!(text, "items:");
    let mut used_chunks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for item in &items {
        let complete = item.chunks.iter().all(|c| chunk_ids.contains(&c.id));
        let where_ = if item.chunks.is_empty() {
            "directory"
        } else if complete {
            "in this segment"
        } else {
            "chunks are in another segment"
        };
        let _ = write!(text, "  {}", String::from_utf8_lossy(&item.path));
        if item.size > 0 {
            let _ = write!(text, "  {} bytes", item.size);
        }
        if item.mtime > 0 {
            let _ = write!(text, "  {}", format_time(item.mtime));
        }
        let _ = writeln!(text, "  ({where_})");
        for chunk in &item.chunks {
            used_chunks.insert(chunk.id);
        }
    }
    if items.is_empty() {
        let _ = writeln!(text, "  (none in this segment)");
    }

    let unattributed = chunk_ids
        .iter()
        .filter(|id| !used_chunks.contains(*id))
        .count();
    if unattributed > 0 {
        let _ = writeln!(
            text,
            "chunks: {unattributed} in this segment belong to an item in another segment"
        );
    }

    if !on_outcome(Outcome::Members(vec![(
        STRUCTURE_MEMBER.to_string(),
        text.into_bytes(),
    )])) {
        return Ok(());
    }

    for &id in &chunk_ids {
        if used_chunks.contains(&id) {
            continue;
        }
        if let Some(payload) = payloads.remove(&id)
            && !on_outcome(Outcome::Members(vec![(
                format!("chunk-{}.bin", hex16(&id)),
                payload,
            )]))
        {
            return Ok(());
        }
    }

    for item in &items {
        if item.chunks.is_empty() {
            continue;
        }
        if !item.chunks.iter().all(|c| chunk_ids.contains(&c.id)) {
            continue;
        }
        let mut content = Vec::new();
        let mut complete = true;
        for chunk in &item.chunks {
            match payloads.get(&chunk.id) {
                Some(data) => content.extend_from_slice(data),
                None => {
                    complete = false;
                    break;
                }
            }
        }
        if complete
            && !on_outcome(Outcome::Members(vec![(
                String::from_utf8_lossy(&item.path).into_owned(),
                content,
            )]))
        {
            return Ok(());
        }
    }

    Ok(())
}

#[derive(Default)]
struct Archive {
    name: Option<Vec<u8>>,
    hostname: Option<Vec<u8>>,
    username: Option<Vec<u8>>,
    time: Option<Vec<u8>>,
    nfiles: Option<i64>,
    size: Option<i64>,
    csize: Option<i64>,
}

#[derive(Default)]
struct Manifest {
    archives: Vec<(String, Option<Vec<u8>>)>,
    timestamp: Option<Vec<u8>>,
}

impl Manifest {
    fn from_value(value: &Value) -> Manifest {
        let mut manifest = Manifest {
            timestamp: value
                .get("timestamp")
                .and_then(Value::as_bytes)
                .map(|b| b.to_vec()),
            ..Default::default()
        };
        if let Some(Value::Map(pairs)) = value.get("archives") {
            for (key, archive) in pairs {
                let Some(name) = key.as_bytes() else {
                    continue;
                };
                let time = archive
                    .get("time")
                    .and_then(Value::as_bytes)
                    .map(|b| b.to_vec());
                manifest
                    .archives
                    .push((String::from_utf8_lossy(name).into_owned(), time));
            }
        }
        manifest
    }
}

struct Entry<'a> {
    tag: u8,
    id: [u8; 32],
    payload: &'a [u8],
}

enum Envelope<'a> {
    /// `type(1) | compressor(2) | compressed body`.
    Compressed { compressor: [u8; 2], body: &'a [u8] },
    /// `type(1) | mac(32) | nonce(8) | ciphertext`.
    Encrypted,
}

/// Split a segment into its entries, checking every CRC on the way.
fn parse_entries(data: &[u8]) -> Result<Vec<Entry<'_>>> {
    let mut entries = Vec::new();
    let mut off = MAGIC.len();
    while off < data.len() {
        if data.len() - off < 9 {
            bail!("borg: the segment ends inside an entry header");
        }
        let crc = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let size = u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
        let tag = data[off + 8];
        let header = &data[off + 4..off + 9];
        match tag {
            TAG_PUT | TAG_DELETE => {
                if size < 41 {
                    bail!("borg: an entry claims {size} bytes, which is shorter than its header");
                }
                let size = size as usize;
                if data.len() - off < size {
                    bail!("borg: an entry claims {size} bytes and the segment has fewer");
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&data[off + 9..off + 41]);
                let payload = &data[off + 41..off + size];
                let mut c = crc32_update(u32::MAX, header);
                c = crc32_update(c, &id);
                c = crc32_update(c, payload) ^ u32::MAX;
                if c != crc {
                    bail!("borg: an entry has a checksum that does not match its bytes");
                }
                entries.push(Entry { tag, id, payload });
                off += size;
            }
            TAG_COMMIT => {
                let c = crc32_update(u32::MAX, header) ^ u32::MAX;
                if c != crc {
                    bail!("borg: a commit entry has a checksum that does not match its header");
                }
                entries.push(Entry {
                    tag,
                    id: [0u8; 32],
                    payload: &data[off + 9..off + 9],
                });
                off += 9;
            }
            other => bail!("borg: unknown entry tag {other}"),
        }
    }
    Ok(entries)
}

fn envelope(payload: &[u8]) -> Result<Envelope<'_>> {
    let Some(&ty) = payload.first() else {
        bail!("borg: an entry has no payload");
    };
    match ty {
        TYPE_PLAINTEXT | TYPE_AUTHENTICATED | TYPE_AUTHENTICATED_BLAKE2 => {
            if payload.len() < 3 {
                bail!("borg: an entry payload is shorter than its envelope");
            }
            Ok(Envelope::Compressed {
                compressor: [payload[1], payload[2]],
                body: &payload[3..],
            })
        }
        0x00 | 0x01 | 0x03 | 0x04 | 0x05 => Ok(Envelope::Encrypted),
        other => bail!("borg: unknown encryption type {other}"),
    }
}

fn decompress(compressor: [u8; 2], body: &[u8]) -> Result<Vec<u8>> {
    if compressor == COMP_NONE {
        return Ok(body.to_vec());
    }
    let decoded = if compressor == COMP_LZ4 {
        Lz4Decoder::new()
            .decode_block_bounded(body, MAX_ENTRY_BYTES)
            .map_err(|e| rgx_core::anyhow!("borg: the lz4 block does not decode: {e}"))?
    } else if compressor == COMP_LZMA {
        LzmaDecoder::new()
            .decode_bounded(body, MAX_ENTRY_BYTES)
            .map_err(|e| rgx_core::anyhow!("borg: the lzma stream does not decode: {e}"))?
    } else if compressor == COMP_ZSTD {
        ZstdDecoder::new()
            .decode_bounded(body, MAX_ENTRY_BYTES)
            .map_err(|e| rgx_core::anyhow!("borg: the zstd stream does not decode: {e}"))?
    } else if compressor == COMP_ZLIB {
        ZlibDecoder::new()
            .decode_bounded(body, MAX_ENTRY_BYTES)
            .map_err(|e| rgx_core::anyhow!("borg: the zlib stream does not decode: {e}"))?
    } else {
        bail!(
            "borg: compression algorithm {compressor:02x?} is not one this reader has",
            compressor = compressor
        );
    };
    if decoded.capped {
        bail!("borg: an entry expands past the {MAX_ENTRY_BYTES} byte ceiling");
    }
    Ok(decoded.bytes)
}

/// Decode consecutive MessagePack values from `payload`.
fn decode_sequence(payload: &[u8]) -> Vec<Value> {
    let mut decoder = Msgpack::new(payload);
    let mut values = Vec::new();
    while !decoder.is_empty() {
        match decoder.decode() {
            Ok(value) => values.push(value),
            Err(_) => break,
        }
    }
    values
}

fn id_of(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != 32 {
        return None;
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(bytes);
    Some(id)
}

struct Chunk {
    id: [u8; 32],
}

struct Item {
    path: Vec<u8>,
    size: u64,
    mtime: i64,
    chunks: Vec<Chunk>,
}

impl Item {
    fn from_value(value: &Value) -> Option<Item> {
        let path = value.get("path")?.as_bytes()?.to_vec();
        let size = value.get("size").and_then(Value::as_u64).unwrap_or(0);
        let mtime = value.get("mtime").and_then(Value::as_i64).unwrap_or(0);
        let mut chunks = Vec::new();
        if let Some(list) = value.get("chunks").and_then(Value::as_array) {
            for chunk in list {
                // A chunk entry is [id, size, compressed size].
                let Some(elements) = chunk.as_array() else {
                    continue;
                };
                let Some(id) = elements.first().and_then(Value::as_bytes) else {
                    continue;
                };
                if let Some(id) = id_of(id) {
                    chunks.push(Chunk { id });
                }
            }
        }
        Some(Item {
            path,
            size,
            mtime,
            chunks,
        })
    }
}

fn format_time(nanos: i64) -> String {
    let seconds = nanos.div_euclid(1_000_000_000);
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}",
        rest / 3600,
        (rest / 60) % 60,
        rest % 60
    )
}

/// Convert days since Unix epoch to `(year, month, day)` (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn hex16(id: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &id[..8] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    const PLAIN: &[u8] = include_bytes!("../testdata/borg_segment_plain.bin");

    const MANIFEST: &[u8] = include_bytes!("../testdata/borg_manifest_plain.bin");

    const ENCRYPTED: &[u8] = include_bytes!("../testdata/borg_segment_enc.bin");

    const PLAIN_NO_CHUNKS: &[u8] = include_bytes!("../testdata/borg_segment_nochunks.bin");

    fn members(out: Outcome) -> Vec<(String, Vec<u8>)> {
        match out {
            Outcome::Members(m) => m,
            _ => panic!("expected members"),
        }
    }

    fn text(out: Outcome) -> String {
        match out {
            Outcome::Text(t) => String::from_utf8_lossy(&t).into_owned(),
            _ => panic!("expected text"),
        }
    }

    #[test]
    fn a_plain_segment_gives_back_the_files_it_holds() {
        crate::budget::testing::locked(|| {
            let m = members(Borg.extract(PLAIN, "data/0/2").expect("a segment is ours"));
            let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
            assert!(
                names.contains(&"data/factura.txt") && names.contains(&"data/nota.txt"),
                "the two files of the backup are missing: {names:?}"
            );
            let factura = m
                .iter()
                .find(|(n, _)| n == "data/factura.txt")
                .map(|(_, b)| b.clone())
                .expect("factura.txt");
            assert_eq!(factura, b"conteudo de teste\r\n");
            let nota = m
                .iter()
                .find(|(n, _)| n == "data/nota.txt")
                .map(|(_, b)| b.clone())
                .expect("nota.txt");
            assert_eq!(nota, b"segunda linha\r\n");
        })
    }

    #[test]
    fn the_structure_of_the_segment_names_the_archive_and_its_files() {
        crate::budget::testing::locked(|| {
            let m = members(Borg.extract(PLAIN, "data/0/2").expect("a segment is ours"));
            let structure = m
                .iter()
                .find(|(n, _)| n == STRUCTURE_MEMBER)
                .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
                .expect("the structure");
            assert!(structure.contains("archive: me"), "{structure}");
            assert!(structure.contains("data/factura.txt"), "{structure}");
            assert!(structure.contains("19 bytes"), "{structure}");
            assert!(structure.contains("data/nota.txt"), "{structure}");
        })
    }

    #[test]
    fn the_repository_manifest_names_the_archives_it_holds() {
        crate::budget::testing::locked(|| {
            let m = members(
                Borg.extract(MANIFEST, "data/0/0")
                    .expect("a manifest is ours"),
            );
            let structure = m
                .iter()
                .find(|(n, _)| n == STRUCTURE_MEMBER)
                .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
                .expect("the structure");
            assert!(structure.contains("repository manifest"), "{structure}");
            assert!(structure.contains("me"), "{structure}");
        })
    }

    #[test]
    fn an_encrypted_segment_says_why_it_cannot_read_the_rest() {
        crate::budget::testing::locked(|| {
            let out = text(
                Borg.extract(ENCRYPTED, "data/0/2")
                    .expect("a segment is ours"),
            );
            assert!(out.contains("encrypted"), "{out}");
            assert!(
                out.contains("[rgx: borg:") && out.contains("repository key"),
                "the note must name the blocker: {out}"
            );
        })
    }

    #[test]
    fn a_file_that_is_not_a_segment_is_declined() {
        match Borg.extract(b"PK\x03\x04 not a segment", "x") {
            Err(e) => assert!(e.to_string().contains("not a segment"), "{e}"),
            _ => panic!("a zip is not a borg segment"),
        }
    }

    #[test]
    fn a_cut_segment_is_refused_rather_than_half_read() {
        for cut in [8usize, 20, 100, 400, 900] {
            let cut = cut.min(PLAIN.len());
            let e = Borg.extract(&PLAIN[..cut], "data/0/2");
            assert!(e.is_err(), "a cut segment at {cut} must not decode");
        }
    }

    #[test]
    fn the_reader_never_panics_on_a_mutated_segment() {
        rgx_core::fuzzkit::assert_never_panics(
            vec![
                ("plain", PLAIN.to_vec()),
                ("manifest", MANIFEST.to_vec()),
                ("encrypted", ENCRYPTED.to_vec()),
                ("no chunks", PLAIN_NO_CHUNKS.to_vec()),
            ],
            200,
            "borg",
            |d| {
                // The closure runs on fuzzkit's worker thread, so the lock is taken here.
                crate::budget::testing::locked(|| {
                    let _ = Borg.extract(d, "data/0/2");
                });
            },
        );
    }

    #[test]
    fn a_file_whose_chunks_are_elsewhere_is_said_to_be_elsewhere() {
        crate::budget::testing::locked(|| {
            let m = members(
                Borg.extract(PLAIN_NO_CHUNKS, "data/0/2")
                    .expect("a segment is ours"),
            );
            let structure = m
                .iter()
                .find(|(n, _)| n == STRUCTURE_MEMBER)
                .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
                .expect("the structure");
            assert!(structure.contains("data/factura.txt"), "{structure}");
            assert!(
                structure.contains("chunks are in another segment"),
                "{structure}"
            );
            let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
            assert!(
                !names.contains(&"data/factura.txt") && !names.contains(&"data/nota.txt"),
                "the files are not here: {names:?}"
            );
        })
    }

    #[test]
    fn extract_stream_halts_after_first_member() {
        crate::budget::testing::locked(|| {
            let mut seen = Vec::new();
            Borg.extract_stream(PLAIN, "data/0/2", &mut |outcome| {
                if let Outcome::Members(m) = outcome {
                    seen.extend(m.into_iter().map(|(n, _)| n));
                }
                false
            })
            .expect("borg stream");
            assert_eq!(seen.len(), 1);
        })
    }
}
