// SPDX-License-Identifier: AGPL-3.0-only

//! systemd binary journal (`.journal`, `"LPKSHHRH"`) adapter.
//!
//! Validates the journal header and performs a two-pass decode across the
//! 8-byte-aligned object arena in `#![no_std]` + `alloc`:
//! 1. Indexes all `OBJECT_DATA` (`type = 1`) payloads by file offset (handling
//!    both standard 64-byte and `COMPACT` 72-byte headers, plus uncompressed,
//!    XZ `0x01`, LZ4 `0x02`, and ZSTD `0x04` compression via `rgx-core`).
//! 2. Reconstructs chronological `OBJECT_ENTRY` (`type = 3`) log lines with
//!    sequence numbers, ISO-8601 UTC realtime timestamps, and linked
//!    `KEY=VALUE` fields (both 16-byte standard and 4-byte `COMPACT` item
//!    tables), falling back to indexed `OBJECT_DATA` if no entry objects exist.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use rgx_core::compress::lz4::Lz4Decoder;
use rgx_core::compress::xz::XzReader;
use rgx_core::compress::zstd::ZstdDecoder;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const OBJECT_DATA: u8 = 1;
const OBJECT_ENTRY: u8 = 3;
const FLAG_XZ: u8 = 0x01;
const FLAG_LZ4: u8 = 0x02;
const FLAG_ZSTD: u8 = 0x04;
const HEADER_INCOMPATIBLE_COMPACT: u32 = 0x10;
const MAX_OBJECTS: usize = 200_000;
const MAX_PAYLOAD_BYTES: u64 = 1024 * 1024;
const MAX_OUT: usize = 2 * 1024 * 1024;

#[inline]
fn push_u64(out: &mut String, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(s) = core::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

/// Dedicated systemd `.journal` binary log reader.
pub struct Journal;

impl Adapter for Journal {
    fn name(&self) -> &'static str {
        "journal"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["journal"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(text) = extract_journal(data) else {
            decline!("not a systemd LPKSHHRH journal file");
        };
        Ok(Outcome::Text(text.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(hdr) = parse_journal_header(data) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(3);
        out.push(Field::new("journal.state", hdr.state_name()));
        let mut buf = String::with_capacity(20);
        push_u64(&mut buf, hdr.n_objects);
        out.push(Field::new("journal.objects", &buf));
        buf.clear();
        push_u64(&mut buf, hdr.n_entries);
        out.push(Field::new("journal.entries", &buf));
        out
    }
}

#[inline]
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..)?
        .first_chunk::<4>()
        .copied()
        .map(u32::from_le_bytes)
}

#[inline]
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..)?
        .first_chunk::<8>()
        .copied()
        .map(u64::from_le_bytes)
}

struct JournalHeader {
    incompatible_flags: u32,
    state: u8,
    header_size: usize,
    arena_size: usize,
    n_objects: u64,
    n_entries: u64,
}

impl JournalHeader {
    fn state_name(&self) -> &'static str {
        match self.state {
            0 => "offline",
            1 => "online",
            2 => "archived",
            _ => "unknown",
        }
    }
}

#[inline]
fn parse_journal_header(data: &[u8]) -> Option<JournalHeader> {
    if data.len() < 184 || &data[0..8] != b"LPKSHHRH" {
        return None;
    }
    let incompatible_flags = rd_u32(data, 12)?;
    let state = data[16];
    let header_size = usize::try_from(rd_u64(data, 88)?).ok()?;
    let arena_size = usize::try_from(rd_u64(data, 96)?).ok()?;
    if header_size < 184 || header_size > data.len() {
        return None;
    }
    let n_objects = rd_u64(data, 144)?;
    let n_entries = rd_u64(data, 152)?;
    Some(JournalHeader {
        incompatible_flags,
        state,
        header_size,
        arena_size,
        n_objects,
        n_entries,
    })
}

fn decompress_data_payload(flags: u8, payload: &[u8]) -> Option<Cow<'_, [u8]>> {
    match flags & (FLAG_XZ | FLAG_LZ4 | FLAG_ZSTD) {
        0 => Some(Cow::Borrowed(payload)),
        FLAG_LZ4 => {
            if payload.len() <= 8 {
                return None;
            }
            let uncomp = rd_u64(payload, 0)?;
            if uncomp > MAX_PAYLOAD_BYTES {
                return None;
            }
            Lz4Decoder::new()
                .decode_bounded(&payload[8..], uncomp)
                .ok()
                .map(|b| Cow::Owned(b.bytes))
        }
        FLAG_ZSTD => ZstdDecoder::new()
            .decode_bounded(payload, MAX_PAYLOAD_BYTES)
            .ok()
            .map(|b| Cow::Owned(b.bytes)),
        FLAG_XZ => XzReader::decompress_bounded(payload, MAX_PAYLOAD_BYTES)
            .ok()
            .map(|b| Cow::Owned(b.bytes)),
        _ => None,
    }
}

fn extract_journal(data: &[u8]) -> Option<String> {
    let hdr = parse_journal_header(data)?;

    let arena_end = hdr
        .header_size
        .saturating_add(hdr.arena_size)
        .min(data.len());
    let compact = (hdr.incompatible_flags & HEADER_INCOMPATIBLE_COMPACT) != 0;
    let data_hdr_size = if compact { 72usize } else { 64usize };

    let mut data_map: Vec<(u64, Cow<'_, str>)> = Vec::new();
    let mut entries: Vec<(usize, usize)> = Vec::new();
    let mut data_bytes = 0usize;
    let mut p = hdr.header_size;
    let mut visited = 0usize;

    // Pass 1: index OBJECT_DATA by ascending file offset and collect OBJECT_ENTRY spans.
    while p + 16 <= arena_end && visited < MAX_OBJECTS {
        let obj_type = data[p];
        let obj_flags = data[p + 1];
        let Some(obj_size) = rd_u64(data, p + 8).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        if obj_size < 16 {
            break;
        }
        let Some(obj_end) = p.checked_add(obj_size) else {
            break;
        };
        if obj_end > arena_end {
            break;
        }

        if obj_type == OBJECT_DATA && obj_size > data_hdr_size && data_bytes < MAX_OUT * 4 {
            let payload = &data[p + data_hdr_size..obj_end];
            match decompress_data_payload(obj_flags, payload) {
                Some(Cow::Borrowed(slice)) => {
                    if let Ok(txt) = core::str::from_utf8(slice) {
                        let trimmed = txt.trim_end_matches('\0');
                        if !trimmed.is_empty() && trimmed.contains('=') {
                            data_bytes += trimmed.len();
                            data_map.push((p as u64, Cow::Borrowed(trimmed)));
                        }
                    }
                }
                Some(Cow::Owned(mut raw)) => {
                    let keep_len = core::str::from_utf8(&raw).ok().and_then(|txt| {
                        let trimmed = txt.trim_end_matches('\0');
                        if !trimmed.is_empty() && trimmed.contains('=') {
                            Some(trimmed.len())
                        } else {
                            None
                        }
                    });
                    if let Some(len) = keep_len {
                        raw.truncate(len);
                        if let Ok(s) = String::from_utf8(raw) {
                            data_bytes += s.len();
                            data_map.push((p as u64, Cow::Owned(s)));
                        }
                    }
                }
                None => {}
            }
        } else if obj_type == OBJECT_ENTRY && obj_size >= 64 && entries.len() < 100_000 {
            entries.push((p, obj_end));
        }

        visited += 1;
        let aligned = (obj_size + 7) & !7;
        let Some(next) = p.checked_add(aligned) else {
            break;
        };
        if next <= p {
            break;
        }
        p = next;
    }

    let est = (entries.len() * 80 + 256).min(MAX_OUT);
    let mut out = String::with_capacity(est);
    out.push_str("journal state: ");
    out.push_str(hdr.state_name());
    out.push_str(" objects: ");
    push_u64(&mut out, hdr.n_objects);
    out.push_str(" entries: ");
    push_u64(&mut out, hdr.n_entries);
    out.push('\n');

    // Pass 2: stream chronological log entries if OBJECT_ENTRY objects exist.
    let mut wrote_any_entry = false;
    let mut fields: Vec<&str> = Vec::with_capacity(16);
    for (ep, eend) in entries {
        if out.len() >= MAX_OUT {
            break;
        }
        let items = &data[ep + 64..eend];
        fields.clear();
        if compact {
            for chunk in items.as_chunks::<4>().0.iter().take(256) {
                let off = u32::from_le_bytes(*chunk) as u64;
                if let Ok(idx) = data_map.binary_search_by_key(&off, |&(k, _)| k) {
                    fields.push(&data_map[idx].1);
                }
            }
        } else {
            for chunk in items.as_chunks::<16>().0.iter().take(256) {
                let off = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                if let Ok(idx) = data_map.binary_search_by_key(&off, |&(k, _)| k) {
                    fields.push(&data_map[idx].1);
                }
            }
        }
        if !fields.is_empty() {
            wrote_any_entry = true;
            let seqnum = rd_u64(data, ep + 16).unwrap_or(0);
            let realtime = rd_u64(data, ep + 24).unwrap_or(0);
            out.push_str("entry ");
            push_u64(&mut out, seqnum);
            out.push(' ');
            crate::write_unix_secs_iso8601((realtime / 1_000_000) as i64, &mut out);
            for f in &fields {
                out.push(' ');
                out.push_str(f);
            }
            out.push('\n');
        }
    }

    if !wrote_any_entry {
        for (_, v) in &data_map {
            if out.len() >= MAX_OUT {
                break;
            }
            out.push_str(v);
            out.push('\n');
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_data_object(buf: &mut Vec<u8>, hdr_size: usize, flags: u8, payload: &[u8]) -> usize {
        let obj_size = hdr_size + payload.len();
        let start = buf.len();
        buf.resize(start + obj_size, 0);
        buf[start] = OBJECT_DATA;
        buf[start + 1] = flags;
        buf[start + 8..start + 16].copy_from_slice(&(obj_size as u64).to_le_bytes());
        buf[start + hdr_size..start + obj_size].copy_from_slice(payload);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        start
    }

    fn append_entry_object(
        buf: &mut Vec<u8>,
        compact: bool,
        seqnum: u64,
        realtime_usec: u64,
        data_offsets: &[usize],
    ) {
        let item_size = if compact { 4 } else { 16 };
        let obj_size = 64 + data_offsets.len() * item_size;
        let start = buf.len();
        buf.resize(start + obj_size, 0);
        buf[start] = OBJECT_ENTRY;
        buf[start + 8..start + 16].copy_from_slice(&(obj_size as u64).to_le_bytes());
        buf[start + 16..start + 24].copy_from_slice(&seqnum.to_le_bytes());
        buf[start + 24..start + 32].copy_from_slice(&realtime_usec.to_le_bytes());
        let mut p = start + 64;
        for &off in data_offsets {
            if compact {
                buf[p..p + 4].copy_from_slice(&(off as u32).to_le_bytes());
                p += 4;
            } else {
                buf[p..p + 8].copy_from_slice(&(off as u64).to_le_bytes());
                p += 16;
            }
        }
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
    }

    fn sample_journal(compact: bool) -> Vec<u8> {
        let header_size = 240usize;
        let mut data = vec![0u8; header_size];
        data[0..8].copy_from_slice(b"LPKSHHRH");
        if compact {
            data[12..16].copy_from_slice(&HEADER_INCOMPATIBLE_COMPACT.to_le_bytes());
        }
        data[16] = 2; // archived
        data[88..96].copy_from_slice(&(header_size as u64).to_le_bytes());
        data[144..152].copy_from_slice(&2u64.to_le_bytes());
        data[152..160].copy_from_slice(&1u64.to_le_bytes());

        let data_hdr = if compact { 72 } else { 64 };
        append_data_object(&mut data, data_hdr, 0, b"SYSLOG_IDENTIFIER=sshd");

        // Second DATA object compressed with LZ4 (single literal sequence)
        let msg = b"MESSAGE=Accepted publickey for danalec";
        let mut lz4_payload = Vec::new();
        lz4_payload.extend_from_slice(&(msg.len() as u64).to_le_bytes());
        lz4_payload.push(0xf0); // lit_len = 15 + ext
        lz4_payload.push((msg.len() - 15) as u8);
        lz4_payload.extend_from_slice(msg);
        append_data_object(&mut data, data_hdr, FLAG_LZ4, &lz4_payload);

        let arena_size = (data.len() - header_size) as u64;
        data[96..104].copy_from_slice(&arena_size.to_le_bytes());
        data
    }

    #[test]
    fn extracts_standard_and_compact_systemd_journal_with_lz4() {
        for compact in [false, true] {
            let data = sample_journal(compact);
            let Outcome::Text(bytes) = Journal.extract(&data, "system.journal").unwrap() else {
                panic!("expected Outcome::Text");
            };
            let text = core::str::from_utf8(&bytes).unwrap();
            assert!(
                text.contains("journal state: archived objects: 2 entries: 1\n"),
                "{text}"
            );
            assert!(text.contains("SYSLOG_IDENTIFIER=sshd\n"), "{text}");
            assert!(
                text.contains("MESSAGE=Accepted publickey for danalec\n"),
                "{text}"
            );

            let facts = Journal.facts(&data, "system.journal");
            assert!(
                facts
                    .iter()
                    .any(|f| f.name == "journal.state" && f.value == "archived")
            );
            assert!(
                facts
                    .iter()
                    .any(|f| f.name == "journal.objects" && f.value == "2")
            );
        }
    }

    #[test]
    fn reconstructs_standard_and_compact_entry_objects_with_timestamps() {
        for compact in [false, true] {
            let header_size = 240usize;
            let mut data = vec![0u8; header_size];
            data[0..8].copy_from_slice(b"LPKSHHRH");
            if compact {
                data[12..16].copy_from_slice(&HEADER_INCOMPATIBLE_COMPACT.to_le_bytes());
            }
            data[16] = 1; // online
            data[88..96].copy_from_slice(&(header_size as u64).to_le_bytes());
            data[144..152].copy_from_slice(&3u64.to_le_bytes());
            data[152..160].copy_from_slice(&1u64.to_le_bytes());

            let data_hdr = if compact { 72 } else { 64 };
            let off_a = append_data_object(&mut data, data_hdr, 0, b"UNIT=rgx-worker.service");
            let off_b = append_data_object(&mut data, data_hdr, 0, b"MESSAGE=index build ok");
            // 2024-01-01T00:00:00Z in microseconds
            append_entry_object(
                &mut data,
                compact,
                42,
                1_704_067_200_000_000,
                &[off_a, off_b],
            );

            let arena_size = (data.len() - header_size) as u64;
            data[96..104].copy_from_slice(&arena_size.to_le_bytes());

            let Outcome::Text(bytes) = Journal.extract(&data, "entry.journal").unwrap() else {
                panic!("expected Outcome::Text");
            };
            let text = core::str::from_utf8(&bytes).unwrap();
            assert!(
                text.contains(
                    "entry 42 2024-01-01T00:00:00Z UNIT=rgx-worker.service MESSAGE=index build ok\n"
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn declines_non_journal_and_fuzz() {
        for bad in [b"".as_slice(), b"not-journal", &[0u8; 256]] {
            match Journal.extract(bad, "bad.journal") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("journal", sample_journal(false)), ("empty", vec![])],
            1000,
            "journal",
            |d| {
                let _ = Journal.extract(d, "fuzz.journal");
                let _ = Journal.facts(d, "fuzz.journal");
            },
        );
    }
}
