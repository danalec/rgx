// SPDX-License-Identifier: Apache-2.0

//! Windows Address Book (`.wab`).
//!
//! A WAB file is an OLE Compound File (CFB) holding a MAPI property storage
//! tree. The directory lists the streams; each contact lives in its own
//! `__SUBRECORD__<n>` stream, encoded as a MAPI property stream:
//!
//! * 4 bytes reserved
//! * 4 bytes version
//! * 4 bytes type
//! * 4 bytes count
//! * `count` records, each `(prop_tag:u32, flags:u32, value:?)`.
//!   In MAPI, the **low 16 bits** of `prop_tag` carry the property
//!   **type** (PT_STRING8 = 0x1E, PT_UNICODE = 0x1F, PT_BINARY = 0x102,
//!   …) and the **high 16 bits** carry the property **identifier**
//!   (PR_DISPLAY_NAME = 0x3001, PR_EMAIL_ADDRESS = 0x3003, …). The
//!   value's layout is dictated by the type.
//!
//! We read the CFB entirely in Rust — no C, no subprocess — by walking:
//!
//! 1. **Header** (512 bytes). Magic, sector size (9 = 512, 12 = 4096),
//!    FAT/DIFAT/mini-FAT locations.
//! 2. **DIFAT** in the header (109 u32 entries) plus any chained DIFAT
//!    sectors; each entry is a FAT sector number.
//! 3. **FAT chain**. Each u32 is `sector → next_sector` (or `ENDOFCHAIN`,
//!    `FREESECT`, `FATSECT`, `DIFSECT`). Streams and the directory are
//!    chains of sectors.
//! 4. **Directory**. A chain of 128-byte entries; each entry names a
//!    stream or storage and points to its sector chain (or to the
//!    mini-FAT if the stream is smaller than the mini-stream cutoff).
//! 5. **Mini-FAT** for small streams, mini-stream itself starting at
//!    the Root Entry's first sector.
//!
//! What we extract per contact: display name, given name, surname, email,
//! company, title, business/mobile/home phone, and a comment. The output
//! is one stanza per `__SUBRECORD__<n>` stream; a search for any of
//! these fields hits because the textual value is on its own line.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::cfb::{CFB_SIG, Cfb};
use rgx_core::{Adapter, Outcome, Result};
use rgx_core::{bail, decline};

const STG_STREAM: u8 = 0x02;

// ----- MAPI property tags we know how to read ------------------------------
//
// Layout: `(prop_id << 16) | prop_type`. The high 16 bits carry the
// MAPI property identifier (e.g. 0x3001 = PR_DISPLAY_NAME) and the low
// 16 bits carry the property **type** (PT_STRING8 = 0x1E, PT_UNICODE =
// 0x1F, …). We pick the PT_UNICODE form so the parser can store both
// spellings of the same property under one key.

const PR_DISPLAY_NAME: u32 = (0x3001 << 16) | 0x1F;
const PR_GIVEN_NAME: u32 = (0x3A06 << 16) | 0x1F;
const PR_SURNAME: u32 = (0x3A11 << 16) | 0x1F;
const PR_COMPANY_NAME: u32 = (0x3A16 << 16) | 0x1F;
const PR_TITLE: u32 = (0x3A17 << 16) | 0x1F;
const PR_EMAIL_ADDRESS: u32 = (0x3003 << 16) | 0x1F;
const PR_BUSINESS_TELEPHONE: u32 = (0x3A08 << 16) | 0x1F;
const PR_MOBILE_TELEPHONE: u32 = (0x3A1C << 16) | 0x1F;
const PR_HOME_TELEPHONE: u32 = (0x3A09 << 16) | 0x1F;
const PR_COMMENT: u32 = (0x3004 << 16) | 0x1F;

/// Windows Address Book — full CFB + MAPI walk in pure Rust.
pub struct Wab;
impl Adapter for Wab {
    fn name(&self) -> &'static str {
        "wab"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["wab"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut out = String::new();
        wab_extract_each(data, &mut |chunk| {
            out.push_str(chunk);
            true
        })?;
        Ok(Outcome::Text(out.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        wab_extract_each(data, &mut |chunk| {
            on_outcome(Outcome::Text(chunk.as_bytes().to_vec()))
        })
    }
}

fn wab_extract_each(data: &[u8], on_chunk: &mut dyn FnMut(&str) -> bool) -> Result<()> {
    if data.len() < 512 {
        decline!("too small for OLE Compound File");
    }
    if data[..8] != CFB_SIG {
        decline!("not an OLE Compound File (bad magic)");
    }
    if data[0x1C] != 0xFE || data[0x1D] != 0xFF {
        bail!("unsupported CFB byte order (expected little-endian 0xFFFE)");
    }
    let cfb = Cfb::parse(data)?;
    const FLUSH_AT: usize = 64 * 1024;
    let subrecords: Vec<_> = cfb
        .entries
        .iter()
        .filter(|e| e.kind == STG_STREAM && e.name.starts_with("__SUBRECORD__"))
        .collect();
    let dir_count = cfb.dir_entries.iter().flatten().count();
    let mut out = String::new();
    let _ = writeln!(out, "-- windows address book (OLE) --");
    let _ = writeln!(out, "sector size: {}", cfb.sector_size());
    let _ = writeln!(out, "directory entries: {dir_count}");
    let _ = writeln!(out, "contact streams: {}", subrecords.len());
    for dir in subrecords {
        let bytes = cfb.read_stream(dir);
        let Ok(props) = parse_mapi_stream(&bytes) else {
            continue;
        };
        let _ = writeln!(out, "---");
        let _ = writeln!(out, "stream\t{}", dir.name);
        for (tag, key) in CANONICAL_TAGS {
            if let Some(v) = props.get(tag) {
                let _ = writeln!(out, "  {key}\t{v}");
            }
        }
        if out.len() >= FLUSH_AT {
            if !on_chunk(&out) {
                return Ok(());
            }
            out.clear();
        }
    }
    if !out.is_empty() {
        let _ = on_chunk(&out);
    }
    Ok(())
}

/// `(prop_tag, field_name)` pairs to print, in the order rgx emits
/// them. Tags are the canonical (PT_UNICODE) form; the parser
/// collapses the PT_STRING8 alternate into the same key.
const CANONICAL_TAGS: &[(u32, &str)] = &[
    (PR_DISPLAY_NAME, "display_name"),
    (PR_GIVEN_NAME, "given_name"),
    (PR_SURNAME, "surname"),
    (PR_EMAIL_ADDRESS, "email"),
    (PR_COMPANY_NAME, "company"),
    (PR_TITLE, "title"),
    (PR_BUSINESS_TELEPHONE, "phone_business"),
    (PR_MOBILE_TELEPHONE, "phone_mobile"),
    (PR_HOME_TELEPHONE, "phone_home"),
    (PR_COMMENT, "comment"),
];

// ----- MAPI property stream parser ----------------------------------------

/// MAPI property stream: a 16-byte stream header followed by an array
/// of (prop_tag:u32, flags:u32, value:?).
///
/// The value's layout is dictated by the type half of `prop_tag`:
/// PT_STRING8 (0x1E) and PT_UNICODE (0x1F) are NUL-terminated, PT_BINARY
/// (0x102) is a u32 length followed by raw bytes, and the small
/// integer/boolean types are fixed-width.
///
/// We collapse the PT_STRING8 alternate of a property (e.g. `0x3A11_001E`
/// vs `0x3A11_001F`) to the same canonical key so the caller sees one
/// entry per property name; PT_UNICODE wins when both are present.
fn parse_mapi_stream(data: &[u8]) -> Result<BTreeMap<u32, String>> {
    if data.len() < 16 {
        return Ok(BTreeMap::new());
    }
    let count = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let mut pos = 16usize;
    let mut by_tag: BTreeMap<u32, String> = BTreeMap::new();
    for _ in 0..count {
        if pos + 8 > data.len() {
            break;
        }
        let prop_tag = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let _flags =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        pos += 8;
        let prop_type = prop_tag & 0xFFFF;
        // Length first, slice once, check in between. Each arm used to return
        // `(len, &data[a..b])` in the same expression, so the guard below could
        // not protect the slice it was written to protect: PT_STRING8 on a
        // value with no NUL gives `end == len` and `pos + end + 1` runs one
        // past the buffer, PT_UNICODE two, and PT_BINARY trusts a u32 straight
        // from the file.
        let value_len: usize = match prop_type {
            0x0001 => 0, // PT_NULL
            0x0002 => 2, // PT_I2
            0x0003 => 4, // PT_LONG
            0x0004 => 4, // PT_R4
            0x0005 => 8, // PT_DOUBLE
            0x0006 => 4, // PT_BOOLEAN
            0x000A => 4, // PT_ERROR
            // PT_STRING8: NUL-terminated MBCS. `find_nul` returns the slice
            // length when there is none, hence the +1.
            0x001E => find_nul(&data[pos..]).saturating_add(1),
            // PT_UNICODE: NUL-terminated UTF-16LE; +2 for the whole code unit.
            0x001F => find_nul_u16(&data[pos..]).saturating_add(2),
            0x0040 => 8,  // PT_SYSTIME
            0x0048 => 16, // PT_CLSID
            0x0102 => {
                // PT_BINARY: u32 length prefix
                if pos + 4 > data.len() {
                    break;
                }
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                    as usize
            }
            _ => 0,
        };
        // Subtraction rather than `pos + value_len > len`, so a huge claim
        // cannot overflow the sum. A property that does not fit ends the walk:
        // `continue` without moving `pos` would re-read the same 8 bytes for
        // the remaining `count` iterations, and `count` is the file's own u32.
        if value_len == 0 || value_len > data.len() - pos {
            break;
        }
        let value_bytes = &data[pos..pos + value_len];
        pos += value_len;
        let text = match prop_type {
            0x001E => decode_string8(value_bytes),
            0x001F => decode_unicode(value_bytes),
            0x0002 => i16::from_le_bytes([value_bytes[0], value_bytes[1]]).to_string(),
            0x0003 | 0x000A => i32::from_le_bytes([
                value_bytes[0],
                value_bytes[1],
                value_bytes[2],
                value_bytes[3],
            ])
            .to_string(),
            0x0006 => (value_bytes[0] != 0).to_string(),
            0x0040 => String::new(), // FILETIME: skip textualisation
            0x0048 => format_guid(value_bytes),
            0x0102 => decode_binary_as_text(value_bytes),
            _ => continue,
        };
        by_tag.insert(prop_tag, text);
    }
    let mut result: BTreeMap<u32, String> = BTreeMap::new();
    for (tag, text) in &by_tag {
        let canonical = canonical_tag(*tag);
        match result.get(&canonical) {
            None => {
                result.insert(canonical, text.clone());
            }
            Some(existing) => {
                if existing.is_empty() && !text.is_empty() {
                    result.insert(canonical, text.clone());
                }
            }
        }
    }
    Ok(result)
}

/// Collapse the low-16-bit type half of a prop tag so that
/// `0x3001001E` (PT_STRING8) and `0x3001001F` (PT_UNICODE) map to the
/// same key. The high 16 bits carry the property identifier and stay
/// untouched; we rewrite the low byte to the PT_UNICODE bucket.
fn canonical_tag(tag: u32) -> u32 {
    let typ = tag & 0xFFFF;
    let id = tag & 0xFFFF0000;
    match typ {
        0x001E => id | 0x1F,
        0x003E => id | 0x3F,
        _ => tag,
    }
}

fn find_nul(b: &[u8]) -> usize {
    b.iter().position(|&c| c == 0).unwrap_or(b.len())
}

fn find_nul_u16(b: &[u8]) -> usize {
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == 0 && b[i + 1] == 0 {
            return i;
        }
        i += 2;
    }
    b.len()
}

fn decode_string8(b: &[u8]) -> String {
    // MAPI strings from older WAB builds are usually Windows-1252
    // encoded; we keep them as ISO-8859-1 so each byte round-trips and
    // no information is lost. A lossless reconstruction from a WAB
    // needs the original codepage, which the file does not record.
    let end = if b.last() == Some(&0) {
        b.len() - 1
    } else {
        b.len()
    };
    b[..end].iter().map(|&c| c as char).collect()
}

fn decode_unicode(b: &[u8]) -> String {
    let end = if b.len() >= 2 && b[b.len() - 2] == 0 && b[b.len() - 1] == 0 {
        b.len() - 2
    } else {
        b.len()
    };
    let mut s = String::new();
    let mut i = 0;
    while i + 1 < end {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        if let Some(c) = char::from_u32(u as u32) {
            s.push(c);
        }
        i += 2;
    }
    s
}

fn decode_binary_as_text(b: &[u8]) -> String {
    let mut s = String::new();
    rgx_core::text_util::scan_printable_runs_each(b, 4, |run| {
        if !s.is_empty() {
            s.push('\n');
        }
        s.push_str(core::str::from_utf8(run).unwrap_or(""));
        true
    });
    s
}

fn format_guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[3],
        b[2],
        b[1],
        b[0],
        b[5],
        b[4],
        b[7],
        b[6],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    const FATSECT: u32 = 0xFFFFFFFD;
    const ENDOFCHAIN: u32 = 0xFFFFFFFE;
    const FREESECT: u32 = 0xFFFFFFFF;
    const STG_ROOT: u8 = 0x05;

    fn text_of(data: &[u8]) -> String {
        match Wab.extract(data, "a.wab").unwrap() {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("expected Outcome::Text"),
        }
    }

    /// Build a minimal CFB with one FAT sector, one directory sector,
    /// and one stream named "Properties". The directory sector's last
    /// 4 bytes carry the ENDOFCHAIN marker.
    fn build_minimal_cfb() -> Vec<u8> {
        let sector_size = 512usize;
        let mut buf = vec![0u8; 512 * 4];
        buf[..8].copy_from_slice(&CFB_SIG);
        // byte order LE
        buf[0x1C] = 0xFE;
        buf[0x1D] = 0xFF;
        // sector shift = 9
        buf[0x1E] = 0x09;
        buf[0x1F] = 0x00;
        // mini sector shift = 6
        buf[0x20] = 0x06;
        // n_fat_sectors = 1
        buf[0x2C] = 0x01;
        // first_dir_sector = 1
        buf[0x30] = 0x01;
        // mini cutoff 4096
        buf[0x38..0x3C].copy_from_slice(&4096u32.to_le_bytes());
        // DIFAT[0] = 0 (FAT sector)
        buf[0x4C] = 0x00;
        // FAT: sector 0 is the FAT itself, so slot 0 = FATSECT; sector
        // 1 is the directory and ends the chain there (ENDOFCHAIN);
        // the rest are FREESECT.
        let fat_off = 512;
        let fat = [
            FATSECT,    // sector 0: this is the FAT sector itself
            ENDOFCHAIN, // sector 1: directory, end of chain
        ];
        for (i, v) in fat.iter().enumerate() {
            buf[fat_off + i * 4..fat_off + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        for i in fat.len()..(sector_size / 4) {
            buf[fat_off + i * 4..fat_off + i * 4 + 4].copy_from_slice(&FREESECT.to_le_bytes());
        }
        // Directory (sector 1)
        let dir_off = 512 + sector_size;
        // Entry 0: Root
        write_utf16_name(&mut buf[dir_off..dir_off + 66], "Root Entry");
        buf[dir_off + 0x42] = STG_ROOT;
        buf[dir_off + 0x43] = 0x01;
        // Entry 1: stream "Properties"
        let e1 = dir_off + 128;
        write_utf16_name(&mut buf[e1..e1 + 66], "Properties");
        buf[e1 + 0x42] = STG_STREAM;
        buf[e1 + 0x43] = 0x01;
        // End-of-chain marker
        buf[dir_off + sector_size - 4..dir_off + sector_size]
            .copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        buf
    }

    fn write_utf16_name(dst: &mut [u8], name: &str) {
        // `dst` must be at least 66 bytes: 64 for the name, 2 for the
        // length field. We never write past `dst[65]`.
        let mut i = 0;
        for c in name.encode_utf16() {
            if i + 1 >= 64 {
                break;
            }
            dst[i..i + 2].copy_from_slice(&c.to_le_bytes());
            i += 2;
        }
        if i < 64 {
            dst[i..i + 2].copy_from_slice(&0u16.to_le_bytes());
        }
        let len = (i + 2) as u16;
        if dst.len() >= 66 {
            dst[64] = (len & 0xff) as u8;
            dst[65] = ((len >> 8) & 0xff) as u8;
        }
    }

    #[test]
    fn cfb_header_is_recognised() {
        let buf = build_minimal_cfb();
        let out = text_of(&buf);
        assert!(out.contains("sector size: 512"), "{out}");
        assert!(out.contains("directory entries: 2"), "{out}");
    }

    #[test]
    fn rejects_file_without_ole_magic() {
        let mut buf = vec![0u8; 1024];
        buf[0] = 0xAB;
        assert!(Wab.extract(&buf, "a.wab").is_err());
    }

    #[test]
    fn rejects_le_only() {
        // Big-endian byte-order marker: must bail.
        let mut buf = vec![0u8; 1024];
        buf[..8].copy_from_slice(&CFB_SIG);
        buf[0x1C] = 0xFF;
        buf[0x1D] = 0xFE;
        buf[0x1E] = 0x09;
        assert!(Wab.extract(&buf, "a.wab").is_err());
    }

    #[test]
    fn mapi_string8_is_decoded() {
        // Build a small MAPI property stream: 1 record, PR_DISPLAY_NAME
        // in PT_STRING8 (0x3001001E) = "Alice".
        let mut body = vec![0u8; 16];
        body[12..16].copy_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&0x3001_001Eu32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // flags
        body.extend_from_slice(b"Alice\0");
        let props = parse_mapi_stream(&body).unwrap();
        let canon = canonical_tag(0x3001_001E);
        assert_eq!(props.get(&canon).map(String::as_str), Some("Alice"));
    }

    #[test]
    fn mapi_unicode_is_decoded() {
        let mut body = vec![0u8; 16];
        body[12..16].copy_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&PR_DISPLAY_NAME.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        // "Bob" in UTF-16LE + NUL
        body.extend_from_slice(&[0x42, 0x00, 0x6F, 0x00, 0x62, 0x00, 0x00, 0x00]);
        let props = parse_mapi_stream(&body).unwrap();
        assert_eq!(props.get(&PR_DISPLAY_NAME).map(String::as_str), Some("Bob"));
    }
}
