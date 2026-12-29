// SPDX-License-Identifier: AGPL-3.0-only

//! Firebird and InterBase database header-page adapter (`.fdb`, `.gdb`; `ods.h` `header_page`).
//!
//! Validates `pag_header == 1`, `pag_checksum == 12345`, and power-of-two page sizes (1024..=16384),
//! masking `0x8000` (`ODS_FIREBIRD_FLAG`) from `hdr_ods_version` and pairing it with `hdr_ods_minor`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rgx_core::{Adapter, Outcome, Result, decline};

/// Page-type byte for the database header page (`pag_header` in `ods.h`).
const PAG_HEADER: u8 = 1;
/// Constant Firebird/InterBase page checksum sentinel (`12345`).
const PAGE_CHECKSUM: u16 = 12345;
/// The Firebird-written flag ORed into `hdr_ods_version`.
const ODS_FIREBIRD_FLAG: u16 = 0x8000;

/// `header_page` field offsets (following the 16-byte `pag` header).
const OFF_PAGE_SIZE: usize = 16;
const OFF_ODS_VERSION: usize = 18;
const OFF_PAGES: usize = 20;
const OFF_NEXT_PAGE: usize = 24;
const OFF_NEXT_TXN: usize = 36;
const OFF_SEQUENCE: usize = 40;
const OFF_FLAGS: usize = 42;
const OFF_CREATION_DATE: usize = 44;
const OFF_IMPLEMENTATION: usize = 60;
const OFF_ODS_MINOR: usize = 62;
const OFF_ODS_MINOR_ORIGINAL: usize = 64;
const OFF_PAGE_BUFFERS: usize = 68;

pub struct Firebird;
impl Adapter for Firebird {
    fn name(&self) -> &'static str {
        "firebird"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["fdb", "gdb"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        if !looks_like_firebird(data) {
            decline!(
                "not a Firebird/InterBase page file: page type {} and checksum word {} do not \
                 identify one",
                data.first().copied().unwrap_or(0),
                rd_u16(data, 2),
            );
        }
        let page_size = rd_u16(data, OFF_PAGE_SIZE);
        if data.len() < page_size as usize {
            decline!(
                "not a Firebird page file: claims a {page_size}-byte page but the file is \
                 {} bytes",
                data.len()
            );
        }
        Ok(Outcome::Text(report(data, page_size).into_bytes()))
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
}

fn report(data: &[u8], page_size: u16) -> String {
    let mut s = String::new();
    let ods_major = rd_u16(data, OFF_ODS_VERSION);
    let ods_minor = rd_u16(data, OFF_ODS_MINOR);
    s.push_str(&format!(
        "firebird ods: {}.{} (minor at creation: {})\n",
        ods_major & !ODS_FIREBIRD_FLAG,
        ods_minor,
        rd_u16(data, OFF_ODS_MINOR_ORIGINAL),
    ));
    s.push_str(&format!("page size: {page_size}\n"));
    let pages = data.len() / page_size as usize;
    s.push_str(&format!(
        "pages: {pages} ({} bytes)\n",
        data.len() / page_size as usize * page_size as usize
    ));
    s.push_str(&format!(
        "implementation: {}\n",
        rd_u16(data, OFF_IMPLEMENTATION)
    ));
    let sequence = rd_u16(data, OFF_SEQUENCE);
    let next = rd_u32(data, OFF_NEXT_PAGE);
    s.push_str(&format!(
        "file sequence: {sequence}{}\n",
        if next == 0 {
            ""
        } else {
            " (multi-file: next header page follows)"
        }
    ));
    s.push_str(&format!(
        "next transaction: {}\n",
        rd_u32(data, OFF_NEXT_TXN)
    ));
    s.push_str(&format!(
        "page buffers: {}\n",
        rd_u32(data, OFF_PAGE_BUFFERS)
    ));
    s.push_str(&format!(
        "RDB$PAGES pointer page: {}\n",
        rd_u32(data, OFF_PAGES)
    ));
    s.push_str(&format!(
        "created: {}\n",
        fb_time(rd_u32(data, OFF_CREATION_DATE))
    ));

    let flags = rd_u16(data, OFF_FLAGS);
    let mut named: Vec<&str> = Vec::new();
    for (bit, name) in FLAG_NAMES {
        if flags & bit != 0 {
            named.push(name);
        }
    }
    s.push_str(&format!(
        "flags: 0x{flags:04x}{}\n",
        if named.is_empty() {
            String::new()
        } else {
            alloc::format!(" ({})", named.join(", "))
        }
    ));
    s.push_str(
        "the rows are not walked: they live in data pages reached through \
         RDB$PAGES, which is a second reader\n",
    );
    s
}

/// `hdr_flags` bit masks at offset 42 (`u16`).
const FLAG_NAMES: &[(u16, &str)] = &[
    (0x0001, "active shadow"),
    (0x0002, "force write"),
    (0x0004, "short journal"),
    (0x0008, "long journal"),
    (0x0010, "no checksums"),
    (0x0020, "no reserved space"),
    (0x0040, "disable cache"),
    (0x0080, "shutdown"),
    (0x0100, "SQL dialect 3"),
    (0x0200, "read only"),
    (0x0400, "no blob filtering"),
    (0x0800, "read/write clash"),
    (0x1000, "version 3"),
];

/// Checks whether `data` begins with a valid Firebird/InterBase header page.
pub fn looks_like_firebird(data: &[u8]) -> bool {
    data.first() == Some(&PAG_HEADER)
        && rd_u16(data, 2) == PAGE_CHECKSUM
        && is_page_size(rd_u16(data, OFF_PAGE_SIZE))
}

/// Valid Firebird/InterBase page sizes (1024..=16384).
fn is_page_size(n: u16) -> bool {
    matches!(n, 1024 | 2048 | 4096 | 8192 | 16384 | 32768)
}

/// Formats a 32-bit Firebird timestamp (high 16 bits = days since 1858-11-17 MJD; low 16 bits = 1/10000 day).
fn fb_time(raw: u32) -> String {
    let days = (raw >> 16) as i64;
    let frac = raw & 0xFFFF;
    // MJD epoch 1858-11-17 (JD 2400001) to Unix epoch 1970-01-01 (JD 2440588).
    let unix_days = days + 2_400_001 - 2_440_588;
    let seconds = (frac as u64 * 86_400 / 10_000) as u32;
    let (y, mo, d) = civil_from_days(unix_days);
    format!(
        "{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

/// Howard Hinnant's `civil_from_days`.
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

fn rd_u16(d: &[u8], at: usize) -> u16 {
    match d.get(at..at + 2) {
        Some(b) => u16::from_le_bytes([b[0], b[1]]),
        None => 0,
    }
}

fn rd_u32(d: &[u8], at: usize) -> u32 {
    match d.get(at..at + 4) {
        Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2024-03-17 12:00:00 UTC in Firebird MJD format.
    const CREATED_2024_03_17: u32 = (60_386 << 16) | 5_000;

    fn header_page(page_size: u16, ods: u16) -> Vec<u8> {
        let mut p = vec![0u8; page_size as usize];
        p[0] = PAG_HEADER;
        p[2..4].copy_from_slice(&PAGE_CHECKSUM.to_le_bytes());
        p[4..8].copy_from_slice(&7u32.to_le_bytes()); // page generation
        put16(&mut p, OFF_PAGE_SIZE, page_size);
        put16(&mut p, OFF_ODS_VERSION, ods);
        put32(&mut p, OFF_PAGES, 3);
        put32(&mut p, OFF_NEXT_PAGE, 0);
        put32(&mut p, OFF_NEXT_TXN, 42);
        put16(&mut p, OFF_SEQUENCE, 0);
        put16(&mut p, OFF_FLAGS, 0x0100 | 0x0080);
        put32(&mut p, OFF_CREATION_DATE, CREATED_2024_03_17);
        put16(&mut p, OFF_IMPLEMENTATION, 1);
        put16(&mut p, OFF_ODS_MINOR, 2);
        put16(&mut p, OFF_ODS_MINOR_ORIGINAL, 1);
        put32(&mut p, OFF_PAGE_BUFFERS, 2048);
        p
    }

    fn put16(p: &mut [u8], at: usize, v: u16) {
        p[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(p: &mut [u8], at: usize, v: u32) {
        p[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn an_ods_11_header_page_reads_its_version_page_size_and_date() {
        let data = header_page(4096, 0x8000 | 11);
        assert!(
            looks_like_firebird(&data),
            "a real header page must be recognised"
        );
        let out = Firebird.extract(&data, "x.fdb").expect("extract");
        let Outcome::Text(text) = out else {
            panic!("expected a text report");
        };
        let s = String::from_utf8(text).unwrap();
        assert!(s.contains("firebird ods: 11.2"), "{s}");
        assert!(s.contains("page size: 4096"), "{s}");
        assert!(s.contains("next transaction: 42"), "{s}");
        assert!(s.contains("page buffers: 2048"), "{s}");
        assert!(s.contains("created: 2024-03-17 12:00:00"), "{s}");
        assert!(s.contains("shutdown"), "{s}");
        assert!(s.contains("SQL dialect 3"), "{s}");
    }

    #[test]
    fn the_minor_version_comes_from_its_own_field_not_from_the_major() {
        let data = header_page(8192, 0x8000 | 10);
        put16(&mut data.clone(), OFF_ODS_MINOR, 1);
        let mut data = data;
        put16(&mut data, OFF_ODS_MINOR, 1);
        let out = Firebird.extract(&data, "x.gdb").expect("extract");
        let Outcome::Text(text) = out else {
            panic!("text")
        };
        assert!(
            String::from_utf8(text)
                .unwrap()
                .contains("firebird ods: 10.1"),
            "minor is a separate field 44 bytes after the major"
        );
    }

    #[test]
    fn a_file_that_is_not_a_page_file_is_declined_rather_than_described() {
        let mut data = header_page(4096, 0x8000 | 11);
        put16(&mut data, 2, 9999);
        assert!(!looks_like_firebird(&data));
        assert!(Firebird.extract(&data, "x.fdb").is_err());

        let mut data = header_page(4096, 0x8000 | 11);
        put16(&mut data, OFF_PAGE_SIZE, 3000);
        assert!(
            !looks_like_firebird(&data),
            "3000 is not a Firebird page size"
        );

        let mut data = vec![0u8; 4096];
        data[..15].copy_from_slice(b"SQLite format 3");
        assert!(!looks_like_firebird(&data));

        let mut data = header_page(16384, 0x8000 | 11);
        data.truncate(100);
        assert!(
            Firebird.extract(&data, "x.fdb").is_err(),
            "a file shorter than its own page is not a database"
        );
    }

    #[test]
    fn an_unset_clock_field_does_not_sink_the_whole_header() {
        let mut data = header_page(4096, 0x8000 | 11);
        put32(&mut data, OFF_CREATION_DATE, 0);
        let out = Firebird
            .extract(&data, "x.fdb")
            .expect("an unset date is not a failure");
        let Outcome::Text(text) = out else {
            panic!("text")
        };
        let s = String::from_utf8(text).unwrap();
        assert!(s.contains("created: 1858-11-17"), "day zero is a date: {s}");
        assert!(s.contains("page size: 4096"), "the rest survives: {s}");

        put32(&mut data, OFF_CREATION_DATE, u32::MAX);
        let out = Firebird.extract(&data, "x.fdb").expect("still answers");
        let Outcome::Text(text) = out else {
            panic!("text")
        };
        let s = String::from_utf8(text).unwrap();
        assert!(
            s.contains("created: 20"),
            "every 16-bit day count is a date: {s}"
        );
    }

    #[test]
    fn the_report_says_it_is_not_reading_the_rows() {
        let data = header_page(4096, 0x8000 | 11);
        let out = Firebird.extract(&data, "x.fdb").expect("extract");
        let Outcome::Text(text) = out else {
            panic!("text")
        };
        let s = String::from_utf8(text).unwrap();
        assert!(
            s.contains("the rows are not walked"),
            "a metadata-only answer must say so: {s}"
        );
    }

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        rgx_core::fuzzkit::assert_never_panics(
            vec![
                ("header", header_page(4096, 0x8000 | 11)),
                ("short", vec![1, 0x39, 0x30]),
                ("empty", vec![]),
                ("zeros", vec![0u8; 8192]),
            ],
            500,
            "firebird",
            |data| {
                let _ = Firebird.extract(data, "f.fdb");
                let _ = looks_like_firebird(data);
            },
        );
    }
}
