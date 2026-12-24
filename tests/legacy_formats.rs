// SPDX-License-Identifier: AGPL-3.0-only

//! Integration tests for legacy file-format adapters (DIF, Lotus 1-2-3, Jet/ACE, WAB).
//!
//! Populate `tests/fixtures/legacy-formats/` before running via
//! `scripts/fetch-legacy-corpus.sh` (or `.ps1` on Windows).

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rgx_adapters_mail::wab::Wab;
use rgx_adapters_tabular::dif::Dif;
use rgx_adapters_tabular::lotus::Lotus;
use rgx_adapters_tabular::mdb::Mdb;
use rgx_core::{Adapter, Outcome};

fn fixtures_root() -> PathBuf {
    fixtures_root_opt()
        .expect("legacy corpus must be fetched: run scripts/fetch-legacy-corpus.sh (or the .ps1 on Windows) to populate tests/fixtures/legacy-formats/ -- tests/legacy_formats.rs cannot verify the DIF, Lotus or Jet adapters without it")
}

fn fixtures_root_opt() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("legacy-formats");
    if p.exists() { Some(p) } else { None }
}

fn corpus_or_fail(name: &str) -> PathBuf {
    let p = fixtures_root().join(name);
    assert!(
        p.exists(),
        "legacy fixture {name} missing at {} -- run scripts/fetch-legacy-corpus.sh to populate it",
        p.display()
    );
    p
}

#[test]
fn the_legacy_corpus_is_present_or_the_run_says_why_it_is_not() {
    if fixtures_root_opt().is_none() {
        panic!(
            "tests/fixtures/legacy-formats/ is absent -- run scripts/fetch-legacy-corpus.sh \
             (or fetch-legacy-corpus.ps1 on Windows)"
        );
    }
}

fn extract_text<A: Adapter + ?Sized>(a: &A, data: &[u8], label: &str) -> String {
    match a.extract(data, label) {
        Ok(Outcome::Text(t)) => String::from_utf8_lossy(&t).into_owned(),
        Ok(Outcome::Bail(s)) => panic!("adapter bailed on real file: {s}"),
        Ok(Outcome::Members(_)) => panic!("adapter returned Members on real file"),
        Err(e) => panic!("adapter errored on real file: {e}"),
    }
}

#[test]
fn dif_sales_report() {
    let p = corpus_or_fail("dif/SAMPLE.DIF");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Dif, &data, "SAMPLE.DIF");
    assert!(out.contains("January"), "expected `January` in:\n{out}");
    assert!(out.contains("Computers"), "expected `Computers` in:\n{out}");
}

#[test]
fn dif_hardware_drive_list() {
    let p = corpus_or_fail("dif/HDINFO.DIF");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Dif, &data, "HDINFO.DIF");
    assert!(out.lines().count() > 100, "expected >100 emitted lines");
}

#[test]
fn lotus_demo_wk4_never_fabricates_a_cell_address() {
    let p = corpus_or_fail("lotus/DEMO.WK4");
    let data = std::fs::read(&p).expect("read");
    let Ok(Outcome::Text(bytes)) = Lotus.extract(&data, "DEMO.WK4") else {
        return;
    };
    let out = String::from_utf8_lossy(&bytes);
    assert!(out.starts_with("-- lotus 1-2-3 --"), "no header line");
    for line in out
        .lines()
        .filter(|l| l.starts_with('R') && l.contains('C'))
    {
        let coords = line.split('\t').next().unwrap_or("");
        let Some((r, c)) = coords.trim_start_matches('R').split_once('C') else {
            panic!("unparsable coordinate {coords:?} in {line:?}");
        };
        let (r, c): (u32, u32) = (r.parse().expect("row"), c.parse().expect("col"));
        assert!(
            r < 1_000 && c < 100,
            "fabricated address {line:?} in a 36-column sheet"
        );
    }
}

#[test]
fn lotus_peyneval_wk1_is_parsed() {
    let p = corpus_or_fail("lotus/PEYNEVAL.WK1");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Lotus, &data, "PEYNEVAL.WK1");
    assert!(out.starts_with("-- lotus 1-2-3 --"), "no header line");
}

fn cells_of(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(addr, value)| (addr.to_string(), value.to_string()))
        .collect()
}

/// Verifies v3 `.wk3` cell extraction against its `.wk1` twin.
#[test]
fn lotus_example_wk3_matches_its_wk1_twin() {
    let wk3 = std::fs::read(corpus_or_fail("lotus/example.wk3")).expect("read");
    let wk1 = std::fs::read(corpus_or_fail("lotus/example.wk1")).expect("read");
    let text_v3 = extract_text(&Lotus, &wk3, "example.wk3");
    let text_v2 = extract_text(&Lotus, &wk1, "example.wk1");
    let v3 = cells_of(&text_v3);
    let v2 = cells_of(&text_v2);

    // The v3 reader places 28 labels and 21 numbers. The v2 reader places
    // those 49 and the 5 integers of the 'total' column as well.
    assert_eq!(v3.len(), 49, "{text_v3}");
    assert_eq!(v2.len(), 54, "{text_v2}");

    // Every cell of the v3 sheet is a cell of the v1 sheet, with the same
    // value -- except the two cells where the sheet names the file it is
    // in, which is the one difference the sheet itself declares.
    let mut compared = 0usize;
    for (addr, value) in &v3 {
        let Some(other) = v2.get(addr) else {
            panic!("the v3 cell {addr} is not in the v1 sheet");
        };
        if addr == "R0C0" || addr == "R3C1" {
            assert_ne!(value, other, "{addr} should name the file it is in");
            continue;
        }
        assert_eq!(value, other, "{addr} differs between the two sheets");
        compared += 1;
    }
    assert_eq!(compared, 47, "not every cell of the v3 sheet was compared");

    // The five cells the v3 reader did not place are the v1 reader's
    // integers, and the reader says that it left them out.
    for addr in ["R12C5", "R13C5", "R14C5", "R15C5", "R16C5"] {
        assert!(v2.contains_key(addr), "{addr} is not in the v1 sheet");
        assert!(!v3.contains_key(addr), "{addr} should not have been placed");
    }
    assert!(
        text_v3.contains("not read: 5 cells"),
        "the reader did not report the cells it left out:\n{text_v3}"
    );
}

#[test]
fn lotus_example_wk2_reads_as_its_wk1_twin() {
    let wk2 = std::fs::read(corpus_or_fail("lotus/example.wk2")).expect("read");
    let wk1 = std::fs::read(corpus_or_fail("lotus/example.wk1")).expect("read");
    let text_wk2 = extract_text(&Lotus, &wk2, "example.wk2");
    let text_wk1 = extract_text(&Lotus, &wk1, "example.wk1");
    let v2 = cells_of(&text_wk2);
    let v1 = cells_of(&text_wk1);

    // The same sheet, the same cells, the same words: the file's bytes are
    // the `.wk1`'s bytes.
    assert_eq!(v2.len(), 54, "{text_wk2}");
    assert_eq!(v1.len(), 54, "{text_wk1}");
    for (addr, value) in &v2 {
        let Some(other) = v1.get(addr) else {
            panic!("the cell {addr} of the .wk2 is not in the .wk1");
        };
        assert_eq!(value, other, "{addr} differs between the two");
    }
    assert!(
        text_wk2.contains("family: 1-2-3 v1/v2 (WKS/WK1)"),
        "the .wk2 did not reach the v2 reader:\n{text_wk2}"
    );
}

#[test]
fn lotus_peytrend_wk3_is_parsed() {
    // PEYTREND.WK3 is a real v3 sheet: five labels in the header row and
    // 1 029 numbers under them, in the same cell layout.
    let p = corpus_or_fail("lotus/PEYTREND.WK3");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Lotus, &data, "PEYTREND.WK3");
    assert!(out.starts_with("-- lotus 1-2-3 --"), "no header line");
    assert!(out.contains("family: 1-2-3 v3.x (WK3)"), "{out}");
    assert!(out.contains("R0C0\tNO"), "{out}");
    assert!(out.contains("R0C1\tDATE"), "{out}");
    assert!(out.contains("R0C2\tVMC5_10"), "{out}");
    // The first number of the sheet: the date column, 219.
    assert!(out.contains("R1C1\t219"), "{out}");
    assert_eq!(
        out.lines().filter(|l| l.starts_with('R')).count(),
        1_034,
        "{out}"
    );
}

#[test]
fn lotus_example_wk4_matches_its_wk1_twin() {
    let wk4 = std::fs::read(corpus_or_fail("lotus/example.wk4")).expect("read");
    let wk1 = std::fs::read(corpus_or_fail("lotus/example.wk1")).expect("read");
    let text_v4 = extract_text(&Lotus, &wk4, "example.wk4");
    let text_v1 = extract_text(&Lotus, &wk1, "example.wk1");
    let v4 = cells_of(&text_v4);
    let v1 = cells_of(&text_v1);

    // The v4 reader places 28 labels and 21 numbers; the v1 reader places
    // those 49 and the 5 integers of the 'total' column as well.
    assert_eq!(v4.len(), 49, "{text_v4}");
    assert_eq!(v1.len(), 54, "{text_v1}");

    let mut compared = 0usize;
    for (addr, value) in &v4 {
        let plain = addr.strip_prefix("B0").unwrap_or(addr);
        let Some(other) = v1.get(plain) else {
            panic!("the v4 cell {addr} is not in the v1 sheet");
        };
        if plain == "R0C0" || plain == "R3C1" {
            assert_ne!(value, other, "{plain} should name the file it is in");
            continue;
        }
        assert_eq!(value, other, "{plain} differs between the two sheets");
        compared += 1;
    }
    assert_eq!(compared, 47, "not every cell of the v4 sheet was compared");

    // The five integer cells are the ones the v1 reader has and the v4
    // reader does not, and the reader says it left them out.
    for addr in ["R12C5", "R13C5", "R14C5", "R15C5", "R16C5"] {
        assert!(v1.contains_key(addr), "{addr} is not in the v1 sheet");
        assert!(!v4.contains_key(addr), "{addr} should not have been placed");
    }
    assert!(
        text_v4.contains("not read: 5 cells"),
        "the reader did not report the cells it left out:\n{text_v4}"
    );
}

#[test]
fn lotus_example_123_matches_its_wk1_twin() {
    let millennium = std::fs::read(corpus_or_fail("lotus/example.123")).expect("read");
    let wk1 = std::fs::read(corpus_or_fail("lotus/example.wk1")).expect("read");
    let text_123 = extract_text(&Lotus, &millennium, "example.123");
    let text_wk1 = extract_text(&Lotus, &wk1, "example.wk1");
    let v123 = cells_of(&text_123);
    let v1 = cells_of(&text_wk1);

    // The .123's 27 labels and 21 numbers; the v1's 28 labels, 21
    // numbers and 5 integers.
    assert_eq!(v123.len(), 48, "{text_123}");
    assert_eq!(v1.len(), 54, "{text_wk1}");

    // Every cell of the .123 is the v1's cell, at the same address, with
    // the same word -- the sheet differs only where it names itself.
    for (addr, value) in &v123 {
        let Some(other) = v1.get(addr) else {
            panic!("the .123 cell {addr} is not in the v1 sheet");
        };
        if addr == "R0C0" {
            assert_ne!(value, other, "{addr} should name the file it is in");
            continue;
        }
        assert_eq!(value, other, "{addr} differs between the two sheets");
    }

    // The six cells the v1 sheet has and the .123 stores indirectly: the
    // 'file type' label and the five integers of the 'total' column.
    for addr in ["R3C1", "R12C5", "R13C5", "R14C5", "R15C5", "R16C5"] {
        assert!(v1.contains_key(addr), "{addr} is not in the v1 sheet");
        assert!(
            !v123.contains_key(addr),
            "{addr} should not have been placed"
        );
    }
    assert!(
        text_123.contains("not read: 6 cells"),
        "the reader did not report the cells it left out:\n{text_123}"
    );
}

#[test]
fn lotus_demo_wk4_is_read_as_tables() {
    let p = corpus_or_fail("lotus/DEMO.WK4");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Lotus, &data, "DEMO.WK4");
    assert!(out.starts_with("-- lotus 1-2-3 --"), "no header line");
    assert!(out.contains("family: 1-2-3 v4.x (WK4)"), "{out}");
    // The sheet's own title, in the first table.
    assert!(out.contains("B0R2C3\tTHE HOTEL BUDGET"), "{out}");

    // Every department's budget has its own 'Total Revenue', in its own
    // table: the same words, in rows that differ.
    let totals: Vec<&str> = out
        .lines()
        .filter(|l| l.ends_with("Total Revenue"))
        .collect();
    let tables: BTreeSet<String> = totals
        .iter()
        .map(|l| l.split('R').next().unwrap_or("").to_string())
        .collect();
    assert!(
        tables.len() >= 8,
        "the totals are in {} tables:\n{out}",
        tables.len()
    );
    for total in &totals {
        assert!(total.starts_with('B'), "{total} does not name its table");
    }

    // The formulas and the integers of the sheet are not read, and the
    // reader says how many cells it left out.
    assert!(out.contains("not read: 13367 cells"), "{out}");
}

#[test]
fn mdb_nwind_emits_table_content() {
    // mdbtools/mdbtestdata is the canonical Jet fixture set. Northwind
    // Traders contains 8 tables (Categories, Customers, Orders, ...);
    // every column value of every row is a printable run somewhere in
    // the data pages, and the adapter's run extraction picks them up.
    let p = corpus_or_fail("mdbtestdata/data/nwind.mdb");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Mdb, &data, "nwind.mdb");
    assert!(out.contains("Northwind"), "expected `Northwind` in:\n{out}");
    assert!(
        out.contains("Categories"),
        "expected `Categories` in:\n{out}"
    );
}

#[test]
fn accdb_sample_database_is_parsed() {
    // ASampleDatabase.accdb is an ACE-format (Access 2007+) file from
    // mdbtools. The header is the same Jet magic; only the engine
    // version byte at offset 0x04 differs.
    let p = corpus_or_fail("mdbtestdata/data/ASampleDatabase.accdb");
    let data = std::fs::read(&p).expect("read");
    let out = extract_text(&Mdb, &data, "ASampleDatabase.accdb");
    assert!(
        out.contains("engine: ACE"),
        "expected ACE engine in:\n{out}"
    );
}

#[test]
fn wab_synthesized_minimal_cfb_is_parsed() {
    // No public WAB corpus exists; instead we build a minimal OLE
    // Compound File with two directory entries (one storage, one
    // contact stream) and confirm the adapter finds the contact.
    // Layout: 512-byte header + sector 0 (FAT) + sector 1 (directory).
    // The end-of-chain marker rides in the last 4 bytes of sector 1.
    let mut buf = vec![0u8; 512 + 512 + 512];
    // OLE magic
    buf[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    // major version 3
    buf[26] = 0x03;
    buf[27] = 0x00;
    // byte order LE
    buf[28] = 0xFE;
    buf[29] = 0xFF;
    // sector shift = 9 -> 512
    buf[30] = 0x09;
    buf[31] = 0x00;
    // mini sector shift = 6 -> 64
    buf[32] = 0x06;
    buf[33] = 0x00;
    // n_fat_sectors = 1
    buf[0x2C] = 0x01;
    // first directory sector = 1
    buf[48] = 0x01;
    // mini cutoff 4096
    buf[0x38..0x3C].copy_from_slice(&4096u32.to_le_bytes());
    // DIFAT[0] = 0 (sector 0 holds the FAT)
    buf[0x4C] = 0x00;
    // FAT lives at sector 0 (bytes 512..1024). Slot 0 = FATSECT (the FAT
    // sector itself); slot 1 = ENDOFCHAIN (the directory ends there);
    // every other slot = FREESECT.
    let fat_off = 512;
    buf[fat_off..fat_off + 4].copy_from_slice(&0xFFFFFFFDu32.to_le_bytes());
    buf[fat_off + 4..fat_off + 8].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes());
    for i in 2..(512 / 4) {
        buf[fat_off + i * 4..fat_off + i * 4 + 4].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    }
    // Directory lives at sector 1 (bytes 1024..1536). End-of-chain
    // marker rides in the last 4 bytes of that sector.
    let dir_start = 1024;
    buf[dir_start + 512 - 4..dir_start + 512].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes());
    // entry 0: storage "AddressBook" — the WAB root container. The
    // adapter skips non-stream entries; this verifies the parser does
    // not panic on a sibling storage and the storage's existence does
    // not pollute the contact list.
    let e0 = dir_start;
    write_utf16(&mut buf[e0..e0 + 66], "AddressBook");
    buf[e0 + 66] = 0x01; // storage
    buf[e0 + 67] = 0x01;
    // entry 1: stream "__SUBRECORD__0" — a contact the adapter will read.
    let e1 = dir_start + 128;
    write_utf16(&mut buf[e1..e1 + 66], "__SUBRECORD__0");
    buf[e1 + 66] = 0x02; // stream
    buf[e1 + 67] = 0x01;
    let out = extract_text(&Wab, &buf, "synth.wab");
    // The adapter reads the CFB, finds 2 directory entries, and picks
    // out the one __SUBRECORD__ stream.
    assert!(out.contains("directory entries: 2"), "{out}");
    assert!(out.contains("contact streams: 1"), "{out}");
    assert!(out.contains("stream\t__SUBRECORD__0"), "{out}");
}

fn write_utf16(dst: &mut [u8], name: &str) {
    // CFB directory entry: 64 bytes for the UTF-16LE name (incl. the
    // terminating null) + 2 bytes for `name_len`. We bail loudly if
    // `dst` cannot hold both fields — the test layout already sizes
    // each entry to 128 bytes.
    assert!(dst.len() >= 66, "write_utf16: dst too small");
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
    dst[64] = (len & 0xff) as u8;
    dst[65] = ((len >> 8) & 0xff) as u8;
}
