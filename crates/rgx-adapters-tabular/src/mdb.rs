// SPDX-License-Identifier: AGPL-3.0-only

//! Microsoft Access Jet / ACE database (`.mdb`, `.accdb`) adapter.
//! Validates Jet container magic (`00 01 00 00`), reports engine version from offset `0x14`,
//! and extracts printable ASCII/UTF-16LE runs from data pages past the 2048-byte header page.
use alloc::string::String;
use core::fmt::Write as _;

use rgx_core::bail;
use rgx_core::{Adapter, Outcome, Result, decline};

/// Microsoft Access database (`.mdb`, `.accdb`).
pub struct Mdb;
impl Adapter for Mdb {
    fn name(&self) -> &'static str {
        "mdb"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["mdb", "accdb", "accde", "accdt", "mda"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        if data.len() < 28 {
            decline!("too small for Jet database");
        }
        // Jet 3/4 and ACE (`.accdb`) share magic `00 01 00 00`.
        if data[0] != 0x00 || data[1] != 0x01 || data[2] != 0x00 || data[3] != 0x00 {
            decline!("not a Jet/ACE database (bad magic)");
        }
        // Product name starts at `0x04` ("Standard Jet DB" / "Standard ACE DB"); engine version u16 sits at `0x14`.
        let version_lo = u16::from_le_bytes([data[0x04], data[0x05]]);
        let version_hi = u16::from_le_bytes([data[0x14], data[0x15]]);
        let engine = match version_hi {
            0 => "Jet 3.x (Access 97)",
            1 => "Jet 4.x (Access 2000-2003)",
            2 | 3 => "ACE (Access 2007+)",
            _ => match version_lo {
                0 => "Jet 3.x (Access 97)",
                1 => "Jet 4.x (Access 2000-2003)",
                2 | 3 => "ACE (Access 2007+)",
                _ => "unknown",
            },
        };
        // Skip the 2048-byte header page before harvesting printable row strings.
        let page_size = 2048usize;

        let skip = page_size.min(data.len());
        let mut out = String::new();
        let _ = writeln!(out, "-- jet/ace database --");
        let _ = writeln!(out, "engine: {engine}");
        let _ = writeln!(out, "page size: {page_size}");
        let _ = writeln!(out, "file size: {}", data.len());

        const MAX_MDB_OUT: usize = 64 << 20;
        rgx_core::text_util::scan_printable_runs_each(&data[skip..], 4, |run| {
            if out.len().saturating_add(run.len()).saturating_add(1) > MAX_MDB_OUT {
                return false;
            }
            out.push_str(core::str::from_utf8(run).unwrap_or(""));
            out.push('\n');
            true
        });
        if out.is_empty() {
            bail!("Jet: nothing printable after header page");
        }
        Ok(Outcome::Text(out.into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        if let Outcome::Text(bytes) = self.extract(data, path)? {
            let s = core::str::from_utf8(&bytes).unwrap_or("");
            crate::emit_text_chunks(s, on_outcome);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn text_of(data: &[u8]) -> String {
        match Mdb.extract(data, "a.mdb").unwrap() {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("expected Outcome::Text"),
        }
    }

    fn build_mdb(engine: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        buf[0] = 0x00;
        buf[1] = 0x01;
        buf[2] = 0x00;
        buf[3] = 0x00;
        buf[0x04..0x04 + 12].copy_from_slice(b"Standard Jet");
        buf[0x14] = (engine & 0xff) as u8;
        buf[0x15] = ((engine >> 8) & 0x0F) as u8;
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn jet_3_with_text_payload_emits_runs() {
        let payload = b"\x00\x00\x00\x00\x00Northwind Traders\x00\x00\x00Customers table\x00";
        let buf = build_mdb(0, payload);
        let out = text_of(&buf);
        assert!(out.contains("engine: Jet 3.x"), "{out}");
        assert!(out.contains("Northwind Traders"), "{out}");
        assert!(out.contains("Customers table"), "{out}");
    }

    #[test]
    fn ace_database_is_recognised() {
        let buf = build_mdb(2, b"\x00\x00\x00\x00Orders\x00\x00\x00Products\x00");
        let out = text_of(&buf);
        assert!(out.contains("engine: ACE"), "{out}");
        assert!(out.contains("Orders"), "{out}");
        assert!(out.contains("Products"), "{out}");
    }

    #[test]
    fn rejects_file_with_bad_magic() {
        let mut buf = vec![0u8; 2048];
        buf[0] = 0xAB;
        assert!(Mdb.extract(&buf, "a.mdb").is_err());
    }

    #[test]
    fn tolerates_unknown_page_size() {
        let mut buf = vec![0u8; 2048];
        buf[0] = 0x00;
        buf[1] = 0x01;
        assert!(Mdb.extract(&buf, "a.mdb").is_ok());
    }
}
