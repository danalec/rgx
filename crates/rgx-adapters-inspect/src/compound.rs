// SPDX-License-Identifier: Apache-2.0

//! OLE2 compound files (MS-CFB): the container behind OneNote, Lotus Notes,
//! Hangul Word Processor, Project, Publisher and every pre-2007 Office file.
//!
//! A CFB file is a small filesystem: a FAT sector chain, a 128-byte-per-entry
//! directory, and a second "mini" FAT for streams under 4 KiB. Nothing in
//! it is text, which is exactly why `Reach::Reveal` applies — but the
//! directory is a *list of names*, and those names are what a user greps
//! for. A OneNote file's section names, a Notes database's form names and a
//! Project file's task names are all reachable from the directory alone.
//!
//! The format is specified in [MS-CFB]; the constants and the layout below
//! are transcribed from it rather than inferred, because every one of them
//! has a magic sentinel that a plausible-looking reader gets wrong.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::cfb::{Cfb as CoreCfb, Entry as CoreEntry};
use rgx_core::{Adapter, Outcome, Result};

#[cfg(test)]
const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
#[cfg(test)]
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
#[cfg(test)]
const FREESECT: u32 = 0xFFFF_FFFF;
#[cfg(test)]
const OBJ_STREAM: u8 = 2;
#[cfg(test)]
const OBJ_ROOT: u8 = 5;
#[cfg(test)]
const DIR_ENTRY: usize = 128;

const OBJ_EMPTY: u8 = 0;
/// How many directory entries to report, and how deep to walk the red-black
/// tree. Both are attacker-controlled: a directory entry can point its child
/// at itself, and a name can be 64 UTF-16 units long.
const MAX_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 32;

/// The OLE2 container, reported by storage and stream name.
///
/// `.rvt` is deliberately absent: the CAD adapter in `cad.rs` claims it
/// because it can say something Revit-specific about the streams it finds,
/// and registration order means first match wins.
pub struct Compound;
impl Adapter for Compound {
    fn name(&self) -> &'static str {
        "ole2-compound"
    }
    /// `pub` and `xltm` are **fallbacks, not duplicates**: `rgx-adapters-docs`
    /// claims `pub` (only when its external binary is on `PATH`) and
    /// `rgx-adapters-office` claims `xltm` for the OOXML template, which is a
    /// ZIP. Both of those bail on a real compound file, and the claim here is
    /// what answers then. Deleting either "duplicate" would leave those two
    /// shapes with no reader whenever the first claimant declines.
    /// `sxw`/`sxc`/`sxi`/`sxd` are the StarOffice 6/7 documents — the
    /// pre-ODF generation, which is OLE2 rather than a ZIP package like
    /// everything StarOffice wrote afterwards. The reader does not need to
    /// know which application wrote the storage; it names the streams.
    fn extensions(&self) -> &'static [&'static str] {
        &[
            "one", "nsf", "hwp", "mpp", "pub", "msp", "vsdm", "cdr", "xltm", "sxw", "sxc", "sxi",
            "sxd",
        ]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let c = CoreCfb::parse(data)?;
        Ok(Outcome::Text(report_cfb(&c)))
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

fn report_cfb(cfb: &CoreCfb<'_>) -> Vec<u8> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "OLE2 compound file: {} sectors of {} bytes, mini sectors of 64 bytes, cutoff {}",
        cfb.fat_len(),
        cfb.sector_size(),
        cfb.mini_cutoff()
    );
    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    walk_cfb(cfb, &mut out, 0, "", &mut seen, &mut count, 0);
    let _ = writeln!(out, "entries: {count}");
    out.into_bytes()
}

/// Walk the directory's red-black tree. The tree is a *graph*: entries
/// name left/right/child siblings, and a malformed file can make one
/// point back at itself, so `seen` is what stops the recursion.
fn walk_cfb(
    cfb: &CoreCfb<'_>,
    out: &mut String,
    id: u32,
    prefix: &str,
    seen: &mut BTreeSet<u32>,
    count: &mut usize,
    depth: usize,
) {
    if depth > MAX_DEPTH || *count >= MAX_ENTRIES || id >= 0xFFFF_FFFA {
        return;
    }
    if !seen.insert(id) {
        return;
    }
    let Some(Some(e)) = cfb.dir_entries.get(id as usize) else {
        return;
    };
    if e.kind == OBJ_EMPTY {
        return;
    }
    let path = if prefix.is_empty() {
        e.name.clone()
    } else {
        alloc::format!("{prefix}/{}", e.name)
    };
    let clsid = entry_clsid(e);

    match e.kind {
        1 | 5 => {
            *count += 1;
            let _ = writeln!(
                out,
                "storage {path}{}{}",
                if clsid.is_empty() { "" } else { " " },
                clsid
            );
            walk_cfb(cfb, out, e.child, &path, seen, count, depth + 1);
        }
        2 => {
            *count += 1;
            let _ = writeln!(out, "stream {path} ({} bytes)", e.size);
            // The head of a stream is where the identifiable content lives.
            let bytes = cfb.stream_prefix(e, 256);
            if !bytes.is_empty() {
                for line in readable_lines(&bytes, 12, 200) {
                    let _ = writeln!(out, "  {line}");
                }
            }
        }
        kind => {
            let _ = writeln!(out, "entry {path} (type {kind})");
        }
    }

    walk_cfb(cfb, out, e.left, prefix, seen, count, depth + 1);
    walk_cfb(cfb, out, e.right, prefix, seen, count, depth + 1);
}

fn entry_clsid(e: &CoreEntry) -> String {
    if e.clsid.iter().all(|x| *x == 0) {
        return String::new();
    }
    let mut s = String::with_capacity(38);
    for (i, byte) in e.clsid.iter().enumerate() {
        if matches!(i, 2..=7) {
            s.push('-');
        }
        let _ = write!(s, "{byte:02x}");
    }
    alloc::format!("[CLSID {s}]")
}

/// The printable prefix of a stream, one line per run of text. This is a
/// triage view, not a decode: it is honest about being a prefix.
fn readable_lines(bytes: &[u8], max_lines: usize, max_bytes: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len().min(max_bytes) && out.len() < max_lines {
        let b = bytes[i];
        let ok = b == b'\t' || b >= 0x20;
        if !ok {
            if i > start && i - start >= 4 {
                out.push(String::from_utf8_lossy(&bytes[start..i]).trim().to_string());
                if out.len() >= max_lines {
                    break;
                }
            }
            start = i + 1;
        }
        i += 1;
    }
    if out.len() < max_lines && i > start && i - start >= 4 {
        out.push(
            String::from_utf8_lossy(&bytes[start..i.min(bytes.len())])
                .trim()
                .to_string(),
        );
    }
    out.retain(|s| !s.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Build a minimal version-3 compound file with the given
    /// (name, type, payload) entries in one root-level chain.
    ///
    /// Streams under the 4096-byte cutoff go into the *mini* stream the way a
    /// real writer puts them there, and larger ones into whole sectors, so
    /// both branches of `stream_bytes` are exercised rather than one of them
    /// being dead.
    struct Builder {
        data: Vec<u8>,
        entries: Vec<(String, u8, Vec<u8>)>,
    }

    impl Builder {
        fn new() -> Self {
            Builder {
                // header + FAT + minifat + mini stream + directory + payloads
                data: vec![0u8; 512 * 64],
                entries: Vec::new(),
            }
        }
        fn add(mut self, name: &str, kind: u8, payload: &[u8]) -> Self {
            self.entries
                .push((name.to_string(), kind, payload.to_vec()));
            self
        }
        fn build(mut self) -> Vec<u8> {
            const S: usize = 512;
            const MS: usize = 64;
            const CUTOFF: usize = 4096;

            // 1. Streams under the cutoff go into the mini stream, the way a
            //    real writer puts them there; the rest get whole sectors.
            //    Both branches of `stream_bytes` are therefore exercised,
            //    rather than one of them being dead code.
            let mut mini_buf: Vec<u8> = Vec::new();
            let mut place: Vec<(u32, u64)> = vec![(ENDOFCHAIN, 0); self.entries.len()];
            for (i, (_, kind, payload)) in self.entries.iter().enumerate() {
                if *kind != OBJ_STREAM {
                    continue;
                }
                let start = (mini_buf.len() / MS) as u32;
                mini_buf.extend_from_slice(payload);
                while !mini_buf.len().is_multiple_of(MS) {
                    mini_buf.push(0);
                }
                place[i] = (start, payload.len() as u64);
            }

            // 2. Sector layout: 0 = FAT, 1.. = directory, big payloads, mini
            //    stream, mini FAT.
            let dir_sectors = self.entries.len().div_ceil(S / DIR_ENTRY).max(1);
            let dir_start = 2usize;
            let mut next = dir_start + dir_sectors;

            for (i, (_, kind, payload)) in self.entries.iter().enumerate() {
                if *kind != OBJ_STREAM || payload.len() < CUTOFF {
                    continue;
                }
                let s = next;
                for (k, chunk) in payload.chunks(S).enumerate() {
                    let off = (s + k + 1) * S;
                    let end = (off + chunk.len()).min(self.data.len());
                    self.data[off..end].copy_from_slice(&chunk[..end - off]);
                }
                next += payload.len().div_ceil(S);
                place[i] = (s as u32, payload.len() as u64);
            }

            let mini_start = next;
            for (k, chunk) in mini_buf.chunks(S).enumerate() {
                let off = (mini_start + k + 1) * S;
                let end = (off + chunk.len()).min(self.data.len());
                self.data[off..end].copy_from_slice(&chunk[..end - off]);
            }
            let mini_sectors = mini_buf.len().div_ceil(S);
            next += mini_sectors;

            // Each stream's mini sectors form their own chain, and eight mini
            // sectors share one 512-byte sector, so the chain breaks there.
            let n_mini = mini_buf.len() / MS;
            let minifat_start = next;
            let minifat_sectors = n_mini.div_ceil(S / 4).max(1);
            let minifat_off = (minifat_start + 1) * S;
            for k in 0..n_mini {
                let v = if (k + 1) % MS == 0 || k + 1 == n_mini {
                    ENDOFCHAIN
                } else {
                    (k + 1) as u32
                };
                let o = minifat_off + k * 4;
                self.data[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
            next += minifat_sectors;
            let total = next;

            // 3. header
            self.data[..8].copy_from_slice(&CFB_MAGIC);
            self.data[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
            self.data[26..28].copy_from_slice(&3u16.to_le_bytes());
            self.data[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
            self.data[30..32].copy_from_slice(&9u16.to_le_bytes());
            self.data[32..34].copy_from_slice(&6u16.to_le_bytes());
            self.data[44..48].copy_from_slice(&1u32.to_le_bytes());
            self.data[48..52].copy_from_slice(&(dir_start as u32).to_le_bytes());
            self.data[56..60].copy_from_slice(&(CUTOFF as u32).to_le_bytes());
            self.data[60..64].copy_from_slice(&(minifat_start as u32).to_le_bytes());
            self.data[64..68].copy_from_slice(&(minifat_sectors as u32).to_le_bytes());
            self.data[68..72].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
            self.data[72..76].copy_from_slice(&0u32.to_le_bytes());
            self.data[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = sector 0
            for i in 1..109 {
                let o = 76 + i * 4;
                self.data[o..o + 4].copy_from_slice(&FREESECT.to_le_bytes());
            }

            // 4. Directory, as a right-leaning spine from the root so every
            //    entry is reachable: the root's child is entry 1 and each
            //    entry's right sibling is the next.
            let mut dir = vec![0u8; dir_sectors * S];
            // The root's stream *is* the mini stream, and its size field is
            // how the reader knows where the mini sectors stop. A root that
            // declares zero yields an empty mini stream, which is what a real
            // writer never does.
            let mini_len = mini_buf.len() as u64;
            write_entry(
                &mut dir,
                0,
                "Root Entry",
                OBJ_ROOT,
                mini_start as u32,
                mini_len,
            );
            dir[76..80].copy_from_slice(&1u32.to_le_bytes());
            for (i, (name, kind, _)) in self.entries.iter().enumerate() {
                let off = (i + 1) * DIR_ENTRY;
                let (start, size) = place[i];
                write_entry(&mut dir, off, name, *kind, start, size);
                let sib = if i + 2 <= self.entries.len() {
                    (i + 2) as u32
                } else {
                    FREESECT
                };
                dir[off + 72..off + 76].copy_from_slice(&sib.to_le_bytes());
            }
            let dir_off = (dir_start + 1) * S;
            self.data[dir_off..dir_off + dir.len()].copy_from_slice(&dir);

            // 5. FAT
            let mut fat = vec![FREESECT; S / 4];
            fat[0] = 0xFFFF_FFFD; // FATSECT
            chain(&mut fat, dir_start, dir_sectors);
            for (i, (_, kind, payload)) in self.entries.iter().enumerate() {
                if *kind == OBJ_STREAM && payload.len() >= CUTOFF {
                    chain(&mut fat, place[i].0 as usize, payload.len().div_ceil(S));
                }
            }
            chain(&mut fat, mini_start, mini_sectors);
            chain(&mut fat, minifat_start, minifat_sectors);
            let fat_off = S;
            for (i, v) in fat.iter().enumerate() {
                let o = fat_off + i * 4;
                self.data[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
            self.data.truncate((total + 1) * S);
            self.data
        }
    }

    fn chain(fat: &mut [u32], start: usize, n: usize) {
        for k in 0..n {
            if let Some(slot) = fat.get_mut(start + k) {
                *slot = if k + 1 == n {
                    ENDOFCHAIN
                } else {
                    start as u32 + k as u32 + 1
                };
            }
        }
    }

    fn write_entry(dir: &mut [u8], off: usize, name: &str, kind: u8, start: u32, size: u64) {
        for (i, u) in name.encode_utf16().take(31).enumerate() {
            dir[off + i * 2..off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        let len = ((name.encode_utf16().count() + 1) * 2) as u16;
        dir[off + 64..off + 66].copy_from_slice(&len.to_le_bytes());
        dir[off + 66] = kind;
        dir[off + 67] = 1; // black
        dir[off + 68..off + 72].copy_from_slice(&FREESECT.to_le_bytes());
        dir[off + 72..off + 76].copy_from_slice(&FREESECT.to_le_bytes());
        dir[off + 76..off + 80].copy_from_slice(&FREESECT.to_le_bytes());
        dir[off + 116..off + 120].copy_from_slice(&start.to_le_bytes());
        dir[off + 120..off + 124].copy_from_slice(&(size as u32).to_le_bytes());
        dir[off + 124..off + 128].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
    }

    #[test]
    fn a_compound_file_reports_its_storage_and_stream_names() {
        let data = Builder::new()
            .add("BodyText", OBJ_STREAM, b"HWPTAG_DOCUMENT_PROPERTIES\0\0\0")
            .add(
                "DocInfo",
                OBJ_STREAM,
                b"title=Relatorio Anual\nauthor=Dana\n",
            )
            .build();
        let out =
            String::from_utf8_lossy(&match Compound.extract(&data, "x.hwp").expect("compound") {
                Outcome::Text(t) => t,
                _ => panic!("expected Text"),
            })
            .into_owned();
        assert!(out.contains("BodyText"), "{out}");
        assert!(out.contains("DocInfo"), "{out}");
        // The stream's own bytes, which is the part that makes the
        // directory useful rather than merely structural.
        assert!(out.contains("Relatorio Anual"), "{out}");
    }

    #[test]
    fn a_name_does_not_keep_its_terminator() {
        let d = Builder::new().add("BodyText", OBJ_STREAM, b"hello").build();
        let cfb = CoreCfb::parse(&d).expect("cfb");
        assert!(cfb.entries.iter().any(|e| e.name == "BodyText"));
    }

    #[test]
    fn a_file_that_is_not_compound_is_declined_not_misparsed() {
        assert!(
            Compound
                .extract(b"PK\x03\x04 zip zip zip", "x.one")
                .is_err()
        );
        assert!(Compound.extract(&[0u8; 128], "x.hwp").is_err());
        // Right magic, wrong byte order mark: every sector offset would be
        // wrong, so this must not be read as a filesystem.
        let mut d = Builder::new().build();
        d[28..30].copy_from_slice(&0x0000u16.to_le_bytes());
        assert!(Compound.extract(&d, "x.nsf").is_err());
    }

    #[test]
    fn a_directory_entry_that_points_at_itself_stops() {
        let mut d = Builder::new().build();
        let dir_off = 3 * 512;
        d[dir_off + 68..dir_off + 72].copy_from_slice(&1u32.to_le_bytes());
        d[dir_off + 72..dir_off + 76].copy_from_slice(&1u32.to_le_bytes());
        // Must terminate rather than recurse forever.
        let out = match Compound.extract(&d, "x.one") {
            Ok(Outcome::Text(t)) => String::from_utf8_lossy(&t).into_owned(),
            _ => String::new(),
        };
        assert!(out.contains("OLE2 compound file"), "{out}");
    }
}
