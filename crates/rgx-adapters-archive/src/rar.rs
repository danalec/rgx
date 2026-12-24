// SPDX-License-Identifier: AGPL-3.0-only

//! RAR4/RAR5 archive adapter backed by `rar-codec`, falling back to a header listing
//! when all entries use unsupported features (encryption, multivolume, RAR 7.x).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use core::fmt::Write as _;
use rar_codec::{Archive, EntryKind, Error as RarError};
use rgx_core::{Adapter, Outcome};
use rgx_core::{Result, decline};

use crate::budget::Stopped;

/// RAR5 store method. RAR4's is `METHOD_STORE` (0x30) but RAR4 has no
/// size-unknown flag, so 0 is the only value this check has to get right.
const RAR5_STORE: u8 = 0;

/// `.rar` extraction (stored, RAR5 LZ, RAR 2.9/3.x LZ, solid groups) with
/// listing fallback.
pub struct Rar;
impl Adapter for Rar {
    fn name(&self) -> &'static str {
        "rar"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["rar"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut collected = None;
        rar_extract_with(data, false, &mut |out| {
            collected = Some(out);
            false
        })?;
        Ok(collected.unwrap_or_else(|| Outcome::Members(Vec::new())))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        rar_extract_with(data, true, on_outcome)
    }
}

fn rar_extract_with(
    data: &[u8],
    stream_mode: bool,
    on_outcome: &mut dyn FnMut(Outcome) -> bool,
) -> Result<()> {
    // Strict open first (verifies RAR5 header CRCs, catching corruption);
    // fall back to lenient parsing so damaged archives still list.
    let archive = match Archive::open(data) {
        Ok(a) => a,
        Err(RarError::BadMagic) | Err(RarError::Truncated) => decline!("not a RAR file"),
        Err(_) => Archive::open_lenient(data)?,
    };

    let budget = crate::budget::budget_for_depth(rgx_core::current_depth());
    let mut sink = crate::budget::MemberSink::with_budget(budget);
    sink.declare(archive.entries().len());
    let mut refused: Vec<(String, String)> = Vec::new();
    let mut emitted = false;
    let mut stopped_early = false;
    for (idx, e) in archive.entries().iter().enumerate() {
        if e.kind != EntryKind::File {
            continue;
        }
        if !sink.reserve(e.unpacked_size) {
            break;
        }
        if e.size_unknown && e.method != RAR5_STORE {
            // Refuse compressed RAR5 entries with unknown unpacked size (`0x0008`).
            sink.stop(Stopped::Bytes);
            continue;
        }
        if e.method != RAR5_STORE && e.method != 0x30 && e.dictionary_size > budget.bytes {
            sink.stop(Stopped::Bytes);
            refused.push((
                e.name.to_string(),
                format!("dictionary {} bytes exceeds budget", e.dictionary_size),
            ));
            continue;
        }
        match archive.extract_index_taking(idx) {
            Ok(bytes) => {
                if stream_mode {
                    if !sink.account(bytes.len()) {
                        break;
                    }
                    emitted = true;
                    if !on_outcome(Outcome::Members(alloc::vec![(e.name.to_string(), bytes)])) {
                        stopped_early = true;
                        break;
                    }
                } else if !sink.push(e.name.to_string(), bytes) {
                    break;
                }
            }
            Err(err) => {
                refused.push((e.name.to_string(), format!("{err}")));
            }
        }
    }
    if stopped_early {
        return Ok(());
    }
    let mut members = sink.finish();
    if emitted || !members.is_empty() {
        if !refused.is_empty() {
            // Prepend unsupported-entry notice only alongside extracted members.
            let (name, bytes) = crate::budget::unsupported_note(&refused);
            members.insert(0, (name, bytes));
        }
        if !members.is_empty() {
            let _ = on_outcome(Outcome::Members(members));
        }
        return Ok(());
    }

    refused.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let refusal_of = |name: &str| -> Option<&str> {
        refused
            .binary_search_by(|(n, _)| n.as_str().cmp(name))
            .ok()
            .map(|i| refused[i].1.as_str())
    };
    let mut out = String::from("rar archive contents (listing only, extraction requires unrar):\n");
    let mut files = 0;
    for e in archive.entries().iter().take(budget.members) {
        if e.kind == EntryKind::Directory {
            continue;
        }
        match refusal_of(e.name.as_ref()) {
            Some(why) => {
                let _ = writeln!(
                    out,
                    "{} ({} bytes, not decoded: {})",
                    e.name, e.unpacked_size, why
                );
            }
            None => {
                let _ = writeln!(out, "{} ({} bytes)", e.name, e.unpacked_size);
            }
        }
        files += 1;
    }
    if files == 0 {
        decline!("no file entries in RAR headers");
    }
    let _ = on_outcome(Outcome::Text(out.into_bytes()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{TRUNCATION_MEMBER, UNSUPPORTED_MEMBER};
    use alloc::vec::Vec;
    use rar_codec::ArchiveBuilder;

    fn vint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            out.push(if v == 0 { b } else { b | 0x80 });
            if v == 0 {
                return;
            }
        }
    }

    /// CRC-32 (IEEE, reflected) over `data`.
    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    fn rar5(entries: &[(&str, u64, u8, &[u8])]) -> Vec<u8> {
        let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
        let push = |out: &mut Vec<u8>, body: &[u8]| {
            let mut sized = Vec::new();
            vint(&mut sized, body.len() as u64);
            sized.extend_from_slice(body);
            out.extend_from_slice(&crc32(&sized).to_le_bytes());
            out.extend_from_slice(&sized);
        };
        push(&mut out, &[1, 0, 0]); // main header

        for (name, fflags, method, payload) in entries {
            let mut body = vec![2]; // HTYPE = file
            vint(&mut body, 0x02); // HFLAGS: data size field present
            vint(&mut body, payload.len() as u64);
            vint(&mut body, *fflags);
            let unpacked = if fflags & 0x08 != 0 {
                1024
            } else {
                payload.len() as u64
            };
            vint(&mut body, unpacked);
            vint(&mut body, 0); // attributes
            if fflags & 0x04 != 0 {
                body.extend_from_slice(&crc32(payload).to_le_bytes());
            }
            vint(&mut body, u64::from(*method) << 7); // compression info
            vint(&mut body, 1); // host OS: Unix
            vint(&mut body, name.len() as u64);
            body.extend_from_slice(name.as_bytes());
            push(&mut out, &body);
            out.extend_from_slice(payload);
        }

        push(&mut out, &[5, 0]); // end of archive
        out
    }

    #[test]
    fn a_size_unknown_compressed_member_is_refused_with_a_note() {
        crate::budget::testing::locked(|| {
            let alone = rar5(&[("stream_ZIRCALOY.bin", 0x08, 1, &[0u8; 32])]);
            let Outcome::Members(m) = Rar.extract(&alone, "s.rar").unwrap() else {
                panic!("expected members")
            };
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].0, TRUNCATION_MEMBER);
            assert!(String::from_utf8_lossy(&m[0].1).contains("1 entries declared"));

            // Beside a member that does extract, the rest still comes out.
            let both = rar5(&[
                ("ok_ZIRCALORY.txt", 0x04, 0, b"plain stored bytes"),
                ("stream_ZIRCALOY.bin", 0x08, 1, &[0u8; 32]),
            ]);
            let Outcome::Members(m) = Rar.extract(&both, "s.rar").unwrap() else {
                panic!("expected members")
            };
            assert_eq!(m[0].0, TRUNCATION_MEMBER, "a refusal has to be visible");
            let note = String::from_utf8_lossy(&m[0].1);
            assert!(note.contains("truncated"), "{note}");
            assert!(note.contains("2 entries declared"), "{note}");
            assert!(note.contains("1 extracted"), "{note}");
            assert_eq!(m[1].0, "ok_ZIRCALORY.txt");
            assert_eq!(m[1].1, b"plain stored bytes");
        })
    }

    #[test]
    fn a_size_unknown_stored_member_still_extracts() {
        crate::budget::testing::locked(|| {
            let bytes = rar5(&[("flat_ZIRCALOY.bin", 0x08, 0, b"twelve bytes")]);
            let out = Rar.extract(&bytes, "t.rar").unwrap();
            let Outcome::Members(m) = out else {
                panic!("expected members")
            };
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].0, "flat_ZIRCALOY.bin");
            assert_eq!(m[0].1, b"twelve bytes");
        })
    }

    #[test]
    fn rar5_stored_members_are_extracted() {
        crate::budget::testing::locked(|| {
            let mut w = ArchiveBuilder::new();
            w.add_stored("inner/memo_ZIRCALOY.txt", b"rar5 stored content")
                .unwrap();
            w.add_stored("photo ZIRCALOY.png", &[0x89, 0x50, 0x4E, 0x47])
                .unwrap();
            let bytes = w.finish();

            let out = Rar.extract(&bytes, "a.rar").unwrap();
            let Outcome::Members(m) = out else {
                panic!("expected members")
            };
            assert_eq!(m.len(), 2);
            assert_eq!(m[0].0, "inner/memo_ZIRCALOY.txt");
            assert_eq!(m[0].1, b"rar5 stored content");
            assert_eq!(m[1].0, "photo ZIRCALOY.png");
        })
    }

    #[test]
    fn rar4_lists_file_names() {
        crate::budget::testing::locked(|| {
            // marker (7 bytes) + one file header + end block
            let mut d = b"Rar!\x1a\x07\x00".to_vec();
            let name = b"inner/memo_ZIRCALOY.txt";
            let hsize = 32 + name.len();
            d.extend_from_slice(&[0; 2]); // HEAD_CRC (2 bytes in RAR4)
            d.push(0x74);
            d.extend_from_slice(&0x8000u16.to_le_bytes());
            d.extend_from_slice(&(hsize as u16).to_le_bytes());
            d.extend_from_slice(&128u32.to_le_bytes()); // pack size
            d.extend_from_slice(&256u32.to_le_bytes()); // unpacked size
            d.extend_from_slice(&[0; 9]); // host os, crc, ftime
            d.extend_from_slice(&0u16.to_le_bytes()); // version
            d.extend_from_slice(&(name.len() as u16).to_le_bytes());
            d.extend_from_slice(&[0; 4]); // attrs
            d.extend_from_slice(name);
            d.extend_from_slice(&[0x39, 0x38, 0xAD, 0x12]); // data
            d.extend_from_slice(&[0x45, 0x39, 0x7B, 0x00, 0x00, 0x07, 0x00]); // end
            let out = Rar.extract(&d, "a.rar").unwrap();
            let Outcome::Text(t) = out else {
                panic!("text")
            };
            let s = String::from_utf8(t).unwrap();
            assert!(s.contains("inner/memo_ZIRCALOY.txt (256 bytes"), "{s}");
            assert!(s.contains("not decoded:"), "{s}");
        })
    }

    #[test]
    fn rar5_with_bad_header_crc_still_extracts() {
        crate::budget::testing::locked(|| {
            // Corrupt the main header CRC (bytes 8..12): strict open rejects,
            // lenient fallback recovers the members.
            let mut w = ArchiveBuilder::new();
            w.add_stored("photo ZIRCALOY.png", &[1, 2, 3]).unwrap();
            let mut d = w.finish();
            d[8..12].fill(0xAA);
            let out = Rar.extract(&d, "b.rar").unwrap();
            let Outcome::Members(m) = out else {
                panic!("expected members")
            };
            assert_eq!(m[0].0, "photo ZIRCALOY.png");
        })
    }

    #[test]
    fn compressed_payload_falls_back_to_listing() {
        crate::budget::testing::locked(|| {
            // A RAR4 member with a compressed method byte: extraction is
            // unsupported, so the adapter falls back to listing names + sizes.
            let mut d = b"Rar!\x1a\x07\x00".to_vec();
            let name = b"only_ZIRCALOY.bin";
            let hsize = 32 + name.len();
            d.extend_from_slice(&[0; 2]); // HEAD_CRC
            d.push(0x74);
            d.extend_from_slice(&0x8000u16.to_le_bytes());
            d.extend_from_slice(&(hsize as u16).to_le_bytes());
            d.extend_from_slice(&4u32.to_le_bytes()); // pack size
            d.extend_from_slice(&64u32.to_le_bytes()); // unpacked size
            d.extend_from_slice(&[0; 9]); // host os, crc, ftime
            d.extend_from_slice(&[0u8, 0x35]); // version, method (compressed)
            d.extend_from_slice(&(name.len() as u16).to_le_bytes());
            d.extend_from_slice(&[0; 4]); // attrs
            d.extend_from_slice(name);
            d.extend_from_slice(&[0x39, 0x38, 0xAD, 0x12]); // data
            d.extend_from_slice(&[0x45, 0x39, 0x7B, 0x00, 0x00, 0x07, 0x00]); // end
            let out = Rar.extract(&d, "c.rar").unwrap();
            let Outcome::Text(t) = out else {
                panic!("text")
            };
            let s = String::from_utf8(t).unwrap();
            assert!(s.contains("only_ZIRCALOY.bin (64 bytes"), "{s}");
            assert!(s.contains("not decoded:"), "{s}");
        })
    }

    #[test]
    fn a_member_the_codec_refuses_is_named_rather_than_dropped() {
        crate::budget::testing::locked(|| {
            let stored = rar5(&[("plain_ZIRCALOY.txt", 0x04, 0, b"readable bytes")]);
            let refused = rar5(&[
                ("ok_ZIRCALOY.txt", 0x04, 0, b"readable bytes"),
                ("bad_ZIRCALOY.bin", 0x04, 0x35, &[0u8; 16]),
            ]);

            // Baseline: the readable archive yields its one member, no note.
            let Outcome::Members(ok_only) = Rar.extract(&stored, "a.rar").unwrap() else {
                panic!("expected members")
            };
            assert_eq!(ok_only.len(), 1);
            assert!(
                !ok_only.iter().any(|(n, _)| n == UNSUPPORTED_MEMBER),
                "nothing was refused, so nothing should be announced"
            );

            // The refusal must appear as a member, first, naming the entry.
            let Outcome::Members(both) = Rar.extract(&refused, "b.rar").unwrap() else {
                panic!("expected members")
            };
            assert_eq!(both[0].0, UNSUPPORTED_MEMBER, "the note has to lead");
            let note = String::from_utf8_lossy(&both[0].1);
            assert!(
                note.contains("bad_ZIRCALOY.bin"),
                "note must name it: {note}"
            );
            assert!(note.contains("could not be decoded"), "{note}");
            assert!(note.contains("absent from the search, not empty"), "{note}");
            // And the readable member is still there, after the note.
            assert!(
                both.iter().any(|(n, _)| n == "ok_ZIRCALOY.txt"),
                "a refusal must not cost a readable member: {both:?}"
            );
        })
    }

    #[test]
    fn a_fully_refused_archive_annotates_its_listing() {
        crate::budget::testing::locked(|| {
            let bytes = rar5(&[("bad_ZIRCALOY.bin", 0x04, 0x35, &[0u8; 16])]);
            let out = Rar.extract(&bytes, "c.rar").unwrap();
            let Outcome::Text(t) = out else {
                panic!("expected the listing fallback, not members")
            };
            let s = String::from_utf8(t).unwrap();
            assert!(s.contains("bad_ZIRCALOY.bin"), "{s}");
            assert!(
                s.contains("not decoded:"),
                "the reason must be visible: {s}"
            );
        })
    }

    #[test]
    fn rejects_non_rar() {
        assert!(Rar.extract(b"PK\x03\x04 zip", "x.rar").is_err());
    }

    fn members_of(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let Outcome::Members(m) = Rar.extract(bytes, "f.rar").unwrap() else {
            panic!("expected members, got a listing")
        };
        m
    }

    #[test]
    fn rar4_stored_member_is_extracted_byte_for_byte() {
        crate::budget::testing::locked(|| {
            let m = members_of(include_bytes!("../testdata/rar/rar4-store.rar"));
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].0, "tiny.bin");
            assert_eq!(
                m[0].1,
                include_bytes!("../testdata/rar/rar4-store.expected")
            );
        })
    }

    #[test]
    fn rar4_lz29_compressed_member_is_extracted_byte_for_byte() {
        crate::budget::testing::locked(|| {
            let m = members_of(include_bytes!("../testdata/rar/rar4-lz29.rar"));
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].0, "small.bin");
            assert_eq!(m[0].1, include_bytes!("../testdata/rar/rar4-lz29.expected"));
        })
    }

    #[test]
    fn rar4_lz29_with_the_e8e9_filter_is_extracted() {
        crate::budget::testing::locked(|| {
            let m = members_of(include_bytes!("../testdata/rar/rar4-lz29-e8e9.rar"));
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].0, "app.log");
            assert_eq!(m[0].1.len(), 491_258);
            assert_eq!(crc32(&m[0].1), 0xA6F3_5521);
        })
    }

    #[test]
    fn rar5_store_from_rarlab_is_extracted_byte_for_byte() {
        crate::budget::testing::locked(|| {
            let m = members_of(include_bytes!("../testdata/rar/rar5-store.rar"));
            assert_eq!(m.len(), 2);
            assert_eq!(m[0].0, "note.txt");
            assert_eq!(m[0].1, include_bytes!("../testdata/rar/rar5-note.expected"));
            assert_eq!(m[1].0, "body.txt");
            assert_eq!(m[1].1, include_bytes!("../testdata/rar/rar5-body.expected"));
        })
    }

    #[test]
    fn rar5_lz_members_are_extracted_byte_for_byte() {
        crate::budget::testing::locked(|| {
            let m = members_of(include_bytes!("../testdata/rar/rar5-lz.rar"));
            assert_eq!(m.len(), 2);
            assert_eq!(m[0].1, include_bytes!("../testdata/rar/rar5-note.expected"));
            assert_eq!(m[1].1, include_bytes!("../testdata/rar/rar5-body.expected"));
        })
    }

    #[test]
    fn rar5_solid_members_decode_against_the_shared_dictionary() {
        crate::budget::testing::locked(|| {
            let solid = members_of(include_bytes!("../testdata/rar/rar5-solid.rar"));
            let plain = members_of(include_bytes!("../testdata/rar/rar5-lz.rar"));
            assert_eq!(solid.len(), 3, "three members: {solid:?}");
            assert_eq!(solid[0].0, "body.txt");
            assert_eq!(
                solid[0].1,
                include_bytes!("../testdata/rar/rar5-body.expected")
            );
            assert_eq!(solid[1].0, "note.txt");
            assert_eq!(
                solid[1].1,
                include_bytes!("../testdata/rar/rar5-note.expected")
            );
            assert_eq!(solid[2].0, "second.txt");
            assert_eq!(
                solid[2].1,
                include_bytes!("../testdata/rar/rar5-solid-second.expected")
            );
            let plain_body = plain.iter().find(|(n, _)| n == "body.txt").unwrap();
            assert_eq!(&solid[0].1, &plain_body.1);
        })
    }

    mod fuzz {
        use super::*;

        fn stored_rar5() -> Vec<u8> {
            let mut w = ArchiveBuilder::new();
            w.add_stored("dir/file_ZIRCALOY.txt", b"some content here")
                .unwrap();
            w.finish()
        }

        #[test]
        fn rar_never_panics_on_mutation() {
            rgx_core::fuzzkit::assert_never_panics(
                vec![
                    ("rar5-stored", stored_rar5()),
                    (
                        "rar4-store",
                        include_bytes!("../testdata/rar/rar4-store.rar").to_vec(),
                    ),
                    (
                        "rar4-lz29",
                        include_bytes!("../testdata/rar/rar4-lz29.rar").to_vec(),
                    ),
                    (
                        "rar4-lz29-e8e9",
                        include_bytes!("../testdata/rar/rar4-lz29-e8e9.rar").to_vec(),
                    ),
                    (
                        "rar5-solid",
                        include_bytes!("../testdata/rar/rar5-solid.rar").to_vec(),
                    ),
                    ("marker4", b"Rar!\x1a\x07\x00".to_vec()),
                    ("marker5", b"Rar!\x1a\x07\x01\x00".to_vec()),
                    ("empty", vec![]),
                ],
                1500,
                "rar",
                |data| {
                    // The closure runs on fuzzkit's worker thread, so the lock is taken here.
                    crate::budget::testing::locked(|| {
                        let _ = Rar.extract(data, "fuzz.rar");
                    });
                },
            );
        }
    }
}
