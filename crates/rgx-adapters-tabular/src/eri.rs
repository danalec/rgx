// SPDX-License-Identifier: AGPL-3.0-only

//! Everything-Rs Index (`.eri`) NTFS path table adapter.
//! Streams pre-resolved record paths one per line without building FRN parent maps,
//! escaping any control bytes so NUL/LF corruption remains visible and never trips binary detection.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rgx_core::{Adapter, Outcome};
use rgx_core::{Result, bail, decline};

const ERI_MAGIC: &[u8; 4] = b"ERI1";
const ERI_VERSION: u32 = 1;

/// Bytes of fixed-width fields preceding each record's `name_len`.
const REC_FIXED: usize = 8 + 8 + 8 + 4 + 1;

/// Maximum rendered output bytes before emitting a truncation marker.
const MAX_OUT: usize = 256 << 20;

pub struct Eri;

impl Adapter for Eri {
    fn name(&self) -> &'static str {
        "eri"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["eri"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(scan(data)?))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let out = scan(data)?;
        let mut start = 0usize;
        while start < out.len() {
            let mut end = (start + 64 * 1024).min(out.len());
            if end < out.len()
                && let Some(nl) = rgx_core::memchr::memrchr(b'\n', &out[start..end])
            {
                end = start + nl + 1;
            }
            if !on_outcome(Outcome::Text(out[start..end].to_vec())) {
                break;
            }
            start = end;
        }
        Ok(())
    }
}

fn u16le(d: &[u8], o: usize) -> Result<u16> {
    match d.get(o..o + 2) {
        Some(b) => Ok(u16::from_le_bytes([b[0], b[1]])),
        None => bail!(
            "eri: truncated at offset {o} (wanted 2 bytes, {} left)",
            d.len().saturating_sub(o)
        ),
    }
}

fn u32le(d: &[u8], o: usize) -> Result<u32> {
    match d.get(o..o + 4) {
        Some(b) => Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        None => bail!(
            "eri: truncated at offset {o} (wanted 4 bytes, {} left)",
            d.len().saturating_sub(o)
        ),
    }
}

fn u64le(d: &[u8], o: usize) -> Result<u64> {
    match d.get(o..o + 8) {
        Some(b) => Ok(u64::from_le_bytes(b.try_into().unwrap())),
        None => bail!(
            "eri: truncated at offset {o} (wanted 8 bytes, {} left)",
            d.len().saturating_sub(o)
        ),
    }
}

fn take(d: &[u8], o: usize, n: usize) -> Result<&[u8]> {
    match d.get(o..o + n) {
        Some(b) => Ok(b),
        None => bail!(
            "eri: truncated at offset {o} (wanted {n} bytes, {} left)",
            d.len().saturating_sub(o)
        ),
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Append `path` as one newline-terminated line, escaping control bytes (`\xNN`).
/// Returns `false` when `cap` is reached.
fn push_path(out: &mut Vec<u8>, path: &[u8], cap: usize) -> bool {
    if out.len().saturating_add(path.len()).saturating_add(5) > cap {
        return false;
    }
    for &b in path {
        if b < 0x20 || b == 0x7F {
            out.extend_from_slice(b"\\x");
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0F) as usize]);
        } else {
            out.push(b);
        }
    }
    out.push(b'\n');
    true
}

fn scan(data: &[u8]) -> Result<Vec<u8>> {
    scan_capped(data, MAX_OUT)
}

fn scan_capped(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    if data.len() < 4 || &data[0..4] != ERI_MAGIC {
        decline!("not an ERI index (bad magic)");
    }
    let version = u32le(data, 4)?;
    if version != ERI_VERSION {
        bail!("unsupported ERI version {version} (this build reads {ERI_VERSION})");
    }

    let root_len = u16le(data, 8)? as usize;
    let root = take(data, 10, root_len)?;
    let mut out = Vec::with_capacity(root_len + 1024);
    push_path(&mut out, root, cap);

    let mut p = 10 + root_len;
    let count = u64le(data, p)?;
    p += 8;

    // Bound reservation against what the remaining input can physically hold.
    out.reserve(
        (count as usize)
            .min(data.len().saturating_sub(p) / REC_FIXED.max(1))
            .min(1 << 20)
            .saturating_mul(48)
            .min(cap),
    );

    let mut truncated_at: Option<u64> = None;
    for i in 0..count {
        p += REC_FIXED;
        let name_len = u16le(data, p)? as usize;
        p += 2;
        p += name_len;
        let path_len = u16le(data, p)? as usize;
        p += 2;
        let path = take(data, p, path_len)?;
        if !push_path(&mut out, path, cap) {
            truncated_at = Some(i);
            break;
        }
        p += path_len;
    }

    if let Some(i) = truncated_at {
        let notice = String::from("\n[rgx: eri: stopped after ");
        out.extend_from_slice(notice.as_bytes());
        out.extend_from_slice(i.to_string().as_bytes());
        out.extend_from_slice(
            format!(
                " of {count} paths — {cap}-byte budget reached; this list is \
                 INCOMPLETE, index a subtree not a whole volume]\n"
            )
            .as_bytes(),
        );
    }
    Ok(out)
}

/// Build an `.eri` test image from `(name, raw_path_bytes)` pairs.
#[cfg(test)]
fn fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(ERI_MAGIC);
    b.extend_from_slice(&ERI_VERSION.to_le_bytes());
    let root = b"C:\\";
    b.extend_from_slice(&(root.len() as u16).to_le_bytes());
    b.extend_from_slice(root);
    b.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (name, path) in entries {
        b.extend_from_slice(&100u64.to_le_bytes()); // frn
        b.extend_from_slice(&5u64.to_le_bytes()); // parent_frn
        b.extend_from_slice(&42u64.to_le_bytes()); // size
        b.extend_from_slice(&0x20u32.to_le_bytes()); // attrs
        b.push(0); // is_dir
        b.extend_from_slice(&(name.len() as u16).to_le_bytes());
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(&(path.len() as u16).to_le_bytes());
        b.extend_from_slice(path);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::{String, ToString};

    fn render(data: &[u8]) -> String {
        let out = Eri.extract(data, "x.eri").unwrap();
        let Outcome::Text(t) = out else {
            panic!("expected Text")
        };
        String::from_utf8(t).expect("utf8")
    }

    fn err_of(data: &[u8]) -> String {
        match Eri.extract(data, "x.eri") {
            Ok(_) => panic!("expected an error, rendered successfully"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn every_record_becomes_one_line_with_the_root_first() {
        let s = render(&fixture(&[
            ("notes.txt", b"C:\\Users\\dana\\notes.txt"),
            ("a.rs", b"C:\\src\\a.rs"),
        ]));
        assert_eq!(
            s, "C:\\\nC:\\Users\\dana\\notes.txt\nC:\\src\\a.rs\n",
            "got {s:?}"
        );
    }

    #[test]
    fn an_empty_index_renders_just_the_root() {
        assert_eq!(render(&fixture(&[])), "C:\\\n");
    }

    #[test]
    fn a_bad_magic_is_declined_not_answered() {
        let mut d = fixture(&[("a", b"C:\\a")]);
        d[0] = b'X';
        assert!(err_of(&d).contains("magic"));
    }

    #[test]
    fn a_future_version_is_named_rather_than_guessed_at() {
        let mut d = fixture(&[("a", b"C:\\a")]);
        d[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(err_of(&d).contains("99"));
    }

    #[test]
    fn a_truncated_record_is_an_error_not_a_partial_list() {
        let d = fixture(&[("notes.txt", b"C:\\Users\\dana\\notes.txt")]);
        for cut in [11, 20, 40, d.len() - 1] {
            assert!(
                Eri.extract(&d[..cut], "x.eri").is_err(),
                "a file cut at {cut} rendered instead of failing"
            );
        }
    }

    #[test]
    fn a_record_count_larger_than_the_file_cannot_preallocate_its_way_out() {
        let mut d = fixture(&[]);
        let n = d.len();
        d[n - 8..n].copy_from_slice(&4_000_000_000u64.to_le_bytes());
        assert!(Eri.extract(&d, "x.eri").is_err());
    }

    #[test]
    fn a_nul_in_a_path_is_escaped_because_refusing_it_is_silent() {
        let mut d = fixture(&[("a", b"C:\\src\\needle")]);
        let n = d.len();
        d[n - 1] = 0x00;
        let s = render(&d);
        assert_eq!(s, "C:\\\nC:\\src\\needl\\x00\n", "got {s:?}");
        assert!(!s.contains('\0'), "no raw NUL may reach the output");
    }

    #[test]
    fn an_embedded_newline_is_escaped_so_framing_cannot_be_forged() {
        let mut d = fixture(&[("a", b"C:\\src\\a")]);
        let n = d.len();
        d[n - 4] = b'\n';
        let s = render(&d);
        assert_eq!(s.lines().count(), 2, "one root plus one path: {s:?}");
        assert!(s.contains("\\x0a"), "got {s:?}");
    }

    #[test]
    fn a_budget_stop_truncates_with_a_notice_instead_of_failing() {
        let d = fixture(&[
            ("a", b"C:\\src\\alpha.rs"),
            ("b", b"C:\\src\\beta.rs"),
            ("c", b"C:\\src\\gamma.rs"),
        ]);
        let out = scan_capped(&d, 24).expect("truncation is not a parse error");
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("alpha.rs"), "got {s:?}");
        assert!(!s.contains("gamma.rs"), "got {s:?}");
        assert!(
            s.contains("INCOMPLETE"),
            "the notice must be present: {s:?}"
        );
        assert!(
            s.contains("of 3 paths"),
            "the notice must name the total: {s:?}"
        );
    }

    #[test]
    fn non_ascii_paths_survive_intact() {
        let s = render(&fixture(&[(
            "a.txt",
            "C:\\Users\\dana\\\u{6587}\u{6863}\u{6587}\\caf\u{e9}.txt".as_bytes(),
        )]));
        assert_eq!(
            s, "C:\\\nC:\\Users\\dana\\\u{6587}\u{6863}\u{6587}\\caf\u{e9}.txt\n",
            "got {s:?}"
        );
    }

    #[cfg(feature = "std")]
    mod fuzz {
        use super::*;

        #[test]
        fn eri_never_panics_on_arbitrary_bytes() {
            let good = fixture(&[
                ("notes.txt", b"C:\\Users\\dana\\notes.txt"),
                ("a.rs", b"C:\\src\\a.rs"),
            ]);
            rgx_core::fuzzkit::assert_never_panics(
                vec![
                    ("valid", good),
                    ("magic-only", b"ERI1".to_vec()),
                    ("magic+version", b"ERI1\x01\x00\x00\x00".to_vec()),
                    ("empty", vec![]),
                    ("nul-in-path", {
                        let mut d = fixture(&[("a", b"C:\\a")]);
                        let n = d.len();
                        d[n - 4] = 0;
                        d
                    }),
                ],
                2000,
                "eri",
                |data| {
                    let _ = Eri.extract(data, "fuzz.eri");
                },
            );
        }
    }
}
