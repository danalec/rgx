// SPDX-License-Identifier: AGPL-3.0-only

//! CALS Raster (MIL-STD-1840A) header adapter (eleven 128-byte space-padded ASCII records in a 2048-byte header).

use alloc::string::{String, ToString};
use core::fmt::Write as _;
use rgx_core::{Adapter, Outcome, Reach, Result, decline};

/// Maximum rendered output size.
const MAX_RENDER: usize = 64 << 20;

const HEADER_LEN: usize = 2048;

const RECORD_LEN: usize = 128;

/// The eleven header records, in the order MIL-STD-1840A fixes.
const RECORDS: [&str; 11] = [
    "srcdocid", "dstdocid", "txtfilid", "figid", "srcgph", "doccls", "rtype", "rorient", "rpelcnt",
    "rdensity", "notes",
];

const REC_RTYPE: usize = 6;
const REC_RORIENT: usize = 7;
const REC_RPELCNT: usize = 8;
const REC_RDENSITY: usize = 9;

/// CALS Raster (MIL-STD-1840A) adapter.
pub struct Cals;

impl Adapter for Cals {
    fn name(&self) -> &'static str {
        "cals"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cal", "ct1", "ct2"]
    }

    fn reach(&self) -> Reach {
        Reach::Reveal
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_cals(data)?.into_bytes()))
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

struct Header {
    raw: [String; 11],
    /// Raster type (1 = single Group 4 stream, 2 = multi-page/tiled).
    rtype: u8,
    width: u32,
    height: u32,
    density: u32,
}

impl Header {
    fn record(&self, i: usize) -> &str {
        self.raw.get(i).map(String::as_str).unwrap_or("")
    }
}

fn render_cals(data: &[u8]) -> Result<String> {
    let header = parse_header(data)?;

    let summary = format!(
        "cals: type {}, {}x{} pels at {} dpi, orientation {}",
        header.rtype,
        header.width,
        header.height,
        header.density,
        header.record(REC_RORIENT)
    );

    let mut body = String::new();
    for (name, value) in RECORDS.iter().zip(header.raw.iter()) {
        let _ = writeln!(body, "{name}: {value}");
    }

    let image = data.get(HEADER_LEN..).unwrap_or(&[]);
    match header.rtype {
        1 => {
            if image.is_empty() {
                let _ = writeln!(
                    body,
                    "image data: none (the file ends at the {HEADER_LEN}-byte header)"
                );
            } else {
                let _ = writeln!(
                    body,
                    "image data: {} bytes of CCITT Group 4 (T.6) data, {}",
                    image.len(),
                    if has_eofb(image) {
                        "ending in the EOFB"
                    } else {
                        "without the EOFB"
                    }
                );
            }
        }
        _ => {
            let _ = writeln!(
                body,
                "image data: {} bytes, not decoded (a type 2 file holds a band structure, not a single T.6 stream)",
                image.len()
            );
        }
    }

    Ok(finish(&summary, &body))
}

fn parse_header(data: &[u8]) -> Result<Header> {
    match data.get(..RECORD_LEN) {
        Some(head) if head.starts_with(b"srcdocid:") => {}
        Some(_) => decline!("cals: the header does not open with 'srcdocid:'"),
        None => decline!("cals: the file is shorter than one 128-byte header record"),
    }
    if data.len() < HEADER_LEN {
        decline!(
            "cals: the header is {} bytes, not the {HEADER_LEN} the standard fixes",
            data.len()
        );
    }

    let mut raw: [String; 11] = core::array::from_fn(|_| String::new());
    for (i, name) in RECORDS.iter().enumerate() {
        let start = i * RECORD_LEN;
        let Some(record) = data.get(start..start + RECORD_LEN) else {
            decline!("cals: the header ends inside record {i} ('{name}')");
        };
        let prefix = format!("{name}: ");
        let Some(head) = record.get(..prefix.len()) else {
            decline!("cals: record {i} ('{name}') is too short to hold its identifier");
        };
        if head != prefix.as_bytes() {
            decline!(
                "cals: record {i} does not begin with '{}'",
                prefix.trim_end()
            );
        }
        let value = &record[prefix.len()..];
        if !value.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            decline!("cals: record {i} ('{name}') is not 7-bit ASCII");
        }
        if let Some(slot) = raw.get_mut(i) {
            *slot = String::from_utf8_lossy(value).trim().to_string();
        }
    }

    let rtype = match raw[REC_RTYPE].as_str() {
        "1" => 1u8,
        "2" => 2u8,
        other => decline!("cals: the rtype record is '{other}', not 1 or 2"),
    };

    let (width, height) = match split_pair(&raw[REC_RPELCNT]) {
        Some(pair) => pair,
        None => decline!(
            "cals: the rpelcnt record is '{}', not two numbers",
            raw[REC_RPELCNT]
        ),
    };

    let density = match raw[REC_RDENSITY].parse::<u32>() {
        Ok(value) => value,
        Err(_) => decline!(
            "cals: the rdensity record is '{}', not a number",
            raw[REC_RDENSITY]
        ),
    };

    Ok(Header {
        raw,
        rtype,
        width,
        height,
        density,
    })
}

fn split_pair(text: &str) -> Option<(u32, u32)> {
    let (left, right) = text.split_once(',')?;
    let left = left.trim().parse::<u32>().ok()?;
    let right = right.trim().parse::<u32>().ok()?;
    Some((left, right))
}

/// Checks whether the trailing 32 bits contain the 24-bit CCITT T.6 EOFB (`0x001001`) at any bit alignment.
fn has_eofb(data: &[u8]) -> bool {
    /// `000000000001000000000001`
    const EOFB: u32 = 0x001_001;
    let Some(tail) = data.get(data.len().saturating_sub(4)..) else {
        return false;
    };
    let mut bits: u32 = 0;
    for byte in tail {
        bits = (bits << 8) | u32::from(*byte);
    }
    (0..8).any(|pad| (bits >> pad) & 0xFF_FFFF == EOFB)
}

fn finish(summary: &str, body: &str) -> String {
    let mut out = String::with_capacity(body.len() + summary.len() + 64);
    let _ = writeln!(out, "{summary}");
    if body.len() <= MAX_RENDER {
        out.push_str(body);
        return out;
    }
    let bytes = body.as_bytes();
    let mut cut = MAX_RENDER.min(bytes.len());
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    let cut = body[..cut].rfind('\n').map(|i| i + 1).unwrap_or(cut);
    out.push_str(&body[..cut]);
    let _ = writeln!(
        out,
        "note: the rendering stopped at the {MAX_RENDER}-byte ceiling; the rest of the file is not shown"
    );
    out
}

#[cfg(test)]
mod tests {

    use super::*;

    const CAL: &[u8] = include_bytes!("../testdata/sample.cal");

    const EXPECTED: &str = "\
cals: type 1, 1728x2200 pels at 200 dpi, orientation 000,270
srcdocid: SAMPLE DOCUMENT
dstdocid: ACME-001
txtfilid: 003,007
figid: NONE
srcgph: F0814003.007
doccls: Unclass
rtype: 1
rorient: 000,270
rpelcnt: 001728,002200
rdensity: 0200
notes: Fri Aug 14 12:21:43 1991 PDT
image data: 781 bytes of CCITT Group 4 (T.6) data, ending in the EOFB
";

    #[test]
    fn a_cals_renders_what_the_file_does_not() {
        let file = String::from_utf8_lossy(CAL);
        assert!(!file.contains("cals: type 1"), "the fixture is a header");
        assert!(!file.contains("image data:"), "the fixture is a header");
        let out = render_cals(CAL).expect("a cals is ours");
        assert!(
            out.contains("cals: type 1, 1728x2200 pels at 200 dpi"),
            "{out}"
        );
        assert!(out.contains("image data: 781 bytes"), "{out}");
    }

    #[test]
    fn the_fixture_renders_as_expected() {
        let out = render_cals(CAL).expect("a cals is ours");
        assert_eq!(out, EXPECTED);
    }

    #[test]
    fn a_file_that_is_not_a_cals_is_declined() {
        let err = render_cals(b"not a cals file at all").expect_err("not a cals");
        assert!(err.is_decline(), "{err}");
        let mut wrong = CAL.to_vec();
        wrong[RECORD_LEN * 2] = b'X';
        let err = render_cals(&wrong).expect_err("not a cals");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn a_truncated_cals_is_declined_and_not_a_panic() {
        for len in [0usize, 1, 12, 127, 128, 129, 1407, 1408, 2047] {
            let cut = &CAL[..len.min(CAL.len())];
            let err = render_cals(cut).expect_err("truncated");
            assert!(err.is_decline(), "at {len} bytes: {err}");
        }
    }

    #[test]
    fn a_header_without_image_data_reports_the_header_alone() {
        let head = &CAL[..HEADER_LEN];
        let out = render_cals(head).expect("a cals is ours");
        assert!(out.contains("image data: none"), "{out}");
        assert!(
            out.contains("cals: type 1, 1728x2200 pels at 200 dpi"),
            "{out}"
        );
    }

    #[test]
    fn a_type_two_cals_says_it_is_type_two() {
        let mut two = CAL.to_vec();
        let at = RECORD_LEN * REC_RTYPE + "rtype: ".len();
        two[at] = b'2';
        let out = render_cals(&two).expect("a cals is ours");
        assert!(
            out.contains("cals: type 2, 1728x2200 pels at 200 dpi"),
            "{out}"
        );
        assert!(out.contains("not decoded"), "{out}");
    }

    #[test]
    fn a_cals_with_a_bad_record_is_declined() {
        let mut bad = CAL.to_vec();
        let at = RECORD_LEN * REC_RDENSITY + "rdensity: ".len();
        bad[at] = b'x';
        let err = render_cals(&bad).expect_err("bad density");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn the_eofb_is_looked_for_in_the_bit_stream() {
        let aligned = [0x00u8, 0x10, 0x01];
        let shifted = [0x00u8, 0x08, 0x00, 0x80];
        assert!(has_eofb(&aligned));
        assert!(has_eofb(&shifted));
        assert!(!has_eofb(&[0x00, 0x00, 0x00]));
        assert!(!has_eofb(&[]));
    }
}
