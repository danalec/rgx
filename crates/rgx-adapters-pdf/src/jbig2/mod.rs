// SPDX-License-Identifier: AGPL-3.0-only

//! ITU-T T.88 (JBIG2) decoder for standalone streams and PDF `/JBIG2Decode` + `/JBIG2Globals`.
//! Malformed, truncated, or unsupported segments return `None`.

extern crate alloc;

mod bitmap;
pub mod generic;
pub mod int;
pub mod mq;
mod region;
pub mod segment;
mod symbol;
mod text;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use bitmap::Bitmap;

/// A decoded bi-level image.
pub struct Jbig2Image {
    pub width: u32,
    pub height: u32,
    /// One byte per pixel, row-major: `0` = black, `255` = white.
    pub pixels: Vec<u8>,
}

/// The eight-byte ID string that opens a JBIG2 file (T.88 §D.4.1).
const FILE_HEADER_ID: [u8; 8] = [0x97, 0x4A, 0x42, 0x32, 0x0D, 0x0A, 0x1A, 0x0A];

/// Maximum pixels allowed in a single decoded bitmap.
pub const MAX_PIXELS: u64 = 64 * 1024 * 1024;

/// Default combination operator of T.88 §7.4.1.5.
const OP_OR: u8 = 0;
const OP_REPLACE: u8 = 4;

/// One segment of a stream, as this decoder needs to see it.
struct SegmentData<'a> {
    number: u32,
    seg_type: u8,
    /// The segments this one refers to (T.88 §7.2.5).
    referred: Vec<u32>,
    /// Whether the data part's length was unknown when it was written.
    unknown_length: bool,
    data: &'a [u8],
}

/// The segments of a stream, in order.
struct Stream<'a> {
    order: Vec<SegmentData<'a>>,
}

/// Decode a JBIG2 stream carrying its own page information segment.
pub fn decode(globals: Option<&[u8]>, data: &[u8]) -> Option<Jbig2Image> {
    let stream = collect(globals, data)?;
    let (width, height) = stream
        .order
        .iter()
        .filter(|s| s.seg_type == segment::PAGE_INFORMATION)
        .find_map(|s| page_size(s.data))?;
    compose(stream, width, height)
}

/// Decode a PDF `/JBIG2Decode` stream with explicit `/Width` and `/Height`.
pub fn decode_with_size(
    globals: Option<&[u8]>,
    data: &[u8],
    width: u32,
    height: u32,
) -> Option<Jbig2Image> {
    if width == 0 || height == 0 {
        return None;
    }
    compose(collect(globals, data)?, width, height)
}

/// Collect and validate segments from optional `globals` and `data`.
fn collect<'a>(globals: Option<&'a [u8]>, data: &'a [u8]) -> Option<Stream<'a>> {
    let mut order = Vec::new();

    if let Some(g) = globals {
        push_segments(strip_file_header(g), &mut order)?;
    }
    push_segments(strip_file_header(data), &mut order)?;

    Some(Stream { order })
}

/// Split a byte string into segments and record them.
fn push_segments<'a>(data: &'a [u8], order: &mut Vec<SegmentData<'a>>) -> Option<()> {
    for seg in segment::split(data) {
        if seg.header.truncated {
            return None;
        }
        order.push(SegmentData {
            number: seg.header.number,
            seg_type: seg.header.seg_type,
            referred: seg.header.referred,
            unknown_length: seg.header.unknown_length,
            data: seg.data,
        });
    }
    Some(())
}

/// Strip optional 13-byte standalone JBIG2 file header (T.88 §D.4).
fn strip_file_header(data: &[u8]) -> &[u8] {
    if data.len() >= 13 && data[..8] == FILE_HEADER_ID {
        &data[13..]
    } else {
        data
    }
}

/// The page size a page information segment declares (T.88 §7.4.8).
fn page_size(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 8 {
        return None;
    }
    let be = |i: usize| u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
    let width = be(0);
    let height = be(4);
    // A height of 0xFFFFFFFF means the page is striped and its height is not
    // known yet (T.88 §7.4.8.2).
    if width == 0 || height == 0 || height == 0xFFFF_FFFF {
        return None;
    }
    Some((width, height))
}

/// The page's default pixel value and default combination operator
/// (T.88 §7.4.8.5).
fn page_defaults(data: &[u8]) -> (u8, u8) {
    let flags = data.get(16).copied().unwrap_or(0);
    let default_pixel = (flags >> 2) & 0x01;
    let default_operator = (flags >> 3) & 0x03;
    (default_pixel, default_operator)
}

/// Combine the regions of a stream into a page (T.88 §8.2).
fn compose(stream: Stream<'_>, width: u32, height: u32) -> Option<Jbig2Image> {
    if (width as u64) * (height as u64) > MAX_PIXELS {
        return None;
    }

    let mut dictionaries: BTreeMap<u32, Vec<Bitmap>> = BTreeMap::new();
    for seg in &stream.order {
        if seg.seg_type != segment::SYMBOL_DICTIONARY {
            continue;
        }
        let mut imported: Vec<&Bitmap> = Vec::new();
        for referred in &seg.referred {
            if let Some(symbols) = dictionaries.get(referred) {
                imported.extend(symbols.iter());
            }
        }
        let dictionary = symbol::decode(seg.data, &imported)?;
        dictionaries.insert(seg.number, dictionary.symbols);
    }

    let mut default_pixel = 0u8;
    let mut default_operator = OP_OR;
    for seg in &stream.order {
        if seg.seg_type == segment::PAGE_INFORMATION {
            let (pixel, operator) = page_defaults(seg.data);
            default_pixel = pixel;
            default_operator = operator;
        }
    }

    let mut page = Bitmap::new(width, height);
    if default_pixel != 0 {
        for p in page.pixels.iter_mut() {
            *p = 1;
        }
    }
    let mut drew_something = false;

    for seg in &stream.order {
        match seg.seg_type {
            segment::PAGE_INFORMATION => {}
            segment::IMMEDIATE_GENERIC_REGION | segment::IMMEDIATE_LOSSLESS_GENERIC_REGION => {
                let region = generic::parse(seg.data, seg.unknown_length)?;
                let bitmap = generic::decode(&region)?;
                let operator = external_operator(region.info.comb_operator, default_operator);
                page.combine(
                    &bitmap,
                    region.info.x as i64,
                    region.info.y as i64,
                    operator,
                );
                drew_something = true;
            }
            segment::IMMEDIATE_TEXT_REGION | segment::IMMEDIATE_LOSSLESS_TEXT_REGION => {
                let mut symbols: Vec<&Bitmap> = Vec::new();
                for referred in &seg.referred {
                    if let Some(dictionary) = dictionaries.get(referred) {
                        symbols.extend(dictionary.iter());
                    }
                }
                if symbols.is_empty() {
                    return None;
                }
                let region = text::decode(seg.data, &symbols)?;
                let operator = external_operator(region.comb_operator, default_operator);
                page.combine(&region.bitmap, region.x as i64, region.y as i64, operator);
                drew_something = true;
            }
            // Unrefined intermediate regions do not draw directly onto the page.
            segment::INTERMEDIATE_GENERIC_REGION | segment::INTERMEDIATE_TEXT_REGION => {}
            segment::SYMBOL_DICTIONARY
            | segment::TABLES
            | segment::PROFILES
            | segment::EXTENSION
            | segment::END_OF_PAGE
            | segment::END_OF_STRIPE
            | segment::END_OF_FILE => {}
            // Refuse unimplemented segment types rather than returning an incomplete page.
            _ => return None,
        }
    }

    if !drew_something && default_pixel == 0 {
        return None;
    }

    Some(to_image(page, width, height))
}

/// Resolve region combination operator against page override flag (T.88 §7.4.8.5).
fn external_operator(region_operator: u8, default_operator: u8) -> u8 {
    match region_operator {
        OP_REPLACE => OP_REPLACE,
        other => {
            if other == default_operator {
                other
            } else {
                default_operator
            }
        }
    }
}

/// Turn an internal bitmap into the public image.
fn to_image(mut bitmap: Bitmap, width: u32, height: u32) -> Jbig2Image {
    // Convert internal `1` = black to grayscale `0` = black, `255` = white.
    for v in &mut bitmap.pixels {
        *v = if *v != 0 { 0 } else { 255 };
    }
    Jbig2Image {
        width,
        height,
        pixels: bitmap.pixels,
    }
}

#[cfg(all(test, feature = "pdf"))]
mod fuzz {

    use super::decode;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: Vec<(&'static str, Vec<u8>)> = vec![
            (
                "generic",
                include_bytes!("../../testdata/jbig2/jbig2_text.arith_t0.jb2").to_vec(),
            ),
            (
                "text",
                include_bytes!("../../testdata/jbig2/jbig2_text.symbol.jb2").to_vec(),
            ),
            (
                "globals",
                include_bytes!("../../testdata/jbig2/jbig2_text.symbol.globals").to_vec(),
            ),
            ("zeros", vec![0u8; 512]),
            ("ones", vec![0xff; 512]),
        ];
        let globals = include_bytes!("../../testdata/jbig2/jbig2_text.symbol.globals").to_vec();
        rgx_core::fuzzkit::assert_never_panics(corpus, 200, "jbig2", move |data| {
            let _ = decode(None, data);
            let _ = decode(Some(&globals), data);
        });
    }
}
