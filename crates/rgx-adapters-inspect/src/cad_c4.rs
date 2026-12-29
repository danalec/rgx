// SPDX-License-Identifier: AGPL-3.0-only

//! JEDMICS C4 compressed raster adapter (128-byte mixed-endian header + 4-byte/tile CCITT Group 4 tile index).

use alloc::string::{String, ToString};
use core::fmt::Write as _;
use rgx_core::{Adapter, Outcome, Reach, Result, decline};

/// Maximum rendered output size.
const MAX_RENDER: usize = 64 << 20;

const HEADER_LEN: usize = 128;

const INDEX_LEN: usize = 4;

const TILE_PELS: u32 = 512;

/// Maximum tile count using 1-byte tile numbers (format 4; >252 switches to format 6).
const MAX_NAMED_TILES: u32 = 252;

const RAW_TILE_BYTES: u32 = 32768;

/// JEDMICS C4 compressed image adapter.
pub struct C4;

impl Adapter for C4 {
    fn name(&self) -> &'static str {
        "edmics-c4"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["c4"]
    }

    fn reach(&self) -> Reach {
        Reach::Reveal
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render_c4(data)?.into_bytes()))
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
    index_offset: u32,
    line_height: u16,
    byte_width: u16,
    data_offset: u32,
    number_of_tiles: u8,
    preview_index_offset: u32,
    preview_height: u16,
    preview_width: u16,
    preview_tiles: u8,
    format: u8,
    dpi: u16,
    hollerith: String,
}

impl Header {
    /// Parses the 128-byte header (LE: index/preview offsets, height, byte width; BE: data/preview data offsets, type, QA, DPI).
    fn parse(data: &[u8]) -> Result<Header> {
        let Some(slice) = data.get(..HEADER_LEN) else {
            decline!("c4: the file is shorter than the {HEADER_LEN}-byte header");
        };
        let Ok(head) = <&[u8; HEADER_LEN]>::try_from(slice) else {
            decline!("c4: the file is shorter than the {HEADER_LEN}-byte header");
        };

        let index_offset = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let line_height = u16::from_le_bytes([head[4], head[5]]);
        let byte_width = u16::from_le_bytes([head[6], head[7]]);
        let data_offset = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
        let number_of_tiles = head[12];
        let preview_index_offset = u32::from_le_bytes([head[14], head[15], head[16], head[17]]);
        let preview_height = u16::from_le_bytes([head[18], head[19]]);
        let preview_width = u16::from_le_bytes([head[20], head[21]]);
        let preview_tiles = head[26];
        let format = head[36];
        let dpi = u16::from_be_bytes([head[38], head[39]]);

        // The Hollerith field is 80 bytes of null-padded ASCII; the text
        // ends at the first null.
        let raw = &head[41..121];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        let hollerith = String::from_utf8_lossy(&raw[..end]).trim().to_string();

        Ok(Header {
            index_offset,
            line_height,
            byte_width,
            data_offset,
            number_of_tiles,
            preview_index_offset,
            preview_height,
            preview_width,
            preview_tiles,
            format,
            dpi,
            hollerith,
        })
    }

    /// Effective DPI (0 or >400 defaults to 200 per JEDMICS C4 spec).
    fn effective_dpi(&self) -> u16 {
        if self.dpi == 0 || self.dpi > 400 {
            200
        } else {
            self.dpi
        }
    }
}

struct Index {
    count: u32,
    smallest: u32,
    largest: u32,
    raw: u32,
}

fn render_c4(data: &[u8]) -> Result<String> {
    let header = Header::parse(data)?;

    let tile_height = u32::from(header.line_height).div_ceil(TILE_PELS);
    let tile_width = (u32::from(header.byte_width) * 8).div_ceil(TILE_PELS);
    let tile_count = tile_height * tile_width;

    if header.index_offset != HEADER_LEN as u32 {
        decline!(
            "c4: the index offset is {}, not the {HEADER_LEN} the specification fixes",
            header.index_offset
        );
    }
    if header.format != 4 && header.format != 6 {
        decline!("c4: the format is {}, not 4 or 6", header.format);
    }
    if header.format == 4 && tile_count > MAX_NAMED_TILES {
        decline!(
            "c4: the format is 4 but the geometry gives {tile_count} tiles, more than {MAX_NAMED_TILES}"
        );
    }
    if header.format == 6 && header.number_of_tiles != 0 {
        decline!(
            "c4: the format is 6 but the header says {} tiles",
            header.number_of_tiles
        );
    }
    if header.format == 4 && u32::from(header.number_of_tiles) != tile_count {
        decline!(
            "c4: the header says {} tiles, the geometry gives {tile_count}",
            header.number_of_tiles
        );
    }
    let expected = HEADER_LEN as u32 + INDEX_LEN as u32 * tile_count;
    if header.data_offset != expected {
        decline!(
            "c4: the data offset is {}, not the {expected} that {tile_count} tile index entries need",
            header.data_offset
        );
    }

    let index = read_index(data, tile_count, header.data_offset)?;

    let summary = format!(
        "c4: {}x{} pixels ({} bytes wide), {} dpi, {} tiles",
        u32::from(header.byte_width) * 8,
        header.line_height,
        header.byte_width,
        header.effective_dpi(),
        tile_count
    );

    let mut body = String::new();
    let _ = writeln!(body, "format: {}", header.format);

    let sizes = if index.count == 0 {
        String::new()
    } else if index.smallest == index.largest {
        format!(", {} bytes per tile", index.smallest)
    } else {
        format!(", {}-{} bytes per tile", index.smallest, index.largest)
    };
    let compression = if index.count == 0 {
        "no tiles".to_string()
    } else if index.raw == 0 {
        "G4 compressed".to_string()
    } else if index.raw == index.count {
        format!("raw (negative compression), {RAW_TILE_BYTES} bytes per tile")
    } else {
        format!(
            "{} G4 compressed, {} raw",
            index.count - index.raw,
            index.raw
        )
    };
    let _ = writeln!(
        body,
        "tiles: {tile_width} wide x {tile_height} high, {} index entries{sizes}, {compression}",
        index.count
    );

    if header.hollerith.is_empty() {
        let _ = writeln!(body, "hollerith: none");
    } else {
        let _ = writeln!(body, "hollerith: {}", header.hollerith);
    }
    if header.preview_index_offset == 0 {
        let _ = writeln!(body, "preview: none");
    } else {
        let _ = writeln!(
            body,
            "preview: {} pixels high, {} bytes wide, {} tiles",
            header.preview_height, header.preview_width, header.preview_tiles
        );
    }

    Ok(finish(&summary, &body))
}

/// Parses 4-byte tile index entries (tile number, uncompressed flag, LE u16 byte size).
fn read_index(data: &[u8], count: u32, data_offset: u32) -> Result<Index> {
    let mut smallest = u32::MAX;
    let mut largest = 0u32;
    let mut raw = 0u32;
    let mut total: usize = 0;

    for tile in 0..count {
        let at = HEADER_LEN + tile as usize * INDEX_LEN;
        let Some(entry) = data.get(at..at + INDEX_LEN) else {
            decline!("c4: the tile index ends before tile {tile}");
        };
        let (_number, flag, lo, hi) = match entry {
            [number, flag, lo, hi] => (number, flag, lo, hi),
            _ => decline!("c4: the tile index entry for tile {tile} is not four bytes"),
        };
        let size = u32::from(u16::from_le_bytes([*lo, *hi]));
        if *flag != 0 {
            raw += 1;
        }
        smallest = smallest.min(size);
        largest = largest.max(size);
        total = total.saturating_add(size as usize);
    }

    let end = total.saturating_add(data_offset as usize);
    if end > data.len() {
        decline!(
            "c4: the tile data ends at {end} bytes, the file holds {}",
            data.len()
        );
    }

    Ok(Index {
        count,
        smallest,
        largest,
        raw,
    })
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

    const C4: &[u8] = include_bytes!("../testdata/sample.c4");

    const EXPECTED: &str = "\
c4: 1728x2200 pixels (216 bytes wide), 200 dpi, 20 tiles
format: 4
tiles: 4 wide x 5 high, 20 index entries, 170-189 bytes per tile, G4 compressed
hollerith: none
preview: none
";

    #[test]
    fn the_fixture_renders_as_expected() {
        let out = render_c4(C4).expect("a c4 is ours");
        assert_eq!(out, EXPECTED);
    }

    #[test]
    fn the_header_carries_the_numbers_its_index_needs() {
        let header = Header::parse(C4).expect("a c4 is ours");
        assert_eq!(header.index_offset, 128);
        assert_eq!(header.line_height, 2200);
        assert_eq!(header.byte_width, 216);
        assert_eq!(header.number_of_tiles, 20);
        assert_eq!(header.format, 4);
        assert_eq!(header.dpi, 200);
        assert_eq!(header.effective_dpi(), 200);
        assert_eq!(header.preview_index_offset, 0);
        assert_eq!(header.preview_tiles, 0);
        assert!(header.hollerith.is_empty());

        let tile_height = u32::from(header.line_height).div_ceil(TILE_PELS);
        let tile_width = (u32::from(header.byte_width) * 8).div_ceil(TILE_PELS);
        assert_eq!((tile_width, tile_height), (4, 5));
        assert_eq!(tile_width * tile_height, 20);
        assert_eq!(header.data_offset, 208);
        assert_eq!(header.data_offset, HEADER_LEN as u32 + 4 * 20);

        let index = read_index(C4, 20, header.data_offset).expect("a c4 is ours");
        assert_eq!(index.count, 20);
        assert_eq!(index.smallest, 170);
        assert_eq!(index.largest, 189);
        assert_eq!(index.raw, 0);
        let total: usize = (0..20)
            .map(|i| {
                let at = HEADER_LEN + i * INDEX_LEN;
                let entry = &C4[at..at + INDEX_LEN];
                u16::from_le_bytes([entry[2], entry[3]]) as usize
            })
            .sum();
        assert_eq!(C4.len(), 208 + total);
    }

    #[test]
    fn a_file_that_is_not_a_c4_is_declined() {
        let err = render_c4(b"not a c4 file at all").expect_err("not a c4");
        assert!(err.is_decline(), "{err}");
        let mut wrong = C4.to_vec();
        wrong[36] = 9;
        let err = render_c4(&wrong).expect_err("not a c4");
        assert!(err.is_decline(), "{err}");
    }

    #[test]
    fn a_truncated_c4_is_declined_and_not_a_panic() {
        for len in [0usize, 1, 4, 12, 127, 128, 129, 207, 208, 209, 3803] {
            let cut = &C4[..len.min(C4.len())];
            let err = render_c4(cut).expect_err("truncated");
            assert!(err.is_decline(), "at {len} bytes: {err}");
        }
    }

    #[test]
    fn a_header_that_lies_about_where_its_data_is_is_declined() {
        let mut lying = C4.to_vec();
        lying[8..12].copy_from_slice(&(208u32 + 4).to_be_bytes());
        let err = render_c4(&lying).expect_err("a header that lies");
        assert!(err.is_decline(), "{err}");
        assert!(err.to_string().contains("data offset"), "{err}");

        let mut elsewhere = C4.to_vec();
        elsewhere[8..12].copy_from_slice(&53_268u32.to_be_bytes());
        let err = render_c4(&elsewhere).expect_err("a header that lies");
        assert!(err.is_decline(), "{err}");
        assert!(err.to_string().contains("data offset"), "{err}");
    }

    #[test]
    fn the_two_byte_orders_are_not_interchangeable() {
        let mut swapped = C4.to_vec();
        swapped[0..4].copy_from_slice(&128u32.to_be_bytes());
        let err = render_c4(&swapped).expect_err("a swapped header");
        assert!(err.is_decline(), "{err}");
        assert!(err.to_string().contains("index offset"), "{err}");

        let mut swapped = C4.to_vec();
        swapped[8..12].copy_from_slice(&208u32.to_le_bytes());
        let err = render_c4(&swapped).expect_err("a swapped header");
        assert!(err.is_decline(), "{err}");
        assert!(err.to_string().contains("data offset"), "{err}");

        let mut swapped = C4.to_vec();
        swapped[38..40].copy_from_slice(&200u16.to_le_bytes());
        let header = Header::parse(&swapped).expect("a c4 is ours");
        assert_eq!(header.dpi, 51_200);
        assert_eq!(header.effective_dpi(), 200);
    }

    #[test]
    fn a_format_six_file_is_read() {
        let line_height = 512u16;
        let byte_width = 16_192u16;
        let tile_height = u32::from(line_height).div_ceil(TILE_PELS);
        let tile_width = (u32::from(byte_width) * 8).div_ceil(TILE_PELS);
        let count = tile_height * tile_width;
        assert_eq!(count, 253);

        let mut file = vec![0u8; HEADER_LEN + 4 * count as usize];
        file[0..4].copy_from_slice(&128u32.to_le_bytes());
        file[4..6].copy_from_slice(&line_height.to_le_bytes());
        file[6..8].copy_from_slice(&byte_width.to_le_bytes());
        let data_offset = HEADER_LEN as u32 + 4 * count;
        file[8..12].copy_from_slice(&data_offset.to_be_bytes());
        file[12] = 0;
        file[36] = 6;
        file[38..40].copy_from_slice(&200u16.to_be_bytes());

        let out = render_c4(&file).expect("a c4 is ours");
        assert!(
            out.contains("c4: 129536x512 pixels (16192 bytes wide), 200 dpi, 253 tiles"),
            "{out}"
        );
        assert!(out.contains("format: 6"), "{out}");
    }

    #[test]
    fn a_raw_tile_is_reported_as_raw() {
        let mut raw = C4.to_vec();
        raw[HEADER_LEN + 1] = 1;
        let out = render_c4(&raw).expect("a c4 is ours");
        assert!(out.contains("19 G4 compressed, 1 raw"), "{out}");
    }
}
