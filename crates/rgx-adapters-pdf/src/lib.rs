// SPDX-License-Identifier: AGPL-3.0-only

//! In-process PDF text, metadata, and scanned-page image extraction.
//! Supports classic/stream xrefs, `ObjStm`, standard compression filters, font/CMap decoding,
//! empty-user-password `/Standard` decryption (verified against `/U`), and CCITT/JBIG2/JPEG OCR handoff.

#![no_std]

#[macro_use]
extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::boxed::Box;
#[cfg(feature = "pdf")]
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "pdf")]
use core::fmt::Write as _;
use rgx_core::Adapter;
#[cfg(feature = "pdf")]
use rgx_core::{Field, Outcome, Result};

#[cfg(feature = "pdf")]
pub mod fax;
#[cfg(feature = "pdf")]
pub mod jbig2;
#[cfg(feature = "pdf")]
mod pdf_full;
#[cfg(feature = "pdf")]
mod security;

#[cfg(feature = "pdf")]
pub use pdf_full::all_page_images;

#[cfg(feature = "pdf")]
use pdf_full::PdfReader;

pub fn adapters() -> Vec<Box<dyn Adapter>> {
    vec![
        #[cfg(feature = "pdf")]
        Box::new(Pdf),
    ]
}

#[cfg(feature = "pdf")]
pub struct Pdf;

#[cfg(feature = "pdf")]
impl Adapter for Pdf {
    fn name(&self) -> &'static str {
        "pdf"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["pdf"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        match PdfReader::parse(data) {
            Ok(doc) => {
                let extracted = doc.extract_text_with_notes();
                let font_note = undecodable_note(&extracted);
                let has_invisible = extracted.has_invisible_runs();
                let entirely_invisible = extracted.is_entirely_invisible();
                let text = extracted.text;
                if text.trim().is_empty() && font_note.is_none() && !has_invisible {
                    // Bail when there is neither text nor a font diagnostic so raw-byte passthrough can search streams.
                    Ok(Outcome::Bail("pdf: no extractable text".into()))
                } else {
                    // Emit single-line flattened metadata ahead of page text so newlines cannot forge `Page N:` markers.
                    let pictures = entirely_invisible.then(|| page_pictures(&doc));
                    let mut out = String::new();
                    for (key, value) in doc.metadata() {
                        let flat = flatten_ws(&value);
                        if !flat.is_empty() {
                            let _ = writeln!(out, "{key}: {flat}");
                        }
                    }
                    out.push_str(&text);
                    if let Some(note) = &font_note {
                        out.push_str(note);
                    }
                    if let Some(note) = rendering_note(&extracted.runs, pictures.as_ref()) {
                        out.push_str(&note);
                    }
                    // When all text uses invisible rendering (`3 Tr`/`7 Tr`), keep `text.txt` and also hand page images to OCR.
                    if let Some(pictures) = pictures
                        && pictures.handed_pages > 0
                    {
                        let mut members = Vec::with_capacity(pictures.members.len() + 1);
                        members.push((String::from("text.txt"), out.into_bytes()));
                        members.extend(pictures.members);
                        return Ok(Outcome::Members(members));
                    }
                    Ok(Outcome::Text(out.into_bytes()))
                }
            }
            Err(pdf_full::PdfError::Encrypted | pdf_full::PdfError::Security(_)) => {
                Ok(Outcome::Bail("pdf: encrypted".into()))
            }
            Err(_) => Ok(Outcome::Bail("pdf: unparseable".into())),
        }
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let doc = match PdfReader::parse(data) {
            Ok(doc) => doc,
            Err(pdf_full::PdfError::Encrypted | pdf_full::PdfError::Security(_)) => {
                let _ = on_outcome(Outcome::Bail("pdf: encrypted".into()));
                return Ok(());
            }
            Err(_) => {
                let _ = on_outcome(Outcome::Bail("pdf: unparseable".into()));
                return Ok(());
            }
        };

        let mut emitted_any_text = false;
        let mut stopped = false;
        let (summary, early_stopped) = doc.extract_pages_each(|_page_no, chunk| {
            if !emitted_any_text {
                emitted_any_text = true;
                let mut first = String::new();
                for (key, value) in doc.metadata() {
                    let flat = flatten_ws(&value);
                    if !flat.is_empty() {
                        let _ = writeln!(first, "{key}: {flat}");
                    }
                }
                first.push_str(chunk);
                if !on_outcome(Outcome::Text(first.into_bytes())) {
                    stopped = true;
                    return false;
                }
                return true;
            }
            if !on_outcome(Outcome::Text(chunk.as_bytes().to_vec())) {
                stopped = true;
                return false;
            }
            true
        });

        if stopped || early_stopped {
            return Ok(());
        }

        let font_note = undecodable_note(&summary);
        let has_invisible = summary.has_invisible_runs();
        let entirely_invisible = summary.is_entirely_invisible();
        if !emitted_any_text && font_note.is_none() && !has_invisible {
            let _ = on_outcome(Outcome::Bail("pdf: no extractable text".into()));
            return Ok(());
        }

        let mut pictures = PagePictures {
            members: Vec::new(),
            skipped: Vec::new(),
            pages_with_images: 0,
            handed_pages: 0,
        };
        let mut member_stop = false;
        if entirely_invisible {
            doc.visit_page_images_each(|idx, images| {
                let mut page_members = Vec::new();
                collect_page_image_members(idx, images, &mut pictures, &mut page_members);
                if !page_members.is_empty() && !on_outcome(Outcome::Members(page_members)) {
                    member_stop = true;
                    return false;
                }
                true
            });
        }
        if member_stop {
            return Ok(());
        }
        let mut tail = String::new();
        if !emitted_any_text {
            for (key, value) in doc.metadata() {
                let flat = flatten_ws(&value);
                if !flat.is_empty() {
                    let _ = writeln!(tail, "{key}: {flat}");
                }
            }
        }
        if let Some(note) = &font_note {
            tail.push_str(note);
        }
        if let Some(note) = rendering_note(&summary.runs, entirely_invisible.then_some(&pictures)) {
            tail.push_str(&note);
        }
        if !tail.is_empty() {
            let _ = on_outcome(Outcome::Text(tail.into_bytes()));
        }
        Ok(())
    }

    /// Extract lowercased, single-line `/Info` dictionary fields (`title`, `author`, etc.) as unnamespaced facts.
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Ok(doc) = PdfReader::parse(data) else {
            return Vec::new();
        };
        doc.metadata()
            .into_iter()
            .filter_map(|(key, value)| {
                let value = flatten_ws(&value);
                if value.is_empty() {
                    // Omit empty values.
                    return None;
                }
                Some(Field::new(&key.to_ascii_lowercase(), &value))
            })
            .collect()
    }
}

/// Flatten runs of whitespace (including embedded newlines/tabs) to single spaces.
#[cfg(feature = "pdf")]
fn flatten_ws(value: &str) -> String {
    let mut out = String::new();
    for word in value.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Extracted page images (`ocr.jpg` for `/DCTDecode`, `ocr.png` for decoded fax/JBIG2) and skipped filter diagnostics.
#[cfg(feature = "pdf")]
struct PagePictures {
    /// `(member name, bytes)` for every image that could be rendered.
    members: Vec<(String, Vec<u8>)>,
    /// The pages whose image could not be rendered, with the reason.
    skipped: Vec<String>,
    /// Pages that carry an image at all.
    pages_with_images: usize,
    /// Pages that had at least one image handed over.
    handed_pages: usize,
}

/// Collect page images named with `.ocr.jpg` / `.ocr.png` suffixes for OCR dispatch.
#[cfg(feature = "pdf")]
fn collect_page_image_members(
    idx: usize,
    images: Vec<pdf_full::PageImage>,
    summary: &mut PagePictures,
    sink: &mut Vec<(String, Vec<u8>)>,
) {
    if images.is_empty() {
        return;
    }
    summary.pages_with_images += 1;
    let mut handed = false;
    let mut on_page = 0usize;
    for image in images {
        let filter = image.filter;
        let (bytes, ext) = match (image.jpeg, image.png) {
            (Some(jpeg), _) => (jpeg, "jpg"),
            (None, Some(png)) => (png, "png"),
            (None, None) => {
                summary.skipped.push(if filter.is_empty() {
                    format!(
                        "page {} ({}x{} with no filter) could not be rendered",
                        idx + 1,
                        image.width,
                        image.height
                    )
                } else {
                    format!(
                        "page {} ({}x{} {}) could not be rendered",
                        idx + 1,
                        image.width,
                        image.height,
                        filter
                    )
                });
                continue;
            }
        };
        on_page += 1;
        let name = if on_page == 1 {
            format!("page-{}.ocr.{ext}", idx + 1)
        } else {
            format!("page-{}.{on_page}.ocr.{ext}", idx + 1)
        };
        sink.push((name, bytes));
        handed = true;
    }
    if handed {
        summary.handed_pages += 1;
    }
}

#[cfg(feature = "pdf")]
fn page_pictures(doc: &pdf_full::PdfDocument<'_>) -> PagePictures {
    let mut out = PagePictures {
        members: Vec::new(),
        skipped: Vec::new(),
        pages_with_images: 0,
        handed_pages: 0,
    };
    doc.visit_page_images_each(|idx, images| {
        let mut page_members = Vec::new();
        collect_page_image_members(idx, images, &mut out, &mut page_members);
        out.members.extend(page_members);
        true
    });
    out
}

/// Format `[rgx: pdf: ...]` diagnostic when text runs use invisible rendering modes (`3 Tr` / `7 Tr`).
#[cfg(feature = "pdf")]
fn rendering_note(runs: &pdf_full::RunReport, pictures: Option<&PagePictures>) -> Option<String> {
    if !runs.has_invisible() {
        return None;
    }
    if runs.is_entirely_invisible() {
        let pictures = pictures.expect("entirely_invisible computed pictures");
        let ocr = if pictures.handed_pages > 0 {
            format!(
                "the page images of {} page(s) were handed over for OCR",
                pictures.handed_pages
            )
        } else if pictures.pages_with_images > 0 {
            format!(
                "the page images of {} page(s) could not be rendered, so none was handed over \
                 for OCR",
                pictures.pages_with_images
            )
        } else {
            String::from("the document carries no page image to hand over for OCR")
        };
        let layer = if runs.invisible_text > 0 {
            "the text above is that hidden layer"
        } else {
            "no part of that hidden layer reached the text above"
        };
        let skipped = if pictures.skipped.is_empty() {
            String::new()
        } else {
            format!("; {}", pictures.skipped.join(", "))
        };
        Some(format!(
            "[rgx: pdf: every text run on {} page(s) was drawn in an invisible rendering mode \
             (3 Tr or 7 Tr); {layer}, and {ocr}{skipped}]\n",
            runs.pages_with_invisible
        ))
    } else {
        let layer = if runs.invisible_text > 0 {
            "the hidden runs are in the text above"
        } else {
            "no part of the hidden runs reached the text above"
        };
        Some(format!(
            "[rgx: pdf: {} of {} text run(s) on {} page(s) were drawn in an invisible rendering \
             mode (3 Tr or 7 Tr); {layer}]\n",
            runs.invisible, runs.total, runs.pages_with_invisible
        ))
    }
}

/// Format `[rgx: pdf: ...]` diagnostic naming fonts whose character codes had no Unicode mapping.
#[cfg(feature = "pdf")]
fn undecodable_note(e: &pdf_full::Extraction) -> Option<String> {
    if !e.is_partial() {
        return None;
    }
    let fonts: usize = e.undecodable.iter().map(|(_, n)| n).sum();
    let reasons = e
        .undecodable
        .iter()
        .map(|(why, _)| *why)
        .collect::<Vec<_>>()
        .join(" / ");
    let tail = if e.missing_fonts > 0 {
        format!(
            "; {} content-stream font name(s) were absent from /Resources",
            e.missing_fonts
        )
    } else {
        String::new()
    };
    Some(format!(
        "[rgx: pdf: {fonts} font(s) over {} page(s) had no decodable character encoding \
         ({reasons}){tail}; their glyphs are absent from the text above]\n",
        e.pages
    ))
}

#[cfg(all(test, feature = "pdf"))]
mod tests {
    //! PDF extraction, rendering-mode, and `/Info` fact tests.
    use super::*;

    fn extract(data: &[u8]) -> Outcome {
        Pdf.extract(data, "t.pdf").unwrap()
    }

    fn text_of(data: &[u8]) -> String {
        let Outcome::Text(text) = extract(data) else {
            panic!("expected text, got a bail");
        };
        String::from_utf8(text).expect("adapter text is utf-8")
    }

    /// A classic-xref PDF holding the objects it is given, in order.
    struct Mini {
        buf: Vec<u8>,
        offsets: Vec<usize>,
    }

    impl Mini {
        fn new() -> Self {
            Self {
                buf: b"%PDF-1.4\n".to_vec(),
                offsets: Vec::new(),
            }
        }
        fn obj(&mut self, num: u32, body: &str) {
            self.offsets.push(self.buf.len());
            self.buf
                .extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
        }
        fn stream(&mut self, num: u32, data: &[u8]) {
            self.offsets.push(self.buf.len());
            self.buf.extend_from_slice(
                format!("{num} 0 obj\n<< /Length {} >>\nstream\n", data.len()).as_bytes(),
            );
            self.buf.extend_from_slice(data);
            self.buf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        fn stream_with_dict(&mut self, num: u32, dict: &str, data: &[u8]) {
            self.offsets.push(self.buf.len());
            self.buf.extend_from_slice(
                format!("{num} 0 obj\n<< {dict} /Length {} >>\nstream\n", data.len()).as_bytes(),
            );
            self.buf.extend_from_slice(data);
            self.buf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        fn finish(self, size: u32) -> Vec<u8> {
            self.finish_with_trailer(size, "")
        }
        fn finish_with_trailer(self, size: u32, extra: &str) -> Vec<u8> {
            let mut out = self.buf;
            let xref = out.len();
            out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
            out.extend_from_slice(b"0000000000 65535 f \n");
            for off in &self.offsets {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            let mut trailer = format!("<< /Size {size} /Root 1 0 R ");
            if !extra.is_empty() {
                trailer.push_str(extra);
                trailer.push(' ');
            }
            trailer.push_str(">>");
            out.extend_from_slice(
                format!("trailer\n{trailer}\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
            );
            out
        }
    }

    #[test]
    fn reportlab_real_file() {
        let text = text_of(include_bytes!("../fixtures/reportlab.pdf"));
        assert!(text.contains("Page 1:"), "{text}");
        assert!(text.contains("upstream mother of all libs"), "{text}");
        assert!(text.contains("segunda linha zebrada"), "{text}");
    }

    #[test]
    fn a_fully_decodable_document_grows_no_note() {
        let text = text_of(include_bytes!("../fixtures/reportlab.pdf"));
        assert!(!text.contains("[rgx:"), "{text}");
    }

    #[test]
    fn a_type1_font_with_a_base_encoding_and_no_tounicode_yields_its_text() {
        let text = text_of(include_bytes!("../fixtures/type1-base-encoding.pdf"));
        assert!(text.contains("Valve the Tesla regulator"), "{text}");
        assert!(!text.contains("[rgx:"), "{text}");
    }

    #[test]
    fn a_differences_array_wins_over_the_base_encoding_beneath_it() {
        // StandardEncoding maps 0x27/0x60/0xB1/0xD0 to U+2019/U+2018/U+2013/U+2014.
        let text = text_of(include_bytes!("../fixtures/type1-differences.pdf"));
        assert!(
            text.contains("Va\u{2019}lve\u{2019}s \u{2018}quoted\u{2018} \u{2013}em\u{2014}dash"),
            "{text:?}"
        );
        assert!(!text.contains('\''), "{text:?}");
        assert!(!text.contains('`'), "{text:?}");
        assert!(!text.contains("[rgx:"), "{text}");
    }

    #[test]
    fn a_pdflatex_document_reads_end_to_end() {
        let text = text_of(include_bytes!("../fixtures/pdflatex-cm.pdf"));
        assert!(text.contains("Valvular calculus, please."), "{text}");
        assert!(!text.contains("[rgx:"), "{text}");
    }

    #[test]
    fn a_truetype_subset_with_a_tounicode_cmap_reads_without_a_note() {
        let text = text_of(include_bytes!("../fixtures/lualatex-truetype.pdf"));
        assert!(text.contains("Valvular calculus, please."), "{text}");
        assert!(!text.contains("[rgx:"), "{text}");
    }

    #[test]
    fn an_opaque_type3_glyph_name_is_reported_rather_than_read_as_a_letter() {
        let text = text_of(include_bytes!("../fixtures/type3-opaque-glyph-names.pdf"));
        let (page, note) = text.split_at(text.find("[rgx:").expect("a note"));
        assert!(page.contains("Valve the Tesla regulator"), "{page:?}");
        assert!(!page.contains("QabR"), "{page:?}");
        assert!(!page.contains("ab"), "{page:?}");
        assert!(
            note.starts_with(
                "[rgx: pdf: 1 font(s) over 1 page(s) had no decodable character encoding"
            ),
            "{note}"
        );
        assert!(
            note.contains("/Differences names only glyphs with no Unicode"),
            "{note}"
        );
    }

    #[test]
    fn a_symbolic_font_with_no_encoding_reports_instead_of_bailing_to_raw_bytes() {
        let text = text_of(include_bytes!("../fixtures/type1-symbolic-no-encoding.pdf"));
        assert!(
            text.contains("symbolic font whose encoding lives in the font program"),
            "{text}"
        );
        assert!(!text.contains("Valve"), "{text}");
    }

    #[test]
    fn a_scanned_pdf_with_no_fonts_at_all_still_bails_to_raw_bytes() {
        let mut b = Mini::new();
        b.obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
        b.obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        b.obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << >> /Contents 4 0 R >>",
        );
        b.stream(4, b"q 595 0 0 842 0 0 cm /Im0 Do Q");
        let pdf = b.finish(5);
        assert!(matches!(
            Pdf.extract(&pdf, "scan.pdf").unwrap(),
            Outcome::Bail(_)
        ));
    }

    #[test]
    fn non_pdf_bails() {
        assert!(matches!(
            Pdf.extract(b"not a pdf at all", "t.pdf").unwrap(),
            Outcome::Bail(_)
        ));
        assert!(matches!(
            Pdf.extract(b"", "t.pdf").unwrap(),
            Outcome::Bail(_)
        ));
    }

    #[test]
    fn never_panics_on_mutation() {
        rgx_core::fuzzkit::assert_never_panics(
            vec![
                (
                    "reportlab",
                    include_bytes!("../fixtures/reportlab.pdf").to_vec(),
                ),
                (
                    "pdflatex",
                    include_bytes!("../fixtures/pdflatex-cm.pdf").to_vec(),
                ),
                (
                    "truetype",
                    include_bytes!("../fixtures/lualatex-truetype.pdf").to_vec(),
                ),
                (
                    "type3",
                    include_bytes!("../fixtures/type3-opaque-glyph-names.pdf").to_vec(),
                ),
                (
                    "invisible-text-over-an-image",
                    pdf_with_text_and_image(&page_content("3"), Some(TINY_JPEG)),
                ),
                (
                    "invisible-text",
                    pdf_with_text_and_image(&page_content("3"), None),
                ),
                (
                    "visible-text-over-an-image",
                    pdf_with_text_and_image(&page_content("0"), Some(TINY_JPEG)),
                ),
                (
                    "mixed-text",
                    pdf_with_text_and_image(
                        "BT /F1 14 Tf 0 Tr 20 100 Td [(Valve)-250(the)]TJ 3 Tr 20 80 Td \
                         (Hidden layer) Tj ET",
                        None,
                    ),
                ),
                ("magic-only", b"%PDF-1.4\n".to_vec()),
                ("empty", vec![]),
            ],
            2000,
            "pdf",
            |data| {
                let _ = Pdf.extract(data, "fuzz.pdf");
            },
        );
    }

    // Minimal valid 64x32 JPEG fixture for `/DCTDecode` image XObject tests.
    const TINY_JPEG: &[u8] = &[
        0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x1b, 0x12, 0x14, 0x17, 0x14,
        0x11, 0x1b, 0x17, 0x16, 0x17, 0x1e, 0x1c, 0x1b, 0x20, 0x28, 0x42, 0x2b, 0x28, 0x25, 0x25,
        0x28, 0x51, 0x3a, 0x3d, 0x30, 0x42, 0x60, 0x55, 0x65, 0x64, 0x5f, 0x55, 0x5d, 0x5b, 0x6a,
        0x78, 0x99, 0x81, 0x6a, 0x71, 0x90, 0x73, 0x5b, 0x5d, 0x85, 0xb5, 0x86, 0x90, 0x9e, 0xa3,
        0xab, 0xad, 0xab, 0x67, 0x80, 0xbc, 0xc9, 0xba, 0xa6, 0xc7, 0x99, 0xa8, 0xab, 0xa4, 0xff,
        0xc0, 0x00, 0x0b, 0x08, 0x00, 0x20, 0x00, 0x40, 0x01, 0x01, 0x11, 0x00, 0xff, 0xc4, 0x00,
        0x15, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0xff, 0xc4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xda, 0x00,
        0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xa6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0xff, 0xd9,
    ];

    fn page_content(mode: &str) -> String {
        format!("BT /F1 14 Tf {mode} Tr 20 100 Td (Valve the Tesla regulator) Tj ET")
    }

    fn pdf_with_text_and_image(content: &str, image: Option<&[u8]>) -> Vec<u8> {
        let mut b = Mini::new();
        b.obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
        b.obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        let resources = match image {
            Some(_) => "<< /Font << /F1 5 0 R >> /XObject << /Im0 6 0 R >> >>",
            None => "<< /Font << /F1 5 0 R >> >>",
        };
        b.obj(
            3,
            &format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Resources {resources} \
                 /Contents 4 0 R >>"
            ),
        );
        b.stream(4, content.as_bytes());
        b.obj(
            5,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        if let Some(bytes) = image {
            b.stream_with_dict(
                6,
                "/Type /XObject /Subtype /Image /Width 64 /Height 32 /ColorSpace /DeviceGray \
                 /BitsPerComponent 8 /Filter /DCTDecode",
                bytes,
            );
        }
        b.finish(if image.is_some() { 7 } else { 6 })
    }

    fn member(members: &[(String, Vec<u8>)], name: &str) -> Vec<u8> {
        members
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, bytes)| bytes.clone())
            .unwrap_or_else(|| {
                let names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
                panic!("no member {name:?} in {names:?}");
            })
    }

    #[test]
    fn an_invisible_text_layer_does_not_answer_like_a_visible_one() {
        let visible = text_of(&pdf_with_text_and_image(&page_content("0"), None));
        let invisible = text_of(&pdf_with_text_and_image(&page_content("3"), None));
        assert!(visible.contains("Valve the Tesla regulator"), "{visible}");
        assert!(
            !visible.contains("[rgx:"),
            "a visible page has nothing to report: {visible}"
        );
        assert!(
            invisible.contains("Valve the Tesla regulator"),
            "{invisible}"
        );
        assert!(
            invisible.contains("invisible rendering mode"),
            "the note has to name the reason: {invisible}"
        );
        assert_ne!(visible, invisible);
    }

    #[test]
    fn an_invisible_text_layer_over_a_page_image_hands_the_image_over_for_ocr() {
        let pdf = pdf_with_text_and_image(&page_content("3"), Some(TINY_JPEG));
        let Outcome::Members(members) = extract(&pdf) else {
            panic!("expected members, got a text answer");
        };
        let text = String::from_utf8(member(&members, "text.txt")).expect("utf-8");
        assert!(text.contains("Valve the Tesla regulator"), "{text}");
        assert!(
            text.contains("invisible rendering mode"),
            "the note has to say the layer is hidden: {text}"
        );
        let image = member(&members, "page-1.ocr.jpg");
        assert_eq!(image, TINY_JPEG, "the page image, byte for byte");
    }

    #[test]
    fn a_document_with_no_invisible_run_grows_no_note() {
        let pdf = pdf_with_text_and_image(&page_content("0"), Some(TINY_JPEG));
        let Outcome::Text(text) = extract(&pdf) else {
            panic!("expected text, got a members answer");
        };
        let text = String::from_utf8(text).expect("utf-8");
        assert!(text.contains("Valve the Tesla regulator"), "{text}");
        assert!(!text.contains("[rgx:"), "{text}");
    }

    #[test]
    fn an_invisible_text_layer_without_a_page_image_keeps_the_text() {
        let pdf = pdf_with_text_and_image(&page_content("3"), None);
        let text = text_of(&pdf);
        assert!(text.contains("Valve the Tesla regulator"), "{text}");
        assert!(
            text.contains("invisible rendering mode"),
            "the note has to name the reason: {text}"
        );
        assert!(
            text.contains("no page image"),
            "the note has to say there was nothing to hand over: {text}"
        );
    }

    #[test]
    fn a_page_with_both_visible_and_invisible_text_says_how_much_was_invisible() {
        // A multi-string `TJ` array counts as one text-showing run.
        let content = "BT /F1 14 Tf 0 Tr 20 100 Td [(Valve)-250(the)-250(regulator)]TJ \
                       3 Tr 20 80 Td (Hidden layer) Tj ET";
        let pdf = pdf_with_text_and_image(content, None);
        let text = text_of(&pdf);
        assert!(text.contains("Valve the regulator"), "{text}");
        assert!(text.contains("Hidden layer"), "{text}");
        assert!(
            text.contains(
                "[rgx: pdf: 1 of 2 text run(s) on 1 page(s) were drawn in an invisible rendering \
                 mode (3 Tr or 7 Tr); the hidden runs are in the text above]"
            ),
            "{text}"
        );
    }

    fn pdf_with_info(info: &str) -> Vec<u8> {
        let mut b = Mini::new();
        b.obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
        b.obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        b.obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << >> /Contents 4 0 R >>",
        );
        b.stream(4, b"");
        b.obj(5, info);
        b.finish_with_trailer(6, "/Info 5 0 R")
    }

    fn fact_value(facts: &[Field], name: &str) -> Option<String> {
        facts
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.clone())
    }

    #[test]
    fn the_info_dictionary_answers_a_filter_about_the_document() {
        let pdf = pdf_with_info("<< /Title (Valvular calculus) /Author (ACME Corp) >>");
        let facts = Pdf.facts(&pdf, "t.pdf");
        assert_eq!(
            fact_value(&facts, "author").as_deref(),
            Some("ACME Corp"),
            "{facts:?}"
        );
        assert_eq!(
            fact_value(&facts, "title").as_deref(),
            Some("Valvular calculus"),
            "{facts:?}"
        );
        assert!(facts.iter().all(|f| !f.name.contains('.')), "{facts:?}");
        assert!(fact_value(&facts, "Author").is_none(), "{facts:?}");
    }

    #[test]
    fn a_document_without_an_info_dictionary_reports_no_facts() {
        let mut b = Mini::new();
        b.obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
        b.obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        b.obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << >> /Contents 4 0 R >>",
        );
        b.stream(4, b"");
        let pdf = b.finish(5);
        let facts = Pdf.facts(&pdf, "t.pdf");
        assert!(facts.is_empty(), "{facts:?}");
    }

    #[test]
    fn an_info_dictionary_that_names_no_author_reports_no_author() {
        let pdf = pdf_with_info("<< /Title (Valvular calculus) >>");
        let facts = Pdf.facts(&pdf, "t.pdf");
        assert_eq!(
            fact_value(&facts, "title").as_deref(),
            Some("Valvular calculus"),
            "{facts:?}"
        );
        assert!(fact_value(&facts, "author").is_none(), "{facts:?}");
    }

    #[test]
    fn a_metadata_value_with_a_newline_comes_back_on_one_line() {
        let pdf = pdf_with_info("<< /Title (Valvular\ncalculus, please.) >>");
        let facts = Pdf.facts(&pdf, "t.pdf");
        let title = fact_value(&facts, "title").expect("a title fact");
        assert_eq!(title, "Valvular calculus, please.");
        assert!(!title.contains('\n'), "{title:?}");
    }

    #[test]
    fn facts_of_a_file_that_is_not_a_pdf_are_empty_and_never_panic() {
        assert!(Pdf.facts(b"not a pdf at all", "t.pdf").is_empty());
        assert!(Pdf.facts(b"", "t.pdf").is_empty());
    }

    #[test]
    fn a_real_document_reports_its_info_dictionary_and_skips_what_is_empty() {
        let facts = Pdf.facts(include_bytes!("../fixtures/reportlab.pdf"), "reportlab.pdf");
        assert_eq!(
            fact_value(&facts, "author").as_deref(),
            Some("anonymous"),
            "{facts:?}"
        );
        assert_eq!(
            fact_value(&facts, "title").as_deref(),
            Some("untitled"),
            "{facts:?}"
        );
        assert!(fact_value(&facts, "keywords").is_none(), "{facts:?}");
    }

    #[test]
    fn multi_subsection_classic_xref_with_nonzero_gen_extracts_text_and_facts() {
        let mut b = Mini::new();
        b.obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
        b.obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        b.obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        );
        b.obj(
            4,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        b.stream(5, b"BT /F1 12 Tf 72 720 Td (signed-body-needle) Tj ET");
        b.obj(6, "<< /Title (C2PA Signed) /Producer (ReportLab) >>");
        let mut pdf = b.finish_with_trailer(7, "/Info 6 0 R");
        let base_xref = pdf
            .windows(6)
            .rposition(|w| w == b"\nxref\n")
            .map(|i| i + 1)
            .expect("base xref");

        let off69 = pdf.len();
        pdf.extend_from_slice(b"69 1 obj\n<< /Type /Catalog /Pages 71 0 R >>\nendobj\n");
        let off71 = pdf.len();
        pdf.extend_from_slice(b"71 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        let off72 = pdf.len();
        pdf.extend_from_slice(b"72 0 obj\n<< /Type /Dummy 1 >>\nendobj\n");
        let inc_xref = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n69 1\n{off69:010} 00001 n \n71 2\n{off71:010} 00000 n \n{off72:010} 00000 n \n\
                 trailer\n<< /Size 73 /Root 69 1 R /Prev {base_xref} >>\nstartxref\n{inc_xref}\n%%EOF\n"
            )
            .as_bytes(),
        );

        let Outcome::Text(bytes) = Pdf.extract(&pdf, "signed.pdf").unwrap() else {
            panic!("expected Outcome::Text, not Outcome::Bail");
        };
        let text = String::from_utf8(bytes).expect("utf-8");
        assert!(text.contains("signed-body-needle"), "{text}");
        assert!(text.contains("Producer: ReportLab"), "{text}");

        let facts = Pdf.facts(&pdf, "signed.pdf");
        assert_eq!(
            fact_value(&facts, "producer").as_deref(),
            Some("ReportLab"),
            "{facts:?}"
        );
        assert_eq!(
            fact_value(&facts, "title").as_deref(),
            Some("C2PA Signed"),
            "{facts:?}"
        );
    }

    #[test]
    fn extract_stream_stops_after_first_matching_page() {
        let mut b = Mini::new();
        b.obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
        b.obj(2, "<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>");
        b.obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        );
        b.obj(
            4,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        b.stream(5, b"BT /F1 12 Tf 72 720 Td (page-one-hit) Tj ET");
        b.obj(
            6,
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 7 0 R >>",
        );
        b.stream(7, b"BT /F1 12 Tf 72 720 Td (page-two-skipped) Tj ET");
        let pdf = b.finish(8);

        let mut chunks = Vec::new();
        Pdf.extract_stream(&pdf, "two.pdf", &mut |outcome| {
            if let Outcome::Text(bytes) = outcome {
                chunks.push(String::from_utf8(bytes).expect("utf-8"));
            }
            false
        })
        .expect("stream extracts");

        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].contains("page-one-hit"), "{:?}", chunks);
        assert!(!chunks[0].contains("page-two-skipped"), "{:?}", chunks);
    }
}
