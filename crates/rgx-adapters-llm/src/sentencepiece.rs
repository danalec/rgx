// SPDX-License-Identifier: AGPL-3.0-only

//! SentencePiece tokenizer (`sentencepiece.ModelProto`, `.spm` / `.model`).
//!
//! Decodes `trainer_spec`, `normalizer_spec`, special tokens (`unk`, `bos`,
//! `eos`, `pad`) and decoded vocabulary pieces with scores and piece types in
//! `#![no_std]` + `alloc` with zero external dependencies. Non-SentencePiece
//! `.model` files decline cleanly so `Protobuf` can still inspect them.

use crate::pb::{decode_utf8_cow, read_len_bytes, read_tag, read_varint, skip_field};
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_PIECES: usize = 32_768;
const MAX_OUT: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    Extract,
    Facts,
}

#[inline]
fn push_i64(out: &mut String, v: i64) {
    let neg = v < 0;
    let mut n = v.unsigned_abs();
    let mut buf = [0u8; 21];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    if let Ok(s) = core::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_u64(out: &mut String, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(s) = core::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

/// Dedicated SentencePiece `ModelProto` vocabulary reader.
pub struct SentencePiece;

impl Adapter for SentencePiece {
    fn name(&self) -> &'static str {
        "sentencepiece"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["spm", "model"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(m) = parse_sentencepiece(data, ParseMode::Extract) else {
            decline!("not a SentencePiece ModelProto");
        };
        Ok(Outcome::Text(render_sentencepiece(&m).into_bytes()))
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

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(m) = parse_sentencepiece(data, ParseMode::Facts) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(3);
        if let Some(mt) = m.model_type {
            out.push(Field::new("spm.model_type", mt));
        }
        let vocab = m.vocab_size.unwrap_or(m.total_pieces as i64);
        if vocab > 0 {
            let mut buf = String::with_capacity(21);
            push_i64(&mut buf, vocab);
            out.push(Field::new("spm.vocab_size", &buf));
        }
        if !m.normalizer.is_empty() {
            out.push(Field::new("spm.normalizer", &m.normalizer));
        }
        out
    }
}

struct PieceInfo<'a> {
    piece: Cow<'a, str>,
    score: Option<f32>,
    kind: &'static str,
}

#[derive(Default)]
struct SpmModel<'a> {
    input_files: Vec<Cow<'a, str>>,
    model_prefix: Cow<'a, str>,
    model_type: Option<&'static str>,
    vocab_size: Option<i64>,
    character_coverage: Option<f32>,
    max_piece_len: Option<i64>,
    split_digits: Option<bool>,
    byte_fallback: Option<bool>,
    unk_id: Option<i64>,
    bos_id: Option<i64>,
    eos_id: Option<i64>,
    pad_id: Option<i64>,
    unk_piece: Cow<'a, str>,
    bos_piece: Cow<'a, str>,
    eos_piece: Cow<'a, str>,
    pad_piece: Cow<'a, str>,
    normalizer: Cow<'a, str>,
    add_dummy_prefix: Option<bool>,
    remove_extra_whitespaces: Option<bool>,
    escape_whitespaces: Option<bool>,
    denormalizer: Cow<'a, str>,
    pieces: Vec<PieceInfo<'a>>,
    total_pieces: usize,
    saw_trainer: bool,
    saw_score_or_type: bool,
}

fn spm_model_type(code: u64) -> &'static str {
    match code {
        1 => "UNIGRAM",
        2 => "BPE",
        3 => "WORD",
        4 => "CHAR",
        _ => "UNKNOWN",
    }
}

fn spm_piece_type(code: u64) -> &'static str {
    match code {
        1 => "NORMAL",
        2 => "UNKNOWN",
        3 => "CONTROL",
        4 => "USER_DEFINED",
        5 => "UNUSED",
        6 => "BYTE",
        _ => "NORMAL",
    }
}

#[inline]
fn validate_piece_only(buf: &[u8]) -> Option<bool> {
    let mut p = 0usize;
    let mut has_piece = false;
    let mut has_score_or_type = false;

    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => has_piece = !read_len_bytes(buf, &mut p)?.is_empty(),
            (2, 5) => {
                let end = p.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                p = end;
                has_score_or_type = true;
            }
            (3, 0) => {
                read_varint(buf, &mut p)?;
                has_score_or_type = true;
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if !has_piece {
        return None;
    }
    Some(has_score_or_type)
}

#[inline]
fn parse_piece(buf: &[u8]) -> Option<(PieceInfo<'_>, bool)> {
    let mut p = 0usize;
    let mut piece: &[u8] = &[];
    let mut score: Option<f32> = None;
    let mut kind = "NORMAL";
    let mut has_score_or_type = false;

    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => piece = read_len_bytes(buf, &mut p)?,
            (2, 5) => {
                let end = p.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                score = Some(f32::from_le_bytes([
                    buf[p],
                    buf[p + 1],
                    buf[p + 2],
                    buf[p + 3],
                ]));
                p = end;
                has_score_or_type = true;
            }
            (3, 0) => {
                kind = spm_piece_type(read_varint(buf, &mut p)?);
                has_score_or_type = true;
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if piece.is_empty() {
        return None;
    }
    Some((
        PieceInfo {
            piece: decode_utf8_cow(piece),
            score,
            kind,
        },
        has_score_or_type,
    ))
}

fn parse_trainer_spec<'a>(buf: &'a [u8], m: &mut SpmModel<'a>, mode: ParseMode) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract && m.input_files.len() < 32 {
                    m.input_files.push(decode_utf8_cow(raw));
                }
            }
            (2, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.model_prefix = decode_utf8_cow(raw);
                }
            }
            (3, 0) => m.model_type = Some(spm_model_type(read_varint(buf, &mut p)?)),
            (4, 0) => m.vocab_size = Some(read_varint(buf, &mut p)? as i64),
            (10, 5) => {
                let end = p.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                m.character_coverage = Some(f32::from_le_bytes([
                    buf[p],
                    buf[p + 1],
                    buf[p + 2],
                    buf[p + 3],
                ]));
                p = end;
            }
            (16, 0) => m.max_piece_len = Some(read_varint(buf, &mut p)? as i64),
            (25, 0) => m.split_digits = Some(read_varint(buf, &mut p)? != 0),
            (35, 0) => m.byte_fallback = Some(read_varint(buf, &mut p)? != 0),
            (40, 0) => m.unk_id = Some(read_varint(buf, &mut p)? as i64),
            (41, 0) => m.bos_id = Some(read_varint(buf, &mut p)? as i64),
            (42, 0) => m.eos_id = Some(read_varint(buf, &mut p)? as i64),
            (43, 0) => m.pad_id = Some(read_varint(buf, &mut p)? as i64),
            (45, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.unk_piece = decode_utf8_cow(raw);
                }
            }
            (46, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.bos_piece = decode_utf8_cow(raw);
                }
            }
            (47, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.eos_piece = decode_utf8_cow(raw);
                }
            }
            (48, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.pad_piece = decode_utf8_cow(raw);
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
        m.saw_trainer = true;
    }
    Some(())
}

fn parse_normalizer_spec<'a>(buf: &'a [u8], m: &mut SpmModel<'a>, is_denorm: bool) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let name = decode_utf8_cow(read_len_bytes(buf, &mut p)?);
                if is_denorm {
                    m.denormalizer = name;
                } else {
                    m.normalizer = name;
                }
            }
            (3, 0) if !is_denorm => m.add_dummy_prefix = Some(read_varint(buf, &mut p)? != 0),
            (4, 0) if !is_denorm => {
                m.remove_extra_whitespaces = Some(read_varint(buf, &mut p)? != 0)
            }
            (5, 0) if !is_denorm => m.escape_whitespaces = Some(read_varint(buf, &mut p)? != 0),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(())
}

fn parse_sentencepiece(data: &[u8], mode: ParseMode) -> Option<SpmModel<'_>> {
    if data.len() < 4 {
        return None;
    }
    let mut p = 0usize;
    let mut m = SpmModel::default();
    let mut saw_known = false;

    while p < data.len() {
        let Some((field, wire)) = read_tag(data, &mut p) else {
            if !saw_known {
                return None;
            }
            break;
        };
        match (field, wire) {
            (1, 2) => {
                let Some(pbuf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract && m.pieces.len() < MAX_PIECES {
                    if let Some((pi, extra)) = parse_piece(pbuf) {
                        if m.pieces.is_empty() {
                            m.pieces.reserve((data.len() / 24).clamp(16, MAX_PIECES));
                        }
                        m.pieces.push(pi);
                        m.total_pieces = m.total_pieces.saturating_add(1);
                        m.saw_score_or_type |= extra;
                        saw_known = true;
                    }
                } else if let Some(extra) = validate_piece_only(pbuf) {
                    m.total_pieces = m.total_pieces.saturating_add(1);
                    m.saw_score_or_type |= extra;
                    saw_known = true;
                }
            }
            (2, 2) => {
                let Some(tbuf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if parse_trainer_spec(tbuf, &mut m, mode).is_some() {
                    saw_known = true;
                }
            }
            (3, 2) => {
                let Some(nbuf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if parse_normalizer_spec(nbuf, &mut m, false).is_some() {
                    saw_known = true;
                }
            }
            (5, 2) => {
                let Some(dbuf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if parse_normalizer_spec(dbuf, &mut m, true).is_some() {
                    saw_known = true;
                }
            }
            _ => {
                if skip_field(data, &mut p, wire).is_none() {
                    if !saw_known {
                        return None;
                    }
                    break;
                }
            }
        }
    }

    if m.total_pieces == 0 || !(m.saw_trainer || m.saw_score_or_type) {
        return None;
    }
    Some(m)
}

fn render_sentencepiece(m: &SpmModel<'_>) -> String {
    let est = (m.pieces.len() * 34 + 512).min(MAX_OUT);
    let mut out = String::with_capacity(est);
    out.push_str("sentencepiece pieces: ");
    push_u64(&mut out, m.total_pieces as u64);
    out.push('\n');
    if let Some(mt) = m.model_type {
        out.push_str("model_type: ");
        out.push_str(mt);
        out.push('\n');
    }
    if let Some(v) = m.vocab_size {
        out.push_str("vocab_size: ");
        push_i64(&mut out, v);
        out.push('\n');
    }
    if !m.model_prefix.is_empty() {
        out.push_str("model_prefix: ");
        out.push_str(&m.model_prefix);
        out.push('\n');
    }
    if !m.input_files.is_empty() {
        out.push_str("inputs: ");
        for (i, f) in m.input_files.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(f);
        }
        out.push('\n');
    }
    if let Some(cc) = m.character_coverage {
        let _ = writeln!(out, "character_coverage: {cc}");
    }
    if let Some(ml) = m.max_piece_len {
        out.push_str("max_sentencepiece_length: ");
        push_i64(&mut out, ml);
        out.push('\n');
    }
    if let Some(sd) = m.split_digits {
        let _ = writeln!(out, "split_digits: {sd}");
    }
    if let Some(bf) = m.byte_fallback {
        let _ = writeln!(out, "byte_fallback: {bf}");
    }
    if !m.normalizer.is_empty() {
        out.push_str("normalizer: ");
        out.push_str(&m.normalizer);
        out.push('\n');
    }
    if !m.denormalizer.is_empty() {
        out.push_str("denormalizer: ");
        out.push_str(&m.denormalizer);
        out.push('\n');
    }
    if m.add_dummy_prefix.is_some()
        || m.remove_extra_whitespaces.is_some()
        || m.escape_whitespaces.is_some()
    {
        let _ = writeln!(
            out,
            "normalizer_flags: dummy_prefix={:?} remove_ws={:?} escape_ws={:?}",
            m.add_dummy_prefix, m.remove_extra_whitespaces, m.escape_whitespaces
        );
    }
    if m.unk_id.is_some() || m.bos_id.is_some() || m.eos_id.is_some() || m.pad_id.is_some() {
        let _ = writeln!(
            out,
            "special_ids: unk={:?} bos={:?} eos={:?} pad={:?}",
            m.unk_id, m.bos_id, m.eos_id, m.pad_id
        );
    }
    if !m.unk_piece.is_empty() {
        out.push_str("unk_piece: ");
        out.push_str(&m.unk_piece);
        out.push('\n');
    }
    if !m.bos_piece.is_empty() {
        out.push_str("bos_piece: ");
        out.push_str(&m.bos_piece);
        out.push('\n');
    }
    if !m.eos_piece.is_empty() {
        out.push_str("eos_piece: ");
        out.push_str(&m.eos_piece);
        out.push('\n');
    }
    if !m.pad_piece.is_empty() {
        out.push_str("pad_piece: ");
        out.push_str(&m.pad_piece);
        out.push('\n');
    }
    for (idx, p) in m.pieces.iter().enumerate() {
        if out.len() >= MAX_OUT {
            break;
        }
        push_u64(&mut out, idx as u64);
        out.push('\t');
        out.push_str(p.kind);
        out.push('\t');
        if let Some(sc) = p.score {
            let bits = sc.to_bits();
            if bits == 0 {
                out.push_str("0.0000");
            } else if bits == (-0.0f32).to_bits() {
                out.push_str("-0.0000");
            } else {
                let _ = write!(out, "{sc:.4}");
            }
            out.push('\t');
        }
        out.push_str(&p.piece);
        out.push('\n');
    }
    if m.total_pieces > m.pieces.len() && out.len() < MAX_OUT {
        out.push_str("... (");
        push_u64(&mut out, (m.total_pieces - m.pieces.len()) as u64);
        out.push_str(" more pieces omitted)\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::testkit::{push_bytes_field, push_tag, push_varint_field};

    fn make_piece(piece: &str, score: f32, ptype: u64) -> Vec<u8> {
        let mut b = Vec::new();
        push_bytes_field(&mut b, 1, piece.as_bytes());
        push_tag(&mut b, 2, 5);
        b.extend_from_slice(&score.to_le_bytes());
        push_varint_field(&mut b, 3, ptype);
        b
    }

    fn sample_spm_fixture() -> Vec<u8> {
        let mut model = Vec::new();
        push_bytes_field(&mut model, 1, &make_piece("<unk>", 0.0, 2));
        push_bytes_field(&mut model, 1, &make_piece("<s>", 0.0, 3));
        push_bytes_field(&mut model, 1, &make_piece("</s>", 0.0, 3));
        push_bytes_field(&mut model, 1, &make_piece("\u{2581}tokenizer", -5.25, 1));

        let mut trainer = Vec::new();
        push_bytes_field(&mut trainer, 2, b"llama_spm");
        push_varint_field(&mut trainer, 3, 2); // BPE
        push_varint_field(&mut trainer, 4, 32000);
        push_varint_field(&mut trainer, 35, 1); // byte_fallback
        push_varint_field(&mut trainer, 40, 0); // unk_id
        push_bytes_field(&mut trainer, 45, b"<unk>");
        push_bytes_field(&mut trainer, 46, b"<s>");
        push_bytes_field(&mut trainer, 47, b"</s>");
        push_bytes_field(&mut model, 2, &trainer);

        let mut norm = Vec::new();
        push_bytes_field(&mut norm, 1, b"identity");
        push_varint_field(&mut norm, 3, 1);
        push_bytes_field(&mut model, 3, &norm);
        let mut denorm = Vec::new();
        push_bytes_field(&mut denorm, 1, b"nmt_denorm");
        push_bytes_field(&mut model, 5, &denorm);
        model
    }

    #[test]
    fn extracts_sentencepiece_vocab_and_trainer_spec() {
        let data = sample_spm_fixture();
        let Outcome::Text(bytes) = SentencePiece.extract(&data, "tokenizer.model").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("sentencepiece pieces: 4\n"), "{text}");
        assert!(text.contains("model_type: BPE\n"), "{text}");
        assert!(text.contains("vocab_size: 32000\n"), "{text}");
        assert!(text.contains("byte_fallback: true\n"), "{text}");
        assert!(text.contains("normalizer: identity\n"), "{text}");
        assert!(text.contains("denormalizer: nmt_denorm\n"), "{text}");
        assert!(
            text.contains("3\tNORMAL\t-5.2500\t\u{2581}tokenizer\n"),
            "{text}"
        );
    }

    #[test]
    fn reports_facts_and_declines_non_sentencepiece() {
        let data = sample_spm_fixture();
        let facts = SentencePiece.facts(&data, "t.spm");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "spm.model_type" && f.value == "BPE")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "spm.vocab_size" && f.value == "32000")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "spm.normalizer" && f.value == "identity")
        );

        for bad in [b"".as_slice(), b"not-spm", b"\x08\x01\x12\x03abc"] {
            match SentencePiece.extract(bad, "bad.model") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("spm", data), ("empty", vec![])],
            1000,
            "sentencepiece",
            |d| {
                let _ = SentencePiece.extract(d, "fuzz.spm");
                let _ = SentencePiece.facts(d, "fuzz.spm");
            },
        );
    }
}
