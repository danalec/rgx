// SPDX-License-Identifier: Apache-2.0

//! SentencePiece tokenizer (`sentencepiece.ModelProto`, `.spm` / `.model`).
//!
//! Decodes `trainer_spec`, `normalizer_spec`, special tokens (`unk`, `bos`,
//! `eos`, `pad`) and decoded vocabulary pieces with scores and piece types in
//! `#![no_std]` + `alloc` with zero external dependencies. Non-SentencePiece
//! `.model` files decline cleanly so `Protobuf` can still inspect them.

use crate::pb::{decode_utf8, read_len_bytes, read_tag, read_varint, skip_field};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_PIECES: usize = 32_768;
const MAX_OUT: usize = 2 * 1024 * 1024;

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
        let Some(m) = parse_sentencepiece(data) else {
            decline!("not a SentencePiece ModelProto");
        };
        Ok(Outcome::Text(render_sentencepiece(&m).into_bytes()))
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(m) = parse_sentencepiece(data) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(mt) = m.model_type {
            out.push(Field::new("spm.model_type", mt));
        }
        let vocab = m.vocab_size.unwrap_or(m.total_pieces as i64);
        if vocab > 0 {
            out.push(Field::new("spm.vocab_size", &vocab.to_string()));
        }
        if !m.normalizer.is_empty() {
            out.push(Field::new("spm.normalizer", &m.normalizer));
        }
        out
    }
}

struct PieceInfo {
    piece: String,
    score: Option<f32>,
    kind: &'static str,
}

#[derive(Default)]
struct SpmModel {
    input_files: Vec<String>,
    model_prefix: String,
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
    unk_piece: String,
    bos_piece: String,
    eos_piece: String,
    pad_piece: String,
    normalizer: String,
    add_dummy_prefix: Option<bool>,
    remove_extra_whitespaces: Option<bool>,
    escape_whitespaces: Option<bool>,
    denormalizer: String,
    pieces: Vec<PieceInfo>,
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

fn parse_piece(buf: &[u8]) -> Option<(PieceInfo, bool)> {
    let mut p = 0usize;
    let mut piece = String::new();
    let mut score: Option<f32> = None;
    let mut kind = "NORMAL";
    let mut has_score_or_type = false;

    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => piece = decode_utf8(read_len_bytes(buf, &mut p)?),
            (2, 5) => {
                let end = p.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                let bits = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
                score = Some(f32::from_le_bytes(bits.to_le_bytes()));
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
    Some((PieceInfo { piece, score, kind }, has_score_or_type))
}

fn parse_trainer_spec(buf: &[u8], m: &mut SpmModel) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let s = decode_utf8(read_len_bytes(buf, &mut p)?);
                if m.input_files.len() < 32 {
                    m.input_files.push(s);
                }
            }
            (2, 2) => m.model_prefix = decode_utf8(read_len_bytes(buf, &mut p)?),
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
            (45, 2) => m.unk_piece = decode_utf8(read_len_bytes(buf, &mut p)?),
            (46, 2) => m.bos_piece = decode_utf8(read_len_bytes(buf, &mut p)?),
            (47, 2) => m.eos_piece = decode_utf8(read_len_bytes(buf, &mut p)?),
            (48, 2) => m.pad_piece = decode_utf8(read_len_bytes(buf, &mut p)?),
            _ => skip_field(buf, &mut p, wire)?,
        }
        m.saw_trainer = true;
    }
    Some(())
}

fn parse_normalizer_spec(buf: &[u8], m: &mut SpmModel, is_denorm: bool) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let name = decode_utf8(read_len_bytes(buf, &mut p)?);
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

fn parse_sentencepiece(data: &[u8]) -> Option<SpmModel> {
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
                if let Some((pi, extra)) = parse_piece(pbuf) {
                    if m.pieces.len() < MAX_PIECES {
                        m.pieces.push(pi);
                    }
                    m.total_pieces = m.total_pieces.saturating_add(1);
                    m.saw_score_or_type |= extra;
                    saw_known = true;
                }
            }
            (2, 2) => {
                let Some(tbuf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if parse_trainer_spec(tbuf, &mut m).is_some() {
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

    if m.pieces.is_empty() || !(m.saw_trainer || m.saw_score_or_type) {
        return None;
    }
    Some(m)
}

fn render_sentencepiece(m: &SpmModel) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "sentencepiece pieces: {}", m.total_pieces);
    if let Some(mt) = m.model_type {
        let _ = writeln!(out, "model_type: {mt}");
    }
    if let Some(v) = m.vocab_size {
        let _ = writeln!(out, "vocab_size: {v}");
    }
    if !m.model_prefix.is_empty() {
        let _ = writeln!(out, "model_prefix: {}", m.model_prefix);
    }
    if !m.input_files.is_empty() {
        let _ = writeln!(out, "inputs: {}", m.input_files.join(", "));
    }
    if let Some(cc) = m.character_coverage {
        let _ = writeln!(out, "character_coverage: {cc}");
    }
    if let Some(ml) = m.max_piece_len {
        let _ = writeln!(out, "max_sentencepiece_length: {ml}");
    }
    if let Some(sd) = m.split_digits {
        let _ = writeln!(out, "split_digits: {sd}");
    }
    if let Some(bf) = m.byte_fallback {
        let _ = writeln!(out, "byte_fallback: {bf}");
    }
    if !m.normalizer.is_empty() {
        let _ = writeln!(out, "normalizer: {}", m.normalizer);
    }
    if !m.denormalizer.is_empty() {
        let _ = writeln!(out, "denormalizer: {}", m.denormalizer);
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
        let _ = writeln!(out, "unk_piece: {}", m.unk_piece);
    }
    if !m.bos_piece.is_empty() {
        let _ = writeln!(out, "bos_piece: {}", m.bos_piece);
    }
    if !m.eos_piece.is_empty() {
        let _ = writeln!(out, "eos_piece: {}", m.eos_piece);
    }
    if !m.pad_piece.is_empty() {
        let _ = writeln!(out, "pad_piece: {}", m.pad_piece);
    }
    for (idx, p) in m.pieces.iter().enumerate() {
        if out.len() >= MAX_OUT {
            break;
        }
        match p.score {
            Some(sc) => {
                let _ = writeln!(out, "{idx}\t{}\t{sc:.4}\t{}", p.kind, p.piece);
            }
            None => {
                let _ = writeln!(out, "{idx}\t{}\t{}", p.kind, p.piece);
            }
        }
    }
    if m.total_pieces > m.pieces.len() && out.len() < MAX_OUT {
        let _ = writeln!(
            out,
            "... ({} more pieces omitted)",
            m.total_pieces - m.pieces.len()
        );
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
