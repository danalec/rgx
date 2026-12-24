// SPDX-License-Identifier: AGPL-3.0-only

//! Apple CoreML (`.mlmodel`, `CoreML.Specification.Model`) adapter.
//!
//! Decodes `specificationVersion`, `ModelDescription` (inputs, outputs, author,
//! license, description, `userDefined` metadata) and identifies the model
//! architecture variant while skipping arbitrary multi-megabyte weight blobs in
//! O(1).

use crate::pb::{decode_utf8_cow, read_len_bytes, read_tag, read_varint, skip_field};
use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_FEATURES: usize = 4096;
const MAX_META: usize = 4096;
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

#[inline]
fn inc_op_count<'a>(counts: &mut BTreeMap<Cow<'a, str>, usize>, op: Cow<'a, str>) {
    if let Some(c) = counts.get_mut(op.as_ref()) {
        *c += 1;
    } else {
        counts.insert(op, 1);
    }
}

/// Dedicated Apple CoreML `.mlmodel` reader.
pub struct Coreml;

impl Adapter for Coreml {
    fn name(&self) -> &'static str {
        "coreml"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["mlmodel"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(m) = parse_coreml(data, ParseMode::Extract) else {
            decline!("not a CoreML Specification Model");
        };
        Ok(Outcome::Text(render_coreml(&m).into_bytes()))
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
        let Some(m) = parse_coreml(data, ParseMode::Facts) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(4 + m.inputs.len() + m.outputs.len() + m.op_counts.len());
        if let Some(v) = m.spec_version {
            let mut buf = String::with_capacity(21);
            push_i64(&mut buf, v);
            out.push(Field::new("coreml.spec_version", &buf));
        }
        if let Some(kind) = m.model_kind {
            out.push(Field::new("coreml.type", kind));
        }
        if !m.author.is_empty() {
            out.push(Field::new("coreml.author", &m.author));
        }
        if !m.license.is_empty() {
            out.push(Field::new("coreml.license", &m.license));
        }
        for inp in &m.inputs {
            if !inp.name.is_empty() {
                out.push(Field::new("coreml.input", &inp.name));
            }
        }
        for outp in &m.outputs {
            if !outp.name.is_empty() {
                out.push(Field::new("coreml.output", &outp.name));
            }
        }
        for op in m.op_counts.keys() {
            out.push(Field::new("coreml.op", op));
        }
        out
    }
}

struct FeatureInfo<'a> {
    name: Cow<'a, str>,
    kind: &'static str,
    detail: String,
    desc: Cow<'a, str>,
}

struct LayerInfo<'a> {
    name: Cow<'a, str>,
    kind: &'static str,
    inputs: Vec<Cow<'a, str>>,
    outputs: Vec<Cow<'a, str>>,
}

#[derive(Default)]
struct CoremlModel<'a> {
    spec_version: Option<i64>,
    model_kind: Option<&'static str>,
    inputs: Vec<FeatureInfo<'a>>,
    outputs: Vec<FeatureInfo<'a>>,
    predicted_feature: Cow<'a, str>,
    predicted_probs: Cow<'a, str>,
    short_desc: Cow<'a, str>,
    version_string: Cow<'a, str>,
    author: Cow<'a, str>,
    license: Cow<'a, str>,
    user_defined: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    op_counts: BTreeMap<Cow<'a, str>, usize>,
    layers: Vec<LayerInfo<'a>>,
    mlprog_functions: Vec<Cow<'a, str>>,
}

fn color_space_name(code: u64) -> &'static str {
    match code {
        10 => "GRAYSCALE",
        20 => "RGB",
        30 => "BGR",
        40 => "GRAYSCALE_FLOAT16",
        _ => "UNKNOWN",
    }
}

fn array_dtype_name(code: u64) -> &'static str {
    match code {
        65552 => "FLOAT16",
        65568 => "FLOAT32",
        65600 => "DOUBLE",
        131104 => "INT32",
        _ => "UNKNOWN",
    }
}

fn parse_image_feature(buf: &[u8]) -> String {
    let mut p = 0usize;
    let mut w = None;
    let mut h = None;
    let mut cs = None;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (1, 0) => w = read_varint(buf, &mut p),
            (2, 0) => h = read_varint(buf, &mut p),
            (3, 0) => cs = read_varint(buf, &mut p).map(color_space_name),
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
    let mut out = String::new();
    if let (Some(ww), Some(hh)) = (w, h) {
        push_u64(&mut out, ww);
        out.push('x');
        push_u64(&mut out, hh);
    }
    if let Some(c) = cs {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(c);
    }
    out
}

fn parse_array_feature(buf: &[u8]) -> String {
    let mut p = 0usize;
    let mut shape: Vec<i64> = Vec::new();
    let mut dt = None;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (1, 0) => {
                if let Some(v) = read_varint(buf, &mut p)
                    && shape.len() < 16
                {
                    shape.push(v as i64);
                }
            }
            (1, 2) => {
                let Some(packed) = read_len_bytes(buf, &mut p) else {
                    break;
                };
                let mut q = 0usize;
                while q < packed.len() && shape.len() < 16 {
                    let Some(v) = read_varint(packed, &mut q) else {
                        break;
                    };
                    shape.push(v as i64);
                }
            }
            (2, 0) => dt = read_varint(buf, &mut p).map(array_dtype_name),
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
    let mut out = String::new();
    if let Some(d) = dt {
        out.push_str("dtype=");
        out.push_str(d);
    }
    if !shape.is_empty() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("shape=[");
        for (i, &d) in shape.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_i64(&mut out, d);
        }
        out.push(']');
    }
    out
}

fn feature_type_detail(buf: &[u8]) -> (&'static str, String) {
    let mut p = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (1, _) => return ("int64", String::new()),
            (2, _) => return ("double", String::new()),
            (3, _) => return ("string", String::new()),
            (4, 2) => {
                let b = read_len_bytes(buf, &mut p).unwrap_or(&[]);
                return ("image", parse_image_feature(b));
            }
            (5, 2) => {
                let b = read_len_bytes(buf, &mut p).unwrap_or(&[]);
                return ("multiArray", parse_array_feature(b));
            }
            (6, _) => return ("dictionary", String::new()),
            (7, _) => return ("sequence", String::new()),
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
    ("unknown", String::new())
}

fn parse_feature(buf: &[u8], mode: ParseMode) -> Option<FeatureInfo<'_>> {
    let mut p = 0usize;
    let mut info = FeatureInfo {
        name: Cow::Borrowed(""),
        kind: "unknown",
        detail: String::new(),
        desc: Cow::Borrowed(""),
    };
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => info.name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (2, 2) if mode == ParseMode::Extract => {
                info.desc = decode_utf8_cow(read_len_bytes(buf, &mut p)?);
            }
            (3, 2) if mode == ParseMode::Extract => {
                let (k, d) = feature_type_detail(read_len_bytes(buf, &mut p)?);
                info.kind = k;
                info.detail = d;
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(info)
}

fn parse_map_entry(buf: &[u8]) -> Option<(Cow<'_, str>, Cow<'_, str>)> {
    let mut p = 0usize;
    let mut k = Cow::Borrowed("");
    let mut v = Cow::Borrowed("");
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => k = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (2, 2) => v = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some((k, v))
}

fn parse_metadata<'a>(buf: &'a [u8], m: &mut CoremlModel<'a>, mode: ParseMode) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) if mode == ParseMode::Extract => {
                m.short_desc = decode_utf8_cow(read_len_bytes(buf, &mut p)?);
            }
            (2, 2) if mode == ParseMode::Extract => {
                m.version_string = decode_utf8_cow(read_len_bytes(buf, &mut p)?);
            }
            (3, 2) => m.author = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (4, 2) => m.license = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (100, 2) if mode == ParseMode::Extract => {
                let entry = read_len_bytes(buf, &mut p)?;
                if m.user_defined.len() < MAX_META
                    && let Some(kv) = parse_map_entry(entry)
                {
                    m.user_defined.push(kv);
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(())
}

fn parse_description<'a>(buf: &'a [u8], m: &mut CoremlModel<'a>, mode: ParseMode) -> Option<bool> {
    let mut p = 0usize;
    let mut saw_desc = false;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                saw_desc = true;
                let f = read_len_bytes(buf, &mut p)?;
                if m.inputs.len() < MAX_FEATURES
                    && let Some(fi) = parse_feature(f, mode)
                {
                    m.inputs.push(fi);
                }
            }
            (10, 2) => {
                saw_desc = true;
                let f = read_len_bytes(buf, &mut p)?;
                if m.outputs.len() < MAX_FEATURES
                    && let Some(fi) = parse_feature(f, mode)
                {
                    m.outputs.push(fi);
                }
            }
            (11, 2) => {
                saw_desc = true;
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.predicted_feature = decode_utf8_cow(raw);
                }
            }
            (12, 2) => {
                saw_desc = true;
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    m.predicted_probs = decode_utf8_cow(raw);
                }
            }
            (100, 2) => {
                saw_desc = true;
                let mbuf = read_len_bytes(buf, &mut p)?;
                let _ = parse_metadata(mbuf, m, mode);
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(saw_desc)
}

fn coreml_model_kind(field: u32) -> Option<&'static str> {
    Some(match field {
        200 => "pipelineClassifier",
        201 => "pipelineRegressor",
        202 => "pipeline",
        300 => "glmRegressor",
        301 => "supportVectorRegressor",
        302 => "treeEnsembleRegressor",
        303 => "neuralNetworkRegressor",
        304 => "bayesianProbitRegressor",
        400 => "glmClassifier",
        401 => "supportVectorClassifier",
        402 => "treeEnsembleClassifier",
        403 => "neuralNetworkClassifier",
        500 => "neuralNetwork",
        502 => "mlProgram",
        555 => "visionFeaturePrint",
        556 => "textClassifier",
        557 => "wordTagger",
        560 => "soundAnalysisPreprocessing",
        600 => "kNearestNeighborsClassifier",
        900 => "audioFeaturePrint",
        2000 => "customModel",
        3000 => "linkedModel",
        _ => return None,
    })
}

fn nn_layer_kind(field: u32) -> &'static str {
    match field {
        100 => "convolution",
        110 => "pooling",
        120 => "activation",
        140 => "innerProduct",
        160 => "embedding",
        175 => "batchnorm",
        200 => "flatten",
        210 => "concat",
        220 => "reshape",
        250 => "softmax",
        310 => "simpleRecurrent",
        320 => "gru",
        330 => "uniDirectionalLSTM",
        340 => "biDirectionalLSTM",
        400 => "custom",
        1200 => "batchedMatmul",
        1380 => "layerNormalization",
        1420 => "transpose",
        _ => "layer",
    }
}

#[inline]
fn parse_nn_layer_kind(buf: &[u8]) -> Option<&'static str> {
    let mut p = 0usize;
    let mut kind = "layer";
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        if field >= 100 {
            kind = nn_layer_kind(field);
        }
        skip_field(buf, &mut p, wire)?;
    }
    Some(kind)
}

fn parse_nn_layer(buf: &[u8]) -> Option<LayerInfo<'_>> {
    let mut p = 0usize;
    let mut name = Cow::Borrowed("");
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut kind = "layer";
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (2, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if inputs.len() < 16 {
                    inputs.push(decode_utf8_cow(raw));
                }
            }
            (3, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if outputs.len() < 16 {
                    outputs.push(decode_utf8_cow(raw));
                }
            }
            (f, _) if f >= 100 => {
                kind = nn_layer_kind(f);
                skip_field(buf, &mut p, wire)?;
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(LayerInfo {
        name,
        kind,
        inputs,
        outputs,
    })
}

fn parse_neural_network<'a>(buf: &'a [u8], m: &mut CoremlModel<'a>, mode: ParseMode) {
    let mut p = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (1, 2) => {
                let Some(lbuf) = read_len_bytes(buf, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract && m.layers.len() < 256 {
                    if let Some(layer) = parse_nn_layer(lbuf) {
                        inc_op_count(&mut m.op_counts, Cow::Borrowed(layer.kind));
                        m.layers.push(layer);
                    }
                } else if let Some(kind) = parse_nn_layer_kind(lbuf) {
                    inc_op_count(&mut m.op_counts, Cow::Borrowed(kind));
                }
            }
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
}

fn parse_mil_operation<'a>(buf: &'a [u8], op_counts: &mut BTreeMap<Cow<'a, str>, usize>) {
    let mut p = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (1, 2) => {
                let raw = read_len_bytes(buf, &mut p).unwrap_or(&[]);
                if !raw.is_empty() {
                    inc_op_count(op_counts, decode_utf8_cow(raw));
                }
            }
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
}

fn parse_mil_block<'a>(buf: &'a [u8], op_counts: &mut BTreeMap<Cow<'a, str>, usize>) {
    let mut p = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (2, 2) => {
                if let Some(obuf) = read_len_bytes(buf, &mut p) {
                    parse_mil_operation(obuf, op_counts);
                }
            }
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
}

fn parse_mil_function<'a>(buf: &'a [u8], m: &mut CoremlModel<'a>) {
    let mut p = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            // block_specializations map<string, Block>: field 4
            (4, 2) => {
                let Some(entry) = read_len_bytes(buf, &mut p) else {
                    break;
                };
                let mut ep = 0usize;
                while ep < entry.len() {
                    let Some((ef, ew)) = read_tag(entry, &mut ep) else {
                        break;
                    };
                    if ef == 2 && ew == 2 {
                        if let Some(bbuf) = read_len_bytes(entry, &mut ep) {
                            parse_mil_block(bbuf, &mut m.op_counts);
                        }
                    } else if skip_field(entry, &mut ep, ew).is_none() {
                        break;
                    }
                }
            }
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
}

fn parse_mlprogram<'a>(buf: &'a [u8], m: &mut CoremlModel<'a>, mode: ParseMode) {
    let mut p = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (2, 2) => {
                let Some(entry) = read_len_bytes(buf, &mut p) else {
                    break;
                };
                let mut ep = 0usize;
                while ep < entry.len() {
                    let Some((ef, ew)) = read_tag(entry, &mut ep) else {
                        break;
                    };
                    match (ef, ew) {
                        (1, 2) => {
                            let raw = read_len_bytes(entry, &mut ep).unwrap_or(&[]);
                            if mode == ParseMode::Extract
                                && !raw.is_empty()
                                && m.mlprog_functions.len() < 128
                            {
                                m.mlprog_functions.push(decode_utf8_cow(raw));
                            }
                        }
                        (2, 2) => {
                            if let Some(fbuf) = read_len_bytes(entry, &mut ep) {
                                parse_mil_function(fbuf, m);
                            }
                        }
                        _ => {
                            if skip_field(entry, &mut ep, ew).is_none() {
                                break;
                            }
                        }
                    }
                }
            }
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
}

fn parse_coreml(data: &[u8], mode: ParseMode) -> Option<CoremlModel<'_>> {
    if data.len() < 4 {
        return None;
    }
    let mut p = 0usize;
    let mut m = CoremlModel::default();
    let mut saw_known = false;
    let mut saw_desc = false;

    while p < data.len() {
        let Some((field, wire)) = read_tag(data, &mut p) else {
            if !saw_known {
                return None;
            }
            break;
        };
        match (field, wire) {
            (1, 0) => {
                let Some(v) = read_varint(data, &mut p) else {
                    break;
                };
                m.spec_version = Some(v as i64);
                saw_known = true;
            }
            (2, 2) => {
                let Some(dbuf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if let Some(d) = parse_description(dbuf, &mut m, mode) {
                    saw_desc = saw_desc || d;
                    saw_known = true;
                }
            }
            (f, 2) if coreml_model_kind(f).is_some() => {
                m.model_kind = coreml_model_kind(f);
                let Some(payload) = read_len_bytes(data, &mut p) else {
                    break;
                };
                match f {
                    303 | 403 | 500 => parse_neural_network(payload, &mut m, mode),
                    502 => parse_mlprogram(payload, &mut m, mode),
                    _ => {}
                }
                saw_known = true;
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

    let valid_spec = matches!(m.spec_version, Some(v) if (1..=64).contains(&v));
    if !(valid_spec && (saw_desc || m.model_kind.is_some())) && m.model_kind.is_none() {
        return None;
    }
    Some(m)
}

fn render_coreml(m: &CoremlModel<'_>) -> String {
    let mut out = String::with_capacity(1024);
    if let Some(v) = m.spec_version {
        out.push_str("coreml specificationVersion: ");
        push_i64(&mut out, v);
        out.push('\n');
    }
    if let Some(kind) = m.model_kind {
        out.push_str("model_type: ");
        out.push_str(kind);
        out.push('\n');
    }
    if !m.short_desc.is_empty() {
        out.push_str("description: ");
        out.push_str(&m.short_desc);
        out.push('\n');
    }
    if !m.version_string.is_empty() {
        out.push_str("version: ");
        out.push_str(&m.version_string);
        out.push('\n');
    }
    if !m.author.is_empty() {
        out.push_str("author: ");
        out.push_str(&m.author);
        out.push('\n');
    }
    if !m.license.is_empty() {
        out.push_str("license: ");
        out.push_str(&m.license);
        out.push('\n');
    }
    if !m.predicted_feature.is_empty() {
        out.push_str("predicted_feature: ");
        out.push_str(&m.predicted_feature);
        out.push('\n');
    }
    if !m.predicted_probs.is_empty() {
        out.push_str("predicted_probabilities: ");
        out.push_str(&m.predicted_probs);
        out.push('\n');
    }
    for (k, v) in &m.user_defined {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("meta ");
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push('\n');
    }
    for inp in &m.inputs {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("input ");
        out.push_str(&inp.name);
        out.push_str(": type=");
        out.push_str(inp.kind);
        if !inp.detail.is_empty() {
            out.push(' ');
            out.push_str(&inp.detail);
        }
        if !inp.desc.is_empty() {
            out.push_str(" (");
            out.push_str(&inp.desc);
            out.push(')');
        }
        out.push('\n');
    }
    for outp in &m.outputs {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("output ");
        out.push_str(&outp.name);
        out.push_str(": type=");
        out.push_str(outp.kind);
        if !outp.detail.is_empty() {
            out.push(' ');
            out.push_str(&outp.detail);
        }
        if !outp.desc.is_empty() {
            out.push_str(" (");
            out.push_str(&outp.desc);
            out.push(')');
        }
        out.push('\n');
    }
    for func in &m.mlprog_functions {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("function: ");
        out.push_str(func);
        out.push('\n');
    }
    if !m.op_counts.is_empty() && out.len() < MAX_OUT {
        out.push_str("ops:");
        for (op, &cnt) in &m.op_counts {
            out.push(' ');
            out.push_str(op);
            out.push('=');
            push_u64(&mut out, cnt as u64);
        }
        out.push('\n');
    }
    for layer in &m.layers {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("layer ");
        out.push_str(&layer.name);
        out.push_str(": kind=");
        out.push_str(layer.kind);
        out.push_str(" inputs=[");
        for (i, s) in layer.inputs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(s);
        }
        out.push_str("] outputs=[");
        for (i, s) in layer.outputs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(s);
        }
        out.push_str("]\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::testkit::{push_bytes_field, push_varint_field};

    fn sample_coreml_fixture(nn_blob_len: usize) -> Vec<u8> {
        let mut f_in_type = Vec::new();
        push_bytes_field(&mut f_in_type, 4, &[]); // image
        let mut f_in = Vec::new();
        push_bytes_field(&mut f_in, 1, b"image");
        push_bytes_field(&mut f_in, 2, b"Input RGB frame");
        push_bytes_field(&mut f_in, 3, &f_in_type);

        let mut f_out_type = Vec::new();
        push_bytes_field(&mut f_out_type, 5, &[]); // multiArray
        let mut f_out = Vec::new();
        push_bytes_field(&mut f_out, 1, b"classLabelProbs");
        push_bytes_field(&mut f_out, 3, &f_out_type);

        let mut kv = Vec::new();
        push_bytes_field(&mut kv, 1, b"coremltools");
        push_bytes_field(&mut kv, 2, b"7.2");

        let mut meta = Vec::new();
        push_bytes_field(&mut meta, 1, b"Vision classifier");
        push_bytes_field(&mut meta, 2, b"1.0");
        push_bytes_field(&mut meta, 3, b"Apple ML");
        push_bytes_field(&mut meta, 4, b"MIT");
        push_bytes_field(&mut meta, 100, &kv);

        let mut desc = Vec::new();
        push_bytes_field(&mut desc, 1, &f_in);
        push_bytes_field(&mut desc, 10, &f_out);
        push_bytes_field(&mut desc, 11, b"classLabel");
        push_bytes_field(&mut desc, 100, &meta);

        let nn_blob = vec![b'W'; nn_blob_len];
        let mut model = Vec::new();
        push_varint_field(&mut model, 1, 7);
        push_bytes_field(&mut model, 2, &desc);
        push_bytes_field(&mut model, 502, &nn_blob); // mlProgram >16 MiB skipped
        model
    }

    #[test]
    fn extracts_coreml_large_model_without_16mb_limit() {
        let data = sample_coreml_fixture(17 * 1024 * 1024);
        let Outcome::Text(bytes) = Coreml.extract(&data, "vision.mlmodel").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("coreml specificationVersion: 7\n"), "{text}");
        assert!(text.contains("model_type: mlProgram\n"), "{text}");
        assert!(text.contains("author: Apple ML\n"), "{text}");
        assert!(text.contains("license: MIT\n"), "{text}");
        assert!(text.contains("meta coremltools: 7.2\n"), "{text}");
        assert!(
            text.contains("input image: type=image (Input RGB frame)\n"),
            "{text}"
        );
        assert!(
            text.contains("output classLabelProbs: type=multiArray\n"),
            "{text}"
        );
        assert!(!text.contains("WWWW"), "raw weights leaked");
    }

    #[test]
    fn extracts_detailed_feature_types_neural_network_and_mlprogram() {
        let mut img_t = Vec::new();
        push_varint_field(&mut img_t, 1, 224);
        push_varint_field(&mut img_t, 2, 224);
        push_varint_field(&mut img_t, 3, 20); // RGB
        let mut ft_img = Vec::new();
        push_bytes_field(&mut ft_img, 4, &img_t);
        let mut f_in = Vec::new();
        push_bytes_field(&mut f_in, 1, b"pixel_values");
        push_bytes_field(&mut f_in, 3, &ft_img);

        let mut arr_t = Vec::new();
        push_varint_field(&mut arr_t, 1, 1);
        push_varint_field(&mut arr_t, 1, 1000);
        push_varint_field(&mut arr_t, 2, 65568); // FLOAT32
        let mut ft_arr = Vec::new();
        push_bytes_field(&mut ft_arr, 5, &arr_t);
        let mut f_out = Vec::new();
        push_bytes_field(&mut f_out, 1, b"logits");
        push_bytes_field(&mut f_out, 3, &ft_arr);

        let mut desc = Vec::new();
        push_bytes_field(&mut desc, 1, &f_in);
        push_bytes_field(&mut desc, 10, &f_out);

        // MLProgram with function "main" and MIL op "conv"
        let mut mil_op = Vec::new();
        push_bytes_field(&mut mil_op, 1, b"conv");
        let mut mil_blk = Vec::new();
        push_bytes_field(&mut mil_blk, 2, &mil_op);
        let mut bspec = Vec::new();
        push_bytes_field(&mut bspec, 1, b"CoreML5");
        push_bytes_field(&mut bspec, 2, &mil_blk);
        let mut mfunc = Vec::new();
        push_bytes_field(&mut mfunc, 4, &bspec);
        let mut fentry = Vec::new();
        push_bytes_field(&mut fentry, 1, b"main");
        push_bytes_field(&mut fentry, 2, &mfunc);
        let mut prog = Vec::new();
        push_bytes_field(&mut prog, 2, &fentry);

        let mut model = Vec::new();
        push_varint_field(&mut model, 1, 8);
        push_bytes_field(&mut model, 2, &desc);
        push_bytes_field(&mut model, 502, &prog);

        let Outcome::Text(bytes) = Coreml.extract(&model, "detailed.mlmodel").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains("input pixel_values: type=image 224x224 RGB\n"),
            "{text}"
        );
        assert!(
            text.contains("output logits: type=multiArray dtype=FLOAT32 shape=[1, 1000]\n"),
            "{text}"
        );
        assert!(text.contains("function: main\n"), "{text}");
        assert!(text.contains("ops: conv=1\n"), "{text}");
        let facts = Coreml.facts(&model, "detailed.mlmodel");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "coreml.op" && f.value == "conv")
        );
    }

    #[test]
    fn reports_coreml_facts_and_declines_garbage() {
        let data = sample_coreml_fixture(32);
        let facts = Coreml.facts(&data, "v.mlmodel");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "coreml.spec_version" && f.value == "7")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "coreml.type" && f.value == "mlProgram")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "coreml.author" && f.value == "Apple ML")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "coreml.input" && f.value == "image")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "coreml.output" && f.value == "classLabelProbs")
        );

        for bad in [b"".as_slice(), b"GGUF\x03\x00\x00\x00", b"\x00\x00\x00\x00"] {
            match Coreml.extract(bad, "bad.mlmodel") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
            assert!(Coreml.facts(bad, "bad.mlmodel").is_empty());
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("coreml", data), ("empty", vec![])],
            1000,
            "coreml",
            |d| {
                let _ = Coreml.extract(d, "fuzz.mlmodel");
                let _ = Coreml.facts(d, "fuzz.mlmodel");
            },
        );
    }
}
