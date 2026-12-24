// SPDX-License-Identifier: AGPL-3.0-only

//! ONNX (`ModelProto`) metadata adapter.
//!
//! Decodes the protobuf v3 wire format defined by `onnx.proto3` directly in
//! `#![no_std]` + `alloc` with zero external dependencies, walking into
//! arbitrarily large `GraphProto` payloads while skipping tensor weight blobs
//! (`raw_data`, `float_data`, etc.) in O(1).

use crate::pb::{decode_utf8_cow, read_len_bytes, read_tag, read_varint, skip_field};
use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_META: usize = 4096;
const MAX_IO: usize = 4096;
const MAX_NODES: usize = 200_000;
const MAX_NODE_LINES: usize = 512;
const MAX_TENSORS: usize = 100_000;
const MAX_TENSOR_LINES: usize = 16_384;
const MAX_OUT: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    Extract,
    Facts,
}

#[derive(Default)]
enum InlineDims {
    #[default]
    Empty,
    Inline {
        buf: [i64; 8],
        len: u8,
    },
    Heap(Vec<i64>),
}

impl InlineDims {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Inline { len, .. } => *len as usize,
            Self::Heap(v) => v.len(),
        }
    }

    #[inline]
    fn push(&mut self, val: i64) {
        match self {
            Self::Empty => {
                let mut buf = [0i64; 8];
                buf[0] = val;
                *self = Self::Inline { buf, len: 1 };
            }
            Self::Inline { buf, len } => {
                let idx = *len as usize;
                if idx < 8 {
                    buf[idx] = val;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(16);
                    v.extend_from_slice(buf);
                    v.push(val);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(val),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[i64] {
        match self {
            Self::Empty => &[],
            Self::Inline { buf, len } => &buf[..*len as usize],
            Self::Heap(v) => v.as_slice(),
        }
    }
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
    // `buf[pos..]` contains only ASCII digits and an optional leading '-'.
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

/// Dedicated ONNX model container reader (`ModelProto`).
pub struct Onnx;

impl Adapter for Onnx {
    fn name(&self) -> &'static str {
        "onnx"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["onnx"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(model) = parse_onnx(data, ParseMode::Extract) else {
            decline!("not an ONNX ModelProto");
        };
        Ok(Outcome::Text(render_onnx(&model).into_bytes()))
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

    /// Filterable ONNX facts for `--filter`: model version, producer, domain,
    /// opsets, operator types, graph I/O names, and initializer tensor specs.
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(model) = parse_onnx(data, ParseMode::Facts) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(
            8 + model.opsets.len()
                + model.op_counts.len()
                + model.inputs.len()
                + model.outputs.len()
                + model.tensors.len() * 3,
        );
        let mut scratch = String::with_capacity(64);
        if let Some(ir) = model.ir_version {
            scratch.clear();
            push_i64(&mut scratch, ir);
            out.push(Field::new("onnx.ir_version", &scratch));
        }
        if !model.producer_name.is_empty() {
            out.push(Field::new("onnx.producer", &model.producer_name));
        }
        if !model.domain.is_empty() {
            out.push(Field::new("onnx.domain", &model.domain));
        }
        for op in &model.opsets {
            let dom = if op.domain.is_empty() {
                "ai.onnx"
            } else {
                op.domain.as_ref()
            };
            scratch.clear();
            scratch.push_str(dom);
            scratch.push(':');
            push_i64(&mut scratch, op.version);
            out.push(Field::new("onnx.opset", &scratch));
        }
        for op_type in model.op_counts.keys() {
            out.push(Field::new("onnx.op", op_type));
        }
        for inp in &model.inputs {
            if !inp.name.is_empty() {
                out.push(Field::new("onnx.input", &inp.name));
            }
        }
        for outp in &model.outputs {
            if !outp.name.is_empty() {
                out.push(Field::new("onnx.output", &outp.name));
            }
        }
        if model.total_tensors > 0 || !model.tensors.is_empty() {
            scratch.clear();
            push_i64(&mut scratch, model.total_tensors as i64);
            out.push(Field::new("tensor.count", &scratch));
        }
        if let Some(ref topo) = model.topology {
            let layers = topo.critical_depth.saturating_add(1);
            scratch.clear();
            push_i64(&mut scratch, layers as i64);
            out.push(Field::new("onnx.depth", &scratch));
            scratch.clear();
            push_i64(&mut scratch, topo.components as i64);
            out.push(Field::new("onnx.components", &scratch));
            scratch.clear();
            push_i64(&mut scratch, topo.max_fanout as i64);
            out.push(Field::new("onnx.max_fanout", &scratch));
        }
        for t in &model.tensors {
            if !t.name.is_empty() {
                out.push(Field::new("tensor.name", &t.name));
            }
            scratch.clear();
            write_dims_text(&mut scratch, t.dims.as_slice());
            out.push(Field::new("tensor.shape", &scratch));
            if t.dtype != "UNDEFINED" && t.dtype != "UNKNOWN" {
                out.push(Field::new("tensor.dtype", t.dtype));
            }
        }
        out
    }
}

#[derive(Default)]
struct OpsetInfo<'a> {
    domain: Cow<'a, str>,
    version: i64,
}

enum Dim<'a> {
    Known(i64),
    Param(Cow<'a, str>),
    Unknown,
}

struct ValueInfo<'a> {
    name: Cow<'a, str>,
    dtype: &'static str,
    dims: Vec<Dim<'a>>,
}

struct NodeSummary<'a> {
    name: Cow<'a, str>,
    op_type: Cow<'a, str>,
    inputs: Vec<Cow<'a, str>>,
    outputs: Vec<Cow<'a, str>>,
    attrs: Vec<String>,
}

struct FunctionSummary<'a> {
    name: Cow<'a, str>,
    domain: Cow<'a, str>,
    inputs: Vec<Cow<'a, str>>,
    outputs: Vec<Cow<'a, str>>,
    op_counts: BTreeMap<Cow<'a, str>, usize>,
}

struct TensorInfo<'a> {
    name: Cow<'a, str>,
    dtype: &'static str,
    dims: InlineDims,
    external_location: Option<Cow<'a, str>>,
    is_sparse: bool,
}

#[derive(Default)]
struct OnnxModel<'a> {
    ir_version: Option<i64>,
    producer_name: Cow<'a, str>,
    producer_version: Cow<'a, str>,
    domain: Cow<'a, str>,
    model_version: Option<i64>,
    doc_string: Cow<'a, str>,
    opsets: Vec<OpsetInfo<'a>>,
    meta: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    graph_name: Cow<'a, str>,
    graph_doc: Cow<'a, str>,
    inputs: Vec<ValueInfo<'a>>,
    outputs: Vec<ValueInfo<'a>>,
    value_infos: Vec<ValueInfo<'a>>,
    op_counts: BTreeMap<Cow<'a, str>, usize>,
    total_nodes: usize,
    nodes: Vec<NodeSummary<'a>>,
    functions: Vec<FunctionSummary<'a>>,
    tensors: Vec<TensorInfo<'a>>,
    total_tensors: usize,
    topology: Option<rgx_core::bpath_prim::DagTopology>,
}

fn onnx_dtype_name(code: i32) -> &'static str {
    match code {
        0 => "UNDEFINED",
        1 => "FLOAT",
        2 => "UINT8",
        3 => "INT8",
        4 => "UINT16",
        5 => "INT16",
        6 => "INT32",
        7 => "INT64",
        8 => "STRING",
        9 => "BOOL",
        10 => "FLOAT16",
        11 => "DOUBLE",
        12 => "UINT32",
        13 => "UINT64",
        14 => "COMPLEX64",
        15 => "COMPLEX128",
        16 => "BFLOAT16",
        17 => "FLOAT8E4M3FN",
        18 => "FLOAT8E4M3FNUZ",
        19 => "FLOAT8E5M2",
        20 => "FLOAT8E5M2FNUZ",
        21 => "UINT4",
        22 => "INT4",
        23 => "FLOAT4E2M1",
        _ => "UNKNOWN",
    }
}

fn parse_opset(buf: &[u8]) -> Option<OpsetInfo<'_>> {
    let mut p = 0usize;
    let mut info = OpsetInfo::default();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => info.domain = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (2, 0) => info.version = read_varint(buf, &mut p)? as i64,
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(info)
}

#[inline]
fn parse_string_entry_raw(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut p = 0usize;
    let mut k: &[u8] = &[];
    let mut v: &[u8] = &[];
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => k = read_len_bytes(buf, &mut p)?,
            (2, 2) => v = read_len_bytes(buf, &mut p)?,
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some((k, v))
}

fn parse_string_entry(buf: &[u8]) -> Option<(Cow<'_, str>, Cow<'_, str>)> {
    let (k, v) = parse_string_entry_raw(buf)?;
    Some((decode_utf8_cow(k), decode_utf8_cow(v)))
}

fn parse_dimension(buf: &[u8]) -> Option<Dim<'_>> {
    let mut p = 0usize;
    let mut dim = Dim::Unknown;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 0) => dim = Dim::Known(read_varint(buf, &mut p)? as i64),
            (2, 2) => dim = Dim::Param(decode_utf8_cow(read_len_bytes(buf, &mut p)?)),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(dim)
}

fn parse_tensor_shape<'a>(buf: &'a [u8], dims: &mut Vec<Dim<'a>>) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let d_buf = read_len_bytes(buf, &mut p)?;
                if let Some(dim) = parse_dimension(d_buf) {
                    dims.push(dim);
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(())
}

fn parse_tensor_type<'a>(
    buf: &'a [u8],
    dtype: &mut &'static str,
    dims: &mut Vec<Dim<'a>>,
) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 0) => *dtype = onnx_dtype_name(read_varint(buf, &mut p)? as i32),
            (2, 2) => {
                let shape_buf = read_len_bytes(buf, &mut p)?;
                let _ = parse_tensor_shape(shape_buf, dims);
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(())
}

fn parse_type_proto<'a>(
    buf: &'a [u8],
    dtype: &mut &'static str,
    dims: &mut Vec<Dim<'a>>,
) -> Option<()> {
    let mut p = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let tt_buf = read_len_bytes(buf, &mut p)?;
                let _ = parse_tensor_type(tt_buf, dtype, dims);
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(())
}

fn parse_value_info(buf: &[u8]) -> Option<ValueInfo<'_>> {
    let mut p = 0usize;
    let mut name = Cow::Borrowed("");
    let mut dtype = "UNDEFINED";
    let mut dims = Vec::new();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (2, 2) => {
                let tp_buf = read_len_bytes(buf, &mut p)?;
                let _ = parse_type_proto(tp_buf, &mut dtype, &mut dims);
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(ValueInfo { name, dtype, dims })
}

fn parse_attribute(buf: &[u8]) -> Option<String> {
    let mut p = 0usize;
    let mut name: Cow<'_, str> = Cow::Borrowed("");
    let mut f_val: Option<f32> = None;
    let mut i_val: Option<i64> = None;
    let mut s_val: Option<Cow<'_, str>> = None;
    let mut ints: Vec<i64> = Vec::new();
    let mut floats: Vec<f32> = Vec::new();
    let mut strs: Vec<Cow<'_, str>> = Vec::new();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (2, 5) => {
                let end = p.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                f_val = Some(f32::from_le_bytes([
                    buf[p],
                    buf[p + 1],
                    buf[p + 2],
                    buf[p + 3],
                ]));
                p = end;
            }
            (3, 0) => i_val = Some(read_varint(buf, &mut p)? as i64),
            (4, 2) => s_val = Some(decode_utf8_cow(read_len_bytes(buf, &mut p)?)),
            (7, 5) => {
                let end = p.checked_add(4)?;
                if end > buf.len() {
                    return None;
                }
                if floats.len() < 16 {
                    floats.push(f32::from_le_bytes([
                        buf[p],
                        buf[p + 1],
                        buf[p + 2],
                        buf[p + 3],
                    ]));
                }
                p = end;
            }
            (7, 2) => {
                let packed = read_len_bytes(buf, &mut p)?;
                let (chunks, _) = packed.as_chunks::<4>();
                for &c in chunks.iter().take(16) {
                    floats.push(f32::from_le_bytes(c));
                }
            }
            (8, 0) => {
                let v = read_varint(buf, &mut p)? as i64;
                if ints.len() < 16 {
                    ints.push(v);
                }
            }
            (8, 2) => {
                let packed = read_len_bytes(buf, &mut p)?;
                let mut q = 0usize;
                while q < packed.len() && ints.len() < 16 {
                    let Some(v) = read_varint(packed, &mut q) else {
                        break;
                    };
                    ints.push(v as i64);
                }
            }
            (9, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if strs.len() < 8 {
                    strs.push(decode_utf8_cow(raw));
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(name.len() + 16);
    out.push_str(&name);
    out.push('=');
    if let Some(s) = s_val {
        let short = if s.len() > 64 {
            &s[..s.floor_char_boundary(64)]
        } else {
            s.as_ref()
        };
        out.push('"');
        out.push_str(short);
        out.push('"');
    } else if let Some(i) = i_val {
        push_i64(&mut out, i);
    } else if let Some(f) = f_val {
        let _ = write!(out, "{f}");
    } else if !ints.is_empty() {
        write_dims_text(&mut out, &ints);
    } else if !floats.is_empty() {
        out.push('[');
        for (idx, v) in floats.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{v}");
        }
        out.push(']');
    } else if !strs.is_empty() {
        write_join_names(&mut out, &strs);
    } else {
        return None;
    }
    Some(out)
}

#[inline]
fn parse_node_op_type(buf: &[u8]) -> Option<Cow<'_, str>> {
    let mut p = 0usize;
    let mut op_raw: Option<&[u8]> = None;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (4, 2) => op_raw = Some(read_len_bytes(buf, &mut p)?),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(match op_raw {
        Some(bytes) => decode_utf8_cow(bytes),
        None => Cow::Borrowed(""),
    })
}

fn parse_node(buf: &[u8]) -> Option<NodeSummary<'_>> {
    let mut p = 0usize;
    let mut node = NodeSummary {
        name: Cow::Borrowed(""),
        op_type: Cow::Borrowed(""),
        inputs: Vec::new(),
        outputs: Vec::new(),
        attrs: Vec::new(),
    };
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if node.inputs.len() < 32 {
                    node.inputs.push(decode_utf8_cow(raw));
                }
            }
            (2, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if node.outputs.len() < 32 {
                    node.outputs.push(decode_utf8_cow(raw));
                }
            }
            (3, 2) => node.name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (4, 2) => node.op_type = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (5, 2) => {
                let abuf = read_len_bytes(buf, &mut p)?;
                if node.attrs.len() < 16
                    && let Some(a) = parse_attribute(abuf)
                {
                    node.attrs.push(a);
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(node)
}

fn parse_sparse_tensor(buf: &[u8], need_external: bool) -> Option<TensorInfo<'_>> {
    let mut p = 0usize;
    let mut name: Cow<'_, str> = Cow::Borrowed("");
    let mut dtype = "UNDEFINED";
    let mut dims = InlineDims::default();
    let mut external_location = None;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                if let Some(t) = parse_tensor(read_len_bytes(buf, &mut p)?, need_external) {
                    name = t.name;
                    dtype = t.dtype;
                    external_location = t.external_location;
                }
            }
            (3, 0) => {
                let v = read_varint(buf, &mut p)? as i64;
                if dims.len() < 64 {
                    dims.push(v);
                }
            }
            (3, 2) => {
                let packed = read_len_bytes(buf, &mut p)?;
                let mut q = 0usize;
                while q < packed.len() && dims.len() < 64 {
                    let Some(v) = read_varint(packed, &mut q) else {
                        break;
                    };
                    dims.push(v as i64);
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(TensorInfo {
        name,
        dtype,
        dims,
        external_location,
        is_sparse: true,
    })
}

fn parse_function(buf: &[u8]) -> Option<FunctionSummary<'_>> {
    let mut p = 0usize;
    let mut func = FunctionSummary {
        name: Cow::Borrowed(""),
        domain: Cow::Borrowed(""),
        inputs: Vec::new(),
        outputs: Vec::new(),
        op_counts: BTreeMap::new(),
    };
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => func.name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (4, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if func.inputs.len() < 64 {
                    func.inputs.push(decode_utf8_cow(raw));
                }
            }
            (5, 2) => {
                let raw = read_len_bytes(buf, &mut p)?;
                if func.outputs.len() < 64 {
                    func.outputs.push(decode_utf8_cow(raw));
                }
            }
            (7, 2) => {
                if let Some(op_type) = parse_node_op_type(read_len_bytes(buf, &mut p)?)
                    && !op_type.is_empty()
                {
                    inc_op_count(&mut func.op_counts, op_type);
                }
            }
            (10, 2) => func.domain = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if func.name.is_empty() && func.op_counts.is_empty() {
        return None;
    }
    Some(func)
}

fn parse_tensor(buf: &[u8], need_external: bool) -> Option<TensorInfo<'_>> {
    let mut p = 0usize;
    let mut name: Cow<'_, str> = Cow::Borrowed("");
    let mut dtype = "UNDEFINED";
    let mut dims = InlineDims::default();
    let mut external_location: Option<Cow<'_, str>> = None;
    let mut data_location_external = false;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            // dims: unpacked varints (proto2/older exporters)
            (1, 0) => {
                let v = read_varint(buf, &mut p)? as i64;
                if dims.len() < 64 {
                    dims.push(v);
                }
            }
            // dims: packed repeated int64 (proto3 default)
            (1, 2) => {
                let packed = read_len_bytes(buf, &mut p)?;
                let mut q = 0usize;
                while q < packed.len() && dims.len() < 64 {
                    let Some(v) = read_varint(packed, &mut q) else {
                        break;
                    };
                    dims.push(v as i64);
                }
            }
            (2, 0) => dtype = onnx_dtype_name(read_varint(buf, &mut p)? as i32),
            (8, 2) => name = decode_utf8_cow(read_len_bytes(buf, &mut p)?),
            (13, 2) if need_external => {
                let entry = read_len_bytes(buf, &mut p)?;
                if let Some((k, v)) = parse_string_entry_raw(entry)
                    && k == b"location"
                    && !v.is_empty()
                {
                    external_location = Some(decode_utf8_cow(v));
                }
            }
            (14, 0) if need_external => {
                let loc = read_varint(buf, &mut p)?;
                if loc == 1 {
                    data_location_external = true;
                }
            }
            // Payload blobs (`4`=float_data, `5`=int32_data, `6`=string_data,
            // `7`=int64_data, `9`=raw_data, `10`=double_data, `11`=uint64_data)
            // and other trailing metadata are skipped in O(1).
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if need_external && data_location_external && external_location.is_none() {
        external_location = Some(Cow::Borrowed("<external>"));
    }
    Some(TensorInfo {
        name,
        dtype,
        dims,
        external_location,
        is_sparse: false,
    })
}

fn record_node_dag_io<'a>(
    buf: &'a [u8],
    node_id: u32,
    producers: &mut BTreeMap<&'a [u8], u32>,
    edges: &mut Vec<(u32, u32)>,
) {
    let mut p = 0usize;
    let mut outs: [&'a [u8]; 16] = [&[]; 16];
    let mut n_outs = 0usize;
    while p < buf.len() {
        let Some((field, wire)) = read_tag(buf, &mut p) else {
            break;
        };
        match (field, wire) {
            (1, 2) => {
                let Some(inp) = read_len_bytes(buf, &mut p) else {
                    break;
                };
                if !inp.is_empty()
                    && edges.len() < 262_144
                    && let Some(&prod) = producers.get(inp)
                    && prod != node_id
                {
                    edges.push((prod, node_id));
                }
            }
            (2, 2) => {
                let Some(out_t) = read_len_bytes(buf, &mut p) else {
                    break;
                };
                if !out_t.is_empty() && n_outs < outs.len() {
                    outs[n_outs] = out_t;
                    n_outs += 1;
                }
            }
            _ => {
                if skip_field(buf, &mut p, wire).is_none() {
                    break;
                }
            }
        }
    }
    for &out_t in &outs[..n_outs] {
        if producers.len() < 131_072 {
            producers.insert(out_t, node_id);
        }
    }
}

fn parse_graph<'a>(buf: &'a [u8], model: &mut OnnxModel<'a>, mode: ParseMode) -> Option<bool> {
    let mut p = 0usize;
    let mut any_graph_field = false;
    let max_tensors = match mode {
        ParseMode::Extract => MAX_TENSOR_LINES,
        ParseMode::Facts => MAX_TENSORS,
    };
    let need_external = mode == ParseMode::Extract;
    const MAX_DAG_NODES: usize = 65_536;
    let mut producers: BTreeMap<&'a [u8], u32> = BTreeMap::new();
    let mut dag_edges: Vec<(u32, u32)> = Vec::new();
    let mut dag_nodes = 0usize;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                any_graph_field = true;
                let node_buf = read_len_bytes(buf, &mut p)?;
                if model.total_nodes < MAX_NODES {
                    let prev_total = model.total_nodes;
                    if mode == ParseMode::Extract && model.nodes.len() < MAX_NODE_LINES {
                        if let Some(node) = parse_node(node_buf) {
                            if !node.op_type.is_empty() {
                                inc_op_count(&mut model.op_counts, node.op_type.clone());
                            }
                            model.nodes.push(node);
                            model.total_nodes += 1;
                        }
                    } else if let Some(op_type) = parse_node_op_type(node_buf) {
                        if !op_type.is_empty() {
                            inc_op_count(&mut model.op_counts, op_type);
                        }
                        model.total_nodes += 1;
                    }
                    if model.total_nodes > prev_total && dag_nodes < MAX_DAG_NODES {
                        record_node_dag_io(
                            node_buf,
                            dag_nodes as u32,
                            &mut producers,
                            &mut dag_edges,
                        );
                        dag_nodes += 1;
                    }
                } else {
                    model.total_nodes = model.total_nodes.saturating_add(1);
                }
            }
            (2, 2) => {
                any_graph_field = true;
                model.graph_name = decode_utf8_cow(read_len_bytes(buf, &mut p)?);
            }
            (5, 2) => {
                any_graph_field = true;
                let t_buf = read_len_bytes(buf, &mut p)?;
                if model.tensors.len() < max_tensors
                    && let Some(tensor) = parse_tensor(t_buf, need_external)
                {
                    model.tensors.push(tensor);
                }
                model.total_tensors = model.total_tensors.saturating_add(1);
            }
            (10, 2) => {
                any_graph_field = true;
                let raw = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract {
                    model.graph_doc = decode_utf8_cow(raw);
                }
            }
            (11, 2) => {
                any_graph_field = true;
                let vi_buf = read_len_bytes(buf, &mut p)?;
                if model.inputs.len() < MAX_IO
                    && let Some(vi) = parse_value_info(vi_buf)
                {
                    model.inputs.push(vi);
                }
            }
            (12, 2) => {
                any_graph_field = true;
                let vi_buf = read_len_bytes(buf, &mut p)?;
                if model.outputs.len() < MAX_IO
                    && let Some(vi) = parse_value_info(vi_buf)
                {
                    model.outputs.push(vi);
                }
            }
            (13, 2) => {
                any_graph_field = true;
                let vi_buf = read_len_bytes(buf, &mut p)?;
                if mode == ParseMode::Extract
                    && model.value_infos.len() < MAX_IO
                    && let Some(vi) = parse_value_info(vi_buf)
                {
                    model.value_infos.push(vi);
                }
            }
            (15, 2) => {
                any_graph_field = true;
                let st_buf = read_len_bytes(buf, &mut p)?;
                if model.tensors.len() < max_tensors
                    && let Some(tensor) = parse_sparse_tensor(st_buf, need_external)
                {
                    model.tensors.push(tensor);
                }
                model.total_tensors = model.total_tensors.saturating_add(1);
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if dag_nodes > 0 {
        model.topology = Some(rgx_core::bpath_prim::analyze_directed_graph(
            dag_nodes, &dag_edges, 3,
        ));
    }
    Some(any_graph_field)
}

fn parse_onnx(data: &[u8], mode: ParseMode) -> Option<OnnxModel<'_>> {
    if data.len() < 4 {
        return None;
    }
    let mut p = 0usize;
    let mut model = OnnxModel::default();
    let mut saw_known_field = false;
    let mut saw_graph = false;
    while p < data.len() {
        let Some((field, wire)) = read_tag(data, &mut p) else {
            // Reject garbage/non-protobuf early; allow truncation only after
            // valid ONNX structure was already established.
            if !saw_known_field {
                return None;
            }
            break;
        };
        match (field, wire) {
            (1, 0) => {
                let Some(v) = read_varint(data, &mut p) else {
                    break;
                };
                model.ir_version = Some(v as i64);
                saw_known_field = true;
            }
            (2, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                model.producer_name = decode_utf8_cow(b);
                saw_known_field = true;
            }
            (3, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract {
                    model.producer_version = decode_utf8_cow(b);
                }
                saw_known_field = true;
            }
            (4, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                model.domain = decode_utf8_cow(b);
                saw_known_field = true;
            }
            (5, 0) => {
                let Some(v) = read_varint(data, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract {
                    model.model_version = Some(v as i64);
                }
                saw_known_field = true;
            }
            (6, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract {
                    model.doc_string = decode_utf8_cow(b);
                }
                saw_known_field = true;
            }
            (7, 2) => {
                let Some(g_buf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if let Some(has_content) = parse_graph(g_buf, &mut model, mode) {
                    saw_graph = saw_graph || has_content;
                    saw_known_field = true;
                }
            }
            (8, 2) => {
                let Some(op_buf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if let Some(op) = parse_opset(op_buf) {
                    model.opsets.push(op);
                    saw_known_field = true;
                }
            }
            (14, 2) => {
                let Some(m_buf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract
                    && model.meta.len() < MAX_META
                    && let Some(entry) = parse_string_entry(m_buf)
                {
                    model.meta.push(entry);
                }
                saw_known_field = true;
            }
            (25, 2) => {
                let Some(f_buf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if mode == ParseMode::Extract
                    && model.functions.len() < 1024
                    && let Some(func) = parse_function(f_buf)
                {
                    model.functions.push(func);
                }
                saw_known_field = true;
            }
            _ => {
                if skip_field(data, &mut p, wire).is_none() {
                    if !saw_known_field {
                        return None;
                    }
                    break;
                }
            }
        }
    }

    let valid_ir = matches!(model.ir_version, Some(v) if (1..=64).contains(&v));
    let valid_opset = model.opsets.iter().any(|o| o.version > 0);
    let valid_graph = saw_graph
        && (!model.graph_name.is_empty()
            || model.total_nodes > 0
            || model.total_tensors > 0
            || !model.inputs.is_empty()
            || !model.outputs.is_empty());
    if !(valid_ir || valid_opset || valid_graph) {
        return None;
    }
    Some(model)
}

fn write_dims_text(out: &mut String, dims: &[i64]) {
    out.push('[');
    for (i, &d) in dims.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_i64(out, d);
    }
    out.push(']');
}

fn write_value_dims_text(out: &mut String, dims: &[Dim<'_>]) {
    out.push('[');
    for (i, d) in dims.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        match d {
            Dim::Known(v) => push_i64(out, *v),
            Dim::Param(s) => out.push_str(s),
            Dim::Unknown => out.push('?'),
        }
    }
    out.push(']');
}

fn push_sanitized_doc(out: &mut String, label: &str, doc: &str) {
    if doc.trim().is_empty() || out.len() >= MAX_OUT {
        return;
    }
    out.push_str(label);
    out.push_str(": ");
    let mut first = true;
    for line in doc.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(trimmed);
        first = false;
    }
    out.push('\n');
}

fn write_join_names<S: AsRef<str>>(out: &mut String, names: &[S]) {
    out.push('[');
    for (i, n) in names.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(n.as_ref());
    }
    out.push(']');
}

fn render_onnx(m: &OnnxModel<'_>) -> String {
    let est = (m.tensors.len() * 52 + m.nodes.len() * 80 + 512).min(MAX_OUT);
    let mut out = String::with_capacity(est);
    if let Some(ir) = m.ir_version {
        out.push_str("onnx ir_version: ");
        push_i64(&mut out, ir);
        out.push('\n');
    }
    if !m.producer_name.is_empty() || !m.producer_version.is_empty() {
        out.push_str("producer: ");
        out.push_str(&m.producer_name);
        if !m.producer_version.is_empty() {
            out.push(' ');
            out.push_str(&m.producer_version);
        }
        out.push('\n');
    }
    if !m.domain.is_empty() {
        out.push_str("domain: ");
        out.push_str(&m.domain);
        out.push('\n');
    }
    if let Some(mv) = m.model_version {
        out.push_str("model_version: ");
        push_i64(&mut out, mv);
        out.push('\n');
    }
    push_sanitized_doc(&mut out, "doc_string", &m.doc_string);
    for op in &m.opsets {
        let dom = if op.domain.is_empty() {
            "ai.onnx"
        } else {
            op.domain.as_ref()
        };
        out.push_str("opset: ");
        out.push_str(dom);
        out.push(':');
        push_i64(&mut out, op.version);
        out.push('\n');
    }
    for (k, v) in &m.meta {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("meta ");
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push('\n');
    }
    if !m.graph_name.is_empty() {
        out.push_str("graph: ");
        out.push_str(&m.graph_name);
        out.push('\n');
    }
    push_sanitized_doc(&mut out, "graph_doc", &m.graph_doc);
    for inp in &m.inputs {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("input ");
        out.push_str(&inp.name);
        out.push_str(": dtype=");
        out.push_str(inp.dtype);
        out.push_str(" shape=");
        write_value_dims_text(&mut out, &inp.dims);
        out.push('\n');
    }
    for outp in &m.outputs {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("output ");
        out.push_str(&outp.name);
        out.push_str(": dtype=");
        out.push_str(outp.dtype);
        out.push_str(" shape=");
        write_value_dims_text(&mut out, &outp.dims);
        out.push('\n');
    }
    for vi in &m.value_infos {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("value_info ");
        out.push_str(&vi.name);
        out.push_str(": dtype=");
        out.push_str(vi.dtype);
        out.push_str(" shape=");
        write_value_dims_text(&mut out, &vi.dims);
        out.push('\n');
    }
    for func in &m.functions {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("function ");
        if !func.domain.is_empty() {
            out.push_str(&func.domain);
            out.push_str("::");
        }
        out.push_str(&func.name);
        out.push_str(": inputs=");
        write_join_names(&mut out, &func.inputs);
        out.push_str(" outputs=");
        write_join_names(&mut out, &func.outputs);
        out.push_str(" ops=[");
        for (i, (op, &cnt)) in func.op_counts.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(op);
            out.push('=');
            push_i64(&mut out, cnt as i64);
        }
        out.push_str("]\n");
    }
    if m.total_nodes > 0 && out.len() < MAX_OUT {
        out.push_str("ops:");
        for (op, &count) in &m.op_counts {
            out.push(' ');
            out.push_str(op);
            out.push('=');
            push_i64(&mut out, count as i64);
        }
        out.push_str(" (total ");
        push_i64(&mut out, m.total_nodes as i64);
        out.push_str(" nodes)\n");
    }
    if let Some(ref topo) = m.topology
        && out.len() < MAX_OUT
    {
        out.push_str("topology: depth=");
        push_i64(&mut out, topo.critical_depth.saturating_add(1) as i64);
        out.push_str(" components=");
        push_i64(&mut out, topo.components as i64);
        out.push_str(" max_fanout=");
        push_i64(&mut out, topo.max_fanout as i64);
        out.push_str(" roots=");
        push_i64(&mut out, topo.roots as i64);
        out.push_str(" sinks=");
        push_i64(&mut out, topo.sinks as i64);
        out.push('\n');
    }
    for (idx, n) in m.nodes.iter().enumerate() {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("node ");
        if n.name.is_empty() {
            out.push('#');
            push_i64(&mut out, idx as i64);
        } else {
            out.push_str(&n.name);
        }
        out.push_str(": op=");
        out.push_str(&n.op_type);
        out.push_str(" inputs=");
        write_join_names(&mut out, &n.inputs);
        out.push_str(" outputs=");
        write_join_names(&mut out, &n.outputs);
        if !n.attrs.is_empty() {
            out.push_str(" attrs=");
            write_join_names(&mut out, &n.attrs);
        }
        out.push('\n');
    }
    if m.total_nodes > m.nodes.len() && out.len() < MAX_OUT {
        out.push_str("... (");
        push_i64(&mut out, (m.total_nodes - m.nodes.len()) as i64);
        out.push_str(" more nodes omitted)\n");
    }
    let tensor_limit = m.tensors.len().min(MAX_TENSOR_LINES);
    for t in m.tensors.iter().take(tensor_limit) {
        if out.len() >= MAX_OUT {
            break;
        }
        if t.is_sparse {
            out.push_str("sparse_tensor ");
        } else {
            out.push_str("tensor ");
        }
        out.push_str(&t.name);
        out.push_str(": dtype=");
        out.push_str(t.dtype);
        out.push_str(" shape=");
        write_dims_text(&mut out, t.dims.as_slice());
        if let Some(ext) = &t.external_location {
            out.push_str(" external=");
            out.push_str(ext);
        }
        out.push('\n');
    }
    if m.total_tensors > tensor_limit && out.len() < MAX_OUT {
        out.push_str("... (");
        push_i64(&mut out, (m.total_tensors - tensor_limit) as i64);
        out.push_str(" more tensors omitted)\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::testkit::{push_bytes_field, push_varint, push_varint_field};

    fn make_string_entry(k: &str, v: &str) -> Vec<u8> {
        let mut b = Vec::new();
        push_bytes_field(&mut b, 1, k.as_bytes());
        push_bytes_field(&mut b, 2, v.as_bytes());
        b
    }

    fn make_value_info(name: &str, elem_type: u64, dims: &[ResultDim]) -> Vec<u8> {
        let mut shape = Vec::new();
        for d in dims {
            let mut dim_msg = Vec::new();
            match d {
                ResultDim::Known(v) => push_varint_field(&mut dim_msg, 1, *v),
                ResultDim::Param(s) => push_bytes_field(&mut dim_msg, 2, s.as_bytes()),
            }
            push_bytes_field(&mut shape, 1, &dim_msg);
        }
        let mut tensor_type = Vec::new();
        push_varint_field(&mut tensor_type, 1, elem_type);
        push_bytes_field(&mut tensor_type, 2, &shape);
        let mut tp = Vec::new();
        push_bytes_field(&mut tp, 1, &tensor_type);
        let mut vi = Vec::new();
        push_bytes_field(&mut vi, 1, name.as_bytes());
        push_bytes_field(&mut vi, 2, &tp);
        vi
    }

    enum ResultDim {
        Known(u64),
        Param(&'static str),
    }

    fn make_node(name: &str, op: &str, ins: &[&str], outs: &[&str]) -> Vec<u8> {
        let mut b = Vec::new();
        for i in ins {
            push_bytes_field(&mut b, 1, i.as_bytes());
        }
        for o in outs {
            push_bytes_field(&mut b, 2, o.as_bytes());
        }
        push_bytes_field(&mut b, 3, name.as_bytes());
        push_bytes_field(&mut b, 4, op.as_bytes());
        b
    }

    fn make_tensor_packed(name: &str, dtype: u64, dims: &[u64], raw_data: &[u8]) -> Vec<u8> {
        let mut packed = Vec::new();
        for &d in dims {
            push_varint(&mut packed, d);
        }
        let mut b = Vec::new();
        push_bytes_field(&mut b, 1, &packed);
        push_varint_field(&mut b, 2, dtype);
        push_bytes_field(&mut b, 8, name.as_bytes());
        push_bytes_field(&mut b, 9, raw_data);
        b
    }

    fn make_tensor_external(name: &str, dtype: u64, dims: &[u64], location: &str) -> Vec<u8> {
        let mut b = Vec::new();
        for &d in dims {
            push_varint_field(&mut b, 1, d);
        }
        push_varint_field(&mut b, 2, dtype);
        push_bytes_field(&mut b, 8, name.as_bytes());
        let entry = make_string_entry("location", location);
        push_bytes_field(&mut b, 13, &entry);
        push_varint_field(&mut b, 14, 1);
        b
    }

    fn sample_onnx_fixture(blob_len: usize) -> Vec<u8> {
        let mut graph = Vec::new();
        push_bytes_field(
            &mut graph,
            1,
            &make_node("conv0", "Conv", &["images", "conv0.weight"], &["h0"]),
        );
        push_bytes_field(
            &mut graph,
            1,
            &make_node("relu0", "Relu", &["h0"], &["logits"]),
        );
        push_bytes_field(&mut graph, 2, b"resnet_mini");

        let blob = vec![b'X'; blob_len];
        push_bytes_field(
            &mut graph,
            5,
            &make_tensor_packed("conv0.weight", 1, &[64, 3, 7, 7], &blob),
        );
        push_bytes_field(
            &mut graph,
            5,
            &make_tensor_external("fc.bias", 10, &[1000], "model.onnx.data"),
        );

        push_bytes_field(
            &mut graph,
            11,
            &make_value_info(
                "images",
                1,
                &[
                    ResultDim::Param("batch"),
                    ResultDim::Known(3),
                    ResultDim::Known(224),
                    ResultDim::Known(224),
                ],
            ),
        );
        push_bytes_field(
            &mut graph,
            12,
            &make_value_info(
                "logits",
                10,
                &[ResultDim::Param("batch"), ResultDim::Known(1000)],
            ),
        );

        let mut opset = Vec::new();
        push_bytes_field(&mut opset, 1, b"");
        push_varint_field(&mut opset, 2, 17);

        let mut model = Vec::new();
        push_varint_field(&mut model, 1, 9);
        push_bytes_field(&mut model, 2, b"pytorch");
        push_bytes_field(&mut model, 3, b"2.4.0");
        push_bytes_field(&mut model, 4, b"org.example");
        push_varint_field(&mut model, 5, 42);
        push_bytes_field(&mut model, 7, &graph);
        push_bytes_field(&mut model, 8, &opset);
        push_bytes_field(
            &mut model,
            14,
            &make_string_entry("author", "research-team"),
        );
        model
    }

    #[test]
    fn extracts_model_metadata_io_ops_and_tensors() {
        let data = sample_onnx_fixture(64);
        let Outcome::Text(bytes) = Onnx.extract(&data, "resnet.onnx").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("onnx ir_version: 9\n"), "{text}");
        assert!(text.contains("producer: pytorch 2.4.0\n"), "{text}");
        assert!(text.contains("domain: org.example\n"), "{text}");
        assert!(text.contains("model_version: 42\n"), "{text}");
        assert!(text.contains("opset: ai.onnx:17\n"), "{text}");
        assert!(text.contains("meta author: research-team\n"), "{text}");
        assert!(text.contains("graph: resnet_mini\n"), "{text}");
        assert!(
            text.contains("input images: dtype=FLOAT shape=[batch, 3, 224, 224]\n"),
            "{text}"
        );
        assert!(
            text.contains("output logits: dtype=FLOAT16 shape=[batch, 1000]\n"),
            "{text}"
        );
        assert!(
            text.contains("ops: Conv=1 Relu=1 (total 2 nodes)\n"),
            "{text}"
        );
        assert!(
            text.contains("tensor conv0.weight: dtype=FLOAT shape=[64, 3, 7, 7]\n"),
            "{text}"
        );
        assert!(
            text.contains("tensor fc.bias: dtype=FLOAT16 shape=[1000] external=model.onnx.data\n"),
            "{text}"
        );
        assert!(
            !text.contains("XXXX"),
            "raw weight bytes leaked into output"
        );
    }

    #[test]
    fn skips_multi_megabyte_graph_and_weights_without_16mb_limit() {
        let data = sample_onnx_fixture(17 * 1024 * 1024);
        assert!(data.len() > 17 * 1024 * 1024);
        let Outcome::Text(bytes) = Onnx.extract(&data, "large.onnx").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains("tensor fc.bias: dtype=FLOAT16 shape=[1000] external=model.onnx.data\n"),
            "tensor after 17 MiB payload missing: {text}"
        );
        assert!(
            text.contains("meta author: research-team\n"),
            "trailing ModelProto metadata missing after >16 MiB GraphProto: {text}"
        );
        assert!(text.contains("opset: ai.onnx:17\n"), "{text}");
    }

    #[test]
    fn reports_facts_for_filter() {
        let data = sample_onnx_fixture(32);
        let facts = Onnx.facts(&data, "resnet.onnx");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.ir_version" && f.value == "9")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.producer" && f.value == "pytorch")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.opset" && f.value == "ai.onnx:17")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.op" && f.value == "Conv")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.op" && f.value == "Relu")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.input" && f.value == "images")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "onnx.output" && f.value == "logits")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.count" && f.value == "2")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.name" && f.value == "conv0.weight")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.dtype" && f.value == "FLOAT16")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.shape" && f.value == "[64, 3, 7, 7]")
        );
    }

    #[test]
    fn declines_non_onnx_and_garbage() {
        for sample in [
            b"".as_slice(),
            b"GGUF\x03\x00\x00\x00",
            b"{\"hello\": 1}",
            b"\x00\x00\x00\x00\x00\x00",
        ] {
            match Onnx.extract(sample, "bad.onnx") {
                Err(err) => {
                    assert!(
                        err.is_decline(),
                        "expected decline for {sample:?}, got {err:?}"
                    );
                }
                Ok(_) => panic!("expected decline for {sample:?}"),
            }
            assert!(Onnx.facts(sample, "bad.onnx").is_empty());
        }
    }

    #[test]
    fn onnx_never_panics_on_mutation() {
        let sample = sample_onnx_fixture(64);
        rgx_core::fuzzkit::assert_never_panics(
            vec![
                ("onnx", sample),
                ("minimal", vec![0x08, 0x09, 0x12, 0x03, b'o', b'r', b't']),
                ("empty", vec![]),
            ],
            1500,
            "onnx",
            |data| {
                let _ = Onnx.extract(data, "fuzz.onnx");
            },
        );
    }

    #[test]
    fn extracts_functions_value_info_and_node_attributes() {
        let mut model = sample_onnx_fixture(16);

        // Build FunctionProto (field 25) with domain, name, input, output, node + attr
        let mut attr = Vec::new();
        push_bytes_field(&mut attr, 1, b"epsilon");
        crate::pb::testkit::push_tag(&mut attr, 2, 5);
        attr.extend_from_slice(&1e-5f32.to_le_bytes());

        let mut fnode = make_node("norm", "LayerNormalization", &["x"], &["y"]);
        push_bytes_field(&mut fnode, 5, &attr);

        let mut func = Vec::new();
        push_bytes_field(&mut func, 1, b"FastGELU");
        push_bytes_field(&mut func, 4, b"x");
        push_bytes_field(&mut func, 5, b"y");
        push_bytes_field(&mut func, 7, &fnode);
        push_bytes_field(&mut func, 10, b"com.microsoft");
        push_bytes_field(&mut model, 25, &func);

        let Outcome::Text(bytes) = Onnx.extract(&model, "fn.onnx").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains("function com.microsoft::FastGELU: inputs=[x] outputs=[y] ops=[LayerNormalization=1]\n"),
            "{text}"
        );
    }

    #[test]
    fn truncates_multibyte_utf8_attribute_without_panic() {
        let mut model = sample_onnx_fixture(16);
        let mut s = "a".repeat(62);
        s.push('é'); // 2 bytes spanning 62..64
        s.push('€'); // 3 bytes spanning 64..67
        s.push_str("_tail_extra_bytes");

        let mut attr = Vec::new();
        push_bytes_field(&mut attr, 1, b"multibyte_doc");
        push_bytes_field(&mut attr, 4, s.as_bytes());
        let mut doc_node = make_node("doc_node", "Identity", &["x"], &["y"]);
        push_bytes_field(&mut doc_node, 5, &attr);
        let mut graph = Vec::new();
        push_bytes_field(&mut graph, 1, &doc_node);
        push_bytes_field(&mut model, 7, &graph);

        let Outcome::Text(bytes) = Onnx.extract(&model, "utf8.onnx").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("multibyte_doc="), "{text}");
    }

    #[test]
    fn onnx_facts_never_panics_on_mutation() {
        let sample = sample_onnx_fixture(64);
        rgx_core::fuzzkit::assert_never_panics(
            vec![("onnx", sample), ("empty", vec![])],
            1500,
            "onnx-facts",
            |data| {
                let _ = Onnx.facts(data, "fuzz.onnx");
            },
        );
    }
}
