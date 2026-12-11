// SPDX-License-Identifier: Apache-2.0

//! ONNX (`ModelProto`) metadata adapter.
//!
//! Decodes the protobuf v3 wire format defined by `onnx.proto3` directly in
//! `#![no_std]` + `alloc` with zero external dependencies, walking into
//! arbitrarily large `GraphProto` payloads while skipping tensor weight blobs
//! (`raw_data`, `float_data`, etc.) in O(1).

use crate::pb::{decode_utf8, read_len_bytes, read_tag, read_varint, skip_field};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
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
        let Some(model) = parse_onnx(data) else {
            decline!("not an ONNX ModelProto");
        };
        Ok(Outcome::Text(render_onnx(&model).into_bytes()))
    }

    /// Filterable ONNX facts for `--filter`: model version, producer, domain,
    /// opsets, operator types, graph I/O names, and initializer tensor specs.
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(model) = parse_onnx(data) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(ir) = model.ir_version {
            out.push(Field::new("onnx.ir_version", &ir.to_string()));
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
                op.domain.as_str()
            };
            out.push(Field::new("onnx.opset", &format!("{dom}:{}", op.version)));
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
            out.push(Field::new("tensor.count", &model.total_tensors.to_string()));
        }
        for t in &model.tensors {
            if !t.name.is_empty() {
                out.push(Field::new("tensor.name", &t.name));
            }
            out.push(Field::new("tensor.shape", &dims_text(&t.dims)));
            if t.dtype != "UNDEFINED" && t.dtype != "UNKNOWN" {
                out.push(Field::new("tensor.dtype", t.dtype));
            }
        }
        out
    }
}

#[derive(Default)]
struct OpsetInfo {
    domain: String,
    version: i64,
}

enum Dim {
    Known(i64),
    Param(String),
    Unknown,
}

struct ValueInfo {
    name: String,
    dtype: &'static str,
    dims: Vec<Dim>,
}

struct NodeSummary {
    name: String,
    op_type: String,
    inputs: Vec<String>,
    outputs: Vec<String>,
    attrs: Vec<String>,
}

struct FunctionSummary {
    name: String,
    domain: String,
    inputs: Vec<String>,
    outputs: Vec<String>,
    op_counts: BTreeMap<String, usize>,
}

struct TensorInfo {
    name: String,
    dtype: &'static str,
    dims: Vec<i64>,
    external_location: Option<String>,
    is_sparse: bool,
}

#[derive(Default)]
struct OnnxModel {
    ir_version: Option<i64>,
    producer_name: String,
    producer_version: String,
    domain: String,
    model_version: Option<i64>,
    doc_string: String,
    opsets: Vec<OpsetInfo>,
    meta: Vec<(String, String)>,
    graph_name: String,
    graph_doc: String,
    inputs: Vec<ValueInfo>,
    outputs: Vec<ValueInfo>,
    value_infos: Vec<ValueInfo>,
    op_counts: BTreeMap<String, usize>,
    total_nodes: usize,
    nodes: Vec<NodeSummary>,
    functions: Vec<FunctionSummary>,
    tensors: Vec<TensorInfo>,
    total_tensors: usize,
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

fn parse_opset(buf: &[u8]) -> Option<OpsetInfo> {
    let mut p = 0usize;
    let mut info = OpsetInfo::default();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => info.domain = decode_utf8(read_len_bytes(buf, &mut p)?),
            (2, 0) => info.version = read_varint(buf, &mut p)? as i64,
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(info)
}

fn parse_string_entry(buf: &[u8]) -> Option<(String, String)> {
    let mut p = 0usize;
    let mut k = String::new();
    let mut v = String::new();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => k = decode_utf8(read_len_bytes(buf, &mut p)?),
            (2, 2) => v = decode_utf8(read_len_bytes(buf, &mut p)?),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some((k, v))
}

fn parse_dimension(buf: &[u8]) -> Option<Dim> {
    let mut p = 0usize;
    let mut dim = Dim::Unknown;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 0) => dim = Dim::Known(read_varint(buf, &mut p)? as i64),
            (2, 2) => dim = Dim::Param(decode_utf8(read_len_bytes(buf, &mut p)?)),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(dim)
}

fn parse_tensor_shape(buf: &[u8], dims: &mut Vec<Dim>) -> Option<()> {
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

fn parse_tensor_type(buf: &[u8], dtype: &mut &'static str, dims: &mut Vec<Dim>) -> Option<()> {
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

fn parse_type_proto(buf: &[u8], dtype: &mut &'static str, dims: &mut Vec<Dim>) -> Option<()> {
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

fn parse_value_info(buf: &[u8]) -> Option<ValueInfo> {
    let mut p = 0usize;
    let mut name = String::new();
    let mut dtype = "UNDEFINED";
    let mut dims = Vec::new();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => name = decode_utf8(read_len_bytes(buf, &mut p)?),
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
    let mut name = String::new();
    let mut f_val: Option<f32> = None;
    let mut i_val: Option<i64> = None;
    let mut s_val: Option<String> = None;
    let mut ints: Vec<i64> = Vec::new();
    let mut floats: Vec<f32> = Vec::new();
    let mut strs: Vec<String> = Vec::new();
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => name = decode_utf8(read_len_bytes(buf, &mut p)?),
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
            (4, 2) => s_val = Some(decode_utf8(read_len_bytes(buf, &mut p)?)),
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
                let s = decode_utf8(read_len_bytes(buf, &mut p)?);
                if strs.len() < 8 {
                    strs.push(s);
                }
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if name.is_empty() {
        return None;
    }
    if let Some(s) = s_val {
        let short = if s.len() > 64 {
            &s[..s.floor_char_boundary(64)]
        } else {
            s.as_str()
        };
        Some(format!("{name}=\"{short}\""))
    } else if let Some(i) = i_val {
        Some(format!("{name}={i}"))
    } else if let Some(f) = f_val {
        Some(format!("{name}={f}"))
    } else if !ints.is_empty() {
        Some(format!("{name}={}", dims_text(&ints)))
    } else if !floats.is_empty() {
        let mut s = format!("{name}=[");
        for (idx, v) in floats.iter().enumerate() {
            if idx > 0 {
                s.push_str(", ");
            }
            let _ = write!(s, "{v}");
        }
        s.push(']');
        Some(s)
    } else if !strs.is_empty() {
        Some(format!("{name}={}", join_names(&strs)))
    } else {
        None
    }
}

fn parse_node(buf: &[u8]) -> Option<NodeSummary> {
    let mut p = 0usize;
    let mut node = NodeSummary {
        name: String::new(),
        op_type: String::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        attrs: Vec::new(),
    };
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                let s = decode_utf8(read_len_bytes(buf, &mut p)?);
                if node.inputs.len() < 32 {
                    node.inputs.push(s);
                }
            }
            (2, 2) => {
                let s = decode_utf8(read_len_bytes(buf, &mut p)?);
                if node.outputs.len() < 32 {
                    node.outputs.push(s);
                }
            }
            (3, 2) => node.name = decode_utf8(read_len_bytes(buf, &mut p)?),
            (4, 2) => node.op_type = decode_utf8(read_len_bytes(buf, &mut p)?),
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

fn parse_sparse_tensor(buf: &[u8]) -> Option<TensorInfo> {
    let mut p = 0usize;
    let mut name = String::new();
    let mut dtype = "UNDEFINED";
    let mut dims = Vec::new();
    let mut external_location = None;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                if let Some(t) = parse_tensor(read_len_bytes(buf, &mut p)?) {
                    name = t.name;
                    dtype = t.dtype;
                    external_location = t.external_location;
                }
            }
            (3, 0) => {
                if dims.len() < 64 {
                    dims.push(read_varint(buf, &mut p)? as i64);
                } else {
                    let _ = read_varint(buf, &mut p)?;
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

fn parse_function(buf: &[u8]) -> Option<FunctionSummary> {
    let mut p = 0usize;
    let mut func = FunctionSummary {
        name: String::new(),
        domain: String::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        op_counts: BTreeMap::new(),
    };
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => func.name = decode_utf8(read_len_bytes(buf, &mut p)?),
            (4, 2) => {
                let s = decode_utf8(read_len_bytes(buf, &mut p)?);
                if func.inputs.len() < 64 {
                    func.inputs.push(s);
                }
            }
            (5, 2) => {
                let s = decode_utf8(read_len_bytes(buf, &mut p)?);
                if func.outputs.len() < 64 {
                    func.outputs.push(s);
                }
            }
            (7, 2) => {
                if let Some(n) = parse_node(read_len_bytes(buf, &mut p)?)
                    && !n.op_type.is_empty()
                {
                    *func.op_counts.entry(n.op_type).or_insert(0) += 1;
                }
            }
            (10, 2) => func.domain = decode_utf8(read_len_bytes(buf, &mut p)?),
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    if func.name.is_empty() && func.op_counts.is_empty() {
        return None;
    }
    Some(func)
}

fn parse_tensor(buf: &[u8]) -> Option<TensorInfo> {
    let mut p = 0usize;
    let mut name = String::new();
    let mut dtype = "UNDEFINED";
    let mut dims = Vec::new();
    let mut external_location: Option<String> = None;
    let mut data_location_external = false;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            // dims: unpacked varints (proto2/older exporters)
            (1, 0) => {
                if dims.len() < 64 {
                    dims.push(read_varint(buf, &mut p)? as i64);
                } else {
                    let _ = read_varint(buf, &mut p)?;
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
            (8, 2) => name = decode_utf8(read_len_bytes(buf, &mut p)?),
            (13, 2) => {
                let entry = read_len_bytes(buf, &mut p)?;
                if let Some((k, v)) = parse_string_entry(entry)
                    && k == "location"
                    && !v.is_empty()
                {
                    external_location = Some(v);
                }
            }
            (14, 0) => {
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
    if data_location_external && external_location.is_none() {
        external_location = Some(String::from("<external>"));
    }
    Some(TensorInfo {
        name,
        dtype,
        dims,
        external_location,
        is_sparse: false,
    })
}

fn parse_graph(buf: &[u8], model: &mut OnnxModel) -> Option<bool> {
    let mut p = 0usize;
    let mut any_graph_field = false;
    while p < buf.len() {
        let (field, wire) = read_tag(buf, &mut p)?;
        match (field, wire) {
            (1, 2) => {
                any_graph_field = true;
                let node_buf = read_len_bytes(buf, &mut p)?;
                if model.total_nodes < MAX_NODES {
                    if let Some(node) = parse_node(node_buf) {
                        if !node.op_type.is_empty() {
                            *model.op_counts.entry(node.op_type.clone()).or_insert(0) += 1;
                        }
                        if model.nodes.len() < MAX_NODE_LINES {
                            model.nodes.push(node);
                        }
                        model.total_nodes += 1;
                    }
                } else {
                    model.total_nodes = model.total_nodes.saturating_add(1);
                }
            }
            (2, 2) => {
                any_graph_field = true;
                model.graph_name = decode_utf8(read_len_bytes(buf, &mut p)?);
            }
            (5, 2) => {
                any_graph_field = true;
                let t_buf = read_len_bytes(buf, &mut p)?;
                if model.tensors.len() < MAX_TENSORS
                    && let Some(tensor) = parse_tensor(t_buf)
                {
                    model.tensors.push(tensor);
                }
                model.total_tensors = model.total_tensors.saturating_add(1);
            }
            (10, 2) => {
                any_graph_field = true;
                model.graph_doc = decode_utf8(read_len_bytes(buf, &mut p)?);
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
                if model.value_infos.len() < MAX_IO
                    && let Some(vi) = parse_value_info(vi_buf)
                {
                    model.value_infos.push(vi);
                }
            }
            (15, 2) => {
                any_graph_field = true;
                let st_buf = read_len_bytes(buf, &mut p)?;
                if model.tensors.len() < MAX_TENSORS
                    && let Some(tensor) = parse_sparse_tensor(st_buf)
                {
                    model.tensors.push(tensor);
                }
                model.total_tensors = model.total_tensors.saturating_add(1);
            }
            _ => skip_field(buf, &mut p, wire)?,
        }
    }
    Some(any_graph_field)
}

fn parse_onnx(data: &[u8]) -> Option<OnnxModel> {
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
                model.producer_name = decode_utf8(b);
                saw_known_field = true;
            }
            (3, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                model.producer_version = decode_utf8(b);
                saw_known_field = true;
            }
            (4, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                model.domain = decode_utf8(b);
                saw_known_field = true;
            }
            (5, 0) => {
                let Some(v) = read_varint(data, &mut p) else {
                    break;
                };
                model.model_version = Some(v as i64);
                saw_known_field = true;
            }
            (6, 2) => {
                let Some(b) = read_len_bytes(data, &mut p) else {
                    break;
                };
                model.doc_string = decode_utf8(b);
                saw_known_field = true;
            }
            (7, 2) => {
                let Some(g_buf) = read_len_bytes(data, &mut p) else {
                    break;
                };
                if let Some(has_content) = parse_graph(g_buf, &mut model) {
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
                if model.meta.len() < MAX_META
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
                if model.functions.len() < 1024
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

fn dims_text(dims: &[i64]) -> String {
    let mut out = String::from("[");
    for (i, d) in dims.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{d}");
    }
    out.push(']');
    out
}

fn value_dims_text(dims: &[Dim]) -> String {
    let mut out = String::from("[");
    for (i, d) in dims.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        match d {
            Dim::Known(v) => {
                let _ = write!(out, "{v}");
            }
            Dim::Param(s) => out.push_str(s),
            Dim::Unknown => out.push('?'),
        }
    }
    out.push(']');
    out
}

fn push_sanitized_doc(out: &mut String, label: &str, doc: &str) {
    if doc.trim().is_empty() || out.len() >= MAX_OUT {
        return;
    }
    let _ = write!(out, "{label}: ");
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

fn join_names(names: &[String]) -> String {
    let mut s = String::from("[");
    for (i, n) in names.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push_str(n);
    }
    s.push(']');
    s
}

fn render_onnx(m: &OnnxModel) -> String {
    let mut out = String::new();
    if let Some(ir) = m.ir_version {
        let _ = writeln!(out, "onnx ir_version: {ir}");
    }
    if !m.producer_name.is_empty() || !m.producer_version.is_empty() {
        if m.producer_version.is_empty() {
            let _ = writeln!(out, "producer: {}", m.producer_name);
        } else {
            let _ = writeln!(out, "producer: {} {}", m.producer_name, m.producer_version);
        }
    }
    if !m.domain.is_empty() {
        let _ = writeln!(out, "domain: {}", m.domain);
    }
    if let Some(mv) = m.model_version {
        let _ = writeln!(out, "model_version: {mv}");
    }
    push_sanitized_doc(&mut out, "doc_string", &m.doc_string);
    for op in &m.opsets {
        let dom = if op.domain.is_empty() {
            "ai.onnx"
        } else {
            op.domain.as_str()
        };
        let _ = writeln!(out, "opset: {dom}:{}", op.version);
    }
    for (k, v) in &m.meta {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "meta {k}: {v}");
    }
    if !m.graph_name.is_empty() {
        let _ = writeln!(out, "graph: {}", m.graph_name);
    }
    push_sanitized_doc(&mut out, "graph_doc", &m.graph_doc);
    for inp in &m.inputs {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(
            out,
            "input {}: dtype={} shape={}",
            inp.name,
            inp.dtype,
            value_dims_text(&inp.dims)
        );
    }
    for outp in &m.outputs {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(
            out,
            "output {}: dtype={} shape={}",
            outp.name,
            outp.dtype,
            value_dims_text(&outp.dims)
        );
    }
    for vi in &m.value_infos {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(
            out,
            "value_info {}: dtype={} shape={}",
            vi.name,
            vi.dtype,
            value_dims_text(&vi.dims)
        );
    }
    for func in &m.functions {
        if out.len() >= MAX_OUT {
            break;
        }
        let dom = if func.domain.is_empty() {
            ""
        } else {
            func.domain.as_str()
        };
        let mut ops = String::new();
        for (i, (op, cnt)) in func.op_counts.iter().enumerate() {
            if i > 0 {
                ops.push(' ');
            }
            let _ = write!(ops, "{op}={cnt}");
        }
        if dom.is_empty() {
            let _ = writeln!(
                out,
                "function {}: inputs={} outputs={} ops=[{}]",
                func.name,
                join_names(&func.inputs),
                join_names(&func.outputs),
                ops
            );
        } else {
            let _ = writeln!(
                out,
                "function {}::{}: inputs={} outputs={} ops=[{}]",
                dom,
                func.name,
                join_names(&func.inputs),
                join_names(&func.outputs),
                ops
            );
        }
    }
    if m.total_nodes > 0 && out.len() < MAX_OUT {
        out.push_str("ops:");
        for (op, count) in &m.op_counts {
            let _ = write!(out, " {op}={count}");
        }
        let _ = writeln!(out, " (total {} nodes)", m.total_nodes);
    }
    for (idx, n) in m.nodes.iter().enumerate() {
        if out.len() >= MAX_OUT {
            break;
        }
        let label = if n.name.is_empty() {
            format!("#{idx}")
        } else {
            n.name.clone()
        };
        let attrs = if n.attrs.is_empty() {
            String::new()
        } else {
            format!(" attrs={}", join_names(&n.attrs))
        };
        let _ = writeln!(
            out,
            "node {label}: op={} inputs={} outputs={}{attrs}",
            n.op_type,
            join_names(&n.inputs),
            join_names(&n.outputs)
        );
    }
    if m.total_nodes > m.nodes.len() && out.len() < MAX_OUT {
        let _ = writeln!(
            out,
            "... ({} more nodes omitted)",
            m.total_nodes - m.nodes.len()
        );
    }
    let tensor_limit = m.tensors.len().min(MAX_TENSOR_LINES);
    for t in m.tensors.iter().take(tensor_limit) {
        if out.len() >= MAX_OUT {
            break;
        }
        let kind = if t.is_sparse {
            "sparse_tensor"
        } else {
            "tensor"
        };
        let _ = write!(
            out,
            "{kind} {}: dtype={} shape={}",
            t.name,
            t.dtype,
            dims_text(&t.dims)
        );
        if let Some(ext) = &t.external_location {
            let _ = write!(out, " external={ext}");
        }
        out.push('\n');
    }
    if m.total_tensors > tensor_limit && out.len() < MAX_OUT {
        let _ = writeln!(
            out,
            "... ({} more tensors omitted)",
            m.total_tensors - tensor_limit
        );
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
