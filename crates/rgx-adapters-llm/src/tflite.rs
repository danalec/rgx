// SPDX-License-Identifier: Apache-2.0

//! TensorFlow Lite (`.tflite`, FlatBuffers `"TFL3"`) metadata adapter.
//!
//! Reads the FlatBuffers vtable layout directly in `#![no_std]` + `alloc` with
//! zero external dependencies: extracts model version, description, text
//! metadata buffers, subgraph I/O, operator counts and tensor schemas while
//! skipping binary weight buffers in O(1).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_META: usize = 512;
const MAX_META_BYTES: usize = 64 * 1024;
const MAX_TENSORS: usize = 100_000;
const MAX_TENSOR_LINES: usize = 16_384;
const MAX_OPS: usize = 200_000;
const MAX_OUT: usize = 4 * 1024 * 1024;

/// Dedicated TensorFlow Lite FlatBuffers (`TFL3`) model reader.
pub struct Tflite;

impl Adapter for Tflite {
    fn name(&self) -> &'static str {
        "tflite"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["tflite"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(model) = parse_tflite(data) else {
            decline!("not a TFLite TFL3 FlatBuffers file");
        };
        Ok(Outcome::Text(render_tflite(&model).into_bytes()))
    }

    /// Filterable TFLite facts for `--filter`: version, operator names,
    /// tensor count, tensor names, shapes, and dtypes.
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(model) = parse_tflite(data) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(v) = model.version {
            out.push(Field::new("tflite.version", &v.to_string()));
        }
        for op in model.op_counts.keys() {
            out.push(Field::new("tflite.op", op));
        }
        if model.total_tensors > 0 || !model.tensors.is_empty() {
            out.push(Field::new("tensor.count", &model.total_tensors.to_string()));
        }
        for t in &model.tensors {
            if !t.name.is_empty() {
                out.push(Field::new("tensor.name", &t.name));
            }
            out.push(Field::new("tensor.shape", &shape_text(&t.shape)));
            out.push(Field::new("tensor.dtype", t.dtype));
        }
        out
    }
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    let end = o.checked_add(2)?;
    if end > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[o], b[o + 1]]))
}

fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    let end = o.checked_add(4)?;
    if end > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]))
}

fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    rd_u32(b, o).map(|v| v as i32)
}

fn rd_f32(b: &[u8], o: usize) -> Option<f32> {
    rd_u32(b, o).map(f32::from_bits)
}

fn rd_i64(b: &[u8], o: usize) -> Option<i64> {
    let end = o.checked_add(8)?;
    if end > b.len() {
        return None;
    }
    Some(i64::from_le_bytes(b[o..end].try_into().ok()?))
}

#[derive(Clone, Copy)]
struct Table<'a> {
    buf: &'a [u8],
    pos: usize,
    vtable_pos: usize,
    vtable_len: usize,
}

impl<'a> Table<'a> {
    fn from_offset(buf: &'a [u8], pos: usize) -> Option<Self> {
        let voff = rd_i32(buf, pos)?;
        let vtable_pos = if voff >= 0 {
            pos.checked_sub(voff as usize)?
        } else {
            pos.checked_add(voff.unsigned_abs() as usize)?
        };
        let vtable_len = rd_u16(buf, vtable_pos)? as usize;
        if vtable_len < 4 || vtable_pos.checked_add(vtable_len)? > buf.len() {
            return None;
        }
        Some(Self {
            buf,
            pos,
            vtable_pos,
            vtable_len,
        })
    }

    fn field_pos(&self, slot: usize) -> Option<usize> {
        let vslot = 4usize.checked_add(slot.checked_mul(2)?)?;
        if vslot.checked_add(2)? > self.vtable_len {
            return None;
        }
        let foff = rd_u16(self.buf, self.vtable_pos + vslot)? as usize;
        if foff == 0 {
            return None;
        }
        let abs = self.pos.checked_add(foff)?;
        if abs >= self.buf.len() {
            return None;
        }
        Some(abs)
    }

    fn get_u8(&self, slot: usize) -> Option<u8> {
        let p = self.field_pos(slot)?;
        self.buf.get(p).copied()
    }

    fn get_i8(&self, slot: usize) -> Option<i8> {
        self.get_u8(slot).map(|v| v as i8)
    }

    fn get_u32(&self, slot: usize) -> Option<u32> {
        let p = self.field_pos(slot)?;
        rd_u32(self.buf, p)
    }

    fn get_i32(&self, slot: usize) -> Option<i32> {
        self.get_u32(slot).map(|v| v as i32)
    }

    fn follow_rel(&self, field_pos: usize) -> Option<usize> {
        let rel = rd_u32(self.buf, field_pos)? as usize;
        let target = field_pos.checked_add(rel)?;
        if target >= self.buf.len() {
            return None;
        }
        Some(target)
    }

    fn get_string(&self, slot: usize) -> Option<String> {
        let fpos = self.field_pos(slot)?;
        let spos = self.follow_rel(fpos)?;
        let slen = rd_u32(self.buf, spos)? as usize;
        let start = spos.checked_add(4)?;
        let end = start.checked_add(slen)?;
        if end > self.buf.len() {
            return None;
        }
        Some(match core::str::from_utf8(&self.buf[start..end]) {
            Ok(s) => String::from(s),
            Err(_) => String::from_utf8_lossy(&self.buf[start..end]).into_owned(),
        })
    }

    fn get_bytes_slice(&self, slot: usize) -> Option<&'a [u8]> {
        let fpos = self.field_pos(slot)?;
        let vpos = self.follow_rel(fpos)?;
        let len = rd_u32(self.buf, vpos)? as usize;
        let start = vpos.checked_add(4)?;
        let end = start.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        Some(&self.buf[start..end])
    }

    fn get_i32_vec(&self, slot: usize, max_items: usize) -> Vec<i32> {
        let Some(fpos) = self.field_pos(slot) else {
            return Vec::new();
        };
        let Some(vpos) = self.follow_rel(fpos) else {
            return Vec::new();
        };
        let Some(len) = rd_u32(self.buf, vpos) else {
            return Vec::new();
        };
        let count = (len as usize).min(max_items);
        let Some(start) = vpos.checked_add(4) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count.min(64));
        for i in 0..count {
            let Some(off) = i.checked_mul(4).and_then(|d| start.checked_add(d)) else {
                break;
            };
            let Some(v) = rd_i32(self.buf, off) else {
                break;
            };
            out.push(v);
        }
        out
    }

    fn get_table_vec(&self, slot: usize, max_items: usize) -> Vec<Table<'a>> {
        let Some(fpos) = self.field_pos(slot) else {
            return Vec::new();
        };
        let Some(vpos) = self.follow_rel(fpos) else {
            return Vec::new();
        };
        let Some(len) = rd_u32(self.buf, vpos) else {
            return Vec::new();
        };
        let count = (len as usize).min(max_items);
        let Some(start) = vpos.checked_add(4) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for i in 0..count {
            let Some(epos) = i.checked_mul(4).and_then(|d| start.checked_add(d)) else {
                break;
            };
            let Some(tpos) = self.follow_rel(epos) else {
                break;
            };
            let Some(t) = Table::from_offset(self.buf, tpos) else {
                continue;
            };
            out.push(t);
        }
        out
    }
}

fn tensor_type_name(code: i8) -> &'static str {
    match code {
        0 => "FLOAT32",
        1 => "FLOAT16",
        2 => "INT32",
        3 => "UINT8",
        4 => "INT64",
        5 => "STRING",
        6 => "BOOL",
        7 => "INT16",
        8 => "COMPLEX64",
        9 => "INT8",
        10 => "FLOAT64",
        11 => "COMPLEX128",
        12 => "UINT64",
        13 => "RESOURCE",
        14 => "VARIANT",
        15 => "UINT32",
        16 => "UINT16",
        17 => "INT4",
        18 => "BFLOAT16",
        _ => "UNKNOWN",
    }
}

fn builtin_op_name(code: i32) -> &'static str {
    match code {
        0 => "ADD",
        1 => "AVERAGE_POOL_2D",
        2 => "CONCATENATION",
        3 => "CONV_2D",
        4 => "DEPTHWISE_CONV_2D",
        5 => "DEPTH_TO_SPACE",
        6 => "DEQUANTIZE",
        7 => "EMBEDDING_LOOKUP",
        8 => "FLOOR",
        9 => "FULLY_CONNECTED",
        10 => "HASHTABLE_LOOKUP",
        11 => "L2_NORMALIZATION",
        12 => "L2_POOL_2D",
        13 => "LOCAL_RESPONSE_NORMALIZATION",
        14 => "LOGISTIC",
        15 => "LSH_PROJECTION",
        16 => "LSTM",
        17 => "MAX_POOL_2D",
        18 => "MUL",
        19 => "RELU",
        20 => "RELU_N1_TO_1",
        21 => "RELU6",
        22 => "RESHAPE",
        23 => "RESIZE_BILINEAR",
        24 => "RNN",
        25 => "SOFTMAX",
        26 => "SPACE_TO_DEPTH",
        27 => "SVDF",
        28 => "TANH",
        29 => "CONCAT_EMBEDDINGS",
        30 => "SKIP_GRAM",
        31 => "CALL",
        32 => "CUSTOM",
        33 => "EMBEDDING_LOOKUP_SPARSE",
        34 => "PAD",
        35 => "UNIDIRECTIONAL_SEQUENCE_RNN",
        36 => "GATHER",
        37 => "BATCH_TO_SPACE_ND",
        38 => "SPACE_TO_BATCH_ND",
        39 => "TRANSPOSE",
        40 => "MEAN",
        41 => "SUB",
        42 => "DIV",
        43 => "SQUEEZE",
        44 => "UNIDIRECTIONAL_SEQUENCE_LSTM",
        45 => "STRIDED_SLICE",
        46 => "BIDIRECTIONAL_SEQUENCE_RNN",
        47 => "EXP",
        48 => "TOPK_V2",
        49 => "SPLIT",
        50 => "LOG_SOFTMAX",
        51 => "DELEGATE",
        52 => "BIDIRECTIONAL_SEQUENCE_LSTM",
        53 => "CAST",
        54 => "PRELU",
        55 => "MAXIMUM",
        56 => "ARG_MAX",
        57 => "MINIMUM",
        58 => "LESS",
        59 => "NEG",
        60 => "PADV2",
        61 => "GREATER",
        62 => "GREATER_EQUAL",
        63 => "LESS_EQUAL",
        64 => "SELECT",
        65 => "SLICE",
        66 => "SIN",
        67 => "TRANSPOSE_CONV",
        68 => "SPARSE_TO_DENSE",
        69 => "TILE",
        70 => "EXPAND_DIMS",
        71 => "EQUAL",
        72 => "NOT_EQUAL",
        73 => "LOG",
        74 => "SUM",
        75 => "SQRT",
        76 => "RSQRT",
        77 => "SHAPE",
        78 => "POW",
        79 => "ARG_MIN",
        80 => "FAKE_QUANT",
        81 => "REDUCE_PROD",
        82 => "REDUCE_MAX",
        83 => "PACK",
        84 => "LOGICAL_OR",
        85 => "ONE_HOT",
        86 => "LOGICAL_AND",
        87 => "LOGICAL_NOT",
        88 => "UNPACK",
        89 => "REDUCE_MIN",
        90 => "FLOOR_DIV",
        91 => "REDUCE_ANY",
        92 => "SQUARE",
        93 => "ZEROS_LIKE",
        94 => "FILL",
        95 => "FLOOR_MOD",
        96 => "RANGE",
        97 => "RESIZE_NEAREST_NEIGHBOR",
        98 => "LEAKY_RELU",
        99 => "SQUARED_DIFFERENCE",
        100 => "MIRROR_PAD",
        101 => "ABS",
        102 => "SPLIT_V",
        103 => "UNIQUE",
        104 => "CEIL",
        105 => "REVERSE_V2",
        106 => "ADD_N",
        107 => "GATHER_ND",
        108 => "COS",
        109 => "WHERE",
        110 => "RANK",
        111 => "ELU",
        112 => "REVERSE_SEQUENCE",
        113 => "MATRIX_DIAG",
        114 => "QUANTIZE",
        115 => "MATRIX_SET_DIAG",
        116 => "ROUND",
        117 => "HARD_SWISH",
        118 => "IF",
        119 => "WHILE",
        120 => "NON_MAX_SUPPRESSION_V4",
        121 => "NON_MAX_SUPPRESSION_V5",
        122 => "SCATTER_ND",
        123 => "SELECT_V2",
        124 => "DENSIFY",
        125 => "SEGMENT_SUM",
        126 => "BATCH_MATMUL",
        128 => "CUMSUM",
        129 => "CALL_ONCE",
        130 => "BROADCAST_TO",
        131 => "RFFT2D",
        132 => "CONV_3D",
        133 => "IMAG",
        134 => "REAL",
        135 => "COMPLEX_ABS",
        136 => "HASHTABLE",
        137 => "HASHTABLE_FIND",
        138 => "HASHTABLE_IMPORT",
        139 => "HASHTABLE_SIZE",
        140 => "REDUCE_ALL",
        141 => "CONV_3D_TRANSPOSE",
        142 => "VAR_HANDLE",
        143 => "READ_VARIABLE",
        144 => "ASSIGN_VARIABLE",
        145 => "BROADCAST_ARGS",
        146 => "RANDOM_STANDARD_NORMAL",
        147 => "BUCKETIZE",
        148 => "RANDOM_UNIFORM",
        149 => "MULTINOMIAL",
        150 => "GELU",
        151 => "DYNAMIC_UPDATE_SLICE",
        152 => "RELU_0_TO_1",
        153 => "UNSORTED_SEGMENT_PROD",
        154 => "UNSORTED_SEGMENT_MAX",
        155 => "UNSORTED_SEGMENT_SUM",
        156 => "ATAN2",
        157 => "UNSORTED_SEGMENT_MIN",
        158 => "SIGN",
        159 => "BITCAST",
        160 => "BITWISE_XOR",
        161 => "RIGHT_SHIFT",
        _ => "BUILTIN_OP",
    }
}

struct TensorInfo {
    name: String,
    dtype: &'static str,
    shape: Vec<i32>,
    quant: Option<(Option<f32>, Option<i64>)>,
}

struct SignatureSummary {
    key: String,
    subgraph_index: u32,
    inputs: Vec<String>,
    outputs: Vec<String>,
}

struct SubgraphSummary {
    name: String,
    inputs: Vec<i32>,
    outputs: Vec<i32>,
    tensor_names: Vec<String>,
}

struct TfliteModel {
    version: Option<u32>,
    description: String,
    opcodes: Vec<String>,
    op_counts: BTreeMap<String, usize>,
    total_ops: usize,
    subgraphs: Vec<SubgraphSummary>,
    signatures: Vec<SignatureSummary>,
    tensors: Vec<TensorInfo>,
    total_tensors: usize,
    metadata: Vec<(String, String)>,
}

fn resolve_opcode(op_tbl: &Table<'_>) -> String {
    let builtin_code = op_tbl
        .get_i32(3)
        .unwrap_or_else(|| op_tbl.get_u8(0).map(i32::from).unwrap_or(0));
    if builtin_code == 32
        && let Some(custom) = op_tbl.get_string(1)
        && !custom.is_empty()
    {
        return format!("CUSTOM:{custom}");
    }
    let name = builtin_op_name(builtin_code);
    if name == "BUILTIN_OP" {
        format!("OP_{builtin_code}")
    } else {
        String::from(name)
    }
}

fn parse_tflite(data: &[u8]) -> Option<TfliteModel> {
    if data.len() < 12 || &data[4..8] != b"TFL3" {
        return None;
    }
    let root_off = rd_u32(data, 0)? as usize;
    let root = Table::from_offset(data, root_off)?;

    let version = root.get_u32(0);
    let description = root.get_string(3).unwrap_or_default();

    let opcode_tables = root.get_table_vec(1, 4096);
    let mut opcodes = Vec::with_capacity(opcode_tables.len());
    for tbl in &opcode_tables {
        opcodes.push(resolve_opcode(tbl));
    }

    let buffer_tables = root.get_table_vec(4, MAX_TENSORS);
    let meta_tables = root.get_table_vec(6, MAX_META);
    let mut metadata = Vec::new();
    for m in &meta_tables {
        let Some(name) = m.get_string(0) else {
            continue;
        };
        let Some(buf_idx) = m.get_u32(1) else {
            continue;
        };
        let Some(btbl) = buffer_tables.get(buf_idx as usize) else {
            continue;
        };
        if let Some(raw) = btbl.get_bytes_slice(0)
            && !raw.is_empty()
            && raw.len() <= MAX_META_BYTES
            && let Ok(text) = core::str::from_utf8(raw)
        {
            let cleaned = text.trim();
            if !cleaned.is_empty() {
                metadata.push((name, String::from(cleaned)));
            }
        }
    }

    let sg_tables = root.get_table_vec(2, 256);
    let mut subgraphs = Vec::with_capacity(sg_tables.len());
    let mut tensors = Vec::new();
    let mut total_tensors = 0usize;
    let mut op_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_ops = 0usize;
    let mut stored_bytes = 0usize;
    let max_stored = MAX_OUT * 2;
    let cap_str = |s: String| -> String {
        if s.len() > 4096 {
            String::from(&s[..s.floor_char_boundary(4096)])
        } else {
            s
        }
    };

    for (sg_idx, sg) in sg_tables.iter().enumerate() {
        let sg_name = cap_str(
            sg.get_string(4)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("subgraph_{sg_idx}")),
        );
        let t_rem = MAX_TENSORS.saturating_sub(total_tensors);
        let t_tables = sg.get_table_vec(0, t_rem);
        let mut tnames = Vec::new();
        for tt in &t_tables {
            if total_tensors >= MAX_TENSORS {
                break;
            }
            let name = cap_str(tt.get_string(3).unwrap_or_default());
            let dtype = tensor_type_name(tt.get_i8(1).unwrap_or(0));
            let shape = tt.get_i32_vec(0, 32);
            let mut quant = None;
            if let Some(qfpos) = tt.field_pos(4)
                && let Some(qpos) = tt.follow_rel(qfpos)
                && let Some(qtbl) = Table::from_offset(data, qpos)
            {
                let first_scale = qtbl.field_pos(2).and_then(|sfpos| {
                    let vpos = qtbl.follow_rel(sfpos)?;
                    let len = rd_u32(data, vpos)?;
                    if len > 0 {
                        rd_f32(data, vpos.checked_add(4)?)
                    } else {
                        None
                    }
                });
                let first_zp = qtbl.field_pos(3).and_then(|zfpos| {
                    let vpos = qtbl.follow_rel(zfpos)?;
                    let len = rd_u32(data, vpos)?;
                    if len > 0 {
                        rd_i64(data, vpos.checked_add(4)?)
                    } else {
                        None
                    }
                });
                if first_scale.is_some() || first_zp.is_some() {
                    quant = Some((first_scale, first_zp));
                }
            }
            if stored_bytes < max_stored {
                stored_bytes += name.len();
                tnames.push(name.clone());
                if tensors.len() < MAX_TENSOR_LINES {
                    tensors.push(TensorInfo {
                        name,
                        dtype,
                        shape,
                        quant,
                    });
                }
            }
            total_tensors = total_tensors.saturating_add(1);
        }

        let op_rem = MAX_OPS.saturating_sub(total_ops);
        let op_tables = sg.get_table_vec(3, op_rem);
        for op in &op_tables {
            if total_ops >= MAX_OPS {
                break;
            }
            let op_idx = op.get_u32(0).unwrap_or(0) as usize;
            let op_name = opcodes
                .get(op_idx)
                .cloned()
                .unwrap_or_else(|| format!("OP_{op_idx}"));
            *op_counts.entry(op_name).or_insert(0) += 1;
            total_ops = total_ops.saturating_add(1);
        }

        subgraphs.push(SubgraphSummary {
            name: sg_name,
            inputs: sg.get_i32_vec(1, 4096),
            outputs: sg.get_i32_vec(2, 4096),
            tensor_names: tnames,
        });
    }

    let mut signatures = Vec::new();
    for sig in &root.get_table_vec(7, 256) {
        if stored_bytes >= max_stored {
            break;
        }
        let key = cap_str(
            sig.get_string(2)
                .unwrap_or_else(|| String::from("serving_default")),
        );
        let subgraph_index = sig.get_u32(4).unwrap_or(0);
        let inputs: Vec<String> = sig
            .get_table_vec(0, 512)
            .into_iter()
            .filter_map(|tm| tm.get_string(0).map(cap_str))
            .collect();
        let outputs: Vec<String> = sig
            .get_table_vec(1, 512)
            .into_iter()
            .filter_map(|tm| tm.get_string(0).map(cap_str))
            .collect();
        stored_bytes += key.len()
            + inputs.iter().map(|s| s.len()).sum::<usize>()
            + outputs.iter().map(|s| s.len()).sum::<usize>();
        signatures.push(SignatureSummary {
            key,
            subgraph_index,
            inputs,
            outputs,
        });
    }

    Some(TfliteModel {
        version,
        description,
        opcodes,
        op_counts,
        total_ops,
        subgraphs,
        signatures,
        tensors,
        total_tensors,
        metadata,
    })
}

fn shape_text(shape: &[i32]) -> String {
    let mut out = String::from("[");
    for (i, d) in shape.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{d}");
    }
    out.push(']');
    out
}

fn render_tflite(m: &TfliteModel) -> String {
    let mut out = String::new();
    if let Some(v) = m.version {
        let _ = writeln!(out, "tflite version: {v}");
    }
    if !m.description.is_empty() {
        let _ = writeln!(out, "description: {}", m.description.trim());
    }
    if !m.opcodes.is_empty() {
        let _ = writeln!(out, "opcodes: {}", m.opcodes.len());
    }
    for (k, v) in &m.metadata {
        if out.len() >= MAX_OUT {
            break;
        }
        let one_line: String = v.lines().map(str::trim).collect::<Vec<_>>().join(" ");
        let _ = writeln!(out, "metadata {k}: {one_line}");
    }
    for sg in &m.subgraphs {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(out, "subgraph: {}", sg.name);
        for &idx in &sg.inputs {
            if let Some(tname) = usize::try_from(idx)
                .ok()
                .and_then(|i| sg.tensor_names.get(i))
                && !tname.is_empty()
            {
                let _ = writeln!(out, "input: {tname}");
            }
        }
        for &idx in &sg.outputs {
            if let Some(tname) = usize::try_from(idx)
                .ok()
                .and_then(|i| sg.tensor_names.get(i))
                && !tname.is_empty()
            {
                let _ = writeln!(out, "output: {tname}");
            }
        }
    }
    for sig in &m.signatures {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = writeln!(
            out,
            "signature {} (subgraph {}): inputs=[{}] outputs=[{}]",
            sig.key,
            sig.subgraph_index,
            sig.inputs.join(", "),
            sig.outputs.join(", ")
        );
    }
    if m.total_ops > 0 && out.len() < MAX_OUT {
        out.push_str("ops:");
        for (op, count) in &m.op_counts {
            let _ = write!(out, " {op}={count}");
        }
        let _ = writeln!(out, " (total {} operators)", m.total_ops);
    }
    let limit = m.tensors.len().min(MAX_TENSOR_LINES);
    for t in m.tensors.iter().take(limit) {
        if out.len() >= MAX_OUT {
            break;
        }
        let _ = write!(
            out,
            "tensor {}: dtype={} shape={}",
            t.name,
            t.dtype,
            shape_text(&t.shape)
        );
        if let Some((sc, zp)) = t.quant {
            let _ = write!(out, " quant=(");
            if let Some(s) = sc {
                let _ = write!(out, "scale={s}");
            }
            if let Some(z) = zp {
                if sc.is_some() {
                    out.push_str(", ");
                }
                let _ = write!(out, "zp={z}");
            }
            out.push(')');
        }
        out.push('\n');
    }
    if m.total_tensors > limit && out.len() < MAX_OUT {
        let _ = writeln!(
            out,
            "... ({} more tensors omitted)",
            m.total_tensors - limit
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backward FlatBuffers builder tracking offsets as distances from the
    /// end of the buffer so every `uoffset_t` is strictly positive forward.
    struct FbBuilder {
        buf: Vec<u8>,
    }

    impl FbBuilder {
        fn new() -> Self {
            Self { buf: Vec::new() }
        }

        fn align4(&mut self) {
            while !self.buf.len().is_multiple_of(4) {
                self.buf.insert(0, 0);
            }
        }

        fn prepend(&mut self, bytes: &[u8]) -> usize {
            self.buf.splice(0..0, bytes.iter().copied());
            self.buf.len()
        }

        fn push_bytes_vec(&mut self, bytes: &[u8]) -> usize {
            let mut item = Vec::with_capacity(4 + bytes.len() + 4);
            item.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            item.extend_from_slice(bytes);
            item.push(0);
            while !item.len().is_multiple_of(4) {
                item.push(0);
            }
            self.align4();
            self.prepend(&item)
        }

        fn push_u32_vec(&mut self, vals: &[u32]) -> usize {
            let mut item = Vec::with_capacity(4 + vals.len() * 4);
            item.extend_from_slice(&(vals.len() as u32).to_le_bytes());
            for &v in vals {
                item.extend_from_slice(&v.to_le_bytes());
            }
            self.align4();
            self.prepend(&item)
        }

        fn push_rel_vec(&mut self, targets: &[usize]) -> usize {
            self.align4();
            for &t_end_dist in targets.iter().rev() {
                let f_end_dist = self.buf.len() + 4;
                let rel = (f_end_dist - t_end_dist) as u32;
                self.prepend(&rel.to_le_bytes());
            }
            self.prepend(&(targets.len() as u32).to_le_bytes())
        }

        /// Write a FlatBuffers table followed immediately by its vtable or
        /// with vtable directly after the table body.
        fn push_table(&mut self, slots: &[(usize, u32, bool)]) -> usize {
            self.align4();
            let max_slot = slots.iter().map(|s| s.0).max().unwrap_or(0);
            let num_slots = max_slot + 1;
            let vtable_len = 4 + num_slots * 2;
            let obj_len = 4 + slots.len() * 4;

            // Place vtable after the table body (`voff < 0` in FlatBuffers).
            let mut vt = Vec::with_capacity(vtable_len + 4);
            vt.extend_from_slice(&(vtable_len as u16).to_le_bytes());
            vt.extend_from_slice(&(obj_len as u16).to_le_bytes());
            let mut vtable_slots = vec![0u16; num_slots];
            for (idx, &(slot, _, _)) in slots.iter().enumerate() {
                vtable_slots[slot] = (4 + idx * 4) as u16;
            }
            for off in vtable_slots {
                vt.extend_from_slice(&off.to_le_bytes());
            }
            while !vt.len().is_multiple_of(4) {
                vt.push(0);
            }
            let vtable_end_dist = self.prepend(&vt);

            for &(_, val, is_rel) in slots.iter().rev() {
                let raw = if is_rel {
                    let f_end_dist = self.buf.len() + 4;
                    (f_end_dist - val as usize) as u32
                } else {
                    val
                };
                self.prepend(&raw.to_le_bytes());
            }
            let table_end_dist = self.buf.len() + 4;
            let vrel = -((table_end_dist - vtable_end_dist) as i32);
            self.prepend(&vrel.to_le_bytes())
        }

        fn finish(mut self, root_end_dist: usize) -> Vec<u8> {
            self.prepend(b"TFL3");
            let total_end_dist = self.buf.len() + 4;
            let root_off = (total_end_dist - root_end_dist) as u32;
            self.prepend(&root_off.to_le_bytes());
            self.buf
        }
    }

    fn sample_tflite_fixture() -> Vec<u8> {
        let mut b = FbBuilder::new();

        // Buffers: [0]=empty weights skipped, [1]=large weights skipped, [2]=text metadata
        let buf0 = b.push_table(&[]);
        let big_weights = vec![0xAAu8; 4096];
        let bw_pos = b.push_bytes_vec(&big_weights);
        let buf1 = b.push_table(&[(0, bw_pos as u32, true)]);
        let meta_pos = b.push_bytes_vec(b"{\"author\":\"edge-ml\"}");
        let buf2 = b.push_table(&[(0, meta_pos as u32, true)]);
        let buffers_vec = b.push_rel_vec(&[buf0, buf1, buf2]);

        let meta_name = b.push_bytes_vec(b"model_card");
        let meta_tbl = b.push_table(&[(0, meta_name as u32, true), (1, 2, false)]);
        let metadata_vec = b.push_rel_vec(&[meta_tbl]);

        let op_tbl = b.push_table(&[(0, 3, false), (3, 3, false)]); // CONV_2D
        let ops_code_vec = b.push_rel_vec(&[op_tbl]);

        let t0_name = b.push_bytes_vec(b"serving_default_input:0");
        let t0_shape = b.push_u32_vec(&[1, 224, 224, 3]);
        let t0 = b.push_table(&[
            (0, t0_shape as u32, true),
            (1, 0, false),
            (2, 0, false),
            (3, t0_name as u32, true),
        ]);

        let t1_name = b.push_bytes_vec(b"conv1.weight");
        let t1_shape = b.push_u32_vec(&[32, 3, 3, 3]);
        let t1 = b.push_table(&[
            (0, t1_shape as u32, true),
            (1, 9, false), // INT8
            (2, 1, false),
            (3, t1_name as u32, true),
        ]);

        let tensors_vec = b.push_rel_vec(&[t0, t1]);
        let inputs_vec = b.push_u32_vec(&[0]);
        let outputs_vec = b.push_u32_vec(&[1]);
        let sg_op = b.push_table(&[(0, 0, false)]);
        let sg_ops_vec = b.push_rel_vec(&[sg_op]);
        let sg_name = b.push_bytes_vec(b"main_graph");
        let sg = b.push_table(&[
            (0, tensors_vec as u32, true),
            (1, inputs_vec as u32, true),
            (2, outputs_vec as u32, true),
            (3, sg_ops_vec as u32, true),
            (4, sg_name as u32, true),
        ]);
        let subgraphs_vec = b.push_rel_vec(&[sg]);

        let desc = b.push_bytes_vec(b"MobileNet quantized");
        let root = b.push_table(&[
            (0, 3, false),
            (1, ops_code_vec as u32, true),
            (2, subgraphs_vec as u32, true),
            (3, desc as u32, true),
            (4, buffers_vec as u32, true),
            (6, metadata_vec as u32, true),
        ]);
        b.finish(root)
    }

    #[test]
    fn extracts_tflite_metadata_ops_and_tensors() {
        let data = sample_tflite_fixture();
        let Outcome::Text(bytes) = Tflite.extract(&data, "mobilenet.tflite").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("tflite version: 3\n"), "{text}");
        assert!(
            text.contains("description: MobileNet quantized\n"),
            "{text}"
        );
        assert!(
            text.contains("metadata model_card: {\"author\":\"edge-ml\"}\n"),
            "{text}"
        );
        assert!(text.contains("subgraph: main_graph\n"), "{text}");
        assert!(text.contains("input: serving_default_input:0\n"), "{text}");
        assert!(text.contains("output: conv1.weight\n"), "{text}");
        assert!(
            text.contains("ops: CONV_2D=1 (total 1 operators)\n"),
            "{text}"
        );
        assert!(
            text.contains("tensor conv1.weight: dtype=INT8 shape=[32, 3, 3, 3]\n"),
            "{text}"
        );
    }

    #[test]
    fn reports_tflite_facts_for_filter() {
        let data = sample_tflite_fixture();
        let facts = Tflite.facts(&data, "mobilenet.tflite");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tflite.version" && f.value == "3")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tflite.op" && f.value == "CONV_2D")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.count" && f.value == "2")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.name" && f.value == "conv1.weight")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.dtype" && f.value == "INT8")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "tensor.shape" && f.value == "[32, 3, 3, 3]")
        );
    }

    #[test]
    fn extracts_quantization_and_signature_def() {
        let mut b = FbBuilder::new();
        let op_tbl = b.push_table(&[(3, 150, false)]); // GELU
        let ops_vec = b.push_rel_vec(&[op_tbl]);

        let mut scales = Vec::new();
        scales.extend_from_slice(&1u32.to_le_bytes());
        scales.extend_from_slice(&0.0078125f32.to_bits().to_le_bytes());
        let sc_pos = {
            b.align4();
            b.prepend(&scales)
        };
        let zp_pos = {
            let mut z = Vec::new();
            z.extend_from_slice(&1u32.to_le_bytes());
            z.extend_from_slice(&(-128i64).to_le_bytes());
            b.align4();
            b.prepend(&z)
        };
        let qtbl = b.push_table(&[(2, sc_pos as u32, true), (3, zp_pos as u32, true)]);

        let tname = b.push_bytes_vec(b"q_act");
        let tshape = b.push_u32_vec(&[1, 16]);
        let t0 = b.push_table(&[
            (0, tshape as u32, true),
            (1, 9, false),
            (3, tname as u32, true),
            (4, qtbl as u32, true),
        ]);
        let tvec = b.push_rel_vec(&[t0]);
        let sg_op = b.push_table(&[(0, 0, false)]);
        let sg_ops = b.push_rel_vec(&[sg_op]);
        let sg = b.push_table(&[(0, tvec as u32, true), (3, sg_ops as u32, true)]);
        let sgs = b.push_rel_vec(&[sg]);

        let tm_in_k = b.push_bytes_vec(b"tokens");
        let tm_in = b.push_table(&[(0, tm_in_k as u32, true), (1, 0, false)]);
        let tm_ins = b.push_rel_vec(&[tm_in]);
        let sig_key = b.push_bytes_vec(b"serving_default");
        let sig = b.push_table(&[(0, tm_ins as u32, true), (2, sig_key as u32, true)]);
        let sigs = b.push_rel_vec(&[sig]);

        let root = b.push_table(&[
            (0, 3, false),
            (1, ops_vec as u32, true),
            (2, sgs as u32, true),
            (7, sigs as u32, true),
        ]);
        let data = b.finish(root);

        let Outcome::Text(bytes) = Tflite.extract(&data, "q.tflite").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("ops: GELU=1 (total 1 operators)\n"), "{text}");
        assert!(
            text.contains("signature serving_default (subgraph 0): inputs=[tokens] outputs=[]\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "tensor q_act: dtype=INT8 shape=[1, 16] quant=(scale=0.0078125, zp=-128)\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn declines_non_tflite_and_fuzz() {
        for sample in [b"".as_slice(), b"TFL3", b"not-a-tflite-file"] {
            match Tflite.extract(sample, "bad.tflite") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
            assert!(Tflite.facts(sample, "bad.tflite").is_empty());
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("tflite", sample_tflite_fixture()), ("empty", vec![])],
            1000,
            "tflite",
            |d| {
                let _ = Tflite.extract(d, "fuzz.tflite");
                let _ = Tflite.facts(d, "fuzz.tflite");
            },
        );
    }
}
