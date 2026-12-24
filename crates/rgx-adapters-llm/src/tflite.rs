// SPDX-License-Identifier: AGPL-3.0-only

//! TensorFlow Lite (`.tflite`, FlatBuffers `"TFL3"`) metadata adapter.
//!
//! Reads the FlatBuffers vtable layout directly in `#![no_std]` + `alloc` with
//! zero external dependencies: extracts model version, description, text
//! metadata buffers, subgraph I/O, operator counts and tensor schemas while
//! skipping binary weight buffers in O(1).

use crate::pb::decode_utf8_cow;
use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_META: usize = 512;
const MAX_META_BYTES: usize = 64 * 1024;
const MAX_TENSORS: usize = 100_000;
const MAX_TENSOR_LINES: usize = 16_384;
const MAX_OPS: usize = 200_000;
const MAX_OUT: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    Extract,
    Facts,
}

#[derive(Default)]
enum InlineShape {
    #[default]
    Empty,
    Inline {
        buf: [i32; 8],
        len: u8,
    },
    Heap(Vec<i32>),
}

impl InlineShape {
    #[inline]
    fn push(&mut self, val: i32) {
        match self {
            Self::Empty => {
                let mut buf = [0i32; 8];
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
    fn as_slice(&self) -> &[i32] {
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
        let Some(model) = parse_tflite(data, ParseMode::Extract) else {
            decline!("not a TFLite TFL3 FlatBuffers file");
        };
        Ok(Outcome::Text(render_tflite(&model).into_bytes()))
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

    /// Filterable TFLite facts for `--filter`: version, operator names,
    /// tensor count, tensor names, shapes, and dtypes.
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(model) = parse_tflite(data, ParseMode::Facts) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(4 + model.op_counts.len() + model.tensors.len() * 3);
        let mut scratch = String::with_capacity(64);
        if let Some(v) = model.version {
            scratch.clear();
            push_u64(&mut scratch, v as u64);
            out.push(Field::new("tflite.version", &scratch));
        }
        for op in model.op_counts.keys() {
            out.push(Field::new("tflite.op", op));
        }
        if model.total_tensors > 0 || !model.tensors.is_empty() {
            scratch.clear();
            push_u64(&mut scratch, model.total_tensors as u64);
            out.push(Field::new("tensor.count", &scratch));
        }
        if let Some(ref topo) = model.topology {
            let layers = topo.critical_depth.saturating_add(1);
            scratch.clear();
            push_u64(&mut scratch, layers as u64);
            out.push(Field::new("tflite.depth", &scratch));
            scratch.clear();
            push_u64(&mut scratch, topo.components as u64);
            out.push(Field::new("tflite.components", &scratch));
            scratch.clear();
            push_u64(&mut scratch, topo.max_fanout as u64);
            out.push(Field::new("tflite.max_fanout", &scratch));
        }
        for t in &model.tensors {
            if !t.name.is_empty() {
                out.push(Field::new("tensor.name", &t.name));
            }
            scratch.clear();
            write_shape_text(&mut scratch, t.shape.as_slice());
            out.push(Field::new("tensor.shape", &scratch));
            out.push(Field::new("tensor.dtype", t.dtype));
        }
        out
    }
}

#[inline]
fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..)?
        .first_chunk::<2>()
        .copied()
        .map(u16::from_le_bytes)
}

#[inline]
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..)?
        .first_chunk::<4>()
        .copied()
        .map(u32::from_le_bytes)
}

#[inline]
fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    rd_u32(b, o).map(|v| v as i32)
}

#[inline]
fn rd_f32(b: &[u8], o: usize) -> Option<f32> {
    rd_u32(b, o).map(f32::from_bits)
}

#[inline]
fn rd_i64(b: &[u8], o: usize) -> Option<i64> {
    b.get(o..)?
        .first_chunk::<8>()
        .copied()
        .map(i64::from_le_bytes)
}

#[derive(Clone, Copy)]
struct Table<'a> {
    buf: &'a [u8],
    pos: usize,
    vtable_pos: usize,
    vtable_len: usize,
}

#[derive(Clone, Copy)]
struct TableVec<'a> {
    buf: &'a [u8],
    start: usize,
    count: usize,
}

impl<'a> TableVec<'a> {
    #[inline]
    fn empty(buf: &'a [u8]) -> Self {
        Self {
            buf,
            start: 0,
            count: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.count
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<Table<'a>> {
        if idx >= self.count {
            return None;
        }
        let epos = self.start.checked_add(idx.checked_mul(4)?)?;
        let rel = rd_u32(self.buf, epos)? as usize;
        let tpos = epos.checked_add(rel)?;
        if tpos >= self.buf.len() {
            return None;
        }
        Table::from_offset(self.buf, tpos)
    }

    #[inline]
    fn iter(&self) -> TableVecIter<'a> {
        TableVecIter { vec: *self, idx: 0 }
    }
}

struct TableVecIter<'a> {
    vec: TableVec<'a>,
    idx: usize,
}

impl<'a> Iterator for TableVecIter<'a> {
    type Item = Table<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.vec.count {
            let epos = self.vec.start.checked_add(self.idx * 4)?;
            self.idx += 1;
            let Some(rel) = rd_u32(self.vec.buf, epos) else {
                self.idx = self.vec.count;
                return None;
            };
            let Some(tpos) = epos
                .checked_add(rel as usize)
                .filter(|&p| p < self.vec.buf.len())
            else {
                self.idx = self.vec.count;
                return None;
            };
            if let Some(t) = Table::from_offset(self.vec.buf, tpos) {
                return Some(t);
            }
        }
        None
    }
}

impl<'a> Table<'a> {
    #[inline]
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

    #[inline]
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

    #[inline]
    fn get_u8(&self, slot: usize) -> Option<u8> {
        let p = self.field_pos(slot)?;
        self.buf.get(p).copied()
    }

    #[inline]
    fn get_i8(&self, slot: usize) -> Option<i8> {
        self.get_u8(slot).map(|v| v as i8)
    }

    #[inline]
    fn get_u32(&self, slot: usize) -> Option<u32> {
        let p = self.field_pos(slot)?;
        rd_u32(self.buf, p)
    }

    #[inline]
    fn get_i32(&self, slot: usize) -> Option<i32> {
        self.get_u32(slot).map(|v| v as i32)
    }

    #[inline]
    fn follow_rel(&self, field_pos: usize) -> Option<usize> {
        let rel = rd_u32(self.buf, field_pos)? as usize;
        let target = field_pos.checked_add(rel)?;
        if target >= self.buf.len() {
            return None;
        }
        Some(target)
    }

    #[inline]
    fn get_cow(&self, slot: usize) -> Option<Cow<'a, str>> {
        let fpos = self.field_pos(slot)?;
        let spos = self.follow_rel(fpos)?;
        let slen = rd_u32(self.buf, spos)? as usize;
        let start = spos.checked_add(4)?;
        let end = start.checked_add(slen)?;
        if end > self.buf.len() {
            return None;
        }
        Some(decode_utf8_cow(&self.buf[start..end]))
    }

    #[inline]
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

    #[inline]
    fn get_shape(&self, slot: usize, max_items: usize) -> InlineShape {
        let Some(fpos) = self.field_pos(slot) else {
            return InlineShape::Empty;
        };
        let Some(vpos) = self.follow_rel(fpos) else {
            return InlineShape::Empty;
        };
        let Some(len) = rd_u32(self.buf, vpos) else {
            return InlineShape::Empty;
        };
        let count = (len as usize).min(max_items);
        let Some(start) = vpos.checked_add(4) else {
            return InlineShape::Empty;
        };
        let mut out = InlineShape::Empty;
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

    #[inline]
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

    #[inline]
    fn get_table_vec(&self, slot: usize, max_items: usize) -> TableVec<'a> {
        let Some(fpos) = self.field_pos(slot) else {
            return TableVec::empty(self.buf);
        };
        let Some(vpos) = self.follow_rel(fpos) else {
            return TableVec::empty(self.buf);
        };
        let Some(len) = rd_u32(self.buf, vpos) else {
            return TableVec::empty(self.buf);
        };
        let Some(start) = vpos.checked_add(4) else {
            return TableVec::empty(self.buf);
        };
        TableVec {
            buf: self.buf,
            start,
            count: (len as usize).min(max_items),
        }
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

struct TensorInfo<'a> {
    name: Cow<'a, str>,
    dtype: &'static str,
    shape: InlineShape,
    quant: Option<(Option<f32>, Option<i64>)>,
}

struct SignatureSummary<'a> {
    key: Cow<'a, str>,
    subgraph_index: u32,
    inputs: Vec<Cow<'a, str>>,
    outputs: Vec<Cow<'a, str>>,
}

struct SubgraphSummary<'a> {
    name: Cow<'a, str>,
    inputs: Vec<Cow<'a, str>>,
    outputs: Vec<Cow<'a, str>>,
}

struct TfliteModel<'a> {
    version: Option<u32>,
    description: Cow<'a, str>,
    opcode_count: usize,
    op_counts: BTreeMap<Cow<'a, str>, usize>,
    total_ops: usize,
    subgraphs: Vec<SubgraphSummary<'a>>,
    signatures: Vec<SignatureSummary<'a>>,
    tensors: Vec<TensorInfo<'a>>,
    total_tensors: usize,
    metadata: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    topology: Option<rgx_core::bpath_prim::DagTopology>,
}

#[inline]
fn cap_cow<'a>(s: Cow<'a, str>) -> Cow<'a, str> {
    if s.len() <= 4096 {
        return s;
    }
    match s {
        Cow::Borrowed(b) => Cow::Borrowed(&b[..b.floor_char_boundary(4096)]),
        Cow::Owned(mut o) => {
            o.truncate(o.floor_char_boundary(4096));
            Cow::Owned(o)
        }
    }
}

#[inline]
fn inc_op_count<'a>(counts: &mut BTreeMap<Cow<'a, str>, usize>, op: Cow<'a, str>, add: usize) {
    if let Some(c) = counts.get_mut(op.as_ref()) {
        *c += add;
    } else {
        counts.insert(op, add);
    }
}

fn resolve_opcode<'a>(op_tbl: &Table<'a>) -> Cow<'a, str> {
    let builtin_code = op_tbl
        .get_i32(3)
        .unwrap_or_else(|| op_tbl.get_u8(0).map(i32::from).unwrap_or(0));
    if builtin_code == 32
        && let Some(custom) = op_tbl.get_cow(1)
        && !custom.is_empty()
    {
        return Cow::Owned(format!("CUSTOM:{custom}"));
    }
    let name = builtin_op_name(builtin_code);
    if name == "BUILTIN_OP" {
        Cow::Owned(format!("OP_{builtin_code}"))
    } else {
        Cow::Borrowed(name)
    }
}

fn parse_tflite(data: &[u8], mode: ParseMode) -> Option<TfliteModel<'_>> {
    if data.len() < 12 || &data[4..8] != b"TFL3" {
        return None;
    }
    let root_off = rd_u32(data, 0)? as usize;
    let root = Table::from_offset(data, root_off)?;

    let version = root.get_u32(0);
    let description = if mode == ParseMode::Extract {
        root.get_cow(3).unwrap_or(Cow::Borrowed(""))
    } else {
        Cow::Borrowed("")
    };

    let opcode_tables = root.get_table_vec(1, 4096);
    let mut opcodes = Vec::with_capacity(opcode_tables.len());
    for tbl in opcode_tables.iter() {
        opcodes.push(resolve_opcode(&tbl));
    }
    let opcode_count = opcodes.len();

    let mut metadata = Vec::new();
    if mode == ParseMode::Extract {
        let meta_tables = root.get_table_vec(6, MAX_META);
        if !meta_tables.is_empty() {
            let buffer_tables = root.get_table_vec(4, MAX_TENSORS);
            for m in meta_tables.iter() {
                let Some(name) = m.get_cow(0) else {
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
                        metadata.push((name, Cow::Borrowed(cleaned)));
                    }
                }
            }
        }
    }

    let sg_tables = root.get_table_vec(2, 256);
    let mut subgraphs = if mode == ParseMode::Extract {
        Vec::with_capacity(sg_tables.len())
    } else {
        Vec::new()
    };
    let mut tensors = Vec::new();
    let mut total_tensors = 0usize;
    let mut opcode_hits = vec![0usize; opcode_count];
    let mut extra_op_hits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut total_ops = 0usize;
    let mut stored_bytes = 0usize;
    let max_stored = MAX_OUT * 2;
    const MAX_DAG_OPS: usize = 65_536;
    let mut dag_ops = 0usize;
    let mut dag_edges: Vec<(u32, u32)> = Vec::new();

    for (sg_idx, sg) in sg_tables.iter().enumerate() {
        let t_rem = MAX_TENSORS.saturating_sub(total_tensors);
        let t_tables = sg.get_table_vec(0, t_rem);
        let sg_tensor_cap = t_tables.len().min(MAX_TENSORS);
        let mut sg_producers = vec![u32::MAX; sg_tensor_cap];
        let mut t_iter = t_tables.iter();
        while total_tensors < MAX_TENSORS
            && tensors.len() < MAX_TENSOR_LINES
            && stored_bytes < max_stored
        {
            let Some(tt) = t_iter.next() else {
                break;
            };
            let name = cap_cow(tt.get_cow(3).unwrap_or(Cow::Borrowed("")));
            let dtype = tensor_type_name(tt.get_i8(1).unwrap_or(0));
            let shape = tt.get_shape(0, 32);
            let mut quant = None;
            if mode == ParseMode::Extract
                && let Some(qfpos) = tt.field_pos(4)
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
            stored_bytes += name.len();
            tensors.push(TensorInfo {
                name,
                dtype,
                shape,
                quant,
            });
            total_tensors = total_tensors.saturating_add(1);
        }
        // Count any remaining tensors without decoding names/shapes/quant.
        for _ in t_iter {
            if total_tensors >= MAX_TENSORS {
                break;
            }
            total_tensors = total_tensors.saturating_add(1);
        }

        let op_rem = MAX_OPS.saturating_sub(total_ops);
        let op_tables = sg.get_table_vec(3, op_rem);
        for op in op_tables.iter() {
            if total_ops >= MAX_OPS {
                break;
            }
            let op_idx = op.get_u32(0).unwrap_or(0) as usize;
            if let Some(hit) = opcode_hits.get_mut(op_idx) {
                *hit += 1;
            } else {
                *extra_op_hits.entry(op_idx).or_insert(0) += 1;
            }
            if dag_ops < MAX_DAG_OPS && !sg_producers.is_empty() {
                let cur_id = dag_ops as u32;
                dag_ops += 1;
                for t_in in op.get_i32_vec(1, 32) {
                    if t_in >= 0
                        && let Some(&prod) = sg_producers.get(t_in as usize)
                        && prod != u32::MAX
                        && prod != cur_id
                        && dag_edges.len() < 262_144
                    {
                        dag_edges.push((prod, cur_id));
                    }
                }
                for t_out in op.get_i32_vec(2, 16) {
                    if t_out >= 0
                        && let Some(slot) = sg_producers.get_mut(t_out as usize)
                    {
                        *slot = cur_id;
                    }
                }
            }
            total_ops = total_ops.saturating_add(1);
        }

        if mode == ParseMode::Extract {
            let sg_name = match sg.get_cow(4) {
                Some(s) if !s.is_empty() => cap_cow(s),
                _ => Cow::Owned(format!("subgraph_{sg_idx}")),
            };
            let resolve_io = |slot: usize| -> Vec<Cow<'_, str>> {
                let idxs = sg.get_i32_vec(slot, 4096);
                let mut names = Vec::with_capacity(idxs.len());
                for idx in idxs {
                    if let Ok(i) = usize::try_from(idx)
                        && let Some(tt) = t_tables.get(i)
                        && let Some(tname) = tt.get_cow(3)
                        && !tname.is_empty()
                    {
                        names.push(cap_cow(tname));
                    }
                }
                names
            };
            subgraphs.push(SubgraphSummary {
                name: sg_name,
                inputs: resolve_io(1),
                outputs: resolve_io(2),
            });
        }
    }

    let mut op_counts: BTreeMap<Cow<'_, str>, usize> = BTreeMap::new();
    for (name, hit) in opcodes.into_iter().zip(opcode_hits) {
        if hit > 0 {
            inc_op_count(&mut op_counts, name, hit);
        }
    }
    for (op_idx, hit) in extra_op_hits {
        inc_op_count(&mut op_counts, Cow::Owned(format!("OP_{op_idx}")), hit);
    }

    let mut signatures = Vec::new();
    if mode == ParseMode::Extract {
        for sig in root.get_table_vec(7, 256).iter() {
            if stored_bytes >= max_stored {
                break;
            }
            let key = cap_cow(sig.get_cow(2).unwrap_or(Cow::Borrowed("serving_default")));
            let subgraph_index = sig.get_u32(4).unwrap_or(0);
            let inputs: Vec<Cow<'_, str>> = sig
                .get_table_vec(0, 512)
                .iter()
                .filter_map(|tm| tm.get_cow(0).map(cap_cow))
                .collect();
            let outputs: Vec<Cow<'_, str>> = sig
                .get_table_vec(1, 512)
                .iter()
                .filter_map(|tm| tm.get_cow(0).map(cap_cow))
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
    }

    let topology =
        (dag_ops > 0).then(|| rgx_core::bpath_prim::analyze_directed_graph(dag_ops, &dag_edges, 3));

    Some(TfliteModel {
        version,
        description,
        opcode_count,
        op_counts,
        total_ops,
        subgraphs,
        signatures,
        tensors,
        total_tensors,
        metadata,
        topology,
    })
}

fn write_shape_text(out: &mut String, shape: &[i32]) {
    out.push('[');
    for (i, &d) in shape.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_i64(out, d as i64);
    }
    out.push(']');
}

fn write_trimmed_one_line(out: &mut String, s: &str) {
    let mut first = true;
    for line in s.lines() {
        if !first {
            out.push(' ');
        }
        out.push_str(line.trim());
        first = false;
    }
}

fn render_tflite(m: &TfliteModel<'_>) -> String {
    let est = (m.tensors.len() * 48 + 512).min(MAX_OUT);
    let mut out = String::with_capacity(est);
    if let Some(v) = m.version {
        out.push_str("tflite version: ");
        push_u64(&mut out, v as u64);
        out.push('\n');
    }
    if !m.description.is_empty() {
        out.push_str("description: ");
        out.push_str(m.description.trim());
        out.push('\n');
    }
    if m.opcode_count > 0 {
        out.push_str("opcodes: ");
        push_u64(&mut out, m.opcode_count as u64);
        out.push('\n');
    }
    for (k, v) in &m.metadata {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("metadata ");
        out.push_str(k);
        out.push_str(": ");
        write_trimmed_one_line(&mut out, v);
        out.push('\n');
    }
    for sg in &m.subgraphs {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("subgraph: ");
        out.push_str(&sg.name);
        out.push('\n');
        for tname in &sg.inputs {
            out.push_str("input: ");
            out.push_str(tname);
            out.push('\n');
        }
        for tname in &sg.outputs {
            out.push_str("output: ");
            out.push_str(tname);
            out.push('\n');
        }
    }
    for sig in &m.signatures {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("signature ");
        out.push_str(&sig.key);
        out.push_str(" (subgraph ");
        push_u64(&mut out, sig.subgraph_index as u64);
        out.push_str("): inputs=[");
        for (i, s) in sig.inputs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(s);
        }
        out.push_str("] outputs=[");
        for (i, s) in sig.outputs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(s);
        }
        out.push_str("]\n");
    }
    if m.total_ops > 0 && out.len() < MAX_OUT {
        out.push_str("ops:");
        for (op, &count) in &m.op_counts {
            out.push(' ');
            out.push_str(op);
            out.push('=');
            push_u64(&mut out, count as u64);
        }
        out.push_str(" (total ");
        push_u64(&mut out, m.total_ops as u64);
        out.push_str(" operators)\n");
    }
    if let Some(ref topo) = m.topology
        && out.len() < MAX_OUT
    {
        out.push_str("topology: depth=");
        push_u64(&mut out, topo.critical_depth.saturating_add(1) as u64);
        out.push_str(" components=");
        push_u64(&mut out, topo.components as u64);
        out.push_str(" max_fanout=");
        push_u64(&mut out, topo.max_fanout as u64);
        out.push_str(" roots=");
        push_u64(&mut out, topo.roots as u64);
        out.push_str(" sinks=");
        push_u64(&mut out, topo.sinks as u64);
        out.push('\n');
    }
    let limit = m.tensors.len().min(MAX_TENSOR_LINES);
    for t in m.tensors.iter().take(limit) {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("tensor ");
        out.push_str(&t.name);
        out.push_str(": dtype=");
        out.push_str(t.dtype);
        out.push_str(" shape=");
        write_shape_text(&mut out, t.shape.as_slice());
        if let Some((sc, zp)) = t.quant {
            out.push_str(" quant=(");
            if let Some(s) = sc {
                let _ = write!(out, "scale={s}");
            }
            if let Some(z) = zp {
                if sc.is_some() {
                    out.push_str(", ");
                }
                out.push_str("zp=");
                push_i64(&mut out, z);
            }
            out.push(')');
        }
        out.push('\n');
    }
    if m.total_tensors > limit && out.len() < MAX_OUT {
        out.push_str("... (");
        push_u64(&mut out, (m.total_tensors - limit) as u64);
        out.push_str(" more tensors omitted)\n");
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
