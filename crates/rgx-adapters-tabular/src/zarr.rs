// SPDX-License-Identifier: AGPL-3.0-only

//! Zarr v2 (`.zarray`, `.zmetadata`) and v3 (`zarr.json`) directory-store array adapter.
//! Preserves the raw JSON manifest in output and decodes sibling chunk files across
//! regular and `zarr-extensions` rectilinear grids, supporting `zlib`, `gzip`, `zstd`, `bzip2`,
//! `blosc`, `delta`, `transpose`, and v3 `sharding_indexed`/`sharding` codec pipelines.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::path::Path;

use rgx_core::tanukijson::{Arena, Value, parse as parse_json};
use rgx_core::{Adapter, Field, Outcome, Result, bail, decline};

/// Maximum chunks read for a single array.
const MAX_CHUNKS: usize = 65_536;

/// Ceiling on the values rendered for one array.
const MAX_VALUES: usize = 4_000_000;

/// Ceiling on the bytes one chunk may expand to.
const MAX_CHUNK_BYTES: u64 = 64 << 20;

/// Ceiling on the rendered output.
const MAX_OUT: usize = 64 << 20;

/// SIMD pre-filter: every Zarr v2/v3 manifest or consolidated metadata JSON
/// contains `"zarr_format"` or `"zarr_consolidated_format"`. Scanning raw bytes
/// lets non-Zarr `.json` files decline in nanoseconds without allocating a DOM.
#[inline]
fn looks_like_zarr_json(data: &[u8]) -> bool {
    rgx_core::memchr::memmem::find(data, b"zarr_format").is_some()
        || rgx_core::memchr::memmem::find(data, b"zarr_consolidated_format").is_some()
}

pub struct Zarr;

impl Adapter for Zarr {
    fn name(&self) -> &'static str {
        "zarr"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["zarray", "zmetadata", "json"]
    }

    fn has_head_filter(&self) -> bool {
        true
    }

    fn claims_head(&self, path: &str, head: &[u8]) -> bool {
        let is_json = path
            .rsplit('.')
            .next()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if !is_json {
            return true;
        }
        let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
        base.eq_ignore_ascii_case("zarr.json") || looks_like_zarr_json(head)
    }

    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome> {
        Ok(Outcome::Text(render(data, path)?))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let out = render(data, path)?;
        let s = core::str::from_utf8(&out).unwrap_or("");
        crate::emit_text_chunks(s, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        if !looks_like_zarr_json(data) {
            return Vec::new();
        }
        let Ok(text) = rgx_core::tanukijson::validate_utf8_str(data) else {
            return Vec::new();
        };
        let Ok(arena) = parse_json(text) else {
            return Vec::new();
        };
        let root = arena.root();
        if root.get(&arena, "zarr_consolidated_format").is_some() {
            return group_facts(&arena, &root);
        }
        let Ok(m) = Manifest::from_json(&arena, &root) else {
            return Vec::new();
        };
        vec![
            Field::new("zarr.shape", &m.shape_text()),
            Field::new("zarr.chunks", &m.chunks_text()),
            Field::new("zarr.dtype", &m.dtype_text()),
            Field::new("zarr.compressor", &m.codec_text()),
            Field::new("zarr.order", &m.order.to_string()),
        ]
    }
}

/// Parsed Zarr v2/v3 array manifest.
struct Manifest {
    shape: Vec<u64>,
    grid: Grid,
    dtype: Dtype,
    plan: Plan,
    fill: String,
    order: char,
    prefix: String,
    sep: char,
    delta: Option<Dtype>,
}

#[derive(Clone)]
enum Grid {
    Regular(Vec<u64>),
    Rectilinear {
        edges: Vec<Vec<u64>>,
        starts: Vec<Vec<u64>>,
        counts: Vec<u64>,
    },
}

impl Grid {
    fn chunk_shape(&self, indices: &[u64]) -> Vec<u64> {
        match self {
            Grid::Regular(shape) => shape.clone(),
            Grid::Rectilinear { edges, .. } => edges
                .iter()
                .enumerate()
                .map(|(k, axis)| axis[indices[k] as usize])
                .collect(),
        }
    }

    fn origin(&self, indices: &[u64]) -> Vec<u64> {
        match self {
            Grid::Regular(shape) => indices
                .iter()
                .zip(shape.iter())
                .map(|(i, c)| i * c)
                .collect(),
            Grid::Rectilinear { starts, .. } => starts
                .iter()
                .enumerate()
                .map(|(k, axis)| axis[indices[k] as usize])
                .collect(),
        }
    }

    fn max_chunk_len(&self) -> usize {
        match self {
            Grid::Regular(shape) => shape.iter().map(|c| *c as usize).product(),
            Grid::Rectilinear { edges, .. } => edges
                .iter()
                .map(|axis| axis.iter().copied().max().unwrap_or(0) as usize)
                .product(),
        }
    }

    fn text(&self) -> String {
        match self {
            Grid::Regular(shape) => bracket(shape),
            Grid::Rectilinear { edges, .. } => {
                let mut out = String::from("[");
                for (k, axis) in edges.iter().enumerate() {
                    if k > 0 {
                        out.push_str(", ");
                    }
                    out.push('[');
                    for (i, e) in axis.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        let _ = write!(out, "{e}");
                    }
                    out.push(']');
                }
                out.push(']');
                out
            }
        }
    }
}

enum Plan {
    V2 {
        codec: Codec,
    },
    V3 {
        steps: Vec<Step>,
        /// Axis permutation from `transpose` (`stored[i] = chunk[transpose[i]]`).
        transpose: Option<Vec<usize>>,
    },
}

enum Step {
    Bytes,
    Zstd,
    Gzip,
    Blosc,
    Sharding(Sharding),
}

impl Step {
    fn name(&self) -> &'static str {
        match self {
            Step::Bytes => "bytes",
            Step::Zstd => "zstd",
            Step::Gzip => "gzip",
            Step::Blosc => "blosc",
            Step::Sharding(_) => "sharding_indexed",
        }
    }
}

struct Sharding {
    chunk_shape: Vec<u64>,
    steps: Vec<Step>,
    index_at_start: bool,
    crc32c: bool,
}

struct Decoded {
    bytes: Vec<u8>,
    /// Missing inner shard regions filled with the array's fill value.
    empty: Vec<Region>,
}

struct Region {
    origin: Vec<u64>,
    shape: Vec<u64>,
}

impl Region {
    fn holds(&self, coords: &[usize]) -> bool {
        coords.iter().enumerate().all(|(k, c)| {
            let start = self.origin[k] as usize;
            *c >= start && *c < start + self.shape[k] as usize
        })
    }
}

impl Manifest {
    /// Parse a Zarr v2 or v3 array manifest from JSON.
    fn from_json(arena: &Arena, root: &Value) -> Result<Manifest> {
        match root.get(arena, "zarr_format").and_then(|v| v.as_i64()) {
            Some(2) => Manifest::parse_v2(arena, root),
            Some(3) => Manifest::parse_v3(arena, root),
            Some(other) => bail!("zarr: zarr_format {other} is not a layout this adapter reads"),
            None => decline!("zarr: the manifest has no zarr_format"),
        }
    }

    fn parse_v2(arena: &Arena, root: &Value) -> Result<Manifest> {
        let shape = numbers(arena, root, "shape")?;
        let chunks = numbers(arena, root, "chunks")?;
        if shape.is_empty() || shape.len() != chunks.len() {
            bail!(
                "zarr: the shape has {} dimensions and the chunk shape has {}",
                shape.len(),
                chunks.len()
            );
        }
        if chunks.contains(&0) {
            bail!("zarr: a chunk dimension of zero would make the grid empty");
        }

        let dtype = Dtype::parse(dtype_text(arena, root)?)?;
        let codec = Codec::parse(arena, root)?;
        let order = match root.get(arena, "order").and_then(|v| v.as_str(arena)) {
            None | Some("C") => 'C',
            Some("F") => 'F',
            Some(other) => bail!("zarr: the order {other:?} is neither C nor F"),
        };
        let sep = match root
            .get(arena, "dimension_separator")
            .and_then(|v| v.as_str(arena))
        {
            None | Some(".") => '.',
            Some("/") => '/',
            Some(other) => bail!("zarr: the dimension separator {other:?} is neither . nor /"),
        };

        let fill = fill_text(arena, root, &dtype)?;

        // Only `delta` is supported in v2 `filters`; other filters are refused.
        let delta = match root.get(arena, "filters") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let list = v
                    .as_array(arena)
                    .ok_or_else(|| rgx_core::Error::msg("zarr: the filters are not a list"))?;
                let mut delta = None;
                for f in list {
                    let id = f
                        .get(arena, "id")
                        .and_then(|v| v.as_str(arena))
                        .unwrap_or("");
                    match id {
                        "delta" => {
                            let acc = Dtype::parse(
                                f.get(arena, "dtype")
                                    .and_then(|v| v.as_str(arena))
                                    .unwrap_or(""),
                            )?;
                            if !acc.is_integer() {
                                bail!(
                                    "zarr: the delta filter accumulates in {acc}, which is not an integer type"
                                );
                            }
                            if acc.itemsize() != dtype.itemsize() {
                                bail!(
                                    "zarr: the delta filter element size {} does not match array element size {}",
                                    acc.itemsize(),
                                    dtype.itemsize()
                                );
                            }
                            if let Some(ast) = f.get(arena, "astype").and_then(|v| v.as_str(arena))
                                && ast != dtype_text(arena, root)?
                            {
                                bail!(
                                    "zarr: the delta filter casts to {ast:?}, which is not the array's own type"
                                );
                            }
                            delta = Some(acc);
                        }
                        other => bail!("zarr: the {other:?} filter is not decoded here"),
                    }
                }
                delta
            }
        };

        Ok(Manifest {
            shape,
            grid: Grid::Regular(chunks),
            dtype,
            plan: Plan::V2 { codec },
            fill,
            order,
            prefix: String::new(),
            sep,
            delta,
        })
    }

    /// Parse a Zarr v3 `zarr.json` array manifest.
    fn parse_v3(arena: &Arena, root: &Value) -> Result<Manifest> {
        let shape = numbers(arena, root, "shape")?;

        let grid = root
            .get(arena, "chunk_grid")
            .ok_or_else(|| rgx_core::Error::msg("zarr: the v3 manifest has no chunk grid"))?;
        let grid_name = grid
            .get(arena, "name")
            .and_then(|v| v.as_str(arena))
            .unwrap_or("");
        let grid_config = grid
            .get(arena, "configuration")
            .ok_or_else(|| rgx_core::Error::msg("zarr: the chunk grid has no configuration"))?;
        let grid = match grid_name {
            "regular" => {
                let chunks = numbers(arena, &grid_config, "chunk_shape")?;
                if shape.is_empty() || shape.len() != chunks.len() {
                    bail!(
                        "zarr: the shape has {} dimensions and the chunk shape has {}",
                        shape.len(),
                        chunks.len()
                    );
                }
                if chunks.contains(&0) {
                    bail!("zarr: a chunk dimension of zero would make the grid empty");
                }
                Grid::Regular(chunks)
            }
            "rectilinear" => rectilinear_grid(arena, &grid_config, &shape)?,
            other => bail!("zarr: the {other:?} chunk grid is not read here"),
        };

        let list = root
            .get(arena, "codecs")
            .and_then(|v| v.as_array(arena))
            .ok_or_else(|| rgx_core::Error::msg("zarr: the v3 manifest has no codecs"))?;
        let mut steps: Vec<Step> = Vec::new();
        let mut big = false;
        let mut seen_bytes = false;
        let mut seen_sharding = false;
        let mut seen_compression = false;
        let mut transpose: Option<Vec<usize>> = None;
        for step in list {
            let name = step
                .get(arena, "name")
                .and_then(|v| v.as_str(arena))
                .unwrap_or("");
            match name {
                "bytes" => {
                    if seen_sharding {
                        bail!(
                            "zarr: the bytes codec comes after the sharding codec, which is a pipeline zarr-python refuses"
                        );
                    }
                    big = parse_endian(arena, step)?;
                    seen_bytes = true;
                    steps.push(Step::Bytes);
                }
                "transpose" => {
                    // Array-to-array `transpose` must precede the array-to-bytes `bytes` step.
                    if seen_bytes {
                        bail!(
                            "zarr: the transpose codec comes after the bytes codec, which is a pipeline zarr-python refuses"
                        );
                    }
                    if seen_sharding {
                        bail!(
                            "zarr: the transpose codec comes after the sharding codec, which is a pipeline zarr-python refuses"
                        );
                    }
                    let order = transpose_order(arena, step, shape.len())?;
                    transpose = Some(match transpose {
                        None => order,
                        Some(prev) => compose_order(&prev, &order),
                    });
                }
                "zstd" | "gzip" | "blosc" => {
                    seen_compression = true;
                    steps.push(match name {
                        "zstd" => Step::Zstd,
                        "gzip" => Step::Gzip,
                        _ => Step::Blosc,
                    });
                }
                // `sharding_indexed` (or pre-3.4 alias `sharding`) is the array-to-bytes step.
                "sharding_indexed" | "sharding" => {
                    if seen_bytes {
                        bail!(
                            "zarr: the sharding codec comes after the bytes codec, which is a pipeline zarr-python refuses"
                        );
                    }
                    if seen_compression {
                        bail!(
                            "zarr: the sharding codec comes after a compression, which is a pipeline zarr-python refuses"
                        );
                    }
                    if seen_sharding {
                        bail!(
                            "zarr: the sharding codec comes twice, which is a pipeline zarr-python refuses"
                        );
                    }
                    if transpose.is_some() {
                        bail!("zarr: the transpose codec with the sharding codec is not read here");
                    }
                    let (sharding, endian) = parse_sharding(arena, step)?;
                    big = endian;
                    seen_sharding = true;
                    steps.push(Step::Sharding(sharding));
                }
                other => bail!("zarr: the {other:?} codec is not decoded here"),
            }
        }
        if !seen_bytes && !seen_sharding {
            bail!("zarr: the v3 manifest has no bytes codec, so the byte order is not established");
        }

        let key = root.get(arena, "chunk_key_encoding");
        let key_name = key
            .and_then(|k| k.get(arena, "name"))
            .and_then(|v| v.as_str(arena))
            .unwrap_or("");
        if key_name != "default" {
            bail!("zarr: the {key_name:?} chunk key encoding is not read here");
        }
        let key_config = key.and_then(|k| k.get(arena, "configuration"));
        let separator = key_config
            .and_then(|c| c.get(arena, "separator"))
            .and_then(|v| v.as_str(arena))
            .unwrap_or("/");
        let dimension_separator = key_config
            .and_then(|c| c.get(arena, "dimension_separator"))
            .and_then(|v| v.as_str(arena))
            .unwrap_or("/");
        if dimension_separator.len() != 1 {
            bail!("zarr: the dimension separator is not one character");
        }
        let prefix = format!("c{separator}");

        let dtype = Dtype::parse_v3(
            root.get(arena, "data_type")
                .and_then(|v| v.as_str(arena))
                .unwrap_or(""),
            big,
        )?;
        let fill = fill_text(arena, root, &dtype)?;

        Ok(Manifest {
            shape,
            grid,
            dtype,
            plan: Plan::V3 { steps, transpose },
            fill,
            order: 'C',
            prefix,
            sep: dimension_separator.chars().next().unwrap_or('/'),
            delta: None,
        })
    }

    fn shape_text(&self) -> String {
        bracket(&self.shape)
    }

    fn chunks_text(&self) -> String {
        self.grid.text()
    }

    fn dtype_text(&self) -> String {
        self.dtype.to_string()
    }

    fn codec_text(&self) -> String {
        match &self.plan {
            Plan::V2 { codec } => codec.to_string(),
            Plan::V3 { steps, transpose } => {
                let mut names: Vec<&str> = Vec::new();
                if transpose.is_some() {
                    names.push("transpose");
                }
                names.extend(
                    steps
                        .iter()
                        .filter(|s| !matches!(s, Step::Bytes))
                        .map(|s| s.name()),
                );
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join("+")
                }
            }
        }
    }

    fn grid(&self) -> Vec<u64> {
        match &self.grid {
            Grid::Regular(shape) => self
                .shape
                .iter()
                .zip(shape.iter())
                .map(|(s, c)| s.div_ceil(*c))
                .collect(),
            Grid::Rectilinear { counts, .. } => counts.clone(),
        }
    }

    fn chunk_name(&self, indices: &[u64]) -> String {
        let mut name = self.prefix.clone();
        for (i, n) in indices.iter().enumerate() {
            if i > 0 {
                name.push(self.sep);
            }
            let _ = write!(name, "{n}");
        }
        name
    }

    fn itemsize(&self) -> usize {
        self.dtype.itemsize()
    }

    fn coords_into(&self, linear: usize, shape: &[u64], coords: &mut [usize]) {
        let mut rest = linear;
        for (k, c) in shape.iter().enumerate().rev() {
            let c = *c as usize;
            coords[k] = rest % c;
            rest /= c;
        }
    }

    /// Element index inside chunk buffer (C-order or F-order strides).
    fn offset(&self, coords: &[usize], linear: usize, shape: &[u64]) -> usize {
        if self.order == 'C' {
            return linear;
        }
        let mut offset = 0usize;
        let mut stride = 1usize;
        for (k, c) in coords.iter().enumerate() {
            offset += c * stride;
            stride *= shape[k] as usize;
        }
        offset
    }

    fn inside(&self, coords: &[usize], indices: &[u64]) -> bool {
        let origin = self.grid.origin(indices);
        coords.iter().enumerate().all(|(k, c)| {
            let global = origin[k] as usize + c;
            global < self.shape[k] as usize
        })
    }

    /// Read and format all chunks of the array under `dir`.
    fn write_chunks(&self, dir: &Path, label: &str, out: &mut String) -> Result<()> {
        let grid = self.grid();
        let total: u64 = grid
            .iter()
            .try_fold(1u64, |acc, &d| acc.checked_mul(d))
            .ok_or_else(|| rgx_core::Error::msg("zarr: grid dimensions overflow"))?;
        if total > MAX_CHUNKS as u64 {
            bail!("zarr: the array has {total} chunks, over the {MAX_CHUNKS} ceiling");
        }
        if self.grid.max_chunk_len().saturating_mul(total as usize) > MAX_VALUES {
            bail!("zarr: the array holds more than the {MAX_VALUES} values this adapter renders");
        }

        let mut stack_idx = [0u64; 32];
        let mut heap_idx;
        let indices: &mut [u64] = if grid.len() <= stack_idx.len() {
            &mut stack_idx[..grid.len()]
        } else {
            heap_idx = vec![0u64; grid.len()];
            heap_idx.as_mut_slice()
        };
        for _ in 0..total {
            let name = self.chunk_name(indices);
            match std::fs::read(dir.join(&name)) {
                Ok(raw) if raw.is_empty() => {
                    let count = checked_chunk_count(&self.grid.chunk_shape(indices))?;
                    write_absent_chunk(out, label, &name, &self.fill, count);
                }
                Ok(raw) => {
                    let values = self.chunk_values(&raw, indices)?;
                    let _ = write!(out, "chunk {label}{name}:");
                    for v in &values {
                        let _ = write!(out, " {v}");
                    }
                    out.push('\n');
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let count = checked_chunk_count(&self.grid.chunk_shape(indices))?;
                    write_absent_chunk(out, label, &name, &self.fill, count);
                }
                Err(e) => bail!("zarr: cannot read the chunk {name}: {e}"),
            }
            if out.len() > MAX_OUT {
                bail!("zarr: the rendered array is over the {MAX_OUT} byte ceiling");
            }
            let mut k = indices.len();
            loop {
                if k == 0 {
                    break;
                }
                k -= 1;
                indices[k] += 1;
                if indices[k] < grid[k] {
                    break;
                }
                indices[k] = 0;
            }
        }
        Ok(())
    }

    fn chunk_values(&self, raw: &[u8], indices: &[u64]) -> Result<Vec<String>> {
        let shape = self.grid.chunk_shape(indices);
        let count = checked_chunk_count(&shape)?;
        if raw.is_empty() {
            return Ok(vec![self.fill.clone(); count]);
        }
        let v3_buf: Vec<u8>;
        let (bytes, empty) = match &self.plan {
            Plan::V2 { codec } => (alloc::borrow::Cow::Owned(codec.decode(raw)?), Vec::new()),
            Plan::V3 { steps, transpose } => {
                let decoded = self.decode_pipeline(raw, steps, &shape)?;
                v3_buf = decoded.bytes;
                let bytes = self.untranspose(&v3_buf, transpose.as_deref(), &shape)?;
                (bytes, decoded.empty)
            }
        };
        let want = count
            .checked_mul(self.itemsize())
            .ok_or_else(|| rgx_core::Error::msg("zarr: chunk byte count overflow"))?;
        if bytes.len() < want {
            bail!(
                "zarr: the chunk holds {} bytes, short of the {want} its shape asks for",
                bytes.len()
            );
        }
        let bytes = self.unfilter(&bytes, count, shape.last().copied().unwrap_or(1))?;
        let mut out = Vec::with_capacity(count);
        let mut stack_coords = [0usize; 32];
        let mut heap_coords;
        let coords: &mut [usize] = if shape.len() <= stack_coords.len() {
            &mut stack_coords[..shape.len()]
        } else {
            heap_coords = vec![0usize; shape.len()];
            heap_coords.as_mut_slice()
        };
        let itemsize = self.itemsize();
        for linear in 0..count {
            self.coords_into(linear, &shape, coords);
            if !self.inside(coords, indices) || empty.iter().any(|r| r.holds(coords)) {
                out.push(self.fill.clone());
                continue;
            }
            let at = self
                .offset(coords, linear, &shape)
                .checked_mul(itemsize)
                .ok_or_else(|| rgx_core::Error::msg("zarr: element offset overflow"))?;
            out.push(self.dtype.value(&bytes, at)?);
        }
        Ok(out)
    }

    /// Undo v3 codec steps from outer bytes inward.
    fn decode_pipeline(&self, raw: &[u8], steps: &[Step], shape: &[u64]) -> Result<Decoded> {
        let mut bytes = raw.to_vec();
        let mut empty = Vec::new();
        for step in steps.iter().rev() {
            bytes = match step {
                Step::Bytes => bytes,
                Step::Zstd => {
                    rgx_core::compress::zstd::ZstdDecoder::new()
                        .decode_bounded(&bytes, MAX_CHUNK_BYTES)
                        .map_err(|e| {
                            rgx_core::Error::msg(format!("zarr: the chunk does not decode: {e}"))
                        })?
                        .bytes
                }
                Step::Gzip => {
                    rgx_core::compress::gzip::GzipReader::decode_bounded(&bytes, MAX_CHUNK_BYTES)
                        .map_err(|e| {
                            rgx_core::Error::msg(format!("zarr: the chunk does not inflate: {e}"))
                        })?
                        .bytes
                }
                Step::Blosc => {
                    rgx_core::compress::blosc::BloscDecoder::new()
                        .decode_bounded(&bytes, MAX_CHUNK_BYTES)
                        .map_err(|e| {
                            rgx_core::Error::msg(format!("zarr: the chunk does not decode: {e}"))
                        })?
                        .bytes
                }
                Step::Sharding(sharding) => {
                    let decoded = self.decode_shard(&bytes, sharding, shape)?;
                    empty.extend(decoded.empty);
                    decoded.bytes
                }
            };
        }
        Ok(Decoded { bytes, empty })
    }

    /// Decode a v3 shard via its `(offset, nbytes)` index (`(u64::MAX, u64::MAX)` marks empty inner chunks).
    fn decode_shard(&self, raw: &[u8], sharding: &Sharding, shape: &[u64]) -> Result<Decoded> {
        let inner = &sharding.chunk_shape;
        if inner.len() != shape.len() {
            bail!(
                "zarr: the sharding codec's chunk shape has {} dimensions and the shard has {}",
                inner.len(),
                shape.len()
            );
        }
        let per_shard: Vec<u64> = shape.iter().zip(inner.iter()).map(|(s, c)| s / c).collect();
        let count: u64 = per_shard.iter().product();

        let checksum = if sharding.crc32c { 4 } else { 0 };
        let index_size = 16 * count as usize + checksum;
        if raw.len() < index_size {
            bail!(
                "zarr: the shard holds {} bytes, short of the {index_size} its index needs",
                raw.len()
            );
        }
        let index = if sharding.index_at_start {
            &raw[..index_size]
        } else {
            &raw[raw.len() - index_size..]
        };
        if sharding.crc32c {
            let body = &index[..index_size - 4];
            let stored = u32::from_le_bytes([
                index[index_size - 4],
                index[index_size - 3],
                index[index_size - 2],
                index[index_size - 1],
            ]);
            if crc32c(body) != stored {
                bail!("zarr: the shard's index does not match its checksum");
            }
        }

        let itemsize = self.itemsize();
        let shard_len: usize = shape.iter().map(|s| *s as usize).product();
        let inner_len: usize = inner.iter().map(|s| *s as usize).product();
        let mut bytes = vec![0u8; shard_len * itemsize];
        let mut empty = Vec::new();
        let mut coords = vec![0u64; per_shard.len()];
        for i in 0..count {
            let mut rest = i as usize;
            for k in (0..per_shard.len()).rev() {
                coords[k] = (rest % per_shard[k] as usize) as u64;
                rest /= per_shard[k] as usize;
            }
            let origin: Vec<u64> = coords
                .iter()
                .zip(inner.iter())
                .map(|(c, s)| c * s)
                .collect();
            let at = i as usize * 16;
            let mut offset = [0u8; 8];
            let mut length = [0u8; 8];
            offset.copy_from_slice(&index[at..at + 8]);
            length.copy_from_slice(&index[at + 8..at + 16]);
            let (offset, length) = (u64::from_le_bytes(offset), u64::from_le_bytes(length));
            if offset == u64::MAX && length == u64::MAX {
                empty.push(Region {
                    origin,
                    shape: inner.clone(),
                });
                continue;
            }
            let end = offset.checked_add(length).ok_or_else(|| {
                rgx_core::Error::msg("zarr: the shard's index holds an offset that does not fit")
            })?;
            if end > raw.len() as u64 {
                bail!(
                    "zarr: the shard's index points at bytes {offset}..{end}, past the {} the shard holds",
                    raw.len()
                );
            }
            let chunk = &raw[offset as usize..end as usize];
            let decoded = self.decode_pipeline(chunk, &sharding.steps, inner)?;
            if decoded.bytes.len() < inner_len * itemsize {
                bail!(
                    "zarr: the inner chunk holds {} bytes, short of the {} its shape asks for",
                    decoded.bytes.len(),
                    inner_len * itemsize
                );
            }
            let mut inner_coords = vec![0usize; inner.len()];
            for linear in 0..inner_len {
                self.coords_into(linear, inner, &mut inner_coords);
                let mut at = 0usize;
                for k in 0..shape.len() {
                    at = at * shape[k] as usize + origin[k] as usize + inner_coords[k];
                }
                let (from, to) = (linear * itemsize, at * itemsize);
                bytes[to..to + itemsize].copy_from_slice(&decoded.bytes[from..from + itemsize]);
            }
        }
        Ok(Decoded { bytes, empty })
    }

    /// Invert `transpose` axis permutation back to logical chunk order.
    fn untranspose<'b>(
        &self,
        bytes: &'b [u8],
        order: Option<&[usize]>,
        shape: &[u64],
    ) -> Result<alloc::borrow::Cow<'b, [u8]>> {
        let Some(order) = order else {
            return Ok(alloc::borrow::Cow::Borrowed(bytes));
        };
        let n = order.len();
        let size = self.itemsize();
        let count = checked_chunk_count(shape)?;
        let need = count
            .checked_mul(size)
            .ok_or_else(|| rgx_core::Error::msg("zarr: chunk byte count overflow"))?;
        if bytes.len() < need {
            bail!(
                "zarr: the chunk holds {} bytes, short of the {need} its shape asks for",
                bytes.len(),
            );
        }
        let mut stride = vec![1usize; n];
        for i in (0..n.saturating_sub(1)).rev() {
            stride[i] = stride[i + 1] * shape[order[i + 1]] as usize;
        }
        let mut out = vec![0u8; need];
        let mut stack_coords = [0usize; 32];
        let mut heap_coords;
        let coords: &mut [usize] = if n <= stack_coords.len() {
            &mut stack_coords[..n]
        } else {
            heap_coords = vec![0usize; n];
            heap_coords.as_mut_slice()
        };
        for linear in 0..count {
            self.coords_into(linear, shape, coords);
            let mut at = 0usize;
            for (i, o) in order.iter().enumerate() {
                at += coords[*o] * stride[i];
            }
            let (from, to) = (at * size, linear * size);
            out[to..to + size].copy_from_slice(&bytes[from..from + size]);
        }
        Ok(alloc::borrow::Cow::Owned(out))
    }

    fn unfilter<'b>(
        &self,
        bytes: &'b [u8],
        count: usize,
        last: u64,
    ) -> Result<alloc::borrow::Cow<'b, [u8]>> {
        let Some(acc) = &self.delta else {
            return Ok(alloc::borrow::Cow::Borrowed(bytes));
        };
        if self.order != 'C' {
            bail!("zarr: the delta filter is not decoded for the F order");
        }
        let last = last as usize;
        let rows = count / last.max(1);
        let size = self.itemsize();
        let mut out = bytes.to_vec();
        for row in 0..rows {
            let base = row * last * size;
            for i in 1..last {
                let here = base + i * size;
                let prev = here - size;
                let sum = acc.add(&out[here..here + size], &out[prev..prev + size])?;
                out[here..here + size].copy_from_slice(&sum);
            }
        }
        Ok(alloc::borrow::Cow::Owned(out))
    }
}

fn checked_chunk_count(shape: &[u64]) -> Result<usize> {
    shape
        .iter()
        .try_fold(1u64, |acc, &d| acc.checked_mul(d))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| rgx_core::Error::msg("zarr: chunk element count overflow"))
}

fn write_absent_chunk(out: &mut String, label: &str, name: &str, fill: &str, count: usize) {
    if count <= 16 {
        let _ = write!(out, "chunk {label}{name}:");
        for _ in 0..count {
            let _ = write!(out, " {fill}");
        }
        out.push('\n');
    } else {
        let _ = writeln!(out, "chunk {label}{name}: {fill} (x{count}, absent)");
    }
}

#[derive(Clone)]
enum Dtype {
    Int { width: u8, signed: bool, big: bool },
    Float { width: u8, big: bool },
    Bool,
    Bytes(usize),
}

impl Dtype {
    fn parse(s: &str) -> Result<Dtype> {
        let bytes = s.as_bytes();
        let big = match bytes.first() {
            Some(b'<') => false,
            Some(b'>') => true,
            Some(b'|') => false,
            _ => bail!("zarr: the dtype {s:?} has no byte order"),
        };
        let rest = &s[1..];
        if !rest.is_char_boundary(1) {
            bail!("zarr: the dtype {s:?} has invalid character width");
        }
        if let Some(n) = rest.strip_prefix('S') {
            let n: usize = n
                .parse()
                .map_err(|_| rgx_core::Error::msg(format!("zarr: the dtype {s:?} has no width")))?;
            return Ok(Dtype::Bytes(n));
        }
        if rest.starts_with('U') {
            bail!("zarr: the fixed-width unicode dtype {s:?} is not decoded here");
        }
        if rest.starts_with('M') || rest.starts_with('m') {
            bail!("zarr: the datetime dtype {s:?} is not decoded here");
        }
        if rest.starts_with('O') {
            bail!("zarr: the object dtype {s:?} is not decoded here");
        }
        if rest.len() < 2 {
            bail!("zarr: the dtype {s:?} is truncated");
        }
        let kind = &rest[..1];
        let width: u8 = rest[1..]
            .parse()
            .map_err(|_| rgx_core::Error::msg(format!("zarr: the dtype {s:?} has no width")))?;
        match (kind, width) {
            ("i", 1 | 2 | 4 | 8) => Ok(Dtype::Int {
                width,
                signed: true,
                big,
            }),
            ("u", 1 | 2 | 4 | 8) => Ok(Dtype::Int {
                width,
                signed: false,
                big,
            }),
            ("f", 4) => Ok(Dtype::Float { width: 4, big }),
            ("f", 8) => Ok(Dtype::Float { width: 8, big }),
            ("b", 1) => Ok(Dtype::Bool),
            _ => bail!("zarr: the dtype {s:?} is not one this adapter decodes"),
        }
    }

    fn parse_v3(name: &str, big: bool) -> Result<Dtype> {
        match name {
            "bool" => Ok(Dtype::Bool),
            "int8" => Ok(Dtype::Int {
                width: 1,
                signed: true,
                big,
            }),
            "int16" => Ok(Dtype::Int {
                width: 2,
                signed: true,
                big,
            }),
            "int32" => Ok(Dtype::Int {
                width: 4,
                signed: true,
                big,
            }),
            "int64" => Ok(Dtype::Int {
                width: 8,
                signed: true,
                big,
            }),
            "uint8" => Ok(Dtype::Int {
                width: 1,
                signed: false,
                big,
            }),
            "uint16" => Ok(Dtype::Int {
                width: 2,
                signed: false,
                big,
            }),
            "uint32" => Ok(Dtype::Int {
                width: 4,
                signed: false,
                big,
            }),
            "uint64" => Ok(Dtype::Int {
                width: 8,
                signed: false,
                big,
            }),
            "float32" => Ok(Dtype::Float { width: 4, big }),
            "float64" => Ok(Dtype::Float { width: 8, big }),
            other => bail!("zarr: the {other:?} data type is not one this adapter decodes"),
        }
    }

    fn itemsize(&self) -> usize {
        match self {
            Dtype::Int { width, .. } => *width as usize,
            Dtype::Float { width, .. } => *width as usize,
            Dtype::Bool => 1,
            Dtype::Bytes(n) => *n,
        }
    }

    fn is_integer(&self) -> bool {
        matches!(self, Dtype::Int { .. })
    }

    fn value(&self, bytes: &[u8], at: usize) -> Result<String> {
        match self {
            Dtype::Int { width, signed, big } => {
                let Some(v) = int_at(bytes, at, *width, *signed, *big) else {
                    bail!("zarr: the chunk ended inside an element");
                };
                Ok(v.to_string())
            }
            Dtype::Float { width, big } => {
                let raw = bytes.get(at..at + *width as usize).ok_or_else(|| {
                    rgx_core::Error::msg("zarr: the chunk ended inside an element")
                })?;
                let mut buf = [0u8; 8];
                let n = *width as usize;
                if *big {
                    buf[8 - n..].copy_from_slice(raw);
                    let bits = u64::from_be_bytes(buf);
                    if n == 4 {
                        Ok(format!("{:?}", f64::from(f32::from_bits(bits as u32))))
                    } else {
                        Ok(format!("{:?}", f64::from_bits(bits)))
                    }
                } else {
                    buf[..n].copy_from_slice(raw);
                    let bits = u64::from_le_bytes(buf);
                    if n == 4 {
                        Ok(format!("{:?}", f64::from(f32::from_bits(bits as u32))))
                    } else {
                        Ok(format!("{:?}", f64::from_bits(bits)))
                    }
                }
            }
            Dtype::Bool => {
                let raw = bytes.get(at..at + 1).ok_or_else(|| {
                    rgx_core::Error::msg("zarr: the chunk ended inside an element")
                })?;
                Ok(if raw[0] != 0 { "true" } else { "false" }.to_string())
            }
            Dtype::Bytes(n) => {
                let raw = bytes.get(at..at + n).ok_or_else(|| {
                    rgx_core::Error::msg("zarr: the chunk ended inside an element")
                })?;
                Ok(String::from_utf8_lossy(raw).into_owned())
            }
        }
    }

    /// Wrapping element addition for the `delta` filter running sum.
    fn add(&self, a: &[u8], b: &[u8]) -> Result<Vec<u8>> {
        let Dtype::Int { width, signed, big } = *self else {
            bail!("zarr: the delta filter accumulates in a type that is not an integer");
        };
        let av = int_at(a, 0, width, signed, big).unwrap_or(0);
        let bv = int_at(b, 0, width, signed, big).unwrap_or(0);
        Ok(int_bytes(wrap(av + bv, width, signed), width, big))
    }
}

impl core::fmt::Display for Dtype {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Dtype::Int { width, signed, big } => write!(
                f,
                "{}{}{}",
                if *big { '>' } else { '<' },
                if *signed { 'i' } else { 'u' },
                width
            ),
            Dtype::Float { width, big } => {
                write!(f, "{}f{}", if *big { '>' } else { '<' }, width)
            }
            Dtype::Bool => write!(f, "|b1"),
            Dtype::Bytes(n) => write!(f, "|S{n}"),
        }
    }
}

fn int_at(bytes: &[u8], at: usize, width: u8, signed: bool, big: bool) -> Option<i128> {
    let raw = bytes.get(at..at + width as usize)?;
    let mut acc: u64 = 0;
    if big {
        for b in raw {
            acc = (acc << 8) | u64::from(*b);
        }
    } else {
        for b in raw.iter().rev() {
            acc = (acc << 8) | u64::from(*b);
        }
    }
    let bits = width as u32 * 8;
    if signed && bits < 64 && acc & (1u64 << (bits - 1)) != 0 {
        Some(acc as i64 as i128 - (1i128 << bits))
    } else if signed {
        Some(acc as i64 as i128)
    } else {
        Some(acc as i128)
    }
}

fn int_bytes(value: i128, width: u8, big: bool) -> Vec<u8> {
    let n = width as usize;
    let mut out = vec![0u8; n];
    let mut v = value;
    for slot in out.iter_mut() {
        *slot = (v & 0xff) as u8;
        v >>= 8;
    }
    if big {
        out.reverse();
    }
    out
}

fn wrap(value: i128, width: u8, signed: bool) -> i128 {
    let bits = width as u32 * 8;
    if bits >= 128 {
        return value;
    }
    let masked = value & ((1i128 << bits) - 1);
    if signed && masked & (1i128 << (bits - 1)) != 0 {
        masked - (1i128 << bits)
    } else {
        masked
    }
}

#[derive(Clone)]
enum Codec {
    None,
    Zlib,
    Gzip,
    Zstd,
    Bzip2,
    Blosc,
}

impl Codec {
    fn parse(arena: &Arena, root: &Value) -> Result<Codec> {
        let Some(v) = root.get(arena, "compressor") else {
            return Ok(Codec::None);
        };
        if v.is_null() {
            return Ok(Codec::None);
        }
        let id = v
            .get(arena, "id")
            .and_then(|id| id.as_str(arena))
            .unwrap_or("");
        match id {
            "zlib" => Ok(Codec::Zlib),
            "gzip" => Ok(Codec::Gzip),
            "zstd" => Ok(Codec::Zstd),
            "bz2" => Ok(Codec::Bzip2),
            "blosc" => Ok(Codec::Blosc),
            other => bail!("zarr: the {other:?} codec is not decoded here"),
        }
    }

    fn decode(&self, raw: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Codec::None => raw.to_vec(),
            Codec::Zlib => {
                rgx_core::compress::zlib::ZlibDecoder::new()
                    .decode_bounded(raw, MAX_CHUNK_BYTES)
                    .map_err(|e| {
                        rgx_core::Error::msg(format!("zarr: the chunk does not inflate: {e}"))
                    })?
                    .bytes
            }
            Codec::Gzip => {
                rgx_core::compress::gzip::GzipReader::decode_bounded(raw, MAX_CHUNK_BYTES)
                    .map_err(|e| {
                        rgx_core::Error::msg(format!("zarr: the chunk does not inflate: {e}"))
                    })?
                    .bytes
            }
            Codec::Zstd => {
                rgx_core::compress::zstd::ZstdDecoder::new()
                    .decode_bounded(raw, MAX_CHUNK_BYTES)
                    .map_err(|e| {
                        rgx_core::Error::msg(format!("zarr: the chunk does not decode: {e}"))
                    })?
                    .bytes
            }
            Codec::Bzip2 => {
                rgx_core::compress::bzip2::Bzip2Decoder::new()
                    .decode_bounded(raw, MAX_CHUNK_BYTES)
                    .map_err(|e| {
                        rgx_core::Error::msg(format!("zarr: the chunk does not decode: {e}"))
                    })?
                    .bytes
            }
            Codec::Blosc => {
                rgx_core::compress::blosc::BloscDecoder::new()
                    .decode_bounded(raw, MAX_CHUNK_BYTES)
                    .map_err(|e| {
                        rgx_core::Error::msg(format!("zarr: the chunk does not decode: {e}"))
                    })?
                    .bytes
            }
        };
        Ok(out)
    }
}

impl core::fmt::Display for Codec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Codec::None => "none",
            Codec::Zlib => "zlib",
            Codec::Gzip => "gzip",
            Codec::Zstd => "zstd",
            Codec::Bzip2 => "bz2",
            Codec::Blosc => "blosc",
        })
    }
}

fn numbers(arena: &Arena, root: &Value, key: &str) -> Result<Vec<u64>> {
    let v = root
        .get(arena, key)
        .ok_or_else(|| rgx_core::Error::msg(format!("zarr: the manifest has no {key}")))?;
    let list = v
        .as_array(arena)
        .ok_or_else(|| rgx_core::Error::msg(format!("zarr: the {key} is not a list")))?;
    let mut out = Vec::with_capacity(list.len());
    for n in list {
        let n = n.as_u64().ok_or_else(|| {
            rgx_core::Error::msg(format!(
                "zarr: the {key} holds something that is not a number"
            ))
        })?;
        out.push(n);
    }
    Ok(out)
}

fn dtype_text<'a>(arena: &'a Arena, root: &Value) -> Result<&'a str> {
    root.get(arena, "dtype")
        .and_then(|v| v.as_str(arena))
        .ok_or_else(|| rgx_core::Error::msg("zarr: the manifest has no dtype"))
}

fn fill_text(arena: &Arena, root: &Value, dtype: &Dtype) -> Result<String> {
    let Some(v) = root.get(arena, "fill_value") else {
        return Ok(zero_text(dtype));
    };
    if v.is_null() {
        return Ok(zero_text(dtype));
    }
    if let Some(s) = v.as_str(arena) {
        return Ok(s.to_string());
    }
    let Some(n) = v.as_f64() else {
        return Ok(zero_text(dtype));
    };
    Ok(match dtype {
        Dtype::Int { .. } => {
            if n.is_finite() {
                (n as i64).to_string()
            } else {
                n.to_string()
            }
        }
        Dtype::Float { .. } => format!("{n:?}"),
        Dtype::Bool => (n != 0.0).to_string(),
        Dtype::Bytes(_) => zero_text(dtype),
    })
}

fn zero_text(dtype: &Dtype) -> String {
    match dtype {
        Dtype::Int { .. } => "0".to_string(),
        Dtype::Float { .. } => "0.0".to_string(),
        Dtype::Bool => "false".to_string(),
        Dtype::Bytes(_) => String::new(),
    }
}

fn bracket(n: &[u64]) -> String {
    let mut out = String::from("[");
    for (i, v) in n.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{v}");
    }
    out.push(']');
    out
}

/// Render manifest JSON followed by decoded chunk values.
fn render(data: &[u8], path: &str) -> Result<Vec<u8>> {
    if Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        && !looks_like_zarr_json(data)
    {
        decline!("zarr: not a Zarr manifest");
    }
    let text = rgx_core::tanukijson::validate_utf8_str(data)
        .map_err(|_| rgx_core::Error::msg("zarr: the manifest is not UTF-8"))?;
    let arena = parse_json(text)
        .map_err(|e| rgx_core::Error::msg(format!("zarr: the manifest is not JSON: {e}")))?;
    let root = arena.root();

    if path.contains('!') {
        decline!(
            "zarr: the array is inside a container, so its chunks are not beside the manifest"
        );
    }
    let dir = match Path::new(path).parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => Path::new(".").to_path_buf(),
    };

    if root.get(&arena, "zarr_consolidated_format").is_some() {
        return render_group(&arena, &root, text, &dir);
    }

    let m = Manifest::from_json(&arena, &root)?;

    let mut out = String::new();
    out.push_str(text.trim_end());
    out.push('\n');
    let _ = writeln!(
        out,
        "zarr: shape={} chunks={} dtype={} compressor={} order={}",
        m.shape_text(),
        m.chunks_text(),
        m.dtype_text(),
        m.codec_text(),
        m.order
    );
    m.write_chunks(&dir, "", &mut out)?;

    Ok(out.into_bytes())
}

/// Render v2 `.zmetadata` consolidated group manifests and each array's chunks.
fn render_group(arena: &Arena, root: &Value, text: &str, dir: &Path) -> Result<Vec<u8>> {
    let meta_val = root
        .get(arena, "metadata")
        .ok_or_else(|| rgx_core::Error::msg("zarr: the consolidated metadata has no metadata"))?;
    let meta = meta_val
        .object_iter(arena)
        .ok_or_else(|| rgx_core::Error::msg("zarr: the consolidated metadata has no metadata"))?;

    let mut arrays: Vec<(String, Manifest)> = Vec::new();
    for (key, value) in meta {
        let key = arena.get_string(key);
        let Some(array) = array_path(key) else {
            continue;
        };
        if !array.is_empty() && !stays_inside(array) {
            bail!(
                "zarr: the consolidated metadata names the array {array:?}, whose path leaves the group"
            );
        }
        let m = Manifest::from_json(arena, &value).map_err(|e| {
            rgx_core::Error::msg(format!(
                "zarr: the array {array:?} has a manifest this adapter does not read: {e}"
            ))
        })?;
        arrays.push((array.to_string(), m));
    }
    if arrays.is_empty() {
        bail!("zarr: the consolidated metadata names no array");
    }

    let mut out = String::new();
    out.push_str(text.trim_end());
    out.push('\n');
    let _ = writeln!(out, "zarr: consolidated metadata, {} arrays", arrays.len());
    for (array, m) in &arrays {
        let name = if array.is_empty() {
            "."
        } else {
            array.as_str()
        };
        let _ = writeln!(out, "array {name}");
        let _ = writeln!(
            out,
            "zarr: shape={} chunks={} dtype={} compressor={} order={}",
            m.shape_text(),
            m.chunks_text(),
            m.dtype_text(),
            m.codec_text(),
            m.order
        );
        let label = if array.is_empty() {
            String::new()
        } else {
            format!("{array}/")
        };
        m.write_chunks(&dir.join(array), &label, &mut out)?;
    }

    Ok(out.into_bytes())
}

/// Strip trailing `/.zarray` (or `.zarray` for root) from a consolidated metadata key.
fn array_path(key: &str) -> Option<&str> {
    if key == ".zarray" {
        return Some("");
    }
    key.strip_suffix("/.zarray")
}

/// Reject relative paths escaping the group root (`..` or leading `/`).
fn stays_inside(path: &str) -> bool {
    !path.starts_with('/') && !path.contains('\\') && !path.split('/').any(|part| part == "..")
}

fn group_facts(arena: &Arena, root: &Value) -> Vec<Field> {
    let mut facts = Vec::new();
    let Some(meta_val) = root.get(arena, "metadata") else {
        return facts;
    };
    let Some(meta) = meta_val.object_iter(arena) else {
        return facts;
    };
    for (key, value) in meta {
        let key = arena.get_string(key);
        let Some(array) = array_path(key) else {
            continue;
        };
        let Ok(m) = Manifest::from_json(arena, &value) else {
            continue;
        };
        facts.push(Field::new("zarr.array", array));
        facts.push(Field::new("zarr.shape", &m.shape_text()));
        facts.push(Field::new("zarr.chunks", &m.chunks_text()));
        facts.push(Field::new("zarr.dtype", &m.dtype_text()));
        facts.push(Field::new("zarr.compressor", &m.codec_text()));
        facts.push(Field::new("zarr.order", &m.order.to_string()));
    }
    facts
}

/// Parse and validate `transpose` axis permutation of `0..ndim`.
fn transpose_order(arena: &Arena, step: &Value, ndim: usize) -> Result<Vec<usize>> {
    let list = step
        .get(arena, "configuration")
        .and_then(|c| c.get(arena, "order"))
        .and_then(|v| v.as_array(arena))
        .ok_or_else(|| rgx_core::Error::msg("zarr: the transpose codec has no order"))?;
    let mut order = Vec::with_capacity(list.len());
    for v in list {
        let n = v.as_u64().ok_or_else(|| {
            rgx_core::Error::msg(
                "zarr: the transpose codec's order holds something that is not a number",
            )
        })?;
        order.push(n as usize);
    }
    if order.len() != ndim {
        bail!(
            "zarr: the transpose codec's order has {} entries and the array has {ndim} dimensions",
            order.len()
        );
    }
    let mut seen = vec![false; ndim];
    for n in &order {
        if *n >= ndim {
            bail!(
                "zarr: the transpose codec's order holds {n}, which is not one of the array's {ndim} dimensions"
            );
        }
        if seen[*n] {
            bail!("zarr: the transpose codec's order holds {n} twice, so it is not a permutation");
        }
        seen[*n] = true;
    }
    Ok(order)
}

/// Compose two axis permutations.
fn compose_order(first: &[usize], second: &[usize]) -> Vec<usize> {
    (0..first.len()).map(|i| first[second[i]]).collect()
}

/// Parse `rectilinear` chunk grid (`chunk_shapes`: integer step or list of lengths / `[len, count]` runs).
fn rectilinear_grid(arena: &Arena, config: &Value, shape: &[u64]) -> Result<Grid> {
    let kind = config
        .get(arena, "kind")
        .and_then(|v| v.as_str(arena))
        .unwrap_or("");
    if kind != "inline" {
        bail!("zarr: the rectilinear chunk grid's kind {kind:?} is not read here");
    }
    let list = config
        .get(arena, "chunk_shapes")
        .and_then(|v| v.as_array(arena))
        .ok_or_else(|| {
            rgx_core::Error::msg("zarr: the rectilinear chunk grid has no chunk shapes")
        })?;
    if list.len() != shape.len() {
        bail!(
            "zarr: the shape has {} dimensions and the chunk grid has {}",
            shape.len(),
            list.len()
        );
    }
    let mut edges = Vec::with_capacity(list.len());
    let mut starts = Vec::with_capacity(list.len());
    let mut counts = Vec::with_capacity(list.len());
    for (k, spec) in list.iter().enumerate() {
        let axis = rectilinear_axis(arena, spec, shape[k])?;
        let mut at = 0u64;
        let mut axis_starts = Vec::with_capacity(axis.len());
        for e in &axis {
            axis_starts.push(at);
            at += e;
        }
        let count = axis_starts.iter().filter(|s| **s < shape[k]).count() as u64;
        edges.push(axis);
        starts.push(axis_starts);
        counts.push(count);
    }
    Ok(Grid::Rectilinear {
        edges,
        starts,
        counts,
    })
}

fn rectilinear_axis(arena: &Arena, spec: &Value, extent: u64) -> Result<Vec<u64>> {
    if let Some(step) = spec.as_u64() {
        if step == 0 {
            bail!("zarr: a chunk dimension of zero would make the grid empty");
        }
        let n = extent.div_ceil(step);
        if n > MAX_CHUNKS as u64 {
            bail!("zarr: rectilinear axis has {n} chunks, over the {MAX_CHUNKS} ceiling");
        }
        return Ok(vec![step; n as usize]);
    }
    let Some(list) = spec.as_array(arena) else {
        bail!(
            "zarr: the rectilinear chunk grid holds something that is neither a step nor a list of edges"
        );
    };
    let mut edges: Vec<u64> = Vec::new();
    for item in list {
        if let Some(v) = item.as_u64() {
            if v == 0 {
                bail!("zarr: a chunk dimension of zero would make the grid empty");
            }
            if edges.len() >= MAX_CHUNKS {
                bail!("zarr: rectilinear axis exceeds {MAX_CHUNKS} chunk ceiling");
            }
            edges.push(v);
            continue;
        }
        let Some(pair) = item.as_array(arena) else {
            bail!(
                "zarr: the rectilinear chunk grid holds an edge that is neither a length nor a run"
            );
        };
        if pair.len() != 2 {
            bail!(
                "zarr: the rectilinear chunk grid holds a run of {} entries, not a length and a count",
                pair.len()
            );
        }
        let length = pair[0].as_u64().ok_or_else(|| {
            rgx_core::Error::msg("zarr: the rectilinear chunk grid holds a run with no length")
        })?;
        let count = pair[1].as_u64().ok_or_else(|| {
            rgx_core::Error::msg("zarr: the rectilinear chunk grid holds a run with no count")
        })?;
        if length == 0 {
            bail!("zarr: a chunk dimension of zero would make the grid empty");
        }
        if count == 0 {
            bail!("zarr: the rectilinear chunk grid holds a run of no edges at all");
        }
        let add = usize::try_from(count).unwrap_or(usize::MAX);
        if edges.len().checked_add(add).is_none_or(|n| n > MAX_CHUNKS) {
            bail!("zarr: rectilinear axis run exceeds {MAX_CHUNKS} chunk ceiling");
        }
        edges.resize(edges.len() + add, length);
    }
    if edges.is_empty() {
        bail!("zarr: the rectilinear chunk grid has an axis with no edges");
    }
    let sum: u64 = edges.iter().sum();
    if sum < extent {
        bail!(
            "zarr: the rectilinear chunk grid's edges along one axis sum to {sum}, short of the {extent} the axis is"
        );
    }
    Ok(edges)
}

/// Parse `sharding_indexed` configuration and inner byte endianness.
fn parse_sharding(arena: &Arena, step: &Value) -> Result<(Sharding, bool)> {
    let config = step
        .get(arena, "configuration")
        .ok_or_else(|| rgx_core::Error::msg("zarr: the sharding codec has no configuration"))?;
    let chunk_shape = numbers(arena, &config, "chunk_shape")?;
    if chunk_shape.is_empty() {
        bail!("zarr: the sharding codec's chunk shape has no dimensions");
    }
    if chunk_shape.contains(&0) {
        bail!("zarr: a chunk dimension of zero would make the grid empty");
    }

    let list = config
        .get(arena, "codecs")
        .and_then(|v| v.as_array(arena))
        .ok_or_else(|| rgx_core::Error::msg("zarr: the sharding codec has no inner codecs"))?;
    let (steps, big) = parse_inner_pipeline(arena, list)?;

    // Index codec must have fixed byte size (`bytes` + optional `crc32c`).
    let index_list = config
        .get(arena, "index_codecs")
        .and_then(|v| v.as_array(arena))
        .ok_or_else(|| rgx_core::Error::msg("zarr: the sharding codec has no index codecs"))?;
    let mut crc32c = false;
    let mut seen_bytes = false;
    for codec in index_list {
        let name = codec
            .get(arena, "name")
            .and_then(|v| v.as_str(arena))
            .unwrap_or("");
        match name {
            "bytes" => {
                if parse_endian(arena, codec)? {
                    bail!("zarr: the sharding codec's index is big-endian, which is not read here");
                }
                seen_bytes = true;
            }
            "crc32c" => crc32c = true,
            other => bail!("zarr: the {other:?} index codec is not read here"),
        }
    }
    if !seen_bytes {
        bail!(
            "zarr: the sharding codec's index has no bytes codec, so the byte order is not established"
        );
    }

    let index_at_start = match config
        .get(arena, "index_location")
        .and_then(|v| v.as_str(arena))
    {
        None | Some("end") => false,
        Some("start") => true,
        Some(other) => bail!("zarr: the index location {other:?} is neither start nor end"),
    };

    Ok((
        Sharding {
            chunk_shape,
            steps,
            index_at_start,
            crc32c,
        },
        big,
    ))
}

fn parse_inner_pipeline(arena: &Arena, list: &[Value]) -> Result<(Vec<Step>, bool)> {
    let mut steps = Vec::new();
    let mut big = false;
    let mut seen_bytes = false;
    for step in list {
        let name = step
            .get(arena, "name")
            .and_then(|v| v.as_str(arena))
            .unwrap_or("");
        match name {
            "bytes" => {
                big = parse_endian(arena, step)?;
                seen_bytes = true;
                steps.push(Step::Bytes);
            }
            "zstd" => steps.push(Step::Zstd),
            "gzip" => steps.push(Step::Gzip),
            "blosc" => steps.push(Step::Blosc),
            "transpose" => {
                bail!("zarr: the transpose codec inside the sharding codec is not read here")
            }
            "sharding_indexed" | "sharding" => {
                bail!("zarr: the sharding codec inside the sharding codec is not read here")
            }
            other => bail!("zarr: the {other:?} codec is not decoded here"),
        }
    }
    if !seen_bytes {
        bail!(
            "zarr: the sharding codec's inner pipeline has no bytes codec, so the byte order is not established"
        );
    }
    Ok((steps, big))
}

fn parse_endian(arena: &Arena, step: &Value) -> Result<bool> {
    let endian = step
        .get(arena, "configuration")
        .and_then(|c| c.get(arena, "endian"))
        .and_then(|v| v.as_str(arena))
        .unwrap_or("little");
    match endian {
        "little" => Ok(false),
        "big" => Ok(true),
        other => bail!("zarr: the {other:?} byte order is not read here"),
    }
}

fn crc32c(bytes: &[u8]) -> u32 {
    rgx_core::text_util::crc32c(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgx_core::{Adapter, Outcome, Result};
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join("zarr")
            .join(name)
    }

    fn read(name: &str) -> Result<String> {
        let dir = fixture(name);
        let path = [".zarray", ".zmetadata", "zarr.json"]
            .iter()
            .map(|f| dir.join(f))
            .find(|p| p.exists())
            .expect("the manifest");
        let data = std::fs::read(&path).expect("the manifest");
        let out = Zarr.extract(&data, &path.to_string_lossy())?;
        let Outcome::Text(t) = out else {
            panic!("the answer is text");
        };
        Ok(String::from_utf8(t).expect("the answer is utf-8"))
    }

    #[test]
    fn the_doubles_come_out_in_their_chunks() {
        let s = read("f64-zlib").expect("the array");
        assert!(
            s.contains("zarr: shape=[4, 6] chunks=[2, 3] dtype=<f8"),
            "{s}"
        );
        assert!(s.contains("chunk 0.0: 1.0 2.0 3.0 7.0 8.0 9.0"), "{s}");
        assert!(s.contains("chunk 0.1: 4.0 5.0 6.0 10.0 11.0 12.0"), "{s}");
        assert!(
            s.contains("chunk 1.0: 13.0 14.0 15.0 19.0 20.0 21.0"),
            "{s}"
        );
        assert!(
            s.contains("chunk 1.1: 16.0 17.0 18.0 22.0 23.0 24.0"),
            "{s}"
        );
    }

    #[test]
    fn the_manifest_is_kept_in_the_answer() {
        let s = read("f64-zlib").expect("the array");
        assert!(s.contains("\"zarr_format\": 2"), "{s}");
        assert!(s.contains("\"dtype\": \"<f8\""), "{s}");
    }

    #[test]
    fn a_short_last_chunk_is_the_fill_value() {
        let s = read("i16-raw").expect("the array");
        assert!(s.contains("chunk 0: 10 20"), "{s}");
        assert!(s.contains("chunk 1: 30 40"), "{s}");
        assert!(s.contains("chunk 2: 50 0"), "{s}");
    }

    #[test]
    fn the_gzip_chunks_come_out_as_bytes() {
        let s = read("u1-gzip").expect("the array");
        assert!(s.contains("chunk 0: 1 2 3 4"), "{s}");
        assert!(s.contains("chunk 1: 5 250 251 252"), "{s}");
    }

    #[test]
    fn the_delta_filter_is_a_running_sum() {
        let s = read("i4-delta").expect("the array");
        assert!(s.contains("chunk 0: 4 7 11 16"), "{s}");
    }

    #[test]
    fn the_bzip2_chunks_come_out_as_floats() {
        let s = read("f32-bz2").expect("the array");
        assert!(s.contains("chunk 0: 1.5 2.25 -3.75"), "{s}");
    }

    #[test]
    fn the_chunks_can_live_in_sub_directories() {
        let s = read("u8-slash").expect("the array");
        assert!(s.contains("chunk 0/0: 1"), "{s}");
        assert!(s.contains("chunk 1/1: 4"), "{s}");
    }

    #[test]
    fn the_v3_layout_comes_out_as_floats() {
        let s = read("f64-zstd-v3").expect("the array");
        assert!(s.contains("compressor=zstd"), "{s}");
        assert!(s.contains("chunk c/0/0: 1.0 2.0 5.0 6.0"), "{s}");
        assert!(s.contains("chunk c/0/1: 3.0 4.0 7.0 8.0"), "{s}");
        assert!(s.contains("chunk c/1/0: 9.0 10.0 13.0 14.0"), "{s}");
        assert!(s.contains("chunk c/1/1: 11.0 12.0 15.0 16.0"), "{s}");
    }

    #[test]
    fn the_blosc_chunks_come_out_as_floats() {
        let s = read("f64-blosc").expect("the array");
        assert!(s.contains("compressor=blosc"), "{s}");
        assert!(s.contains("chunk 0.0: 1.0 2.0 5.0 6.0"), "{s}");
        assert!(s.contains("chunk 0.1: 3.0 4.0 7.0 8.0"), "{s}");
        assert!(s.contains("chunk 1.0: 9.0 10.0 13.0 14.0"), "{s}");
        assert!(s.contains("chunk 1.1: 11.0 12.0 15.0 16.0"), "{s}");
    }

    #[test]
    fn the_consolidated_metadata_names_every_array() {
        let s = read("group-consolidated").expect("the group");
        assert!(s.contains("zarr: consolidated metadata, 2 arrays"), "{s}");
        assert!(s.contains("array first"), "{s}");
        assert!(
            s.contains("zarr: shape=[2, 3] chunks=[1, 3] dtype=<f8"),
            "{s}"
        );
        assert!(s.contains("chunk first/0.0: 1.0 2.0 3.0"), "{s}");
        assert!(s.contains("chunk first/1.0: 4.0 5.0 6.0"), "{s}");
        assert!(s.contains("array nested/second"), "{s}");
        assert!(s.contains("zarr: shape=[4] chunks=[2] dtype=<i4"), "{s}");
        assert!(s.contains("chunk nested/second/0: 10 20"), "{s}");
        assert!(s.contains("chunk nested/second/1: 30 40"), "{s}");
        assert!(s.contains("\"zarr_consolidated_format\": 1"), "{s}");
    }

    #[test]
    fn the_transposed_chunks_come_out_with_the_array_s_own_axes() {
        let s = read("f64-transpose-v3").expect("the array");
        assert!(s.contains("compressor=transpose+zstd"), "{s}");
        assert!(s.contains("chunk c/0/0: 1.0 2.0 3.0 7.0 8.0 9.0"), "{s}");
        assert!(s.contains("chunk c/0/1: 4.0 5.0 6.0 10.0 11.0 12.0"), "{s}");
        assert!(
            s.contains("chunk c/1/0: 13.0 14.0 15.0 19.0 20.0 21.0"),
            "{s}"
        );
        assert!(
            s.contains("chunk c/1/1: 16.0 17.0 18.0 22.0 23.0 24.0"),
            "{s}"
        );
    }

    #[test]
    fn the_sharded_chunks_come_out_as_floats() {
        let s = read("f64-sharding-v3").expect("the array");
        assert!(s.contains("compressor=sharding_indexed"), "{s}");
        assert!(
            s.contains(
                "chunk c/0/0: 1.0 2.0 3.0 4.0 5.0 6.0 7.0 8.0 9.0 \
                        10.0 11.0 12.0 13.0 14.0 15.0 16.0 17.0 18.0 \
                        19.0 20.0 21.0 22.0 23.0 24.0"
            ),
            "{s}"
        );
    }

    #[test]
    fn the_rectilinear_chunks_come_out_as_ints() {
        let s = read("i4-rectilinear-v3").expect("the array");
        assert!(
            s.contains("zarr: shape=[6, 5] chunks=[[2, 1, 3], [2, 3]] dtype=<i4"),
            "{s}"
        );
        assert!(s.contains("chunk c/0/0: 0 1 5 6"), "{s}");
        assert!(s.contains("chunk c/0/1: 2 3 4 7 8 9"), "{s}");
        assert!(s.contains("chunk c/1/0: 10 11"), "{s}");
        assert!(s.contains("chunk c/1/1: 12 13 14"), "{s}");
        assert!(s.contains("chunk c/2/0: 15 16 20 21 25 26"), "{s}");
        assert!(s.contains("chunk c/2/1: 17 18 19 22 23 24 27 28 29"), "{s}");
    }

    #[test]
    fn the_sharding_codec_is_read_under_both_of_its_names() {
        for name in ["sharding_indexed", "sharding"] {
            match Zarr.extract(&v3_sharding(name, "end"), "/tmp/x/zarr.json") {
                Ok(_) => {}
                Err(e) => panic!("{name}: the codec is refused: {e}"),
            }
        }
    }

    #[test]
    fn a_shard_can_hold_its_index_at_the_start() {
        let dir = std::env::temp_dir().join(format!("rgx-zarr-index-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("c").join("0")).expect("the directory");

        let chunks: [[f64; 6]; 4] = [
            [1.0, 2.0, 3.0, 7.0, 8.0, 9.0],
            [4.0, 5.0, 6.0, 10.0, 11.0, 12.0],
            [13.0, 14.0, 15.0, 19.0, 20.0, 21.0],
            [16.0, 17.0, 18.0, 22.0, 23.0, 24.0],
        ];
        let mut index = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            index.extend_from_slice(&((68 + i * 48) as u64).to_le_bytes());
            index.extend_from_slice(&(chunk.len() as u64 * 8).to_le_bytes());
        }
        let mut shard = index.clone();
        shard.extend_from_slice(&crc32c(&index).to_le_bytes());
        for chunk in chunks.iter() {
            for v in chunk {
                shard.extend_from_slice(&v.to_le_bytes());
            }
        }
        std::fs::write(dir.join("c").join("0").join("0"), &shard).expect("the shard");
        std::fs::write(
            dir.join("zarr.json"),
            v3_sharding("sharding_indexed", "start"),
        )
        .expect("the manifest");

        let path = dir.join("zarr.json");
        let data = std::fs::read(&path).expect("the manifest");
        let out = Zarr
            .extract(&data, &path.to_string_lossy())
            .expect("the array");
        let Outcome::Text(t) = out else {
            panic!("the answer is text");
        };
        let s = String::from_utf8(t).expect("the answer is utf-8");
        assert!(
            s.contains(
                "chunk c/0/0: 1.0 2.0 3.0 4.0 5.0 6.0 7.0 8.0 9.0 \
                        10.0 11.0 12.0 13.0 14.0 15.0 16.0 17.0 18.0 \
                        19.0 20.0 21.0 22.0 23.0 24.0"
            ),
            "{s}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_chunk_grid_that_is_neither_regular_nor_rectilinear_is_refused() {
        let msg = refusal(&v3_with(
            r#"{"name": "irregular", "configuration": {"chunk_shape": [2, 3]}}"#,
            r#"{"name": "bytes", "configuration": {"endian": "little"}}"#,
        ));
        assert!(msg.contains("irregular"), "{msg}");
        assert!(msg.contains("chunk grid"), "{msg}");
    }

    #[test]
    fn the_crc32c_is_the_one_the_index_codec_calls_crc32c() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn the_shard_s_index_carries_its_checksum() {
        let shard = std::fs::read(fixture("f64-sharding-v3").join("c").join("0").join("0"))
            .expect("the shard");
        let index = &shard[shard.len() - 68..];
        let stored = u32::from_le_bytes(index[64..68].try_into().expect("four bytes"));
        assert_eq!(stored, 0x364C_9F3D);
        assert_eq!(crc32c(&index[..64]), stored);
    }

    #[test]
    fn a_shard_whose_index_does_not_match_its_checksum_is_refused() {
        let dir = std::env::temp_dir().join(format!("rgx-zarr-checksum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("c").join("0")).expect("the directory");
        let src = fixture("f64-sharding-v3");
        std::fs::copy(src.join("zarr.json"), dir.join("zarr.json")).expect("the manifest");
        let mut shard = std::fs::read(src.join("c").join("0").join("0")).expect("the shard");
        let last = shard.len() - 1;
        shard[last] ^= 0xFF;
        std::fs::write(dir.join("c").join("0").join("0"), &shard).expect("the shard");

        let path = dir.join("zarr.json");
        let data = std::fs::read(&path).expect("the manifest");
        let msg = match Zarr.extract(&data, &path.to_string_lossy()) {
            Ok(_) => panic!("a shard whose index is broken is not decoded"),
            Err(e) => format!("{e}"),
        };
        assert!(msg.contains("checksum"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rectilinear_axis_can_be_a_step_or_a_run() {
        let s = answer(&v3_with(
            r#"{"name": "rectilinear", "configuration": {"kind": "inline", "chunk_shapes": [[[2, 2]], 3]}}"#,
            r#"{"name": "bytes", "configuration": {"endian": "little"}}"#,
        ));
        assert!(s.contains("chunks=[[2, 2], [3, 3]]"), "{s}");
        assert!(s.contains("chunk c/0/0: 0.0 0.0 0.0 0.0 0.0 0.0"), "{s}");
        assert!(s.contains("chunk c/1/1: 0.0 0.0 0.0 0.0 0.0 0.0"), "{s}");
        assert_eq!(s.matches("chunk c/").count(), 4, "{s}");
    }

    #[test]
    fn a_rectilinear_edge_past_the_end_of_the_axis_holds_nothing() {
        let s = answer(&v3_with(
            r#"{"name": "rectilinear", "configuration": {"kind": "inline", "chunk_shapes": [[[2, 3]], 3]}}"#,
            r#"{"name": "bytes", "configuration": {"endian": "little"}}"#,
        ));
        assert!(s.contains("chunks=[[2, 2, 2], [3, 3]]"), "{s}");
        assert_eq!(s.matches("chunk c/").count(), 4, "{s}");
        assert!(s.contains("chunk c/1/1: 0.0 0.0 0.0 0.0 0.0 0.0"), "{s}");
    }

    fn v3(codecs: &str) -> Vec<u8> {
        v3_with(
            r#"{"name": "regular", "configuration": {"chunk_shape": [2, 3]}}"#,
            codecs,
        )
    }

    fn v3_with(grid: &str, codecs: &str) -> Vec<u8> {
        format!(
            "{{\"shape\": [4, 6], \"data_type\": \"float64\",
\"chunk_grid\": {grid},
\"chunk_key_encoding\": {{\"name\": \"default\", \"configuration\": {{\"separator\": \"/\"}}}},
\"fill_value\": 0.0, \"codecs\": [{codecs}], \"attributes\": {{}},
\"zarr_format\": 3, \"node_type\": \"array\", \"storage_transformers\": []}}"
        )
        .into_bytes()
    }

    fn v3_sharding(name: &str, index_location: &str) -> Vec<u8> {
        v3_with(
            r#"{"name": "regular", "configuration": {"chunk_shape": [4, 6]}}"#,
            &format!(
                r#"{{"name": "{name}", "configuration": {{
"chunk_shape": [2, 3],
"codecs": [{{"name": "bytes", "configuration": {{"endian": "little"}}}}],
"index_codecs": [{{"name": "bytes", "configuration": {{"endian": "little"}}}}, {{"name": "crc32c"}}],
"index_location": "{index_location}"}}}}"#
            ),
        )
    }

    fn refusal(manifest: &[u8]) -> String {
        match Zarr.extract(manifest, "/tmp/x/zarr.json") {
            Ok(_) => panic!("the manifest is refused"),
            Err(e) => format!("{e}"),
        }
    }

    fn answer(manifest: &[u8]) -> String {
        match Zarr.extract(manifest, "/tmp/x/zarr.json") {
            Ok(Outcome::Text(t)) => String::from_utf8(t).expect("the answer is utf-8"),
            Ok(_) => panic!("the answer is text"),
            Err(e) => panic!("the array is refused: {e}"),
        }
    }

    #[test]
    fn a_transpose_that_is_not_a_permutation_is_refused() {
        let twice = refusal(&v3(
            r#"{"name": "transpose", "configuration": {"order": [0, 0]}},
{"name": "bytes", "configuration": {"endian": "little"}}"#,
        ));
        assert!(twice.contains("transpose"), "{twice}");
        assert!(twice.contains("twice"), "{twice}");

        let too_many = refusal(&v3(
            r#"{"name": "transpose", "configuration": {"order": [1, 0, 2]}},
{"name": "bytes", "configuration": {"endian": "little"}}"#,
        ));
        assert!(too_many.contains("transpose"), "{too_many}");
        assert!(too_many.contains("3 entries"), "{too_many}");

        let too_big = refusal(&v3(
            r#"{"name": "transpose", "configuration": {"order": [1, 2]}},
{"name": "bytes", "configuration": {"endian": "little"}}"#,
        ));
        assert!(too_big.contains("transpose"), "{too_big}");
        assert!(too_big.contains("not one of the array's"), "{too_big}");
    }

    #[test]
    fn a_transpose_after_the_bytes_codec_is_refused() {
        let msg = refusal(&v3(
            r#"{"name": "bytes", "configuration": {"endian": "little"}},
{"name": "transpose", "configuration": {"order": [1, 0]}}"#,
        ));
        assert!(msg.contains("transpose"), "{msg}");
        assert!(msg.contains("after the bytes codec"), "{msg}");
    }

    #[test]
    fn the_facts_of_a_group_are_the_manifests_of_its_arrays() {
        let path = fixture("group-consolidated").join(".zmetadata");
        let data = std::fs::read(&path).expect("the metadata");
        let facts = Zarr.facts(&data, &path.to_string_lossy());
        let arrays: Vec<&str> = facts
            .iter()
            .filter(|f| f.name == "zarr.array")
            .map(|f| f.value.as_str())
            .collect();
        assert_eq!(arrays, vec!["first", "nested/second"]);
        let shapes: Vec<&str> = facts
            .iter()
            .filter(|f| f.name == "zarr.shape")
            .map(|f| f.value.as_str())
            .collect();
        assert_eq!(shapes, vec!["[2, 3]", "[4]"]);
    }

    #[test]
    fn a_manifest_that_is_not_a_zarr_is_declined() {
        let err = match Zarr.extract(b"not json at all", "/tmp/x/.zarray") {
            Ok(_) => panic!("text that is not JSON is not an array"),
            Err(e) => e,
        };
        assert!(format!("{err}").contains("JSON"), "{err}");
        let other = br#"{"zarr_format": 4, "shape": [1], "chunks": [1], "dtype": "<f8"}"#;
        let err = match Zarr.extract(other, "/tmp/x/.zarray") {
            Ok(_) => panic!("a layout this adapter does not read is not decoded"),
            Err(e) => e,
        };
        assert!(format!("{err}").contains("zarr_format"), "{err}");
    }

    #[test]
    fn the_facts_are_the_manifest() {
        let path = fixture("f64-zlib").join(".zarray");
        let data = std::fs::read(&path).expect("the manifest");
        let facts = Zarr.facts(&data, &path.to_string_lossy());
        let get = |name: &str| {
            facts
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.value.clone())
                .unwrap_or_default()
        };
        assert_eq!(get("zarr.shape"), "[4, 6]");
        assert_eq!(get("zarr.chunks"), "[2, 3]");
        assert_eq!(get("zarr.dtype"), "<f8");
        assert_eq!(get("zarr.compressor"), "zlib");
        assert_eq!(get("zarr.order"), "C");
    }

    #[test]
    fn absent_large_chunk_renders_compactly_without_repeating_fill() {
        let dir = std::env::temp_dir().join(format!(
            "rgx-zarr-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let data = br#"{"zarr_format":2,"shape":[1024,1024],"chunks":[1024,1024],"dtype":"<f4","compressor":null,"fill_value":0.0,"order":"C","filters":null}"#;
        let path = dir.join(".zarray");
        std::fs::write(&path, data).unwrap();

        let rendered = String::from_utf8(render(data, &path.to_string_lossy()).expect("renders"))
            .expect("utf8");
        assert!(
            rendered.contains("chunk 0.0: 0.0 (x1048576, absent)"),
            "{rendered}"
        );
        assert!(rendered.len() < 512, "rendered len={}", rendered.len());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
