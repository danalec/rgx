// SPDX-License-Identifier: AGPL-3.0-only

//! `no_std` + `alloc` Tesla Valve (`.tvp` / `.tvm`) pack format, query options,
//! and extent planner.

pub mod format;
pub mod plan;
pub mod query;

pub use format::{
    DEFAULT_PACK_SIZE, FORMAT_VERSION, FileLoc, FileRecord, MANIFEST_MAGIC, MANIFEST_VERSION,
    Manifest, ManifestHead, ManifestSoA, PACK_MAGIC, PackHeader, PackRecord, RawManifest,
};
pub use plan::{
    PackPlan, UNIT_BYTES, Unit, cut_units, cut_units_with_gap, extent_gap_for_mode, kept,
    kept_flags, kept_loc, merge_buckets, narrow, prune_by_ngram, prune_by_ngram_soa, split_locs,
    split_owned, split_soa,
};
pub use query::{EngineMode, ReadMode, SearchConfig, SearchMatch, Unmap};
