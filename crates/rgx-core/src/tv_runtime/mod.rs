// SPDX-License-Identifier: AGPL-3.0-only

//! `std`-gated TV pack runtime: filesystem format I/O, builder, updater,
//! compactor, inspector, pooled mappings, and parallel searcher.

pub mod builder;
pub mod compact;
pub mod format;
pub mod inspect;
pub mod searcher;
pub mod store;
pub mod subsig;
pub mod update;

pub use crate::tv::query::{EngineMode, ReadMode, SearchConfig, Unmap};
pub use builder::{
    BuildConfig, BuildStats, PreExtractor, StoreAction, UnitSigner,
    build_or_update_store_with_extractor, build_store, build_store_with_extractor, member_rel,
    walk_root,
};
pub use compact::{CompactStats, compact_store, compact_store_if_worth_it};
pub use format::{
    DEFAULT_PACK_SIZE, FORMAT_VERSION, FileLoc, FileRecord, MANIFEST_MAGIC, MANIFEST_VERSION,
    Manifest, ManifestHead, ManifestSoA, PACK_MAGIC, PackHeader, PackRecord, RawManifest,
    load_manifest, load_raw_manifest, now_secs, publish_atomic, read_pack_header,
};
pub use inspect::{StoreReport, inspect_store};
pub use searcher::{
    Engine, SearchStats, StageTimes, default_threads, owner_rel, search_store, search_store_pooled,
    smt_level, stale_files, stale_in, stale_list_in, threads_for,
};
pub use store::{
    DEFAULT_MAX_MAPPED_BYTES, MappedStore, PoolCounters, PoolLimits, PoolStats, StoreSnapshot,
};
pub use update::{UpdateStats, append_hot_tail, seal_hot_tail, update_store, update_store_with};
