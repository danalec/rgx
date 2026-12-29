// SPDX-License-Identifier: AGPL-3.0-only

//! Search engine routing across prepared `.rgx-tv` pack stores, Venturi
//! Tier 1/2 structural constriction, and direct SIMD search.

use std::path::{Path, PathBuf};

use crate::cli_args::Args;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeslaVenturiRoute {
    PackStore,
    VenturiTier1,
    VenturiTier2,
    SimdDirect,
}

impl TeslaVenturiRoute {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            TeslaVenturiRoute::PackStore => "pack-store",
            TeslaVenturiRoute::VenturiTier1 => "venturi-t1",
            TeslaVenturiRoute::VenturiTier2 => "venturi-t2",
            TeslaVenturiRoute::SimdDirect => "simd-direct",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineChoice {
    TeslaVenturi(TeslaVenturiRoute),
    RgxDirect,
}

impl EngineChoice {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineChoice::TeslaVenturi(_) => "tesla-venturi",
            EngineChoice::RgxDirect => "rgx",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore) => {
                "tesla-venturi [pack-store]"
            }
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1) => {
                "tesla-venturi [venturi-t1]"
            }
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2) => {
                "tesla-venturi [venturi-t2]"
            }
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::SimdDirect) => {
                "tesla-venturi [simd-direct]"
            }
            EngineChoice::RgxDirect => "rgx",
        }
    }

    pub fn is_pack_store(&self) -> bool {
        matches!(
            self,
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore)
        )
    }

    #[allow(dead_code)]
    pub fn is_tesla_venturi(&self) -> bool {
        matches!(self, EngineChoice::TeslaVenturi(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionResult {
    pub engine: EngineChoice,
    pub reason: String,
    pub store_path: Option<PathBuf>,
    /// True when selected via explicit CLI flag or `RGX_ENGINE` override.
    pub explicit: bool,
}

/// Preloaded store manifest and optional staleness scan reused by `run_tv_query`.
pub(crate) struct PreloadedStore {
    pub loaded: crate::tv_cmd::LoadedTvStore,
    pub stale: Option<(usize, Vec<usize>)>,
}

pub struct AutoDetector;

impl AutoDetector {
    fn pack_store_result(
        args: &Args,
        reason: String,
        explicit: bool,
    ) -> (DetectionResult, Option<PreloadedStore>) {
        let (store, preloaded) = match Self::find_store_with_manifest(args) {
            Some((p, loaded)) => (
                Some(p),
                Some(PreloadedStore {
                    loaded,
                    stale: None,
                }),
            ),
            None => (None, None),
        };
        (
            DetectionResult {
                engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore),
                reason,
                store_path: store,
                explicit,
            },
            preloaded,
        )
    }

    fn all_explicit_ndjson(args: &Args) -> bool {
        !args.paths.is_empty()
            && !args.invert_match
            && !args.multiline
            && args.before_context == 0
            && args.after_context == 0
            && args.paths.iter().all(|p| {
                let path = Path::new(p);
                path.is_file() && rgx_core::json_venturi::is_ndjson_path(path)
            })
    }

    fn has_pack_incompatible_flags(args: &Args) -> bool {
        !args.types.is_empty()
            || args.max_filesize != "1G"
            || args.paths.len() > 1
            || args.chunk.is_some()
            || args.max_tokens.is_some()
            || args.no_adapters
            || !args.adapters.is_empty()
            || args.max_columns.is_some()
            || args.max_depth.is_some()
            || args.no_hidden
            || args.no_ignore
            || args.filter.is_some()
    }

    fn resolve_tesla_venturi_explicit(
        args: &Args,
        source: &str,
    ) -> (DetectionResult, Option<PreloadedStore>) {
        if args.facts_index.is_some() {
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2),
                    reason: format!(
                        "{source} -> automatic Venturi Tier 2 (shredded stripes & Zone Maps)"
                    ),
                    store_path: None,
                    explicit: true,
                },
                None,
            );
        }
        if !Self::has_pack_incompatible_flags(args)
            && !args.paths.iter().any(|p| p == "-")
            && !(args.paths.is_empty() && crate::cli_args::readable_stdin())
            && let Some((store, loaded)) = Self::find_store_with_manifest(args)
        {
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore),
                    reason: format!(
                        "{source} -> pre-packed store at '{}' (~6x-50x sequential speedup)",
                        store.display()
                    ),
                    store_path: Some(store),
                    explicit: true,
                },
                Some(PreloadedStore {
                    loaded,
                    stale: None,
                }),
            );
        }
        if !args.json_path.is_empty() || Self::all_explicit_ndjson(args) {
            let detail = if !args.json_path.is_empty() {
                "RFC 6901 Subtree Vaulting"
            } else {
                "Tesla NDJSON SIMD line prefiltering"
            };
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1),
                    reason: format!("{source} -> automatic Venturi Tier 1 ({detail})"),
                    store_path: None,
                    explicit: true,
                },
                None,
            );
        }
        (
            DetectionResult {
                engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::SimdDirect),
                reason: format!(
                    "{source} -> automated SIMD-accelerated direct search & NDJSON prefiltering"
                ),
                store_path: None,
                explicit: true,
            },
            None,
        )
    }

    #[allow(dead_code)]
    pub fn detect(args: &Args) -> DetectionResult {
        Self::detect_for_query(args).0
    }

    /// Selects the execution engine and returns any preloaded pack-store manifest.
    pub(crate) fn detect_for_query(args: &Args) -> (DetectionResult, Option<PreloadedStore>) {
        if args.tv || args.tv_store.is_some() {
            let (mut res, preloaded) = Self::pack_store_result(args, String::new(), true);
            res.reason = if args.tv {
                "explicit --tv flag passed on CLI (pack-store lane of tesla-venturi)".to_string()
            } else {
                let store_label = res
                    .store_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "unindexed".to_string());
                format!("explicit --tv-store specified ({store_label})")
            };
            return (res, preloaded);
        }

        if args.tesla_venturi {
            return Self::resolve_tesla_venturi_explicit(
                args,
                "explicit --tesla-venturi flag passed on CLI",
            );
        }

        if let Some(engine_str) = &args.engine {
            match engine_str.to_ascii_lowercase().as_str() {
                "tesla-venturi" | "teslaventuri" | "venturi" => {
                    return Self::resolve_tesla_venturi_explicit(
                        args,
                        &format!("explicit --engine {engine_str} passed on CLI"),
                    );
                }
                "tv" | "tesla" | "tesla-valve" | "teslavalve" => {
                    return Self::pack_store_result(
                        args,
                        format!(
                            "explicit --engine {engine_str} passed on CLI (pack-store lane of tesla-venturi)"
                        ),
                        true,
                    );
                }
                "rgx" | "direct" => {
                    return (
                        DetectionResult {
                            engine: EngineChoice::RgxDirect,
                            reason: "explicit --engine rgx passed on CLI".to_string(),
                            store_path: None,
                            explicit: true,
                        },
                        None,
                    );
                }
                "venturi-t1" | "venturi1" => {
                    return (
                        DetectionResult {
                            engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1),
                            reason: format!(
                                "explicit --engine {engine_str} passed on CLI (Venturi Tier 1 constriction)"
                            ),
                            store_path: None,
                            explicit: true,
                        },
                        None,
                    );
                }
                "venturi-t2" | "venturi2" => {
                    return (
                        DetectionResult {
                            engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2),
                            reason: "explicit --engine venturi-t2 passed on CLI (Venturi Tier 2 shredded stripes)".to_string(),
                            store_path: None,
                            explicit: true,
                        },
                        None,
                    );
                }
                "auto" => {}
                other => {
                    eprintln!(
                        "rgx: warning: unrecognized engine '{other}', falling back to auto detector"
                    );
                }
            }
        }

        if let Ok(env_engine) = std::env::var("RGX_ENGINE") {
            match env_engine.to_ascii_lowercase().as_str() {
                "tesla-venturi" | "teslaventuri" | "venturi" => {
                    return Self::resolve_tesla_venturi_explicit(
                        args,
                        &format!("RGX_ENGINE={env_engine} set in environment"),
                    );
                }
                "tv" | "tesla" | "tesla-valve" => {
                    return Self::pack_store_result(
                        args,
                        format!("RGX_ENGINE={env_engine} set in environment (pack-store lane)"),
                        true,
                    );
                }
                "rgx" => {
                    return (
                        DetectionResult {
                            engine: EngineChoice::RgxDirect,
                            reason: "RGX_ENGINE=rgx set in environment".to_string(),
                            store_path: None,
                            explicit: true,
                        },
                        None,
                    );
                }
                "venturi-t1" | "venturi1" => {
                    return (
                        DetectionResult {
                            engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1),
                            reason: format!("RGX_ENGINE={env_engine} set in environment"),
                            store_path: None,
                            explicit: true,
                        },
                        None,
                    );
                }
                "venturi-t2" | "venturi2" => {
                    return (
                        DetectionResult {
                            engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2),
                            reason: "RGX_ENGINE=venturi-t2 set in environment".to_string(),
                            store_path: None,
                            explicit: true,
                        },
                        None,
                    );
                }
                _ => {}
            }
        }

        if args.facts_index.is_some() {
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2),
                    reason:
                        "facts index query selected tesla-venturi Venturi Tier 2 (shredded stripes & Zone Maps)"
                            .to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }
        if !args.json_path.is_empty() {
            if !Self::has_pack_incompatible_flags(args)
                && !args.paths.iter().any(|p| p == "-")
                && !(args.paths.is_empty() && crate::cli_args::readable_stdin())
                && let Some((store, loaded)) = Self::find_store_with_manifest(args)
            {
                let (fresh_checked, fresh_stale_vec) = if args.tv_assume_fresh {
                    (loaded.manifest.files.len(), Vec::new())
                } else {
                    rgx_core::tv_runtime::stale_list_in(&loaded.manifest)
                };
                let reason = format!(
                    "structural --json-path projection over pre-packed store at '{}' ({} stale of {})",
                    store.display(),
                    fresh_stale_vec.len(),
                    fresh_checked
                );
                return (
                    DetectionResult {
                        engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore),
                        reason,
                        store_path: Some(store),
                        explicit: false,
                    },
                    Some(PreloadedStore {
                        loaded,
                        stale: Some((fresh_checked, fresh_stale_vec)),
                    }),
                );
            }
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1),
                    reason: "structural --json-path projection selected tesla-venturi Venturi Tier 1 (RFC 6901 Subtree Vaulting)"
                        .to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }
        if Self::all_explicit_ndjson(args) {
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1),
                    reason:
                        "explicit NDJSON input(s) selected tesla-venturi Venturi Tier 1 / Tesla line prefiltering"
                            .to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }

        let is_explicit_stdin = args.paths.iter().any(|p| p == "-");
        if is_explicit_stdin {
            return (
                DetectionResult {
                    engine: EngineChoice::RgxDirect,
                    reason: "explicit stdin '-' passed; direct pipeline required".to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }

        if args.paths.len() == 1 {
            let p = Path::new(&args.paths[0]);
            if p.is_file() {
                return (
                    DetectionResult {
                        engine: EngineChoice::RgxDirect,
                        reason: format!(
                            "target '{}' is a single regular file; direct SIMD search achieves optimal sub-millisecond latency (zero packaging overhead)",
                            p.display()
                        ),
                        store_path: None,
                        explicit: false,
                    },
                    None,
                );
            }
        }

        // Check piped stdin before probing `.rgx-tv` in the current directory.
        if args.paths.is_empty() && crate::cli_args::readable_stdin() {
            return (
                DetectionResult {
                    engine: EngineChoice::RgxDirect,
                    reason: "streaming stdin input detected; direct pipeline required".to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }

        if Self::has_pack_incompatible_flags(args) {
            return (
                DetectionResult {
                    engine: EngineChoice::RgxDirect,
                    reason: "direct-walk options or multiple paths are in play; using direct search to preserve query semantics"
                        .to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }
        if let Some((store, loaded)) = Self::find_store_with_manifest(args) {
            let (fresh_checked, fresh_stale_vec) = if args.tv_assume_fresh {
                (loaded.manifest.files.len(), Vec::new())
            } else {
                rgx_core::tv_runtime::stale_list_in(&loaded.manifest)
            };
            let fresh_stale = fresh_stale_vec.len();
            let reason = if fresh_stale == 0 {
                format!(
                    "pre-packed store detected at '{}' (valid manifest, fresh against the filesystem); sequential pack reading bypasses open/stat/close overhead (~6x-50x speedup)",
                    store.display()
                )
            } else {
                format!(
                    "pre-packed store detected at '{}' ({} of {} files changed since it was built; those are answered from the disk as it is now by the dirty-file overlay, the rest from the store, and --tv-build refreshes it)",
                    store.display(),
                    fresh_stale,
                    fresh_checked
                )
            };
            return (
                DetectionResult {
                    engine: EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore),
                    reason,
                    store_path: Some(store),
                    explicit: false,
                },
                Some(PreloadedStore {
                    loaded,
                    stale: Some((fresh_checked, fresh_stale_vec)),
                }),
            );
        }

        let can_byte_engine = if args.pattern.is_some() {
            crate::sinks::compiled_byte_arc(args).is_some()
        } else {
            true
        };

        if !can_byte_engine {
            return (
                DetectionResult {
                    engine: EngineChoice::RgxDirect,
                    reason: "pattern contains regex syntax outside ByteRegex subset; in-house engine will route internally".to_string(),
                    store_path: None,
                    explicit: false,
                },
                None,
            );
        }

        (
            DetectionResult {
                engine: EngineChoice::RgxDirect,
                reason: "unindexed directory tree; direct parallel walk selected to minimize cold-start latency (Q=1 < Q*). Tip: Use '--tv' or '--tv-build' to prepare pack store for recurring queries".to_string(),
                store_path: None,
                explicit: false,
            },
            None,
        )
    }

    /// Locates an existing, valid pack store directory if present.
    #[allow(dead_code)]
    pub fn find_store(args: &Args) -> Option<PathBuf> {
        Self::find_store_with_manifest(args).map(|(p, _)| p)
    }

    fn load_valid_store(dir: &Path) -> Option<crate::tv_cmd::LoadedTvStore> {
        let manifest_path = dir.join("manifest.tvm");
        if !manifest_path.is_file() {
            return None;
        }
        crate::tv_cmd::load_tv_store_view(dir).ok()
    }

    fn find_store_with_manifest(args: &Args) -> Option<(PathBuf, crate::tv_cmd::LoadedTvStore)> {
        // Explicit --tv-store is authoritative: do not silently fall back to CWD `.rgx-tv`.
        if let Some(custom) = &args.tv_store {
            let p = PathBuf::from(custom);
            return Self::load_valid_store(&p).map(|m| (p, m));
        }

        let candidates: Vec<PathBuf> = if args.paths.is_empty() {
            vec![PathBuf::from(".")]
        } else {
            args.paths.iter().map(PathBuf::from).collect()
        };

        for target in &candidates {
            let tv_dir = target.join(".rgx-tv");
            if let Some(m) = Self::load_valid_store(&tv_dir) {
                return Some((tv_dir, m));
            }
            let rgx_store = target.join(".rgx").join("store");
            if let Some(m) = Self::load_valid_store(&rgx_store) {
                return Some((rgx_store, m));
            }
        }

        if args.paths.is_empty() {
            let cwd_tv = PathBuf::from(".rgx-tv");
            if let Some(m) = Self::load_valid_store(&cwd_tv) {
                return Some((cwd_tv, m));
            }
        }

        None
    }

    /// Checks if `dir` contains a valid, readable pack manifest.
    #[allow(dead_code)]
    pub fn is_valid_store(dir: &Path) -> bool {
        Self::load_valid_store(dir).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_args() -> Args {
        Args {
            pattern: Some("fn main".to_string()),
            patterns: Vec::new(),
            empty_pattern_file: false,
            paths: Vec::new(),
            ignore_case: false,
            smart_case: false,
            fixed_strings: false,
            word_regexp: false,
            invert_match: false,
            multiline: false,
            multiline_dotall: false,
            max_count: None,
            threads: None,
            only_matching: false,
            replace: None,
            files_with_matches: false,
            files_without_match: false,
            list_files: false,
            count: false,
            sort: None,
            sort_reversed: false,
            quiet: false,
            json: false,
            serve: false,
            null_data: false,
            column: false,
            encoding: None,
            color: None,
            after_context: 0,
            before_context: 0,
            context: None,
            chunk: None,
            glob: Vec::new(),
            iglob: Vec::new(),
            glob_specs: Vec::new(),
            max_columns: None,
            no_adapters: false,
            adapters: Vec::new(),
            extract: None,
            doctor: false,
            no_hidden: false,
            no_ignore: false,
            follow: false,
            text: false,
            max_depth: None,
            max_filesize: "1G".to_string(),
            no_filename: false,
            line_number: false,
            no_line_number: false,
            heading: None,
            max_adapter_depth: 4,
            filter: None,
            cache: None,
            cache_clear: false,
            cache_prune: false,
            cache_max_age: 30,
            pick: false,
            fzf_binary: None,
            fzf_args: Vec::new(),
            completions: None,
            cpu_tier: false,
            formats: false,
            inspect: None,
            engine: None,
            tesla_venturi: false,
            json_path: Vec::new(),
            tv: false,
            tv_store: None,
            tv_build: false,
            tv_pre_extract: false,
            index_build: None,
            index_dir: None,
            index_store: None,
            tv_verify: None,
            explain_engine: false,
            stats: false,
            tv_assume_fresh: false,
            types: Vec::new(),
            type_add: Vec::new(),
            type_clear: false,
            type_list: false,
            facts_build: None,
            facts_index: None,
            facts_export: None,
            facts_store: None,
            mcp: false,
            mcp_root: Vec::new(),
            mcp_allow_any_path: false,
            mcp_config: None,
            max_tokens: None,
            outline: None,
        }
    }

    #[test]
    fn test_explicit_tv_flag() {
        let mut args = dummy_args();
        args.tv = true;
        let res = AutoDetector::detect(&args);
        assert_eq!(
            res.engine,
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore)
        );
        assert!(res.engine.is_pack_store());
        assert!(res.reason.contains("--tv"));
    }

    #[test]
    fn test_explicit_engine_options() {
        let mut args = dummy_args();
        args.engine = Some("tv".to_string());
        assert_eq!(
            AutoDetector::detect(&args).engine,
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::PackStore)
        );

        args.engine = Some("tesla-venturi".to_string());
        let res = AutoDetector::detect(&args);
        assert!(res.engine.is_tesla_venturi());
        assert_eq!(res.engine.as_str(), "tesla-venturi");

        let mut flag_args = dummy_args();
        flag_args.tesla_venturi = true;
        let flag_res = AutoDetector::detect(&flag_args);
        assert!(flag_res.engine.is_tesla_venturi());
        assert!(flag_res.reason.contains("--tesla-venturi"));

        args.engine = Some("rgx".to_string());
        assert_eq!(AutoDetector::detect(&args).engine, EngineChoice::RgxDirect);
    }

    #[test]
    fn test_single_file_target() {
        let mut args = dummy_args();
        args.paths = vec!["Cargo.toml".to_string()];
        let res = AutoDetector::detect(&args);
        assert_eq!(res.engine, EngineChoice::RgxDirect);
        assert!(res.reason.contains("single regular file"));
    }

    #[test]
    fn test_stdin_target() {
        let mut args = dummy_args();
        args.paths = vec!["-".to_string()];
        let res = AutoDetector::detect(&args);
        assert_eq!(res.engine, EngineChoice::RgxDirect);
        assert!(res.reason.contains("stdin"));
    }

    #[test]
    fn test_unindexed_directory() {
        let mut args = dummy_args();
        args.paths = vec!["src".to_string()];
        let res = AutoDetector::detect(&args);
        // Assuming no .rgx-tv in src/
        if AutoDetector::find_store(&args).is_none() {
            assert_eq!(res.engine, EngineChoice::RgxDirect);
            assert!(res.reason.contains("unindexed directory tree"));
        }
    }

    #[test]
    fn test_2d_venturi_routing_decisions() {
        let mut args = dummy_args();
        args.json_path = vec!["user.name".to_string()];
        let res = AutoDetector::detect(&args);
        assert_eq!(
            res.engine,
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier1)
        );
        assert_eq!(res.engine.as_str(), "tesla-venturi");
        assert_eq!(res.engine.display_label(), "tesla-venturi [venturi-t1]");

        let mut args = dummy_args();
        args.facts_index = Some(".".to_string());
        let res = AutoDetector::detect(&args);
        assert_eq!(
            res.engine,
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2)
        );
        assert_eq!(res.engine.display_label(), "tesla-venturi [venturi-t2]");

        let mut args = dummy_args();
        args.engine = Some("venturi-t2".to_string());
        let res = AutoDetector::detect(&args);
        assert_eq!(
            res.engine,
            EngineChoice::TeslaVenturi(TeslaVenturiRoute::VenturiTier2)
        );
    }
}
