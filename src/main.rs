// SPDX-License-Identifier: AGPL-3.0-only

//! `rgx` binary entry point: ripgrep-compatible search with in-process content adapters.
//!
//! Files claimed by an adapter are decoded through the `rgx-core` adapter pipeline
//! and searched in memory; unclaimed files are searched directly on disk via
//! buffered reads or memory mapping (`src/mmap.rs`).

use rgx_core::Result;

mod adapters;
mod cache;
mod cli;
mod cli_args;
mod deque;
mod detector;
mod engine;
mod index_cmd;
mod inspect;
mod mcp_cmd;
mod pick;
mod rc;
mod search;
mod serve;
mod sinks;
mod tv_cmd;
mod type_db;
mod walk;

use std::sync::Arc;

#[cfg(feature = "adapters-archive")]
use crate::adapters::apply_env_archive_budget;
use crate::adapters::{build_registry_for_args, registry};
use crate::cli::{Shell, generate_completion};
use crate::cli_args::{
    Args, app, build_type_filter, fixup_args, unknown_type_error, unknown_type_name,
};
use crate::index_cmd::{
    build_facts_index, build_token_index, export_facts_index, query_facts_index, query_with_index,
};
use crate::mcp_cmd::mcp_serve;
use crate::search::{reject_uncompilable_pattern, run_query};
use crate::tv_cmd::verify_and_report;

#[cfg(all(windows, feature = "mimalloc"))]
#[global_allocator]
pub(crate) static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let out = run();
    engine::stats::report();
    // Match ripgrep exit codes: 0 = match, 1 = no match, 2 = error.
    if let Err(e) = out {
        eprintln!("Error: {e:?}");
        std::process::exit(2);
    }
}

pub(crate) fn run() -> Result<()> {
    let mut args = Args::parse();
    #[cfg(feature = "adapters-archive")]
    apply_env_archive_budget();
    if let Some(shell) = &args.completions {
        let Some(shell) = Shell::from_name(shell) else {
            rgx_core::bail!("--completions: no generator for {shell}");
        };
        print!("{}", generate_completion(&app(), shell));
        return Ok(());
    }
    if args.formats {
        inspect::print_formats(args.json);
        return Ok(());
    }
    if let Some(ref target) = args.inspect {
        return inspect::inspect_file(target, &args);
    }
    if let Some(ref target) = args.outline {
        return inspect::outline_file(target, &args);
    }
    if let Some(ref target) = args.extract {
        return inspect::extract_file(target, &args);
    }
    if args.doctor {
        return inspect::run_doctor(&args);
    }
    if let Some(ref client) = args.mcp_config {
        return inspect::print_mcp_config(client, &args);
    }
    if args.cpu_tier {
        let profile = rgx_core::detect::probe_profile();
        let tier = rgx_core::detect::decide_tier(profile);
        if args.json {
            println!(
                "{{\"os\":\"{}\",\"arch\":\"{}\",\"tier\":\"{}\",\"authentic_amd\":{},\"family\":{},\"v3\":{},\"zen_avx512\":{}}}",
                std::env::consts::OS,
                std::env::consts::ARCH,
                tier.name(),
                profile.authentic_amd,
                profile.family,
                profile.v3,
                profile.zen_avx512
            );
        } else {
            println!("{}", tier.name());
        }
        return Ok(());
    }
    if args.serve {
        if args.mcp {
            rgx_core::bail!(
                "--mcp and --serve cannot be combined: both speak a protocol on stdin, and only one of them can own it"
            );
        }
        if args.pattern.is_some() || !args.paths.is_empty() {
            rgx_core::bail!(
                "--serve takes no query of its own; queries arrive on stdin, one JSON argv-array per line"
            );
        }
        if args.pick {
            rgx_core::bail!(
                "--serve and --pick cannot be combined: --serve owns stdin and never exits"
            );
        }
        let registry = Arc::new(registry());
        return serve::serve(&registry);
    }
    if args.mcp {
        if args.serve {
            rgx_core::bail!(
                "--mcp and --serve cannot be combined: both speak a protocol on stdin, and only one of them can own it"
            );
        }
        if args.pattern.is_some() || !args.paths.is_empty() {
            rgx_core::bail!(
                "--mcp takes no query of its own; requests arrive on stdin, one JSON-RPC object per line"
            );
        }
        if args.pick {
            rgx_core::bail!(
                "--mcp and --pick cannot be combined: --mcp owns stdin and never exits"
            );
        }
        let registry = Arc::new(build_registry_for_args(&args)?);
        return mcp_serve(&registry, &args);
    }
    fixup_args(&mut args);
    reject_uncompilable_pattern(&args);
    if let Some(name) = unknown_type_name(&args) {
        eprintln!("rgx: {}", unknown_type_error(&args, &name));
        std::process::exit(2);
    }
    if args.cache_clear || args.cache_prune {
        let dir = cache::locate(args.cache.as_deref())?;
        let (removed, freed) = if args.cache_clear {
            cache::clear(&dir)?
        } else {
            cache::prune(
                &dir,
                std::time::Duration::from_secs(args.cache_max_age as u64 * 86_400),
                cache::MAX_BYTES,
            )?
        };
        eprintln!(
            "rgx: {removed} cache entries removed from {} ({freed} bytes)",
            dir.display()
        );
        return Ok(());
    }
    if args.type_list {
        let filter = build_type_filter(&args)
            .unwrap_or_else(|| walk::TypeFilter::new(type_db::TypeDb::with_defaults(), Vec::new()));
        for name in filter.db().type_names() {
            println!("{name}");
        }
        return Ok(());
    }
    if args.tv_build {
        let target = args.paths.first().map(|s| s.as_str()).unwrap_or(".");
        let store_dir = match &args.tv_store {
            Some(s) => std::path::PathBuf::from(s),
            None => std::path::Path::new(target).join(".rgx-tv"),
        };
        eprintln!(
            "rgx: building pack store for '{}' -> '{}'...",
            target,
            store_dir.display()
        );
        let reg = Arc::new(registry());
        tv_cmd::build_pack_store(&args, &reg, target, &store_dir)?;
        return Ok(());
    }
    if let Some(pattern) = args.tv_verify.clone() {
        let target = args.paths.first().map(|s| s.as_str()).unwrap_or(".");
        let store_dir = match &args.tv_store {
            Some(s) => std::path::PathBuf::from(s),
            None => std::path::Path::new(target).join(".rgx-tv"),
        };
        return verify_and_report(&store_dir, &pattern, &args);
    }
    if args.index_build.is_some() {
        return build_token_index(&args);
    }
    if let Some(index_dir) = args.index_dir.clone() {
        return query_with_index(&args, &index_dir);
    }
    if args.facts_build.is_some() {
        return build_facts_index(&args);
    }
    if let Some(index_dir) = args.facts_index.clone() {
        if args.facts_export.is_some() {
            return export_facts_index(&args);
        }
        return query_facts_index(&args, &index_dir);
    }
    if args.facts_export.is_some() {
        return export_facts_index(&args);
    }
    if args.sort.as_deref() == Some("modified") && !args.list_files {
        rgx_core::bail!("--sort modified orders the --files listing; a search needs --sort path");
    }
    if args.pattern.is_none() && !args.list_files && !args.empty_pattern_file {
        rgx_core::bail!(
            "no pattern given (usage: rgx [OPTIONS] PATTERN [PATHS...], or rgx --files)\n\
             Try:\n  \
               rgx \"invoice\" ~/Documents    # search inside PDFs, Office docs, archives, and text\n  \
               rgx --inspect file.pdf         # inspect adapter, filterable facts, and preview\n  \
               rgx -h                         # quick usage guide"
        );
    }
    let registry = Arc::new(build_registry_for_args(&args)?);
    if args.pick {
        let query = args.clone();
        let reg = Arc::clone(&registry);
        let req = pick::Request {
            args: &args.fzf_args,
            binary: args.fzf_binary.as_deref(),
        };
        let code = match pick::pick(Box::new(move |w| run_query(&query, &reg, w, true)), &req) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: {e:#}");
                2
            }
        };
        engine::stats::report();
        std::process::exit(code);
    }
    let mut out = std::io::stdout();
    let any = run_query(&args, &registry, &mut out, true)?;
    // Emit opt-in diagnostics before `process::exit` bypasses `main`'s tail.
    engine::stats::report();
    let mask = rgx_core::maskstats::snapshot();
    if !mask.is_empty() {
        eprintln!("{}", mask.summary());
    }
    if args.cache.is_some() {
        eprintln!("{}", cache::Cache::summary());
    }
    walk::print_walk_stats();
    std::process::exit(if any { 0 } else { 1 });
}
