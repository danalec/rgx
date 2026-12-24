// SPDX-License-Identifier: AGPL-3.0-only

//! Long-lived `--serve` protocol loop (JSON argv arrays and `multi_search` queries).

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};

use rgx_core::{Ctx, Registry, Result};

use crate::adapters::build_registry_for_args;
use crate::cli_args::{
    Args, build_type_filter, fixup_args, parse_size, unknown_type_error, unknown_type_name,
};
use crate::engine::Searcher as CompatSearcher;
use crate::search::{
    MAGIC_PROBE, build_walk_overrides, check_pattern, make_searcher, run_query, unit_is_binary,
};
use crate::sinks::{
    HitSink, LineKind, clean_explicit_path, is_explicit_path, json_esc, slash_path,
};
use crate::walk::{Builder as WalkBuilder, WalkState};

/// Write one serve-mode response sentinel.
fn serve_end(
    stdout: &std::io::Stdout,
    seq: u64,
    tag: &str,
    status: i32,
    matched: bool,
    error: Option<&str>,
) {
    use std::io::Write as _;
    let mut buf = Vec::with_capacity(error.map_or(96, |e| e.len() + 112));
    rgx_core::tanukijson::JsonWriter::new(&mut buf)
        .object(|w| {
            w.field_str("rgx", "end")
                .field_u64("seq", seq)
                .field_str("tag", tag)
                .field_i64("status", i64::from(status))
                .field_bool("matched", matched);
            if let Some(e) = error {
                w.field_str("error", e);
            }
        })
        .finish_line();
    let mut out = stdout.lock();
    let _ = out.write_all(&buf);
    out.flush().ok();
}

const MAX_SERVE_MULTI_PATTERNS: usize = 32;
const MAX_SERVE_LINE_BYTES: usize = 1 << 20;
const MAX_SERVE_TOKENS: usize = 4096;

pub(crate) enum ServeQuery {
    Cli(Vec<String>),
    Multi {
        patterns: Vec<String>,
        paths: Vec<String>,
        extra_args: Vec<String>,
    },
}

pub(crate) fn reject_terminal_only_flag(a: &Args) -> Option<&'static str> {
    if a.completions.is_some() {
        Some("--completions writes to the terminal, not to a query answer")
    } else if a.cpu_tier {
        Some("--cpu-tier writes to the terminal, not to a query answer")
    } else if a.formats {
        Some("--formats writes to the terminal, not to a query answer")
    } else if a.inspect.is_some() {
        Some("--inspect describes one file for the terminal, not a query answer")
    } else if a.outline.is_some() {
        Some("--outline describes one file for the terminal, not a query answer")
    } else if a.extract.is_some() {
        Some("--extract prints one file for the terminal, not a query answer")
    } else if a.doctor {
        Some("--doctor reports diagnostics to the terminal, not a query answer")
    } else if a.mcp_config.is_some() {
        Some("--mcp-config writes to the terminal, not to a query answer")
    } else {
        None
    }
}

fn read_json_string_array_od(
    val: rgx_core::tanukijson::TokenValue<'_, '_, '_>,
    field: &str,
    str_buf: &mut Vec<u8>,
) -> std::result::Result<
    std::result::Result<Vec<String>, String>,
    rgx_core::tanukijson::JsonParseError,
> {
    if val.peek_byte()? != b'[' {
        val.skip();
        return Ok(Err(format!("'{field}' must be a JSON array of strings")));
    }
    let mut arr = val.array()?;
    let mut out = Vec::new();
    while let Some(elem) = arr.next_str_in(str_buf)? {
        let Some(s) = elem else {
            return Ok(Err(format!("'{field}' elements must be strings")));
        };
        if out.len() == MAX_SERVE_TOKENS {
            return Ok(Err(format!(
                "'{field}' accepts at most {MAX_SERVE_TOKENS} items per query"
            )));
        }
        out.push(s.to_string());
    }
    Ok(Ok(out))
}

#[cfg(test)]
pub(crate) fn parse_serve_query(line: &str) -> std::result::Result<ServeQuery, String> {
    let mut scratch = rgx_core::tanukijson::ParserScratch::new();
    parse_serve_query_with_scratch(line, &mut scratch)
}

pub(crate) fn parse_serve_query_with_scratch(
    line: &str,
    scratch: &mut rgx_core::tanukijson::ParserScratch,
) -> std::result::Result<ServeQuery, String> {
    if line.len() > MAX_SERVE_LINE_BYTES {
        return Err(format!(
            "query line exceeds maximum size ({MAX_SERVE_LINE_BYTES} bytes)"
        ));
    }
    let mut key_buf = Vec::new();
    let mut str_buf = Vec::new();
    rgx_core::tanukijson::TokenOndemand::with_scratch(line, scratch, |od| {
        let root = od.root()?;
        match root.peek_byte()? {
            b'[' => {
                let mut arr = root.array()?;
                let mut tokens = Vec::new();
                while let Some(elem) = arr.next_str_in(&mut str_buf)? {
                    let Some(s) = elem else {
                        return Ok(Err("CLI token array elements must be strings".to_string()));
                    };
                    if tokens.len() == MAX_SERVE_TOKENS {
                        return Ok(Err(format!(
                            "CLI token array accepts at most {MAX_SERVE_TOKENS} tokens per query"
                        )));
                    }
                    tokens.push(s.to_string());
                }
                drop(arr);
                od.finish()?;
                Ok(Ok(ServeQuery::Cli(tokens)))
            }
            b'{' => {
                let mut obj = root.object()?;
                let mut patterns: Option<Vec<String>> = None;
                let mut paths: Option<Vec<String>> = None;
                let mut extra_args: Option<Vec<String>> = None;
                while let Some((key, val)) = obj.next_field_in(&mut key_buf)? {
                    match key {
                        "multi_search" => match read_json_string_array_od(val, "multi_search", &mut str_buf)? {
                            Ok(v) => patterns = Some(v),
                            Err(e) => return Ok(Err(e)),
                        },
                        "paths" => match read_json_string_array_od(val, "paths", &mut str_buf)? {
                            Ok(v) => paths = Some(v),
                            Err(e) => return Ok(Err(e)),
                        },
                        "args" => match read_json_string_array_od(val, "args", &mut str_buf)? {
                            Ok(v) => extra_args = Some(v),
                            Err(e) => return Ok(Err(e)),
                        },
                        _ => val.skip(),
                    }
                }
                drop(obj);
                od.finish()?;
                let Some(patterns) = patterns else {
                    return Ok(Err(
                        "object query must contain a 'multi_search' array".to_string()
                    ));
                };
                if patterns.is_empty() {
                    return Ok(Err(
                        "'multi_search' must contain at least one pattern".to_string()
                    ));
                }
                if patterns.len() > MAX_SERVE_MULTI_PATTERNS {
                    return Ok(Err(format!(
                        "'multi_search' accepts at most {MAX_SERVE_MULTI_PATTERNS} patterns per query"
                    )));
                }
                if patterns.iter().any(|p| p.is_empty()) {
                    return Ok(Err(
                        "'multi_search' patterns must be non-empty strings".to_string()
                    ));
                }
                let mut paths = paths.unwrap_or_default();
                if paths.is_empty() {
                    paths.push(".".to_string());
                }
                let extra_args = extra_args.unwrap_or_default();
                Ok(Ok(ServeQuery::Multi {
                    patterns,
                    paths,
                    extra_args,
                }))
            }
            _ => {
                root.skip();
                od.finish()?;
                Ok(Err(
                    "query must be a JSON array or {\"multi_search\": [...]}".to_string()
                ))
            }
        }
    })
    .map_err(|e| format!("invalid JSON query: {e}"))?
}

fn run_serve_multi_search(
    patterns: &[String],
    paths: &[String],
    args: &Args,
    pat_args_list: &[Args],
    registry: &Arc<Registry>,
    out: &mut (dyn std::io::Write + Send),
) -> Result<bool> {
    if paths.iter().any(|p| p == "-") {
        rgx_core::bail!(
            "stdin search is unavailable in --serve mode (the query stream owns stdin); pass explicit paths"
        );
    }
    let filter = match args.filter.as_deref() {
        Some(expr) => {
            Some(rgx_core::filter::Filter::parse(expr).map_err(|e| rgx_core::anyhow!("{e}"))?)
        }
        None => None,
    };
    let max_file_size = parse_size(&args.max_filesize)? as usize;
    let ctx = Arc::new(Ctx {
        max_depth: args.max_adapter_depth,
        max_members: crate::search::MAX_ARCHIVE_MEMBERS,
        max_file_size,
        filter,
        facts_sink: None,
    });
    let explicit_paths: Arc<std::collections::HashSet<String>> = Arc::new(
        paths
            .iter()
            .filter(|p| !Path::new(p).is_dir())
            .map(|p| clean_explicit_path(Path::new(p)))
            .collect(),
    );
    let walk_overrides = build_walk_overrides(args, true)?;

    let mut builder = WalkBuilder::new(&paths[0]);
    for p in &paths[1..] {
        builder.add(p);
    }
    builder
        .hidden(args.no_hidden)
        .parents(!args.no_ignore)
        .git_ignore(!args.no_ignore)
        .git_global(!args.no_ignore)
        .git_exclude(!args.no_ignore)
        .follow_links(args.follow)
        .max_depth(args.max_depth)
        .overrides(walk_overrides);
    if let Some(tf) = build_type_filter(args) {
        builder.type_filter(tf);
    }
    let requested = args.threads.unwrap_or(0);
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let walk = builder
        .threads(if requested > 0 { requested } else { hw })
        .build_parallel();

    let any_matched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let quiet = args.quiet;
    let registry_shared = Arc::clone(registry);
    let ctx_shared = Arc::clone(&ctx);
    let explicit_shared = Arc::clone(&explicit_paths);
    let base_args = args.clone();

    let (tx, rx) = mpsc::channel::<String>();
    let any = std::thread::scope(|scope| {
        let printer = scope.spawn(move || {
            let mut wrote = false;
            for line in rx {
                wrote = true;
                out.write_all(line.as_bytes()).ok();
            }
            out.flush().ok();
            wrote
        });

        walk.run(|| {
            let txw = tx.clone();
            let registry = Arc::clone(&registry_shared);
            let ctx = Arc::clone(&ctx_shared);
            let explicit_paths = Arc::clone(&explicit_shared);
            let base_args = base_args.clone();
            let any_ref = Arc::clone(&any_matched);
            let mut founds: Vec<rgx_core::Found> = Vec::new();
            let mut search_units: Vec<(String, CompatSearcher, HitSink)> = pat_args_list
                .iter()
                .enumerate()
                .map(|(i, p_args)| {
                    let mut text_args = p_args.clone();
                    text_args.text = true;
                    let searcher = make_searcher(&text_args);
                    let sink = HitSink::new(&text_args, HitSink::build_byte(&text_args));
                    (patterns[i].clone(), searcher, sink)
                })
                .collect();

            Box::new(move |entry| {
                if quiet && any_ref.load(Ordering::Relaxed) {
                    return WalkState::Quit;
                }
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    return WalkState::Continue;
                }
                let path = entry.path();
                let explicit = is_explicit_path(&explicit_paths, path);
                let keep_binary = base_args.text || explicit;
                if !explicit
                    && let Ok(meta) = std::fs::metadata(path)
                    && meta.len() as usize > ctx.max_file_size
                {
                    return WalkState::Continue;
                }
                let Ok(file) = std::fs::File::open(path) else {
                    return WalkState::Continue;
                };
                let mut data = Vec::new();
                if !explicit {
                    use std::io::Read as _;
                    if file
                        .take(ctx.max_file_size as u64 + 1)
                        .read_to_end(&mut data)
                        .is_err()
                        || data.len() > ctx.max_file_size
                    {
                        return WalkState::Continue;
                    }
                } else {
                    use std::io::Read as _;
                    let mut file = file;
                    if file.read_to_end(&mut data).is_err() {
                        return WalkState::Continue;
                    }
                }
                let path_str = slash_path(&path.to_string_lossy());
                let need_pipeline = registry.may_claim_for_path(&path_str)
                    || (registry.has_magic_claimants()
                        && registry.claims_magic(&data[..data.len().min(MAGIC_PROBE)]))
                    || ctx.wants_filter();

                let mut emit_unit = |u_path: &str, u_via: &'static str, u_bytes: &[u8]| {
                    let mut sections: Option<Vec<rgx_core::semantic::Section>> = None;
                    for (pat, searcher, sink) in &mut search_units {
                        if searcher.search_slice(u_bytes, sink).is_err() {
                            sink.reset();
                            continue;
                        }
                        if let Some(hit) = sink.take_hit(|| u_path.to_string(), u_via) {
                            let secs = sections
                                .get_or_insert_with(|| rgx_core::semantic::find_sections(u_via, u_bytes));
                            for line in &hit.lines {
                                if line.kind != LineKind::Match {
                                    continue;
                                }
                                any_ref.store(true, Ordering::Relaxed);
                                let sec_json = rgx_core::semantic::section_for_offset(
                                    secs,
                                    line.offset as usize,
                                )
                                .map(|s| format!("\"{}\"", json_esc(&s.label)))
                                .unwrap_or_else(|| "null".to_string());
                                let text = String::from_utf8_lossy(line.as_bytes(&hit.bytes));
                                let rec = format!(
                                    "{{\"type\":\"multi_match\",\"pattern\":\"{}\",\"path\":\"{}\",\"adapter\":\"{}\",\"line_number\":{},\"section\":{},\"text\":\"{}\"}}\n",
                                    json_esc(pat),
                                    json_esc(u_path),
                                    json_esc(u_via),
                                    line.line_number,
                                    sec_json,
                                    json_esc(&text),
                                );
                                if txw.send(rec).is_err() || quiet {
                                    return false;
                                }
                            }
                        }
                    }
                    true
                };

                if need_pipeline && quiet {
                    let mut quit = false;
                    let _ = rgx_core::process_each(
                        &registry,
                        &path_str,
                        &data,
                        0,
                        &ctx,
                        &mut |found| {
                            if found.path == path_str
                                && found.via == "raw"
                                && !keep_binary
                                && unit_is_binary(&base_args, &found.bytes)
                            {
                                return true;
                            }
                            if !emit_unit(&found.path, found.via, &found.bytes) {
                                quit = true;
                                return false;
                            }
                            true
                        },
                    );
                    if quit {
                        return WalkState::Quit;
                    }
                } else if need_pipeline {
                    founds.clear();
                    let _ = rgx_core::process(&registry, &path_str, &data, 0, &ctx, &mut founds);
                    for found in &founds {
                        if found.path == path_str
                            && found.via == "raw"
                            && !keep_binary
                            && unit_is_binary(&base_args, &found.bytes)
                        {
                            continue;
                        }
                        if !emit_unit(&found.path, found.via, &found.bytes) {
                            return WalkState::Quit;
                        }
                    }
                } else if (keep_binary || !unit_is_binary(&base_args, &data))
                    && !emit_unit(&path_str, "raw", &data)
                {
                    return WalkState::Quit;
                }
                WalkState::Continue
            })
        });

        drop(tx);
        printer.join().unwrap_or(false) || any_matched.load(Ordering::Relaxed)
    });
    Ok(any)
}

pub(crate) fn serve(registry: &Arc<Registry>) -> Result<()> {
    use std::io::{BufRead, Read as _};
    struct ResidentTvGuard;
    impl Drop for ResidentTvGuard {
        fn drop(&mut self) {
            crate::tv_cmd::set_resident_tv_cache_enabled(false);
        }
    }
    crate::tv_cmd::set_resident_tv_cache_enabled(true);
    let _tv_cache_guard = ResidentTvGuard;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let tag = format!(
        "{:016x}",
        (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0))
            ^ (u64::from(std::process::id()) << 32)
    );
    let mut seq: u64 = 0;
    {
        use std::io::Write as _;
        let mut out = stdout.lock();
        writeln!(
            out,
            "{{\"rgx\":\"ready\",\"tag\":\"{tag}\",\"pid\":{}}}",
            std::process::id()
        )
        .ok();
        out.flush().ok();
    }
    let mut reader = stdin.lock();
    let mut line_buf: Vec<u8> = Vec::new();
    let mut scratch = rgx_core::tanukijson::ParserScratch::new();
    loop {
        line_buf.clear();
        let n = reader
            .by_ref()
            .take((MAX_SERVE_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            break;
        }
        let oversized = line_buf.len() > MAX_SERVE_LINE_BYTES && !line_buf.ends_with(b"\n");
        if oversized {
            // Drain the remainder of the oversized line so framing stays aligned.
            let mut sink = [0u8; 4096];
            loop {
                let avail = reader.fill_buf()?;
                if avail.is_empty() {
                    break;
                }
                if let Some(nl) = rgx_core::memchr::memchr(b'\n', avail) {
                    reader.consume(nl + 1);
                    break;
                }
                let step = avail.len().min(sink.len());
                sink[..step].copy_from_slice(&avail[..step]);
                reader.consume(step);
            }
            seq += 1;
            serve_end(
                &stdout,
                seq,
                &tag,
                2,
                false,
                Some("query line exceeds maximum size"),
            );
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            seq += 1;
            serve_end(&stdout, seq, &tag, 2, false, Some("invalid UTF-8 query"));
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        seq += 1;
        let query = match parse_serve_query_with_scratch(line, &mut scratch) {
            Ok(q) => q,
            Err(err) => {
                serve_end(&stdout, seq, &tag, 2, false, Some(&err));
                continue;
            }
        };
        let tokens = match query {
            ServeQuery::Cli(tokens) => tokens,
            ServeQuery::Multi {
                patterns,
                paths,
                extra_args,
            } => {
                let cli_tokens = std::iter::once("rgx".to_string())
                    .chain(extra_args)
                    .chain(std::iter::once("--".to_string()))
                    .chain(std::iter::once(patterns[0].clone()))
                    .chain(paths.iter().cloned());
                let mut qargs = match Args::try_parse_from(cli_tokens) {
                    Ok(a) => a,
                    Err(e) => {
                        serve_end(&stdout, seq, &tag, 2, false, Some(&e));
                        continue;
                    }
                };
                if let Some(msg) = reject_terminal_only_flag(&qargs) {
                    serve_end(&stdout, seq, &tag, 2, false, Some(msg));
                    continue;
                }
                fixup_args(&mut qargs);
                if let Some(name) = unknown_type_name(&qargs) {
                    serve_end(
                        &stdout,
                        seq,
                        &tag,
                        2,
                        false,
                        Some(&unknown_type_error(&qargs, &name)),
                    );
                    continue;
                }
                let qreg_storage;
                let effective_reg = if qargs.no_adapters || !qargs.adapters.is_empty() {
                    match build_registry_for_args(&qargs) {
                        Ok(r) => {
                            qreg_storage = Arc::new(r);
                            &qreg_storage
                        }
                        Err(e) => {
                            serve_end(&stdout, seq, &tag, 2, false, Some(&e.to_string()));
                            continue;
                        }
                    }
                } else {
                    registry
                };
                let mut pat_args_list: Vec<Args> = Vec::with_capacity(patterns.len());
                let mut pat_err: Option<String> = None;
                for pat in &patterns {
                    let mut p_args = qargs.clone();
                    p_args.pattern = Some(pat.clone());
                    if let Err(e) = check_pattern(&p_args) {
                        pat_err = Some(e);
                        break;
                    }
                    pat_args_list.push(p_args);
                }
                if let Some(err) = pat_err {
                    serve_end(&stdout, seq, &tag, 2, false, Some(&err));
                    continue;
                }
                {
                    use std::io::Write as _;
                    let mut out = stdout.lock();
                    writeln!(out, "{{\"rgx\":\"begin\",\"seq\":{seq},\"tag\":\"{tag}\"}}").ok();
                    out.flush().ok();
                }
                let mut qout = std::io::stdout();
                match run_serve_multi_search(
                    &patterns,
                    &paths,
                    &qargs,
                    &pat_args_list,
                    effective_reg,
                    &mut qout,
                ) {
                    Ok(true) => serve_end(&stdout, seq, &tag, 0, true, None),
                    Ok(false) => serve_end(&stdout, seq, &tag, 1, false, None),
                    Err(e) => serve_end(&stdout, seq, &tag, 2, false, Some(&e.to_string())),
                }
                continue;
            }
        };
        let mut qargs = match Args::try_parse_from(std::iter::once("rgx".to_string()).chain(tokens))
        {
            Ok(a) => {
                if let Some(msg) = reject_terminal_only_flag(&a) {
                    serve_end(&stdout, seq, &tag, 2, false, Some(msg));
                    continue;
                }
                a
            }
            Err(e) => {
                serve_end(&stdout, seq, &tag, 2, false, Some(&e));
                continue;
            }
        };
        fixup_args(&mut qargs);
        if qargs.pattern.is_none() && !qargs.list_files && !qargs.empty_pattern_file {
            serve_end(&stdout, seq, &tag, 2, false, Some("no pattern given"));
            continue;
        }
        if let Err(e) = check_pattern(&qargs) {
            serve_end(&stdout, seq, &tag, 2, false, Some(&e));
            continue;
        }
        if let Some(name) = unknown_type_name(&qargs) {
            serve_end(
                &stdout,
                seq,
                &tag,
                2,
                false,
                Some(&unknown_type_error(&qargs, &name)),
            );
            continue;
        }
        let qreg_storage;
        let effective_reg = if qargs.no_adapters || !qargs.adapters.is_empty() {
            match build_registry_for_args(&qargs) {
                Ok(r) => {
                    qreg_storage = Arc::new(r);
                    &qreg_storage
                }
                Err(e) => {
                    serve_end(&stdout, seq, &tag, 2, false, Some(&e.to_string()));
                    continue;
                }
            }
        } else {
            registry
        };
        {
            use std::io::Write as _;
            let mut out = stdout.lock();
            writeln!(out, "{{\"rgx\":\"begin\",\"seq\":{seq},\"tag\":\"{tag}\"}}").ok();
            out.flush().ok();
        }
        let mut qout = std::io::stdout();
        match run_query(&qargs, effective_reg, &mut qout, false) {
            Ok(true) => serve_end(&stdout, seq, &tag, 0, true, None),
            Ok(false) => serve_end(&stdout, seq, &tag, 1, false, None),
            Err(e) => serve_end(&stdout, seq, &tag, 2, false, Some(&e.to_string())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_query_enforces_token_and_line_caps() {
        let big_line = format!("[\"{}\"]", "a".repeat(MAX_SERVE_LINE_BYTES + 8));
        assert!(parse_serve_query(&big_line).is_err());

        let too_many = format!(
            "[{}]",
            std::iter::repeat_n("\"x\"", MAX_SERVE_TOKENS + 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(parse_serve_query(&too_many).is_err());
    }

    #[test]
    fn serve_query_token_ondemand_parses_cli_and_multi_search_with_escapes() {
        let cli = parse_serve_query(r#"["--json","foo\"bar","src/main.rs"]"#).unwrap();
        match cli {
            ServeQuery::Cli(tokens) => {
                assert_eq!(tokens, vec!["--json", "foo\"bar", "src/main.rs"]);
            }
            ServeQuery::Multi { .. } => panic!("expected CLI query"),
        }
        assert!(parse_serve_query(r#"["ok", 42]"#).is_err());
        assert!(parse_serve_query(r#"["ok"] trailing"#).is_err());

        let multi = parse_serve_query(
            r#"{"ignored":[1,{"x":true}],"multi_search":["alpha","beta\\n"],"paths":["docs"],"args":["-i"]}"#,
        )
        .unwrap();
        match multi {
            ServeQuery::Multi {
                patterns,
                paths,
                extra_args,
            } => {
                assert_eq!(patterns, vec!["alpha", "beta\\n"]);
                assert_eq!(paths, vec!["docs"]);
                assert_eq!(extra_args, vec!["-i"]);
            }
            ServeQuery::Cli(_) => panic!("expected multi_search query"),
        }
        assert!(parse_serve_query(r#"{"multi_search":["ok"],"paths":123}"#).is_err());
    }
}
