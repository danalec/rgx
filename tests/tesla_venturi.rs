// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end tests for Tesla–Venturi features (`--json-path`, `--engine venturi`,
//! NDJSON Tesla prefiltering, and Venturi Tier 2 facts queries).

use std::path::PathBuf;
use std::process::Command;

mod common;

fn rgx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rgx"))
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = common::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    dir
}

#[test]
fn json_path_vaults_unrequested_fields_and_matches_target_fields() {
    let dir = scratch_dir("tv-json-path");
    let json_path = dir.join("doc.json");
    let mut payload = String::from(r#"{"junk":["#);
    for i in 0..300 {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&format!(r#"{{"secret":"needle","idx":{i}}}"#));
    }
    payload.push_str(r#"],"user":{"name":"alice","role":"maintainer"},"count":42}"#);
    std::fs::write(&json_path, payload).unwrap();

    // Searching vaulted fields via `--json-path user.name` must NOT match `"needle"` inside `junk`.
    let miss = rgx()
        .args(["--no-config", "--json-path", "user.name", "--", "needle"])
        .arg(&json_path)
        .output()
        .unwrap();
    assert_eq!(
        miss.status.code(),
        Some(1),
        "vaulted subtree matched unexpectedly: stdout={} stderr={}",
        String::from_utf8_lossy(&miss.stdout),
        String::from_utf8_lossy(&miss.stderr)
    );

    // Searching projected field `/user/name` finds `alice`.
    let hit = rgx()
        .args([
            "--no-config",
            "--json-path",
            "/user/name",
            "--json-path",
            "count",
            "--explain-engine",
            "--",
            "alice",
        ])
        .arg(&json_path)
        .output()
        .unwrap();
    assert_eq!(hit.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&hit.stdout);
    let stderr = String::from_utf8_lossy(&hit.stderr);
    assert!(stdout.contains("/user/name: alice"), "{stdout}");
    assert!(stderr.contains("venturi-t1"), "{stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ndjson_projection_and_tesla_prefilter_preserve_exact_line_numbers() {
    let dir = scratch_dir("tv-ndjson");
    let nd = dir.join("events.jsonl");
    std::fs::write(
        &nd,
        concat!(
            "{\"id\":1,\"status\":\"ok\",\"msg\":\"alpha\"}\n",
            "{\"id\":2,\"status\":\"error\",\"msg\":\"needle timeout\"}\n",
            "{\"id\":3,\"status\":\"warn\",\"msg\":\"needle ignored\"}\n",
            "{\"id\":4,\"status\":\"error\",\"msg\":\"disk ok\"}\n"
        ),
    )
    .unwrap();

    // 1. `--json-path /status` only sees status fields, so line 2 & line 4 match `error`.
    let proj = rgx()
        .args(["--no-config", "-n", "--json-path", "/status", "--", "error"])
        .arg(&nd)
        .output()
        .unwrap();
    assert_eq!(proj.status.code(), Some(0));
    let out_proj = String::from_utf8_lossy(&proj.stdout);
    assert!(out_proj.contains("2:/status=error"), "{out_proj}");
    assert!(out_proj.contains("4:/status=error"), "{out_proj}");

    // 2. Plain literal search with `--engine tesla-venturi` uses Tesla NDJSON prefilter and matches `-n`.
    let vent = rgx()
        .args([
            "--no-config",
            "-n",
            "-F",
            "--engine",
            "tesla-venturi",
            "--explain-engine",
            "--",
            r#""status":"error""#,
        ])
        .arg(&nd)
        .output()
        .unwrap();
    assert_eq!(vent.status.code(), Some(0));
    let out_vent = String::from_utf8_lossy(&vent.stdout);
    let err_vent = String::from_utf8_lossy(&vent.stderr);
    assert!(out_vent.contains("2:"), "{out_vent}");
    assert!(out_vent.contains("4:"), "{out_vent}");
    assert!(!out_vent.contains("3:"), "{out_vent}");
    assert!(
        err_vent.contains("selected engine: tesla-venturi [venturi-t1]"),
        "{err_vent}"
    );

    // 3. Automated regex NDJSON SIMD prefilter (without `-F`) matches `--engine rgx` parity.
    let re_tv = rgx()
        .args([
            "--no-config",
            "-n",
            "--tesla-venturi",
            "--explain-engine",
            "--",
            r"error.*timeout",
        ])
        .arg(&nd)
        .output()
        .unwrap();
    let re_base = rgx()
        .args([
            "--no-config",
            "-n",
            "--engine",
            "rgx",
            "--",
            r"error.*timeout",
        ])
        .arg(&nd)
        .output()
        .unwrap();
    assert_eq!(re_tv.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&re_tv.stdout),
        String::from_utf8_lossy(&re_base.stdout)
    );
    let err_re = String::from_utf8_lossy(&re_tv.stderr);
    assert!(
        err_re.contains("selected engine: tesla-venturi [venturi-t1]"),
        "{err_re}"
    );

    // 4. Alternation without a required literal still returns exact baseline matches.
    let alt_tv = rgx()
        .args([
            "--no-config",
            "-n",
            "--engine",
            "tesla-venturi",
            "--",
            "alpha|timeout",
        ])
        .arg(&nd)
        .output()
        .unwrap();
    let alt_base = rgx()
        .args([
            "--no-config",
            "-n",
            "--engine",
            "rgx",
            "--",
            "alpha|timeout",
        ])
        .arg(&nd)
        .output()
        .unwrap();
    assert_eq!(alt_tv.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&alt_tv.stdout),
        String::from_utf8_lossy(&alt_base.stdout)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unified_tesla_venturi_automates_simd_pack_store_and_facts_lanes() {
    let dir = scratch_dir("tv-unified-engine");
    let src = dir.join("sample.rs");
    std::fs::write(&src, "fn main() { let simd_lane = 42; }\n").unwrap();

    // 1. Single regular file under `--engine tesla-venturi` selects `simd-direct`.
    let direct = rgx()
        .args([
            "--no-config",
            "-c",
            "--engine",
            "tesla-venturi",
            "--explain-engine",
            "--",
            "simd_lane",
        ])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(0));
    let direct_err = String::from_utf8_lossy(&direct.stderr);
    assert!(
        direct_err.contains("selected engine: tesla-venturi [simd-direct]"),
        "expected simd-direct lane on single file: {direct_err}"
    );

    // 2. When a pack store exists, `--tesla-venturi` promotes to `[pack-store]`.
    let build = rgx()
        .args(["--no-config", "--tv-build"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let packed = rgx()
        .args([
            "--no-config",
            "-c",
            "--tesla-venturi",
            "--explain-engine",
            "--",
            "simd_lane",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(packed.status.code(), Some(0));
    let packed_err = String::from_utf8_lossy(&packed.stderr);
    assert!(
        packed_err.contains("selected engine: tesla-venturi [pack-store]"),
        "expected pack-store lane when .rgx-tv exists: {packed_err}"
    );

    // 3. Venturi Tier 2 shredded stripes report `tesla-venturi [venturi-t2]`.
    let fbuild = rgx()
        .args(["--no-config", "--facts-build"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        fbuild.status.success(),
        "{}",
        String::from_utf8_lossy(&fbuild.stderr)
    );

    let facts = rgx()
        .args([
            "--no-config",
            "--engine",
            "tesla-venturi",
            "--explain-engine",
            "--facts-index",
        ])
        .arg(&dir)
        .args(["--filter", "ext:rs"])
        .output()
        .unwrap();
    assert_eq!(facts.status.code(), Some(0));
    let facts_err = String::from_utf8_lossy(&facts.stderr);
    assert!(
        facts_err.contains("selected engine: tesla-venturi [venturi-t2]"),
        "expected venturi-t2 lane for --facts-index: {facts_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tv_and_tesla_venturi_jsonc_sparse_prune_64k_files_and_preserve_unicode_escapes() {
    use std::fmt::Write as _;

    let dir = scratch_dir("tv-jsonc-sparse");
    let corp = dir.join("configs");
    std::fs::create_dir_all(&corp).unwrap();

    for fi in 0..24usize {
        let mut s = String::with_capacity(68 * 1024);
        s.push_str("// service configuration header\n{\n");
        let mode = if fi == 5 {
            "SPARSE_TARGET_ALPHA"
        } else if fi == 17 {
            "\\u0053PARSE_TARGET_ALPHA"
        } else {
            "standard_production"
        };
        let _ = writeln!(
            s,
            "  \"config\": {{ /* inline comment */ \"mode\": \"{mode}\", \"path\": \"C:\\\\srv\\\\node_{fi}\" }},"
        );
        if fi % 3 == 0 && fi != 5 && fi != 17 {
            // Comment-only mention must never match `--json-path /config/mode`.
            s.push_str("  // note: SPARSE_TARGET_ALPHA disabled on this host\n");
        }
        s.push_str("  \"items\": [\n");
        for k in 0..1200usize {
            let _ = writeln!(
                s,
                "    {{\"id\": {k}, \"name\": \"item_{fi}_{k}\", \"active\": true}},"
            );
        }
        s.push_str("  ],\n}\n");
        assert!(s.len() >= 60 * 1024);
        std::fs::write(corp.join(format!("cfg_{fi:02}.jsonc")), s).unwrap();
    }

    // 1. Direct unindexed `--json-path` search (ground truth: only cfg_05 and cfg_17 match).
    let direct = rgx()
        .args([
            "--no-config",
            "--sort",
            "path",
            "--json-path",
            "/config/mode",
            "--",
            "SPARSE_TARGET_ALPHA",
        ])
        .arg(&corp)
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(0));
    let direct_out = String::from_utf8_lossy(&direct.stdout).into_owned();
    let direct_lines: Vec<&str> = direct_out.lines().collect();
    assert_eq!(
        direct_lines.len(),
        2,
        "unexpected direct hits: {direct_out}"
    );
    assert!(direct_lines[0].contains("cfg_05.jsonc") && direct_lines[1].contains("cfg_17.jsonc"));

    // 2. Build `.rgx-tv` pack store (must also publish `subsig.tvs`).
    let build = rgx()
        .args(["--no-config", "--tv-build"])
        .arg(&corp)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(
        corp.join(".rgx-tv").join("subsig.tvs").is_file(),
        "expected sidecar subsig.tvs to be generated by --tv-build"
    );

    // 3. `--tesla-venturi --json-path` automatically promotes to `[pack-store]` and matches `direct` byte-for-byte.
    let tv_auto = rgx()
        .args([
            "--no-config",
            "--tesla-venturi",
            "--explain-engine",
            "--sort",
            "path",
            "--json-path",
            "/config/mode",
            "--",
            "SPARSE_TARGET_ALPHA",
        ])
        .arg(&corp)
        .output()
        .unwrap();
    assert_eq!(tv_auto.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&tv_auto.stdout),
        direct_out,
        "pack-store --json-path must preserve \\u0053 escape hit and ignore comment hits"
    );
    let tv_auto_err = String::from_utf8_lossy(&tv_auto.stderr);
    assert!(
        tv_auto_err.contains("selected engine: tesla-venturi [pack-store]"),
        "expected pack-store promotion for --json-path over .rgx-tv: {tv_auto_err}"
    );

    // 4. `subsig.tvs` prunes 23 of 24 64 KiB `.jsonc` files before search; only `cfg_17.jsonc` (`\u` flag) stands down.
    let miss = rgx()
        .env("RGX_NGRAM_STATS", "1")
        .args([
            "--no-config",
            "--tv",
            "--json-path",
            "/config/mode",
            "--",
            "RARE_ABSENT_OMEGA_999",
        ])
        .arg(&corp)
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(1));
    let miss_err = String::from_utf8_lossy(&miss.stderr);
    assert!(
        miss_err.contains("rgx-ngram: pruned 23 of 24 files before search"),
        "expected subsig.tvs to prune all 23 non-\\u 64 KiB files, got: {miss_err}"
    );

    // 5. `--tv --iglob` and `--tv -T json` filter records identically to direct walk.
    let iglob_out = rgx()
        .args([
            "--no-config",
            "--tv",
            "--iglob",
            "*05.JSONC",
            "--json-path",
            "/config/mode",
            "--",
            "SPARSE_TARGET_ALPHA",
        ])
        .arg(&corp)
        .output()
        .unwrap();
    assert_eq!(iglob_out.status.code(), Some(0));
    let iglob_lines: Vec<&str> = std::str::from_utf8(&iglob_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(iglob_lines.len(), 1);
    assert!(iglob_lines[0].contains("cfg_05.jsonc"));

    let tnot_out = rgx()
        .args(["--no-config", "--tv", "-T", "json", "SPARSE_TARGET_ALPHA"])
        .arg(&corp)
        .output()
        .unwrap();
    assert_eq!(tnot_out.status.code(), Some(1));

    // 6. Incremental `--tv-build` carries forward unchanged `subsig.tvs` entries and signs changed files.
    let p02 = corp.join("cfg_02.jsonc");
    let updated_02 = std::fs::read_to_string(&p02)
        .unwrap()
        .replace("standard_production", "INCREMENTAL_UPDATE_HIT_42");
    std::fs::write(&p02, updated_02).unwrap();

    let rebuild = rgx()
        .args(["--no-config", "--tv-build"])
        .arg(&corp)
        .output()
        .unwrap();
    assert!(rebuild.status.success());

    let inc_hit = rgx()
        .env("RGX_NGRAM_STATS", "1")
        .args([
            "--no-config",
            "--tv",
            "--json-path",
            "/config/mode",
            "--",
            "INCREMENTAL_UPDATE_HIT_42",
        ])
        .arg(&corp)
        .output()
        .unwrap();
    assert_eq!(inc_hit.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&inc_hit.stdout).contains("cfg_02.jsonc"),
        "incremental update must find updated cfg_02.jsonc"
    );
    let inc_err = String::from_utf8_lossy(&inc_hit.stderr);
    assert!(
        inc_err.contains("rgx-ngram: pruned 22 of 24 files before search"),
        "incremental subsig.tvs must prune 22 of 24 files (keeping cfg_02 + \\u cfg_17): {inc_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serve_resident_tv_cache_reuses_warm_mappings_and_auto_invalidates_on_rebuild() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::Stdio;

    let dir = scratch_dir("tv-serve-warm");
    let corp = dir.join("corp");
    std::fs::create_dir_all(&corp).unwrap();

    std::fs::write(
        corp.join("a.jsonc"),
        "// cfg\n{\"mode\":\"WARM_SERVE_HIT_1\"}\n",
    )
    .unwrap();
    std::fs::write(corp.join("b.jsonc"), "// cfg\n{\"mode\":\"ordinary\"}\n").unwrap();

    let build = rgx()
        .args(["--no-config", "--tv-build"])
        .arg(&corp)
        .output()
        .unwrap();
    assert!(build.status.success());

    let mut child = rgx()
        .args(["--no-config", "--serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut ready = String::new();
    stdout.read_line(&mut ready).unwrap();
    assert!(ready.contains("\"rgx\":\"ready\""), "{ready}");

    let corp_str = corp.to_string_lossy().replace('\\', "/");
    let mut ask = |q: &str| -> Vec<String> {
        writeln!(stdin, "{q}").unwrap();
        stdin.flush().unwrap();
        let mut lines = Vec::new();
        loop {
            let mut l = String::new();
            let n = stdout.read_line(&mut l).unwrap();
            assert!(n > 0, "unexpected EOF from --serve");
            let end = l.contains("\"rgx\":\"end\"");
            lines.push(l);
            if end {
                break;
            }
        }
        lines
    };

    // 1. Cold + warm queries over `.rgx-tv` inside the same `--serve` session.
    for _ in 0..2 {
        let out = ask(&format!(
            r#"["--tv","--json-path","/mode","--","WARM_SERVE_HIT_1","{corp_str}"]"#
        ));
        let joined = out.join("");
        assert!(joined.contains("a.jsonc"), "{joined}");
        assert!(joined.contains("\"matched\":true"), "{joined}");
    }

    // 2. Live disk edit without rebuilding `.rgx-tv`: dirty-file overlay answers immediately.
    std::fs::write(
        corp.join("b.jsonc"),
        "// cfg\n{\"mode\":\"DIRTY_SERVE_EDIT\"}\n",
    )
    .unwrap();
    let dirty_out = ask(&format!(
        r#"["--tv","--json-path","/mode","--","DIRTY_SERVE_EDIT","{corp_str}"]"#
    ))
    .join("");
    assert!(dirty_out.contains("b.jsonc"), "{dirty_out}");
    assert!(dirty_out.contains("\"matched\":true"), "{dirty_out}");

    // 3. External `--tv-build` while `--serve` is alive invalidates `ManifestKey` and loads the new generation.
    std::fs::write(
        corp.join("c.jsonc"),
        "// cfg\n{\"mode\":\"NEW_GEN_SERVE_HIT\"}\n",
    )
    .unwrap();
    let rebuild = rgx()
        .args(["--no-config", "--tv-build"])
        .arg(&corp)
        .output()
        .unwrap();
    assert!(rebuild.status.success());

    let gen2_out = ask(&format!(
        r#"["--tv","--tv-assume-fresh","--json-path","/mode","--","NEW_GEN_SERVE_HIT","{corp_str}"]"#
    ))
    .join("");
    assert!(gen2_out.contains("c.jsonc"), "{gen2_out}");
    assert!(gen2_out.contains("\"matched\":true"), "{gen2_out}");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = std::fs::remove_dir_all(&dir);
}
