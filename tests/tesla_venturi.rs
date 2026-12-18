// SPDX-License-Identifier: Apache-2.0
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

    // 3. Automated regex NDJSON SIMD prefilter (no `-F`!) matches `--engine rgx` parity.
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
