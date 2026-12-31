// SPDX-License-Identifier: AGPL-3.0-only

//! Soundness and pruning tests for adapter rollup n-gram signatures (`SIG_COVERS_ADAPTER`)
//! and extraction-fingerprint invalidation in `.rgx-tv` pack stores.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;

mod common;

/// Verifies none of `needle`'s 4-grams appear verbatim in the compressed bytes.
fn assert_grams_absent(hay: &[u8], needle: &str, what: &str) {
    for gram in needle.as_bytes().windows(4) {
        assert!(
            !hay.windows(4).any(|w| w == gram),
            "{what}: compressed bytes carry the gram {gram:?} of the needle"
        );
    }
}

fn write_gz(path: &Path, member: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = GzEncoder::new(&mut buf, Compression::best());
    enc.write_all(member.as_bytes()).unwrap();
    enc.finish().unwrap();
    fs::write(path, &buf).unwrap();
    buf
}

/// Wraps `needle_line` in low-entropy filler so deflate Huffman-codes the literals without saturating the 512-bit signature.
fn filled_member(needle_line: &str) -> String {
    let mut s = String::new();
    for i in 0..200 {
        if i == 100 {
            s.push_str(needle_line);
            s.push('\n');
        }
        s.push_str("the cat sat on the mat the cat sat on the mat\n");
    }
    s
}

fn scratch(tag: &str) -> PathBuf {
    common::scratch(&format!("sigroll-{tag}"))
}

fn rgx() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rgx"));
    c.env_remove("RGX_ADAPTER_VIEW");
    c.env_remove("RGX_BASE");
    c
}

fn sorted_lines(bytes: &[u8]) -> Vec<String> {
    let mut lines: Vec<String> = String::from_utf8_lossy(bytes)
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}

fn prune_counts(stderr: &str) -> (usize, usize) {
    let line = stderr
        .lines()
        .find(|l| l.contains("rgx-ngram: pruned"))
        .unwrap_or_else(|| panic!("no ngram stats line in stderr:\n{stderr}"));
    let mut it = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let pruned = it.next().expect("pruned count").parse().unwrap();
    let total = it.next().expect("total count").parse().unwrap();
    (pruned, total)
}

const NEEDLE: &str = "zqxneedle42flyer";

#[test]
fn the_rollup_finds_a_member_only_needle_and_prunes_the_container_that_lacks_it() {
    let d = scratch("fnr");
    let store = scratch("fnr-store");
    let hit = write_gz(
        &d.join("hit.txt.gz"),
        &filled_member(&format!("{NEEDLE} in the member")),
    );
    let miss = write_gz(&d.join("miss.txt.gz"), "nothing to see in this member\n");
    fs::write(d.join("plain.txt"), format!("{NEEDLE} in plain text\n")).unwrap();
    assert_grams_absent(&hit, NEEDLE, "hit.txt.gz");
    assert_grams_absent(&miss, NEEDLE, "miss.txt.gz");
    let q = rgx_core::ngram::query_sig512(NEEDLE, false).expect("the needle is a literal");
    assert!(
        !rgx_core::ngram::build_stored_sig512(&hit).contains_query(&q),
        "the hit fixture's raw signature would prune it; it proves nothing"
    );

    let b = rgx()
        .arg("--tv-build")
        .arg("--tv-store")
        .arg(&store)
        .arg(&d)
        .output()
        .unwrap();
    assert!(
        b.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&b.stderr)
    );

    let q = rgx()
        .env("RGX_NGRAM_STATS", "1")
        .arg("--tv")
        .arg("--tv-store")
        .arg(&store)
        .args(["-c", NEEDLE])
        .arg(&d)
        .output()
        .unwrap();
    assert!(q.status.success(), "{}", String::from_utf8_lossy(&q.stderr));
    let store_out = String::from_utf8_lossy(&q.stdout).to_string();

    let direct = rgx()
        .args(["--engine", "rgx", "-c", NEEDLE])
        .arg(&d)
        .output()
        .unwrap();
    assert_eq!(
        sorted_lines(&q.stdout),
        sorted_lines(&direct.stdout),
        "the store and the direct engine must agree, count for count"
    );
    assert!(
        store_out.contains("hit.txt.gz"),
        "the member-only needle must be found"
    );
    assert!(!store_out.contains("miss.txt.gz"));

    let (pruned, total) = prune_counts(&String::from_utf8_lossy(&q.stderr));
    assert_eq!(total, 3, "three active files in the fixture");
    assert_eq!(
        pruned, 1,
        "exactly the miss container is prunable -- 0 means the filter stood down for everything"
    );

    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&store);
}

/// Signature pruning stands down on adapter-claimed files when `extract_fingerprint` differs from the build.
#[test]
fn the_filter_stands_down_when_the_extraction_context_moves() {
    let d = scratch("fpmismatch");
    let store = scratch("fpmismatch-store");
    write_gz(
        &d.join("hit.txt.gz"),
        &filled_member(&format!("{NEEDLE} in the member")),
    );
    write_gz(&d.join("miss.txt.gz"), "nothing to see in this member\n");
    fs::write(d.join("plain.txt"), format!("{NEEDLE} in plain text\n")).unwrap();

    let b = rgx()
        .arg("--tv-build")
        .arg("--tv-store")
        .arg(&store)
        .arg(&d)
        .output()
        .unwrap();
    assert!(
        b.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&b.stderr)
    );

    let run = |budget: Option<&str>| {
        let mut c = rgx();
        c.env("RGX_NGRAM_STATS", "1");
        if let Some(b) = budget {
            c.env("RGX_MAX_MEMBERS", b);
        }
        let out = c
            .arg("--tv")
            .arg("--tv-store")
            .arg(&store)
            .args(["-c", NEEDLE])
            .arg(&d)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    // The same single-member containers answer under either budget, so any
    // answer difference would be the filter's doing, not the corpus's.
    let base = run(None);
    let moved = run(Some("2"));
    assert_eq!(
        sorted_lines(&base.stdout),
        sorted_lines(&moved.stdout),
        "a moved extraction context may change pruning, never the answer"
    );
    assert!(String::from_utf8_lossy(&base.stdout).contains("hit.txt.gz"));

    let (base_pruned, _) = prune_counts(&String::from_utf8_lossy(&base.stderr));
    let (moved_pruned, _) = prune_counts(&String::from_utf8_lossy(&moved.stderr));
    assert_eq!(base_pruned, 1, "under the signing context the miss prunes");
    assert_eq!(
        moved_pruned, 0,
        "under a moved context the filter stands down on claimed files"
    );

    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&store);
}

#[test]
fn an_incremental_update_re_signs_a_changed_container() {
    let d = scratch("update");
    let store = scratch("update-store");
    let old_gz = write_gz(
        &d.join("a.txt.gz"),
        &filled_member("old marker in the member"),
    );
    fs::write(d.join("b.txt"), "marker in plain text\n").unwrap();

    let b = rgx()
        .arg("--tv-build")
        .arg("--tv-store")
        .arg(&store)
        .arg(&d)
        .output()
        .unwrap();
    assert!(
        b.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&b.stderr)
    );

    // The member changes: "old marker" is lost, "fresh marker" gained.
    let new_gz = write_gz(
        &d.join("a.txt.gz"),
        &filled_member("fresh marker in the member"),
    );
    assert_grams_absent(&old_gz, "old marker", "the old a.txt.gz");
    assert_grams_absent(&new_gz, "fresh marker", "the new a.txt.gz");
    let u = rgx()
        .arg("--tv-build")
        .arg("--tv-store")
        .arg(&store)
        .arg(&d)
        .output()
        .unwrap();
    assert!(
        u.status.success(),
        "update failed: {}",
        String::from_utf8_lossy(&u.stderr)
    );

    // `--sort path` on both sides: an update is append-only, so a changed
    // record's manifest slot is not its walk slot and the two engines'
    // default orders legitimately differ. Sorted, the answers must be
    // identical line for line.
    let q = |pat: &str, extra: &[&str]| {
        let store_out = rgx()
            .arg("--tv")
            .arg("--tv-store")
            .arg(&store)
            .args(extra)
            .args(["--sort", "path"])
            .arg(pat)
            .arg(&d)
            .output()
            .unwrap();
        let direct = rgx()
            .args(["--engine", "rgx"])
            .args(extra)
            .args(["--sort", "path"])
            .arg(pat)
            .arg(&d)
            .output()
            .unwrap();
        (
            String::from_utf8_lossy(&store_out.stdout).to_string(),
            String::from_utf8_lossy(&direct.stdout).to_string(),
        )
    };

    let (store_marker, direct_marker) = q("marker", &["-n"]);
    assert_eq!(store_marker, direct_marker, "count parity after the update");
    assert!(
        store_marker.contains("fresh marker"),
        "the gained member answers"
    );
    assert!(
        !store_marker.contains("old marker"),
        "the tombstoned member must be gone"
    );

    let (store_old, direct_old) = q("old marker", &["-c"]);
    assert_eq!(store_old, direct_old);
    assert!(
        store_old.trim().is_empty(),
        "nothing holds the lost member's text"
    );

    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&store);
}

#[test]
fn the_store_and_the_direct_engine_agree_on_a_mixed_tree() {
    let d = scratch("mixed");
    let store = scratch("mixed-store");
    fs::write(d.join("one.txt"), format!("marker in one\n{NEEDLE} too\n")).unwrap();
    fs::write(d.join("two.txt"), "marker in two\n").unwrap();
    write_gz(&d.join("three.txt.gz"), "marker in three's member\n");
    write_gz(&d.join("four.txt.gz"), "no needle here\n");
    fs::write(d.join("empty.txt"), "").unwrap();

    let b = rgx()
        .arg("--tv-build")
        .arg("--tv-store")
        .arg(&store)
        .arg(&d)
        .output()
        .unwrap();
    assert!(
        b.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&b.stderr)
    );

    for extra in [&["-c"][..], &["-n"][..], &["-n", "-F"][..]] {
        let store_out = rgx()
            .arg("--tv")
            .arg("--tv-store")
            .arg(&store)
            .args(extra)
            .arg("marker")
            .arg(&d)
            .output()
            .unwrap();
        assert!(
            store_out.status.success(),
            "{}",
            String::from_utf8_lossy(&store_out.stderr)
        );
        let direct = rgx()
            .args(["--engine", "rgx"])
            .args(extra)
            .arg("marker")
            .arg(&d)
            .output()
            .unwrap();
        // The store packs files in Voronoi signature-cluster order while the
        // direct walker emits in directory-walk/thread-completion order, so
        // compare the sorted line sets rather than raw stream order.
        assert_eq!(
            sorted_lines(&store_out.stdout),
            sorted_lines(&direct.stdout),
            "mode {extra:?} must agree between engines"
        );
    }

    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&store);
}
