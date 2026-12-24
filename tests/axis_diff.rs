// SPDX-License-Identifier: AGPL-3.0-only

//! Integration tests for `scripts/axis-diff.py` comparing pack-store and direct-engine file sets.

use std::path::PathBuf;
use std::process::Command;

mod common;

fn rgx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rgx"))
}

fn scratch(tag: &str) -> PathBuf {
    common::scratch(&format!("axis-diff-{tag}"))
}

fn python() -> Option<&'static str> {
    for name in ["python3", "python"] {
        let ok = Command::new(name)
            .arg("-c")
            .arg("pass")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Some(name);
        }
    }
    None
}

fn axis_diff(args: &[&str]) -> (i32, String, String) {
    let py = python().expect("the script needs a python");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("axis-diff.py");
    let out = Command::new(py)
        .arg(&script)
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("spawn axis-diff.py");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn field(stdout: &str, name: &str) -> Option<i64> {
    stdout.lines().find_map(|l| {
        l.trim()
            .strip_prefix(name)
            .and_then(|rest| rest.trim().parse().ok())
    })
}

fn build_store(tree: &PathBuf, store: &PathBuf) {
    let out = rgx()
        .arg("--tv-build")
        .arg("--tv-store")
        .arg(store)
        .arg(tree)
        .output()
        .expect("spawn");
    assert!(
        out.status.success(),
        "--tv-build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_two_axes_name_the_same_files_over_the_same_tree() {
    if python().is_none() {
        eprintln!("no python on the PATH; the axis comparison is not made here");
        return;
    }
    let corpus = scratch("same");
    let store = scratch("same-store");
    std::fs::write(corpus.join("a.txt"), b"a needle in a file\n").unwrap();
    std::fs::write(corpus.join("b.txt"), b"nothing to see here\n").unwrap();
    build_store(&corpus, &store);

    let (code, stdout, stderr) = axis_diff(&[
        "--root",
        corpus.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
        "--rgx",
        env!("CARGO_BIN_EXE_rgx"),
        "--pattern",
        "needle",
    ]);
    assert_eq!(code, 0, "the comparison did not pass:\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("VERDICT: SUPERSET"),
        "the pack is not a superset of the direct answer:\n{stdout}"
    );
    assert_eq!(
        field(&stdout, "files in ref"),
        Some(1),
        "the direct arm did not find the one file:\n{stdout}"
    );
    assert_eq!(
        field(&stdout, "files in packs"),
        Some(1),
        "the pack did not find the one file:\n{stdout}"
    );
    assert_eq!(
        field(&stdout, "in common"),
        Some(1),
        "the two sides did not name the same file:\n{stdout}"
    );
    assert_eq!(
        field(&stdout, "only in ref"),
        Some(0),
        "the direct arm had a file the pack did not:\n{stdout}"
    );
    assert_eq!(
        field(&stdout, "only in packs"),
        Some(0),
        "the pack had a file the direct arm did not:\n{stdout}"
    );
}

#[test]
fn a_store_over_another_tree_is_refused_and_no_verdict_is_printed() {
    if python().is_none() {
        eprintln!("no python on the PATH; the axis comparison is not made here");
        return;
    }
    let corpus = scratch("mine");
    let other = scratch("other");
    let store = scratch("other-store");
    std::fs::write(corpus.join("a.txt"), b"a needle in a file\n").unwrap();
    std::fs::write(other.join("b.txt"), b"a needle in another file\n").unwrap();
    // The store holds the OTHER tree, and the comparison is asked about
    // the first one.
    build_store(&other, &store);

    let (code, stdout, stderr) = axis_diff(&[
        "--root",
        corpus.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
        "--rgx",
        env!("CARGO_BIN_EXE_rgx"),
        "--pattern",
        "needle",
    ]);
    assert_eq!(code, 2, "the mismatch was not refused:\n{stdout}\n{stderr}");
    assert!(
        !stdout.contains("VERDICT"),
        "a verdict was printed about two different trees:\n{stdout}"
    );
    assert!(
        stderr.contains("another tree"),
        "the refusal did not say what was wrong:\n{stderr}"
    );
}

#[test]
fn a_store_that_is_not_there_is_refused_and_nothing_is_built() {
    if python().is_none() {
        eprintln!("no python on the PATH; the axis comparison is not made here");
        return;
    }
    let corpus = scratch("absent");
    // A path that does not exist: the scratch dir is made, the store in it
    // is not.
    let store = scratch("absent-store").join("store");
    std::fs::write(corpus.join("a.txt"), b"a needle in a file\n").unwrap();
    assert!(!store.exists(), "the store path was there before the run");

    let (code, stdout, stderr) = axis_diff(&[
        "--root",
        corpus.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
        "--rgx",
        env!("CARGO_BIN_EXE_rgx"),
        "--pattern",
        "needle",
    ]);
    assert_eq!(
        code, 2,
        "the missing store was not refused:\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("VERDICT"),
        "a verdict was printed about a store that was not there:\n{stdout}"
    );
    assert!(
        stderr.contains("no pack store"),
        "the refusal did not say what was wrong:\n{stderr}"
    );
    assert!(
        !store.exists(),
        "the harness built the store itself: {}",
        store.display()
    );
}
