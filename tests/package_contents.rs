// SPDX-License-Identifier: AGPL-3.0-only

//! Verifies via `cargo package --list` and manifest `include` rules that published crates exclude `EGM.md`.

use std::path::Path;
use std::process::Command;

fn packages() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("the root manifest");

    let mut names = Vec::new();
    let mut in_members = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_members = line == "[workspace]";
            continue;
        }
        if !in_members {
            continue;
        }
        if line == "members = [" {
            in_members = true;
            continue;
        }
        if line == "]" {
            break;
        }
        if let Some(member) = line.strip_prefix('"').and_then(|l| l.strip_suffix(',')) {
            let member = member.trim_matches('"');
            if let Some(name) = member.rsplit('/').next() {
                names.push(name.to_string());
            }
        }
    }

    // The root package, which is not a member of itself.
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package && let Some(name) = line.strip_prefix("name = ") {
            names.push(name.trim_matches('"').to_string());
            break;
        }
    }
    names
}

fn listed(pkg: &str) -> Vec<String> {
    let out = Command::new(env!("CARGO"))
        .args(["package", "--list", "-p", pkg, "--allow-dirty"])
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "cargo package --list failed for {pkg}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.to_string())
        .collect()
}

#[test]
fn no_package_carries_a_contract() {
    let packages = packages();
    assert!(
        !packages.is_empty(),
        "the workspace's packages were not found"
    );

    let mut offenders = Vec::new();
    for pkg in &packages {
        for file in listed(pkg) {
            if file.ends_with("EGM.md") {
                offenders.push(format!("{pkg}: {file}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "the contracts are working documents and must not go to the registry, \
         but {} would carry one:\n  {}",
        offenders.len(),
        offenders.join("\n  ")
    );
}

#[test]
fn every_package_names_the_exclusion() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut missing = Vec::new();
    for pkg in packages() {
        let dir = if pkg == "rgx-search" {
            root.to_path_buf()
        } else {
            root.join("crates").join(&pkg)
        };
        let manifest = std::fs::read_to_string(dir.join("Cargo.toml"))
            .unwrap_or_else(|e| panic!("{pkg} has a manifest: {e}"));
        if !manifest.contains("!/src/**/EGM.md") {
            missing.push(pkg);
        }
    }
    assert!(
        missing.is_empty(),
        "these packages would carry the contracts, because their include list \
         does not negate them: {}",
        missing.join(", ")
    );
}
