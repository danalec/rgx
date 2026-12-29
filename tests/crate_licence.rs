// SPDX-License-Identifier: AGPL-3.0-only

//! Verifies that every workspace crate ships `LICENSE-AGPL-3.0`,
//! `LICENSE-COMMERCIAL.md`, an identical `NOTICE`, and `license = "AGPL-3.0-only"`.

use std::path::{Path, PathBuf};

const LICENCE: &str = "LICENSE-AGPL-3.0";
const COMMERCIAL: &str = "LICENSE-COMMERCIAL.md";
const NOTICE: &str = "NOTICE";
const HOLDER: &str = "Copyright 2026 Dan Alec Yamaguchi";

fn crates(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dir = root.join("crates");
    for entry in std::fs::read_dir(&dir).expect("the tree has a crates directory") {
        let path = entry.expect("a readable entry").path();
        if path.is_dir() {
            out.push(path);
        }
    }
    out.sort();
    out
}

#[test]
fn every_crate_carries_the_licence_and_the_notice() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let licence =
        std::fs::read_to_string(root.join(LICENCE)).expect("the tree has a LICENSE-AGPL-3.0");
    let commercial = std::fs::read_to_string(root.join(COMMERCIAL))
        .expect("the tree has a LICENSE-COMMERCIAL.md");
    let notice = std::fs::read_to_string(root.join(NOTICE)).expect("the tree has a NOTICE");

    assert!(
        licence.contains("GNU AFFERO GENERAL PUBLIC LICENSE"),
        "root {LICENCE} is not the GNU AGPL-3.0 text"
    );
    assert!(
        commercial.contains(HOLDER),
        "root {COMMERCIAL} names no copyright holder, or names another one"
    );
    assert!(
        notice.contains(HOLDER),
        "root {NOTICE} names no copyright holder, or names another one"
    );

    for dir in crates(&root) {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();

        assert!(
            !dir.join("LICENSE-APACHE").exists(),
            "{name}: stale LICENSE-APACHE remains"
        );

        let crate_licence = std::fs::read_to_string(dir.join(LICENCE))
            .unwrap_or_else(|e| panic!("{name}: no {LICENCE}: {e}"));
        assert_eq!(
            crate_licence, licence,
            "{name}: its {LICENCE} drifted from the tree's"
        );

        let crate_commercial = std::fs::read_to_string(dir.join(COMMERCIAL))
            .unwrap_or_else(|e| panic!("{name}: no {COMMERCIAL}: {e}"));
        assert_eq!(
            crate_commercial, commercial,
            "{name}: its {COMMERCIAL} drifted from the tree's"
        );

        let crate_notice = std::fs::read_to_string(dir.join(NOTICE))
            .unwrap_or_else(|e| panic!("{name}: no {NOTICE}: {e}"));
        assert_eq!(
            crate_notice, notice,
            "{name}: its {NOTICE} drifted from the tree's"
        );
    }
}

#[test]
fn the_tree_declares_one_licence_everywhere() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut manifests = vec![root.join("Cargo.toml")];
    manifests.extend(crates(&root).iter().map(|d| d.join("Cargo.toml")));

    for manifest in manifests {
        let text = std::fs::read_to_string(&manifest).expect("a readable manifest");
        let name = manifest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Cargo.toml")
            .to_string();
        let field = text
            .lines()
            .find(|l| l.trim_start().starts_with("license"))
            .unwrap_or_else(|| panic!("{name}: no licence field"));
        assert_eq!(
            field.trim(),
            "license = \"AGPL-3.0-only\"",
            "{name}: the licence field is not AGPL-3.0-only"
        );
    }
}
