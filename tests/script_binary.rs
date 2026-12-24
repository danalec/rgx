// SPDX-License-Identifier: AGPL-3.0-only

//! Audits `scripts/` and `benchmark/` harnesses to ensure cross-platform `rgx` / `rgx.exe` binary resolution.

use std::path::{Path, PathBuf};

/// Platform-specific scripts exempt from offering both `rgx` and `rgx.exe`.
const PLATFORM_SIDE: &[&str] = &[
    "scripts/build-release.sh",
    "benchmark/extent-ab.sh",
    "scripts/build-linux.sh",
    "scripts/release-all.sh",
    "benchmark/diffrig/conpty.py",
    "scripts/push-github.sh",
];

fn scripts() -> Vec<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for dir in ["scripts", "benchmark"] {
        collect(&root.join(dir), &mut out);
    }
    out.sort();
    out
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
            continue;
        }
        let name = path.to_string_lossy();
        if name.ends_with(".sh") || name.ends_with(".py") {
            out.push(path);
        }
    }
}

fn relative(path: &Path) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.strip_prefix(&root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn names_the_binary(text: &str) -> bool {
    text.contains("rgx.exe") || text.contains("release/rgx")
}

fn offers_the_windows_name(text: &str) -> bool {
    text.contains("rgx.exe")
}

fn offers_the_bare_name(text: &str) -> bool {
    if text.contains("%.exe") {
        return true;
    }
    let without_windows = text.replace("rgx.exe", "");
    without_windows.contains("\"rgx\"")
        || without_windows.contains("'rgx'")
        || without_windows.contains("release/rgx")
}

/// Detects `%.exe` stripping followed immediately by re-appending `.exe` on the same line.
fn forces_a_spelling(text: &str) -> bool {
    text.lines().any(|line| match line.find("%.exe") {
        Some(i) => line[i + 5..].contains(".exe"),
        None => false,
    })
}

#[test]
fn every_script_that_names_the_binary_offers_both_spellings() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for name in PLATFORM_SIDE {
        assert!(
            root.join(name).exists(),
            "the platform-side script {name} is gone or renamed: the list of \\
             the exceptions has to be the truth, not a history"
        );
    }

    let mut checked = 0;
    for path in scripts() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if !names_the_binary(&text) {
            continue;
        }
        let name = relative(&path);
        if PLATFORM_SIDE.contains(&name.as_str()) {
            continue;
        }
        checked += 1;
        assert!(
            offers_the_windows_name(&text),
            "{name} names the binary without the Windows spelling: it resolves \\
             nothing on the Windows host"
        );
        assert!(
            offers_the_bare_name(&text),
            "{name} names the binary without the bare spelling: it resolves \\
             nothing on the Unix host"
        );
        assert!(
            !forces_a_spelling(&text),
            "{name} forces a spelling: it strips the .exe and adds it straight \\
             back, so it always ends up on the name the host does not have"
        );
    }
    assert!(
        checked >= 10,
        "the scan found only {checked} scripts that name the binary: the walk \\
         is broken, and a green run over nothing is not a green run"
    );
}
