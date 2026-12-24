// SPDX-License-Identifier: AGPL-3.0-only

//! Audits `MANUAL.md` to ensure every optional external binary spawned by
//! `src/pick.rs` and `rgx-adapters-docs` is documented in probe order.

use std::path::Path;

/// Extracts double-quoted string literals from the array literal following `marker`.
fn array_after(text: &str, marker: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut names = Vec::new();
    let mut from = 0usize;
    while let Some(at) = text[from..].find(marker) {
        let mut i = from + at + marker.len();
        while i < bytes.len() {
            match bytes[i] {
                b'"' => {
                    let close = match text[i + 1..].find('"') {
                        Some(k) => i + 1 + k,
                        None => break,
                    };
                    names.push(text[i + 1..close].to_string());
                    i = close + 1;
                }
                b']' => break,
                _ => i += 1,
            }
        }
        from = if i > from + at + marker.len() {
            i
        } else {
            from + at + marker.len()
        };
    }
    names
}

fn looked_up(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut from = 0usize;
    while let Some(at) = text[from..].find("which(\"") {
        let start = from + at + "which(\"".len();
        let close = match text[start..].find('"') {
            Some(k) => start + k,
            None => break,
        };
        names.push(text[start..close].to_string());
        from = close + 1;
    }
    names
}

fn picker_candidates() -> Vec<String> {
    array_after(&read("src/pick.rs"), "const CANDIDATES: &[&str] = &[")
}

fn external_tools() -> Vec<String> {
    let docs = read("crates/rgx-adapters-docs/src/lib.rs");
    let mut names = Vec::new();
    names.extend(picker_candidates());
    names.extend(array_after(&docs, "binaries: &["));
    names.extend(array_after(&docs, "const RASTERISERS: &[&str] = &["));
    names.extend(looked_up(&docs));

    let mut seen = Vec::new();
    for name in names {
        if !seen.contains(&name) {
            seen.push(name);
        }
    }
    seen
}

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{relative} is there: {e}"))
}

fn read_manual() -> String {
    read("MANUAL.md")
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Finds the byte index of a whole-word occurrence of `name` in `text`.
fn word_at(text: &str, name: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let needle = name.as_bytes();
    if needle.is_empty() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let before_is_clear = i == 0 || !is_name_byte(bytes[i - 1]);
            let after = i + needle.len();
            let after_is_clear = after >= bytes.len() || !is_name_byte(bytes[after]);
            if before_is_clear && after_is_clear {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn names_it(text: &str, name: &str) -> bool {
    word_at(text, name).is_some()
}

#[test]
fn the_manual_names_every_external_tool_the_tree_spawns() {
    let manual = read_manual();
    let tools = external_tools();

    assert!(
        tools.len() >= 5,
        "the extraction found {} external tools, which is too few to be the \
         code's own list: {:?}",
        tools.len(),
        tools
    );

    let missing: Vec<&String> = tools.iter().filter(|t| !names_it(&manual, t)).collect();
    assert!(
        missing.is_empty(),
        "the tree spawns {} external tools and the manual does not name {}: {}",
        tools.len(),
        missing.len(),
        missing
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

#[test]
fn the_pickers_default_lists_the_candidates_in_the_code_order() {
    let manual = read_manual();
    let candidates = picker_candidates();
    assert!(
        !candidates.is_empty(),
        "the picker's candidates were not found"
    );

    let row = manual
        .lines()
        .find(|line| line.trim_start().starts_with("| `--fzf-binary"))
        .expect("the manual's flag table has a row for --fzf-binary");

    // The order is the claim: the manual says which one is the default, and
    // the default is the first of them.
    let mut at = 0usize;
    for name in &candidates {
        let found = word_at(&row[at..], name).unwrap_or_else(|| {
            panic!("the --fzf-binary row does not name {name}, in that order:\n  {row}")
        });
        at += found + name.len();
    }
}
